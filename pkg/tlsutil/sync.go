package tlsutil

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/ark-cloud-os/ark-control-plane/pkg/trace"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
)

var (
	dirOwnedByCurrentUser = defaultDirOwnedByCurrentUser
	currentEUID           = os.Geteuid
	chownPath             = os.Chown
	statOwnerUIDGID       = defaultStatOwnerUIDGID
	syncDirFunc           = defaultSyncDir
)

var ErrTLSMigrationConflict = errors.New("tls migration target conflicts with legacy material")

type SyncConfig struct {
	SecretDir      string
	PVCDir         string
	OutDir         string
	NodeIP         string
	RenewBefore    time.Duration
	VerifyHostname string
	FluxNamespace  string
	FluxSecretName string
	KubeClient     kubernetes.Interface
	Now            func() time.Time
}

type LegacyMigrateConfig struct {
	LegacyDir             string
	PVCDir                string
	TargetUID             int
	TargetGID             int
	Trace                 *MigrationTraceSession
	afterCopyFile         func(name string) error
	afterRemoveLegacyFile func(name string) error
}

type MigrationTraceSession struct {
	Recorder           *trace.Recorder
	Baseline           map[string][32]byte
	started            bool
	phase              string
	bundleKind         string
	initLegacy         map[string]string
	initTarget         map[string]string
	lastLegacy         map[string]string
	lastCleanupAllowed bool
}

const (
	bundleKindFull    = "Full"
	bundleKindKeyless = "Keyless"
)

type managedTLSFile struct {
	name   string
	tlaKey string
	mode   os.FileMode
}

var managedTLSFiles = []managedTLSFile{
	{name: "ca.crt", tlaKey: "ca_crt", mode: 0o644},
	{name: "ca.key", tlaKey: "ca_key", mode: 0o600},
	{name: "tls.crt", tlaKey: "tls_crt", mode: 0o644},
	{name: "tls.key", tlaKey: "tls_key", mode: 0o600},
}

var cleanupOrderTLSFiles = []managedTLSFile{
	{name: "ca.key", tlaKey: "ca_key", mode: 0o600},
	{name: "tls.key", tlaKey: "tls_key", mode: 0o600},
	{name: "tls.crt", tlaKey: "tls_crt", mode: 0o644},
	{name: "ca.crt", tlaKey: "ca_crt", mode: 0o644},
}

var keylessTLSFiles = []managedTLSFile{
	{name: "ca.crt", tlaKey: "ca_crt", mode: 0o644},
	{name: "tls.crt", tlaKey: "tls_crt", mode: 0o644},
	{name: "tls.key", tlaKey: "tls_key", mode: 0o600},
}

func requiredFilesForKind(kind string) []managedTLSFile {
	if kind == bundleKindKeyless {
		return keylessTLSFiles
	}
	return managedTLSFiles
}

func (c SyncConfig) withDefaults() SyncConfig {
	if strings.TrimSpace(c.SecretDir) == "" {
		c.SecretDir = "/etc/ark/tls-secret"
	}
	if strings.TrimSpace(c.PVCDir) == "" {
		c.PVCDir = "/var/lib/ark/tls"
	}
	if strings.TrimSpace(c.OutDir) == "" {
		c.OutDir = "/etc/ark/tls-vol/serving"
	}
	if c.RenewBefore <= 0 {
		c.RenewBefore = 30 * 24 * time.Hour
	}
	if strings.TrimSpace(c.VerifyHostname) == "" {
		c.VerifyHostname = "ark-control-plane.ark-system.svc.cluster.local"
	}
	if strings.TrimSpace(c.FluxNamespace) == "" {
		c.FluxNamespace = "flux-system"
	}
	if strings.TrimSpace(c.FluxSecretName) == "" {
		c.FluxSecretName = "ark-git-internal-token"
	}
	if c.Now == nil {
		c.Now = func() time.Time { return time.Now().UTC() }
	}
	return c
}

func (c LegacyMigrateConfig) withDefaults() LegacyMigrateConfig {
	if strings.TrimSpace(c.PVCDir) == "" {
		c.PVCDir = "/var/lib/ark-tls-ca/tls"
	}
	return c
}

func MigrateLegacyTLS(cfg LegacyMigrateConfig) error {
	cfg = cfg.withDefaults()
	legacyDir := strings.TrimSpace(cfg.LegacyDir)

	if err := ensureDistinctDirs(legacyDir, cfg.PVCDir); err != nil {
		return err
	}

	pvcInfo, pvcErr := os.Stat(cfg.PVCDir)
	if pvcErr != nil && !errors.Is(pvcErr, os.ErrNotExist) {
		return fmt.Errorf("stat target pvc tls dir: %w", pvcErr)
	}
	if pvcErr == nil && !pvcInfo.IsDir() {
		return fmt.Errorf("%s is not a directory", cfg.PVCDir)
	}

	targetData, targetInfos, err := readManagedTLSFilesStrict(cfg.PVCDir)
	if err != nil {
		return fmt.Errorf("read target tls dir: %w", err)
	}

	legacyData := make(map[string][]byte)
	legacyInfos := make(map[string]os.FileInfo)
	legacyDirExists := false
	if legacyDir != "" {
		legacyInfo, legErr := os.Stat(legacyDir)
		if legErr != nil && !errors.Is(legErr, os.ErrNotExist) {
			return fmt.Errorf("stat legacy tls dir: %w", legErr)
		}
		if legErr == nil {
			if !legacyInfo.IsDir() {
				return fmt.Errorf("legacy tls path %s is not a directory", legacyDir)
			}
			legacyDirExists = true
			legacyData, legacyInfos, err = readManagedTLSFilesStrict(legacyDir)
			if err != nil {
				return fmt.Errorf("read legacy tls dir: %w", err)
			}
		}
	}

	for legName, legInfo := range legacyInfos {
		for tgtName, tgtInfo := range targetInfos {
			if os.SameFile(legInfo, tgtInfo) {
				return fmt.Errorf("%w: legacy %s and target %s share hardlinked file", ErrTLSMigrationConflict, legName, tgtName)
			}
		}
	}

	if err := cfg.recordRestartOrInit(legacyDir, cfg.PVCDir, legacyData, targetData); err != nil {
		return err
	}

	if len(legacyData) == 0 {
		if pvcErr == nil {
			if err := normalizeTargetOwnerAndModes(cfg.PVCDir, cfg.TargetUID, cfg.TargetGID); err != nil {
				return err
			}
			if err := syncDirFunc(cfg.PVCDir); err != nil {
				return fmt.Errorf("sync target pvc tls dir: %w", err)
			}
		}
		if legacyDirExists {
			_ = os.Remove(legacyDir)
		}
		if cfg.Trace != nil && targetMatchesBundleKind(targetData, cfg.Trace.bundleKind) {
			if err := cfg.recordTrace("NoopAlreadyMigrated", nil, "Done", false, false, legacyDir, cfg.PVCDir); err != nil {
				return err
			}
		}
		return nil
	}

	bundleKind, err := checkMigrationPreflight(legacyData, targetData)
	if err != nil {
		if errors.Is(err, ErrTLSMigrationConflict) {
			if tErr := cfg.recordTrace("DetectConflict", nil, "ConflictFailed", false, false, legacyDir, cfg.PVCDir); tErr != nil {
				return tErr
			}
		}
		return err
	}

	if err := cfg.recordTrace("PreflightPass", nil, "Copying", false, false, legacyDir, cfg.PVCDir); err != nil {
		return err
	}

	if err := ensureDirOwnedMode(cfg.PVCDir, 0o700); err != nil {
		return fmt.Errorf("create target pvc tls dir: %w", err)
	}
	if err := ensureDistinctDirs(legacyDir, cfg.PVCDir); err != nil {
		return err
	}

	for _, f := range requiredFilesForKind(bundleKind) {
		srcBytes, hasLegacy := legacyData[f.name]
		if !hasLegacy {
			continue
		}
		if bytes.Equal(targetData[f.name], srcBytes) {
			continue
		}
		dst := filepath.Join(cfg.PVCDir, f.name)
		if err := writeFileAtomicMode(dst, srcBytes, f.mode); err != nil {
			return fmt.Errorf("write migrated %s: %w", f.name, err)
		}
		if err := syncDirFunc(cfg.PVCDir); err != nil {
			return fmt.Errorf("sync target pvc tls dir after %s: %w", f.name, err)
		}
		if err := cfg.recordTrace("CopyFile", []any{f.tlaKey}, "Copying", false, false, legacyDir, cfg.PVCDir); err != nil {
			return err
		}
		if cfg.afterCopyFile != nil {
			if err := cfg.afterCopyFile(f.name); err != nil {
				return err
			}
		}
	}

	if err := normalizeTargetOwnerAndModes(cfg.PVCDir, cfg.TargetUID, cfg.TargetGID); err != nil {
		return err
	}
	if err := syncDirFunc(cfg.PVCDir); err != nil {
		return fmt.Errorf("sync target pvc tls dir: %w", err)
	}
	if err := verifyMigratedTargetOnDisk(legacyDir, cfg.PVCDir, legacyData, bundleKind, cfg.TargetUID, cfg.TargetGID); err != nil {
		return err
	}
	if err := cfg.recordTrace("SyncAndVerifyTarget", nil, "TargetVerified", true, true, legacyDir, cfg.PVCDir); err != nil {
		return err
	}
	if err := cfg.recordTrace("StartCleanup", nil, "CleaningLegacy", true, true, legacyDir, cfg.PVCDir); err != nil {
		return err
	}

	for _, f := range cleanupOrderTLSFiles {
		if _, hasLegacy := legacyData[f.name]; !hasLegacy {
			continue
		}
		src := filepath.Join(legacyDir, f.name)
		if err := os.Remove(src); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove legacy %s: %w", f.name, err)
		}
		if err := syncDirFunc(legacyDir); err != nil {
			return fmt.Errorf("sync legacy tls dir after %s: %w", f.name, err)
		}
		if err := cfg.recordTrace("RemoveLegacyFile", []any{f.tlaKey}, "CleaningLegacy", true, true, legacyDir, cfg.PVCDir); err != nil {
			return err
		}
		if cfg.afterRemoveLegacyFile != nil {
			if err := cfg.afterRemoveLegacyFile(f.name); err != nil {
				return err
			}
		}
	}

	_ = os.Remove(legacyDir)
	return cfg.recordTrace("FinishCleanup", nil, "Done", true, true, legacyDir, cfg.PVCDir)
}

func resolveCanonicalPath(p string) (string, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	cur := filepath.Clean(abs)
	var tail []string
	for hops := 0; hops < 40; hops++ {
		resolved, evalErr := filepath.EvalSymlinks(cur)
		if evalErr == nil {
			out := resolved
			for i := len(tail) - 1; i >= 0; i-- {
				out = filepath.Join(out, tail[i])
			}
			return filepath.Clean(out), nil
		}
		if linfo, lerr := os.Lstat(cur); lerr == nil && linfo.Mode()&os.ModeSymlink != 0 {
			target, rerr := os.Readlink(cur)
			if rerr != nil {
				return "", rerr
			}
			if !filepath.IsAbs(target) {
				target = filepath.Join(filepath.Dir(cur), target)
			}
			cur = filepath.Clean(target)
			continue
		}
		if errors.Is(evalErr, os.ErrNotExist) {
			parent := filepath.Dir(cur)
			if parent == cur {
				out := cur
				for i := len(tail) - 1; i >= 0; i-- {
					out = filepath.Join(out, tail[i])
				}
				return filepath.Clean(out), nil
			}
			tail = append(tail, filepath.Base(cur))
			cur = parent
			continue
		}
		return "", evalErr
	}
	return "", fmt.Errorf("too many symlinks resolving %s", p)
}

func ensureDistinctDirs(dirA, dirB string) error {
	a := strings.TrimSpace(dirA)
	b := strings.TrimSpace(dirB)
	if a == "" || b == "" {
		return nil
	}
	infoA, errA := os.Stat(a)
	if errA != nil && !errors.Is(errA, os.ErrNotExist) {
		return fmt.Errorf("stat %s: %w", a, errA)
	}
	infoB, errB := os.Stat(b)
	if errB != nil && !errors.Is(errB, os.ErrNotExist) {
		return fmt.Errorf("stat %s: %w", b, errB)
	}
	if errA == nil && errB == nil && os.SameFile(infoA, infoB) {
		return fmt.Errorf("%w: %s and %s resolve to the same directory", ErrTLSMigrationConflict, a, b)
	}
	canonA, err := resolveCanonicalPath(a)
	if err != nil {
		return fmt.Errorf("resolve %s: %w", a, err)
	}
	canonB, err := resolveCanonicalPath(b)
	if err != nil {
		return fmt.Errorf("resolve %s: %w", b, err)
	}
	if canonA == canonB {
		return fmt.Errorf("%w: %s and %s resolve to the same directory", ErrTLSMigrationConflict, a, b)
	}
	return nil
}

func readManagedTLSFilesStrict(dir string) (map[string][]byte, map[string]os.FileInfo, error) {
	out := make(map[string][]byte)
	infos := make(map[string]os.FileInfo)
	if strings.TrimSpace(dir) == "" {
		return out, infos, nil
	}
	info, err := os.Stat(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return out, infos, nil
		}
		return nil, nil, err
	}
	if !info.IsDir() {
		return nil, nil, fmt.Errorf("%s is not a directory", dir)
	}
	for _, f := range managedTLSFiles {
		p := filepath.Join(dir, f.name)
		linfo, err := os.Lstat(p)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, nil, fmt.Errorf("stat %s: %w", p, err)
		}
		if linfo.Mode()&os.ModeSymlink != 0 {
			return nil, nil, fmt.Errorf("%w: managed file %s is a symlink", ErrTLSMigrationConflict, p)
		}
		if !linfo.Mode().IsRegular() {
			return nil, nil, fmt.Errorf("%w: managed file %s is not a regular file", ErrTLSMigrationConflict, p)
		}
		infos[f.name] = linfo
		if linfo.Size() == 0 {
			continue
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return nil, nil, err
		}
		out[f.name] = raw
	}
	return out, infos, nil
}

func readManagedTLSFiles(dir string) (map[string][]byte, error) {
	out, _, err := readManagedTLSFilesStrict(dir)
	return out, err
}

func checkMigrationPreflight(legacyData, targetData map[string][]byte) (string, error) {
	for _, f := range managedTLSFiles {
		legBytes, hasLeg := legacyData[f.name]
		tgtBytes, hasTgt := targetData[f.name]
		if hasLeg && hasTgt && !bytes.Equal(legBytes, tgtBytes) {
			return "", fmt.Errorf("%w: %s differs between legacy and target", ErrTLSMigrationConflict, f.name)
		}
	}

	merged := make(map[string][]byte, len(managedTLSFiles))
	for _, f := range managedTLSFiles {
		if raw, ok := legacyData[f.name]; ok {
			merged[f.name] = raw
		} else if raw, ok := targetData[f.name]; ok {
			merged[f.name] = raw
		}
	}

	kind := bundleKindKeyless
	if len(merged["ca.key"]) > 0 {
		kind = bundleKindFull
	}
	reqFiles := requiredFilesForKind(kind)

	for _, f := range reqFiles {
		if len(merged[f.name]) == 0 {
			return "", fmt.Errorf("%w: incomplete %s tls material (missing %s)", ErrTLSMigrationConflict, strings.ToLower(kind), f.name)
		}
	}

	hasTargetOnly := false
	for _, f := range managedTLSFiles {
		if _, hasTgt := targetData[f.name]; hasTgt {
			if _, hasLeg := legacyData[f.name]; !hasLeg {
				hasTargetOnly = true
				break
			}
		}
	}
	if hasTargetOnly {
		if kind == bundleKindKeyless && len(targetData["ca.key"]) > 0 {
			return "", fmt.Errorf("%w: target contains unexpected ca.key for keyless migration", ErrTLSMigrationConflict)
		}
		for _, f := range reqFiles {
			if len(targetData[f.name]) == 0 {
				return "", fmt.Errorf("%w: target contains partial material missing from legacy", ErrTLSMigrationConflict)
			}
		}
		if err := verifyBundleBytes(targetData, kind == bundleKindFull, true); err != nil {
			return "", fmt.Errorf("%w: target bundle verification failed: %v", ErrTLSMigrationConflict, err)
		}
	}

	if err := verifyBundleBytes(merged, kind == bundleKindFull, true); err != nil {
		return "", fmt.Errorf("%w: verify legacy tls bundle before migration: %v", ErrTLSMigrationConflict, err)
	}
	return kind, nil
}

func normalizeTargetOwnerAndModes(pvcDir string, uid, gid int) error {
	if err := normalizeOwnerAndMode(pvcDir, 0o700, uid, gid); err != nil {
		return err
	}
	for _, f := range managedTLSFiles {
		dst := filepath.Join(pvcDir, f.name)
		ok, err := statNonEmpty(dst)
		if err != nil {
			return err
		}
		if ok {
			if err := normalizeOwnerAndMode(dst, f.mode, uid, gid); err != nil {
				return err
			}
		}
	}
	return nil
}

func verifyMigratedTargetOnDisk(legacyDir, pvcDir string, legacyData map[string][]byte, bundleKind string, uid, gid int) error {
	if err := ensureDistinctDirs(legacyDir, pvcDir); err != nil {
		return err
	}
	onDisk, tgtInfos, err := readManagedTLSFilesStrict(pvcDir)
	if err != nil {
		return fmt.Errorf("re-read migrated target: %w", err)
	}
	_, legInfos, err := readManagedTLSFilesStrict(legacyDir)
	if err != nil {
		return fmt.Errorf("re-read legacy during verify: %w", err)
	}
	for tgtName, tgtInfo := range tgtInfos {
		for legName, legInfo := range legInfos {
			if os.SameFile(tgtInfo, legInfo) {
				return fmt.Errorf("%w: migrated %s shares hardlink with legacy %s", ErrTLSMigrationConflict, tgtName, legName)
			}
		}
	}
	for name, expected := range legacyData {
		actual, ok := onDisk[name]
		if !ok || !bytes.Equal(actual, expected) {
			return fmt.Errorf("verify migrated %s mismatch on disk", name)
		}
	}
	if bundleKind == bundleKindKeyless {
		if _, hasCAKey := onDisk["ca.key"]; hasCAKey {
			return fmt.Errorf("%w: unexpected ca.key in keyless target", ErrTLSMigrationConflict)
		}
	}
	euid := currentEUID()
	for _, f := range requiredFilesForKind(bundleKind) {
		if _, ok := onDisk[f.name]; !ok {
			return fmt.Errorf("verify migrated target missing %s", f.name)
		}
		info, err := os.Lstat(filepath.Join(pvcDir, f.name))
		if err != nil {
			return fmt.Errorf("stat migrated %s: %w", f.name, err)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return fmt.Errorf("%w: migrated %s is not a regular file", ErrTLSMigrationConflict, f.name)
		}
		if (euid == 0 || dirOwnedByCurrentUser(info)) && info.Mode().Perm() != f.mode {
			return fmt.Errorf("migrated %s mode = %o, want %o", f.name, info.Mode().Perm(), f.mode)
		}
		if euid == 0 && uid >= 0 && gid >= 0 {
			gotUID, gotGID, hasStat := statOwnerUIDGID(info)
			if hasStat && (gotUID != uid || gotGID != gid) {
				return fmt.Errorf("migrated %s owner = %d:%d, want %d:%d", f.name, gotUID, gotGID, uid, gid)
			}
		}
	}
	return verifyBundleBytes(onDisk, bundleKind == bundleKindFull, true)
}

func defaultSyncDir(dir string) error {
	if strings.TrimSpace(dir) == "" {
		return errors.New("sync dir path is empty")
	}
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	syncErr := f.Sync()
	closeErr := f.Close()
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}

func verifyBundleBytes(files map[string][]byte, requireCAKey, requireLeaf bool) error {
	caRaw := files["ca.crt"]
	if len(caRaw) == 0 {
		return errors.New("missing ca.crt")
	}
	caCerts, err := parseCertChainPEMBytes(caRaw)
	if err != nil {
		return fmt.Errorf("parse ca.crt: %w", err)
	}
	caCert := caCerts[0]
	if !caCert.IsCA {
		return errors.New("ca.crt is not a CA certificate")
	}
	caKeyRaw := files["ca.key"]
	if len(caKeyRaw) > 0 || requireCAKey {
		if len(caKeyRaw) == 0 {
			return errors.New("missing ca.key")
		}
		caSigner, err := parsePrivateKeySignerBytes(caKeyRaw)
		if err != nil {
			return fmt.Errorf("parse ca.key: %w", err)
		}
		if !certMatchesSigner(caCert, caSigner) {
			return errors.New("ca.key does not match ca.crt")
		}
	}
	leafRaw := files["tls.crt"]
	leafKeyRaw := files["tls.key"]
	if len(leafRaw) == 0 && len(leafKeyRaw) == 0 {
		if requireLeaf {
			return errors.New("missing leaf certificate and key")
		}
		return nil
	}
	if len(leafRaw) == 0 || len(leafKeyRaw) == 0 {
		return errors.New("incomplete leaf certificate and key pair")
	}
	leafCerts, err := parseCertChainPEMBytes(leafRaw)
	if err != nil {
		return fmt.Errorf("parse tls.crt: %w", err)
	}
	leaf := leafCerts[0]
	leafSigner, err := parsePrivateKeySignerBytes(leafKeyRaw)
	if err != nil {
		return fmt.Errorf("parse tls.key: %w", err)
	}
	if !certMatchesSigner(leaf, leafSigner) {
		return errors.New("tls.key does not match tls.crt")
	}
	roots := x509.NewCertPool()
	for _, c := range caCerts {
		roots.AddCert(c)
	}
	inters := x509.NewCertPool()
	for _, c := range leafCerts[1:] {
		inters.AddCert(c)
	}
	verifyAt := leaf.NotBefore.Add(time.Second)
	if caCert.NotBefore.After(verifyAt) {
		verifyAt = caCert.NotBefore.Add(time.Second)
	}
	if verifyAt.After(leaf.NotAfter) {
		verifyAt = leaf.NotBefore
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: inters,
		CurrentTime:   verifyAt,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		return fmt.Errorf("verify tls.crt chain against ca.crt: %w", err)
	}
	return nil
}

func targetMatchesBundleKind(targetData map[string][]byte, bundleKind string) bool {
	if bundleKind == "" {
		return false
	}
	if bundleKind == bundleKindKeyless && len(targetData["ca.key"]) > 0 {
		return false
	}
	for _, f := range requiredFilesForKind(bundleKind) {
		if len(targetData[f.name]) == 0 {
			return false
		}
	}
	return true
}

func (cfg LegacyMigrateConfig) ensureBaseline(legacyData, targetData map[string][]byte) {
	if cfg.Trace == nil {
		return
	}
	if len(cfg.Trace.Baseline) == 0 {
		cfg.Trace.Baseline = make(map[string][32]byte, len(managedTLSFiles))
		src := legacyData
		if len(src) == 0 {
			src = targetData
		}
		for _, f := range managedTLSFiles {
			if raw, ok := src[f.name]; ok {
				cfg.Trace.Baseline[f.name] = sha256.Sum256(raw)
			}
		}
	}
	if cfg.Trace.bundleKind == "" {
		if _, hasCAKey := cfg.Trace.Baseline["ca.key"]; hasCAKey || len(legacyData["ca.key"]) > 0 {
			cfg.Trace.bundleKind = bundleKindFull
		} else {
			cfg.Trace.bundleKind = bundleKindKeyless
		}
	}
}

func (cfg LegacyMigrateConfig) recordRestartOrInit(legacyDir, pvcDir string, legacyData, targetData map[string][]byte) error {
	if cfg.Trace == nil || cfg.Trace.Recorder == nil {
		return nil
	}
	cfg.ensureBaseline(legacyData, targetData)
	if !cfg.Trace.started {
		cfg.Trace.started = true
		return cfg.recordTrace("", nil, "Idle", false, false, legacyDir, pvcDir)
	}
	switch cfg.Trace.phase {
	case "Done":
		return cfg.recordTrace("IdempotentRestart", nil, "Idle", false, false, legacyDir, pvcDir)
	case "Copying", "TargetVerified", "CleaningLegacy", "ConflictFailed":
		return cfg.recordTrace("CrashAndRestart", nil, "Idle", false, false, legacyDir, pvcDir)
	default:
		return nil
	}
}

func cloneStringMap(m map[string]string) map[string]string {
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func computeCleanupAllowed(bundleKind, phase string, dirSynced, verified bool, tgtState map[string]string) bool {
	if phase != "CleaningLegacy" || !dirSynced || !verified {
		return false
	}
	for _, f := range managedTLSFiles {
		if tgtState[f.tlaKey] == "B" {
			return false
		}
	}
	if bundleKind == bundleKindKeyless {
		if tgtState["ca_key"] != "Absent" {
			return false
		}
		for _, f := range keylessTLSFiles {
			if tgtState[f.tlaKey] != "A" {
				return false
			}
		}
		return true
	}
	for _, f := range managedTLSFiles {
		if tgtState[f.tlaKey] != "A" {
			return false
		}
	}
	return true
}

func (cfg LegacyMigrateConfig) recordTrace(action string, params any, phase string, dirSynced, verified bool, legacyDir, pvcDir string) error {
	if cfg.Trace == nil || cfg.Trace.Recorder == nil {
		return nil
	}
	legState, err := classifyMigrationDir(legacyDir, cfg.Trace.Baseline, false)
	if err != nil {
		return err
	}
	tgtState, err := classifyMigrationDir(pvcDir, cfg.Trace.Baseline, true)
	if err != nil {
		return err
	}
	var prevLegacy map[string]string
	var prevCleanupAllowed bool
	if action == "" || cfg.Trace.initLegacy == nil {
		cfg.Trace.initLegacy = cloneStringMap(legState)
		cfg.Trace.initTarget = cloneStringMap(tgtState)
		prevLegacy = cloneStringMap(legState)
		prevCleanupAllowed = false
	} else {
		prevLegacy = cloneStringMap(cfg.Trace.lastLegacy)
		prevCleanupAllowed = cfg.Trace.lastCleanupAllowed
	}
	cfg.Trace.phase = phase
	cfg.Trace.lastLegacy = cloneStringMap(legState)
	cfg.Trace.lastCleanupAllowed = computeCleanupAllowed(cfg.Trace.bundleKind, phase, dirSynced, verified, tgtState)
	return cfg.Trace.Recorder.Record(trace.Observation{
		Action: action,
		Params: params,
		State: map[string]any{
			"bundleKind":         cfg.Trace.bundleKind,
			"phase":              phase,
			"legacy":             legState,
			"target":             tgtState,
			"targetDirSynced":    dirSynced,
			"targetVerified":     verified,
			"initLegacy":         cloneStringMap(cfg.Trace.initLegacy),
			"initTarget":         cloneStringMap(cfg.Trace.initTarget),
			"prevLegacy":         prevLegacy,
			"prevCleanupAllowed": prevCleanupAllowed,
		},
	})
}

func classifyMigrationDir(dir string, baseline map[string][32]byte, isTarget bool) (map[string]string, error) {
	files, err := readManagedTLSFiles(dir)
	if err != nil {
		return nil, err
	}
	state := make(map[string]string, len(managedTLSFiles))
	for _, f := range managedTLSFiles {
		raw, ok := files[f.name]
		if !ok {
			state[f.tlaKey] = "Absent"
			continue
		}
		want, hasWant := baseline[f.name]
		if hasWant && sha256.Sum256(raw) == want {
			state[f.tlaKey] = "A"
		} else if isTarget {
			state[f.tlaKey] = "B"
		} else {
			state[f.tlaKey] = "A"
		}
	}
	return state, nil
}

func SyncTLSAndFluxCA(ctx context.Context, cfg SyncConfig) error {
	cfg = cfg.withDefaults()
	if err := ensureDistinctDirs(cfg.PVCDir, cfg.OutDir); err != nil {
		return err
	}
	if err := ensureDistinctDirs(cfg.SecretDir, cfg.PVCDir); err != nil {
		return err
	}
	if err := ensureDistinctDirs(cfg.SecretDir, cfg.OutDir); err != nil {
		return err
	}
	now := cfg.Now().UTC()

	if err := ensureDirOwnedMode(cfg.PVCDir, 0o700); err != nil {
		return fmt.Errorf("prepare pvc tls dir: %w", err)
	}
	if err := ensureDirOwnedMode(cfg.OutDir, 0o755); err != nil {
		return fmt.Errorf("prepare out tls dir: %w", err)
	}

	pvcTLS := filepath.Join(cfg.PVCDir, "tls.crt")
	pvcKey := filepath.Join(cfg.PVCDir, "tls.key")
	pvcCA := filepath.Join(cfg.PVCDir, "ca.crt")
	pvcCAKey := filepath.Join(cfg.PVCDir, "ca.key")

	secTLS := filepath.Join(cfg.SecretDir, "tls.crt")
	secKey := filepath.Join(cfg.SecretDir, "tls.key")
	secCA := filepath.Join(cfg.SecretDir, "ca.crt")
	secCAKey := filepath.Join(cfg.SecretDir, "ca.key")

	pvcValidLeaf, err := leafValidAt(pvcTLS, pvcKey, pvcCA, now, cfg.RenewBefore, cfg.VerifyHostname)
	if err != nil {
		return err
	}
	caCert, caSigner, caPEM, pvcHasValidCA, err := loadValidCAForRenew(pvcCA, pvcCAKey, now, cfg.RenewBefore)
	if err != nil {
		return err
	}

	hasSecTLS, err := statNonEmpty(secTLS)
	if err != nil {
		return err
	}
	hasSecKey, err := statNonEmpty(secKey)
	if err != nil {
		return err
	}
	hasSecCA, err := statNonEmpty(secCA)
	if err != nil {
		return err
	}
	hasSecCAKey, err := statNonEmpty(secCAKey)
	if err != nil {
		return err
	}
	hasPVCCA, err := statNonEmpty(pvcCA)
	if err != nil {
		return err
	}
	hasPVCCAKey, err := statNonEmpty(pvcCAKey)
	if err != nil {
		return err
	}

	if !pvcValidLeaf && !pvcHasValidCA && hasSecTLS && hasSecKey {
		if err := copyFileMode(secTLS, pvcTLS, 0o644); err != nil {
			return fmt.Errorf("copy secret tls.crt: %w", err)
		}
		if err := copyFileMode(secKey, pvcKey, 0o600); err != nil {
			return fmt.Errorf("copy secret tls.key: %w", err)
		}
		if hasSecCA {
			if err := copyFileMode(secCA, pvcCA, 0o644); err != nil {
				return fmt.Errorf("copy secret ca.crt: %w", err)
			}
			hasPVCCA = true
		} else if !hasPVCCA {
			if err := copyFileMode(secTLS, pvcCA, 0o644); err != nil {
				return fmt.Errorf("seed ca.crt from secret tls.crt: %w", err)
			}
			hasPVCCA = true
		}
	}

	if !pvcHasValidCA && hasSecCAKey && !hasPVCCAKey && hasPVCCA {
		caCerts, _, readErr := readCertChainPEM(pvcCA)
		if readErr != nil && os.IsPermission(readErr) {
			return fmt.Errorf("read pvc ca.crt: %w", readErr)
		}
		if readErr == nil && len(caCerts) > 0 && caCerts[0].IsCA {
			secSigner, _, kErr := readPrivateKeySigner(secCAKey)
			if kErr != nil && os.IsPermission(kErr) {
				return fmt.Errorf("read secret ca.key: %w", kErr)
			}
			if kErr == nil && certMatchesSigner(caCerts[0], secSigner) {
				if err := copyFileMode(secCAKey, pvcCAKey, 0o600); err != nil {
					return fmt.Errorf("copy secret ca.key: %w", err)
				}
				caCert, caSigner, caPEM, pvcHasValidCA, err = loadValidCAForRenew(pvcCA, pvcCAKey, now, cfg.RenewBefore)
				if err != nil {
					return err
				}
			}
		}
	}

	pvcValidLeaf, err = leafValidAt(pvcTLS, pvcKey, pvcCA, now, cfg.RenewBefore, cfg.VerifyHostname)
	if err != nil {
		return err
	}
	if !pvcValidLeaf {
		var extraSANs []string
		if ip := strings.TrimSpace(cfg.NodeIP); ip != "" {
			extraSANs = append(extraSANs, ip)
		}
		dnsSANs, ipSANs := collectSANs(extraSANs)

		if !pvcHasValidCA {
			caCert, caSigner, caPEM, err = createSyncCA(pvcCA, pvcCAKey, now)
			if err != nil {
				return err
			}
		}
		if err := createSignedLeafFiles(pvcTLS, pvcKey, caCert, caSigner, caPEM, dnsSANs, ipSANs, now); err != nil {
			return err
		}
	}

	outTLS := filepath.Join(cfg.OutDir, "tls.crt")
	outKey := filepath.Join(cfg.OutDir, "tls.key")
	outCA := filepath.Join(cfg.OutDir, "ca.crt")
	if err := copyFileMode(pvcTLS, outTLS, 0o644); err != nil {
		return fmt.Errorf("publish tls.crt: %w", err)
	}
	if err := copyFileMode(pvcKey, outKey, 0o600); err != nil {
		return fmt.Errorf("publish tls.key: %w", err)
	}
	if err := copyFileMode(pvcCA, outCA, 0o644); err != nil {
		return fmt.Errorf("publish ca.crt: %w", err)
	}
	if err := os.Remove(filepath.Join(cfg.OutDir, "ca.key")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove unexpected out ca.key: %w", err)
	}

	if cfg.KubeClient == nil {
		return nil
	}
	caBytes, err := os.ReadFile(outCA)
	if err != nil {
		return fmt.Errorf("read out ca.crt: %w", err)
	}
	sec, err := cfg.KubeClient.CoreV1().Secrets(cfg.FluxNamespace).Get(ctx, cfg.FluxSecretName, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			return nil
		}
		return fmt.Errorf("get %s/%s: %w", cfg.FluxNamespace, cfg.FluxSecretName, err)
	}
	if bytes.Equal(sec.Data["ca.crt"], caBytes) {
		return nil
	}
	patchPayload, err := json.Marshal(map[string]any{
		"data": map[string]string{
			"ca.crt": base64.StdEncoding.EncodeToString(caBytes),
		},
	})
	if err != nil {
		return err
	}
	if _, err := cfg.KubeClient.CoreV1().Secrets(cfg.FluxNamespace).Patch(
		ctx, cfg.FluxSecretName, types.MergePatchType, patchPayload, metav1.PatchOptions{},
	); err != nil {
		return fmt.Errorf("patch %s/%s: %w", cfg.FluxNamespace, cfg.FluxSecretName, err)
	}
	return nil
}

func defaultStatOwnerUIDGID(info os.FileInfo) (int, int, bool) {
	if info == nil {
		return 0, 0, false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return 0, 0, false
	}
	return int(st.Uid), int(st.Gid), true
}

func defaultDirOwnedByCurrentUser(info os.FileInfo) bool {
	if info == nil {
		return false
	}
	uid, _, ok := defaultStatOwnerUIDGID(info)
	if !ok {
		return true
	}
	return uid == currentEUID()
}

func ensureDirOwnedMode(path string, mode os.FileMode) error {
	info, err := os.Stat(path)
	if err == nil {
		if !info.IsDir() {
			return fmt.Errorf("%s is not a directory", path)
		}
		if dirOwnedByCurrentUser(info) && info.Mode().Perm() != mode {
			if chErr := os.Chmod(path, mode); chErr != nil {
				return fmt.Errorf("chmod %s: %w", path, chErr)
			}
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat %s: %w", path, err)
	}
	if mkErr := os.MkdirAll(path, mode); mkErr != nil {
		return fmt.Errorf("mkdir %s: %w", path, mkErr)
	}
	if chErr := os.Chmod(path, mode); chErr != nil {
		return fmt.Errorf("chmod %s: %w", path, chErr)
	}
	return nil
}

func normalizeOwnerAndMode(path string, mode os.FileMode, uid, gid int) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("stat %s: %w", path, err)
	}
	euid := currentEUID()
	ownedOrRoot := euid == 0 || dirOwnedByCurrentUser(info)
	if euid == 0 && uid >= 0 && gid >= 0 {
		curUID, curGID, ok := statOwnerUIDGID(info)
		if !ok || curUID != uid || curGID != gid {
			if err := chownPath(path, uid, gid); err != nil {
				return fmt.Errorf("chown %s: %w", path, err)
			}
		}
	}
	if ownedOrRoot {
		afterInfo, err := os.Stat(path)
		if err != nil {
			return fmt.Errorf("stat %s: %w", path, err)
		}
		if afterInfo.Mode().Perm() != mode {
			if err := os.Chmod(path, mode); err != nil {
				return fmt.Errorf("chmod %s: %w", path, err)
			}
		}
	}
	return nil
}

func statNonEmpty(path string) (bool, error) {
	info, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("stat %s: %w", path, err)
	}
	if info.IsDir() {
		return false, fmt.Errorf("%s is a directory", path)
	}
	return info.Size() > 0, nil
}

func writeFileAtomicMode(dst string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(dst)
	f, err := os.CreateTemp(dir, ".tmp-tls-*")
	if err != nil {
		return err
	}
	tmpPath := f.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := f.Chmod(mode); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func copyFileMode(src, dst string, mode os.FileMode) error {
	raw, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return writeFileAtomicMode(dst, raw, mode)
}

func readCertChainPEM(path string) ([]*x509.Certificate, []byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	certs, err := parseCertChainPEMBytes(raw)
	if err != nil {
		return nil, nil, err
	}
	return certs, raw, nil
}

func parseCertChainPEMBytes(raw []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	rest := raw
	for len(rest) > 0 {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, err
		}
		certs = append(certs, cert)
	}
	if len(certs) == 0 {
		return nil, errors.New("no certificates found in pem")
	}
	return certs, nil
}

func readPrivateKeySigner(path string) (crypto.Signer, []byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	signer, err := parsePrivateKeySignerBytes(raw)
	if err != nil {
		return nil, nil, err
	}
	return signer, raw, nil
}

func parsePrivateKeySignerBytes(raw []byte) (crypto.Signer, error) {
	blk, _ := pem.Decode(raw)
	if blk == nil {
		return nil, errors.New("invalid private key pem")
	}
	if k, err := x509.ParseECPrivateKey(blk.Bytes); err == nil {
		return k, nil
	}
	if k, err := x509.ParsePKCS8PrivateKey(blk.Bytes); err == nil {
		if signer, ok := k.(crypto.Signer); ok {
			return signer, nil
		}
		return nil, errors.New("pkcs8 private key does not implement crypto.Signer")
	}
	if k, err := x509.ParsePKCS1PrivateKey(blk.Bytes); err == nil {
		return k, nil
	}
	return nil, errors.New("unsupported private key format")
}

func certMatchesSigner(cert *x509.Certificate, signer crypto.Signer) bool {
	if cert == nil || signer == nil {
		return false
	}
	type equalKey interface {
		Equal(crypto.PublicKey) bool
	}
	eq, ok := cert.PublicKey.(equalKey)
	if !ok {
		return false
	}
	return eq.Equal(signer.Public())
}

func loadValidCAForRenew(caPath, caKeyPath string, now time.Time, renewBefore time.Duration) (*x509.Certificate, crypto.Signer, []byte, bool, error) {
	hasCA, err := statNonEmpty(caPath)
	if err != nil {
		return nil, nil, nil, false, err
	}
	hasKey, err := statNonEmpty(caKeyPath)
	if err != nil {
		return nil, nil, nil, false, err
	}
	if !hasCA || !hasKey {
		return nil, nil, nil, false, nil
	}
	certs, rawPEM, err := readCertChainPEM(caPath)
	if err != nil {
		if os.IsPermission(err) {
			return nil, nil, nil, false, fmt.Errorf("read pvc ca.crt: %w", err)
		}
		return nil, nil, nil, false, nil
	}
	if len(certs) == 0 {
		return nil, nil, nil, false, nil
	}
	ca := certs[0]
	if !ca.IsCA || !now.Add(renewBefore).Before(ca.NotAfter) || now.Before(ca.NotBefore) {
		return nil, nil, nil, false, nil
	}
	signer, _, err := readPrivateKeySigner(caKeyPath)
	if err != nil {
		if os.IsPermission(err) {
			return nil, nil, nil, false, fmt.Errorf("read pvc ca.key: %w", err)
		}
		return nil, nil, nil, false, nil
	}
	if !certMatchesSigner(ca, signer) {
		return nil, nil, nil, false, nil
	}
	return ca, signer, rawPEM, true, nil
}

func leafValidAt(tlsPath, keyPath, caPath string, now time.Time, renewBefore time.Duration, verifyHostname string) (bool, error) {
	hasTLS, err := statNonEmpty(tlsPath)
	if err != nil {
		return false, err
	}
	hasKey, err := statNonEmpty(keyPath)
	if err != nil {
		return false, err
	}
	hasCA, err := statNonEmpty(caPath)
	if err != nil {
		return false, err
	}
	if !hasTLS || !hasKey || !hasCA {
		return false, nil
	}
	caCerts, _, err := readCertChainPEM(caPath)
	if err != nil {
		if os.IsPermission(err) {
			return false, fmt.Errorf("read pvc ca.crt: %w", err)
		}
		return false, nil
	}
	if len(caCerts) == 0 {
		return false, nil
	}
	ca := caCerts[0]
	if !now.Add(renewBefore).Before(ca.NotAfter) || now.Before(ca.NotBefore) {
		return false, nil
	}
	leafCerts, _, err := readCertChainPEM(tlsPath)
	if err != nil {
		if os.IsPermission(err) {
			return false, fmt.Errorf("read pvc tls.crt: %w", err)
		}
		return false, nil
	}
	if len(leafCerts) == 0 {
		return false, nil
	}
	leaf := leafCerts[0]
	if !now.Add(renewBefore).Before(leaf.NotAfter) || now.Before(leaf.NotBefore) {
		return false, nil
	}
	signer, _, err := readPrivateKeySigner(keyPath)
	if err != nil {
		if os.IsPermission(err) {
			return false, fmt.Errorf("read pvc tls.key: %w", err)
		}
		return false, nil
	}
	if !certMatchesSigner(leaf, signer) {
		return false, nil
	}
	roots := x509.NewCertPool()
	for _, c := range caCerts {
		roots.AddCert(c)
	}
	inters := x509.NewCertPool()
	for _, c := range leafCerts[1:] {
		inters.AddCert(c)
	}
	opts := x509.VerifyOptions{
		Roots:         roots,
		Intermediates: inters,
		DNSName:       verifyHostname,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	_, err = leaf.Verify(opts)
	return err == nil, nil
}

func createSyncCA(caPath, caKeyPath string, now time.Time) (*x509.Certificate, crypto.Signer, []byte, error) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("generate ca key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "ark-cluster-ca",
			Organization: []string{"ark-cloud-os"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(3650 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("create ca cert: %w", err)
	}
	caCert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("parse ca cert: %w", err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := writeFileAtomicMode(caPath, caPEM, 0o644); err != nil {
		return nil, nil, nil, fmt.Errorf("write ca.crt: %w", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(caKey)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("marshal ca key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := writeFileAtomicMode(caKeyPath, keyPEM, 0o600); err != nil {
		return nil, nil, nil, fmt.Errorf("write ca.key: %w", err)
	}
	return caCert, caKey, caPEM, nil
}

func createSignedLeafFiles(
	tlsPath, keyPath string,
	caCert *x509.Certificate,
	caSigner crypto.Signer,
	caPEM []byte,
	dnsSANs []string,
	ipSANs []net.IP,
	now time.Time,
) error {
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("generate leaf key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "ark-control-plane",
			Organization: []string{"ark-cloud-os"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(825 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              dnsSANs,
		IPAddresses:           ipSANs,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &leafKey.PublicKey, caSigner)
	if err != nil {
		return fmt.Errorf("create leaf cert: %w", err)
	}
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	chainPEM := append([]byte(nil), leafPEM...)
	chainPEM = append(chainPEM, caPEM...)
	if err := writeFileAtomicMode(tlsPath, chainPEM, 0o644); err != nil {
		return fmt.Errorf("write tls.crt: %w", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		return fmt.Errorf("marshal leaf key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := writeFileAtomicMode(keyPath, keyPEM, 0o600); err != nil {
		return fmt.Errorf("write tls.key: %w", err)
	}
	return nil
}
