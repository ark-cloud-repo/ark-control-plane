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
	"time"

	"github.com/ark-cloud-os/ark-control-plane/pkg/trace"
	"golang.org/x/sys/unix"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
)

var ErrCAKeyRequiredForReissue = errors.New("ca.key is required to reissue leaf certificate without replacing external CA")

type SyncConfig struct {
	SecretDir            string
	PVCDir               string
	OutDir               string
	NodeIP               string
	RenewBefore          time.Duration
	VerifyHostname       string
	FluxNamespace        string
	FluxSecretName       string
	ProbeCANamespace     string
	ProbeCAConfigMapName string
	KubeClient           kubernetes.Interface
	Now                  func() time.Time
	Trace                *SyncTraceSession
	afterPVCWrite        func(name string) error
}

type SyncTraceSession struct {
	Recorder         *trace.Recorder
	InitKind         string
	SecretKind       string
	OutConflict      bool
	ExtABaseline     map[string][32]byte
	ExtBBaseline     map[string][32]byte
	started          bool
	phase            string
	pvcSynced        bool
	caKeyDurable     bool
	caCrtDurable     bool
	leafPhase        string
	outPublished     string
	fluxCA           string
	ipRotations      int
	pvcLeafGen       int
	outLeafGen       int
	initPVC          map[string]string
	lastPhase        string
	lastPVC          map[string]string
	lastOutPublished string
	lastFluxCA       string
	lastOutLeafGen   int
	lastPVCSynced    bool
	lastCAKeyDurable bool
	lastCACrtDurable bool
	lastLeafPhase    string
}

func (c SyncConfig) withDefaults() SyncConfig {
	if strings.TrimSpace(c.SecretDir) == "" {
		c.SecretDir = "/etc/ark/tls-secret"
	}
	if strings.TrimSpace(c.PVCDir) == "" {
		c.PVCDir = "/var/lib/ark-tls-ca/tls"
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

func readSecretTLSFiles(secretDir string) (map[string][]byte, error) {
	out := make(map[string][]byte)
	trimmed := strings.TrimSpace(secretDir)
	if trimmed == "" {
		return out, nil
	}
	info, err := os.Stat(trimmed)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return out, nil
		}
		return nil, fmt.Errorf("stat secret tls dir: %w", err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("secret tls path %s is not a directory", trimmed)
	}
	for _, f := range managedTLSFiles {
		p := filepath.Join(trimmed, f.name)
		raw, rErr := os.ReadFile(p)
		if rErr != nil {
			if errors.Is(rErr, os.ErrNotExist) {
				continue
			}
			return nil, fmt.Errorf("read secret %s: %w", f.name, rErr)
		}
		if len(raw) > 0 {
			out[f.name] = raw
		}
	}
	return out, nil
}

type parsedSyncDir struct {
	caCerts    []*x509.Certificate
	caPEM      []byte
	caSigner   crypto.Signer
	caKeyPEM   []byte
	leafCerts  []*x509.Certificate
	leafPEM    []byte
	leafSigner crypto.Signer
	leafKeyPEM []byte
}

func parseSyncDirStrict(files map[string][]byte, source string) (*parsedSyncDir, error) {
	out := &parsedSyncDir{}
	if raw := files["ca.crt"]; len(raw) > 0 {
		certs, canon, err := parseStrictCertChainPEMBytes(raw)
		if err != nil {
			return nil, fmt.Errorf("%s ca.crt: %w", source, err)
		}
		for _, c := range certs {
			if !c.IsCA {
				return nil, fmt.Errorf("%s ca.crt contains non-CA certificate", source)
			}
		}
		out.caCerts = certs
		out.caPEM = canon
	}
	if raw := files["ca.key"]; len(raw) > 0 {
		signer, canon, err := parseStrictPrivateKeySignerBytes(raw)
		if err != nil {
			return nil, fmt.Errorf("%s ca.key: %w", source, err)
		}
		out.caSigner = signer
		out.caKeyPEM = canon
	}
	if raw := files["tls.crt"]; len(raw) > 0 {
		certs, canon, err := parseStrictCertChainPEMBytes(raw)
		if err != nil {
			return nil, fmt.Errorf("%s tls.crt: %w", source, err)
		}
		if certs[0].IsCA {
			return nil, fmt.Errorf("%s tls.crt leaf certificate must not be a CA", source)
		}
		out.leafCerts = certs
		out.leafPEM = canon
	}
	if raw := files["tls.key"]; len(raw) > 0 {
		signer, canon, err := parseStrictPrivateKeySignerBytes(raw)
		if err != nil {
			return nil, fmt.Errorf("%s tls.key: %w", source, err)
		}
		out.leafSigner = signer
		out.leafKeyPEM = canon
	}
	if out.leafSigner != nil {
		if out.caSigner != nil && publicKeysEqual(out.leafSigner.Public(), out.caSigner.Public()) {
			return nil, fmt.Errorf("%s tls.key must not reuse ca.key", source)
		}
		for _, c := range out.caCerts {
			if publicKeysEqual(out.leafSigner.Public(), c.PublicKey) {
				return nil, fmt.Errorf("%s tls.key must not match ca.crt public key", source)
			}
		}
	}
	return out, nil
}

type pvcWritePlan struct {
	writeCA     bool
	caPEM       []byte
	writeCAKey  bool
	caKeyPEM    []byte
	removeCAKey bool
	writeLeaf   bool
	leafPEM     []byte
	leafKeyPEM  []byte
}

func tryIssueVerifiedLeafInMemory(
	caCert *x509.Certificate,
	caSigner crypto.Signer,
	caPEM, caKeyPEM []byte,
	dnsSANs []string,
	ipSANs []net.IP,
	now time.Time,
	renewBefore time.Duration,
	verifyHostname, nodeIP string,
) ([]byte, []byte, bool) {
	chainPEM, leafKeyPEM, err := generateSignedLeafInMemory(caCert, caSigner, caPEM, dnsSANs, ipSANs, now)
	if err != nil {
		return nil, nil, false
	}
	candFiles := map[string][]byte{
		"ca.crt":  caPEM,
		"ca.key":  caKeyPEM,
		"tls.crt": chainPEM,
		"tls.key": leafKeyPEM,
	}
	if _, err := parseSyncDirStrict(candFiles, "candidate"); err != nil {
		return nil, nil, false
	}
	if !evalLeafValidity(candFiles, now, renewBefore, verifyHostname, nodeIP) {
		return nil, nil, false
	}
	return chainPEM, leafKeyPEM, true
}

func buildAndValidateSecretCandidate(
	secParsed, pvcParsed *parsedSyncDir,
	dnsSANs []string,
	ipSANs []net.IP,
	now time.Time,
	renewBefore time.Duration,
	verifyHostname, nodeIP string,
	hasPVCCAKey bool,
) (*pvcWritePlan, error) {
	var candCAPEM []byte
	writeCA := false
	switch {
	case len(secParsed.caCerts) > 0:
		candCAPEM = secParsed.caPEM
		writeCA = true
	case pvcParsed != nil && len(pvcParsed.caCerts) > 0:
		candCAPEM = pvcParsed.caPEM
	case len(secParsed.leafCerts) > 0 && len(secParsed.leafKeyPEM) > 0:
		var buf bytes.Buffer
		for _, c := range secParsed.leafCerts[1:] {
			if c.IsCA && !publicKeysEqual(c.PublicKey, secParsed.leafSigner.Public()) {
				_ = pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
			}
		}
		if buf.Len() == 0 {
			return nil, errors.New("secret tls bundle lacks CA certificate")
		}
		candCAPEM = buf.Bytes()
		writeCA = true
	default:
		return nil, fmt.Errorf("%w: secret lacks usable CA or leaf certificate bundle", ErrCAKeyRequiredForReissue)
	}

	candCACerts, _, err := parseStrictCertChainPEMBytes(candCAPEM)
	if err != nil || len(candCACerts) == 0 {
		return nil, fmt.Errorf("%w: invalid candidate CA certificate", ErrCAKeyRequiredForReissue)
	}

	candFiles := map[string][]byte{
		"ca.crt": candCAPEM,
	}
	if len(secParsed.leafCerts) > 0 && len(secParsed.leafKeyPEM) > 0 {
		candFiles["tls.crt"] = secParsed.leafPEM
		candFiles["tls.key"] = secParsed.leafKeyPEM
	}
	if len(secParsed.caKeyPEM) > 0 {
		if !certMatchesSigner(candCACerts[0], secParsed.caSigner) {
			return nil, fmt.Errorf("%w: secret ca.key does not match candidate CA certificate", ErrCAKeyRequiredForReissue)
		}
		candFiles["ca.key"] = secParsed.caKeyPEM
	}

	if _, err := parseSyncDirStrict(candFiles, "secret"); err != nil {
		return nil, err
	}

	if evalLeafValidity(candFiles, now, renewBefore, verifyHostname, nodeIP) {
		plan := &pvcWritePlan{
			writeCA:    writeCA,
			caPEM:      candCAPEM,
			writeLeaf:  true,
			leafPEM:    candFiles["tls.crt"],
			leafKeyPEM: candFiles["tls.key"],
		}
		if len(candFiles["ca.key"]) > 0 {
			plan.writeCAKey = true
			plan.caKeyPEM = candFiles["ca.key"]
		} else if hasPVCCAKey && (pvcParsed == nil || !bytes.Equal(pvcParsed.caPEM, candCAPEM) || !certMatchesSigner(candCACerts[0], pvcParsed.caSigner)) {
			plan.removeCAKey = true
		}
		return plan, nil
	}

	if caCert, caSigner, validCAPEM, ok := loadValidCAForRenewFromBytes(candFiles, now, renewBefore); ok {
		chainPEM, leafKeyPEM, issued := tryIssueVerifiedLeafInMemory(
			caCert, caSigner, validCAPEM, candFiles["ca.key"],
			dnsSANs, ipSANs, now, renewBefore, verifyHostname, nodeIP,
		)
		if !issued {
			return nil, fmt.Errorf("%w: replacement CA in secret cannot sign a valid serving certificate for %q / NodeIP %q", ErrCAKeyRequiredForReissue, verifyHostname, strings.TrimSpace(nodeIP))
		}
		return &pvcWritePlan{
			writeCA:    true,
			caPEM:      validCAPEM,
			writeCAKey: true,
			caKeyPEM:   candFiles["ca.key"],
			writeLeaf:  true,
			leafPEM:    chainPEM,
			leafKeyPEM: leafKeyPEM,
		}, nil
	}

	return nil, fmt.Errorf("%w: secret bundle is not valid for current renewal window or NodeIP %q and provides no usable ca.key", ErrCAKeyRequiredForReissue, strings.TrimSpace(nodeIP))
}

func resolveDesiredPVCBundle(
	cfg SyncConfig,
	pvcFiles map[string][]byte,
	pvcStats map[string]unix.Stat_t,
	secFiles map[string][]byte,
	pvcParsed, secParsed *parsedSyncDir,
	now time.Time,
) (*pvcWritePlan, error) {
	var extraSANs []string
	if ip := strings.TrimSpace(cfg.NodeIP); ip != "" {
		extraSANs = append(extraSANs, ip)
	}
	dnsSANs, ipSANs := collectSANs(extraSANs)

	pvcEmpty := len(pvcFiles) == 0 && len(pvcStats) == 0
	pvcFullValid := evalLeafValidity(pvcFiles, now, cfg.RenewBefore, cfg.VerifyHostname, cfg.NodeIP)
	hasPVCCA := len(pvcParsed.caCerts) > 0
	hasPVCCAKey := len(pvcParsed.caKeyPEM) > 0
	hasSecCAKey := len(secParsed.caKeyPEM) > 0
	hasOnlyCAKey := len(pvcFiles) == 1 && len(pvcStats) == 1 && pvcParsed.caSigner != nil && hasPVCCAKey && len(pvcParsed.caCerts) == 0 && len(pvcParsed.leafCerts) == 0 && pvcParsed.leafSigner == nil

	canBackfillPVCCAKey := !hasPVCCAKey && hasPVCCA && hasSecCAKey && certMatchesSigner(pvcParsed.caCerts[0], secParsed.caSigner)

	if pvcFullValid {
		plan := &pvcWritePlan{}
		if canBackfillPVCCAKey {
			probe := map[string][]byte{
				"ca.crt": pvcParsed.caPEM,
				"ca.key": secParsed.caKeyPEM,
			}
			if caCert, caSigner, validCAPEM, ok := loadValidCAForRenewFromBytes(probe, now, cfg.RenewBefore); ok {
				if _, _, issued := tryIssueVerifiedLeafInMemory(
					caCert, caSigner, validCAPEM, secParsed.caKeyPEM,
					dnsSANs, ipSANs, now, cfg.RenewBefore, cfg.VerifyHostname, cfg.NodeIP,
				); issued {
					plan.writeCAKey = true
					plan.caKeyPEM = secParsed.caKeyPEM
				}
			}
		}
		return plan, nil
	}

	if caCert, caSigner, validCAPEM, ok := loadValidCAForRenewFromBytes(pvcFiles, now, cfg.RenewBefore); ok {
		if chainPEM, leafKeyPEM, issued := tryIssueVerifiedLeafInMemory(
			caCert, caSigner, validCAPEM, pvcFiles["ca.key"],
			dnsSANs, ipSANs, now, cfg.RenewBefore, cfg.VerifyHostname, cfg.NodeIP,
		); issued {
			return &pvcWritePlan{
				writeLeaf:  true,
				leafPEM:    chainPEM,
				leafKeyPEM: leafKeyPEM,
			}, nil
		}
	}

	if canBackfillPVCCAKey {
		probe := map[string][]byte{
			"ca.crt": pvcParsed.caPEM,
			"ca.key": secParsed.caKeyPEM,
		}
		if caCert, caSigner, validCAPEM, ok := loadValidCAForRenewFromBytes(probe, now, cfg.RenewBefore); ok {
			if chainPEM, leafKeyPEM, issued := tryIssueVerifiedLeafInMemory(
				caCert, caSigner, validCAPEM, secParsed.caKeyPEM,
				dnsSANs, ipSANs, now, cfg.RenewBefore, cfg.VerifyHostname, cfg.NodeIP,
			); issued {
				return &pvcWritePlan{
					writeCAKey: true,
					caKeyPEM:   secParsed.caKeyPEM,
					writeLeaf:  true,
					leafPEM:    chainPEM,
					leafKeyPEM: leafKeyPEM,
				}, nil
			}
		}
	}

	if len(secFiles) > 0 {
		return buildAndValidateSecretCandidate(
			secParsed, pvcParsed, dnsSANs, ipSANs,
			now, cfg.RenewBefore, cfg.VerifyHostname, cfg.NodeIP, hasPVCCAKey,
		)
	}

	if hasOnlyCAKey {
		caCert, caPEM, err := generateSyncCAWithSignerInMemory(pvcParsed.caSigner, now)
		if err != nil {
			return nil, err
		}
		chainPEM, leafKeyPEM, issued := tryIssueVerifiedLeafInMemory(
			caCert, pvcParsed.caSigner, caPEM, pvcParsed.caKeyPEM,
			dnsSANs, ipSANs, now, cfg.RenewBefore, cfg.VerifyHostname, cfg.NodeIP,
		)
		if !issued {
			return nil, errors.New("resumed default ca and leaf failed in-memory verification")
		}
		return &pvcWritePlan{
			writeCA:    true,
			caPEM:      caPEM,
			writeLeaf:  true,
			leafPEM:    chainPEM,
			leafKeyPEM: leafKeyPEM,
		}, nil
	}

	if !pvcEmpty {
		return nil, fmt.Errorf("%w: existing PVC TLS material cannot be reissued without ca.key or a valid replacement secret", ErrCAKeyRequiredForReissue)
	}

	caCert, caSigner, caPEM, caKeyPEM, err := generateSyncCAInMemory(now)
	if err != nil {
		return nil, err
	}
	chainPEM, leafKeyPEM, issued := tryIssueVerifiedLeafInMemory(
		caCert, caSigner, caPEM, caKeyPEM,
		dnsSANs, ipSANs, now, cfg.RenewBefore, cfg.VerifyHostname, cfg.NodeIP,
	)
	if !issued {
		return nil, errors.New("generated default ca and leaf failed in-memory verification")
	}
	return &pvcWritePlan{
		writeCA:    true,
		caPEM:      caPEM,
		writeCAKey: true,
		caKeyPEM:   caKeyPEM,
		writeLeaf:  true,
		leafPEM:    chainPEM,
		leafKeyPEM: leafKeyPEM,
	}, nil
}

func preflightOutDirManagedFiles(outHandle *dirHandle) error {
	if outHandle == nil || outHandle.fd < 0 {
		return errors.New("out dir handle is nil")
	}
	for _, f := range managedTLSFiles {
		if _, err := checkManagedFileTargetStrict(outHandle, f.name); err != nil {
			return err
		}
	}
	return nil
}

func ensurePVCPrivateKeyModes(pvcHandle *dirHandle) error {
	if pvcHandle == nil || pvcHandle.fd < 0 {
		return errors.New("pvc dir handle is nil")
	}
	euid := currentEUID()
	for _, name := range []string{"ca.key", "tls.key"} {
		fullPath := filepath.Join(pvcHandle.path, name)
		fd, err := unix.Openat(pvcHandle.fd, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
		if err != nil {
			var lst unix.Stat_t
			if fErr := unix.Fstatat(pvcHandle.fd, name, &lst, unix.AT_SYMLINK_NOFOLLOW); fErr == nil && (lst.Mode&unix.S_IFMT) == unix.S_IFLNK {
				return fmt.Errorf("%w: managed file %s is a symlink", ErrTLSMigrationConflict, fullPath)
			}
			if errors.Is(err, unix.ENOENT) {
				continue
			}
			if errors.Is(err, unix.ELOOP) {
				return fmt.Errorf("%w: managed file %s is a symlink", ErrTLSMigrationConflict, fullPath)
			}
			return &os.PathError{Op: "open", Path: fullPath, Err: err}
		}
		var st unix.Stat_t
		if fErr := unix.Fstat(fd, &st); fErr != nil {
			_ = unix.Close(fd)
			return &os.PathError{Op: "fstat", Path: fullPath, Err: fErr}
		}
		if (st.Mode & unix.S_IFMT) != unix.S_IFREG {
			_ = unix.Close(fd)
			return fmt.Errorf("%w: managed file %s is not a regular file", ErrTLSMigrationConflict, fullPath)
		}
		if st.Nlink != 1 {
			_ = unix.Close(fd)
			return fmt.Errorf("%w: managed file %s has %d hardlinks", ErrTLSMigrationConflict, fullPath, st.Nlink)
		}
		perm := os.FileMode(st.Mode & 0o7777)
		if euid == 0 || dirOwnedByCurrentUser(&st, fullPath) {
			if perm != 0o600 {
				if cErr := unix.Fchmod(fd, 0o600); cErr != nil {
					_ = unix.Close(fd)
					return &os.PathError{Op: "chmod", Path: fullPath, Err: cErr}
				}
				if fErr := unix.Fstat(fd, &st); fErr != nil {
					_ = unix.Close(fd)
					return &os.PathError{Op: "fstat", Path: fullPath, Err: fErr}
				}
				perm = os.FileMode(st.Mode & 0o7777)
				if perm != 0o600 {
					_ = unix.Close(fd)
					return fmt.Errorf("private key %s mode = %04o after chmod, want 0600", fullPath, perm)
				}
			}
		} else if perm&0o7177 != 0 {
			_ = unix.Close(fd)
			return fmt.Errorf("private key %s has unsafe mode %04o and cannot be normalized to 0600", fullPath, perm)
		}
		_ = unix.Close(fd)
	}
	return nil
}

func verifyFinalPVCKeyModes(pvcHandle *dirHandle, stats map[string]unix.Stat_t) error {
	euid := currentEUID()
	for _, name := range []string{"ca.key", "tls.key"} {
		st, ok := stats[name]
		if !ok {
			continue
		}
		fullPath := filepath.Join(pvcHandle.path, name)
		perm := os.FileMode(st.Mode & 0o7777)
		if perm&0o7177 != 0 {
			return fmt.Errorf("private key %s has unsafe mode %04o before publish", fullPath, perm)
		}
		if (euid == 0 || dirOwnedByCurrentUser(&st, fullPath)) && perm != 0o600 {
			return fmt.Errorf("private key %s mode = %04o, want 0600", fullPath, perm)
		}
	}
	return nil
}

func SyncTLSAndFluxCA(ctx context.Context, cfg SyncConfig) error {
	cfg = cfg.withDefaults()
	pvcPath, err := cleanDistinctPath(cfg.PVCDir)
	if err != nil {
		return err
	}
	outPath, err := cleanDistinctPath(cfg.OutDir)
	if err != nil {
		return err
	}
	if pvcPath == outPath {
		return fmt.Errorf("%w: %s and %s resolve to the same directory", ErrTLSMigrationConflict, cfg.PVCDir, cfg.OutDir)
	}
	if err := ensureDistinctDirs(cfg.SecretDir, cfg.PVCDir); err != nil {
		return err
	}
	if err := ensureDistinctDirs(cfg.SecretDir, cfg.OutDir); err != nil {
		return err
	}
	now := cfg.Now().UTC()

	pvcHandle, _, err := openDirNoFollow(cfg.PVCDir, true, 0o700)
	if err != nil {
		return fmt.Errorf("prepare pvc tls dir: %w", err)
	}
	defer pvcHandle.Close()
	if err := ensureDirHandleMode(pvcHandle, 0o700); err != nil {
		return fmt.Errorf("prepare pvc tls dir: %w", err)
	}

	outHandle, _, err := openDirNoFollow(cfg.OutDir, true, 0o755)
	if err != nil {
		return fmt.Errorf("prepare out tls dir: %w", err)
	}
	defer outHandle.Close()
	if err := ensureDirHandleMode(outHandle, 0o755); err != nil {
		return fmt.Errorf("prepare out tls dir: %w", err)
	}

	if pvcHandle.sameDir(outHandle) {
		return fmt.Errorf("%w: %s and %s resolve to the same directory", ErrTLSMigrationConflict, cfg.PVCDir, cfg.OutDir)
	}

	if err := cfg.Trace.recordStartOrRestart(pvcHandle); err != nil {
		return err
	}

	if err := preflightOutDirManagedFiles(outHandle); err != nil {
		if errors.Is(err, ErrTLSMigrationConflict) {
			if tErr := cfg.Trace.recordAction("DetectOutConflict", nil, "FailedConflict", false, false, false, "", true, pvcHandle); tErr != nil {
				return tErr
			}
		}
		return err
	}

	if err := cfg.Trace.recordAction("PreflightPass", nil, "PreflightPassed", false, false, false, "", false, pvcHandle); err != nil {
		return err
	}

	pvcFiles, pvcStats, err := readManagedTLSFilesFromHandle(pvcHandle)
	if err != nil {
		return err
	}
	pvcParsed, err := parseSyncDirStrict(pvcFiles, "pvc")
	if err != nil {
		return err
	}
	secFiles, err := readSecretTLSFiles(cfg.SecretDir)
	if err != nil {
		return err
	}
	secParsed, err := parseSyncDirStrict(secFiles, "secret")
	if err != nil {
		return err
	}

	plan, err := resolveDesiredPVCBundle(cfg, pvcFiles, pvcStats, secFiles, pvcParsed, secParsed, now)
	if err != nil {
		if errors.Is(err, ErrCAKeyRequiredForReissue) && cfg.Trace != nil && cfg.Trace.InitKind == "ExternalKeyless" {
			if tErr := cfg.Trace.recordAction("RejectExternalWithoutValidSecret", nil, "FailedPreserved", false, false, false, "", false, pvcHandle); tErr != nil {
				return tErr
			}
		}
		return err
	}

	isBlankSelf := cfg.Trace != nil && cfg.Trace.InitKind == "BlankSelf"
	hasPVCKey := len(pvcFiles["ca.key"]) > 0
	hasPVCCrt := len(pvcFiles["ca.crt"]) > 0

	if plan.writeCAKey {
		if err := writeFileAtomicHandle(pvcHandle, "ca.key", plan.caKeyPEM, 0o600); err != nil {
			return fmt.Errorf("write pvc ca.key: %w", err)
		}
		if isBlankSelf {
			if err := cfg.Trace.recordAction("WriteSelfCAKey", nil, "WritingPVC", false, false, false, "", false, pvcHandle); err != nil {
				return err
			}
		}
		if err := syncDirAndParents(pvcHandle); err != nil {
			if tErr := cfg.Trace.recordSyncFail(pvcHandle); tErr != nil {
				return tErr
			}
			return fmt.Errorf("sync pvc tls dir: %w", err)
		}
		if isBlankSelf {
			if err := cfg.Trace.recordAction("SyncAfterCAKey", nil, "WritingPVC", true, true, false, "", false, pvcHandle); err != nil {
				return err
			}
		}
		if cfg.afterPVCWrite != nil {
			if err := cfg.afterPVCWrite("ca.key"); err != nil {
				return err
			}
		}
	} else if plan.removeCAKey {
		if err := unlinkManagedFileStrict(pvcHandle, "ca.key"); err != nil {
			return fmt.Errorf("remove stale pvc ca.key: %w", err)
		}
		if err := syncDirAndParents(pvcHandle); err != nil {
			if tErr := cfg.Trace.recordSyncFail(pvcHandle); tErr != nil {
				return tErr
			}
			return fmt.Errorf("sync pvc tls dir: %w", err)
		}
		if cfg.afterPVCWrite != nil {
			if err := cfg.afterPVCWrite("remove:ca.key"); err != nil {
				return err
			}
		}
	}

	if plan.writeCA {
		if !plan.writeCAKey && hasPVCKey {
			if err := syncDirAndParents(pvcHandle); err != nil {
				if tErr := cfg.Trace.recordSyncFail(pvcHandle); tErr != nil {
					return tErr
				}
				return fmt.Errorf("sync pvc tls dir: %w", err)
			}
			if isBlankSelf {
				if err := cfg.Trace.recordAction("SyncAfterCAKey", nil, "WritingPVC", true, true, false, "", false, pvcHandle); err != nil {
					return err
				}
			}
		}
		if err := writeFileAtomicHandle(pvcHandle, "ca.crt", plan.caPEM, 0o644); err != nil {
			return fmt.Errorf("write pvc ca.crt: %w", err)
		}
		if plan.writeCAKey || hasPVCKey {
			if err := cfg.Trace.recordAction("WriteSelfCACrt", nil, "WritingPVC", false, true, false, "", false, pvcHandle); err != nil {
				return err
			}
		} else {
			if err := cfg.Trace.recordAction("WriteExtBCACrt", nil, "WritingPVC", false, false, false, "Stale", false, pvcHandle); err != nil {
				return err
			}
		}
		if err := syncDirAndParents(pvcHandle); err != nil {
			if tErr := cfg.Trace.recordSyncFail(pvcHandle); tErr != nil {
				return tErr
			}
			return fmt.Errorf("sync pvc tls dir: %w", err)
		}
		if plan.writeCAKey || hasPVCKey {
			if err := cfg.Trace.recordAction("SyncAfterCACrt", nil, "WritingPVC", true, true, true, "", false, pvcHandle); err != nil {
				return err
			}
		} else {
			if err := cfg.Trace.recordAction("SyncAfterExtBCACrt", nil, "WritingPVC", true, false, true, "", false, pvcHandle); err != nil {
				return err
			}
		}
		if cfg.afterPVCWrite != nil {
			if err := cfg.afterPVCWrite("ca.crt"); err != nil {
				return err
			}
		}
	}

	if plan.writeLeaf {
		if !plan.writeCA && hasPVCKey && hasPVCCrt {
			if err := syncDirAndParents(pvcHandle); err != nil {
				if tErr := cfg.Trace.recordSyncFail(pvcHandle); tErr != nil {
					return tErr
				}
				return fmt.Errorf("sync pvc tls dir: %w", err)
			}
			if isBlankSelf {
				if err := cfg.Trace.recordAction("SyncAfterCACrt", nil, "WritingPVC", true, true, true, "", false, pvcHandle); err != nil {
					return err
				}
			}
		}
		if err := writeFileAtomicHandle(pvcHandle, "tls.crt", plan.leafPEM, 0o644); err != nil {
			return fmt.Errorf("write pvc tls.crt: %w", err)
		}
		if isBlankSelf {
			if err := cfg.Trace.recordAction("WriteSelfLeafCrt", nil, "WritingPVC", false, true, true, "CrtOnly", false, pvcHandle); err != nil {
				return err
			}
		} else if cfg.Trace != nil && cfg.Trace.InitKind == "ExternalKeyless" {
			if err := cfg.Trace.recordAction("WriteExtBLeafCrt", nil, "WritingPVC", false, false, true, "CrtOnly", false, pvcHandle); err != nil {
				return err
			}
		}
		if cfg.afterPVCWrite != nil {
			if err := cfg.afterPVCWrite("tls.crt"); err != nil {
				return err
			}
		}
		if err := writeFileAtomicHandle(pvcHandle, "tls.key", plan.leafKeyPEM, 0o600); err != nil {
			return fmt.Errorf("write pvc tls.key: %w", err)
		}
		if isBlankSelf {
			if err := cfg.Trace.recordAction("WriteSelfLeafKey", nil, "WritingPVC", false, true, true, "PairValid", false, pvcHandle); err != nil {
				return err
			}
		} else if cfg.Trace != nil && cfg.Trace.InitKind == "ExternalKeyless" {
			if err := cfg.Trace.recordAction("WriteExtBLeafKey", nil, "WritingPVC", false, false, true, "PairValid", false, pvcHandle); err != nil {
				return err
			}
		}
		if cfg.afterPVCWrite != nil {
			if err := cfg.afterPVCWrite("tls.key"); err != nil {
				return err
			}
		}
	}

	if err := ensurePVCPrivateKeyModes(pvcHandle); err != nil {
		return err
	}
	if err := syncDirAndParents(pvcHandle); err != nil {
		if tErr := cfg.Trace.recordSyncFail(pvcHandle); tErr != nil {
			return tErr
		}
		return fmt.Errorf("sync pvc tls dir: %w", err)
	}

	finalPVCFiles, finalPVCStats, err := readManagedTLSFilesFromHandle(pvcHandle)
	if err != nil {
		return err
	}
	if err := verifyFinalPVCKeyModes(pvcHandle, finalPVCStats); err != nil {
		return err
	}
	pubParsed, err := parseSyncDirStrict(finalPVCFiles, "pvc")
	if err != nil {
		return err
	}
	if !evalLeafValidity(finalPVCFiles, now, cfg.RenewBefore, cfg.VerifyHostname, cfg.NodeIP) {
		return errors.New("pvc tls bundle failed final verification before publish")
	}
	if err := preflightOutDirManagedFiles(outHandle); err != nil {
		if errors.Is(err, ErrTLSMigrationConflict) {
			if tErr := cfg.Trace.recordAction("DetectOutConflict", nil, "FailedConflict", false, false, false, "", true, pvcHandle); tErr != nil {
				return tErr
			}
		}
		return err
	}

	if err := cfg.Trace.recordAction("SyncAndVerifyPVC", nil, "PVCSynced", true, false, false, "", false, pvcHandle); err != nil {
		return err
	}

	if err := writeFileAtomicHandle(outHandle, "tls.crt", pubParsed.leafPEM, 0o644); err != nil {
		return fmt.Errorf("publish tls.crt: %w", err)
	}
	if err := writeFileAtomicHandle(outHandle, "tls.key", pubParsed.leafKeyPEM, 0o600); err != nil {
		return fmt.Errorf("publish tls.key: %w", err)
	}
	if err := writeFileAtomicHandle(outHandle, "ca.crt", pubParsed.caPEM, 0o644); err != nil {
		return fmt.Errorf("publish ca.crt: %w", err)
	}
	if err := unlinkManagedFileStrict(outHandle, "ca.key"); err != nil {
		return fmt.Errorf("remove unexpected out ca.key: %w", err)
	}

	if cfg.KubeClient != nil {
		sec, err := cfg.KubeClient.CoreV1().Secrets(cfg.FluxNamespace).Get(ctx, cfg.FluxSecretName, metav1.GetOptions{})
		if err != nil {
			if !apierrors.IsNotFound(err) {
				return fmt.Errorf("get %s/%s: %w", cfg.FluxNamespace, cfg.FluxSecretName, err)
			}
		} else if !bytes.Equal(sec.Data["ca.crt"], pubParsed.caPEM) {
			patchPayload, err := json.Marshal(map[string]any{
				"data": map[string]string{
					"ca.crt": base64.StdEncoding.EncodeToString(pubParsed.caPEM),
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
		}
		if cmName := strings.TrimSpace(cfg.ProbeCAConfigMapName); cmName != "" {
			probeNS := strings.TrimSpace(cfg.ProbeCANamespace)
			if probeNS == "" {
				probeNS = "ark-system"
			}
			cm, err := cfg.KubeClient.CoreV1().ConfigMaps(probeNS).Get(ctx, cmName, metav1.GetOptions{})
			if err != nil {
				if !apierrors.IsNotFound(err) {
					return fmt.Errorf("get %s/%s: %w", probeNS, cmName, err)
				}
			} else if cm.Data["ca.crt"] != string(pubParsed.caPEM) {
				patchPayload, err := json.Marshal(map[string]any{
					"data": map[string]string{
						"ca.crt": string(pubParsed.caPEM),
					},
				})
				if err != nil {
					return err
				}
				if _, err := cfg.KubeClient.CoreV1().ConfigMaps(probeNS).Patch(
					ctx, cmName, types.MergePatchType, patchPayload, metav1.PatchOptions{},
				); err != nil {
					return fmt.Errorf("patch %s/%s: %w", probeNS, cmName, err)
				}
			}
		}
	}

	if err := cfg.Trace.recordPublish(pvcHandle); err != nil {
		return err
	}
	return nil
}

func loadValidCAForRenewFromBytes(files map[string][]byte, now time.Time, renewBefore time.Duration) (*x509.Certificate, crypto.Signer, []byte, bool) {
	caRaw := files["ca.crt"]
	caKeyRaw := files["ca.key"]
	if len(caRaw) == 0 || len(caKeyRaw) == 0 {
		return nil, nil, nil, false
	}
	certs, canonPEM, err := parseStrictCertChainPEMBytes(caRaw)
	if err != nil || len(certs) == 0 {
		return nil, nil, nil, false
	}
	for _, c := range certs {
		if !c.IsCA {
			return nil, nil, nil, false
		}
	}
	ca := certs[0]
	if !now.Add(renewBefore).Before(ca.NotAfter) || now.Before(ca.NotBefore) {
		return nil, nil, nil, false
	}
	if ca.KeyUsage != 0 && ca.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, nil, nil, false
	}
	signer, _, err := parseStrictPrivateKeySignerBytes(caKeyRaw)
	if err != nil {
		return nil, nil, nil, false
	}
	if !certMatchesSigner(ca, signer) {
		return nil, nil, nil, false
	}
	return ca, signer, canonPEM, true
}

func evalLeafValidity(files map[string][]byte, now time.Time, renewBefore time.Duration, verifyHostname, nodeIP string) bool {
	tlsRaw := files["tls.crt"]
	keyRaw := files["tls.key"]
	caRaw := files["ca.crt"]
	if len(tlsRaw) == 0 || len(keyRaw) == 0 || len(caRaw) == 0 {
		return false
	}
	caCerts, _, err := parseStrictCertChainPEMBytes(caRaw)
	if err != nil || len(caCerts) == 0 {
		return false
	}
	for _, c := range caCerts {
		if !c.IsCA {
			return false
		}
	}
	ca := caCerts[0]
	if !now.Add(renewBefore).Before(ca.NotAfter) || now.Before(ca.NotBefore) {
		return false
	}
	leafCerts, _, err := parseStrictCertChainPEMBytes(tlsRaw)
	if err != nil || len(leafCerts) == 0 {
		return false
	}
	leaf := leafCerts[0]
	if leaf.IsCA || !now.Add(renewBefore).Before(leaf.NotAfter) || now.Before(leaf.NotBefore) {
		return false
	}
	signer, _, err := parseStrictPrivateKeySignerBytes(keyRaw)
	if err != nil || !certMatchesSigner(leaf, signer) {
		return false
	}
	for _, c := range caCerts {
		if publicKeysEqual(signer.Public(), c.PublicKey) {
			return false
		}
	}
	roots := x509.NewCertPool()
	for _, c := range caCerts {
		roots.AddCert(c)
	}
	inters := x509.NewCertPool()
	for _, c := range leafCerts[1:] {
		inters.AddCert(c)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: inters,
		DNSName:       verifyHostname,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		return false
	}
	want := strings.TrimSpace(nodeIP)
	if want == "" {
		return true
	}
	if ip := net.ParseIP(want); ip != nil {
		want = ip.String()
	}
	_, err = leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: inters,
		DNSName:       want,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	return err == nil
}

func generateSyncCAWithSignerInMemory(caSigner crypto.Signer, now time.Time) (*x509.Certificate, []byte, error) {
	if caSigner == nil {
		return nil, nil, errors.New("nil ca signer")
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, err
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
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, caSigner.Public(), caSigner)
	if err != nil {
		return nil, nil, fmt.Errorf("create ca cert: %w", err)
	}
	caCert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, fmt.Errorf("parse ca cert: %w", err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return caCert, caPEM, nil
}

func generateSyncCAInMemory(now time.Time) (*x509.Certificate, crypto.Signer, []byte, []byte, error) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("generate ca key: %w", err)
	}
	caCert, caPEM, err := generateSyncCAWithSignerInMemory(caKey, now)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(caKey)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("marshal ca key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return caCert, caKey, caPEM, keyPEM, nil
}

func (s *SyncTraceSession) classifyDir(h *dirHandle) (map[string]string, error) {
	files, _, err := readManagedTLSFilesFromHandle(h)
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
		if s.ExtABaseline != nil {
			if want, hasWant := s.ExtABaseline[f.name]; hasWant && sha256.Sum256(raw) == want {
				state[f.tlaKey] = "ExtA"
				continue
			}
		}
		if s.ExtBBaseline != nil {
			if want, hasWant := s.ExtBBaseline[f.name]; hasWant && sha256.Sum256(raw) == want {
				state[f.tlaKey] = "ExtB"
				continue
			}
		}
		state[f.tlaKey] = "Self"
	}
	return state, nil
}

func (s *SyncTraceSession) emit(action string, params any, pvcState map[string]string) error {
	if s == nil || s.Recorder == nil {
		return nil
	}
	prevPhase := s.lastPhase
	prevPVC := cloneStringMap(s.lastPVC)
	prevOut := s.lastOutPublished
	prevFlux := s.lastFluxCA
	prevOutGen := s.lastOutLeafGen
	prevSynced := s.lastPVCSynced
	prevCAKeyDur := s.lastCAKeyDurable
	prevCACrtDur := s.lastCACrtDurable
	prevLeaf := s.lastLeafPhase
	s.lastPhase = s.phase
	s.lastPVC = cloneStringMap(pvcState)
	s.lastOutPublished = s.outPublished
	s.lastFluxCA = s.fluxCA
	s.lastOutLeafGen = s.outLeafGen
	s.lastPVCSynced = s.pvcSynced
	s.lastCAKeyDurable = s.caKeyDurable
	s.lastCACrtDurable = s.caCrtDurable
	s.lastLeafPhase = s.leafPhase
	return s.Recorder.Record(trace.Observation{
		Action: action,
		Params: params,
		State: map[string]any{
			"initKind":         s.InitKind,
			"phase":            s.phase,
			"pvc":              cloneStringMap(pvcState),
			"pvcSynced":        s.pvcSynced,
			"caKeyDurable":     s.caKeyDurable,
			"caCrtDurable":     s.caCrtDurable,
			"leafPhase":        s.leafPhase,
			"secretKind":       s.SecretKind,
			"outConflict":      s.OutConflict,
			"outPublished":     s.outPublished,
			"fluxCA":           s.fluxCA,
			"ipRotations":      s.ipRotations,
			"pvcLeafGen":       s.pvcLeafGen,
			"outLeafGen":       s.outLeafGen,
			"initPVC":          cloneStringMap(s.initPVC),
			"prevPhase":        prevPhase,
			"prevPVC":          prevPVC,
			"prevOutPublished": prevOut,
			"prevFluxCA":       prevFlux,
			"prevOutLeafGen":   prevOutGen,
			"prevPVCSynced":    prevSynced,
			"prevCAKeyDurable": prevCAKeyDur,
			"prevCACrtDurable": prevCACrtDur,
			"prevLeafPhase":    prevLeaf,
		},
	})
}

func (s *SyncTraceSession) recordStartOrRestart(pvcHandle *dirHandle) error {
	if s == nil || s.Recorder == nil {
		return nil
	}
	pvcState, err := s.classifyDir(pvcHandle)
	if err != nil {
		return err
	}
	if !s.started {
		s.started = true
		if s.InitKind == "" {
			s.InitKind = "BlankSelf"
		}
		if s.SecretKind == "" {
			s.SecretKind = "None"
		}
		if s.leafPhase == "" {
			if s.InitKind == "BlankSelf" {
				s.leafPhase = "None"
			} else {
				s.leafPhase = "PairValid"
			}
		}
		if s.outPublished == "" {
			s.outPublished = "None"
		}
		if s.fluxCA == "" {
			s.fluxCA = s.outPublished
		}
		if s.InitKind == "BlankSelf" {
			s.pvcLeafGen = 0
			s.outLeafGen = 0
		} else {
			s.pvcLeafGen = 1
			if s.outPublished == "ExtA" {
				s.outLeafGen = 1
			} else {
				s.outLeafGen = 0
			}
		}
		s.phase = "Idle"
		s.pvcSynced = false
		s.caKeyDurable = false
		s.caCrtDurable = false
		s.initPVC = cloneStringMap(pvcState)
		s.lastPhase = s.phase
		s.lastPVC = cloneStringMap(pvcState)
		s.lastOutPublished = s.outPublished
		s.lastFluxCA = s.fluxCA
		s.lastOutLeafGen = s.outLeafGen
		s.lastPVCSynced = false
		s.lastCAKeyDurable = false
		s.lastCACrtDurable = false
		s.lastLeafPhase = s.leafPhase
		return s.emit("", nil, pvcState)
	}
	switch s.phase {
	case "Published":
		s.phase = "Idle"
		s.pvcSynced = false
		s.caKeyDurable = false
		s.caCrtDurable = false
		return s.emit("IdempotentRestart", nil, pvcState)
	case "PreflightPassed", "WritingPVC", "PVCSynced", "FailedSync", "FailedConflict", "FailedPreserved":
		s.phase = "Idle"
		s.pvcSynced = false
		s.caKeyDurable = false
		s.caCrtDurable = false
		if s.leafPhase == "CrtOnly" {
			s.leafPhase = "Stale"
		}
		return s.emit("CrashAndRestart", nil, pvcState)
	default:
		return nil
	}
}

func (s *SyncTraceSession) recordAction(
	action string,
	params any,
	phase string,
	pvcSynced bool,
	caKeyDurable bool,
	caCrtDurable bool,
	leafPhase string,
	outConflict bool,
	pvcHandle *dirHandle,
) error {
	if s == nil || s.Recorder == nil {
		return nil
	}
	pvcState, err := s.classifyDir(pvcHandle)
	if err != nil {
		return err
	}
	s.phase = phase
	s.pvcSynced = pvcSynced
	if phase == "PreflightPassed" {
		s.caKeyDurable = false
		s.caCrtDurable = false
	} else if phase == "WritingPVC" {
		s.caKeyDurable = caKeyDurable
		s.caCrtDurable = caCrtDurable
	}
	if leafPhase != "" {
		s.leafPhase = leafPhase
	}
	switch action {
	case "WriteSelfLeafKey":
		s.pvcLeafGen = s.ipRotations + 1
	case "WriteExtBLeafKey":
		s.pvcLeafGen = 2
	}
	if outConflict {
		s.OutConflict = true
	}
	return s.emit(action, params, pvcState)
}

func (s *SyncTraceSession) recordSyncFail(pvcHandle *dirHandle) error {
	if s == nil || s.Recorder == nil {
		return nil
	}
	pvcState, err := s.classifyDir(pvcHandle)
	if err != nil {
		return err
	}
	s.phase = "FailedSync"
	s.pvcSynced = false
	return s.emit("SyncPVCFail", nil, pvcState)
}

func (s *SyncTraceSession) recordPublish(pvcHandle *dirHandle) error {
	if s == nil || s.Recorder == nil {
		return nil
	}
	pvcState, err := s.classifyDir(pvcHandle)
	if err != nil {
		return err
	}
	s.phase = "Published"
	s.outPublished = pvcState["ca_crt"]
	s.fluxCA = pvcState["ca_crt"]
	s.outLeafGen = s.pvcLeafGen
	return s.emit("PublishOutAndFlux", nil, pvcState)
}

func (s *SyncTraceSession) recordClearOutConflict(pvcDir string) error {
	if s == nil || s.Recorder == nil {
		return nil
	}
	h, _, err := openDirNoFollow(pvcDir, false, 0)
	if err != nil {
		return err
	}
	defer h.Close()
	pvcState, err := s.classifyDir(h)
	if err != nil {
		return err
	}
	s.OutConflict = false
	s.phase = "Idle"
	s.pvcSynced = false
	s.caKeyDurable = false
	s.caCrtDurable = false
	return s.emit("ClearOutConflict", nil, pvcState)
}

func (s *SyncTraceSession) recordSwitchSecret(pvcDir, secretKind string) error {
	if s == nil || s.Recorder == nil {
		return nil
	}
	h, _, err := openDirNoFollow(pvcDir, false, 0)
	if err != nil {
		return err
	}
	defer h.Close()
	pvcState, err := s.classifyDir(h)
	if err != nil {
		return err
	}
	s.SecretKind = secretKind
	s.phase = "Idle"
	s.pvcSynced = false
	s.caKeyDurable = false
	s.caCrtDurable = false
	return s.emit("SwitchSecret", []any{secretKind}, pvcState)
}

func (s *SyncTraceSession) recordRotateNodeIP(pvcDir string, outConflict bool) error {
	if s == nil || s.Recorder == nil {
		return nil
	}
	h, _, err := openDirNoFollow(pvcDir, false, 0)
	if err != nil {
		return err
	}
	defer h.Close()
	pvcState, err := s.classifyDir(h)
	if err != nil {
		return err
	}
	s.phase = "Idle"
	s.leafPhase = "Stale"
	s.ipRotations++
	s.OutConflict = outConflict
	s.pvcSynced = false
	s.caKeyDurable = false
	s.caCrtDurable = false
	return s.emit("RotateNodeIP", []any{outConflict}, pvcState)
}

func generateSignedLeafInMemory(
	caCert *x509.Certificate,
	caSigner crypto.Signer,
	caPEM []byte,
	dnsSANs []string,
	ipSANs []net.IP,
	now time.Time,
) ([]byte, []byte, error) {
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate leaf key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, err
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
		return nil, nil, fmt.Errorf("create leaf cert: %w", err)
	}
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	chainPEM := append([]byte(nil), leafPEM...)
	chainPEM = append(chainPEM, caPEM...)
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal leaf key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return chainPEM, keyPEM, nil
}
