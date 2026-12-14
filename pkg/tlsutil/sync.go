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
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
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

var (
	dirOwnedByCurrentUser = defaultDirOwnedByCurrentUser
	currentEUID           = os.Geteuid
	fchownFD              = defaultFchownFD
	statOwnerUIDGID       = defaultStatOwnerUIDGID
	syncDirFD             = defaultSyncDirFD
)

var (
	ErrTLSMigrationConflict   = errors.New("tls migration target conflicts with legacy material")
	ErrCAKeyRequiredForReissue = errors.New("ca.key is required to reissue leaf certificate without replacing external CA")
)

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

type dirHandle struct {
	fd       int
	parentFD int
	baseName string
	path     string
	dev      uint64
	ino      uint64
}

func (h *dirHandle) Close() {
	if h == nil {
		return
	}
	if h.fd >= 0 {
		_ = unix.Close(h.fd)
		h.fd = -1
	}
	if h.parentFD >= 0 {
		_ = unix.Close(h.parentFD)
		h.parentFD = -1
	}
}

func (h *dirHandle) sameDir(other *dirHandle) bool {
	if h == nil || other == nil {
		return false
	}
	return h.dev == other.dev && h.ino == other.ino
}

func (h *dirHandle) removeEmptySelf() error {
	if h == nil || h.parentFD < 0 || h.baseName == "" {
		return nil
	}
	var st unix.Stat_t
	if err := unix.Fstatat(h.parentFD, h.baseName, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return &os.PathError{Op: "lstat", Path: h.path, Err: err}
	}
	if (st.Mode&unix.S_IFMT) != unix.S_IFDIR || uint64(st.Dev) != h.dev || uint64(st.Ino) != h.ino {
		return fmt.Errorf("%w: legacy dir %s changed before removal", ErrTLSMigrationConflict, h.path)
	}
	if err := unix.Unlinkat(h.parentFD, h.baseName, unix.AT_REMOVEDIR); err != nil && !errors.Is(err, unix.ENOENT) {
		return &os.PathError{Op: "rmdir", Path: h.path, Err: err}
	}
	return nil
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

func cleanDistinctPath(p string) (string, error) {
	trimmed := strings.TrimSpace(p)
	if trimmed == "" {
		return "", nil
	}
	for _, seg := range strings.Split(filepath.ToSlash(trimmed), "/") {
		if seg == ".." {
			return "", fmt.Errorf("%w: path %s must not contain '..' segments", ErrTLSMigrationConflict, p)
		}
	}
	abs, err := filepath.Abs(trimmed)
	if err != nil {
		return "", err
	}
	clean := filepath.Clean(abs)
	if clean == "/" {
		return "", fmt.Errorf("%w: root path %s is not valid", ErrTLSMigrationConflict, p)
	}
	return clean, nil
}

func openDirNoFollow(dirPath string, create bool, createMode os.FileMode) (*dirHandle, bool, error) {
	cleanPath, err := cleanDistinctPath(dirPath)
	if err != nil {
		return nil, false, err
	}
	if cleanPath == "" {
		return nil, false, nil
	}
	rawParts := strings.Split(strings.TrimPrefix(cleanPath, "/"), "/")
	parts := make([]string, 0, len(rawParts))
	for _, seg := range rawParts {
		if seg == "" || seg == "." {
			continue
		}
		parts = append(parts, seg)
	}
	if len(parts) == 0 {
		return nil, false, fmt.Errorf("%w: path %s has no directory components", ErrTLSMigrationConflict, dirPath)
	}

	curFD, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, false, &os.PathError{Op: "open", Path: "/", Err: err}
	}
	parentFD := -1
	baseName := ""
	closeCur := func() {
		if curFD >= 0 {
			_ = unix.Close(curFD)
			curFD = -1
		}
		if parentFD >= 0 {
			_ = unix.Close(parentFD)
			parentFD = -1
		}
	}

	for i, part := range parts {
		prefix := "/" + strings.Join(parts[:i+1], "/")
		nextFD, openErr := unix.Openat(curFD, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if openErr != nil {
			var lst unix.Stat_t
			if fErr := unix.Fstatat(curFD, part, &lst, unix.AT_SYMLINK_NOFOLLOW); fErr == nil && (lst.Mode&unix.S_IFMT) == unix.S_IFLNK {
				closeCur()
				return nil, false, fmt.Errorf("%w: directory component %s is a symlink", ErrTLSMigrationConflict, prefix)
			}
			if errors.Is(openErr, unix.ELOOP) {
				closeCur()
				return nil, false, fmt.Errorf("%w: directory component %s is a symlink", ErrTLSMigrationConflict, prefix)
			}
			if errors.Is(openErr, unix.ENOTDIR) {
				closeCur()
				return nil, false, fmt.Errorf("%s is not a directory", prefix)
			}
			if errors.Is(openErr, unix.ENOENT) {
				if !create {
					closeCur()
					return nil, false, nil
				}
				mkErr := unix.Mkdirat(curFD, part, uint32(createMode))
				if mkErr != nil && !errors.Is(mkErr, unix.EEXIST) {
					closeCur()
					return nil, false, &os.PathError{Op: "mkdir", Path: prefix, Err: mkErr}
				}
				nextFD, openErr = unix.Openat(curFD, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
				if openErr != nil {
					if fErr := unix.Fstatat(curFD, part, &lst, unix.AT_SYMLINK_NOFOLLOW); fErr == nil && (lst.Mode&unix.S_IFMT) == unix.S_IFLNK {
						closeCur()
						return nil, false, fmt.Errorf("%w: directory component %s is a symlink", ErrTLSMigrationConflict, prefix)
					}
					if errors.Is(openErr, unix.ELOOP) {
						closeCur()
						return nil, false, fmt.Errorf("%w: directory component %s is a symlink", ErrTLSMigrationConflict, prefix)
					}
					if errors.Is(openErr, unix.ENOTDIR) {
						closeCur()
						return nil, false, fmt.Errorf("%s is not a directory", prefix)
					}
					closeCur()
					return nil, false, &os.PathError{Op: "open", Path: prefix, Err: openErr}
				}
				if mkErr == nil && i == len(parts)-1 {
					if chErr := unix.Fchmod(nextFD, uint32(createMode)); chErr != nil {
						_ = unix.Close(nextFD)
						closeCur()
						return nil, false, &os.PathError{Op: "chmod", Path: prefix, Err: chErr}
					}
				}
			} else {
				closeCur()
				return nil, false, &os.PathError{Op: "open", Path: prefix, Err: openErr}
			}
		}

		if i == len(parts)-1 {
			parentFD = curFD
			baseName = part
			curFD = nextFD
		} else {
			_ = unix.Close(curFD)
			curFD = nextFD
		}
	}

	var st unix.Stat_t
	if err := unix.Fstat(curFD, &st); err != nil {
		closeCur()
		return nil, false, &os.PathError{Op: "fstat", Path: cleanPath, Err: err}
	}
	return &dirHandle{
		fd:       curFD,
		parentFD: parentFD,
		baseName: baseName,
		path:     cleanPath,
		dev:      uint64(st.Dev),
		ino:      uint64(st.Ino),
	}, true, nil
}

func syncDirHandle(h *dirHandle) error {
	if h == nil || h.fd < 0 {
		return errors.New("sync dir handle is nil")
	}
	return syncDirFD(h.fd, h.path)
}

func defaultSyncDirFD(fd int, dir string) error {
	if fd < 0 {
		return fmt.Errorf("invalid dir fd for %s", dir)
	}
	return unix.Fsync(fd)
}

func MigrateLegacyTLS(cfg LegacyMigrateConfig) error {
	cfg = cfg.withDefaults()
	legacyPath, err := cleanDistinctPath(cfg.LegacyDir)
	if err != nil {
		return err
	}
	targetPath, err := cleanDistinctPath(cfg.PVCDir)
	if err != nil {
		return err
	}
	if legacyPath != "" && legacyPath == targetPath {
		return fmt.Errorf("%w: %s and %s resolve to the same directory", ErrTLSMigrationConflict, cfg.LegacyDir, cfg.PVCDir)
	}

	targetHandle, _, err := openDirNoFollow(cfg.PVCDir, false, 0)
	if err != nil {
		return err
	}
	defer func() { targetHandle.Close() }()

	legacyHandle, _, err := openDirNoFollow(cfg.LegacyDir, false, 0)
	if err != nil {
		return err
	}
	defer func() { legacyHandle.Close() }()

	if legacyHandle.sameDir(targetHandle) {
		return fmt.Errorf("%w: %s and %s resolve to the same directory", ErrTLSMigrationConflict, cfg.LegacyDir, cfg.PVCDir)
	}

	targetData, targetStats, err := readManagedTLSFilesFromHandle(targetHandle)
	if err != nil {
		return fmt.Errorf("read target tls dir: %w", err)
	}
	legacyData, legacyStats, err := readManagedTLSFilesFromHandle(legacyHandle)
	if err != nil {
		return fmt.Errorf("read legacy tls dir: %w", err)
	}
	if err := ensureNoSharedInodes(legacyStats, targetStats); err != nil {
		return err
	}

	if err := cfg.recordRestartOrInit(legacyHandle, targetHandle, legacyData, targetData); err != nil {
		return err
	}

	if len(legacyData) == 0 {
		if targetHandle != nil {
			if err := normalizeTargetOwnerAndModes(targetHandle, cfg.TargetUID, cfg.TargetGID); err != nil {
				return err
			}
			if err := syncDirHandle(targetHandle); err != nil {
				return fmt.Errorf("sync target pvc tls dir: %w", err)
			}
		}
		if legacyHandle != nil {
			if err := legacyHandle.removeEmptySelf(); err != nil && !errors.Is(err, unix.ENOTEMPTY) && !errors.Is(err, unix.EEXIST) {
				if errors.Is(err, ErrTLSMigrationConflict) {
					return err
				}
			}
		}
		if cfg.Trace != nil && targetMatchesBundleKind(targetData, cfg.Trace.bundleKind) {
			if err := cfg.recordTrace("NoopAlreadyMigrated", nil, "Done", false, false, legacyHandle, targetHandle); err != nil {
				return err
			}
		}
		return nil
	}

	bundleKind, err := checkMigrationPreflight(legacyData, targetData)
	if err != nil {
		if errors.Is(err, ErrTLSMigrationConflict) {
			if tErr := cfg.recordTrace("DetectConflict", nil, "ConflictFailed", false, false, legacyHandle, targetHandle); tErr != nil {
				return tErr
			}
		}
		return err
	}

	if err := cfg.recordTrace("PreflightPass", nil, "Copying", false, false, legacyHandle, targetHandle); err != nil {
		return err
	}

	if targetHandle == nil {
		targetHandle, _, err = openDirNoFollow(cfg.PVCDir, true, 0o700)
		if err != nil {
			return fmt.Errorf("create target pvc tls dir: %w", err)
		}
	} else if err := ensureDirHandleMode(targetHandle, 0o700); err != nil {
		return fmt.Errorf("prepare target pvc tls dir: %w", err)
	}
	if legacyHandle.sameDir(targetHandle) {
		return fmt.Errorf("%w: %s and %s resolve to the same directory", ErrTLSMigrationConflict, cfg.LegacyDir, cfg.PVCDir)
	}

	for _, f := range requiredFilesForKind(bundleKind) {
		srcBytes, hasLegacy := legacyData[f.name]
		if !hasLegacy {
			continue
		}
		if bytes.Equal(targetData[f.name], srcBytes) {
			continue
		}
		if err := writeFileAtomicHandle(targetHandle, f.name, srcBytes, f.mode); err != nil {
			return fmt.Errorf("write migrated %s: %w", f.name, err)
		}
		if err := syncDirHandle(targetHandle); err != nil {
			return fmt.Errorf("sync target pvc tls dir after %s: %w", f.name, err)
		}
		if err := cfg.recordTrace("CopyFile", []any{f.tlaKey}, "Copying", false, false, legacyHandle, targetHandle); err != nil {
			return err
		}
		if cfg.afterCopyFile != nil {
			if err := cfg.afterCopyFile(f.name); err != nil {
				return err
			}
		}
	}

	if err := normalizeTargetOwnerAndModes(targetHandle, cfg.TargetUID, cfg.TargetGID); err != nil {
		return err
	}
	if err := syncDirHandle(targetHandle); err != nil {
		return fmt.Errorf("sync target pvc tls dir: %w", err)
	}
	if err := verifyMigratedTargetOnDisk(legacyHandle, targetHandle, legacyData, bundleKind, cfg.TargetUID, cfg.TargetGID); err != nil {
		return err
	}
	if err := cfg.recordTrace("SyncAndVerifyTarget", nil, "TargetVerified", true, true, legacyHandle, targetHandle); err != nil {
		return err
	}
	if err := cfg.recordTrace("StartCleanup", nil, "CleaningLegacy", true, true, legacyHandle, targetHandle); err != nil {
		return err
	}

	for _, f := range cleanupOrderTLSFiles {
		if _, hasLegacy := legacyData[f.name]; !hasLegacy {
			continue
		}
		if err := unlinkManagedFileStrict(legacyHandle, f.name); err != nil {
			return fmt.Errorf("remove legacy %s: %w", f.name, err)
		}
		if err := syncDirHandle(legacyHandle); err != nil {
			return fmt.Errorf("sync legacy tls dir after %s: %w", f.name, err)
		}
		if err := cfg.recordTrace("RemoveLegacyFile", []any{f.tlaKey}, "CleaningLegacy", true, true, legacyHandle, targetHandle); err != nil {
			return err
		}
		if cfg.afterRemoveLegacyFile != nil {
			if err := cfg.afterRemoveLegacyFile(f.name); err != nil {
				return err
			}
		}
	}

	if err := legacyHandle.removeEmptySelf(); err != nil && errors.Is(err, ErrTLSMigrationConflict) {
		return err
	}
	return cfg.recordTrace("FinishCleanup", nil, "Done", true, true, legacyHandle, targetHandle)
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

func ensureNoSharedInodes(statsA, statsB map[string]unix.Stat_t) error {
	for nameA, stA := range statsA {
		for nameB, stB := range statsB {
			if stA.Dev == stB.Dev && stA.Ino == stB.Ino {
				return fmt.Errorf("%w: legacy %s and target %s share inode", ErrTLSMigrationConflict, nameA, nameB)
			}
		}
	}
	return nil
}

func readManagedTLSFilesFromHandle(h *dirHandle) (map[string][]byte, map[string]unix.Stat_t, error) {
	out := make(map[string][]byte)
	stats := make(map[string]unix.Stat_t)
	if h == nil || h.fd < 0 {
		return out, stats, nil
	}
	for _, f := range managedTLSFiles {
		fullPath := filepath.Join(h.path, f.name)
		fd, err := unix.Openat(h.fd, f.name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
		if err != nil {
			var lst unix.Stat_t
			if fErr := unix.Fstatat(h.fd, f.name, &lst, unix.AT_SYMLINK_NOFOLLOW); fErr == nil && (lst.Mode&unix.S_IFMT) == unix.S_IFLNK {
				return nil, nil, fmt.Errorf("%w: managed file %s is a symlink", ErrTLSMigrationConflict, fullPath)
			}
			if errors.Is(err, unix.ENOENT) {
				continue
			}
			if errors.Is(err, unix.ELOOP) {
				return nil, nil, fmt.Errorf("%w: managed file %s is a symlink", ErrTLSMigrationConflict, fullPath)
			}
			return nil, nil, &os.PathError{Op: "open", Path: fullPath, Err: err}
		}
		var st unix.Stat_t
		if fErr := unix.Fstat(fd, &st); fErr != nil {
			_ = unix.Close(fd)
			return nil, nil, &os.PathError{Op: "fstat", Path: fullPath, Err: fErr}
		}
		if (st.Mode & unix.S_IFMT) != unix.S_IFREG {
			_ = unix.Close(fd)
			return nil, nil, fmt.Errorf("%w: managed file %s is not a regular file", ErrTLSMigrationConflict, fullPath)
		}
		if st.Nlink != 1 {
			_ = unix.Close(fd)
			return nil, nil, fmt.Errorf("%w: managed file %s has %d hardlinks", ErrTLSMigrationConflict, fullPath, st.Nlink)
		}
		stats[f.name] = st
		if st.Size == 0 {
			_ = unix.Close(fd)
			continue
		}
		file := os.NewFile(uintptr(fd), fullPath)
		raw, rErr := io.ReadAll(file)
		closeErr := file.Close()
		if rErr != nil {
			return nil, nil, rErr
		}
		if closeErr != nil {
			return nil, nil, closeErr
		}
		out[f.name] = raw
	}
	return out, stats, nil
}

func checkManagedFileTargetStrict(h *dirHandle, name string) (bool, error) {
	fullPath := filepath.Join(h.path, name)
	var st unix.Stat_t
	err := unix.Fstatat(h.fd, name, &st, unix.AT_SYMLINK_NOFOLLOW)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return false, nil
		}
		return false, &os.PathError{Op: "lstat", Path: fullPath, Err: err}
	}
	if (st.Mode & unix.S_IFMT) == unix.S_IFLNK {
		return true, fmt.Errorf("%w: managed file %s is a symlink", ErrTLSMigrationConflict, fullPath)
	}
	if (st.Mode & unix.S_IFMT) != unix.S_IFREG {
		return true, fmt.Errorf("%w: managed file %s is not a regular file", ErrTLSMigrationConflict, fullPath)
	}
	if st.Nlink != 1 {
		return true, fmt.Errorf("%w: managed file %s has %d hardlinks", ErrTLSMigrationConflict, fullPath, st.Nlink)
	}
	return true, nil
}

func writeFileAtomicHandle(h *dirHandle, name string, data []byte, mode os.FileMode) error {
	if h == nil || h.fd < 0 {
		return errors.New("target dir handle is nil")
	}
	if _, err := checkManagedFileTargetStrict(h, name); err != nil {
		return err
	}
	var tmpName string
	var fd int
	for attempt := 0; attempt < 8; attempt++ {
		var rnd [8]byte
		if _, err := rand.Read(rnd[:]); err != nil {
			return fmt.Errorf("generate temp filename: %w", err)
		}
		tmpName = ".tmp-tls-" + hex.EncodeToString(rnd[:])
		var openErr error
		fd, openErr = unix.Openat(h.fd, tmpName, unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, uint32(mode))
		if openErr == nil {
			break
		}
		if errors.Is(openErr, unix.EEXIST) && attempt < 7 {
			continue
		}
		return &os.PathError{Op: "open", Path: filepath.Join(h.path, tmpName), Err: openErr}
	}

	cleanup := true
	file := os.NewFile(uintptr(fd), filepath.Join(h.path, tmpName))
	defer func() {
		if cleanup {
			if file != nil {
				_ = file.Close()
			}
			_ = unix.Unlinkat(h.fd, tmpName, 0)
		}
	}()

	if err := unix.Fchmod(fd, uint32(mode)); err != nil {
		return &os.PathError{Op: "fchmod", Path: filepath.Join(h.path, tmpName), Err: err}
	}
	if _, err := file.Write(data); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		file = nil
		return err
	}
	file = nil

	if err := unix.Renameat(h.fd, tmpName, h.fd, name); err != nil {
		return &os.PathError{Op: "rename", Path: filepath.Join(h.path, name), Err: err}
	}
	cleanup = false
	return nil
}

func unlinkManagedFileStrict(h *dirHandle, name string) error {
	if h == nil || h.fd < 0 {
		return nil
	}
	exists, err := checkManagedFileTargetStrict(h, name)
	if err != nil {
		return err
	}
	if !exists {
		return nil
	}
	if err := unix.Unlinkat(h.fd, name, 0); err != nil && !errors.Is(err, unix.ENOENT) {
		return &os.PathError{Op: "unlink", Path: filepath.Join(h.path, name), Err: err}
	}
	return nil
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

func normalizeTargetOwnerAndModes(h *dirHandle, uid, gid int) error {
	if h == nil || h.fd < 0 {
		return nil
	}
	if err := normalizeDirHandleOwnerAndMode(h.fd, h.path, 0o700, uid, gid); err != nil {
		return err
	}
	for _, f := range managedTLSFiles {
		fullPath := filepath.Join(h.path, f.name)
		fd, err := unix.Openat(h.fd, f.name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
		if err != nil {
			var lst unix.Stat_t
			if fErr := unix.Fstatat(h.fd, f.name, &lst, unix.AT_SYMLINK_NOFOLLOW); fErr == nil && (lst.Mode&unix.S_IFMT) == unix.S_IFLNK {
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
		var normErr error
		if st.Size > 0 {
			normErr = normalizeFDHandleOwnerAndMode(fd, fullPath, &st, f.mode, uid, gid)
		}
		_ = unix.Close(fd)
		if normErr != nil {
			return normErr
		}
	}
	return nil
}

func verifyMigratedTargetOnDisk(legacyHandle, targetHandle *dirHandle, legacyData map[string][]byte, bundleKind string, uid, gid int) error {
	if legacyHandle.sameDir(targetHandle) {
		return fmt.Errorf("%w: legacy and target resolve to the same directory", ErrTLSMigrationConflict)
	}
	onDisk, tgtStats, err := readManagedTLSFilesFromHandle(targetHandle)
	if err != nil {
		return fmt.Errorf("re-read migrated target: %w", err)
	}
	_, legStats, err := readManagedTLSFilesFromHandle(legacyHandle)
	if err != nil {
		return fmt.Errorf("re-read legacy during verify: %w", err)
	}
	if err := ensureNoSharedInodes(legStats, tgtStats); err != nil {
		return err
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
		st, ok := tgtStats[f.name]
		if !ok {
			return fmt.Errorf("verify migrated target missing stat for %s", f.name)
		}
		filePath := filepath.Join(targetHandle.path, f.name)
		if (euid == 0 || dirOwnedByCurrentUser(&st, filePath)) && os.FileMode(st.Mode&0o777) != f.mode {
			return fmt.Errorf("migrated %s mode = %o, want %o", f.name, os.FileMode(st.Mode&0o777), f.mode)
		}
		if euid == 0 && uid >= 0 && gid >= 0 {
			gotUID, gotGID, hasStat := statOwnerUIDGID(&st, filePath)
			if hasStat && (gotUID != uid || gotGID != gid) {
				return fmt.Errorf("migrated %s owner = %d:%d, want %d:%d", f.name, gotUID, gotGID, uid, gid)
			}
		}
	}
	return verifyBundleBytes(onDisk, bundleKind == bundleKindFull, true)
}

func publicKeysEqual(a, b crypto.PublicKey) bool {
	if a == nil || b == nil {
		return false
	}
	type equalKey interface {
		Equal(crypto.PublicKey) bool
	}
	eq, ok := a.(equalKey)
	if !ok {
		return false
	}
	return eq.Equal(b)
}

func verifyBundleBytes(files map[string][]byte, requireCAKey, requireLeaf bool) error {
	caRaw := files["ca.crt"]
	if len(caRaw) == 0 {
		return errors.New("missing ca.crt")
	}
	caCerts, _, err := parseStrictCertChainPEMBytes(caRaw)
	if err != nil {
		return fmt.Errorf("parse ca.crt: %w", err)
	}
	for _, c := range caCerts {
		if !c.IsCA {
			return errors.New("ca.crt contains non-CA certificate")
		}
	}
	caCert := caCerts[0]
	var caSigner crypto.Signer
	caKeyRaw := files["ca.key"]
	if len(caKeyRaw) > 0 || requireCAKey {
		if len(caKeyRaw) == 0 {
			return errors.New("missing ca.key")
		}
		var kErr error
		caSigner, _, kErr = parseStrictPrivateKeySignerBytes(caKeyRaw)
		if kErr != nil {
			return fmt.Errorf("parse ca.key: %w", kErr)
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
	leafCerts, _, err := parseStrictCertChainPEMBytes(leafRaw)
	if err != nil {
		return fmt.Errorf("parse tls.crt: %w", err)
	}
	leaf := leafCerts[0]
	if leaf.IsCA {
		return errors.New("tls.crt leaf certificate must not be a CA")
	}
	leafSigner, _, err := parseStrictPrivateKeySignerBytes(leafKeyRaw)
	if err != nil {
		return fmt.Errorf("parse tls.key: %w", err)
	}
	if !certMatchesSigner(leaf, leafSigner) {
		return errors.New("tls.key does not match tls.crt")
	}
	if caSigner != nil && publicKeysEqual(leafSigner.Public(), caSigner.Public()) {
		return errors.New("tls.key must not reuse ca.key")
	}
	for _, c := range caCerts {
		if publicKeysEqual(leafSigner.Public(), c.PublicKey) {
			return errors.New("tls.key must not match ca.crt public key")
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

func (cfg LegacyMigrateConfig) recordRestartOrInit(legacyHandle, targetHandle *dirHandle, legacyData, targetData map[string][]byte) error {
	if cfg.Trace == nil || cfg.Trace.Recorder == nil {
		return nil
	}
	cfg.ensureBaseline(legacyData, targetData)
	if !cfg.Trace.started {
		cfg.Trace.started = true
		return cfg.recordTrace("", nil, "Idle", false, false, legacyHandle, targetHandle)
	}
	switch cfg.Trace.phase {
	case "Done":
		return cfg.recordTrace("IdempotentRestart", nil, "Idle", false, false, legacyHandle, targetHandle)
	case "Copying", "TargetVerified", "CleaningLegacy", "ConflictFailed":
		return cfg.recordTrace("CrashAndRestart", nil, "Idle", false, false, legacyHandle, targetHandle)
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

func (cfg LegacyMigrateConfig) recordTrace(action string, params any, phase string, dirSynced, verified bool, legacyHandle, targetHandle *dirHandle) error {
	if cfg.Trace == nil || cfg.Trace.Recorder == nil {
		return nil
	}
	legState, err := classifyMigrationDirHandle(legacyHandle, cfg.Trace.Baseline, false)
	if err != nil {
		return err
	}
	tgtState, err := classifyMigrationDirHandle(targetHandle, cfg.Trace.Baseline, true)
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

func classifyMigrationDirHandle(h *dirHandle, baseline map[string][32]byte, isTarget bool) (map[string]string, error) {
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
	caCerts     []*x509.Certificate
	caPEM       []byte
	caSigner    crypto.Signer
	caKeyPEM    []byte
	leafCerts   []*x509.Certificate
	leafPEM     []byte
	leafSigner  crypto.Signer
	leafKeyPEM  []byte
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

type secretCandidate struct {
	caPEM      []byte
	caKeyPEM   []byte
	leafPEM    []byte
	leafKeyPEM []byte
	caCert     *x509.Certificate
	caSigner   crypto.Signer
	writeCA    bool
	fullValid  bool
	hasValidCA bool
}

func buildAndValidateSecretCandidate(
	secParsed, pvcParsed *parsedSyncDir,
	now time.Time,
	renewBefore time.Duration,
	verifyHostname, nodeIP string,
) (*secretCandidate, error) {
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

	candFiles := map[string][]byte{
		"ca.crt": candCAPEM,
	}
	if len(secParsed.leafCerts) > 0 && len(secParsed.leafKeyPEM) > 0 {
		candFiles["tls.crt"] = secParsed.leafPEM
		candFiles["tls.key"] = secParsed.leafKeyPEM
	}
	if len(secParsed.caKeyPEM) > 0 {
		candCACerts, _, err := parseStrictCertChainPEMBytes(candCAPEM)
		if err != nil || len(candCACerts) == 0 || !certMatchesSigner(candCACerts[0], secParsed.caSigner) {
			return nil, fmt.Errorf("%w: secret ca.key does not match candidate CA certificate", ErrCAKeyRequiredForReissue)
		}
		candFiles["ca.key"] = secParsed.caKeyPEM
	}

	if _, err := parseSyncDirStrict(candFiles, "secret"); err != nil {
		return nil, err
	}

	fullValid := evalLeafValidity(candFiles, now, renewBefore, verifyHostname, nodeIP)
	caCert, caSigner, validCAPEM, hasValidCA := loadValidCAForRenewFromBytes(candFiles, now, renewBefore)
	if hasValidCA {
		candCAPEM = validCAPEM
	}

	return &secretCandidate{
		caPEM:      candCAPEM,
		caKeyPEM:   candFiles["ca.key"],
		leafPEM:    candFiles["tls.crt"],
		leafKeyPEM: candFiles["tls.key"],
		caCert:     caCert,
		caSigner:   caSigner,
		writeCA:    writeCA,
		fullValid:  fullValid,
		hasValidCA: hasValidCA,
	}, nil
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

	pvcFiles, _, err := readManagedTLSFilesFromHandle(pvcHandle)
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

	pvcEmpty := len(pvcFiles) == 0
	pvcFullValid := evalLeafValidity(pvcFiles, now, cfg.RenewBefore, cfg.VerifyHostname, cfg.NodeIP)
	caCert, caSigner, caPEM, pvcHasValidCA := loadValidCAForRenewFromBytes(pvcFiles, now, cfg.RenewBefore)

	hasPVCCA := len(pvcParsed.caCerts) > 0
	hasPVCCAKey := len(pvcParsed.caKeyPEM) > 0
	hasSecCAKey := len(secParsed.caKeyPEM) > 0

	if !pvcHasValidCA && hasSecCAKey && !hasPVCCAKey && hasPVCCA && certMatchesSigner(pvcParsed.caCerts[0], secParsed.caSigner) {
		probe := map[string][]byte{
			"ca.crt": pvcParsed.caPEM,
			"ca.key": secParsed.caKeyPEM,
		}
		if c, s, pemBytes, ok := loadValidCAForRenewFromBytes(probe, now, cfg.RenewBefore); ok {
			if err := writeFileAtomicHandle(pvcHandle, "ca.key", secParsed.caKeyPEM, 0o600); err != nil {
				return fmt.Errorf("copy secret ca.key: %w", err)
			}
			pvcFiles["ca.key"] = secParsed.caKeyPEM
			hasPVCCAKey = true
			caCert, caSigner, caPEM, pvcHasValidCA = c, s, pemBytes, true
		}
	}

	if !pvcFullValid && !pvcHasValidCA {
		if len(secFiles) > 0 {
			cand, candErr := buildAndValidateSecretCandidate(secParsed, pvcParsed, now, cfg.RenewBefore, cfg.VerifyHostname, cfg.NodeIP)
			if candErr != nil {
				return candErr
			}
			if cand.fullValid {
				if cand.writeCA {
					if err := writeFileAtomicHandle(pvcHandle, "ca.crt", cand.caPEM, 0o644); err != nil {
						return fmt.Errorf("copy secret ca.crt: %w", err)
					}
					pvcFiles["ca.crt"] = cand.caPEM
				}
				if err := writeFileAtomicHandle(pvcHandle, "tls.crt", cand.leafPEM, 0o644); err != nil {
					return fmt.Errorf("copy secret tls.crt: %w", err)
				}
				if err := writeFileAtomicHandle(pvcHandle, "tls.key", cand.leafKeyPEM, 0o600); err != nil {
					return fmt.Errorf("copy secret tls.key: %w", err)
				}
				pvcFiles["tls.crt"] = cand.leafPEM
				pvcFiles["tls.key"] = cand.leafKeyPEM
				if len(cand.caKeyPEM) > 0 {
					if err := writeFileAtomicHandle(pvcHandle, "ca.key", cand.caKeyPEM, 0o600); err != nil {
						return fmt.Errorf("copy secret ca.key: %w", err)
					}
					pvcFiles["ca.key"] = cand.caKeyPEM
				} else if hasPVCCAKey && !bytes.Equal(pvcParsed.caPEM, cand.caPEM) {
					if err := unlinkManagedFileStrict(pvcHandle, "ca.key"); err != nil {
						return fmt.Errorf("remove stale pvc ca.key: %w", err)
					}
					delete(pvcFiles, "ca.key")
				}
				pvcFullValid = true
			} else if cand.hasValidCA {
				if err := writeFileAtomicHandle(pvcHandle, "ca.crt", cand.caPEM, 0o644); err != nil {
					return fmt.Errorf("copy secret ca.crt: %w", err)
				}
				if err := writeFileAtomicHandle(pvcHandle, "ca.key", cand.caKeyPEM, 0o600); err != nil {
					return fmt.Errorf("copy secret ca.key: %w", err)
				}
				pvcFiles["ca.crt"] = cand.caPEM
				pvcFiles["ca.key"] = cand.caKeyPEM
				caCert, caSigner, caPEM, pvcHasValidCA = cand.caCert, cand.caSigner, cand.caPEM, true
			} else {
				return fmt.Errorf("%w: secret bundle is not valid for current renewal window or NodeIP %q and provides no usable ca.key", ErrCAKeyRequiredForReissue, strings.TrimSpace(cfg.NodeIP))
			}
		} else if !pvcEmpty {
			return fmt.Errorf("%w: existing PVC TLS material cannot be reissued without ca.key or a valid replacement secret", ErrCAKeyRequiredForReissue)
		}
	}

	if !pvcFullValid {
		if !pvcHasValidCA {
			if !pvcEmpty {
				return fmt.Errorf("%w: refusing to generate new CA over existing PVC material", ErrCAKeyRequiredForReissue)
			}
			caCert, caSigner, caPEM, err = createSyncCAHandle(pvcHandle, now)
			if err != nil {
				return err
			}
		}
		var extraSANs []string
		if ip := strings.TrimSpace(cfg.NodeIP); ip != "" {
			extraSANs = append(extraSANs, ip)
		}
		dnsSANs, ipSANs := collectSANs(extraSANs)
		if err := createSignedLeafHandle(pvcHandle, caCert, caSigner, caPEM, dnsSANs, ipSANs, now); err != nil {
			return err
		}
	}

	finalPVCFiles, _, err := readManagedTLSFilesFromHandle(pvcHandle)
	if err != nil {
		return err
	}
	pubParsed, err := parseSyncDirStrict(finalPVCFiles, "pvc")
	if err != nil {
		return err
	}
	if !evalLeafValidity(finalPVCFiles, now, cfg.RenewBefore, cfg.VerifyHostname, cfg.NodeIP) {
		return errors.New("pvc tls bundle failed final verification before publish")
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

	if cfg.KubeClient == nil {
		return nil
	}
	sec, err := cfg.KubeClient.CoreV1().Secrets(cfg.FluxNamespace).Get(ctx, cfg.FluxSecretName, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			return nil
		}
		return fmt.Errorf("get %s/%s: %w", cfg.FluxNamespace, cfg.FluxSecretName, err)
	}
	if bytes.Equal(sec.Data["ca.crt"], pubParsed.caPEM) {
		return nil
	}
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
	return nil
}

func defaultStatOwnerUIDGID(st *unix.Stat_t, _ string) (int, int, bool) {
	if st == nil {
		return 0, 0, false
	}
	return int(st.Uid), int(st.Gid), true
}

func defaultDirOwnedByCurrentUser(st *unix.Stat_t, _ string) bool {
	if st == nil {
		return false
	}
	return int(st.Uid) == currentEUID()
}

func defaultFchownFD(fd int, path string, uid, gid int) error {
	if err := unix.Fchown(fd, uid, gid); err != nil {
		return &os.PathError{Op: "chown", Path: path, Err: err}
	}
	return nil
}

func ensureDirHandleMode(h *dirHandle, mode os.FileMode) error {
	if h == nil || h.fd < 0 {
		return errors.New("dir handle is nil")
	}
	var st unix.Stat_t
	if err := unix.Fstat(h.fd, &st); err != nil {
		return &os.PathError{Op: "fstat", Path: h.path, Err: err}
	}
	if dirOwnedByCurrentUser(&st, h.path) && os.FileMode(st.Mode&0o777) != mode {
		if err := unix.Fchmod(h.fd, uint32(mode)); err != nil {
			return &os.PathError{Op: "chmod", Path: h.path, Err: err}
		}
	}
	return nil
}

func normalizeDirHandleOwnerAndMode(fd int, path string, mode os.FileMode, uid, gid int) error {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return &os.PathError{Op: "fstat", Path: path, Err: err}
	}
	return normalizeFDHandleOwnerAndMode(fd, path, &st, mode, uid, gid)
}

func normalizeFDHandleOwnerAndMode(fd int, path string, st *unix.Stat_t, mode os.FileMode, uid, gid int) error {
	euid := currentEUID()
	ownedOrRoot := euid == 0 || dirOwnedByCurrentUser(st, path)
	if euid == 0 && uid >= 0 && gid >= 0 {
		curUID, curGID, ok := statOwnerUIDGID(st, path)
		if !ok || curUID != uid || curGID != gid {
			if err := fchownFD(fd, path, uid, gid); err != nil {
				return fmt.Errorf("chown %s: %w", path, err)
			}
		}
	}
	if ownedOrRoot {
		var after unix.Stat_t
		if err := unix.Fstat(fd, &after); err != nil {
			return &os.PathError{Op: "fstat", Path: path, Err: err}
		}
		if os.FileMode(after.Mode&0o777) != mode {
			if err := unix.Fchmod(fd, uint32(mode)); err != nil {
				return &os.PathError{Op: "chmod", Path: path, Err: err}
			}
		}
	}
	return nil
}

func parseStrictCertChainPEMBytes(raw []byte) ([]*x509.Certificate, []byte, error) {
	var certs []*x509.Certificate
	rest := raw
	for len(rest) > 0 {
		trimmed := bytes.TrimSpace(rest)
		if len(trimmed) == 0 {
			break
		}
		if !bytes.HasPrefix(trimmed, []byte("-----BEGIN ")) {
			return nil, nil, errors.New("unexpected non-PEM content in certificate file")
		}
		var blk *pem.Block
		blk, rest = pem.Decode(trimmed)
		if blk == nil {
			return nil, nil, errors.New("invalid PEM block in certificate file")
		}
		if blk.Type != "CERTIFICATE" {
			return nil, nil, fmt.Errorf("unexpected PEM block type %q in certificate file", blk.Type)
		}
		if len(blk.Headers) != 0 {
			return nil, nil, errors.New("unexpected PEM headers in certificate file")
		}
		cert, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, nil, err
		}
		certs = append(certs, cert)
	}
	if len(certs) == 0 {
		return nil, nil, errors.New("no certificates found in pem")
	}
	var buf bytes.Buffer
	for _, c := range certs {
		if err := pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}); err != nil {
			return nil, nil, err
		}
	}
	return certs, buf.Bytes(), nil
}

func parseStrictPrivateKeySignerBytes(raw []byte) (crypto.Signer, []byte, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || !bytes.HasPrefix(trimmed, []byte("-----BEGIN ")) {
		return nil, nil, errors.New("invalid private key pem")
	}
	blk, rest := pem.Decode(trimmed)
	if blk == nil {
		return nil, nil, errors.New("invalid private key pem")
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, nil, errors.New("unexpected trailing data or extra PEM block in private key")
	}
	if len(blk.Headers) != 0 {
		return nil, nil, errors.New("unexpected PEM headers in private key")
	}
	var signer crypto.Signer
	var der []byte
	switch blk.Type {
	case "EC PRIVATE KEY":
		k, err := x509.ParseECPrivateKey(blk.Bytes)
		if err != nil {
			return nil, nil, err
		}
		der, err = x509.MarshalECPrivateKey(k)
		if err != nil {
			return nil, nil, err
		}
		signer = k
	case "RSA PRIVATE KEY":
		k, err := x509.ParsePKCS1PrivateKey(blk.Bytes)
		if err != nil {
			return nil, nil, err
		}
		der = x509.MarshalPKCS1PrivateKey(k)
		signer = k
	case "PRIVATE KEY":
		k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
		if err != nil {
			return nil, nil, err
		}
		s, ok := k.(crypto.Signer)
		if !ok {
			return nil, nil, errors.New("pkcs8 private key does not implement crypto.Signer")
		}
		der, err = x509.MarshalPKCS8PrivateKey(s)
		if err != nil {
			return nil, nil, err
		}
		signer = s
	default:
		return nil, nil, fmt.Errorf("unexpected PEM block type %q in private key", blk.Type)
	}
	canon := pem.EncodeToMemory(&pem.Block{Type: blk.Type, Bytes: der})
	return signer, canon, nil
}

func readCertChainPEM(path string) ([]*x509.Certificate, []byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	certs, canon, err := parseStrictCertChainPEMBytes(raw)
	if err != nil {
		return nil, nil, err
	}
	return certs, canon, nil
}

func certMatchesSigner(cert *x509.Certificate, signer crypto.Signer) bool {
	if cert == nil || signer == nil {
		return false
	}
	return publicKeysEqual(cert.PublicKey, signer.Public())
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
	ca := certs[0]
	if !ca.IsCA || !now.Add(renewBefore).Before(ca.NotAfter) || now.Before(ca.NotBefore) {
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

func leafMatchesNodeIP(leaf *x509.Certificate, nodeIP string) bool {
	want := strings.TrimSpace(nodeIP)
	if want == "" {
		return true
	}
	if ip := net.ParseIP(want); ip != nil {
		return leaf.VerifyHostname(ip.String()) == nil
	}
	return leaf.VerifyHostname(want) == nil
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
	return leafMatchesNodeIP(leaf, nodeIP)
}

func createSyncCAHandle(pvcHandle *dirHandle, now time.Time) (*x509.Certificate, crypto.Signer, []byte, error) {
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
	if err := writeFileAtomicHandle(pvcHandle, "ca.crt", caPEM, 0o644); err != nil {
		return nil, nil, nil, fmt.Errorf("write ca.crt: %w", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(caKey)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("marshal ca key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := writeFileAtomicHandle(pvcHandle, "ca.key", keyPEM, 0o600); err != nil {
		return nil, nil, nil, fmt.Errorf("write ca.key: %w", err)
	}
	return caCert, caKey, caPEM, nil
}

func createSignedLeafHandle(
	pvcHandle *dirHandle,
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
	if err := writeFileAtomicHandle(pvcHandle, "tls.crt", chainPEM, 0o644); err != nil {
		return fmt.Errorf("write tls.crt: %w", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		return fmt.Errorf("marshal leaf key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := writeFileAtomicHandle(pvcHandle, "tls.key", keyPEM, 0o600); err != nil {
		return fmt.Errorf("write tls.key: %w", err)
	}
	return nil
}
