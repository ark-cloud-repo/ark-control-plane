package tlsutil

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ark-cloud-os/ark-control-plane/pkg/trace"
	"golang.org/x/sys/unix"
)

var (
	dirOwnedByCurrentUser = defaultDirOwnedByCurrentUser
	currentEUID           = os.Geteuid
	fchownFD              = defaultFchownFD
	statOwnerUIDGID       = defaultStatOwnerUIDGID
	syncDirFD             = defaultSyncDirFD
)

var ErrTLSMigrationConflict = errors.New("tls migration target conflicts with legacy material")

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

type dirAncestor struct {
	fd   int
	path string
}

type dirHandle struct {
	fd            int
	parentFD      int
	parentPath    string
	parentSameDev bool
	baseName      string
	path          string
	dev           uint64
	ino           uint64
	ancestors     []dirAncestor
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
	for _, a := range h.ancestors {
		if a.fd >= 0 {
			_ = unix.Close(a.fd)
		}
	}
	h.ancestors = nil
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
	var curSt unix.Stat_t
	if fErr := unix.Fstat(curFD, &curSt); fErr != nil {
		_ = unix.Close(curFD)
		return nil, false, &os.PathError{Op: "fstat", Path: "/", Err: fErr}
	}
	curDev := uint64(curSt.Dev)
	curPath := "/"
	parentFD := -1
	parentPath := ""
	parentSameDev := false
	baseName := ""
	var ancestors []dirAncestor
	var finalSt unix.Stat_t
	closeAncestors := func() {
		for _, a := range ancestors {
			if a.fd >= 0 {
				_ = unix.Close(a.fd)
			}
		}
		ancestors = nil
	}
	closeCur := func() {
		if curFD >= 0 {
			_ = unix.Close(curFD)
			curFD = -1
		}
		if parentFD >= 0 {
			_ = unix.Close(parentFD)
			parentFD = -1
		}
		closeAncestors()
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
				if sErr := syncDirFD(curFD, curPath); sErr != nil {
					_ = unix.Close(nextFD)
					closeCur()
					return nil, false, fmt.Errorf("sync parent dir %s: %w", curPath, sErr)
				}
			} else {
				closeCur()
				return nil, false, &os.PathError{Op: "open", Path: prefix, Err: openErr}
			}
		}

		var nextSt unix.Stat_t
		if fErr := unix.Fstat(nextFD, &nextSt); fErr != nil {
			_ = unix.Close(nextFD)
			closeCur()
			return nil, false, &os.PathError{Op: "fstat", Path: prefix, Err: fErr}
		}
		nextDev := uint64(nextSt.Dev)

		if i == len(parts)-1 {
			parentFD = curFD
			parentPath = curPath
			parentSameDev = (curDev == nextDev)
			if !parentSameDev {
				closeAncestors()
			}
			baseName = part
			curFD = nextFD
			finalSt = nextSt
		} else {
			if curDev == nextDev {
				ancestors = append(ancestors, dirAncestor{fd: curFD, path: curPath})
			} else {
				_ = unix.Close(curFD)
				closeAncestors()
			}
			curFD = nextFD
			curPath = prefix
			curDev = nextDev
		}
	}

	return &dirHandle{
		fd:            curFD,
		parentFD:      parentFD,
		parentPath:    parentPath,
		parentSameDev: parentSameDev,
		baseName:      baseName,
		path:          cleanPath,
		dev:           uint64(finalSt.Dev),
		ino:           uint64(finalSt.Ino),
		ancestors:     ancestors,
	}, true, nil
}

func syncDirHandle(h *dirHandle) error {
	if h == nil || h.fd < 0 {
		return errors.New("sync dir handle is nil")
	}
	return syncDirFD(h.fd, h.path)
}

func syncDirParents(h *dirHandle) error {
	if h == nil {
		return nil
	}
	if h.parentSameDev && h.parentFD >= 0 {
		if err := syncDirFD(h.parentFD, h.parentPath); err != nil {
			return fmt.Errorf("sync parent dir %s: %w", h.parentPath, err)
		}
	}
	for i := len(h.ancestors) - 1; i >= 0; i-- {
		a := h.ancestors[i]
		if a.fd >= 0 {
			if err := syncDirFD(a.fd, a.path); err != nil {
				return fmt.Errorf("sync parent dir %s: %w", a.path, err)
			}
		}
	}
	return nil
}

func syncDirAndParents(h *dirHandle) error {
	if err := syncDirHandle(h); err != nil {
		return err
	}
	return syncDirParents(h)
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
			if err := syncDirAndParents(targetHandle); err != nil {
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
	} else {
		if err := ensureDirHandleMode(targetHandle, 0o700); err != nil {
			return fmt.Errorf("prepare target pvc tls dir: %w", err)
		}
		if err := syncDirParents(targetHandle); err != nil {
			return fmt.Errorf("sync target pvc parent dirs: %w", err)
		}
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
	if err := syncDirAndParents(targetHandle); err != nil {
		return fmt.Errorf("sync target pvc tls dir: %w", err)
	}
	if err := verifyMigratedTargetOnDisk(legacyHandle, targetHandle, legacyData, legacyStats, bundleKind, cfg.TargetUID, cfg.TargetGID); err != nil {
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
		if err := unlinkLegacyManagedFileStrict(legacyHandle, f.name, legacyStats[f.name], legacyData[f.name]); err != nil {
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

func unlinkLegacyManagedFileStrict(h *dirHandle, name string, wantStat unix.Stat_t, wantBytes []byte) error {
	if h == nil || h.fd < 0 {
		return nil
	}
	fullPath := filepath.Join(h.path, name)
	fd, err := unix.Openat(h.fd, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		var lst unix.Stat_t
		if fErr := unix.Fstatat(h.fd, name, &lst, unix.AT_SYMLINK_NOFOLLOW); fErr == nil && (lst.Mode&unix.S_IFMT) == unix.S_IFLNK {
			return fmt.Errorf("%w: managed file %s is a symlink", ErrTLSMigrationConflict, fullPath)
		}
		if errors.Is(err, unix.ENOENT) {
			return fmt.Errorf("%w: legacy %s disappeared before cleanup", ErrTLSMigrationConflict, fullPath)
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
	if uint64(st.Dev) != uint64(wantStat.Dev) || uint64(st.Ino) != uint64(wantStat.Ino) || st.Size != wantStat.Size {
		_ = unix.Close(fd)
		return fmt.Errorf("%w: legacy %s changed before unlink", ErrTLSMigrationConflict, fullPath)
	}
	file := os.NewFile(uintptr(fd), fullPath)
	raw, rErr := io.ReadAll(file)
	closeErr := file.Close()
	if rErr != nil {
		return rErr
	}
	if closeErr != nil {
		return closeErr
	}
	if !bytes.Equal(raw, wantBytes) {
		return fmt.Errorf("%w: legacy %s content changed before unlink", ErrTLSMigrationConflict, fullPath)
	}
	var lst unix.Stat_t
	if lErr := unix.Fstatat(h.fd, name, &lst, unix.AT_SYMLINK_NOFOLLOW); lErr != nil {
		if errors.Is(lErr, unix.ENOENT) {
			return fmt.Errorf("%w: legacy %s disappeared before unlink", ErrTLSMigrationConflict, fullPath)
		}
		return &os.PathError{Op: "lstat", Path: fullPath, Err: lErr}
	}
	if (lst.Mode & unix.S_IFMT) == unix.S_IFLNK {
		return fmt.Errorf("%w: managed file %s is a symlink", ErrTLSMigrationConflict, fullPath)
	}
	if (lst.Mode & unix.S_IFMT) != unix.S_IFREG {
		return fmt.Errorf("%w: managed file %s is not a regular file", ErrTLSMigrationConflict, fullPath)
	}
	if lst.Nlink != 1 {
		return fmt.Errorf("%w: managed file %s has %d hardlinks", ErrTLSMigrationConflict, fullPath, lst.Nlink)
	}
	if uint64(lst.Dev) != uint64(wantStat.Dev) || uint64(lst.Ino) != uint64(wantStat.Ino) || lst.Size != wantStat.Size {
		return fmt.Errorf("%w: legacy %s changed before unlink", ErrTLSMigrationConflict, fullPath)
	}
	if err := unix.Unlinkat(h.fd, name, 0); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return fmt.Errorf("%w: legacy %s disappeared during unlink", ErrTLSMigrationConflict, fullPath)
		}
		return &os.PathError{Op: "unlink", Path: fullPath, Err: err}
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

func verifyMigratedTargetOnDisk(legacyHandle, targetHandle *dirHandle, legacyData map[string][]byte, legacyStats map[string]unix.Stat_t, bundleKind string, uid, gid int) error {
	if legacyHandle.sameDir(targetHandle) {
		return fmt.Errorf("%w: legacy and target resolve to the same directory", ErrTLSMigrationConflict)
	}
	onDisk, tgtStats, err := readManagedTLSFilesFromHandle(targetHandle)
	if err != nil {
		return fmt.Errorf("re-read migrated target: %w", err)
	}
	legNow, legNowStats, err := readManagedTLSFilesFromHandle(legacyHandle)
	if err != nil {
		return fmt.Errorf("re-read legacy during verify: %w", err)
	}
	if len(legNow) != len(legacyData) || len(legNowStats) != len(legacyStats) {
		return fmt.Errorf("%w: legacy managed file set changed before cleanup", ErrTLSMigrationConflict)
	}
	for name, wantBytes := range legacyData {
		gotBytes, ok := legNow[name]
		if !ok || !bytes.Equal(gotBytes, wantBytes) {
			return fmt.Errorf("%w: legacy %s content changed before cleanup", ErrTLSMigrationConflict, name)
		}
	}
	for name, wantSt := range legacyStats {
		gotSt, ok := legNowStats[name]
		if !ok || gotSt.Dev != wantSt.Dev || gotSt.Ino != wantSt.Ino || gotSt.Size != wantSt.Size {
			return fmt.Errorf("%w: legacy %s inode changed before cleanup", ErrTLSMigrationConflict, name)
		}
	}
	if err := ensureNoSharedInodes(legNowStats, tgtStats); err != nil {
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
			return nil, fmt.Errorf("%w: legacy %s does not match trace baseline", ErrTLSMigrationConflict, f.name)
		}
	}
	return state, nil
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

func decodeStrictPEMBlocks(raw []byte) ([]*pem.Block, error) {
	lines := bytes.Split(raw, []byte("\n"))
	var blocks []*pem.Block
	inBlock := false
	blockType := ""
	var wantEnd []byte
	var blockLines [][]byte

	for _, rawLine := range lines {
		line := bytes.TrimSuffix(rawLine, []byte("\r"))
		if !inBlock {
			if len(bytes.TrimSpace(line)) == 0 {
				continue
			}
			lineNoTrail := bytes.TrimRight(line, " \t")
			if !bytes.HasPrefix(lineNoTrail, []byte("-----BEGIN ")) || !bytes.HasSuffix(lineNoTrail, []byte("-----")) {
				return nil, errors.New("unexpected non-PEM content")
			}
			bt := string(lineNoTrail[len("-----BEGIN ") : len(lineNoTrail)-len("-----")])
			if bt == "" || strings.TrimSpace(bt) != bt || strings.Contains(bt, "-----") || strings.ContainsAny(bt, "\r\n") {
				return nil, errors.New("invalid PEM BEGIN boundary")
			}
			inBlock = true
			blockType = bt
			wantEnd = []byte("-----END " + bt + "-----")
			blockLines = [][]byte{lineNoTrail}
			continue
		}

		lineNoTrail := bytes.TrimRight(line, " \t")
		if bytes.Contains(line, []byte("-----BEGIN ")) {
			return nil, errors.New("nested or unclosed PEM block before matching END")
		}
		if bytes.Equal(lineNoTrail, wantEnd) {
			blockLines = append(blockLines, lineNoTrail)
			blockBytes := append(bytes.Join(blockLines, []byte("\n")), '\n')
			blk, rest := pem.Decode(blockBytes)
			if blk == nil || blk.Type != blockType || len(bytes.TrimSpace(rest)) != 0 || len(blk.Headers) != 0 {
				return nil, fmt.Errorf("invalid PEM block %q", blockType)
			}
			blocks = append(blocks, blk)
			inBlock = false
			blockType = ""
			wantEnd = nil
			blockLines = nil
			continue
		}
		if bytes.Contains(line, []byte("-----END ")) {
			return nil, errors.New("unexpected or mismatched PEM END boundary")
		}
		blockLines = append(blockLines, line)
	}

	if inBlock {
		return nil, fmt.Errorf("unclosed PEM block %q missing END boundary", blockType)
	}
	return blocks, nil
}

func parseStrictCertChainPEMBytes(raw []byte) ([]*x509.Certificate, []byte, error) {
	blocks, err := decodeStrictPEMBlocks(raw)
	if err != nil {
		return nil, nil, fmt.Errorf("certificate file: %w", err)
	}
	if len(blocks) == 0 {
		return nil, nil, errors.New("no certificates found in pem")
	}
	certs := make([]*x509.Certificate, 0, len(blocks))
	for _, blk := range blocks {
		if blk.Type != "CERTIFICATE" {
			return nil, nil, fmt.Errorf("unexpected PEM block type %q in certificate file", blk.Type)
		}
		cert, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, nil, err
		}
		certs = append(certs, cert)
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
	blocks, err := decodeStrictPEMBlocks(raw)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid private key pem: %w", err)
	}
	if len(blocks) == 0 {
		return nil, nil, errors.New("invalid private key pem")
	}
	if len(blocks) != 1 {
		return nil, nil, errors.New("unexpected extra PEM block in private key")
	}
	blk := blocks[0]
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
