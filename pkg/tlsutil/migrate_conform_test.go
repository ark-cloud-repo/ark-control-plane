package tlsutil

import (
	"crypto/sha256"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ark-cloud-os/ark-control-plane/pkg/trace"
)

func runTLSMigrationConform(t *testing.T, tracePath string) {
	t.Helper()
	raw, err := os.ReadFile(tracePath)
	if err != nil {
		t.Fatalf("read trace: %v", err)
	}
	traceText := string(raw)
	for _, forbidden := range []string{"BEGIN ", "PRIVATE KEY", "CERTIFICATE"} {
		if strings.Contains(traceText, forbidden) {
			t.Fatalf("trace file contains forbidden key/cert material %q", forbidden)
		}
	}
	cmd := exec.Command(
		"everystate", "conform",
		"-config", "../../specs/tla/TLSMigration.cfg",
		"-trace", tracePath,
		"../../specs/tla/TLSMigration.tla",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("everystate conform failed: %v\n%s", err, string(out))
	}
}

func seedLegacyChainA(t *testing.T, legacyDir string) map[string][32]byte {
	t.Helper()
	if err := os.MkdirAll(legacyDir, 0o700); err != nil {
		t.Fatalf("mkdir legacyDir: %v", err)
	}
	caPEM, caKeyPEM, chainPEM, keyPEM := makeTestChain(t, 365*24*time.Hour, 90*24*time.Hour)
	files := map[string]struct {
		raw  []byte
		mode os.FileMode
	}{
		"ca.crt":  {raw: caPEM, mode: 0o644},
		"ca.key":  {raw: caKeyPEM, mode: 0o600},
		"tls.crt": {raw: chainPEM, mode: 0o644},
		"tls.key": {raw: keyPEM, mode: 0o600},
	}
	hashes := make(map[string][32]byte, len(files))
	for name, f := range files {
		if err := os.WriteFile(filepath.Join(legacyDir, name), f.raw, f.mode); err != nil {
			t.Fatalf("write legacy %s: %v", name, err)
		}
		hashes[name] = sha256.Sum256(f.raw)
	}
	return hashes
}

func TestMigrateLegacyTLSConformNormalAndRestart(t *testing.T) {
	tmp := t.TempDir()
	tracePath := filepath.Join(tmp, "migrate_normal.ndjson")
	rec, err := trace.NewFileRecorder(tracePath)
	if err != nil {
		t.Fatalf("NewFileRecorder: %v", err)
	}
	t.Cleanup(func() { _ = rec.Close() })

	legacyDir := filepath.Join(tmp, "legacy", "tls")
	caPVCDir := filepath.Join(tmp, "ca-pvc", "tls")
	hashes := seedLegacyChainA(t, legacyDir)

	sess := &MigrationTraceSession{Recorder: rec, Baseline: hashes}
	cfg := LegacyMigrateConfig{
		LegacyDir: legacyDir,
		PVCDir:    caPVCDir,
		TargetUID: os.Geteuid(),
		TargetGID: os.Getegid(),
		Trace:     sess,
	}
	if err := MigrateLegacyTLS(cfg); err != nil {
		t.Fatalf("first MigrateLegacyTLS: %v", err)
	}
	if err := MigrateLegacyTLS(cfg); err != nil {
		t.Fatalf("second MigrateLegacyTLS restart: %v", err)
	}
	_ = rec.Close()
	runTLSMigrationConform(t, tracePath)
}

func TestMigrateLegacyTLSConformCrashDuringCopyAndRetry(t *testing.T) {
	tmp := t.TempDir()
	tracePath := filepath.Join(tmp, "migrate_copy_crash.ndjson")
	rec, err := trace.NewFileRecorder(tracePath)
	if err != nil {
		t.Fatalf("NewFileRecorder: %v", err)
	}
	t.Cleanup(func() { _ = rec.Close() })

	legacyDir := filepath.Join(tmp, "legacy", "tls")
	caPVCDir := filepath.Join(tmp, "ca-pvc", "tls")
	hashes := seedLegacyChainA(t, legacyDir)

	sess := &MigrationTraceSession{Recorder: rec, Baseline: hashes}
	crashErr := errors.New("crash mid-copy")
	if err := MigrateLegacyTLS(LegacyMigrateConfig{
		LegacyDir: legacyDir,
		PVCDir:    caPVCDir,
		TargetUID: os.Geteuid(),
		TargetGID: os.Getegid(),
		Trace:     sess,
		afterCopyFile: func(name string) error {
			if name == "ca.key" {
				return crashErr
			}
			return nil
		},
	}); !errors.Is(err, crashErr) {
		t.Fatalf("expected crashErr, got %v", err)
	}

	if err := MigrateLegacyTLS(LegacyMigrateConfig{
		LegacyDir: legacyDir,
		PVCDir:    caPVCDir,
		TargetUID: os.Geteuid(),
		TargetGID: os.Getegid(),
		Trace:     sess,
	}); err != nil {
		t.Fatalf("retry after copy crash: %v", err)
	}
	_ = rec.Close()
	runTLSMigrationConform(t, tracePath)
}

func TestMigrateLegacyTLSConformCrashDuringCleanupAndRetry(t *testing.T) {
	tmp := t.TempDir()
	tracePath := filepath.Join(tmp, "migrate_cleanup_crash.ndjson")
	rec, err := trace.NewFileRecorder(tracePath)
	if err != nil {
		t.Fatalf("NewFileRecorder: %v", err)
	}
	t.Cleanup(func() { _ = rec.Close() })

	legacyDir := filepath.Join(tmp, "legacy", "tls")
	caPVCDir := filepath.Join(tmp, "ca-pvc", "tls")
	hashes := seedLegacyChainA(t, legacyDir)

	sess := &MigrationTraceSession{Recorder: rec, Baseline: hashes}
	crashErr := errors.New("crash mid-cleanup")
	if err := MigrateLegacyTLS(LegacyMigrateConfig{
		LegacyDir: legacyDir,
		PVCDir:    caPVCDir,
		TargetUID: os.Geteuid(),
		TargetGID: os.Getegid(),
		Trace:     sess,
		afterRemoveLegacyFile: func(name string) error {
			if name == "ca.key" {
				return crashErr
			}
			return nil
		},
	}); !errors.Is(err, crashErr) {
		t.Fatalf("expected crashErr, got %v", err)
	}

	if err := MigrateLegacyTLS(LegacyMigrateConfig{
		LegacyDir: legacyDir,
		PVCDir:    caPVCDir,
		TargetUID: os.Geteuid(),
		TargetGID: os.Getegid(),
		Trace:     sess,
	}); err != nil {
		t.Fatalf("retry after cleanup crash: %v", err)
	}
	_ = rec.Close()
	runTLSMigrationConform(t, tracePath)
}

func TestMigrateLegacyTLSConformTargetConflictPreservesBoth(t *testing.T) {
	tmp := t.TempDir()
	tracePath := filepath.Join(tmp, "migrate_conflict.ndjson")
	rec, err := trace.NewFileRecorder(tracePath)
	if err != nil {
		t.Fatalf("NewFileRecorder: %v", err)
	}
	t.Cleanup(func() { _ = rec.Close() })

	legacyDir := filepath.Join(tmp, "legacy", "tls")
	caPVCDir := filepath.Join(tmp, "ca-pvc", "tls")
	hashes := seedLegacyChainA(t, legacyDir)
	if err := os.MkdirAll(caPVCDir, 0o700); err != nil {
		t.Fatalf("mkdir caPVCDir: %v", err)
	}
	_, caBKeyPEM, _, _ := makeTestChain(t, 365*24*time.Hour, 90*24*time.Hour)
	if err := os.WriteFile(filepath.Join(caPVCDir, "ca.key"), caBKeyPEM, 0o600); err != nil {
		t.Fatalf("write target ca.key: %v", err)
	}

	sess := &MigrationTraceSession{Recorder: rec, Baseline: hashes}
	cfg := LegacyMigrateConfig{
		LegacyDir: legacyDir,
		PVCDir:    caPVCDir,
		TargetUID: os.Geteuid(),
		TargetGID: os.Getegid(),
		Trace:     sess,
	}
	if err := MigrateLegacyTLS(cfg); !errors.Is(err, ErrTLSMigrationConflict) {
		t.Fatalf("expected ErrTLSMigrationConflict, got %v", err)
	}
	if err := MigrateLegacyTLS(cfg); !errors.Is(err, ErrTLSMigrationConflict) {
		t.Fatalf("expected ErrTLSMigrationConflict on retry, got %v", err)
	}
	_ = rec.Close()
	runTLSMigrationConform(t, tracePath)
}

func TestMigrateLegacyTLSConformNegativeViolationRejected(t *testing.T) {
	tmp := t.TempDir()
	tracePath := filepath.Join(tmp, "migrate_invalid.ndjson")
	rec, err := trace.NewFileRecorder(tracePath)
	if err != nil {
		t.Fatalf("NewFileRecorder: %v", err)
	}
	_ = rec.Record(trace.Observation{
		State: map[string]any{
			"phase":           "Idle",
			"legacy":          map[string]string{"ca_crt": "A", "ca_key": "A", "tls_crt": "A", "tls_key": "A"},
			"target":          map[string]string{"ca_crt": "Absent", "ca_key": "B", "tls_crt": "Absent", "tls_key": "Absent"},
			"targetDirSynced": false,
			"targetVerified":  false,
		},
	})
	_ = rec.Record(trace.Observation{
		Action: "RemoveLegacyFile",
		Params: []any{"ca_key"},
		State: map[string]any{
			"phase":           "CleaningLegacy",
			"legacy":          map[string]string{"ca_crt": "A", "ca_key": "Absent", "tls_crt": "A", "tls_key": "A"},
			"target":          map[string]string{"ca_crt": "Absent", "ca_key": "B", "tls_crt": "Absent", "tls_key": "Absent"},
			"targetDirSynced": false,
			"targetVerified":  false,
		},
	})
	_ = rec.Close()

	cmd := exec.Command(
		"everystate", "conform",
		"-config", "../../specs/tla/TLSMigration.cfg",
		"-trace", tracePath,
		"../../specs/tla/TLSMigration.tla",
	)
	if out, err := cmd.CombinedOutput(); err == nil {
		t.Fatalf("expected everystate conform to reject invalid CA deletion under conflict, output:\n%s", string(out))
	}
}
