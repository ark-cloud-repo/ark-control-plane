package tlsutil

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ark-cloud-os/ark-control-plane/pkg/trace"
)

const (
	tlsMigrationSpecPath = "../../../ark-planning/specs/tla/TLSMigration.tla"
	tlsMigrationCfgPath  = "../../../ark-planning/specs/tla/TLSMigration.cfg"
)

func runTLSMigrationConform(t *testing.T, tracePath string, wantCount int, wantLastAction, wantLastPhase string) {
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

	var observations []trace.Observation
	for _, line := range strings.Split(strings.TrimSpace(traceText), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var obs trace.Observation
		if err := json.Unmarshal([]byte(line), &obs); err != nil {
			t.Fatalf("unmarshal observation: %v", err)
		}
		observations = append(observations, obs)
	}
	if len(observations) != wantCount {
		t.Fatalf("observation count = %d, want %d\ntrace:\n%s", len(observations), wantCount, traceText)
	}
	last := observations[len(observations)-1]
	if last.Action != wantLastAction {
		t.Fatalf("last action = %q, want %q", last.Action, wantLastAction)
	}
	if gotPhase, _ := last.State["phase"].(string); gotPhase != wantLastPhase {
		t.Fatalf("last phase = %q, want %q", gotPhase, wantLastPhase)
	}

	cmd := exec.Command(
		"everystate", "conform",
		"-config", tlsMigrationCfgPath,
		"-trace", tracePath,
		tlsMigrationSpecPath,
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("everystate conform failed: %v\n%s", err, string(out))
	}
}

func seedLegacyBundleA(t *testing.T, legacyDir string, includeCAKey bool) map[string][32]byte {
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
		"tls.crt": {raw: chainPEM, mode: 0o644},
		"tls.key": {raw: keyPEM, mode: 0o600},
	}
	if includeCAKey {
		files["ca.key"] = struct {
			raw  []byte
			mode os.FileMode
		}{raw: caKeyPEM, mode: 0o600}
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

func newConformRecorder(t *testing.T, tracePath string) *trace.Recorder {
	t.Helper()
	rec, err := trace.NewFileRecorder(tracePath)
	if err != nil {
		t.Fatalf("NewFileRecorder: %v", err)
	}
	t.Cleanup(func() { _ = rec.Close() })
	return rec
}

func closeConformRecorder(t *testing.T, rec *trace.Recorder) {
	t.Helper()
	if err := rec.Close(); err != nil {
		t.Fatalf("close trace recorder: %v", err)
	}
}

func runScenarioFullNormalAndRestart(t *testing.T, tracePath string) {
	t.Helper()
	tmp := t.TempDir()
	rec := newConformRecorder(t, tracePath)
	legacyDir := filepath.Join(tmp, "legacy", "tls")
	caPVCDir := filepath.Join(tmp, "ca-pvc", "tls")
	hashes := seedLegacyBundleA(t, legacyDir, true)

	cfg := LegacyMigrateConfig{
		LegacyDir: legacyDir,
		PVCDir:    caPVCDir,
		TargetUID: os.Geteuid(),
		TargetGID: os.Getegid(),
		Trace:     &MigrationTraceSession{Recorder: rec, Baseline: hashes},
	}
	if err := MigrateLegacyTLS(cfg); err != nil {
		t.Fatalf("first MigrateLegacyTLS: %v", err)
	}
	if err := MigrateLegacyTLS(cfg); err != nil {
		t.Fatalf("second MigrateLegacyTLS restart: %v", err)
	}
	closeConformRecorder(t, rec)
	runTLSMigrationConform(t, tracePath, 15, "NoopAlreadyMigrated", "Done")
}

func runScenarioFullCrashDuringCopyAndRetry(t *testing.T, tracePath string) {
	t.Helper()
	tmp := t.TempDir()
	rec := newConformRecorder(t, tracePath)
	legacyDir := filepath.Join(tmp, "legacy", "tls")
	caPVCDir := filepath.Join(tmp, "ca-pvc", "tls")
	hashes := seedLegacyBundleA(t, legacyDir, true)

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
	closeConformRecorder(t, rec)
	runTLSMigrationConform(t, tracePath, 15, "FinishCleanup", "Done")
}

func runScenarioFullCrashDuringCleanupAndRetry(t *testing.T, tracePath string) {
	t.Helper()
	tmp := t.TempDir()
	rec := newConformRecorder(t, tracePath)
	legacyDir := filepath.Join(tmp, "legacy", "tls")
	caPVCDir := filepath.Join(tmp, "ca-pvc", "tls")
	hashes := seedLegacyBundleA(t, legacyDir, true)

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
	closeConformRecorder(t, rec)
	runTLSMigrationConform(t, tracePath, 17, "FinishCleanup", "Done")
}

func runScenarioFullTargetConflictPreservesBoth(t *testing.T, tracePath string) {
	t.Helper()
	tmp := t.TempDir()
	rec := newConformRecorder(t, tracePath)
	legacyDir := filepath.Join(tmp, "legacy", "tls")
	caPVCDir := filepath.Join(tmp, "ca-pvc", "tls")
	hashes := seedLegacyBundleA(t, legacyDir, true)
	if err := os.MkdirAll(caPVCDir, 0o700); err != nil {
		t.Fatalf("mkdir caPVCDir: %v", err)
	}
	_, caBKeyPEM, _, _ := makeTestChain(t, 365*24*time.Hour, 90*24*time.Hour)
	if err := os.WriteFile(filepath.Join(caPVCDir, "ca.key"), caBKeyPEM, 0o600); err != nil {
		t.Fatalf("write target ca.key: %v", err)
	}

	cfg := LegacyMigrateConfig{
		LegacyDir: legacyDir,
		PVCDir:    caPVCDir,
		TargetUID: os.Geteuid(),
		TargetGID: os.Getegid(),
		Trace:     &MigrationTraceSession{Recorder: rec, Baseline: hashes},
	}
	if err := MigrateLegacyTLS(cfg); !errors.Is(err, ErrTLSMigrationConflict) {
		t.Fatalf("expected ErrTLSMigrationConflict, got %v", err)
	}
	if err := MigrateLegacyTLS(cfg); !errors.Is(err, ErrTLSMigrationConflict) {
		t.Fatalf("expected ErrTLSMigrationConflict on retry, got %v", err)
	}
	closeConformRecorder(t, rec)
	runTLSMigrationConform(t, tracePath, 4, "DetectConflict", "ConflictFailed")
}

func runScenarioKeylessNormalAndRestart(t *testing.T, tracePath string) {
	t.Helper()
	tmp := t.TempDir()
	rec := newConformRecorder(t, tracePath)
	legacyDir := filepath.Join(tmp, "legacy", "tls")
	caPVCDir := filepath.Join(tmp, "ca-pvc", "tls")
	hashes := seedLegacyBundleA(t, legacyDir, false)

	cfg := LegacyMigrateConfig{
		LegacyDir: legacyDir,
		PVCDir:    caPVCDir,
		TargetUID: os.Geteuid(),
		TargetGID: os.Getegid(),
		Trace:     &MigrationTraceSession{Recorder: rec, Baseline: hashes},
	}
	if err := MigrateLegacyTLS(cfg); err != nil {
		t.Fatalf("first keyless MigrateLegacyTLS: %v", err)
	}
	if err := MigrateLegacyTLS(cfg); err != nil {
		t.Fatalf("second keyless MigrateLegacyTLS restart: %v", err)
	}
	closeConformRecorder(t, rec)
	runTLSMigrationConform(t, tracePath, 13, "NoopAlreadyMigrated", "Done")
}

func runScenarioKeylessCrashDuringCleanupAndRetry(t *testing.T, tracePath string) {
	t.Helper()
	tmp := t.TempDir()
	rec := newConformRecorder(t, tracePath)
	legacyDir := filepath.Join(tmp, "legacy", "tls")
	caPVCDir := filepath.Join(tmp, "ca-pvc", "tls")
	hashes := seedLegacyBundleA(t, legacyDir, false)

	sess := &MigrationTraceSession{Recorder: rec, Baseline: hashes}
	crashErr := errors.New("crash after removing keyless tls.key")
	if err := MigrateLegacyTLS(LegacyMigrateConfig{
		LegacyDir: legacyDir,
		PVCDir:    caPVCDir,
		TargetUID: os.Geteuid(),
		TargetGID: os.Getegid(),
		Trace:     sess,
		afterRemoveLegacyFile: func(name string) error {
			if name == "tls.key" {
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
		t.Fatalf("retry keyless after tls.key cleanup crash: %v", err)
	}
	closeConformRecorder(t, rec)
	runTLSMigrationConform(t, tracePath, 15, "FinishCleanup", "Done")
}

func runScenarioKeylessTargetCAKeyConflictPreservesBoth(t *testing.T, tracePath string) {
	t.Helper()
	tmp := t.TempDir()
	rec := newConformRecorder(t, tracePath)
	legacyDir := filepath.Join(tmp, "legacy", "tls")
	caPVCDir := filepath.Join(tmp, "ca-pvc", "tls")
	hashes := seedLegacyBundleA(t, legacyDir, false)
	if err := os.MkdirAll(caPVCDir, 0o700); err != nil {
		t.Fatalf("mkdir caPVCDir: %v", err)
	}
	_, caBKeyPEM, _, _ := makeTestChain(t, 365*24*time.Hour, 90*24*time.Hour)
	if err := os.WriteFile(filepath.Join(caPVCDir, "ca.key"), caBKeyPEM, 0o600); err != nil {
		t.Fatalf("write target ca.key: %v", err)
	}

	cfg := LegacyMigrateConfig{
		LegacyDir: legacyDir,
		PVCDir:    caPVCDir,
		TargetUID: os.Geteuid(),
		TargetGID: os.Getegid(),
		Trace:     &MigrationTraceSession{Recorder: rec, Baseline: hashes},
	}
	if err := MigrateLegacyTLS(cfg); !errors.Is(err, ErrTLSMigrationConflict) {
		t.Fatalf("expected ErrTLSMigrationConflict, got %v", err)
	}
	if err := MigrateLegacyTLS(cfg); !errors.Is(err, ErrTLSMigrationConflict) {
		t.Fatalf("expected ErrTLSMigrationConflict on retry, got %v", err)
	}
	closeConformRecorder(t, rec)
	runTLSMigrationConform(t, tracePath, 4, "DetectConflict", "ConflictFailed")
}

func runScenarioFullMultifileTargetConflictPreservesBoth(t *testing.T, tracePath string) {
	t.Helper()
	tmp := t.TempDir()
	rec := newConformRecorder(t, tracePath)
	legacyDir := filepath.Join(tmp, "legacy", "tls")
	caPVCDir := filepath.Join(tmp, "ca-pvc", "tls")
	hashes := seedLegacyBundleA(t, legacyDir, true)
	if err := os.MkdirAll(caPVCDir, 0o700); err != nil {
		t.Fatalf("mkdir caPVCDir: %v", err)
	}
	caBPEM, caBKeyPEM, tlsBPEM, tlsBKeyPEM := makeTestChain(t, 365*24*time.Hour, 90*24*time.Hour)
	targetFiles := map[string]struct {
		raw  []byte
		mode os.FileMode
	}{
		"ca.crt":  {raw: caBPEM, mode: 0o644},
		"ca.key":  {raw: caBKeyPEM, mode: 0o600},
		"tls.crt": {raw: tlsBPEM, mode: 0o644},
		"tls.key": {raw: tlsBKeyPEM, mode: 0o600},
	}
	for name, f := range targetFiles {
		if err := os.WriteFile(filepath.Join(caPVCDir, name), f.raw, f.mode); err != nil {
			t.Fatalf("write target %s: %v", name, err)
		}
	}

	cfg := LegacyMigrateConfig{
		LegacyDir: legacyDir,
		PVCDir:    caPVCDir,
		TargetUID: os.Geteuid(),
		TargetGID: os.Getegid(),
		Trace:     &MigrationTraceSession{Recorder: rec, Baseline: hashes},
	}
	if err := MigrateLegacyTLS(cfg); !errors.Is(err, ErrTLSMigrationConflict) {
		t.Fatalf("expected ErrTLSMigrationConflict, got %v", err)
	}
	if err := MigrateLegacyTLS(cfg); !errors.Is(err, ErrTLSMigrationConflict) {
		t.Fatalf("expected ErrTLSMigrationConflict on retry, got %v", err)
	}
	for name, wantHash := range hashes {
		got, err := os.ReadFile(filepath.Join(legacyDir, name))
		if err != nil || sha256.Sum256(got) != wantHash {
			t.Fatalf("legacy %s modified during conflict: %v", name, err)
		}
	}
	for name, f := range targetFiles {
		got, err := os.ReadFile(filepath.Join(caPVCDir, name))
		if err != nil || !bytes.Equal(got, f.raw) {
			t.Fatalf("target %s modified during conflict: %v", name, err)
		}
	}
	closeConformRecorder(t, rec)
	runTLSMigrationConform(t, tracePath, 4, "DetectConflict", "ConflictFailed")
}

func traceOutDir(t *testing.T) string {
	t.Helper()
	if d := strings.TrimSpace(os.Getenv("ARK_EXPORT_TLS_TRACES_DIR")); d != "" {
		return d
	}
	return t.TempDir()
}

func TestMigrateLegacyTLSConformFullNormalAndRestart(t *testing.T) {
	runScenarioFullNormalAndRestart(t, filepath.Join(traceOutDir(t), "tlsmigration_01_full_normal_and_restart.ndjson"))
}

func TestMigrateLegacyTLSConformFullCrashDuringCopyAndRetry(t *testing.T) {
	runScenarioFullCrashDuringCopyAndRetry(t, filepath.Join(traceOutDir(t), "tlsmigration_02_full_copy_crash_and_retry.ndjson"))
}

func TestMigrateLegacyTLSConformFullCrashDuringCleanupAndRetry(t *testing.T) {
	runScenarioFullCrashDuringCleanupAndRetry(t, filepath.Join(traceOutDir(t), "tlsmigration_03_full_cleanup_crash_and_retry.ndjson"))
}

func TestMigrateLegacyTLSConformFullTargetConflictPreservesBoth(t *testing.T) {
	runScenarioFullTargetConflictPreservesBoth(t, filepath.Join(traceOutDir(t), "tlsmigration_04_full_conflict_preserves_both.ndjson"))
}

func TestMigrateLegacyTLSConformKeylessNormalAndRestart(t *testing.T) {
	runScenarioKeylessNormalAndRestart(t, filepath.Join(traceOutDir(t), "tlsmigration_05_keyless_normal_and_restart.ndjson"))
}

func TestMigrateLegacyTLSConformKeylessCrashDuringCleanupAndRetry(t *testing.T) {
	runScenarioKeylessCrashDuringCleanupAndRetry(t, filepath.Join(traceOutDir(t), "tlsmigration_06_keyless_cleanup_crash_and_retry.ndjson"))
}

func TestMigrateLegacyTLSConformKeylessTargetCAKeyConflictPreservesBoth(t *testing.T) {
	runScenarioKeylessTargetCAKeyConflictPreservesBoth(t, filepath.Join(traceOutDir(t), "tlsmigration_07_keyless_target_cakey_conflict.ndjson"))
}

func TestMigrateLegacyTLSConformFullMultifileTargetConflictPreservesBoth(t *testing.T) {
	runScenarioFullMultifileTargetConflictPreservesBoth(t, filepath.Join(traceOutDir(t), "tlsmigration_08_full_multifile_target_conflict_preserves_both.ndjson"))
}

func TestMigrateLegacyTLSConformNegativeViolationRejected(t *testing.T) {
	tmp := t.TempDir()
	tracePath := filepath.Join(tmp, "migrate_invalid.ndjson")
	rec := newConformRecorder(t, tracePath)
	if err := rec.Record(trace.Observation{
		State: map[string]any{
			"bundleKind":         "Full",
			"phase":              "Idle",
			"legacy":             map[string]string{"ca_crt": "A", "ca_key": "A", "tls_crt": "A", "tls_key": "A"},
			"target":             map[string]string{"ca_crt": "Absent", "ca_key": "B", "tls_crt": "Absent", "tls_key": "Absent"},
			"targetDirSynced":    false,
			"targetVerified":     false,
			"initLegacy":         map[string]string{"ca_crt": "A", "ca_key": "A", "tls_crt": "A", "tls_key": "A"},
			"initTarget":         map[string]string{"ca_crt": "Absent", "ca_key": "B", "tls_crt": "Absent", "tls_key": "Absent"},
			"prevLegacy":         map[string]string{"ca_crt": "A", "ca_key": "A", "tls_crt": "A", "tls_key": "A"},
			"prevCleanupAllowed": false,
		},
	}); err != nil {
		t.Fatalf("record initial invalid observation: %v", err)
	}
	if err := rec.Record(trace.Observation{
		Action: "RemoveLegacyFile",
		Params: []any{"ca_key"},
		State: map[string]any{
			"bundleKind":         "Full",
			"phase":              "CleaningLegacy",
			"legacy":             map[string]string{"ca_crt": "A", "ca_key": "Absent", "tls_crt": "A", "tls_key": "A"},
			"target":             map[string]string{"ca_crt": "Absent", "ca_key": "B", "tls_crt": "Absent", "tls_key": "Absent"},
			"targetDirSynced":    false,
			"targetVerified":     false,
			"initLegacy":         map[string]string{"ca_crt": "A", "ca_key": "A", "tls_crt": "A", "tls_key": "A"},
			"initTarget":         map[string]string{"ca_crt": "Absent", "ca_key": "B", "tls_crt": "Absent", "tls_key": "Absent"},
			"prevLegacy":         map[string]string{"ca_crt": "A", "ca_key": "A", "tls_crt": "A", "tls_key": "A"},
			"prevCleanupAllowed": false,
		},
	}); err != nil {
		t.Fatalf("record violating observation: %v", err)
	}
	closeConformRecorder(t, rec)

	cmd := exec.Command(
		"everystate", "conform",
		"-config", tlsMigrationCfgPath,
		"-trace", tracePath,
		tlsMigrationSpecPath,
	)
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("expected everystate conform to fail with exit 20, got nil:\n%s", string(out))
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("expected *exec.ExitError from everystate conform, got %v\n%s", err, string(out))
	}
	if exitErr.ExitCode() != 20 {
		t.Fatalf("expected everystate conform exit code 20, got %d\n%s", exitErr.ExitCode(), string(out))
	}
}
