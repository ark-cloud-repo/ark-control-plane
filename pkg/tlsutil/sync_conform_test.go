package tlsutil

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ark-cloud-os/ark-control-plane/pkg/trace"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

const (
	tlsBootstrapSyncSpecPath = "../../../ark-planning/specs/tla/TLSBootstrapSync.tla"
	tlsBootstrapSyncCfgPath  = "../../../ark-planning/specs/tla/TLSBootstrapSync.cfg"
)

func syncTraceOutDir(t *testing.T) string {
	t.Helper()
	if d := strings.TrimSpace(os.Getenv("ARK_EXPORT_TLSBOOT_TRACES_DIR")); d != "" {
		return d
	}
	return t.TempDir()
}

func runTLSBootstrapSyncConform(t *testing.T, tracePath string, wantCount int, wantLastAction, wantLastPhase string) {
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
		"-config", tlsBootstrapSyncCfgPath,
		"-trace", tracePath,
		tlsBootstrapSyncSpecPath,
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("everystate conform failed: %v\n%s", err, string(out))
	}
}

func newSyncFluxClient() *fake.Clientset {
	return fake.NewSimpleClientset(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "ark-git-internal-token", Namespace: "flux-system"},
		Data:       map[string][]byte{"username": []byte("ark-git"), "password": []byte("tok")},
	})
}

func runSyncCrashAndRecoverScenario(t *testing.T, tracePath, failAfter string, wantCount int) {
	t.Helper()
	ctx := context.Background()
	tmp := t.TempDir()
	rec := newConformRecorder(t, tracePath)
	pvcDir := filepath.Join(tmp, "pvc")
	outDir := filepath.Join(tmp, "out")
	secDir := filepath.Join(tmp, "missing-sec")
	client := newSyncFluxClient()

	sess := &SyncTraceSession{
		Recorder:   rec,
		InitKind:   "BlankSelf",
		SecretKind: "None",
	}

	if failAfter == "" {
		cfg := SyncConfig{
			SecretDir:  secDir,
			PVCDir:     pvcDir,
			OutDir:     outDir,
			NodeIP:     "192.0.2.1",
			KubeClient: client,
			Trace:      sess,
		}
		if err := SyncTLSAndFluxCA(ctx, cfg); err != nil {
			t.Fatalf("initial sync: %v", err)
		}
		if err := SyncTLSAndFluxCA(ctx, cfg); err != nil {
			t.Fatalf("idempotent sync: %v", err)
		}
	} else {
		crashErr := errors.New("crash after " + failAfter)
		if err := SyncTLSAndFluxCA(ctx, SyncConfig{
			SecretDir:  secDir,
			PVCDir:     pvcDir,
			OutDir:     outDir,
			NodeIP:     "192.0.2.1",
			KubeClient: client,
			Trace:      sess,
			afterPVCWrite: func(name string) error {
				if name == failAfter {
					return crashErr
				}
				return nil
			},
		}); !errors.Is(err, crashErr) {
			t.Fatalf("expected crashErr after %s, got %v", failAfter, err)
		}
		if err := SyncTLSAndFluxCA(ctx, SyncConfig{
			SecretDir:  secDir,
			PVCDir:     pvcDir,
			OutDir:     outDir,
			NodeIP:     "192.0.2.1",
			KubeClient: client,
			Trace:      sess,
		}); err != nil {
			t.Fatalf("recovery after %s: %v", failAfter, err)
		}
	}

	if err := sess.recordRotateNodeIP(pvcDir, false); err != nil {
		t.Fatalf("recordRotateNodeIP: %v", err)
	}
	if err := SyncTLSAndFluxCA(ctx, SyncConfig{
		SecretDir:  secDir,
		PVCDir:     pvcDir,
		OutDir:     outDir,
		NodeIP:     "192.0.2.2",
		KubeClient: client,
		Trace:      sess,
	}); err != nil {
		t.Fatalf("NodeIP change sync: %v", err)
	}
	closeConformRecorder(t, rec)
	runTLSBootstrapSyncConform(t, tracePath, wantCount, "PublishOutAndFlux", "Published")
}

func TestTLSBootstrapSyncConformFreshNormalAndIPChange(t *testing.T) {
	runSyncCrashAndRecoverScenario(
		t,
		filepath.Join(syncTraceOutDir(t), "tlsboot_01_fresh_normal_and_ip_change.ndjson"),
		"",
		21,
	)
}

func TestTLSBootstrapSyncConformCrashAfterCAKeyAndRecoverIPChange(t *testing.T) {
	runSyncCrashAndRecoverScenario(
		t,
		filepath.Join(syncTraceOutDir(t), "tlsboot_02_crash_after_cakey_and_recover_ip_change.ndjson"),
		"ca.key",
		20,
	)
}

func TestTLSBootstrapSyncConformCrashAfterCACrtAndRecoverIPChange(t *testing.T) {
	runSyncCrashAndRecoverScenario(
		t,
		filepath.Join(syncTraceOutDir(t), "tlsboot_03_crash_after_cacrt_and_recover_ip_change.ndjson"),
		"ca.crt",
		20,
	)
}

func TestTLSBootstrapSyncConformCrashAfterTLSCrtAndRecoverIPChange(t *testing.T) {
	runSyncCrashAndRecoverScenario(
		t,
		filepath.Join(syncTraceOutDir(t), "tlsboot_04_crash_after_tlscrt_and_recover_ip_change.ndjson"),
		"tls.crt",
		21,
	)
}

func TestTLSBootstrapSyncConformSyncFailureRetryBlocksPublishUntilSynced(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	tracePath := filepath.Join(syncTraceOutDir(t), "tlsboot_05_sync_failure_retry_blocks_publish_until_synced.ndjson")
	rec := newConformRecorder(t, tracePath)
	pvcDir := filepath.Join(tmp, "pvc")
	outDir := filepath.Join(tmp, "out")
	secDir := filepath.Join(tmp, "missing-sec")
	client := newSyncFluxClient()

	injectErr := false
	origSyncDir := syncDirFD
	syncDirFD = func(fd int, dir string) error {
		if injectErr && filepath.Clean(dir) == filepath.Clean(pvcDir) {
			return syscall.EINVAL
		}
		return origSyncDir(fd, dir)
	}
	t.Cleanup(func() { syncDirFD = origSyncDir })

	sess := &SyncTraceSession{
		Recorder:   rec,
		InitKind:   "BlankSelf",
		SecretKind: "None",
	}

	if err := SyncTLSAndFluxCA(ctx, SyncConfig{
		SecretDir:  secDir,
		PVCDir:     pvcDir,
		OutDir:     outDir,
		NodeIP:     "192.0.2.1",
		KubeClient: client,
		Trace:      sess,
		afterPVCWrite: func(name string) error {
			if name == "tls.key" {
				injectErr = true
			}
			return nil
		},
	}); !errors.Is(err, syscall.EINVAL) {
		t.Fatalf("run 1 expected syscall.EINVAL, got %v", err)
	}

	if err := SyncTLSAndFluxCA(ctx, SyncConfig{
		SecretDir:  secDir,
		PVCDir:     pvcDir,
		OutDir:     outDir,
		NodeIP:     "192.0.2.1",
		KubeClient: client,
		Trace:      sess,
	}); !errors.Is(err, syscall.EINVAL) {
		t.Fatalf("run 2 retry expected syscall.EINVAL, got %v", err)
	}

	injectErr = false
	if err := SyncTLSAndFluxCA(ctx, SyncConfig{
		SecretDir:  secDir,
		PVCDir:     pvcDir,
		OutDir:     outDir,
		NodeIP:     "192.0.2.1",
		KubeClient: client,
		Trace:      sess,
	}); err != nil {
		t.Fatalf("run 3 recovery failed: %v", err)
	}

	closeConformRecorder(t, rec)
	runTLSBootstrapSyncConform(t, tracePath, 16, "PublishOutAndFlux", "Published")
}

func TestTLSBootstrapSyncConformExternalKeylessPreservedAndValidReplacement(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	tracePath := filepath.Join(syncTraceOutDir(t), "tlsboot_06_external_keyless_preserved_and_valid_replacement.ndjson")
	rec := newConformRecorder(t, tracePath)
	pvcDir := filepath.Join(tmp, "pvc")
	outDir := filepath.Join(tmp, "out")
	noSecDir := filepath.Join(tmp, "no-sec")
	badSecDir := filepath.Join(tmp, "bad-sec")
	goodSecDir := filepath.Join(tmp, "good-sec")
	_ = os.MkdirAll(pvcDir, 0o700)
	_ = os.MkdirAll(badSecDir, 0o755)
	_ = os.MkdirAll(goodSecDir, 0o755)

	now := time.Now().UTC()
	caAKey, caACert, caAPEM, _ := makeCustomCA(t, "ext-a", now, nil)
	leafAPEM, leafAKeyPEM := makeLeafWithWindowAndIP(t, caAKey, caACert, caAPEM, now.Add(-24*time.Hour), now.Add(90*24*time.Hour), "192.0.2.1")
	_ = os.WriteFile(filepath.Join(pvcDir, "ca.crt"), caAPEM, 0o644)
	_ = os.WriteFile(filepath.Join(pvcDir, "tls.crt"), leafAPEM, 0o644)
	_ = os.WriteFile(filepath.Join(pvcDir, "tls.key"), leafAKeyPEM, 0o600)

	_, _, badCAPEM, badCAKeyPEM := makeCustomCA(t, "bad-dns-ca", now, func(c *x509.Certificate) {
		c.PermittedDNSDomainsCritical = true
		c.PermittedDNSDomains = []string{".example.org"}
	})
	_ = os.WriteFile(filepath.Join(badSecDir, "ca.crt"), badCAPEM, 0o644)
	_ = os.WriteFile(filepath.Join(badSecDir, "ca.key"), badCAKeyPEM, 0o600)

	caBKey, caBCert, caBPEM, _ := makeCustomCA(t, "ext-b", now, nil)
	leafBPEM, leafBKeyPEM := makeLeafWithWindowAndIP(t, caBKey, caBCert, caBPEM, now.Add(-24*time.Hour), now.Add(90*24*time.Hour), "192.0.2.2")
	_ = os.WriteFile(filepath.Join(goodSecDir, "ca.crt"), caBPEM, 0o644)
	_ = os.WriteFile(filepath.Join(goodSecDir, "tls.crt"), leafBPEM, 0o644)
	_ = os.WriteFile(filepath.Join(goodSecDir, "tls.key"), leafBKeyPEM, 0o600)

	extA := map[string][32]byte{
		"ca.crt":  sha256.Sum256(caAPEM),
		"tls.crt": sha256.Sum256(leafAPEM),
		"tls.key": sha256.Sum256(leafAKeyPEM),
	}
	extB := map[string][32]byte{
		"ca.crt":  sha256.Sum256(caBPEM),
		"tls.crt": sha256.Sum256(leafBPEM),
		"tls.key": sha256.Sum256(leafBKeyPEM),
	}

	client := newSyncFluxClient()
	sess := &SyncTraceSession{
		Recorder:     rec,
		InitKind:     "ExternalKeyless",
		SecretKind:   "None",
		ExtABaseline: extA,
		ExtBBaseline: extB,
		leafPhase:    "Stale",
	}

	if err := SyncTLSAndFluxCA(ctx, SyncConfig{
		SecretDir:  noSecDir,
		PVCDir:     pvcDir,
		OutDir:     outDir,
		NodeIP:     "192.0.2.2",
		KubeClient: client,
		Now:        func() time.Time { return now },
		Trace:      sess,
	}); !errors.Is(err, ErrCAKeyRequiredForReissue) {
		t.Fatalf("missing secret expected ErrCAKeyRequiredForReissue, got %v", err)
	}

	if err := sess.recordSwitchSecret(pvcDir, "BadReplacement"); err != nil {
		t.Fatalf("recordSwitchSecret BadReplacement: %v", err)
	}
	if err := SyncTLSAndFluxCA(ctx, SyncConfig{
		SecretDir:  badSecDir,
		PVCDir:     pvcDir,
		OutDir:     outDir,
		NodeIP:     "192.0.2.2",
		KubeClient: client,
		Now:        func() time.Time { return now },
		Trace:      sess,
	}); !errors.Is(err, ErrCAKeyRequiredForReissue) {
		t.Fatalf("bad replacement expected ErrCAKeyRequiredForReissue, got %v", err)
	}

	if err := sess.recordSwitchSecret(pvcDir, "ValidKeylessB"); err != nil {
		t.Fatalf("recordSwitchSecret ValidKeylessB: %v", err)
	}
	if err := SyncTLSAndFluxCA(ctx, SyncConfig{
		SecretDir:  goodSecDir,
		PVCDir:     pvcDir,
		OutDir:     outDir,
		NodeIP:     "192.0.2.2",
		KubeClient: client,
		Now:        func() time.Time { return now },
		Trace:      sess,
	}); err != nil {
		t.Fatalf("valid keyless replacement failed: %v", err)
	}

	closeConformRecorder(t, rec)
	runTLSBootstrapSyncConform(t, tracePath, 14, "PublishOutAndFlux", "Published")
}

func TestTLSBootstrapSyncConformOutDirConflictBlocksBeforePVCAndRecovers(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	tracePath := filepath.Join(syncTraceOutDir(t), "tlsboot_07_outdir_conflict_blocks_before_pvc_and_recovers.ndjson")
	rec := newConformRecorder(t, tracePath)
	pvcDir := filepath.Join(tmp, "pvc")
	outDir := filepath.Join(tmp, "out")
	secDir := filepath.Join(tmp, "missing-sec")
	client := newSyncFluxClient()

	sess := &SyncTraceSession{
		Recorder:   rec,
		InitKind:   "BlankSelf",
		SecretKind: "None",
	}

	if err := SyncTLSAndFluxCA(ctx, SyncConfig{
		SecretDir:  secDir,
		PVCDir:     pvcDir,
		OutDir:     outDir,
		NodeIP:     "192.0.2.1",
		KubeClient: client,
		Trace:      sess,
	}); err != nil {
		t.Fatalf("initial sync failed: %v", err)
	}

	if err := sess.recordRotateNodeIP(pvcDir, true); err != nil {
		t.Fatalf("recordRotateNodeIP: %v", err)
	}
	extraLink := filepath.Join(tmp, "extra-out-tls-key")
	if err := os.Link(filepath.Join(outDir, "tls.key"), extraLink); err != nil {
		t.Fatalf("link out tls.key: %v", err)
	}

	if err := SyncTLSAndFluxCA(ctx, SyncConfig{
		SecretDir:  secDir,
		PVCDir:     pvcDir,
		OutDir:     outDir,
		NodeIP:     "192.0.2.2",
		KubeClient: client,
		Trace:      sess,
	}); !errors.Is(err, ErrTLSMigrationConflict) {
		t.Fatalf("expected ErrTLSMigrationConflict on OutDir hardlink, got %v", err)
	}

	if err := os.Remove(extraLink); err != nil {
		t.Fatalf("remove extraLink: %v", err)
	}
	if err := sess.recordClearOutConflict(pvcDir); err != nil {
		t.Fatalf("recordClearOutConflict: %v", err)
	}

	if err := SyncTLSAndFluxCA(ctx, SyncConfig{
		SecretDir:  secDir,
		PVCDir:     pvcDir,
		OutDir:     outDir,
		NodeIP:     "192.0.2.2",
		KubeClient: client,
		Trace:      sess,
	}); err != nil {
		t.Fatalf("recovery after clearing OutDir conflict failed: %v", err)
	}

	closeConformRecorder(t, rec)
	runTLSBootstrapSyncConform(t, tracePath, 19, "PublishOutAndFlux", "Published")
}

func TestTLSBootstrapSyncConformNegativeViolationRejected(t *testing.T) {
	tmp := t.TempDir()
	tracePath := filepath.Join(tmp, "tlsboot_invalid.ndjson")
	rec := newConformRecorder(t, tracePath)
	pvcMap := map[string]string{"ca_key": "Absent", "ca_crt": "Absent", "tls_crt": "Absent", "tls_key": "Absent"}
	if err := rec.Record(trace.Observation{
		State: map[string]any{
			"initKind":         "BlankSelf",
			"phase":            "Idle",
			"pvc":              pvcMap,
			"pvcSynced":        false,
			"caKeyDurable":     false,
			"caCrtDurable":     false,
			"leafPhase":        "None",
			"secretKind":       "None",
			"outConflict":      false,
			"outPublished":     "None",
			"fluxCA":           "None",
			"ipRotations":      0,
			"pvcLeafGen":       0,
			"outLeafGen":       0,
			"initPVC":          pvcMap,
			"prevPhase":        "Idle",
			"prevPVC":          pvcMap,
			"prevOutPublished": "None",
			"prevFluxCA":       "None",
			"prevOutLeafGen":   0,
			"prevPVCSynced":    false,
			"prevCAKeyDurable": false,
			"prevCACrtDurable": false,
			"prevLeafPhase":    "None",
		},
	}); err != nil {
		t.Fatalf("record init observation: %v", err)
	}
	if err := rec.Record(trace.Observation{
		Action: "PublishOutAndFlux",
		State: map[string]any{
			"initKind":         "BlankSelf",
			"phase":            "Published",
			"pvc":              map[string]string{"ca_key": "Absent", "ca_crt": "Self", "tls_crt": "Self", "tls_key": "Self"},
			"pvcSynced":        false,
			"caKeyDurable":     false,
			"caCrtDurable":     false,
			"leafPhase":        "PairValid",
			"secretKind":       "None",
			"outConflict":      false,
			"outPublished":     "Self",
			"fluxCA":           "Self",
			"ipRotations":      0,
			"pvcLeafGen":       1,
			"outLeafGen":       1,
			"initPVC":          pvcMap,
			"prevPhase":        "Idle",
			"prevPVC":          pvcMap,
			"prevOutPublished": "None",
			"prevFluxCA":       "None",
			"prevOutLeafGen":   0,
			"prevPVCSynced":    false,
			"prevCAKeyDurable": false,
			"prevCACrtDurable": false,
			"prevLeafPhase":    "None",
		},
	}); err != nil {
		t.Fatalf("record invalid observation: %v", err)
	}
	closeConformRecorder(t, rec)

	cmd := exec.Command(
		"everystate", "conform",
		"-config", tlsBootstrapSyncCfgPath,
		"-trace", tracePath,
		tlsBootstrapSyncSpecPath,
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
