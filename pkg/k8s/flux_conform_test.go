package k8s

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ark-cloud-os/ark-control-plane/pkg/trace"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"
)

const (
	fluxWebhookRefreshSpecPath = "../../../ark-planning/specs/tla/FluxWebhookRefresh.tla"
	fluxWebhookRefreshCfgPath  = "../../../ark-planning/specs/tla/FluxWebhookRefresh.cfg"
)

func fluxTraceOutDir(t *testing.T) string {
	t.Helper()
	if d := strings.TrimSpace(os.Getenv("ARK_EXPORT_FLUX_TRACES_DIR")); d != "" {
		return d
	}
	return t.TempDir()
}

func runFluxWebhookConform(t *testing.T, tracePath string, wantCount int, wantLastAction string, forbiddenSecrets ...string) []trace.Observation {
	t.Helper()
	raw, err := os.ReadFile(tracePath)
	if err != nil {
		t.Fatalf("read trace %s: %v", tracePath, err)
	}
	traceText := string(raw)
	for _, secret := range forbiddenSecrets {
		if secret != "" && strings.Contains(traceText, secret) {
			t.Fatalf("trace %s contains forbidden raw secret %q", tracePath, secret)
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
		t.Fatalf("trace %s observation count = %d, want %d\n%s", tracePath, len(observations), wantCount, traceText)
	}
	if last := observations[len(observations)-1]; last.Action != wantLastAction {
		t.Fatalf("trace %s last action = %q, want %q", tracePath, last.Action, wantLastAction)
	}

	cmd := exec.Command(
		"everystate", "conform",
		"-config", fluxWebhookRefreshCfgPath,
		"-trace", tracePath,
		fluxWebhookRefreshSpecPath,
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("everystate conform %s failed: %v\n%s", tracePath, err, string(out))
	}
	return observations
}

func newFluxReceiverObj(path string) []byte {
	raw, _ := json.Marshal(map[string]any{
		"apiVersion": "notification.toolkit.fluxcd.io/v1",
		"kind":       "Receiver",
		"metadata":   map[string]any{"name": "ark-tenant-webhook", "namespace": "flux-system"},
		"status":     map[string]any{"webhookPath": path},
	})
	return raw
}

func TestFluxWebhookRefreshConformAllScenarios(t *testing.T) {
	outDir := fluxTraceOutDir(t)
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}

	t.Run("flux_01_late_response_reordering", func(t *testing.T) {
		tracePath := filepath.Join(outDir, "flux_01_late_response_reordering.ndjson")
		rec, err := trace.NewFileRecorder(tracePath)
		if err != nil {
			t.Fatalf("NewFileRecorder: %v", err)
		}
		defer rec.Close()

		var mu sync.Mutex
		var getCount int
		var patchCount int
		var postPaths []string
		get1Started := make(chan struct{})
		releaseGet1 := make(chan struct{})

		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			postPaths = append(postPaths, r.URL.Path)
			mu.Unlock()
			if r.URL.Path == "/hook/old" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusAccepted)
		}))
		defer ts.Close()

		var notifier *FluxNotifier
		apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if r.Method == http.MethodPatch {
				mu.Lock()
				patchCount++
				mu.Unlock()
				_, _ = w.Write([]byte(`{"apiVersion":"v1","kind":"Status","status":"Success"}`))
				return
			}
			if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/receivers/ark-tenant-webhook") {
				mu.Lock()
				getCount++
				callNum := getCount
				mu.Unlock()
				if callNum == 1 {
					close(get1Started)
					<-releaseGet1
					_, _ = w.Write(newFluxReceiverObj("/hook/old"))
					return
				}
				notifier.RecordTraceReceiverRotation()
				_, _ = w.Write(newFluxReceiverObj("/hook/new"))
				return
			}
			_, _ = w.Write([]byte(`{"apiVersion":"v1","kind":"Status","status":"Success"}`))
		}))
		defer apiSrv.Close()

		restDyn, err := dynamic.NewForConfig(&rest.Config{Host: apiSrv.URL})
		if err != nil {
			t.Fatalf("dynamic.NewForConfig: %v", err)
		}
		notifier = NewFluxNotifier("", "sec").WithKubernetesClient(restDyn, "flux-system", ts.URL, "ark-tenant-webhook")
		if err := notifier.AttachFluxTraceRecorder(rec, "/hook/old", "/hook/new"); err != nil {
			t.Fatalf("AttachFluxTraceRecorder: %v", err)
		}

		err1Ch := make(chan error, 1)
		go func() {
			err1Ch <- notifier.Notify(WithFluxTraceCaller(context.Background(), "c1"), "rev-1", "prod-core", []string{"tenants/prod-core/vm1.yaml"})
		}()

		<-get1Started
		if err := notifier.Notify(WithFluxTraceCaller(context.Background(), "c2"), "rev-2", "prod-core", []string{"tenants/prod-core/vm2.yaml"}); err != nil {
			t.Fatalf("c2 Notify: %v", err)
		}
		close(releaseGet1)
		if err := <-err1Ch; err != nil {
			t.Fatalf("c1 Notify: %v", err)
		}
		_ = rec.Close()

		runFluxWebhookConform(t, tracePath, 16, "FinishNotify", "/hook/old", "/hook/new", ts.URL)
		if cached, gen := notifier.CachedWebhookPath(); cached != "/hook/new" || gen != 1 {
			t.Fatalf("CachedWebhookPath = (%q, %d), want (/hook/new, 1)", cached, gen)
		}
		mu.Lock()
		defer mu.Unlock()
		if patchCount != 4 || getCount != 2 || len(postPaths) != 3 {
			t.Fatalf("unexpected counts: patches=%d gets=%d posts=%v", patchCount, getCount, postPaths)
		}
	})

	t.Run("flux_02_path_rotation_404_single_retry", func(t *testing.T) {
		tracePath := filepath.Join(outDir, "flux_02_path_rotation_404_single_retry.ndjson")
		rec, err := trace.NewFileRecorder(tracePath)
		if err != nil {
			t.Fatalf("NewFileRecorder: %v", err)
		}
		defer rec.Close()

		var mu sync.Mutex
		var receiverPath = "/hook/rot-old"
		var getCount, patchCount, postCount int

		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			postCount++
			cur := receiverPath
			mu.Unlock()
			if r.URL.Path != cur {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusAccepted)
		}))
		defer ts.Close()

		apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if r.Method == http.MethodPatch {
				mu.Lock()
				patchCount++
				mu.Unlock()
				_, _ = w.Write([]byte(`{"apiVersion":"v1","kind":"Status","status":"Success"}`))
				return
			}
			if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/receivers/ark-tenant-webhook") {
				mu.Lock()
				getCount++
				p := receiverPath
				mu.Unlock()
				_, _ = w.Write(newFluxReceiverObj(p))
				return
			}
			_, _ = w.Write([]byte(`{"apiVersion":"v1","kind":"Status","status":"Success"}`))
		}))
		defer apiSrv.Close()

		restDyn, err := dynamic.NewForConfig(&rest.Config{Host: apiSrv.URL})
		if err != nil {
			t.Fatalf("dynamic.NewForConfig: %v", err)
		}
		notifier := NewFluxNotifier("", "sec").WithKubernetesClient(restDyn, "flux-system", ts.URL, "ark-tenant-webhook")
		if err := notifier.AttachFluxTraceRecorder(rec, "/hook/rot-old", "/hook/rot-new"); err != nil {
			t.Fatalf("AttachFluxTraceRecorder: %v", err)
		}

		if err := notifier.Notify(WithFluxTraceCaller(context.Background(), "c1"), "rev-1", "prod-core", []string{"tenants/prod-core/vm1.yaml"}); err != nil {
			t.Fatalf("c1 Notify: %v", err)
		}
		mu.Lock()
		receiverPath = "/hook/rot-new"
		mu.Unlock()
		notifier.RecordTraceReceiverRotation()
		if err := notifier.Notify(WithFluxTraceCaller(context.Background(), "c2"), "rev-2", "prod-core", []string{"tenants/prod-core/vm2.yaml"}); err != nil {
			t.Fatalf("c2 Notify: %v", err)
		}
		_ = rec.Close()

		runFluxWebhookConform(t, tracePath, 16, "FinishNotify", "/hook/rot-old", "/hook/rot-new", ts.URL)
		if cached, gen := notifier.CachedWebhookPath(); cached != "/hook/rot-new" || gen != 3 {
			t.Fatalf("CachedWebhookPath = (%q, %d), want (/hook/rot-new, 3)", cached, gen)
		}
		mu.Lock()
		defer mu.Unlock()
		if patchCount != 4 || getCount != 2 || postCount != 3 {
			t.Fatalf("unexpected counts: patches=%d gets=%d posts=%d", patchCount, getCount, postCount)
		}
	})

	t.Run("flux_03_double_404_failure", func(t *testing.T) {
		tracePath := filepath.Join(outDir, "flux_03_double_404_failure.ndjson")
		rec, err := trace.NewFileRecorder(tracePath)
		if err != nil {
			t.Fatalf("NewFileRecorder: %v", err)
		}
		defer rec.Close()

		var mu sync.Mutex
		var failPatch bool
		var getCount, postCount int

		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			mu.Lock()
			postCount++
			mu.Unlock()
			w.WriteHeader(http.StatusNotFound)
		}))
		defer ts.Close()

		var notifier *FluxNotifier
		apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if r.Method == http.MethodPatch {
				mu.Lock()
				fp := failPatch
				mu.Unlock()
				if fp {
					w.WriteHeader(http.StatusInternalServerError)
					_, _ = w.Write([]byte(`{"apiVersion":"v1","kind":"Status","status":"Failure","code":500}`))
					return
				}
				_, _ = w.Write([]byte(`{"apiVersion":"v1","kind":"Status","status":"Success"}`))
				return
			}
			if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/receivers/ark-tenant-webhook") {
				mu.Lock()
				getCount++
				callNum := getCount
				mu.Unlock()
				p := "/hook/d404-old"
				if callNum > 1 {
					notifier.RecordTraceReceiverRotation()
					p = "/hook/d404-new"
				}
				_, _ = w.Write(newFluxReceiverObj(p))
				return
			}
			_, _ = w.Write([]byte(`{"apiVersion":"v1","kind":"Status","status":"Success"}`))
		}))
		defer apiSrv.Close()

		restDyn, err := dynamic.NewForConfig(&rest.Config{Host: apiSrv.URL})
		if err != nil {
			t.Fatalf("dynamic.NewForConfig: %v", err)
		}
		notifier = NewFluxNotifier("", "sec").
			WithKubernetesClient(restDyn, "flux-system", ts.URL, "ark-tenant-webhook").
			WithWarnLogger(func(_ string, _ ...any) {})
		if err := notifier.AttachFluxTraceRecorder(rec, "/hook/d404-old", "/hook/d404-new"); err != nil {
			t.Fatalf("AttachFluxTraceRecorder: %v", err)
		}

		mu.Lock()
		failPatch = true
		mu.Unlock()
		if err := notifier.Notify(WithFluxTraceCaller(context.Background(), "c1"), "rev-1", "prod-core", []string{"tenants/prod-core/vm1.yaml"}); err == nil {
			t.Fatal("c1 expected joined error on patch fail + double 404")
		}
		mu.Lock()
		failPatch = false
		mu.Unlock()
		if err := notifier.Notify(WithFluxTraceCaller(context.Background(), "c2"), "rev-2", "prod-core", []string{"tenants/prod-core/vm2.yaml"}); err != nil {
			t.Fatalf("c2 expected nil with warning on patch ok + double 404, got %v", err)
		}
		_ = rec.Close()

		runFluxWebhookConform(t, tracePath, 19, "FinishNotify", "/hook/d404-old", "/hook/d404-new", ts.URL)
		mu.Lock()
		defer mu.Unlock()
		if getCount != 3 || postCount != 4 {
			t.Fatalf("unexpected counts: gets=%d posts=%d", getCount, postCount)
		}
	})

	t.Run("flux_04_dual_path_failure_redacted", func(t *testing.T) {
		tracePath := filepath.Join(outDir, "flux_04_dual_path_failure_redacted.ndjson")
		rec, err := trace.NewFileRecorder(tracePath)
		if err != nil {
			t.Fatalf("NewFileRecorder: %v", err)
		}
		defer rec.Close()

		closedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
		closedURL := closedSrv.URL
		closedSrv.Close()

		var mu sync.Mutex
		var failSecondPatch bool
		apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if r.Method == http.MethodPatch {
				mu.Lock()
				fail := failSecondPatch && strings.Contains(r.URL.Path, "/kustomizations/ark-tenants")
				mu.Unlock()
				if fail {
					w.WriteHeader(http.StatusInternalServerError)
					_, _ = w.Write([]byte(`{"apiVersion":"v1","kind":"Status","status":"Failure","code":500}`))
					return
				}
				_, _ = w.Write([]byte(`{"apiVersion":"v1","kind":"Status","status":"Success"}`))
				return
			}
			if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/receivers/ark-tenant-webhook") {
				_, _ = w.Write(newFluxReceiverObj("/hook/closed-dyn"))
				return
			}
			_, _ = w.Write([]byte(`{"apiVersion":"v1","kind":"Status","status":"Success"}`))
		}))
		defer apiSrv.Close()

		restDyn, err := dynamic.NewForConfig(&rest.Config{Host: apiSrv.URL})
		if err != nil {
			t.Fatalf("dynamic.NewForConfig: %v", err)
		}
		notifier := NewFluxNotifier("", "sec").
			WithKubernetesClient(restDyn, "flux-system", closedURL, "ark-tenant-webhook").
			WithWarnLogger(func(_ string, _ ...any) {})
		if err := notifier.AttachFluxTraceRecorder(rec, "/hook/closed-dyn", ""); err != nil {
			t.Fatalf("AttachFluxTraceRecorder: %v", err)
		}

		mu.Lock()
		failSecondPatch = true
		mu.Unlock()
		if err := notifier.Notify(WithFluxTraceCaller(context.Background(), "c1"), "rev-1", "prod-core", []string{"tenants/prod-core/vm1.yaml"}); err == nil {
			t.Fatal("c1 expected joined error")
		}
		mu.Lock()
		failSecondPatch = false
		mu.Unlock()
		if err := notifier.Notify(WithFluxTraceCaller(context.Background(), "c2"), "rev-2", "prod-core", []string{"tenants/prod-core/vm2.yaml"}); err != nil {
			t.Fatalf("c2 expected nil with redacted warning, got %v", err)
		}
		_ = rec.Close()

		runFluxWebhookConform(t, tracePath, 12, "FinishNotify", "/hook/closed-dyn", closedURL)
	})

	t.Run("flux_05_core_only_skip", func(t *testing.T) {
		tracePath := filepath.Join(outDir, "flux_05_core_only_skip.ndjson")
		rec, err := trace.NewFileRecorder(tracePath)
		if err != nil {
			t.Fatalf("NewFileRecorder: %v", err)
		}
		defer rec.Close()

		var hits int
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			hits++
			w.WriteHeader(http.StatusAccepted)
		}))
		defer ts.Close()
		apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			hits++
			w.WriteHeader(http.StatusOK)
		}))
		defer apiSrv.Close()

		restDyn, err := dynamic.NewForConfig(&rest.Config{Host: apiSrv.URL})
		if err != nil {
			t.Fatalf("dynamic.NewForConfig: %v", err)
		}
		notifier := NewFluxNotifier("", "sec").WithKubernetesClient(restDyn, "flux-system", ts.URL, "ark-tenant-webhook")
		if err := notifier.AttachFluxTraceRecorder(rec, "", ""); err != nil {
			t.Fatalf("AttachFluxTraceRecorder: %v", err)
		}

		if err := notifier.Notify(WithFluxTraceCaller(context.Background(), "c1"), "rev-1", "system", []string{"core/system-release.yaml"}); err != nil {
			t.Fatalf("c1 core skip: %v", err)
		}
		if err := notifier.Notify(WithFluxTraceCaller(context.Background(), "c2"), "rev-2", "system", []string{"/core/bootstrap.yaml", "core/certs.yaml"}); err != nil {
			t.Fatalf("c2 core skip: %v", err)
		}
		_ = rec.Close()

		if hits != 0 {
			t.Fatalf("core-only skip touched Flux %d times", hits)
		}
		runFluxWebhookConform(t, tracePath, 3, "StartCoreOnlySkip")
	})

	t.Run("flux_06_primary_slow_fail_secondary_ok", func(t *testing.T) {
		tracePath := filepath.Join(outDir, "flux_06_primary_slow_fail_secondary_ok.ndjson")
		rec, err := trace.NewFileRecorder(tracePath)
		if err != nil {
			t.Fatalf("NewFileRecorder: %v", err)
		}
		defer rec.Close()

		var mu sync.Mutex
		var slowFirstPatch = true
		var postCount int
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			mu.Lock()
			postCount++
			mu.Unlock()
			w.WriteHeader(http.StatusAccepted)
		}))
		defer ts.Close()

		apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if r.Method == http.MethodPatch {
				mu.Lock()
				isSlow := slowFirstPatch
				mu.Unlock()
				if isSlow && strings.Contains(r.URL.Path, "/gitrepositories/ark-state-git") {
					select {
					case <-r.Context().Done():
					case <-time.After(500 * time.Millisecond):
					}
					w.WriteHeader(http.StatusGatewayTimeout)
					return
				}
				if !isSlow && strings.Contains(r.URL.Path, "/kustomizations/ark-tenants") {
					w.WriteHeader(http.StatusServiceUnavailable)
					_, _ = w.Write([]byte(`{"apiVersion":"v1","kind":"Status","status":"Failure","code":503}`))
					return
				}
				_, _ = w.Write([]byte(`{"apiVersion":"v1","kind":"Status","status":"Success"}`))
				return
			}
			if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/receivers/ark-tenant-webhook") {
				_, _ = w.Write(newFluxReceiverObj("/hook/slow-primary-ok"))
				return
			}
			_, _ = w.Write([]byte(`{"apiVersion":"v1","kind":"Status","status":"Success"}`))
		}))
		defer apiSrv.Close()

		restDyn, err := dynamic.NewForConfig(&rest.Config{Host: apiSrv.URL})
		if err != nil {
			t.Fatalf("dynamic.NewForConfig: %v", err)
		}
		notifier := NewFluxNotifier("", "sec").
			WithKubernetesClient(restDyn, "flux-system", ts.URL, "ark-tenant-webhook").
			WithPrimaryTimeout(50 * time.Millisecond).
			WithWarnLogger(func(_ string, _ ...any) {})
		if err := notifier.AttachFluxTraceRecorder(rec, "/hook/slow-primary-ok", ""); err != nil {
			t.Fatalf("AttachFluxTraceRecorder: %v", err)
		}

		c1Ctx, c1Cancel := context.WithTimeout(WithFluxTraceCaller(context.Background(), "c1"), 400*time.Millisecond)
		defer c1Cancel()
		if err := notifier.Notify(c1Ctx, "rev-1", "prod-core", []string{"tenants/prod-core/vm1.yaml"}); err != nil {
			t.Fatalf("c1 slow primary should succeed via secondary webhook, got %v", err)
		}
		mu.Lock()
		slowFirstPatch = false
		mu.Unlock()
		if err := notifier.Notify(WithFluxTraceCaller(context.Background(), "c2"), "rev-2", "prod-core", []string{"tenants/prod-core/vm2.yaml"}); err != nil {
			t.Fatalf("c2 patch fail should succeed via cached secondary webhook, got %v", err)
		}
		_ = rec.Close()

		runFluxWebhookConform(t, tracePath, 12, "FinishNotify", "/hook/slow-primary-ok", ts.URL)
		mu.Lock()
		defer mu.Unlock()
		if postCount != 2 {
			t.Fatalf("expected 2 webhook POSTs, got %d", postCount)
		}
	})

	t.Run("flux_07_static_webhook_redaction_dual_path", func(t *testing.T) {
		tracePath := filepath.Join(outDir, "flux_07_static_webhook_redaction_dual_path.ndjson")
		rec, err := trace.NewFileRecorder(tracePath)
		if err != nil {
			t.Fatalf("NewFileRecorder: %v", err)
		}
		defer rec.Close()

		closedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
		closedStaticURL := closedSrv.URL + "/hook/static-secret"
		closedSrv.Close()

		static404Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusNotFound)
		}))
		defer static404Srv.Close()

		var mu sync.Mutex
		var failPatch bool
		var receiverGets int
		apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if r.Method == http.MethodGet {
				mu.Lock()
				receiverGets++
				mu.Unlock()
			}
			if r.Method == http.MethodPatch {
				mu.Lock()
				fp := failPatch
				mu.Unlock()
				if fp {
					w.WriteHeader(http.StatusInternalServerError)
					_, _ = w.Write([]byte(`{"apiVersion":"v1","kind":"Status","status":"Failure","code":500}`))
					return
				}
			}
			_, _ = w.Write([]byte(`{"apiVersion":"v1","kind":"Status","status":"Success"}`))
		}))
		defer apiSrv.Close()

		restDyn, err := dynamic.NewForConfig(&rest.Config{Host: apiSrv.URL})
		if err != nil {
			t.Fatalf("dynamic.NewForConfig: %v", err)
		}
		notifier := NewFluxNotifier(closedStaticURL, "sec").
			WithKubernetesClient(restDyn, "flux-system", "", "").
			WithWarnLogger(func(_ string, _ ...any) {})
		if err := notifier.AttachFluxTraceRecorder(rec, "", "", closedStaticURL, static404Srv.URL); err != nil {
			t.Fatalf("AttachFluxTraceRecorder: %v", err)
		}

		if err := notifier.Notify(WithFluxTraceCaller(context.Background(), "c1"), "rev-1", "prod-core", []string{"tenants/prod-core/vm1.yaml"}); err != nil {
			t.Fatalf("c1 static patch-ok: %v", err)
		}
		notifier.mu.Lock()
		notifier.webhookURL = static404Srv.URL + "/hook/static-secret"
		notifier.mu.Unlock()
		mu.Lock()
		failPatch = true
		mu.Unlock()
		err2 := notifier.Notify(WithFluxTraceCaller(context.Background(), "c2"), "rev-2", "prod-core", []string{"tenants/prod-core/vm2.yaml"})
		if err2 == nil {
			t.Fatal("c2 static patch-fail + 404 expected error")
		}
		var statusErr *FluxWebhookStatusError
		if !errors.As(err2, &statusErr) || statusErr.StatusCode != http.StatusNotFound {
			t.Fatalf("c2 expected FluxWebhookStatusError(404), got %v", err2)
		}
		_ = rec.Close()

		runFluxWebhookConform(t, tracePath, 11, "FinishNotify", "static-secret", closedStaticURL, static404Srv.URL)
		mu.Lock()
		defer mu.Unlock()
		if receiverGets != 0 {
			t.Fatalf("static mode must execute 0 Receiver GETs, got %d", receiverGets)
		}
	})
}

func TestFluxWebhookRefreshConformNegativeLeakAndStaleOverwriteRejected(t *testing.T) {
	refRaw, err := os.ReadFile("../../../ark-planning/specs/tla/traces/flux_01_late_response_reordering.ndjson")
	if err != nil {
		t.Fatalf("read baseline trace: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(refRaw)), "\n")
	if len(lines) < 12 {
		t.Fatalf("unexpected short baseline trace: %d", len(lines))
	}

	staleDir := t.TempDir()
	var obs trace.Observation
	if err := json.Unmarshal([]byte(lines[11]), &obs); err != nil {
		t.Fatalf("unmarshal obs 12: %v", err)
	}
	obs.Action = "CompleteGetStore"
	obs.State["cachedPath"] = "h1"
	mutLine, err := json.Marshal(obs)
	if err != nil {
		t.Fatalf("marshal mutated obs: %v", err)
	}
	mutatedStale := append([]string(nil), lines[:11]...)
	mutatedStale = append(mutatedStale, string(mutLine))
	mutatedStale = append(mutatedStale, lines[12:]...)
	stalePath := filepath.Join(staleDir, "neg_stale.ndjson")
	if err := os.WriteFile(stalePath, []byte(strings.Join(mutatedStale, "\n")+"\n"), 0o600); err != nil {
		t.Fatalf("write stale trace: %v", err)
	}
	if out, err := exec.Command("everystate", "conform", "-config", fluxWebhookRefreshCfgPath, "-trace", stalePath, fluxWebhookRefreshSpecPath).CombinedOutput(); err == nil {
		t.Fatalf("expected everystate conform to reject stale cache overwrite:\n%s", string(out))
	}

	leakRaw, err := os.ReadFile("../../../ark-planning/specs/tla/traces/flux_07_static_webhook_redaction_dual_path.ndjson")
	if err != nil {
		t.Fatalf("read flux_07 trace: %v", err)
	}
	leakLines := strings.Split(strings.TrimSpace(string(leakRaw)), "\n")
	var leakObs trace.Observation
	if err := json.Unmarshal([]byte(leakLines[4]), &leakObs); err != nil {
		t.Fatalf("unmarshal obs 5: %v", err)
	}
	lastSecErr, _ := leakObs.State["lastSecErr"].(map[string]any)
	lastSecErr["c1"] = "raw_url_static"
	leakObs.State["lastSecErr"] = lastSecErr
	leakLine, err := json.Marshal(leakObs)
	if err != nil {
		t.Fatalf("marshal leak obs: %v", err)
	}
	leakTrace := append([]string(nil), leakLines[:4]...)
	leakTrace = append(leakTrace, string(leakLine))
	leakTrace = append(leakTrace, leakLines[5:]...)
	leakPath := filepath.Join(staleDir, "neg_leak.ndjson")
	if err := os.WriteFile(leakPath, []byte(strings.Join(leakTrace, "\n")+"\n"), 0o600); err != nil {
		t.Fatalf("write leak trace: %v", err)
	}
	if out, err := exec.Command("everystate", "conform", "-config", fluxWebhookRefreshCfgPath, "-trace", leakPath, fluxWebhookRefreshSpecPath).CombinedOutput(); err == nil {
		t.Fatalf("expected everystate conform to reject raw secret leak:\n%s", string(out))
	}
}
