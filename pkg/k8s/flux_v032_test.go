package k8s

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"
)

func assertValidFluxMergePatchPayload(t *testing.T, raw []byte) {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal PATCH payload %q: %v", string(raw), err)
	}
	meta, _ := doc["metadata"].(map[string]any)
	anns, _ := meta["annotations"].(map[string]any)
	ts, _ := anns["reconcile.fluxcd.io/requestedAt"].(string)
	if _, err := time.Parse(time.RFC3339Nano, ts); err != nil {
		t.Fatalf("expected RFC3339Nano requestedAt annotation, got %q (%v)", ts, err)
	}
}

func TestFluxNotifierDualPathCoreSkipAndWebhookPathRefresh(t *testing.T) {
	var mu sync.Mutex
	var patchOrder []string
	var webhookHits []string
	var receiverGets int
	var initialWebhookCalls int

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		webhookHits = append(webhookHits, r.URL.Path)
		if r.URL.Path == "/hook/initial-hash" {
			initialWebhookCalls++
			if initialWebhookCalls == 2 {
				w.WriteHeader(http.StatusNotFound)
				return
			}
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer ts.Close()

	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		raw, _ := io.ReadAll(r.Body)
		if r.Method == http.MethodPatch {
			assertValidFluxMergePatchPayload(t, raw)
		}
		mu.Lock()
		if r.Method == http.MethodPatch {
			patchOrder = append(patchOrder, r.URL.Path)
		}
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/receivers/ark-tenant-webhook") {
			receiverGets++
			p := "/hook/initial-hash"
			if receiverGets > 1 {
				p = "/hook/refreshed-hash"
			}
			mu.Unlock()
			respObj, _ := json.Marshal(map[string]any{
				"apiVersion": "notification.toolkit.fluxcd.io/v1",
				"kind":       "Receiver",
				"metadata":   map[string]any{"name": "ark-tenant-webhook", "namespace": "flux-system"},
				"status":     map[string]any{"webhookPath": p},
			})
			_, _ = w.Write(respObj)
			return
		}
		mu.Unlock()
		_, _ = w.Write([]byte(`{"apiVersion":"v1","kind":"Status","status":"Success"}`))
	}))
	defer apiSrv.Close()

	restDyn, err := dynamic.NewForConfig(&rest.Config{Host: apiSrv.URL})
	if err != nil {
		t.Fatalf("dynamic.NewForConfig: %v", err)
	}

	notifier := NewFluxNotifier("", "sec").WithKubernetesClient(restDyn, "flux-system", ts.URL, "ark-tenant-webhook")

	for _, skipPaths := range [][]string{
		{"core/system-release.yaml"},
		{"/core/bootstrap.yaml", "  core/certs.yaml  ", ""},
	} {
		if err := notifier.Notify(context.Background(), "rev-core", "system", skipPaths); err != nil {
			t.Fatalf("Notify core-only %v: %v", skipPaths, err)
		}
	}
	mu.Lock()
	if len(patchOrder) != 0 || len(webhookHits) != 0 || receiverGets != 0 {
		t.Fatalf("core-only commit must trigger 0 Flux calls, got patches=%v gets=%d posts=%v", patchOrder, receiverGets, webhookHits)
	}
	mu.Unlock()

	for idx, nonSkipPaths := range [][]string{
		{},
		{"core"},
		{"core/../tenants/prod/vm.yaml"},
		{"core/a.yaml", "tenants/prod/vm.yaml"},
	} {
		if err := notifier.Notify(context.Background(), "rev-non-skip", "prod-core", nonSkipPaths); err != nil {
			t.Fatalf("Notify non-skip[%d] %v: %v", idx, nonSkipPaths, err)
		}
	}

	mu.Lock()
	defer mu.Unlock()
	if len(patchOrder) != 8 {
		t.Fatalf("expected 8 PATCH calls across 4 non-skip commits, got %d (%v)", len(patchOrder), patchOrder)
	}
	for i := 0; i < len(patchOrder); i += 2 {
		if !strings.Contains(patchOrder[i], "/gitrepositories/ark-state-git") ||
			!strings.Contains(patchOrder[i+1], "/kustomizations/ark-tenants") {
			t.Fatalf("unexpected patch order at %d: %v", i, patchOrder[i:i+2])
		}
	}
	joined := strings.Join(patchOrder, "\n")
	if strings.Contains(joined, "ark-static-infra") {
		t.Fatalf("must never touch ark-static-infra: %v", patchOrder)
	}
	if receiverGets != 2 {
		t.Fatalf("expected 2 Receiver GETs (initial + single 404 refresh), got %d", receiverGets)
	}
	if len(webhookHits) != 5 || webhookHits[4] != "/hook/refreshed-hash" {
		t.Fatalf("expected 5 webhook POSTs ending on /hook/refreshed-hash, got %v", webhookHits)
	}
	cachedPath, gen := notifier.CachedWebhookPath()
	if cachedPath != "/hook/refreshed-hash" || gen != 3 {
		t.Fatalf("CachedWebhookPath() = (%q, %d), want (/hook/refreshed-hash, 3)", cachedPath, gen)
	}
}

func TestFluxNotifierDouble404TerminatesWithoutLoop(t *testing.T) {
	var mu sync.Mutex
	var receiverGets int
	var webhookPosts []string
	var failPatches bool

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		webhookPosts = append(webhookPosts, r.URL.Path)
		mu.Unlock()
		w.WriteHeader(http.StatusNotFound)
	}))
	defer ts.Close()

	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		mu.Lock()
		if r.Method == http.MethodPatch && failPatches {
			mu.Unlock()
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"apiVersion":"v1","kind":"Status","status":"Failure","message":"patch failed","code":500}`))
			return
		}
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/receivers/ark-tenant-webhook") {
			receiverGets++
			p := "/hook/double-404-a"
			if receiverGets > 1 {
				p = "/hook/double-404-b"
			}
			mu.Unlock()
			respObj, _ := json.Marshal(map[string]any{
				"apiVersion": "notification.toolkit.fluxcd.io/v1",
				"kind":       "Receiver",
				"metadata":   map[string]any{"name": "ark-tenant-webhook", "namespace": "flux-system"},
				"status":     map[string]any{"webhookPath": p},
			})
			_, _ = w.Write(respObj)
			return
		}
		mu.Unlock()
		_, _ = w.Write([]byte(`{"apiVersion":"v1","kind":"Status","status":"Success"}`))
	}))
	defer apiSrv.Close()

	restDyn, err := dynamic.NewForConfig(&rest.Config{Host: apiSrv.URL})
	if err != nil {
		t.Fatalf("dynamic.NewForConfig: %v", err)
	}

	var warnings []string
	notifier := NewFluxNotifier("", "sec").
		WithKubernetesClient(restDyn, "flux-system", ts.URL, "ark-tenant-webhook").
		WithWarnLogger(func(format string, args ...any) {
			warnings = append(warnings, strings.TrimSpace(format))
		})

	mu.Lock()
	failPatches = true
	mu.Unlock()
	err = notifier.Notify(context.Background(), "rev-double-404-fail", "prod-core", []string{"tenants/prod-core/vm.yaml"})
	if err == nil {
		t.Fatal("expected error when both PATCH and retry 404 fail")
	}
	var statusErr *FluxWebhookStatusError
	if !errors.As(err, &statusErr) || statusErr.StatusCode != http.StatusNotFound {
		t.Fatalf("expected FluxWebhookStatusError(404), got %v", err)
	}
	for _, secret := range []string{ts.URL, "/hook/", "double-404-a", "double-404-b"} {
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("error leaked secret %q: %v", secret, err)
		}
	}

	mu.Lock()
	if receiverGets != 2 || len(webhookPosts) != 2 {
		t.Fatalf("expected 2 GETs and 2 POSTs without infinite retry, got gets=%d posts=%v", receiverGets, webhookPosts)
	}
	failPatches = false
	mu.Unlock()

	err = notifier.Notify(context.Background(), "rev-double-404-ok", "prod-core", []string{"tenants/prod-core/vm.yaml"})
	if err != nil {
		t.Fatalf("expected nil when primary PATCH succeeds and double-404 warns, got %v", err)
	}
	mu.Lock()
	if receiverGets != 3 || len(webhookPosts) != 4 {
		t.Fatalf("expected total 3 GETs and 4 POSTs after second notify, got gets=%d posts=%v", receiverGets, webhookPosts)
	}
	mu.Unlock()
	if len(warnings) != 1 {
		t.Fatalf("expected 1 warning logged on primary-ok + double-404, got %v", warnings)
	}
}

func TestFluxNotifierConcurrentLateGetDoesNotOverwriteNewerCache(t *testing.T) {
	var mu sync.Mutex
	var patchCount int
	var getCount int
	var postHits []string
	get1Started := make(chan struct{})
	releaseGet1 := make(chan struct{})

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		postHits = append(postHits, r.URL.Path)
		mu.Unlock()
		if r.URL.Path == "/hook/old" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.URL.Path == "/hook/new" {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.WriteHeader(http.StatusBadRequest)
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
			callNum := getCount
			mu.Unlock()
			pathVal := "/hook/new"
			if callNum == 1 {
				pathVal = "/hook/old"
				close(get1Started)
				<-releaseGet1
			}
			respObj, _ := json.Marshal(map[string]any{
				"apiVersion": "notification.toolkit.fluxcd.io/v1",
				"kind":       "Receiver",
				"metadata":   map[string]any{"name": "ark-tenant-webhook", "namespace": "flux-system"},
				"status":     map[string]any{"webhookPath": pathVal},
			})
			_, _ = w.Write(respObj)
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

	err1Ch := make(chan error, 1)
	go func() {
		err1Ch <- notifier.Notify(context.Background(), "rev-1", "prod-core", []string{"tenants/prod-core/vm1.yaml"})
	}()

	<-get1Started

	err2 := notifier.Notify(context.Background(), "rev-2", "prod-core", []string{"tenants/prod-core/vm2.yaml"})
	if err2 != nil {
		t.Fatalf("caller 2 Notify: %v", err2)
	}
	cachedAfterC2, genAfterC2 := notifier.CachedWebhookPath()
	if cachedAfterC2 != "/hook/new" || genAfterC2 != 1 {
		t.Fatalf("after c2 CachedWebhookPath() = (%q, %d), want (/hook/new, 1)", cachedAfterC2, genAfterC2)
	}

	close(releaseGet1)
	if err1 := <-err1Ch; err1 != nil {
		t.Fatalf("caller 1 Notify: %v", err1)
	}

	cachedFinal, genFinal := notifier.CachedWebhookPath()
	if cachedFinal != "/hook/new" || genFinal != 1 {
		t.Fatalf("stale GET overwrote cache: got (%q, %d), want (/hook/new, 1)", cachedFinal, genFinal)
	}

	mu.Lock()
	defer mu.Unlock()
	if patchCount != 4 || getCount != 2 || len(postHits) != 3 {
		t.Fatalf("unexpected counts: patches=%d gets=%d posts=%v", patchCount, getCount, postHits)
	}
	if postHits[0] != "/hook/new" || postHits[1] != "/hook/old" || postHits[2] != "/hook/new" {
		t.Fatalf("unexpected POST sequence: %v", postHits)
	}
}

func TestFluxNotifierRedactsWebhookURLAcrossAllErrorModes(t *testing.T) {
	closedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	closedURL := closedSrv.URL
	closedSrv.Close()

	var redirectFollowed int
	redirectTargetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		redirectFollowed++
		w.WriteHeader(http.StatusAccepted)
	}))
	defer redirectTargetSrv.Close()

	redirectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, redirectTargetSrv.URL+"/hook/leaked-redirect-target", http.StatusFound)
	}))
	defer redirectSrv.Close()

	status500Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer status500Srv.Close()

	var failPatch bool
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPatch && failPatch {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"apiVersion":"v1","kind":"Status","status":"Failure","message":"unavailable","code":503}`))
			return
		}
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/receivers/ark-tenant-webhook") {
			respObj, _ := json.Marshal(map[string]any{
				"apiVersion": "notification.toolkit.fluxcd.io/v1",
				"kind":       "Receiver",
				"metadata":   map[string]any{"name": "ark-tenant-webhook", "namespace": "flux-system"},
				"status":     map[string]any{"webhookPath": "/hook/secret-dynamic-path"},
			})
			_, _ = w.Write(respObj)
			return
		}
		_, _ = w.Write([]byte(`{"apiVersion":"v1","kind":"Status","status":"Success"}`))
	}))
	defer apiSrv.Close()

	restDyn, err := dynamic.NewForConfig(&rest.Config{Host: apiSrv.URL})
	if err != nil {
		t.Fatalf("dynamic.NewForConfig: %v", err)
	}

	assertNoSecretLeak := func(t *testing.T, text string) {
		t.Helper()
		for _, tok := range []string{
			"/hook/",
			"secret-static-path",
			"secret-dynamic-path",
			"leaked-redirect-target",
			closedURL,
			redirectSrv.URL,
			redirectTargetSrv.URL,
			status500Srv.URL,
			"://bad",
		} {
			if tok != "" && strings.Contains(text, tok) {
				t.Fatalf("secret %q leaked in %q", tok, text)
			}
		}
	}

	for _, tc := range []struct {
		name      string
		staticURL string
		baseURL   string
		failPatch bool
		wantNil   bool
	}{
		{name: "static closed patch-ok", staticURL: closedURL + "/hook/secret-static-path", failPatch: false, wantNil: true},
		{name: "static closed patch-fail", staticURL: closedURL + "/hook/secret-static-path", failPatch: true, wantNil: false},
		{name: "static invalid-url patch-fail", staticURL: "http://bad\x7fhost/hook/secret-static-path", failPatch: true, wantNil: false},
		{name: "static 500 patch-ok", staticURL: status500Srv.URL + "/hook/secret-static-path", failPatch: false, wantNil: true},
		{name: "static 302 redirect patch-fail", staticURL: redirectSrv.URL + "/hook/secret-static-path", failPatch: true, wantNil: false},
		{name: "dynamic closed patch-ok", baseURL: closedURL, failPatch: false, wantNil: true},
		{name: "dynamic closed patch-fail", baseURL: closedURL, failPatch: true, wantNil: false},
		{name: "dynamic 302 redirect patch-ok", baseURL: redirectSrv.URL, failPatch: false, wantNil: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			failPatch = tc.failPatch
			var logs []string
			notifier := NewFluxNotifier(tc.staticURL, "sec").
				WithKubernetesClient(restDyn, "flux-system", tc.baseURL, "ark-tenant-webhook").
				WithWarnLogger(func(format string, args ...any) {
					logs = append(logs, format)
					for _, a := range args {
						if errVal, ok := a.(error); ok && errVal != nil {
							logs = append(logs, errVal.Error())
						} else if s, ok := a.(string); ok {
							logs = append(logs, s)
						}
					}
				})

			gotErr := notifier.Notify(context.Background(), "rev-redact", "prod-core", []string{"tenants/prod-core/vm.yaml"})
			if tc.wantNil && gotErr != nil {
				t.Fatalf("expected nil error, got %v", gotErr)
			}
			if !tc.wantNil && gotErr == nil {
				t.Fatal("expected non-nil joined error")
			}
			if gotErr != nil {
				assertNoSecretLeak(t, gotErr.Error())
			}
			for _, line := range logs {
				assertNoSecretLeak(t, line)
			}
		})
	}

	if redirectFollowed != 0 {
		t.Fatalf("expected HTTP 302 redirect not followed, got %d requests", redirectFollowed)
	}
}

func TestFluxNotifierSlowPrimarySubTimeoutPreservesSecondaryWebhook(t *testing.T) {
	var mu sync.Mutex
	var webhookHits int

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		webhookHits++
		mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}))
	defer ts.Close()

	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPatch && strings.Contains(r.URL.Path, "/gitrepositories/ark-state-git") {
			select {
			case <-r.Context().Done():
			case <-time.After(500 * time.Millisecond):
			}
			w.WriteHeader(http.StatusGatewayTimeout)
			return
		}
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/receivers/ark-tenant-webhook") {
			respObj, _ := json.Marshal(map[string]any{
				"apiVersion": "notification.toolkit.fluxcd.io/v1",
				"kind":       "Receiver",
				"metadata":   map[string]any{"name": "ark-tenant-webhook", "namespace": "flux-system"},
				"status":     map[string]any{"webhookPath": "/hook/fast-secondary"},
			})
			_, _ = w.Write(respObj)
			return
		}
		_, _ = w.Write([]byte(`{"apiVersion":"v1","kind":"Status","status":"Success"}`))
	}))
	defer apiSrv.Close()

	restDyn, err := dynamic.NewForConfig(&rest.Config{Host: apiSrv.URL})
	if err != nil {
		t.Fatalf("dynamic.NewForConfig: %v", err)
	}

	var warnCount int
	notifier := NewFluxNotifier("", "sec").
		WithKubernetesClient(restDyn, "flux-system", ts.URL, "ark-tenant-webhook").
		WithPrimaryTimeout(50 * time.Millisecond).
		WithWarnLogger(func(_ string, _ ...any) {
			warnCount++
		})

	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()

	if err := notifier.Notify(ctx, "rev-slow-primary", "prod-core", []string{"tenants/prod-core/vm.yaml"}); err != nil {
		t.Fatalf("expected Notify nil when secondary webhook succeeds despite primary timeout, got %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if webhookHits != 1 {
		t.Fatalf("expected secondary webhook POST once, got %d", webhookHits)
	}
	if warnCount != 1 {
		t.Fatalf("expected 1 primary warning logged, got %d", warnCount)
	}
}
