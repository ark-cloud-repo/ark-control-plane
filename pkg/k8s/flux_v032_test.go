package k8s

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"
)

func TestFluxNotifierDualPathCoreSkipAndWebhookPathRefresh(t *testing.T) {
	var mu sync.Mutex
	var hits []string
	var initialWebhookCalls int

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		hits = append(hits, r.URL.Path)
		if r.URL.Path == "/hook/initial-hash" {
			initialWebhookCalls++
			if initialWebhookCalls == 1 {
				w.WriteHeader(http.StatusNotFound)
				return
			}
		}
		if r.URL.Path == "/hook/refreshed-hash" {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer ts.Close()

	var receiverGets int
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		raw, _ := io.ReadAll(r.Body)
		mu.Lock()
		hits = append(hits, r.Method+":"+r.URL.Path+":"+string(raw))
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
	if err := notifier.Notify(context.Background(), "rev-core", "system", []string{"core/system-release.yaml"}); err != nil {
		t.Fatalf("Notify core-only: %v", err)
	}
	mu.Lock()
	if len(hits) != 0 {
		t.Fatalf("core-only commit must not trigger Flux, got hits=%v", hits)
	}
	mu.Unlock()

	if err := notifier.Notify(context.Background(), "rev-1", "prod-core", []string{"tenants/prod-core/namespace.yaml"}); err != nil {
		t.Fatalf("Notify tenant commit: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	joined := strings.Join(hits, "\n")
	if !strings.Contains(joined, "/gitrepositories/ark-state-git") || !strings.Contains(joined, "/kustomizations/ark-tenants") {
		t.Fatalf("expected requestedAt patches on ark-state-git & ark-tenants, got %v", hits)
	}
	if strings.Contains(joined, "ark-static-infra") {
		t.Fatalf("must never touch ark-static-infra: %v", hits)
	}
	if !strings.Contains(joined, "/hook/refreshed-hash") {
		t.Fatalf("expected 404 webhookPath cache refresh retry to /hook/refreshed-hash, got %v", hits)
	}
}
