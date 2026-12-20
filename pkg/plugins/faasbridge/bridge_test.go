package faasbridge

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	"github.com/ark-cloud-os/ark-control-plane/pkg/gitengine"
	"github.com/ark-cloud-os/ark-control-plane/pkg/plugins"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
)

func TestFaasBridgeCRUDInvokeWatchAndErrorMapping(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var forceCode int
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if forceCode > 0 {
			w.WriteHeader(forceCode)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "forced error"})
			return
		}
		now := time.Now().UTC()
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/functions":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(WireFunctionStatus{
				Name:                   "echo-fn",
				Image:                  "ghcr.io/example/echo:1",
				RuntimeClass:           "kata-clh",
				ResolvedRuntimeHandler: "kata",
				Phase:                  "SCALED_TO_ZERO",
				IdleTTLSeconds:         60,
				MaxConcurrency:         10,
				CreatedAt:              now,
			})
		case r.Method == http.MethodGet && r.URL.Path == "/functions/echo-fn":
			_ = json.NewEncoder(w).Encode(WireFunctionStatus{
				Name:                   "echo-fn",
				RuntimeClass:           "kata-clh",
				ResolvedRuntimeHandler: "kata",
				Phase:                  "READY",
				Replicas:               1,
				DesiredReplicas:        1,
				ColdStarts:             1,
				LastUsed:               now,
			})
		case r.Method == http.MethodPost && r.URL.Path == "/invoke/echo-fn":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-Ark-Cold-Started", "true")
			w.Header().Set("X-Ark-Duration-Ms", "42")
			_, _ = w.Write([]byte(`{"ok":true}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/functions/echo-fn":
			_ = json.NewEncoder(w).Encode(map[string]string{"deleted": "echo-fn"})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ts.Close()

	store := cache.NewStore(true)
	eng, _ := gitengine.NewMemory(gitengine.NewMutexLease())
	pMgr := plugins.NewManager(plugins.ManagerOptions{Store: store, Engine: eng, StandaloneAutoSettle: true})
	pMgr.SetEndpointOverride(PluginID, ts.URL)
	if _, _, err := pMgr.EnablePlugin(ctx, "admin", "127.0.0.1", &arkv1.EnablePluginRequest{Id: PluginID}); err != nil {
		t.Fatalf("EnablePlugin: %v", err)
	}

	br := NewBridge(pMgr)
	ch, _ := br.Subscribe(ctx)

	fn, err := br.CreateFunction(ctx, &arkv1.CreateFaasFunctionRequest{
		Name:             "echo-fn",
		Image:            "ghcr.io/example/echo:1",
		RuntimeClassName: "kata-clh",
		IdleTtlSeconds:   60,
		MaxConcurrency:   10,
	})
	if err != nil || fn.ResolvedRuntimeHandler != "kata" {
		t.Fatalf("CreateFunction: %+v err=%v", fn, err)
	}
	ev := <-ch
	if ev.EventType != arkv1.WatchEventType_WATCH_EVENT_TYPE_UPSERT || ev.Function.Name != "echo-fn" {
		t.Fatalf("unexpected watch event: %+v", ev)
	}

	inv, err := br.InvokeFunction(ctx, &arkv1.InvokeFaasFunctionRequest{Name: "echo-fn", Payload: []byte(`{}`)})
	if err != nil || !inv.ColdStarted || inv.DurationMs != 42 {
		t.Fatalf("InvokeFunction: %+v err=%v", inv, err)
	}

	forceCode = http.StatusPreconditionFailed
	if _, err := br.InvokeFunction(ctx, &arkv1.InvokeFaasFunctionRequest{Name: "echo-fn"}); !errors.Is(err, ErrKataUnavailable) {
		t.Fatalf("expected ErrKataUnavailable, got %v", err)
	}
	forceCode = http.StatusConflict
	if err := br.DeleteFunction(ctx, "echo-fn"); !errors.Is(err, ErrFunctionBusy) {
		t.Fatalf("expected ErrFunctionBusy, got %v", err)
	}
	forceCode = 0
	if err := br.DeleteFunction(ctx, "echo-fn"); err != nil {
		t.Fatalf("DeleteFunction: %v", err)
	}
}
