package jevbridge

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
)

func mockMCPServer(t *testing.T, modelID, wantToken string, hitCounter *int) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if wantToken != "" && r.Header.Get("Authorization") != "Bearer "+wantToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		*hitCounter++
		payload := map[string]any{
			"mode":          "STAGED",
			"comment":       "ok",
			"engine_source": "GEMINI",
			"model_id":      modelID,
			"operations": []map[string]any{{
				"operation_id": "op-1",
				"action":       "CREATE",
				"kind":         "VIRTUAL_MACHINE",
				"tenant_id":    "prod",
				"target_name":  "app-vm",
				"spec":         map[string]any{"vcpu": 2, "memory_mib": 2048},
			}},
			"ghost_state": map[string]any{"decision_summary": "test"},
		}
		raw, _ := json.Marshal(payload)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"result": map[string]any{
				"structuredContent": json.RawMessage(raw),
			},
		})
	}))
}

func TestRouterTierSelectionAndFailover(t *testing.T) {
	ctx := context.Background()
	store := cache.NewStore(true)

	var harnessHits, legacyHits int
	harnessSrv := mockMCPServer(t, "harness-model", "harness-tok", &harnessHits)
	defer harnessSrv.Close()
	legacySrv := mockMCPServer(t, "legacy-model", "legacy-tok", &legacyHits)
	defer legacySrv.Close()

	harnessActive := false
	router := NewRouter(NewClientWithToken(legacySrv.URL, "legacy-tok"), func(_ context.Context) (string, string, bool) {
		if harnessActive {
			return harnessSrv.URL + "/mcp", "harness-tok", true
		}
		return "", "", false
	})

	if ep := router.ActiveEndpoint(ctx); ep != ActiveRouteLegacy {
		t.Fatalf("expected legacy route while harness reconciling, got %q", ep)
	}
	res, err := router.Compile(ctx, store, "prod", "create vm app-vm")
	if err != nil || res.ModelID != "legacy-model" || legacyHits != 1 || harnessHits != 0 {
		t.Fatalf("expected legacy compile, got model=%q legacy=%d harness=%d err=%v", res.ModelID, legacyHits, harnessHits, err)
	}

	harnessActive = true
	if ep := router.ActiveEndpoint(ctx); ep != harnessSrv.URL+"/mcp" {
		t.Fatalf("expected harness route when ready, got %q", ep)
	}
	res, err = router.Compile(ctx, store, "prod", "create vm app-vm")
	if err != nil || res.ModelID != "harness-model" || harnessHits != 1 {
		t.Fatalf("expected harness compile, got model=%q harness=%d err=%v", res.ModelID, harnessHits, err)
	}

	detRouter := NewRouter(nil, nil)
	if ep := detRouter.ActiveEndpoint(ctx); ep != ActiveRouteDeterministic {
		t.Fatalf("expected deterministic route, got %q", ep)
	}
	res, err = detRouter.Compile(ctx, store, "prod", "create vm web-1")
	if err != nil || res.EngineSource != arkv1.DecisionEngineSource_DECISION_ENGINE_SOURCE_DETERMINISTIC_FALLBACK {
		t.Fatalf("expected deterministic fallback, got %+v err=%v", res, err)
	}
}
