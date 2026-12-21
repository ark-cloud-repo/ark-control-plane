package k8s

import (
	"reflect"
	"testing"

	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

type spyPluginObserver struct {
	helmID    string
	helmState string
	helmReady bool
	podID     string
	podReady  uint32
	podDes    uint32
	secKeys   []string
	secNonce  string
	ksReady   int
}

func (s *spyPluginObserver) OnPluginHelmReleaseUpdate(pluginID string, _ uint64, state string, ready bool, _ string) {
	s.helmID = pluginID
	s.helmState = state
	s.helmReady = ready
}

func (s *spyPluginObserver) OnPluginPodUpdate(pluginID string, _ uint64, readyPods, desiredPods uint32) {
	s.podID = pluginID
	s.podReady = readyPods
	s.podDes = desiredPods
}

func (s *spyPluginObserver) OnPluginSecretKeysUpdate(_ string, _ uint64, presentKeys []string, nonce string) {
	s.secKeys = presentKeys
	s.secNonce = nonce
}

func (s *spyPluginObserver) OnFluxPluginsKustomizationReady() {
	s.ksReady++
}

type spyFaasObserver struct {
	lastFn     *arkv1.FaasFunction
	del        string
	reconciled []*arkv1.FaasFunction
}

func (s *spyFaasObserver) OnArkFunctionUpsert(fn *arkv1.FaasFunction)  { s.lastFn = fn }
func (s *spyFaasObserver) OnArkFunctionDelete(name string)             { s.del = name }
func (s *spyFaasObserver) ReconcileArkFunctions(fns []*arkv1.FaasFunction) { s.reconciled = fns }

func TestFluxPluginsKustomizationRouting(t *testing.T) {
	targets := kustomizationTargetsForPaths("ark-tenants", []string{"plugins/ext-dns-dhcp/helmrelease.yaml"})
	want := []string{DefaultFluxPluginsKustomizationName}
	if !reflect.DeepEqual(targets, want) {
		t.Fatalf("expected %v, got %v", want, targets)
	}
	mixed := kustomizationTargetsForPaths("ark-tenants", []string{"tenants/prod/vm.yaml", "plugins/.gitkeep"})
	wantMixed := []string{"ark-tenants", DefaultFluxPluginsKustomizationName}
	if !reflect.DeepEqual(mixed, wantMixed) {
		t.Fatalf("expected %v, got %v", wantMixed, mixed)
	}
}

func TestClusterSyncerPluginAndFaasObservers(t *testing.T) {
	syncer := NewClusterSyncer(nil, cache.NewStore(true), "")
	pObs := &spyPluginObserver{}
	fObs := &spyFaasObserver{}
	syncer.SetPluginRuntimeObserver(pObs)
	syncer.SetFaasRuntimeObserver(fObs)

	syncer.onHelmReleaseUpsert(&unstructured.Unstructured{
		Object: map[string]any{
			"metadata": map[string]any{
				"name":       "ai-jev-mcp",
				"namespace":  "ark-plugins",
				"generation": int64(2),
				"labels":     map[string]any{"ark.cloud/plugin-id": "ai-jev-mcp"},
			},
			"status": map[string]any{
				"observedGeneration": int64(2),
				"conditions": []any{
					map[string]any{"type": "Ready", "status": "True", "observedGeneration": int64(2)},
				},
			},
		},
	})
	if pObs.helmID != "ai-jev-mcp" || pObs.helmState != "Ready" || !pObs.helmReady {
		t.Fatalf("unexpected helm observer state: %+v", pObs)
	}

	syncer.recordPluginPodUpsert(&unstructured.Unstructured{
		Object: map[string]any{
			"metadata": map[string]any{
				"name":      "ai-jev-mcp-0",
				"namespace": "ark-plugins",
				"labels":    map[string]any{"ark.cloud/plugin-id": "ai-jev-mcp"},
			},
			"status": map[string]any{
				"phase": "Running",
				"conditions": []any{
					map[string]any{"type": "Ready", "status": "True"},
				},
			},
		},
	})
	if pObs.podID != "ai-jev-mcp" || pObs.podReady != 1 || pObs.podDes != 1 {
		t.Fatalf("unexpected pod observer state: %+v", pObs)
	}

	syncer.onPluginSecretUpsert(&unstructured.Unstructured{
		Object: map[string]any{
			"metadata": map[string]any{
				"name":        "ark-plugin-ai-jev-mcp-secrets",
				"namespace":   "ark-plugins",
				"labels":      map[string]any{"ark.cloud/plugin-id": "ai-jev-mcp"},
				"annotations": map[string]any{"ark.cloud/secret-revision": "rev-abc"},
			},
			"data": map[string]any{
				"GEMINI_API_KEY":     "c2VjcmV0",
				"JEV_MCP_AUTH_TOKEN": "dG9rZW4=",
			},
		},
	})
	if !reflect.DeepEqual(pObs.secKeys, []string{"GEMINI_API_KEY", "JEV_MCP_AUTH_TOKEN"}) || pObs.secNonce != "rev-abc" {
		t.Fatalf("unexpected secret keys observer state: %+v", pObs)
	}

	syncer.onFluxKustomizationUpsert(&unstructured.Unstructured{
		Object: map[string]any{
			"metadata": map[string]any{"name": "ark-plugins", "namespace": "flux-system"},
			"status": map[string]any{
				"conditions": []any{map[string]any{"type": "Ready", "status": "True"}},
			},
		},
	})
	if pObs.ksReady != 1 {
		t.Fatalf("expected ark-plugins kustomization ready callback even without batchObserver")
	}

	syncer.onArkFunctionUpsert(&unstructured.Unstructured{
		Object: map[string]any{
			"metadata": map[string]any{"name": "hello-fn", "namespace": "ark-plugins"},
			"spec": map[string]any{
				"image":            "ghcr.io/example/hello:1",
				"runtimeClassName": "kata-clh",
				"idleTTLSeconds":   int64(60),
				"maxConcurrency":   int64(8),
			},
			"status": map[string]any{
				"phase":           "READY",
				"readyReplicas":   int64(1),
				"desiredReplicas": int64(1),
			},
		},
	})
	if fObs.lastFn == nil || fObs.lastFn.ResolvedRuntimeHandler != "kata" || fObs.lastFn.Phase != arkv1.FaasFunctionPhase_FAAS_FUNCTION_PHASE_READY {
		t.Fatalf("unexpected faas observer state: %+v", fObs.lastFn)
	}
	syncer.onArkFunctionDelete(&unstructured.Unstructured{Object: map[string]any{"metadata": map[string]any{"name": "hello-fn"}}})
	if fObs.del != "hello-fn" {
		t.Fatalf("expected faas delete hello-fn, got %q", fObs.del)
	}
}
