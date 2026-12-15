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

	"github.com/ark-cloud-os/ark-control-plane/pkg/adapters"
	"github.com/ark-cloud-os/ark-control-plane/pkg/validator"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"
)

func TestParseCPUCoresMillicoresAndWholeCores(t *testing.T) {
	cases := []struct {
		raw  string
		want uint32
	}{
		{"", 0},
		{"10m", 0},
		{"100m", 0},
		{"999m", 0},
		{"1000m", 1},
		{"2500m", 2},
		{"2", 2},
		{"4", 4},
	}
	for _, tc := range cases {
		if got := parseCPUCores(tc.raw); got != tc.want {
			t.Fatalf("parseCPUCores(%q) = %d, want %d", tc.raw, got, tc.want)
		}
	}
}

func TestServerSideDryRunnerMissingNamespaceAndStagedVPC(t *testing.T) {
	type callRec struct {
		path   string
		dryRun string
		body   string
	}
	var mu sync.Mutex
	var calls []callRec

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawBody, _ := io.ReadAll(r.Body)
		mu.Lock()
		calls = append(calls, callRec{
			path:   r.URL.Path,
			dryRun: r.URL.Query().Get("dryRun"),
			body:   string(rawBody),
		})
		mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/apis/kubevirt.io/v1/namespaces/prod-core/virtualmachines/vm-new" {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"NotFound","message":"namespaces \"prod-core\" not found","details":{"name":"prod-core","kind":"namespaces"},"code":404}`))
			return
		}
		if r.URL.Path == "/apis/kubeovn.io/v1/subnets/app-sub" && strings.Contains(string(rawBody), `"vpc":"staged-vpc"`) {
			w.WriteHeader(http.StatusUnprocessableEntity)
			_, _ = w.Write([]byte(`{"kind":"Status","apiVersion":"v1","status":"Failure","message":"failed to get vpc \"staged-vpc\": Vpc.kubeovn.io \"staged-vpc\" not found","code":422}`))
			return
		}
		if r.URL.Path == "/api/v1/nodes/missing-node" {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"NotFound","message":"nodes \"missing-node\" not found","details":{"name":"missing-node","kind":"nodes"},"code":404}`))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"apiVersion":"v1","kind":"List","metadata":{"name":"ok"}}`))
	}))
	defer ts.Close()

	runner := NewServerSideDryRunner(&rest.Config{Host: ts.URL})
	vmYAML, err := adapters.BuildVirtualMachineYAML("prod-core", "vm-new", map[string]any{
		"vcpu": 2, "memory_mib": 2048,
	})
	if err != nil {
		t.Fatalf("BuildVirtualMachineYAML: %v", err)
	}
	if err := runner.DryRun(context.Background(), arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, vmYAML); err != nil {
		t.Fatalf("DryRun missing namespace fallback failed: %v", err)
	}

	mu.Lock()
	if len(calls) != 3 {
		t.Fatalf("expected 3 calls (target ns -> Namespace -> default ns), got %+v", calls)
	}
	if calls[1].path != "/api/v1/namespaces/prod-core" || calls[2].path != "/apis/kubevirt.io/v1/namespaces/default/virtualmachines/vm-new" {
		t.Fatalf("unexpected fallback call sequence: %+v", calls)
	}
	for i, c := range calls {
		if c.dryRun != "All" {
			t.Fatalf("call %d missing dryRun=All: %+v", i, c)
		}
	}
	calls = nil
	mu.Unlock()

	subYAML, _ := adapters.BuildSubnetYAML("prod-core", "app-sub", map[string]any{
		"vpc_id": "staged-vpc", "cidr_block": "10.40.1.0/24",
	})
	stagedCtx := validator.WithStagedVPCs(context.Background(), map[string]bool{"staged-vpc": true})
	if err := runner.DryRun(stagedCtx, arkv1.ResourceKind_RESOURCE_KIND_SUBNET, subYAML); err != nil {
		t.Fatalf("DryRun staged VPC fallback failed: %v", err)
	}
	mu.Lock()
	if len(calls) != 2 || !strings.Contains(calls[1].body, `"vpc":"ovn-cluster"`) {
		t.Fatalf("expected ovn-cluster fallback call, got %+v", calls)
	}
	calls = nil
	mu.Unlock()

	if err := runner.DryRun(context.Background(), arkv1.ResourceKind_RESOURCE_KIND_SUBNET, subYAML); err == nil {
		t.Fatalf("expected error when VPC is NOT in StagedVPCs context")
	}

	nodeYAML, _ := adapters.BuildNodeRolesYAML("system", "missing-node", map[string]any{"roles": []string{"COMPUTE"}})
	if err := runner.DryRun(context.Background(), arkv1.ResourceKind_RESOURCE_KIND_NODE_ROLES, nodeYAML); err == nil {
		t.Fatalf("non-namespace 404 must not be swallowed")
	}
}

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
