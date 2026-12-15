package k8s

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/ark-cloud-os/ark-control-plane/pkg/adapters"
	"github.com/ark-cloud-os/ark-control-plane/pkg/auth"
	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	"github.com/ark-cloud-os/ark-control-plane/pkg/validator"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"google.golang.org/protobuf/types/known/structpb"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	utilyaml "k8s.io/apimachinery/pkg/util/yaml"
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
		if strings.HasPrefix(r.URL.Path, "/apis/kubeovn.io/v1/subnets/") && strings.Contains(string(rawBody), `"vpc":"staged-vpc"`) {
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
	stagedCtx := validator.WithStagedVPCs(context.Background(), map[string]string{"staged-vpc": "prod-core"})
	if err := runner.DryRun(stagedCtx, arkv1.ResourceKind_RESOURCE_KIND_SUBNET, subYAML); err != nil {
		t.Fatalf("DryRun staged VPC fallback failed: %v", err)
	}
	mu.Lock()
	if len(calls) != 2 || !strings.Contains(calls[1].body, `"vpc":"ovn-cluster"`) {
		t.Fatalf("expected ovn-cluster fallback call, got %+v", calls)
	}
	calls = nil
	mu.Unlock()

	subOtherTenantYAML, _ := adapters.BuildSubnetYAML("tenant-b", "app-sub-b", map[string]any{
		"vpc_id": "staged-vpc", "cidr_block": "10.40.2.0/24",
	})
	if err := runner.DryRun(stagedCtx, arkv1.ResourceKind_RESOURCE_KIND_SUBNET, subOtherTenantYAML); err == nil {
		t.Fatalf("expected error when staged VPC belongs to prod-core but subnet belongs to tenant-b")
	}

	if err := runner.DryRun(context.Background(), arkv1.ResourceKind_RESOURCE_KIND_SUBNET, subYAML); err == nil {
		t.Fatalf("expected error when VPC is NOT in StagedVPCs context")
	}

	nodeYAML, _ := adapters.BuildNodeRolesYAML("system", "missing-node", map[string]any{"roles": []string{"COMPUTE"}})
	if err := runner.DryRun(context.Background(), arkv1.ResourceKind_RESOURCE_KIND_NODE_ROLES, nodeYAML); err == nil {
		t.Fatalf("non-namespace 404 must not be swallowed")
	}
}

func TestDryRunStagedVPCFallbackPreservesAuthTimeoutAndOtherVPCErrors(t *testing.T) {
	var errMode string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch errMode {
		case "forbidden":
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"Forbidden","message":"failed to get vpc \"staged-vpc\": forbidden","code":403}`))
		case "timeout":
			w.WriteHeader(http.StatusGatewayTimeout)
			_, _ = w.Write([]byte(`{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"Timeout","message":"failed to get vpc \"staged-vpc\": timeout","code":504}`))
		case "other-vpc":
			w.WriteHeader(http.StatusUnprocessableEntity)
			_, _ = w.Write([]byte(`{"kind":"Status","apiVersion":"v1","status":"Failure","message":"Vpc.kubeovn.io \"other-vpc\" not found","code":422}`))
		case "generic-failed-get-vpc":
			w.WriteHeader(http.StatusUnprocessableEntity)
			_, _ = w.Write([]byte(`{"kind":"Status","apiVersion":"v1","status":"Failure","message":"failed to get vpc","code":422}`))
		case "prefix-overlap-old":
			w.WriteHeader(http.StatusUnprocessableEntity)
			_, _ = w.Write([]byte(`{"kind":"Status","apiVersion":"v1","status":"Failure","message":"Vpc.kubeovn.io \"staged-vpc-old\" not found","code":422}`))
		case "prefix-overlap-lead":
			w.WriteHeader(http.StatusUnprocessableEntity)
			_, _ = w.Write([]byte(`{"kind":"Status","apiVersion":"v1","status":"Failure","message":"Vpc.kubeovn.io \"old-staged-vpc\" not found","code":422}`))
		}
	}))
	defer ts.Close()

	runner := NewServerSideDryRunner(&rest.Config{Host: ts.URL})
	subYAML, _ := adapters.BuildSubnetYAML("prod-core", "app-sub", map[string]any{
		"vpc_id": "staged-vpc", "cidr_block": "10.40.1.0/24",
	})
	stagedCtx := validator.WithStagedVPCs(context.Background(), map[string]string{"staged-vpc": "prod-core"})

	for _, mode := range []string{"forbidden", "timeout", "other-vpc", "generic-failed-get-vpc", "prefix-overlap-old", "prefix-overlap-lead"} {
		errMode = mode
		if err := runner.DryRun(stagedCtx, arkv1.ResourceKind_RESOURCE_KIND_SUBNET, subYAML); err == nil {
			t.Fatalf("mode %s: expected error preserved without ovn-cluster fallback", mode)
		}
	}

	if isMissingSubnetVPCError(apierrors.NewNotFound(schema.GroupResource{Group: "kubeovn.io", Resource: "vpcs"}, "staged-vpc-old"), "staged-vpc") {
		t.Fatalf("structured NotFound for staged-vpc-old must return false")
	}
	if isMissingSubnetVPCError(apierrors.NewNotFound(schema.GroupResource{Group: "", Resource: "namespaces"}, "staged-vpc"), "staged-vpc") {
		t.Fatalf("structured NotFound for namespace staged-vpc must return false")
	}
	if !isMissingSubnetVPCError(apierrors.NewNotFound(schema.GroupResource{Group: "kubeovn.io", Resource: "vpcs"}, "staged-vpc"), "staged-vpc") {
		t.Fatalf("structured NotFound for exact Vpc staged-vpc must return true")
	}
}

func TestClusterSyncerFractionalPodCPUMillicoresEndToEnd(t *testing.T) {
	runCase := func(name string, cpuRequests []string) {
		t.Run(name, func(t *testing.T) {
			store := cache.NewStore(true)
			syncer := NewClusterSyncer(nil, store, "")
			syncer.onNodeUpsert(&unstructured.Unstructured{Object: map[string]any{
				"apiVersion": "v1",
				"kind":       "Node",
				"metadata":   map[string]any{"name": "node-4c"},
				"status": map[string]any{
					"conditions": []any{map[string]any{"type": "Ready", "status": "True"}},
					"capacity":   map[string]any{"cpu": "4", "memory": "16Gi"},
				},
			}})
			for i, cpuReq := range cpuRequests {
				podName := "frac-pod-" + string(rune('a'+i))
				syncer.HandlePodUpsert(&unstructured.Unstructured{Object: map[string]any{
					"apiVersion": "v1",
					"kind":       "Pod",
					"metadata":   map[string]any{"name": podName, "namespace": "prod-core"},
					"spec": map[string]any{
						"nodeName": "node-4c",
						"containers": []any{map[string]any{
							"name":      "app",
							"image":     "nginx:1.27",
							"resources": map[string]any{"requests": map[string]any{"cpu": cpuReq, "memory": "128Mi"}},
						}},
					},
					"status": map[string]any{"phase": "Running"},
				}})
			}
			val := validator.NewValidator(store, validator.StandaloneDryRunner{})
			spec3, _ := structpb.NewStruct(map[string]any{"vcpu": 3, "memory_mib": 1024})
			ok3, _, res3 := val.ValidateOperations(context.Background(), []*arkv1.TransactionOperation{{
				OperationId: "op-vm-3",
				Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-3",
				Spec:        spec3,
			}})
			if ok3 || len(res3) != 1 || res3[0].ErrorCode != "CAPACITY_EXCEEDED" {
				t.Fatalf("expected 3 vCPU VM rejected with %v pods, got ok=%v res=%+v", cpuRequests, ok3, res3)
			}
			spec2, _ := structpb.NewStruct(map[string]any{"vcpu": 2, "memory_mib": 1024})
			ok2, _, res2 := val.ValidateOperations(context.Background(), []*arkv1.TransactionOperation{{
				OperationId: "op-vm-2",
				Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-2",
				Spec:        spec2,
			}})
			if !ok2 || len(res2) != 1 || !res2[0].Passed {
				t.Fatalf("expected 2 vCPU VM allowed with %v pods, got ok=%v res=%+v", cpuRequests, ok2, res2)
			}
		})
	}
	runCase("two_750m_pods", []string{"750m", "750m"})
	runCase("single_1500m_pod", []string{"1500m"})
}

func TestServerSideDryRunnerValidateTenantNamespaceCases(t *testing.T) {
	type nsCall struct {
		method string
		path   string
		dryRun string
		user   string
	}
	var mu sync.Mutex
	var calls []nsCall

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls = append(calls, nsCall{
			method: r.Method,
			path:   r.URL.Path,
			dryRun: r.URL.Query().Get("dryRun"),
			user:   r.Header.Get("Impersonate-User"),
		})
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if r.Header.Get("Impersonate-User") == "unpriv@ark.io" {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"Forbidden","message":"forbidden","code":403}`))
			return
		}
		if r.Method == http.MethodGet && r.URL.Path == "/api/v1/namespaces/existing-baseline" {
			_, _ = w.Write([]byte(`{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"existing-baseline","labels":{"pod-security.kubernetes.io/enforce":"baseline"}}}`))
			return
		}
		if r.Method == http.MethodGet && r.URL.Path == "/api/v1/namespaces/prod-core" {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"NotFound","message":"namespaces \"prod-core\" not found","code":404}`))
			return
		}
		_, _ = w.Write([]byte(`{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"prod-core"}}`))
	}))
	defer ts.Close()

	runner := NewServerSideDryRunner(&rest.Config{Host: ts.URL})
	adminCtx := auth.WithIdentity(context.Background(), auth.Identity{Actor: "admin@ark.io", Groups: []string{"system:masters"}})

	nsBaseline, _ := adapters.BuildNamespaceYAML("existing-baseline")
	emitBase, err := runner.ValidateTenantNamespace(adminCtx, "existing-baseline", nsBaseline)
	if err != nil || emitBase {
		t.Fatalf("existing baseline namespace must skip emission without error, got emit=%v err=%v", emitBase, err)
	}
	mu.Lock()
	for _, c := range calls {
		if c.method == http.MethodPatch {
			t.Fatalf("must not PATCH external baseline namespace, got %+v", calls)
		}
	}
	calls = nil
	mu.Unlock()

	nsManaged, _ := adapters.BuildNamespaceYAML("prod-core")
	emitManaged, err := runner.ValidateTenantNamespace(adminCtx, "prod-core", nsManaged)
	if err != nil || !emitManaged {
		t.Fatalf("new managed namespace must pass impersonated SSA dryRun and emit, got emit=%v err=%v", emitManaged, err)
	}
	mu.Lock()
	if len(calls) != 2 || calls[1].method != http.MethodPatch || calls[1].dryRun != "All" || calls[1].user != "admin@ark.io" {
		t.Fatalf("expected GET + impersonated dryRun PATCH on prod-core, got %+v", calls)
	}
	calls = nil
	mu.Unlock()

	unprivCtx := auth.WithIdentity(context.Background(), auth.Identity{Actor: "unpriv@ark.io", Groups: []string{"viewers"}})
	if emitUnpriv, uErr := runner.ValidateTenantNamespace(unprivCtx, "prod-core", nsManaged); uErr == nil || emitUnpriv {
		t.Fatalf("expected 403 rejection for unprivileged caller, got emit=%v err=%v", emitUnpriv, uErr)
	}
}

func TestExtractVMDesiredIPsIncludesSecondaryMultiNICAnnotations(t *testing.T) {
	vmYAML, err := adapters.BuildVirtualMachineYAML("prod-core", "vm-multi-nic", map[string]any{
		"vcpu":       2,
		"memory_mib": 2048,
		"nics": []any{
			map[string]any{"nic_name": "eth0", "subnet_id": "app-sub", "ip_address": "10.40.1.10"},
			map[string]any{"nic_name": "eth1", "subnet_id": "db-sub", "ip_address": "10.40.2.10"},
		},
	})
	if err != nil {
		t.Fatalf("BuildVirtualMachineYAML: %v", err)
	}
	var rawMap map[string]any
	if err := utilyaml.NewYAMLOrJSONDecoder(bytes.NewReader(vmYAML), 4096).Decode(&rawMap); err != nil {
		t.Fatalf("decode VM YAML: %v", err)
	}
	ips := extractVMDesiredIPs(&unstructured.Unstructured{Object: rawMap})
	joined := strings.Join(ips, ",")
	if !strings.Contains(joined, "10.40.1.10") || !strings.Contains(joined, "10.40.2.10") {
		t.Fatalf("expected both NIC IPs in extractVMDesiredIPs, got %v", ips)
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
