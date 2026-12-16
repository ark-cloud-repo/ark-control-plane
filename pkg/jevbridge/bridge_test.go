package jevbridge

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
)

func seedMultiNICTestStore(t *testing.T) *cache.Store {
	t.Helper()
	store := cache.NewStore(true)
	store.UpsertVpc(&arkv1.Vpc{
		Id:        "vpc-prod",
		TenantId:  "prod-core",
		Name:      "vpc-prod",
		CidrBlock: "10.20.0.0/16",
	})
	store.UpsertSubnet(&arkv1.Subnet{
		Id:        "subnet-app",
		TenantId:  "prod-core",
		VpcId:     "vpc-prod",
		Name:      "subnet-app",
		CidrBlock: "10.20.1.0/24",
		GatewayIp: "10.20.1.1",
		VlanId:    10,
	})
	store.UpsertSubnet(&arkv1.Subnet{
		Id:        "subnet-db",
		TenantId:  "prod-core",
		VpcId:     "vpc-prod",
		Name:      "subnet-db",
		CidrBlock: "10.20.2.0/24",
		GatewayIp: "10.20.2.1",
		VlanId:    20,
	})
	store.UpsertWorkload(&arkv1.Workload{
		Id:       "wl-custom-net0",
		TenantId: "prod-core",
		Name:     "vm-custom-net0",
		Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_VM,
		Status:   arkv1.WorkloadStatus_WORKLOAD_STATUS_RUNNING,
		NodeName: "ark-node-01",
		Spec: &arkv1.WorkloadSpec{
			Vcpu:      2,
			MemoryMib: 2048,
			ImageRef:  "ubuntu:24.04",
			Nics: []*arkv1.NetworkAttachment{
				{NicName: "net0", SubnetId: "subnet-app", IpAddress: "10.20.1.11"},
			},
		},
		Revision: &arkv1.RevisionRef{Id: "rev-custom"},
	})
	store.UpsertWorkload(&arkv1.Workload{
		Id:       "wl-multi-eth",
		TenantId: "prod-core",
		Name:     "vm-multi-eth",
		Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_VM,
		Status:   arkv1.WorkloadStatus_WORKLOAD_STATUS_RUNNING,
		NodeName: "ark-node-01",
		Spec: &arkv1.WorkloadSpec{
			Vcpu:      2,
			MemoryMib: 2048,
			ImageRef:  "ubuntu:24.04",
			Nics: []*arkv1.NetworkAttachment{
				{NicName: "eth0", SubnetId: "subnet-app", IpAddress: "10.20.1.12"},
				{NicName: "eth1", SubnetId: "subnet-app", IpAddress: "10.20.1.13"},
			},
		},
		Revision: &arkv1.RevisionRef{Id: "rev-eth"},
	})
	store.UpsertWorkload(&arkv1.Workload{
		Id:       "wl-multi-net",
		TenantId: "prod-core",
		Name:     "vm-multi-net",
		Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_VM,
		Status:   arkv1.WorkloadStatus_WORKLOAD_STATUS_RUNNING,
		NodeName: "ark-node-01",
		Spec: &arkv1.WorkloadSpec{
			Vcpu:      2,
			MemoryMib: 2048,
			ImageRef:  "ubuntu:24.04",
			Nics: []*arkv1.NetworkAttachment{
				{NicName: "net0", SubnetId: "subnet-app", IpAddress: "10.20.1.14"},
				{NicName: "net1", SubnetId: "subnet-app", IpAddress: "10.20.1.15"},
			},
		},
		Revision: &arkv1.RevisionRef{Id: "rev-net"},
	})
	return store
}

func extractOpNICs(t *testing.T, op *arkv1.TransactionOperation) []any {
	t.Helper()
	spec := op.GetSpec().AsMap()
	nics, ok := spec["nics"].([]any)
	if !ok {
		t.Fatalf("expected nics slice in op spec, got %+v", spec)
	}
	return nics
}

func TestBridgeFallbackNICSelectionMatchesCompilerContract(t *testing.T) {
	ctx := context.Background()
	store := seedMultiNICTestStore(t)

	mcp500 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "mcp outage", http.StatusInternalServerError)
	}))
	defer mcp500.Close()

	clients := []struct {
		name   string
		client *Client
	}{
		{name: "offline_local_compiler", client: NewClient("")},
		{name: "mcp_http_500_fallback", client: NewClient(mcp500.URL)},
	}

	for _, c := range clients {
		t.Run(c.name, func(t *testing.T) {
			singleCustomRes, err := c.client.Compile(ctx, store, "prod-core", "rewire vm vm-custom-net0 to subnet subnet-db")
			if err != nil {
				t.Fatalf("single custom NIC rewire failed: %v", err)
			}
			if len(singleCustomRes.Operations) != 1 || !singleCustomRes.Operations[0].PartialNicRewire {
				t.Fatalf("expected 1 PartialNicRewire op, got %+v", singleCustomRes.Operations)
			}
			customNICs := extractOpNICs(t, singleCustomRes.Operations[0])
			if len(customNICs) != 1 || customNICs[0].(map[string]any)["nic_name"] != "net0" {
				t.Fatalf("expected sole NIC net0 selected without hardcoding eth0, got %+v", customNICs)
			}

			_, err = c.client.Compile(ctx, store, "prod-core", "rewire vm vm-multi-eth to subnet subnet-db")
			if !errors.Is(err, ErrInvalidIntent) {
				t.Fatalf("expected ErrInvalidIntent when omitting NIC on multi-NIC workload, got %v", err)
			}

			explicitEth1, err := c.client.Compile(ctx, store, "prod-core", "rewire vm vm-multi-eth eth1 to subnet subnet-db")
			if err != nil {
				t.Fatalf("explicit eth1 rewire failed: %v", err)
			}
			eth1NICs := extractOpNICs(t, explicitEth1.Operations[0])
			if len(eth1NICs) != 2 {
				t.Fatalf("expected both NICs preserved after eth1 rewire, got %+v", eth1NICs)
			}
			nicSubnets := make(map[string]string, len(eth1NICs))
			for _, item := range eth1NICs {
				m := item.(map[string]any)
				nicSubnets[m["nic_name"].(string)] = m["subnet_id"].(string)
			}
			if nicSubnets["eth0"] != "subnet-app" || nicSubnets["eth1"] != "subnet-db" {
				t.Fatalf("expected eth0=subnet-app and eth1=subnet-db, got %+v", nicSubnets)
			}

			_, err = c.client.Compile(ctx, store, "prod-core", "rewire vm vm-multi-net nic eth0 to subnet subnet-db")
			if !errors.Is(err, ErrInvalidIntent) {
				t.Fatalf("expected ErrInvalidIntent when unknown eth0 requested on net0/net1 workload, got %v", err)
			}
		})
	}
}

func TestBridgeFallbackNICSameNameAsSubnetDisambiguation(t *testing.T) {
	ctx := context.Background()
	store := seedMultiNICTestStore(t)
	store.UpsertWorkload(&arkv1.Workload{
		Id:       "wl-same-sub",
		TenantId: "prod-core",
		Name:     "vm-same-sub",
		Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_VM,
		Status:   arkv1.WorkloadStatus_WORKLOAD_STATUS_RUNNING,
		NodeName: "ark-node-01",
		Spec: &arkv1.WorkloadSpec{
			Vcpu:      2,
			MemoryMib: 2048,
			ImageRef:  "ubuntu:24.04",
			Nics: []*arkv1.NetworkAttachment{
				{NicName: "eth0", SubnetId: "subnet-app", IpAddress: "10.20.1.30"},
				{NicName: "subnet-db", SubnetId: "subnet-app", IpAddress: "10.20.1.31"},
			},
		},
		Revision: &arkv1.RevisionRef{Id: "rev-same"},
	})

	client := NewClient("")
	for _, ambiguous := range []string{
		"rewire vm vm-same-sub to subnet-db",
		"rewire vm vm-same-sub to subnet subnet-db",
		"vm-same-sub를 subnet-db로 변경",
	} {
		if _, err := client.Compile(ctx, store, "prod-core", ambiguous); !errors.Is(err, ErrInvalidIntent) {
			t.Fatalf("expected ErrInvalidIntent for destination-only multi-NIC prompt %q, got %v", ambiguous, err)
		}
	}

	explicitSame, err := client.Compile(ctx, store, "prod-core", "rewire vm vm-same-sub nic subnet-db to subnet-db")
	if err != nil {
		t.Fatalf("explicit nic subnet-db rewire failed: %v", err)
	}
	nics := extractOpNICs(t, explicitSame.Operations[0])
	subByNIC := make(map[string]string, len(nics))
	for _, item := range nics {
		m := item.(map[string]any)
		subByNIC[m["nic_name"].(string)] = m["subnet_id"].(string)
	}
	if subByNIC["eth0"] != "subnet-app" || subByNIC["subnet-db"] != "subnet-db" {
		t.Fatalf("expected eth0=subnet-app and subnet-db=subnet-db, got %+v", subByNIC)
	}

	explicitToken, err := client.Compile(ctx, store, "prod-core", "rewire vm vm-same-sub subnet-db to subnet-db")
	if err != nil {
		t.Fatalf("explicit token subnet-db rewire failed: %v", err)
	}
	tokenNICs := extractOpNICs(t, explicitToken.Operations[0])
	subByToken := make(map[string]string, len(tokenNICs))
	for _, item := range tokenNICs {
		m := item.(map[string]any)
		subByToken[m["nic_name"].(string)] = m["subnet_id"].(string)
	}
	if subByToken["subnet-db"] != "subnet-db" {
		t.Fatalf("expected subnet-db nic rewired to subnet-db, got %+v", subByToken)
	}
}

func TestBridgePropagatesMCPToolErrorWithoutFallback(t *testing.T) {
	ctx := context.Background()
	store := seedMultiNICTestStore(t)

	const rejectionMsg = "ambiguous intent: progressive reference clause detected"
	mcpToolErr := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"isError":true,"content":[{"type":"text","text":"` + rejectionMsg + `"}]}}`))
	}))
	defer mcpToolErr.Close()

	_, err := NewClient(mcpToolErr.URL).Compile(ctx, store, "prod-core", "create vpc prod-vpc and create subnet app-sub in prod-vpc")
	if !errors.Is(err, ErrInvalidIntent) || !strings.Contains(err.Error(), rejectionMsg) {
		t.Fatalf("expected ErrInvalidIntent containing %q without deterministic fallback, got %v", rejectionMsg, err)
	}

	mcpMissingTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"isError":false,"structuredContent":{"mode":"TRANSACTION_MODE_STAGED","engine_source":"DECISION_ENGINE_SOURCE_GEMINI","operations":[{"operation_id":"op-1","action":"OPERATION_ACTION_UPDATE","kind":"RESOURCE_KIND_VIRTUAL_MACHINE","target_name":"missing-vm","spec":{"vcpu":4}}]}}}`))
	}))
	defer mcpMissingTarget.Close()

	_, err = NewClient(mcpMissingTarget.URL).Compile(ctx, store, "prod-core", "update vm vm-custom-net0 to 4 vcpu")
	if !errors.Is(err, ErrInvalidIntent) || !strings.Contains(err.Error(), "missing-vm") {
		t.Fatalf("expected ErrInvalidIntent for nonexistent update target without deterministic fallback, got %v", err)
	}

	mcp500 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "mcp outage", http.StatusInternalServerError)
	}))
	defer mcp500.Close()

	fbRes, err := NewClient(mcp500.URL).Compile(ctx, store, "prod-core", "create vm qa-fallback-vm in subnet subnet-app")
	if err != nil {
		t.Fatalf("expected HTTP 500 to fall back to compileDeterministic, got %v", err)
	}
	if fbRes.EngineSource != arkv1.DecisionEngineSource_DECISION_ENGINE_SOURCE_DETERMINISTIC_FALLBACK {
		t.Fatalf("expected DETERMINISTIC_FALLBACK on HTTP 500, got %v", fbRes.EngineSource)
	}
}

func TestBridgeRejectsMCPHTTP4xxRPCAndEmptyOpsWithoutFallback(t *testing.T) {
	ctx := context.Background()
	store := seedMultiNICTestStore(t)

	for _, status := range []int{http.StatusBadRequest, http.StatusUnauthorized, http.StatusRequestEntityTooLarge, http.StatusUnprocessableEntity} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "rejected", status)
		}))
		_, err := NewClient(srv.URL).Compile(ctx, store, "prod-core", "delete vm vm-custom-net0")
		srv.Close()
		if err == nil {
			t.Fatalf("expected HTTP %d to fail without deterministic fallback", status)
		}
		if (status == http.StatusBadRequest || status == http.StatusRequestEntityTooLarge || status == http.StatusUnprocessableEntity) && !errors.Is(err, ErrInvalidIntent) {
			t.Fatalf("expected ErrInvalidIntent on HTTP %d, got %v", status, err)
		}
	}

	rpcCases := []struct {
		name           string
		body           string
		wantInvalidErr bool
	}{
		{
			name:           "rpc invalid params",
			body:           `{"jsonrpc":"2.0","id":1,"error":{"code":-32602,"message":"invalid prompt"}}`,
			wantInvalidErr: true,
		},
		{
			name:           "empty operations",
			body:           `{"jsonrpc":"2.0","id":1,"result":{"isError":false,"structuredContent":{"mode":"TRANSACTION_MODE_STAGED","engine_source":"DECISION_ENGINE_SOURCE_GEMINI","operations":[]}}}`,
			wantInvalidErr: true,
		},
		{
			name:           "invalid target_name",
			body:           `{"jsonrpc":"2.0","id":1,"result":{"isError":false,"structuredContent":{"mode":"TRANSACTION_MODE_STAGED","engine_source":"DECISION_ENGINE_SOURCE_GEMINI","operations":[{"operation_id":"op-1","action":"OPERATION_ACTION_DELETE","kind":"RESOURCE_KIND_VIRTUAL_MACHINE","target_name":"bad target!"}]}}}`,
			wantInvalidErr: true,
		},
		{
			name:           "malformed json",
			body:           `{bad-json`,
			wantInvalidErr: false,
		},
	}
	for _, tc := range rpcCases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			_, err := NewClient(srv.URL).Compile(ctx, store, "prod-core", "delete vm vm-custom-net0")
			if err == nil {
				t.Fatalf("%s: expected error without fallback", tc.name)
			}
			if tc.wantInvalidErr && !errors.Is(err, ErrInvalidIntent) {
				t.Fatalf("%s: expected ErrInvalidIntent, got %v", tc.name, err)
			}
		})
	}

	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	srvWait := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "unreachable", http.StatusServiceUnavailable)
	}))
	defer srvWait.Close()
	if _, err := NewClient(srvWait.URL).Compile(canceledCtx, store, "prod-core", "create vm qa-cancel in subnet subnet-app"); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled without deterministic fallback, got %v", err)
	}

	srv503 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	}))
	defer srv503.Close()
	res503, err := NewClient(srv503.URL).Compile(ctx, store, "prod-core", "create vm qa-503-vm in subnet subnet-app")
	if err != nil || res503.EngineSource != arkv1.DecisionEngineSource_DECISION_ENGINE_SOURCE_DETERMINISTIC_FALLBACK {
		t.Fatalf("expected HTTP 503 deterministic fallback, got res=%+v err=%v", res503, err)
	}

	srvDead := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	deadURL := srvDead.URL
	srvDead.Close()
	resDead, err := NewClient(deadURL).Compile(ctx, store, "prod-core", "create vm qa-dead-vm in subnet subnet-app")
	if err != nil || resDead.EngineSource != arkv1.DecisionEngineSource_DECISION_ENGINE_SOURCE_DETERMINISTIC_FALLBACK {
		t.Fatalf("expected transport failure deterministic fallback, got res=%+v err=%v", resDead, err)
	}
}

func TestBridgeRejectsRedirectInvalidEndpointTrailingJSONAndCanceledEmptyEndpoint(t *testing.T) {
	ctx := context.Background()
	store := seedMultiNICTestStore(t)

	var hits atomic.Int32
	srvRedirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Location", "/mcp")
		w.WriteHeader(http.StatusTemporaryRedirect)
	}))
	defer srvRedirect.Close()
	if res, err := NewClient(srvRedirect.URL).Compile(ctx, store, "prod-core", "delete vm vm-custom-net0"); err == nil || res != nil {
		t.Fatalf("expected 307 redirect rejected without fallback, got res=%+v err=%v", res, err)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected redirect not followed (1 hit), got %d", hits.Load())
	}

	for _, badEndpoint := range []string{"htps://jev.local", "http:///mcp", "http://jev.local:99999"} {
		if res, err := NewClient(badEndpoint).Compile(ctx, store, "prod-core", "delete vm vm-custom-net0"); err == nil || res != nil {
			t.Fatalf("endpoint %q: expected rejection without fallback, got res=%+v err=%v", badEndpoint, res, err)
		}
	}

	const validDeleteBody = `{"jsonrpc":"2.0","id":1,"result":{"isError":false,"structuredContent":{"mode":"TRANSACTION_MODE_STAGED","engine_source":"DECISION_ENGINE_SOURCE_GEMINI","operations":[{"operation_id":"op-1","action":"OPERATION_ACTION_DELETE","kind":"RESOURCE_KIND_VIRTUAL_MACHINE","target_name":"vm-custom-net0"}]}}}`
	for _, tc := range []struct {
		name string
		body string
	}{
		{name: "trailing non-json", body: validDeleteBody + "broken"},
		{name: "trailing second json object", body: validDeleteBody + `{"extra":1}`},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(tc.body))
		}))
		res, err := NewClient(srv.URL).Compile(ctx, store, "prod-core", "delete vm vm-custom-net0")
		srv.Close()
		if err == nil || res != nil {
			t.Fatalf("%s: expected error without fallback, got res=%+v err=%v", tc.name, res, err)
		}
	}

	srvWS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(validDeleteBody + " \n\t "))
	}))
	defer srvWS.Close()
	resWS, err := NewClient(srvWS.URL).Compile(ctx, store, "prod-core", "delete vm vm-custom-net0")
	if err != nil || resWS.EngineSource != arkv1.DecisionEngineSource_DECISION_ENGINE_SOURCE_GEMINI || len(resWS.Operations) != 1 {
		t.Fatalf("expected valid JSON + trailing whitespace accepted as GEMINI, got res=%+v err=%v", resWS, err)
	}

	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if res, err := NewClient("").Compile(canceledCtx, store, "prod-core", "delete vm vm-custom-net0"); !errors.Is(err, context.Canceled) || res != nil {
		t.Fatalf("expected context.Canceled on empty endpoint, got res=%+v err=%v", res, err)
	}

	expiredCtx, expireCancel := context.WithDeadline(ctx, time.Now().Add(-time.Second))
	defer expireCancel()
	if res, err := NewClient("").Compile(expiredCtx, store, "prod-core", "delete vm vm-custom-net0"); !errors.Is(err, context.DeadlineExceeded) || res != nil {
		t.Fatalf("expected context.DeadlineExceeded on empty endpoint, got res=%+v err=%v", res, err)
	}
}
