package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	"github.com/ark-cloud-os/ark-control-plane/pkg/gitengine"
	"github.com/ark-cloud-os/ark-control-plane/pkg/jevbridge"
	"github.com/ark-cloud-os/ark-control-plane/pkg/upgrade"
	"github.com/ark-cloud-os/ark-control-plane/pkg/validator"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"github.com/ark-cloud-os/ark-proto/gen/go/ark/v1/arkv1connect"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"
)

func newPhase5HarnessWithServer(t *testing.T, optsOverride ...func(*ServerOptions)) (*Server, *httptest.Server, *cache.Store, *gitengine.Engine) {
	t.Helper()
	ctx := context.Background()
	eng, err := gitengine.OpenBare(filepath.Join(t.TempDir(), "state.git"), gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("OpenBare: %v", err)
	}
	store := cache.NewStore(true)
	if err := store.Seed(ctx, eng); err != nil {
		t.Fatalf("Seed: %v", err)
	}
	val := validator.NewValidator(store, validator.StandaloneDryRunner{})
	upg := upgrade.NewManager(store, eng, nil)
	opts := ServerOptions{}
	for _, fn := range optsOverride {
		if fn != nil {
			fn(&opts)
		}
	}
	srv := NewServerWithOptions(store, eng, val, upg, nil, opts)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return srv, ts, store, eng
}

func newPhase5Harness(t *testing.T, optsOverride ...func(*ServerOptions)) (*httptest.Server, *cache.Store, *gitengine.Engine) {
	t.Helper()
	_, ts, store, eng := newPhase5HarnessWithServer(t, optsOverride...)
	return ts, store, eng
}

func makeStruct(t *testing.T, m map[string]any) *structpb.Struct {
	t.Helper()
	st, err := structpb.NewStruct(m)
	if err != nil {
		t.Fatalf("structpb.NewStruct: %v", err)
	}
	return st
}

func TestPhase5StagedTransactionTopologicalAndConflictSafety(t *testing.T) {
	ts, store, eng := newPhase5Harness(t)
	ctx := context.Background()
	txClient := arkv1connect.NewTransactionServiceClient(ts.Client(), ts.URL)

	vmOp := &arkv1.TransactionOperation{
		OperationId: "op-vm",
		Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
		Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
		TenantId:    "prod-core",
		TargetName:  "vm-staged-01",
		Spec: makeStruct(t, map[string]any{
			"id":         "vm-staged-01",
			"vcpu":       2,
			"memory_mib": 2048,
			"image_ref":  "ubuntu:24.04",
			"node_name":  "ark-node-01",
			"nics": []any{
				map[string]any{"nic_name": "eth0", "subnet_id": "sub-staged-01", "ip_address": "10.77.1.10"},
			},
		}),
	}
	subOp := &arkv1.TransactionOperation{
		OperationId: "op-sub",
		Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
		Kind:        arkv1.ResourceKind_RESOURCE_KIND_SUBNET,
		TenantId:    "prod-core",
		TargetName:  "sub-staged-01",
		Spec: makeStruct(t, map[string]any{
			"id":           "sub-staged-01",
			"vpc_id":       "vpc-staged-01",
			"cidr_block":   "10.77.1.0/24",
			"gateway_ip":   "10.77.1.1",
			"vlan_id":      177,
			"nat_outgoing": true,
		}),
	}
	vpcOp := &arkv1.TransactionOperation{
		OperationId: "op-vpc",
		Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
		Kind:        arkv1.ResourceKind_RESOURCE_KIND_VPC,
		TenantId:    "prod-core",
		TargetName:  "vpc-staged-01",
		Spec: makeStruct(t, map[string]any{
			"id":         "vpc-staged-01",
			"cidr_block": "10.77.0.0/16",
		}),
	}

	valResp, err := txClient.ValidateTransaction(ctx, connect.NewRequest(&arkv1.ValidateTransactionRequest{
		Mode:       arkv1.TransactionMode_TRANSACTION_MODE_STAGED,
		Comment:    "Out-of-order staged bundle",
		Operations: []*arkv1.TransactionOperation{vmOp, subOp, vpcOp},
	}))
	if err != nil {
		t.Fatalf("ValidateTransaction: %v", err)
	}
	if !valResp.Msg.Valid {
		t.Fatalf("expected Valid=true, got results=%+v", valResp.Msg.Results)
	}
	if valResp.Msg.HeadRevisionId == "" {
		t.Fatal("expected non-empty HeadRevisionId")
	}
	wantOrder := []string{"op-vpc", "op-sub", "op-vm"}
	if len(valResp.Msg.ExecutionOrderIds) != len(wantOrder) {
		t.Fatalf("ExecutionOrderIds = %v, want %v", valResp.Msg.ExecutionOrderIds, wantOrder)
	}
	for i, id := range wantOrder {
		if valResp.Msg.ExecutionOrderIds[i] != id {
			t.Fatalf("ExecutionOrderIds = %v, want %v", valResp.Msg.ExecutionOrderIds, wantOrder)
		}
	}

	staleErrResp, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:                   arkv1.TransactionMode_TRANSACTION_MODE_STAGED,
		Comment:                "Stale head commit",
		Operations:             []*arkv1.TransactionOperation{vmOp, subOp, vpcOp},
		ExpectedHeadRevisionId: "deadbeef",
	}))
	if err == nil || connect.CodeOf(err) != connect.CodeAborted || staleErrResp != nil {
		t.Fatalf("expected CodeAborted on stale head, got err=%v resp=%v", err, staleErrResp)
	}

	commitResp, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:                   arkv1.TransactionMode_TRANSACTION_MODE_STAGED,
		Comment:                "Commit staged VPC+Subnet+VM",
		Operations:             []*arkv1.TransactionOperation{vmOp, subOp, vpcOp},
		ExpectedHeadRevisionId: valResp.Msg.HeadRevisionId,
	}))
	if err != nil {
		t.Fatalf("CommitTransaction: %v", err)
	}
	if commitResp.Msg.GetReceipt().GetRevision().GetId() == "" {
		t.Fatal("expected committed revision id")
	}
	if _, ok := store.GetVpc("prod-core", "vpc-staged-01"); !ok {
		t.Fatal("expected vpc-staged-01 in store")
	}
	if _, ok := store.GetSubnet("prod-core", "sub-staged-01"); !ok {
		t.Fatal("expected sub-staged-01 in store")
	}
	if _, ok := store.GetWorkload("prod-core", "vm-staged-01"); !ok {
		t.Fatal("expected vm-staged-01 in store")
	}
	treeFiles, err := eng.CurrentTreeFiles()
	if err != nil {
		t.Fatalf("CurrentTreeFiles: %v", err)
	}
	if _, ok := treeFiles["tenants/prod-core/virtual-machine/vm-staged-01/manifest.yaml"]; !ok {
		t.Fatal("expected vm-staged-01 manifest in git tree")
	}

	freeOp := &arkv1.TransactionOperation{
		OperationId: "op-free",
		Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
		Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
		TenantId:    "prod-core",
		TargetName:  "vm-free-leak-check",
		Spec: makeStruct(t, map[string]any{
			"id": "vm-free-leak-check", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
			"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.211"}},
		}),
	}
	conflictOp := &arkv1.TransactionOperation{
		OperationId: "op-conflict",
		Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
		Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
		TenantId:    "prod-core",
		TargetName:  "vm-conflict-ip",
		Spec: makeStruct(t, map[string]any{
			"id": "vm-conflict-ip", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
			"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.10"}},
		}),
	}
	if _, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:       arkv1.TransactionMode_TRANSACTION_MODE_STAGED,
		Comment:    "Should abort atomically",
		Operations: []*arkv1.TransactionOperation{freeOp, conflictOp},
	})); err == nil {
		t.Fatal("expected conflict batch commit to fail")
	}
	if owner, taken := store.HasIP("10.20.1.211"); taken {
		t.Fatalf("expected free IP 10.20.1.211 unlocked after abort, held by %s", owner)
	}

	deleteAPI := &arkv1.TransactionOperation{
		OperationId: "op-del-api",
		Action:      arkv1.OperationAction_OPERATION_ACTION_DELETE,
		Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
		TenantId:    "prod-core",
		TargetName:  "api-gateway-01",
	}
	stealIP := &arkv1.TransactionOperation{
		OperationId: "op-steal-ip",
		Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
		Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
		TenantId:    "prod-core",
		TargetName:  "vm-steal-ip",
		Spec: makeStruct(t, map[string]any{
			"id": "vm-steal-ip", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04", "node_name": "ark-node-01",
			"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.10"}},
		}),
	}
	sameBatchVal, err := txClient.ValidateTransaction(ctx, connect.NewRequest(&arkv1.ValidateTransactionRequest{
		Mode:       arkv1.TransactionMode_TRANSACTION_MODE_STAGED,
		Comment:    "Disallow same-batch IP reuse",
		Operations: []*arkv1.TransactionOperation{deleteAPI, stealIP},
	}))
	if err != nil {
		t.Fatalf("ValidateTransaction same-batch IP reuse: %v", err)
	}
	if sameBatchVal.Msg.Valid {
		t.Fatalf("expected Valid=false on same-batch IP reuse, got %+v", sameBatchVal.Msg)
	}
	foundSameBatchConflict := false
	for _, r := range sameBatchVal.Msg.Results {
		if !r.Passed && r.ErrorCode == "IP_CONFLICT" {
			foundSameBatchConflict = true
			break
		}
	}
	if !foundSameBatchConflict {
		t.Fatalf("expected IP_CONFLICT result on same-batch IP reuse, got %+v", sameBatchVal.Msg.Results)
	}
	if _, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:                   arkv1.TransactionMode_TRANSACTION_MODE_STAGED,
		Comment:                "Commit same-batch IP reuse must abort",
		Operations:             []*arkv1.TransactionOperation{deleteAPI, stealIP},
		ExpectedHeadRevisionId: sameBatchVal.Msg.HeadRevisionId,
	})); err == nil || connect.CodeOf(err) != connect.CodeAlreadyExists {
		t.Fatalf("expected CodeAlreadyExists on same-batch IP reuse, got %v", err)
	}
}

func TestPhase5PatchBayTraceRewireAndWatchTopology(t *testing.T) {
	ts, store, _ := newPhase5Harness(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	netClient := arkv1connect.NewNetworkServiceClient(ts.Client(), ts.URL)
	diagClient := arkv1connect.NewNetworkDiagnosticsServiceClient(ts.Client(), ts.URL)
	patchBayClient := arkv1connect.NewPatchBayServiceClient(ts.Client(), ts.URL)

	stream, err := netClient.WatchTopology(ctx, connect.NewRequest(&arkv1.WatchTopologyRequest{
		TenantId: "prod-core",
	}))
	if err != nil {
		t.Fatalf("WatchTopology: %v", err)
	}
	defer stream.Close()

	if !stream.Receive() {
		t.Fatalf("expected initial topology snapshot, err=%v", stream.Err())
	}
	initTopo := stream.Msg().GetTopology()
	if initTopo == nil || len(initTopo.Nodes) == 0 {
		t.Fatalf("expected populated initial topology nodes, got %+v", initTopo)
	}
	hasRelations := false
	for _, n := range initTopo.Nodes {
		if n.Relations != nil && (n.Relations.VpcId != "" || n.Relations.SubnetId != "") {
			hasRelations = true
			break
		}
	}
	if !hasRelations {
		t.Fatal("expected TopologyNode.Relations populated on initial snapshot")
	}

	traceResp, err := diagClient.TracePacket(ctx, connect.NewRequest(&arkv1.TracePacketRequest{
		TenantId:              "prod-core",
		SourceWorkloadId:      "api-gateway-01",
		DestinationWorkloadId: "redis-cache",
		Protocol:              "tcp",
		DestinationPort:       443,
	}))
	if err != nil {
		t.Fatalf("TracePacket: %v", err)
	}
	if traceResp.Msg.FinalVerdict != arkv1.TraceVerdict_TRACE_VERDICT_ALLOW {
		t.Fatalf("FinalVerdict = %v, want ALLOW", traceResp.Msg.FinalVerdict)
	}
	if len(traceResp.Msg.Hops) < 2 {
		t.Fatalf("expected >= 2 hops, got %d", len(traceResp.Msg.Hops))
	}
	if traceResp.Msg.EngineMode != "standalone-sim" {
		t.Fatalf("EngineMode = %q, want standalone-sim", traceResp.Msg.EngineMode)
	}

	beforeWL, ok := store.GetWorkload("prod-core", "redis-cache")
	if !ok || beforeWL.Spec == nil || len(beforeWL.Spec.Nics) == 0 {
		t.Fatal("expected seeded redis-cache with NIC")
	}
	origSubnet := beforeWL.Spec.Nics[0].SubnetId

	stagedRewire, err := patchBayClient.RewireWorkloadNic(ctx, connect.NewRequest(&arkv1.RewireWorkloadNicRequest{
		TenantId:       "prod-core",
		WorkloadId:     "redis-cache",
		NicName:        "eth0",
		TargetSubnetId: "subnet-db",
		Mode:           arkv1.TransactionMode_TRANSACTION_MODE_STAGED,
		DryRunOnly:     true,
	}))
	if err != nil {
		t.Fatalf("RewireWorkloadNic staged: %v", err)
	}
	if stagedRewire.Msg.StagedOperation == nil || !stagedRewire.Msg.GetValidation().GetValid() || stagedRewire.Msg.Receipt != nil {
		t.Fatalf("unexpected staged rewire response: %+v", stagedRewire.Msg)
	}
	afterStagedWL, _ := store.GetWorkload("prod-core", "redis-cache")
	if afterStagedWL.Spec.Nics[0].SubnetId != origSubnet {
		t.Fatalf("staged rewire must not mutate workload, subnet changed %s -> %s", origSubnet, afterStagedWL.Spec.Nics[0].SubnetId)
	}

	topoUpdates := make(chan *arkv1.NetworkTopology, 4)
	go func() {
		for stream.Receive() {
			if topo := stream.Msg().GetTopology(); topo != nil {
				topoUpdates <- topo
			}
		}
	}()

	immediateRewire, err := patchBayClient.RewireWorkloadNic(ctx, connect.NewRequest(&arkv1.RewireWorkloadNicRequest{
		TenantId:       "prod-core",
		WorkloadId:     "redis-cache",
		NicName:        "eth0",
		TargetSubnetId: "subnet-db",
		Mode:           arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
	}))
	if err != nil {
		t.Fatalf("RewireWorkloadNic immediate: %v", err)
	}
	if immediateRewire.Msg.Receipt == nil || immediateRewire.Msg.AllocatedIp == "" {
		t.Fatalf("expected Receipt and AllocatedIp, got %+v", immediateRewire.Msg)
	}
	updatedWL, _ := store.GetWorkload("prod-core", "redis-cache")
	if updatedWL.Spec.Nics[0].SubnetId != "subnet-db" || updatedWL.Spec.Nics[0].IpAddress != immediateRewire.Msg.AllocatedIp {
		t.Fatalf("workload NIC not updated after rewire: %+v", updatedWL.Spec.Nics[0])
	}

	select {
	case pushed := <-topoUpdates:
		if pushed == nil || len(pushed.Edges) == 0 {
			t.Fatal("expected pushed topology with edges")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for WatchTopology update push after NIC rewire")
	}

	staleRev := updatedWL.GetRevision().GetId()
	if staleRev == "" {
		t.Fatal("expected non-empty revision id after immediate rewire")
	}
	stagedBack, err := patchBayClient.RewireWorkloadNic(ctx, connect.NewRequest(&arkv1.RewireWorkloadNicRequest{
		TenantId:       "prod-core",
		WorkloadId:     "redis-cache",
		NicName:        "eth0",
		TargetSubnetId: "subnet-app",
		Mode:           arkv1.TransactionMode_TRANSACTION_MODE_STAGED,
		DryRunOnly:     true,
	}))
	if err != nil {
		t.Fatalf("RewireWorkloadNic staged back: %v", err)
	}
	if stagedBack.Msg.StagedOperation == nil || !stagedBack.Msg.StagedOperation.PartialNicRewire || stagedBack.Msg.StagedOperation.ExpectedResourceRevisionId != staleRev {
		t.Fatalf("expected PartialNicRewire=true and ExpectedResourceRevisionId=%q, got %+v", staleRev, stagedBack.Msg.StagedOperation)
	}

	txClient := arkv1connect.NewTransactionServiceClient(ts.Client(), ts.URL)
	scaleSpec := map[string]any{
		"id":         "redis-cache",
		"vcpu":       3,
		"memory_mib": updatedWL.Spec.MemoryMib,
		"image_ref":  updatedWL.Spec.ImageRef,
		"node_name":  updatedWL.NodeName,
		"nics": []any{
			map[string]any{
				"nic_name":   "eth0",
				"subnet_id":  updatedWL.Spec.Nics[0].SubnetId,
				"ip_address": updatedWL.Spec.Nics[0].IpAddress,
			},
		},
	}
	if _, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "Concurrent vcpu scale before staged rewire commits",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-scale-redis",
				Action:      arkv1.OperationAction_OPERATION_ACTION_UPDATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "redis-cache",
				Spec:        makeStruct(t, scaleSpec),
			},
		},
	})); err != nil {
		t.Fatalf("commit scale redis-cache: %v", err)
	}

	if _, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:       arkv1.TransactionMode_TRANSACTION_MODE_STAGED,
		Comment:    "Stale staged NIC rewire must abort",
		Operations: []*arkv1.TransactionOperation{stagedBack.Msg.StagedOperation},
	})); err == nil || connect.CodeOf(err) != connect.CodeAborted {
		t.Fatalf("expected CodeAborted on stale ExpectedResourceRevisionId, got %v", err)
	}

	scaledWL, _ := store.GetWorkload("prod-core", "redis-cache")
	partialRewireOp := &arkv1.TransactionOperation{
		OperationId:                "op-partial-rewire-redis",
		Action:                     arkv1.OperationAction_OPERATION_ACTION_UPDATE,
		Kind:                       arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
		TenantId:                   "prod-core",
		TargetName:                 "redis-cache",
		ExpectedResourceRevisionId: scaledWL.GetRevision().GetId(),
		PartialNicRewire:           true,
		Spec: makeStruct(t, map[string]any{
			"subnet_id": "subnet-app",
			"nics": []any{
				map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.77"},
			},
		}),
	}
	if _, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:       arkv1.TransactionMode_TRANSACTION_MODE_STAGED,
		Comment:    "Partial NIC rewire preserves concurrent vcpu and image_ref",
		Operations: []*arkv1.TransactionOperation{partialRewireOp},
	})); err != nil {
		t.Fatalf("CommitTransaction partial NIC rewire: %v", err)
	}
	afterPartialWL, _ := store.GetWorkload("prod-core", "redis-cache")
	if afterPartialWL.Spec.Vcpu != 3 || afterPartialWL.Spec.ImageRef != updatedWL.Spec.ImageRef {
		t.Fatalf("partial NIC rewire clobbered fields: vcpu=%d image=%q", afterPartialWL.Spec.Vcpu, afterPartialWL.Spec.ImageRef)
	}
	if len(afterPartialWL.Spec.Nics) == 0 || afterPartialWL.Spec.Nics[0].SubnetId != "subnet-app" || afterPartialWL.Spec.Nics[0].IpAddress != "10.20.1.77" {
		t.Fatalf("partial NIC rewire did not update NIC: %+v", afterPartialWL.Spec.Nics)
	}
}

func TestPhase5JevCompileIntentSafetyLockAndFallback(t *testing.T) {
	ctx := context.Background()
	responseKind := "RESOURCE_KIND_VIRTUAL_MACHINE"

	mockMCP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer jev-secret-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var rpcReq struct {
			Method string `json:"method"`
			Params struct {
				Arguments struct {
					TenantContext *jevbridge.TenantContext `json:"tenant_context"`
				} `json:"arguments"`
			} `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&rpcReq); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if rpcReq.Params.Arguments.TenantContext == nil || len(rpcReq.Params.Arguments.TenantContext.Subnets) == 0 {
			http.Error(w, "missing tenant_context subnets", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0",
			"id":      1,
			"result": map[string]any{
				"isError": false,
				"structuredContent": map[string]any{
					"mode":          "TRANSACTION_MODE_IMMEDIATE",
					"comment":       "AI suggested",
					"auto_commit":   true,
					"engine_source": "DECISION_ENGINE_SOURCE_GEMINI",
					"model_id":      "gemini-3.5-flash-lite",
					"operations": []map[string]any{
						{
							"operation_id": "op-gemini-1",
							"action":       "OPERATION_ACTION_CREATE",
							"kind":         responseKind,
							"tenant_id":    "wrong-tenant",
							"target_name":  "jev-api",
							"spec": map[string]any{
								"id": "jev-api", "vcpu": 4, "memory_mib": 8192, "image_ref": "ubuntu:24.04",
								"nics": []map[string]any{{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.99"}},
							},
						},
					},
					"ghost_state": map[string]any{
						"staged_only":           false,
						"auto_commit":           true,
						"requires_confirmation": false,
						"decision_summary":      "Gemini planned jev-api on subnet-app",
						"reasoning_tags":        []string{"gemini-decision"},
						"resource_diffs": []map[string]any{
							{
								"operation_id": "op-gemini-1",
								"action":       "OPERATION_ACTION_CREATE",
								"kind":         responseKind,
								"target_name":  "jev-api",
								"preview_note": "Ghost diff for jev-api",
							},
						},
					},
				},
			},
		})
	}))
	defer mockMCP.Close()

	ts, store, eng := newPhase5Harness(t, func(o *ServerOptions) {
		o.JevBridge = jevbridge.NewClientWithToken(mockMCP.URL, "jev-secret-token")
	})
	txClient := arkv1connect.NewTransactionServiceClient(ts.Client(), ts.URL)
	intentClient := arkv1connect.NewIntentServiceClient(ts.Client(), ts.URL)

	headBefore, err := eng.HeadRevision()
	if err != nil {
		t.Fatalf("HeadRevision before: %v", err)
	}

	resp, err := intentClient.CompileIntent(ctx, connect.NewRequest(&arkv1.CompileIntentRequest{
		TenantId: "prod-core",
		Prompt:   "create vm jev-api with 4 vcpu 8gb",
	}))
	if err != nil {
		t.Fatalf("CompileIntent gemini: %v", err)
	}
	if resp.Msg.Mode != arkv1.TransactionMode_TRANSACTION_MODE_STAGED {
		t.Fatalf("Mode = %v, want STAGED", resp.Msg.Mode)
	}
	if !resp.Msg.GhostPreview.GetStagedOnly() || resp.Msg.GhostPreview.GetAutoCommit() || !resp.Msg.GhostPreview.GetRequiresConfirmation() {
		t.Fatalf("safety lock failed on GhostPreview: %+v", resp.Msg.GhostPreview)
	}
	if resp.Msg.GhostPreview.GetGhostDraftId() == "" || resp.Msg.GhostPreview.GetOperationsDigest() == "" || resp.Msg.GhostPreview.GetHeadRevisionId() != headBefore {
		t.Fatalf("expected server-issued GhostDraftId/OperationsDigest/HeadRevisionId=%q, got %+v", headBefore, resp.Msg.GhostPreview)
	}
	if len(resp.Msg.Operations) != 1 || resp.Msg.Operations[0].TenantId != "prod-core" {
		t.Fatalf("tenant overwrite failed: %+v", resp.Msg.Operations)
	}
	if resp.Msg.EngineSource != arkv1.DecisionEngineSource_DECISION_ENGINE_SOURCE_GEMINI || resp.Msg.ModelId != "gemini-3.5-flash-lite" {
		t.Fatalf("unexpected engine metadata: source=%v model=%q", resp.Msg.EngineSource, resp.Msg.ModelId)
	}
	if !resp.Msg.GetValidation().GetValid() {
		t.Fatalf("expected dry-run valid=true, got %+v", resp.Msg.Validation)
	}
	headAfter, _ := eng.HeadRevision()
	if headAfter != headBefore {
		t.Fatalf("CompileIntent must not commit to Git: head %s -> %s", headBefore, headAfter)
	}

	if _, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:                   arkv1.TransactionMode_TRANSACTION_MODE_STAGED,
		Comment:                "Reject unconfirmed ghost draft",
		Operations:             resp.Msg.Operations,
		ExpectedHeadRevisionId: resp.Msg.GhostPreview.HeadRevisionId,
		GhostDraftId:           resp.Msg.GhostPreview.GhostDraftId,
		GhostConfirmed:         false,
	})); err == nil || connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("expected CodeFailedPrecondition when GhostConfirmed=false, got %v", err)
	}

	tamperedOp := &arkv1.TransactionOperation{
		OperationId: resp.Msg.Operations[0].OperationId,
		Action:      resp.Msg.Operations[0].Action,
		Kind:        resp.Msg.Operations[0].Kind,
		TenantId:    resp.Msg.Operations[0].TenantId,
		TargetName:  "jev-tampered",
		Spec:        resp.Msg.Operations[0].Spec,
	}
	if _, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:                   arkv1.TransactionMode_TRANSACTION_MODE_STAGED,
		Comment:                "Reject tampered ghost draft operations",
		Operations:             []*arkv1.TransactionOperation{tamperedOp},
		ExpectedHeadRevisionId: resp.Msg.GhostPreview.HeadRevisionId,
		GhostDraftId:           resp.Msg.GhostPreview.GhostDraftId,
		GhostConfirmed:         true,
	})); err == nil || connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("expected CodeFailedPrecondition on tampered Ghost operations, got %v", err)
	}

	if _, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:                   arkv1.TransactionMode_TRANSACTION_MODE_STAGED,
		Comment:                "Confirm valid Ghost draft",
		Operations:             resp.Msg.Operations,
		ExpectedHeadRevisionId: resp.Msg.GhostPreview.HeadRevisionId,
		GhostDraftId:           resp.Msg.GhostPreview.GhostDraftId,
		GhostConfirmed:         true,
	})); err != nil {
		t.Fatalf("expected valid confirmed Ghost draft commit to succeed: %v", err)
	}
	if _, ok := store.GetWorkload("prod-core", "jev-api"); !ok {
		t.Fatal("expected jev-api in store after confirmed Ghost commit")
	}

	if _, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:                   arkv1.TransactionMode_TRANSACTION_MODE_STAGED,
		Comment:                "Reject Ghost draft replay",
		Operations:             resp.Msg.Operations,
		ExpectedHeadRevisionId: resp.Msg.GhostPreview.HeadRevisionId,
		GhostDraftId:           resp.Msg.GhostPreview.GhostDraftId,
		GhostConfirmed:         true,
	})); err == nil || connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("expected CodeFailedPrecondition on Ghost draft replay, got %v", err)
	}

	responseKind = "RESOURCE_KIND_PLUGIN"
	if _, err := intentClient.CompileIntent(ctx, connect.NewRequest(&arkv1.CompileIntentRequest{
		TenantId: "prod-core",
		Prompt:   "install plugin",
	})); err == nil || connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("expected CodeInvalidArgument for PLUGIN kind, got %v", err)
	}

	offlineTS, offlineStore, offlineEng := newPhase5Harness(t, func(o *ServerOptions) {
		o.JevBridge = jevbridge.NewClient("")
	})
	offlineIntentClient := arkv1connect.NewIntentServiceClient(offlineTS.Client(), offlineTS.URL)
	offlineHeadBefore, _ := offlineEng.HeadRevision()

	koResp, err := offlineIntentClient.CompileIntent(ctx, connect.NewRequest(&arkv1.CompileIntentRequest{
		TenantId: "prod-core",
		Prompt:   "vm-ko-01 4 vcpu 8gb 생성",
	}))
	if err != nil {
		t.Fatalf("CompileIntent offline KO: %v", err)
	}
	if koResp.Msg.EngineSource != arkv1.DecisionEngineSource_DECISION_ENGINE_SOURCE_DETERMINISTIC_FALLBACK {
		t.Fatalf("EngineSource = %v, want DETERMINISTIC_FALLBACK", koResp.Msg.EngineSource)
	}
	if koResp.Msg.Mode != arkv1.TransactionMode_TRANSACTION_MODE_STAGED || !koResp.Msg.GetValidation().GetValid() {
		t.Fatalf("unexpected offline KO response: mode=%v validation=%+v", koResp.Msg.Mode, koResp.Msg.Validation)
	}
	if len(koResp.Msg.Operations) != 1 || koResp.Msg.Operations[0].TargetName != "vm-ko-01" {
		t.Fatalf("expected target vm-ko-01, got %+v", koResp.Msg.Operations)
	}

	enSubResp, err := offlineIntentClient.CompileIntent(ctx, connect.NewRequest(&arkv1.CompileIntentRequest{
		TenantId: "prod-core",
		Prompt:   "Create VM app-01 in subnet subnet-db",
	}))
	if err != nil {
		t.Fatalf("CompileIntent EN subnet ref: %v", err)
	}
	if !enSubResp.Msg.GetValidation().GetValid() || len(enSubResp.Msg.Operations) != 1 || enSubResp.Msg.Operations[0].TargetName != "app-01" {
		t.Fatalf("unexpected EN subnet ref compile result: %+v", enSubResp.Msg)
	}
	if nics, ok := enSubResp.Msg.Operations[0].Spec.AsMap()["nics"].([]any); !ok || len(nics) == 0 {
		t.Fatalf("expected NICs in app-01 spec, got %+v", enSubResp.Msg.Operations[0].Spec.AsMap())
	} else if firstNic, ok := nics[0].(map[string]any); !ok || firstNic["subnet_id"] != "subnet-db" {
		t.Fatalf("expected subnet-db on app-01 NIC, got %+v", firstNic)
	}

	koSubResp, err := offlineIntentClient.CompileIntent(ctx, connect.NewRequest(&arkv1.CompileIntentRequest{
		TenantId: "prod-core",
		Prompt:   "서브넷 subnet-db에 VM app-02 생성",
	}))
	if err != nil {
		t.Fatalf("CompileIntent KO subnet ref: %v", err)
	}
	if !koSubResp.Msg.GetValidation().GetValid() || len(koSubResp.Msg.Operations) != 1 || koSubResp.Msg.Operations[0].TargetName != "app-02" {
		t.Fatalf("unexpected KO subnet ref compile result: %+v", koSubResp.Msg)
	}
	if nics, ok := koSubResp.Msg.Operations[0].Spec.AsMap()["nics"].([]any); !ok || len(nics) == 0 {
		t.Fatalf("expected NICs in app-02 spec, got %+v", koSubResp.Msg.Operations[0].Spec.AsMap())
	} else if firstNic, ok := nics[0].(map[string]any); !ok || firstNic["subnet_id"] != "subnet-db" {
		t.Fatalf("expected subnet-db on app-02 NIC, got %+v", firstNic)
	}

	seededAPI, _ := offlineStore.GetWorkload("prod-core", "api-gateway-01")
	updateResp, err := offlineIntentClient.CompileIntent(ctx, connect.NewRequest(&arkv1.CompileIntentRequest{
		TenantId: "prod-core",
		Prompt:   "resize vm api-gateway-01 to 6 vcpu",
	}))
	if err != nil {
		t.Fatalf("CompileIntent safe UPDATE: %v", err)
	}
	if !updateResp.Msg.GetValidation().GetValid() || len(updateResp.Msg.Operations) != 1 || updateResp.Msg.Operations[0].Action != arkv1.OperationAction_OPERATION_ACTION_UPDATE {
		t.Fatalf("unexpected UPDATE compile result: %+v", updateResp.Msg)
	}
	uSpec := updateResp.Msg.Operations[0].Spec.AsMap()
	if int(uSpec["vcpu"].(float64)) != 6 || uSpec["image_ref"] != seededAPI.Spec.ImageRef || uint64(uSpec["memory_mib"].(float64)) != seededAPI.Spec.MemoryMib {
		t.Fatalf("UPDATE did not preserve seeded fields: %+v (seeded image=%q mem=%d)", uSpec, seededAPI.Spec.ImageRef, seededAPI.Spec.MemoryMib)
	}
	if nics, ok := uSpec["nics"].([]any); !ok || len(nics) == 0 {
		t.Fatalf("UPDATE wiped seeded NICs: %+v", uSpec)
	} else if firstNic, ok := nics[0].(map[string]any); !ok || firstNic["subnet_id"] != "subnet-app" || firstNic["ip_address"] != "10.20.1.10" {
		t.Fatalf("UPDATE did not preserve seeded NIC: %+v", firstNic)
	}

	offlineHeadAfter, _ := offlineEng.HeadRevision()
	if offlineHeadAfter != offlineHeadBefore {
		t.Fatalf("offline CompileIntent must not commit to Git: %s -> %s", offlineHeadBefore, offlineHeadAfter)
	}
}

type testBlockingLease struct {
	opMu    sync.Mutex
	gateMu  sync.Mutex
	armed   atomic.Bool
	entered chan struct{}
	release chan struct{}
}

func newTestBlockingLease() *testBlockingLease {
	return &testBlockingLease{}
}

func (l *testBlockingLease) arm() (<-chan struct{}, func()) {
	entered := make(chan struct{})
	release := make(chan struct{})
	l.gateMu.Lock()
	l.entered = entered
	l.release = release
	l.armed.Store(true)
	l.gateMu.Unlock()
	var once sync.Once
	return entered, func() {
		once.Do(func() {
			close(release)
		})
	}
}

func (l *testBlockingLease) Acquire(ctx context.Context) error {
	if l.armed.Swap(false) {
		l.gateMu.Lock()
		entered := l.entered
		release := l.release
		l.gateMu.Unlock()
		if entered != nil {
			close(entered)
		}
		if release != nil {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-release:
			}
		}
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
	}
	l.opMu.Lock()
	return nil
}

func (l *testBlockingLease) Release(_ context.Context) error {
	l.opMu.Unlock()
	return nil
}

func TestPhase5GhostProvenanceRetryAndExpiry(t *testing.T) {
	ctx := context.Background()
	nextTarget := "vm-ghost-test"
	nextIP := "10.20.1.121"

	mockMCP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0",
			"id":      1,
			"result": map[string]any{
				"isError": false,
				"structuredContent": map[string]any{
					"mode":          "TRANSACTION_MODE_STAGED",
					"comment":       "Ghost test compile",
					"engine_source": "DECISION_ENGINE_SOURCE_GEMINI",
					"model_id":      "gemini-3.5-flash-lite",
					"operations": []map[string]any{
						{
							"operation_id": "op-ghost-1",
							"action":       "OPERATION_ACTION_CREATE",
							"kind":         "RESOURCE_KIND_VIRTUAL_MACHINE",
							"tenant_id":    "prod-core",
							"target_name":  nextTarget,
							"spec": map[string]any{
								"id": nextTarget, "vcpu": 4, "memory_mib": 4096, "image_ref": "ubuntu:24.04",
								"nics": []map[string]any{{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": nextIP}},
							},
						},
					},
					"ghost_state": map[string]any{
						"staged_only":           true,
						"auto_commit":           false,
						"requires_confirmation": true,
						"decision_summary":      "Ghost draft",
					},
				},
			},
		})
	}))
	defer mockMCP.Close()

	lease := newTestBlockingLease()
	repoDir := filepath.Join(t.TempDir(), "state.git")
	eng, err := gitengine.OpenBare(repoDir, lease)
	if err != nil {
		t.Fatalf("OpenBare: %v", err)
	}
	store := cache.NewStore(true)
	if err := store.Seed(ctx, eng); err != nil {
		t.Fatalf("Seed: %v", err)
	}
	val := validator.NewValidator(store, validator.StandaloneDryRunner{})
	upg := upgrade.NewManager(store, eng, nil)
	srv := NewServerWithOptions(store, eng, val, upg, nil, ServerOptions{
		JevBridge: jevbridge.NewClient(mockMCP.URL),
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	txClient := arkv1connect.NewTransactionServiceClient(ts.Client(), ts.URL)
	intentClient := arkv1connect.NewIntentServiceClient(ts.Client(), ts.URL)

	compReq := connect.NewRequest(&arkv1.CompileIntentRequest{
		TenantId: "prod-core",
		Prompt:   "create vm-ghost-test",
	})
	compReq.Header().Set("Authorization", "Bearer user:alice@ark.io")
	compResp, err := intentClient.CompileIntent(ctx, compReq)
	if err != nil {
		t.Fatalf("CompileIntent alice: %v", err)
	}
	draft1 := compResp.Msg.GhostPreview.GhostDraftId
	head1 := compResp.Msg.GhostPreview.HeadRevisionId
	origDigest := compResp.Msg.GhostPreview.OperationsDigest
	ops1 := compResp.Msg.Operations

	bypassWithSrc := connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:                   arkv1.TransactionMode_TRANSACTION_MODE_STAGED,
		Comment:                "Bypass keeping SourceGhostDraftId",
		Operations:             ops1,
		ExpectedHeadRevisionId: head1,
	})
	bypassWithSrc.Header().Set("Authorization", "Bearer user:alice@ark.io")
	if _, err := txClient.CommitTransaction(ctx, bypassWithSrc); err == nil || connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("expected CodeFailedPrecondition on bypass keeping SourceGhostDraftId, got %v", err)
	}

	strippedOp := proto.Clone(ops1[0]).(*arkv1.TransactionOperation)
	strippedOp.SourceGhostDraftId = ""
	bypassStripped := connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:                   arkv1.TransactionMode_TRANSACTION_MODE_STAGED,
		Comment:                "Bypass stripping SourceGhostDraftId",
		Operations:             []*arkv1.TransactionOperation{strippedOp},
		ExpectedHeadRevisionId: head1,
	})
	bypassStripped.Header().Set("Authorization", "Bearer user:alice@ark.io")
	if _, err := txClient.CommitTransaction(ctx, bypassStripped); err == nil || connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("expected CodeFailedPrecondition on stripped-ID bypass matching active digest, got %v", err)
	}

	wrongActorReq := connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:                   arkv1.TransactionMode_TRANSACTION_MODE_STAGED,
		Comment:                "Wrong actor",
		Operations:             ops1,
		ExpectedHeadRevisionId: head1,
		GhostDraftId:           draft1,
		GhostConfirmed:         true,
	})
	wrongActorReq.Header().Set("Authorization", "Bearer user:bob@ark.io")
	if _, err := txClient.CommitTransaction(ctx, wrongActorReq); err == nil || connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected CodePermissionDenied for bob on alice draft, got %v", err)
	}

	wrongModeReq := connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:                   arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment:                "Wrong mode",
		Operations:             ops1,
		ExpectedHeadRevisionId: head1,
		GhostDraftId:           draft1,
		GhostConfirmed:         true,
	})
	wrongModeReq.Header().Set("Authorization", "Bearer user:alice@ark.io")
	if _, err := txClient.CommitTransaction(ctx, wrongModeReq); err == nil || connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("expected CodeFailedPrecondition for IMMEDIATE mode on Ghost draft, got %v", err)
	}

	editedOp := proto.Clone(ops1[0]).(*arkv1.TransactionOperation)
	editedSpec := editedOp.Spec.AsMap()
	editedNics := editedSpec["nics"].([]any)
	editedNics[0].(map[string]any)["ip_address"] = "10.20.1.122"
	editedOp.Spec = makeStruct(t, editedSpec)
	revalReq := connect.NewRequest(&arkv1.ValidateTransactionRequest{
		Mode:         arkv1.TransactionMode_TRANSACTION_MODE_STAGED,
		Comment:      "Revalidate edited ghost cart",
		Operations:   []*arkv1.TransactionOperation{editedOp},
		GhostDraftId: draft1,
	})
	revalReq.Header().Set("Authorization", "Bearer user:alice@ark.io")
	revalResp, err := txClient.ValidateTransaction(ctx, revalReq)
	if err != nil {
		t.Fatalf("ValidateTransaction revalidate ghost draft: %v", err)
	}
	if !revalResp.Msg.Valid || revalResp.Msg.OperationsDigest == "" || revalResp.Msg.OperationsDigest == origDigest {
		t.Fatalf("expected Valid=true and updated digest after revalidation, got %+v (orig=%s)", revalResp.Msg, origDigest)
	}

	eng.InjectNextCommitError(errors.New("transient git write failure"))
	failCommitReq := connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:                   arkv1.TransactionMode_TRANSACTION_MODE_STAGED,
		Comment:                "Transient failure must keep draft retryable",
		Operations:             []*arkv1.TransactionOperation{editedOp},
		ExpectedHeadRevisionId: revalResp.Msg.HeadRevisionId,
		GhostDraftId:           draft1,
		GhostConfirmed:         true,
	})
	failCommitReq.Header().Set("Authorization", "Bearer user:alice@ark.io")
	if _, err := txClient.CommitTransaction(ctx, failCommitReq); err == nil {
		t.Fatal("expected error from injected git failure")
	}
	if owner, taken := store.HasIP("10.20.1.122"); taken {
		t.Fatalf("expected 10.20.1.122 released after transient git failure, held by %s", owner)
	}

	retryCommitReq := connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:                   arkv1.TransactionMode_TRANSACTION_MODE_STAGED,
		Comment:                "Retry same GhostDraftId after transient failure",
		Operations:             []*arkv1.TransactionOperation{editedOp},
		ExpectedHeadRevisionId: revalResp.Msg.HeadRevisionId,
		GhostDraftId:           draft1,
		GhostConfirmed:         true,
	})
	retryCommitReq.Header().Set("Authorization", "Bearer user:alice@ark.io")
	if _, err := txClient.CommitTransaction(ctx, retryCommitReq); err != nil {
		t.Fatalf("retry with same GhostDraftId after transient failure failed: %v", err)
	}
	wl, ok := store.GetWorkload("prod-core", "vm-ghost-test")
	if !ok || wl.Spec.Nics[0].IpAddress != "10.20.1.122" {
		t.Fatalf("expected vm-ghost-test at 10.20.1.122 after retry, got %+v", wl)
	}

	nextTarget = "vm-ghost-race"
	nextIP = "10.20.1.123"
	raceCompReq := connect.NewRequest(&arkv1.CompileIntentRequest{
		TenantId: "prod-core",
		Prompt:   "create vm-ghost-race",
	})
	raceCompReq.Header().Set("Authorization", "Bearer user:alice@ark.io")
	raceComp, err := intentClient.CompileIntent(ctx, raceCompReq)
	if err != nil {
		t.Fatalf("CompileIntent race: %v", err)
	}
	draft2 := raceComp.Msg.GhostPreview.GhostDraftId
	entered, unblock := lease.arm()
	firstDone := make(chan error, 1)
	go func() {
		r1 := connect.NewRequest(&arkv1.CommitTransactionRequest{
			Mode:                   arkv1.TransactionMode_TRANSACTION_MODE_STAGED,
			Comment:                "Concurrent commit 1",
			Operations:             raceComp.Msg.Operations,
			ExpectedHeadRevisionId: raceComp.Msg.GhostPreview.HeadRevisionId,
			GhostDraftId:           draft2,
			GhostConfirmed:         true,
		})
		r1.Header().Set("Authorization", "Bearer user:alice@ark.io")
		_, cErr := txClient.CommitTransaction(ctx, r1)
		firstDone <- cErr
	}()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for first commit to enter blocking lease")
	}

	r2 := connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:                   arkv1.TransactionMode_TRANSACTION_MODE_STAGED,
		Comment:                "Concurrent commit 2 while InFlight",
		Operations:             raceComp.Msg.Operations,
		ExpectedHeadRevisionId: raceComp.Msg.GhostPreview.HeadRevisionId,
		GhostDraftId:           draft2,
		GhostConfirmed:         true,
	})
	r2.Header().Set("Authorization", "Bearer user:alice@ark.io")
	if _, err := txClient.CommitTransaction(ctx, r2); err == nil || connect.CodeOf(err) != connect.CodeFailedPrecondition {
		unblock()
		t.Fatalf("expected CodeFailedPrecondition on concurrent Ghost InFlight commit, got %v", err)
	}
	unblock()
	if err := <-firstDone; err != nil {
		t.Fatalf("first concurrent ghost commit failed: %v", err)
	}

	nextTarget = "vm-ghost-exp"
	nextIP = "10.20.1.124"
	expCompReq := connect.NewRequest(&arkv1.CompileIntentRequest{
		TenantId: "prod-core",
		Prompt:   "create vm-ghost-exp",
	})
	expCompReq.Header().Set("Authorization", "Bearer user:alice@ark.io")
	expComp, err := intentClient.CompileIntent(ctx, expCompReq)
	if err != nil {
		t.Fatalf("CompileIntent expiry: %v", err)
	}
	srv.GhostDraftStore().SetNowFunc(func() time.Time {
		return time.Now().UTC().Add(16 * time.Minute)
	})
	expCommitReq := connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:                   arkv1.TransactionMode_TRANSACTION_MODE_STAGED,
		Comment:                "Expired ghost draft",
		Operations:             expComp.Msg.Operations,
		ExpectedHeadRevisionId: expComp.Msg.GhostPreview.HeadRevisionId,
		GhostDraftId:           expComp.Msg.GhostPreview.GhostDraftId,
		GhostConfirmed:         true,
	})
	expCommitReq.Header().Set("Authorization", "Bearer user:alice@ark.io")
	if _, err := txClient.CommitTransaction(ctx, expCommitReq); err == nil || connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("expected CodeFailedPrecondition on expired ghost draft, got %v", err)
	}
}

func TestPhase5PatchOnlyUpdatePreservationAndRevisionGuard(t *testing.T) {
	ctx := context.Background()
	mockMCP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0",
			"id":      1,
			"result": map[string]any{
				"isError": false,
				"structuredContent": map[string]any{
					"mode":          "TRANSACTION_MODE_STAGED",
					"comment":       "Gemini patch update",
					"engine_source": "DECISION_ENGINE_SOURCE_GEMINI",
					"model_id":      "gemini-3.5-flash-lite",
					"operations": []map[string]any{
						{
							"operation_id": "op-patch-mcp",
							"action":       "OPERATION_ACTION_UPDATE",
							"kind":         "RESOURCE_KIND_VIRTUAL_MACHINE",
							"tenant_id":    "prod-core",
							"target_name":  "vm-gpu-preserve",
							"patch_update": true,
							"spec": map[string]any{
								"id":   "vm-gpu-preserve",
								"vcpu": 8,
							},
						},
					},
					"ghost_state": map[string]any{
						"staged_only":           true,
						"auto_commit":           false,
						"requires_confirmation": true,
						"decision_summary":      "Scale vcpu to 8 only",
					},
				},
			},
		})
	}))
	defer mockMCP.Close()

	srv, ts, store, eng := newPhase5HarnessWithServer(t, func(o *ServerOptions) {
		o.JevBridge = jevbridge.NewClient(mockMCP.URL)
	})
	srv.BatchWatchdog().SetStandaloneAutoSettle(true)
	txClient := arkv1connect.NewTransactionServiceClient(ts.Client(), ts.URL)
	intentClient := arkv1connect.NewIntentServiceClient(ts.Client(), ts.URL)

	createResp, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "Create GPU multi-NIC VM",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-create-gpu",
				Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-gpu-preserve",
				Spec: makeStruct(t, map[string]any{
					"id":          "vm-gpu-preserve",
					"vcpu":        4,
					"memory_mib":  4096,
					"image_ref":   "ubuntu:24.04",
					"node_name":   "ark-node-01",
					"gpu_profile": "nvidia-l40s",
					"volumes": []any{
						map[string]any{
							"volume_id":    "vol-data-01",
							"storage_pool": "ceph-nvme-block",
							"size_gib":     100,
							"mount_path":   "/data",
							"bootable":     false,
						},
					},
					"nics": []any{
						map[string]any{
							"nic_name":    "eth0",
							"subnet_id":   "subnet-app",
							"ip_address":  "10.20.1.131",
							"mac_address": "52:54:00:aa:bb:01",
						},
						map[string]any{
							"nic_name":    "eth1",
							"subnet_id":   "subnet-db",
							"ip_address":  "10.20.2.131",
							"mac_address": "52:54:00:aa:bb:02",
						},
					},
				}),
			},
		},
	}))
	if err != nil {
		t.Fatalf("create vm-gpu-preserve: %v", err)
	}
	baseRev := createResp.Msg.Receipt.Revision.Id

	assertFullPreserved := func(specMap map[string]any, wantVCPU int, label string) {
		t.Helper()
		if int(specMap["vcpu"].(float64)) != wantVCPU {
			t.Fatalf("%s: vcpu = %v, want %d", label, specMap["vcpu"], wantVCPU)
		}
		if specMap["gpu_profile"] != "nvidia-l40s" {
			t.Fatalf("%s: lost gpu_profile: %+v", label, specMap)
		}
		vols, ok := specMap["volumes"].([]any)
		if !ok || len(vols) != 1 || vols[0].(map[string]any)["volume_id"] != "vol-data-01" {
			t.Fatalf("%s: lost volumes: %+v", label, specMap["volumes"])
		}
		nics, ok := specMap["nics"].([]any)
		if !ok || len(nics) != 2 {
			t.Fatalf("%s: expected 2 NICs preserved, got %+v", label, specMap["nics"])
		}
		if nics[0].(map[string]any)["mac_address"] != "52:54:00:aa:bb:01" || nics[1].(map[string]any)["mac_address"] != "52:54:00:aa:bb:02" {
			t.Fatalf("%s: lost NIC mac_address: %+v", label, nics)
		}
	}

	mcpComp, err := intentClient.CompileIntent(ctx, connect.NewRequest(&arkv1.CompileIntentRequest{
		TenantId: "prod-core",
		Prompt:   "resize vm-gpu-preserve to 8 vcpu",
	}))
	if err != nil {
		t.Fatalf("CompileIntent MCP patch_update: %v", err)
	}
	if len(mcpComp.Msg.Operations) != 1 || !mcpComp.Msg.Operations[0].PatchUpdate || mcpComp.Msg.Operations[0].ExpectedResourceRevisionId != baseRev {
		t.Fatalf("expected PatchUpdate=true and ExpectedResourceRevisionId=%q, got %+v", baseRev, mcpComp.Msg.Operations)
	}
	assertFullPreserved(mcpComp.Msg.Operations[0].Spec.AsMap(), 8, "MCP patch")
	diffs := mcpComp.Msg.GhostPreview.GetResourceDiffs()
	if len(diffs) != 1 || len(diffs[0].Deltas) != 1 || diffs[0].Deltas[0].Field != "vcpu" {
		t.Fatalf("expected single vcpu delta in GhostPreview, got %+v", diffs)
	}

	offlineTS, offlineStore, _ := newPhase5Harness(t, func(o *ServerOptions) {
		o.JevBridge = jevbridge.NewClient("")
	})
	offlineTxClient := arkv1connect.NewTransactionServiceClient(offlineTS.Client(), offlineTS.URL)
	offlineIntentClient := arkv1connect.NewIntentServiceClient(offlineTS.Client(), offlineTS.URL)
	if _, err := offlineTxClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "Create GPU VM on offline store",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-create-gpu-off",
				Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-gpu-preserve",
				Spec:        mcpComp.Msg.Operations[0].Spec,
			},
		},
	})); err != nil {
		t.Fatalf("offline create vm-gpu-preserve: %v", err)
	}
	offComp, err := offlineIntentClient.CompileIntent(ctx, connect.NewRequest(&arkv1.CompileIntentRequest{
		TenantId: "prod-core",
		Prompt:   "resize vm vm-gpu-preserve to 6 vcpu",
	}))
	if err != nil {
		t.Fatalf("offline CompileIntent patch: %v", err)
	}
	assertFullPreserved(offComp.Msg.Operations[0].Spec.AsMap(), 6, "fallback patch")
	_ = offlineStore

	if _, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_STAGED,
		Comment: "Missing ExpectedResourceRevisionId on PatchUpdate",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-patch-missing-rev",
				Action:      arkv1.OperationAction_OPERATION_ACTION_UPDATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-gpu-preserve",
				PatchUpdate: true,
				Spec:        makeStruct(t, map[string]any{"id": "vm-gpu-preserve", "vcpu": 6}),
			},
		},
	})); err == nil || connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("expected CodeInvalidArgument on PatchUpdate without ExpectedResourceRevisionId, got %v", err)
	}

	if _, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_STAGED,
		Comment: "Direct PatchUpdate with valid revision guard",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId:                "op-patch-direct",
				Action:                     arkv1.OperationAction_OPERATION_ACTION_UPDATE,
				Kind:                       arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:                   "prod-core",
				TargetName:                 "vm-gpu-preserve",
				ExpectedResourceRevisionId: baseRev,
				PatchUpdate:                true,
				Spec:                       makeStruct(t, map[string]any{"id": "vm-gpu-preserve", "vcpu": 6}),
			},
		},
	})); err != nil {
		t.Fatalf("CommitTransaction direct PatchUpdate failed: %v", err)
	}

	storedWL, ok := store.GetWorkload("prod-core", "vm-gpu-preserve")
	if !ok || storedWL.Spec.Vcpu != 6 || storedWL.Spec.GpuProfile != "nvidia-l40s" || len(storedWL.Spec.Volumes) != 1 || len(storedWL.Spec.Nics) != 2 {
		t.Fatalf("direct PatchUpdate lost preserved workload fields: %+v", storedWL)
	}
	if storedWL.Spec.Nics[0].MacAddress != "52:54:00:aa:bb:01" || storedWL.Spec.Nics[1].MacAddress != "52:54:00:aa:bb:02" {
		t.Fatalf("direct PatchUpdate lost NIC MAC addresses: %+v", storedWL.Spec.Nics)
	}
	treeFiles, err := eng.CurrentTreeFiles()
	if err != nil {
		t.Fatalf("CurrentTreeFiles: %v", err)
	}
	rawManifest := string(treeFiles["tenants/prod-core/virtual-machine/vm-gpu-preserve/manifest.yaml"])
	for _, needle := range []string{"nvidia-l40s", "vol-data-01", "52:54:00:aa:bb:01", "52:54:00:aa:bb:02"} {
		if !containsSubstring(rawManifest, needle) {
			t.Fatalf("expected %q in committed manifest YAML:\n%s", needle, rawManifest)
		}
	}

	headBeforeIPPatch, err := eng.HeadRevision()
	if err != nil {
		t.Fatalf("HeadRevision before IP-changing PatchUpdate: %v", err)
	}
	updatedWL, _ := store.GetWorkload("prod-core", "vm-gpu-preserve")
	curRev := updatedWL.GetRevision().GetId()

	noWatchdogSrv := NewServerWithOptions(
		store,
		eng,
		validator.NewValidator(store, validator.StandaloneDryRunner{}),
		upgrade.NewManager(store, eng, nil),
		nil,
		ServerOptions{DisableBatchWatchdog: true},
	)
	noWatchdogTS := httptest.NewServer(noWatchdogSrv.Handler())
	t.Cleanup(noWatchdogTS.Close)
	noWatchdogTxClient := arkv1connect.NewTransactionServiceClient(noWatchdogTS.Client(), noWatchdogTS.URL)

	if _, err := noWatchdogTxClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "PatchUpdate changing NIC IP without BatchWatchdog",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId:                "op-patch-change-ip-blocked",
				Action:                     arkv1.OperationAction_OPERATION_ACTION_UPDATE,
				Kind:                       arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:                   "prod-core",
				TargetName:                 "vm-gpu-preserve",
				ExpectedResourceRevisionId: curRev,
				PatchUpdate:                true,
				PartialNicRewire:           false,
				Spec: makeStruct(t, map[string]any{
					"id":   "vm-gpu-preserve",
					"vcpu": 8,
					"nics": []any{
						map[string]any{
							"nic_name":   "eth0",
							"subnet_id":  "subnet-db",
							"ip_address": "10.20.2.88",
						},
					},
				}),
			},
		},
	})); err == nil || connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("expected CodeFailedPrecondition (WATCHDOG_REQUIRED) when direct PatchUpdate changes NIC IP without Watchdog, got %v", err)
	}

	headAfterBlockedIPPatch, _ := eng.HeadRevision()
	if headAfterBlockedIPPatch != headBeforeIPPatch {
		t.Fatalf("blocked IP-changing PatchUpdate advanced git HEAD from %s to %s", headBeforeIPPatch, headAfterBlockedIPPatch)
	}
	if owner, ok := store.HasIP("10.20.1.131"); !ok || owner == "" {
		t.Fatalf("expected prior IP 10.20.1.131 to remain reserved after blocked PatchUpdate, got (%q, %v)", owner, ok)
	}
	if _, leaked := store.HasIP("10.20.2.88"); leaked {
		t.Fatal("new IP 10.20.2.88 must not be reserved when PatchUpdate is blocked without Watchdog")
	}

	if _, err := noWatchdogTxClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "Full-replacement UPDATE dropping NIC without BatchWatchdog",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId:                "op-full-drop-ip-blocked",
				Action:                     arkv1.OperationAction_OPERATION_ACTION_UPDATE,
				Kind:                       arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:                   "prod-core",
				TargetName:                 "vm-gpu-preserve",
				ExpectedResourceRevisionId: curRev,
				PatchUpdate:                false,
				PartialNicRewire:           false,
				Spec: makeStruct(t, map[string]any{
					"id":         "vm-gpu-preserve",
					"vcpu":       8,
					"memory_mib": 16384,
					"image_ref":  "ubuntu:24.04",
					"node_name":  "ark-node-01",
					"nics": []any{
						map[string]any{
							"nic_name":   "eth1",
							"subnet_id":  "subnet-db",
							"ip_address": "10.20.2.131",
						},
					},
				}),
			},
		},
	})); err == nil || connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("expected CodeFailedPrecondition (WATCHDOG_REQUIRED) when full UPDATE removes runtime IP without Watchdog, got %v", err)
	}
	if owner, ok := store.HasIP("10.20.1.131"); !ok || owner == "" {
		t.Fatalf("expected prior IP 10.20.1.131 to remain reserved after blocked full UPDATE, got (%q, %v)", owner, ok)
	}
}

func containsSubstring(haystack, needle string) bool {
	return len(needle) == 0 || (len(haystack) >= len(needle) && indexString(haystack, needle) >= 0)
}

func indexString(s, substr string) int {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return i
		}
	}
	return -1
}

func TestPhase5WatchTopologyMultiTenantAndVPCScoped(t *testing.T) {
	ts, _, _ := newPhase5Harness(t)
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()

	txClient := arkv1connect.NewTransactionServiceClient(ts.Client(), ts.URL)
	netClient := arkv1connect.NewNetworkServiceClient(ts.Client(), ts.URL)

	seedOps := []*arkv1.TransactionOperation{
		{
			OperationId: "op-vpc-a", Action: arkv1.OperationAction_OPERATION_ACTION_CREATE, Kind: arkv1.ResourceKind_RESOURCE_KIND_VPC,
			TenantId: "prod-core", TargetName: "vpc-a", Spec: makeStruct(t, map[string]any{"id": "vpc-a", "cidr_block": "10.81.0.0/16"}),
		},
		{
			OperationId: "op-sub-a", Action: arkv1.OperationAction_OPERATION_ACTION_CREATE, Kind: arkv1.ResourceKind_RESOURCE_KIND_SUBNET,
			TenantId: "prod-core", TargetName: "sub-a", Spec: makeStruct(t, map[string]any{"id": "sub-a", "vpc_id": "vpc-a", "cidr_block": "10.81.1.0/24", "gateway_ip": "10.81.1.1", "vlan_id": 181}),
		},
		{
			OperationId: "op-vpc-b", Action: arkv1.OperationAction_OPERATION_ACTION_CREATE, Kind: arkv1.ResourceKind_RESOURCE_KIND_VPC,
			TenantId: "prod-core", TargetName: "vpc-b", Spec: makeStruct(t, map[string]any{"id": "vpc-b", "cidr_block": "10.82.0.0/16"}),
		},
		{
			OperationId: "op-sub-b", Action: arkv1.OperationAction_OPERATION_ACTION_CREATE, Kind: arkv1.ResourceKind_RESOURCE_KIND_SUBNET,
			TenantId: "prod-core", TargetName: "sub-b", Spec: makeStruct(t, map[string]any{"id": "sub-b", "vpc_id": "vpc-b", "cidr_block": "10.82.1.0/24", "gateway_ip": "10.82.1.1", "vlan_id": 182}),
		},
		{
			OperationId: "op-vpc-tb", Action: arkv1.OperationAction_OPERATION_ACTION_CREATE, Kind: arkv1.ResourceKind_RESOURCE_KIND_VPC,
			TenantId: "tenant-b", TargetName: "vpc-tb", Spec: makeStruct(t, map[string]any{"id": "vpc-tb", "cidr_block": "10.90.0.0/16"}),
		},
	}
	if _, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode: arkv1.TransactionMode_TRANSACTION_MODE_STAGED, Comment: "Seed multi-tenant VPCs", Operations: seedOps,
	})); err != nil {
		t.Fatalf("seed multi-tenant VPCs: %v", err)
	}

	openScopedStream := func(tenantID, vpcID string) (chan *arkv1.NetworkTopology, func()) {
		stream, err := netClient.WatchTopology(ctx, connect.NewRequest(&arkv1.WatchTopologyRequest{
			TenantId: tenantID,
			VpcId:    vpcID,
		}))
		if err != nil {
			t.Fatalf("WatchTopology(%q, %q): %v", tenantID, vpcID, err)
		}
		if !stream.Receive() {
			t.Fatalf("initial WatchTopology(%q, %q): %v", tenantID, vpcID, stream.Err())
		}
		ch := make(chan *arkv1.NetworkTopology, 8)
		go func() {
			for stream.Receive() {
				if topo := stream.Msg().GetTopology(); topo != nil {
					ch <- topo
				}
			}
		}()
		return ch, func() { _ = stream.Close() }
	}

	chProdVpcA, closeA := openScopedStream("prod-core", "vpc-a")
	defer closeA()
	chProdAll, closeAll := openScopedStream("prod-core", "")
	defer closeAll()
	chTenantB, closeB := openScopedStream("tenant-b", "")
	defer closeB()

	hasNode := func(topo *arkv1.NetworkTopology, id string) bool {
		if topo == nil {
			return false
		}
		for _, n := range topo.Nodes {
			if n.Id == id {
				return true
			}
		}
		return false
	}

	if _, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "Create tenant-b subnet",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-sub-tb", Action: arkv1.OperationAction_OPERATION_ACTION_CREATE, Kind: arkv1.ResourceKind_RESOURCE_KIND_SUBNET,
				TenantId: "tenant-b", TargetName: "sub-tb",
				Spec: makeStruct(t, map[string]any{"id": "sub-tb", "vpc_id": "vpc-tb", "cidr_block": "10.90.1.0/24", "gateway_ip": "10.90.1.1", "vlan_id": 191}),
			},
		},
	})); err != nil {
		t.Fatalf("commit sub-tb: %v", err)
	}

	select {
	case topoB := <-chTenantB:
		if !hasNode(topoB, "sub-tb") || hasNode(topoB, "vpc-a") || hasNode(topoB, "api-gateway-01") {
			t.Fatalf("tenant-b stream leaked prod-core or missed sub-tb: %+v", topoB.Nodes)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for tenant-b topology push")
	}
	select {
	case unexpected := <-chProdVpcA:
		t.Fatalf("tenant-b commit leaked to (prod-core, vpc-a) stream: %+v", unexpected.Nodes)
	case unexpected := <-chProdAll:
		t.Fatalf("tenant-b commit leaked to (prod-core, \"\") stream: %+v", unexpected.Nodes)
	case <-time.After(150 * time.Millisecond):
	}

	if _, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "Create prod-core vpc-b subnet",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-sub-b2", Action: arkv1.OperationAction_OPERATION_ACTION_CREATE, Kind: arkv1.ResourceKind_RESOURCE_KIND_SUBNET,
				TenantId: "prod-core", TargetName: "sub-b2",
				Spec: makeStruct(t, map[string]any{"id": "sub-b2", "vpc_id": "vpc-b", "cidr_block": "10.82.2.0/24", "gateway_ip": "10.82.2.1", "vlan_id": 183}),
			},
		},
	})); err != nil {
		t.Fatalf("commit sub-b2: %v", err)
	}

	select {
	case topoAll := <-chProdAll:
		if !hasNode(topoAll, "vpc-a") || !hasNode(topoAll, "vpc-b") || !hasNode(topoAll, "sub-b2") || hasNode(topoAll, "vpc-tb") {
			t.Fatalf("(prod-core, \"\") stream missing VPCs or leaked tenant-b: %+v", topoAll.Nodes)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for (prod-core, \"\") topology push")
	}
	select {
	case unexpected := <-chProdVpcA:
		t.Fatalf("vpc-b commit pushed to (prod-core, vpc-a) stream: %+v", unexpected.Nodes)
	case <-time.After(150 * time.Millisecond):
	}
}

func TestPhase5InsideLeaseHeadConcurrencyAbort(t *testing.T) {
	ctx := context.Background()
	lease := newTestBlockingLease()
	repoDir := filepath.Join(t.TempDir(), "state.git")
	eng, err := gitengine.OpenBare(repoDir, lease)
	if err != nil {
		t.Fatalf("OpenBare: %v", err)
	}
	store := cache.NewStore(true)
	if err := store.Seed(ctx, eng); err != nil {
		t.Fatalf("Seed: %v", err)
	}
	val := validator.NewValidator(store, validator.StandaloneDryRunner{})
	upg := upgrade.NewManager(store, eng, nil)
	srv := NewServerWithOptions(store, eng, val, upg, nil, ServerOptions{})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	txClient := arkv1connect.NewTransactionServiceClient(ts.Client(), ts.URL)
	patchBayClient := arkv1connect.NewPatchBayServiceClient(ts.Client(), ts.URL)

	enteredA, unblockA := lease.arm()
	errACh := make(chan error, 1)
	go func() {
		_, cErr := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
			Mode:                   arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
			Comment:                "Empty-HEAD commit racing with concurrent commit",
			ExpectedHeadRevisionId: "",
			Operations: []*arkv1.TransactionOperation{
				{
					OperationId: "op-race-create",
					Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
					Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
					TenantId:    "prod-core",
					TargetName:  "vm-race-a",
					Spec: makeStruct(t, map[string]any{
						"id": "vm-race-a", "vcpu": 2, "memory_mib": 1024, "image_ref": "ubuntu:24.04",
						"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.141"}},
					}),
				},
			},
		}))
		errACh <- cErr
	}()
	select {
	case <-enteredA:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for CommitTransaction to hit lease gate")
	}

	otherEng, err := gitengine.OpenBare(repoDir, gitengine.NewMutexLease())
	if err != nil {
		unblockA()
		t.Fatalf("OpenBare otherEng: %v", err)
	}
	if _, _, err := otherEng.CommitBundle(ctx, "rival@ark", "127.0.0.1", "prod-core", "Rival commit A", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil, []gitengine.BundleOp{
		{Path: "tenants/prod-core/notes/rival-a.txt", Content: []byte("rival-a\n")},
	}); err != nil {
		unblockA()
		t.Fatalf("otherEng CommitBundle A: %v", err)
	}
	unblockA()
	if err := <-errACh; err == nil || connect.CodeOf(err) != connect.CodeAborted {
		t.Fatalf("expected CodeAborted for empty-HEAD CommitTransaction racing inside lease, got %v", err)
	}
	filesA, _ := otherEng.CurrentTreeFiles()
	if _, leaked := filesA["tenants/prod-core/virtual-machine/vm-race-a/manifest.yaml"]; leaked {
		t.Fatal("aborted CommitTransaction wrote vm-race-a manifest")
	}

	enteredB, unblockB := lease.arm()
	errBCh := make(chan error, 1)
	go func() {
		_, rErr := patchBayClient.RewireWorkloadNic(ctx, connect.NewRequest(&arkv1.RewireWorkloadNicRequest{
			TenantId:       "prod-core",
			WorkloadId:     "redis-cache",
			NicName:        "eth0",
			TargetSubnetId: "subnet-db",
			IpAddress:      "10.20.2.142",
			Mode:           arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		}))
		errBCh <- rErr
	}()
	select {
	case <-enteredB:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for RewireWorkloadNic to hit lease gate")
	}
	if _, _, err := otherEng.CommitBundle(ctx, "rival@ark", "127.0.0.1", "prod-core", "Rival commit B", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil, []gitengine.BundleOp{
		{Path: "tenants/prod-core/notes/rival-b.txt", Content: []byte("rival-b\n")},
	}); err != nil {
		unblockB()
		t.Fatalf("otherEng CommitBundle B: %v", err)
	}
	unblockB()
	if err := <-errBCh; err == nil || connect.CodeOf(err) != connect.CodeAborted {
		t.Fatalf("expected CodeAborted for RewireWorkloadNic racing inside lease, got %v", err)
	}
	if owner, taken := store.HasIP("10.20.2.142"); taken {
		t.Fatalf("expected 10.20.2.142 released after RewireWorkloadNic abort, held by %s", owner)
	}
}

func TestGhostDraftStorePrunesExpiredRecordsAndDigestsAfterRetention(t *testing.T) {
	store := newGhostDraftStore()
	base := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	now := base
	store.SetNowFunc(func() time.Time { return now })

	op1 := []*arkv1.TransactionOperation{
		{
			OperationId: "op-gc-1",
			Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
			Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
			TenantId:    "prod-core",
			TargetName:  "vm-gc-1",
		},
	}
	op2 := []*arkv1.TransactionOperation{
		{
			OperationId: "op-gc-2",
			Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
			Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
			TenantId:    "prod-core",
			TargetName:  "vm-gc-2",
		},
	}

	draft1, _, err := store.Register("alice@ark.io", "prod-core", "head-1", op1, true)
	if err != nil {
		t.Fatalf("Register draft1: %v", err)
	}
	if _, err := store.Revalidate(draft1, "alice@ark.io", "prod-core", "head-1", arkv1.TransactionMode_TRANSACTION_MODE_STAGED, op2, true); err != nil {
		t.Fatalf("Revalidate draft1: %v", err)
	}
	if _, gated := store.RequiresGhostGate("prod-core", op1); gated {
		t.Fatal("expected old digest key cleared from activeDigests after Revalidate")
	}
	if drafts, digests := store.Stats(); drafts != 1 || digests != 1 {
		t.Fatalf("expected (1, 1) after Revalidate, got (%d, %d)", drafts, digests)
	}

	now = base.Add(16 * time.Minute)
	if err := store.BeginCommit(draft1, "alice@ark.io", arkv1.TransactionMode_TRANSACTION_MODE_STAGED, true, "head-1", op2); !errors.Is(err, ErrGhostExpired) {
		t.Fatalf("expected ErrGhostExpired at +16m, got %v", err)
	}
	if drafts, digests := store.Stats(); drafts != 1 || digests != 1 {
		t.Fatalf("expected expired draft still retained within replay window at +16m, got (%d, %d)", drafts, digests)
	}

	now = base.Add(31 * time.Minute)
	if drafts, digests := store.Stats(); drafts != 0 || digests != 0 {
		t.Fatalf("expected expired draft and digest index pruned at +31m, got (%d, %d)", drafts, digests)
	}

	draft2, _, err := store.Register("alice@ark.io", "prod-core", "head-1", op1, true)
	if err != nil {
		t.Fatalf("Register draft2: %v", err)
	}
	if err := store.BeginCommit(draft2, "alice@ark.io", arkv1.TransactionMode_TRANSACTION_MODE_STAGED, true, "head-1", op1); err != nil {
		t.Fatalf("BeginCommit draft2: %v", err)
	}
	store.CompleteCommit(draft2)
	if drafts, digests := store.Stats(); drafts != 1 || digests != 0 {
		t.Fatalf("expected consumed draft retained for replay protection and digest cleared, got (%d, %d)", drafts, digests)
	}
	if err := store.BeginCommit(draft2, "alice@ark.io", arkv1.TransactionMode_TRANSACTION_MODE_STAGED, true, "head-1", op1); !errors.Is(err, ErrGhostConsumed) {
		t.Fatalf("expected ErrGhostConsumed during retention window, got %v", err)
	}
	now = base.Add(47 * time.Minute)
	if drafts, digests := store.Stats(); drafts != 0 || digests != 0 {
		t.Fatalf("expected consumed draft pruned after retention window, got (%d, %d)", drafts, digests)
	}
}

func TestPhase5CompileIntentRejectsMCPFailuresWithoutDraftFallback(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name      string
		status    int
		body      string
		wantCode  connect.Code
		wantDraft bool
		wantSrc   arkv1.DecisionEngineSource
	}{
		{
			name:     "http 401",
			status:   http.StatusUnauthorized,
			body:     "unauthorized",
			wantCode: connect.CodeInternal,
		},
		{
			name:     "http 413",
			status:   http.StatusRequestEntityTooLarge,
			body:     "payload too large",
			wantCode: connect.CodeInvalidArgument,
		},
		{
			name:     "rpc -32602",
			status:   http.StatusOK,
			body:     `{"jsonrpc":"2.0","id":1,"error":{"code":-32602,"message":"invalid params"}}`,
			wantCode: connect.CodeInvalidArgument,
		},
		{
			name:     "empty operations",
			status:   http.StatusOK,
			body:     `{"jsonrpc":"2.0","id":1,"result":{"isError":false,"structuredContent":{"mode":"TRANSACTION_MODE_STAGED","engine_source":"DECISION_ENGINE_SOURCE_GEMINI","operations":[]}}}`,
			wantCode: connect.CodeInvalidArgument,
		},
		{
			name:     "isError true",
			status:   http.StatusOK,
			body:     `{"jsonrpc":"2.0","id":1,"result":{"isError":true,"content":[{"type":"text","text":"ambiguous delete intent"}]}}`,
			wantCode: connect.CodeInvalidArgument,
		},
		{
			name:     "invalid target_name",
			status:   http.StatusOK,
			body:     `{"jsonrpc":"2.0","id":1,"result":{"isError":false,"structuredContent":{"mode":"TRANSACTION_MODE_STAGED","engine_source":"DECISION_ENGINE_SOURCE_GEMINI","operations":[{"operation_id":"op-1","action":"OPERATION_ACTION_DELETE","kind":"RESOURCE_KIND_VIRTUAL_MACHINE","target_name":"bad target!"}]}}}`,
			wantCode: connect.CodeInvalidArgument,
		},
		{
			name:     "malformed json",
			status:   http.StatusOK,
			body:     `{bad-json`,
			wantCode: connect.CodeInternal,
		},
		{
			name:      "http 503 fallback",
			status:    http.StatusServiceUnavailable,
			body:      "unavailable",
			wantDraft: true,
			wantSrc:   arkv1.DecisionEngineSource_DECISION_ENGINE_SOURCE_DETERMINISTIC_FALLBACK,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mcpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tc.status != http.StatusOK {
					http.Error(w, tc.body, tc.status)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(tc.body))
			}))
			defer mcpSrv.Close()

			srv, ts, _, _ := newPhase5HarnessWithServer(t, func(o *ServerOptions) {
				o.JevBridge = jevbridge.NewClient(mcpSrv.URL)
			})
			intentClient := arkv1connect.NewIntentServiceClient(ts.Client(), ts.URL)
			resp, err := intentClient.CompileIntent(ctx, connect.NewRequest(&arkv1.CompileIntentRequest{
				TenantId: "prod-core",
				Prompt:   "delete vm api-gateway-01",
			}))
			if tc.wantDraft {
				if err != nil {
					t.Fatalf("%s: expected fallback success, got %v", tc.name, err)
				}
				if resp.Msg.EngineSource != tc.wantSrc || !resp.Msg.GetValidation().GetValid() || resp.Msg.GetGhostPreview().GetGhostDraftId() == "" {
					t.Fatalf("%s: unexpected fallback response: %+v", tc.name, resp.Msg)
				}
				if drafts, _ := srv.ghostDrafts.Stats(); drafts != 1 {
					t.Fatalf("%s: expected 1 registered ghost draft, got %d", tc.name, drafts)
				}
				return
			}
			if err == nil || connect.CodeOf(err) != tc.wantCode || resp != nil {
				t.Fatalf("%s: expected error code %v with nil response, got resp=%+v err=%v", tc.name, tc.wantCode, resp, err)
			}
			if drafts, digests := srv.ghostDrafts.Stats(); drafts != 0 || digests != 0 {
				t.Fatalf("%s: expected 0 ghost drafts after rejection, got (%d, %d)", tc.name, drafts, digests)
			}
		})
	}

	mcpSlow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	}))
	defer mcpSlow.Close()
	srvCancel, tsCancel, _, _ := newPhase5HarnessWithServer(t, func(o *ServerOptions) {
		o.JevBridge = jevbridge.NewClient(mcpSlow.URL)
	})
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	respCancel, errCancel := arkv1connect.NewIntentServiceClient(tsCancel.Client(), tsCancel.URL).CompileIntent(canceledCtx, connect.NewRequest(&arkv1.CompileIntentRequest{
		TenantId: "prod-core",
		Prompt:   "delete vm api-gateway-01",
	}))
	if errCancel == nil || connect.CodeOf(errCancel) != connect.CodeCanceled || respCancel != nil {
		t.Fatalf("canceled CompileIntent: expected CodeCanceled and nil response, got resp=%+v err=%v", respCancel, errCancel)
	}
	if drafts, digests := srvCancel.ghostDrafts.Stats(); drafts != 0 || digests != 0 {
		t.Fatalf("canceled CompileIntent registered unexpected ghost drafts (%d, %d)", drafts, digests)
	}
}

func TestPhase5CompileIntentRejectsRedirectInvalidEndpointCorruptedBodyAndDirectCancel(t *testing.T) {
	ctx := context.Background()

	var redirectHits atomic.Int32
	srvRedirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectHits.Add(1)
		w.Header().Set("Location", "/mcp")
		w.WriteHeader(http.StatusTemporaryRedirect)
	}))
	defer srvRedirect.Close()
	srvR, tsR, _, _ := newPhase5HarnessWithServer(t, func(o *ServerOptions) {
		o.JevBridge = jevbridge.NewClient(srvRedirect.URL)
	})
	respR, errR := arkv1connect.NewIntentServiceClient(tsR.Client(), tsR.URL).CompileIntent(ctx, connect.NewRequest(&arkv1.CompileIntentRequest{
		TenantId: "prod-core",
		Prompt:   "delete vm api-gateway-01",
	}))
	if errR == nil || connect.CodeOf(errR) != connect.CodeInternal || respR != nil {
		t.Fatalf("307 redirect: expected CodeInternal and nil resp, got resp=%+v err=%v", respR, errR)
	}
	if redirectHits.Load() != 1 {
		t.Fatalf("307 redirect: expected 1 hit, got %d", redirectHits.Load())
	}
	if drafts, digests := srvR.ghostDrafts.Stats(); drafts != 0 || digests != 0 {
		t.Fatalf("307 redirect registered unexpected ghost drafts (%d, %d)", drafts, digests)
	}

	srvBadURL, tsBadURL, _, _ := newPhase5HarnessWithServer(t, func(o *ServerOptions) {
		o.JevBridge = jevbridge.NewClient("htps://jev.local")
	})
	respBadURL, errBadURL := arkv1connect.NewIntentServiceClient(tsBadURL.Client(), tsBadURL.URL).CompileIntent(ctx, connect.NewRequest(&arkv1.CompileIntentRequest{
		TenantId: "prod-core",
		Prompt:   "delete vm api-gateway-01",
	}))
	if errBadURL == nil || connect.CodeOf(errBadURL) != connect.CodeInternal || respBadURL != nil {
		t.Fatalf("typo scheme: expected CodeInternal and nil resp, got resp=%+v err=%v", respBadURL, errBadURL)
	}
	if drafts, digests := srvBadURL.ghostDrafts.Stats(); drafts != 0 || digests != 0 {
		t.Fatalf("typo scheme registered unexpected ghost drafts (%d, %d)", drafts, digests)
	}

	const validDeleteBody = `{"jsonrpc":"2.0","id":1,"result":{"isError":false,"structuredContent":{"mode":"TRANSACTION_MODE_STAGED","engine_source":"DECISION_ENGINE_SOURCE_GEMINI","operations":[{"operation_id":"op-1","action":"OPERATION_ACTION_DELETE","kind":"RESOURCE_KIND_VIRTUAL_MACHINE","target_name":"api-gateway-01"}]}}}`
	for _, tc := range []struct {
		name string
		body string
	}{
		{name: "valid json + broken", body: validDeleteBody + "broken"},
		{name: "valid json + extra object", body: validDeleteBody + `{"extra":1}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mcpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(tc.body))
			}))
			defer mcpSrv.Close()
			srv, ts, _, _ := newPhase5HarnessWithServer(t, func(o *ServerOptions) {
				o.JevBridge = jevbridge.NewClient(mcpSrv.URL)
			})
			resp, err := arkv1connect.NewIntentServiceClient(ts.Client(), ts.URL).CompileIntent(ctx, connect.NewRequest(&arkv1.CompileIntentRequest{
				TenantId: "prod-core",
				Prompt:   "delete vm api-gateway-01",
			}))
			if err == nil || connect.CodeOf(err) != connect.CodeInternal || resp != nil {
				t.Fatalf("%s: expected CodeInternal and nil resp, got resp=%+v err=%v", tc.name, resp, err)
			}
			if drafts, digests := srv.ghostDrafts.Stats(); drafts != 0 || digests != 0 {
				t.Fatalf("%s: expected 0 ghost drafts, got (%d, %d)", tc.name, drafts, digests)
			}
		})
	}

	mcpWS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(validDeleteBody + "\n  "))
	}))
	defer mcpWS.Close()
	srvWS, tsWS, _, _ := newPhase5HarnessWithServer(t, func(o *ServerOptions) {
		o.JevBridge = jevbridge.NewClient(mcpWS.URL)
	})
	respWS, errWS := arkv1connect.NewIntentServiceClient(tsWS.Client(), tsWS.URL).CompileIntent(ctx, connect.NewRequest(&arkv1.CompileIntentRequest{
		TenantId: "prod-core",
		Prompt:   "delete vm api-gateway-01",
	}))
	if errWS != nil || respWS.Msg.EngineSource != arkv1.DecisionEngineSource_DECISION_ENGINE_SOURCE_GEMINI || !respWS.Msg.GetValidation().GetValid() {
		t.Fatalf("trailing whitespace: expected GEMINI valid, got resp=%+v err=%v", respWS, errWS)
	}
	if drafts, digests := srvWS.ghostDrafts.Stats(); drafts != 1 || digests != 1 {
		t.Fatalf("trailing whitespace: expected (1, 1) drafts/digests, got (%d, %d)", drafts, digests)
	}

	srvDirect, _, storeDirect, engDirect := newPhase5HarnessWithServer(t, func(o *ServerOptions) {
		o.JevBridge = jevbridge.NewClient("")
	})
	directSvc := &services{
		store:       storeDirect,
		engine:      engDirect,
		validator:   srvDirect.validator,
		jevBridge:   jevbridge.NewClient(""),
		ghostDrafts: srvDirect.ghostDrafts,
	}
	canceledDirect, cancelDirect := context.WithCancel(ctx)
	cancelDirect()
	respDirectCancel, errDirectCancel := directSvc.CompileIntent(canceledDirect, connect.NewRequest(&arkv1.CompileIntentRequest{
		TenantId: "prod-core",
		Prompt:   "delete vm api-gateway-01",
	}))
	if errDirectCancel == nil || connect.CodeOf(errDirectCancel) != connect.CodeCanceled || respDirectCancel != nil {
		t.Fatalf("direct canceled empty endpoint: expected CodeCanceled, got resp=%+v err=%v", respDirectCancel, errDirectCancel)
	}
	if drafts, digests := srvDirect.ghostDrafts.Stats(); drafts != 0 || digests != 0 {
		t.Fatalf("direct canceled empty endpoint registered drafts (%d, %d)", drafts, digests)
	}

	expiredDirect, expireDirect := context.WithDeadline(ctx, time.Now().Add(-time.Second))
	defer expireDirect()
	respDirectDeadline, errDirectDeadline := directSvc.CompileIntent(expiredDirect, connect.NewRequest(&arkv1.CompileIntentRequest{
		TenantId: "prod-core",
		Prompt:   "delete vm api-gateway-01",
	}))
	if errDirectDeadline == nil || connect.CodeOf(errDirectDeadline) != connect.CodeDeadlineExceeded || respDirectDeadline != nil {
		t.Fatalf("direct deadline empty endpoint: expected CodeDeadlineExceeded, got resp=%+v err=%v", respDirectDeadline, errDirectDeadline)
	}
	if drafts, digests := srvDirect.ghostDrafts.Stats(); drafts != 0 || digests != 0 {
		t.Fatalf("direct deadline empty endpoint registered drafts (%d, %d)", drafts, digests)
	}

	midCtx, midCancel := context.WithCancel(ctx)
	mcpMidCancel := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(validDeleteBody))
		midCancel()
	}))
	defer mcpMidCancel.Close()
	srvMid, _, storeMid, engMid := newPhase5HarnessWithServer(t)
	midSvc := &services{
		store:       storeMid,
		engine:      engMid,
		validator:   srvMid.validator,
		jevBridge:   jevbridge.NewClient(mcpMidCancel.URL),
		ghostDrafts: srvMid.ghostDrafts,
	}
	respMid, errMid := midSvc.CompileIntent(midCtx, connect.NewRequest(&arkv1.CompileIntentRequest{
		TenantId: "prod-core",
		Prompt:   "delete vm api-gateway-01",
	}))
	if errMid == nil || connect.CodeOf(errMid) != connect.CodeCanceled || respMid != nil {
		t.Fatalf("mid-flight cancel: expected CodeCanceled, got resp=%+v err=%v", respMid, errMid)
	}
	if drafts, digests := srvMid.ghostDrafts.Stats(); drafts != 0 || digests != 0 {
		t.Fatalf("mid-flight cancel registered drafts (%d, %d)", drafts, digests)
	}

	mcpDead := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	deadURL := mcpDead.URL
	mcpDead.Close()
	srvDead, tsDead, _, _ := newPhase5HarnessWithServer(t, func(o *ServerOptions) {
		o.JevBridge = jevbridge.NewClient(deadURL)
	})
	respDead, errDead := arkv1connect.NewIntentServiceClient(tsDead.Client(), tsDead.URL).CompileIntent(ctx, connect.NewRequest(&arkv1.CompileIntentRequest{
		TenantId: "prod-core",
		Prompt:   "delete vm api-gateway-01",
	}))
	if errDead != nil || respDead.Msg.EngineSource != arkv1.DecisionEngineSource_DECISION_ENGINE_SOURCE_DETERMINISTIC_FALLBACK || !respDead.Msg.GetValidation().GetValid() {
		t.Fatalf("connection refused fallback: expected DETERMINISTIC_FALLBACK valid, got resp=%+v err=%v", respDead, errDead)
	}
	if drafts, digests := srvDead.ghostDrafts.Stats(); drafts != 1 || digests != 1 {
		t.Fatalf("connection refused fallback: expected (1, 1) drafts/digests, got (%d, %d)", drafts, digests)
	}
}
