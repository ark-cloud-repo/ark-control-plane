package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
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
	"google.golang.org/protobuf/types/known/structpb"
)

func newPhase5Harness(t *testing.T, optsOverride ...func(*ServerOptions)) (*httptest.Server, *cache.Store, *gitengine.Engine) {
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
}

func TestPhase5PatchBayTraceRewireAndWatchTopology(t *testing.T) {
	ts, store, _ := newPhase5Harness(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	netClient := arkv1connect.NewNetworkServiceClient(ts.Client(), ts.URL)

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

	traceResp, err := netClient.TracePacket(ctx, connect.NewRequest(&arkv1.TracePacketRequest{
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

	stagedRewire, err := netClient.RewireWorkloadNic(ctx, connect.NewRequest(&arkv1.RewireWorkloadNicRequest{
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

	immediateRewire, err := netClient.RewireWorkloadNic(ctx, connect.NewRequest(&arkv1.RewireWorkloadNicRequest{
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
}

func TestPhase5TimeMachineSnapshotAndCherryPickRestore(t *testing.T) {
	ts, store, _ := newPhase5Harness(t)
	ctx := context.Background()

	txClient := arkv1connect.NewTransactionServiceClient(ts.Client(), ts.URL)
	actClient := arkv1connect.NewActivityServiceClient(ts.Client(), ts.URL)

	createTargetOp := &arkv1.TransactionOperation{
		OperationId: "cp-create-target",
		Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
		Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
		TenantId:    "prod-core",
		TargetName:  "vm-cp-target",
		Spec: makeStruct(t, map[string]any{
			"id": "vm-cp-target", "vcpu": 1, "memory_mib": 1024, "image_ref": "ubuntu:24.04", "node_name": "ark-node-01",
			"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.91"}},
		}),
	}
	createKeepOp := &arkv1.TransactionOperation{
		OperationId: "cp-create-keep",
		Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
		Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
		TenantId:    "prod-core",
		TargetName:  "vm-cp-keep",
		Spec: makeStruct(t, map[string]any{
			"id": "vm-cp-keep", "vcpu": 1, "memory_mib": 1024, "image_ref": "ubuntu:24.04", "node_name": "ark-node-01",
			"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.92"}},
		}),
	}
	c1, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:       arkv1.TransactionMode_TRANSACTION_MODE_STAGED,
		Comment:    "Create cp-target and cp-keep",
		Operations: []*arkv1.TransactionOperation{createTargetOp, createKeepOp},
	}))
	if err != nil {
		t.Fatalf("commit initial VMs: %v", err)
	}
	revBefore := c1.Msg.GetReceipt().GetRevision().GetId()

	updateTargetOp := &arkv1.TransactionOperation{
		OperationId: "cp-update-target",
		Action:      arkv1.OperationAction_OPERATION_ACTION_UPDATE,
		Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
		TenantId:    "prod-core",
		TargetName:  "vm-cp-target",
		Spec: makeStruct(t, map[string]any{
			"id": "vm-cp-target", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04", "node_name": "ark-node-01",
			"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.91"}},
		}),
	}
	c2, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:       arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment:    "Scale up vm-cp-target",
		Operations: []*arkv1.TransactionOperation{updateTargetOp},
	}))
	if err != nil {
		t.Fatalf("commit update: %v", err)
	}
	revAfter := c2.Msg.GetReceipt().GetRevision().GetId()

	snapResp, err := actClient.GetRevisionSnapshot(ctx, connect.NewRequest(&arkv1.GetRevisionSnapshotRequest{
		TenantId:   "prod-core",
		RevisionId: revBefore,
	}))
	if err != nil {
		t.Fatalf("GetRevisionSnapshot: %v", err)
	}
	if snapResp.Msg.HeadRevisionId != revAfter {
		t.Fatalf("HeadRevisionId = %q, want %q", snapResp.Msg.HeadRevisionId, revAfter)
	}
	var targetEntry *arkv1.ResourceStateEntry
	for _, entry := range snapResp.Msg.Resources {
		if entry.Name == "vm-cp-target" {
			targetEntry = entry
			break
		}
	}
	if targetEntry == nil || targetEntry.DiffVsHead != arkv1.SnapshotDiffState_SNAPSHOT_DIFF_STATE_MODIFIED_SINCE || len(targetEntry.DeltasVsHead) == 0 {
		t.Fatalf("expected MODIFIED_SINCE with deltas for vm-cp-target, got %+v", targetEntry)
	}

	simResp, err := actClient.SimulateCherryPickRestore(ctx, connect.NewRequest(&arkv1.SimulateCherryPickRestoreRequest{
		TenantId:         "prod-core",
		SourceRevisionId: revBefore,
		ResourceKind:     "virtual-machine",
		TargetName:       "vm-cp-target",
	}))
	if err != nil {
		t.Fatalf("SimulateCherryPickRestore: %v", err)
	}
	impact := simResp.Msg.Impact
	if impact == nil || !impact.SafeDryRunPassed || len(impact.Deltas) == 0 {
		t.Fatalf("expected SafeDryRunPassed with deltas, got %+v", impact)
	}
	if impact.RestoreAction != arkv1.CherryPickRestoreAction_CHERRY_PICK_RESTORE_ACTION_UPDATE {
		t.Fatalf("RestoreAction = %v, want UPDATE", impact.RestoreAction)
	}

	execResp, err := actClient.ExecuteCherryPickRestore(ctx, connect.NewRequest(&arkv1.ExecuteCherryPickRestoreRequest{
		TenantId:               "prod-core",
		SourceRevisionId:       revBefore,
		ResourceKind:           "virtual-machine",
		TargetName:             "vm-cp-target",
		ExpectedHeadRevisionId: impact.HeadRevisionId,
	}))
	if err != nil {
		t.Fatalf("ExecuteCherryPickRestore: %v", err)
	}
	if execResp.Msg.RestoreEvent == nil || execResp.Msg.Receipt == nil {
		t.Fatal("expected RestoreEvent and Receipt")
	}

	restoredTarget, _ := store.GetWorkload("prod-core", "vm-cp-target")
	if restoredTarget.Spec.Vcpu != 1 {
		t.Fatalf("expected vm-cp-target restored to 1 vcpu, got %d", restoredTarget.Spec.Vcpu)
	}
	keptVM, _ := store.GetWorkload("prod-core", "vm-cp-keep")
	if keptVM == nil || keptVM.Spec.Vcpu != 1 || keptVM.Spec.Nics[0].IpAddress != "10.20.1.92" {
		t.Fatalf("expected unrelated vm-cp-keep untouched, got %+v", keptVM)
	}

	deleteTargetOp := &arkv1.TransactionOperation{
		OperationId: "cp-delete-target",
		Action:      arkv1.OperationAction_OPERATION_ACTION_DELETE,
		Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
		TenantId:    "prod-core",
		TargetName:  "vm-cp-target",
	}
	thiefOp := &arkv1.TransactionOperation{
		OperationId: "cp-ip-thief",
		Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
		Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
		TenantId:    "prod-core",
		TargetName:  "vm-ip-thief",
		Spec: makeStruct(t, map[string]any{
			"id": "vm-ip-thief", "vcpu": 1, "memory_mib": 1024, "image_ref": "ubuntu:24.04", "node_name": "ark-node-01",
			"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.91"}},
		}),
	}
	if _, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:       arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment:    "Delete vm-cp-target",
		Operations: []*arkv1.TransactionOperation{deleteTargetOp},
	})); err != nil {
		t.Fatalf("commit delete vm-cp-target: %v", err)
	}
	if _, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:       arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment:    "Claim IP via vm-ip-thief",
		Operations: []*arkv1.TransactionOperation{thiefOp},
	})); err != nil {
		t.Fatalf("commit vm-ip-thief: %v", err)
	}

	conflictSim, err := actClient.SimulateCherryPickRestore(ctx, connect.NewRequest(&arkv1.SimulateCherryPickRestoreRequest{
		TenantId:         "prod-core",
		SourceRevisionId: revBefore,
		ResourceKind:     "virtual-machine",
		TargetName:       "vm-cp-target",
	}))
	if err != nil {
		t.Fatalf("SimulateCherryPickRestore conflict: %v", err)
	}
	if conflictSim.Msg.Impact.SafeDryRunPassed || conflictSim.Msg.Impact.ConflictCode != "IP_CONFLICT" {
		t.Fatalf("expected IP_CONFLICT, got %+v", conflictSim.Msg.Impact)
	}
}

func TestPhase5JevCompileIntentSafetyLockAndFallback(t *testing.T) {
	ctx := context.Background()
	responseKind := "RESOURCE_KIND_VIRTUAL_MACHINE"

	mockMCP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
					"model_id":      "gemini-2.5-flash",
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

	ts, _, eng := newPhase5Harness(t, func(o *ServerOptions) {
		o.JevBridge = jevbridge.NewClient(mockMCP.URL)
	})
	txClient := arkv1connect.NewTransactionServiceClient(ts.Client(), ts.URL)

	headBefore, err := eng.HeadRevision()
	if err != nil {
		t.Fatalf("HeadRevision before: %v", err)
	}

	resp, err := txClient.CompileIntent(ctx, connect.NewRequest(&arkv1.CompileIntentRequest{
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
	if len(resp.Msg.Operations) != 1 || resp.Msg.Operations[0].TenantId != "prod-core" {
		t.Fatalf("tenant overwrite failed: %+v", resp.Msg.Operations)
	}
	if resp.Msg.EngineSource != arkv1.DecisionEngineSource_DECISION_ENGINE_SOURCE_GEMINI || resp.Msg.ModelId != "gemini-2.5-flash" {
		t.Fatalf("unexpected engine metadata: source=%v model=%q", resp.Msg.EngineSource, resp.Msg.ModelId)
	}
	if !resp.Msg.GetValidation().GetValid() {
		t.Fatalf("expected dry-run valid=true, got %+v", resp.Msg.Validation)
	}
	headAfter, _ := eng.HeadRevision()
	if headAfter != headBefore {
		t.Fatalf("CompileIntent must not commit to Git: head %s -> %s", headBefore, headAfter)
	}

	responseKind = "RESOURCE_KIND_PLUGIN"
	if _, err := txClient.CompileIntent(ctx, connect.NewRequest(&arkv1.CompileIntentRequest{
		TenantId: "prod-core",
		Prompt:   "install plugin",
	})); err == nil || connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("expected CodeInvalidArgument for PLUGIN kind, got %v", err)
	}

	offlineTS, _, offlineEng := newPhase5Harness(t, func(o *ServerOptions) {
		o.JevBridge = jevbridge.NewClient("")
	})
	offlineClient := arkv1connect.NewTransactionServiceClient(offlineTS.Client(), offlineTS.URL)
	offlineHeadBefore, _ := offlineEng.HeadRevision()

	koResp, err := offlineClient.CompileIntent(ctx, connect.NewRequest(&arkv1.CompileIntentRequest{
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
	offlineHeadAfter, _ := offlineEng.HeadRevision()
	if offlineHeadAfter != offlineHeadBefore {
		t.Fatalf("offline CompileIntent must not commit to Git: %s -> %s", offlineHeadBefore, offlineHeadAfter)
	}
}
