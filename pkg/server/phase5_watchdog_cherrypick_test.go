package server

import (
	"context"
	"errors"
	"sync"
	"testing"

	"connectrpc.com/connect"
	"github.com/ark-cloud-os/ark-control-plane/pkg/adapters"
	"github.com/ark-cloud-os/ark-control-plane/pkg/gitengine"
	"github.com/ark-cloud-os/ark-control-plane/pkg/k8s"
	"github.com/ark-cloud-os/ark-control-plane/pkg/watchdog"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"github.com/ark-cloud-os/ark-proto/gen/go/ark/v1/arkv1connect"
)

func TestPhase5TimeMachineSnapshotAndCherryPickRestore(t *testing.T) {
	srv, ts, store, _ := newPhase5HarnessWithServer(t)
	ctx := context.Background()

	var regMu sync.Mutex
	var lastBatchID string
	srv.BatchWatchdog().SetRuntimeHooks(watchdog.RuntimeBatchHooks{
		OnRegister: func(rec watchdog.PendingBatchRecord) {
			regMu.Lock()
			lastBatchID = rec.BatchID
			regMu.Unlock()
		},
	})

	txClient := arkv1connect.NewTransactionServiceClient(ts.Client(), ts.URL)
	actClient := arkv1connect.NewActivityServiceClient(ts.Client(), ts.URL)
	tmClient := arkv1connect.NewTimeMachineServiceClient(ts.Client(), ts.URL)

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

	simResp, err := tmClient.SimulateCherryPickRestore(ctx, connect.NewRequest(&arkv1.SimulateCherryPickRestoreRequest{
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

	execResp, err := tmClient.ExecuteCherryPickRestore(ctx, connect.NewRequest(&arkv1.ExecuteCherryPickRestoreRequest{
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
	delResp, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:       arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment:    "Delete vm-cp-target",
		Operations: []*arkv1.TransactionOperation{deleteTargetOp},
	}))
	if err != nil {
		t.Fatalf("commit delete vm-cp-target: %v", err)
	}
	delRev := delResp.Msg.Receipt.Revision.Id
	regMu.Lock()
	delBatchID := lastBatchID
	regMu.Unlock()
	if delBatchID == "" {
		t.Fatal("expected registered delete batch id in BatchWatchdog")
	}
	if _, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:       arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment:    "IP must remain held until delete cutover observed",
		Operations: []*arkv1.TransactionOperation{thiefOp},
	})); err == nil || connect.CodeOf(err) != connect.CodeAlreadyExists {
		t.Fatalf("expected CodeAlreadyExists while delete batch cutover unobserved, got %v", err)
	}
	syncer := k8s.NewClusterSyncer(nil, store, "")
	syncer.SetBatchObserver(srv.BatchWatchdog())
	syncer.HandleVMDelete(makeVMCR("prod-core", "vm-cp-target", "Stopped", 1))
	syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+delRev, "", true, false, "ReconciliationSucceeded"))
	if _, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:       arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment:    "Claim IP via vm-ip-thief",
		Operations: []*arkv1.TransactionOperation{thiefOp},
	})); err != nil {
		t.Fatalf("commit vm-ip-thief: %v", err)
	}

	conflictSim, err := tmClient.SimulateCherryPickRestore(ctx, connect.NewRequest(&arkv1.SimulateCherryPickRestoreRequest{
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

	if _, err := tmClient.ExecuteCherryPickRestore(ctx, connect.NewRequest(&arkv1.ExecuteCherryPickRestoreRequest{
		TenantId:               "prod-core",
		SourceRevisionId:       revBefore,
		ResourceKind:           "virtual-machine",
		TargetName:             "vm-cp-keep",
		ExpectedHeadRevisionId: "",
	})); err == nil || connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("expected CodeInvalidArgument when ExpectedHeadRevisionId is empty, got %v", err)
	}
}

func TestRollbackRefusesToOverwriteSubsequentTargetCommit(t *testing.T) {
	ctx := context.Background()
	srv, ts, _, eng := newPhase5HarnessWithServer(t)
	txClient := arkv1connect.NewTransactionServiceClient(ts.Client(), ts.URL)

	c1Resp, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "Create vm-conflict",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-conf-c1",
				Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-conflict",
				Spec: makeStruct(t, map[string]any{
					"id": "vm-conflict", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
					"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.151"}},
				}),
			},
		},
	}))
	if err != nil {
		t.Fatalf("commit vm-conflict: %v", err)
	}
	c1Rev := c1Resp.Msg.Receipt.Revision.Id
	syncer := k8s.NewClusterSyncer(nil, srv.store, "")
	syncer.SetBatchObserver(srv.BatchWatchdog())
	syncer.HandleVMUpsert(makeVMCR("prod-core", "vm-conflict", "Running", 2))
	syncer.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-conflict", "vmi-conflict-1", "Running", []string{"10.20.1.151"}))
	syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+c1Rev, "", true, false, "ReconciliationSucceeded"))

	var failedBatchID string
	var hookMu sync.Mutex
	srv.BatchWatchdog().SetRuntimeHooks(watchdog.RuntimeBatchHooks{
		OnRegister: func(rec watchdog.PendingBatchRecord) {
			hookMu.Lock()
			failedBatchID = rec.BatchID
			hookMu.Unlock()
		},
	})
	if _, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "Update vm-conflict to vcpu=4",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-conf-u1",
				Action:      arkv1.OperationAction_OPERATION_ACTION_UPDATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-conflict",
				Spec: makeStruct(t, map[string]any{
					"id": "vm-conflict", "vcpu": 4, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
					"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.151"}},
				}),
			},
		},
	})); err != nil {
		t.Fatalf("commit update vm-conflict: %v", err)
	}

	newerManifest, err := adapters.BuildManifest(arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "prod-core", "vm-conflict", map[string]any{
		"id": "vm-conflict", "vcpu": 8, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
		"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.151"}},
	})
	if err != nil {
		t.Fatalf("BuildManifest newer: %v", err)
	}
	targetPath, _ := adapters.ManifestPath("prod-core", arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "vm-conflict")
	if _, _, err := eng.CommitBundle(ctx, "operator@ark", "127.0.0.1", "prod-core", "Out-of-band operator update vcpu=8", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil, []gitengine.BundleOp{
		{Path: targetPath, Content: newerManifest},
	}); err != nil {
		t.Fatalf("CommitBundle out-of-band: %v", err)
	}

	if err := srv.BatchWatchdog().TriggerBatchFatalRollback(failedBatchID); err != nil {
		t.Fatalf("TriggerBatchFatalRollback: %v", err)
	}
	if _, err := srv.BatchWatchdog().CompleteRuntimeBatchRollback(ctx, failedBatchID); !errors.Is(err, watchdog.ErrRollbackTargetDiverged) {
		t.Fatalf("expected ErrRollbackTargetDiverged, got %v", err)
	}
	if _, phase, ok := srv.BatchWatchdog().ActiveBatch(failedBatchID); !ok || phase != "RollbackConflict" {
		t.Fatalf("expected phase RollbackConflict, got (%q, %v)", phase, ok)
	}
	files, err := eng.CurrentTreeFiles()
	if err != nil {
		t.Fatalf("CurrentTreeFiles: %v", err)
	}
	parsed, err := adapters.ParseManifest(files[targetPath])
	if err != nil {
		t.Fatalf("ParseManifest: %v", err)
	}
	if vcpu, _ := parsed.Spec["vcpu"].(int); vcpu != 8 {
		if fv, _ := parsed.Spec["vcpu"].(float64); int(fv) != 8 {
			t.Fatalf("expected subsequent vcpu=8 manifest preserved, got %+v", parsed.Spec["vcpu"])
		}
	}
}
