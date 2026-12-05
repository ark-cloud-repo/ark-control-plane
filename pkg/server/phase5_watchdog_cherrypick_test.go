package server

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/ark-cloud-os/ark-control-plane/pkg/adapters"
	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	"github.com/ark-cloud-os/ark-control-plane/pkg/gitengine"
	"github.com/ark-cloud-os/ark-control-plane/pkg/k8s"
	"github.com/ark-cloud-os/ark-control-plane/pkg/upgrade"
	"github.com/ark-cloud-os/ark-control-plane/pkg/validator"
	"github.com/ark-cloud-os/ark-control-plane/pkg/watchdog"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"github.com/ark-cloud-os/ark-proto/gen/go/ark/v1/arkv1connect"
	"net/http/httptest"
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

type testRetryLease struct {
	mu      sync.Mutex
	failErr error
}

func (l *testRetryLease) Acquire(_ context.Context) error {
	l.mu.Lock()
	err := l.failErr
	l.mu.Unlock()
	return err
}

func (l *testRetryLease) Release(_ context.Context) error {
	return nil
}

func TestStandaloneModeCreateRewireDeleteCleansUpIPs(t *testing.T) {
	ctx := context.Background()
	srv, ts, store, eng := newPhase5HarnessWithServer(t)
	srv.BatchWatchdog().SetStandaloneAutoSettle(true)

	txClient := arkv1connect.NewTransactionServiceClient(ts.Client(), ts.URL)
	patchBayClient := arkv1connect.NewPatchBayServiceClient(ts.Client(), ts.URL)

	if _, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "Create vm-standalone-a",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-st-create-a",
				Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-standalone-a",
				Spec: makeStruct(t, map[string]any{
					"id": "vm-standalone-a", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
					"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.161"}},
				}),
			},
		},
	})); err != nil {
		t.Fatalf("create vm-standalone-a: %v", err)
	}
	if _, taken := store.HasIP("10.20.1.161"); !taken {
		t.Fatal("expected 10.20.1.161 reserved after create")
	}
	if unsettled, err := eng.ListUnsettledPendingBatches(); err != nil || len(unsettled) != 0 {
		t.Fatalf("expected 0 unsettled batches in standalone mode after create, got (%d, %v)", len(unsettled), err)
	}

	if _, err := patchBayClient.RewireWorkloadNic(ctx, connect.NewRequest(&arkv1.RewireWorkloadNicRequest{
		TenantId:       "prod-core",
		WorkloadId:     "vm-standalone-a",
		NicName:        "eth0",
		TargetSubnetId: "subnet-db",
		IpAddress:      "10.20.2.161",
		Mode:           arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
	})); err != nil {
		t.Fatalf("rewire vm-standalone-a: %v", err)
	}
	if owner, taken := store.HasIP("10.20.1.161"); taken {
		t.Fatalf("expected old IP 10.20.1.161 released in standalone mode after rewire, held by %s", owner)
	}
	if _, taken := store.HasIP("10.20.2.161"); !taken {
		t.Fatal("expected new IP 10.20.2.161 reserved after rewire")
	}

	if _, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_STAGED,
		Comment: "Reuse freed 10.20.1.161 for vm-standalone-b",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-st-create-b",
				Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-standalone-b",
				Spec: makeStruct(t, map[string]any{
					"id": "vm-standalone-b", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
					"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.161"}},
				}),
			},
		},
	})); err != nil {
		t.Fatalf("reuse freed IP 10.20.1.161 failed: %v", err)
	}

	if _, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_STAGED,
		Comment: "Delete vm-standalone-a",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-st-del-a",
				Action:      arkv1.OperationAction_OPERATION_ACTION_DELETE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-standalone-a",
			},
		},
	})); err != nil {
		t.Fatalf("delete vm-standalone-a: %v", err)
	}
	if owner, taken := store.HasIP("10.20.2.161"); taken {
		t.Fatalf("expected 10.20.2.161 released in standalone mode after delete, held by %s", owner)
	}
	if _, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "Reuse freed 10.20.2.161 for vm-standalone-c",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-st-create-c",
				Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-standalone-c",
				Spec: makeStruct(t, map[string]any{
					"id": "vm-standalone-c", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
					"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-db", "ip_address": "10.20.2.161"}},
				}),
			},
		},
	})); err != nil {
		t.Fatalf("reuse freed IP 10.20.2.161 failed: %v", err)
	}
	if unsettled, err := eng.ListUnsettledPendingBatches(); err != nil || len(unsettled) != 0 {
		t.Fatalf("expected 0 unsettled batches in standalone mode at end, got (%d, %v)", len(unsettled), err)
	}
}

func TestRollbackRetriesTransientFailureAndPreservesIPLocks(t *testing.T) {
	ctx := context.Background()

	t.Run("transient_commit_failure_recovers_on_retry", func(t *testing.T) {
		srv, ts, _, eng := newPhase5HarnessWithServer(t)
		srv.BatchWatchdog().SetRollbackRetryPolicy(3, 5*time.Millisecond)
		var batchID string
		var mu sync.Mutex
		srv.BatchWatchdog().SetRuntimeHooks(watchdog.RuntimeBatchHooks{
			OnRegister: func(rec watchdog.PendingBatchRecord) {
				mu.Lock()
				batchID = rec.BatchID
				mu.Unlock()
			},
		})
		txClient := arkv1connect.NewTransactionServiceClient(ts.Client(), ts.URL)
		resp, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
			Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
			Comment: "Create vm-retry-a",
			Operations: []*arkv1.TransactionOperation{
				{
					OperationId: "op-retry-a",
					Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
					Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
					TenantId:    "prod-core",
					TargetName:  "vm-retry-a",
					Spec: makeStruct(t, map[string]any{
						"id": "vm-retry-a", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
						"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.171"}},
					}),
				},
			},
		}))
		if err != nil {
			t.Fatalf("commit vm-retry-a: %v", err)
		}
		commitRev := resp.Msg.Receipt.Revision.Id
		syncer := k8s.NewClusterSyncer(nil, srv.store, "")
		syncer.SetBatchObserver(srv.BatchWatchdog())

		eng.InjectNextCommitError(errors.New("transient git lease timeout"))
		syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("", "main@sha1:"+commitRev, false, true, "ApplyFailed"))

		if _, phase, ok := srv.BatchWatchdog().ActiveBatch(batchID); !ok || phase != "RollingBackRuntime" {
			t.Fatalf("expected RollingBackRuntime after automatic retry, got (%q, %v)", phase, ok)
		}
		attempts, lastErr, ok := srv.BatchWatchdog().RollbackStatus(batchID)
		if !ok || attempts != 1 || !strings.Contains(lastErr, "transient git lease timeout") {
			t.Fatalf("expected attempts=1 and recorded transient error, got (%d, %q, %v)", attempts, lastErr, ok)
		}
	})

	t.Run("exhausted_retries_keep_restoring_phase_and_ip_locks", func(t *testing.T) {
		lease := &testRetryLease{}
		eng, err := gitengine.OpenBare(filepath.Join(t.TempDir(), "state.git"), lease)
		if err != nil {
			t.Fatalf("OpenBare: %v", err)
		}
		store := cache.NewStore(true)
		if err := store.Seed(ctx, eng); err != nil {
			t.Fatalf("Seed: %v", err)
		}
		val := validator.NewValidator(store, validator.StandaloneDryRunner{})
		bw := watchdog.NewBatchWatchdog(store, eng, val, nil)
		bw.SetRollbackRetryPolicy(2, 5*time.Millisecond)
		var mu sync.Mutex
		var lastBatchID string
		bw.SetRuntimeHooks(watchdog.RuntimeBatchHooks{
			OnRegister: func(rec watchdog.PendingBatchRecord) {
				mu.Lock()
				lastBatchID = rec.BatchID
				mu.Unlock()
			},
		})
		srv := NewServerWithOptions(store, eng, val, upgrade.NewManager(store, eng, nil), nil, ServerOptions{
			BatchWatchdog: bw,
		})
		ts := httptest.NewServer(srv.Handler())
		defer ts.Close()
		txClient := arkv1connect.NewTransactionServiceClient(ts.Client(), ts.URL)

		seedResp, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
			Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
			Comment: "Create vm-retry-b",
			Operations: []*arkv1.TransactionOperation{
				{
					OperationId: "op-retry-b1",
					Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
					Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
					TenantId:    "prod-core",
					TargetName:  "vm-retry-b",
					Spec: makeStruct(t, map[string]any{
						"id": "vm-retry-b", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
						"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.172"}},
					}),
				},
			},
		}))
		if err != nil {
			t.Fatalf("create vm-retry-b: %v", err)
		}
		syncer := k8s.NewClusterSyncer(nil, store, "")
		syncer.SetBatchObserver(bw)
		syncer.HandleVMUpsert(makeVMCR("prod-core", "vm-retry-b", "Running", 2))
		syncer.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-retry-b", "vmi-rb-1", "Running", []string{"10.20.1.172"}))
		syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+seedResp.Msg.Receipt.Revision.Id, "", true, false, "ReconciliationSucceeded"))

		updResp, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
			Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
			Comment: "Update vm-retry-b IP to 10.20.1.173",
			Operations: []*arkv1.TransactionOperation{
				{
					OperationId: "op-retry-b2",
					Action:      arkv1.OperationAction_OPERATION_ACTION_UPDATE,
					Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
					TenantId:    "prod-core",
					TargetName:  "vm-retry-b",
					Spec: makeStruct(t, map[string]any{
						"id": "vm-retry-b", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
						"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.173"}},
					}),
				},
			},
		}))
		if err != nil {
			t.Fatalf("update vm-retry-b: %v", err)
		}
		updRev := updResp.Msg.Receipt.Revision.Id
		updBatchID := lastBatchID

		lease.mu.Lock()
		lease.failErr = errors.New("persistent etcd lease outage")
		lease.mu.Unlock()

		syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+seedResp.Msg.Receipt.Revision.Id, "main@sha1:"+updRev, false, true, "ApplyFailed"))

		if _, phase, ok := bw.ActiveBatch(updBatchID); !ok || phase != "Restoring" {
			t.Fatalf("expected phase Restoring when retries exhausted, got (%q, %v)", phase, ok)
		}
		attempts, lastErr, ok := bw.RollbackStatus(updBatchID)
		if !ok || attempts != 2 || !strings.Contains(lastErr, "persistent etcd lease outage") {
			t.Fatalf("expected attempts=2 with persistent error recorded, got (%d, %q, %v)", attempts, lastErr, ok)
		}
		if _, okOld := store.HasIP("10.20.1.172"); !okOld {
			t.Fatal("expected prior IP 10.20.1.172 still locked when rollback retries fail")
		}
		if _, okNew := store.HasIP("10.20.1.173"); !okNew {
			t.Fatal("expected new IP 10.20.1.173 still locked when rollback retries fail")
		}
	})
}
