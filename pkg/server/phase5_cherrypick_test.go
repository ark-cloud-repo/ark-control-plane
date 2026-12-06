package server

import (
	"context"
	"errors"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"

	"connectrpc.com/connect"
	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	"github.com/ark-cloud-os/ark-control-plane/pkg/gitengine"
	"github.com/ark-cloud-os/ark-control-plane/pkg/k8s"
	"github.com/ark-cloud-os/ark-control-plane/pkg/upgrade"
	"github.com/ark-cloud-os/ark-control-plane/pkg/validator"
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

func TestPhase5OverlappingCherryPickAndCompetingHeadCommitPreservesIP(t *testing.T) {
	ctx := context.Background()

	seedCherryPickScenario := func(t *testing.T, lease gitengine.Lease) (*cache.Store, *gitengine.Engine, *k8s.ClusterSyncer, *httptest.Server, string, string) {
		t.Helper()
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
		syncer := k8s.NewClusterSyncer(nil, store, "")
		syncer.SetBatchObserver(bw)
		srv := NewServerWithOptions(store, eng, val, upgrade.NewManager(store, eng, nil), nil, ServerOptions{
			BatchWatchdog: bw,
		})
		ts := httptest.NewServer(srv.Handler())
		t.Cleanup(ts.Close)

		txClient := arkv1connect.NewTransactionServiceClient(ts.Client(), ts.URL)

		c1, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
			Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
			Comment: "Create vm-cp-target at 10.20.1.191",
			Operations: []*arkv1.TransactionOperation{
				{
					OperationId: "op-cp-seed-1",
					Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
					Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
					TenantId:    "prod-core",
					TargetName:  "vm-cp-target",
					Spec: makeStruct(t, map[string]any{
						"id": "vm-cp-target", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
						"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.191"}},
					}),
				},
			},
		}))
		if err != nil {
			t.Fatalf("seed c1: %v", err)
		}
		rev1 := c1.Msg.Receipt.Revision.Id
		syncer.HandleVMUpsert(makeVMCR("prod-core", "vm-cp-target", "Running", 2))
		syncer.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-cp-target", "vmi-seed-1", "Running", []string{"10.20.1.191"}))
		syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+rev1, "", true, false, "ReconciliationSucceeded"))

		c2, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
			Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
			Comment: "Delete vm-cp-target",
			Operations: []*arkv1.TransactionOperation{
				{
					OperationId: "op-cp-seed-2",
					Action:      arkv1.OperationAction_OPERATION_ACTION_DELETE,
					Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
					TenantId:    "prod-core",
					TargetName:  "vm-cp-target",
				},
			},
		}))
		if err != nil {
			t.Fatalf("seed c2: %v", err)
		}
		syncer.HandleVMDelete(makeVMCR("prod-core", "vm-cp-target", "Stopped", 2))
		syncer.HandleVMIDelete(makeVMIUnstructured("prod-core", "vm-cp-target", "vmi-seed-1", "Succeeded", nil))
		syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+c2.Msg.Receipt.Revision.Id, "", true, false, "ReconciliationSucceeded"))

		c3, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
			Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
			Comment: "Recreate vm-cp-target at 10.20.1.192",
			Operations: []*arkv1.TransactionOperation{
				{
					OperationId: "op-cp-seed-3",
					Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
					Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
					TenantId:    "prod-core",
					TargetName:  "vm-cp-target",
					Spec: makeStruct(t, map[string]any{
						"id": "vm-cp-target", "vcpu": 4, "memory_mib": 4096, "image_ref": "ubuntu:24.04",
						"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.192"}},
					}),
				},
			},
		}))
		if err != nil {
			t.Fatalf("seed c3: %v", err)
		}
		rev3 := c3.Msg.Receipt.Revision.Id
		syncer.HandleVMUpsert(makeVMCR("prod-core", "vm-cp-target", "Running", 4))
		syncer.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-cp-target", "vmi-seed-3", "Running", []string{"10.20.1.192"}))
		syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+rev3, "", true, false, "ReconciliationSucceeded"))

		return store, eng, syncer, ts, rev1, rev3
	}

	t.Run("overlapping_same_vm_cherry_pick_conflict_preserves_winner_ip", func(t *testing.T) {
		lease := newBlockingRollbackLease()
		store, _, _, ts, rev1, rev3 := seedCherryPickScenario(t, lease)
		txClient := arkv1connect.NewTransactionServiceClient(ts.Client(), ts.URL)
		tmClient := arkv1connect.NewTimeMachineServiceClient(ts.Client(), ts.URL)

		lease.ArmBlockNext()
		cp1ErrCh := make(chan error, 1)
		go func() {
			_, cErr := tmClient.ExecuteCherryPickRestore(ctx, connect.NewRequest(&arkv1.ExecuteCherryPickRestoreRequest{
				TenantId:               "prod-core",
				SourceRevisionId:       rev1,
				ResourceKind:           "virtual-machine",
				TargetName:             "vm-cp-target",
				ExpectedHeadRevisionId: rev3,
			}))
			cp1ErrCh <- cErr
		}()

		<-lease.acquireCalled

		if _, err := tmClient.ExecuteCherryPickRestore(ctx, connect.NewRequest(&arkv1.ExecuteCherryPickRestoreRequest{
			TenantId:               "prod-core",
			SourceRevisionId:       rev1,
			ResourceKind:           "virtual-machine",
			TargetName:             "vm-cp-target",
			ExpectedHeadRevisionId: rev3,
		})); err == nil || connect.CodeOf(err) != connect.CodeAlreadyExists {
			t.Fatalf("expected overlapping CP2 CodeAlreadyExists, got %v", err)
		}

		rivalReq := connect.NewRequest(&arkv1.CommitTransactionRequest{
			Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
			Comment: "Rival before CP1 unblock",
			Operations: []*arkv1.TransactionOperation{
				{
					OperationId: "op-cp-rival-pre",
					Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
					Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
					TenantId:    "prod-core",
					TargetName:  "vm-cp-rival-1",
					Spec: makeStruct(t, map[string]any{
						"id": "vm-cp-rival-1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
						"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.191"}},
					}),
				},
			},
		})
		rivalReq.Header().Set("Authorization", "Bearer user:alice@ark.io")
		if _, err := txClient.CommitTransaction(ctx, rivalReq); err == nil || connect.CodeOf(err) != connect.CodeAlreadyExists {
			t.Fatalf("expected rival before unblock CodeAlreadyExists, got %v", err)
		}

		close(lease.unblockCh)
		if err := <-cp1ErrCh; err != nil {
			t.Fatalf("CP1 failed: %v", err)
		}
		if owner, taken := store.HasIP("10.20.1.191"); !taken || owner != "vm-cp-target" {
			t.Fatalf("expected 10.20.1.191 held by vm-cp-target after CP1 commit, got (%q, %v)", owner, taken)
		}

		rivalPostReq := connect.NewRequest(&arkv1.CommitTransactionRequest{
			Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
			Comment: "Rival after CP1 commit",
			Operations: []*arkv1.TransactionOperation{
				{
					OperationId: "op-cp-rival-post",
					Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
					Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
					TenantId:    "prod-core",
					TargetName:  "vm-cp-rival-2",
					Spec: makeStruct(t, map[string]any{
						"id": "vm-cp-rival-2", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
						"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.191"}},
					}),
				},
			},
		})
		rivalPostReq.Header().Set("Authorization", "Bearer user:alice@ark.io")
		if _, err := txClient.CommitTransaction(ctx, rivalPostReq); err == nil || connect.CodeOf(err) != connect.CodeAlreadyExists {
			t.Fatalf("expected rival after commit CodeAlreadyExists, got %v", err)
		}
	})

	t.Run("competing_unrelated_head_commit_causes_stale_abort_without_releasing_others", func(t *testing.T) {
		lease := newBlockingRollbackLease()
		store, _, _, ts, rev1, rev3 := seedCherryPickScenario(t, lease)
		txClient := arkv1connect.NewTransactionServiceClient(ts.Client(), ts.URL)
		tmClient := arkv1connect.NewTimeMachineServiceClient(ts.Client(), ts.URL)

		lease.ArmBlockNext()
		cp1ErrCh := make(chan error, 1)
		go func() {
			_, cErr := tmClient.ExecuteCherryPickRestore(ctx, connect.NewRequest(&arkv1.ExecuteCherryPickRestoreRequest{
				TenantId:               "prod-core",
				SourceRevisionId:       rev1,
				ResourceKind:           "virtual-machine",
				TargetName:             "vm-cp-target",
				ExpectedHeadRevisionId: rev3,
			}))
			cp1ErrCh <- cErr
		}()

		<-lease.acquireCalled

		otherReq := connect.NewRequest(&arkv1.CommitTransactionRequest{
			Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
			Comment: "Competing unrelated create vm-cp-other at 10.20.1.193",
			Operations: []*arkv1.TransactionOperation{
				{
					OperationId: "op-cp-other",
					Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
					Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
					TenantId:    "prod-core",
					TargetName:  "vm-cp-other",
					Spec: makeStruct(t, map[string]any{
						"id": "vm-cp-other", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
						"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.193"}},
					}),
				},
			},
		})
		otherReq.Header().Set("Authorization", "Bearer user:alice@ark.io")
		if _, err := txClient.CommitTransaction(ctx, otherReq); err != nil {
			t.Fatalf("competing commit failed: %v", err)
		}

		close(lease.unblockCh)
		if err := <-cp1ErrCh; err == nil || connect.CodeOf(err) != connect.CodeAborted {
			t.Fatalf("expected stale cherry-pick CodeAborted, got %v", err)
		}
		if owner, taken := store.HasIP("10.20.1.191"); taken {
			t.Fatalf("expected aborted cherry-pick IP 10.20.1.191 released, held by %q", owner)
		}
		if owner, taken := store.HasIP("10.20.1.193"); !taken || owner != "vm-cp-other" {
			t.Fatalf("expected vm-cp-other IP 10.20.1.193 preserved, got (%q, %v)", owner, taken)
		}
		if owner, taken := store.HasIP("10.20.1.192"); !taken || owner != "vm-cp-target" {
			t.Fatalf("expected vm-cp-target current IP 10.20.1.192 preserved, got (%q, %v)", owner, taken)
		}
	})
}

func TestPriorSettleWhileOverlappingCherryPickAbortsReleasesRetiredIP(t *testing.T) {
	ctx := context.Background()
	lease := newBlockingRollbackLease()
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
	var batchMu sync.Mutex
	var lastBatchID string
	bw.SetRuntimeHooks(watchdog.RuntimeBatchHooks{
		OnRegister: func(rec watchdog.PendingBatchRecord) {
			batchMu.Lock()
			lastBatchID = rec.BatchID
			batchMu.Unlock()
		},
	})
	syncer := k8s.NewClusterSyncer(nil, store, "")
	syncer.SetBatchObserver(bw)
	srv := NewServerWithOptions(store, eng, val, upgrade.NewManager(store, eng, nil), nil, ServerOptions{
		BatchWatchdog: bw,
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	txClient := arkv1connect.NewTransactionServiceClient(ts.Client(), ts.URL)
	tmClient := arkv1connect.NewTimeMachineServiceClient(ts.Client(), ts.URL)

	c1Resp, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "Create vm-r1 at 10.20.1.71",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-cpdef-c1",
				Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-r1",
				Spec: makeStruct(t, map[string]any{
					"id": "vm-r1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
					"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.71"}},
				}),
			},
		},
	}))
	if err != nil {
		t.Fatalf("c1 CommitTransaction: %v", err)
	}
	rev1 := c1Resp.Msg.Receipt.Revision.Id
	syncer.HandleVMUpsert(makeVMCR("prod-core", "vm-r1", "Running", 2))
	syncer.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-cpdef-1", "Running", []string{"10.20.1.71"}))
	syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+rev1, "", true, false, "ReconciliationSucceeded"))

	swapResp, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "Swap vm-r1 to 10.20.1.72",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-cpdef-swap",
				Action:      arkv1.OperationAction_OPERATION_ACTION_UPDATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-r1",
				Spec: makeStruct(t, map[string]any{
					"id": "vm-r1", "vcpu": 4, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
					"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.72"}},
				}),
			},
		},
	}))
	if err != nil {
		t.Fatalf("swap CommitTransaction: %v", err)
	}
	rev2 := swapResp.Msg.Receipt.Revision.Id
	batchMu.Lock()
	swapBatchID := lastBatchID
	batchMu.Unlock()

	simResp, err := tmClient.SimulateCherryPickRestore(ctx, connect.NewRequest(&arkv1.SimulateCherryPickRestoreRequest{
		TenantId:         "prod-core",
		SourceRevisionId: rev1,
		ResourceKind:     "virtual-machine",
		TargetName:       "vm-r1",
	}))
	if err != nil || !simResp.Msg.Impact.GetSafeDryRunPassed() {
		t.Fatalf("SimulateCherryPickRestore = (%+v, %v)", simResp, err)
	}

	lease.ArmBlockAndFailNext(errors.New("simulated cherry-pick lease failure"))
	cpErrCh := make(chan error, 1)
	go func() {
		_, cpErr := tmClient.ExecuteCherryPickRestore(ctx, connect.NewRequest(&arkv1.ExecuteCherryPickRestoreRequest{
			TenantId:               "prod-core",
			SourceRevisionId:       rev1,
			ResourceKind:           "virtual-machine",
			TargetName:             "vm-r1",
			ExpectedHeadRevisionId: rev2,
		}))
		cpErrCh <- cpErr
	}()

	<-lease.acquireCalled

	syncer.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-cpdef-2", "Running", []string{"10.20.1.72"}))
	syncer.HandleVMIDelete(makeVMIUnstructured("prod-core", "vm-r1", "vmi-cpdef-1", "Succeeded", nil))
	syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+rev2, "", true, false, "ReconciliationSucceeded"))

	if _, phase, ok := bw.ActiveBatch(swapBatchID); !ok || phase != "Done" {
		t.Fatalf("expected swap batch to settle Done while cherry-pick holds lease, got (%q, %v)", phase, ok)
	}
	if owner, taken := store.HasIP("10.20.1.71"); !taken || owner != "vm-r1" {
		t.Fatalf("expected 10.20.1.71 protected until cherry-pick aborts, got (%q, %v)", owner, taken)
	}

	close(lease.unblockCh)
	if cpErr := <-cpErrCh; cpErr == nil || connect.CodeOf(cpErr) != connect.CodeInternal {
		t.Fatalf("expected cherry-pick lease abort CodeInternal, got %v", cpErr)
	}

	if owner, taken := store.HasIP("10.20.1.71"); taken {
		t.Fatalf("expected retired IP 10.20.1.71 released after cherry-pick aborted, still held by %q", owner)
	}
	if owner, taken := store.HasIP("10.20.1.72"); !taken || owner != "vm-r1" {
		t.Fatalf("expected active IP 10.20.1.72 preserved for vm-r1, got (%q, %v)", owner, taken)
	}

	reuseResp, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "Reuse freed 10.20.1.71 for vm-r2",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-cpdef-reuse",
				Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-r2",
				Spec: makeStruct(t, map[string]any{
					"id": "vm-r2", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
					"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.71"}},
				}),
			},
		},
	}))
	if err != nil {
		t.Fatalf("expected reuse of freed IP 10.20.1.71 after cherry-pick abort, got %v", err)
	}
	if reuseResp.Msg.GetReceipt().GetRevision().GetId() == "" {
		t.Fatal("expected revision receipt for vm-r2 reuse")
	}
}
