package server

import (
	"context"
	"errors"
	"net/http/httptest"
	"path/filepath"
	"strings"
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
	syncer := k8s.NewClusterSyncer(nil, store, "")
	syncer.SetBatchObserver(srv.BatchWatchdog())
	syncer.HandleVMUpsert(makeVMCR("prod-core", "vm-cp-target", "Running", 2))
	syncer.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-cp-target", "vmi-cp-target-1", "Running", []string{"10.20.1.91"}))
	syncer.HandleVMUpsert(makeVMCR("prod-core", "vm-cp-keep", "Running", 1))
	syncer.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-cp-keep", "vmi-cp-keep-1", "Running", []string{"10.20.1.92"}))
	syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+revBefore, "", true, false, "ReconciliationSucceeded"))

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
	syncer.HandleVMIDelete(makeVMIUnstructured("prod-core", "vm-cp-target", "vmi-cp-target-1", "Succeeded", nil))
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

func TestRealRPCCherryPickOvertakesPriorSwapReleasesInitialIP(t *testing.T) {
	runCase := func(t *testing.T, iter int) {
		t.Helper()
		ctx := context.Background()
		ipA, ipB, ipC := "10.20.1.71", "10.20.1.72", "10.20.1.73"

		newHarness := func(tag string) (string, *gitengine.Engine, *cache.Store, *watchdog.BatchWatchdog, *k8s.ClusterSyncer, arkv1connect.TransactionServiceClient, arkv1connect.TimeMachineServiceClient, func() string) {
			repoDir := filepath.Join(t.TempDir(), tag+".git")
			eng, err := gitengine.OpenBare(repoDir, gitengine.NewMutexLease())
			if err != nil {
				t.Fatalf("OpenBare %s: %v", tag, err)
			}
			store := cache.NewStore(true)
			if err := store.Seed(ctx, eng); err != nil {
				t.Fatalf("Seed %s: %v", tag, err)
			}
			val := validator.NewValidator(store, validator.StandaloneDryRunner{})
			bw := watchdog.NewBatchWatchdog(store, eng, val, nil)
			var mu sync.Mutex
			var lastID string
			bw.SetRuntimeHooks(watchdog.RuntimeBatchHooks{
				OnRegister: func(rec watchdog.PendingBatchRecord) {
					mu.Lock()
					lastID = rec.BatchID
					mu.Unlock()
				},
			})
			syncer := k8s.NewClusterSyncer(nil, store, "")
			syncer.SetBatchObserver(bw)
			srv := NewServerWithOptions(store, eng, val, upgrade.NewManager(store, eng, nil), nil, ServerOptions{
				BatchWatchdog: bw,
			})
			ts := httptest.NewServer(srv.Handler())
			t.Cleanup(ts.Close)
			return repoDir, eng, store, bw, syncer, arkv1connect.NewTransactionServiceClient(ts.Client(), ts.URL), arkv1connect.NewTimeMachineServiceClient(ts.Client(), ts.URL), func() string {
				mu.Lock()
				defer mu.Unlock()
				return lastID
			}
		}

		restartServer := func(t *testing.T, repoDir string) (*gitengine.Engine, *cache.Store, *watchdog.BatchWatchdog, arkv1connect.TransactionServiceClient) {
			t.Helper()
			eng2, err := gitengine.OpenBare(repoDir, gitengine.NewMutexLease())
			if err != nil {
				t.Fatalf("OpenBare restart %s: %v", repoDir, err)
			}
			store2 := cache.NewStore(true)
			val2 := validator.NewValidator(store2, validator.StandaloneDryRunner{})
			bw2 := watchdog.NewBatchWatchdog(store2, eng2, val2, nil)
			recovered, err := bw2.RecoverPendingBatches(ctx)
			if err != nil {
				t.Fatalf("iter %d RecoverPendingBatches: %v", iter, err)
			}
			if recovered != 0 {
				t.Fatalf("iter %d expected 0 recovered unsettled batches after cherry-pick overtake settle, got %d", iter, recovered)
			}
			if err := store2.Seed(ctx, eng2); err != nil {
				t.Fatalf("Seed restart: %v", err)
			}
			if files, fErr := eng2.CurrentTreeFiles(); fErr == nil && len(files) > 0 {
				store2.SyncFromGitTree(files, nil)
			}
			srv2 := NewServerWithOptions(store2, eng2, val2, upgrade.NewManager(store2, eng2, nil), nil, ServerOptions{
				BatchWatchdog: bw2,
			})
			ts2 := httptest.NewServer(srv2.Handler())
			t.Cleanup(ts2.Close)
			return eng2, store2, bw2, arkv1connect.NewTransactionServiceClient(ts2.Client(), ts2.URL)
		}

		{
			repoDir, eng, store, bw, syncer, txClient, tmClient, getLastBatch := newHarness("cp-3ip")
			c1Resp, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
				Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
				Comment: "Create vm-r1 at ipC",
				Operations: []*arkv1.TransactionOperation{
					{
						OperationId: "op-cp3-c1",
						Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
						Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
						TenantId:    "prod-core",
						TargetName:  "vm-r1",
						Spec: makeStruct(t, map[string]any{
							"id": "vm-r1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
							"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": ipC}},
						}),
					},
				},
			}))
			if err != nil {
				t.Fatalf("iter %d c1: %v", iter, err)
			}
			rev1 := c1Resp.Msg.Receipt.Revision.Id
			syncer.HandleVMUpsert(makeVMCR("prod-core", "vm-r1", "Running", 2))
			syncer.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-1", "Running", []string{ipC}))
			syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+rev1, "", true, false, "ReconciliationSucceeded"))

			u1Resp, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
				Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
				Comment: "Swap vm-r1 ipC->ipA",
				Operations: []*arkv1.TransactionOperation{
					{
						OperationId: "op-cp3-u1",
						Action:      arkv1.OperationAction_OPERATION_ACTION_UPDATE,
						Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
						TenantId:    "prod-core",
						TargetName:  "vm-r1",
						Spec: makeStruct(t, map[string]any{
							"id": "vm-r1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
							"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": ipA}},
						}),
					},
				},
			}))
			if err != nil {
				t.Fatalf("iter %d u1: %v", iter, err)
			}
			rev2 := u1Resp.Msg.Receipt.Revision.Id
			syncer.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-2", "Running", []string{ipA}))
			syncer.HandleVMIDelete(makeVMIUnstructured("prod-core", "vm-r1", "vmi-1", "Succeeded", nil))
			syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+rev2, "", true, false, "ReconciliationSucceeded"))

			u2Resp, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
				Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
				Comment: "Swap vm-r1 ipA->ipB",
				Operations: []*arkv1.TransactionOperation{
					{
						OperationId: "op-cp3-u2",
						Action:      arkv1.OperationAction_OPERATION_ACTION_UPDATE,
						Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
						TenantId:    "prod-core",
						TargetName:  "vm-r1",
						Spec: makeStruct(t, map[string]any{
							"id": "vm-r1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
							"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": ipB}},
						}),
					},
				},
			}))
			if err != nil {
				t.Fatalf("iter %d u2: %v", iter, err)
			}
			rev3 := u2Resp.Msg.Receipt.Revision.Id
			priorBatchID := getLastBatch()
			if _, phase, ok := bw.ActiveBatch(priorBatchID); !ok || phase != "Monitoring" {
				t.Fatalf("iter %d expected prior swap Monitoring, got (%q, %v)", iter, phase, ok)
			}

			simResp, err := tmClient.SimulateCherryPickRestore(ctx, connect.NewRequest(&arkv1.SimulateCherryPickRestoreRequest{
				TenantId:         "prod-core",
				SourceRevisionId: rev1,
				ResourceKind:     "virtual-machine",
				TargetName:       "vm-r1",
			}))
			if err != nil || !simResp.Msg.Impact.GetSafeDryRunPassed() {
				t.Fatalf("iter %d simulate cp = (%+v, %v)", iter, simResp, err)
			}
			cpResp, err := tmClient.ExecuteCherryPickRestore(ctx, connect.NewRequest(&arkv1.ExecuteCherryPickRestoreRequest{
				TenantId:               "prod-core",
				SourceRevisionId:       rev1,
				ResourceKind:           "virtual-machine",
				TargetName:             "vm-r1",
				ExpectedHeadRevisionId: rev3,
			}))
			if err != nil {
				t.Fatalf("iter %d execute cp: %v", iter, err)
			}
			cpBatchID := getLastBatch()
			cpRev := cpResp.Msg.Receipt.Revision.Id

			syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+cpRev, "", true, false, "ReconciliationSucceeded"))
			syncer.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-cp-3", "Running", []string{ipC}))
			syncer.HandleVMIDelete(makeVMIUnstructured("prod-core", "vm-r1", "vmi-2", "Succeeded", nil))

			if _, phase, ok := bw.ActiveBatch(cpBatchID); !ok || phase != "Done" {
				t.Fatalf("iter %d expected cp batch Done first, got (%q, %v)", iter, phase, ok)
			}
			if _, phase, ok := bw.ActiveBatch(priorBatchID); !ok || phase == "Done" {
				t.Fatalf("iter %d expected prior swap still Monitoring before restart, got (%q, %v)", iter, phase, ok)
			}
			unsettledBefore, err := eng.ListUnsettledPendingBatches()
			if err != nil || len(unsettledBefore) != 1 || unsettledBefore[0].BatchID != priorBatchID {
				t.Fatalf("iter %d expected only %s unsettled before restart, got (%+v, %v)", iter, priorBatchID, unsettledBefore, err)
			}
			if owner, taken := store.HasIP(ipA); taken {
				t.Fatalf("iter %d: expected %s freed after cp overtook prior swap, held by %q", iter, ipA, owner)
			}
			if owner, taken := store.HasIP(ipB); taken {
				t.Fatalf("iter %d: expected %s freed after cp overtook prior swap, held by %q", iter, ipB, owner)
			}
			if owner, taken := store.HasIP(ipC); !taken || owner != "vm-r1" {
				t.Fatalf("iter %d: expected restored %s retained for vm-r1, got (%q, %v)", iter, ipC, owner, taken)
			}

			eng2, store2, bw2, txClient2 := restartServer(t, repoDir)
			if unsettledAfter, err := eng2.ListUnsettledPendingBatches(); err != nil || len(unsettledAfter) != 0 {
				t.Fatalf("iter %d expected 0 unsettled batches after restart recovery, got (%+v, %v)", iter, unsettledAfter, err)
			}
			if owner, taken := store2.HasIP(ipA); taken {
				t.Fatalf("iter %d: retired %s re-reserved after restart by %q", iter, ipA, owner)
			}
			if owner, taken := store2.HasIP(ipB); taken {
				t.Fatalf("iter %d: retired %s re-reserved after restart by %q", iter, ipB, owner)
			}
			if bw2.IsIPHeldByActiveBatch(ipA) || bw2.IsIPHeldByActiveBatch(ipB) {
				t.Fatalf("iter %d: active batch still holds retired IP after restart", iter)
			}
			if owner, taken := store2.HasIP(ipC); !taken || owner != "vm-r1" {
				t.Fatalf("iter %d: expected %s retained after restart, got (%q, %v)", iter, ipC, owner, taken)
			}

			for idx, reuseIP := range []string{ipA, ipB} {
				vmName := "vm-r2"
				if idx == 1 {
					vmName = "vm-r3"
				}
				reuseResp, err := txClient2.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
					Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
					Comment: "Reuse freed " + reuseIP + " after cp restart",
					Operations: []*arkv1.TransactionOperation{
						{
							OperationId: "op-cp3-reuse-" + vmName,
							Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
							Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
							TenantId:    "prod-core",
							TargetName:  vmName,
							Spec: makeStruct(t, map[string]any{
								"id": vmName, "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
								"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": reuseIP}},
							}),
						},
					},
				}))
				if err != nil {
					t.Fatalf("iter %d post-restart reuse %s for %s failed: %v", iter, reuseIP, vmName, err)
				}
				if reuseResp.Msg.GetReceipt().GetRevision().GetId() == "" {
					t.Fatalf("iter %d expected revision receipt for reuse %s", iter, reuseIP)
				}
			}
		}

		{
			repoDir, eng, store, bw, syncer, txClient, tmClient, getLastBatch := newHarness("cp-2ip")
			c1Resp, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
				Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
				Comment: "Create vm-r1 at ipA",
				Operations: []*arkv1.TransactionOperation{
					{
						OperationId: "op-cp2-c1",
						Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
						Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
						TenantId:    "prod-core",
						TargetName:  "vm-r1",
						Spec: makeStruct(t, map[string]any{
							"id": "vm-r1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
							"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": ipA}},
						}),
					},
				},
			}))
			if err != nil {
				t.Fatalf("iter %d cp2 c1: %v", iter, err)
			}
			rev1 := c1Resp.Msg.Receipt.Revision.Id
			syncer.HandleVMUpsert(makeVMCR("prod-core", "vm-r1", "Running", 2))
			syncer.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-cp2-1", "Running", []string{ipA}))
			syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+rev1, "", true, false, "ReconciliationSucceeded"))

			u1Resp, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
				Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
				Comment: "Swap vm-r1 ipA->ipB",
				Operations: []*arkv1.TransactionOperation{
					{
						OperationId: "op-cp2-u1",
						Action:      arkv1.OperationAction_OPERATION_ACTION_UPDATE,
						Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
						TenantId:    "prod-core",
						TargetName:  "vm-r1",
						Spec: makeStruct(t, map[string]any{
							"id": "vm-r1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
							"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": ipB}},
						}),
					},
				},
			}))
			if err != nil {
				t.Fatalf("iter %d cp2 u1: %v", iter, err)
			}
			rev2 := u1Resp.Msg.Receipt.Revision.Id
			priorBatchID := getLastBatch()

			cpResp, err := tmClient.ExecuteCherryPickRestore(ctx, connect.NewRequest(&arkv1.ExecuteCherryPickRestoreRequest{
				TenantId:               "prod-core",
				SourceRevisionId:       rev1,
				ResourceKind:           "virtual-machine",
				TargetName:             "vm-r1",
				ExpectedHeadRevisionId: rev2,
			}))
			if err != nil {
				t.Fatalf("iter %d cp2 execute: %v", iter, err)
			}
			cpBatchID := getLastBatch()
			cpRev := cpResp.Msg.Receipt.Revision.Id

			syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+cpRev, "", true, false, "ReconciliationSucceeded"))
			syncer.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-cp2-back", "Running", []string{ipA}))

			if _, phase, ok := bw.ActiveBatch(cpBatchID); !ok || phase != "Done" {
				t.Fatalf("iter %d cp2 expected cp batch Done first, got (%q, %v)", iter, phase, ok)
			}
			if _, phase, ok := bw.ActiveBatch(priorBatchID); !ok || phase == "Done" {
				t.Fatalf("iter %d cp2 expected prior swap unsettled before restart, got (%q, %v)", iter, phase, ok)
			}
			unsettledCP2, err := eng.ListUnsettledPendingBatches()
			if err != nil || len(unsettledCP2) != 1 || unsettledCP2[0].BatchID != priorBatchID {
				t.Fatalf("iter %d cp2 expected only %s unsettled before restart, got (%+v, %v)", iter, priorBatchID, unsettledCP2, err)
			}
			if owner, taken := store.HasIP(ipB); taken {
				t.Fatalf("iter %d cp2 expected retired %s freed, held by %q", iter, ipB, owner)
			}

			eng2, store2, _, txClient2 := restartServer(t, repoDir)
			if unsettledAfter, err := eng2.ListUnsettledPendingBatches(); err != nil || len(unsettledAfter) != 0 {
				t.Fatalf("iter %d cp2 expected 0 unsettled batches after restart, got (%+v, %v)", iter, unsettledAfter, err)
			}
			if owner, taken := store2.HasIP(ipB); taken {
				t.Fatalf("iter %d cp2 retired %s re-reserved after restart by %q", iter, ipB, owner)
			}
			if owner, taken := store2.HasIP(ipA); !taken || owner != "vm-r1" {
				t.Fatalf("iter %d cp2 expected restored %s retained after restart, got (%q, %v)", iter, ipA, owner, taken)
			}
			if _, err := txClient2.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
				Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
				Comment: "Reuse freed " + ipB + " after cp2 restart",
				Operations: []*arkv1.TransactionOperation{
					{
						OperationId: "op-cp2-reuse",
						Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
						Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
						TenantId:    "prod-core",
						TargetName:  "vm-r2",
						Spec: makeStruct(t, map[string]any{
							"id": "vm-r2", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
							"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": ipB}},
						}),
					},
				},
			})); err != nil {
				t.Fatalf("iter %d cp2 post-restart reuse %s failed: %v", iter, ipB, err)
			}
		}
	}

	for iter := 0; iter < 3; iter++ {
		runCase(t, iter)
	}
}

func TestRealRPCCherryPickRollbackOvertakenPriorSwapRestartFreesBothRetiredIPs(t *testing.T) {
	ctx := context.Background()
	ipA, ipB, ipC := "10.20.1.71", "10.20.1.72", "10.20.1.73"

	repoDir := filepath.Join(t.TempDir(), "cp-rollback-3ip.git")
	eng, err := gitengine.OpenBare(repoDir, gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("OpenBare: %v", err)
	}
	store := cache.NewStore(true)
	if err := store.Seed(ctx, eng); err != nil {
		t.Fatalf("Seed: %v", err)
	}
	val := validator.NewValidator(store, validator.StandaloneDryRunner{})
	bw := watchdog.NewBatchWatchdog(store, eng, val, nil)
	var mu sync.Mutex
	var lastID string
	bw.SetRuntimeHooks(watchdog.RuntimeBatchHooks{
		OnRegister: func(rec watchdog.PendingBatchRecord) {
			mu.Lock()
			lastID = rec.BatchID
			mu.Unlock()
		},
	})
	getLastBatch := func() string {
		mu.Lock()
		defer mu.Unlock()
		return lastID
	}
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
		Comment: "Create vm-r1 at C",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-cprb-c1",
				Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-r1",
				Spec: makeStruct(t, map[string]any{
					"id": "vm-r1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
					"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": ipC}},
				}),
			},
		},
	}))
	if err != nil {
		t.Fatalf("c1: %v", err)
	}
	rev1 := c1Resp.Msg.Receipt.Revision.Id
	syncer.HandleVMUpsert(makeVMCR("prod-core", "vm-r1", "Running", 2))
	syncer.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-cprb-1", "Running", []string{ipC}))
	syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+rev1, "", true, false, "ReconciliationSucceeded"))

	s1Resp, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "Swap vm-r1 to A and settle",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-cprb-s1",
				Action:      arkv1.OperationAction_OPERATION_ACTION_UPDATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-r1",
				Spec: makeStruct(t, map[string]any{
					"id": "vm-r1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
					"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": ipA}},
				}),
			},
		},
	}))
	if err != nil {
		t.Fatalf("s1: %v", err)
	}
	syncer.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-cprb-2", "Running", []string{ipA}))
	syncer.HandleVMIDelete(makeVMIUnstructured("prod-core", "vm-r1", "vmi-cprb-1", "Succeeded", nil))
	syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+s1Resp.Msg.Receipt.Revision.Id, "", true, false, "ReconciliationSucceeded"))

	s2Resp, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "Swap vm-r1 to B (unsettled)",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-cprb-s2",
				Action:      arkv1.OperationAction_OPERATION_ACTION_UPDATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-r1",
				Spec: makeStruct(t, map[string]any{
					"id": "vm-r1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
					"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": ipB}},
				}),
			},
		},
	}))
	if err != nil {
		t.Fatalf("s2: %v", err)
	}
	priorBatchID := getLastBatch()
	rev3 := s2Resp.Msg.Receipt.Revision.Id

	cpResp, err := tmClient.ExecuteCherryPickRestore(ctx, connect.NewRequest(&arkv1.ExecuteCherryPickRestoreRequest{
		TenantId:               "prod-core",
		SourceRevisionId:       rev1,
		ResourceKind:           "virtual-machine",
		TargetName:             "vm-r1",
		ExpectedHeadRevisionId: rev3,
	}))
	if err != nil {
		t.Fatalf("ExecuteCherryPickRestore: %v", err)
	}
	cpBatchID := getLastBatch()
	cpRev := cpResp.Msg.Receipt.Revision.Id

	syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("", "main@sha1:"+cpRev, false, true, "ApplyFailed"))
	if _, phase, ok := bw.ActiveBatch(cpBatchID); !ok || phase != "RollingBackRuntime" {
		t.Fatalf("expected cpBatch RollingBackRuntime, got (%q, %v)", phase, ok)
	}

	syncer.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-cprb-3", "Running", []string{ipB}))
	syncer.HandleVMIDelete(makeVMIUnstructured("prod-core", "vm-r1", "vmi-cprb-2", "Succeeded", nil))

	if _, phase, ok := bw.ActiveBatch(cpBatchID); !ok || phase != "Reverted" {
		t.Fatalf("expected cpBatch Reverted, got (%q, %v)", phase, ok)
	}
	if _, phase, ok := bw.ActiveBatch(priorBatchID); !ok || phase == "Done" {
		t.Fatalf("expected priorBatch unsettled in Git before restart, got (%q, %v)", phase, ok)
	}
	unsettledBefore, err := eng.ListUnsettledPendingBatches()
	if err != nil || len(unsettledBefore) != 1 || unsettledBefore[0].BatchID != priorBatchID {
		t.Fatalf("expected only %s unsettled in Git before restart, got (%+v, %v)", priorBatchID, unsettledBefore, err)
	}
	if owner, taken := store.HasIP(ipA); taken {
		t.Fatalf("pre-restart: expected retired %s released, held by %q", ipA, owner)
	}
	if owner, taken := store.HasIP(ipC); taken {
		t.Fatalf("pre-restart: expected reverted CP %s released, held by %q", ipC, owner)
	}
	if owner, taken := store.HasIP(ipB); !taken || owner != "vm-r1" {
		t.Fatalf("pre-restart: expected restored %s held by vm-r1, got (%q, %v)", ipB, owner, taken)
	}

	eng2, err := gitengine.OpenBare(repoDir, gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("OpenBare restart: %v", err)
	}
	store2 := cache.NewStore(true)
	val2 := validator.NewValidator(store2, validator.StandaloneDryRunner{})
	bw2 := watchdog.NewBatchWatchdog(store2, eng2, val2, nil)
	recovered, err := bw2.RecoverPendingBatches(ctx)
	if err != nil || recovered != 0 {
		t.Fatalf("RecoverPendingBatches restart = (%d, %v), want (0, nil)", recovered, err)
	}
	if err := store2.Seed(ctx, eng2); err != nil {
		t.Fatalf("Seed restart: %v", err)
	}
	if files, fErr := eng2.CurrentTreeFiles(); fErr == nil && len(files) > 0 {
		store2.SyncFromGitTree(files, nil)
	}
	if unsettledAfter, err := eng2.ListUnsettledPendingBatches(); err != nil || len(unsettledAfter) != 0 {
		t.Fatalf("expected 0 unsettled batches after restart recovery, got (%+v, %v)", unsettledAfter, err)
	}
	if owner, taken := store2.HasIP(ipA); taken {
		t.Fatalf("post-restart: retired %s re-reserved by %q", ipA, owner)
	}
	if owner, taken := store2.HasIP(ipC); taken {
		t.Fatalf("post-restart: reverted %s re-reserved by %q", ipC, owner)
	}
	if owner, taken := store2.HasIP(ipB); !taken || owner != "vm-r1" {
		t.Fatalf("post-restart: expected %s kept for vm-r1, got (%q, %v)", ipB, owner, taken)
	}

	srv2 := NewServerWithOptions(store2, eng2, val2, upgrade.NewManager(store2, eng2, nil), nil, ServerOptions{
		BatchWatchdog: bw2,
	})
	ts2 := httptest.NewServer(srv2.Handler())
	defer ts2.Close()
	txClient2 := arkv1connect.NewTransactionServiceClient(ts2.Client(), ts2.URL)

	for i, reuseIP := range []string{ipA, ipC} {
		vmName := "vm-cprb-reuse-a"
		if i == 1 {
			vmName = "vm-cprb-reuse-c"
		}
		if _, err := txClient2.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
			Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
			Comment: "Reuse freed " + reuseIP + " after cp rollback restart",
			Operations: []*arkv1.TransactionOperation{
				{
					OperationId: "op-cprb-reuse-" + vmName,
					Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
					Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
					TenantId:    "prod-core",
					TargetName:  vmName,
					Spec: makeStruct(t, map[string]any{
						"id": vmName, "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
						"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": reuseIP}},
					}),
				},
			},
		})); err != nil {
			t.Fatalf("post-restart reuse of %s failed: %v", reuseIP, err)
		}
	}
}

func TestRealRPCCherryPickPriorSwapRegistrationInversionFreesRetiredIPs(t *testing.T) {
	ctx := context.Background()

	for _, settleBeforeLateReg := range []bool{false, true} {
		ipA, ipB, ipC := "10.20.1.91", "10.20.1.92", "10.20.1.93"
		repoDir := filepath.Join(t.TempDir(), "cp-reg-inv.git")
		eng, err := gitengine.OpenBare(repoDir, gitengine.NewMutexLease())
		if err != nil {
			t.Fatalf("OpenBare: %v", err)
		}
		store := cache.NewStore(true)
		if err := store.Seed(ctx, eng); err != nil {
			t.Fatalf("Seed: %v", err)
		}
		val := validator.NewValidator(store, validator.StandaloneDryRunner{})
		bw := watchdog.NewBatchWatchdog(store, eng, val, nil)

		var mu sync.Mutex
		var pausedBatchID string
		var pausedRevID string
		pausedEntered := make(chan struct{})
		pausedRelease := make(chan struct{})
		pauseArmed := false
		var regOrder []string

		bw.SetRuntimeHooks(watchdog.RuntimeBatchHooks{
			OnRegister: func(rec watchdog.PendingBatchRecord) {
				mu.Lock()
				regOrder = append(regOrder, rec.BatchID)
				mu.Unlock()
			},
		})
		obs := &regPauseStagedObserver{
			onCommit: func(batchID, commitRevID string, _ []*arkv1.TransactionOperation) {
				mu.Lock()
				armed := pauseArmed
				if armed {
					pauseArmed = false
					pausedBatchID = batchID
					pausedRevID = commitRevID
				}
				mu.Unlock()
				if armed {
					close(pausedEntered)
					<-pausedRelease
				}
			},
		}

		syncer := k8s.NewClusterSyncer(nil, store, "")
		syncer.SetBatchObserver(bw)
		srv := NewServerWithOptions(store, eng, val, upgrade.NewManager(store, eng, nil), nil, ServerOptions{
			BatchWatchdog:  bw,
			StagedObserver: obs,
		})
		ts := httptest.NewServer(srv.Handler())
		defer ts.Close()
		txClient := arkv1connect.NewTransactionServiceClient(ts.Client(), ts.URL)
		tmClient := arkv1connect.NewTimeMachineServiceClient(ts.Client(), ts.URL)

		c1Resp, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
			Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
			Comment: "Create vm-r1 at C",
			Operations: []*arkv1.TransactionOperation{
				{
					OperationId: "op-cpinv-c1",
					Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
					Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
					TenantId:    "prod-core",
					TargetName:  "vm-r1",
					Spec: makeStruct(t, map[string]any{
						"id": "vm-r1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
						"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": ipC}},
					}),
				},
			},
		}))
		if err != nil {
			t.Fatalf("c1: %v", err)
		}
		rev1 := c1Resp.Msg.Receipt.Revision.Id
		syncer.HandleVMUpsert(makeVMCR("prod-core", "vm-r1", "Running", 2))
		syncer.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-cpinv-1", "Running", []string{ipC}))
		syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+rev1, "", true, false, "ReconciliationSucceeded"))

		s1Resp, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
			Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
			Comment: "Swap vm-r1 to A and settle",
			Operations: []*arkv1.TransactionOperation{
				{
					OperationId: "op-cpinv-s1",
					Action:      arkv1.OperationAction_OPERATION_ACTION_UPDATE,
					Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
					TenantId:    "prod-core",
					TargetName:  "vm-r1",
					Spec: makeStruct(t, map[string]any{
						"id": "vm-r1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
						"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": ipA}},
					}),
				},
			},
		}))
		if err != nil {
			t.Fatalf("s1: %v", err)
		}
		syncer.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-cpinv-2", "Running", []string{ipA}))
		syncer.HandleVMIDelete(makeVMIUnstructured("prod-core", "vm-r1", "vmi-cpinv-1", "Succeeded", nil))
		syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+s1Resp.Msg.Receipt.Revision.Id, "", true, false, "ReconciliationSucceeded"))

		mu.Lock()
		pauseArmed = true
		regOrder = nil
		mu.Unlock()

		s2Done := make(chan error, 1)
		go func() {
			_, sErr := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
				Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
				Comment: "Swap vm-r1 A->B (paused before register)",
				Operations: []*arkv1.TransactionOperation{
					{
						OperationId: "op-cpinv-s2",
						Action:      arkv1.OperationAction_OPERATION_ACTION_UPDATE,
						Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
						TenantId:    "prod-core",
						TargetName:  "vm-r1",
						Spec: makeStruct(t, map[string]any{
							"id": "vm-r1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
							"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": ipB}},
						}),
					},
				},
			}))
			s2Done <- sErr
		}()
		<-pausedEntered

		mu.Lock()
		rev3 := pausedRevID
		priorBatchID := pausedBatchID
		mu.Unlock()

		cpResp, err := tmClient.ExecuteCherryPickRestore(ctx, connect.NewRequest(&arkv1.ExecuteCherryPickRestoreRequest{
			TenantId:               "prod-core",
			SourceRevisionId:       rev1,
			ResourceKind:           "virtual-machine",
			TargetName:             "vm-r1",
			ExpectedHeadRevisionId: rev3,
		}))
		if err != nil {
			t.Fatalf("ExecuteCherryPickRestore: %v", err)
		}
		cpRev := cpResp.Msg.Receipt.Revision.Id

		mu.Lock()
		firstReg := append([]string(nil), regOrder...)
		mu.Unlock()
		if len(firstReg) != 1 || firstReg[0] == "" || firstReg[0] == priorBatchID {
			t.Fatalf("expected CP batch to register before paused prior=%s, got regOrder=%v", priorBatchID, firstReg)
		}
		cpBatchID := firstReg[0]

		applyCutover := func() {
			syncer.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-cpinv-3", "Running", []string{ipC}))
			syncer.HandleVMIDelete(makeVMIUnstructured("prod-core", "vm-r1", "vmi-cpinv-2", "Succeeded", nil))
			syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+cpRev, "", true, false, "ReconciliationSucceeded"))
		}

		if settleBeforeLateReg {
			applyCutover()
			close(pausedRelease)
			if s2Err := <-s2Done; s2Err != nil {
				t.Fatalf("s2 resumed error: %v", s2Err)
			}
		} else {
			close(pausedRelease)
			if s2Err := <-s2Done; s2Err != nil {
				t.Fatalf("s2 resumed error: %v", s2Err)
			}
			applyCutover()
		}

		if _, ph, ok := bw.ActiveBatch(cpBatchID); !ok || ph != "Done" {
			t.Fatalf("settleBeforeLateReg=%v expected cpBatch=%s Done, got (%q, %v)", settleBeforeLateReg, cpBatchID, ph, ok)
		}
		for _, freed := range []string{ipA, ipB} {
			if owner, taken := store.HasIP(freed); taken {
				t.Fatalf("settleBeforeLateReg=%v pre-restart: expected %s freed, still held by %q", settleBeforeLateReg, freed, owner)
			}
		}
		if owner, taken := store.HasIP(ipC); !taken || owner != "vm-r1" {
			t.Fatalf("settleBeforeLateReg=%v pre-restart: expected %s held by vm-r1, got (%q, %v)", settleBeforeLateReg, ipC, owner, taken)
		}

		for idx, reuseIP := range []string{ipA, ipB} {
			vmName := "vm-cpinv-reuse-a"
			if idx == 1 {
				vmName = "vm-cpinv-reuse-b"
			}
			rResp, rErr := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
				Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
				Comment: "Reuse freed " + reuseIP,
				Operations: []*arkv1.TransactionOperation{
					{
						OperationId: "op-cpinv-reuse-" + vmName,
						Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
						Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
						TenantId:    "prod-core",
						TargetName:  vmName,
						Spec: makeStruct(t, map[string]any{
							"id": vmName, "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
							"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": reuseIP}},
						}),
					},
				},
			}))
			if rErr != nil {
				t.Fatalf("settleBeforeLateReg=%v live RPC reuse of %s failed: %v", settleBeforeLateReg, reuseIP, rErr)
			}
			syncer.HandleVMUpsert(makeVMCR("prod-core", vmName, "Running", 2))
			syncer.HandleVMIUpsert(makeVMIUnstructured("prod-core", vmName, "vmi-reuse-"+vmName, "Running", []string{reuseIP}))
			syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+rResp.Msg.Receipt.Revision.Id, "", true, false, "ReconciliationSucceeded"))
		}

		eng2, err := gitengine.OpenBare(repoDir, gitengine.NewMutexLease())
		if err != nil {
			t.Fatalf("OpenBare restart: %v", err)
		}
		store2 := cache.NewStore(true)
		val2 := validator.NewValidator(store2, validator.StandaloneDryRunner{})
		bw2 := watchdog.NewBatchWatchdog(store2, eng2, val2, nil)
		if _, err := bw2.RecoverPendingBatches(ctx); err != nil {
			t.Fatalf("RecoverPendingBatches restart: %v", err)
		}
		if err := store2.Seed(ctx, eng2); err != nil {
			t.Fatalf("Seed restart: %v", err)
		}
		if files, fErr := eng2.CurrentTreeFiles(); fErr == nil && len(files) > 0 {
			store2.SyncFromGitTree(files, nil)
		}
		if unsettledAfter, err := eng2.ListUnsettledPendingBatches(); err != nil || len(unsettledAfter) != 0 {
			t.Fatalf("settleBeforeLateReg=%v expected 0 unsettled batches after restart, got (%+v, %v)", settleBeforeLateReg, unsettledAfter, err)
		}
		if owner, taken := store2.HasIP(ipA); !taken || owner != "vm-cpinv-reuse-a" {
			t.Fatalf("settleBeforeLateReg=%v post-restart: expected %s reused, got (%q, %v)", settleBeforeLateReg, ipA, owner, taken)
		}
		if owner, taken := store2.HasIP(ipB); !taken || owner != "vm-cpinv-reuse-b" {
			t.Fatalf("settleBeforeLateReg=%v post-restart: expected %s reused, got (%q, %v)", settleBeforeLateReg, ipB, owner, taken)
		}
		if owner, taken := store2.HasIP(ipC); !taken || owner != "vm-r1" {
			t.Fatalf("settleBeforeLateReg=%v post-restart: expected %s held by vm-r1, got (%q, %v)", settleBeforeLateReg, ipC, owner, taken)
		}
	}
}

func TestRealRPCCherryPickRejectsRestoreWhileDeleteUnsettledAndAllowsAfterSettle(t *testing.T) {
	ctx := context.Background()
	srv, ts, store, eng := newPhase5HarnessWithServer(t)
	txClient := arkv1connect.NewTransactionServiceClient(ts.Client(), ts.URL)
	tmClient := arkv1connect.NewTimeMachineServiceClient(ts.Client(), ts.URL)

	cResp, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "Create vm-cp-unsettled-del",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-cp-unsettled-create",
				Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-cp-unsettled-del",
				Spec: makeStruct(t, map[string]any{
					"id": "vm-cp-unsettled-del", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
					"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.171"}},
				}),
			},
		},
	}))
	if err != nil {
		t.Fatalf("create vm-cp-unsettled-del: %v", err)
	}
	revCreated := cResp.Msg.GetReceipt().GetRevision().GetId()

	syncer := k8s.NewClusterSyncer(nil, store, "")
	syncer.SetBatchObserver(srv.BatchWatchdog())
	syncer.HandleVMUpsert(makeVMCR("prod-core", "vm-cp-unsettled-del", "Running", 2))
	syncer.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-cp-unsettled-del", "vmi-cp-unsettled-del", "Running", []string{"10.20.1.171"}))
	syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+revCreated, "", true, false, "ReconciliationSucceeded"))

	dResp, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "Delete vm-cp-unsettled-del",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-cp-unsettled-delete",
				Action:      arkv1.OperationAction_OPERATION_ACTION_DELETE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-cp-unsettled-del",
			},
		},
	}))
	if err != nil {
		t.Fatalf("delete vm-cp-unsettled-del: %v", err)
	}
	delRev := dResp.Msg.GetReceipt().GetRevision().GetId()

	simBlocked, err := tmClient.SimulateCherryPickRestore(ctx, connect.NewRequest(&arkv1.SimulateCherryPickRestoreRequest{
		TenantId:         "prod-core",
		SourceRevisionId: revCreated,
		ResourceKind:     "virtual-machine",
		TargetName:       "vm-cp-unsettled-del",
	}))
	if err != nil {
		t.Fatalf("SimulateCherryPickRestore while delete unsettled: %v", err)
	}
	if simBlocked.Msg.Impact.SafeDryRunPassed || simBlocked.Msg.Impact.ConflictCode != "RESOURCE_UNSETTLED_DELETE" {
		t.Fatalf("expected SafeDryRunPassed=false and RESOURCE_UNSETTLED_DELETE, got %+v", simBlocked.Msg.Impact)
	}

	if _, err := tmClient.ExecuteCherryPickRestore(ctx, connect.NewRequest(&arkv1.ExecuteCherryPickRestoreRequest{
		TenantId:               "prod-core",
		SourceRevisionId:       revCreated,
		ResourceKind:           "virtual-machine",
		TargetName:             "vm-cp-unsettled-del",
		ExpectedHeadRevisionId: delRev,
	})); err == nil || connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("expected CodeFailedPrecondition while delete unsettled, got %v", err)
	} else if !strings.Contains(err.Error(), "RESOURCE_UNSETTLED_DELETE") {
		t.Fatalf("expected RESOURCE_UNSETTLED_DELETE error message, got %v", err)
	}
	if headNow, hErr := eng.HeadRevision(); hErr != nil || headNow != delRev {
		t.Fatalf("expected git HEAD unchanged at %s, got (%s, %v)", delRev, headNow, hErr)
	}

	syncer.HandleVMIDelete(makeVMIUnstructured("prod-core", "vm-cp-unsettled-del", "vmi-cp-unsettled-del", "Succeeded", nil))
	syncer.HandleVMDelete(makeVMCR("prod-core", "vm-cp-unsettled-del", "Stopped", 2))
	syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+delRev, "", true, false, "ReconciliationSucceeded"))

	simOK, err := tmClient.SimulateCherryPickRestore(ctx, connect.NewRequest(&arkv1.SimulateCherryPickRestoreRequest{
		TenantId:         "prod-core",
		SourceRevisionId: revCreated,
		ResourceKind:     "virtual-machine",
		TargetName:       "vm-cp-unsettled-del",
	}))
	if err != nil {
		t.Fatalf("SimulateCherryPickRestore after settle: %v", err)
	}
	if !simOK.Msg.Impact.SafeDryRunPassed {
		t.Fatalf("expected SafeDryRunPassed=true after delete settled, got %+v", simOK.Msg.Impact)
	}

	execResp, err := tmClient.ExecuteCherryPickRestore(ctx, connect.NewRequest(&arkv1.ExecuteCherryPickRestoreRequest{
		TenantId:               "prod-core",
		SourceRevisionId:       revCreated,
		ResourceKind:           "virtual-machine",
		TargetName:             "vm-cp-unsettled-del",
		ExpectedHeadRevisionId: delRev,
	}))
	if err != nil {
		t.Fatalf("ExecuteCherryPickRestore after delete settled: %v", err)
	}
	newRev := execResp.Msg.GetReceipt().GetRevision().GetId()
	if newRev == "" || newRev == delRev {
		t.Fatalf("expected new revision after settled cherry-pick restore, got %+v (delRev=%s)", execResp.Msg.GetReceipt(), delRev)
	}
}

func TestRealRPCCherryPickAllowsRestoreOfSettledDeletedMemberWhileSiblingUnsettled(t *testing.T) {
	ctx := context.Background()
	repoDir := filepath.Join(t.TempDir(), "cp-mm-restore.git")
	eng, err := gitengine.OpenBare(repoDir, gitengine.NewMutexLease())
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
	defer ts.Close()
	txClient := arkv1connect.NewTransactionServiceClient(ts.Client(), ts.URL)
	tmClient := arkv1connect.NewTimeMachineServiceClient(ts.Client(), ts.URL)

	cResp, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_STAGED,
		Comment: "Create vm-cp-mm-a and vm-cp-mm-b",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-cp-mm-create-a",
				Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-cp-mm-a",
				Spec: makeStruct(t, map[string]any{
					"id": "vm-cp-mm-a", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
					"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.191"}},
				}),
			},
			{
				OperationId: "op-cp-mm-create-b",
				Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-cp-mm-b",
				Spec: makeStruct(t, map[string]any{
					"id": "vm-cp-mm-b", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
					"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.192"}},
				}),
			},
		},
	}))
	if err != nil {
		t.Fatalf("create vm-cp-mm-a/b: %v", err)
	}
	revCreated := cResp.Msg.GetReceipt().GetRevision().GetId()
	unsettledBeforeDel, err := eng.ListUnsettledPendingBatches()
	if err != nil || len(unsettledBeforeDel) != 1 || unsettledBeforeDel[0].CommitRevID != revCreated {
		t.Fatalf("expected 1 unsettled batch at revCreated=%s, got (%+v, %v)", revCreated, unsettledBeforeDel, err)
	}
	c1BatchID := unsettledBeforeDel[0].BatchID

	dResp, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "Delete vm-cp-mm-a while vm-cp-mm-b unsettled",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-cp-mm-delete-a",
				Action:      arkv1.OperationAction_OPERATION_ACTION_DELETE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-cp-mm-a",
			},
		},
	}))
	if err != nil {
		t.Fatalf("delete vm-cp-mm-a: %v", err)
	}
	delRev := dResp.Msg.GetReceipt().GetRevision().GetId()

	simBlocked, err := tmClient.SimulateCherryPickRestore(ctx, connect.NewRequest(&arkv1.SimulateCherryPickRestoreRequest{
		TenantId:         "prod-core",
		SourceRevisionId: revCreated,
		ResourceKind:     "virtual-machine",
		TargetName:       "vm-cp-mm-a",
	}))
	if err != nil {
		t.Fatalf("SimulateCherryPickRestore while delete unsettled: %v", err)
	}
	if simBlocked.Msg.Impact.SafeDryRunPassed || simBlocked.Msg.Impact.ConflictCode != "RESOURCE_UNSETTLED_DELETE" {
		t.Fatalf("expected SafeDryRunPassed=false and RESOURCE_UNSETTLED_DELETE, got %+v", simBlocked.Msg.Impact)
	}

	if _, err := tmClient.ExecuteCherryPickRestore(ctx, connect.NewRequest(&arkv1.ExecuteCherryPickRestoreRequest{
		TenantId:               "prod-core",
		SourceRevisionId:       revCreated,
		ResourceKind:           "virtual-machine",
		TargetName:             "vm-cp-mm-a",
		ExpectedHeadRevisionId: delRev,
	})); err == nil || connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("expected CodeFailedPrecondition while delete unsettled, got %v", err)
	} else if !strings.Contains(err.Error(), "RESOURCE_UNSETTLED_DELETE") {
		t.Fatalf("expected RESOURCE_UNSETTLED_DELETE error message, got %v", err)
	}
	if headNow, hErr := eng.HeadRevision(); hErr != nil || headNow != delRev {
		t.Fatalf("expected git HEAD unchanged at %s, got (%s, %v)", delRev, headNow, hErr)
	}

	syncer.HandleVMDelete(makeVMCR("prod-core", "vm-cp-mm-a", "Stopped", 2))
	syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+delRev, "", true, false, "ReconciliationSucceeded"))

	if _, ph, ok := bw.ActiveBatch(c1BatchID); !ok || ph != "Monitoring" {
		t.Fatalf("expected batch 1 %s to remain Monitoring with vm-cp-mm-b unsettled, got (%q, %v)", c1BatchID, ph, ok)
	}
	if !eng.IsPendingBatchMemberSuperseded(c1BatchID, "prod-core|RESOURCE_KIND_VIRTUAL_MACHINE|vm-cp-mm-a") {
		t.Fatalf("expected vm-cp-mm-a superseded in batch %s", c1BatchID)
	}
	if eng.IsPendingBatchMemberSuperseded(c1BatchID, "prod-core|RESOURCE_KIND_VIRTUAL_MACHINE|vm-cp-mm-b") {
		t.Fatalf("expected sibling vm-cp-mm-b NOT superseded in batch %s", c1BatchID)
	}
	if owner, taken := store.HasIP("10.20.1.191"); taken {
		t.Fatalf("expected 10.20.1.191 freed after delete settled, still held by %q", owner)
	}

	eng2, err := gitengine.OpenBare(repoDir, gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("OpenBare restart: %v", err)
	}
	store2 := cache.NewStore(true)
	if err := store2.Seed(ctx, eng2); err != nil {
		t.Fatalf("Seed restart: %v", err)
	}
	if files, fErr := eng2.CurrentTreeFiles(); fErr == nil && len(files) > 0 {
		store2.SyncFromGitTree(files, nil)
	}
	val2 := validator.NewValidator(store2, validator.StandaloneDryRunner{})
	bw2 := watchdog.NewBatchWatchdog(store2, eng2, val2, nil)
	if recovered, err := bw2.RecoverPendingBatches(ctx); err != nil || recovered != 1 {
		t.Fatalf("RecoverPendingBatches restart = (%d, %v), want (1, nil)", recovered, err)
	}
	rec2, ph2, ok2 := bw2.ActiveBatch(c1BatchID)
	if !ok2 || ph2 != "Monitoring" || len(rec2.Members) != 2 {
		t.Fatalf("expected recovered batch %s in Monitoring with 2 members, got (ok=%v, ph=%q, len=%d)", c1BatchID, ok2, ph2, len(rec2.Members))
	}
	for _, m := range rec2.Members {
		if m.Name == "vm-cp-mm-a" && !m.Superseded {
			t.Fatalf("expected recovered vm-cp-mm-a Superseded=true, got %+v", m)
		}
		if m.Name == "vm-cp-mm-b" && m.Superseded {
			t.Fatalf("expected recovered sibling vm-cp-mm-b Superseded=false, got %+v", m)
		}
	}

	srv2 := NewServerWithOptions(store2, eng2, val2, upgrade.NewManager(store2, eng2, nil), nil, ServerOptions{
		BatchWatchdog: bw2,
	})
	ts2 := httptest.NewServer(srv2.Handler())
	defer ts2.Close()
	txClient2 := arkv1connect.NewTransactionServiceClient(ts2.Client(), ts2.URL)
	tmClient2 := arkv1connect.NewTimeMachineServiceClient(ts2.Client(), ts2.URL)

	if _, err := txClient2.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_STAGED,
		Comment: "Update unsettled sibling vm-cp-mm-b",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-cp-mm-update-b-blocked",
				Action:      arkv1.OperationAction_OPERATION_ACTION_UPDATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-cp-mm-b",
				Spec: makeStruct(t, map[string]any{
					"id": "vm-cp-mm-b", "vcpu": 4, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
					"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.192"}},
				}),
			},
		},
	})); err == nil || connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("expected CodeFailedPrecondition updating unsettled sibling vm-cp-mm-b, got %v", err)
	} else if !strings.Contains(err.Error(), ErrUnsettledTransactionPending.Error()) {
		t.Fatalf("expected ErrUnsettledTransactionPending on sibling vm-cp-mm-b, got %v", err)
	}

	simOK, err := tmClient2.SimulateCherryPickRestore(ctx, connect.NewRequest(&arkv1.SimulateCherryPickRestoreRequest{
		TenantId:         "prod-core",
		SourceRevisionId: revCreated,
		ResourceKind:     "virtual-machine",
		TargetName:       "vm-cp-mm-a",
	}))
	if err != nil {
		t.Fatalf("SimulateCherryPickRestore after delete settled: %v", err)
	}
	if !simOK.Msg.Impact.SafeDryRunPassed {
		t.Fatalf("expected SafeDryRunPassed=true after delete settled while sibling unsettled, got %+v", simOK.Msg.Impact)
	}

	execResp, err := tmClient2.ExecuteCherryPickRestore(ctx, connect.NewRequest(&arkv1.ExecuteCherryPickRestoreRequest{
		TenantId:               "prod-core",
		SourceRevisionId:       revCreated,
		ResourceKind:           "virtual-machine",
		TargetName:             "vm-cp-mm-a",
		ExpectedHeadRevisionId: delRev,
	}))
	if err != nil {
		t.Fatalf("ExecuteCherryPickRestore after delete settled while sibling unsettled: %v", err)
	}
	newRev := execResp.Msg.GetReceipt().GetRevision().GetId()
	if newRev == "" || newRev == delRev {
		t.Fatalf("expected new revision after settled cherry-pick restore, got %+v (delRev=%s)", execResp.Msg.GetReceipt(), delRev)
	}
	if owner, taken := store2.HasIP("10.20.1.191"); !taken || owner != "vm-cp-mm-a" {
		t.Fatalf("expected 10.20.1.191 reclaimed by restored vm-cp-mm-a, got (%q, %v)", owner, taken)
	}
}
