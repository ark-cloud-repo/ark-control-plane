package watchdog

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/ark-cloud-os/ark-control-plane/pkg/adapters"
	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	"github.com/ark-cloud-os/ark-control-plane/pkg/gitengine"
	"github.com/ark-cloud-os/ark-control-plane/pkg/trace"
	"github.com/ark-cloud-os/ark-control-plane/pkg/validator"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
)

func TestStagedTransactionConformGhostAndScopedRollback(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	tracePath := filepath.Join(tmpDir, "staged_ghost.ndjson")
	rec, err := trace.NewFileRecorder(tracePath)
	if err != nil {
		t.Fatalf("NewFileRecorder: %v", err)
	}
	t.Cleanup(func() { _ = rec.Close() })

	eng, err := gitengine.NewMemory(gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("NewMemory: %v", err)
	}
	store := cache.NewStore(true)
	if err := store.Seed(ctx, eng); err != nil {
		t.Fatalf("Seed: %v", err)
	}
	val := validator.NewValidator(store, validator.StandaloneDryRunner{})
	bw := NewBatchWatchdog(store, eng, val, rec)

	if err := bw.RecordInitialState(); err != nil {
		t.Fatalf("RecordInitialState: %v", err)
	}

	batch := TrackedBatch{
		BatchID: "batch-ghost-01",
		Members: []BatchMember{
			{
				OperationID: "op-r1",
				TenantID:    "prod-core",
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				Name:        "r1",
				Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
				IP:          "10.20.1.71",
				Spec: map[string]any{
					"id": "r1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
					"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.71"}},
				},
			},
			{
				OperationID: "op-r2",
				TenantID:    "prod-core",
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				Name:        "r2",
				Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
				IP:          "10.20.1.72",
				Spec: map[string]any{
					"id": "r2", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
					"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.72"}},
				},
			},
		},
	}

	if err := bw.CompileJevGhostIntent("tx1", batch); err != nil {
		t.Fatalf("CompileJevGhostIntent: %v", err)
	}
	if err := bw.ConfirmGhostAndBeginCommit("tx1"); err == nil {
		t.Fatal("expected ghost commit without Dry-Run to be rejected")
	}
	if err := bw.ValidateGhostBlueprint(ctx, "tx1"); err != nil {
		t.Fatalf("ValidateGhostBlueprint: %v", err)
	}
	if err := bw.ConfirmGhostAndBeginCommit("tx1"); err != nil {
		t.Fatalf("ConfirmGhostAndBeginCommit: %v", err)
	}
	if err := bw.AcquireNextOpLock("tx1", "r1"); err != nil {
		t.Fatalf("AcquireNextOpLock r1: %v", err)
	}
	if err := bw.AcquireNextOpLock("tx1", "r2"); err != nil {
		t.Fatalf("AcquireNextOpLock r2: %v", err)
	}
	if err := bw.PassDryRunAcquireGitLease(ctx, "tx1"); err != nil {
		t.Fatalf("PassDryRunAcquireGitLease: %v", err)
	}
	if _, err := bw.CommitBatchAndReleaseGitLease(ctx, "tx1"); err != nil {
		t.Fatalf("CommitBatchAndReleaseGitLease: %v", err)
	}
	if err := bw.BatchFatalFailureTriggersRevert("tx1"); err != nil {
		t.Fatalf("BatchFatalFailureTriggersRevert: %v", err)
	}
	if _, err := bw.CompleteBatchRollback(ctx, "tx1"); err != nil {
		t.Fatalf("CompleteBatchRollback: %v", err)
	}
	if _, taken := store.HasIP("10.20.1.71"); !taken {
		t.Fatal("expected 10.20.1.71 held during RollingBackRuntime until runtime stop observed")
	}
	if _, taken := store.HasIP("10.20.1.72"); !taken {
		t.Fatal("expected 10.20.1.72 held during RollingBackRuntime until runtime stop observed")
	}
	if err := bw.ObserveRollbackStop("tx1", "r1"); err != nil {
		t.Fatalf("ObserveRollbackStop r1: %v", err)
	}
	if err := bw.ObserveRollbackStop("tx1", "r2"); err != nil {
		t.Fatalf("ObserveRollbackStop r2: %v", err)
	}
	if _, taken := store.HasIP("10.20.1.71"); taken {
		t.Fatal("expected 10.20.1.71 released after rollback runtime stop observed")
	}
	if _, taken := store.HasIP("10.20.1.72"); taken {
		t.Fatal("expected 10.20.1.72 released after rollback runtime stop observed")
	}
	files, err := eng.CurrentTreeFiles()
	if err != nil {
		t.Fatalf("CurrentTreeFiles: %v", err)
	}
	if _, exists := files["tenants/prod-core/virtual-machine/api-gateway-01/manifest.yaml"]; !exists {
		t.Fatal("unrelated pre-existing VM manifest must remain intact after scoped batch rollback")
	}

	_ = rec.Close()
	runEverystateConform(
		t,
		"../../../ark-planning/specs/tla/StagedTransaction.cfg",
		"../../../ark-planning/specs/tla/StagedTransaction.tla",
		tracePath,
	)
}

func TestStagedTransactionConformConflictZeroLockLeak(t *testing.T) {
	tmpDir := t.TempDir()
	tracePath := filepath.Join(tmpDir, "staged_conflict.ndjson")
	rec, err := trace.NewFileRecorder(tracePath)
	if err != nil {
		t.Fatalf("NewFileRecorder: %v", err)
	}
	t.Cleanup(func() { _ = rec.Close() })

	store := cache.NewStore(true)
	bw := NewBatchWatchdog(store, nil, nil, rec)
	if err := bw.RecordInitialState(); err != nil {
		t.Fatalf("RecordInitialState: %v", err)
	}

	tx1Batch := TrackedBatch{
		BatchID: "batch-tx1",
		Members: []BatchMember{
			{OperationID: "op-1", TenantID: "prod-core", Kind: arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, Name: "r1", Action: arkv1.OperationAction_OPERATION_ACTION_CREATE, IP: "10.20.1.81"},
		},
	}
	if err := bw.StageUserCart("tx1", tx1Batch); err != nil {
		t.Fatalf("StageUserCart tx1: %v", err)
	}
	if err := bw.SubmitUserStagedCart("tx1"); err != nil {
		t.Fatalf("SubmitUserStagedCart tx1: %v", err)
	}
	if err := bw.AcquireNextOpLock("tx1", "r1"); err != nil {
		t.Fatalf("AcquireNextOpLock tx1 r1: %v", err)
	}

	tx2Batch := TrackedBatch{
		BatchID: "batch-tx2",
		Members: []BatchMember{
			{OperationID: "op-2", TenantID: "prod-core", Kind: arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, Name: "r2", Action: arkv1.OperationAction_OPERATION_ACTION_CREATE, IP: "10.20.1.82"},
			{OperationID: "op-1", TenantID: "prod-core", Kind: arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, Name: "r1", Action: arkv1.OperationAction_OPERATION_ACTION_CREATE, IP: "10.20.1.81"},
		},
	}
	if err := bw.StageUserCart("tx2", tx2Batch); err != nil {
		t.Fatalf("StageUserCart tx2: %v", err)
	}
	if err := bw.SubmitUserStagedCart("tx2"); err != nil {
		t.Fatalf("SubmitUserStagedCart tx2: %v", err)
	}
	if err := bw.AcquireNextOpLock("tx2", "r2"); err != nil {
		t.Fatalf("AcquireNextOpLock tx2 r2: %v", err)
	}
	if err := bw.AcquireNextOpLock("tx2", "r1"); err == nil {
		t.Fatal("expected tx2 r1 conflict abort")
	}
	if _, leaked := store.HasIP("10.20.1.82"); leaked {
		t.Fatal("expected 10.20.1.82 released with zero leak on partial conflict abort")
	}

	_ = rec.Close()
	runEverystateConform(
		t,
		"../../../ark-planning/specs/tla/StagedTransaction.cfg",
		"../../../ark-planning/specs/tla/StagedTransaction.tla",
		tracePath,
	)
}

func TestWatchdogSettleDefersReleaseWhileOverlappingReservationHoldsAndFlushesOnAbort(t *testing.T) {
	ctx := context.Background()
	eng, err := gitengine.NewMemory(gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("NewMemory: %v", err)
	}
	store := cache.NewStore(true)
	if err := store.Seed(ctx, eng); err != nil {
		t.Fatalf("Seed: %v", err)
	}
	val := validator.NewValidator(store, validator.StandaloneDryRunner{})
	bw := NewBatchWatchdog(store, eng, val, nil)

	if err := store.ReserveIP("10.20.1.71", "vm-r1"); err != nil {
		t.Fatalf("ReserveIP initial: %v", err)
	}
	res1, err := store.ReserveBatchIPs(
		[]cache.IPClaim{{IP: "10.20.1.72", OwnerID: "vm-r1"}},
		[]cache.IPClaim{{IP: "10.20.1.71", OwnerID: "vm-r1"}},
	)
	if err != nil {
		t.Fatalf("ReserveBatchIPs res1: %v", err)
	}
	store.MarkBatchReservationCommitted(res1)
	rec1 := PendingBatchRecord{
		BatchID:     "batch-swap-1",
		TenantID:    "prod-core",
		CommitRevID: "rev-swap-1",
		Members: []BatchMember{
			{
				OperationID:     "op-swap-1",
				TenantID:        "prod-core",
				Kind:            arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				Name:            "vm-r1",
				OwnerID:         "vm-r1",
				Action:          arkv1.OperationAction_OPERATION_ACTION_UPDATE,
				IP:              "10.20.1.72",
				PriorIP:         "10.20.1.71",
				ObservedCutover: true,
			},
		},
	}
	if err := bw.RegisterCommittedBatch(rec1, res1); err != nil {
		t.Fatalf("RegisterCommittedBatch rec1: %v", err)
	}

	res2, err := store.ReserveBatchIPs(
		[]cache.IPClaim{{IP: "10.20.1.71", OwnerID: "vm-r1"}},
		[]cache.IPClaim{{IP: "10.20.1.72", OwnerID: "vm-r1"}},
	)
	if err != nil {
		t.Fatalf("ReserveBatchIPs res2: %v", err)
	}

	if err := bw.SettleBatchReconcileSucceeded(ctx, "batch-swap-1"); err != nil {
		t.Fatalf("SettleBatchReconcileSucceeded batch-swap-1: %v", err)
	}
	if owner, taken := store.HasIP("10.20.1.71"); !taken || owner != "vm-r1" {
		t.Fatalf("expected 10.20.1.71 still protected while pre-commit res2 holds, got (%q, %v)", owner, taken)
	}

	store.AbortBatchReservation(res2)
	if owner, taken := store.HasIP("10.20.1.71"); taken {
		t.Fatalf("expected retired 10.20.1.71 freed once res2 aborted, held by %q", owner)
	}
	if owner, taken := store.HasIP("10.20.1.72"); !taken || owner != "vm-r1" {
		t.Fatalf("expected active 10.20.1.72 preserved for vm-r1, got (%q, %v)", owner, taken)
	}

	res3, err := store.ReserveBatchIPs(
		[]cache.IPClaim{{IP: "10.20.1.73", OwnerID: "vm-r1"}},
		[]cache.IPClaim{{IP: "10.20.1.72", OwnerID: "vm-r1"}},
	)
	if err != nil {
		t.Fatalf("ReserveBatchIPs res3: %v", err)
	}
	store.MarkBatchReservationCommitted(res3)
	rec3 := PendingBatchRecord{
		BatchID:     "batch-swap-3",
		TenantID:    "prod-core",
		CommitRevID: "rev-swap-3",
		Members: []BatchMember{
			{
				OperationID: "op-swap-3",
				TenantID:    "prod-core",
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				Name:        "vm-r1",
				OwnerID:     "vm-r1",
				Action:      arkv1.OperationAction_OPERATION_ACTION_UPDATE,
				IP:          "10.20.1.73",
				PriorIP:     "10.20.1.72",
			},
		},
	}
	if err := bw.RegisterCommittedBatch(rec3, res3); err != nil {
		t.Fatalf("RegisterCommittedBatch rec3: %v", err)
	}
	res4, err := store.ReserveBatchIPs(
		[]cache.IPClaim{{IP: "10.20.1.72", OwnerID: "vm-r1"}},
		[]cache.IPClaim{{IP: "10.20.1.73", OwnerID: "vm-r1"}},
	)
	if err != nil {
		t.Fatalf("ReserveBatchIPs res4: %v", err)
	}
	store.MarkBatchReservationCommitted(res4)
	rec4 := PendingBatchRecord{
		BatchID:     "batch-swap-4",
		TenantID:    "prod-core",
		CommitRevID: "rev-swap-4",
		Members: []BatchMember{
			{
				OperationID: "op-swap-4",
				TenantID:    "prod-core",
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				Name:        "vm-r1",
				OwnerID:     "vm-r1",
				Action:      arkv1.OperationAction_OPERATION_ACTION_UPDATE,
				IP:          "10.20.1.72",
				PriorIP:     "10.20.1.73",
			},
		},
	}
	if err := bw.RegisterCommittedBatch(rec4, res4); err != nil {
		t.Fatalf("RegisterCommittedBatch rec4: %v", err)
	}
	if err := bw.ObserveNicCutoverOrStop(ctx, "batch-swap-3", "vm-r1"); err != nil {
		t.Fatalf("ObserveNicCutoverOrStop batch-swap-3: %v", err)
	}
	if err := bw.SettleBatchReconcileSucceeded(ctx, "batch-swap-3"); err != nil {
		t.Fatalf("SettleBatchReconcileSucceeded batch-swap-3: %v", err)
	}
	if owner, taken := store.HasIP("10.20.1.72"); !taken || owner != "vm-r1" {
		t.Fatalf("expected active batch-swap-4 to retain 10.20.1.72 when batch-swap-3 settles, got (%q, %v)", owner, taken)
	}
}

func TestWatchdogOutOfOrderSupersededSettleReleasesRetiredIPs(t *testing.T) {
	ctx := context.Background()

	newStoreAndWatchdog := func() (*cache.Store, *BatchWatchdog) {
		store := cache.NewStore(true)
		val := validator.NewValidator(store, validator.StandaloneDryRunner{})
		bw := NewBatchWatchdog(store, nil, val, nil)
		return store, bw
	}

	commitUpdateBatch := func(t *testing.T, store *cache.Store, bw *BatchWatchdog, batchID, revID, name, oldIP, newIP string) {
		t.Helper()
		res, err := store.ReserveBatchIPs(
			[]cache.IPClaim{{IP: newIP, OwnerID: name}},
			[]cache.IPClaim{{IP: oldIP, OwnerID: name}},
		)
		if err != nil {
			t.Fatalf("ReserveBatchIPs %s (%s->%s): %v", batchID, oldIP, newIP, err)
		}
		store.MarkBatchReservationCommitted(res)
		priorYAML, buildErr := adapters.BuildManifest(arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "prod-core", name, map[string]any{
			"id": name, "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
			"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": oldIP}},
		})
		if buildErr != nil {
			t.Fatalf("BuildManifest %s: %v", name, buildErr)
		}
		rec := PendingBatchRecord{
			BatchID:     batchID,
			TenantID:    "prod-core",
			CommitRevID: revID,
			Members: []BatchMember{
				{
					OperationID: "op-" + batchID,
					TenantID:    "prod-core",
					Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
					Name:        name,
					OwnerID:     name,
					Action:      arkv1.OperationAction_OPERATION_ACTION_UPDATE,
					IP:          newIP,
					PriorIP:     oldIP,
					PriorYAML:   priorYAML,
				},
			},
		}
		if err := bw.RegisterCommittedBatch(rec, res); err != nil {
			t.Fatalf("RegisterCommittedBatch %s: %v", batchID, err)
		}
	}

	{
		store, bw := newStoreAndWatchdog()
		ipA, ipB, ipC := "10.20.1.71", "10.20.1.72", "10.20.1.73"
		if err := store.ReserveIP(ipA, "vm-r1"); err != nil {
			t.Fatalf("ReserveIP initial: %v", err)
		}
		commitUpdateBatch(t, store, bw, "b1", "rev-1", "vm-r1", ipA, ipB)
		commitUpdateBatch(t, store, bw, "b2", "rev-2", "vm-r1", ipB, ipC)
		if err := bw.ObserveNicCutoverOrStop(ctx, "b2", "vm-r1"); err != nil {
			t.Fatalf("ObserveNicCutoverOrStop b2: %v", err)
		}
		if err := bw.SettleBatchReconcileSucceeded(ctx, "b2"); err != nil {
			t.Fatalf("SettleBatchReconcileSucceeded b2: %v", err)
		}
		if owner, taken := store.HasIP(ipA); taken {
			t.Fatalf("case1: expected %s freed immediately when b2 settles first, held by %q", ipA, owner)
		}
		if owner, taken := store.HasIP(ipB); taken {
			t.Fatalf("case1: expected %s freed immediately when b2 settles first, held by %q", ipB, owner)
		}
		if owner, taken := store.HasIP(ipC); !taken || owner != "vm-r1" {
			t.Fatalf("case1: expected active %s retained, got (%q, %v)", ipC, owner, taken)
		}
		if err := bw.SettleBatchReconcileSucceeded(ctx, "b1"); err != nil {
			t.Fatalf("SettleBatchReconcileSucceeded b1: %v", err)
		}
		if owner, taken := store.HasIP(ipA); taken {
			t.Fatalf("case1: expected %s free after b1 settles, held by %q", ipA, owner)
		}
		if owner, taken := store.HasIP(ipB); taken {
			t.Fatalf("case1: expected %s free after b1 settles, held by %q", ipB, owner)
		}
		if owner, taken := store.HasIP(ipC); !taken || owner != "vm-r1" {
			t.Fatalf("case1: expected %s retained after b1 settles, got (%q, %v)", ipC, owner, taken)
		}
	}

	{
		store, bw := newStoreAndWatchdog()
		ipA, ipB := "10.20.1.71", "10.20.1.72"
		if err := store.ReserveIP(ipA, "vm-r1"); err != nil {
			t.Fatalf("ReserveIP initial: %v", err)
		}
		commitUpdateBatch(t, store, bw, "b1", "rev-1", "vm-r1", ipA, ipB)
		commitUpdateBatch(t, store, bw, "b2", "rev-2", "vm-r1", ipB, ipA)
		if err := bw.ObserveNicCutoverOrStop(ctx, "b2", "vm-r1"); err != nil {
			t.Fatalf("ObserveNicCutoverOrStop b2: %v", err)
		}
		if err := bw.SettleBatchReconcileSucceeded(ctx, "b2"); err != nil {
			t.Fatalf("SettleBatchReconcileSucceeded b2: %v", err)
		}
		if err := bw.SettleBatchReconcileSucceeded(ctx, "b1"); err != nil {
			t.Fatalf("SettleBatchReconcileSucceeded b1: %v", err)
		}
		if owner, taken := store.HasIP(ipB); taken {
			t.Fatalf("case2: expected retired %s freed, held by %q", ipB, owner)
		}
		if owner, taken := store.HasIP(ipA); !taken || owner != "vm-r1" {
			t.Fatalf("case2: expected restored %s retained for vm-r1, got (%q, %v)", ipA, owner, taken)
		}
	}

	{
		store, bw := newStoreAndWatchdog()
		ipA, ipB, ipC := "10.20.1.71", "10.20.1.72", "10.20.1.73"
		if err := store.ReserveIP(ipA, "vm-r1"); err != nil {
			t.Fatalf("ReserveIP initial: %v", err)
		}
		commitUpdateBatch(t, store, bw, "b1", "rev-1", "vm-r1", ipA, ipB)
		commitUpdateBatch(t, store, bw, "b2", "rev-2", "vm-r1", ipB, ipC)
		commitUpdateBatch(t, store, bw, "b3", "rev-3", "vm-r1", ipC, ipA)
		if err := bw.ObserveNicCutoverOrStop(ctx, "b2", "vm-r1"); err != nil {
			t.Fatalf("ObserveNicCutoverOrStop b2: %v", err)
		}
		if err := bw.SettleBatchReconcileSucceeded(ctx, "b2"); err != nil {
			t.Fatalf("SettleBatchReconcileSucceeded b2: %v", err)
		}
		if owner, taken := store.HasIP(ipB); taken {
			t.Fatalf("case3: expected retired %s freed when b2 settles, held by %q", ipB, owner)
		}
		if owner, taken := store.HasIP(ipA); !taken || owner != "vm-r1" {
			t.Fatalf("case3: expected %s retained while active b3 targets %s, got (%q, %v)", ipA, ipA, owner, taken)
		}
		if err := bw.TriggerBatchFatalRollback("b3"); err != nil {
			t.Fatalf("TriggerBatchFatalRollback b3: %v", err)
		}
		if _, err := bw.CompleteRuntimeBatchRollback(ctx, "b3"); err != nil {
			t.Fatalf("CompleteRuntimeBatchRollback b3: %v", err)
		}
		if err := bw.ObserveMemberCutoverOrStop(ctx, "b3", "op-b3", "prod-core", arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "vm-r1"); err != nil {
			t.Fatalf("ObserveMemberCutoverOrStop b3: %v", err)
		}
		if owner, taken := store.HasIP(ipA); taken {
			t.Fatalf("case3: expected %s freed after b3 rolls back to %s, held by %q", ipA, ipC, owner)
		}
		if owner, taken := store.HasIP(ipC); !taken || owner != "vm-r1" {
			t.Fatalf("case3: expected %s retained after b3 rollback, got (%q, %v)", ipC, owner, taken)
		}
	}

	{
		store, bw := newStoreAndWatchdog()
		ipA, ipB, ipC := "10.20.1.71", "10.20.1.72", "10.20.1.73"
		if err := store.ReserveIP(ipA, "vm-r1"); err != nil {
			t.Fatalf("ReserveIP initial: %v", err)
		}
		commitUpdateBatch(t, store, bw, "b1", "rev-1", "vm-r1", ipA, ipB)
		commitUpdateBatch(t, store, bw, "b2", "rev-2", "vm-r1", ipB, ipC)
		res3, err := store.ReserveBatchIPs(
			[]cache.IPClaim{{IP: ipA, OwnerID: "vm-r1"}},
			[]cache.IPClaim{{IP: ipC, OwnerID: "vm-r1"}},
		)
		if err != nil {
			t.Fatalf("ReserveBatchIPs res3: %v", err)
		}
		if err := bw.ObserveNicCutoverOrStop(ctx, "b2", "vm-r1"); err != nil {
			t.Fatalf("ObserveNicCutoverOrStop b2: %v", err)
		}
		if err := bw.SettleBatchReconcileSucceeded(ctx, "b2"); err != nil {
			t.Fatalf("SettleBatchReconcileSucceeded b2: %v", err)
		}
		if owner, taken := store.HasIP(ipA); !taken || owner != "vm-r1" {
			t.Fatalf("case4: expected %s held while pre-commit res3 is active, got (%q, %v)", ipA, owner, taken)
		}
		store.AbortBatchReservation(res3)
		if owner, taken := store.HasIP(ipA); taken {
			t.Fatalf("case4: expected deferred %s freed once res3 aborts, held by %q", ipA, owner)
		}
		if owner, taken := store.HasIP(ipC); !taken || owner != "vm-r1" {
			t.Fatalf("case4: expected %s retained, got (%q, %v)", ipC, owner, taken)
		}
	}

	{
		store, bw := newStoreAndWatchdog()
		ipA, ipB := "10.20.1.71", "10.20.1.72"
		if err := store.ReserveIP(ipA, "vm-r1"); err != nil {
			t.Fatalf("ReserveIP initial: %v", err)
		}
		commitUpdateBatch(t, store, bw, "b1", "rev-1", "vm-r1", ipA, ipB)
		delRes, err := store.ReserveBatchIPs(nil, []cache.IPClaim{{IP: ipB, OwnerID: "vm-r1"}})
		if err != nil {
			t.Fatalf("ReserveBatchIPs delRes: %v", err)
		}
		store.MarkBatchReservationCommitted(delRes)
		delRec := PendingBatchRecord{
			BatchID:     "b2-del",
			TenantID:    "prod-core",
			CommitRevID: "rev-2-del",
			Members: []BatchMember{
				{
					OperationID:     "op-b2-del",
					TenantID:        "prod-core",
					Kind:            arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
					Name:            "vm-r1",
					OwnerID:         "vm-r1",
					Action:          arkv1.OperationAction_OPERATION_ACTION_DELETE,
					PriorIP:         ipB,
					ObservedCutover: true,
				},
			},
		}
		if err := bw.RegisterCommittedBatch(delRec, delRes); err != nil {
			t.Fatalf("RegisterCommittedBatch delRec: %v", err)
		}
		if err := bw.SettleBatchReconcileSucceeded(ctx, "b2-del"); err != nil {
			t.Fatalf("SettleBatchReconcileSucceeded b2-del: %v", err)
		}
		if owner, taken := store.HasIP(ipA); taken {
			t.Fatalf("case5: expected superseded %s freed on delete settle, held by %q", ipA, owner)
		}
		if owner, taken := store.HasIP(ipB); taken {
			t.Fatalf("case5: expected %s freed on delete settle, held by %q", ipB, owner)
		}
	}
}

func TestWatchdogRestartAfterSupersededSettleDoesNotReReserveRetiredIPs(t *testing.T) {
	ctx := context.Background()

	newEngineAndStore := func(t *testing.T, repoDir string) (*gitengine.Engine, *cache.Store, *BatchWatchdog) {
		t.Helper()
		eng, err := gitengine.OpenBare(repoDir, gitengine.NewMutexLease())
		if err != nil {
			t.Fatalf("OpenBare %s: %v", repoDir, err)
		}
		store := cache.NewStore(true)
		if err := store.Seed(ctx, eng); err != nil {
			t.Fatalf("Seed %s: %v", repoDir, err)
		}
		if files, fErr := eng.CurrentTreeFiles(); fErr == nil && len(files) > 0 {
			store.SyncFromGitTree(files, nil)
		}
		val := validator.NewValidator(store, validator.StandaloneDryRunner{})
		bw := NewBatchWatchdog(store, eng, val, nil)
		return eng, store, bw
	}

	commitRecordWithPendingTrailer := func(t *testing.T, eng *gitengine.Engine, store *cache.Store, bw *BatchWatchdog, rec PendingBatchRecord, ipsToReserve []cache.IPClaim, priorClaims []cache.IPClaim, manifestOps []gitengine.BundleOp) {
		t.Helper()
		res, err := store.ReserveBatchIPs(ipsToReserve, priorClaims)
		if err != nil {
			t.Fatalf("ReserveBatchIPs %s: %v", rec.BatchID, err)
		}
		store.MarkBatchReservationCommitted(res)
		rawPending, err := json.Marshal(rec)
		if err != nil {
			t.Fatalf("marshal %s: %v", rec.BatchID, err)
		}
		_, rev, _, err := eng.CommitWithLeaseCheck(
			ctx,
			"admin@ark",
			"127.0.0.1",
			"prod-core",
			"",
			"Commit "+rec.BatchID,
			arkv1.ActivityStatus_ACTIVITY_STATUS_RECONCILING,
			"",
			&arkv1.ValidationTiming{PreflightUs: 10, DryRunMs: 1, ReconcileMs: 1},
			nil,
			func(_ string, _ map[string][]byte, _ func(string) string) (*gitengine.LeaseCommitResult, error) {
				return &gitengine.LeaseCommitResult{
					Ops:            manifestOps,
					PendingBatchID: rec.BatchID,
					PendingBatch:   rawPending,
				}, nil
			},
		)
		if err != nil {
			t.Fatalf("CommitWithLeaseCheck %s: %v", rec.BatchID, err)
		}
		rec.CommitRevID = rev.Id
		if err := bw.RegisterCommittedBatch(rec, res); err != nil {
			t.Fatalf("RegisterCommittedBatch %s: %v", rec.BatchID, err)
		}
	}

	buildVMManifestOp := func(name, ip string) gitengine.BundleOp {
		p, err := adapters.ManifestPath("prod-core", arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, name)
		if err != nil {
			t.Fatalf("ManifestPath %s: %v", name, err)
		}
		y, err := adapters.BuildManifest(arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "prod-core", name, map[string]any{
			"id": name, "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
			"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": ip}},
		})
		if err != nil {
			t.Fatalf("BuildManifest %s: %v", name, err)
		}
		return gitengine.BundleOp{Path: p, Content: y}
	}

	{
		repoDir := filepath.Join(t.TempDir(), "3ip-restart.git")
		eng, store, bw := newEngineAndStore(t, repoDir)
		ipA, ipB, ipC := "10.20.1.71", "10.20.1.72", "10.20.1.73"
		if err := store.ReserveIP(ipA, "vm-r1"); err != nil {
			t.Fatalf("ReserveIP initial: %v", err)
		}
		commitRecordWithPendingTrailer(t, eng, store, bw, PendingBatchRecord{
			BatchID: "b1-3ip", TenantID: "prod-core",
			Members: []BatchMember{{
				OperationID: "op-b1", TenantID: "prod-core", Kind: arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				Name: "vm-r1", OwnerID: "vm-r1", Action: arkv1.OperationAction_OPERATION_ACTION_UPDATE,
				IP: ipB, PriorIP: ipA, PriorYAML: []byte("prior: b1\n"),
			}},
		}, []cache.IPClaim{{IP: ipB, OwnerID: "vm-r1"}}, []cache.IPClaim{{IP: ipA, OwnerID: "vm-r1"}}, []gitengine.BundleOp{buildVMManifestOp("vm-r1", ipB)})

		commitRecordWithPendingTrailer(t, eng, store, bw, PendingBatchRecord{
			BatchID: "b2-3ip", TenantID: "prod-core",
			Members: []BatchMember{{
				OperationID: "op-b2", TenantID: "prod-core", Kind: arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				Name: "vm-r1", OwnerID: "vm-r1", Action: arkv1.OperationAction_OPERATION_ACTION_UPDATE,
				IP: ipC, PriorIP: ipB, PriorYAML: []byte("prior: b2\n"),
			}},
		}, []cache.IPClaim{{IP: ipC, OwnerID: "vm-r1"}}, []cache.IPClaim{{IP: ipB, OwnerID: "vm-r1"}}, []gitengine.BundleOp{buildVMManifestOp("vm-r1", ipC)})

		if err := bw.ObserveNicCutoverOrStop(ctx, "b2-3ip", "vm-r1"); err != nil {
			t.Fatalf("ObserveNicCutoverOrStop b2: %v", err)
		}
		if err := bw.SettleBatchReconcileSucceeded(ctx, "b2-3ip"); err != nil {
			t.Fatalf("SettleBatchReconcileSucceeded b2: %v", err)
		}

		eng2, store2, bw2 := newEngineAndStore(t, repoDir)
		recCount, err := bw2.RecoverPendingBatches(ctx)
		if err != nil || recCount != 0 {
			t.Fatalf("case1 seeded RecoverPendingBatches = (%d, %v), want (0, nil)", recCount, err)
		}
		if owner, taken := store2.HasIP(ipA); taken {
			t.Fatalf("case1 seeded: retired %s re-reserved after restart by %q", ipA, owner)
		}
		if owner, taken := store2.HasIP(ipB); taken {
			t.Fatalf("case1 seeded: retired %s re-reserved after restart by %q", ipB, owner)
		}
		if owner, taken := store2.HasIP(ipC); !taken || owner != "vm-r1" {
			t.Fatalf("case1 seeded: expected active %s held by vm-r1, got (%q, %v)", ipC, owner, taken)
		}
		if bw2.IsIPHeldByActiveBatch(ipA) || bw2.IsIPHeldByActiveBatch(ipB) {
			t.Fatal("case1 seeded: active batch must not hold retired IPs after restart")
		}
		if unsettled, err := eng2.ListUnsettledPendingBatches(); err != nil || len(unsettled) != 0 {
			t.Fatalf("case1 seeded: expected 0 unsettled batches after auto-settle, got (%d, %v)", len(unsettled), err)
		}

		eng3, err := gitengine.OpenBare(repoDir, gitengine.NewMutexLease())
		if err != nil {
			t.Fatalf("OpenBare unseeded: %v", err)
		}
		store3 := cache.NewStore(true)
		bw3 := NewBatchWatchdog(store3, eng3, nil, nil)
		if rec3, err := bw3.RecoverPendingBatches(ctx); err != nil || rec3 != 0 {
			t.Fatalf("case1 k8s-mode RecoverPendingBatches = (%d, %v), want (0, nil)", rec3, err)
		}
		if owner, taken := store3.HasIP(ipA); taken {
			t.Fatalf("case1 k8s-mode: retired %s re-reserved by %q", ipA, owner)
		}
		if owner, taken := store3.HasIP(ipB); taken {
			t.Fatalf("case1 k8s-mode: retired %s re-reserved by %q", ipB, owner)
		}
	}

	{
		repoDir := filepath.Join(t.TempDir(), "2ip-bounce.git")
		eng, store, bw := newEngineAndStore(t, repoDir)
		ipA, ipB := "10.20.1.71", "10.20.1.72"
		if err := store.ReserveIP(ipA, "vm-r1"); err != nil {
			t.Fatalf("ReserveIP initial: %v", err)
		}
		commitRecordWithPendingTrailer(t, eng, store, bw, PendingBatchRecord{
			BatchID: "b1-bounce", TenantID: "prod-core",
			Members: []BatchMember{{
				OperationID: "op-b1", TenantID: "prod-core", Kind: arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				Name: "vm-r1", OwnerID: "vm-r1", Action: arkv1.OperationAction_OPERATION_ACTION_UPDATE,
				IP: ipB, PriorIP: ipA, PriorYAML: []byte("prior: b1\n"),
			}},
		}, []cache.IPClaim{{IP: ipB, OwnerID: "vm-r1"}}, []cache.IPClaim{{IP: ipA, OwnerID: "vm-r1"}}, []gitengine.BundleOp{buildVMManifestOp("vm-r1", ipB)})

		commitRecordWithPendingTrailer(t, eng, store, bw, PendingBatchRecord{
			BatchID: "b2-bounce", TenantID: "prod-core",
			Members: []BatchMember{{
				OperationID: "op-b2", TenantID: "prod-core", Kind: arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				Name: "vm-r1", OwnerID: "vm-r1", Action: arkv1.OperationAction_OPERATION_ACTION_UPDATE,
				IP: ipA, PriorIP: ipB, PriorYAML: []byte("prior: b2\n"),
			}},
		}, []cache.IPClaim{{IP: ipA, OwnerID: "vm-r1"}}, []cache.IPClaim{{IP: ipB, OwnerID: "vm-r1"}}, []gitengine.BundleOp{buildVMManifestOp("vm-r1", ipA)})

		if err := bw.ObserveNicCutoverOrStop(ctx, "b2-bounce", "vm-r1"); err != nil {
			t.Fatalf("ObserveNicCutoverOrStop bounce: %v", err)
		}
		if err := bw.SettleBatchReconcileSucceeded(ctx, "b2-bounce"); err != nil {
			t.Fatalf("SettleBatchReconcileSucceeded bounce: %v", err)
		}

		eng2, store2, bw2 := newEngineAndStore(t, repoDir)
		recCount, err := bw2.RecoverPendingBatches(ctx)
		if err != nil || recCount != 0 {
			t.Fatalf("case2 RecoverPendingBatches = (%d, %v), want (0, nil)", recCount, err)
		}
		if owner, taken := store2.HasIP(ipB); taken {
			t.Fatalf("case2: retired %s re-reserved after restart by %q", ipB, owner)
		}
		if owner, taken := store2.HasIP(ipA); !taken || owner != "vm-r1" {
			t.Fatalf("case2: expected restored %s held by vm-r1, got (%q, %v)", ipA, owner, taken)
		}
		_ = eng2
	}

	{
		repoDir := filepath.Join(t.TempDir(), "partial-multi.git")
		eng, store, bw := newEngineAndStore(t, repoDir)
		ipA, ipB, ipC, ipD, ipE := "10.20.1.71", "10.20.1.72", "10.20.1.73", "10.20.1.74", "10.20.1.75"
		if err := store.ReserveIP(ipA, "vm-r1"); err != nil {
			t.Fatalf("ReserveIP vm-r1: %v", err)
		}
		if err := store.ReserveIP(ipD, "vm-r2"); err != nil {
			t.Fatalf("ReserveIP vm-r2: %v", err)
		}
		commitRecordWithPendingTrailer(t, eng, store, bw, PendingBatchRecord{
			BatchID: "b1-multi", TenantID: "prod-core",
			Members: []BatchMember{
				{
					OperationID: "op-m-r1", TenantID: "prod-core", Kind: arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
					Name: "vm-r1", OwnerID: "vm-r1", Action: arkv1.OperationAction_OPERATION_ACTION_UPDATE,
					IP: ipB, PriorIP: ipA, PriorYAML: []byte("prior: r1\n"),
				},
				{
					OperationID: "op-m-r2", TenantID: "prod-core", Kind: arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
					Name: "vm-r2", OwnerID: "vm-r2", Action: arkv1.OperationAction_OPERATION_ACTION_UPDATE,
					IP: ipE, PriorIP: ipD, PriorYAML: []byte("prior: r2\n"),
				},
			},
		}, []cache.IPClaim{{IP: ipB, OwnerID: "vm-r1"}, {IP: ipE, OwnerID: "vm-r2"}}, []cache.IPClaim{{IP: ipA, OwnerID: "vm-r1"}, {IP: ipD, OwnerID: "vm-r2"}}, []gitengine.BundleOp{buildVMManifestOp("vm-r1", ipB), buildVMManifestOp("vm-r2", ipE)})

		commitRecordWithPendingTrailer(t, eng, store, bw, PendingBatchRecord{
			BatchID: "b2-multi-r1", TenantID: "prod-core",
			Members: []BatchMember{{
				OperationID: "op-b2-r1", TenantID: "prod-core", Kind: arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				Name: "vm-r1", OwnerID: "vm-r1", Action: arkv1.OperationAction_OPERATION_ACTION_UPDATE,
				IP: ipC, PriorIP: ipB, PriorYAML: []byte("prior: r1-b2\n"),
			}},
		}, []cache.IPClaim{{IP: ipC, OwnerID: "vm-r1"}}, []cache.IPClaim{{IP: ipB, OwnerID: "vm-r1"}}, []gitengine.BundleOp{buildVMManifestOp("vm-r1", ipC)})

		if err := bw.ObserveNicCutoverOrStop(ctx, "b2-multi-r1", "vm-r1"); err != nil {
			t.Fatalf("ObserveNicCutoverOrStop b2: %v", err)
		}
		if err := bw.SettleBatchReconcileSucceeded(ctx, "b2-multi-r1"); err != nil {
			t.Fatalf("SettleBatchReconcileSucceeded b2: %v", err)
		}

		_, store2, bw2 := newEngineAndStore(t, repoDir)
		recCount, err := bw2.RecoverPendingBatches(ctx)
		if err != nil || recCount != 1 {
			t.Fatalf("case3 RecoverPendingBatches = (%d, %v), want (1, nil)", recCount, err)
		}
		if owner, taken := store2.HasIP(ipA); taken {
			t.Fatalf("case3: superseded retired %s re-reserved after restart by %q", ipA, owner)
		}
		if owner, taken := store2.HasIP(ipB); taken {
			t.Fatalf("case3: superseded retired %s re-reserved after restart by %q", ipB, owner)
		}
		if owner, taken := store2.HasIP(ipC); !taken || owner != "vm-r1" {
			t.Fatalf("case3: expected active %s retained for vm-r1, got (%q, %v)", ipC, owner, taken)
		}
		if owner, taken := store2.HasIP(ipD); !taken || owner != "vm-r2" {
			t.Fatalf("case3: expected non-superseded prior %s protected for vm-r2, got (%q, %v)", ipD, owner, taken)
		}
		if owner, taken := store2.HasIP(ipE); !taken || owner != "vm-r2" {
			t.Fatalf("case3: expected non-superseded new %s protected for vm-r2, got (%q, %v)", ipE, owner, taken)
		}
		recB1, phaseB1, ok := bw2.ActiveBatch("b1-multi")
		if !ok || phaseB1 != "Monitoring" {
			t.Fatalf("case3: expected b1-multi Monitoring, got (%q, %v)", phaseB1, ok)
		}
		if !recB1.Members[0].Superseded || recB1.Members[1].Superseded {
			t.Fatalf("case3: expected vm-r1 Superseded=true & vm-r2 Superseded=false, got %+v", recB1.Members)
		}
		if err := bw2.ObserveNicCutoverOrStop(ctx, "b1-multi", "vm-r2"); err != nil {
			t.Fatalf("ObserveNicCutoverOrStop vm-r2: %v", err)
		}
		if err := bw2.SettleBatchReconcileSucceeded(ctx, "b1-multi"); err != nil {
			t.Fatalf("SettleBatchReconcileSucceeded b1-multi: %v", err)
		}
		if owner, taken := store2.HasIP(ipD); taken {
			t.Fatalf("case3: expected %s freed after vm-r2 settle, held by %q", ipD, owner)
		}
		if owner, taken := store2.HasIP(ipE); !taken || owner != "vm-r2" {
			t.Fatalf("case3: expected %s kept for vm-r2, got (%q, %v)", ipE, owner, taken)
		}
	}

	{
		repoDir := filepath.Join(t.TempDir(), "both-unsettled.git")
		eng, store, bw := newEngineAndStore(t, repoDir)
		ipA, ipB, ipC := "10.20.1.71", "10.20.1.72", "10.20.1.73"
		if err := store.ReserveIP(ipA, "vm-r1"); err != nil {
			t.Fatalf("ReserveIP initial: %v", err)
		}
		commitRecordWithPendingTrailer(t, eng, store, bw, PendingBatchRecord{
			BatchID: "b1-un", TenantID: "prod-core",
			Members: []BatchMember{{
				OperationID: "op-b1", TenantID: "prod-core", Kind: arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				Name: "vm-r1", OwnerID: "vm-r1", Action: arkv1.OperationAction_OPERATION_ACTION_UPDATE,
				IP: ipB, PriorIP: ipA, PriorYAML: []byte("prior: b1\n"),
			}},
		}, []cache.IPClaim{{IP: ipB, OwnerID: "vm-r1"}}, []cache.IPClaim{{IP: ipA, OwnerID: "vm-r1"}}, []gitengine.BundleOp{buildVMManifestOp("vm-r1", ipB)})

		commitRecordWithPendingTrailer(t, eng, store, bw, PendingBatchRecord{
			BatchID: "b2-un", TenantID: "prod-core",
			Members: []BatchMember{{
				OperationID: "op-b2", TenantID: "prod-core", Kind: arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				Name: "vm-r1", OwnerID: "vm-r1", Action: arkv1.OperationAction_OPERATION_ACTION_UPDATE,
				IP: ipC, PriorIP: ipB, PriorYAML: []byte("prior: b2\n"),
			}},
		}, []cache.IPClaim{{IP: ipC, OwnerID: "vm-r1"}}, []cache.IPClaim{{IP: ipB, OwnerID: "vm-r1"}}, []gitengine.BundleOp{buildVMManifestOp("vm-r1", ipC)})

		_, store2, bw2 := newEngineAndStore(t, repoDir)
		recCount, err := bw2.RecoverPendingBatches(ctx)
		if err != nil || recCount != 2 {
			t.Fatalf("case4 RecoverPendingBatches = (%d, %v), want (2, nil)", recCount, err)
		}
		for _, ip := range []string{ipA, ipB, ipC} {
			if owner, taken := store2.HasIP(ip); !taken || owner != "vm-r1" {
				t.Fatalf("case4: expected unsettled %s protected, got (%q, %v)", ip, owner, taken)
			}
		}
		if err := bw2.ObserveNicCutoverOrStop(ctx, "b2-un", "vm-r1"); err != nil {
			t.Fatalf("case4 Observe b2-un: %v", err)
		}
		if err := bw2.SettleBatchReconcileSucceeded(ctx, "b2-un"); err != nil {
			t.Fatalf("case4 Settle b2-un: %v", err)
		}
		if owner, taken := store2.HasIP(ipA); taken {
			t.Fatalf("case4: expected %s freed on post-restart b2 settle, held by %q", ipA, owner)
		}
		if owner, taken := store2.HasIP(ipB); taken {
			t.Fatalf("case4: expected %s freed on post-restart b2 settle, held by %q", ipB, owner)
		}
	}

	{
		repoDir := filepath.Join(t.TempDir(), "reverted-later.git")
		eng, store, bw := newEngineAndStore(t, repoDir)
		ipA, ipB, ipC := "10.20.1.71", "10.20.1.72", "10.20.1.73"
		if err := store.ReserveIP(ipA, "vm-r1"); err != nil {
			t.Fatalf("ReserveIP initial: %v", err)
		}
		b1YAML := buildVMManifestOp("vm-r1", ipB).Content
		commitRecordWithPendingTrailer(t, eng, store, bw, PendingBatchRecord{
			BatchID: "b1-rev", TenantID: "prod-core",
			Members: []BatchMember{{
				OperationID: "op-b1", TenantID: "prod-core", Kind: arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				Name: "vm-r1", OwnerID: "vm-r1", Action: arkv1.OperationAction_OPERATION_ACTION_UPDATE,
				IP: ipB, PriorIP: ipA, PriorYAML: buildVMManifestOp("vm-r1", ipA).Content,
			}},
		}, []cache.IPClaim{{IP: ipB, OwnerID: "vm-r1"}}, []cache.IPClaim{{IP: ipA, OwnerID: "vm-r1"}}, []gitengine.BundleOp{buildVMManifestOp("vm-r1", ipB)})

		commitRecordWithPendingTrailer(t, eng, store, bw, PendingBatchRecord{
			BatchID: "b2-rev", TenantID: "prod-core",
			Members: []BatchMember{{
				OperationID: "op-b2", TenantID: "prod-core", Kind: arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				Name: "vm-r1", OwnerID: "vm-r1", Action: arkv1.OperationAction_OPERATION_ACTION_UPDATE,
				IP: ipC, PriorIP: ipB, PriorYAML: b1YAML,
			}},
		}, []cache.IPClaim{{IP: ipC, OwnerID: "vm-r1"}}, []cache.IPClaim{{IP: ipB, OwnerID: "vm-r1"}}, []gitengine.BundleOp{buildVMManifestOp("vm-r1", ipC)})

		if err := bw.TriggerBatchFatalRollback("b2-rev"); err != nil {
			t.Fatalf("case5 TriggerBatchFatalRollback: %v", err)
		}
		if _, err := bw.CompleteRuntimeBatchRollback(ctx, "b2-rev"); err != nil {
			t.Fatalf("case5 CompleteRuntimeBatchRollback: %v", err)
		}
		if err := bw.ObserveMemberCutoverOrStop(ctx, "b2-rev", "op-b2", "prod-core", arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "vm-r1"); err != nil {
			t.Fatalf("case5 ObserveMemberCutoverOrStop: %v", err)
		}
		if owner, taken := store.HasIP(ipA); taken {
			t.Fatalf("case5 pre-restart: expected retired %s freed on rollback cutover, held by %q", ipA, owner)
		}
		if owner, taken := store.HasIP(ipC); taken {
			t.Fatalf("case5 pre-restart: expected reverted %s free, held by %q", ipC, owner)
		}
		if owner, taken := store.HasIP(ipB); !taken || owner != "vm-r1" {
			t.Fatalf("case5 pre-restart: expected restored %s held by vm-r1, got (%q, %v)", ipB, owner, taken)
		}

		_, store2, bw2 := newEngineAndStore(t, repoDir)
		recCount, err := bw2.RecoverPendingBatches(ctx)
		if err != nil || recCount != 0 {
			t.Fatalf("case5 RecoverPendingBatches = (%d, %v), want (0, nil)", recCount, err)
		}
		if owner, taken := store2.HasIP(ipA); taken {
			t.Fatalf("case5 post-restart: expected retired %s free, held by %q", ipA, owner)
		}
		if owner, taken := store2.HasIP(ipC); taken {
			t.Fatalf("case5 post-restart: expected reverted %s free, held by %q", ipC, owner)
		}
		if owner, taken := store2.HasIP(ipB); !taken || owner != "vm-r1" {
			t.Fatalf("case5 post-restart: expected restored %s held by vm-r1, got (%q, %v)", ipB, owner, taken)
		}
	}

	{
		repoDir := filepath.Join(t.TempDir(), "partial-reverted-later.git")
		eng, store, bw := newEngineAndStore(t, repoDir)
		ipA, ipB, ipC := "10.20.1.71", "10.20.1.72", "10.20.1.73"
		ipX, ipY := "10.20.1.74", "10.20.1.75"
		if err := store.ReserveIP(ipA, "vm-r1"); err != nil {
			t.Fatalf("case5b ReserveIP vm-r1: %v", err)
		}
		if err := store.ReserveIP(ipX, "vm-r2"); err != nil {
			t.Fatalf("case5b ReserveIP vm-r2: %v", err)
		}
		b1YAML := buildVMManifestOp("vm-r1", ipB).Content
		commitRecordWithPendingTrailer(t, eng, store, bw, PendingBatchRecord{
			BatchID: "b1-prev", TenantID: "prod-core",
			Members: []BatchMember{
				{
					OperationID: "op-b1-1", TenantID: "prod-core", Kind: arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
					Name: "vm-r1", OwnerID: "vm-r1", Action: arkv1.OperationAction_OPERATION_ACTION_UPDATE,
					IP: ipB, PriorIP: ipA, PriorYAML: buildVMManifestOp("vm-r1", ipA).Content,
				},
				{
					OperationID: "op-b1-2", TenantID: "prod-core", Kind: arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
					Name: "vm-r2", OwnerID: "vm-r2", Action: arkv1.OperationAction_OPERATION_ACTION_UPDATE,
					IP: ipY, PriorIP: ipX, PriorYAML: buildVMManifestOp("vm-r2", ipX).Content,
				},
			},
		}, []cache.IPClaim{{IP: ipB, OwnerID: "vm-r1"}, {IP: ipY, OwnerID: "vm-r2"}}, []cache.IPClaim{{IP: ipA, OwnerID: "vm-r1"}, {IP: ipX, OwnerID: "vm-r2"}}, []gitengine.BundleOp{buildVMManifestOp("vm-r1", ipB), buildVMManifestOp("vm-r2", ipY)})

		commitRecordWithPendingTrailer(t, eng, store, bw, PendingBatchRecord{
			BatchID: "b2-prev", TenantID: "prod-core",
			Members: []BatchMember{{
				OperationID: "op-b2-1", TenantID: "prod-core", Kind: arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				Name: "vm-r1", OwnerID: "vm-r1", Action: arkv1.OperationAction_OPERATION_ACTION_UPDATE,
				IP: ipC, PriorIP: ipB, PriorYAML: b1YAML,
			}},
		}, []cache.IPClaim{{IP: ipC, OwnerID: "vm-r1"}}, []cache.IPClaim{{IP: ipB, OwnerID: "vm-r1"}}, []gitengine.BundleOp{buildVMManifestOp("vm-r1", ipC)})

		if err := bw.TriggerBatchFatalRollback("b2-prev"); err != nil {
			t.Fatalf("case5b TriggerBatchFatalRollback: %v", err)
		}
		if _, err := bw.CompleteRuntimeBatchRollback(ctx, "b2-prev"); err != nil {
			t.Fatalf("case5b CompleteRuntimeBatchRollback: %v", err)
		}
		if err := bw.ObserveMemberCutoverOrStop(ctx, "b2-prev", "op-b2-1", "prod-core", arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "vm-r1"); err != nil {
			t.Fatalf("case5b ObserveMemberCutoverOrStop: %v", err)
		}

		_, store2, bw2 := newEngineAndStore(t, repoDir)
		recCount, err := bw2.RecoverPendingBatches(ctx)
		if err != nil || recCount != 1 {
			t.Fatalf("case5b RecoverPendingBatches = (%d, %v), want (1, nil)", recCount, err)
		}
		if owner, taken := store2.HasIP(ipA); taken {
			t.Fatalf("case5b: expected superseded vm-r1 %s free, held by %q", ipA, owner)
		}
		if owner, taken := store2.HasIP(ipC); taken {
			t.Fatalf("case5b: expected reverted vm-r1 %s free, held by %q", ipC, owner)
		}
		if owner, taken := store2.HasIP(ipB); !taken || owner != "vm-r1" {
			t.Fatalf("case5b: expected restored %s held by vm-r1, got (%q, %v)", ipB, owner, taken)
		}
		for _, keptIP := range []string{ipX, ipY} {
			if owner, taken := store2.HasIP(keptIP); !taken || owner != "vm-r2" {
				t.Fatalf("case5b: expected untouched vm-r2 IP %s held, got (%q, %v)", keptIP, owner, taken)
			}
		}
	}

	{
		repoDir := filepath.Join(t.TempDir(), "unsettled-rolling-back-restart.git")
		eng, store, bw := newEngineAndStore(t, repoDir)
		ipA, ipB, ipC := "10.20.1.71", "10.20.1.72", "10.20.1.73"
		if err := store.ReserveIP(ipA, "vm-r1"); err != nil {
			t.Fatalf("case5c ReserveIP initial: %v", err)
		}
		b1YAML := buildVMManifestOp("vm-r1", ipB).Content
		commitRecordWithPendingTrailer(t, eng, store, bw, PendingBatchRecord{
			BatchID: "b1-urb", TenantID: "prod-core",
			Members: []BatchMember{{
				OperationID: "op-b1", TenantID: "prod-core", Kind: arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				Name: "vm-r1", OwnerID: "vm-r1", Action: arkv1.OperationAction_OPERATION_ACTION_UPDATE,
				IP: ipB, PriorIP: ipA, PriorYAML: buildVMManifestOp("vm-r1", ipA).Content,
			}},
		}, []cache.IPClaim{{IP: ipB, OwnerID: "vm-r1"}}, []cache.IPClaim{{IP: ipA, OwnerID: "vm-r1"}}, []gitengine.BundleOp{buildVMManifestOp("vm-r1", ipB)})

		commitRecordWithPendingTrailer(t, eng, store, bw, PendingBatchRecord{
			BatchID: "b2-urb", TenantID: "prod-core",
			Members: []BatchMember{{
				OperationID: "op-b2", TenantID: "prod-core", Kind: arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				Name: "vm-r1", OwnerID: "vm-r1", Action: arkv1.OperationAction_OPERATION_ACTION_UPDATE,
				IP: ipC, PriorIP: ipB, PriorYAML: b1YAML,
			}},
		}, []cache.IPClaim{{IP: ipC, OwnerID: "vm-r1"}}, []cache.IPClaim{{IP: ipB, OwnerID: "vm-r1"}}, []gitengine.BundleOp{buildVMManifestOp("vm-r1", ipC)})

		if err := bw.TriggerBatchFatalRollback("b2-urb"); err != nil {
			t.Fatalf("case5c TriggerBatchFatalRollback: %v", err)
		}
		if _, err := bw.CompleteRuntimeBatchRollback(ctx, "b2-urb"); err != nil {
			t.Fatalf("case5c CompleteRuntimeBatchRollback: %v", err)
		}

		_, store2, bw2 := newEngineAndStore(t, repoDir)
		recCount, err := bw2.RecoverPendingBatches(ctx)
		if err != nil || recCount != 2 {
			t.Fatalf("case5c RecoverPendingBatches = (%d, %v), want (2, nil)", recCount, err)
		}
		for _, ip := range []string{ipA, ipB, ipC} {
			if owner, taken := store2.HasIP(ip); !taken || owner != "vm-r1" {
				t.Fatalf("case5c before post-restart cutover: expected %s protected, got (%q, %v)", ip, owner, taken)
			}
		}
		if err := bw2.ObserveMemberCutoverOrStop(ctx, "b2-urb", "op-b2", "prod-core", arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "vm-r1"); err != nil {
			t.Fatalf("case5c post-restart ObserveMemberCutoverOrStop: %v", err)
		}
		if owner, taken := store2.HasIP(ipA); taken {
			t.Fatalf("case5c after post-restart cutover: expected %s freed, held by %q", ipA, owner)
		}
		if owner, taken := store2.HasIP(ipC); taken {
			t.Fatalf("case5c after post-restart cutover: expected %s freed, held by %q", ipC, owner)
		}
		if owner, taken := store2.HasIP(ipB); !taken || owner != "vm-r1" {
			t.Fatalf("case5c after post-restart cutover: expected %s kept, got (%q, %v)", ipB, owner, taken)
		}
	}

	{
		repoDir := filepath.Join(t.TempDir(), "delete-supersedes.git")
		eng, store, bw := newEngineAndStore(t, repoDir)
		ipA, ipB := "10.20.1.71", "10.20.1.72"
		if err := store.ReserveIP(ipA, "vm-r1"); err != nil {
			t.Fatalf("ReserveIP initial: %v", err)
		}
		commitRecordWithPendingTrailer(t, eng, store, bw, PendingBatchRecord{
			BatchID: "b1-upd", TenantID: "prod-core",
			Members: []BatchMember{{
				OperationID: "op-b1", TenantID: "prod-core", Kind: arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				Name: "vm-r1", OwnerID: "vm-r1", Action: arkv1.OperationAction_OPERATION_ACTION_UPDATE,
				IP: ipB, PriorIP: ipA, PriorYAML: []byte("prior: b1\n"),
			}},
		}, []cache.IPClaim{{IP: ipB, OwnerID: "vm-r1"}}, []cache.IPClaim{{IP: ipA, OwnerID: "vm-r1"}}, []gitengine.BundleOp{buildVMManifestOp("vm-r1", ipB)})

		vmDir, err := adapters.ResourceDirectory("prod-core", arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "vm-r1")
		if err != nil {
			t.Fatalf("ResourceDirectory: %v", err)
		}
		commitRecordWithPendingTrailer(t, eng, store, bw, PendingBatchRecord{
			BatchID: "b2-del", TenantID: "prod-core",
			Members: []BatchMember{{
				OperationID: "op-b2-del", TenantID: "prod-core", Kind: arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				Name: "vm-r1", OwnerID: "vm-r1", Action: arkv1.OperationAction_OPERATION_ACTION_DELETE,
				PriorIP: ipB, PriorYAML: buildVMManifestOp("vm-r1", ipB).Content,
			}},
		}, nil, []cache.IPClaim{{IP: ipB, OwnerID: "vm-r1"}}, []gitengine.BundleOp{{DeleteDir: vmDir}})

		if err := bw.ObserveMemberCutoverOrStop(ctx, "b2-del", "op-b2-del", "prod-core", arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "vm-r1"); err != nil {
			t.Fatalf("case6 Observe b2-del: %v", err)
		}
		if err := bw.SettleBatchReconcileSucceeded(ctx, "b2-del"); err != nil {
			t.Fatalf("case6 Settle b2-del: %v", err)
		}

		_, store2, bw2 := newEngineAndStore(t, repoDir)
		recCount, err := bw2.RecoverPendingBatches(ctx)
		if err != nil || recCount != 0 {
			t.Fatalf("case6 RecoverPendingBatches = (%d, %v), want (0, nil)", recCount, err)
		}
		for _, ip := range []string{ipA, ipB} {
			if owner, taken := store2.HasIP(ip); taken {
				t.Fatalf("case6: deleted retired %s re-reserved after restart by %q", ip, owner)
			}
		}
	}

	{
		repoDir := filepath.Join(t.TempDir(), "reuse-before-restart.git")
		eng, store, bw := newEngineAndStore(t, repoDir)
		ipA, ipB, ipC := "10.20.1.71", "10.20.1.72", "10.20.1.73"
		if err := store.ReserveIP(ipA, "vm-r1"); err != nil {
			t.Fatalf("ReserveIP initial: %v", err)
		}
		commitRecordWithPendingTrailer(t, eng, store, bw, PendingBatchRecord{
			BatchID: "b1-ru", TenantID: "prod-core",
			Members: []BatchMember{{
				OperationID: "op-b1", TenantID: "prod-core", Kind: arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				Name: "vm-r1", OwnerID: "vm-r1", Action: arkv1.OperationAction_OPERATION_ACTION_UPDATE,
				IP: ipB, PriorIP: ipA, PriorYAML: []byte("prior: b1\n"),
			}},
		}, []cache.IPClaim{{IP: ipB, OwnerID: "vm-r1"}}, []cache.IPClaim{{IP: ipA, OwnerID: "vm-r1"}}, []gitengine.BundleOp{buildVMManifestOp("vm-r1", ipB)})

		commitRecordWithPendingTrailer(t, eng, store, bw, PendingBatchRecord{
			BatchID: "b2-ru", TenantID: "prod-core",
			Members: []BatchMember{{
				OperationID: "op-b2", TenantID: "prod-core", Kind: arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				Name: "vm-r1", OwnerID: "vm-r1", Action: arkv1.OperationAction_OPERATION_ACTION_UPDATE,
				IP: ipC, PriorIP: ipB, PriorYAML: []byte("prior: b2\n"),
			}},
		}, []cache.IPClaim{{IP: ipC, OwnerID: "vm-r1"}}, []cache.IPClaim{{IP: ipB, OwnerID: "vm-r1"}}, []gitengine.BundleOp{buildVMManifestOp("vm-r1", ipC)})

		if err := bw.ObserveNicCutoverOrStop(ctx, "b2-ru", "vm-r1"); err != nil {
			t.Fatalf("case7 Observe b2-ru: %v", err)
		}
		if err := bw.SettleBatchReconcileSucceeded(ctx, "b2-ru"); err != nil {
			t.Fatalf("case7 Settle b2-ru: %v", err)
		}

		commitRecordWithPendingTrailer(t, eng, store, bw, PendingBatchRecord{
			BatchID: "b3-ru", TenantID: "prod-core",
			Members: []BatchMember{{
				OperationID: "op-b3", TenantID: "prod-core", Kind: arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				Name: "vm-r2", OwnerID: "vm-r2", Action: arkv1.OperationAction_OPERATION_ACTION_CREATE,
				IP: ipA,
			}},
		}, []cache.IPClaim{{IP: ipA, OwnerID: "vm-r2"}}, nil, []gitengine.BundleOp{buildVMManifestOp("vm-r2", ipA)})
		if err := bw.ObserveNicCutoverOrStop(ctx, "b3-ru", "vm-r2"); err != nil {
			t.Fatalf("case7 Observe b3-ru: %v", err)
		}
		if err := bw.SettleBatchReconcileSucceeded(ctx, "b3-ru"); err != nil {
			t.Fatalf("case7 Settle b3-ru: %v", err)
		}

		_, store2, bw2 := newEngineAndStore(t, repoDir)
		recCount, err := bw2.RecoverPendingBatches(ctx)
		if err != nil || recCount != 0 {
			t.Fatalf("case7 RecoverPendingBatches = (%d, %v), want (0, nil)", recCount, err)
		}
		if owner, taken := store2.HasIP(ipA); !taken || owner != "vm-r2" {
			t.Fatalf("case7: expected reused %s owned by vm-r2, got (%q, %v)", ipA, owner, taken)
		}
		if owner, taken := store2.HasIP(ipB); taken {
			t.Fatalf("case7: expected retired %s free, held by %q", ipB, owner)
		}
		if owner, taken := store2.HasIP(ipC); !taken || owner != "vm-r1" {
			t.Fatalf("case7: expected %s owned by vm-r1, got (%q, %v)", ipC, owner, taken)
		}
	}
}

func TestWatchdogOutOfOrderRegistrationUsesGitCommitOrder(t *testing.T) {
	ctx := context.Background()

	newEngineAndStore := func(t *testing.T, repoDir string) (*gitengine.Engine, *cache.Store, *BatchWatchdog) {
		t.Helper()
		eng, err := gitengine.OpenBare(repoDir, gitengine.NewMutexLease())
		if err != nil {
			t.Fatalf("OpenBare %s: %v", repoDir, err)
		}
		store := cache.NewStore(true)
		if err := store.Seed(ctx, eng); err != nil {
			t.Fatalf("Seed %s: %v", repoDir, err)
		}
		if files, fErr := eng.CurrentTreeFiles(); fErr == nil && len(files) > 0 {
			store.SyncFromGitTree(files, nil)
		}
		val := validator.NewValidator(store, validator.StandaloneDryRunner{})
		bw := NewBatchWatchdog(store, eng, val, nil)
		return eng, store, bw
	}

	buildVMManifestOp := func(name, ip string) gitengine.BundleOp {
		p, err := adapters.ManifestPath("prod-core", arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, name)
		if err != nil {
			t.Fatalf("ManifestPath %s: %v", name, err)
		}
		y, err := adapters.BuildManifest(arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "prod-core", name, map[string]any{
			"id": name, "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
			"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": ip}},
		})
		if err != nil {
			t.Fatalf("BuildManifest %s: %v", name, err)
		}
		return gitengine.BundleOp{Path: p, Content: y}
	}

	commitWithoutRegister := func(
		t *testing.T,
		eng *gitengine.Engine,
		store *cache.Store,
		rec PendingBatchRecord,
		newClaims []cache.IPClaim,
		oldRetained []cache.IPClaim,
		ops []gitengine.BundleOp,
	) (PendingBatchRecord, *cache.BatchReservation) {
		t.Helper()
		res, err := store.ReserveBatchIPs(newClaims, oldRetained)
		if err != nil {
			t.Fatalf("ReserveBatchIPs(%s): %v", rec.BatchID, err)
		}
		payload, err := json.Marshal(rec)
		if err != nil {
			t.Fatalf("json.Marshal(%s): %v", rec.BatchID, err)
		}
		_, rev, preHead, err := eng.CommitWithLeaseCheck(
			ctx, "test@ark", "127.0.0.1", "prod-core", "", "batch "+rec.BatchID,
			arkv1.ActivityStatus_ACTIVITY_STATUS_RECONCILING, "",
			&arkv1.ValidationTiming{PreflightUs: 10, DryRunMs: 1, ReconcileMs: 1},
			nil,
			func(_ string, _ map[string][]byte, _ func(string) string) (*gitengine.LeaseCommitResult, error) {
				return &gitengine.LeaseCommitResult{
					Ops:            ops,
					Actions:        []*arkv1.ActionItem{{ActionType: arkv1.ActionType_ACTION_TYPE_STAGED_BATCH_COMMIT, TargetName: "vm-r1"}},
					PendingBatchID: rec.BatchID,
					PendingBatch:   payload,
				}, nil
			},
		)
		if err != nil {
			t.Fatalf("CommitWithLeaseCheck(%s): %v", rec.BatchID, err)
		}
		rec.PreBatchRevID = preHead
		rec.CommitRevID = rev.Id
		store.MarkBatchReservationCommitted(res)
		return rec, res
	}

	{
		repoDir := filepath.Join(t.TempDir(), "ooo-reg-before-settle.git")
		eng, store, bw := newEngineAndStore(t, repoDir)
		ipA, ipB, ipC := "10.20.2.11", "10.20.2.12", "10.20.2.13"
		if err := store.ReserveIP(ipA, "vm-r1"); err != nil {
			t.Fatalf("ReserveIP initial: %v", err)
		}
		rec1, res1 := commitWithoutRegister(t, eng, store, PendingBatchRecord{
			BatchID: "b1-ooo", TenantID: "prod-core",
			Members: []BatchMember{{
				OperationID: "op-b1", TenantID: "prod-core", Kind: arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				Name: "vm-r1", OwnerID: "vm-r1", Action: arkv1.OperationAction_OPERATION_ACTION_UPDATE,
				IP: ipB, PriorIP: ipA, PriorYAML: buildVMManifestOp("vm-r1", ipA).Content,
			}},
		}, []cache.IPClaim{{IP: ipB, OwnerID: "vm-r1"}}, []cache.IPClaim{{IP: ipA, OwnerID: "vm-r1"}}, []gitengine.BundleOp{buildVMManifestOp("vm-r1", ipB)})

		rec2, res2 := commitWithoutRegister(t, eng, store, PendingBatchRecord{
			BatchID: "b2-ooo", TenantID: "prod-core",
			Members: []BatchMember{{
				OperationID: "op-b2", TenantID: "prod-core", Kind: arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				Name: "vm-r1", OwnerID: "vm-r1", Action: arkv1.OperationAction_OPERATION_ACTION_UPDATE,
				IP: ipC, PriorIP: ipB, PriorYAML: buildVMManifestOp("vm-r1", ipB).Content,
			}},
		}, []cache.IPClaim{{IP: ipC, OwnerID: "vm-r1"}}, []cache.IPClaim{{IP: ipB, OwnerID: "vm-r1"}}, []gitengine.BundleOp{buildVMManifestOp("vm-r1", ipC)})

		if err := bw.RegisterCommittedBatch(rec2, res2); err != nil {
			t.Fatalf("Register b2 first: %v", err)
		}
		if err := bw.RegisterCommittedBatch(rec1, res1); err != nil {
			t.Fatalf("Register b1 second: %v", err)
		}
		if err := bw.ObserveNicCutoverOrStop(ctx, "b2-ooo", "vm-r1"); err != nil {
			t.Fatalf("Observe b2: %v", err)
		}
		if err := bw.SettleBatchReconcileSucceeded(ctx, "b2-ooo"); err != nil {
			t.Fatalf("Settle b2: %v", err)
		}

		for _, freed := range []string{ipA, ipB} {
			if owner, taken := store.HasIP(freed); taken {
				t.Fatalf("case1 pre-restart: expected retired %s freed, still held by %q", freed, owner)
			}
		}
		if owner, taken := store.HasIP(ipC); !taken || owner != "vm-r1" {
			t.Fatalf("case1 pre-restart: expected %s held by vm-r1, got (%q, %v)", ipC, owner, taken)
		}
		if err := store.ReserveIP(ipA, "vm-r2"); err != nil {
			t.Fatalf("expected retired %s reusable by vm-r2: %v", ipA, err)
		}

		_, store2, bw2 := newEngineAndStore(t, repoDir)
		recCount, err := bw2.RecoverPendingBatches(ctx)
		if err != nil || recCount != 0 {
			t.Fatalf("case1 post-restart RecoverPendingBatches = (%d, %v), want (0, nil)", recCount, err)
		}
		for _, freed := range []string{ipA, ipB} {
			if owner, taken := store2.HasIP(freed); taken {
				t.Fatalf("case1 post-restart: expected %s free, held by %q", freed, owner)
			}
		}
		if owner, taken := store2.HasIP(ipC); !taken || owner != "vm-r1" {
			t.Fatalf("case1 post-restart: expected %s held by vm-r1, got (%q, %v)", ipC, owner, taken)
		}
	}

	{
		repoDir := filepath.Join(t.TempDir(), "ooo-settle-before-reg.git")
		eng, store, bw := newEngineAndStore(t, repoDir)
		ipA, ipB, ipC := "10.20.2.21", "10.20.2.22", "10.20.2.23"
		if err := store.ReserveIP(ipA, "vm-r1"); err != nil {
			t.Fatalf("ReserveIP initial: %v", err)
		}
		rec1, res1 := commitWithoutRegister(t, eng, store, PendingBatchRecord{
			BatchID: "b1-late", TenantID: "prod-core",
			Members: []BatchMember{{
				OperationID: "op-b1", TenantID: "prod-core", Kind: arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				Name: "vm-r1", OwnerID: "vm-r1", Action: arkv1.OperationAction_OPERATION_ACTION_UPDATE,
				IP: ipB, PriorIP: ipA, PriorYAML: buildVMManifestOp("vm-r1", ipA).Content,
			}},
		}, []cache.IPClaim{{IP: ipB, OwnerID: "vm-r1"}}, []cache.IPClaim{{IP: ipA, OwnerID: "vm-r1"}}, []gitengine.BundleOp{buildVMManifestOp("vm-r1", ipB)})

		rec2, res2 := commitWithoutRegister(t, eng, store, PendingBatchRecord{
			BatchID: "b2-early", TenantID: "prod-core",
			Members: []BatchMember{{
				OperationID: "op-b2", TenantID: "prod-core", Kind: arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				Name: "vm-r1", OwnerID: "vm-r1", Action: arkv1.OperationAction_OPERATION_ACTION_UPDATE,
				IP: ipC, PriorIP: ipB, PriorYAML: buildVMManifestOp("vm-r1", ipB).Content,
			}},
		}, []cache.IPClaim{{IP: ipC, OwnerID: "vm-r1"}}, []cache.IPClaim{{IP: ipB, OwnerID: "vm-r1"}}, []gitengine.BundleOp{buildVMManifestOp("vm-r1", ipC)})

		if err := bw.RegisterCommittedBatch(rec2, res2); err != nil {
			t.Fatalf("Register b2 first: %v", err)
		}
		if err := bw.ObserveNicCutoverOrStop(ctx, "b2-early", "vm-r1"); err != nil {
			t.Fatalf("Observe b2: %v", err)
		}
		if err := bw.SettleBatchReconcileSucceeded(ctx, "b2-early"); err != nil {
			t.Fatalf("Settle b2: %v", err)
		}
		if err := bw.RegisterCommittedBatch(rec1, res1); err != nil {
			t.Fatalf("Register b1 after b2 settled: %v", err)
		}
		for _, freed := range []string{ipA, ipB} {
			if owner, taken := store.HasIP(freed); taken {
				t.Fatalf("case2: expected %s freed immediately on late b1 registration, held by %q", freed, owner)
			}
		}
		if owner, taken := store.HasIP(ipC); !taken || owner != "vm-r1" {
			t.Fatalf("case2: expected %s held by vm-r1, got (%q, %v)", ipC, owner, taken)
		}

		_, store2, bw2 := newEngineAndStore(t, repoDir)
		recCount, err := bw2.RecoverPendingBatches(ctx)
		if err != nil || recCount != 0 {
			t.Fatalf("case2 post-restart RecoverPendingBatches = (%d, %v), want (0, nil)", recCount, err)
		}
		for _, freed := range []string{ipA, ipB} {
			if owner, taken := store2.HasIP(freed); taken {
				t.Fatalf("case2 post-restart: expected %s free, held by %q", freed, owner)
			}
		}
	}

	{
		for _, revertBeforeLateReg := range []bool{false, true} {
			repoDir := filepath.Join(t.TempDir(), "ooo-revert.git")
			eng, store, bw := newEngineAndStore(t, repoDir)
			ipA, ipB, ipC := "10.20.2.31", "10.20.2.32", "10.20.2.33"
			if err := store.ReserveIP(ipA, "vm-r1"); err != nil {
				t.Fatalf("ReserveIP initial: %v", err)
			}
			b1YAML := buildVMManifestOp("vm-r1", ipB).Content
			rec1, res1 := commitWithoutRegister(t, eng, store, PendingBatchRecord{
				BatchID: "b1-rb", TenantID: "prod-core",
				Members: []BatchMember{{
					OperationID: "op-b1", TenantID: "prod-core", Kind: arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
					Name: "vm-r1", OwnerID: "vm-r1", Action: arkv1.OperationAction_OPERATION_ACTION_UPDATE,
					IP: ipB, PriorIP: ipA, PriorYAML: buildVMManifestOp("vm-r1", ipA).Content,
				}},
			}, []cache.IPClaim{{IP: ipB, OwnerID: "vm-r1"}}, []cache.IPClaim{{IP: ipA, OwnerID: "vm-r1"}}, []gitengine.BundleOp{buildVMManifestOp("vm-r1", ipB)})

			rec2, res2 := commitWithoutRegister(t, eng, store, PendingBatchRecord{
				BatchID: "b2-rb", TenantID: "prod-core",
				Members: []BatchMember{{
					OperationID: "op-b2", TenantID: "prod-core", Kind: arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
					Name: "vm-r1", OwnerID: "vm-r1", Action: arkv1.OperationAction_OPERATION_ACTION_UPDATE,
					IP: ipC, PriorIP: ipB, PriorYAML: b1YAML,
				}},
			}, []cache.IPClaim{{IP: ipC, OwnerID: "vm-r1"}}, []cache.IPClaim{{IP: ipB, OwnerID: "vm-r1"}}, []gitengine.BundleOp{buildVMManifestOp("vm-r1", ipC)})

			if err := bw.RegisterCommittedBatch(rec2, res2); err != nil {
				t.Fatalf("case3(%v) Register b2: %v", revertBeforeLateReg, err)
			}
			if !revertBeforeLateReg {
				if err := bw.RegisterCommittedBatch(rec1, res1); err != nil {
					t.Fatalf("case3(%v) Register b1 before rollback: %v", revertBeforeLateReg, err)
				}
			}
			if err := bw.TriggerBatchFatalRollback("b2-rb"); err != nil {
				t.Fatalf("case3(%v) TriggerBatchFatalRollback: %v", revertBeforeLateReg, err)
			}
			if _, err := bw.CompleteRuntimeBatchRollback(ctx, "b2-rb"); err != nil {
				t.Fatalf("case3(%v) CompleteRuntimeBatchRollback: %v", revertBeforeLateReg, err)
			}
			if err := bw.ObserveMemberCutoverOrStop(ctx, "b2-rb", "op-b2", "prod-core", arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "vm-r1"); err != nil {
				t.Fatalf("case3(%v) ObserveMemberCutoverOrStop: %v", revertBeforeLateReg, err)
			}
			if revertBeforeLateReg {
				if err := bw.RegisterCommittedBatch(rec1, res1); err != nil {
					t.Fatalf("case3(%v) Register b1 after revert: %v", revertBeforeLateReg, err)
				}
			}

			if owner, taken := store.HasIP(ipA); taken {
				t.Fatalf("case3(%v) pre-restart: expected %s freed, held by %q", revertBeforeLateReg, ipA, owner)
			}
			if owner, taken := store.HasIP(ipC); taken {
				t.Fatalf("case3(%v) pre-restart: expected %s freed, held by %q", revertBeforeLateReg, ipC, owner)
			}
			if owner, taken := store.HasIP(ipB); !taken || owner != "vm-r1" {
				t.Fatalf("case3(%v) pre-restart: expected %s held by vm-r1, got (%q, %v)", revertBeforeLateReg, ipB, owner, taken)
			}

			_, store2, bw2 := newEngineAndStore(t, repoDir)
			recCount, err := bw2.RecoverPendingBatches(ctx)
			if err != nil || recCount != 0 {
				t.Fatalf("case3(%v) post-restart RecoverPendingBatches = (%d, %v), want (0, nil)", revertBeforeLateReg, recCount, err)
			}
			if owner, taken := store2.HasIP(ipA); taken {
				t.Fatalf("case3(%v) post-restart: expected %s free, held by %q", revertBeforeLateReg, ipA, owner)
			}
			if owner, taken := store2.HasIP(ipC); taken {
				t.Fatalf("case3(%v) post-restart: expected %s free, held by %q", revertBeforeLateReg, ipC, owner)
			}
			if owner, taken := store2.HasIP(ipB); !taken || owner != "vm-r1" {
				t.Fatalf("case3(%v) post-restart: expected %s held by vm-r1, got (%q, %v)", revertBeforeLateReg, ipB, owner, taken)
			}
		}
	}
}
