package watchdog

import (
	"context"
	"path/filepath"
	"testing"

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
					PriorYAML:   []byte("name: " + name + "\n"),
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
