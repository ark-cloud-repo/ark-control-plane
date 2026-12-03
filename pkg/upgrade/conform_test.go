package upgrade

import (
	"context"
	"errors"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	"github.com/ark-cloud-os/ark-control-plane/pkg/trace"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
)

func seedUpgradeTestStore() *cache.Store {
	store := cache.NewStore(true)
	store.UpsertNode(&arkv1.Node{
		Name:         "ark-node-01",
		TalosVersion: "v1.9.1",
		ActiveSlot:   "A",
		Ready:        true,
		CpuCores:     16,
	})
	for _, id := range []string{"vm-1", "vm-2"} {
		store.UpsertWorkload(&arkv1.Workload{
			Id:       id,
			TenantId: "prod-core",
			Name:     id,
			Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_VM,
			Status:   arkv1.WorkloadStatus_WORKLOAD_STATUS_RUNNING,
			NodeName: "ark-node-01",
		})
	}
	for _, id := range []string{"pod-1", "pod-2"} {
		store.UpsertWorkload(&arkv1.Workload{
			Id:       id,
			TenantId: "prod-core",
			Name:     id,
			Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_POD,
			Status:   arkv1.WorkloadStatus_WORKLOAD_STATUS_RUNNING,
			NodeName: "ark-node-01",
		})
	}
	return store
}

func runUpgradeConform(t *testing.T, tracePath string) {
	t.Helper()
	cmd := exec.Command(
		"everystate", "conform",
		"-config", "../../../ark-planning/specs/tla/NodeUpgrade.cfg",
		"-trace", tracePath,
		"../../../ark-planning/specs/tla/NodeUpgrade.tla",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("everystate conform failed: %v\n%s", err, string(out))
	}
}

func TestNodeUpgradeConformSuccess(t *testing.T) {
	tmpDir := t.TempDir()
	tracePath := filepath.Join(tmpDir, "upgrade_success.ndjson")
	rec, err := trace.NewFileRecorder(tracePath)
	if err != nil {
		t.Fatalf("NewFileRecorder: %v", err)
	}

	store := seedUpgradeTestStore()
	mgr := NewManager(store, nil, rec)
	mgr.SetStepDelay(2 * time.Millisecond)

	plan, err := mgr.PlanUpgrade("ark-node-01", "v1.9.2")
	if err != nil {
		t.Fatalf("PlanUpgrade: %v", err)
	}
	if !plan.RequiresShutdownConfirmation || plan.PlanDigest == "" {
		t.Fatalf("unexpected plan: %+v", plan)
	}

	_, err = mgr.StartUpgrade(context.Background(), &arkv1.StartNodeUpgradeRequest{
		Name:               "ark-node-01",
		TargetTalosVersion: "v1.9.2",
		PlanDigest:         plan.PlanDigest,
		ConfirmVmShutdown:  false,
	})
	var connectErr *connect.Error
	if !errors.As(err, &connectErr) || connectErr.Code() != connect.CodeFailedPrecondition {
		t.Fatalf("expected FailedPrecondition without confirmation, got %v", err)
	}

	_, err = mgr.StartUpgrade(context.Background(), &arkv1.StartNodeUpgradeRequest{
		Name:               "ark-node-01",
		TargetTalosVersion: "v1.9.2",
		PlanDigest:         "wrong-digest",
		ConfirmVmShutdown:  true,
	})
	if !errors.As(err, &connectErr) || connectErr.Code() != connect.CodeFailedPrecondition {
		t.Fatalf("expected FailedPrecondition with bad digest, got %v", err)
	}

	watchCtx, watchCancel := context.WithCancel(context.Background())
	defer watchCancel()
	events := store.SubscribeNodeUpgrade(watchCtx)

	resp, err := mgr.StartUpgrade(context.Background(), &arkv1.StartNodeUpgradeRequest{
		Name:               "ark-node-01",
		TargetTalosVersion: "v1.9.2",
		PlanDigest:         plan.PlanDigest,
		ConfirmVmShutdown:  true,
	})
	if err != nil {
		t.Fatalf("StartUpgrade: %v", err)
	}
	mgr.Wait(resp.UpgradeId)

	var seenPhases []arkv1.UpgradePhase
	drain := true
	for drain {
		select {
		case ev := <-events:
			seenPhases = append(seenPhases, ev.Event.Phase)
			if ev.Event.Phase == arkv1.UpgradePhase_UPGRADE_PHASE_DONE {
				drain = false
			}
		case <-time.After(time.Second):
			drain = false
		}
	}
	if len(seenPhases) == 0 || seenPhases[len(seenPhases)-1] != arkv1.UpgradePhase_UPGRADE_PHASE_DONE {
		t.Fatalf("expected DONE phase in watch stream, got %v", seenPhases)
	}

	node, _ := store.GetNode("ark-node-01")
	if node.TalosVersion != "v1.9.2" || node.ActiveSlot != "B" {
		t.Fatalf("unexpected node state after upgrade: %+v", node)
	}

	_ = rec.Close()
	runUpgradeConform(t, tracePath)
}

func TestNodeUpgradeConformRollbackOnHealthFail(t *testing.T) {
	tmpDir := t.TempDir()
	tracePath := filepath.Join(tmpDir, "upgrade_rollback.ndjson")
	rec, err := trace.NewFileRecorder(tracePath)
	if err != nil {
		t.Fatalf("NewFileRecorder: %v", err)
	}

	store := seedUpgradeTestStore()
	mgr := NewManager(store, nil, rec)
	mgr.SetStepDelay(2 * time.Millisecond)
	mgr.SetHealthChecker(func(_ context.Context, _, _ string) bool {
		return false
	})

	plan, err := mgr.PlanUpgrade("ark-node-01", "v1.9.2")
	if err != nil {
		t.Fatalf("PlanUpgrade: %v", err)
	}

	watchCtx, watchCancel := context.WithCancel(context.Background())
	defer watchCancel()
	events := store.SubscribeNodeUpgrade(watchCtx)

	resp, err := mgr.StartUpgrade(context.Background(), &arkv1.StartNodeUpgradeRequest{
		Name:               "ark-node-01",
		TargetTalosVersion: "v1.9.2",
		PlanDigest:         plan.PlanDigest,
		ConfirmVmShutdown:  true,
	})
	if err != nil {
		t.Fatalf("StartUpgrade: %v", err)
	}
	mgr.Wait(resp.UpgradeId)

	var rolledBack bool
	drain := true
	for drain {
		select {
		case ev := <-events:
			if ev.Event.Phase == arkv1.UpgradePhase_UPGRADE_PHASE_ROLLED_BACK && ev.Event.BootloaderRolledBack {
				rolledBack = true
				drain = false
			}
		case <-time.After(time.Second):
			drain = false
		}
	}
	if !rolledBack {
		t.Fatalf("expected ROLLED_BACK watch event with BootloaderRolledBack=true")
	}

	node, _ := store.GetNode("ark-node-01")
	if node.ActiveSlot != "A" {
		t.Fatalf("expected slot rolled back to A, got %s", node.ActiveSlot)
	}

	_ = rec.Close()
	runUpgradeConform(t, tracePath)
}
