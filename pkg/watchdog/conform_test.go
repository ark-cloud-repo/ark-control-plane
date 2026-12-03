package watchdog

import (
	"context"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	"github.com/ark-cloud-os/ark-control-plane/pkg/gitengine"
	"github.com/ark-cloud-os/ark-control-plane/pkg/trace"
	"github.com/ark-cloud-os/ark-control-plane/pkg/validator"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
)

func runEverystateConform(t *testing.T, cfgRel, tlaRel, tracePath string) {
	t.Helper()
	cmd := exec.Command("everystate", "conform", "-config", cfgRel, "-trace", tracePath, tlaRel)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("everystate conform failed: %v\n%s", err, string(out))
	}
}

func TestWatchdogConformLifecycle(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	tracePath := filepath.Join(tmpDir, "watchdog.ndjson")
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
	wd := NewWatchdog(store, eng, val, rec)

	if err := wd.RecordInitialState(); err != nil {
		t.Fatalf("RecordInitialState: %v", err)
	}

	r1Op := TrackedOp{
		TenantID: "prod-core",
		Kind:     arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
		Name:     "r1",
		Actor:    "admin@ark",
		SourceIP: "127.0.0.1",
		Spec: map[string]any{
			"id": "r1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
			"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.51"}},
		},
	}
	if err := wd.StartCreate(ctx, "r1", "10.20.1.51", r1Op); err != nil {
		t.Fatalf("StartCreate r1: %v", err)
	}
	if err := wd.PassPreFlight(ctx, "r1"); err != nil {
		t.Fatalf("PassPreFlight r1: %v", err)
	}
	if _, _, err := wd.PassDryRunAndCommit(ctx, "r1"); err != nil {
		t.Fatalf("PassDryRunAndCommit r1: %v", err)
	}
	if err := wd.ImportProgressHeartbeat(ctx, "r1"); err != nil {
		t.Fatalf("ImportProgressHeartbeat r1: %v", err)
	}
	if err := wd.ProvisionSucceeds(ctx, "r1"); err != nil {
		t.Fatalf("ProvisionSucceeds r1: %v", err)
	}

	r1UpdateOp := r1Op
	r1UpdateOp.Spec = map[string]any{
		"id": "r1", "vcpu": 4, "memory_mib": 4096, "image_ref": "ubuntu:24.04",
		"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.51"}},
	}
	if err := wd.StartUpdate(ctx, "r1", r1UpdateOp); err != nil {
		t.Fatalf("StartUpdate r1: %v", err)
	}
	if err := wd.PassPreFlight(ctx, "r1"); err != nil {
		t.Fatalf("PassPreFlight r1 update: %v", err)
	}
	if _, _, err := wd.PassDryRunAndCommit(ctx, "r1"); err != nil {
		t.Fatalf("PassDryRunAndCommit r1 update: %v", err)
	}
	if err := wd.FatalFailureTriggersRevert(ctx, "r1"); err != nil {
		t.Fatalf("FatalFailureTriggersRevert r1: %v", err)
	}
	if _, _, err := wd.CompleteSafeRollback(ctx, "r1"); err != nil {
		t.Fatalf("CompleteSafeRollback r1: %v", err)
	}
	if owner, locked := store.HasIP("10.20.1.51"); !locked || owner != "r1" {
		t.Fatalf("expected IP 10.20.1.51 retained by r1 after update rollback, got locked=%v owner=%s", locked, owner)
	}

	r2Op := TrackedOp{
		TenantID: "prod-core",
		Kind:     arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
		Name:     "r2",
		Actor:    "admin@ark",
		SourceIP: "127.0.0.1",
		Spec: map[string]any{
			"id": "r2", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
			"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.52"}},
		},
	}
	if err := wd.StartCreate(ctx, "r2", "10.20.1.52", r2Op); err != nil {
		t.Fatalf("StartCreate r2: %v", err)
	}
	if err := wd.PassPreFlight(ctx, "r2"); err != nil {
		t.Fatalf("PassPreFlight r2: %v", err)
	}
	if _, _, err := wd.PassDryRunAndCommit(ctx, "r2"); err != nil {
		t.Fatalf("PassDryRunAndCommit r2: %v", err)
	}
	if err := wd.FatalFailureTriggersRevert(ctx, "r2"); err != nil {
		t.Fatalf("FatalFailureTriggersRevert r2: %v", err)
	}
	if _, _, err := wd.CompleteSafeRollback(ctx, "r2"); err != nil {
		t.Fatalf("CompleteSafeRollback r2: %v", err)
	}
	if _, locked := store.HasIP("10.20.1.52"); locked {
		t.Fatalf("expected IP 10.20.1.52 released after create rollback")
	}

	_ = rec.Close()
	runEverystateConform(
		t,
		"../../../ark-planning/specs/tla/GitOpsWatchdog.cfg",
		"../../../ark-planning/specs/tla/GitOpsWatchdog.tla",
		tracePath,
	)
}

func TestWatchdogConformRejectAndDegraded(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	tracePath := filepath.Join(tmpDir, "watchdog_degraded.ndjson")
	rec, err := trace.NewFileRecorder(tracePath)
	if err != nil {
		t.Fatalf("NewFileRecorder: %v", err)
	}
	t.Cleanup(func() { _ = rec.Close() })

	store := cache.NewStore(true)
	wd := NewWatchdog(store, nil, nil, rec)
	if err := wd.RecordInitialState(); err != nil {
		t.Fatalf("RecordInitialState: %v", err)
	}

	if err := wd.StartCreate(ctx, "r1", "10.20.1.60", TrackedOp{Name: "r1"}); err != nil {
		t.Fatalf("StartCreate r1: %v", err)
	}
	if err := wd.FailDryRun(ctx, "r1"); err != nil {
		t.Fatalf("FailDryRun r1: %v", err)
	}
	if _, locked := store.HasIP("10.20.1.60"); locked {
		t.Fatalf("expected IP 10.20.1.60 freed on FailDryRun")
	}

	if err := wd.StartCreate(ctx, "r2", "10.20.1.60", TrackedOp{Name: "r2"}); err != nil {
		t.Fatalf("StartCreate r2 reusing freed IP: %v", err)
	}
	if err := wd.PassPreFlight(ctx, "r2"); err != nil {
		t.Fatalf("PassPreFlight r2: %v", err)
	}
	if _, _, err := wd.PassDryRunAndCommit(ctx, "r2"); err != nil {
		t.Fatalf("PassDryRunAndCommit r2: %v", err)
	}
	if err := wd.TransientPullError(ctx, "r2"); err != nil {
		t.Fatalf("TransientPullError r2: %v", err)
	}

	_ = rec.Close()
	runEverystateConform(
		t,
		"../../../ark-planning/specs/tla/GitOpsWatchdog.cfg",
		"../../../ark-planning/specs/tla/GitOpsWatchdog.tla",
		tracePath,
	)
}
