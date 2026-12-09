package gitengine

import (
	"context"
	"errors"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/ark-cloud-os/ark-control-plane/pkg/adapters"
	"github.com/ark-cloud-os/ark-control-plane/pkg/trace"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
)

func runEverystateConformCherryPick(t *testing.T, tracePath string) {
	t.Helper()
	cmd := exec.Command(
		"everystate",
		"conform",
		"-config",
		"../../../ark-planning/specs/tla/CherryPickRestore.cfg",
		"-trace",
		tracePath,
		"../../../ark-planning/specs/tla/CherryPickRestore.tla",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("everystate conform failed: %v\n%s", err, string(out))
	}
}

func TestCherryPickRestoreConformAndUnrelatedVMUntouched(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	tracePath := filepath.Join(tmpDir, "cherrypick.ndjson")
	rec, err := trace.NewFileRecorder(tracePath)
	if err != nil {
		t.Fatalf("NewFileRecorder: %v", err)
	}
	t.Cleanup(func() { _ = rec.Close() })

	eng, err := NewMemory(NewMutexLease())
	if err != nil {
		t.Fatalf("NewMemory: %v", err)
	}

	emit := func(action string, params any, state map[string]any) {
		if err := rec.Record(trace.Observation{Action: action, Params: params, State: state}); err != nil {
			t.Fatalf("record trace: %v", err)
		}
	}

	emit("", nil, map[string]any{
		"rev":            0,
		"commitCount":    0,
		"cpPhase":        "Idle",
		"gitLease":       "Free",
		"ipLock":         map[string]string{"ip1": "Free", "ip2": "Free"},
		"desiredPresent": map[string]bool{"r1": false, "r2": false},
		"desiredIP":      map[string]string{"r1": "None", "r2": "None"},
		"desiredSpec":    map[string]int{"r1": 0, "r2": 0},
		"liveState":      map[string]string{"r1": "Absent", "r2": "Absent"},
		"liveIP":         map[string]string{"r1": "None", "r2": "None"},
		"liveSpec":       map[string]int{"r1": 0, "r2": 0},
	})

	r1Path, _ := adapters.ManifestPath("prod-core", arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "r1")
	r1SpecV1, _ := adapters.BuildVirtualMachineYAML("prod-core", "r1", map[string]any{
		"id": "r1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
		"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "sub-prod", "ip_address": "10.20.1.11"}},
	})
	_, rev1, err := eng.CommitBundle(ctx, "admin@ark", "127.0.0.1", "prod-core", "Create r1", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil, []BundleOp{{Path: r1Path, Content: r1SpecV1}})
	if err != nil {
		t.Fatalf("CommitBundle r1: %v", err)
	}
	emit("LiveCreate", []any{"r1", "ip1", 1}, map[string]any{
		"rev":            1,
		"commitCount":    1,
		"desiredPresent": map[string]bool{"r1": true, "r2": false},
		"desiredIP":      map[string]string{"r1": "ip1", "r2": "None"},
		"desiredSpec":    map[string]int{"r1": 1, "r2": 0},
		"liveState":      map[string]string{"r1": "Running", "r2": "Absent"},
		"liveIP":         map[string]string{"r1": "ip1", "r2": "None"},
		"liveSpec":       map[string]int{"r1": 1, "r2": 0},
		"ipLock":         map[string]string{"ip1": "r1", "ip2": "Free"},
	})

	r2Path, _ := adapters.ManifestPath("prod-core", arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "r2")
	r2Spec, _ := adapters.BuildVirtualMachineYAML("prod-core", "r2", map[string]any{
		"id": "r2", "vcpu": 4, "memory_mib": 4096, "image_ref": "ubuntu:24.04",
		"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "sub-prod", "ip_address": "10.20.1.12"}},
	})
	if _, _, err := eng.CommitBundle(ctx, "admin@ark", "127.0.0.1", "prod-core", "Create r2", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil, []BundleOp{{Path: r2Path, Content: r2Spec}}); err != nil {
		t.Fatalf("CommitBundle r2: %v", err)
	}
	emit("LiveCreate", []any{"r2", "ip2", 1}, map[string]any{
		"rev":            2,
		"commitCount":    2,
		"desiredPresent": map[string]bool{"r1": true, "r2": true},
		"desiredIP":      map[string]string{"r1": "ip1", "r2": "ip2"},
		"desiredSpec":    map[string]int{"r1": 1, "r2": 1},
		"liveState":      map[string]string{"r1": "Running", "r2": "Running"},
		"liveIP":         map[string]string{"r1": "ip1", "r2": "ip2"},
		"liveSpec":       map[string]int{"r1": 1, "r2": 1},
		"ipLock":         map[string]string{"ip1": "r1", "ip2": "r2"},
	})

	r1SpecV2, _ := adapters.BuildVirtualMachineYAML("prod-core", "r1", map[string]any{
		"id": "r1", "vcpu": 8, "memory_mib": 8192, "image_ref": "ubuntu:24.04",
		"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "sub-prod", "ip_address": "10.20.1.11"}},
	})
	_, rev3, err := eng.CommitBundle(ctx, "admin@ark", "127.0.0.1", "prod-core", "Resize r1", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil, []BundleOp{{Path: r1Path, Content: r1SpecV2}})
	if err != nil {
		t.Fatalf("CommitBundle r1 v2: %v", err)
	}
	emit("LiveUpdateSpec", []any{"r1", 2}, map[string]any{
		"rev":         3,
		"commitCount": 3,
		"desiredSpec": map[string]int{"r1": 2, "r2": 1},
		"liveSpec":    map[string]int{"r1": 2, "r2": 1},
	})

	meta, err := eng.GetRevisionSnapshotDetailed("prod-core", rev1.Id)
	if err != nil {
		t.Fatalf("GetRevisionSnapshotDetailed: %v", err)
	}
	if len(meta.Resources) != 1 || meta.Resources[0].DiffVsHead != arkv1.SnapshotDiffState_SNAPSHOT_DIFF_STATE_MODIFIED_SINCE {
		t.Fatalf("expected MODIFIED_SINCE for r1 at rev1, got %+v", meta.Resources)
	}
	emit("ScrubRevisionSnapshot", []any{1, "r1"}, map[string]any{
		"cpPhase":       "Scrubbed",
		"cpSnapRev":     1,
		"cpBaseHead":    -1,
		"cpTarget":      "r1",
		"cpDesiredIP":   "ip1",
		"cpDesiredSpec": 1,
	})

	snapRaw, _, _, err := eng.ExtractResourceAtRevision("prod-core", rev1.Id, arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "r1")
	if err != nil {
		t.Fatalf("ExtractResourceAtRevision: %v", err)
	}
	emit("SimulateCherryPickPass", nil, map[string]any{
		"cpPhase":    "SimulatedPass",
		"cpBaseHead": 3,
	})

	if _, _, err := eng.CommitSingleResourceForward(ctx, "admin@ark", "127.0.0.1", "prod-core", "wrong-head-sha", arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "r1", snapRaw, "Stale check", nil, nil); !errors.Is(err, ErrStaleHeadRevision) {
		t.Fatalf("expected ErrStaleHeadRevision, got %v", err)
	}

	emit("AcquireCherryPickLockAndLease", nil, map[string]any{
		"cpPhase":  "LeaseHeld",
		"gitLease": "CherryPicker",
		"ipLock":   map[string]string{"ip1": "r1", "ip2": "r2"},
	})

	if _, _, err := eng.CommitSingleResourceForward(ctx, "admin@ark", "127.0.0.1", "prod-core", rev3.Id, arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "r1", snapRaw, "Cherry-pick r1", nil, nil); err != nil {
		t.Fatalf("CommitSingleResourceForward: %v", err)
	}
	emit("CommitCherryPickUnderLease", nil, map[string]any{
		"rev":            4,
		"commitCount":    4,
		"cpCommitRev":    4,
		"cpPhase":        "CommittedUnwatched",
		"gitLease":       "Free",
		"desiredPresent": map[string]bool{"r1": true, "r2": true},
		"desiredIP":      map[string]string{"r1": "ip1", "r2": "ip2"},
		"desiredSpec":    map[string]int{"r1": 1, "r2": 1},
		"liveState":      map[string]string{"r1": "Running", "r2": "Running"},
		"liveIP":         map[string]string{"r1": "ip1", "r2": "ip2"},
		"liveSpec":       map[string]int{"r1": 2, "r2": 1},
	})
	emit("RegisterCherryPickWatchdog", nil, map[string]any{
		"cpPhase": "Reconciling",
	})

	treeFiles, err := eng.CurrentTreeFiles()
	if err != nil {
		t.Fatalf("CurrentTreeFiles: %v", err)
	}
	if string(treeFiles[r2Path]) != string(r2Spec) {
		t.Fatal("unrelated running VM r2 manifest was modified during cherry-pick")
	}
	if string(treeFiles[r1Path]) != string(r1SpecV1) {
		t.Fatal("r1 manifest was not restored to rev1 spec")
	}

	emit("ObserveCherryPickCutover", nil, map[string]any{
		"cpPhase":   "Completed",
		"liveState": map[string]string{"r1": "Running", "r2": "Running"},
		"liveIP":    map[string]string{"r1": "ip1", "r2": "ip2"},
		"liveSpec":  map[string]int{"r1": 1, "r2": 1},
		"ipLock":    map[string]string{"ip1": "r1", "ip2": "r2"},
	})

	_ = rec.Close()
	runEverystateConformCherryPick(t, tracePath)
}
