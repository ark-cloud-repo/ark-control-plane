package gitengine

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ark-cloud-os/ark-control-plane/pkg/adapters"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
)

func TestEngineCommitRollbackSnapshotAndHTTP(t *testing.T) {
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "state.git")
	eng, err := OpenBare(dir, NewMutexLease())
	if err != nil {
		t.Fatalf("OpenBare: %v", err)
	}

	mirrored := make(chan string, 4)
	eng.SetMirrorFunc(func(_ context.Context, revID string) error {
		mirrored <- revID
		return nil
	})

	vpcPath, _ := adapters.ManifestPath("prod-core", arkv1.ResourceKind_RESOURCE_KIND_VPC, "prod-vpc")
	vpcYAML, _ := adapters.BuildVpcYAML("prod-core", "prod-vpc", map[string]any{
		"id": "prod-vpc", "cidr_block": "10.20.0.0/16", "router_name": "prod-router", "vni": 1001, "mtu": 1450,
	})
	ev1, rev1, err := eng.CommitBundle(
		ctx, "admin@ark", "10.0.0.5", "prod-core",
		"Create prod-vpc",
		arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "",
		&arkv1.ValidationTiming{PreflightUs: 100, DryRunMs: 5, ReconcileMs: 2},
		[]*arkv1.ActionItem{{
			ActionType: arkv1.ActionType_ACTION_TYPE_CREATE_NETWORK,
			BadgeLabel: "CREATE VPC",
			TargetKind: "Vpc",
			TargetName: "prod-vpc",
			Summary:    "Created prod-vpc",
			StateLabel: "Synced",
		}},
		[]BundleOp{{Path: vpcPath, Content: vpcYAML}},
	)
	if err != nil {
		t.Fatalf("CommitBundle 1: %v", err)
	}
	if rev1.GetId() == "" || ev1.GetId() == "" {
		t.Fatalf("expected non-empty revision and activity ID")
	}

	select {
	case mRev := <-mirrored:
		if mRev != rev1.Id {
			t.Fatalf("mirror rev = %s, want %s", mRev, rev1.Id)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for MirrorFunc")
	}

	vmPath, _ := adapters.ManifestPath("prod-core", arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "web-01")
	vmYAML, _ := adapters.BuildVirtualMachineYAML("prod-core", "web-01", map[string]any{
		"id": "web-01", "vcpu": 2, "memory_mib": 4096, "vpc_id": "prod-vpc", "subnet_id": "subnet-app", "node_name": "ark-node-01",
	})
	ev2, _, err := eng.CommitBundle(
		ctx, "alice@ark", "10.0.0.6", "prod-core",
		"Create web-01",
		arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "",
		&arkv1.ValidationTiming{PreflightUs: 120, DryRunMs: 8, ReconcileMs: 3},
		[]*arkv1.ActionItem{{
			ActionType: arkv1.ActionType_ACTION_TYPE_CREATE_VM,
			BadgeLabel: "CREATE VM",
			TargetKind: "VirtualMachine",
			TargetName: "web-01",
			Summary:    "Created web-01",
			StateLabel: "Running",
		}},
		[]BundleOp{{Path: vmPath, Content: vmYAML}},
	)
	if err != nil {
		t.Fatalf("CommitBundle 2: %v", err)
	}

	acts, err := eng.ListActivities("prod-core", "web-01", arkv1.ActionType_ACTION_TYPE_CREATE_VM, 10)
	if err != nil {
		t.Fatalf("ListActivities: %v", err)
	}
	if len(acts) != 1 || acts[0].Id != ev2.Id {
		t.Fatalf("ListActivities got %d items, want ev2", len(acts))
	}

	impact, err := eng.SimulateRollback(ev2.Id)
	if err != nil {
		t.Fatalf("SimulateRollback: %v", err)
	}
	if !impact.SafeDryRunPassed || impact.TargetRevisionId != rev1.Id {
		t.Fatalf("unexpected rollback impact: %+v", impact)
	}
	if len(impact.TeardownEffects) != 1 || !strings.Contains(impact.TeardownEffects[0], "web-01") {
		t.Fatalf("expected teardown effect for web-01, got %v", impact.TeardownEffects)
	}

	rbEv, rbRev, files, err := eng.RollbackToBefore(ctx, "admin@ark", "10.0.0.5", ev2.Id)
	if err != nil {
		t.Fatalf("RollbackToBefore: %v", err)
	}
	if rbEv.Status != arkv1.ActivityStatus_ACTIVITY_STATUS_ROLLED_BACK {
		t.Fatalf("unexpected rollback status: %v", rbEv.Status)
	}
	if _, stillExists := files[vmPath]; stillExists {
		t.Fatalf("expected web-01 manifest to be removed after rollback")
	}

	snapRev, entries, err := eng.GetRevisionSnapshot("prod-core", rbRev.Id)
	if err != nil {
		t.Fatalf("GetRevisionSnapshot: %v", err)
	}
	if snapRev != rbRev.Id || len(entries) != 1 || entries[0].Name != "prod-vpc" {
		t.Fatalf("unexpected snapshot entries: rev=%s entries=%+v", snapRev, entries)
	}

	ts := httptest.NewServer(eng.HTTPHandler())
	defer ts.Close()

	resp, err := http.Get(ts.URL + "/HEAD")
	if err != nil {
		t.Fatalf("GET /HEAD: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /HEAD status = %d", resp.StatusCode)
	}

	respRefs, err := http.Get(ts.URL + "/info/refs?service=git-upload-pack")
	if err != nil {
		t.Fatalf("GET /info/refs: %v", err)
	}
	_ = respRefs.Body.Close()
	if respRefs.StatusCode != http.StatusOK {
		t.Fatalf("GET /info/refs status = %d", respRefs.StatusCode)
	}
}
