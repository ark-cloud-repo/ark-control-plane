package gitengine

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ark-cloud-os/ark-control-plane/pkg/adapters"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"github.com/go-git/go-git/v5/plumbing"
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

type trackingLease struct {
	acquireErr error
	acquired   int
	released   int
}

func (l *trackingLease) Acquire(context.Context) error {
	if l.acquireErr != nil {
		return l.acquireErr
	}
	l.acquired++
	return nil
}

func (l *trackingLease) Release(context.Context) error {
	l.released++
	return nil
}

func TestEngineWithLeaseAndPathDeletedConverged(t *testing.T) {
	ctx := context.Background()
	lease := &trackingLease{}
	dir := filepath.Join(t.TempDir(), "state.git")
	eng, err := OpenBare(dir, lease)
	if err != nil {
		t.Fatalf("OpenBare: %v", err)
	}

	target := "storage/infra/backends/csi-driver-nfs.yaml"
	other := "storage/infra/pools/local-path.yaml"

	commitOps := func(title string, ops ...BundleOp) string {
		t.Helper()
		_, rev, cErr := eng.CommitBundle(ctx, "sys", "127.0.0.1", "system", title, arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil, ops)
		if cErr != nil {
			t.Fatalf("CommitBundle(%s): %v", title, cErr)
		}
		return rev.Id
	}

	c0 := commitOps("seed", BundleOp{Path: target, Content: []byte("v1\n")}, BundleOp{Path: other, Content: []byte("lp\n")})
	if res, err := eng.IsPathDeletedAndConverged("storage/infra/backends/never.yaml", c0, c0, ""); err != nil || !res.Converged || res.DeletedInGit {
		t.Fatalf("never-existed converged = (%+v, %v), want ({Converged:true DeletedInGit:false}, nil)", res, err)
	}
	if res, err := eng.IsPathDeletedAndConverged(target, c0, c0, ""); err != nil || res.Converged {
		t.Fatalf("present in HEAD = (%+v, %v), want (Converged:false, nil)", res, err)
	}

	c1 := commitOps("del1", BundleOp{Path: target, Delete: true})
	if res, err := eng.IsPathDeletedAndConverged(target, c1, c1, ""); err != nil || !res.Converged || !res.DeletedInGit {
		t.Fatalf("deleted at c1 converged = (%+v, %v), want ({Converged:true DeletedInGit:true}, nil)", res, err)
	}
	if res, err := eng.IsPathDeletedAndConverged(target, c1, c0, ""); err != nil || res.Converged {
		t.Fatalf("ks stale at c0 = (%+v, %v), want (Converged:false, nil)", res, err)
	}
	if res, err := eng.IsPathDeletedAndConverged(target, c1, c1, c0); err != nil || res.Converged {
		t.Fatalf("attempted stale at c0 = (%+v, %v), want (Converged:false, nil)", res, err)
	}
	if res, err := eng.IsPathDeletedAndConverged(target, c1, c1, "deadbeef"); err != nil || res.Converged {
		t.Fatalf("attempted unknown hash = (%+v, %v), want (Converged:false, nil)", res, err)
	}

	c2 := commitOps("readd", BundleOp{Path: target, Content: []byte("v2\n")})
	c3 := commitOps("del2", BundleOp{Path: target, Delete: true})
	c4 := commitOps("desc", BundleOp{Path: other, Content: []byte("lp2\n")})

	if res, err := eng.IsPathDeletedAndConverged(target, c3, c1, ""); err != nil || res.Converged {
		t.Fatalf("ks at pre-readd c1 = (%+v, %v), want (Converged:false, nil)", res, err)
	}
	if res, err := eng.IsPathDeletedAndConverged(target, c3, c3, c2); err != nil || res.Converged {
		t.Fatalf("attempted at readd c2 = (%+v, %v), want (Converged:false, nil)", res, err)
	}
	if res, err := eng.IsPathDeletedAndConverged(target, c3, c3, ""); err != nil || !res.Converged || !res.DeletedInGit {
		t.Fatalf("converged at c3 = (%+v, %v), want ({Converged:true DeletedInGit:true}, nil)", res, err)
	}
	if res, err := eng.IsPathDeletedAndConverged(target, c4, c4, c4); err != nil || !res.Converged || !res.DeletedInGit {
		t.Fatalf("converged at descendant c4 = (%+v, %v), want ({Converged:true DeletedInGit:true}, nil)", res, err)
	}

	sentinel := errors.New("boom")
	if err := eng.WithLease(ctx, func() error { return sentinel }); !errors.Is(err, sentinel) {
		t.Fatalf("WithLease err = %v, want %v", err, sentinel)
	}
	if lease.acquired != 6 || lease.released != 6 {
		t.Fatalf("lease acquired=%d released=%d, want 6/6", lease.acquired, lease.released)
	}

	lease.acquireErr = errors.New("lease busy")
	called := false
	if err := eng.WithLease(ctx, func() error { called = true; return nil }); err == nil || called {
		t.Fatalf("expected WithLease to fail closed without calling fn, err=%v called=%v", err, called)
	}
}

func TestIsPathDeletedAndConvergedPropagatesHistoryErrors(t *testing.T) {
	ctx := context.Background()
	target := "storage/infra/backends/csi-driver-nfs.yaml"
	other := "storage/infra/pools/local-path.yaml"

	t.Run("missing parent commit object returns error", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "state.git")
		eng, err := OpenBare(dir, NewMutexLease())
		if err != nil {
			t.Fatalf("OpenBare: %v", err)
		}
		_, rev0, err := eng.CommitBundle(ctx, "sys", "127.0.0.1", "system", "seed", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil, []BundleOp{
			{Path: target, Content: []byte("v1\n")},
		})
		if err != nil {
			t.Fatalf("seed: %v", err)
		}
		_, rev1, err := eng.CommitBundle(ctx, "sys", "127.0.0.1", "system", "delete", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil, []BundleOp{
			{Path: target, Delete: true},
			{Path: other, Content: []byte("lp\n")},
		})
		if err != nil {
			t.Fatalf("delete: %v", err)
		}
		objPath := filepath.Join(dir, "objects", rev0.Id[:2], rev0.Id[2:])
		if err := os.Remove(objPath); err != nil {
			t.Fatalf("remove parent commit object %s: %v", objPath, err)
		}
		res, err := eng.IsPathDeletedAndConverged(target, rev1.Id, rev1.Id, rev1.Id)
		if err == nil || res.Converged {
			t.Fatalf("expected history error and Converged=false, got (%+v, %v)", res, err)
		}
	})

	t.Run("missing parent tree object returns error", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "state.git")
		eng, err := OpenBare(dir, NewMutexLease())
		if err != nil {
			t.Fatalf("OpenBare: %v", err)
		}
		_, rev0, err := eng.CommitBundle(ctx, "sys", "127.0.0.1", "system", "seed", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil, []BundleOp{
			{Path: target, Content: []byte("v1\n")},
		})
		if err != nil {
			t.Fatalf("seed: %v", err)
		}
		parentCommit, err := eng.repo.CommitObject(plumbing.NewHash(rev0.Id))
		if err != nil {
			t.Fatalf("CommitObject: %v", err)
		}
		treeHash := parentCommit.TreeHash.String()
		_, rev1, err := eng.CommitBundle(ctx, "sys", "127.0.0.1", "system", "delete", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil, []BundleOp{
			{Path: target, Delete: true},
			{Path: other, Content: []byte("lp\n")},
		})
		if err != nil {
			t.Fatalf("delete: %v", err)
		}
		treeObjPath := filepath.Join(dir, "objects", treeHash[:2], treeHash[2:])
		if err := os.Remove(treeObjPath); err != nil {
			t.Fatalf("remove parent tree object %s: %v", treeObjPath, err)
		}
		res, err := eng.IsPathDeletedAndConverged(target, rev1.Id, rev1.Id, rev1.Id)
		if err == nil || res.Converged {
			t.Fatalf("expected tree error and Converged=false, got (%+v, %v)", res, err)
		}
	})
}
