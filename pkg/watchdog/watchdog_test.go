package watchdog

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/ark-cloud-os/ark-control-plane/pkg/adapters"
	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	"github.com/ark-cloud-os/ark-control-plane/pkg/gitengine"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
)

func TestCompleteSafeRollbackRejectsTenantOwnershipMismatchBeforeGitCommit(t *testing.T) {
	ctx := context.Background()
	vpcPath := "tenants/prod-core/vpc/priv/manifest.yaml"
	podPath := "tenants/prod-core/pod/priv/manifest.yaml"
	pluginPath := "tenants/prod-core/plugin/ext-dns-dhcp/manifest.yaml"
	goodOwnerYAML := []byte("apiVersion: kubeovn.io/v1\nkind: Vpc\nmetadata:\n  name: priv\n  annotations:\n    ark.cloud/tenant: prod-core\nspec:\n  cidr_block: 10.90.0.0/16\n")
	goodPodYAML, err := adapters.BuildPodYAML("prod-core", "priv", map[string]any{"vcpu": 1, "memory_mib": 512, "image_ref": "nginx:1.25"})
	if err != nil {
		t.Fatalf("BuildPodYAML: %v", err)
	}
	goodVMYAML, err := adapters.BuildVirtualMachineYAML("prod-core", "priv", map[string]any{"vcpu": 1, "memory_mib": 512, "image_ref": "ubuntu:24.04"})
	if err != nil {
		t.Fatalf("BuildVirtualMachineYAML: %v", err)
	}
	goodPluginPriorYAML, err := adapters.BuildPluginYAML("prod-core", "ext-dns-dhcp", map[string]any{"status": "ACTIVE"})
	if err != nil {
		t.Fatalf("BuildPluginYAML prior: %v", err)
	}
	goodPluginCurYAML, err := adapters.BuildPluginYAML("prod-core", "ext-dns-dhcp", map[string]any{"status": "DISABLED"})
	if err != nil {
		t.Fatalf("BuildPluginYAML cur: %v", err)
	}
	badSingleDoc := []byte("apiVersion: kubeovn.io/v1\nkind: Vpc\nmetadata:\n  name: priv\n  annotations:\n    ark.cloud/tenant: tenant-b\nspec:\n  cidr_block: 10.90.0.0/16\n")
	badMultiDoc := append(append([]byte{}, goodOwnerYAML...), []byte("---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: rogue\n  namespace: tenant-b\n")...)
	badTrailingDoc := append(append([]byte{}, goodOwnerYAML...), []byte("---\n: [broken\n")...)
	badNamespaceYAML := []byte("apiVersion: v1\nkind: Namespace\nmetadata:\n  name: tenant-b\n")
	badPluginPodYAML := []byte("apiVersion: v1\nkind: Pod\nmetadata:\n  name: priv\n  namespace: ark-system\n  annotations:\n    ark.cloud/kind: Plugin\n")
	dupVpcProdYAML := []byte("apiVersion: kubeovn.io/v1\nkind: Vpc\nmetadata:\n  name: priv\n  namespace: prod-core\nspec:\n  cidr_block: 10.90.0.0/16\n")
	dupVpcTenantBYAML := []byte("apiVersion: kubeovn.io/v1\nkind: Vpc\nmetadata:\n  name: priv\n  namespace: tenant-b\nspec:\n  cidr_block: 10.91.0.0/16\n")
	dupPodTenantBYAML := []byte("apiVersion: v1\nkind: Pod\nmetadata:\n  name: priv\n  namespace: tenant-b\nspec:\n  vcpu: 1\n  memory_mib: 512\n  image_ref: nginx:1.25\n")
	vmPath := "tenants/prod-core/virtual-machine/priv/manifest.yaml"
	vpcTenantBPath := "tenants/tenant-b/vpc/priv/manifest.yaml"
	podTenantBPath := "tenants/tenant-b/pod/priv/manifest.yaml"

	for _, tc := range []struct {
		name         string
		manifestPath string
		goodYAML     []byte
		kind         arkv1.ResourceKind
		priorYAML    []byte
		priorOps     []gitengine.BundleOp
		deletePath   string
	}{
		{name: "single-doc tenant mismatch", manifestPath: vpcPath, goodYAML: goodOwnerYAML, kind: arkv1.ResourceKind_RESOURCE_KIND_VPC, priorYAML: badSingleDoc},
		{name: "second-doc tenant-b configmap", manifestPath: vpcPath, goodYAML: goodOwnerYAML, kind: arkv1.ResourceKind_RESOURCE_KIND_VPC, priorYAML: badMultiDoc},
		{name: "malformed trailing document", manifestPath: vpcPath, goodYAML: goodOwnerYAML, kind: arkv1.ResourceKind_RESOURCE_KIND_VPC, priorYAML: badTrailingDoc},
		{name: "namespace kind contradicting vpc path", manifestPath: vpcPath, goodYAML: goodOwnerYAML, kind: arkv1.ResourceKind_RESOURCE_KIND_VPC, priorYAML: badNamespaceYAML},
		{name: "pod with plugin annotation at vpc path", manifestPath: vpcPath, goodYAML: goodOwnerYAML, kind: arkv1.ResourceKind_RESOURCE_KIND_VPC, priorYAML: badPluginPodYAML},
		{name: "pod with plugin annotation at pod path", manifestPath: podPath, goodYAML: goodPodYAML, kind: arkv1.ResourceKind_RESOURCE_KIND_POD, priorYAML: badPluginPodYAML},
		{
			name:       "duplicate vpc id via name fallback across tenants",
			kind:       arkv1.ResourceKind_RESOURCE_KIND_VPC,
			priorOps:   []gitengine.BundleOp{{Path: vpcPath, Content: dupVpcProdYAML}, {Path: vpcTenantBPath, Content: dupVpcTenantBYAML}},
			deletePath: vpcTenantBPath,
		},
		{
			name:       "duplicate workload id vm and pod across tenants",
			kind:       arkv1.ResourceKind_RESOURCE_KIND_POD,
			priorOps:   []gitengine.BundleOp{{Path: vmPath, Content: goodVMYAML}, {Path: podTenantBPath, Content: dupPodTenantBYAML}},
			deletePath: podTenantBPath,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			eng, err := gitengine.OpenBare(filepath.Join(t.TempDir(), "state.git"), gitengine.NewMutexLease())
			if err != nil {
				t.Fatalf("OpenBare: %v", err)
			}
			store := cache.NewStore(false)
			wd := NewWatchdog(store, eng, nil, nil)

			commit1Ops := tc.priorOps
			if len(commit1Ops) == 0 {
				commit1Ops = []gitengine.BundleOp{{Path: tc.manifestPath, Content: tc.priorYAML}}
			}
			_, prevRev, err := eng.CommitBundle(
				ctx,
				"admin@ark",
				"127.0.0.1",
				"prod-core",
				"Prior invalid commit",
				arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED,
				"",
				&arkv1.ValidationTiming{PreflightUs: 10, DryRunMs: 1, ReconcileMs: 1},
				nil,
				commit1Ops,
			)
			if err != nil {
				t.Fatalf("CommitBundle: %v", err)
			}

			_, curRev, _, err := eng.CommitWithLeaseCheck(
				ctx,
				"admin@ark",
				"127.0.0.1",
				"prod-core",
				prevRev.Id,
				"Current good owner commit",
				arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED,
				"",
				&arkv1.ValidationTiming{PreflightUs: 10, DryRunMs: 1, ReconcileMs: 1},
				nil,
				func(_ string, _ map[string][]byte, _ func(string) string) (*gitengine.LeaseCommitResult, error) {
					ops := []gitengine.BundleOp{{Path: tc.manifestPath, Content: tc.goodYAML}}
					if tc.deletePath != "" {
						ops = []gitengine.BundleOp{{Path: tc.deletePath, Delete: true}}
					}
					return &gitengine.LeaseCommitResult{
						Ops:            ops,
						PendingBatchID: "batch-pending-wd",
						PendingBatch:   json.RawMessage(`{"batch_id":"batch-pending-wd"}`),
					}, nil
				},
			)
			if err != nil {
				t.Fatalf("CommitWithLeaseCheck: %v", err)
			}

			treeBefore, err := eng.CurrentTreeFiles()
			if err != nil {
				t.Fatalf("CurrentTreeFiles before: %v", err)
			}
			if err := store.SyncFromGitTree(treeBefore, curRev); err != nil {
				t.Fatalf("SyncFromGitTree: %v", err)
			}
			headBefore, err := eng.HeadRevision()
			if err != nil {
				t.Fatalf("HeadRevision before: %v", err)
			}
			pendingBefore, err := eng.ListUnsettledPendingBatches()
			if err != nil || len(pendingBefore) != 1 {
				t.Fatalf("ListUnsettledPendingBatches before = %+v, err=%v", pendingBefore, err)
			}
			actsBefore := store.ListActivities("", "", 0, 100)

			wd.entries["priv"] = &fsmEntry{
				RequestState:  "Applying",
				CommittedOp:   "Update",
				CommittedSpec: 1,
				ClusterState:  "Running",
				WatchdogState: "Restoring",
				TraceID:       "r1",
				Op: TrackedOp{
					TenantID:  "prod-core",
					Kind:      tc.kind,
					Name:      "priv",
					Actor:     "admin@ark",
					SourceIP:  "127.0.0.1",
					PrevRevID: prevRev.Id,
					CommitRev: curRev.Id,
				},
			}

			if _, _, err := wd.CompleteSafeRollback(ctx, "priv"); err == nil {
				t.Fatal("expected CompleteSafeRollback to reject invalid tree before Git commit")
			}

			headAfter, err := eng.HeadRevision()
			if err != nil {
				t.Fatalf("HeadRevision after: %v", err)
			}
			if headAfter != headBefore {
				t.Fatalf("CompleteSafeRollback moved Git HEAD on rejected rollback: before=%s after=%s", headBefore, headAfter)
			}
			treeAfter, err := eng.CurrentTreeFiles()
			if err != nil {
				t.Fatalf("CurrentTreeFiles after: %v", err)
			}
			if len(treeAfter) != len(treeBefore) {
				t.Fatalf("CompleteSafeRollback mutated Git tree file count: before=%d after=%d", len(treeBefore), len(treeAfter))
			}
			for k, v := range treeBefore {
				if afterV, ok := treeAfter[k]; !ok || !bytes.Equal(v, afterV) {
					t.Fatalf("CompleteSafeRollback mutated Git tree entry %q", k)
				}
			}
			pendingAfter, err := eng.ListUnsettledPendingBatches()
			if err != nil || len(pendingAfter) != 1 || pendingAfter[0].BatchID != "batch-pending-wd" {
				t.Fatalf("CompleteSafeRollback altered pending batches on rejected rollback: %+v, err=%v", pendingAfter, err)
			}
			if tc.kind == arkv1.ResourceKind_RESOURCE_KIND_POD {
				if wl, ok := store.GetWorkload("prod-core", "priv"); !ok || wl.TenantId != "prod-core" {
					t.Fatalf("expected prod-core priv workload preserved in cache, got ok=%v wl=%+v", ok, wl)
				}
				if _, leaked := store.GetWorkload("tenant-b", "priv"); leaked {
					t.Fatal("rejected rollback leaked tenant-b workload into cache")
				}
			} else {
				if vpc, ok := store.GetVpc("prod-core", "priv"); !ok || vpc.TenantId != "prod-core" {
					t.Fatalf("expected prod-core priv VPC preserved in cache, got ok=%v vpc=%+v", ok, vpc)
				}
				if _, leaked := store.GetVpc("tenant-b", "priv"); leaked {
					t.Fatal("rejected rollback leaked tenant-b VPC into cache")
				}
			}
			if actsAfter := store.ListActivities("", "", 0, 100); len(actsAfter) != len(actsBefore) {
				t.Fatalf("CompleteSafeRollback recorded activity on rejected rollback: before=%d after=%d", len(actsBefore), len(actsAfter))
			}
		})
	}

	t.Run("single-doc with explicit end marker allowed", func(t *testing.T) {
		eng, err := gitengine.OpenBare(filepath.Join(t.TempDir(), "state.git"), gitengine.NewMutexLease())
		if err != nil {
			t.Fatalf("OpenBare: %v", err)
		}
		store := cache.NewStore(false)
		wd := NewWatchdog(store, eng, nil, nil)

		priorWithEndMarker := append(append([]byte{}, goodOwnerYAML...), []byte("...\n")...)
		_, prevRev, err := eng.CommitBundle(
			ctx,
			"admin@ark",
			"127.0.0.1",
			"prod-core",
			"Prior valid commit with end marker",
			arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED,
			"",
			&arkv1.ValidationTiming{PreflightUs: 10, DryRunMs: 1, ReconcileMs: 1},
			nil,
			[]gitengine.BundleOp{{Path: vpcPath, Content: priorWithEndMarker}},
		)
		if err != nil {
			t.Fatalf("CommitBundle: %v", err)
		}
		_, curRev, err := eng.CommitBundle(
			ctx,
			"admin@ark",
			"127.0.0.1",
			"prod-core",
			"Update commit",
			arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED,
			"",
			&arkv1.ValidationTiming{PreflightUs: 10, DryRunMs: 1, ReconcileMs: 1},
			nil,
			[]gitengine.BundleOp{{Path: vpcPath, Content: goodOwnerYAML}},
		)
		if err != nil {
			t.Fatalf("CommitBundle 2: %v", err)
		}
		treeBefore, _ := eng.CurrentTreeFiles()
		if err := store.SyncFromGitTree(treeBefore, curRev); err != nil {
			t.Fatalf("SyncFromGitTree: %v", err)
		}
		wd.entries["priv"] = &fsmEntry{
			RequestState:  "Applying",
			CommittedOp:   "Update",
			CommittedSpec: 1,
			ClusterState:  "Running",
			WatchdogState: "Restoring",
			TraceID:       "r1",
			Op: TrackedOp{
				TenantID:  "prod-core",
				Kind:      arkv1.ResourceKind_RESOURCE_KIND_VPC,
				Name:      "priv",
				Actor:     "admin@ark",
				SourceIP:  "127.0.0.1",
				PrevRevID: prevRev.Id,
				CommitRev: curRev.Id,
			},
		}
		if _, rev, rbErr := wd.CompleteSafeRollback(ctx, "priv"); rbErr != nil || rev == nil || rev.Id == "" {
			t.Fatalf("expected CompleteSafeRollback with single-doc end marker to succeed, got rev=%+v err=%v", rev, rbErr)
		}
		if vpc, ok := store.GetVpc("prod-core", "priv"); !ok || vpc.TenantId != "prod-core" {
			t.Fatalf("expected prod-core priv VPC after end marker rollback, got ok=%v vpc=%+v", ok, vpc)
		}
		treeAfter, _ := eng.CurrentTreeFiles()
		if !bytes.Equal(treeAfter[vpcPath], priorWithEndMarker) {
			t.Fatalf("expected restored tree to preserve priorWithEndMarker")
		}
	})

	t.Run("valid plugin configmap control allowed", func(t *testing.T) {
		eng, err := gitengine.OpenBare(filepath.Join(t.TempDir(), "state.git"), gitengine.NewMutexLease())
		if err != nil {
			t.Fatalf("OpenBare: %v", err)
		}
		store := cache.NewStore(false)
		wd := NewWatchdog(store, eng, nil, nil)

		_, prevRev, err := eng.CommitBundle(
			ctx,
			"admin@ark",
			"127.0.0.1",
			"prod-core",
			"Prior plugin",
			arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED,
			"",
			&arkv1.ValidationTiming{PreflightUs: 10, DryRunMs: 1, ReconcileMs: 1},
			nil,
			[]gitengine.BundleOp{{Path: pluginPath, Content: goodPluginPriorYAML}},
		)
		if err != nil {
			t.Fatalf("CommitBundle: %v", err)
		}
		_, curRev, err := eng.CommitBundle(
			ctx,
			"admin@ark",
			"127.0.0.1",
			"prod-core",
			"Disable plugin",
			arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED,
			"",
			&arkv1.ValidationTiming{PreflightUs: 10, DryRunMs: 1, ReconcileMs: 1},
			nil,
			[]gitengine.BundleOp{{Path: pluginPath, Content: goodPluginCurYAML}},
		)
		if err != nil {
			t.Fatalf("CommitBundle 2: %v", err)
		}
		treeBefore, _ := eng.CurrentTreeFiles()
		if err := store.SyncFromGitTree(treeBefore, curRev); err != nil {
			t.Fatalf("SyncFromGitTree: %v", err)
		}
		wd.entries["ext-dns-dhcp"] = &fsmEntry{
			RequestState:  "Applying",
			CommittedOp:   "Update",
			CommittedSpec: 1,
			ClusterState:  "Running",
			WatchdogState: "Restoring",
			TraceID:       "r1",
			Op: TrackedOp{
				TenantID:  "prod-core",
				Kind:      arkv1.ResourceKind_RESOURCE_KIND_PLUGIN,
				Name:      "ext-dns-dhcp",
				Actor:     "admin@ark",
				SourceIP:  "127.0.0.1",
				PrevRevID: prevRev.Id,
				CommitRev: curRev.Id,
			},
		}
		if _, rev, rbErr := wd.CompleteSafeRollback(ctx, "ext-dns-dhcp"); rbErr != nil || rev == nil || rev.Id == "" {
			t.Fatalf("expected CompleteSafeRollback for BuildPluginYAML control to succeed, got rev=%+v err=%v", rev, rbErr)
		}
		treeAfter, _ := eng.CurrentTreeFiles()
		if !bytes.Equal(treeAfter[pluginPath], goodPluginPriorYAML) {
			t.Fatalf("expected restored tree to preserve goodPluginPriorYAML")
		}
	})
}
