package watchdog

import (
	"bytes"
	"context"
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	"github.com/ark-cloud-os/ark-control-plane/pkg/gitengine"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
)

func TestCompleteSafeRollbackRejectsTenantOwnershipMismatchBeforeGitCommit(t *testing.T) {
	ctx := context.Background()
	manifestPath := "tenants/prod-core/vpc/priv/manifest.yaml"
	goodOwnerYAML := []byte("apiVersion: kubeovn.io/v1\nkind: Vpc\nmetadata:\n  name: priv\n  annotations:\n    ark.cloud/tenant: prod-core\nspec:\n  cidr_block: 10.90.0.0/16\n")
	badSingleDoc := []byte("apiVersion: kubeovn.io/v1\nkind: Vpc\nmetadata:\n  name: priv\n  annotations:\n    ark.cloud/tenant: tenant-b\nspec:\n  cidr_block: 10.90.0.0/16\n")
	badMultiDoc := append(append([]byte{}, goodOwnerYAML...), []byte("---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: rogue\n  namespace: tenant-b\n")...)
	badTrailingDoc := append(append([]byte{}, goodOwnerYAML...), []byte("---\n: [broken\n")...)

	for _, tc := range []struct {
		name      string
		priorYAML []byte
	}{
		{name: "single-doc tenant mismatch", priorYAML: badSingleDoc},
		{name: "second-doc tenant-b configmap", priorYAML: badMultiDoc},
		{name: "malformed trailing document", priorYAML: badTrailingDoc},
	} {
		t.Run(tc.name, func(t *testing.T) {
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
				"Prior invalid commit",
				arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED,
				"",
				&arkv1.ValidationTiming{PreflightUs: 10, DryRunMs: 1, ReconcileMs: 1},
				nil,
				[]gitengine.BundleOp{{Path: manifestPath, Content: tc.priorYAML}},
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
					return &gitengine.LeaseCommitResult{
						Ops:            []gitengine.BundleOp{{Path: manifestPath, Content: goodOwnerYAML}},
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
			if vpc, ok := store.GetVpc("prod-core", "priv"); !ok || vpc.TenantId != "prod-core" {
				t.Fatalf("expected prod-core priv VPC preserved in cache, got ok=%v vpc=%+v", ok, vpc)
			}
			if _, leaked := store.GetVpc("tenant-b", "priv"); leaked {
				t.Fatal("rejected rollback leaked tenant-b VPC into cache")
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
			[]gitengine.BundleOp{{Path: manifestPath, Content: priorWithEndMarker}},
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
			[]gitengine.BundleOp{{Path: manifestPath, Content: goodOwnerYAML}},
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
		if !bytes.Equal(treeAfter[manifestPath], priorWithEndMarker) {
			t.Fatalf("expected restored tree to preserve priorWithEndMarker")
		}
	})
}
