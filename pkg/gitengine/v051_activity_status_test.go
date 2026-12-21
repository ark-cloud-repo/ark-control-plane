package gitengine

import (
	"context"
	"path/filepath"
	"testing"

	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
)

func TestActivityStatusResolvedFromBatchRefs(t *testing.T) {
	ctx := context.Background()
	eng, err := OpenBare(filepath.Join(t.TempDir(), "state.git"), NewMutexLease())
	if err != nil {
		t.Fatalf("OpenBare: %v", err)
	}

	commitPending := func(batchID, name string) *arkv1.ActivityEvent {
		t.Helper()
		ev, _, _, cErr := eng.CommitWithLeaseCheck(
			ctx,
			"admin@ark",
			"127.0.0.1",
			"prod-core",
			"",
			"Create "+name,
			arkv1.ActivityStatus_ACTIVITY_STATUS_RECONCILING,
			"",
			nil,
			nil,
			func(_ string, _ map[string][]byte, _ func(string) string) (*LeaseCommitResult, error) {
				return &LeaseCommitResult{
					Ops: []BundleOp{{
						Path:    "tenants/prod-core/subnets/" + name + ".yaml",
						Content: []byte("kind: Subnet\nmetadata:\n  name: " + name + "\n"),
					}},
					Actions: []*arkv1.ActionItem{{
						ActionType: arkv1.ActionType_ACTION_TYPE_CREATE_NETWORK,
						TargetKind: "Subnet",
						TargetName: name,
						StateLabel: "Reconciling",
					}},
					PendingBatchID: batchID,
					PendingBatch:   []byte(`{"batch_id":"` + batchID + `"}`),
				}, nil
			},
		)
		if cErr != nil {
			t.Fatalf("CommitWithLeaseCheck(%s): %v", batchID, cErr)
		}
		return ev
	}

	evSettle := commitPending("tx-settle-1", "sub-a")
	evRevert := commitPending("tx-revert-1", "sub-b")

	before, err := eng.GetActivity("prod-core", evSettle.Id)
	if err != nil {
		t.Fatalf("GetActivity before settle: %v", err)
	}
	if before.Status != arkv1.ActivityStatus_ACTIVITY_STATUS_RECONCILING {
		t.Fatalf("expected RECONCILING before settle, got %v", before.Status)
	}

	if err := eng.MarkPendingBatchSettled("tx-settle-1"); err != nil {
		t.Fatalf("MarkPendingBatchSettled: %v", err)
	}
	if err := eng.MarkPendingBatchReverted("tx-revert-1"); err != nil {
		t.Fatalf("MarkPendingBatchReverted: %v", err)
	}

	gotSettle, err := eng.GetActivity("prod-core", evSettle.Id)
	if err != nil {
		t.Fatalf("GetActivity after settle: %v", err)
	}
	if gotSettle.Status != arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED || gotSettle.Actions[0].StateLabel != "Synced" {
		t.Fatalf("expected APPLIED/Synced, got %v/%q", gotSettle.Status, gotSettle.Actions[0].StateLabel)
	}

	gotRevert, err := eng.GetActivity("prod-core", evRevert.Id)
	if err != nil {
		t.Fatalf("GetActivity after revert: %v", err)
	}
	if gotRevert.Status != arkv1.ActivityStatus_ACTIVITY_STATUS_AUTO_REVERTED || gotRevert.Actions[0].StateLabel != "Auto-Reverted" {
		t.Fatalf("expected AUTO_REVERTED/Auto-Reverted, got %v/%q", gotRevert.Status, gotRevert.Actions[0].StateLabel)
	}

	list, err := eng.ListActivities("prod-core", "", arkv1.ActionType_ACTION_TYPE_UNSPECIFIED, 10)
	if err != nil {
		t.Fatalf("ListActivities: %v", err)
	}
	byID := map[string]*arkv1.ActivityEvent{}
	for _, ev := range list {
		byID[ev.Id] = ev
	}
	if byID[evSettle.Id].Status != arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED {
		t.Fatalf("ListActivities settle mismatch: %v", byID[evSettle.Id].Status)
	}
	if byID[evRevert.Id].Status != arkv1.ActivityStatus_ACTIVITY_STATUS_AUTO_REVERTED {
		t.Fatalf("ListActivities revert mismatch: %v", byID[evRevert.Id].Status)
	}
}
