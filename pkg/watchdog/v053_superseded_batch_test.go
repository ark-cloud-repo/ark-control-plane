package watchdog

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	"github.com/ark-cloud-os/ark-control-plane/pkg/gitengine"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
)

func TestSupersededUpdateBatchSettlesToAppliedOnSubsequentDeleteSettle(t *testing.T) {
	ctx := context.Background()
	eng, err := gitengine.OpenBare(filepath.Join(t.TempDir(), "state.git"), gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("OpenBare: %v", err)
	}
	st := cache.NewStore(true)
	bw := NewBatchWatchdog(st, eng, nil, nil)

	commitBatch := func(batchID string, rec PendingBatchRecord) string {
		t.Helper()
		payload, _ := json.Marshal(rec)
		ev, rev, _, cErr := eng.CommitWithLeaseCheck(
			ctx, "admin", "127.0.0.1", cache.DefaultTenant, "",
			"Batch "+batchID,
			arkv1.ActivityStatus_ACTIVITY_STATUS_RECONCILING, "", nil, nil,
			func(_ string, _ map[string][]byte, _ func(string) string) (*gitengine.LeaseCommitResult, error) {
				return &gitengine.LeaseCommitResult{
					Ops: []gitengine.BundleOp{{
						Path:    "tenants/" + cache.DefaultTenant + "/virtual-machine/vm-1/" + batchID + ".yaml",
						Content: []byte("kind: VirtualMachine\nmetadata:\n  name: vm-1\n"),
					}},
					Actions:        []*arkv1.ActionItem{{TargetKind: "VirtualMachine", TargetName: "vm-1", StateLabel: "Reconciling"}},
					PendingBatchID: batchID,
					PendingBatch:   payload,
				}, nil
			},
		)
		if cErr != nil {
			t.Fatalf("CommitWithLeaseCheck(%s): %v", batchID, cErr)
		}
		st.RecordActivity(ev)
		return rev.Id
	}

	updRec := PendingBatchRecord{
		BatchID: "b-rewire",
		Phase:   "Monitoring",
		Members: []BatchMember{{
			OperationID: "op-rewire",
			TenantID:    cache.DefaultTenant,
			Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
			Name:        "vm-1",
			Action:      arkv1.OperationAction_OPERATION_ACTION_UPDATE,
			IP:          "10.20.89.2",
			PriorIP:     "10.20.88.2",
		}},
	}
	updRev := commitBatch("b-rewire", updRec)
	updRec.CommitRevID = updRev
	if err := bw.RegisterCommittedBatch(updRec, nil); err != nil {
		t.Fatalf("RegisterCommittedBatch b-rewire: %v", err)
	}

	delRec := PendingBatchRecord{
		BatchID: "b-delete",
		Phase:   "Monitoring",
		Members: []BatchMember{{
			OperationID:     "op-delete",
			TenantID:        cache.DefaultTenant,
			Kind:            arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
			Name:            "vm-1",
			Action:          arkv1.OperationAction_OPERATION_ACTION_DELETE,
			PriorIP:         "10.20.89.2",
			ObservedCutover: true,
		}},
	}
	delRev := commitBatch("b-delete", delRec)
	delRec.CommitRevID = delRev
	if err := bw.RegisterCommittedBatch(delRec, nil); err != nil {
		t.Fatalf("RegisterCommittedBatch b-delete: %v", err)
	}

	if err := bw.SettleBatchReconcileSucceeded(ctx, "b-delete"); err != nil {
		t.Fatalf("SettleBatchReconcileSucceeded b-delete: %v", err)
	}

	if _, phase, ok := bw.ActiveBatch("b-rewire"); !ok || phase != "Monitoring" {
		t.Fatalf("expected superseded batch to remain Monitoring until recovery, got (%q, %v)", phase, ok)
	}
	unsettled, err := eng.ListUnsettledPendingBatches()
	if err != nil || len(unsettled) != 1 || unsettled[0].BatchID != "b-rewire" {
		t.Fatalf("expected b-rewire unsettled in Git until recovery, got (%+v, %v)", unsettled, err)
	}
	for _, ev := range st.ListActivities(cache.DefaultTenant, "", arkv1.ActionType_ACTION_TYPE_UNSPECIFIED, 10) {
		if ev.RevisionId == updRev {
			if ev.Status != arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED {
				t.Fatalf("expected superseded batch store activity APPLIED, got %v", ev.Status)
			}
		}
	}
	gitActs, err := eng.ListActivities(cache.DefaultTenant, "", arkv1.ActionType_ACTION_TYPE_UNSPECIFIED, 10)
	if err != nil {
		t.Fatalf("eng.ListActivities: %v", err)
	}
	for _, ev := range gitActs {
		if ev.RevisionId == updRev {
			if ev.Status != arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED {
				t.Fatalf("expected superseded batch git activity APPLIED, got %v", ev.Status)
			}
		}
	}
}
