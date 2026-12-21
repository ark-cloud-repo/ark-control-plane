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

func TestReconcileStoreActivityStatusesFromGitConfirmedRefsOnly(t *testing.T) {
	ctx := context.Background()
	eng, err := gitengine.OpenBare(filepath.Join(t.TempDir(), "state.git"), gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("OpenBare: %v", err)
	}
	st := cache.NewStore(true)

	commitBatch := func(batchID, name string, payload []byte) string {
		t.Helper()
		ev, rev, _, cErr := eng.CommitWithLeaseCheck(
			ctx, "admin@ark", "127.0.0.1", cache.DefaultTenant, "",
			"Batch "+batchID,
			arkv1.ActivityStatus_ACTIVITY_STATUS_RECONCILING, "", nil, nil,
			func(_ string, _ map[string][]byte, _ func(string) string) (*gitengine.LeaseCommitResult, error) {
				return &gitengine.LeaseCommitResult{
					Ops: []gitengine.BundleOp{{
						Path:    "tenants/" + cache.DefaultTenant + "/subnets/" + name + ".yaml",
						Content: []byte("kind: Subnet\nmetadata:\n  name: " + name + "\n"),
					}},
					Actions:        []*arkv1.ActionItem{{TargetKind: "Subnet", TargetName: name, StateLabel: "Reconciling"}},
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

	rawNormal, _ := json.Marshal(PendingBatchRecord{BatchID: "b-settled", Phase: "Monitoring"})
	revSettled := commitBatch("b-settled", "sub-1", rawNormal)

	rawPending, _ := json.Marshal(PendingBatchRecord{BatchID: "b-pending", Phase: "Monitoring"})
	revPending := commitBatch("b-pending", "sub-2", rawPending)

	revOrigRollback := "rev-orig-rb"
	st.RecordActivity(&arkv1.ActivityEvent{
		Id:         "ev-orig-rb",
		TenantId:   cache.DefaultTenant,
		RevisionId: revOrigRollback,
		Status:     arkv1.ActivityStatus_ACTIVITY_STATUS_RECONCILING,
		Actions:    []*arkv1.ActionItem{{TargetName: "sub-3", StateLabel: "Reconciling"}},
	})
	rawRollback, _ := json.Marshal(PendingBatchRecord{BatchID: "b-reverted", Phase: "RollingBackRuntime", CommitRevID: revOrigRollback})
	revRollbackCommit := commitBatch("b-reverted", "sub-3", rawRollback)

	revCorrupt := commitBatch("b-corrupt", "sub-4", []byte(`{"phase":123}`))

	if err := eng.MarkPendingBatchSettled("b-settled"); err != nil {
		t.Fatalf("MarkPendingBatchSettled: %v", err)
	}
	if err := eng.MarkPendingBatchReverted("b-reverted"); err != nil {
		t.Fatalf("MarkPendingBatchReverted: %v", err)
	}
	if err := eng.MarkPendingBatchSettled("b-corrupt"); err != nil {
		t.Fatalf("MarkPendingBatchSettled corrupt: %v", err)
	}

	changed := ReconcileStoreActivityStatusesFromGit(eng, st)
	if changed != 2 {
		t.Fatalf("expected 2 activities updated (settled + original reverted), got %d", changed)
	}
	byRev := map[string]arkv1.ActivityStatus{}
	for _, ev := range st.ListActivities(cache.DefaultTenant, "", arkv1.ActionType_ACTION_TYPE_UNSPECIFIED, 20) {
		byRev[ev.RevisionId] = ev.Status
	}
	if byRev[revSettled] != arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED {
		t.Fatalf("expected settled batch APPLIED, got %v", byRev[revSettled])
	}
	if byRev[revPending] != arkv1.ActivityStatus_ACTIVITY_STATUS_RECONCILING {
		t.Fatalf("expected pending batch to remain RECONCILING, got %v", byRev[revPending])
	}
	if byRev[revOrigRollback] != arkv1.ActivityStatus_ACTIVITY_STATUS_AUTO_REVERTED {
		t.Fatalf("expected original rollback revision AUTO_REVERTED, got %v", byRev[revOrigRollback])
	}
	if byRev[revRollbackCommit] != arkv1.ActivityStatus_ACTIVITY_STATUS_RECONCILING {
		t.Fatalf("expected rollback commit rev not mistaken for original, got %v", byRev[revRollbackCommit])
	}
	if byRev[revCorrupt] != arkv1.ActivityStatus_ACTIVITY_STATUS_RECONCILING {
		t.Fatalf("expected corrupt payload batch to remain RECONCILING, got %v", byRev[revCorrupt])
	}
}

func TestObserveMemberCutoverPublishesAutoReverted(t *testing.T) {
	ctx := context.Background()
	eng, err := gitengine.OpenBare(filepath.Join(t.TempDir(), "state.git"), gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("OpenBare: %v", err)
	}
	st := cache.NewStore(true)
	subCh := st.SubscribeActivities(ctx)

	st.RecordActivity(&arkv1.ActivityEvent{
		Id:         "ev-rb",
		TenantId:   cache.DefaultTenant,
		RevisionId: "rev-rb-1",
		Status:     arkv1.ActivityStatus_ACTIVITY_STATUS_RECONCILING,
		Actions:    []*arkv1.ActionItem{{TargetName: "vm-rb", StateLabel: "Reconciling"}},
	})
	<-subCh

	bw := NewBatchWatchdog(st, eng, nil, nil)
	if _, _, _, err := eng.CommitWithLeaseCheck(ctx, "admin@ark", "127.0.0.1", cache.DefaultTenant, "", "seed", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil,
		func(_ string, _ map[string][]byte, _ func(string) string) (*gitengine.LeaseCommitResult, error) {
			return &gitengine.LeaseCommitResult{Ops: []gitengine.BundleOp{{Path: "tenants/.gitkeep", Content: nil}}}, nil
		}); err != nil {
		t.Fatalf("seed commit: %v", err)
	}
	bw.runtime["b-rb"] = &RuntimeBatchState{
		Phase: "RollingBackRuntime",
		Record: PendingBatchRecord{
			BatchID:     "b-rb",
			CommitRevID: "rev-rb-1",
			TenantID:    cache.DefaultTenant,
			Phase:       "RollingBackRuntime",
			Members: []BatchMember{{
				OperationID: "op-1",
				TenantID:    cache.DefaultTenant,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				Name:        "vm-rb",
				Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
			}},
		},
	}

	if err := bw.ObserveMemberCutoverOrStop(ctx, "b-rb", "op-1", cache.DefaultTenant, arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "vm-rb"); err != nil {
		t.Fatalf("ObserveMemberCutoverOrStop: %v", err)
	}
	msg := <-subCh
	if msg.GetEvent().GetStatus() != arkv1.ActivityStatus_ACTIVITY_STATUS_AUTO_REVERTED {
		t.Fatalf("expected AUTO_REVERTED published to activity subscriber, got %v", msg.GetEvent().GetStatus())
	}
}
