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

func commitTestBatch(t *testing.T, eng *gitengine.Engine, st *cache.Store, batchID, vmName string, rec PendingBatchRecord) string {
	t.Helper()
	payload, err := json.Marshal(rec)
	if err != nil {
		t.Fatalf("marshal %s: %v", batchID, err)
	}
	ev, rev, _, err := eng.CommitWithLeaseCheck(
		context.Background(), "admin", "127.0.0.1", cache.DefaultTenant, "",
		"Batch "+batchID,
		arkv1.ActivityStatus_ACTIVITY_STATUS_RECONCILING, "", nil, nil,
		func(_ string, _ map[string][]byte, _ func(string) string) (*gitengine.LeaseCommitResult, error) {
			return &gitengine.LeaseCommitResult{
				Ops: []gitengine.BundleOp{{
					Path:    "tenants/" + cache.DefaultTenant + "/virtual-machine/" + vmName + "/manifest.yaml",
					Content: []byte("kind: VirtualMachine\nmetadata:\n  name: " + vmName + "\nspec:\n  batch: " + batchID + "\n"),
				}},
				Actions:        []*arkv1.ActionItem{{TargetKind: "VirtualMachine", TargetName: vmName, StateLabel: "Reconciling"}},
				PendingBatchID: batchID,
				PendingBatch:   payload,
			}, nil
		},
	)
	if err != nil {
		t.Fatalf("CommitWithLeaseCheck(%s): %v", batchID, err)
	}
	st.RecordActivity(ev)
	return rev.Id
}

func assertRevisionActivityApplied(t *testing.T, eng *gitengine.Engine, st *cache.Store, revID string) {
	t.Helper()
	foundStore := false
	for _, ev := range st.ListActivities(cache.DefaultTenant, "", arkv1.ActionType_ACTION_TYPE_UNSPECIFIED, 20) {
		if ev.RevisionId == revID {
			foundStore = true
			if ev.Status != arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED {
				t.Fatalf("expected store activity %s APPLIED, got %v", revID, ev.Status)
			}
		}
	}
	if !foundStore {
		t.Fatalf("missing store activity for rev %s", revID)
	}
	gitActs, err := eng.ListActivities(cache.DefaultTenant, "", arkv1.ActionType_ACTION_TYPE_UNSPECIFIED, 20)
	if err != nil {
		t.Fatalf("eng.ListActivities: %v", err)
	}
	foundGit := false
	for _, ev := range gitActs {
		if ev.RevisionId == revID {
			foundGit = true
			if ev.Status != arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED {
				t.Fatalf("expected git activity %s APPLIED, got %v", revID, ev.Status)
			}
		}
	}
	if !foundGit {
		t.Fatalf("missing git activity for rev %s", revID)
	}
}

func TestOnWorkloadObservedSkipsFatalRollbackWhenNewerDeleteActive(t *testing.T) {
	ctx := context.Background()
	eng, err := gitengine.OpenBare(filepath.Join(t.TempDir(), "state.git"), gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("OpenBare: %v", err)
	}
	st := cache.NewStore(true)
	bw := NewBatchWatchdog(st, eng, nil, nil)

	updRec := PendingBatchRecord{
		BatchID: "b-upd-active-del",
		Phase:   "Monitoring",
		Members: []BatchMember{{
			OperationID: "op-upd",
			TenantID:    cache.DefaultTenant,
			Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
			Name:        "vm-race",
			Action:      arkv1.OperationAction_OPERATION_ACTION_UPDATE,
			IP:          "10.20.89.2",
			PriorIP:     "10.20.88.2",
			PriorYAML:   []byte("apiVersion: ark.cloudos.io/v1\nkind: VirtualMachine\nmetadata:\n  name: vm-race\n  namespace: prod-core\nspec:\n  ip_address: 10.20.88.2\n"),
		}},
	}
	updRev := commitTestBatch(t, eng, st, "b-upd-active-del", "vm-race", updRec)
	updRec.CommitRevID = updRev
	if err := bw.RegisterCommittedBatch(updRec, nil); err != nil {
		t.Fatalf("RegisterCommittedBatch upd: %v", err)
	}

	delRec := PendingBatchRecord{
		BatchID: "b-del-active",
		Phase:   "Monitoring",
		Members: []BatchMember{{
			OperationID:     "op-del",
			TenantID:        cache.DefaultTenant,
			Kind:            arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
			Name:            "vm-race",
			Action:          arkv1.OperationAction_OPERATION_ACTION_DELETE,
			PriorIP:         "10.20.89.2",
			ObservedCutover: true,
		}},
	}
	delRev := commitTestBatch(t, eng, st, "b-del-active", "vm-race", delRec)
	delRec.CommitRevID = delRev
	if err := bw.RegisterCommittedBatch(delRec, nil); err != nil {
		t.Fatalf("RegisterCommittedBatch del: %v", err)
	}

	bw.OnWorkloadObserved(ctx, WorkloadObservation{
		TenantID:     cache.DefaultTenant,
		Name:         "vm-race",
		OwnerID:      "vm-race",
		Kind:         arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
		Status:       arkv1.WorkloadStatus_WORKLOAD_STATUS_DEGRADED,
		StatusDetail: "Failed",
	})

	if _, phase, ok := bw.ActiveBatch("b-upd-active-del"); !ok || phase != "Monitoring" {
		t.Fatalf("expected update batch to stay Monitoring during newer delete teardown, got (%q, %v)", phase, ok)
	}
	if err := bw.SettleBatchReconcileSucceeded(ctx, "b-del-active"); err != nil {
		t.Fatalf("SettleBatchReconcileSucceeded del: %v", err)
	}

	memberKey := memberSupersededKey(updRec.Members[0])
	if !eng.IsPendingBatchMemberSuperseded("b-upd-active-del", memberKey) {
		t.Fatal("expected refs/ark/superseded/* recorded for b-upd-active-del")
	}
	assertRevisionActivityApplied(t, eng, st, updRev)
}

func TestSupersededRollbackConflictAndRestoringBatchesSettleOnDelete(t *testing.T) {
	for _, priorPhase := range []string{"RollbackConflict", "Restoring"} {
		t.Run(priorPhase, func(t *testing.T) {
			ctx := context.Background()
			eng, err := gitengine.OpenBare(filepath.Join(t.TempDir(), "state.git"), gitengine.NewMutexLease())
			if err != nil {
				t.Fatalf("OpenBare: %v", err)
			}
			st := cache.NewStore(true)
			bw := NewBatchWatchdog(st, eng, nil, nil)

			priorID := "b-prior-" + priorPhase
			priorRec := PendingBatchRecord{
				BatchID: priorID,
				Phase:   priorPhase,
				Members: []BatchMember{{
					OperationID: "op-prior",
					TenantID:    cache.DefaultTenant,
					Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
					Name:        "vm-conflict",
					Action:      arkv1.OperationAction_OPERATION_ACTION_UPDATE,
					IP:          "10.20.89.3",
					PriorIP:     "10.20.88.3",
				}},
			}
			priorRev := commitTestBatch(t, eng, st, priorID, "vm-conflict", priorRec)
			priorRec.CommitRevID = priorRev
			if err := bw.RegisterCommittedBatch(priorRec, nil); err != nil {
				t.Fatalf("RegisterCommittedBatch prior: %v", err)
			}

			delRec := PendingBatchRecord{
				BatchID: "b-del-settle",
				Phase:   "Monitoring",
				Members: []BatchMember{{
					OperationID:     "op-del",
					TenantID:        cache.DefaultTenant,
					Kind:            arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
					Name:            "vm-conflict",
					Action:          arkv1.OperationAction_OPERATION_ACTION_DELETE,
					PriorIP:         "10.20.89.3",
					ObservedCutover: true,
				}},
			}
			delRev := commitTestBatch(t, eng, st, "b-del-settle", "vm-conflict", delRec)
			delRec.CommitRevID = delRev
			if err := bw.RegisterCommittedBatch(delRec, nil); err != nil {
				t.Fatalf("RegisterCommittedBatch del: %v", err)
			}

			if err := bw.SettleBatchReconcileSucceeded(ctx, "b-del-settle"); err != nil {
				t.Fatalf("SettleBatchReconcileSucceeded del: %v", err)
			}

			memberKey := memberSupersededKey(priorRec.Members[0])
			if !eng.IsPendingBatchMemberSuperseded(priorID, memberKey) {
				t.Fatalf("expected refs/ark/superseded/* recorded for %s", priorID)
			}
			assertRevisionActivityApplied(t, eng, st, priorRev)
		})
	}
}
