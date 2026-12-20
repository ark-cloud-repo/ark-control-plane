package cache

import (
	"context"
	"testing"

	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
)

func TestActivityStatusSettlementAndStartupReconcile(t *testing.T) {
	st := NewStore(true)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch := st.SubscribeActivities(ctx)

	st.RecordActivity(&arkv1.ActivityEvent{
		Id:         "ev-settled",
		TenantId:   DefaultTenant,
		RevisionId: "rev-1",
		Status:     arkv1.ActivityStatus_ACTIVITY_STATUS_RECONCILING,
		Actions:    []*arkv1.ActionItem{{TargetName: "vm-a", StateLabel: "Reconciling"}},
	})
	st.RecordActivity(&arkv1.ActivityEvent{
		Id:         "ev-pending",
		TenantId:   DefaultTenant,
		RevisionId: "rev-2",
		Status:     arkv1.ActivityStatus_ACTIVITY_STATUS_RECONCILING,
		Actions:    []*arkv1.ActionItem{{TargetName: "vm-b", StateLabel: "Reconciling"}},
	})
	<-ch
	<-ch

	if !st.UpdateActivityStatusByRevision("rev-1", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "Synced") {
		t.Fatal("expected rev-1 activity to update")
	}
	msg := <-ch
	if msg.GetEvent().GetStatus() != arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED {
		t.Fatalf("expected APPLIED status published, got %v", msg.GetEvent().GetStatus())
	}
	if msg.GetEvent().GetActions()[0].GetStateLabel() != "Synced" {
		t.Fatalf("expected Synced state label, got %q", msg.GetEvent().GetActions()[0].GetStateLabel())
	}

	st.RecordActivity(&arkv1.ActivityEvent{
		Id:         "ev-historical",
		TenantId:   DefaultTenant,
		RevisionId: "rev-old",
		Status:     arkv1.ActivityStatus_ACTIVITY_STATUS_RECONCILING,
		Actions:    []*arkv1.ActionItem{{TargetName: "sub-a", StateLabel: "Reconciling"}},
	})
	<-ch

	changed := st.ReconcileSettledActivityStatuses(map[string]bool{"rev-2": true})
	if changed != 1 {
		t.Fatalf("expected 1 historical activity settled, got %d", changed)
	}
	acts := st.ListActivities(DefaultTenant, "", arkv1.ActionType_ACTION_TYPE_UNSPECIFIED, 10)
	byRev := map[string]arkv1.ActivityStatus{}
	for _, ev := range acts {
		byRev[ev.RevisionId] = ev.Status
	}
	if byRev["rev-old"] != arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED {
		t.Fatalf("expected rev-old APPLIED, got %v", byRev["rev-old"])
	}
	if byRev["rev-2"] != arkv1.ActivityStatus_ACTIVITY_STATUS_RECONCILING {
		t.Fatalf("expected unsettled rev-2 RECONCILING, got %v", byRev["rev-2"])
	}
}

func TestSubnetUpdateSeqPreventsStaleInformerRevert(t *testing.T) {
	st := NewStore(true)
	seq1 := st.NextSubnetUpdateSeq("sub-1")
	st.UpsertSubnetWithSeq(&arkv1.Subnet{
		Id:          "sub-1",
		TenantId:    DefaultTenant,
		Name:        "sub-1",
		NatOutgoing: true,
	}, true, seq1)

	seq2 := st.NextSubnetUpdateSeq("sub-1")
	st.UpsertSubnetWithSeq(&arkv1.Subnet{
		Id:          "sub-1",
		TenantId:    DefaultTenant,
		Name:        "sub-1",
		NatOutgoing: false,
	}, true, seq2)

	st.UpsertSubnetFromInformer(&arkv1.Subnet{
		Id:           "sub-1",
		TenantId:     DefaultTenant,
		Name:         "sub-1",
		NatOutgoing:  true,
		AllocatedIps: 3,
		TotalIps:     253,
		Synced:       true,
	}, true, seq1)

	got, ok := st.GetSubnet(DefaultTenant, "sub-1")
	if !ok {
		t.Fatal("expected subnet sub-1")
	}
	if got.NatOutgoing {
		t.Fatal("stale informer event reverted NatOutgoing back to true")
	}
	if got.TotalIps != 253 || !got.Synced {
		t.Fatalf("expected status fields refreshed, got total=%d synced=%v", got.TotalIps, got.Synced)
	}

	seq3 := st.NextSubnetUpdateSeq("sub-1")
	st.UpsertSubnetFromInformer(&arkv1.Subnet{
		Id:          "sub-1",
		TenantId:    DefaultTenant,
		Name:        "sub-1",
		NatOutgoing: true,
		Synced:      true,
	}, true, seq3)
	got2, _ := st.GetSubnet(DefaultTenant, "sub-1")
	if !got2.NatOutgoing {
		t.Fatal("newer informer seq3 should update NatOutgoing to true")
	}
}
