package cache

import (
	"context"
	"testing"

	"github.com/ark-cloud-os/ark-control-plane/pkg/adapters"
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
	st.RecordActivity(&arkv1.ActivityEvent{
		Id:         "ev-reverted",
		TenantId:   DefaultTenant,
		RevisionId: "rev-3",
		Status:     arkv1.ActivityStatus_ACTIVITY_STATUS_RECONCILING,
		Actions:    []*arkv1.ActionItem{{TargetName: "vm-c", StateLabel: "Reconciling"}},
	})
	<-ch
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

	if !st.UpdateActivityStatusByRevision("rev-3", arkv1.ActivityStatus_ACTIVITY_STATUS_AUTO_REVERTED, "Auto-Reverted") {
		t.Fatal("expected rev-3 activity to revert")
	}
	<-ch
	if st.UpdateActivityStatusByRevision("rev-3", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "Synced") {
		t.Fatal("expected AUTO_REVERTED activity not to be overwritten by APPLIED")
	}

	st.RecordActivity(&arkv1.ActivityEvent{
		Id:         "ev-confirmed-git",
		TenantId:   DefaultTenant,
		RevisionId: "rev-git-ok",
		Status:     arkv1.ActivityStatus_ACTIVITY_STATUS_RECONCILING,
		Actions:    []*arkv1.ActionItem{{TargetName: "sub-a", StateLabel: "Reconciling"}},
	})
	st.RecordActivity(&arkv1.ActivityEvent{
		Id:         "ev-unknown",
		TenantId:   DefaultTenant,
		RevisionId: "rev-unknown",
		Status:     arkv1.ActivityStatus_ACTIVITY_STATUS_RECONCILING,
		Actions:    []*arkv1.ActionItem{{TargetName: "sub-b", StateLabel: "Reconciling"}},
	})
	<-ch
	<-ch

	changed := st.ReconcileResolvedActivityStatuses(map[string]arkv1.ActivityStatus{
		"rev-git-ok": arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED,
	})
	if changed != 1 {
		t.Fatalf("expected 1 git-confirmed activity settled, got %d", changed)
	}
	acts := st.ListActivities(DefaultTenant, "", arkv1.ActionType_ACTION_TYPE_UNSPECIFIED, 10)
	byRev := map[string]arkv1.ActivityStatus{}
	for _, ev := range acts {
		byRev[ev.RevisionId] = ev.Status
	}
	if byRev["rev-git-ok"] != arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED {
		t.Fatalf("expected rev-git-ok APPLIED, got %v", byRev["rev-git-ok"])
	}
	if byRev["rev-2"] != arkv1.ActivityStatus_ACTIVITY_STATUS_RECONCILING {
		t.Fatalf("expected unsettled rev-2 RECONCILING, got %v", byRev["rev-2"])
	}
	if byRev["rev-unknown"] != arkv1.ActivityStatus_ACTIVITY_STATUS_RECONCILING {
		t.Fatalf("expected unknown rev-unknown to remain RECONCILING, got %v", byRev["rev-unknown"])
	}
	if byRev["rev-3"] != arkv1.ActivityStatus_ACTIVITY_STATUS_AUTO_REVERTED {
		t.Fatalf("expected rev-3 to remain AUTO_REVERTED, got %v", byRev["rev-3"])
	}
}

func TestSubnetUpdateSeqRoundTripAndOutOfOrderReject(t *testing.T) {
	y, err := adapters.BuildSubnetYAML(DefaultTenant, "sub-1", map[string]any{
		"id":           "sub-1",
		"vpc_id":       "vpc-1",
		"cidr_block":   "10.20.1.0/24",
		"gateway_ip":   "10.20.1.1",
		"nat_outgoing": true,
		"update_seq":   uint64(22),
	})
	if err != nil {
		t.Fatalf("BuildSubnetYAML: %v", err)
	}

	p1, err := adapters.ManifestPath(DefaultTenant, arkv1.ResourceKind_RESOURCE_KIND_SUBNET, "sub-1")
	if err != nil {
		t.Fatalf("ManifestPath sub-1: %v", err)
	}
	reloaded := NewStore(true)
	if err := reloaded.SyncFromGitTree(map[string][]byte{
		p1: y,
	}, &arkv1.RevisionRef{Id: "rev-22"}); err != nil {
		t.Fatalf("SyncFromGitTree: %v", err)
	}

	reloaded.UpsertSubnetFromInformer(&arkv1.Subnet{
		Id:          "sub-1",
		TenantId:    DefaultTenant,
		Name:        "sub-1",
		NatOutgoing: false,
		Synced:      true,
	}, true, 21)

	got, ok := reloaded.GetSubnet(DefaultTenant, "sub-1")
	if !ok {
		t.Fatal("expected subnet sub-1 after SyncFromGitTree")
	}
	if !got.NatOutgoing {
		t.Fatal("stale informer seq 21 reverted NatOutgoing restored from Git seq 22")
	}

	reloaded.UpsertSubnetWithSeq(&arkv1.Subnet{
		Id:          "sub-1",
		TenantId:    DefaultTenant,
		Name:        "sub-1",
		NatOutgoing: false,
		Synced:      true,
	}, true, 21)
	gotAfterAuth, _ := reloaded.GetSubnet(DefaultTenant, "sub-1")
	if !gotAfterAuth.NatOutgoing {
		t.Fatal("stale authoritative seq 21 overwrote newer Git seq 22")
	}

	reloaded.UpsertSubnetWithSeq(&arkv1.Subnet{
		Id:          "sub-1",
		TenantId:    DefaultTenant,
		Name:        "sub-1",
		NatOutgoing: false,
		Synced:      true,
	}, true, 23)
	got23, _ := reloaded.GetSubnet(DefaultTenant, "sub-1")
	if got23.NatOutgoing {
		t.Fatal("newer authoritative seq 23 should update NatOutgoing to false")
	}

	badYAML, err := adapters.BuildSubnetYAML(DefaultTenant, "sub-bad", map[string]any{
		"id":         "sub-bad",
		"vpc_id":     "vpc-1",
		"cidr_block": "10.20.2.0/24",
		"gateway_ip": "10.20.2.1",
	})
	if err != nil {
		t.Fatalf("BuildSubnetYAML bad: %v", err)
	}
	corrupt := []byte(replaceFirst(string(badYAML), "ark.cloud/resource-id: sub-bad", "ark.cloud/resource-id: sub-bad\n    ark.cloud/update-seq: not-a-number"))
	pBad, _ := adapters.ManifestPath(DefaultTenant, arkv1.ResourceKind_RESOURCE_KIND_SUBNET, "sub-bad")
	if err := NewStore(true).SyncFromGitTree(map[string][]byte{
		pBad: corrupt,
	}, &arkv1.RevisionRef{Id: "rev-bad"}); err == nil {
		t.Fatal("expected SyncFromGitTree to reject invalid ark.cloud/update-seq annotation")
	}
}

func replaceFirst(s, oldStr, newStr string) string {
	for i := 0; i+len(oldStr) <= len(s); i++ {
		if s[i:i+len(oldStr)] == oldStr {
			return s[:i] + newStr + s[i+len(oldStr):]
		}
	}
	return s
}

func TestWorkloadRuntimeIPOverlaySeparatedFromRawSpec(t *testing.T) {
	st := NewStore(true)
	st.UpsertWorkload(&arkv1.Workload{
		Id:       "vm-auto",
		TenantId: DefaultTenant,
		Name:     "vm-auto",
		Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_VM,
		Revision: &arkv1.RevisionRef{Id: "rev-1"},
		Spec: &arkv1.WorkloadSpec{
			Vcpu:      1,
			MemoryMib: 512,
			Nics:      []*arkv1.NetworkAttachment{{NicName: "eth0", SubnetId: "sub-1"}},
		},
	})

	if !st.UpdateWorkloadRuntime(DefaultTenant, "vm-auto", "node-a", map[string]string{"default": "10.20.4.7"}, false) {
		t.Fatal("expected runtime update")
	}
	got, _ := st.GetWorkload(DefaultTenant, "vm-auto")
	if got.NodeName != "node-a" || got.Spec.Nics[0].IpAddress != "10.20.4.7" {
		t.Fatalf("expected runtime overlay 10.20.4.7 on node-a, got node=%q ip=%q", got.NodeName, got.Spec.Nics[0].IpAddress)
	}
	raw, _ := st.GetWorkloadRaw(DefaultTenant, "vm-auto")
	if raw.Spec.Nics[0].IpAddress != "" {
		t.Fatalf("expected raw spec IP empty, got %q", raw.Spec.Nics[0].IpAddress)
	}

	if !st.UpdateWorkloadRuntime(DefaultTenant, "vm-auto", "node-b", map[string]string{"default": "10.20.4.9"}, false) {
		t.Fatal("expected reassigned runtime IP update")
	}
	got2, _ := st.GetWorkload(DefaultTenant, "vm-auto")
	if got2.NodeName != "node-b" || got2.Spec.Nics[0].IpAddress != "10.20.4.9" {
		t.Fatalf("expected updated runtime IP 10.20.4.9, got node=%q ip=%q", got2.NodeName, got2.Spec.Nics[0].IpAddress)
	}

	st.UpsertWorkload(&arkv1.Workload{
		Id:       "vm-auto",
		TenantId: DefaultTenant,
		Name:     "vm-auto",
		Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_VM,
		Revision: &arkv1.RevisionRef{Id: "rev-2"},
		Spec: &arkv1.WorkloadSpec{
			Vcpu:      1,
			MemoryMib: 512,
			Nics:      []*arkv1.NetworkAttachment{{NicName: "eth0", SubnetId: "sub-1", IpAddress: "10.20.4.50"}},
		},
	})
	gotStatic, _ := st.GetWorkload(DefaultTenant, "vm-auto")
	if gotStatic.Spec.Nics[0].IpAddress != "10.20.4.50" {
		t.Fatalf("expected static committed IP 10.20.4.50 to win over runtime overlay, got %q", gotStatic.Spec.Nics[0].IpAddress)
	}

	st.DeleteWorkload("vm-auto")
	st.UpsertWorkload(&arkv1.Workload{
		Id:       "vm-auto",
		TenantId: DefaultTenant,
		Name:     "vm-auto",
		Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_VM,
		Revision: &arkv1.RevisionRef{Id: "rev-3"},
		Spec: &arkv1.WorkloadSpec{
			Vcpu:      1,
			MemoryMib: 512,
			Nics:      []*arkv1.NetworkAttachment{{NicName: "eth0", SubnetId: "sub-1"}},
		},
	})
	recreated, _ := st.GetWorkload(DefaultTenant, "vm-auto")
	if recreated.Spec.Nics[0].IpAddress != "" {
		t.Fatalf("expected runtime IP cleared after DeleteWorkload, got %q", recreated.Spec.Nics[0].IpAddress)
	}
}
