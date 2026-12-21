package server

import (
	"context"
	"path/filepath"
	"strconv"
	"testing"

	"connectrpc.com/connect"
	"github.com/ark-cloud-os/ark-control-plane/pkg/adapters"
	"github.com/ark-cloud-os/ark-control-plane/pkg/auth"
	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	"github.com/ark-cloud-os/ark-control-plane/pkg/gitengine"
	"github.com/ark-cloud-os/ark-control-plane/pkg/validator"
	"github.com/ark-cloud-os/ark-control-plane/pkg/watchdog"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
)

func newV053TestServices(t *testing.T) (*services, *cache.Store, *gitengine.Engine, context.Context) {
	t.Helper()
	ctx := auth.WithIdentity(context.Background(), auth.Identity{Actor: "admin", Groups: []string{"system:masters"}})
	eng, err := gitengine.OpenBare(filepath.Join(t.TempDir(), "state.git"), gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("OpenBare: %v", err)
	}
	st := cache.NewStore(true)
	st.UpsertNode(&arkv1.Node{
		Name:           "ark-lab-01",
		Ready:          true,
		CpuCores:       8,
		MemoryTotalMib: 16384,
		Roles: []arkv1.NodeRole{
			arkv1.NodeRole_NODE_ROLE_CONTROLLER,
			arkv1.NodeRole_NODE_ROLE_NETWORK_GW,
			arkv1.NodeRole_NODE_ROLE_STORAGE,
			arkv1.NodeRole_NODE_ROLE_COMPUTE,
		},
	})
	val := validator.NewValidator(st, nil)
	bw := watchdog.NewBatchWatchdog(st, eng, val, nil)
	bw.SetStandaloneAutoSettle(true)
	svc := &services{
		store:         st,
		engine:        eng,
		validator:     val,
		batchWatchdog: bw,
	}
	return svc, st, eng, ctx
}

func seedV053SubnetAndVM(t *testing.T, ctx context.Context, st *cache.Store, eng *gitengine.Engine, vmName string) {
	t.Helper()
	subYAML, err := adapters.BuildSubnetYAML(cache.DefaultTenant, "sub-1", map[string]any{
		"id":         "sub-1",
		"vpc_id":     "ovn-cluster",
		"cidr_block": "10.20.88.0/24",
		"gateway_ip": "10.20.88.1",
		"vlan_id":    88,
	})
	if err != nil {
		t.Fatalf("BuildSubnetYAML: %v", err)
	}
	subPath, _ := adapters.ManifestPath(cache.DefaultTenant, arkv1.ResourceKind_RESOURCE_KIND_SUBNET, "sub-1")
	vmYAML, err := adapters.BuildVirtualMachineYAML(cache.DefaultTenant, vmName, map[string]any{
		"id":         vmName,
		"vcpu":       1,
		"memory_mib": 256,
		"image_ref":  "quay.io/kubevirt/cirros-container-disk-demo:latest",
		"nics": []any{
			map[string]any{"nic_name": "eth0", "subnet_id": "sub-1", "ip_address": "10.20.88.10"},
		},
	})
	if err != nil {
		t.Fatalf("BuildVirtualMachineYAML: %v", err)
	}
	vmPath, _ := adapters.ManifestPath(cache.DefaultTenant, arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, vmName)
	if _, _, err := eng.CommitBundle(ctx, "admin", "127.0.0.1", cache.DefaultTenant, "seed", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil, []gitengine.BundleOp{
		{Path: subPath, Content: subYAML},
		{Path: vmPath, Content: vmYAML},
	}); err != nil {
		t.Fatalf("CommitBundle seed: %v", err)
	}
	st.UpsertVpc(&arkv1.Vpc{Id: "ovn-cluster", TenantId: cache.DefaultTenant, Name: "ovn-cluster", CidrBlock: "10.20.0.0/16", Synced: true})
	st.UpsertSubnetWithManaged(&arkv1.Subnet{
		Id:        "sub-1",
		TenantId:  cache.DefaultTenant,
		VpcId:     "ovn-cluster",
		Name:      "sub-1",
		CidrBlock: "10.20.88.0/24",
		GatewayIp: "10.20.88.1",
		VlanId:    88,
		Synced:    true,
	}, true)
	st.UpsertWorkload(&arkv1.Workload{
		Id:       vmName,
		TenantId: cache.DefaultTenant,
		Name:     vmName,
		Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_VM,
		Status:   arkv1.WorkloadStatus_WORKLOAD_STATUS_RUNNING,
		Spec: &arkv1.WorkloadSpec{
			Vcpu:      1,
			MemoryMib: 256,
			Nics:      []*arkv1.NetworkAttachment{{NicName: "eth0", SubnetId: "sub-1", IpAddress: "10.20.88.10"}},
		},
	})
}

func TestPowerActionWorkloadRecordsAppliedActivity(t *testing.T) {
	svc, st, eng, ctx := newV053TestServices(t)
	seedV053SubnetAndVM(t, ctx, st, eng, "vm-pwr")

	resp, err := svc.PowerActionWorkload(ctx, connect.NewRequest(&arkv1.PowerActionWorkloadRequest{
		TenantId: cache.DefaultTenant,
		Id:       "vm-pwr",
		Action:   arkv1.PowerAction_POWER_ACTION_STOP,
	}))
	if err != nil {
		t.Fatalf("PowerActionWorkload STOP: %v", err)
	}
	actID := resp.Msg.Receipt.ActivityId
	acts := st.ListActivities(cache.DefaultTenant, "", arkv1.ActionType_ACTION_TYPE_UNSPECIFIED, 10)
	found := false
	for _, ev := range acts {
		if ev.Id == actID {
			found = true
			if ev.Status != arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED {
				t.Fatalf("expected ACTIVITY_STATUS_APPLIED, got %v", ev.Status)
			}
			if len(ev.Actions) == 0 || ev.Actions[0].StateLabel != "Synced" {
				t.Fatalf("expected StateLabel Synced, got %+v", ev.Actions)
			}
		}
	}
	if !found {
		t.Fatalf("activity %s not found in store", actID)
	}
}

func TestDeleteWorkloadCascadeDeletesFloatingIPAndAllowsReattach(t *testing.T) {
	svc, st, eng, ctx := newV053TestServices(t)
	seedV053SubnetAndVM(t, ctx, st, eng, "vm-fip-1")

	if _, err := svc.AttachFloatingIp(ctx, connect.NewRequest(&arkv1.AttachFloatingIpRequest{
		TenantId:   cache.DefaultTenant,
		WorkloadId: "vm-fip-1",
		NicName:    "eth0",
		FloatingIp: "203.0.113.88",
	})); err != nil {
		t.Fatalf("AttachFloatingIp initial: %v", err)
	}

	if _, err := svc.DeleteWorkload(ctx, connect.NewRequest(&arkv1.DeleteWorkloadRequest{
		TenantId: cache.DefaultTenant,
		Id:       "vm-fip-1",
	})); err != nil {
		t.Fatalf("DeleteWorkload: %v", err)
	}

	fipPath, _ := adapters.ManifestPath(cache.DefaultTenant, arkv1.ResourceKind_RESOURCE_KIND_FLOATING_IP, "203.0.113.88")
	files, err := eng.CurrentTreeFiles()
	if err != nil {
		t.Fatalf("CurrentTreeFiles: %v", err)
	}
	if _, exists := files[fipPath]; exists {
		t.Fatalf("expected FloatingIP manifest %s deleted with workload", fipPath)
	}
	if owner, locked := st.HasIP("203.0.113.88"); locked {
		t.Fatalf("expected 203.0.113.88 released from IPAM, still locked by %q", owner)
	}

	seedV053SubnetAndVM(t, ctx, st, eng, "vm-fip-2")
	if _, err := svc.AttachFloatingIp(ctx, connect.NewRequest(&arkv1.AttachFloatingIpRequest{
		TenantId:   cache.DefaultTenant,
		WorkloadId: "vm-fip-2",
		NicName:    "eth0",
		FloatingIp: "203.0.113.88",
	})); err != nil {
		t.Fatalf("re-attach FloatingIP after delete failed: %v", err)
	}
}

func TestReleaseFloatingIpOrphanedWorkload(t *testing.T) {
	svc, st, eng, ctx := newV053TestServices(t)
	fipYAML, err := adapters.BuildFloatingIPYAML(cache.DefaultTenant, "203.0.113.99", map[string]any{
		"id":          "203.0.113.99",
		"floating_ip": "203.0.113.99",
		"workload_id": "gone-vm",
		"nic_name":    "eth0",
	})
	if err != nil {
		t.Fatalf("BuildFloatingIPYAML: %v", err)
	}
	fipPath, _ := adapters.ManifestPath(cache.DefaultTenant, arkv1.ResourceKind_RESOURCE_KIND_FLOATING_IP, "203.0.113.99")
	if _, _, err := eng.CommitBundle(ctx, "admin", "127.0.0.1", cache.DefaultTenant, "orphan fip", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil, []gitengine.BundleOp{
		{Path: fipPath, Content: fipYAML},
	}); err != nil {
		t.Fatalf("CommitBundle orphan fip: %v", err)
	}
	if err := st.ReserveIP("203.0.113.99", "gone-vm"); err != nil {
		t.Fatalf("ReserveIP: %v", err)
	}

	if _, err := svc.ReleaseFloatingIp(ctx, connect.NewRequest(&arkv1.ReleaseFloatingIpRequest{
		TenantId:   cache.DefaultTenant,
		WorkloadId: "gone-vm",
		FloatingIp: "203.0.113.99",
	})); err != nil {
		t.Fatalf("ReleaseFloatingIp orphan failed: %v", err)
	}
	files, err := eng.CurrentTreeFiles()
	if err != nil {
		t.Fatalf("CurrentTreeFiles: %v", err)
	}
	if _, exists := files[fipPath]; exists {
		t.Fatalf("expected orphaned FloatingIP %s removed", fipPath)
	}
	if owner, locked := st.HasIP("203.0.113.99"); locked {
		t.Fatalf("expected 203.0.113.99 released from IPAM, still locked by %q", owner)
	}
}

func TestUpdateNodeRolesPersistsSequenceAndSurvivesStaleNodeHeartbeat(t *testing.T) {
	svc, st, eng, ctx := newV053TestServices(t)

	nextRoles := []arkv1.NodeRole{
		arkv1.NodeRole_NODE_ROLE_CONTROLLER,
		arkv1.NodeRole_NODE_ROLE_STORAGE,
		arkv1.NodeRole_NODE_ROLE_COMPUTE,
	}
	if _, err := svc.UpdateNodeRoles(ctx, connect.NewRequest(&arkv1.UpdateNodeRolesRequest{
		Name:  "ark-lab-01",
		Roles: nextRoles,
	})); err != nil {
		t.Fatalf("UpdateNodeRoles: %v", err)
	}

	p, _ := adapters.ManifestPath("system", arkv1.ResourceKind_RESOURCE_KIND_NODE_ROLES, "ark-lab-01")
	files, err := eng.CurrentTreeFiles()
	if err != nil {
		t.Fatalf("CurrentTreeFiles: %v", err)
	}
	doc, err := adapters.ParseManifest(files[p])
	if err != nil {
		t.Fatalf("ParseManifest: %v", err)
	}
	seq, err := strconv.ParseUint(doc.Metadata.Annotations["ark.cloud/update-seq"], 10, 64)
	if err != nil || seq != 1 {
		t.Fatalf("expected update-seq=1, got %q (err=%v)", doc.Metadata.Annotations["ark.cloud/update-seq"], err)
	}

	st.UpsertNodeFromInformer(&arkv1.Node{
		Name:  "ark-lab-01",
		Ready: true,
		Roles: []arkv1.NodeRole{
			arkv1.NodeRole_NODE_ROLE_CONTROLLER,
			arkv1.NodeRole_NODE_ROLE_NETWORK_GW,
			arkv1.NodeRole_NODE_ROLE_STORAGE,
			arkv1.NodeRole_NODE_ROLE_COMPUTE,
		},
	}, 8000, 0)

	got, ok := st.GetNode("ark-lab-01")
	if !ok {
		t.Fatal("ark-lab-01 missing from store")
	}
	for _, r := range got.Roles {
		if r == arkv1.NodeRole_NODE_ROLE_NETWORK_GW {
			t.Fatalf("stale node heartbeat reverted removed NETWORK_GW role: %v", got.Roles)
		}
	}
}
