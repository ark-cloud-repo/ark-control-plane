package cache

import (
	"reflect"
	"strings"
	"testing"

	"github.com/ark-cloud-os/ark-control-plane/pkg/adapters"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"google.golang.org/protobuf/proto"
)

func TestSyncFromGitTreeTenantOwnershipAndPVCAccessMode(t *testing.T) {
	store := NewStore(false)
	pvcYAML, err := adapters.BuildVolumeYAML("tenant-a", "vol-rwx", map[string]any{
		"pool_name":   "fast",
		"size_gib":    10,
		"access_mode": "RWX",
	})
	if err != nil {
		t.Fatalf("BuildVolumeYAML: %v", err)
	}
	unlabeledVpc := []byte(`apiVersion: kubeovn.io/v1
kind: Vpc
metadata:
  name: priv
spec:
  cidr_block: 10.95.0.0/16
`)
	files := map[string][]byte{
		"tenants/tenant-a/vpc/priv/manifest.yaml":       unlabeledVpc,
		"tenants/tenant-a/volume/vol-rwx/manifest.yaml": pvcYAML,
	}
	if err := store.SyncFromGitTree(files, &arkv1.RevisionRef{Id: "rev-1"}); err != nil {
		t.Fatalf("SyncFromGitTree empty store: %v", err)
	}
	vpc, ok := store.GetVpc("tenant-a", "priv")
	if !ok || vpc.TenantId != "tenant-a" {
		t.Fatalf("expected Vpc priv under tenant-a, got ok=%v vpc=%+v", ok, vpc)
	}
	vol, ok := store.GetVolume("tenant-a", "vol-rwx")
	if !ok || vol.AccessMode != arkv1.VolumeAccessMode_VOLUME_ACCESS_MODE_RWX || vol.PoolName != "fast" || vol.SizeGib != 10 {
		t.Fatalf("expected RWX 10GiB fast volume on empty-store sync, got ok=%v vol=%+v", ok, vol)
	}

	store.UpsertVolume(&arkv1.Volume{
		Id:         "vol-rwx",
		TenantId:   "tenant-a",
		Name:       "vol-rwx",
		PoolName:   "old-pool",
		SizeGib:    5,
		AccessMode: arkv1.VolumeAccessMode_VOLUME_ACCESS_MODE_RWO,
	})
	if err := store.SyncFromGitTree(files, &arkv1.RevisionRef{Id: "rev-2"}); err != nil {
		t.Fatalf("SyncFromGitTree populated store: %v", err)
	}
	volUpdated, ok := store.GetVolume("tenant-a", "vol-rwx")
	if !ok || volUpdated.AccessMode != arkv1.VolumeAccessMode_VOLUME_ACCESS_MODE_RWX || volUpdated.PoolName != "fast" || volUpdated.SizeGib != 10 {
		t.Fatalf("expected existing volume updated to RWX/fast/10GiB, got ok=%v vol=%+v", ok, volUpdated)
	}

	mismatchFiles := map[string][]byte{
		"tenants/tenant-a/volume/vol-rwx/manifest.yaml": pvcYAML,
		"tenants/tenant-a/vpc/priv/manifest.yaml": []byte(`apiVersion: kubeovn.io/v1
kind: Vpc
metadata:
  name: priv
  annotations:
    ark.cloud/tenant: tenant-b
spec:
  cidr_block: 10.95.0.0/16
`),
	}
	if err := store.SyncFromGitTree(mismatchFiles, &arkv1.RevisionRef{Id: "rev-3"}); err == nil {
		t.Fatal("expected SyncFromGitTree to reject tenant-b manifest under tenants/tenant-a/")
	}
	if _, stillVpc := store.GetVpc("tenant-a", "priv"); !stillVpc {
		t.Fatal("rejected SyncFromGitTree wiped existing tenant-a Vpc")
	}

	validVpcEndMarker := append(append([]byte{}, unlabeledVpc...), []byte("...\n")...)
	if err := store.SyncFromGitTree(map[string][]byte{
		"tenants/tenant-a/vpc/priv/manifest.yaml":       validVpcEndMarker,
		"tenants/tenant-a/volume/vol-rwx/manifest.yaml": pvcYAML,
	}, &arkv1.RevisionRef{Id: "rev-end-marker"}); err != nil {
		t.Fatalf("SyncFromGitTree single-doc with end marker: %v", err)
	}

	for _, tc := range []struct {
		name string
		path string
		raw  []byte
	}{
		{
			name: "multi-doc manifest",
			path: "tenants/tenant-a/vpc/priv/manifest.yaml",
			raw:  append(append([]byte{}, unlabeledVpc...), []byte("---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: rogue\n  namespace: tenant-b\n")...),
		},
		{
			name: "malformed trailing document",
			path: "tenants/tenant-a/vpc/priv/manifest.yaml",
			raw:  append(append([]byte{}, unlabeledVpc...), []byte("---\n: [broken\n")...),
		},
		{
			name: "corrupted yaml",
			path: "tenants/tenant-a/vpc/priv/manifest.yaml",
			raw:  []byte("apiVersion: [\nbroken\n"),
		},
		{
			name: "namespace kind at vpc path",
			path: "tenants/prod-core/vpc/priv/manifest.yaml",
			raw:  []byte("apiVersion: v1\nkind: Namespace\nmetadata:\n  name: tenant-b\n"),
		},
		{
			name: "pod with plugin annotation at vpc path",
			path: "tenants/prod-core/vpc/priv/manifest.yaml",
			raw:  []byte("apiVersion: v1\nkind: Pod\nmetadata:\n  name: priv\n  namespace: ark-system\n  annotations:\n    ark.cloud/kind: Plugin\n"),
		},
		{
			name: "pod with plugin annotation at pod path",
			path: "tenants/prod-core/pod/priv/manifest.yaml",
			raw:  []byte("apiVersion: v1\nkind: Pod\nmetadata:\n  name: priv\n  namespace: ark-system\n  annotations:\n    ark.cloud/kind: Plugin\n"),
		},
	} {
		err := store.SyncFromGitTree(map[string][]byte{
			"tenants/tenant-a/volume/vol-rwx/manifest.yaml": pvcYAML,
			tc.path: tc.raw,
		}, &arkv1.RevisionRef{Id: "rev-reject"})
		if err == nil || !strings.Contains(err.Error(), tc.path) {
			t.Fatalf("%s: expected SyncFromGitTree error containing path %q, got %v", tc.name, tc.path, err)
		}
		if _, stillVpc := store.GetVpc("tenant-a", "priv"); !stillVpc {
			t.Fatalf("%s: rejected SyncFromGitTree wiped existing tenant-a Vpc", tc.name)
		}
	}

	validPluginYAML, err := adapters.BuildPluginYAML("prod-core", "ext-dns-dhcp", map[string]any{"status": "ACTIVE"})
	if err != nil {
		t.Fatalf("BuildPluginYAML: %v", err)
	}
	if err := store.SyncFromGitTree(map[string][]byte{
		"tenants/tenant-a/vpc/priv/manifest.yaml":             unlabeledVpc,
		"tenants/prod-core/plugin/ext-dns-dhcp/manifest.yaml": validPluginYAML,
	}, &arkv1.RevisionRef{Id: "rev-plugin-ok"}); err != nil {
		t.Fatalf("SyncFromGitTree valid BuildPluginYAML control failed: %v", err)
	}
}

func TestSyncFromGitTreeRebuildsDesiredStateAndIsolatesTenants(t *testing.T) {
	buildTree := func(tenant, vpcCIDR, subCIDR string, nat bool, volPool string, volSize int, volMode string, wlKind string, vcpu int) map[string][]byte {
		vpcYAML, err := adapters.BuildVpcYAML(tenant, "priv", map[string]any{
			"cidr_block": vpcCIDR, "router_name": "lr-" + tenant, "vni": 1001, "mtu": 1400,
		})
		if err != nil {
			t.Fatalf("BuildVpcYAML: %v", err)
		}
		subYAML, err := adapters.BuildSubnetYAML(tenant, "sub-1", map[string]any{
			"vpc_id": "priv", "cidr_block": subCIDR, "gateway_ip": "10.0.0.1", "vlan_id": 10, "mtu": 1400, "nat_outgoing": nat,
		})
		if err != nil {
			t.Fatalf("BuildSubnetYAML: %v", err)
		}
		volYAML, err := adapters.BuildVolumeYAML(tenant, "vol-1", map[string]any{
			"pool_name": volPool, "size_gib": volSize, "access_mode": volMode,
		})
		if err != nil {
			t.Fatalf("BuildVolumeYAML: %v", err)
		}
		var wlYAML []byte
		var wlDir string
		if wlKind == "Pod" {
			wlDir = "pod"
			wlYAML, err = adapters.BuildPodYAML(tenant, "wl-1", map[string]any{
				"vcpu": vcpu, "memory_mib": 1024, "image_ref": "nginx:1.25",
			})
		} else {
			wlDir = "virtual-machine"
			wlYAML, err = adapters.BuildVirtualMachineYAML(tenant, "wl-1", map[string]any{
				"vcpu": vcpu, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
			})
		}
		if err != nil {
			t.Fatalf("BuildWorkloadYAML: %v", err)
		}
		return map[string][]byte{
			"tenants/" + tenant + "/vpc/priv/manifest.yaml":           vpcYAML,
			"tenants/" + tenant + "/subnet/sub-1/manifest.yaml":       subYAML,
			"tenants/" + tenant + "/volume/vol-1/manifest.yaml":       volYAML,
			"tenants/" + tenant + "/" + wlDir + "/wl-1/manifest.yaml": wlYAML,
		}
	}

	assertDesiredParity := func(label, tenant string, gotStore, emptyStore *Store) {
		t.Helper()
		gotVpc, ok1 := gotStore.GetVpc(tenant, "priv")
		expVpc, ok2 := emptyStore.GetVpc(tenant, "priv")
		if !ok1 || !ok2 || !proto.Equal(gotVpc, expVpc) {
			t.Fatalf("%s: Vpc mismatch populated=%+v empty=%+v", label, gotVpc, expVpc)
		}
		gotSub, ok1 := gotStore.GetSubnet(tenant, "sub-1")
		expSub, ok2 := emptyStore.GetSubnet(tenant, "sub-1")
		if !ok1 || !ok2 ||
			gotSub.TenantId != expSub.TenantId || gotSub.VpcId != expSub.VpcId ||
			gotSub.CidrBlock != expSub.CidrBlock || gotSub.GatewayIp != expSub.GatewayIp ||
			gotSub.VlanId != expSub.VlanId || gotSub.Mtu != expSub.Mtu || gotSub.NatOutgoing != expSub.NatOutgoing {
			t.Fatalf("%s: Subnet desired mismatch populated=%+v empty=%+v", label, gotSub, expSub)
		}
		gotVol, ok1 := gotStore.GetVolume(tenant, "vol-1")
		expVol, ok2 := emptyStore.GetVolume(tenant, "vol-1")
		if !ok1 || !ok2 ||
			gotVol.TenantId != expVol.TenantId || gotVol.PoolName != expVol.PoolName ||
			gotVol.SizeGib != expVol.SizeGib || gotVol.AccessMode != expVol.AccessMode {
			t.Fatalf("%s: Volume desired mismatch populated=%+v empty=%+v", label, gotVol, expVol)
		}
		gotWl, ok1 := gotStore.GetWorkload(tenant, "wl-1")
		expWl, ok2 := emptyStore.GetWorkload(tenant, "wl-1")
		if !ok1 || !ok2 ||
			gotWl.TenantId != expWl.TenantId || gotWl.Kind != expWl.Kind ||
			!proto.Equal(gotWl.Spec, expWl.Spec) {
			t.Fatalf("%s: Workload desired mismatch populated=%+v empty=%+v", label, gotWl, expWl)
		}
	}

	popStore := NewStore(false)
	treeA1 := buildTree("tenant-a", "10.1.0.0/16", "10.1.1.0/24", true, "old-pool", 10, "RWO", "VirtualMachine", 2)
	if err := popStore.SyncFromGitTree(treeA1, &arkv1.RevisionRef{Id: "rev-a1"}); err != nil {
		t.Fatalf("SyncFromGitTree a1: %v", err)
	}
	subA, _ := popStore.GetSubnet("tenant-a", "sub-1")
	subA.SecurityRules = []*arkv1.SecurityRule{{Id: "rule-a", Direction: arkv1.RuleDirection_RULE_DIRECTION_INGRESS, Protocol: "tcp", PortRange: "443"}}
	popStore.UpsertSubnet(subA)
	volA, _ := popStore.GetVolume("tenant-a", "vol-1")
	volA.Status = arkv1.VolumeStatus_VOLUME_STATUS_IN_USE
	volA.AttachedWorkloadId = "wl-1"
	popStore.UpsertVolume(volA)
	wlA, _ := popStore.GetWorkload("tenant-a", "wl-1")
	wlA.Telemetry = &arkv1.WorkloadTelemetry{CpuPercent: 42.5}
	popStore.UpsertWorkload(wlA)

	treeA2 := buildTree("tenant-a", "10.2.0.0/16", "10.2.1.0/24", false, "fast", 20, "RWX", "VirtualMachine", 4)
	if err := popStore.SyncFromGitTree(treeA2, &arkv1.RevisionRef{Id: "rev-a2"}); err != nil {
		t.Fatalf("SyncFromGitTree a2: %v", err)
	}
	emptyA2 := NewStore(false)
	if err := emptyA2.SyncFromGitTree(treeA2, &arkv1.RevisionRef{Id: "rev-a2"}); err != nil {
		t.Fatalf("empty SyncFromGitTree a2: %v", err)
	}
	assertDesiredParity("same-owner rev change", "tenant-a", popStore, emptyA2)
	subA2, _ := popStore.GetSubnet("tenant-a", "sub-1")
	if len(subA2.SecurityRules) != 1 || subA2.SecurityRules[0].Id != "rule-a" {
		t.Fatalf("same-owner subnet should preserve security rules, got %+v", subA2.SecurityRules)
	}
	volA2, _ := popStore.GetVolume("tenant-a", "vol-1")
	if volA2.AttachedWorkloadId != "wl-1" || volA2.Status != arkv1.VolumeStatus_VOLUME_STATUS_IN_USE {
		t.Fatalf("same-owner volume should preserve live attachment while workload exists, got %+v", volA2)
	}
	wlA2, _ := popStore.GetWorkload("tenant-a", "wl-1")
	if wlA2.Telemetry == nil || wlA2.Telemetry.CpuPercent != 42.5 {
		t.Fatalf("same-owner same-kind workload should preserve telemetry, got %+v", wlA2.Telemetry)
	}

	treeB1 := buildTree("tenant-b", "10.3.0.0/16", "10.3.1.0/24", false, "ceph", 30, "RWO", "VirtualMachine", 1)
	if err := popStore.SyncFromGitTree(treeB1, &arkv1.RevisionRef{Id: "rev-b1"}); err != nil {
		t.Fatalf("SyncFromGitTree b1: %v", err)
	}
	emptyB1 := NewStore(false)
	if err := emptyB1.SyncFromGitTree(treeB1, &arkv1.RevisionRef{Id: "rev-b1"}); err != nil {
		t.Fatalf("empty SyncFromGitTree b1: %v", err)
	}
	assertDesiredParity("different-owner reuse", "tenant-b", popStore, emptyB1)
	subB1, _ := popStore.GetSubnet("tenant-b", "sub-1")
	if len(subB1.SecurityRules) != 0 {
		t.Fatalf("different-owner subnet leaked tenant-a SecurityRules: %+v", subB1.SecurityRules)
	}
	volB1, _ := popStore.GetVolume("tenant-b", "vol-1")
	if volB1.AttachedWorkloadId != "" || volB1.Status != arkv1.VolumeStatus_VOLUME_STATUS_BOUND {
		t.Fatalf("different-owner volume leaked attachment state: %+v", volB1)
	}
	wlB1, _ := popStore.GetWorkload("tenant-b", "wl-1")
	if wlB1.Telemetry != nil {
		t.Fatalf("different-owner workload leaked telemetry: %+v", wlB1.Telemetry)
	}

	wlB1.Telemetry = &arkv1.WorkloadTelemetry{CpuPercent: 88.0}
	popStore.UpsertWorkload(wlB1)
	treeB2 := buildTree("tenant-b", "10.3.0.0/16", "10.3.1.0/24", false, "ceph", 30, "RWO", "Pod", 1)
	if err := popStore.SyncFromGitTree(treeB2, &arkv1.RevisionRef{Id: "rev-b2"}); err != nil {
		t.Fatalf("SyncFromGitTree b2 pod kind switch: %v", err)
	}
	wlB2, _ := popStore.GetWorkload("tenant-b", "wl-1")
	if wlB2.Kind != arkv1.WorkloadKind_WORKLOAD_KIND_POD || wlB2.Telemetry != nil {
		t.Fatalf("same-tenant kind switch leaked VM telemetry to Pod: %+v", wlB2)
	}

	treeA3 := map[string][]byte{
		"tenants/tenant-a/vpc/priv/manifest.yaml":     treeA2["tenants/tenant-a/vpc/priv/manifest.yaml"],
		"tenants/tenant-a/volume/vol-1/manifest.yaml": treeA2["tenants/tenant-a/volume/vol-1/manifest.yaml"],
	}
	detStore := NewStore(false)
	_ = detStore.SyncFromGitTree(treeA2, &arkv1.RevisionRef{Id: "rev-det1"})
	volDet, _ := detStore.GetVolume("tenant-a", "vol-1")
	volDet.AttachedWorkloadId = "wl-1"
	volDet.Status = arkv1.VolumeStatus_VOLUME_STATUS_IN_USE
	detStore.UpsertVolume(volDet)
	if err := detStore.SyncFromGitTree(treeA3, &arkv1.RevisionRef{Id: "rev-det2"}); err != nil {
		t.Fatalf("SyncFromGitTree det2: %v", err)
	}
	volDetAfter, _ := detStore.GetVolume("tenant-a", "vol-1")
	if volDetAfter.AttachedWorkloadId != "" || volDetAfter.Status != arkv1.VolumeStatus_VOLUME_STATUS_BOUND {
		t.Fatalf("expected stale AttachedWorkloadId cleared when workload removed, got %+v", volDetAfter)
	}

	vpcBYAML, err := adapters.BuildVpcYAML("tenant-b", "priv", map[string]any{"cidr_block": "10.4.0.0/16"})
	if err != nil {
		t.Fatalf("BuildVpcYAML tenant-b: %v", err)
	}
	ambigTree := map[string][]byte{
		"tenants/tenant-a/vpc/priv/manifest.yaml": treeA2["tenants/tenant-a/vpc/priv/manifest.yaml"],
		"tenants/tenant-b/vpc/priv/manifest.yaml": vpcBYAML,
	}
	if err := popStore.SyncFromGitTree(ambigTree, &arkv1.RevisionRef{Id: "rev-ambig"}); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("expected simultaneous duplicate ID across tenants to fail, got %v", err)
	}
	if !reflect.DeepEqual(wlB2.Kind, arkv1.WorkloadKind_WORKLOAD_KIND_POD) {
		t.Fatalf("rejected ambiguous sync mutated store")
	}
	if curB, ok := popStore.GetVpc("tenant-b", "priv"); !ok || curB.CidrBlock != "10.3.0.0/16" {
		t.Fatalf("rejected ambiguous sync mutated tenant-b Vpc: ok=%v curB=%+v", ok, curB)
	}
}

func TestSyncFromGitTreeDuplicateIdentityParity(t *testing.T) {
	vpcProdPriv := []byte("apiVersion: kubeovn.io/v1\nkind: Vpc\nmetadata:\n  name: priv\n  namespace: prod-core\nspec:\n  cidr_block: 10.90.0.0/16\n")
	vpcTenantBPriv := []byte("apiVersion: kubeovn.io/v1\nkind: Vpc\nmetadata:\n  name: priv\n  namespace: tenant-b\nspec:\n  cidr_block: 10.91.0.0/16\n")
	vpcProdExpID := []byte("apiVersion: kubeovn.io/v1\nkind: Vpc\nmetadata:\n  name: vpc-a\n  namespace: prod-core\n  annotations:\n    ark.cloud/resource-id: shared-vpc\nspec:\n  cidr_block: 10.90.0.0/16\n")
	vpcTenantBExpID := []byte("apiVersion: kubeovn.io/v1\nkind: Vpc\nmetadata:\n  name: vpc-b\n  namespace: tenant-b\n  annotations:\n    ark.cloud/resource-id: shared-vpc\nspec:\n  cidr_block: 10.91.0.0/16\n")
	subProd := []byte("apiVersion: kubeovn.io/v1\nkind: Subnet\nmetadata:\n  name: priv\n  namespace: prod-core\nspec:\n  vpc_id: priv\n  cidr_block: 10.90.1.0/24\n")
	subTenantB := []byte("apiVersion: kubeovn.io/v1\nkind: Subnet\nmetadata:\n  name: sub-b\n  namespace: tenant-b\n  annotations:\n    ark.cloud/resource-id: priv\nspec:\n  vpc_id: priv\n  cidr_block: 10.91.1.0/24\n")
	volProd := []byte("apiVersion: ark.cloud/v1\nkind: Volume\nmetadata:\n  name: priv\n  namespace: prod-core\nspec:\n  pool_name: fast\n  size_gib: 10\n")
	pvcTenantB := []byte("apiVersion: v1\nkind: PersistentVolumeClaim\nmetadata:\n  name: pvc-b\n  namespace: tenant-b\n  annotations:\n    ark.cloud/resource-id: priv\nspec:\n  pool_name: fast\n  size_gib: 20\n")
	vmProd := []byte("apiVersion: kubevirt.io/v1\nkind: VirtualMachine\nmetadata:\n  name: priv\n  namespace: prod-core\nspec:\n  vcpu: 2\n  memory_mib: 2048\n  image_ref: ubuntu:24.04\n")
	podTenantB := []byte("apiVersion: v1\nkind: Pod\nmetadata:\n  name: priv\n  namespace: tenant-b\nspec:\n  vcpu: 1\n  memory_mib: 512\n  image_ref: nginx:1.25\n")
	vmProdExp := []byte("apiVersion: kubevirt.io/v1\nkind: VirtualMachine\nmetadata:\n  name: vm-a\n  namespace: prod-core\n  annotations:\n    ark.cloud/resource-id: shared-wl\nspec:\n  vcpu: 2\n  memory_mib: 2048\n  image_ref: ubuntu:24.04\n")
	podTenantBExp := []byte("apiVersion: v1\nkind: Pod\nmetadata:\n  name: pod-b\n  namespace: tenant-b\n  annotations:\n    ark.cloud/resource-id: shared-wl\nspec:\n  vcpu: 1\n  memory_mib: 512\n  image_ref: nginx:1.25\n")

	for _, tc := range []struct {
		name    string
		wantErr bool
		files   map[string][]byte
	}{
		{
			name:    "duplicate vpc name fallback",
			wantErr: true,
			files: map[string][]byte{
				"tenants/prod-core/vpc/priv/manifest.yaml": vpcProdPriv,
				"tenants/tenant-b/vpc/priv/manifest.yaml":  vpcTenantBPriv,
			},
		},
		{
			name:    "duplicate vpc explicit resource-id",
			wantErr: true,
			files: map[string][]byte{
				"tenants/prod-core/vpc/vpc-a/manifest.yaml": vpcProdExpID,
				"tenants/tenant-b/vpc/vpc-b/manifest.yaml":  vpcTenantBExpID,
			},
		},
		{
			name:    "duplicate subnet",
			wantErr: true,
			files: map[string][]byte{
				"tenants/prod-core/subnet/priv/manifest.yaml": subProd,
				"tenants/tenant-b/subnet/sub-b/manifest.yaml": subTenantB,
			},
		},
		{
			name:    "duplicate volume across Volume and PVC",
			wantErr: true,
			files: map[string][]byte{
				"tenants/prod-core/volume/priv/manifest.yaml": volProd,
				"tenants/tenant-b/volume/pvc-b/manifest.yaml": pvcTenantB,
			},
		},
		{
			name:    "duplicate workload VM and Pod name fallback",
			wantErr: true,
			files: map[string][]byte{
				"tenants/prod-core/virtual-machine/priv/manifest.yaml": vmProd,
				"tenants/tenant-b/pod/priv/manifest.yaml":              podTenantB,
			},
		},
		{
			name:    "duplicate workload VM and Pod explicit resource-id",
			wantErr: true,
			files: map[string][]byte{
				"tenants/prod-core/virtual-machine/vm-a/manifest.yaml": vmProdExp,
				"tenants/tenant-b/pod/pod-b/manifest.yaml":             podTenantBExp,
			},
		},
		{
			name:    "cross-kind distinct sets allowed",
			wantErr: false,
			files: map[string][]byte{
				"tenants/prod-core/vpc/priv/manifest.yaml":             vpcProdPriv,
				"tenants/prod-core/subnet/priv/manifest.yaml":          subProd,
				"tenants/prod-core/volume/priv/manifest.yaml":          volProd,
				"tenants/prod-core/virtual-machine/priv/manifest.yaml": vmProd,
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := NewStore(false)
			if err := store.SyncFromGitTree(map[string][]byte{
				"tenants/prod-core/vpc/priv/manifest.yaml": vpcProdPriv,
			}, &arkv1.RevisionRef{Id: "rev-seed"}); err != nil {
				t.Fatalf("seed SyncFromGitTree: %v", err)
			}
			valErr := adapters.ValidateTreeTenantOwnership(tc.files)
			syncErr := store.SyncFromGitTree(tc.files, &arkv1.RevisionRef{Id: "rev-test"})
			if (valErr != nil) != tc.wantErr || (syncErr != nil) != tc.wantErr {
				t.Fatalf("%s: parity mismatch wantErr=%v valErr=%v syncErr=%v", tc.name, tc.wantErr, valErr, syncErr)
			}
			if tc.wantErr {
				if v, ok := store.GetVpc("prod-core", "priv"); !ok || v.CidrBlock != "10.90.0.0/16" {
					t.Fatalf("%s: rejected sync mutated store", tc.name)
				}
			}
		})
	}
}

func TestStoreWorkloadAndNodeMilliCPU(t *testing.T) {
	store := NewStore(false)

	w := &arkv1.Workload{
		Id:       "pod-1",
		TenantId: "prod-core",
		Name:     "pod-1",
		Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_POD,
		Spec:     &arkv1.WorkloadSpec{Vcpu: 1, MemoryMib: 256},
	}
	store.UpsertWorkloadWithMilliCPU(w, 1500)
	gotW, ok := store.GetWorkload("prod-core", "pod-1")
	if !ok {
		t.Fatalf("expected pod-1 in store")
	}
	if got := store.WorkloadCPUMilli(gotW); got != 1500 {
		t.Fatalf("WorkloadCPUMilli = %d, want 1500", got)
	}
	if got := store.WorkloadCPUMilli(nil); got != 0 {
		t.Fatalf("WorkloadCPUMilli(nil) = %d, want 0", got)
	}

	store.UpsertWorkload(&arkv1.Workload{
		Id:       "pod-1",
		TenantId: "prod-core",
		Name:     "pod-1",
		Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_POD,
		Spec:     &arkv1.WorkloadSpec{Vcpu: 2, MemoryMib: 256},
	})
	gotW, _ = store.GetWorkload("prod-core", "pod-1")
	if got := store.WorkloadCPUMilli(gotW); got != 2000 {
		t.Fatalf("WorkloadCPUMilli fallback after plain upsert = %d, want 2000", got)
	}

	store.UpsertWorkloadWithMilliCPU(w, 1750)
	if !store.DeleteWorkload("pod-1") {
		t.Fatalf("expected DeleteWorkload(pod-1) to return true")
	}
	if got := store.WorkloadCPUMilli(w); got != 1000 {
		t.Fatalf("WorkloadCPUMilli after delete = %d, want spec fallback 1000", got)
	}

	n := &arkv1.Node{Name: "node-1", CpuCores: 3}
	store.UpsertNodeWithMilliCPU(n, 3500)
	gotN, ok := store.GetNode("node-1")
	if !ok {
		t.Fatalf("expected node-1 in store")
	}
	if got := store.NodeCPUMilli(gotN); got != 3500 {
		t.Fatalf("NodeCPUMilli = %d, want 3500", got)
	}
	if got := store.NodeCPUMilli(nil); got != 0 {
		t.Fatalf("NodeCPUMilli(nil) = %d, want 0", got)
	}

	store.UpsertNode(&arkv1.Node{Name: "node-1", CpuCores: 4})
	gotN, _ = store.GetNode("node-1")
	if got := store.NodeCPUMilli(gotN); got != 4000 {
		t.Fatalf("NodeCPUMilli fallback after plain upsert = %d, want 4000", got)
	}

	store.UpsertNodeWithMilliCPU(n, 3750)
	if !store.DeleteNode("node-1") {
		t.Fatalf("expected DeleteNode(node-1) to return true")
	}
	if got := store.NodeCPUMilli(n); got != 3000 {
		t.Fatalf("NodeCPUMilli after delete = %d, want CpuCores fallback 3000", got)
	}
}

func TestStoreNamespaceLifecycleAndExternalCheck(t *testing.T) {
	store := NewStore(false)

	if store.IsExternalNamespace("missing-ns") {
		t.Fatalf("missing namespace must not be reported as external")
	}
	if _, ok := store.GetNamespace("missing-ns"); ok {
		t.Fatalf("expected missing-ns lookup to be false")
	}

	store.UpsertNamespace("  ", map[string]string{"k": "v"}, nil)
	if _, ok := store.GetNamespace(""); ok {
		t.Fatalf("blank namespace must be ignored")
	}

	managedLabels := map[string]string{
		"app.kubernetes.io/managed-by": "ark-control-plane",
		"ark.cloud/tenant":             "prod-core",
	}
	managedAnns := map[string]string{"ark.cloud/note": "ok"}
	store.UpsertNamespace("prod-core", managedLabels, managedAnns)
	managedLabels["ark.cloud/tenant"] = "mutated"
	managedAnns["ark.cloud/note"] = "mutated"

	info, ok := store.GetNamespace("prod-core")
	if !ok {
		t.Fatalf("expected prod-core namespace in store")
	}
	if info.Labels["ark.cloud/tenant"] != "prod-core" || info.Annotations["ark.cloud/note"] != "ok" {
		t.Fatalf("expected defensive map clone on upsert, got %+v", info)
	}
	info.Labels["ark.cloud/tenant"] = "mutated-getter"
	if store.IsExternalNamespace("prod-core") {
		t.Fatalf("managed ark namespace must not be external")
	}

	store.UpsertNamespace("kube-system", map[string]string{"kubernetes.io/metadata.name": "kube-system"}, nil)
	if !store.IsExternalNamespace("kube-system") {
		t.Fatalf("unmanaged namespace must be reported as external")
	}

	store.UpsertNamespace("mismatch-tenant", map[string]string{
		"app.kubernetes.io/managed-by": "ark-control-plane",
		"ark.cloud/tenant":             "other-tenant",
	}, nil)
	if !store.IsExternalNamespace("mismatch-tenant") {
		t.Fatalf("namespace with mismatched ark.cloud/tenant label must be reported as external")
	}

	store.DeleteNamespace("kube-system")
	if _, ok := store.GetNamespace("kube-system"); ok {
		t.Fatalf("expected kube-system to be deleted")
	}
	if store.IsExternalNamespace("kube-system") {
		t.Fatalf("deleted namespace must not be reported as external")
	}
}

func TestStoreManagedNetworkFlagsAndSubnetGenCAS(t *testing.T) {
	store := NewStore(false)
	store.UpsertVpc(&arkv1.Vpc{Id: "vpc-ext", TenantId: "prod-core", Name: "vpc-ext", CidrBlock: "10.10.0.0/16", Synced: true})
	store.UpsertVpcWithManaged(&arkv1.Vpc{Id: "vpc-ark", TenantId: "prod-core", Name: "vpc-ark", CidrBlock: "10.11.0.0/16", Synced: true}, true)
	if store.IsArkManagedVpc("vpc-ext") {
		t.Fatalf("expected external vpc-ext IsArkManagedVpc=false")
	}
	if !store.IsArkManagedVpc("vpc-ark") {
		t.Fatalf("expected managed vpc-ark IsArkManagedVpc=true")
	}
	store.DeleteVpc("vpc-ark")
	if store.IsArkManagedVpc("vpc-ark") {
		t.Fatalf("expected deleted vpc-ark IsArkManagedVpc=false")
	}

	store.UpsertSubnet(&arkv1.Subnet{Id: "sub-ext", TenantId: "prod-core", VpcId: "vpc-ext", Name: "sub-ext", Synced: false})
	store.UpsertSubnetWithManaged(&arkv1.Subnet{Id: "sub-ark", TenantId: "prod-core", VpcId: "vpc-ark", Name: "sub-ark", Synced: false}, true)
	if store.IsArkManagedSubnet("sub-ext") {
		t.Fatalf("expected external sub-ext IsArkManagedSubnet=false")
	}
	if !store.IsArkManagedSubnet("sub-ark") {
		t.Fatalf("expected managed sub-ark IsArkManagedSubnet=true")
	}

	snaps := store.ListSubnetsWithGen()
	var arkSnap, extSnap SubnetSnapshot
	for _, sn := range snaps {
		if sn.Subnet.Id == "sub-ark" {
			arkSnap = sn
		}
		if sn.Subnet.Id == "sub-ext" {
			extSnap = sn
		}
	}
	if arkSnap.Gen == 0 || extSnap.Gen == 0 {
		t.Fatalf("expected positive generation counters, got ark=%d ext=%d", arkSnap.Gen, extSnap.Gen)
	}
	if !store.UpdateSubnetSyncedIfGen("sub-ark", arkSnap.Gen, "vpc-ark", true) {
		t.Fatalf("expected UpdateSubnetSyncedIfGen with matching gen and vpc to succeed")
	}
	if got, _ := store.GetSubnet("prod-core", "sub-ark"); !got.Synced {
		t.Fatalf("expected sub-ark Synced=true after CAS update")
	}
	if store.UpdateSubnetSyncedIfGen("sub-ark", arkSnap.Gen, "vpc-ark", false) {
		t.Fatalf("expected stale gen UpdateSubnetSyncedIfGen to fail")
	}
	if store.UpdateSubnetSyncedIfGen("sub-ext", extSnap.Gen, "wrong-vpc", true) {
		t.Fatalf("expected mismatched vpcID UpdateSubnetSyncedIfGen to fail")
	}
	store.DeleteSubnet("sub-ark")
	if store.IsArkManagedSubnet("sub-ark") {
		t.Fatalf("expected deleted sub-ark IsArkManagedSubnet=false")
	}
	if store.UpdateSubnetSyncedIfGen("sub-ark", arkSnap.Gen+1, "vpc-ark", false) {
		t.Fatalf("expected UpdateSubnetSyncedIfGen on deleted subnet to return false without resurrecting")
	}
	if _, ok := store.GetSubnet("prod-core", "sub-ark"); ok {
		t.Fatalf("deleted subnet sub-ark must stay absent")
	}
}
