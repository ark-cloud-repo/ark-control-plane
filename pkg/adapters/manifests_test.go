package adapters

import (
	"regexp"
	"strings"
	"testing"

	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"gopkg.in/yaml.v3"
)

func TestOfficialK8sManifestBuildersAndRoundTrip(t *testing.T) {
	nsYAML, err := BuildNamespaceYAML("prod-core")
	if err != nil {
		t.Fatalf("BuildNamespaceYAML: %v", err)
	}
	var rawNS map[string]any
	if err := yaml.Unmarshal(nsYAML, &rawNS); err != nil {
		t.Fatalf("unmarshal namespace: %v", err)
	}
	if rawNS["kind"] != "Namespace" || rawNS["apiVersion"] != "v1" {
		t.Fatalf("unexpected namespace header: %+v", rawNS)
	}
	metaNS := rawNS["metadata"].(map[string]any)
	if _, hasNs := metaNS["namespace"]; hasNs {
		t.Fatalf("cluster-scoped Namespace must omit metadata.namespace: %+v", metaNS)
	}
	labelsNS := metaNS["labels"].(map[string]any)
	if labelsNS["pod-security.kubernetes.io/enforce"] != "privileged" ||
		labelsNS["pod-security.kubernetes.io/audit"] != "privileged" ||
		labelsNS["pod-security.kubernetes.io/warn"] != "privileged" {
		t.Fatalf("missing privileged PSA labels: %+v", labelsNS)
	}
	annsNS := metaNS["annotations"].(map[string]any)
	if annsNS["kustomize.toolkit.fluxcd.io/prune"] != "disabled" {
		t.Fatalf("missing flux prune guard annotation: %+v", annsNS)
	}
	parsedNS, err := ParseManifest(nsYAML)
	if err != nil {
		t.Fatalf("ParseManifest(Namespace): %v", err)
	}
	if parsedNS.EffectiveTenant() != "prod-core" {
		t.Fatalf("EffectiveTenant = %q", parsedNS.EffectiveTenant())
	}

	vmYAML, err := BuildVirtualMachineYAML("prod-core", "web-vm-01", map[string]any{
		"id":          "web-vm-01",
		"vcpu":        2,
		"memory_mib":  2048,
		"image_ref":   "quay.io/kubevirt/fedora-cloud-container-disk-demo:latest",
		"vpc_id":      "prod-vpc",
		"subnet_id":   "app-sub",
		"gpu_profile": "nvidia-l4",
		"nics": []any{
			map[string]any{"nic_name": "eth0", "subnet_id": "app-sub", "ip_address": "10.40.1.10", "mac_address": "02:00:00:00:00:10"},
			map[string]any{"nic_name": "eth1", "subnet_id": "db-sub", "ip_address": "10.40.2.10", "vlan_id": 20},
		},
		"volumes": []any{
			map[string]any{"volume_id": "data-vol-01", "storage_pool": "local-path", "size_gib": 20, "mount_path": "/dev/vdb", "bootable": true},
		},
	})
	if err != nil {
		t.Fatalf("BuildVirtualMachineYAML: %v", err)
	}
	var rawVM map[string]any
	if err := yaml.Unmarshal(vmYAML, &rawVM); err != nil {
		t.Fatalf("unmarshal VM: %v", err)
	}
	specVM := rawVM["spec"].(map[string]any)
	if _, hasRunning := specVM["running"]; hasRunning {
		t.Fatalf("VirtualMachine spec must never contain spec.running alongside runStrategy")
	}
	if specVM["runStrategy"] != "Always" {
		t.Fatalf("runStrategy = %v, want Always", specVM["runStrategy"])
	}
	tmpl := specVM["template"].(map[string]any)
	tmplMeta := tmpl["metadata"].(map[string]any)
	tmplAnns := tmplMeta["annotations"].(map[string]any)
	if tmplAnns["kubevirt.io/allow-pod-bridge-network-live-migration"] != "true" {
		t.Fatalf("missing live-migration bridge annotation: %+v", tmplAnns)
	}
	if tmplAnns["ovn.kubernetes.io/logical_switch"] != "app-sub" || tmplAnns["ovn.kubernetes.io/ip_address"] != "10.40.1.10" {
		t.Fatalf("missing Kube-OVN annotations on VM template: %+v", tmplAnns)
	}
	tmplSpec := tmpl["spec"].(map[string]any)
	if _, hasSel := tmplSpec["nodeSelector"]; hasSel {
		t.Fatalf("nodeSelector must be omitted when node_name is empty")
	}
	ifaces := tmplSpec["domain"].(map[string]any)["devices"].(map[string]any)["interfaces"].([]any)
	nets := tmplSpec["networks"].([]any)
	if len(ifaces) != 2 || len(nets) != 2 {
		t.Fatalf("expected 2 KubeVirt interfaces and 2 networks for multi-NIC VM, got ifaces=%+v nets=%+v", ifaces, nets)
	}
	if tmplAnns["db-sub.prod-core.ovn.kubernetes.io/logical_switch"] != "db-sub" ||
		tmplAnns["db-sub.prod-core.ovn.kubernetes.io/ip_address"] != "10.40.2.10" {
		t.Fatalf("missing secondary Kube-OVN multus annotations: %+v", tmplAnns)
	}
	parsedVM, err := ParseManifest(vmYAML)
	if err != nil {
		t.Fatalf("ParseManifest(VM): %v", err)
	}
	if parsedVM.Spec["vcpu"] != 2 || parsedVM.Spec["memory_mib"] != 2048 || parsedVM.Spec["run_strategy"] != "Always" {
		t.Fatalf("parsed VM spec mismatch: %+v", parsedVM.Spec)
	}
	if _, hasNode := parsedVM.Spec["node_name"]; hasNode {
		t.Fatalf("unexpected node_name in parsed VM spec: %+v", parsedVM.Spec)
	}
	if nics := parsedVM.Spec["nics"].([]any); len(nics) != 2 {
		t.Fatalf("expected 2 preserved NICs, got %+v", nics)
	}
	if vols := parsedVM.Spec["volumes"].([]any); len(vols) != 1 {
		t.Fatalf("expected 1 preserved volume, got %+v", vols)
	}

	haltedYAML, err := BuildVirtualMachineYAML("prod-core", "vm-halted", map[string]any{
		"running":   false,
		"node_name": "ark-lab-01",
	})
	if err != nil {
		t.Fatalf("BuildVirtualMachineYAML halted: %v", err)
	}
	if !strings.Contains(string(haltedYAML), "runStrategy: Halted") || !strings.Contains(string(haltedYAML), "kubernetes.io/hostname: ark-lab-01") {
		t.Fatalf("unexpected halted VM yaml:\n%s", string(haltedYAML))
	}
	parsedHalted, err := ParseManifest(haltedYAML)
	if err != nil {
		t.Fatalf("ParseManifest halted VM: %v", err)
	}
	if parsedHalted.Spec["run_strategy"] != "Halted" || parsedHalted.Spec["node_name"] != "ark-lab-01" {
		t.Fatalf("halted roundtrip mismatch: %+v", parsedHalted.Spec)
	}

	podYAML, err := BuildPodYAML("prod-core", "app-pod", map[string]any{
		"vcpu":       2,
		"memory_mib": 512,
		"image_ref":  "nginx:1.27-alpine",
		"nics":       []any{map[string]any{"nic_name": "eth0", "subnet_id": "app-sub", "ip_address": "10.40.1.25"}},
	})
	if err != nil {
		t.Fatalf("BuildPodYAML: %v", err)
	}
	var rawPod map[string]any
	if err := yaml.Unmarshal(podYAML, &rawPod); err != nil {
		t.Fatalf("unmarshal Pod: %v", err)
	}
	podAnns := rawPod["metadata"].(map[string]any)["annotations"].(map[string]any)
	if podAnns["ovn.kubernetes.io/logical_switch"] != "app-sub" || podAnns["ovn.kubernetes.io/ip_address"] != "10.40.1.25" {
		t.Fatalf("missing Pod Kube-OVN annotations: %+v", podAnns)
	}
	if _, hasPodSel := rawPod["spec"].(map[string]any)["nodeSelector"]; hasPodSel {
		t.Fatalf("Pod nodeSelector must be omitted when node_name is empty")
	}
	parsedPod, err := ParseManifest(podYAML)
	if err != nil {
		t.Fatalf("ParseManifest Pod: %v", err)
	}
	if parsedPod.Spec["vcpu"] != 2 || parsedPod.Spec["memory_mib"] != 512 || parsedPod.Spec["image_ref"] != "nginx:1.27-alpine" {
		t.Fatalf("parsed Pod spec mismatch: %+v", parsedPod.Spec)
	}

	vpcYAML, err := BuildVpcYAML("prod-core", "prod-vpc", map[string]any{
		"cidr_block": "10.40.0.0/16", "router_name": "prod-router", "vni": 1002, "mtu": 1450,
	})
	if err != nil {
		t.Fatalf("BuildVpcYAML: %v", err)
	}
	var rawVpc map[string]any
	if err := yaml.Unmarshal(vpcYAML, &rawVpc); err != nil {
		t.Fatalf("unmarshal Vpc: %v", err)
	}
	vpcMeta := rawVpc["metadata"].(map[string]any)
	if _, hasNs := vpcMeta["namespace"]; hasNs {
		t.Fatalf("cluster-scoped Vpc must omit metadata.namespace")
	}
	if specVpc, hasSpec := rawVpc["spec"].(map[string]any); hasSpec && len(specVpc) != 0 {
		t.Fatalf("Vpc spec must not contain non-CRD fields: %+v", specVpc)
	}
	parsedVpc, err := ParseManifest(vpcYAML)
	if err != nil {
		t.Fatalf("ParseManifest Vpc: %v", err)
	}
	if parsedVpc.EffectiveTenant() != "prod-core" || parsedVpc.Spec["cidr_block"] != "10.40.0.0/16" || parsedVpc.Spec["vni"] != 1002 {
		t.Fatalf("parsed Vpc mismatch: tenant=%s spec=%+v", parsedVpc.EffectiveTenant(), parsedVpc.Spec)
	}

	subYAML, err := BuildSubnetYAML("prod-core", "app-sub", map[string]any{
		"vpc_id": "prod-vpc", "cidr_block": "10.40.1.0/24", "gateway_ip": "10.40.1.1", "vlan_id": 100, "mtu": 1450, "nat_outgoing": true,
	})
	if err != nil {
		t.Fatalf("BuildSubnetYAML: %v", err)
	}
	var rawSub map[string]any
	if err := yaml.Unmarshal(subYAML, &rawSub); err != nil {
		t.Fatalf("unmarshal Subnet: %v", err)
	}
	if _, hasNs := rawSub["metadata"].(map[string]any)["namespace"]; hasNs {
		t.Fatalf("cluster-scoped Subnet must omit metadata.namespace")
	}
	specSub := rawSub["spec"].(map[string]any)
	if _, hasVlan := specSub["vlan"]; hasVlan {
		t.Fatalf("Subnet spec must omit spec.vlan")
	}
	if _, hasMtu := specSub["mtu"]; hasMtu {
		t.Fatalf("Subnet spec must omit spec.mtu")
	}
	if specSub["vpc"] != "prod-vpc" || specSub["cidrBlock"] != "10.40.1.0/24" || specSub["gateway"] != "10.40.1.1" || specSub["protocol"] != "IPv4" {
		t.Fatalf("unexpected Kube-OVN Subnet spec: %+v", specSub)
	}
	parsedSub, err := ParseManifest(subYAML)
	if err != nil {
		t.Fatalf("ParseManifest Subnet: %v", err)
	}
	if parsedSub.Spec["vpc_id"] != "prod-vpc" || parsedSub.Spec["vlan_id"] != 100 || parsedSub.Spec["mtu"] != 1450 || parsedSub.Spec["nat_outgoing"] != true {
		t.Fatalf("parsed Subnet mismatch: %+v", parsedSub.Spec)
	}

	pvcYAML, err := BuildVolumeYAML("prod-core", "data-vol-01", map[string]any{
		"pool_name": "local-path", "size_gib": 20, "access_mode": "RWO",
	})
	if err != nil {
		t.Fatalf("BuildVolumeYAML: %v", err)
	}
	var rawPVC map[string]any
	if err := yaml.Unmarshal(pvcYAML, &rawPVC); err != nil {
		t.Fatalf("unmarshal PVC: %v", err)
	}
	if rawPVC["kind"] != "PersistentVolumeClaim" {
		t.Fatalf("kind = %v, want PersistentVolumeClaim", rawPVC["kind"])
	}
	parsedPVC, err := ParseManifest(pvcYAML)
	if err != nil {
		t.Fatalf("ParseManifest PVC: %v", err)
	}
	if parsedPVC.CanonicalArkKind() != arkv1.ResourceKind_RESOURCE_KIND_VOLUME || parsedPVC.Spec["size_gib"] != 20 || parsedPVC.Spec["pool_name"] != "local-path" {
		t.Fatalf("parsed PVC mismatch: kind=%v spec=%+v", parsedPVC.CanonicalArkKind(), parsedPVC.Spec)
	}

	fipYAML, err := BuildFloatingIPYAML("prod-core", "203.0.113.10", map[string]any{
		"floating_ip": "203.0.113.10", "workload_id": "web-vm-01", "nic_name": "eth0", "subnet_id": "app-sub",
	})
	if err != nil {
		t.Fatalf("BuildFloatingIPYAML: %v", err)
	}
	var rawFIP map[string]any
	if err := yaml.Unmarshal(fipYAML, &rawFIP); err != nil {
		t.Fatalf("unmarshal IP: %v", err)
	}
	if rawFIP["kind"] != "IP" {
		t.Fatalf("kind = %v, want IP", rawFIP["kind"])
	}
	parsedFIP, err := ParseManifest(fipYAML)
	if err != nil {
		t.Fatalf("ParseManifest IP: %v", err)
	}
	if parsedFIP.CanonicalArkKind() != arkv1.ResourceKind_RESOURCE_KIND_FLOATING_IP || parsedFIP.Spec["floating_ip"] != "203.0.113.10" || parsedFIP.Spec["workload_id"] != "web-vm-01" {
		t.Fatalf("parsed IP mismatch: %+v", parsedFIP.Spec)
	}

	nodeYAML, err := BuildNodeRolesYAML("system", "ark-lab-01", map[string]any{
		"id": "ark-lab-01", "roles": []string{"CONTROLLER", "COMPUTE"},
	})
	if err != nil {
		t.Fatalf("BuildNodeRolesYAML: %v", err)
	}
	parsedNode, err := ParseManifest(nodeYAML)
	if err != nil {
		t.Fatalf("ParseManifest Node: %v", err)
	}
	if parsedNode.CanonicalArkKind() != arkv1.ResourceKind_RESOURCE_KIND_NODE_ROLES || parsedNode.Metadata.Annotations["kustomize.toolkit.fluxcd.io/prune"] != "disabled" {
		t.Fatalf("parsed Node mismatch: kind=%v anns=%+v", parsedNode.CanonicalArkKind(), parsedNode.Metadata.Annotations)
	}

	pluginYAML, err := BuildPluginYAML("system", "ext-dns-dhcp", map[string]any{
		"id": "ext-dns-dhcp", "status": "ACTIVE", "config_json": `{"domain":"ark.local"}`,
	})
	if err != nil {
		t.Fatalf("BuildPluginYAML: %v", err)
	}
	parsedPlugin, err := ParseManifest(pluginYAML)
	if err != nil {
		t.Fatalf("ParseManifest ConfigMap: %v", err)
	}
	if parsedPlugin.CanonicalArkKind() != arkv1.ResourceKind_RESOURCE_KIND_PLUGIN || parsedPlugin.Spec["status"] != "ACTIVE" || parsedPlugin.EffectiveTenant() != "system" {
		t.Fatalf("parsed Plugin mismatch: %+v", parsedPlugin)
	}
}

func TestLegacySnakeCaseParseManifestCompatibility(t *testing.T) {
	legacy := []byte(`apiVersion: kubevirt.io/v1
kind: VirtualMachine
metadata:
  name: legacy-vm
  namespace: prod-core
spec:
  id: legacy-vm
  vcpu: 4
  memory_mib: 4096
  image_ref: ubuntu:24.04
  nics:
    - nic_name: eth0
      subnet_id: subnet-app
      ip_address: 10.20.1.50
`)
	doc, err := ParseManifest(legacy)
	if err != nil {
		t.Fatalf("ParseManifest legacy: %v", err)
	}
	if doc.Spec["vcpu"] != 4 || doc.Spec["memory_mib"] != 4096 || doc.Spec["subnet_id"] != "subnet-app" {
		t.Fatalf("legacy compatibility mismatch: %+v", doc.Spec)
	}
	if !IsSystemNamespace("kube-system") || !IsSystemNamespace("system") || IsSystemNamespace("prod-core") {
		t.Fatalf("IsSystemNamespace mismatch")
	}
	if !IsNamespacedResourceKind(arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE) ||
		!IsNamespacedResourceKind(arkv1.ResourceKind_RESOURCE_KIND_POD) ||
		!IsNamespacedResourceKind(arkv1.ResourceKind_RESOURCE_KIND_VOLUME) ||
		IsNamespacedResourceKind(arkv1.ResourceKind_RESOURCE_KIND_SUBNET) ||
		IsNamespacedResourceKind(arkv1.ResourceKind_RESOURCE_KIND_VPC) {
		t.Fatalf("IsNamespacedResourceKind mismatch")
	}
}

func TestNormalizeWorkloadSpecAndBuildConsistency(t *testing.T) {
	vmDef, err := NormalizeWorkloadSpec(arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, map[string]any{"image_ref": "cirros:latest"})
	if err != nil {
		t.Fatalf("NormalizeWorkloadSpec default VM: %v", err)
	}
	if vmDef.VCPU != 1 || vmDef.MilliCPU != 1000 || vmDef.MemoryMiB != 512 || vmDef.RunStrategy != "Always" || vmDef.Stopped {
		t.Fatalf("unexpected VM defaults: %+v", vmDef)
	}
	podDef, err := NormalizeWorkloadSpec(arkv1.ResourceKind_RESOURCE_KIND_POD, map[string]any{"image_ref": "nginx:1.27"})
	if err != nil {
		t.Fatalf("NormalizeWorkloadSpec default Pod: %v", err)
	}
	if podDef.VCPU != 1 || podDef.MilliCPU != 1000 || podDef.MemoryMiB != 256 || podDef.Stopped {
		t.Fatalf("unexpected Pod defaults: %+v", podDef)
	}

	consistent := []struct {
		spec    map[string]any
		wantRS  string
		stopped bool
	}{
		{map[string]any{"run_strategy": "Halted"}, "Halted", true},
		{map[string]any{"running": false}, "Halted", true},
		{map[string]any{"run_strategy": "Halted", "running": false}, "Halted", true},
		{map[string]any{"run_strategy": "Always", "running": true}, "Always", false},
	}
	for _, tc := range consistent {
		got, err := NormalizeWorkloadSpec(arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, tc.spec)
		if err != nil || got.RunStrategy != tc.wantRS || got.Stopped != tc.stopped {
			t.Fatalf("consistent spec %+v: got=%+v err=%v", tc.spec, got, err)
		}
	}

	conflicts := []map[string]any{
		{"vcpu": 2, "memory_mib": 1024, "run_strategy": "Always", "running": false},
		{"vcpu": 2, "memory_mib": 1024, "run_strategy": "Halted", "running": true},
		{"vcpu": 2, "memory_mib": 1024, "run_strategy": "Always", "runStrategy": "Halted"},
		{"vcpu": 2, "memory_mib": 1024, "run_strategy": "Bogus"},
		{"vcpu": 2, "memory_mib": 1024, "running": "false"},
	}
	for _, spec := range conflicts {
		if _, err := NormalizeWorkloadSpec(arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, spec); err == nil {
			t.Fatalf("expected NormalizeWorkloadSpec error for %+v", spec)
		}
		if _, err := BuildVirtualMachineYAML("prod-core", "bad-vm", spec); err == nil {
			t.Fatalf("expected BuildVirtualMachineYAML error for %+v", spec)
		}
	}
}

func TestUpdateVirtualMachinePowerYAMLSingleDocumentEnforcement(t *testing.T) {
	officialBase := `apiVersion: kubevirt.io/v1
kind: VirtualMachine
metadata:
  name: vm-multi
  namespace: prod-core
  annotations:
    ark.cloud/tenant: prod-core
    ark.cloud/run-strategy: Always
spec:
  runStrategy: Always
  template:
    spec:
      domain:
        devices:
          rng: {}
`
	companion := `---
apiVersion: v1
kind: ConfigMap
metadata:
  name: companion-cfg
  namespace: prod-core
data:
  key: keep-me
`
	if _, _, err := UpdateVirtualMachinePowerYAML([]byte(officialBase+companion), "prod-core", "vm-multi", "Halted"); err == nil {
		t.Fatalf("expected multi-doc official VM YAML to be rejected")
	}

	legacyMulti := `apiVersion: kubevirt.io/v1
kind: VirtualMachine
metadata:
  name: vm-legacy
  namespace: prod-core
  annotations:
    ark.cloud/tenant: prod-core
spec:
  vcpu: 2
  memory_mib: 2048
` + companion
	if _, _, err := UpdateVirtualMachinePowerYAML([]byte(legacyMulti), "prod-core", "vm-legacy", "Halted"); err == nil {
		t.Fatalf("expected multi-doc legacy VM YAML to be rejected")
	}

	malformedTrail := officialBase + "---\n: bad: [yaml\n"
	if _, _, err := UpdateVirtualMachinePowerYAML([]byte(malformedTrail), "prod-core", "vm-multi", "Halted"); err == nil {
		t.Fatalf("expected trailing malformed YAML after document separator to be rejected")
	}

	withEndMarker := officialBase + "...\n"
	updated, before, err := UpdateVirtualMachinePowerYAML([]byte(withEndMarker), "prod-core", "vm-multi", "Halted")
	if err != nil {
		t.Fatalf("single doc with ... end marker should succeed: %v", err)
	}
	if before != "Always" || !strings.Contains(string(updated), "runStrategy: Halted") || !strings.Contains(string(updated), "rng: {}") {
		t.Fatalf("unexpected updated single doc YAML (before=%q):\n%s", before, string(updated))
	}
}

func TestVirtualMachineBootOrderAndMultiNICProviderValidation(t *testing.T) {
	vmDataPVC, err := BuildVirtualMachineYAML("prod-core", "vm-data-pvc", map[string]any{
		"image_ref": "vm:v1",
		"volumes": []any{
			map[string]any{"volume_id": "data", "bootable": false},
		},
	})
	if err != nil {
		t.Fatalf("BuildVirtualMachineYAML image + data PVC: %v", err)
	}
	var rawData map[string]any
	if err := yaml.Unmarshal(vmDataPVC, &rawData); err != nil {
		t.Fatalf("unmarshal vmDataPVC: %v", err)
	}
	disksData := rawData["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)["domain"].(map[string]any)["devices"].(map[string]any)["disks"].([]any)
	if len(disksData) != 2 {
		t.Fatalf("expected 2 disks, got %+v", disksData)
	}
	if disksData[0].(map[string]any)["name"] != "containerdisk" || disksData[0].(map[string]any)["bootOrder"] != 1 ||
		disksData[1].(map[string]any)["bootOrder"] != 2 {
		t.Fatalf("expected containerdisk bootOrder=1 and data PVC bootOrder=2, got %+v", disksData)
	}

	vmBootPVC, err := BuildVirtualMachineYAML("prod-core", "vm-boot-pvc", map[string]any{
		"image_ref": "vm:v1",
		"volumes": []any{
			map[string]any{"volume_id": "os-disk", "bootable": true},
			map[string]any{"volume_id": "data-disk", "bootable": false},
		},
	})
	if err != nil {
		t.Fatalf("BuildVirtualMachineYAML boot PVC + image: %v", err)
	}
	var rawBoot map[string]any
	if err := yaml.Unmarshal(vmBootPVC, &rawBoot); err != nil {
		t.Fatalf("unmarshal vmBootPVC: %v", err)
	}
	disksBoot := rawBoot["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)["domain"].(map[string]any)["devices"].(map[string]any)["disks"].([]any)
	if len(disksBoot) != 3 ||
		disksBoot[0].(map[string]any)["bootOrder"] != 2 ||
		disksBoot[1].(map[string]any)["bootOrder"] != 1 ||
		disksBoot[2].(map[string]any)["bootOrder"] != 3 {
		t.Fatalf("expected os-disk=1, containerdisk=2, data-disk=3, got %+v", disksBoot)
	}

	if _, err := BuildVirtualMachineYAML("prod-core", "vm-two-boot", map[string]any{
		"image_ref": "vm:v1",
		"volumes": []any{
			map[string]any{"volume_id": "os-1", "bootable": true},
			map[string]any{"volume_id": "os-2", "bootable": true},
		},
	}); err == nil {
		t.Fatal("expected error when multiple bootable PVCs are specified")
	}

	vmNoImageDataPVC, err := BuildVirtualMachineYAML("prod-core", "vm-noimg-data", map[string]any{
		"volumes": []any{
			map[string]any{"volume_id": "data", "bootable": false},
		},
	})
	if err != nil {
		t.Fatalf("BuildVirtualMachineYAML omitted image + data PVC: %v", err)
	}
	var rawNoImgData map[string]any
	if err := yaml.Unmarshal(vmNoImageDataPVC, &rawNoImgData); err != nil {
		t.Fatalf("unmarshal vmNoImageDataPVC: %v", err)
	}
	tmplSpecNoImgData := rawNoImgData["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
	disksNoImgData := tmplSpecNoImgData["domain"].(map[string]any)["devices"].(map[string]any)["disks"].([]any)
	volsNoImgData := tmplSpecNoImgData["volumes"].([]any)
	if len(disksNoImgData) != 2 || len(volsNoImgData) != 2 {
		t.Fatalf("expected containerdisk + data PVC when image_ref omitted, got disks=%+v vols=%+v", disksNoImgData, volsNoImgData)
	}
	if disksNoImgData[0].(map[string]any)["name"] != "containerdisk" ||
		disksNoImgData[0].(map[string]any)["bootOrder"] != 1 ||
		disksNoImgData[1].(map[string]any)["bootOrder"] != 2 ||
		volsNoImgData[0].(map[string]any)["containerDisk"].(map[string]any)["image"] != DefaultVMContainerDiskImage {
		t.Fatalf("unexpected disks/vols for omitted image + data PVC: disks=%+v vols=%+v", disksNoImgData, volsNoImgData)
	}

	vmNoImageBootPVC, err := BuildVirtualMachineYAML("prod-core", "vm-noimg-boot", map[string]any{
		"volumes": []any{
			map[string]any{"volume_id": "os-only", "bootable": true},
			map[string]any{"volume_id": "data-only", "bootable": false},
		},
	})
	if err != nil {
		t.Fatalf("BuildVirtualMachineYAML omitted image + boot PVC: %v", err)
	}
	var rawNoImgBoot map[string]any
	if err := yaml.Unmarshal(vmNoImageBootPVC, &rawNoImgBoot); err != nil {
		t.Fatalf("unmarshal vmNoImageBootPVC: %v", err)
	}
	tmplSpecNoImgBoot := rawNoImgBoot["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
	disksNoImgBoot := tmplSpecNoImgBoot["domain"].(map[string]any)["devices"].(map[string]any)["disks"].([]any)
	volsNoImgBoot := tmplSpecNoImgBoot["volumes"].([]any)
	if len(disksNoImgBoot) != 2 || len(volsNoImgBoot) != 2 {
		t.Fatalf("expected only PVCs without containerdisk when image_ref omitted and bootable PVC present, got disks=%+v vols=%+v", disksNoImgBoot, volsNoImgBoot)
	}
	if disksNoImgBoot[0].(map[string]any)["name"] == "containerdisk" ||
		disksNoImgBoot[0].(map[string]any)["bootOrder"] != 1 ||
		disksNoImgBoot[1].(map[string]any)["bootOrder"] != 2 {
		t.Fatalf("expected boot PVC=1 and data PVC=2 without containerdisk, got disks=%+v", disksNoImgBoot)
	}

	dupProviderNICs := map[string]any{
		"nics": []any{
			map[string]any{"nic_name": "eth0", "subnet_id": "a", "ip_address": "10.0.1.2"},
			map[string]any{"nic_name": "eth1", "subnet_id": "b", "ip_address": "10.0.0.2"},
			map[string]any{"nic_name": "eth2", "subnet_id": "b", "ip_address": "10.0.0.3"},
		},
	}
	if _, err := BuildVirtualMachineYAML("team", "vm-dup-prov", dupProviderNICs); err == nil {
		t.Fatal("expected BuildVirtualMachineYAML error for duplicate secondary NIC provider")
	}
	if _, err := BuildPodYAML("team", "pod-dup-prov", dupProviderNICs); err == nil {
		t.Fatal("expected BuildPodYAML error for duplicate secondary NIC provider")
	}

	dupNameNICs := map[string]any{
		"nics": []any{
			map[string]any{"nic_name": "eth0", "subnet_id": "a"},
			map[string]any{"nic_name": "eth_1", "subnet_id": "b"},
			map[string]any{"nic_name": "ETH-1", "subnet_id": "c"},
		},
	}
	if _, err := BuildVirtualMachineYAML("team", "vm-dup-name", dupNameNICs); err == nil {
		t.Fatal("expected BuildVirtualMachineYAML error for duplicate normalized secondary NIC name")
	}
	if _, err := BuildPodYAML("team", "pod-dup-name", dupNameNICs); err == nil {
		t.Fatal("expected BuildPodYAML error for duplicate normalized secondary NIC name")
	}

	dupCaseProviderNICs := map[string]any{
		"nics": []any{
			map[string]any{"nic_name": "eth0", "subnet_id": "a", "ip_address": "10.0.1.2"},
			map[string]any{"nic_name": "eth1", "subnet_id": "SubB", "ip_address": "10.0.0.2"},
			map[string]any{"nic_name": "eth2", "subnet_id": "subb", "ip_address": "10.0.0.3"},
		},
	}
	if _, err := BuildVirtualMachineYAML("team", "vm-dup-case-prov", dupCaseProviderNICs); err == nil {
		t.Fatal("expected BuildVirtualMachineYAML error for case-variant duplicate secondary NIC provider")
	}
	if _, err := BuildPodYAML("team", "pod-dup-case-prov", dupCaseProviderNICs); err == nil {
		t.Fatal("expected BuildPodYAML error for case-variant duplicate secondary NIC provider")
	}
}

func TestParseManifestAndOwnedManifestSingleDocEnforcement(t *testing.T) {
	validDoc := []byte("apiVersion: kubeovn.io/v1\nkind: Vpc\nmetadata:\n  name: priv\n  annotations:\n    ark.cloud/tenant: prod-core\nspec:\n  cidr_block: 10.90.0.0/16\n")
	validWithEndMarker := append(append([]byte{}, validDoc...), []byte("...\n")...)
	if _, err := ParseManifest(validWithEndMarker); err != nil {
		t.Fatalf("ParseManifest with YAML end marker: %v", err)
	}
	if _, tenant, err := ParseOwnedManifest("tenants/prod-core/vpc/priv/manifest.yaml", validWithEndMarker); err != nil || tenant != "prod-core" {
		t.Fatalf("ParseOwnedManifest with YAML end marker: tenant=%q err=%v", tenant, err)
	}
	nsYAML, err := BuildNamespaceYAML("prod-core")
	if err != nil {
		t.Fatalf("BuildNamespaceYAML: %v", err)
	}
	if err := ValidateTreeTenantOwnership(map[string][]byte{
		"tenants/prod-core/namespace.yaml":         nsYAML,
		"tenants/prod-core/vpc/priv/manifest.yaml": validWithEndMarker,
	}); err != nil {
		t.Fatalf("ValidateTreeTenantOwnership valid tree: %v", err)
	}

	multiDoc := append(append([]byte{}, validDoc...), []byte("---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: rogue-cm\n  namespace: tenant-b\ndata:\n  key: val\n")...)
	malformedTrail := append(append([]byte{}, validDoc...), []byte("---\n: [broken\n")...)
	brokenYAML := []byte("apiVersion: [\nbroken\n")

	for _, tc := range []struct {
		name string
		path string
		raw  []byte
	}{
		{name: "multi-doc manifest", path: "tenants/prod-core/vpc/priv/manifest.yaml", raw: multiDoc},
		{name: "malformed trailing document", path: "tenants/prod-core/vpc/priv/manifest.yaml", raw: malformedTrail},
		{name: "broken yaml", path: "tenants/prod-core/vpc/priv/manifest.yaml", raw: brokenYAML},
		{name: "namespace tenant mismatch", path: "tenants/tenant-a/namespace.yaml", raw: nsYAML},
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
		{
			name: "plain configmap without plugin annotation",
			path: "tenants/prod-core/plugin/rogue/manifest.yaml",
			raw:  []byte("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: rogue\n  namespace: ark-system\n  annotations:\n    ark.cloud/tenant: prod-core\ndata:\n  status: ACTIVE\n"),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := ParseOwnedManifest(tc.path, tc.raw); err == nil || !strings.Contains(err.Error(), tc.path) {
				t.Fatalf("%s: expected ParseOwnedManifest error containing %q, got %v", tc.name, tc.path, err)
			}
			err := ValidateTreeTenantOwnership(map[string][]byte{tc.path: tc.raw})
			if err == nil || !strings.Contains(err.Error(), tc.path) {
				t.Fatalf("%s: expected error containing %q, got %v", tc.name, tc.path, err)
			}
		})
	}

	sysPluginYAML, err := BuildPluginYAML("system", "ext-dns-dhcp", map[string]any{"status": "ACTIVE"})
	if err != nil {
		t.Fatalf("BuildPluginYAML system: %v", err)
	}
	tenantPluginYAML, err := BuildPluginYAML("prod-core", "p1", map[string]any{"status": "ACTIVE"})
	if err != nil {
		t.Fatalf("BuildPluginYAML prod-core: %v", err)
	}
	validControls := map[string][]byte{
		"tenants/system/plugin/ext-dns-dhcp/manifest.yaml":  sysPluginYAML,
		"tenants/prod-core/plugin/p1/manifest.yaml":         tenantPluginYAML,
		"tenants/prod-core/plugin/legacy-plg/manifest.yaml": []byte("apiVersion: ark.cloud/v1\nkind: Plugin\nmetadata:\n  name: legacy-plg\n  namespace: prod-core\n"),
		"tenants/prod-core/floating-ip/fip-1/manifest.yaml": []byte("apiVersion: kubeovn.io/v1\nkind: IP\nmetadata:\n  name: fip-1\n  namespace: prod-core\nspec:\n  ipAddress: 203.0.113.10\n"),
		"tenants/prod-core/volume/vol-1/manifest.yaml":      []byte("apiVersion: ark.cloud/v1\nkind: Volume\nmetadata:\n  name: vol-1\n  namespace: prod-core\nspec:\n  size_gib: 10\n"),
		"tenants/system/node-roles/node-1/manifest.yaml":    []byte("apiVersion: ark.cloud/v1\nkind: NodeRoles\nmetadata:\n  name: node-1\n  annotations:\n    ark.cloud/tenant: system\n"),
	}
	if err := ValidateTreeTenantOwnership(validControls); err != nil {
		t.Fatalf("ValidateTreeTenantOwnership valid controls: %v", err)
	}
}

func TestValidateTreeTenantOwnershipDuplicateIdentityParity(t *testing.T) {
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
		name  string
		files map[string][]byte
	}{
		{
			name: "duplicate vpc name fallback across tenants",
			files: map[string][]byte{
				"tenants/prod-core/vpc/priv/manifest.yaml": vpcProdPriv,
				"tenants/tenant-b/vpc/priv/manifest.yaml":  vpcTenantBPriv,
			},
		},
		{
			name: "duplicate vpc explicit resource-id",
			files: map[string][]byte{
				"tenants/prod-core/vpc/vpc-a/manifest.yaml": vpcProdExpID,
				"tenants/tenant-b/vpc/vpc-b/manifest.yaml":  vpcTenantBExpID,
			},
		},
		{
			name: "duplicate subnet name and explicit resource-id",
			files: map[string][]byte{
				"tenants/prod-core/subnet/priv/manifest.yaml": subProd,
				"tenants/tenant-b/subnet/sub-b/manifest.yaml": subTenantB,
			},
		},
		{
			name: "duplicate volume across Volume and PVC",
			files: map[string][]byte{
				"tenants/prod-core/volume/priv/manifest.yaml": volProd,
				"tenants/tenant-b/volume/pvc-b/manifest.yaml": pvcTenantB,
			},
		},
		{
			name: "duplicate workload across VM and Pod name fallback",
			files: map[string][]byte{
				"tenants/prod-core/virtual-machine/priv/manifest.yaml": vmProd,
				"tenants/tenant-b/pod/priv/manifest.yaml":              podTenantB,
			},
		},
		{
			name: "duplicate workload across VM and Pod explicit resource-id",
			files: map[string][]byte{
				"tenants/prod-core/virtual-machine/vm-a/manifest.yaml": vmProdExp,
				"tenants/tenant-b/pod/pod-b/manifest.yaml":             podTenantBExp,
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateTreeTenantOwnership(tc.files)
			if err == nil || !strings.Contains(err.Error(), "duplicate") {
				t.Fatalf("%s: expected duplicate error, got %v", tc.name, err)
			}
		})
	}

	if err := ValidateTreeTenantOwnership(map[string][]byte{
		"tenants/prod-core/vpc/priv/manifest.yaml":             vpcProdPriv,
		"tenants/prod-core/subnet/priv/manifest.yaml":          subProd,
		"tenants/prod-core/volume/priv/manifest.yaml":          volProd,
		"tenants/prod-core/virtual-machine/priv/manifest.yaml": vmProd,
	}); err != nil {
		t.Fatalf("expected same id across distinct resource sets allowed, got %v", err)
	}
}

func TestBuildVirtualMachineGoldenImage(t *testing.T) {
	qcowSpec := map[string]any{
		"vcpu":               2,
		"memory_mib":         4096,
		"image_id":           "ubuntu-2404-a1b2c3d4",
		"image_format":       "IMAGE_FORMAT_QCOW2",
		"image_source_type":  "IMAGE_SOURCE_TYPE_UPLOAD",
		"image_min_disk_gib": 10,
		"boot_disk_gib":      25,
		"boot_storage_pool":  "ceph-nvme-block",
		"nics": []any{
			map[string]any{"nic_name": "eth0", "subnet_id": "sub-app", "ip_address": "10.20.1.50"},
		},
	}
	rawQCOW, err := BuildVirtualMachineYAML("prod-core", "vm-ubuntu", qcowSpec)
	if err != nil {
		t.Fatalf("BuildVirtualMachineYAML golden qcow2: %v", err)
	}
	yamlStr := string(rawQCOW)
	if strings.Contains(yamlStr, "source:\n          http") || strings.Contains(yamlStr, "http:") {
		t.Fatalf("golden DV template must never use CDI source.http: %s", yamlStr)
	}
	if !strings.Contains(yamlStr, "kind: DataSource") || !strings.Contains(yamlStr, "namespace: ark-images") || !strings.Contains(yamlStr, "storageClassName: ceph-nvme-block") {
		t.Fatalf("expected golden DataSource ref in ark-images with explicit storageClassName:\n%s", yamlStr)
	}
	doc, err := ParseManifest(rawQCOW)
	if err != nil {
		t.Fatalf("ParseManifest: %v", err)
	}
	rt := ExtractArkSpec(doc)
	if rt["image_id"] != "ubuntu-2404-a1b2c3d4" || rt["boot_storage_pool"] != "ceph-nvme-block" || rt["boot_disk_gib"] != 25 {
		t.Fatalf("ExtractArkSpec round-trip mismatch: %+v", rt)
	}

	isoSpec := map[string]any{
		"vcpu":               2,
		"memory_mib":         2048,
		"image_id":           "talos-iso-deadbeef",
		"image_format":       "IMAGE_FORMAT_ISO",
		"image_source_type":  "IMAGE_SOURCE_TYPE_URL",
		"image_min_disk_gib": 2,
		"boot_disk_gib":      40,
		"boot_storage_pool":  "longhorn-rwx",
	}
	rawISO, err := BuildVirtualMachineYAML("prod-core", "vm-iso", isoSpec)
	if err != nil {
		t.Fatalf("BuildVirtualMachineYAML golden iso: %v", err)
	}
	isoStr := string(rawISO)
	if !strings.Contains(isoStr, "cdrom:") || !strings.Contains(isoStr, "storage: 2Gi") || !strings.Contains(isoStr, "blank: {}") || !strings.Contains(isoStr, "storage: 40Gi") {
		t.Fatalf("expected ISO cdrom (2Gi) + blank rootdisk (40Gi):\n%s", isoStr)
	}

	conflictSpec := map[string]any{
		"image_id":          "ubuntu-2404-a1b2c3d4",
		"image_format":      "IMAGE_FORMAT_QCOW2",
		"boot_storage_pool": "ceph-nvme-block",
		"volumes": []any{
			map[string]any{"volume_id": "vol-1", "bootable": true},
		},
	}
	if _, err := BuildVirtualMachineYAML("prod-core", "vm-dup-boot", conflictSpec); err == nil {
		t.Fatalf("expected rejection when combining golden catalog boot with bootable PVC volume")
	}
}

func TestBuildVirtualMachineGoldenImageLongNamesPreserveDistinctRolesAndHashes(t *testing.T) {
	dns1123LabelPattern := regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

	type parsedDVInfo struct {
		templates []map[string]any
		volumes   map[string]string
		byName    map[string]map[string]any
	}

	inspectVM := func(t *testing.T, raw []byte) parsedDVInfo {
		t.Helper()
		var doc map[string]any
		if err := yaml.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("unmarshal vm yaml: %v", err)
		}
		spec := doc["spec"].(map[string]any)
		rawTemplates := spec["dataVolumeTemplates"].([]any)
		templates := make([]map[string]any, 0, len(rawTemplates))
		byName := make(map[string]map[string]any, len(rawTemplates))
		for _, item := range rawTemplates {
			tpl := item.(map[string]any)
			meta := tpl["metadata"].(map[string]any)
			dvName := meta["name"].(string)
			if len(dvName) > 63 || !dns1123LabelPattern.MatchString(dvName) {
				t.Fatalf("invalid DNS-1123 DataVolumeTemplate name %q (len=%d)", dvName, len(dvName))
			}
			if _, dup := byName[dvName]; dup {
				t.Fatalf("duplicate DataVolumeTemplate name %q", dvName)
			}
			byName[dvName] = tpl
			templates = append(templates, tpl)
		}
		vmTpl := spec["template"].(map[string]any)
		vmSpec := vmTpl["spec"].(map[string]any)
		rawVols := vmSpec["volumes"].([]any)
		volumes := make(map[string]string, len(rawVols))
		for _, item := range rawVols {
			vol := item.(map[string]any)
			volName := vol["name"].(string)
			dvRef := vol["dataVolume"].(map[string]any)
			volumes[volName] = dvRef["name"].(string)
		}
		return parsedDVInfo{templates: templates, volumes: volumes, byName: byName}
	}

	assertISO := func(t *testing.T, vmName string) (string, string) {
		t.Helper()
		raw, err := BuildVirtualMachineYAML("prod-core", vmName, map[string]any{
			"vcpu":               2,
			"memory_mib":         2048,
			"image_id":           "talos-iso-deadbeef",
			"image_format":       "IMAGE_FORMAT_ISO",
			"image_source_type":  "IMAGE_SOURCE_TYPE_URL",
			"image_min_disk_gib": 2,
			"boot_disk_gib":      40,
			"boot_storage_pool":  "longhorn-rwx",
		})
		if err != nil {
			t.Fatalf("BuildVirtualMachineYAML ISO %q: %v", vmName, err)
		}
		info := inspectVM(t, raw)
		if len(info.templates) != 2 {
			t.Fatalf("%q: expected 2 dataVolumeTemplates, got %d", vmName, len(info.templates))
		}
		isoName := info.volumes["installmedia"]
		rootName := info.volumes["rootdisk"]
		if isoName == "" || rootName == "" || isoName == rootName {
			t.Fatalf("%q: expected distinct non-empty installmedia/rootdisk names, got iso=%q root=%q", vmName, isoName, rootName)
		}
		if !strings.HasSuffix(isoName, "-iso") {
			t.Fatalf("%q: expected installmedia DV name to preserve -iso suffix, got %q", vmName, isoName)
		}
		if !strings.HasSuffix(rootName, "-root") {
			t.Fatalf("%q: expected rootdisk DV name to preserve -root suffix, got %q", vmName, rootName)
		}
		isoSpec := info.byName[isoName]["spec"].(map[string]any)
		srcRef := isoSpec["sourceRef"].(map[string]any)
		if srcRef["kind"] != "DataSource" || srcRef["name"] != "talos-iso-deadbeef" || srcRef["namespace"] != "ark-images" {
			t.Fatalf("%q: unexpected installmedia sourceRef: %+v", vmName, srcRef)
		}
		rootSpec := info.byName[rootName]["spec"].(map[string]any)
		rootSrc := rootSpec["source"].(map[string]any)
		if _, hasBlank := rootSrc["blank"]; !hasBlank {
			t.Fatalf("%q: expected rootdisk blank source, got %+v", vmName, rootSrc)
		}
		return isoName, rootName
	}

	assertBoot := func(t *testing.T, vmName string) string {
		t.Helper()
		raw, err := BuildVirtualMachineYAML("prod-core", vmName, map[string]any{
			"vcpu":               2,
			"memory_mib":         4096,
			"image_id":           "ubuntu-2404-a1b2c3d4",
			"image_format":       "IMAGE_FORMAT_QCOW2",
			"image_source_type":  "IMAGE_SOURCE_TYPE_UPLOAD",
			"image_min_disk_gib": 10,
			"boot_disk_gib":      25,
			"boot_storage_pool":  "ceph-nvme-block",
		})
		if err != nil {
			t.Fatalf("BuildVirtualMachineYAML QCOW2 %q: %v", vmName, err)
		}
		info := inspectVM(t, raw)
		if len(info.templates) != 1 {
			t.Fatalf("%q: expected 1 dataVolumeTemplate, got %d", vmName, len(info.templates))
		}
		bootName := info.volumes["bootdisk"]
		if !strings.HasSuffix(bootName, "-boot") {
			t.Fatalf("%q: expected bootdisk DV name to preserve -boot suffix, got %q", vmName, bootName)
		}
		bootSpec := info.byName[bootName]["spec"].(map[string]any)
		srcRef := bootSpec["sourceRef"].(map[string]any)
		if srcRef["kind"] != "DataSource" || srcRef["name"] != "ubuntu-2404-a1b2c3d4" || srcRef["namespace"] != "ark-images" {
			t.Fatalf("%q: unexpected bootdisk sourceRef: %+v", vmName, srcRef)
		}
		return bootName
	}

	singleNames := []string{
		strings.Repeat("a", 61),
		strings.Repeat("a", 62),
		strings.Repeat("a", 63),
		strings.Repeat("a", 48) + "-" + strings.Repeat("b", 14),
	}
	for _, vmName := range singleNames {
		assertISO(t, vmName)
		assertBoot(t, vmName)
	}

	for _, length := range []int{61, 62, 63} {
		vm1 := strings.Repeat("a", length-1) + "1"
		vm2 := strings.Repeat("a", length-1) + "2"
		iso1, root1 := assertISO(t, vm1)
		iso2, root2 := assertISO(t, vm2)
		seenISO := map[string]bool{iso1: true, root1: true, iso2: true, root2: true}
		if len(seenISO) != 4 {
			t.Fatalf("len=%d: expected 4 distinct ISO/root DV names across %q and %q, got %q %q %q %q", length, vm1, vm2, iso1, root1, iso2, root2)
		}
		boot1 := assertBoot(t, vm1)
		boot2 := assertBoot(t, vm2)
		if boot1 == boot2 {
			t.Fatalf("len=%d: expected distinct boot DV names across %q and %q, got %q", length, vm1, vm2, boot1)
		}
	}
}
