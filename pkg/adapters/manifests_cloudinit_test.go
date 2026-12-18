package adapters

import (
	"strings"
	"testing"
)

func TestBuildVirtualMachineCloudInitAndPlaintextGuard(t *testing.T) {
	qcowSpec := map[string]any{
		"vcpu":               2,
		"memory_mib":         4096,
		"image_id":           "ubuntu-2404-a1b2c3d4",
		"image_format":       "IMAGE_FORMAT_QCOW2",
		"image_source_type":  "IMAGE_SOURCE_TYPE_UPLOAD",
		"image_min_disk_gib": 10,
		"boot_disk_gib":      25,
		"boot_storage_pool":  "ceph-nvme-block",
		"cloud_init": map[string]any{
			"secret_name":         "vm-ubuntu-cloudinit-v1-abcd",
			"username":            "ubuntu",
			"password_configured": true,
			"ssh_authorized_keys": []any{"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey user@host"},
		},
		"nics": []any{
			map[string]any{"nic_name": "eth0", "subnet_id": "sub-app", "ip_address": "10.20.1.50"},
		},
	}
	rawQCOW, err := BuildVirtualMachineYAML("prod-core", "vm-ubuntu", qcowSpec)
	if err != nil {
		t.Fatalf("BuildVirtualMachineYAML golden qcow2: %v", err)
	}
	yamlStr := string(rawQCOW)
	if !strings.Contains(yamlStr, "cloudInitNoCloud") || !strings.Contains(yamlStr, "vm-ubuntu-cloudinit-v1-abcd") {
		t.Fatalf("expected cloudInitNoCloud secretRef:\n%s", yamlStr)
	}
	doc, err := ParseManifest(rawQCOW)
	if err != nil {
		t.Fatalf("ParseManifest: %v", err)
	}
	rt := ExtractArkSpec(doc)
	ciMap, ok := rt["cloud_init"].(map[string]any)
	if !ok || ciMap["secret_name"] != "vm-ubuntu-cloudinit-v1-abcd" || ciMap["username"] != "ubuntu" || ciMap["password_configured"] != true {
		t.Fatalf("ExtractArkSpec cloud_init mismatch: %+v", rt["cloud_init"])
	}
	if got := ExtractVMCloudInitSecretName(rawQCOW); got != "vm-ubuntu-cloudinit-v1-abcd" {
		t.Fatalf("ExtractVMCloudInitSecretName = %q, want vm-ubuntu-cloudinit-v1-abcd", got)
	}
	vmPath, _ := ManifestPath("prod-core", 1, "vm-ubuntu")
	byTenant := ExtractGitCloudInitSecretsByTenant(map[string][]byte{vmPath: rawQCOW})
	if _, exists := byTenant["prod-core"]["vm-ubuntu-cloudinit-v1-abcd"]; !exists {
		t.Fatalf("ExtractGitCloudInitSecretsByTenant missing secret: %+v", byTenant)
	}

	for _, bad := range []map[string]any{
		{
			"image_id":          "ubuntu-2404-a1b2c3d4",
			"boot_storage_pool": "ceph-nvme-block",
			"password":          "super-secret-plaintext",
		},
		{
			"image_id":          "ubuntu-2404-a1b2c3d4",
			"boot_storage_pool": "ceph-nvme-block",
			"cloud_init_input":  map[string]any{"username": "ubuntu", "password": "pw"},
		},
		{
			"image_id":          "ubuntu-2404-a1b2c3d4",
			"boot_storage_pool": "ceph-nvme-block",
			"cloud_init":        map[string]any{"password": "pw"},
		},
	} {
		if _, err := BuildVirtualMachineYAML("prod-core", "vm-secret-leak", bad); err == nil || !strings.Contains(err.Error(), "PLAINTEXT_SECRET_FORBIDDEN") {
			t.Fatalf("expected PLAINTEXT_SECRET_FORBIDDEN for %+v, got %v", bad, err)
		}
	}
}

func TestTenantCloudInitRoleBindingManifestAndOwnership(t *testing.T) {
	p := TenantCloudInitRBACPath("prod-core")
	if !IsManagedTenantManifestPath(p) {
		t.Fatalf("expected %s to be recognized as managed tenant manifest path", p)
	}
	raw, err := BuildTenantCloudInitRoleBindingYAML("prod-core")
	if err != nil {
		t.Fatalf("BuildTenantCloudInitRoleBindingYAML: %v", err)
	}
	doc, tenant, err := ParseOwnedManifest(p, raw)
	if err != nil || tenant != "prod-core" || doc.Kind != "RoleBinding" {
		t.Fatalf("ParseOwnedManifest valid cloudinit-rbac failed: tenant=%q err=%v", tenant, err)
	}

	tampered := strings.ReplaceAll(string(raw), "ark-cloudinit-secret-manager", "cluster-admin")
	if _, _, err := ParseOwnedManifest(p, []byte(tampered)); err == nil {
		t.Fatal("expected tampered roleRef/name cloudinit-rbac to be rejected")
	}
	wrongNS := strings.ReplaceAll(string(raw), "namespace: prod-core", "namespace: other-ns")
	if _, _, err := ParseOwnedManifest(p, []byte(wrongNS)); err == nil {
		t.Fatal("expected cross-namespace cloudinit-rbac to be rejected")
	}
	wrongSubj := strings.ReplaceAll(string(raw), "name: ark-control-plane", "name: rogue-sa")
	if _, _, err := ParseOwnedManifest(p, []byte(wrongSubj)); err == nil {
		t.Fatal("expected rogue subject cloudinit-rbac to be rejected")
	}
}
