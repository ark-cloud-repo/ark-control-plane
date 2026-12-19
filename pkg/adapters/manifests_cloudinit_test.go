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

func TestTenantCDICloneRoleBindingManifestAndOwnership(t *testing.T) {
	if !IsSystemNamespace("ark-images") || !IsAutoManagedNamespaceExcluded("ark-images") {
		t.Fatal("expected ark-images to be classified as excluded system namespace")
	}
	for _, excluded := range []string{"ark-images", "kube-system", "default"} {
		if _, err := BuildTenantCDICloneRoleBindingYAML(excluded); err == nil {
			t.Fatalf("expected BuildTenantCDICloneRoleBindingYAML(%q) to fail", excluded)
		}
	}
	p := TenantCDICloneRBACPath("prod-core")
	if !IsManagedTenantManifestPath(p) {
		t.Fatalf("expected %s to be recognized as managed tenant manifest path", p)
	}
	raw, err := BuildTenantCDICloneRoleBindingYAML("prod-core")
	if err != nil {
		t.Fatalf("BuildTenantCDICloneRoleBindingYAML: %v", err)
	}
	doc, tenant, err := ParseOwnedManifest(p, raw)
	if err != nil || tenant != "prod-core" || doc.Kind != "RoleBinding" || doc.Metadata.Namespace != "ark-images" || doc.Metadata.Name != "ark-cdi-clone-prod-core" {
		t.Fatalf("ParseOwnedManifest valid cdi-clone-rbac failed: tenant=%q doc=%+v err=%v", tenant, doc, err)
	}

	cases := []struct {
		name string
		path string
		body string
	}{
		{
			name: "tampered roleRef",
			path: p,
			body: strings.ReplaceAll(string(raw), "ark-cdi-image-cloner", "cluster-admin"),
		},
		{
			name: "wrong metadata namespace",
			path: p,
			body: strings.Replace(string(raw), "namespace: ark-images", "namespace: prod-core", 1),
		},
		{
			name: "wrong metadata name",
			path: p,
			body: strings.Replace(string(raw), "name: ark-cdi-clone-prod-core", "name: ark-cdi-clone-other", 1),
		},
		{
			name: "wrong non-empty apiVersion",
			path: p,
			body: strings.Replace(string(raw), "apiVersion: rbac.authorization.k8s.io/v1", "apiVersion: v1", 1),
		},
		{
			name: "wrong rbac beta apiVersion",
			path: p,
			body: strings.Replace(string(raw), "apiVersion: rbac.authorization.k8s.io/v1", "apiVersion: rbac.authorization.k8s.io/v1beta1", 1),
		},
		{
			name: "missing prune disabled annotation",
			path: p,
			body: strings.Replace(string(raw), "    kustomize.toolkit.fluxcd.io/prune: disabled\n", "", 1),
		},
		{
			name: "wrong prune annotation value",
			path: p,
			body: strings.Replace(string(raw), "kustomize.toolkit.fluxcd.io/prune: disabled", "kustomize.toolkit.fluxcd.io/prune: enabled", 1),
		},
		{
			name: "group wildcard subject",
			path: p,
			body: strings.Replace(
				string(raw),
				"kind: ServiceAccount\n      name: default\n      namespace: prod-core",
				"apiGroup: rbac.authorization.k8s.io\n      kind: Group\n      name: system:serviceaccounts",
				1,
			),
		},
		{
			name: "extra subject",
			path: p,
			body: string(raw) + "    - kind: ServiceAccount\n      name: default\n      namespace: other-ns\n",
		},
		{
			name: "mismatched subject namespace",
			path: p,
			body: strings.Replace(string(raw), "      namespace: prod-core", "      namespace: other-ns", 1),
		},
		{
			name: "subject with apiGroup",
			path: p,
			body: strings.Replace(string(raw), "    - kind: ServiceAccount", "    - apiGroup: rbac.authorization.k8s.io\n      kind: ServiceAccount", 1),
		},
		{
			name: "excluded system namespace",
			path: TenantCDICloneRBACPath("kube-system"),
			body: strings.ReplaceAll(string(raw), "prod-core", "kube-system"),
		},
		{
			name: "excluded ark-images namespace",
			path: TenantCDICloneRBACPath("ark-images"),
			body: strings.ReplaceAll(string(raw), "prod-core", "ark-images"),
		},
		{
			name: "excluded default namespace",
			path: TenantCDICloneRBACPath("default"),
			body: strings.ReplaceAll(string(raw), "prod-core", "default"),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := ParseOwnedManifest(tc.path, []byte(tc.body)); err == nil {
				t.Fatalf("expected %s to be rejected:\n%s", tc.name, tc.body)
			}
		})
	}
}
