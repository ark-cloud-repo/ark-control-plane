package cache

import (
	"strings"
	"testing"

	"github.com/ark-cloud-os/ark-control-plane/pkg/adapters"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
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
		raw  []byte
	}{
		{
			name: "multi-doc manifest",
			raw:  append(append([]byte{}, unlabeledVpc...), []byte("---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: rogue\n  namespace: tenant-b\n")...),
		},
		{
			name: "malformed trailing document",
			raw:  append(append([]byte{}, unlabeledVpc...), []byte("---\n: [broken\n")...),
		},
		{
			name: "corrupted yaml",
			raw:  []byte("apiVersion: [\nbroken\n"),
		},
	} {
		err := store.SyncFromGitTree(map[string][]byte{
			"tenants/tenant-a/volume/vol-rwx/manifest.yaml": pvcYAML,
			"tenants/tenant-a/vpc/priv/manifest.yaml":       tc.raw,
		}, &arkv1.RevisionRef{Id: "rev-reject"})
		if err == nil || !strings.Contains(err.Error(), "tenants/tenant-a/vpc/priv/manifest.yaml") {
			t.Fatalf("%s: expected SyncFromGitTree error containing path, got %v", tc.name, err)
		}
		if _, stillVpc := store.GetVpc("tenant-a", "priv"); !stillVpc {
			t.Fatalf("%s: rejected SyncFromGitTree wiped existing tenant-a Vpc", tc.name)
		}
	}
}
