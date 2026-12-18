package k8s

import (
	"testing"

	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	"github.com/ark-cloud-os/ark-control-plane/pkg/images"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	k8scache "k8s.io/client-go/tools/cache"
)

type r2ImageObserver struct {
	reg *images.Registry
}

func (o r2ImageObserver) UpsertObservedImage(img *arkv1.CatalogImage) {
	o.reg.UpsertObservedImage(img)
}

func (o r2ImageObserver) RemoveObservedImage(id string) {
	o.reg.RemoveObservedImage(id)
}

func (o r2ImageObserver) SyncLiveReferences(refs map[string]map[string]struct{}) {
	o.reg.SyncLiveReferences(refs)
}

func (o r2ImageObserver) SyncLiveSecretRefs(map[string]map[string]struct{}) {}

func TestR2NodeMultiInternalIPSyncAndSSRFStore(t *testing.T) {
	store := cache.NewStore(true)
	syncer := NewClusterSyncer(nil, store, "")

	var callbackFired bool
	syncer.SetRequiredInformersSyncedCallback(func() {
		callbackFired = true
	})

	syncer.mu.Lock()
	syncer.nodeSynced = func() bool { return false }
	syncer.mu.Unlock()
	if syncer.HasNodesSynced() {
		t.Fatalf("expected HasNodesSynced=false before node informer sync")
	}

	syncer.mu.Lock()
	syncer.nodeSynced = func() bool { return true }
	syncer.mu.Unlock()
	if !syncer.HasNodesSynced() {
		t.Fatalf("expected HasNodesSynced=true once node informer syncs")
	}
	syncer.SetSyncedStateForTest(true, true, true)
	syncer.notifyRequiredInformersSynced()
	if !callbackFired {
		t.Fatalf("expected required informers callback to fire")
	}

	node := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "v1",
		"kind":       "Node",
		"metadata":   map[string]any{"name": "ark-lab-01"},
		"status": map[string]any{
			"addresses": []any{
				map[string]any{"type": "InternalIP", "address": "192.168.200.72"},
				map[string]any{"type": "InternalIP", "address": "10.96.0.72"},
				map[string]any{"type": "ExternalIP", "address": "203.0.113.10"},
			},
			"conditions": []any{map[string]any{"type": "Ready", "status": "True"}},
		},
	}}
	syncer.onNodeUpsert(node)

	ips := store.ListAllNodeInternalIPs()
	seen := make(map[string]bool, len(ips))
	for _, ip := range ips {
		seen[ip.String()] = true
	}
	if !seen["192.168.200.72"] || !seen["10.96.0.72"] || seen["203.0.113.10"] {
		t.Fatalf("expected both InternalIPs and no ExternalIP, got %v", ips)
	}

	syncer.onNodeDelete(node)
	if len(store.ListAllNodeInternalIPs()) != 0 {
		t.Fatalf("expected node InternalIPs removed on delete, got %v", store.ListAllNodeInternalIPs())
	}
}

func TestR2ObservedCatalogImageRequiresDVAndDSAndVerifiedAnnotation(t *testing.T) {
	store := cache.NewStore(true)
	syncer := NewClusterSyncer(nil, store, "")
	dvStore := k8scache.NewStore(k8scache.MetaNamespaceKeyFunc)
	dsStore := k8scache.NewStore(k8scache.MetaNamespaceKeyFunc)
	syncer.mu.Lock()
	syncer.dvStore = dvStore
	syncer.dsStore = dsStore
	syncer.mu.Unlock()

	reg := images.NewRegistry(images.RegistryOptions{})
	syncer.SetImageObserver(r2ImageObserver{reg: reg})

	imgID := "img-restart-verify"
	baseAnns := map[string]any{
		"ark.cloud/image-name":   "ubuntu-2404",
		"ark.cloud/image-os":     "Ubuntu",
		"ark.cloud/image-arch":   "amd64",
		"ark.cloud/image-format": arkv1.ImageFormat_IMAGE_FORMAT_QCOW2.String(),
		"ark.cloud/image-source": arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_UPLOAD.String(),
		"ark.cloud/storage-pool": "ceph-nvme-block",
	}

	ds := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "cdi.kubevirt.io/v1beta1",
		"kind":       "DataSource",
		"metadata": map[string]any{
			"name":        imgID,
			"namespace":   images.ImagesNamespace,
			"labels":      map[string]any{"ark.cloud/catalog-image": "true"},
			"annotations": baseAnns,
		},
		"status": map[string]any{
			"conditions": []any{map[string]any{"type": "Ready", "status": "True"}},
		},
	}}
	_ = dsStore.Add(ds)
	syncer.onDataSourceUpsert(ds)

	cur, ok := reg.GetImage(imgID)
	if !ok || cur.Status != arkv1.ImageStatus_IMAGE_STATUS_IMPORTING {
		t.Fatalf("DS-before-DV must stay IMPORTING, got ok=%v status=%v", ok, cur)
	}

	dv := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "cdi.kubevirt.io/v1beta1",
		"kind":       "DataVolume",
		"metadata": map[string]any{
			"name":        imgID,
			"namespace":   images.ImagesNamespace,
			"labels":      map[string]any{"ark.cloud/catalog-image": "true"},
			"annotations": baseAnns,
		},
		"spec": map[string]any{
			"storage": map[string]any{
				"storageClassName": "ceph-nvme-block",
				"resources":        map[string]any{"requests": map[string]any{"storage": "20Gi"}},
			},
		},
		"status": map[string]any{"phase": "Succeeded"},
	}}
	_ = dvStore.Add(dv)
	syncer.onDataVolumeUpsert(dv)

	cur, _ = reg.GetImage(imgID)
	if cur.Status == arkv1.ImageStatus_IMAGE_STATUS_READY {
		t.Fatalf("DV Succeeded + DS Ready WITHOUT image-verified must stay non-READY, got %+v", cur)
	}

	verifiedAnns := map[string]string{
		"ark.cloud/image-name":        "ubuntu-2404",
		"ark.cloud/image-os":          "Ubuntu",
		"ark.cloud/image-arch":        "amd64",
		"ark.cloud/image-format":      arkv1.ImageFormat_IMAGE_FORMAT_QCOW2.String(),
		"ark.cloud/image-source":      arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_UPLOAD.String(),
		"ark.cloud/storage-pool":      "ceph-nvme-block",
		"ark.cloud/image-verified":    "true",
		"ark.cloud/image-sha256":      "abc123",
		"ark.cloud/image-size-bytes":  "1048576",
		"ark.cloud/image-virtual-gib": "20",
	}
	ds.SetAnnotations(verifiedAnns)
	_ = dsStore.Update(ds)
	syncer.onDataSourceUpsert(ds)

	cur, _ = reg.GetImage(imgID)
	if cur.Status != arkv1.ImageStatus_IMAGE_STATUS_READY || cur.Sha256Checksum != "abc123" || cur.VirtualDiskGib != 20 {
		t.Fatalf("expected READY image once DV Succeeded + DS Ready + image-verified=true, got %+v", cur)
	}
}
