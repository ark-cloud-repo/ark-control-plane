package k8s

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	"github.com/ark-cloud-os/ark-control-plane/pkg/gitengine"
	"github.com/ark-cloud-os/ark-control-plane/pkg/images"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	k8scache "k8s.io/client-go/tools/cache"
)

type r3FullImageObserver struct {
	reg   *images.Registry
	ciMgr *images.CloudInitManager
}

func (o r3FullImageObserver) UpsertObservedImage(img *arkv1.CatalogImage) {
	o.reg.UpsertObservedImage(img)
}

func (o r3FullImageObserver) RemoveObservedImage(id string) {
	o.reg.RemoveObservedImage(id)
}

func (o r3FullImageObserver) SyncLiveReferences(refs map[string]map[string]struct{}) {
	o.reg.SyncLiveReferences(refs)
}

func (o r3FullImageObserver) SyncLiveSecretRefs(tenantRefs map[string]map[string]struct{}) {
	o.ciMgr.SyncLiveSecretRefs(tenantRefs)
}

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

func TestR3ConcurrentLiveRefsAndCatalogReconcilePreserveLatestState(t *testing.T) {
	t.Run("reverse_completion_dv_vs_vm_live_refs", func(t *testing.T) {
		ctx := context.Background()
		store := cache.NewStore(true)
		syncer := NewClusterSyncer(nil, store, "")
		vmStore := k8scache.NewStore(k8scache.MetaNamespaceKeyFunc)
		vmiStore := k8scache.NewStore(k8scache.MetaNamespaceKeyFunc)
		dvStore := k8scache.NewStore(k8scache.MetaNamespaceKeyFunc)
		syncer.mu.Lock()
		syncer.vmStore = vmStore
		syncer.vmiStore = vmiStore
		syncer.dvStore = dvStore
		syncer.mu.Unlock()

		eng, err := gitengine.OpenBare(filepath.Join(t.TempDir(), "state.git"), gitengine.NewMutexLease())
		if err != nil {
			t.Fatalf("OpenBare: %v", err)
		}

		reg := images.NewRegistry(images.RegistryOptions{})
		reg.SetLiveSynced(true)
		reg.SyncGitReferences(nil)
		img, err := reg.RegisterOciImage(ctx, &arkv1.RegisterOciImageRequest{
			Name:   "race-oci",
			OciRef: "ghcr.io/ark/ubuntu:24.04",
		})
		if err != nil {
			t.Fatalf("RegisterOciImage: %v", err)
		}

		ciStore := images.NewMemoryCloudInitSecretStore()
		ciMgr := images.NewCloudInitManager(ciStore)
		ciMgr.SetLiveSynced(true)
		immutable := true
		secretName := "vm-race-cloudinit-v1-abcd1234"
		if err := ciStore.CreateImmutableSecret(ctx, "prod-core", &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Name:      secretName,
				Namespace: "prod-core",
				Labels: map[string]string{
					images.LabelCloudInitSecret: "true",
					images.LabelCloudInitWork:   "vm-race",
				},
			},
			Immutable: &immutable,
			Data:      map[string][]byte{"userdata": []byte("#cloud-config\n")},
		}); err != nil {
			t.Fatalf("CreateImmutableSecret: %v", err)
		}

		syncer.SetImageObserver(r3FullImageObserver{reg: reg, ciMgr: ciMgr})

		listedCh := make(chan struct{})
		releaseCh := make(chan struct{})
		var once sync.Once
		syncer.mu.Lock()
		syncer.afterLiveRefListHook = func() {
			once.Do(func() {
				close(listedCh)
				<-releaseCh
			})
		}
		syncer.mu.Unlock()

		tenantDV := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "cdi.kubevirt.io/v1beta1",
			"kind":       "DataVolume",
			"metadata": map[string]any{
				"name":      "unrelated-dv",
				"namespace": "prod-core",
			},
		}}
		dvDone := make(chan struct{})
		go func() {
			syncer.onDataVolumeUpsert(tenantDV)
			close(dvDone)
		}()

		<-listedCh

		vm := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "kubevirt.io/v1",
			"kind":       "VirtualMachine",
			"metadata": map[string]any{
				"name":        "vm-race",
				"namespace":   "prod-core",
				"annotations": map[string]any{"ark.cloud/image-id": img.Id},
			},
			"spec": map[string]any{
				"template": map[string]any{
					"spec": map[string]any{
						"volumes": []any{
							map[string]any{
								"name": "cloudinitdisk",
								"cloudInitNoCloud": map[string]any{
									"secretRef": map[string]any{"name": secretName},
								},
							},
						},
					},
				},
			},
		}}
		_ = vmStore.Add(vm)
		vmDone := make(chan struct{})
		go func() {
			syncer.onVMUpsert(vm)
			close(vmDone)
		}()

		select {
		case <-vmDone:
			close(releaseCh)
			<-dvDone
			t.Fatalf("expected onVMUpsert live ref recompute to serialize behind active DV recompute")
		case <-time.After(80 * time.Millisecond):
		}

		close(releaseCh)
		<-dvDone
		<-vmDone

		if err := reg.DeleteImage(ctx, img.Id); !errors.Is(err, images.ErrImageInUse) {
			t.Fatalf("expected ErrImageInUse preserved for VM live ref after reverse-start race, got %v", err)
		}
		deleted, gcErr := ciMgr.GcUnreferencedSecretsWithEngine(ctx, "prod-core", eng)
		if gcErr != nil || len(deleted) != 0 {
			t.Fatalf("expected Secret preserved by live ref after reverse-start race, got deleted=%v err=%v", deleted, gcErr)
		}
	})

	t.Run("reverse_completion_dv_vs_ds_catalog_image", func(t *testing.T) {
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

		imgID := "img-r3-catalog-race"
		baseAnns := map[string]any{
			"ark.cloud/image-name":   "debian-12",
			"ark.cloud/image-os":     "Debian 12",
			"ark.cloud/image-arch":   "amd64",
			"ark.cloud/image-format": arkv1.ImageFormat_IMAGE_FORMAT_QCOW2.String(),
			"ark.cloud/image-source": arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_UPLOAD.String(),
			"ark.cloud/storage-pool": "ceph-nvme-block",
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
			"status": map[string]any{"phase": "Succeeded"},
		}}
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
		_ = dvStore.Add(dv)
		_ = dsStore.Add(ds)

		readCh := make(chan struct{})
		releaseCh := make(chan struct{})
		var once sync.Once
		syncer.mu.Lock()
		syncer.afterCatalogImageReadHook = func() {
			once.Do(func() {
				close(readCh)
				<-releaseCh
			})
		}
		syncer.mu.Unlock()

		dvDone := make(chan struct{})
		go func() {
			syncer.onDataVolumeUpsert(dv)
			close(dvDone)
		}()

		<-readCh

		ds.SetAnnotations(map[string]string{
			"ark.cloud/image-name":        "debian-12",
			"ark.cloud/image-os":          "Debian 12",
			"ark.cloud/image-arch":        "amd64",
			"ark.cloud/image-format":      arkv1.ImageFormat_IMAGE_FORMAT_QCOW2.String(),
			"ark.cloud/image-source":      arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_UPLOAD.String(),
			"ark.cloud/storage-pool":      "ceph-nvme-block",
			"ark.cloud/image-verified":    "true",
			"ark.cloud/image-sha256":      "beadfeed",
			"ark.cloud/image-size-bytes":  "2097152",
			"ark.cloud/image-virtual-gib": "10",
		})
		_ = dsStore.Update(ds)
		dsDone := make(chan struct{})
		go func() {
			syncer.onDataSourceUpsert(ds)
			close(dsDone)
		}()

		select {
		case <-dsDone:
			close(releaseCh)
			<-dvDone
			t.Fatalf("expected onDataSourceUpsert catalog reconcile to serialize behind active DV reconcile")
		case <-time.After(80 * time.Millisecond):
		}

		close(releaseCh)
		<-dvDone
		<-dsDone

		cur, ok := reg.GetImage(imgID)
		if !ok || cur.Status != arkv1.ImageStatus_IMAGE_STATUS_READY || cur.Sha256Checksum != "beadfeed" {
			t.Fatalf("expected READY verified image preserved after reverse-start race, got ok=%v cur=%+v", ok, cur)
		}
	})
}
