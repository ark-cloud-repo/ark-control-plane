package k8s

import (
	"context"
	"errors"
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

type r2ImageObserver struct {
	reg   *images.Registry
	ciMgr *images.CloudInitManager
}

func (o r2ImageObserver) UpsertObservedImage(img *arkv1.CatalogImage, meta images.ObservedImageMeta) {
	o.reg.UpsertObservedImageWithMeta(img, meta)
}

func (o r2ImageObserver) RemoveObservedImage(id string) {
	o.reg.RemoveObservedImage(id)
}

func (o r2ImageObserver) SyncLiveReferences(refs map[string]map[string]struct{}) {
	o.reg.SyncLiveReferences(refs)
}

func (o r2ImageObserver) SyncLiveSecretRefs(tenantRefs map[string]map[string]struct{}) {
	if o.ciMgr != nil {
		o.ciMgr.SyncLiveSecretRefs(tenantRefs)
	}
}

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
			"labels":      map[string]any{"ark.cloud/catalog-image": "true", "app.kubernetes.io/managed-by": "ark-control-plane"},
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
			"labels":      map[string]any{"ark.cloud/catalog-image": "true", "app.kubernetes.io/managed-by": "ark-control-plane"},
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

		syncer.SetImageObserver(r2ImageObserver{reg: reg})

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
				"labels":      map[string]any{"ark.cloud/catalog-image": "true", "app.kubernetes.io/managed-by": "ark-control-plane"},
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
				"labels":      map[string]any{"ark.cloud/catalog-image": "true", "app.kubernetes.io/managed-by": "ark-control-plane"},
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

func TestR4RestartWithTerminatingDVOrDSBlocksReadyAndCloneInBothOrders(t *testing.T) {
	ctx := context.Background()
	makeObjects := func(imgID string, dvTerminating, dsTerminating bool) (*unstructured.Unstructured, *unstructured.Unstructured) {
		anns := map[string]any{
			"ark.cloud/image-name":        "ubuntu-terminating",
			"ark.cloud/image-os":          "Ubuntu 24.04",
			"ark.cloud/image-arch":        "amd64",
			"ark.cloud/image-format":      arkv1.ImageFormat_IMAGE_FORMAT_QCOW2.String(),
			"ark.cloud/image-source":      arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_UPLOAD.String(),
			"ark.cloud/storage-pool":      "ceph-nvme-block",
			"ark.cloud/image-verified":    "true",
			"ark.cloud/image-sha256":      "cafebabe",
			"ark.cloud/image-size-bytes":  "1048576",
			"ark.cloud/image-virtual-gib": "10",
		}
		dvMeta := map[string]any{
			"name":      imgID,
			"namespace": images.ImagesNamespace,
			"labels": map[string]any{
				"ark.cloud/catalog-image":      "true",
				"app.kubernetes.io/managed-by": "ark-control-plane",
			},
			"annotations": anns,
		}
		if dvTerminating {
			dvMeta["deletionTimestamp"] = "2026-12-18T12:00:00Z"
		}
		dv := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "cdi.kubevirt.io/v1beta1",
			"kind":       "DataVolume",
			"metadata":   dvMeta,
			"spec": map[string]any{
				"storage": map[string]any{
					"storageClassName": "ceph-nvme-block",
					"resources":        map[string]any{"requests": map[string]any{"storage": "10Gi"}},
				},
			},
			"status": map[string]any{"phase": "Succeeded"},
		}}
		dsMeta := map[string]any{
			"name":      imgID,
			"namespace": images.ImagesNamespace,
			"labels": map[string]any{
				"ark.cloud/catalog-image":      "true",
				"app.kubernetes.io/managed-by": "ark-control-plane",
			},
			"annotations": anns,
		}
		if dsTerminating {
			dsMeta["deletionTimestamp"] = "2026-12-18T12:00:00Z"
		}
		ds := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "cdi.kubevirt.io/v1beta1",
			"kind":       "DataSource",
			"metadata":   dsMeta,
			"status": map[string]any{
				"conditions": []any{map[string]any{"type": "Ready", "status": "True"}},
			},
		}}
		return dv, ds
	}

	t.Run("dv_terminating_both_orders", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			dvFirst bool
		}{
			{name: "dv_then_ds", dvFirst: true},
			{name: "ds_then_dv", dvFirst: false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				store := cache.NewStore(true)
				syncer := NewClusterSyncer(nil, store, "")
				dvStore := k8scache.NewStore(k8scache.MetaNamespaceKeyFunc)
				dsStore := k8scache.NewStore(k8scache.MetaNamespaceKeyFunc)
				syncer.mu.Lock()
				syncer.dvStore = dvStore
				syncer.dsStore = dsStore
				syncer.mu.Unlock()

				mem := images.NewMemoryBackend()
				imgID := "img-dv-term-" + tc.name
				mem.Volumes[imgID] = &images.MemoryVolumeRecord{ID: imgID, StoragePool: "ceph-nvme-block"}
				reg := images.NewRegistry(images.RegistryOptions{
					Backend:         mem,
					StartRecovering: true,
					PoolExists:      func(string) bool { return true },
				})
				syncer.SetImageObserver(r2ImageObserver{reg: reg})

				dv, ds := makeObjects(imgID, true, false)
				_ = dvStore.Add(dv)
				_ = dsStore.Add(ds)
				if tc.dvFirst {
					syncer.onDataVolumeUpsert(dv)
					syncer.onDataSourceUpsert(ds)
				} else {
					syncer.onDataSourceUpsert(ds)
					syncer.onDataVolumeUpsert(dv)
				}

				reg.SyncGitReferences(nil)
				reg.SetLiveSynced(true)
				reg.CompleteRestartRecovery()

				cur, ok := reg.GetImage(imgID)
				if !ok || cur.Status != arkv1.ImageStatus_IMAGE_STATUS_DELETING {
					t.Fatalf("expected DELETING on restart with terminating DV (%s), got ok=%v cur=%+v", tc.name, ok, cur)
				}
				if _, _, cloneErr := reg.ReserveClone(imgID, "prod-core", "vm-1"); !errors.Is(cloneErr, images.ErrImageNotReady) {
					t.Fatalf("expected ErrImageNotReady for terminating DV image (%s), got %v", tc.name, cloneErr)
				}

				_ = dvStore.Delete(dv)
				syncer.onDataVolumeDelete(dv)
				curAfterDVDel, ok := reg.GetImage(imgID)
				if !ok || curAfterDVDel.Status != arkv1.ImageStatus_IMAGE_STATUS_DELETING {
					t.Fatalf("expected image to remain DELETING while sibling DS exists (%s), got ok=%v cur=%+v", tc.name, ok, curAfterDVDel)
				}
				if _, _, cloneErr := reg.ReserveClone(imgID, "prod-core", "vm-1"); !errors.Is(cloneErr, images.ErrImageNotReady) {
					t.Fatalf("expected ErrImageNotReady after DV deleted while sibling DS remains (%s), got %v", tc.name, cloneErr)
				}

				if swept := reg.SweepExpiredUploads(ctx); swept < 1 {
					t.Fatalf("expected SweepExpiredUploads >= 1 to clean surviving sibling (%s), got %d", tc.name, swept)
				}
				_ = dsStore.Delete(ds)
				syncer.onDataSourceDelete(ds)
				if _, stillExists := reg.GetImage(imgID); stillExists {
					t.Fatalf("expected image cleanly removed once both DV and DS are gone (%s)", tc.name)
				}
			})
		}
	})

	t.Run("ds_terminating_both_orders", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			dvFirst bool
		}{
			{name: "dv_then_ds", dvFirst: true},
			{name: "ds_then_dv", dvFirst: false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				store := cache.NewStore(true)
				syncer := NewClusterSyncer(nil, store, "")
				dvStore := k8scache.NewStore(k8scache.MetaNamespaceKeyFunc)
				dsStore := k8scache.NewStore(k8scache.MetaNamespaceKeyFunc)
				syncer.mu.Lock()
				syncer.dvStore = dvStore
				syncer.dsStore = dsStore
				syncer.mu.Unlock()

				mem := images.NewMemoryBackend()
				imgID := "img-ds-term-" + tc.name
				mem.Volumes[imgID] = &images.MemoryVolumeRecord{ID: imgID, StoragePool: "ceph-nvme-block"}
				var deleteCalls int
				mem.OnDeleteHook = func(_ context.Context, id string, _ arkv1.ImageSourceType) error {
					if id == imgID {
						deleteCalls++
					}
					return nil
				}
				reg := images.NewRegistry(images.RegistryOptions{
					Backend:         mem,
					StartRecovering: true,
					PoolExists:      func(string) bool { return true },
				})
				syncer.SetImageObserver(r2ImageObserver{reg: reg})

				dv, ds := makeObjects(imgID, false, true)
				_ = dvStore.Add(dv)
				_ = dsStore.Add(ds)
				if tc.dvFirst {
					syncer.onDataVolumeUpsert(dv)
					syncer.onDataSourceUpsert(ds)
				} else {
					syncer.onDataSourceUpsert(ds)
					syncer.onDataVolumeUpsert(dv)
				}

				reg.SyncGitReferences(nil)
				reg.SetLiveSynced(true)
				reg.CompleteRestartRecovery()

				cur, ok := reg.GetImage(imgID)
				if !ok || cur.Status != arkv1.ImageStatus_IMAGE_STATUS_DELETING {
					t.Fatalf("expected DELETING on restart with terminating DS (%s), got ok=%v cur=%+v", tc.name, ok, cur)
				}
				if _, _, cloneErr := reg.ReserveClone(imgID, "prod-core", "vm-1"); !errors.Is(cloneErr, images.ErrImageNotReady) {
					t.Fatalf("expected ErrImageNotReady for terminating DS image (%s), got %v", tc.name, cloneErr)
				}
				if swept := reg.SweepExpiredUploads(ctx); swept < 1 || deleteCalls < 1 {
					t.Fatalf("expected SweepExpiredUploads to delete surviving non-terminating sibling (%s), got swept=%d deleteCalls=%d", tc.name, swept, deleteCalls)
				}
			})
		}
	})

	t.Run("oci_configmap_terminating_blocks_clone", func(t *testing.T) {
		store := cache.NewStore(true)
		syncer := NewClusterSyncer(nil, store, "")
		reg := images.NewRegistry(images.RegistryOptions{
			Backend:         images.NewMemoryBackend(),
			StartRecovering: true,
		})
		syncer.SetImageObserver(r2ImageObserver{reg: reg})

		imgID := "img-oci-term"
		cm := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "v1",
			"kind":       "ConfigMap",
			"metadata": map[string]any{
				"name":      "img-oci-" + imgID,
				"namespace": images.ImagesNamespace,
				"labels": map[string]any{
					"ark.cloud/catalog-image":      "true",
					"app.kubernetes.io/managed-by": "ark-control-plane",
				},
				"deletionTimestamp": "2026-12-18T12:00:00Z",
			},
			"data": map[string]any{
				"id":           imgID,
				"name":         "oci-deleting",
				"os_family":    "Ubuntu 24.04",
				"arch":         "amd64",
				"oci_ref":      "ghcr.io/ark/ubuntu:24.04",
				"min_disk_gib": "10",
			},
		}}
		syncer.onImageConfigMapUpsert(cm)
		reg.SyncGitReferences(nil)
		reg.SetLiveSynced(true)
		reg.CompleteRestartRecovery()

		cur, ok := reg.GetImage(imgID)
		if !ok || cur.Status != arkv1.ImageStatus_IMAGE_STATUS_DELETING {
			t.Fatalf("expected DELETING for terminating OCI ConfigMap, got ok=%v cur=%+v", ok, cur)
		}
		if _, _, cloneErr := reg.ReserveClone(imgID, "prod-core", "vm-1"); !errors.Is(cloneErr, images.ErrImageNotReady) {
			t.Fatalf("expected ErrImageNotReady for terminating OCI image, got %v", cloneErr)
		}
	})
}

func TestR5RestartPreservesVerifiedImageDuringTransientDSNotReadyAndUncertainObjects(t *testing.T) {
	ctx := context.Background()

	makeManagedAnns := func(name string, verified bool) map[string]any {
		anns := map[string]any{
			"ark.cloud/image-name":   name,
			"ark.cloud/image-os":     "Ubuntu 24.04",
			"ark.cloud/image-arch":   "amd64",
			"ark.cloud/image-format": arkv1.ImageFormat_IMAGE_FORMAT_QCOW2.String(),
			"ark.cloud/image-source": arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_UPLOAD.String(),
			"ark.cloud/storage-pool": "ceph-nvme-block",
		}
		if verified {
			anns["ark.cloud/image-verified"] = "true"
			anns["ark.cloud/image-sha256"] = "cafebabe01"
			anns["ark.cloud/image-size-bytes"] = "2097152"
			anns["ark.cloud/image-virtual-gib"] = "10"
		}
		return anns
	}
	managedLabels := map[string]any{
		"ark.cloud/catalog-image":      "true",
		"app.kubernetes.io/managed-by": "ark-control-plane",
	}

	runTransientNotReadyCase := func(t *testing.T, name string, dsTransientStatus map[string]any) {
		t.Helper()
		imgID := "img-r5-" + name
		mem := images.NewMemoryBackend()
		mem.Volumes[imgID] = &images.MemoryVolumeRecord{ID: imgID, StoragePool: "ceph-nvme-block", DSReady: true, Verified: true}
		var deleteCalls int
		mem.OnDeleteHook = func(_ context.Context, _ string, _ arkv1.ImageSourceType) error {
			deleteCalls++
			return nil
		}

		store1 := cache.NewStore(true)
		syncer1 := NewClusterSyncer(nil, store1, "")
		dvStore1 := k8scache.NewStore(k8scache.MetaNamespaceKeyFunc)
		dsStore1 := k8scache.NewStore(k8scache.MetaNamespaceKeyFunc)
		syncer1.mu.Lock()
		syncer1.dvStore = dvStore1
		syncer1.dsStore = dsStore1
		syncer1.mu.Unlock()
		reg1 := images.NewRegistry(images.RegistryOptions{
			Backend:     mem,
			PoolExists:  func(string) bool { return true },
			DefaultPool: func() string { return "ceph-nvme-block" },
		})
		reg1.SyncGitReferences(nil)
		syncer1.SetImageObserver(r2ImageObserver{reg: reg1})

		dv := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "cdi.kubevirt.io/v1beta1",
			"kind":       "DataVolume",
			"metadata": map[string]any{
				"name":        imgID,
				"namespace":   images.ImagesNamespace,
				"labels":      managedLabels,
				"annotations": makeManagedAnns(name, true),
			},
			"spec": map[string]any{
				"storage": map[string]any{
					"storageClassName": "ceph-nvme-block",
					"resources":        map[string]any{"requests": map[string]any{"storage": "10Gi"}},
				},
			},
			"status": map[string]any{"phase": "Succeeded"},
		}}
		ds := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "cdi.kubevirt.io/v1beta1",
			"kind":       "DataSource",
			"metadata": map[string]any{
				"name":        imgID,
				"namespace":   images.ImagesNamespace,
				"labels":      managedLabels,
				"annotations": makeManagedAnns(name, true),
			},
			"status": map[string]any{
				"conditions": []any{map[string]any{"type": "Ready", "status": "True"}},
			},
		}}
		_ = dvStore1.Add(dv)
		_ = dsStore1.Add(ds)
		syncer1.ReconcileObservedCatalogImages()
		cur1, ok1 := reg1.GetImage(imgID)
		if !ok1 || cur1.Status != arkv1.ImageStatus_IMAGE_STATUS_READY {
			t.Fatalf("expected initial READY image before restart, got ok=%v cur=%+v", ok1, cur1)
		}

		dsRestart := ds.DeepCopy()
		dsRestart.Object["status"] = dsTransientStatus
		store2 := cache.NewStore(true)
		syncer2 := NewClusterSyncer(nil, store2, "")
		dvStore2 := k8scache.NewStore(k8scache.MetaNamespaceKeyFunc)
		dsStore2 := k8scache.NewStore(k8scache.MetaNamespaceKeyFunc)
		syncer2.mu.Lock()
		syncer2.dvStore = dvStore2
		syncer2.dsStore = dsStore2
		syncer2.mu.Unlock()
		reg2 := images.NewRegistry(images.RegistryOptions{
			Backend:         mem,
			StartRecovering: true,
			PoolExists:      func(string) bool { return true },
			DefaultPool:     func() string { return "ceph-nvme-block" },
		})
		syncer2.SetImageObserver(r2ImageObserver{reg: reg2})
		_ = dvStore2.Add(dv.DeepCopy())
		_ = dsStore2.Add(dsRestart)
		syncer2.ReconcileObservedCatalogImages()
		reg2.SyncGitReferences(nil)
		reg2.SetLiveSynced(true)
		reg2.CompleteRestartRecovery()

		if reg2.HasPendingCleanups() {
			t.Fatalf("verified image with transient DS non-ready must not enqueue cleanup")
		}
		cur2, ok2 := reg2.GetImage(imgID)
		if !ok2 || cur2.Status != arkv1.ImageStatus_IMAGE_STATUS_IMPORTING {
			t.Fatalf("expected verified image retained as IMPORTING during transient DS non-ready, got ok=%v cur=%+v", ok2, cur2)
		}
		if _, _, cloneErr := reg2.ReserveClone(imgID, "prod-core", "vm-1"); !errors.Is(cloneErr, images.ErrImageNotReady) {
			t.Fatalf("expected ReserveClone rejected while DS non-ready, got %v", cloneErr)
		}
		if swept := reg2.SweepExpiredUploads(ctx); swept != 0 || deleteCalls != 0 {
			t.Fatalf("expected 0 deletes during sweep for verified image, got swept=%d deleteCalls=%d", swept, deleteCalls)
		}
		if _, exists := mem.Volumes[imgID]; !exists {
			t.Fatalf("expected backing volume preserved across sweep")
		}

		dsRecovered := dsRestart.DeepCopy()
		dsRecovered.Object["status"] = map[string]any{
			"conditions": []any{map[string]any{"type": "Ready", "status": "True"}},
		}
		_ = dsStore2.Update(dsRecovered)
		syncer2.onDataSourceUpsert(dsRecovered)

		curRecovered, okRec := reg2.GetImage(imgID)
		if !okRec || curRecovered.Status != arkv1.ImageStatus_IMAGE_STATUS_READY {
			t.Fatalf("expected image to return to READY once DS Ready=True, got ok=%v cur=%+v", okRec, curRecovered)
		}
		_, rel, cloneErr := reg2.ReserveClone(imgID, "prod-core", "vm-1")
		if cloneErr != nil {
			t.Fatalf("expected ReserveClone to succeed after READY recovery, got %v", cloneErr)
		}
		rel(false)
		if deleteCalls != 0 {
			t.Fatalf("expected zero DeleteImageObjects calls throughout recovery, got %d", deleteCalls)
		}
	}

	t.Run("verified_ds_ready_false_restart_sweep_recover_ready", func(t *testing.T) {
		runTransientNotReadyCase(t, "ds-ready-false", map[string]any{
			"conditions": []any{map[string]any{"type": "Ready", "status": "False"}},
		})
	})

	t.Run("verified_ds_empty_conditions_restart_sweep_recover_ready", func(t *testing.T) {
		runTransientNotReadyCase(t, "ds-empty-conds", map[string]any{
			"conditions": []any{},
		})
	})

	t.Run("uncertain_ownership_and_status_blocked_from_clone_never_auto_deleted", func(t *testing.T) {
		mem := images.NewMemoryBackend()
		var deleteCalls int
		mem.OnDeleteHook = func(_ context.Context, _ string, _ arkv1.ImageSourceType) error {
			deleteCalls++
			return nil
		}
		ids := []string{"img-unmanaged", "img-empty-phase", "img-no-source", "img-dv-verified-no-ds"}
		for _, id := range ids {
			mem.Volumes[id] = &images.MemoryVolumeRecord{ID: id, StoragePool: "ceph-nvme-block"}
		}

		store := cache.NewStore(true)
		syncer := NewClusterSyncer(nil, store, "")
		dvStore := k8scache.NewStore(k8scache.MetaNamespaceKeyFunc)
		dsStore := k8scache.NewStore(k8scache.MetaNamespaceKeyFunc)
		syncer.mu.Lock()
		syncer.dvStore = dvStore
		syncer.dsStore = dsStore
		syncer.mu.Unlock()
		reg := images.NewRegistry(images.RegistryOptions{
			Backend:         mem,
			StartRecovering: true,
			PoolExists:      func(string) bool { return true },
			DefaultPool:     func() string { return "ceph-nvme-block" },
		})
		syncer.SetImageObserver(r2ImageObserver{reg: reg})

		_ = dvStore.Add(&unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "cdi.kubevirt.io/v1beta1",
			"kind":       "DataVolume",
			"metadata": map[string]any{
				"name":        "img-unmanaged",
				"namespace":   images.ImagesNamespace,
				"labels":      map[string]any{"ark.cloud/catalog-image": "true"},
				"annotations": makeManagedAnns("unmanaged", false),
			},
			"status": map[string]any{"phase": "UploadReady"},
		}})
		_ = dsStore.Add(&unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "cdi.kubevirt.io/v1beta1",
			"kind":       "DataSource",
			"metadata": map[string]any{
				"name":        "img-unmanaged",
				"namespace":   images.ImagesNamespace,
				"labels":      map[string]any{"ark.cloud/catalog-image": "true"},
				"annotations": makeManagedAnns("unmanaged", false),
			},
		}})

		_ = dvStore.Add(&unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "cdi.kubevirt.io/v1beta1",
			"kind":       "DataVolume",
			"metadata": map[string]any{
				"name":        "img-empty-phase",
				"namespace":   images.ImagesNamespace,
				"labels":      managedLabels,
				"annotations": makeManagedAnns("empty-phase", false),
			},
			"status": map[string]any{"phase": ""},
		}})

		noSourceAnns := makeManagedAnns("no-source", false)
		delete(noSourceAnns, "ark.cloud/image-source")
		_ = dvStore.Add(&unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "cdi.kubevirt.io/v1beta1",
			"kind":       "DataVolume",
			"metadata": map[string]any{
				"name":        "img-no-source",
				"namespace":   images.ImagesNamespace,
				"labels":      managedLabels,
				"annotations": noSourceAnns,
			},
			"status": map[string]any{"phase": "UploadReady"},
		}})

		_ = dvStore.Add(&unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "cdi.kubevirt.io/v1beta1",
			"kind":       "DataVolume",
			"metadata": map[string]any{
				"name":        "img-dv-verified-no-ds",
				"namespace":   images.ImagesNamespace,
				"labels":      managedLabels,
				"annotations": makeManagedAnns("dv-verified-no-ds", true),
			},
			"status": map[string]any{"phase": "Succeeded"},
		}})

		syncer.ReconcileObservedCatalogImages()
		reg.SyncGitReferences(nil)
		reg.SetLiveSynced(true)
		reg.CompleteRestartRecovery()

		if swept := reg.SweepExpiredUploads(ctx); swept != 0 || deleteCalls != 0 {
			t.Fatalf("expected 0 deletes for uncertain objects, got swept=%d deleteCalls=%d", swept, deleteCalls)
		}
		for _, id := range ids {
			if _, exists := mem.Volumes[id]; !exists {
				t.Fatalf("expected uncertain object %s volume preserved", id)
			}
			if _, _, cloneErr := reg.ReserveClone(id, "prod-core", "vm-1"); !errors.Is(cloneErr, images.ErrImageNotReady) {
				t.Fatalf("expected ErrImageNotReady for uncertain object %s, got %v", id, cloneErr)
			}
		}
	})

	t.Run("confirmed_partial_verify_failure_managed_orphan_cleaned", func(t *testing.T) {
		mem := images.NewMemoryBackend()
		imgID := "img-partial-verify-fail"
		mem.Volumes[imgID] = &images.MemoryVolumeRecord{ID: imgID, StoragePool: "ceph-nvme-block"}
		var deleteCalls int
		mem.OnDeleteHook = func(_ context.Context, _ string, _ arkv1.ImageSourceType) error {
			deleteCalls++
			return nil
		}

		store := cache.NewStore(true)
		syncer := NewClusterSyncer(nil, store, "")
		dvStore := k8scache.NewStore(k8scache.MetaNamespaceKeyFunc)
		dsStore := k8scache.NewStore(k8scache.MetaNamespaceKeyFunc)
		syncer.mu.Lock()
		syncer.dvStore = dvStore
		syncer.dsStore = dsStore
		syncer.mu.Unlock()
		reg := images.NewRegistry(images.RegistryOptions{
			Backend:         mem,
			StartRecovering: true,
			PoolExists:      func(string) bool { return true },
			DefaultPool:     func() string { return "ceph-nvme-block" },
		})
		syncer.SetImageObserver(r2ImageObserver{reg: reg})

		_ = dvStore.Add(&unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "cdi.kubevirt.io/v1beta1",
			"kind":       "DataVolume",
			"metadata": map[string]any{
				"name":        imgID,
				"namespace":   images.ImagesNamespace,
				"labels":      managedLabels,
				"annotations": makeManagedAnns("partial-verify-fail", true),
			},
			"status": map[string]any{"phase": "Succeeded"},
		}})
		_ = dsStore.Add(&unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "cdi.kubevirt.io/v1beta1",
			"kind":       "DataSource",
			"metadata": map[string]any{
				"name":        imgID,
				"namespace":   images.ImagesNamespace,
				"labels":      managedLabels,
				"annotations": makeManagedAnns("partial-verify-fail", false),
			},
			"status": map[string]any{
				"conditions": []any{map[string]any{"type": "Ready", "status": "True"}},
			},
		}})

		syncer.ReconcileObservedCatalogImages()
		reg.SyncGitReferences(nil)
		reg.SetLiveSynced(true)
		reg.CompleteRestartRecovery()

		cur, ok := reg.GetImage(imgID)
		if !ok || cur.Status != arkv1.ImageStatus_IMAGE_STATUS_FAILED || !reg.HasPendingCleanups() {
			t.Fatalf("expected FAILED and pending cleanup for partial verification failure, got ok=%v cur=%+v pending=%v", ok, cur, reg.HasPendingCleanups())
		}
		if swept := reg.SweepExpiredUploads(ctx); swept != 1 || deleteCalls != 1 {
			t.Fatalf("expected 1 swept and 1 delete call, got swept=%d deleteCalls=%d", swept, deleteCalls)
		}
		if _, exists := mem.Volumes[imgID]; exists {
			t.Fatalf("expected backing volume cleaned up after sweep")
		}
	})
}

func TestR6MixedOwnershipInformerMatrix(t *testing.T) {
	ctx := context.Background()

	managedLabels := map[string]any{
		"ark.cloud/catalog-image":      "true",
		"app.kubernetes.io/managed-by": "ark-control-plane",
	}
	catalogOnlyLabels := map[string]any{
		"ark.cloud/catalog-image": "true",
	}
	makeAnns := func(name string, verified bool) map[string]any {
		anns := map[string]any{
			"ark.cloud/image-name":   name,
			"ark.cloud/image-os":     "Ubuntu 24.04",
			"ark.cloud/image-arch":   "amd64",
			"ark.cloud/image-format": arkv1.ImageFormat_IMAGE_FORMAT_QCOW2.String(),
			"ark.cloud/image-source": arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_UPLOAD.String(),
			"ark.cloud/storage-pool": "ceph-nvme-block",
		}
		if verified {
			anns["ark.cloud/image-verified"] = "true"
			anns["ark.cloud/image-sha256"] = "deadbeef01"
			anns["ark.cloud/image-size-bytes"] = "2097152"
			anns["ark.cloud/image-virtual-gib"] = "10"
		}
		return anns
	}
	setupSync := func(imgID string) (*images.MemoryBackend, *int, *ClusterSyncer, k8scache.Store, k8scache.Store, *images.Registry) {
		mem := images.NewMemoryBackend()
		mem.Volumes[imgID] = &images.MemoryVolumeRecord{ID: imgID, StoragePool: "ceph-nvme-block"}
		deleteCalls := 0
		mem.OnDeleteHook = func(_ context.Context, _ string, _ arkv1.ImageSourceType) error {
			deleteCalls++
			return nil
		}
		store := cache.NewStore(true)
		syncer := NewClusterSyncer(nil, store, "")
		dvStore := k8scache.NewStore(k8scache.MetaNamespaceKeyFunc)
		dsStore := k8scache.NewStore(k8scache.MetaNamespaceKeyFunc)
		syncer.mu.Lock()
		syncer.dvStore = dvStore
		syncer.dsStore = dsStore
		syncer.mu.Unlock()
		reg := images.NewRegistry(images.RegistryOptions{
			Backend:         mem,
			StartRecovering: true,
			PoolExists:      func(string) bool { return true },
			DefaultPool:     func() string { return "ceph-nvme-block" },
		})
		syncer.SetImageObserver(r2ImageObserver{reg: reg})
		return mem, &deleteCalls, syncer, dvStore, dsStore, reg
	}
	makeObj := func(kind, imgID string, labels map[string]any, terminating, verified bool) *unstructured.Unstructured {
		meta := map[string]any{
			"name":        imgID,
			"namespace":   images.ImagesNamespace,
			"annotations": makeAnns(imgID, verified),
		}
		if labels != nil {
			meta["labels"] = labels
		}
		if terminating {
			meta["deletionTimestamp"] = "2026-12-18T12:00:00Z"
		}
		obj := map[string]any{
			"apiVersion": "cdi.kubevirt.io/v1beta1",
			"kind":       kind,
			"metadata":   meta,
		}
		if kind == "DataVolume" {
			obj["status"] = map[string]any{"phase": "Succeeded"}
		} else {
			obj["status"] = map[string]any{"conditions": []any{map[string]any{"type": "Ready", "status": "True"}}}
		}
		return &unstructured.Unstructured{Object: obj}
	}

	runMixedTerminatingOrder := func(t *testing.T, imgID string, firstKind string, firstManaged bool, secondLabels map[string]any, firstThenSecond bool) {
		t.Helper()
		mem, deleteCalls, syncer, dvStore, dsStore, reg := setupSync(imgID)
		var dv, ds *unstructured.Unstructured
		if firstKind == "DataVolume" {
			dvLabels := catalogOnlyLabels
			if firstManaged {
				dvLabels = managedLabels
			}
			dv = makeObj("DataVolume", imgID, dvLabels, firstManaged, false)
			ds = makeObj("DataSource", imgID, secondLabels, !firstManaged, false)
		} else {
			dsLabels := catalogOnlyLabels
			if firstManaged {
				dsLabels = managedLabels
			}
			ds = makeObj("DataSource", imgID, dsLabels, firstManaged, false)
			dv = makeObj("DataVolume", imgID, secondLabels, !firstManaged, false)
		}
		addDV := func() {
			_ = dvStore.Add(dv)
			syncer.onDataVolumeUpsert(dv)
		}
		addDS := func() {
			_ = dsStore.Add(ds)
			syncer.onDataSourceUpsert(ds)
		}
		if (firstKind == "DataVolume") == firstThenSecond {
			addDV()
			addDS()
		} else {
			addDS()
			addDV()
		}
		reg.SyncGitReferences(nil)
		reg.SetLiveSynced(true)
		reg.CompleteRestartRecovery()
		if swept := reg.SweepExpiredUploads(ctx); swept != 0 || *deleteCalls != 0 {
			t.Fatalf("expected 0 deletes for mixed ownership %s, got swept=%d calls=%d", imgID, swept, *deleteCalls)
		}
		if _, _, err := reg.ReserveClone(imgID, "prod-core", "vm-1"); !errors.Is(err, images.ErrImageNotReady) {
			t.Fatalf("expected ErrImageNotReady for mixed ownership %s, got %v", imgID, err)
		}
		if err := reg.DeleteImage(ctx, imgID); !errors.Is(err, images.ErrImageOwnershipUncertain) {
			t.Fatalf("expected ErrImageOwnershipUncertain on DeleteImage %s, got %v", imgID, err)
		}
		if _, ok := mem.Volumes[imgID]; !ok {
			t.Fatalf("expected volume %s preserved", imgID)
		}
	}

	t.Run("terminating_managed_dv_then_unmanaged_ds_labeled", func(t *testing.T) {
		runMixedTerminatingOrder(t, "img-r6-dv-ds-lbl", "DataVolume", true, catalogOnlyLabels, true)
	})

	t.Run("terminating_managed_dv_then_unmanaged_ds_unlabeled", func(t *testing.T) {
		runMixedTerminatingOrder(t, "img-r6-dv-ds-unlbl", "DataVolume", true, nil, true)
	})

	t.Run("unmanaged_ds_then_terminating_managed_dv", func(t *testing.T) {
		runMixedTerminatingOrder(t, "img-r6-ds-dv-lbl", "DataVolume", true, catalogOnlyLabels, false)
		runMixedTerminatingOrder(t, "img-r6-ds-dv-unlbl", "DataVolume", true, nil, false)
	})

	t.Run("reverse_combo_terminating_managed_ds_and_unmanaged_dv_both_orders", func(t *testing.T) {
		runMixedTerminatingOrder(t, "img-r6-rev-1", "DataSource", true, catalogOnlyLabels, true)
		runMixedTerminatingOrder(t, "img-r6-rev-2", "DataSource", true, catalogOnlyLabels, false)
		runMixedTerminatingOrder(t, "img-r6-rev-3", "DataSource", true, nil, true)
		runMixedTerminatingOrder(t, "img-r6-rev-4", "DataSource", true, nil, false)
	})

	t.Run("verified_ready_mixed_ownership_never_becomes_ready_or_clonable", func(t *testing.T) {
		for _, tc := range []struct {
			id       string
			dvLabels map[string]any
			dsLabels map[string]any
		}{
			{id: "img-r6-ready-mix-1", dvLabels: managedLabels, dsLabels: catalogOnlyLabels},
			{id: "img-r6-ready-mix-2", dvLabels: managedLabels, dsLabels: nil},
			{id: "img-r6-ready-mix-3", dvLabels: catalogOnlyLabels, dsLabels: managedLabels},
			{id: "img-r6-ready-mix-4", dvLabels: nil, dsLabels: managedLabels},
		} {
			_, deleteCalls, syncer, dvStore, dsStore, reg := setupSync(tc.id)
			dv := makeObj("DataVolume", tc.id, tc.dvLabels, false, true)
			ds := makeObj("DataSource", tc.id, tc.dsLabels, false, true)
			_ = dvStore.Add(dv)
			_ = dsStore.Add(ds)
			syncer.onDataVolumeUpsert(dv)
			syncer.onDataSourceUpsert(ds)
			reg.SyncGitReferences(nil)
			reg.SetLiveSynced(true)
			reg.CompleteRestartRecovery()
			cur, ok := reg.GetImage(tc.id)
			if !ok || cur.Status == arkv1.ImageStatus_IMAGE_STATUS_READY {
				t.Fatalf("%s must not become READY under mixed ownership, got ok=%v cur=%+v", tc.id, ok, cur)
			}
			if _, _, err := reg.ReserveClone(tc.id, "prod-core", "vm-1"); !errors.Is(err, images.ErrImageNotReady) {
				t.Fatalf("%s expected ErrImageNotReady, got %v", tc.id, err)
			}
			if swept := reg.SweepExpiredUploads(ctx); swept != 0 || *deleteCalls != 0 {
				t.Fatalf("%s expected 0 deletes, got swept=%d calls=%d", tc.id, swept, *deleteCalls)
			}
		}
	})

	t.Run("label_strip_update_revokes_managed_and_cancels_cleanup", func(t *testing.T) {
		imgID := "img-r6-label-strip"
		mem, deleteCalls, syncer, dvStore, _, reg := setupSync(imgID)
		dv := makeObj("DataVolume", imgID, managedLabels, true, false)
		_ = dvStore.Add(dv)
		syncer.onDataVolumeUpsert(dv)

		stripped := dv.DeepCopy()
		meta := stripped.Object["metadata"].(map[string]any)
		delete(meta, "labels")
		_ = dvStore.Update(stripped)
		syncer.onDataVolumeUpsert(stripped)

		reg.SyncGitReferences(nil)
		reg.SetLiveSynced(true)
		reg.CompleteRestartRecovery()
		if swept := reg.SweepExpiredUploads(ctx); swept != 0 || *deleteCalls != 0 {
			t.Fatalf("expected 0 deletes after label strip, got swept=%d calls=%d", swept, *deleteCalls)
		}
		if _, _, err := reg.ReserveClone(imgID, "prod-core", "vm-1"); !errors.Is(err, images.ErrImageNotReady) {
			t.Fatalf("expected ErrImageNotReady after label strip, got %v", err)
		}
		if err := reg.DeleteImage(ctx, imgID); !errors.Is(err, images.ErrImageOwnershipUncertain) {
			t.Fatalf("expected ErrImageOwnershipUncertain after label strip, got %v", err)
		}
		if _, ok := mem.Volumes[imgID]; !ok {
			t.Fatalf("expected volume preserved after label strip")
		}
	})

	t.Run("unmanaged_oci_configmap_blocked_from_ready_and_delete", func(t *testing.T) {
		mem := images.NewMemoryBackend()
		var deleteCalls int
		mem.OnDeleteHook = func(_ context.Context, _ string, _ arkv1.ImageSourceType) error {
			deleteCalls++
			return nil
		}
		store := cache.NewStore(true)
		syncer := NewClusterSyncer(nil, store, "")
		reg := images.NewRegistry(images.RegistryOptions{
			Backend:         mem,
			StartRecovering: true,
		})
		syncer.SetImageObserver(r2ImageObserver{reg: reg})

		imgID := "img-r6-oci-unmanaged"
		cm := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "v1",
			"kind":       "ConfigMap",
			"metadata": map[string]any{
				"name":      "img-oci-" + imgID,
				"namespace": images.ImagesNamespace,
				"labels":    catalogOnlyLabels,
			},
			"data": map[string]any{
				"id":           imgID,
				"name":         "oci-unmanaged",
				"os_family":    "Ubuntu 24.04",
				"arch":         "amd64",
				"oci_ref":      "ghcr.io/ark/ubuntu:24.04",
				"min_disk_gib": "10",
			},
		}}
		syncer.onImageConfigMapUpsert(cm)
		reg.SyncGitReferences(nil)
		reg.SetLiveSynced(true)
		reg.CompleteRestartRecovery()

		cur, ok := reg.GetImage(imgID)
		if !ok || cur.Status == arkv1.ImageStatus_IMAGE_STATUS_READY {
			t.Fatalf("expected unmanaged OCI ConfigMap non-READY, got ok=%v cur=%+v", ok, cur)
		}
		if _, _, err := reg.ReserveClone(imgID, "prod-core", "vm-1"); !errors.Is(err, images.ErrImageNotReady) {
			t.Fatalf("expected ErrImageNotReady for unmanaged OCI ConfigMap, got %v", err)
		}
		if err := reg.DeleteImage(ctx, imgID); !errors.Is(err, images.ErrImageInUse) && !errors.Is(err, images.ErrImageOwnershipUncertain) {
			t.Fatalf("expected DeleteImage rejected for unmanaged OCI ConfigMap, got %v", err)
		}
		if deleteCalls != 0 {
			t.Fatalf("expected 0 backend deletes for unmanaged OCI ConfigMap, got %d", deleteCalls)
		}

		termCM := cm.DeepCopy()
		termCM.Object["metadata"].(map[string]any)["deletionTimestamp"] = "2026-12-18T12:00:00Z"
		syncer.onImageConfigMapUpsert(termCM)
		if swept := reg.SweepExpiredUploads(ctx); swept != 0 || deleteCalls != 0 {
			t.Fatalf("expected 0 deletes sweeping terminating unmanaged OCI ConfigMap, got swept=%d calls=%d", swept, deleteCalls)
		}
		if err := reg.DeleteImage(ctx, imgID); !errors.Is(err, images.ErrImageOwnershipUncertain) {
			t.Fatalf("expected ErrImageOwnershipUncertain for terminating unmanaged OCI ConfigMap, got %v", err)
		}
		if deleteCalls != 0 {
			t.Fatalf("expected 0 backend deletes for terminating unmanaged OCI ConfigMap, got %d", deleteCalls)
		}
	})

	t.Run("oci_label_strip_and_data_id_mutation_delete_resync_preserves_other_image", func(t *testing.T) {
		mem := images.NewMemoryBackend()
		var deleteCalls int
		mem.OnDeleteHook = func(_ context.Context, _ string, _ arkv1.ImageSourceType) error {
			deleteCalls++
			return nil
		}
		store := cache.NewStore(true)
		syncer := NewClusterSyncer(nil, store, "")
		cmStore := k8scache.NewStore(k8scache.MetaNamespaceKeyFunc)
		syncer.mu.Lock()
		syncer.imageCMStore = cmStore
		syncer.mu.Unlock()
		reg := images.NewRegistry(images.RegistryOptions{
			Backend:         mem,
			StartRecovering: true,
		})
		syncer.SetImageObserver(r2ImageObserver{reg: reg})

		makeOCI := func(id, ociRef string, labels map[string]any, dataID string) *unstructured.Unstructured {
			meta := map[string]any{
				"name":      "img-oci-" + id,
				"namespace": images.ImagesNamespace,
			}
			if labels != nil {
				meta["labels"] = labels
			}
			return &unstructured.Unstructured{Object: map[string]any{
				"apiVersion": "v1",
				"kind":       "ConfigMap",
				"metadata":   meta,
				"data": map[string]any{
					"id":           dataID,
					"name":         "oci-" + id,
					"os_family":    "Ubuntu 24.04",
					"arch":         "amd64",
					"oci_ref":      ociRef,
					"min_disk_gib": "10",
				},
			}}
		}

		cmA := makeOCI("a", "ghcr.io/ark/a:1", managedLabels, "a")
		cmB := makeOCI("b", "ghcr.io/ark/b:1", managedLabels, "b")
		cmC := makeOCI("c", "ghcr.io/ark/c:1", managedLabels, "c")
		_ = cmStore.Add(cmA)
		_ = cmStore.Add(cmB)
		_ = cmStore.Add(cmC)
		syncer.ReconcileObservedCatalogImages()
		reg.SyncGitReferences(nil)
		reg.SetLiveSynced(true)
		reg.CompleteRestartRecovery()

		for _, id := range []string{"a", "b", "c"} {
			cur, ok := reg.GetImage(id)
			if !ok || cur.Status != arkv1.ImageStatus_IMAGE_STATUS_READY {
				t.Fatalf("expected %s READY initially, got ok=%v cur=%+v", id, ok, cur)
			}
			_, rel, err := reg.ReserveClone(id, "prod-core", "vm-1")
			if err != nil {
				t.Fatalf("expected ReserveClone(%s) initially to succeed, got %v", id, err)
			}
			rel(false)
		}

		mutatedA := makeOCI("a", "ghcr.io/evil/b:2", nil, "b")
		_ = cmStore.Update(mutatedA)
		syncer.onImageConfigMapUpsert(mutatedA)

		curA, okA := reg.GetImage("a")
		if !okA || curA.Status == arkv1.ImageStatus_IMAGE_STATUS_READY || curA.SourceRef == "ghcr.io/evil/b:2" {
			t.Fatalf("expected a demoted from READY without adopting untrusted oci_ref, got ok=%v cur=%+v", okA, curA)
		}
		if _, _, err := reg.ReserveClone("a", "prod-core", "vm-1"); !errors.Is(err, images.ErrImageNotReady) {
			t.Fatalf("expected ErrImageNotReady for a after mutation, got %v", err)
		}
		if err := reg.DeleteImage(ctx, "a"); !errors.Is(err, images.ErrImageInUse) && !errors.Is(err, images.ErrImageOwnershipUncertain) {
			t.Fatalf("expected ErrImageInUse or ErrImageOwnershipUncertain for mutated a, got %v", err)
		}
		if deleteCalls != 0 {
			t.Fatalf("expected 0 backend deletes for mutated a, got %d", deleteCalls)
		}
		curB, okB := reg.GetImage("b")
		if !okB || curB.Status != arkv1.ImageStatus_IMAGE_STATUS_READY || curB.SourceRef != "ghcr.io/ark/b:1" {
			t.Fatalf("expected b untouched READY, got ok=%v cur=%+v", okB, curB)
		}
		_, relB, errB := reg.ReserveClone("b", "prod-core", "vm-1")
		if errB != nil {
			t.Fatalf("expected ReserveClone(b) to succeed, got %v", errB)
		}
		relB(false)

		_ = cmStore.Delete(mutatedA)
		syncer.onImageConfigMapDelete(mutatedA)
		if _, stillA := reg.GetImage("a"); stillA {
			t.Fatalf("expected a removed after ConfigMap deletion")
		}
		if _, _, err := reg.ReserveClone("a", "prod-core", "vm-1"); !errors.Is(err, images.ErrImageNotFound) {
			t.Fatalf("expected ErrImageNotFound for deleted a, got %v", err)
		}
		curB2, okB2 := reg.GetImage("b")
		if !okB2 || curB2.Status != arkv1.ImageStatus_IMAGE_STATUS_READY {
			t.Fatalf("expected b preserved READY after deleting mutatedA, got ok=%v cur=%+v", okB2, curB2)
		}

		mutatedC := makeOCI("c", "ghcr.io/ark/c:1", nil, "b")
		_ = cmStore.Update(mutatedC)
		syncer.onImageConfigMapUpsert(mutatedC)
		_ = cmStore.Delete(mutatedC)
		syncer.ReconcileObservedCatalogImages()
		if _, stillC := reg.GetImage("c"); stillC {
			t.Fatalf("expected c removed during full resync after delete without DeleteFunc")
		}
		if _, _, err := reg.ReserveClone("c", "prod-core", "vm-1"); !errors.Is(err, images.ErrImageNotFound) {
			t.Fatalf("expected ErrImageNotFound for resynced deleted c, got %v", err)
		}
		if _, relB2, errB2 := reg.ReserveClone("b", "prod-core", "vm-1"); errB2 != nil {
			t.Fatalf("expected b preserved after resync, got %v", errB2)
		} else {
			relB2(false)
		}

		spoof := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "v1",
			"kind":       "ConfigMap",
			"metadata": map[string]any{
				"name":      "spoof-cm",
				"namespace": images.ImagesNamespace,
				"labels":    managedLabels,
			},
			"data": map[string]any{
				"id":           "b",
				"name":         "spoof",
				"oci_ref":      "ghcr.io/evil/b:latest",
				"min_disk_gib": "10",
			},
		}}
		_ = cmStore.Add(spoof)
		syncer.onImageConfigMapUpsert(spoof)
		_ = cmStore.Delete(spoof)
		syncer.onImageConfigMapDelete(spoof)
		curBAfterSpoof, okBAfterSpoof := reg.GetImage("b")
		if !okBAfterSpoof || curBAfterSpoof.Status != arkv1.ImageStatus_IMAGE_STATUS_READY || curBAfterSpoof.SourceRef != "ghcr.io/ark/b:1" {
			t.Fatalf("expected spoof-cm upsert/delete to leave b untouched, got ok=%v cur=%+v", okBAfterSpoof, curBAfterSpoof)
		}
	})
}

func TestCloudInitLiveVMAndVMISecretRefSync(t *testing.T) {
	store := cache.NewStore(true)
	syncer := NewClusterSyncer(nil, store, "")
	ciStore := images.NewMemoryCloudInitSecretStore()
	ciMgr := images.NewCloudInitManager(ciStore)
	ciMgr.SetLiveSynced(true)

	reg := images.NewRegistry(images.RegistryOptions{})
	syncer.SetImageObserver(r2ImageObserver{reg: reg, ciMgr: ciMgr})

	vmStore := k8scache.NewStore(k8scache.MetaNamespaceKeyFunc)
	vmiStore := k8scache.NewStore(k8scache.MetaNamespaceKeyFunc)
	syncer.mu.Lock()
	syncer.vmStore = vmStore
	syncer.vmiStore = vmiStore
	syncer.mu.Unlock()

	vm := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "kubevirt.io/v1",
		"kind":       "VirtualMachine",
		"metadata":   map[string]any{"name": "vm-ci", "namespace": "prod-core"},
		"spec": map[string]any{
			"template": map[string]any{
				"spec": map[string]any{
					"volumes": []any{
						map[string]any{
							"name":             "cloudinitdisk",
							"cloudInitNoCloud": map[string]any{"secretRef": map[string]any{"name": "vm-ci-cloudinit-v1-aabbccdd"}},
						},
					},
				},
			},
		},
	}}
	vmi := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "kubevirt.io/v1",
		"kind":       "VirtualMachineInstance",
		"metadata": map[string]any{
			"name":            "vm-ci",
			"namespace":       "prod-core",
			"ownerReferences": []any{map[string]any{"kind": "VirtualMachine", "name": "vm-ci"}},
		},
		"spec": map[string]any{
			"volumes": []any{
				map[string]any{
					"name":             "cloudinitdisk",
					"cloudInitNoCloud": map[string]any{"secretRef": map[string]any{"name": "vm-ci-cloudinit-v0-11223344"}},
				},
			},
		},
	}}
	_ = vmStore.Add(vm)
	_ = vmiStore.Add(vmi)
	syncer.onVMUpsert(vm)
	syncer.HandleVMIUpsert(vmi)

	w, ok := store.GetWorkload("prod-core", "vm-ci")
	if !ok || w.GetSpec().GetCloudInit().GetSecretName() != "vm-ci-cloudinit-v1-aabbccdd" {
		t.Fatalf("expected WorkloadSpec.CloudInit.SecretName populated from VM informer, got ok=%v w=%+v", ok, w)
	}
	immutable := true
	for _, sName := range []string{"vm-ci-cloudinit-v1-aabbccdd", "vm-ci-cloudinit-v0-11223344", "vm-ci-cloudinit-v2-deadbeef"} {
		ciStore.PutRawSecretForTest("prod-core", &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{
				Name:      sName,
				Namespace: "prod-core",
				Labels: map[string]string{
					images.LabelCloudInitSecret: "true",
					images.LabelCloudInitWork:   "vm-ci",
				},
			},
			Immutable: &immutable,
			Data:      map[string][]byte{"userdata": []byte("#cloud-config\n")},
		})
	}
	eng, err := gitengine.NewMemory(gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("NewMemory: %v", err)
	}
	deleted, err := ciMgr.GcUnreferencedSecretsWithEngine(context.Background(), "prod-core", eng)
	if err != nil {
		t.Fatalf("GcUnreferencedSecretsWithEngine: %v", err)
	}
	if len(deleted) != 1 || deleted[0] != "vm-ci-cloudinit-v2-deadbeef" {
		t.Fatalf("expected only orphan v2 deleted while live VM+VMI refs survive, deleted=%v", deleted)
	}
	if _, ok := ciStore.LookupSecret("prod-core", "vm-ci-cloudinit-v1-aabbccdd"); !ok {
		t.Fatal("expected live VM secret preserved")
	}
	if _, ok := ciStore.LookupSecret("prod-core", "vm-ci-cloudinit-v0-11223344"); !ok {
		t.Fatal("expected live VMI secret preserved")
	}

	mismatchCases := []struct {
		name  string
		vmAnn map[string]any
		vmiAn map[string]any
	}{
		{
			name:  "mismatched tenant annotation on VMI only preserves live VMI secret",
			vmiAn: map[string]any{"ark.cloud/tenant": "old-vmi-tenant"},
		},
		{
			name:  "mismatched tenant annotation on VM only preserves live VM secret",
			vmAnn: map[string]any{"ark.cloud/tenant": "old-vm-tenant"},
		},
		{
			name:  "mismatched tenant annotations on both VM and VMI preserve both live secrets",
			vmAnn: map[string]any{"ark.cloud/tenant": "old-vm-tenant"},
			vmiAn: map[string]any{"ark.cloud/tenant": "old-vmi-tenant"},
		},
	}
	for _, tc := range mismatchCases {
		t.Run(tc.name, func(t *testing.T) {
			caseStore := cache.NewStore(true)
			caseSyncer := NewClusterSyncer(nil, caseStore, "")
			caseCIStore := images.NewMemoryCloudInitSecretStore()
			caseCIMgr := images.NewCloudInitManager(caseCIStore)
			caseCIMgr.SetLiveSynced(true)
			caseReg := images.NewRegistry(images.RegistryOptions{})
			caseSyncer.SetImageObserver(r2ImageObserver{reg: caseReg, ciMgr: caseCIMgr})

			caseVMStore := k8scache.NewStore(k8scache.MetaNamespaceKeyFunc)
			caseVMIStore := k8scache.NewStore(k8scache.MetaNamespaceKeyFunc)
			caseSyncer.mu.Lock()
			caseSyncer.vmStore = caseVMStore
			caseSyncer.vmiStore = caseVMIStore
			caseSyncer.mu.Unlock()

			vmCopy := vm.DeepCopy()
			if tc.vmAnn != nil {
				vmCopy.SetAnnotations(map[string]string{"ark.cloud/tenant": tc.vmAnn["ark.cloud/tenant"].(string)})
			}
			vmiCopy := vmi.DeepCopy()
			if tc.vmiAn != nil {
				vmiCopy.SetAnnotations(map[string]string{"ark.cloud/tenant": tc.vmiAn["ark.cloud/tenant"].(string)})
			}
			_ = caseVMStore.Add(vmCopy)
			_ = caseVMIStore.Add(vmiCopy)
			caseSyncer.onVMUpsert(vmCopy)
			caseSyncer.HandleVMIUpsert(vmiCopy)

			for _, sName := range []string{"vm-ci-cloudinit-v1-aabbccdd", "vm-ci-cloudinit-v0-11223344", "vm-ci-cloudinit-v2-deadbeef"} {
				caseCIStore.PutRawSecretForTest("prod-core", &corev1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Name:      sName,
						Namespace: "prod-core",
						Labels: map[string]string{
							images.LabelCloudInitSecret: "true",
							images.LabelCloudInitWork:   "vm-ci",
						},
					},
					Immutable: &immutable,
					Data:      map[string][]byte{"userdata": []byte("#cloud-config\n")},
				})
			}
			caseEng, err := gitengine.NewMemory(gitengine.NewMutexLease())
			if err != nil {
				t.Fatalf("NewMemory: %v", err)
			}
			caseDeleted, err := caseCIMgr.GcUnreferencedSecretsWithEngine(context.Background(), "prod-core", caseEng)
			if err != nil {
				t.Fatalf("GcUnreferencedSecretsWithEngine: %v", err)
			}
			if len(caseDeleted) != 1 || caseDeleted[0] != "vm-ci-cloudinit-v2-deadbeef" {
				t.Fatalf("expected only orphan v2 deleted, got deleted=%v", caseDeleted)
			}
			if _, ok := caseCIStore.LookupSecret("prod-core", "vm-ci-cloudinit-v1-aabbccdd"); !ok {
				t.Fatal("expected live VM secret in actual namespace prod-core preserved")
			}
			if _, ok := caseCIStore.LookupSecret("prod-core", "vm-ci-cloudinit-v0-11223344"); !ok {
				t.Fatal("expected live VMI secret in actual namespace prod-core preserved")
			}
		})
	}
}
