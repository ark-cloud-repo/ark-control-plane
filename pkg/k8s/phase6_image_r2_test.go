package k8s

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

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
			"name":        imgID,
			"namespace":   images.ImagesNamespace,
			"labels":      map[string]any{"ark.cloud/catalog-image": "true"},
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
			"name":        imgID,
			"namespace":   images.ImagesNamespace,
			"labels":      map[string]any{"ark.cloud/catalog-image": "true"},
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
				"name":              "img-oci-" + imgID,
				"namespace":         images.ImagesNamespace,
				"labels":            map[string]any{"ark.cloud/catalog-image": "true"},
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
