package k8s

import (
	"sync"
	"testing"

	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

type recordedBackendState struct {
	status      arkv1.StorageBackendStatus
	detail      string
	readyPods   uint32
	desiredPods uint32
}

type fakeStorageRuntimeObserver struct {
	mu     sync.Mutex
	states map[string]recordedBackendState
}

func newFakeStorageRuntimeObserver() *fakeStorageRuntimeObserver {
	return &fakeStorageRuntimeObserver{states: make(map[string]recordedBackendState)}
}

func (f *fakeStorageRuntimeObserver) UpdateBackendRuntimeState(backendID string, status arkv1.StorageBackendStatus, detail string, readyPods, desiredPods uint32) {
	f.mu.Lock()
	f.states[backendID] = recordedBackendState{
		status:      status,
		detail:      detail,
		readyPods:   readyPods,
		desiredPods: desiredPods,
	}
	f.mu.Unlock()
}

func (f *fakeStorageRuntimeObserver) get(backendID string) (recordedBackendState, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	st, ok := f.states[backendID]
	return st, ok
}

func makeTestStorageClass(name, provisioner, backendID, reclaim, binding string, isDefault, draining bool, params map[string]any) *unstructured.Unstructured {
	drainingStr := "false"
	if draining {
		drainingStr = "true"
	}
	defaultStr := "false"
	if isDefault {
		defaultStr = "true"
	}
	obj := map[string]any{
		"apiVersion": "storage.k8s.io/v1",
		"kind":       "StorageClass",
		"metadata": map[string]any{
			"name": name,
			"annotations": map[string]any{
				"ark.cloud/backend-id":                        backendID,
				"ark.cloud/draining":                          drainingStr,
				"storageclass.kubernetes.io/is-default-class": defaultStr,
			},
		},
		"provisioner":       provisioner,
		"reclaimPolicy":     reclaim,
		"volumeBindingMode": binding,
	}
	if params != nil {
		obj["parameters"] = params
	}
	return &unstructured.Unstructured{Object: obj}
}

func makeTestPVC(ns, name, scName, phase string) *unstructured.Unstructured {
	return &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "v1",
			"kind":       "PersistentVolumeClaim",
			"metadata": map[string]any{
				"name":      name,
				"namespace": ns,
			},
			"spec": map[string]any{
				"storageClassName": scName,
				"accessModes":      []any{"ReadWriteOnce"},
				"resources": map[string]any{
					"requests": map[string]any{"storage": "10Gi"},
				},
			},
			"status": map[string]any{"phase": phase},
		},
	}
}

func makeTestCSIPod(ns, name, phase string, ready bool) *unstructured.Unstructured {
	readyStatus := "False"
	if ready {
		readyStatus = "True"
	}
	return &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "v1",
			"kind":       "Pod",
			"metadata": map[string]any{
				"name":      name,
				"namespace": ns,
			},
			"status": map[string]any{
				"phase": phase,
				"conditions": []any{
					map[string]any{"type": "Ready", "status": readyStatus},
				},
			},
		},
	}
}

func makeTestHelmRelease(ns, name string, suspended, readyKnown, ready bool, reason, message string) *unstructured.Unstructured {
	obj := map[string]any{
		"apiVersion": "helm.toolkit.fluxcd.io/v2",
		"kind":       "HelmRelease",
		"metadata": map[string]any{
			"name":      name,
			"namespace": ns,
		},
		"spec": map[string]any{
			"suspend": suspended,
		},
	}
	if readyKnown {
		st := "False"
		if ready {
			st = "True"
		}
		obj["status"] = map[string]any{
			"conditions": []any{
				map[string]any{
					"type":    "Ready",
					"status":  st,
					"reason":  reason,
					"message": message,
				},
			},
		}
	}
	return &unstructured.Unstructured{Object: obj}
}

func TestInformerStorageClassMetadataAndBoundPVCCounts(t *testing.T) {
	store := cache.NewStore(true)
	syncer := NewClusterSyncer(nil, store, "")

	syncer.HandlePVCUpsert(makeTestPVC("prod-core", "pvc-1", "nfs-nas", "Bound"))
	syncer.HandleStorageClassUpsert(makeTestStorageClass(
		"nfs-nas", "nfs.csi.k8s.io", "csi-driver-nfs", "Retain", "Immediate", true, false,
		map[string]any{"server": "192.168.100.20", "share": "/exports/ark"},
	))

	pool, ok := store.GetStoragePool("nfs-nas")
	if !ok || pool == nil {
		t.Fatalf("expected nfs-nas pool upserted")
	}
	if pool.BackendId != "csi-driver-nfs" || !pool.DefaultPool || pool.Draining ||
		pool.ReclaimPolicy != "Retain" || pool.VolumeBindingMode != "Immediate" ||
		pool.Parameters["server"] != "192.168.100.20" || pool.BoundPvcCount != 1 {
		t.Fatalf("unexpected StoragePool metadata: %+v", pool)
	}

	syncer.HandlePVCUpsert(makeTestPVC("prod-core", "pvc-2", "nfs-nas", "Pending"))
	pool, _ = store.GetStoragePool("nfs-nas")
	if pool.BoundPvcCount != 2 {
		t.Fatalf("expected BoundPvcCount=2 after second PVC, got %d", pool.BoundPvcCount)
	}

	syncer.HandleStorageClassUpsert(makeTestStorageClass(
		"nfs-nas", "nfs.csi.k8s.io", "csi-driver-nfs", "Retain", "Immediate", false, true,
		map[string]any{"server": "192.168.100.20", "share": "/exports/ark"},
	))
	pool, _ = store.GetStoragePool("nfs-nas")
	if !pool.Draining || pool.DefaultPool || pool.BoundPvcCount != 2 {
		t.Fatalf("expected draining=true, default=false, BoundPvcCount=2 preserved, got %+v", pool)
	}

	syncer.HandlePVCDelete(makeTestPVC("prod-core", "pvc-1", "nfs-nas", "Bound"))
	pool, _ = store.GetStoragePool("nfs-nas")
	if pool.BoundPvcCount != 1 {
		t.Fatalf("expected BoundPvcCount=1 after PVC delete, got %d", pool.BoundPvcCount)
	}

	syncer.HandleStorageClassDelete(makeTestStorageClass("nfs-nas", "nfs.csi.k8s.io", "csi-driver-nfs", "Retain", "Immediate", false, true, nil))
	if _, exists := store.GetStoragePool("nfs-nas"); exists {
		t.Fatalf("expected nfs-nas deleted from store")
	}
}

func TestInformerStorageBackendRuntimeTransitions(t *testing.T) {
	store := cache.NewStore(true)
	syncer := NewClusterSyncer(nil, store, "")
	obs := newFakeStorageRuntimeObserver()
	syncer.SetStorageRuntimeObserver(obs)

	syncer.HandleHelmReleaseUpsert(makeTestHelmRelease("csi-nfs", "csi-driver-nfs", true, false, false, "", ""))
	st, ok := obs.get("csi-driver-nfs")
	if !ok || st.status != arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_STANDBY {
		t.Fatalf("expected STANDBY on suspended HelmRelease with 0 pods, got ok=%v st=%+v", ok, st)
	}

	syncer.HandleHelmReleaseUpsert(makeTestHelmRelease("csi-nfs", "csi-driver-nfs", false, true, false, "Progressing", "installing chart"))
	st, _ = obs.get("csi-driver-nfs")
	if st.status != arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_ACTIVATING {
		t.Fatalf("expected ACTIVATING on progressing HelmRelease, got %+v", st)
	}

	syncer.HandlePodUpsert(makeTestCSIPod("csi-nfs", "csi-nfs-controller-0", "Pending", false))
	st, _ = obs.get("csi-driver-nfs")
	if st.status != arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_ACTIVATING || st.readyPods != 0 || st.desiredPods != 1 {
		t.Fatalf("expected ACTIVATING 0/1 pods, got %+v", st)
	}

	syncer.HandleHelmReleaseUpsert(makeTestHelmRelease("csi-nfs", "csi-driver-nfs", false, true, true, "InstallSucceeded", ""))
	syncer.HandlePodUpsert(makeTestCSIPod("csi-nfs", "csi-nfs-controller-0", "Running", true))
	st, _ = obs.get("csi-driver-nfs")
	if st.status != arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_READY || st.readyPods != 1 || st.desiredPods != 1 {
		t.Fatalf("expected READY 1/1 pods, got %+v", st)
	}

	syncer.HandleHelmReleaseUpsert(makeTestHelmRelease("csi-nfs", "csi-driver-nfs", false, true, false, "UpgradeFailed", "helm upgrade failed"))
	st, _ = obs.get("csi-driver-nfs")
	if st.status != arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_DEGRADED {
		t.Fatalf("expected DEGRADED on UpgradeFailed, got %+v", st)
	}

	syncer.HandleHelmReleaseUpsert(makeTestHelmRelease("csi-nfs", "csi-driver-nfs", false, true, false, "InstallRetriesExceeded", "retries exhausted"))
	st, _ = obs.get("csi-driver-nfs")
	if st.status != arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_DEGRADED {
		t.Fatalf("expected DEGRADED on InstallRetriesExceeded, got %+v", st)
	}

	syncer.HandleHelmReleaseUpsert(makeTestHelmRelease("csi-nfs", "csi-driver-nfs", true, true, true, "InstallSucceeded", ""))
	st, _ = obs.get("csi-driver-nfs")
	if st.status != arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_SUSPENDING {
		t.Fatalf("expected SUSPENDING while suspended pod remains, got %+v", st)
	}

	syncer.HandlePodDelete(makeTestCSIPod("csi-nfs", "csi-nfs-controller-0", "Running", true))
	st, _ = obs.get("csi-driver-nfs")
	if st.status != arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_STANDBY || st.desiredPods != 0 {
		t.Fatalf("expected STANDBY after last pod removed, got %+v", st)
	}

	syncer.HandlePodUpsert(makeTestCSIPod("local-path-storage", "local-path-provisioner-0", "Running", true))
	syncer.ReconcileStorageRuntime()
	lpSt, _ := obs.get("local-path")
	if lpSt.status != arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_READY || lpSt.readyPods != 1 || lpSt.desiredPods != 1 {
		t.Fatalf("expected local-path READY 1/1, got %+v", lpSt)
	}
}
