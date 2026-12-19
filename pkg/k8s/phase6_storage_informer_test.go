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
	"github.com/ark-cloud-os/ark-control-plane/pkg/storageadmin"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
)

type recordedBackendState struct {
	seq         uint64
	status      arkv1.StorageBackendStatus
	driverReady bool
	detail      string
	readyPods   uint32
	desiredPods uint32
}

type fakeStorageRuntimeObserver struct {
	mu          sync.Mutex
	states      map[string]recordedBackendState
	transitions map[string][]recordedBackendState
}

func newFakeStorageRuntimeObserver() *fakeStorageRuntimeObserver {
	return &fakeStorageRuntimeObserver{
		states:      make(map[string]recordedBackendState),
		transitions: make(map[string][]recordedBackendState),
	}
}

func (f *fakeStorageRuntimeObserver) UpdateBackendRuntimeState(backendID string, seq uint64, status arkv1.StorageBackendStatus, driverReady bool, detail string, readyPods, desiredPods uint32) {
	f.mu.Lock()
	rec := recordedBackendState{
		seq:         seq,
		status:      status,
		driverReady: driverReady,
		detail:      detail,
		readyPods:   readyPods,
		desiredPods: desiredPods,
	}
	f.states[backendID] = rec
	f.transitions[backendID] = append(f.transitions[backendID], rec)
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

func makeTestCSIPodWithLabelsAndOwner(ns, name, phase string, ready bool, labels map[string]any, ownerKind string) *unstructured.Unstructured {
	readyStatus := "False"
	if ready {
		readyStatus = "True"
	}
	meta := map[string]any{
		"name":      name,
		"namespace": ns,
	}
	if labels != nil {
		meta["labels"] = labels
	}
	if ownerKind != "" {
		meta["ownerReferences"] = []any{
			map[string]any{
				"apiVersion": "apps/v1",
				"kind":       ownerKind,
				"name":       name + "-owner",
				"uid":        "owner-" + name,
			},
		}
	}
	return &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "v1",
			"kind":       "Pod",
			"metadata":   meta,
			"status": map[string]any{
				"phase": phase,
				"conditions": []any{
					map[string]any{"type": "Ready", "status": readyStatus},
				},
			},
		},
	}
}

func makeTestHelmReleaseWithGen(ns, name string, suspended bool, gen, obsGen int64, readyKnown, ready bool, readyObsGen int64, reason, message string) *unstructured.Unstructured {
	meta := map[string]any{
		"name":      name,
		"namespace": ns,
	}
	if gen > 0 {
		meta["generation"] = gen
	}
	obj := map[string]any{
		"apiVersion": "helm.toolkit.fluxcd.io/v2",
		"kind":       "HelmRelease",
		"metadata":   meta,
		"spec": map[string]any{
			"suspend": suspended,
		},
	}
	status := map[string]any{}
	if obsGen > 0 {
		status["observedGeneration"] = obsGen
	}
	if readyKnown {
		st := "False"
		if ready {
			st = "True"
		}
		cond := map[string]any{
			"type":    "Ready",
			"status":  st,
			"reason":  reason,
			"message": message,
		}
		if readyObsGen > 0 {
			cond["observedGeneration"] = readyObsGen
		}
		status["conditions"] = []any{cond}
	}
	if len(status) > 0 {
		obj["status"] = status
	}
	return &unstructured.Unstructured{Object: obj}
}

func makeTestHelmRelease(ns, name string, suspended, readyKnown, ready bool, reason, message string) *unstructured.Unstructured {
	return makeTestHelmReleaseWithGen(ns, name, suspended, 1, 1, readyKnown, ready, 1, reason, message)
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

	ctrlPod := func(phase string, ready bool) *unstructured.Unstructured {
		return makeTestCSIPodWithLabelsAndOwner("csi-nfs", "csi-nfs-controller-0", phase, ready, map[string]any{"app": "csi-nfs-controller"}, "ReplicaSet")
	}
	nodePod := func(phase string, ready bool) *unstructured.Unstructured {
		return makeTestCSIPodWithLabelsAndOwner("csi-nfs", "csi-nfs-node-abc", phase, ready, map[string]any{"app": "csi-nfs-node"}, "DaemonSet")
	}
	lpPod := func(phase string, ready bool) *unstructured.Unstructured {
		return makeTestCSIPodWithLabelsAndOwner("local-path-storage", "local-path-provisioner-0", phase, ready, map[string]any{"app": "local-path-provisioner"}, "ReplicaSet")
	}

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

	syncer.HandlePodUpsert(ctrlPod("Pending", false))
	st, _ = obs.get("csi-driver-nfs")
	if st.status != arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_ACTIVATING || st.readyPods != 0 || st.desiredPods != 1 {
		t.Fatalf("expected ACTIVATING 0/1 pods, got %+v", st)
	}

	syncer.HandleHelmReleaseUpsert(makeTestHelmRelease("csi-nfs", "csi-driver-nfs", false, true, true, "InstallSucceeded", ""))
	syncer.HandlePodUpsert(ctrlPod("Running", true))
	syncer.HandlePodUpsert(nodePod("Running", true))
	st, _ = obs.get("csi-driver-nfs")
	if st.status != arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_READY || st.readyPods != 2 || st.desiredPods != 2 {
		t.Fatalf("expected READY 2/2 pods, got %+v", st)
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
		t.Fatalf("expected SUSPENDING while suspended pods remain, got %+v", st)
	}

	syncer.HandlePodDelete(ctrlPod("Running", true))
	syncer.HandlePodDelete(nodePod("Running", true))
	st, _ = obs.get("csi-driver-nfs")
	if st.status != arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_STANDBY || st.desiredPods != 0 {
		t.Fatalf("expected STANDBY after last pod removed, got %+v", st)
	}

	syncer.HandlePodUpsert(lpPod("Running", true))
	syncer.ReconcileStorageRuntime()
	lpSt, _ := obs.get("local-path")
	if lpSt.status != arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_READY || lpSt.readyPods != 1 || lpSt.desiredPods != 1 {
		t.Fatalf("expected local-path READY 1/1, got %+v", lpSt)
	}
}

type informerStubFenceClient struct {
	liveSCs map[string]bool
}

func (f *informerStubFenceClient) VerifyQuiescenceScopeAndCaptureBaseline(_ context.Context) (*storageadmin.QuiescenceScopeBaseline, error) {
	return &storageadmin.QuiescenceScopeBaseline{Endpoints: []storageadmin.APIServerEndpointBaseline{{Address: "127.0.0.1:6443"}}}, nil
}

func (f *informerStubFenceClient) InstallPoolFence(_ context.Context, _ string, _ bool, _ string) (storageadmin.PoolFenceRef, error) {
	return storageadmin.PoolFenceRef{PolicyUID: "p1", BindingUID: "b1"}, nil
}

func (f *informerStubFenceClient) DeletePoolFenceIfUID(_ context.Context, _ string, _ storageadmin.PoolFenceRef) error {
	return nil
}

func (f *informerStubFenceClient) VerifyPoolFence(_ context.Context, _ string, _ storageadmin.PoolFenceRef) error {
	return nil
}

func (f *informerStubFenceClient) DryRunFenceAllEndpoints(_ context.Context, _ *storageadmin.QuiescenceScopeBaseline, _ string) error {
	return nil
}

func (f *informerStubFenceClient) ScrapeAllEndpoints(_ context.Context, _ *storageadmin.QuiescenceScopeBaseline) ([]storageadmin.EndpointScrape, error) {
	return nil, nil
}

func (f *informerStubFenceClient) UncachedListPVCs(_ context.Context) ([]storageadmin.PVCStatusSummary, error) {
	return nil, nil
}

func (f *informerStubFenceClient) LiveStorageClassExists(_ context.Context, poolName string) (bool, *storageadmin.StorageClassSummary, error) {
	if f.liveSCs[poolName] {
		return true, &storageadmin.StorageClassSummary{Name: poolName, UID: types.UID("sc-uid-" + poolName), ResourceVersion: "1"}, nil
	}
	return false, nil, nil
}

func (f *informerStubFenceClient) DeleteLiveStorageClass(_ context.Context, _ string, _ types.UID, _ string) error {
	return nil
}

func (f *informerStubFenceClient) ListPoolFences(_ context.Context) ([]storageadmin.FenceObjectSummary, error) {
	return nil, nil
}

func (f *informerStubFenceClient) CreateManagedSecret(_ context.Context, _, _, _ string, _ map[string][]byte) (types.UID, error) {
	return "sec-uid", nil
}

func (f *informerStubFenceClient) DeleteManagedSecretByUID(_ context.Context, _, _, _ string, _ types.UID) error {
	return nil
}

func (f *informerStubFenceClient) DeleteCurrentPoolManagedSecret(_ context.Context, _, _, _ string) error {
	return nil
}

func (f *informerStubFenceClient) VerifyProbeTokenAndPod(_ context.Context, _, _ string) (*storageadmin.VerifiedProbePod, error) {
	return nil, nil
}

func (f *informerStubFenceClient) VerifyBackendWorkloadReady(_ context.Context, _ string) error {
	return nil
}

type managerStorageObserverBridge struct {
	mu      sync.Mutex
	mgr     *storageadmin.Manager
	history []recordedBackendState
}

func (b *managerStorageObserverBridge) UpdateBackendRuntimeState(backendID string, seq uint64, status arkv1.StorageBackendStatus, driverReady bool, detail string, readyPods, desiredPods uint32) {
	changed := b.mgr.UpdateBackendRuntimeStateVersioned(backendID, seq, status, driverReady, detail, readyPods, desiredPods)
	if changed {
		b.mu.Lock()
		b.history = append(b.history, recordedBackendState{seq: seq, status: status, driverReady: driverReady, detail: detail, readyPods: readyPods, desiredPods: desiredPods})
		b.mu.Unlock()
	}
}

func setupInformerStorageManager(t *testing.T) (*ClusterSyncer, *storageadmin.Manager, *managerStorageObserverBridge) {
	t.Helper()
	ctx := context.Background()
	eng, err := gitengine.OpenBare(filepath.Join(t.TempDir(), "state.git"), gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("OpenBare: %v", err)
	}
	store := cache.NewStore(true)
	fence := &informerStubFenceClient{liveSCs: map[string]bool{"local-path": true, "nfs-pool": true}}
	mgr := storageadmin.NewManager(storageadmin.ManagerOptions{
		Store: store, Engine: eng, FenceClient: fence, SingleNode: true, PollTimeout: 50 * time.Millisecond,
	})
	if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
		t.Fatalf("EnsureStorageInfraSeed: %v", err)
	}
	scYAML, err := storageadmin.RenderStorageClassYAML("nfs-pool", "nfs.csi.k8s.io", "csi-driver-nfs", "Delete", "Immediate", false, false, map[string]string{"server": "192.168.100.20", "share": "/exports/a"}, nil)
	if err != nil {
		t.Fatalf("RenderStorageClassYAML: %v", err)
	}
	hrYAML, err := storageadmin.RenderHelmReleaseYAML(storageadmin.BackendSpec{ID: "csi-driver-nfs", Namespace: "csi-nfs", ChartName: "csi-driver-nfs", ChartVer: "4.13.x", RepoName: "csi-driver-nfs"}, true)
	if err != nil {
		t.Fatalf("RenderHelmReleaseYAML: %v", err)
	}
	if _, _, err := eng.CommitBundle(ctx, "admin", "127.0.0.1", "system", "add nfs-pool", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil, []gitengine.BundleOp{
		{Path: storageadmin.BackendGitPath("csi-driver-nfs"), Content: hrYAML},
		{Path: storageadmin.PoolGitPath("nfs-pool"), Content: scYAML},
	}); err != nil {
		t.Fatalf("CommitBundle nfs-pool: %v", err)
	}
	syncer := NewClusterSyncer(nil, store, "")
	bridge := &managerStorageObserverBridge{mgr: mgr}
	syncer.SetStorageRuntimeObserver(bridge)
	return syncer, mgr, bridge
}

func TestInformerCSIPodFilteringAndSetDefaultRejection(t *testing.T) {
	ctx := context.Background()
	syncer, mgr, _ := setupInformerStorageManager(t)

	unrelatedPod := makeTestCSIPodWithLabelsAndOwner("csi-nfs", "debug-pod", "Running", true, map[string]any{"app": "debug"}, "ReplicaSet")
	syncer.HandlePodUpsert(unrelatedPod)
	snap, _ := mgr.GetBackendSnapshot(ctx, "csi-driver-nfs")
	if snap == nil || snap.Status == arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_READY {
		t.Fatalf("unrelated pod without HelmRelease must never become READY, got %+v", snap)
	}
	if _, err := mgr.SetDefaultStoragePool(ctx, "admin", "127.0.0.1", &arkv1.SetDefaultStoragePoolRequest{Name: "nfs-pool"}); !errors.Is(err, storageadmin.ErrBackendNotReady) {
		t.Fatalf("expected ErrBackendNotReady without HelmRelease/CSI pods, got %v", err)
	}

	syncer.HandleHelmReleaseUpsert(makeTestHelmReleaseWithGen("csi-nfs", "csi-driver-nfs", false, 1, 1, true, true, 1, "InstallSucceeded", ""))
	snap, _ = mgr.GetBackendSnapshot(ctx, "csi-driver-nfs")
	if snap.Status != arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_DEGRADED {
		t.Fatalf("expected DEGRADED with HelmRelease Ready=True and only unrelated pod, got %+v", snap)
	}
	if _, err := mgr.SetDefaultStoragePool(ctx, "admin", "127.0.0.1", &arkv1.SetDefaultStoragePoolRequest{Name: "nfs-pool"}); !errors.Is(err, storageadmin.ErrBackendNotReady) {
		t.Fatalf("expected ErrBackendNotReady with unrelated pod only, got %v", err)
	}

	ctrlPod := makeTestCSIPodWithLabelsAndOwner("csi-nfs", "csi-nfs-controller-0", "Running", true, map[string]any{"app": "csi-nfs-controller"}, "ReplicaSet")
	nodePod := makeTestCSIPodWithLabelsAndOwner("csi-nfs", "csi-nfs-node-0", "Running", true, map[string]any{"app": "csi-nfs-node"}, "DaemonSet")
	syncer.HandleHelmReleaseUpsert(makeTestHelmReleaseWithGen("csi-nfs", "csi-driver-nfs", false, 2, 1, true, true, 1, "InstallSucceeded", ""))
	syncer.HandlePodUpsert(ctrlPod)
	syncer.HandlePodUpsert(nodePod)
	snap, _ = mgr.GetBackendSnapshot(ctx, "csi-driver-nfs")
	if snap.Status != arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_ACTIVATING {
		t.Fatalf("expected ACTIVATING when HelmRelease observedGeneration < generation, got %+v", snap)
	}
	if _, err := mgr.SetDefaultStoragePool(ctx, "admin", "127.0.0.1", &arkv1.SetDefaultStoragePoolRequest{Name: "nfs-pool"}); !errors.Is(err, storageadmin.ErrBackendNotReady) {
		t.Fatalf("expected ErrBackendNotReady for stale HelmRelease generation, got %v", err)
	}

	syncer.HandleHelmReleaseUpsert(makeTestHelmReleaseWithGen("csi-nfs", "csi-driver-nfs", false, 2, 2, true, true, 2, "InstallSucceeded", ""))
	snap, _ = mgr.GetBackendSnapshot(ctx, "csi-driver-nfs")
	if snap.Status != arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_READY || snap.ReadyPods != 2 || snap.DesiredPods != 2 {
		t.Fatalf("expected READY 2/2 when generation matches and CSI pods ready, got %+v", snap)
	}

	syncer.HandlePodDelete(nodePod)
	syncer.HandlePodDelete(ctrlPod)
	snap, _ = mgr.GetBackendSnapshot(ctx, "csi-driver-nfs")
	if snap.Status != arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_DEGRADED || snap.DesiredPods != 0 {
		t.Fatalf("expected DEGRADED when last CSI pod deleted without suspend even though HelmRelease Ready=True, got %+v", snap)
	}
	if _, err := mgr.SetDefaultStoragePool(ctx, "admin", "127.0.0.1", &arkv1.SetDefaultStoragePoolRequest{Name: "nfs-pool"}); !errors.Is(err, storageadmin.ErrBackendNotReady) {
		t.Fatalf("expected SetDefaultStoragePool rejected after last CSI pod deleted, got %v", err)
	}
}

func TestInformerOutOfOrderDelayedReadyCannotOverwriteDegraded(t *testing.T) {
	ctx := context.Background()
	syncer, mgr, bridge := setupInformerStorageManager(t)

	ctrlPod := makeTestCSIPodWithLabelsAndOwner("csi-nfs", "csi-nfs-controller-0", "Running", true, map[string]any{"app": "csi-nfs-controller"}, "ReplicaSet")
	nodePod := makeTestCSIPodWithLabelsAndOwner("csi-nfs", "csi-nfs-node-0", "Running", true, map[string]any{"app": "csi-nfs-node"}, "DaemonSet")

	syncer.HandleHelmReleaseUpsert(makeTestHelmReleaseWithGen("csi-nfs", "csi-driver-nfs", false, 1, 1, true, true, 1, "InstallSucceeded", ""))
	syncer.HandlePodUpsert(ctrlPod)

	stalledReadyEntered := make(chan struct{}, 1)
	releaseStalledReady := make(chan struct{})
	syncer.setAfterStorageComputeHook(func(note storageRuntimeNotification) {
		if note.backendID == "csi-driver-nfs" && note.status == arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_READY {
			select {
			case stalledReadyEntered <- struct{}{}:
			default:
			}
			<-releaseStalledReady
		}
	})

	nodeDone := make(chan struct{})
	go func() {
		defer close(nodeDone)
		syncer.HandlePodUpsert(nodePod)
	}()

	select {
	case <-stalledReadyEntered:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for stalled READY notification")
	}

	syncer.HandleHelmReleaseUpsert(makeTestHelmReleaseWithGen("csi-nfs", "csi-driver-nfs", false, 1, 1, true, false, 1, "UpgradeFailed", "helm failure"))
	snap, _ := mgr.GetBackendSnapshot(ctx, "csi-driver-nfs")
	if snap.Status != arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_DEGRADED {
		t.Fatalf("expected DEGRADED immediately after HelmRelease failure, got %+v", snap)
	}

	close(releaseStalledReady)
	select {
	case <-nodeDone:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for delayed READY goroutine to exit")
	}

	snap, _ = mgr.GetBackendSnapshot(ctx, "csi-driver-nfs")
	if snap.Status != arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_DEGRADED {
		t.Fatalf("stale delayed READY overwrote DEGRADED state: %+v", snap)
	}
	if _, err := mgr.SetDefaultStoragePool(ctx, "admin", "127.0.0.1", &arkv1.SetDefaultStoragePoolRequest{Name: "nfs-pool"}); !errors.Is(err, storageadmin.ErrBackendNotReady) {
		t.Fatalf("expected SetDefaultStoragePool rejected while DEGRADED, got %v", err)
	}
	bridge.mu.Lock()
	for _, tr := range bridge.history {
		if tr.status == arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_READY {
			t.Fatalf("stale delayed READY should never have reached manager history: %+v", bridge.history)
		}
	}
	bridge.mu.Unlock()

	syncer.setAfterStorageComputeHook(nil)
	syncer.HandleHelmReleaseUpsert(makeTestHelmReleaseWithGen("csi-nfs", "csi-driver-nfs", false, 2, 2, true, true, 2, "InstallSucceeded", ""))

	reconcileEntered := make(chan struct{}, 1)
	releaseReconcile := make(chan struct{})
	syncer.setAfterStorageComputeHook(func(note storageRuntimeNotification) {
		if note.backendID == "csi-driver-nfs" && note.status == arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_READY {
			select {
			case reconcileEntered <- struct{}{}:
			default:
			}
			<-releaseReconcile
		}
	})

	reconcileDone := make(chan struct{})
	go func() {
		defer close(reconcileDone)
		syncer.ReconcileStorageRuntime()
	}()
	select {
	case <-reconcileEntered:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for ReconcileStorageRuntime READY hook")
	}
	syncer.setAfterStorageComputeHook(nil)
	syncer.HandleHelmReleaseUpsert(makeTestHelmReleaseWithGen("csi-nfs", "csi-driver-nfs", false, 2, 2, true, false, 2, "InstallRetriesExceeded", "failed again"))
	close(releaseReconcile)
	<-reconcileDone

	snap, _ = mgr.GetBackendSnapshot(ctx, "csi-driver-nfs")
	if snap.Status != arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_DEGRADED {
		t.Fatalf("stale ReconcileStorageRuntime READY overwrote newer DEGRADED: %+v", snap)
	}

	syncer.HandleHelmReleaseUpsert(makeTestHelmReleaseWithGen("csi-nfs", "csi-driver-nfs", false, 3, 3, true, true, 3, "InstallSucceeded", ""))
	snap, _ = mgr.GetBackendSnapshot(ctx, "csi-driver-nfs")
	if snap.Status != arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_READY {
		t.Fatalf("expected valid newer seq to transition cleanly back to READY, got %+v", snap)
	}

	bridge.mu.Lock()
	prevSeq := bridge.history[len(bridge.history)-1].seq
	bridge.mu.Unlock()
	mgr.UpdateBackendRuntimeState("csi-driver-nfs", arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_ACTIVATING, "Deploying HelmRelease", 0, 1)
	syncer.HandleHelmReleaseUpsert(makeTestHelmReleaseWithGen("csi-nfs", "csi-driver-nfs", false, 4, 4, true, true, 4, "InstallSucceeded", ""))
	snap, _ = mgr.GetBackendSnapshot(ctx, "csi-driver-nfs")
	if snap.Status != arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_READY {
		t.Fatalf("unversioned optimistic update must not consume next observer seq, got %+v", snap)
	}
	if mgr.UpdateBackendRuntimeStateVersioned("csi-driver-nfs", prevSeq, arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_DEGRADED, false, "stale", 0, 0) {
		t.Fatalf("stale seq=%d should still be rejected after unversioned update", prevSeq)
	}
	snap, _ = mgr.GetBackendSnapshot(ctx, "csi-driver-nfs")
	if snap.Status != arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_READY {
		t.Fatalf("stale seq overwrote READY after unversioned update: %+v", snap)
	}
}

func TestInformerRookCephOperatorVsRBDDriverDefaultSwitch(t *testing.T) {
	ctx := context.Background()
	eng, err := gitengine.OpenBare(filepath.Join(t.TempDir(), "state.git"), gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("OpenBare: %v", err)
	}
	store := cache.NewStore(true)
	fence := &informerStubFenceClient{liveSCs: map[string]bool{"local-path": true, "ceph-pool": true}}
	mgr := storageadmin.NewManager(storageadmin.ManagerOptions{
		Store: store, Engine: eng, FenceClient: fence, SingleNode: true, PollTimeout: 50 * time.Millisecond,
	})
	if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
		t.Fatalf("EnsureStorageInfraSeed: %v", err)
	}
	hrYAML, err := storageadmin.RenderHelmReleaseYAML(storageadmin.BackendSpec{ID: "rook-ceph", Namespace: "rook-ceph", ChartName: "rook-ceph", ChartVer: "1.16.x", RepoName: "rook-release"}, true)
	if err != nil {
		t.Fatalf("RenderHelmReleaseYAML: %v", err)
	}
	scYAML, err := storageadmin.RenderStorageClassYAML("ceph-pool", "rook-ceph.rbd.csi.ceph.com", "rook-ceph", "Delete", "WaitForFirstConsumer", false, false, nil, nil)
	if err != nil {
		t.Fatalf("RenderStorageClassYAML: %v", err)
	}
	cephClusterYAML := []byte("apiVersion: ceph.rook.io/v1\nkind: CephCluster\nmetadata:\n  name: rook-ceph\n  namespace: rook-ceph\n")
	if _, _, err := eng.CommitBundle(ctx, "admin", "127.0.0.1", "system", "add rook-ceph pool", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil, []gitengine.BundleOp{
		{Path: storageadmin.BackendGitPath("rook-ceph"), Content: hrYAML},
		{Path: storageadmin.PoolGitPath("ceph-pool"), Content: scYAML},
		{Path: storageadmin.RookCephClusterGitPath, Content: cephClusterYAML},
	}); err != nil {
		t.Fatalf("CommitBundle rook-ceph: %v", err)
	}
	syncer := NewClusterSyncer(nil, store, "")
	bridge := &managerStorageObserverBridge{mgr: mgr}
	syncer.SetStorageRuntimeObserver(bridge)

	opPod := makeTestCSIPodWithLabelsAndOwner("rook-ceph", "rook-ceph-operator-0", "Running", true, map[string]any{"app": "rook-ceph-operator"}, "ReplicaSet")
	provPod := makeTestCSIPodWithLabelsAndOwner("rook-ceph", "csi-rbdplugin-provisioner-0", "Running", true, map[string]any{"app": "csi-rbdplugin-provisioner"}, "ReplicaSet")
	nodePod := makeTestCSIPodWithLabelsAndOwner("rook-ceph", "csi-rbdplugin-0", "Running", true, map[string]any{"app": "csi-rbdplugin"}, "DaemonSet")

	syncer.HandleHelmReleaseUpsert(makeTestHelmReleaseWithGen("rook-ceph", "rook-ceph", false, 1, 1, true, true, 1, "InstallSucceeded", ""))
	syncer.HandlePodUpsert(opPod)
	snap, _ := mgr.GetBackendSnapshot(ctx, "rook-ceph")
	if snap == nil || snap.Status != arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_READY || snap.ReadyPods != 1 || snap.DesiredPods != 1 {
		t.Fatalf("expected operator-only rook-ceph backend READY 1/1 for cluster creation, got %+v", snap)
	}
	if _, err := mgr.SetDefaultStoragePool(ctx, "admin", "127.0.0.1", &arkv1.SetDefaultStoragePoolRequest{Name: "ceph-pool"}); !errors.Is(err, storageadmin.ErrBackendNotReady) {
		t.Fatalf("expected SetDefaultStoragePool rejected with operator only, got %v", err)
	}

	syncer.HandlePodUpsert(provPod)
	if _, err := mgr.SetDefaultStoragePool(ctx, "admin", "127.0.0.1", &arkv1.SetDefaultStoragePoolRequest{Name: "ceph-pool"}); !errors.Is(err, storageadmin.ErrBackendNotReady) {
		t.Fatalf("expected SetDefaultStoragePool rejected without csi-rbdplugin node pod, got %v", err)
	}

	syncer.HandlePodUpsert(nodePod)
	if _, err := mgr.SetDefaultStoragePool(ctx, "admin", "127.0.0.1", &arkv1.SetDefaultStoragePoolRequest{Name: "ceph-pool"}); err != nil {
		t.Fatalf("expected SetDefaultStoragePool allowed with operator+provisioner+node ready, got %v", err)
	}

	syncer.HandlePodUpsert(makeTestCSIPodWithLabelsAndOwner("local-path-storage", "local-path-provisioner-0", "Running", true, map[string]any{"app": "local-path-provisioner"}, "ReplicaSet"))
	if _, err := mgr.SetDefaultStoragePool(ctx, "admin", "127.0.0.1", &arkv1.SetDefaultStoragePoolRequest{Name: "local-path"}); err != nil {
		t.Fatalf("expected switch back to local-path to succeed, got %v", err)
	}

	syncer.HandlePodDelete(provPod)
	snap, _ = mgr.GetBackendSnapshot(ctx, "rook-ceph")
	if snap == nil || snap.Status != arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_READY {
		t.Fatalf("expected rook-ceph backend status to remain READY while operator runs, got %+v", snap)
	}
	if _, err := mgr.SetDefaultStoragePool(ctx, "admin", "127.0.0.1", &arkv1.SetDefaultStoragePoolRequest{Name: "ceph-pool"}); !errors.Is(err, storageadmin.ErrBackendNotReady) {
		t.Fatalf("expected SetDefaultStoragePool rejected after last csi-rbdplugin-provisioner deleted, got %v", err)
	}

	syncer.HandlePodUpsert(provPod)
	syncer.HandlePodDelete(nodePod)
	if _, err := mgr.SetDefaultStoragePool(ctx, "admin", "127.0.0.1", &arkv1.SetDefaultStoragePoolRequest{Name: "ceph-pool"}); !errors.Is(err, storageadmin.ErrBackendNotReady) {
		t.Fatalf("expected SetDefaultStoragePool rejected after last csi-rbdplugin node pod deleted, got %v", err)
	}

	syncer.HandlePodUpsert(nodePod)
	if _, err := mgr.SetDefaultStoragePool(ctx, "admin", "127.0.0.1", &arkv1.SetDefaultStoragePoolRequest{Name: "ceph-pool"}); err != nil {
		t.Fatalf("expected SetDefaultStoragePool allowed once both RBD pods restored, got %v", err)
	}
}

func TestInformerTerminatingHelmReleaseDropsReady(t *testing.T) {
	ctx := context.Background()
	syncer, mgr, _ := setupInformerStorageManager(t)

	ctrlPod := makeTestCSIPodWithLabelsAndOwner("csi-nfs", "csi-nfs-controller-0", "Running", true, map[string]any{"app": "csi-nfs-controller"}, "ReplicaSet")
	nodePod := makeTestCSIPodWithLabelsAndOwner("csi-nfs", "csi-nfs-node-0", "Running", true, map[string]any{"app": "csi-nfs-node"}, "DaemonSet")
	syncer.HandleHelmReleaseUpsert(makeTestHelmReleaseWithGen("csi-nfs", "csi-driver-nfs", false, 1, 1, true, true, 1, "InstallSucceeded", ""))
	syncer.HandlePodUpsert(ctrlPod)
	syncer.HandlePodUpsert(nodePod)

	snap, _ := mgr.GetBackendSnapshot(ctx, "csi-driver-nfs")
	if snap == nil || snap.Status != arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_READY {
		t.Fatalf("expected READY before HelmRelease deletion starts, got %+v", snap)
	}

	terminatingHR := makeTestHelmReleaseWithGen("csi-nfs", "csi-driver-nfs", false, 1, 1, true, true, 1, "InstallSucceeded", "")
	metaObj := terminatingHR.Object["metadata"].(map[string]any)
	metaObj["deletionTimestamp"] = "2026-12-18T19:00:00Z"
	metaObj["finalizers"] = []any{"finalizers.fluxcd.io"}
	syncer.HandleHelmReleaseUpsert(terminatingHR)

	snap, _ = mgr.GetBackendSnapshot(ctx, "csi-driver-nfs")
	if snap == nil || snap.Status != arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_SUSPENDING {
		t.Fatalf("expected terminating HelmRelease to drop READY immediately to SUSPENDING, got %+v", snap)
	}
	if _, err := mgr.SetDefaultStoragePool(ctx, "admin", "127.0.0.1", &arkv1.SetDefaultStoragePoolRequest{Name: "nfs-pool"}); !errors.Is(err, storageadmin.ErrBackendNotReady) {
		t.Fatalf("expected SetDefaultStoragePool rejected while HelmRelease is terminating, got %v", err)
	}

	syncer.HandleHelmReleaseDelete(terminatingHR)
	syncer.HandlePodDelete(ctrlPod)
	syncer.HandlePodDelete(nodePod)
	snap, _ = mgr.GetBackendSnapshot(ctx, "csi-driver-nfs")
	if snap == nil || snap.Status != arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_STANDBY {
		t.Fatalf("expected STANDBY after HelmRelease and pods deleted, got %+v", snap)
	}
}
