package k8s

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/ark-cloud-os/ark-control-plane/pkg/adapters"
	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	"github.com/ark-cloud-os/ark-control-plane/pkg/gitengine"
	"github.com/ark-cloud-os/ark-control-plane/pkg/validator"
	"github.com/ark-cloud-os/ark-control-plane/pkg/watchdog"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
)

func makeInformerTestFluxKS(appliedRev, attemptedRev string, ready, stalled bool, reason string) *unstructured.Unstructured {
	readyStatus := "False"
	if ready {
		readyStatus = "True"
	}
	conds := []any{
		map[string]any{"type": "Ready", "status": readyStatus, "reason": reason, "observedGeneration": int64(1)},
	}
	if stalled {
		conds = append(conds, map[string]any{"type": "Stalled", "status": "True", "reason": reason, "observedGeneration": int64(1)})
	}
	statusObj := map[string]any{
		"observedGeneration": int64(1),
		"conditions":         conds,
	}
	if appliedRev != "" {
		statusObj["lastAppliedRevision"] = appliedRev
	}
	if attemptedRev != "" {
		statusObj["lastAttemptedRevision"] = attemptedRev
	}
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "kustomize.toolkit.fluxcd.io/v1",
		"kind":       "Kustomization",
		"metadata":   map[string]any{"name": "ark-tenants", "namespace": "flux-system", "generation": int64(1)},
		"spec": map[string]any{
			"path": "./tenants",
			"sourceRef": map[string]any{
				"kind": "GitRepository",
				"name": "ark-state-git",
			},
		},
		"status": statusObj,
	}}
}

func TestInformerStartWithSyncTimeoutSettlesAbsentCreateRollback(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	dynClient := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(scheme, testGVRListKinds())
	store := cache.NewStore(true)
	eng, err := gitengine.NewMemory(gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("NewMemory: %v", err)
	}
	if err := store.Seed(ctx, eng); err != nil {
		t.Fatalf("Seed: %v", err)
	}
	bw := watchdog.NewBatchWatchdog(store, eng, validator.NewValidator(store, validator.StandaloneDryRunner{}), nil)
	syncer := NewClusterSyncer(dynClient, store, metav1.NamespaceAll)
	syncer.SetBatchObserver(bw)

	vm1YAML, err := adapters.BuildManifest(arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "prod-core", "vm-never-1", map[string]any{
		"id": "vm-never-1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
		"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.75"}},
	})
	if err != nil {
		t.Fatalf("BuildManifest vm-never-1: %v", err)
	}
	vm1Path, err := adapters.ManifestPath("prod-core", arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "vm-never-1")
	if err != nil {
		t.Fatalf("ManifestPath vm-never-1: %v", err)
	}
	_, rev1, err := eng.CommitBundle(ctx, "alice@ark.io", "127.0.0.1", "prod-core", "Create vm-never-1", arkv1.ActivityStatus_ACTIVITY_STATUS_RECONCILING, "", nil, nil, []gitengine.BundleOp{{Path: vm1Path, Content: vm1YAML}})
	if err != nil {
		t.Fatalf("CommitBundle vm-never-1: %v", err)
	}
	res1, err := store.ReserveBatchIPs([]cache.IPClaim{{IP: "10.20.1.75", OwnerID: "vm-never-1"}}, nil)
	if err != nil {
		t.Fatalf("ReserveBatchIPs vm-never-1: %v", err)
	}
	if err := bw.RegisterCommittedBatch(watchdog.PendingBatchRecord{
		BatchID:     "batch-never-1",
		TenantID:    "prod-core",
		CommitRevID: rev1.Id,
		Members: []watchdog.BatchMember{
			{
				OperationID: "op-never-1",
				TenantID:    "prod-core",
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				Name:        "vm-never-1",
				OwnerID:     "vm-never-1",
				Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
				IP:          "10.20.1.75",
			},
		},
	}, res1); err != nil {
		t.Fatalf("RegisterCommittedBatch vm-never-1: %v", err)
	}

	syncer.HandleFluxKustomizationUpsert(makeInformerTestFluxKS("", "main@sha1:"+rev1.Id, false, true, "ApplyFailed"))
	batchRec1, phase, ok := bw.ActiveBatch("batch-never-1")
	if !ok || phase != "RollingBackRuntime" {
		t.Fatalf("expected RollingBackRuntime after fatal Flux failure, got (%q, %v)", phase, ok)
	}
	rollbackRev1 := batchRec1.RollbackRevID
	if rollbackRev1 == "" {
		t.Fatal("expected rollback revision for batch-never-1")
	}
	if owner, ok := store.HasIP("10.20.1.75"); !ok || owner != "vm-never-1" {
		t.Fatalf("expected IP 10.20.1.75 held before Flux rollback apply, got (%q, %v)", owner, ok)
	}

	syncer.HandleFluxKustomizationUpsert(makeInformerTestFluxKS("main@sha1:"+rollbackRev1, "", true, false, "ReconciliationSucceeded"))
	if syncer.HasSyncedForKind(arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE) {
		t.Fatal("expected VM informer unsynced before StartWithSyncTimeout")
	}
	if _, phase, ok := bw.ActiveBatch("batch-never-1"); !ok || phase != "RollingBackRuntime" {
		t.Fatalf("expected batch-never-1 to stay RollingBackRuntime while informer unsynced, got (%q, %v)", phase, ok)
	}
	if owner, ok := store.HasIP("10.20.1.75"); !ok || owner != "vm-never-1" {
		t.Fatalf("expected IP 10.20.1.75 still held before informer sync, got (%q, %v)", owner, ok)
	}

	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()
	syncCtx, cancelSync := context.WithTimeout(ctx, 5*time.Second)
	defer cancelSync()
	if err := syncer.StartWithSyncTimeout(runCtx, syncCtx); err != nil {
		t.Fatalf("StartWithSyncTimeout: %v", err)
	}

	waitUntil(t, func() bool {
		_, phase, ok := bw.ActiveBatch("batch-never-1")
		_, taken := store.HasIP("10.20.1.75")
		return ok && phase == "Reverted" && !taken
	})

	vm2YAML, err := adapters.BuildManifest(arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "prod-core", "vm-never-2", map[string]any{
		"id": "vm-never-2", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
		"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.76"}},
	})
	if err != nil {
		t.Fatalf("BuildManifest vm-never-2: %v", err)
	}
	vm2Path, err := adapters.ManifestPath("prod-core", arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "vm-never-2")
	if err != nil {
		t.Fatalf("ManifestPath vm-never-2: %v", err)
	}
	_, rev2, err := eng.CommitBundle(ctx, "alice@ark.io", "127.0.0.1", "prod-core", "Create vm-never-2", arkv1.ActivityStatus_ACTIVITY_STATUS_RECONCILING, "", nil, nil, []gitengine.BundleOp{{Path: vm2Path, Content: vm2YAML}})
	if err != nil {
		t.Fatalf("CommitBundle vm-never-2: %v", err)
	}
	res2, err := store.ReserveBatchIPs([]cache.IPClaim{{IP: "10.20.1.76", OwnerID: "vm-never-2"}}, nil)
	if err != nil {
		t.Fatalf("ReserveBatchIPs vm-never-2: %v", err)
	}
	if err := bw.RegisterCommittedBatch(watchdog.PendingBatchRecord{
		BatchID:     "batch-never-2",
		TenantID:    "prod-core",
		CommitRevID: rev2.Id,
		Members: []watchdog.BatchMember{
			{
				OperationID: "op-never-2",
				TenantID:    "prod-core",
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				Name:        "vm-never-2",
				OwnerID:     "vm-never-2",
				Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
				IP:          "10.20.1.76",
			},
		},
	}, res2); err != nil {
		t.Fatalf("RegisterCommittedBatch vm-never-2: %v", err)
	}

	syncer.HandleFluxKustomizationUpsert(makeInformerTestFluxKS("", "main@sha1:"+rev2.Id, false, true, "ApplyFailed"))
	batchRec2, phase, ok := bw.ActiveBatch("batch-never-2")
	if !ok || phase != "RollingBackRuntime" {
		t.Fatalf("expected RollingBackRuntime for batch-never-2, got (%q, %v)", phase, ok)
	}
	rollbackRev2 := batchRec2.RollbackRevID
	if rollbackRev2 == "" {
		t.Fatal("expected rollback revision for batch-never-2")
	}
	bw.OnRuntimeSyncComplete(ctx)
	if owner, ok := store.HasIP("10.20.1.76"); !ok || owner != "vm-never-2" {
		t.Fatalf("expected IP 10.20.1.76 held before Flux Ready at rollbackRev2 even when synced, got (%q, %v)", owner, ok)
	}

	ks := makeInformerTestFluxKS("main@sha1:"+rollbackRev2, "", true, false, "ReconciliationSucceeded")
	if _, err := dynClient.Resource(gvrFluxKustomization).Namespace("flux-system").Create(runCtx, ks, metav1.CreateOptions{}); err != nil {
		t.Fatalf("create Flux Kustomization for rollbackRev2: %v", err)
	}
	waitUntil(t, func() bool {
		_, phase, ok := bw.ActiveBatch("batch-never-2")
		_, taken := store.HasIP("10.20.1.76")
		return ok && phase == "Reverted" && !taken
	})
}

func TestInformerDelayedInitialCallbackDoesNotPrematurelyReleaseLivePodIP(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	livePod := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata": map[string]any{
			"name":        "pod-live-delayed",
			"namespace":   "prod-core",
			"annotations": map[string]any{"ark.cloud/resource-id": "pod-live-delayed"},
		},
		"spec":   map[string]any{"nodeName": "node-01", "containers": []any{map[string]any{"name": "app", "image": "nginx:1.27"}}},
		"status": map[string]any{"phase": "Running", "podIP": "10.20.1.77"},
	}}
	dynClient := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(scheme, testGVRListKinds(), livePod)
	store := cache.NewStore(true)
	eng, err := gitengine.NewMemory(gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("NewMemory: %v", err)
	}
	if err := store.Seed(ctx, eng); err != nil {
		t.Fatalf("Seed: %v", err)
	}
	bw := watchdog.NewBatchWatchdog(store, eng, validator.NewValidator(store, validator.StandaloneDryRunner{}), nil)
	syncer := NewClusterSyncer(dynClient, store, metav1.NamespaceAll)
	syncer.SetBatchObserver(bw)

	podYAML, err := adapters.BuildManifest(arkv1.ResourceKind_RESOURCE_KIND_POD, "prod-core", "pod-live-delayed", map[string]any{
		"id": "pod-live-delayed", "vcpu": 1, "memory_mib": 512, "image_ref": "nginx:1.27",
		"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.77"}},
	})
	if err != nil {
		t.Fatalf("BuildManifest pod-live-delayed: %v", err)
	}
	podPath, err := adapters.ManifestPath("prod-core", arkv1.ResourceKind_RESOURCE_KIND_POD, "pod-live-delayed")
	if err != nil {
		t.Fatalf("ManifestPath pod-live-delayed: %v", err)
	}
	_, rev, err := eng.CommitBundle(ctx, "alice@ark.io", "127.0.0.1", "prod-core", "Create pod-live-delayed", arkv1.ActivityStatus_ACTIVITY_STATUS_RECONCILING, "", nil, nil, []gitengine.BundleOp{{Path: podPath, Content: podYAML}})
	if err != nil {
		t.Fatalf("CommitBundle pod-live-delayed: %v", err)
	}
	res, err := store.ReserveBatchIPs([]cache.IPClaim{{IP: "10.20.1.77", OwnerID: "pod-live-delayed"}}, nil)
	if err != nil {
		t.Fatalf("ReserveBatchIPs pod-live-delayed: %v", err)
	}
	if err := bw.RegisterCommittedBatch(watchdog.PendingBatchRecord{
		BatchID:     "batch-delayed-pod",
		TenantID:    "prod-core",
		CommitRevID: rev.Id,
		Members: []watchdog.BatchMember{
			{
				OperationID: "op-delayed-pod",
				TenantID:    "prod-core",
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_POD,
				Name:        "pod-live-delayed",
				OwnerID:     "pod-live-delayed",
				Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
				IP:          "10.20.1.77",
			},
		},
	}, res); err != nil {
		t.Fatalf("RegisterCommittedBatch: %v", err)
	}

	syncer.HandleFluxKustomizationUpsert(makeInformerTestFluxKS("", "main@sha1:"+rev.Id, false, true, "ApplyFailed"))
	batchRec, phase, ok := bw.ActiveBatch("batch-delayed-pod")
	if !ok || phase != "RollingBackRuntime" || batchRec.RollbackRevID == "" {
		t.Fatalf("expected RollingBackRuntime with RollbackRevID, got (%q, %v, %q)", phase, ok, batchRec.RollbackRevID)
	}
	syncer.HandleFluxKustomizationUpsert(makeInformerTestFluxKS("main@sha1:"+batchRec.RollbackRevID, "", true, false, "ReconciliationSucceeded"))

	entered := make(chan struct{})
	release := make(chan struct{})
	var hookOnce sync.Once
	syncer.SetPreUpsertHookForTest(func(gvr schema.GroupVersionResource, u *unstructured.Unstructured) {
		if gvr == gvrPod && u != nil && u.GetName() == "pod-live-delayed" {
			hookOnce.Do(func() {
				close(entered)
			})
			<-release
		}
	})

	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()
	syncCtx, cancelSync := context.WithTimeout(ctx, 5*time.Second)
	defer cancelSync()
	startErrCh := make(chan error, 1)
	go func() {
		startErrCh <- syncer.StartWithSyncTimeout(runCtx, syncCtx)
	}()

	select {
	case <-entered:
	case err := <-startErrCh:
		t.Fatalf("StartWithSyncTimeout exited before hook entered: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for delayed pod callback hook")
	}

	if syncer.HasSyncedForKind(arkv1.ResourceKind_RESOURCE_KIND_POD) {
		t.Fatal("expected HasSyncedForKind(POD) false while initial AddFunc callback is blocked")
	}
	if !syncer.HasActiveWorkloadRuntime("prod-core", "pod-live-delayed", arkv1.ResourceKind_RESOURCE_KIND_POD) {
		t.Fatal("expected HasActiveWorkloadRuntime true from informer store while AddFunc callback is blocked")
	}
	bw.OnRuntimeSyncComplete(ctx)
	if _, phase, ok := bw.ActiveBatch("batch-delayed-pod"); !ok || phase != "RollingBackRuntime" {
		t.Fatalf("expected batch-delayed-pod to remain RollingBackRuntime while callback blocked, got (%q, %v)", phase, ok)
	}
	if owner, ok := store.HasIP("10.20.1.77"); !ok || owner != "pod-live-delayed" {
		t.Fatalf("expected IP 10.20.1.77 still held while callback blocked, got (%q, %v)", owner, ok)
	}

	close(release)
	if err := <-startErrCh; err != nil {
		t.Fatalf("StartWithSyncTimeout: %v", err)
	}
	if !syncer.HasSyncedForKind(arkv1.ResourceKind_RESOURCE_KIND_POD) {
		t.Fatal("expected HasSyncedForKind(POD) true after initial callback completes")
	}
	if _, phase, ok := bw.ActiveBatch("batch-delayed-pod"); !ok || phase != "RollingBackRuntime" {
		t.Fatalf("expected batch-delayed-pod still RollingBackRuntime with live pod present, got (%q, %v)", phase, ok)
	}
	if owner, ok := store.HasIP("10.20.1.77"); !ok || owner != "pod-live-delayed" {
		t.Fatalf("expected IP 10.20.1.77 still held with live pod present, got (%q, %v)", owner, ok)
	}

	if err := dynClient.Resource(gvrPod).Namespace("prod-core").Delete(runCtx, "pod-live-delayed", metav1.DeleteOptions{}); err != nil {
		t.Fatalf("delete pod-live-delayed: %v", err)
	}
	waitUntil(t, func() bool {
		_, phase, ok := bw.ActiveBatch("batch-delayed-pod")
		_, taken := store.HasIP("10.20.1.77")
		return ok && phase == "Reverted" && !taken
	})
}

func TestInformerRollbackSameNamePodsAcrossTenantsRetainsLiveTenantIP(t *testing.T) {
	ctx := context.Background()
	scheme := runtime.NewScheme()
	liveProdPod := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata": map[string]any{
			"name":        "pod-shared",
			"namespace":   "prod-core",
			"annotations": map[string]any{"ark.cloud/resource-id": "prod-core/pod-shared"},
		},
		"spec":   map[string]any{"nodeName": "node-01", "containers": []any{map[string]any{"name": "app", "image": "nginx:1.27"}}},
		"status": map[string]any{"phase": "Running", "podIP": "10.20.1.78"},
	}}
	dynClient := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(scheme, testGVRListKinds(), liveProdPod)
	store := cache.NewStore(true)
	eng, err := gitengine.NewMemory(gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("NewMemory: %v", err)
	}
	if err := store.Seed(ctx, eng); err != nil {
		t.Fatalf("Seed: %v", err)
	}
	bw := watchdog.NewBatchWatchdog(store, eng, validator.NewValidator(store, validator.StandaloneDryRunner{}), nil)
	syncer := NewClusterSyncer(dynClient, store, metav1.NamespaceAll)
	syncer.SetBatchObserver(bw)

	prodYAML, err := adapters.BuildManifest(arkv1.ResourceKind_RESOURCE_KIND_POD, "prod-core", "pod-shared", map[string]any{
		"id": "prod-core/pod-shared", "vcpu": 1, "memory_mib": 512, "image_ref": "nginx:1.27",
		"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.78"}},
	})
	if err != nil {
		t.Fatalf("BuildManifest prod-core pod-shared: %v", err)
	}
	prodPath, err := adapters.ManifestPath("prod-core", arkv1.ResourceKind_RESOURCE_KIND_POD, "pod-shared")
	if err != nil {
		t.Fatalf("ManifestPath prod-core pod-shared: %v", err)
	}
	stagingYAML, err := adapters.BuildManifest(arkv1.ResourceKind_RESOURCE_KIND_POD, "staging-edge", "pod-shared", map[string]any{
		"id": "staging-edge/pod-shared", "vcpu": 1, "memory_mib": 512, "image_ref": "nginx:1.27",
		"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-staging", "ip_address": "10.30.1.78"}},
	})
	if err != nil {
		t.Fatalf("BuildManifest staging-edge pod-shared: %v", err)
	}
	stagingPath, err := adapters.ManifestPath("staging-edge", arkv1.ResourceKind_RESOURCE_KIND_POD, "pod-shared")
	if err != nil {
		t.Fatalf("ManifestPath staging-edge pod-shared: %v", err)
	}
	_, rev, err := eng.CommitBundle(ctx, "alice@ark.io", "127.0.0.1", "prod-core", "Create shared pod names", arkv1.ActivityStatus_ACTIVITY_STATUS_RECONCILING, "", nil, nil, []gitengine.BundleOp{
		{Path: prodPath, Content: prodYAML},
		{Path: stagingPath, Content: stagingYAML},
	})
	if err != nil {
		t.Fatalf("CommitBundle shared pods: %v", err)
	}
	res, err := store.ReserveBatchIPs([]cache.IPClaim{
		{IP: "10.20.1.78", OwnerID: "prod-core/pod-shared"},
		{IP: "10.30.1.78", OwnerID: "staging-edge/pod-shared"},
	}, nil)
	if err != nil {
		t.Fatalf("ReserveBatchIPs shared pods: %v", err)
	}
	if err := bw.RegisterCommittedBatch(watchdog.PendingBatchRecord{
		BatchID:     "batch-shared-tenants",
		TenantID:    "prod-core",
		CommitRevID: rev.Id,
		Members: []watchdog.BatchMember{
			{
				OperationID: "op-prod-shared",
				TenantID:    "prod-core",
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_POD,
				Name:        "pod-shared",
				OwnerID:     "prod-core/pod-shared",
				Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
				IP:          "10.20.1.78",
			},
			{
				OperationID: "op-staging-shared",
				TenantID:    "staging-edge",
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_POD,
				Name:        "pod-shared",
				OwnerID:     "staging-edge/pod-shared",
				Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
				IP:          "10.30.1.78",
			},
		},
	}, res); err != nil {
		t.Fatalf("RegisterCommittedBatch: %v", err)
	}

	syncer.HandleFluxKustomizationUpsert(makeInformerTestFluxKS("", "main@sha1:"+rev.Id, false, true, "ApplyFailed"))
	batchRec, phase, ok := bw.ActiveBatch("batch-shared-tenants")
	if !ok || phase != "RollingBackRuntime" || batchRec.RollbackRevID == "" {
		t.Fatalf("expected RollingBackRuntime with RollbackRevID, got (%q, %v, %q)", phase, ok, batchRec.RollbackRevID)
	}
	syncer.HandleFluxKustomizationUpsert(makeInformerTestFluxKS("main@sha1:"+batchRec.RollbackRevID, "", true, false, "ReconciliationSucceeded"))

	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()
	syncCtx, cancelSync := context.WithTimeout(ctx, 5*time.Second)
	defer cancelSync()
	if err := syncer.StartWithSyncTimeout(runCtx, syncCtx); err != nil {
		t.Fatalf("StartWithSyncTimeout: %v", err)
	}

	waitUntil(t, func() bool {
		rec, ph, exists := bw.ActiveBatch("batch-shared-tenants")
		_, stagingHeld := store.HasIP("10.30.1.78")
		return exists && ph == "RollingBackRuntime" && len(rec.Members) == 2 && !rec.Members[0].ObservedCutover && rec.Members[1].ObservedCutover && !stagingHeld
	})

	if bw.IsIPHeldByActiveBatch("10.30.1.78") {
		t.Fatal("expected IsIPHeldByActiveBatch false for settled absent staging-edge member IP 10.30.1.78")
	}
	if owner, ok := store.HasIP("10.20.1.78"); !ok || owner != "prod-core/pod-shared" {
		t.Fatalf("expected live prod-core IP 10.20.1.78 retained, got (%q, %v)", owner, ok)
	}
	if !bw.IsIPHeldByActiveBatch("10.20.1.78") {
		t.Fatal("expected IsIPHeldByActiveBatch true for live prod-core IP 10.20.1.78")
	}

	if err := dynClient.Resource(gvrPod).Namespace("prod-core").Delete(runCtx, "pod-shared", metav1.DeleteOptions{}); err != nil {
		t.Fatalf("delete prod-core/pod-shared: %v", err)
	}
	waitUntil(t, func() bool {
		_, ph, exists := bw.ActiveBatch("batch-shared-tenants")
		_, prodHeld := store.HasIP("10.20.1.78")
		return exists && ph == "Reverted" && !prodHeld
	})
}
