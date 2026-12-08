package k8s

import (
	"context"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/ark-cloud-os/ark-control-plane/pkg/adapters"
	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	"github.com/ark-cloud-os/ark-control-plane/pkg/gitengine"
	"github.com/ark-cloud-os/ark-control-plane/pkg/trace"
	"github.com/ark-cloud-os/ark-control-plane/pkg/validator"
	"github.com/ark-cloud-os/ark-control-plane/pkg/watchdog"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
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

type recordedInformerObs struct {
	mu   sync.Mutex
	list []watchdog.WorkloadObservation
}

func (r *recordedInformerObs) IsIPHeldByActiveBatch(string) bool { return false }
func (r *recordedInformerObs) OnWorkloadObserved(_ context.Context, obs watchdog.WorkloadObservation) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.list = append(r.list, obs)
}
func (r *recordedInformerObs) OnWorkloadDeleted(context.Context, string, string, string, arkv1.ResourceKind) {
}
func (r *recordedInformerObs) OnFluxKustomizationObserved(context.Context, watchdog.FluxReconcileObservation) {
}
func (r *recordedInformerObs) OnRuntimeSyncComplete(context.Context) {}

func (r *recordedInformerObs) snapshot() []watchdog.WorkloadObservation {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]watchdog.WorkloadObservation, len(r.list))
	copy(out, r.list)
	return out
}

func makeGenerationTestVMI(name, uid, vmName, phase, ip string, createdAt *time.Time) *unstructured.Unstructured {
	meta := map[string]any{
		"name":      name,
		"namespace": "prod-core",
		"labels":    map[string]any{"vm.kubevirt.io/name": vmName},
		"ownerReferences": []any{
			map[string]any{"kind": "VirtualMachine", "name": vmName},
		},
	}
	if uid != "" {
		meta["uid"] = uid
	}
	if createdAt != nil {
		meta["creationTimestamp"] = createdAt.UTC().Format(time.RFC3339)
	}
	status := map[string]any{"phase": phase}
	if ip != "" {
		status["interfaces"] = []any{map[string]any{"name": "default", "ipAddress": ip}}
	}
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "kubevirt.io/v1",
		"kind":       "VirtualMachineInstance",
		"metadata":   meta,
		"status":     status,
	}}
}

func makeGenerationTestLauncherPod(name, uid, vmiName, vmiUID, vmName, phase, ip string, createdAt *time.Time) *unstructured.Unstructured {
	meta := map[string]any{
		"name":      name,
		"namespace": "prod-core",
		"labels":    map[string]any{"kubevirt.io": "virt-launcher", "vm.kubevirt.io/name": vmName},
		"ownerReferences": []any{
			map[string]any{"kind": "VirtualMachineInstance", "name": vmiName, "uid": vmiUID},
		},
	}
	if uid != "" {
		meta["uid"] = uid
	}
	if createdAt != nil {
		meta["creationTimestamp"] = createdAt.UTC().Format(time.RFC3339)
	}
	status := map[string]any{"phase": phase}
	if ip != "" {
		status["podIPs"] = []any{map[string]any{"ip": ip}}
	}
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata":   meta,
		"status":     status,
	}}
}

func makeGenerationTestVMManifest(vmName, ip string) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "kubevirt.io/v1",
		"kind":       "VirtualMachine",
		"metadata": map[string]any{
			"name":      vmName,
			"namespace": "prod-core",
			"uid":       types.UID("vm-" + vmName),
		},
		"spec": map[string]any{
			"vcpu":       int64(2),
			"memory_mib": int64(2048),
			"image_ref":  "ubuntu:24.04",
			"nics":       []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": ip}},
		},
		"status": map[string]any{"printableStatus": "Running"},
	}}
}

func TestInformerSuppressesSupersededOldVMIFailureWithHealthyReplacement(t *testing.T) {
	ctx := context.Background()
	baseTime := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)

	for _, withTimestamps := range []bool{true, false} {
		store := cache.NewStore(true)
		syncer := NewClusterSyncer(nil, store, "prod-core")
		obs := &recordedInformerObs{}
		syncer.SetBatchObserver(obs)

		var tOld, tNew *time.Time
		if withTimestamps {
			to := baseTime
			tn := baseTime.Add(5 * time.Second)
			tOld, tNew = &to, &tn
		}

		syncer.HandleVMUpsert(makeGenerationTestVMManifest("vm-gen", "10.20.9.10"))
		syncer.HandleVMIUpsert(makeGenerationTestVMI("vmi-old", "uid-vmi-old", "vm-gen", "Running", "10.20.9.10", tOld))
		syncer.HandleVMIUpsert(makeGenerationTestVMI("vmi-new", "uid-vmi-new", "vm-gen", "Running", "10.20.9.20", tNew))
		syncer.HandleVMIUpsert(makeGenerationTestVMI("vmi-old", "uid-vmi-old", "vm-gen", "Failed", "10.20.9.10", tOld))
		syncer.HandleVMIUpsert(makeGenerationTestVMI("vmi-old", "uid-vmi-old", "vm-gen", "Failed", "10.20.9.10", tOld))

		got := obs.snapshot()
		for i, o := range got {
			if o.Status == arkv1.WorkloadStatus_WORKLOAD_STATUS_DEGRADED {
				t.Fatalf("timestamps=%v obs[%d]: unexpected DEGRADED/Failed for superseded old VMI: %+v", withTimestamps, i, o)
			}
		}
		last := got[len(got)-1]
		if last.Status != arkv1.WorkloadStatus_WORKLOAD_STATUS_RUNNING || last.StatusDetail != "Healthy" {
			t.Fatalf("timestamps=%v last obs = (%v, %q), want RUNNING/Healthy", withTimestamps, last.Status, last.StatusDetail)
		}
		if len(last.LiveIPs) != 1 || last.LiveIPs[0] != "10.20.9.20" {
			t.Fatalf("timestamps=%v last LiveIPs = %v, want [10.20.9.20]", withTimestamps, last.LiveIPs)
		}
	}

	store := cache.NewStore(true)
	eng, err := gitengine.NewMemory(gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("NewMemory: %v", err)
	}
	if err := store.ReserveIP("10.20.9.10", "vm-vm-gen"); err != nil {
		t.Fatalf("ReserveIP old: %v", err)
	}
	res, err := store.ReserveBatchIPs(
		[]cache.IPClaim{{IP: "10.20.9.20", OwnerID: "vm-vm-gen"}},
		[]cache.IPClaim{{IP: "10.20.9.10", OwnerID: "vm-vm-gen"}},
	)
	if err != nil {
		t.Fatalf("ReserveBatchIPs: %v", err)
	}
	store.MarkBatchReservationCommitted(res)
	manifestPath, err := adapters.ManifestPath("prod-core", arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "vm-gen")
	if err != nil {
		t.Fatalf("ManifestPath: %v", err)
	}
	priorY, _ := adapters.BuildManifest(arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "prod-core", "vm-gen", map[string]any{
		"id": "vm-vm-gen", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
		"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.9.10"}},
	})
	newY, _ := adapters.BuildManifest(arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "prod-core", "vm-gen", map[string]any{
		"id": "vm-vm-gen", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
		"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.9.20"}},
	})
	_, rev, _, err := eng.CommitWithLeaseCheck(ctx, "admin@ark", "127.0.0.1", "prod-core", "", "swap ip",
		arkv1.ActivityStatus_ACTIVITY_STATUS_RECONCILING, "",
		&arkv1.ValidationTiming{PreflightUs: 10, DryRunMs: 1, ReconcileMs: 1}, nil,
		func(_ string, _ map[string][]byte, _ func(string) string) (*gitengine.LeaseCommitResult, error) {
			return &gitengine.LeaseCommitResult{Ops: []gitengine.BundleOp{{Path: manifestPath, Content: newY}}}, nil
		},
	)
	if err != nil {
		t.Fatalf("CommitWithLeaseCheck: %v", err)
	}
	val := validator.NewValidator(store, validator.StandaloneDryRunner{})
	bw := watchdog.NewBatchWatchdog(store, eng, val, nil)
	syncer := NewClusterSyncer(nil, store, "prod-core")
	syncer.SetBatchObserver(bw)
	if err := bw.RegisterCommittedBatch(watchdog.PendingBatchRecord{
		BatchID: "b-gen", TenantID: "prod-core", CommitRevID: rev.Id,
		Members: []watchdog.BatchMember{{
			OperationID: "op-gen", TenantID: "prod-core", Kind: arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
			Name: "vm-gen", OwnerID: "vm-vm-gen", Action: arkv1.OperationAction_OPERATION_ACTION_UPDATE,
			IP: "10.20.9.20", PriorIP: "10.20.9.10", PriorYAML: priorY,
		}},
	}, res); err != nil {
		t.Fatalf("RegisterCommittedBatch: %v", err)
	}
	syncer.HandleVMUpsert(makeGenerationTestVMManifest("vm-gen", "10.20.9.20"))
	tOld := baseTime
	tNew := baseTime.Add(5 * time.Second)
	syncer.HandleVMIUpsert(makeGenerationTestVMI("vmi-old", "uid-vmi-old", "vm-gen", "Running", "10.20.9.10", &tOld))
	syncer.HandleVMIUpsert(makeGenerationTestVMI("vmi-new", "uid-vmi-new", "vm-gen", "Running", "10.20.9.20", &tNew))
	syncer.HandleFluxKustomizationUpsert(makeInformerTestFluxKS("main@sha1:"+rev.Id, "", true, false, "ReconciliationSucceeded"))
	syncer.HandleVMIUpsert(makeGenerationTestVMI("vmi-old", "uid-vmi-old", "vm-gen", "Failed", "10.20.9.10", &tOld))

	_, ph, exists := bw.ActiveBatch("b-gen")
	if !exists || ph != "Done" {
		t.Fatalf("expected batch b-gen settled Done without rollback, got (%q, %v)", ph, exists)
	}
	if _, heldOld := store.HasIP("10.20.9.10"); heldOld {
		t.Fatal("expected old IP 10.20.9.10 freed")
	}
	if owner, heldNew := store.HasIP("10.20.9.20"); !heldNew || owner != "vm-vm-gen" {
		t.Fatalf("expected new IP 10.20.9.20 held by vm-vm-gen, got (%q, %v)", owner, heldNew)
	}
}

func TestInformerSuppressesSupersededOldLauncherPodFailure(t *testing.T) {
	baseTime := time.Date(2026, 12, 6, 12, 10, 0, 0, time.UTC)
	store := cache.NewStore(true)
	syncer := NewClusterSyncer(nil, store, "prod-core")
	obs := &recordedInformerObs{}
	syncer.SetBatchObserver(obs)

	tOld := baseTime
	tNew := baseTime.Add(5 * time.Second)
	syncer.HandleVMUpsert(makeGenerationTestVMManifest("vm-pod", "10.20.9.30"))
	syncer.HandleVMIUpsert(makeGenerationTestVMI("vmi-old", "uid-vmi-old", "vm-pod", "Running", "10.20.9.30", &tOld))
	syncer.HandlePodUpsert(makeGenerationTestLauncherPod("virt-launcher-vmi-old", "uid-pod-old", "vmi-old", "uid-vmi-old", "vm-pod", "Running", "10.20.9.30", &tOld))
	syncer.HandleVMIUpsert(makeGenerationTestVMI("vmi-new", "uid-vmi-new", "vm-pod", "Running", "10.20.9.40", &tNew))
	syncer.HandlePodUpsert(makeGenerationTestLauncherPod("virt-launcher-vmi-new", "uid-pod-new", "vmi-new", "uid-vmi-new", "vm-pod", "Running", "10.20.9.40", &tNew))
	syncer.HandleVMIUpsert(makeGenerationTestVMI("vmi-old", "uid-vmi-old", "vm-pod", "Succeeded", "10.20.9.30", &tOld))
	syncer.HandlePodUpsert(makeGenerationTestLauncherPod("virt-launcher-vmi-old", "uid-pod-old", "vmi-old", "uid-vmi-old", "vm-pod", "Failed", "10.20.9.30", &tOld))

	got := obs.snapshot()
	for i, o := range got {
		if o.Status == arkv1.WorkloadStatus_WORKLOAD_STATUS_DEGRADED {
			t.Fatalf("obs[%d]: unexpected DEGRADED/Failed for superseded old launcher pod: %+v", i, o)
		}
	}
	last := got[len(got)-1]
	if last.Status != arkv1.WorkloadStatus_WORKLOAD_STATUS_RUNNING || last.StatusDetail != "Healthy" {
		t.Fatalf("last obs = (%v, %q), want RUNNING/Healthy", last.Status, last.StatusDetail)
	}
	if len(last.LiveIPs) != 1 || last.LiveIPs[0] != "10.20.9.40" {
		t.Fatalf("last LiveIPs = %v, want [10.20.9.40]", last.LiveIPs)
	}

	store2 := cache.NewStore(true)
	syncer2 := NewClusterSyncer(nil, store2, "prod-core")
	obs2 := &recordedInformerObs{}
	syncer2.SetBatchObserver(obs2)
	syncer2.HandleVMUpsert(makeGenerationTestVMManifest("vm-pod2", "10.20.9.31"))
	syncer2.HandleVMIUpsert(makeGenerationTestVMI("vmi-new2", "uid-vmi-new2", "vm-pod2", "Running", "10.20.9.41", nil))
	syncer2.HandlePodUpsert(makeGenerationTestLauncherPod("virt-launcher-vmi-old2", "uid-pod-old2", "vmi-old2", "uid-vmi-old2", "vm-pod2", "Failed", "10.20.9.31", nil))
	for i, o := range obs2.snapshot() {
		if o.Status == arkv1.WorkloadStatus_WORKLOAD_STATUS_DEGRADED {
			t.Fatalf("no-timestamp obs[%d]: unexpected DEGRADED/Failed for orphan old launcher pod: %+v", i, o)
		}
	}
}

func TestInformerStillEmitsDegradedOnCurrentAndCandidateVMIFailure(t *testing.T) {
	baseTime := time.Date(2026, 12, 6, 12, 20, 0, 0, time.UTC)

	{
		store := cache.NewStore(true)
		syncer := NewClusterSyncer(nil, store, "prod-core")
		obs := &recordedInformerObs{}
		syncer.SetBatchObserver(obs)

		syncer.HandleVMUpsert(makeGenerationTestVMManifest("vm-only", "10.20.9.50"))
		syncer.HandleVMIUpsert(makeGenerationTestVMI("vmi-only", "uid-only", "vm-only", "Failed", "10.20.9.50", &baseTime))

		got := obs.snapshot()
		if len(got) == 0 || got[len(got)-1].Status != arkv1.WorkloadStatus_WORKLOAD_STATUS_DEGRADED || got[len(got)-1].StatusDetail != "Failed" {
			t.Fatalf("expected DEGRADED/Failed for single VMI failure, got %+v", got)
		}
	}

	{
		store := cache.NewStore(true)
		syncer := NewClusterSyncer(nil, store, "prod-core")
		obs := &recordedInformerObs{}
		syncer.SetBatchObserver(obs)

		tOld := baseTime
		tNew := baseTime.Add(5 * time.Second)
		syncer.HandleVMUpsert(makeGenerationTestVMManifest("vm-cand", "10.20.9.60"))
		syncer.HandleVMIUpsert(makeGenerationTestVMI("vmi-old", "uid-cand-old", "vm-cand", "Running", "10.20.9.60", &tOld))
		syncer.HandleVMIUpsert(makeGenerationTestVMI("vmi-new", "uid-cand-new", "vm-cand", "Failed", "10.20.9.61", &tNew))

		got := obs.snapshot()
		foundDegraded := false
		for _, o := range got {
			if o.Status == arkv1.WorkloadStatus_WORKLOAD_STATUS_DEGRADED && o.StatusDetail == "Failed" {
				foundDegraded = true
				break
			}
		}
		if !foundDegraded {
			t.Fatalf("expected DEGRADED/Failed when newer candidate VMI fails while older VMI runs, got %+v", got)
		}
	}
}

func TestInformerSameSecondReverseOrderSuppressesOldVMIFailure(t *testing.T) {
	ctx := context.Background()
	sameTime := time.Date(2026, 12, 6, 13, 0, 0, 0, time.UTC)

	t.Run("reverse_initial_list_desired_ip_direct_observer", func(t *testing.T) {
		store := cache.NewStore(true)
		syncer := NewClusterSyncer(nil, store, "prod-core")
		obs := &recordedInformerObs{}
		syncer.SetBatchObserver(obs)

		syncer.HandleVMUpsert(makeGenerationTestVMManifest("vm-same-sec", "10.20.9.20"))
		syncer.HandleVMIUpsert(makeGenerationTestVMI("vmi-new", "uid-vmi-new", "vm-same-sec", "Running", "10.20.9.20", &sameTime))
		syncer.HandleVMIUpsert(makeGenerationTestVMI("vmi-old", "uid-vmi-old", "vm-same-sec", "Failed", "10.20.9.10", &sameTime))
		syncer.HandleVMIUpsert(makeGenerationTestVMI("vmi-old", "uid-vmi-old", "vm-same-sec", "Failed", "10.20.9.10", &sameTime))

		got := obs.snapshot()
		for i, o := range got {
			if o.Status == arkv1.WorkloadStatus_WORKLOAD_STATUS_DEGRADED {
				t.Fatalf("obs[%d]: unexpected DEGRADED/Failed for same-second superseded old VMI in reverse order: %+v", i, o)
			}
		}
		last := got[len(got)-1]
		if last.Status != arkv1.WorkloadStatus_WORKLOAD_STATUS_RUNNING || last.StatusDetail != "Healthy" {
			t.Fatalf("last obs = (%v, %q), want RUNNING/Healthy", last.Status, last.StatusDetail)
		}
		if len(last.LiveIPs) != 1 || last.LiveIPs[0] != "10.20.9.20" {
			t.Fatalf("last LiveIPs = %v, want [10.20.9.20]", last.LiveIPs)
		}
	})

	t.Run("reverse_initial_list_end_to_end_watchdog_settles_without_rollback", func(t *testing.T) {
		store := cache.NewStore(true)
		eng, err := gitengine.NewMemory(gitengine.NewMutexLease())
		if err != nil {
			t.Fatalf("NewMemory: %v", err)
		}
		if err := store.ReserveIP("10.20.9.10", "vm-vm-same-sec"); err != nil {
			t.Fatalf("ReserveIP old: %v", err)
		}
		res, err := store.ReserveBatchIPs(
			[]cache.IPClaim{{IP: "10.20.9.20", OwnerID: "vm-vm-same-sec"}},
			[]cache.IPClaim{{IP: "10.20.9.10", OwnerID: "vm-vm-same-sec"}},
		)
		if err != nil {
			t.Fatalf("ReserveBatchIPs: %v", err)
		}
		store.MarkBatchReservationCommitted(res)
		manifestPath, err := adapters.ManifestPath("prod-core", arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "vm-same-sec")
		if err != nil {
			t.Fatalf("ManifestPath: %v", err)
		}
		priorY, _ := adapters.BuildManifest(arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "prod-core", "vm-same-sec", map[string]any{
			"id": "vm-vm-same-sec", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
			"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.9.10"}},
		})
		newY, _ := adapters.BuildManifest(arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "prod-core", "vm-same-sec", map[string]any{
			"id": "vm-vm-same-sec", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
			"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.9.20"}},
		})
		_, rev, _, err := eng.CommitWithLeaseCheck(ctx, "admin@ark", "127.0.0.1", "prod-core", "", "swap same-sec",
			arkv1.ActivityStatus_ACTIVITY_STATUS_RECONCILING, "",
			&arkv1.ValidationTiming{PreflightUs: 10, DryRunMs: 1, ReconcileMs: 1}, nil,
			func(_ string, _ map[string][]byte, _ func(string) string) (*gitengine.LeaseCommitResult, error) {
				return &gitengine.LeaseCommitResult{Ops: []gitengine.BundleOp{{Path: manifestPath, Content: newY}}}, nil
			},
		)
		if err != nil {
			t.Fatalf("CommitWithLeaseCheck: %v", err)
		}
		val := validator.NewValidator(store, validator.StandaloneDryRunner{})
		bw := watchdog.NewBatchWatchdog(store, eng, val, nil)
		syncer := NewClusterSyncer(nil, store, "prod-core")
		syncer.SetBatchObserver(bw)
		if err := bw.RegisterCommittedBatch(watchdog.PendingBatchRecord{
			BatchID: "b-same-sec", TenantID: "prod-core", CommitRevID: rev.Id,
			Members: []watchdog.BatchMember{{
				OperationID: "op-same-sec", TenantID: "prod-core", Kind: arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				Name: "vm-same-sec", OwnerID: "vm-vm-same-sec", Action: arkv1.OperationAction_OPERATION_ACTION_UPDATE,
				IP: "10.20.9.20", PriorIP: "10.20.9.10", PriorYAML: priorY,
			}},
		}, res); err != nil {
			t.Fatalf("RegisterCommittedBatch: %v", err)
		}

		syncer.HandleVMUpsert(makeGenerationTestVMManifest("vm-same-sec", "10.20.9.20"))
		syncer.HandleVMIUpsert(makeGenerationTestVMI("vmi-new", "uid-vmi-new", "vm-same-sec", "Running", "10.20.9.20", &sameTime))
		syncer.HandleVMIUpsert(makeGenerationTestVMI("vmi-old", "uid-vmi-old", "vm-same-sec", "Failed", "10.20.9.10", &sameTime))
		syncer.HandleFluxKustomizationUpsert(makeInformerTestFluxKS("main@sha1:"+rev.Id, "", true, false, "ReconciliationSucceeded"))

		_, ph, exists := bw.ActiveBatch("b-same-sec")
		if !exists || ph != "Done" {
			t.Fatalf("expected batch b-same-sec settled Done without rollback, got (%q, %v)", ph, exists)
		}
		if _, heldOld := store.HasIP("10.20.9.10"); heldOld {
			t.Fatal("expected old IP 10.20.9.10 freed")
		}
		if owner, heldNew := store.HasIP("10.20.9.20"); !heldNew || owner != "vm-vm-same-sec" {
			t.Fatalf("expected new IP 10.20.9.20 held by vm-vm-same-sec, got (%q, %v)", owner, heldNew)
		}
	})

	t.Run("reverse_same_second_generation_label_and_active_uid", func(t *testing.T) {
		store := cache.NewStore(true)
		syncer := NewClusterSyncer(nil, store, "prod-core")
		obs := &recordedInformerObs{}
		syncer.SetBatchObserver(obs)

		vm := makeGenerationTestVMManifest("vm-gen-lbl", "10.20.9.20")
		_ = unstructured.SetNestedField(vm.Object, "uid-vmi-new", "status", "vmiUID")
		syncer.HandleVMUpsert(vm)

		vmiNew := makeGenerationTestVMI("vmi-new", "uid-vmi-new", "vm-gen-lbl", "Running", "10.20.9.10", &sameTime)
		_ = unstructured.SetNestedField(vmiNew.Object, map[string]any{"vm.kubevirt.io/name": "vm-gen-lbl", "kubevirt.io/vm-generation": "2"}, "metadata", "labels")
		vmiOld := makeGenerationTestVMI("vmi-old", "uid-vmi-old", "vm-gen-lbl", "Failed", "10.20.9.10", &sameTime)
		_ = unstructured.SetNestedField(vmiOld.Object, map[string]any{"vm.kubevirt.io/name": "vm-gen-lbl", "kubevirt.io/vm-generation": "1"}, "metadata", "labels")

		syncer.HandleVMIUpsert(vmiNew)
		syncer.HandleVMIUpsert(vmiOld)

		for i, o := range obs.snapshot() {
			if o.Status == arkv1.WorkloadStatus_WORKLOAD_STATUS_DEGRADED {
				t.Fatalf("obs[%d]: unexpected DEGRADED/Failed for lower generation VMI: %+v", i, o)
			}
		}
	})

	t.Run("reverse_same_second_launcher_pod_failure", func(t *testing.T) {
		store := cache.NewStore(true)
		syncer := NewClusterSyncer(nil, store, "prod-core")
		obs := &recordedInformerObs{}
		syncer.SetBatchObserver(obs)

		syncer.HandleVMUpsert(makeGenerationTestVMManifest("vm-pod-same", "10.20.9.40"))
		syncer.HandleVMIUpsert(makeGenerationTestVMI("vmi-new", "uid-vmi-new", "vm-pod-same", "Running", "10.20.9.40", &sameTime))
		syncer.HandlePodUpsert(makeGenerationTestLauncherPod("virt-launcher-vmi-new", "uid-pod-new", "vmi-new", "uid-vmi-new", "vm-pod-same", "Running", "10.20.9.40", &sameTime))
		syncer.HandlePodUpsert(makeGenerationTestLauncherPod("virt-launcher-vmi-old", "uid-pod-old", "vmi-old", "uid-vmi-old", "vm-pod-same", "Failed", "10.20.9.30", &sameTime))

		got := obs.snapshot()
		for i, o := range got {
			if o.Status == arkv1.WorkloadStatus_WORKLOAD_STATUS_DEGRADED {
				t.Fatalf("obs[%d]: unexpected DEGRADED/Failed for same-second superseded old launcher pod: %+v", i, o)
			}
		}
	})

	t.Run("same_second_candidate_vmi_failure_still_emits_degraded", func(t *testing.T) {
		for _, failIP := range []string{"10.20.9.61", ""} {
			store := cache.NewStore(true)
			syncer := NewClusterSyncer(nil, store, "prod-core")
			obs := &recordedInformerObs{}
			syncer.SetBatchObserver(obs)

			syncer.HandleVMUpsert(makeGenerationTestVMManifest("vm-cand-same", "10.20.9.61"))
			syncer.HandleVMIUpsert(makeGenerationTestVMI("vmi-old", "uid-cand-old", "vm-cand-same", "Running", "10.20.9.60", &sameTime))
			syncer.HandleVMIUpsert(makeGenerationTestVMI("vmi-cand", "uid-cand-new", "vm-cand-same", "Failed", failIP, &sameTime))

			foundDegraded := false
			for _, o := range obs.snapshot() {
				if o.Status == arkv1.WorkloadStatus_WORKLOAD_STATUS_DEGRADED && o.StatusDetail == "Failed" {
					foundDegraded = true
					break
				}
			}
			if !foundDegraded {
				t.Fatalf("failIP=%q: expected DEGRADED/Failed when same-second candidate VMI fails while old VMI runs", failIP)
			}
		}
	})
}

func TestInformerSoleCurrentVMIFailedWithDeletionTimestampTriggersRollback(t *testing.T) {
	baseTime := time.Date(2026, 12, 6, 14, 0, 0, 0, time.UTC)
	delTime := metav1.NewTime(baseTime.Add(10 * time.Second))

	t.Run("sole_vmi_with_deletion_timestamp", func(t *testing.T) {
		store := cache.NewStore(true)
		syncer := NewClusterSyncer(nil, store, "prod-core")
		obs := &recordedInformerObs{}
		syncer.SetBatchObserver(obs)

		syncer.HandleVMUpsert(makeGenerationTestVMManifest("vm-sole-del", "10.20.9.70"))
		vmi := makeGenerationTestVMI("vmi-sole", "uid-sole", "vm-sole-del", "Failed", "10.20.9.70", &baseTime)
		vmi.SetDeletionTimestamp(&delTime)
		syncer.HandleVMIUpsert(vmi)

		found := false
		for _, o := range obs.snapshot() {
			if o.Status == arkv1.WorkloadStatus_WORKLOAD_STATUS_DEGRADED && o.StatusDetail == "Failed" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("expected DEGRADED/Failed for sole Failed VMI with deletionTimestamp, got %+v", obs.snapshot())
		}
	})

	t.Run("newer_failed_vmi_with_deletion_timestamp", func(t *testing.T) {
		store := cache.NewStore(true)
		syncer := NewClusterSyncer(nil, store, "prod-core")
		obs := &recordedInformerObs{}
		syncer.SetBatchObserver(obs)

		tOld := baseTime
		tNew := baseTime.Add(5 * time.Second)
		syncer.HandleVMUpsert(makeGenerationTestVMManifest("vm-newer-del", "10.20.9.71"))
		syncer.HandleVMIUpsert(makeGenerationTestVMI("vmi-old", "uid-old-run", "vm-newer-del", "Running", "10.20.9.70", &tOld))
		vmiNew := makeGenerationTestVMI("vmi-new", "uid-new-fail", "vm-newer-del", "Failed", "10.20.9.71", &tNew)
		vmiNew.SetDeletionTimestamp(&delTime)
		syncer.HandleVMIUpsert(vmiNew)

		found := false
		for _, o := range obs.snapshot() {
			if o.Status == arkv1.WorkloadStatus_WORKLOAD_STATUS_DEGRADED && o.StatusDetail == "Failed" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("expected DEGRADED/Failed for newer Failed VMI with deletionTimestamp, got %+v", obs.snapshot())
		}
	})

	t.Run("failed_launcher_pod_with_deletion_timestamp", func(t *testing.T) {
		store := cache.NewStore(true)
		syncer := NewClusterSyncer(nil, store, "prod-core")
		obs := &recordedInformerObs{}
		syncer.SetBatchObserver(obs)

		syncer.HandleVMUpsert(makeGenerationTestVMManifest("vm-pod-del", "10.20.9.72"))
		syncer.HandleVMIUpsert(makeGenerationTestVMI("vmi-cur", "uid-vmi-cur", "vm-pod-del", "Scheduling", "10.20.9.72", &baseTime))
		pod := makeGenerationTestLauncherPod("virt-launcher-vmi-cur", "uid-pod-cur", "vmi-cur", "uid-vmi-cur", "vm-pod-del", "Failed", "10.20.9.72", &baseTime)
		pod.SetDeletionTimestamp(&delTime)
		syncer.HandlePodUpsert(pod)

		found := false
		for _, o := range obs.snapshot() {
			if o.Status == arkv1.WorkloadStatus_WORKLOAD_STATUS_DEGRADED && o.StatusDetail == "Failed" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("expected DEGRADED/Failed for failed launcher pod with deletionTimestamp, got %+v", obs.snapshot())
		}
	})

	t.Run("stale_vmi_with_deletion_timestamp_alongside_healthy_replacement", func(t *testing.T) {
		for _, sameTS := range []bool{false, true} {
			store := cache.NewStore(true)
			syncer := NewClusterSyncer(nil, store, "prod-core")
			obs := &recordedInformerObs{}
			syncer.SetBatchObserver(obs)

			tOld := baseTime
			tNew := baseTime.Add(5 * time.Second)
			if sameTS {
				tNew = baseTime
			}
			syncer.HandleVMUpsert(makeGenerationTestVMManifest("vm-stale-del", "10.20.9.74"))
			syncer.HandleVMIUpsert(makeGenerationTestVMI("vmi-new", "uid-stale-new", "vm-stale-del", "Running", "10.20.9.74", &tNew))
			vmiOld := makeGenerationTestVMI("vmi-old", "uid-stale-old", "vm-stale-del", "Failed", "10.20.9.74", &tOld)
			vmiOld.SetDeletionTimestamp(&delTime)
			syncer.HandleVMIUpsert(vmiOld)

			for i, o := range obs.snapshot() {
				if o.Status == arkv1.WorkloadStatus_WORKLOAD_STATUS_DEGRADED {
					t.Fatalf("sameTS=%v obs[%d]: unexpected DEGRADED for stale VMI with deletionTimestamp: %+v", sameTS, i, o)
				}
			}
		}
	})
}

func TestInformerUsesUpdatedStoreTargetWhenVMCallbackLags(t *testing.T) {
	sameTime := time.Date(2026, 12, 6, 15, 0, 0, 0, time.UTC)

	for _, failIP := range []string{"10.20.9.81", ""} {
		store := cache.NewStore(true)
		syncer := NewClusterSyncer(nil, store, "prod-core")
		obs := &recordedInformerObs{}
		syncer.SetBatchObserver(obs)

		vmOld := makeGenerationTestVMManifest("vm-store-lag", "10.20.9.80")
		_ = unstructured.SetNestedField(vmOld.Object, "uid-old", "status", "vmiUID")
		_ = unstructured.SetNestedField(vmOld.Object, "vmi-old", "status", "vmiName")
		syncer.HandleVMUpsert(vmOld)
		syncer.HandleVMIUpsert(makeGenerationTestVMI("vmi-old", "uid-old", "vm-store-lag", "Running", "10.20.9.80", &sameTime))

		store.UpsertWorkload(&arkv1.Workload{
			Id:       "vm-store-lag",
			TenantId: "prod-core",
			Name:     "vm-store-lag",
			Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_VM,
			Spec: &arkv1.WorkloadSpec{
				Vcpu:      2,
				MemoryMib: 2048,
				ImageRef:  "ubuntu:24.04",
				Nics:      []*arkv1.NetworkAttachment{{NicName: "eth0", SubnetId: "subnet-app", IpAddress: "10.20.9.81"}},
			},
		})

		syncer.HandleVMIUpsert(makeGenerationTestVMI("vmi-new", "uid-new", "vm-store-lag", "Failed", failIP, &sameTime))

		foundDegraded := false
		for _, o := range obs.snapshot() {
			if o.Status == arkv1.WorkloadStatus_WORKLOAD_STATUS_DEGRADED && o.StatusDetail == "Failed" {
				foundDegraded = true
				break
			}
		}
		if !foundDegraded {
			t.Fatalf("failIP=%q: expected DEGRADED/Failed when store has new target IP 10.20.9.81 while VM callback lags at 10.20.9.80, got %+v", failIP, obs.snapshot())
		}
	}

	t.Run("normal_reverse_order_suppression_when_store_updated", func(t *testing.T) {
		store := cache.NewStore(true)
		syncer := NewClusterSyncer(nil, store, "prod-core")
		obs := &recordedInformerObs{}
		syncer.SetBatchObserver(obs)

		vmOld := makeGenerationTestVMManifest("vm-store-lag-ok", "10.20.9.80")
		_ = unstructured.SetNestedField(vmOld.Object, "uid-old-ok", "status", "vmiUID")
		_ = unstructured.SetNestedField(vmOld.Object, "vmi-old-ok", "status", "vmiName")
		syncer.HandleVMUpsert(vmOld)

		store.UpsertWorkload(&arkv1.Workload{
			Id:       "vm-store-lag-ok",
			TenantId: "prod-core",
			Name:     "vm-store-lag-ok",
			Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_VM,
			Spec: &arkv1.WorkloadSpec{
				Vcpu:      2,
				MemoryMib: 2048,
				ImageRef:  "ubuntu:24.04",
				Nics:      []*arkv1.NetworkAttachment{{NicName: "eth0", SubnetId: "subnet-app", IpAddress: "10.20.9.81"}},
			},
		})

		syncer.HandleVMIUpsert(makeGenerationTestVMI("vmi-new-ok", "uid-new-ok", "vm-store-lag-ok", "Running", "10.20.9.81", &sameTime))
		syncer.HandleVMIUpsert(makeGenerationTestVMI("vmi-old-ok", "uid-old-ok", "vm-store-lag-ok", "Failed", "10.20.9.80", &sameTime))

		for i, o := range obs.snapshot() {
			if o.Status == arkv1.WorkloadStatus_WORKLOAD_STATUS_DEGRADED {
				t.Fatalf("obs[%d]: unexpected DEGRADED when stale vmi-old-ok fails after healthy replacement vmi-new-ok with updated store target: %+v", i, o)
			}
		}
	})
}

func TestInformerLateVMStatusEventPreservesCommittedSpecAndDetectsVMIFailure(t *testing.T) {
	sameTime := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)

	for _, withRevision := range []bool{true, false} {
		for _, failIP := range []string{"10.20.9.91", ""} {
			store := cache.NewStore(true)
			syncer := NewClusterSyncer(nil, store, "prod-core")
			obs := &recordedInformerObs{}
			syncer.SetBatchObserver(obs)

			vmOld := makeGenerationTestVMManifest("vm-late-status", "10.20.9.90")
			_ = unstructured.SetNestedField(vmOld.Object, "uid-old", "status", "vmiUID")
			_ = unstructured.SetNestedField(vmOld.Object, "vmi-old", "status", "vmiName")
			syncer.HandleVMUpsert(vmOld)
			syncer.HandleVMIUpsert(makeGenerationTestVMI("vmi-old", "uid-old", "vm-late-status", "Running", "10.20.9.90", &sameTime))

			var rev *arkv1.RevisionRef
			if withRevision {
				rev = &arkv1.RevisionRef{Id: "rev-2"}
			}
			store.UpsertWorkload(&arkv1.Workload{
				Id:       "vm-late-status",
				TenantId: "prod-core",
				Name:     "vm-late-status",
				Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_VM,
				Revision: rev,
				Spec: &arkv1.WorkloadSpec{
					Vcpu:      2,
					MemoryMib: 2048,
					ImageRef:  "ubuntu:24.04",
					Nics:      []*arkv1.NetworkAttachment{{NicName: "eth0", SubnetId: "subnet-app", IpAddress: "10.20.9.91"}},
				},
			})

			vmLateStatus := makeGenerationTestVMManifest("vm-late-status", "10.20.9.90")
			_ = unstructured.SetNestedField(vmLateStatus.Object, "uid-old", "status", "vmiUID")
			_ = unstructured.SetNestedField(vmLateStatus.Object, "vmi-old", "status", "vmiName")
			_ = unstructured.SetNestedField(vmLateStatus.Object, "Running", "status", "printableStatus")
			syncer.HandleVMUpsert(vmLateStatus)

			gotW, ok := store.GetWorkload("prod-core", "vm-late-status")
			if !ok || gotW == nil || gotW.Spec == nil || len(gotW.Spec.Nics) != 1 || gotW.Spec.Nics[0].IpAddress != "10.20.9.91" {
				t.Fatalf("withRevision=%v failIP=%q: late VM status event overwrote committed store IP 10.20.9.91: got %+v", withRevision, failIP, gotW)
			}
			if withRevision && (gotW.Revision == nil || gotW.Revision.Id != "rev-2") {
				t.Fatalf("expected revision rev-2 preserved, got %+v", gotW.Revision)
			}

			syncer.HandleVMIUpsert(makeGenerationTestVMI("vmi-new", "uid-new", "vm-late-status", "Failed", failIP, &sameTime))

			foundDegraded := false
			for _, o := range obs.snapshot() {
				if o.Status == arkv1.WorkloadStatus_WORKLOAD_STATUS_DEGRADED && o.StatusDetail == "Failed" {
					foundDegraded = true
					break
				}
			}
			if !foundDegraded {
				t.Fatalf("withRevision=%v failIP=%q: expected DEGRADED/Failed for new VMI after late VM status event, got %+v", withRevision, failIP, obs.snapshot())
			}
		}

		store := cache.NewStore(true)
		syncer := NewClusterSyncer(nil, store, "prod-core")
		obs := &recordedInformerObs{}
		syncer.SetBatchObserver(obs)

		vmOld := makeGenerationTestVMManifest("vm-late-status-ok", "10.20.9.90")
		_ = unstructured.SetNestedField(vmOld.Object, "uid-old-ok", "status", "vmiUID")
		_ = unstructured.SetNestedField(vmOld.Object, "vmi-old-ok", "status", "vmiName")
		syncer.HandleVMUpsert(vmOld)
		syncer.HandleVMIUpsert(makeGenerationTestVMI("vmi-old-ok", "uid-old-ok", "vm-late-status-ok", "Running", "10.20.9.90", &sameTime))

		var rev *arkv1.RevisionRef
		if withRevision {
			rev = &arkv1.RevisionRef{Id: "rev-2"}
		}
		store.UpsertWorkload(&arkv1.Workload{
			Id:       "vm-late-status-ok",
			TenantId: "prod-core",
			Name:     "vm-late-status-ok",
			Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_VM,
			Revision: rev,
			Spec: &arkv1.WorkloadSpec{
				Vcpu:      2,
				MemoryMib: 2048,
				ImageRef:  "ubuntu:24.04",
				Nics:      []*arkv1.NetworkAttachment{{NicName: "eth0", SubnetId: "subnet-app", IpAddress: "10.20.9.91"}},
			},
		})

		vmLateStatus := makeGenerationTestVMManifest("vm-late-status-ok", "10.20.9.90")
		_ = unstructured.SetNestedField(vmLateStatus.Object, "uid-old-ok", "status", "vmiUID")
		_ = unstructured.SetNestedField(vmLateStatus.Object, "vmi-old-ok", "status", "vmiName")
		_ = unstructured.SetNestedField(vmLateStatus.Object, "Running", "status", "printableStatus")
		syncer.HandleVMUpsert(vmLateStatus)

		gotW, ok := store.GetWorkload("prod-core", "vm-late-status-ok")
		if !ok || gotW == nil || gotW.Spec == nil || len(gotW.Spec.Nics) != 1 || gotW.Spec.Nics[0].IpAddress != "10.20.9.91" {
			t.Fatalf("withRevision=%v order2: late VM status event overwrote committed store IP 10.20.9.91: got %+v", withRevision, gotW)
		}

		syncer.HandleVMIUpsert(makeGenerationTestVMI("vmi-new-ok", "uid-new-ok", "vm-late-status-ok", "Running", "10.20.9.91", &sameTime))
		syncer.HandleVMIUpsert(makeGenerationTestVMI("vmi-old-ok", "uid-old-ok", "vm-late-status-ok", "Failed", "10.20.9.90", &sameTime))

		for i, o := range obs.snapshot() {
			if o.Status == arkv1.WorkloadStatus_WORKLOAD_STATUS_DEGRADED {
				t.Fatalf("withRevision=%v order2 obs[%d]: unexpected DEGRADED when stale vmi-old-ok fails after healthy replacement vmi-new-ok: %+v", withRevision, i, o)
			}
		}
	}
}

func TestClusterSyncerLateVMStatusDoesNotResurrectRemovedLastNIC(t *testing.T) {
	sameTime := time.Date(2026, 12, 7, 10, 15, 0, 0, time.UTC)

	for _, withRevision := range []bool{true, false} {
		store := cache.NewStore(true)
		syncer := NewClusterSyncer(nil, store, "prod-core")
		obs := &recordedInformerObs{}
		syncer.SetBatchObserver(obs)

		vmOld := makeGenerationTestVMManifest("vm-nic-removed", "10.20.9.50")
		_ = unstructured.SetNestedField(vmOld.Object, "uid-old", "status", "vmiUID")
		_ = unstructured.SetNestedField(vmOld.Object, "vmi-old", "status", "vmiName")
		syncer.HandleVMUpsert(vmOld)
		syncer.HandleVMIUpsert(makeGenerationTestVMI("vmi-old", "uid-old", "vm-nic-removed", "Running", "10.20.9.50", &sameTime))

		var rev *arkv1.RevisionRef
		if withRevision {
			rev = &arkv1.RevisionRef{Id: "rev-2"}
		}
		store.UpsertWorkload(&arkv1.Workload{
			Id:       "vm-nic-removed",
			TenantId: "prod-core",
			Name:     "vm-nic-removed",
			Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_VM,
			Revision: rev,
			Spec: &arkv1.WorkloadSpec{
				Vcpu:      2,
				MemoryMib: 2048,
				ImageRef:  "ubuntu:24.04",
				Nics:      nil,
			},
			Relations: &arkv1.ResourceRelations{
				VpcId:    "vpc-core",
				SubnetId: "",
			},
		})

		vmLate := makeGenerationTestVMManifest("vm-nic-removed", "10.20.9.50")
		_ = unstructured.SetNestedField(vmLate.Object, "uid-old", "status", "vmiUID")
		_ = unstructured.SetNestedField(vmLate.Object, "vmi-old", "status", "vmiName")
		_ = unstructured.SetNestedField(vmLate.Object, "Running", "status", "printableStatus")
		syncer.HandleVMUpsert(vmLate)
		syncer.HandleVMIUpsert(makeGenerationTestVMI("vmi-old", "uid-old", "vm-nic-removed", "Running", "10.20.9.50", &sameTime))

		gotW, ok := store.GetWorkload("prod-core", "vm-nic-removed")
		if !ok || gotW == nil || gotW.Spec == nil {
			t.Fatalf("withRevision=%v: expected workload in store, got %+v", withRevision, gotW)
		}
		if len(gotW.Spec.Nics) != 0 {
			t.Fatalf("withRevision=%v: late VM/VMI status resurrected removed last NIC: got %+v", withRevision, gotW.Spec.Nics)
		}
		if gotW.Relations != nil && gotW.Relations.SubnetId != "" {
			t.Fatalf("withRevision=%v: late VM status resurrected removed subnet relation %q", withRevision, gotW.Relations.SubnetId)
		}
		if withRevision && (gotW.Revision == nil || gotW.Revision.Id != "rev-2") {
			t.Fatalf("withRevision=%v: expected revision rev-2 preserved, got %+v", withRevision, gotW.Revision)
		}

		vmAppliedEmpty := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "kubevirt.io/v1",
			"kind":       "VirtualMachine",
			"metadata": map[string]any{
				"name":       "vm-nic-removed",
				"namespace":  "prod-core",
				"uid":        "uid-vm-nic-removed",
				"generation": int64(2),
			},
			"spec": map[string]any{
				"vcpu":       int64(2),
				"memory_mib": int64(2048),
				"image_ref":  "ubuntu:24.04",
				"nics":       []any{},
			},
		}}
		syncer.HandleVMUpsert(vmAppliedEmpty)
		gotAfter, ok := store.GetWorkload("prod-core", "vm-nic-removed")
		if !ok || gotAfter == nil || gotAfter.Spec == nil || len(gotAfter.Spec.Nics) != 0 {
			t.Fatalf("withRevision=%v: expected nics to remain empty after K8s VM applied empty nics, got %+v", withRevision, gotAfter)
		}
	}
}

func TestClusterSyncerUpdatedVMWithStaleActiveVMIUIDEmitsNewVMIFailure(t *testing.T) {
	sameTime := time.Date(2026, 12, 7, 10, 30, 0, 0, time.UTC)

	for _, coldStart := range []bool{false, true} {
		for _, vmGen := range []int64{0, 2} {
			for _, failIP := range []string{"10.20.9.91", ""} {
				store := cache.NewStore(true)
				syncer := NewClusterSyncer(nil, store, "prod-core")
				obs := &recordedInformerObs{}
				syncer.SetBatchObserver(obs)

				if !coldStart {
					vmOld := makeGenerationTestVMManifest("vm-stale-ptr", "10.20.9.90")
					if vmGen > 0 {
						vmOld.SetGeneration(1)
					}
					_ = unstructured.SetNestedField(vmOld.Object, "uid-old", "status", "vmiUID")
					_ = unstructured.SetNestedField(vmOld.Object, "vmi-old", "status", "vmiName")
					syncer.HandleVMUpsert(vmOld)
				}
				syncer.HandleVMIUpsert(makeGenerationTestVMI("vmi-old", "uid-old", "vm-stale-ptr", "Running", "10.20.9.90", &sameTime))

				store.UpsertWorkload(&arkv1.Workload{
					Id:       "vm-stale-ptr",
					TenantId: "prod-core",
					Name:     "vm-stale-ptr",
					Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_VM,
					Revision: &arkv1.RevisionRef{Id: "rev-2"},
					Spec: &arkv1.WorkloadSpec{
						Vcpu:      2,
						MemoryMib: 2048,
						ImageRef:  "ubuntu:24.04",
						Nics:      []*arkv1.NetworkAttachment{{NicName: "eth0", SubnetId: "subnet-app", IpAddress: "10.20.9.91"}},
					},
				})

				vmUpdated := makeGenerationTestVMManifest("vm-stale-ptr", "10.20.9.91")
				if vmGen > 0 {
					vmUpdated.SetGeneration(vmGen)
				}
				_ = unstructured.SetNestedField(vmUpdated.Object, "uid-old", "status", "vmiUID")
				_ = unstructured.SetNestedField(vmUpdated.Object, "vmi-old", "status", "vmiName")
				syncer.HandleVMUpsert(vmUpdated)

				syncer.HandleVMIUpsert(makeGenerationTestVMI("vmi-new", "uid-new", "vm-stale-ptr", "Failed", failIP, &sameTime))

				foundDegraded := false
				for _, o := range obs.snapshot() {
					if o.Status == arkv1.WorkloadStatus_WORKLOAD_STATUS_DEGRADED && o.StatusDetail == "Failed" {
						foundDegraded = true
						break
					}
				}
				if !foundDegraded {
					t.Fatalf("coldStart=%v vmGen=%d failIP=%q: expected DEGRADED/Failed for vmi-new despite stale status.vmiUID=uid-old on updated VM, got %+v", coldStart, vmGen, failIP, obs.snapshot())
				}
			}
		}
	}

	storeMem := cache.NewStore(true)
	syncerMem := NewClusterSyncer(nil, storeMem, "prod-core")
	obsMem := &recordedInformerObs{}
	syncerMem.SetBatchObserver(obsMem)

	vmMemOld := makeGenerationTestVMManifest("vm-mem-bump", "10.20.9.90")
	vmMemOld.SetGeneration(1)
	_ = unstructured.SetNestedField(vmMemOld.Object, "uid-old", "status", "vmiUID")
	_ = unstructured.SetNestedField(vmMemOld.Object, "vmi-old", "status", "vmiName")
	syncerMem.HandleVMUpsert(vmMemOld)
	syncerMem.HandleVMIUpsert(makeGenerationTestVMI("vmi-old", "uid-old", "vm-mem-bump", "Running", "10.20.9.90", &sameTime))

	storeMem.UpsertWorkload(&arkv1.Workload{
		Id:       "vm-mem-bump",
		TenantId: "prod-core",
		Name:     "vm-mem-bump",
		Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_VM,
		Revision: &arkv1.RevisionRef{Id: "rev-2"},
		Spec: &arkv1.WorkloadSpec{
			Vcpu:      2,
			MemoryMib: 4096,
			ImageRef:  "ubuntu:24.04",
			Nics:      []*arkv1.NetworkAttachment{{NicName: "eth0", SubnetId: "subnet-app", IpAddress: "10.20.9.90"}},
		},
	})

	vmMemUpdated := makeGenerationTestVMManifest("vm-mem-bump", "10.20.9.90")
	vmMemUpdated.SetGeneration(2)
	_ = unstructured.SetNestedField(vmMemUpdated.Object, int64(4096), "spec", "memory_mib")
	_ = unstructured.SetNestedField(vmMemUpdated.Object, "uid-old", "status", "vmiUID")
	_ = unstructured.SetNestedField(vmMemUpdated.Object, "vmi-old", "status", "vmiName")
	syncerMem.HandleVMUpsert(vmMemUpdated)
	syncerMem.HandleVMIUpsert(makeGenerationTestVMI("vmi-new", "uid-new", "vm-mem-bump", "Failed", "10.20.9.90", &sameTime))

	memDegraded := false
	for _, o := range obsMem.snapshot() {
		if o.Status == arkv1.WorkloadStatus_WORKLOAD_STATUS_DEGRADED && o.StatusDetail == "Failed" {
			memDegraded = true
			break
		}
	}
	if !memDegraded {
		t.Fatalf("expected DEGRADED/Failed for vmi-new after memory bump with stale status.vmiUID=uid-old, got %+v", obsMem.snapshot())
	}

	storeRev := cache.NewStore(true)
	syncerRev := NewClusterSyncer(nil, storeRev, "prod-core")
	obsRev := &recordedInformerObs{}
	syncerRev.SetBatchObserver(obsRev)

	vmRevOld := makeGenerationTestVMManifest("vm-stale-ptr-rev", "10.20.9.90")
	_ = unstructured.SetNestedField(vmRevOld.Object, "uid-old", "status", "vmiUID")
	_ = unstructured.SetNestedField(vmRevOld.Object, "vmi-old", "status", "vmiName")
	syncerRev.HandleVMUpsert(vmRevOld)
	syncerRev.HandleVMIUpsert(makeGenerationTestVMI("vmi-old", "uid-old", "vm-stale-ptr-rev", "Running", "10.20.9.90", &sameTime))

	vmRevUpdated := makeGenerationTestVMManifest("vm-stale-ptr-rev", "10.20.9.91")
	_ = unstructured.SetNestedField(vmRevUpdated.Object, "uid-old", "status", "vmiUID")
	_ = unstructured.SetNestedField(vmRevUpdated.Object, "vmi-old", "status", "vmiName")
	syncerRev.HandleVMUpsert(vmRevUpdated)

	syncerRev.HandleVMIUpsert(makeGenerationTestVMI("vmi-new", "uid-new", "vm-stale-ptr-rev", "Running", "10.20.9.91", &sameTime))
	syncerRev.HandleVMIUpsert(makeGenerationTestVMI("vmi-old", "uid-old", "vm-stale-ptr-rev", "Failed", "10.20.9.90", &sameTime))

	for i, o := range obsRev.snapshot() {
		if o.Status == arkv1.WorkloadStatus_WORKLOAD_STATUS_DEGRADED {
			t.Fatalf("reverse order obs[%d]: unexpected DEGRADED when stale vmi-old fails after healthy vmi-new: %+v", i, o)
		}
	}
}

func TestClusterSyncerRestartUnobservedActiveVMIUIDEmitsFirstNewVMIFailure(t *testing.T) {
	sameTime := time.Date(2026, 12, 7, 11, 0, 0, 0, time.UTC)

	for _, vmGen := range []int64{0, 2} {
		for _, failIP := range []string{"10.20.9.91", ""} {
			store := cache.NewStore(true)
			syncer := NewClusterSyncer(nil, store, "prod-core")
			obs := &recordedInformerObs{}
			syncer.SetBatchObserver(obs)

			vm := makeGenerationTestVMManifest("vm-restart-uid", "10.20.9.91")
			_ = unstructured.SetNestedField(vm.Object, "vm-restart-uid-uid", "metadata", "uid")
			if vmGen > 0 {
				vm.SetGeneration(vmGen)
			}
			_ = unstructured.SetNestedField(vm.Object, "uid-old", "status", "vmiUID")
			_ = unstructured.SetNestedField(vm.Object, "vmi-old", "status", "vmiName")
			syncer.HandleVMUpsert(vm)

			vmiNew := makeGenerationTestVMI("vmi-new", "uid-new", "vm-restart-uid", "Failed", failIP, &sameTime)
			if vmGen > 0 {
				_ = unstructured.SetNestedField(vmiNew.Object, map[string]any{
					"vm.kubevirt.io/name":       "vm-restart-uid",
					"kubevirt.io/vm-generation": "2",
				}, "metadata", "labels")
			}
			_ = unstructured.SetNestedSlice(vmiNew.Object, []any{
				map[string]any{"kind": "VirtualMachine", "name": "vm-restart-uid", "uid": "vm-restart-uid-uid"},
			}, "metadata", "ownerReferences")
			syncer.HandleVMIUpsert(vmiNew)

			foundDegraded := false
			for _, o := range obs.snapshot() {
				if o.Status == arkv1.WorkloadStatus_WORKLOAD_STATUS_DEGRADED && o.StatusDetail == "Failed" {
					foundDegraded = true
					break
				}
			}
			if !foundDegraded {
				t.Fatalf("vmGen=%d failIP=%q: expected DEGRADED/Failed for new VMI when VM status.vmiUID=uid-old is unobserved after restart, got %+v", vmGen, failIP, obs.snapshot())
			}
		}
	}

	storeDel := cache.NewStore(true)
	syncerDel := NewClusterSyncer(nil, storeDel, "prod-core")
	obsDel := &recordedInformerObs{}
	syncerDel.SetBatchObserver(obsDel)

	vmDel := makeGenerationTestVMManifest("vm-deleted-old", "10.20.9.92")
	_ = unstructured.SetNestedField(vmDel.Object, "uid-old-del", "status", "vmiUID")
	_ = unstructured.SetNestedField(vmDel.Object, "vmi-old-del", "status", "vmiName")
	syncerDel.HandleVMUpsert(vmDel)
	vmiOldDel := makeGenerationTestVMI("vmi-old-del", "uid-old-del", "vm-deleted-old", "Running", "10.20.9.92", &sameTime)
	syncerDel.HandleVMIUpsert(vmiOldDel)
	syncerDel.HandleVMIDelete(vmiOldDel)
	syncerDel.HandleVMIUpsert(makeGenerationTestVMI("vmi-new-del", "uid-new-del", "vm-deleted-old", "Failed", "10.20.9.92", &sameTime))

	foundDelDegraded := false
	for _, o := range obsDel.snapshot() {
		if o.Status == arkv1.WorkloadStatus_WORKLOAD_STATUS_DEGRADED && o.StatusDetail == "Failed" {
			foundDelDegraded = true
			break
		}
	}
	if !foundDelDegraded {
		t.Fatalf("expected DEGRADED/Failed when previous active VMI was deleted and replacement failed, got %+v", obsDel.snapshot())
	}

	storeNeg := cache.NewStore(true)
	syncerNeg := NewClusterSyncer(nil, storeNeg, "prod-core")
	obsNeg := &recordedInformerObs{}
	syncerNeg.SetBatchObserver(obsNeg)

	vmNeg := makeGenerationTestVMManifest("vm-neg-ctrls", "10.20.9.93")
	_ = unstructured.SetNestedField(vmNeg.Object, "uid-vm-current", "metadata", "uid")
	vmNeg.SetGeneration(2)
	syncerNeg.HandleVMUpsert(vmNeg)

	vmiLowerGen := makeGenerationTestVMI("vmi-old-gen", "uid-old-gen", "vm-neg-ctrls", "Failed", "10.20.9.93", &sameTime)
	_ = unstructured.SetNestedField(vmiLowerGen.Object, map[string]any{
		"vm.kubevirt.io/name":       "vm-neg-ctrls",
		"kubevirt.io/vm-generation": "1",
	}, "metadata", "labels")
	syncerNeg.HandleVMIUpsert(vmiLowerGen)

	vmiOtherOwner := makeGenerationTestVMI("vmi-other-owner", "uid-other-owner", "vm-neg-ctrls", "Failed", "10.20.9.93", &sameTime)
	_ = unstructured.SetNestedSlice(vmiOtherOwner.Object, []any{
		map[string]any{"kind": "VirtualMachine", "name": "vm-neg-ctrls", "uid": "uid-vm-stale"},
	}, "metadata", "ownerReferences")
	syncerNeg.HandleVMIUpsert(vmiOtherOwner)

	for i, o := range obsNeg.snapshot() {
		if o.Status == arkv1.WorkloadStatus_WORKLOAD_STATUS_DEGRADED {
			t.Fatalf("neg obs[%d]: unexpected DEGRADED for lower-gen/other-owner VMI without active VMI: %+v", i, o)
		}
	}
}

func TestClusterSyncerRestartMissingGenOldRunningVMIDoesNotSuppressCurrentGenFailure(t *testing.T) {
	sameTime := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

	rtPolicy := &vmRuntimeState{
		vmGeneration: 2,
		activeVMIUID: "uid-old",
		vmis: map[string]vmiLiveEntry{
			"uid-old": {
				uid:     "uid-old",
				name:    "vmi-old",
				vmGen:   0,
				vcpu:    2,
				phase:   "Running",
				liveIPs: []string{"10.20.9.90"},
			},
		},
	}
	if !isActiveVMIIdentityTrustworthy(rtPolicy, false, []string{"10.20.9.90"}, 2) {
		t.Fatal("expected isActiveVMIIdentityTrustworthy true when observed active VMI lacks generation label and matches desired target")
	}
	if isVMIFailureSupersededByEntry(
		rtPolicy, false, false, "uid-new", "vmi-new", "", sameTime, 2, 2, []string{"10.20.9.90"}, 2, false,
		[]string{"10.20.9.90"}, 2, rtPolicy.vmis["uid-old"],
	) {
		t.Fatal("expected confirmed gen-2 failure not to be superseded by active VMI with vmGen=0")
	}
	rtPolicyMissing := &vmRuntimeState{
		vmGeneration: 2,
		activeVMIUID: "uid-unobserved",
		vmis:         rtPolicy.vmis,
	}
	if isActiveVMIIdentityTrustworthy(rtPolicyMissing, false, []string{"10.20.9.90"}, 2) {
		t.Fatal("expected isActiveVMIIdentityTrustworthy false when activeVMIUID has not been observed")
	}
	rtPolicy.vmis["uid-old"] = vmiLiveEntry{
		uid:     "uid-old",
		name:    "vmi-old",
		vmGen:   1,
		vcpu:    2,
		phase:   "Running",
		liveIPs: []string{"10.20.9.90"},
	}
	if isActiveVMIIdentityTrustworthy(rtPolicy, false, []string{"10.20.9.90"}, 2) {
		t.Fatal("expected isActiveVMIIdentityTrustworthy false when vmGeneration=2 and active VMI entry has vmGen=1")
	}
	rtPolicy.vmis["uid-old"] = vmiLiveEntry{
		uid:     "uid-old",
		name:    "vmi-old",
		vmGen:   2,
		vcpu:    2,
		phase:   "Running",
		liveIPs: []string{"10.20.9.90"},
	}
	if !isActiveVMIIdentityTrustworthy(rtPolicy, false, []string{"10.20.9.90"}, 2) {
		t.Fatal("expected isActiveVMIIdentityTrustworthy true when vmGeneration=2 and active VMI entry has vmGen=2")
	}

	for _, failIP := range []string{"10.20.9.90", ""} {
		store := cache.NewStore(true)
		syncer := NewClusterSyncer(nil, store, "prod-core")
		obs := &recordedInformerObs{}
		syncer.SetBatchObserver(obs)

		vm := makeGenerationTestVMManifest("vm-restart-mismatched-gen", "10.20.9.90")
		_ = unstructured.SetNestedField(vm.Object, "uid-vm-mgen", "metadata", "uid")
		vm.SetGeneration(2)
		_ = unstructured.SetNestedField(vm.Object, "uid-old", "status", "vmiUID")
		_ = unstructured.SetNestedField(vm.Object, "vmi-old", "status", "vmiName")
		syncer.HandleVMUpsert(vm)

		vmiOld := makeGenerationTestVMI("vmi-old", "uid-old", "vm-restart-mismatched-gen", "Running", "10.20.9.90", &sameTime)
		_ = unstructured.SetNestedSlice(vmiOld.Object, []any{
			map[string]any{"kind": "VirtualMachine", "name": "vm-restart-mismatched-gen", "uid": "uid-vm-mgen"},
		}, "metadata", "ownerReferences")
		syncer.HandleVMIUpsert(vmiOld)

		vmiNew := makeGenerationTestVMI("vmi-new", "uid-new", "vm-restart-mismatched-gen", "Failed", failIP, &sameTime)
		_ = unstructured.SetNestedField(vmiNew.Object, map[string]any{
			"vm.kubevirt.io/name":       "vm-restart-mismatched-gen",
			"kubevirt.io/vm-generation": "2",
		}, "metadata", "labels")
		_ = unstructured.SetNestedSlice(vmiNew.Object, []any{
			map[string]any{"kind": "VirtualMachine", "name": "vm-restart-mismatched-gen", "uid": "uid-vm-mgen"},
		}, "metadata", "ownerReferences")
		syncer.HandleVMIUpsert(vmiNew)

		foundDegraded := false
		for _, o := range obs.snapshot() {
			if o.Status == arkv1.WorkloadStatus_WORKLOAD_STATUS_DEGRADED && o.StatusDetail == "Failed" {
				foundDegraded = true
				break
			}
		}
		if !foundDegraded {
			t.Fatalf("failIP=%q: expected DEGRADED/Failed when old Running VMI lacks generation label and gen-2 VMI fails, got %+v", failIP, obs.snapshot())
		}

		storeStaleIP := cache.NewStore(true)
		syncerStaleIP := NewClusterSyncer(nil, storeStaleIP, "prod-core")
		obsStaleIP := &recordedInformerObs{}
		syncerStaleIP.SetBatchObserver(obsStaleIP)

		vmStaleIP := makeGenerationTestVMManifest("vm-restart-stale-ip", "10.20.9.90")
		_ = unstructured.SetNestedField(vmStaleIP.Object, "uid-vm-staleip", "metadata", "uid")
		vmStaleIP.SetGeneration(2)
		_ = unstructured.SetNestedField(vmStaleIP.Object, "uid-old", "status", "vmiUID")
		_ = unstructured.SetNestedField(vmStaleIP.Object, "vmi-old", "status", "vmiName")
		syncerStaleIP.HandleVMUpsert(vmStaleIP)

		vmiOldStaleIP := makeGenerationTestVMI("vmi-old", "uid-old", "vm-restart-stale-ip", "Running", "10.20.9.80", &sameTime)
		_ = unstructured.SetNestedSlice(vmiOldStaleIP.Object, []any{
			map[string]any{"kind": "VirtualMachine", "name": "vm-restart-stale-ip", "uid": "uid-vm-staleip"},
		}, "metadata", "ownerReferences")
		syncerStaleIP.HandleVMIUpsert(vmiOldStaleIP)

		vmiNewMissingGen := makeGenerationTestVMI("vmi-new", "uid-new", "vm-restart-stale-ip", "Failed", failIP, &sameTime)
		_ = unstructured.SetNestedSlice(vmiNewMissingGen.Object, []any{
			map[string]any{"kind": "VirtualMachine", "name": "vm-restart-stale-ip", "uid": "uid-vm-staleip"},
		}, "metadata", "ownerReferences")
		syncerStaleIP.HandleVMIUpsert(vmiNewMissingGen)

		foundStaleIPDegraded := false
		for _, o := range obsStaleIP.snapshot() {
			if o.Status == arkv1.WorkloadStatus_WORKLOAD_STATUS_DEGRADED && o.StatusDetail == "Failed" {
				foundStaleIPDegraded = true
				break
			}
		}
		if !foundStaleIPDegraded {
			t.Fatalf("failIP=%q: expected DEGRADED/Failed when old Running VMI has stale IP 10.20.9.80 and missing-gen replacement VMI fails, got %+v", failIP, obsStaleIP.snapshot())
		}
	}

	storeCtrl := cache.NewStore(true)
	syncerCtrl := NewClusterSyncer(nil, storeCtrl, "prod-core")
	obsCtrl := &recordedInformerObs{}
	syncerCtrl.SetBatchObserver(obsCtrl)

	vmCtrl := makeGenerationTestVMManifest("vm-ctrl-gen2", "10.20.9.90")
	_ = unstructured.SetNestedField(vmCtrl.Object, "uid-vm-ctrl", "metadata", "uid")
	vmCtrl.SetGeneration(2)
	_ = unstructured.SetNestedField(vmCtrl.Object, "uid-new-ctrl", "status", "vmiUID")
	_ = unstructured.SetNestedField(vmCtrl.Object, "vmi-new-ctrl", "status", "vmiName")
	syncerCtrl.HandleVMUpsert(vmCtrl)

	vmiNewCtrl := makeGenerationTestVMI("vmi-new-ctrl", "uid-new-ctrl", "vm-ctrl-gen2", "Running", "10.20.9.90", &sameTime)
	_ = unstructured.SetNestedField(vmiNewCtrl.Object, map[string]any{
		"vm.kubevirt.io/name":       "vm-ctrl-gen2",
		"kubevirt.io/vm-generation": "2",
	}, "metadata", "labels")
	syncerCtrl.HandleVMIUpsert(vmiNewCtrl)

	vmiOldCtrl := makeGenerationTestVMI("vmi-old-ctrl", "uid-old-ctrl", "vm-ctrl-gen2", "Failed", "10.20.9.90", &sameTime)
	_ = unstructured.SetNestedField(vmiOldCtrl.Object, map[string]any{
		"vm.kubevirt.io/name":       "vm-ctrl-gen2",
		"kubevirt.io/vm-generation": "1",
	}, "metadata", "labels")
	syncerCtrl.HandleVMIUpsert(vmiOldCtrl)

	for i, o := range obsCtrl.snapshot() {
		if o.Status == arkv1.WorkloadStatus_WORKLOAD_STATUS_DEGRADED {
			t.Fatalf("ctrl obs[%d]: unexpected DEGRADED when gen-1 VMI fails alongside healthy gen-2 VMI: %+v", i, o)
		}
	}

	storePod := cache.NewStore(true)
	syncerPod := NewClusterSyncer(nil, storePod, "prod-core")
	obsPod := &recordedInformerObs{}
	syncerPod.SetBatchObserver(obsPod)

	vmPod := makeGenerationTestVMManifest("vm-pod-mgen", "10.20.9.94")
	_ = unstructured.SetNestedField(vmPod.Object, "uid-vm-pod", "metadata", "uid")
	vmPod.SetGeneration(2)
	_ = unstructured.SetNestedField(vmPod.Object, "uid-vmi-pod-old", "status", "vmiUID")
	syncerPod.HandleVMUpsert(vmPod)

	syncerPod.HandlePodUpsert(makeGenerationTestLauncherPod("virt-launcher-old", "uid-pod-old", "vmi-pod-old", "uid-vmi-pod-old", "vm-pod-mgen", "Running", "10.20.9.94", &sameTime))
	podNew := makeGenerationTestLauncherPod("virt-launcher-new", "uid-pod-new", "vmi-pod-new", "uid-vmi-pod-new", "vm-pod-mgen", "Failed", "10.20.9.94", &sameTime)
	_ = unstructured.SetNestedField(podNew.Object, map[string]any{
		"kubevirt.io":               "virt-launcher",
		"vm.kubevirt.io/name":       "vm-pod-mgen",
		"kubevirt.io/vm-generation": "2",
	}, "metadata", "labels")
	syncerPod.HandlePodUpsert(podNew)

	foundPodDegraded := false
	for _, o := range obsPod.snapshot() {
		if o.Status == arkv1.WorkloadStatus_WORKLOAD_STATUS_DEGRADED && o.StatusDetail == "Failed" {
			foundPodDegraded = true
			break
		}
	}
	if !foundPodDegraded {
		t.Fatalf("expected DEGRADED/Failed for gen-2 launcher pod despite old gen-0 Running pod, got %+v", obsPod.snapshot())
	}
}

func TestInformerReplacementWithoutGenerationDoesNotFalseRollback(t *testing.T) {
	sameTime := time.Date(2026, 12, 7, 12, 30, 0, 0, time.UTC)

	for _, setActiveNewUID := range []bool{false, true} {
		ctx := context.Background()
		store := cache.NewStore(true)
		eng, err := gitengine.NewMemory(gitengine.NewMutexLease())
		if err != nil {
			t.Fatalf("NewMemory: %v", err)
		}
		if err := store.ReserveIP("10.20.9.10", "vm-vm-r3"); err != nil {
			t.Fatalf("ReserveIP old: %v", err)
		}
		res, err := store.ReserveBatchIPs(
			[]cache.IPClaim{{IP: "10.20.9.20", OwnerID: "vm-vm-r3"}},
			[]cache.IPClaim{{IP: "10.20.9.10", OwnerID: "vm-vm-r3"}},
		)
		if err != nil {
			t.Fatalf("ReserveBatchIPs: %v", err)
		}
		store.MarkBatchReservationCommitted(res)
		manifestPath, err := adapters.ManifestPath("prod-core", arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "vm-r3")
		if err != nil {
			t.Fatalf("ManifestPath: %v", err)
		}
		priorY, _ := adapters.BuildManifest(arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "prod-core", "vm-r3", map[string]any{
			"id": "vm-vm-r3", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
			"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.9.10"}},
		})
		newY, _ := adapters.BuildManifest(arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "prod-core", "vm-r3", map[string]any{
			"id": "vm-vm-r3", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
			"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.9.20"}},
		})
		_, rev, _, err := eng.CommitWithLeaseCheck(ctx, "admin@ark", "127.0.0.1", "prod-core", "", "swap ip missing gen",
			arkv1.ActivityStatus_ACTIVITY_STATUS_RECONCILING, "",
			&arkv1.ValidationTiming{PreflightUs: 10, DryRunMs: 1, ReconcileMs: 1}, nil,
			func(_ string, _ map[string][]byte, _ func(string) string) (*gitengine.LeaseCommitResult, error) {
				return &gitengine.LeaseCommitResult{Ops: []gitengine.BundleOp{{Path: manifestPath, Content: newY}}}, nil
			},
		)
		if err != nil {
			t.Fatalf("CommitWithLeaseCheck: %v", err)
		}
		val := validator.NewValidator(store, validator.StandaloneDryRunner{})
		bw := watchdog.NewBatchWatchdog(store, eng, val, nil)
		syncer := NewClusterSyncer(nil, store, "prod-core")
		syncer.SetBatchObserver(bw)
		if err := bw.RegisterCommittedBatch(watchdog.PendingBatchRecord{
			BatchID: "b-r3", TenantID: "prod-core", CommitRevID: rev.Id,
			Members: []watchdog.BatchMember{{
				OperationID: "op-r3", TenantID: "prod-core", Kind: arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				Name: "vm-r3", OwnerID: "vm-vm-r3", Action: arkv1.OperationAction_OPERATION_ACTION_UPDATE,
				IP: "10.20.9.20", PriorIP: "10.20.9.10", PriorYAML: priorY,
			}},
		}, res); err != nil {
			t.Fatalf("RegisterCommittedBatch: %v", err)
		}

		vm := makeGenerationTestVMManifest("vm-r3", "10.20.9.20")
		vm.SetGeneration(2)
		_ = unstructured.SetNestedField(vm.Object, "uid-vm-r3", "metadata", "uid")
		if setActiveNewUID {
			_ = unstructured.SetNestedField(vm.Object, "uid-vmi-new", "status", "vmiUID")
			_ = unstructured.SetNestedField(vm.Object, "vmi-new", "status", "vmiName")
		}
		syncer.HandleVMUpsert(vm)

		vmiNew := makeGenerationTestVMI("vmi-new", "uid-vmi-new", "vm-r3", "Running", "10.20.9.20", &sameTime)
		vmiOld := makeGenerationTestVMI("vmi-old", "uid-vmi-old", "vm-r3", "Failed", "10.20.9.10", &sameTime)
		_ = unstructured.SetNestedSlice(vmiNew.Object, []any{
			map[string]any{"kind": "VirtualMachine", "name": "vm-r3", "uid": "uid-vm-r3"},
		}, "metadata", "ownerReferences")
		_ = unstructured.SetNestedSlice(vmiOld.Object, []any{
			map[string]any{"kind": "VirtualMachine", "name": "vm-r3", "uid": "uid-vm-r3"},
		}, "metadata", "ownerReferences")

		syncer.HandleVMIUpsert(vmiNew)
		syncer.HandleVMIUpsert(vmiOld)
		syncer.HandleFluxKustomizationUpsert(makeInformerTestFluxKS("main@sha1:"+rev.Id, "", true, false, "ReconciliationSucceeded"))

		_, ph, exists := bw.ActiveBatch("b-r3")
		if !exists || ph != "Done" {
			t.Fatalf("setActiveNewUID=%v: expected batch settled Done without RollingBackRuntime, got (%q, %v)", setActiveNewUID, ph, exists)
		}
		if _, heldOld := store.HasIP("10.20.9.10"); heldOld {
			t.Fatalf("setActiveNewUID=%v: expected old IP 10.20.9.10 freed", setActiveNewUID)
		}
		if owner, heldNew := store.HasIP("10.20.9.20"); !heldNew || owner != "vm-vm-r3" {
			t.Fatalf("setActiveNewUID=%v: expected new IP 10.20.9.20 held by vm-vm-r3, got (%q, %v)", setActiveNewUID, owner, heldNew)
		}
	}

	for _, oldPodIP := range []string{"10.20.9.10", ""} {
		storePod := cache.NewStore(true)
		syncerPod := NewClusterSyncer(nil, storePod, "prod-core")
		obsPod := &recordedInformerObs{}
		syncerPod.SetBatchObserver(obsPod)

		vmPod := makeGenerationTestVMManifest("vm-pod-r3", "10.20.9.20")
		vmPod.SetGeneration(2)
		_ = unstructured.SetNestedField(vmPod.Object, "uid-vm-pod-r3", "metadata", "uid")
		syncerPod.HandleVMUpsert(vmPod)

		podNew := makeGenerationTestLauncherPod("virt-launcher-new", "uid-pod-new", "vmi-new", "uid-vmi-new", "vm-pod-r3", "Running", "10.20.9.20", &sameTime)
		syncerPod.HandlePodUpsert(podNew)

		podOld := makeGenerationTestLauncherPod("virt-launcher-old", "uid-pod-old", "vmi-old", "uid-vmi-old", "vm-pod-r3", "Failed", oldPodIP, &sameTime)
		delTS := metav1.NewTime(sameTime.Add(time.Second))
		podOld.SetDeletionTimestamp(&delTS)
		syncerPod.HandlePodUpsert(podOld)

		for i, o := range obsPod.snapshot() {
			if o.Status == arkv1.WorkloadStatus_WORKLOAD_STATUS_DEGRADED {
				t.Fatalf("oldPodIP=%q obs[%d]: unexpected DEGRADED/Failed for replaced launcher pod without generation: %+v", oldPodIP, i, o)
			}
		}
	}

	storeCtrl := cache.NewStore(true)
	syncerCtrl := NewClusterSyncer(nil, storeCtrl, "prod-core")
	obsCtrl := &recordedInformerObs{}
	syncerCtrl.SetBatchObserver(obsCtrl)

	vmCtrl := makeGenerationTestVMManifest("vm-pod-ctrl-gen2", "10.20.9.20")
	vmCtrl.SetGeneration(2)
	syncerCtrl.HandleVMUpsert(vmCtrl)

	podUnprovenRun := makeGenerationTestLauncherPod("virt-launcher-unproven", "uid-pod-unp", "vmi-old", "uid-vmi-old", "vm-pod-ctrl-gen2", "Running", "10.20.9.20", &sameTime)
	syncerCtrl.HandlePodUpsert(podUnprovenRun)

	podGen2Fail := makeGenerationTestLauncherPod("virt-launcher-gen2", "uid-pod-g2", "vmi-new", "uid-vmi-new", "vm-pod-ctrl-gen2", "Failed", "10.20.9.10", &sameTime)
	_ = unstructured.SetNestedField(podGen2Fail.Object, map[string]any{
		"kubevirt.io":               "virt-launcher",
		"vm.kubevirt.io/name":       "vm-pod-ctrl-gen2",
		"kubevirt.io/vm-generation": "2",
	}, "metadata", "labels")
	syncerCtrl.HandlePodUpsert(podGen2Fail)

	foundGen2CtrlDegraded := false
	for _, o := range obsCtrl.snapshot() {
		if o.Status == arkv1.WorkloadStatus_WORKLOAD_STATUS_DEGRADED && o.StatusDetail == "Failed" {
			foundGen2CtrlDegraded = true
			break
		}
	}
	if !foundGen2CtrlDegraded {
		t.Fatalf("expected DEGRADED/Failed when failing pod carries explicit gen 2 against unproven gen-0 running pod, got %+v", obsCtrl.snapshot())
	}

	for _, failGen := range []string{"", "2"} {
		storeStale := cache.NewStore(true)
		syncerStale := NewClusterSyncer(nil, storeStale, "prod-core")
		obsStale := &recordedInformerObs{}
		syncerStale.SetBatchObserver(obsStale)

		vmStale := makeGenerationTestVMManifest("vm-stale-gen1", "10.20.9.20")
		vmStale.SetGeneration(2)
		syncerStale.HandleVMUpsert(vmStale)

		vmiGen1 := makeGenerationTestVMI("vmi-gen1", "uid-vmi-g1", "vm-stale-gen1", "Running", "10.20.9.20", &sameTime)
		_ = unstructured.SetNestedField(vmiGen1.Object, map[string]any{
			"vm.kubevirt.io/name":       "vm-stale-gen1",
			"kubevirt.io/vm-generation": "1",
		}, "metadata", "labels")
		syncerStale.HandleVMIUpsert(vmiGen1)

		vmiFail := makeGenerationTestVMI("vmi-fail", "uid-vmi-fail", "vm-stale-gen1", "Failed", "10.20.9.10", &sameTime)
		if failGen != "" {
			_ = unstructured.SetNestedField(vmiFail.Object, map[string]any{
				"vm.kubevirt.io/name":       "vm-stale-gen1",
				"kubevirt.io/vm-generation": failGen,
			}, "metadata", "labels")
		}
		syncerStale.HandleVMIUpsert(vmiFail)

		foundVMIStaleDegraded := false
		for _, o := range obsStale.snapshot() {
			if o.Status == arkv1.WorkloadStatus_WORKLOAD_STATUS_DEGRADED && o.StatusDetail == "Failed" {
				foundVMIStaleDegraded = true
				break
			}
		}
		if !foundVMIStaleDegraded {
			t.Fatalf("failGen=%q: expected DEGRADED/Failed when running VMI has proven stale gen 1", failGen)
		}

		storePodStale := cache.NewStore(true)
		syncerPodStale := NewClusterSyncer(nil, storePodStale, "prod-core")
		obsPodStale := &recordedInformerObs{}
		syncerPodStale.SetBatchObserver(obsPodStale)

		vmPodStale := makeGenerationTestVMManifest("vm-pod-stale-gen1", "10.20.9.20")
		vmPodStale.SetGeneration(2)
		syncerPodStale.HandleVMUpsert(vmPodStale)

		podGen1 := makeGenerationTestLauncherPod("virt-launcher-g1", "uid-pod-g1", "vmi-g1", "uid-vmi-g1", "vm-pod-stale-gen1", "Running", "10.20.9.20", &sameTime)
		_ = unstructured.SetNestedField(podGen1.Object, map[string]any{
			"kubevirt.io":               "virt-launcher",
			"vm.kubevirt.io/name":       "vm-pod-stale-gen1",
			"kubevirt.io/vm-generation": "1",
		}, "metadata", "labels")
		syncerPodStale.HandlePodUpsert(podGen1)

		podFail := makeGenerationTestLauncherPod("virt-launcher-fail", "uid-pod-fail", "vmi-fail", "uid-vmi-fail", "vm-pod-stale-gen1", "Failed", "10.20.9.10", &sameTime)
		if failGen != "" {
			_ = unstructured.SetNestedField(podFail.Object, map[string]any{
				"kubevirt.io":               "virt-launcher",
				"vm.kubevirt.io/name":       "vm-pod-stale-gen1",
				"kubevirt.io/vm-generation": failGen,
			}, "metadata", "labels")
		}
		syncerPodStale.HandlePodUpsert(podFail)

		foundPodStaleDegraded := false
		for _, o := range obsPodStale.snapshot() {
			if o.Status == arkv1.WorkloadStatus_WORKLOAD_STATUS_DEGRADED && o.StatusDetail == "Failed" {
				foundPodStaleDegraded = true
				break
			}
		}
		if !foundPodStaleDegraded {
			t.Fatalf("failGen=%q: expected DEGRADED/Failed when running pod has proven stale gen 1", failGen)
		}
	}
}

func TestGenerationTakesPrecedenceOverLaterCreationTimeForVMIAndLauncherPod(t *testing.T) {
	t0 := time.Date(2026, 12, 7, 13, 0, 0, 0, time.UTC)

	for _, runOffset := range []time.Duration{0, time.Second} {
		runTime := t0.Add(runOffset)
		for _, runGen := range []string{"1", ""} {
			storeVMI := cache.NewStore(true)
			syncerVMI := NewClusterSyncer(nil, storeVMI, "prod-core")
			obsVMI := &recordedInformerObs{}
			syncerVMI.SetBatchObserver(obsVMI)

			vm := makeGenerationTestVMManifest("vm-gen-prec", "10.20.8.20")
			vm.SetGeneration(2)
			_ = unstructured.SetNestedField(vm.Object, "uid-vm-gen-prec", "metadata", "uid")
			syncerVMI.HandleVMUpsert(vm)

			vmiRun := makeGenerationTestVMI("vmi-run", "uid-vmi-run", "vm-gen-prec", "Running", "10.20.8.20", &runTime)
			vmiRunLabels := map[string]any{"vm.kubevirt.io/name": "vm-gen-prec"}
			if runGen != "" {
				vmiRunLabels["kubevirt.io/vm-generation"] = runGen
			}
			_ = unstructured.SetNestedField(vmiRun.Object, vmiRunLabels, "metadata", "labels")
			syncerVMI.HandleVMIUpsert(vmiRun)

			vmiFail := makeGenerationTestVMI("vmi-fail", "uid-vmi-fail", "vm-gen-prec", "Failed", "10.20.8.20", &t0)
			_ = unstructured.SetNestedField(vmiFail.Object, map[string]any{
				"vm.kubevirt.io/name":       "vm-gen-prec",
				"kubevirt.io/vm-generation": "2",
			}, "metadata", "labels")
			syncerVMI.HandleVMIUpsert(vmiFail)

			foundVMI := false
			for _, o := range obsVMI.snapshot() {
				if o.Status == arkv1.WorkloadStatus_WORKLOAD_STATUS_DEGRADED && o.StatusDetail == "Failed" {
					foundVMI = true
					break
				}
			}
			if !foundVMI {
				t.Fatalf("VMI runOffset=%v runGen=%q: expected DEGRADED/Failed for gen-2 failed VMI despite later Running VMI", runOffset, runGen)
			}

			storePod := cache.NewStore(true)
			syncerPod := NewClusterSyncer(nil, storePod, "prod-core")
			obsPod := &recordedInformerObs{}
			syncerPod.SetBatchObserver(obsPod)

			vmPod := makeGenerationTestVMManifest("vm-pod-gen-prec", "10.20.8.20")
			vmPod.SetGeneration(2)
			_ = unstructured.SetNestedField(vmPod.Object, "uid-vm-pod-gen-prec", "metadata", "uid")
			syncerPod.HandleVMUpsert(vmPod)

			podRun := makeGenerationTestLauncherPod("virt-launcher-run", "uid-pod-run", "vmi-run", "uid-vmi-run", "vm-pod-gen-prec", "Running", "10.20.8.20", &runTime)
			podRunLabels := map[string]any{
				"kubevirt.io":         "virt-launcher",
				"vm.kubevirt.io/name": "vm-pod-gen-prec",
			}
			if runGen != "" {
				podRunLabels["kubevirt.io/vm-generation"] = runGen
			}
			_ = unstructured.SetNestedField(podRun.Object, podRunLabels, "metadata", "labels")
			syncerPod.HandlePodUpsert(podRun)

			podFail := makeGenerationTestLauncherPod("virt-launcher-fail", "uid-pod-fail", "vmi-fail", "uid-vmi-fail", "vm-pod-gen-prec", "Failed", "10.20.8.20", &t0)
			_ = unstructured.SetNestedField(podFail.Object, map[string]any{
				"kubevirt.io":               "virt-launcher",
				"vm.kubevirt.io/name":       "vm-pod-gen-prec",
				"kubevirt.io/vm-generation": "2",
			}, "metadata", "labels")
			syncerPod.HandlePodUpsert(podFail)

			foundPod := false
			for _, o := range obsPod.snapshot() {
				if o.Status == arkv1.WorkloadStatus_WORKLOAD_STATUS_DEGRADED && o.StatusDetail == "Failed" {
					foundPod = true
					break
				}
			}
			if !foundPod {
				t.Fatalf("Pod runOffset=%v runGen=%q: expected DEGRADED/Failed for gen-2 failed launcher pod despite later Running pod", runOffset, runGen)
			}
		}
	}

	tEarly := t0.Add(-5 * time.Second)
	storeCtrl1 := cache.NewStore(true)
	syncerCtrl1 := NewClusterSyncer(nil, storeCtrl1, "prod-core")
	obsCtrl1 := &recordedInformerObs{}
	syncerCtrl1.SetBatchObserver(obsCtrl1)
	vmCtrl1 := makeGenerationTestVMManifest("vm-ctrl-gen2-earlier", "10.20.8.21")
	vmCtrl1.SetGeneration(2)
	syncerCtrl1.HandleVMUpsert(vmCtrl1)
	vmiG2Early := makeGenerationTestVMI("vmi-g2", "uid-vmi-g2", "vm-ctrl-gen2-earlier", "Running", "10.20.8.21", &tEarly)
	_ = unstructured.SetNestedField(vmiG2Early.Object, map[string]any{
		"vm.kubevirt.io/name":       "vm-ctrl-gen2-earlier",
		"kubevirt.io/vm-generation": "2",
	}, "metadata", "labels")
	syncerCtrl1.HandleVMIUpsert(vmiG2Early)
	vmiG1Late := makeGenerationTestVMI("vmi-g1", "uid-vmi-g1", "vm-ctrl-gen2-earlier", "Failed", "10.20.8.10", &t0)
	_ = unstructured.SetNestedField(vmiG1Late.Object, map[string]any{
		"vm.kubevirt.io/name":       "vm-ctrl-gen2-earlier",
		"kubevirt.io/vm-generation": "1",
	}, "metadata", "labels")
	syncerCtrl1.HandleVMIUpsert(vmiG1Late)
	for i, o := range obsCtrl1.snapshot() {
		if o.Status == arkv1.WorkloadStatus_WORKLOAD_STATUS_DEGRADED {
			t.Fatalf("ctrl1 obs[%d]: gen-2 Running should supersede gen-1 Failed even with earlier timestamp: %+v", i, o)
		}
	}

	tLate := t0.Add(time.Second)
	storeCtrl2 := cache.NewStore(true)
	syncerCtrl2 := NewClusterSyncer(nil, storeCtrl2, "prod-core")
	obsCtrl2 := &recordedInformerObs{}
	syncerCtrl2.SetBatchObserver(obsCtrl2)
	vmCtrl2 := makeGenerationTestVMManifest("vm-ctrl-samegen-later", "10.20.8.22")
	vmCtrl2.SetGeneration(2)
	syncerCtrl2.HandleVMUpsert(vmCtrl2)
	vmiG2RunLate := makeGenerationTestVMI("vmi-g2-new", "uid-vmi-g2-new", "vm-ctrl-samegen-later", "Running", "10.20.8.22", &tLate)
	_ = unstructured.SetNestedField(vmiG2RunLate.Object, map[string]any{
		"vm.kubevirt.io/name":       "vm-ctrl-samegen-later",
		"kubevirt.io/vm-generation": "2",
	}, "metadata", "labels")
	syncerCtrl2.HandleVMIUpsert(vmiG2RunLate)
	vmiG2FailOld := makeGenerationTestVMI("vmi-g2-old", "uid-vmi-g2-old", "vm-ctrl-samegen-later", "Failed", "10.20.8.10", &t0)
	_ = unstructured.SetNestedField(vmiG2FailOld.Object, map[string]any{
		"vm.kubevirt.io/name":       "vm-ctrl-samegen-later",
		"kubevirt.io/vm-generation": "2",
	}, "metadata", "labels")
	syncerCtrl2.HandleVMIUpsert(vmiG2FailOld)
	for i, o := range obsCtrl2.snapshot() {
		if o.Status == arkv1.WorkloadStatus_WORKLOAD_STATUS_DEGRADED {
			t.Fatalf("ctrl2 obs[%d]: later same-gen Running VMI should supersede earlier gen-2 Failed VMI: %+v", i, o)
		}
	}
}

func TestInformerReplacementLauncherPodArrivingBeforeNewVMISuppressesOldMissingGenVMIFailure(t *testing.T) {
	t0 := time.Date(2026, 12, 7, 13, 5, 0, 0, time.UTC)

	for _, oldGen := range []string{"", "1"} {
		ctx := context.Background()
		store := cache.NewStore(true)
		eng, err := gitengine.NewMemory(gitengine.NewMutexLease())
		if err != nil {
			t.Fatalf("NewMemory: %v", err)
		}
		if err := store.ReserveIP("10.20.1.10", "vm-vm-lfirst"); err != nil {
			t.Fatalf("ReserveIP old: %v", err)
		}
		res, err := store.ReserveBatchIPs(
			[]cache.IPClaim{{IP: "10.20.1.20", OwnerID: "vm-vm-lfirst"}},
			[]cache.IPClaim{{IP: "10.20.1.10", OwnerID: "vm-vm-lfirst"}},
		)
		if err != nil {
			t.Fatalf("ReserveBatchIPs: %v", err)
		}
		store.MarkBatchReservationCommitted(res)
		manifestPath, err := adapters.ManifestPath("prod-core", arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "vm-lfirst")
		if err != nil {
			t.Fatalf("ManifestPath: %v", err)
		}
		priorY, _ := adapters.BuildManifest(arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "prod-core", "vm-lfirst", map[string]any{
			"id": "vm-vm-lfirst", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
			"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.10"}},
		})
		newY, _ := adapters.BuildManifest(arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "prod-core", "vm-lfirst", map[string]any{
			"id": "vm-vm-lfirst", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
			"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.20"}},
		})
		_, rev, _, err := eng.CommitWithLeaseCheck(ctx, "admin@ark", "127.0.0.1", "prod-core", "", "launcher before vmi",
			arkv1.ActivityStatus_ACTIVITY_STATUS_RECONCILING, "",
			&arkv1.ValidationTiming{PreflightUs: 10, DryRunMs: 1, ReconcileMs: 1}, nil,
			func(_ string, _ map[string][]byte, _ func(string) string) (*gitengine.LeaseCommitResult, error) {
				return &gitengine.LeaseCommitResult{Ops: []gitengine.BundleOp{{Path: manifestPath, Content: newY}}}, nil
			},
		)
		if err != nil {
			t.Fatalf("CommitWithLeaseCheck: %v", err)
		}
		val := validator.NewValidator(store, validator.StandaloneDryRunner{})
		bw := watchdog.NewBatchWatchdog(store, eng, val, nil)
		syncer := NewClusterSyncer(nil, store, "prod-core")
		syncer.SetBatchObserver(bw)
		if err := bw.RegisterCommittedBatch(watchdog.PendingBatchRecord{
			BatchID: "b-lfirst", TenantID: "prod-core", CommitRevID: rev.Id,
			Members: []watchdog.BatchMember{{
				OperationID: "op-lfirst", TenantID: "prod-core", Kind: arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				Name: "vm-lfirst", OwnerID: "vm-vm-lfirst", Action: arkv1.OperationAction_OPERATION_ACTION_UPDATE,
				IP: "10.20.1.20", PriorIP: "10.20.1.10", PriorYAML: priorY,
			}},
		}, res); err != nil {
			t.Fatalf("RegisterCommittedBatch: %v", err)
		}

		vm := makeGenerationTestVMManifest("vm-lfirst", "10.20.1.20")
		vm.SetGeneration(2)
		_ = unstructured.SetNestedField(vm.Object, "uid-vm-lfirst", "metadata", "uid")
		_ = unstructured.SetNestedField(vm.Object, "uid-vmi-new", "status", "vmiUID")
		_ = unstructured.SetNestedField(vm.Object, "vmi-new", "status", "vmiName")
		syncer.HandleVMUpsert(vm)

		podNew := makeGenerationTestLauncherPod("virt-launcher-new", "uid-pod-new", "vmi-new", "uid-vmi-new", "vm-lfirst", "Running", "10.20.1.20", &t0)
		_ = unstructured.SetNestedField(podNew.Object, map[string]any{
			"kubevirt.io":               "virt-launcher",
			"vm.kubevirt.io/name":       "vm-lfirst",
			"kubevirt.io/vm-generation": "2",
		}, "metadata", "labels")
		syncer.HandlePodUpsert(podNew)

		vmiOld := makeGenerationTestVMI("vmi-old", "uid-vmi-old", "vm-lfirst", "Failed", "10.20.1.10", &t0)
		delTS := metav1.NewTime(t0.Add(time.Second))
		vmiOld.SetDeletionTimestamp(&delTS)
		vmiOldLabels := map[string]any{"vm.kubevirt.io/name": "vm-lfirst"}
		if oldGen != "" {
			vmiOldLabels["kubevirt.io/vm-generation"] = oldGen
		}
		_ = unstructured.SetNestedField(vmiOld.Object, vmiOldLabels, "metadata", "labels")
		syncer.HandleVMIUpsert(vmiOld)

		if _, ph, exists := bw.ActiveBatch("b-lfirst"); !exists || ph == "RollingBackRuntime" || ph == "RolledBackRuntime" {
			t.Fatalf("oldGen=%q: expected healthy watchdog phase without rollback before new VMI arrives, got (%q, %v)", oldGen, ph, exists)
		}

		vmiNew := makeGenerationTestVMI("vmi-new", "uid-vmi-new", "vm-lfirst", "Running", "10.20.1.20", &t0)
		_ = unstructured.SetNestedField(vmiNew.Object, map[string]any{
			"vm.kubevirt.io/name":       "vm-lfirst",
			"kubevirt.io/vm-generation": "2",
		}, "metadata", "labels")
		syncer.HandleVMIUpsert(vmiNew)
		syncer.HandleFluxKustomizationUpsert(makeInformerTestFluxKS("main@sha1:"+rev.Id, "", true, false, "ReconciliationSucceeded"))

		if _, ph, exists := bw.ActiveBatch("b-lfirst"); !exists || ph != "Done" {
			t.Fatalf("oldGen=%q: expected batch settled Done, got (%q, %v)", oldGen, ph, exists)
		}
	}

	ctxCtrl := context.Background()
	storeCtrl := cache.NewStore(true)
	engCtrl, err := gitengine.NewMemory(gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("NewMemory ctrl: %v", err)
	}
	if err := storeCtrl.ReserveIP("10.20.1.10", "vm-vm-lctrl"); err != nil {
		t.Fatalf("ReserveIP ctrl: %v", err)
	}
	resCtrl, err := storeCtrl.ReserveBatchIPs(
		[]cache.IPClaim{{IP: "10.20.1.20", OwnerID: "vm-vm-lctrl"}},
		[]cache.IPClaim{{IP: "10.20.1.10", OwnerID: "vm-vm-lctrl"}},
	)
	if err != nil {
		t.Fatalf("ReserveBatchIPs ctrl: %v", err)
	}
	storeCtrl.MarkBatchReservationCommitted(resCtrl)
	manifestPathCtrl, _ := adapters.ManifestPath("prod-core", arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "vm-lctrl")
	priorYCtrl, _ := adapters.BuildManifest(arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "prod-core", "vm-lctrl", map[string]any{
		"id": "vm-vm-lctrl", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
		"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.10"}},
	})
	newYCtrl, _ := adapters.BuildManifest(arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "prod-core", "vm-lctrl", map[string]any{
		"id": "vm-vm-lctrl", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
		"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.20"}},
	})
	_, revCtrl, _, err := engCtrl.CommitWithLeaseCheck(ctxCtrl, "admin@ark", "127.0.0.1", "prod-core", "", "current gen fail ctrl",
		arkv1.ActivityStatus_ACTIVITY_STATUS_RECONCILING, "",
		&arkv1.ValidationTiming{PreflightUs: 10, DryRunMs: 1, ReconcileMs: 1}, nil,
		func(_ string, _ map[string][]byte, _ func(string) string) (*gitengine.LeaseCommitResult, error) {
			return &gitengine.LeaseCommitResult{Ops: []gitengine.BundleOp{{Path: manifestPathCtrl, Content: newYCtrl}}}, nil
		},
	)
	if err != nil {
		t.Fatalf("CommitWithLeaseCheck ctrl: %v", err)
	}
	valCtrl := validator.NewValidator(storeCtrl, validator.StandaloneDryRunner{})
	bwCtrl := watchdog.NewBatchWatchdog(storeCtrl, engCtrl, valCtrl, nil)
	syncerCtrl := NewClusterSyncer(nil, storeCtrl, "prod-core")
	syncerCtrl.SetBatchObserver(bwCtrl)
	if err := bwCtrl.RegisterCommittedBatch(watchdog.PendingBatchRecord{
		BatchID: "b-lctrl", TenantID: "prod-core", CommitRevID: revCtrl.Id,
		Members: []watchdog.BatchMember{{
			OperationID: "op-lctrl", TenantID: "prod-core", Kind: arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
			Name: "vm-lctrl", OwnerID: "vm-vm-lctrl", Action: arkv1.OperationAction_OPERATION_ACTION_UPDATE,
			IP: "10.20.1.20", PriorIP: "10.20.1.10", PriorYAML: priorYCtrl,
		}},
	}, resCtrl); err != nil {
		t.Fatalf("RegisterCommittedBatch ctrl: %v", err)
	}
	vmCtrl := makeGenerationTestVMManifest("vm-lctrl", "10.20.1.20")
	vmCtrl.SetGeneration(2)
	_ = unstructured.SetNestedField(vmCtrl.Object, "uid-vm-lctrl", "metadata", "uid")
	_ = unstructured.SetNestedField(vmCtrl.Object, "uid-vmi-new", "status", "vmiUID")
	_ = unstructured.SetNestedField(vmCtrl.Object, "vmi-new", "status", "vmiName")
	syncerCtrl.HandleVMUpsert(vmCtrl)

	podStale := makeGenerationTestLauncherPod("virt-launcher-old", "uid-pod-old", "vmi-old", "uid-vmi-old", "vm-lctrl", "Running", "10.20.1.20", &t0)
	_ = unstructured.SetNestedField(podStale.Object, map[string]any{
		"kubevirt.io":               "virt-launcher",
		"vm.kubevirt.io/name":       "vm-lctrl",
		"kubevirt.io/vm-generation": "1",
	}, "metadata", "labels")
	syncerCtrl.HandlePodUpsert(podStale)

	vmiNewFail := makeGenerationTestVMI("vmi-new", "uid-vmi-new", "vm-lctrl", "Failed", "10.20.1.20", &t0)
	_ = unstructured.SetNestedField(vmiNewFail.Object, map[string]any{
		"vm.kubevirt.io/name":       "vm-lctrl",
		"kubevirt.io/vm-generation": "2",
	}, "metadata", "labels")
	syncerCtrl.HandleVMIUpsert(vmiNewFail)

	if _, ph, exists := bwCtrl.ActiveBatch("b-lctrl"); !exists || (ph != "RollingBackRuntime" && ph != "RolledBackRuntime") {
		t.Fatalf("ctrl: expected RollingBackRuntime/RolledBackRuntime when gen-2 active VMI fails, got (%q, %v)", ph, exists)
	}
}

func TestRecreatedVMOwnerUIDScopePrecedesGenerationInPolicyAndSyncer(t *testing.T) {
	t0 := time.Date(2026, 12, 7, 14, 0, 0, 0, time.UTC)
	tLater := t0.Add(10 * time.Second)

	for _, runTS := range []time.Time{t0, tLater} {
		for _, rtUID := range []string{"uid-vm-new", ""} {
			rt := &vmRuntimeState{
				vmUID:        rtUID,
				vmGeneration: 2,
				desiredIPs:   []string{"10.20.9.50"},
			}
			oldVMIEntry := vmiLiveEntry{
				uid:          "uid-vmi-old",
				name:         "vmi-old",
				ownerVMUID:   "uid-vm-old",
				vmGen:        12,
				creationTime: t0,
				seq:          1,
				phase:        "Running",
				liveIPs:      []string{"10.20.9.50"},
			}
			if !runTS.Equal(t0) && rtUID == "" {
				continue
			}
			oldVMIEntry.creationTime = runTS
			if isVMIFailureSupersededByEntry(
				rt, false, false, "uid-vmi-new", "vmi-new", "uid-vm-new", t0, 2, 2, []string{"10.20.9.50"}, 2, false,
				[]string{"10.20.9.50"}, 2, oldVMIEntry,
			) {
				t.Fatalf("rtUID=%q runTS=%v: old VM gen-12 VMI must not supersede new VM gen-2 VMI failure", rtUID, runTS)
			}

			oldPodEntry := launcherPodEntry{
				uid:          "uid-pod-old",
				name:         "pod-old",
				vmiUID:       "uid-vmi-old",
				vmiName:      "vmi-old",
				ownerVMUID:   "uid-vm-old",
				vmGen:        12,
				creationTime: runTS,
				seq:          1,
				phase:        "Running",
				liveIPs:      []string{"10.20.9.50"},
			}
			if isLauncherPodFailureSupersededByPod(
				rt, false, false, "uid-vmi-new", "vmi-new", "uid-vm-new", t0, 2, []string{"10.20.9.50"}, 2, false,
				[]string{"10.20.9.50"}, 2, oldPodEntry,
			) {
				t.Fatalf("rtUID=%q runTS=%v: old VM gen-12 launcher pod must not supersede new VM gen-2 pod failure", rtUID, runTS)
			}

			if isVMIFailureSupersededByLauncherPod(
				rt, false, "uid-vmi-new", "vmi-new", "uid-vm-new", t0, 2, []string{"10.20.9.50"}, 2, false,
				[]string{"10.20.9.50"}, 2, oldPodEntry,
			) {
				t.Fatalf("rtUID=%q runTS=%v: old VM gen-12 launcher pod must not supersede new VM gen-2 VMI failure", rtUID, runTS)
			}
		}

		rtCtrl := &vmRuntimeState{
			vmUID:        "uid-vm-new",
			vmGeneration: 2,
			desiredIPs:   []string{"10.20.9.50"},
		}
		newVMIEntry := vmiLiveEntry{
			uid:          "uid-vmi-new",
			name:         "vmi-new",
			ownerVMUID:   "uid-vm-new",
			vmGen:        2,
			creationTime: t0,
			seq:          2,
			phase:        "Running",
			liveIPs:      []string{"10.20.9.50"},
		}
		if !isVMIFailureSupersededByEntry(
			rtCtrl, false, false, "uid-vmi-old", "vmi-old", "uid-vm-old", runTS, 12, 2, []string{"10.20.9.50"}, 1, false,
			[]string{"10.20.9.50"}, 2, newVMIEntry,
		) {
			t.Fatalf("ctrl runTS=%v: current VM gen-2 VMI must supersede old VM gen-12 VMI failure", runTS)
		}
		newPodEntry := launcherPodEntry{
			uid:          "uid-pod-new",
			name:         "pod-new",
			vmiUID:       "uid-vmi-new",
			vmiName:      "vmi-new",
			ownerVMUID:   "uid-vm-new",
			vmGen:        2,
			creationTime: t0,
			seq:          2,
			phase:        "Running",
			liveIPs:      []string{"10.20.9.50"},
		}
		if !isLauncherPodFailureSupersededByPod(
			rtCtrl, false, false, "uid-vmi-old", "vmi-old", "uid-vm-old", runTS, 12, []string{"10.20.9.50"}, 1, false,
			[]string{"10.20.9.50"}, 2, newPodEntry,
		) {
			t.Fatalf("ctrl runTS=%v: current VM gen-2 launcher pod must supersede old VM gen-12 pod failure", runTS)
		}
		if !isVMIFailureSupersededByLauncherPod(
			rtCtrl, false, "uid-vmi-old", "vmi-old", "uid-vm-old", runTS, 12, []string{"10.20.9.50"}, 1, false,
			[]string{"10.20.9.50"}, 2, newPodEntry,
		) {
			t.Fatalf("ctrl runTS=%v: current VM gen-2 launcher pod must supersede old VM gen-12 VMI failure", runTS)
		}
	}

	for _, failKind := range []string{"vmi", "pod"} {
		store := cache.NewStore(true)
		syncer := NewClusterSyncer(nil, store, "prod-core")
		obs := &recordedInformerObs{}
		syncer.SetBatchObserver(obs)

		vmOld := makeGenerationTestVMManifest("vm-recreate-uid", "10.20.9.51")
		vmOld.SetUID(types.UID("uid-vm-old"))
		vmOld.SetGeneration(12)
		syncer.HandleVMUpsert(vmOld)

		vmiOld := makeGenerationTestVMI("vmi-old", "uid-vmi-old", "vm-recreate-uid", "Running", "10.20.9.51", &t0)
		_ = unstructured.SetNestedField(vmiOld.Object, map[string]any{
			"vm.kubevirt.io/name":       "vm-recreate-uid",
			"kubevirt.io/vm-generation": "12",
		}, "metadata", "labels")
		_ = unstructured.SetNestedSlice(vmiOld.Object, []any{
			map[string]any{"kind": "VirtualMachine", "name": "vm-recreate-uid", "uid": "uid-vm-old"},
		}, "metadata", "ownerReferences")
		syncer.HandleVMIUpsert(vmiOld)

		podOld := makeGenerationTestLauncherPod("virt-launcher-old", "uid-pod-old", "vmi-old", "uid-vmi-old", "vm-recreate-uid", "Running", "10.20.9.51", &t0)
		_ = unstructured.SetNestedField(podOld.Object, map[string]any{
			"kubevirt.io":               "virt-launcher",
			"vm.kubevirt.io/name":       "vm-recreate-uid",
			"kubevirt.io/vm-generation": "12",
		}, "metadata", "labels")
		syncer.HandlePodUpsert(podOld)

		vmNew := makeGenerationTestVMManifest("vm-recreate-uid", "10.20.9.51")
		vmNew.SetUID(types.UID("uid-vm-new"))
		vmNew.SetGeneration(2)
		syncer.HandleVMUpsert(vmNew)

		if failKind == "vmi" {
			vmiNewFail := makeGenerationTestVMI("vmi-new", "uid-vmi-new", "vm-recreate-uid", "Failed", "10.20.9.51", &t0)
			_ = unstructured.SetNestedField(vmiNewFail.Object, map[string]any{
				"vm.kubevirt.io/name":       "vm-recreate-uid",
				"kubevirt.io/vm-generation": "2",
			}, "metadata", "labels")
			_ = unstructured.SetNestedSlice(vmiNewFail.Object, []any{
				map[string]any{"kind": "VirtualMachine", "name": "vm-recreate-uid", "uid": "uid-vm-new"},
			}, "metadata", "ownerReferences")
			syncer.HandleVMIUpsert(vmiNewFail)
		} else {
			vmiNewRun := makeGenerationTestVMI("vmi-new", "uid-vmi-new", "vm-recreate-uid", "Pending", "10.20.9.51", &t0)
			_ = unstructured.SetNestedField(vmiNewRun.Object, map[string]any{
				"vm.kubevirt.io/name":       "vm-recreate-uid",
				"kubevirt.io/vm-generation": "2",
			}, "metadata", "labels")
			_ = unstructured.SetNestedSlice(vmiNewRun.Object, []any{
				map[string]any{"kind": "VirtualMachine", "name": "vm-recreate-uid", "uid": "uid-vm-new"},
			}, "metadata", "ownerReferences")
			syncer.HandleVMIUpsert(vmiNewRun)

			podNewFail := makeGenerationTestLauncherPod("virt-launcher-new", "uid-pod-new", "vmi-new", "uid-vmi-new", "vm-recreate-uid", "Failed", "10.20.9.51", &t0)
			_ = unstructured.SetNestedField(podNewFail.Object, map[string]any{
				"kubevirt.io":               "virt-launcher",
				"vm.kubevirt.io/name":       "vm-recreate-uid",
				"kubevirt.io/vm-generation": "2",
			}, "metadata", "labels")
			syncer.HandlePodUpsert(podNewFail)
		}

		foundDegraded := false
		for _, o := range obs.snapshot() {
			if o.Status == arkv1.WorkloadStatus_WORKLOAD_STATUS_DEGRADED && o.StatusDetail == "Failed" {
				foundDegraded = true
				break
			}
		}
		if !foundDegraded {
			t.Fatalf("failKind=%s: expected DEGRADED/Failed for recreated VM gen-2 failure despite dead VM gen-12 running runtime, got %+v", failKind, obs.snapshot())
		}
	}

	storePos := cache.NewStore(true)
	syncerPos := NewClusterSyncer(nil, storePos, "prod-core")
	obsPos := &recordedInformerObs{}
	syncerPos.SetBatchObserver(obsPos)

	vmNewPos := makeGenerationTestVMManifest("vm-recreate-pos", "10.20.9.52")
	vmNewPos.SetUID(types.UID("uid-vm-new"))
	vmNewPos.SetGeneration(2)
	syncerPos.HandleVMUpsert(vmNewPos)

	vmiNewRunPos := makeGenerationTestVMI("vmi-new", "uid-vmi-new", "vm-recreate-pos", "Running", "10.20.9.52", &t0)
	_ = unstructured.SetNestedField(vmiNewRunPos.Object, map[string]any{
		"vm.kubevirt.io/name":       "vm-recreate-pos",
		"kubevirt.io/vm-generation": "2",
	}, "metadata", "labels")
	_ = unstructured.SetNestedSlice(vmiNewRunPos.Object, []any{
		map[string]any{"kind": "VirtualMachine", "name": "vm-recreate-pos", "uid": "uid-vm-new"},
	}, "metadata", "ownerReferences")
	syncerPos.HandleVMIUpsert(vmiNewRunPos)

	vmiOldFailPos := makeGenerationTestVMI("vmi-old", "uid-vmi-old", "vm-recreate-pos", "Failed", "10.20.9.52", &tLater)
	_ = unstructured.SetNestedField(vmiOldFailPos.Object, map[string]any{
		"vm.kubevirt.io/name":       "vm-recreate-pos",
		"kubevirt.io/vm-generation": "12",
	}, "metadata", "labels")
	_ = unstructured.SetNestedSlice(vmiOldFailPos.Object, []any{
		map[string]any{"kind": "VirtualMachine", "name": "vm-recreate-pos", "uid": "uid-vm-old"},
	}, "metadata", "ownerReferences")
	syncerPos.HandleVMIUpsert(vmiOldFailPos)

	for i, o := range obsPos.snapshot() {
		if o.Status == arkv1.WorkloadStatus_WORKLOAD_STATUS_DEGRADED {
			t.Fatalf("pos obs[%d]: unexpected DEGRADED when dead VM gen-12 VMI fails while recreated VM gen-2 runs: %+v", i, o)
		}
	}

	for _, unverifiedGen := range []int64{12, 2} {
		rtUnverified := &vmRuntimeState{
			vmUID:        "uid-vm-new",
			vmGeneration: 2,
			desiredIPs:   []string{"10.20.9.50"},
		}
		unknownVMIEntry := vmiLiveEntry{
			uid:          "uid-vmi-unknown",
			name:         "vmi-unknown",
			ownerVMUID:   "",
			vmGen:        unverifiedGen,
			creationTime: tLater,
			seq:          1,
			phase:        "Running",
			liveIPs:      []string{"10.20.9.50"},
		}
		if isVMIFailureSupersededByEntry(
			rtUnverified, false, false, "uid-vmi-new", "vmi-new", "uid-vm-new", t0, 2, 2, []string{"10.20.9.50"}, 2, false,
			[]string{"10.20.9.50"}, 2, unknownVMIEntry,
		) {
			t.Fatalf("unverifiedGen=%d: unknown-owner Running VMI must not supersede confirmed current-VM gen-2 failure", unverifiedGen)
		}
		unknownPodEntry := launcherPodEntry{
			uid:          "uid-pod-unknown",
			name:         "pod-unknown",
			vmiUID:       "uid-vmi-unknown",
			vmiName:      "vmi-unknown",
			ownerVMUID:   "",
			vmGen:        unverifiedGen,
			creationTime: tLater,
			seq:          1,
			phase:        "Running",
			liveIPs:      []string{"10.20.9.50"},
		}
		if isLauncherPodFailureSupersededByPod(
			rtUnverified, false, false, "uid-vmi-new", "vmi-new", "uid-vm-new", t0, 2, []string{"10.20.9.50"}, 2, false,
			[]string{"10.20.9.50"}, 2, unknownPodEntry,
		) {
			t.Fatalf("unverifiedGen=%d: unknown-owner Running launcher pod must not supersede confirmed current-VM gen-2 failure", unverifiedGen)
		}
		if isVMIFailureSupersededByLauncherPod(
			rtUnverified, false, "uid-vmi-new", "vmi-new", "uid-vm-new", t0, 2, []string{"10.20.9.50"}, 2, false,
			[]string{"10.20.9.50"}, 2, unknownPodEntry,
		) {
			t.Fatalf("unverifiedGen=%d: unknown-owner Running launcher pod must not supersede confirmed current-VM gen-2 VMI failure", unverifiedGen)
		}
	}

	for _, oldGenStr := range []string{"12", "2"} {
		for _, order := range []string{"vmi-first", "pod-first"} {
			for _, failKind := range []string{"vmi", "pod"} {
				storeUnk := cache.NewStore(true)
				syncerUnk := NewClusterSyncer(nil, storeUnk, "prod-core")
				obsUnk := &recordedInformerObs{}
				syncerUnk.SetBatchObserver(obsUnk)

				vmiUnknown := makeGenerationTestVMI("vmi-old", "uid-vmi-old", "vm-recreate-unk", "Running", "10.20.9.53", &t0)
				_ = unstructured.SetNestedField(vmiUnknown.Object, map[string]any{
					"vm.kubevirt.io/name":       "vm-recreate-unk",
					"kubevirt.io/vm-generation": oldGenStr,
				}, "metadata", "labels")
				podUnknown := makeGenerationTestLauncherPod("virt-launcher-old", "uid-pod-old", "vmi-old", "uid-vmi-old", "vm-recreate-unk", "Running", "10.20.9.53", &t0)
				_ = unstructured.SetNestedField(podUnknown.Object, map[string]any{
					"kubevirt.io":               "virt-launcher",
					"vm.kubevirt.io/name":       "vm-recreate-unk",
					"kubevirt.io/vm-generation": oldGenStr,
				}, "metadata", "labels")
				if order == "vmi-first" {
					syncerUnk.HandleVMIUpsert(vmiUnknown)
					syncerUnk.HandlePodUpsert(podUnknown)
				} else {
					syncerUnk.HandlePodUpsert(podUnknown)
					syncerUnk.HandleVMIUpsert(vmiUnknown)
				}

				vmCur := makeGenerationTestVMManifest("vm-recreate-unk", "10.20.9.53")
				vmCur.SetUID(types.UID("uid-vm-new"))
				vmCur.SetGeneration(2)
				syncerUnk.HandleVMUpsert(vmCur)

				if failKind == "vmi" {
					vmiCurFail := makeGenerationTestVMI("vmi-new", "uid-vmi-new", "vm-recreate-unk", "Failed", "10.20.9.53", &t0)
					_ = unstructured.SetNestedField(vmiCurFail.Object, map[string]any{
						"vm.kubevirt.io/name":       "vm-recreate-unk",
						"kubevirt.io/vm-generation": "2",
					}, "metadata", "labels")
					_ = unstructured.SetNestedSlice(vmiCurFail.Object, []any{
						map[string]any{"kind": "VirtualMachine", "name": "vm-recreate-unk", "uid": "uid-vm-new"},
					}, "metadata", "ownerReferences")
					syncerUnk.HandleVMIUpsert(vmiCurFail)
				} else {
					vmiCurPend := makeGenerationTestVMI("vmi-new", "uid-vmi-new", "vm-recreate-unk", "Pending", "10.20.9.53", &t0)
					_ = unstructured.SetNestedField(vmiCurPend.Object, map[string]any{
						"vm.kubevirt.io/name":       "vm-recreate-unk",
						"kubevirt.io/vm-generation": "2",
					}, "metadata", "labels")
					_ = unstructured.SetNestedSlice(vmiCurPend.Object, []any{
						map[string]any{"kind": "VirtualMachine", "name": "vm-recreate-unk", "uid": "uid-vm-new"},
					}, "metadata", "ownerReferences")
					syncerUnk.HandleVMIUpsert(vmiCurPend)

					podCurFail := makeGenerationTestLauncherPod("virt-launcher-new", "uid-pod-new", "vmi-new", "uid-vmi-new", "vm-recreate-unk", "Failed", "10.20.9.53", &t0)
					_ = unstructured.SetNestedField(podCurFail.Object, map[string]any{
						"kubevirt.io":               "virt-launcher",
						"vm.kubevirt.io/name":       "vm-recreate-unk",
						"kubevirt.io/vm-generation": "2",
					}, "metadata", "labels")
					syncerUnk.HandlePodUpsert(podCurFail)
				}

				foundUnkDegraded := false
				for _, o := range obsUnk.snapshot() {
					if o.Status == arkv1.WorkloadStatus_WORKLOAD_STATUS_DEGRADED && o.StatusDetail == "Failed" {
						foundUnkDegraded = true
						break
					}
				}
				if !foundUnkDegraded {
					t.Fatalf("oldGen=%s order=%s failKind=%s: expected DEGRADED/Failed despite unknown-owner Running runtime", oldGenStr, order, failKind)
				}
			}
		}
	}
}

func TestInformerSpecBumpWithoutReplacementPreservesLastActiveRuntimeFailure(t *testing.T) {
	t0 := time.Date(2026, 12, 7, 14, 15, 0, 0, time.UTC)

	for _, soleFailKind := range []string{"pod", "vmi"} {
		store := cache.NewStore(true)
		syncer := NewClusterSyncer(nil, store, "prod-core")
		obs := &recordedInformerObs{}
		syncer.SetBatchObserver(obs)

		vmGen1 := makeGenerationTestVMManifest("vm-sole-bump", "10.20.9.60")
		vmGen1.SetUID(types.UID("uid-vm-sole"))
		vmGen1.SetGeneration(1)
		_ = unstructured.SetNestedField(vmGen1.Object, "uid-vmi-1", "status", "vmiUID")
		_ = unstructured.SetNestedField(vmGen1.Object, "vmi-1", "status", "vmiName")
		syncer.HandleVMUpsert(vmGen1)

		vmi1 := makeGenerationTestVMI("vmi-1", "uid-vmi-1", "vm-sole-bump", "Running", "10.20.9.60", &t0)
		_ = unstructured.SetNestedField(vmi1.Object, map[string]any{
			"vm.kubevirt.io/name":       "vm-sole-bump",
			"kubevirt.io/vm-generation": "1",
		}, "metadata", "labels")
		_ = unstructured.SetNestedSlice(vmi1.Object, []any{
			map[string]any{"kind": "VirtualMachine", "name": "vm-sole-bump", "uid": "uid-vm-sole"},
		}, "metadata", "ownerReferences")
		syncer.HandleVMIUpsert(vmi1)

		pod1 := makeGenerationTestLauncherPod("virt-launcher-1", "uid-pod-1", "vmi-1", "uid-vmi-1", "vm-sole-bump", "Running", "10.20.9.60", &t0)
		_ = unstructured.SetNestedField(pod1.Object, map[string]any{
			"kubevirt.io":               "virt-launcher",
			"vm.kubevirt.io/name":       "vm-sole-bump",
			"kubevirt.io/vm-generation": "1",
		}, "metadata", "labels")
		syncer.HandlePodUpsert(pod1)

		vmGen2 := makeGenerationTestVMManifest("vm-sole-bump", "10.20.9.60")
		vmGen2.SetUID(types.UID("uid-vm-sole"))
		vmGen2.SetGeneration(2)
		_ = unstructured.SetNestedField(vmGen2.Object, int64(4), "spec", "vcpu")
		_ = unstructured.SetNestedField(vmGen2.Object, "uid-vmi-1", "status", "vmiUID")
		_ = unstructured.SetNestedField(vmGen2.Object, "vmi-1", "status", "vmiName")
		syncer.HandleVMUpsert(vmGen2)

		if soleFailKind == "pod" {
			pod1Fail := makeGenerationTestLauncherPod("virt-launcher-1", "uid-pod-1", "vmi-1", "uid-vmi-1", "vm-sole-bump", "Failed", "10.20.9.60", &t0)
			_ = unstructured.SetNestedField(pod1Fail.Object, map[string]any{
				"kubevirt.io":               "virt-launcher",
				"vm.kubevirt.io/name":       "vm-sole-bump",
				"kubevirt.io/vm-generation": "1",
			}, "metadata", "labels")
			syncer.HandlePodUpsert(pod1Fail)
		} else {
			vmi1Fail := makeGenerationTestVMI("vmi-1", "uid-vmi-1", "vm-sole-bump", "Failed", "10.20.9.60", &t0)
			_ = unstructured.SetNestedField(vmi1Fail.Object, map[string]any{
				"vm.kubevirt.io/name":       "vm-sole-bump",
				"kubevirt.io/vm-generation": "1",
			}, "metadata", "labels")
			_ = unstructured.SetNestedSlice(vmi1Fail.Object, []any{
				map[string]any{"kind": "VirtualMachine", "name": "vm-sole-bump", "uid": "uid-vm-sole"},
			}, "metadata", "ownerReferences")
			syncer.HandleVMIUpsert(vmi1Fail)
		}

		foundDegraded := false
		for _, o := range obs.snapshot() {
			if o.Status == arkv1.WorkloadStatus_WORKLOAD_STATUS_DEGRADED && o.StatusDetail == "Failed" {
				foundDegraded = true
				break
			}
		}
		if !foundDegraded {
			t.Fatalf("soleFailKind=%s: expected DEGRADED/Failed when sole active runtime fails after VM spec gen bump without replacement, got %+v", soleFailKind, obs.snapshot())
		}
	}

	storeCold := cache.NewStore(true)
	syncerCold := NewClusterSyncer(nil, storeCold, "prod-core")
	obsCold := &recordedInformerObs{}
	syncerCold.SetBatchObserver(obsCold)

	vmCold := makeGenerationTestVMManifest("vm-cold-active", "10.20.9.61")
	vmCold.SetUID(types.UID("uid-vm-cold"))
	vmCold.SetGeneration(2)
	_ = unstructured.SetNestedField(vmCold.Object, int64(4), "spec", "vcpu")
	_ = unstructured.SetNestedField(vmCold.Object, "uid-vmi-1", "status", "vmiUID")
	_ = unstructured.SetNestedField(vmCold.Object, "vmi-1", "status", "vmiName")
	syncerCold.HandleVMUpsert(vmCold)

	vmiCold := makeGenerationTestVMI("vmi-1", "uid-vmi-1", "vm-cold-active", "Running", "10.20.9.61", &t0)
	_ = unstructured.SetNestedField(vmiCold.Object, map[string]any{
		"vm.kubevirt.io/name":       "vm-cold-active",
		"kubevirt.io/vm-generation": "1",
	}, "metadata", "labels")
	_ = unstructured.SetNestedSlice(vmiCold.Object, []any{
		map[string]any{"kind": "VirtualMachine", "name": "vm-cold-active", "uid": "uid-vm-cold"},
	}, "metadata", "ownerReferences")
	syncerCold.HandleVMIUpsert(vmiCold)

	podColdFail := makeGenerationTestLauncherPod("virt-launcher-1", "uid-pod-1", "vmi-1", "uid-vmi-1", "vm-cold-active", "Failed", "10.20.9.61", &t0)
	_ = unstructured.SetNestedField(podColdFail.Object, map[string]any{
		"kubevirt.io":               "virt-launcher",
		"vm.kubevirt.io/name":       "vm-cold-active",
		"kubevirt.io/vm-generation": "1",
	}, "metadata", "labels")
	syncerCold.HandlePodUpsert(podColdFail)

	foundColdDegraded := false
	for _, o := range obsCold.snapshot() {
		if o.Status == arkv1.WorkloadStatus_WORKLOAD_STATUS_DEGRADED && o.StatusDetail == "Failed" {
			foundColdDegraded = true
			break
		}
	}
	if !foundColdDegraded {
		t.Fatalf("expected DEGRADED/Failed for active-pointed gen-1 launcher pod failing after restart at gen-2, got %+v", obsCold.snapshot())
	}

	storeRepl := cache.NewStore(true)
	syncerRepl := NewClusterSyncer(nil, storeRepl, "prod-core")
	obsRepl := &recordedInformerObs{}
	syncerRepl.SetBatchObserver(obsRepl)

	vmRepl1 := makeGenerationTestVMManifest("vm-repl-ctrl", "10.20.9.62")
	vmRepl1.SetUID(types.UID("uid-vm-repl"))
	vmRepl1.SetGeneration(1)
	_ = unstructured.SetNestedField(vmRepl1.Object, "uid-vmi-1", "status", "vmiUID")
	syncerRepl.HandleVMUpsert(vmRepl1)

	vmiRepl1 := makeGenerationTestVMI("vmi-1", "uid-vmi-1", "vm-repl-ctrl", "Running", "10.20.9.62", &t0)
	_ = unstructured.SetNestedField(vmiRepl1.Object, map[string]any{
		"vm.kubevirt.io/name":       "vm-repl-ctrl",
		"kubevirt.io/vm-generation": "1",
	}, "metadata", "labels")
	_ = unstructured.SetNestedSlice(vmiRepl1.Object, []any{
		map[string]any{"kind": "VirtualMachine", "name": "vm-repl-ctrl", "uid": "uid-vm-repl"},
	}, "metadata", "ownerReferences")
	syncerRepl.HandleVMIUpsert(vmiRepl1)

	podRepl1 := makeGenerationTestLauncherPod("virt-launcher-1", "uid-pod-1", "vmi-1", "uid-vmi-1", "vm-repl-ctrl", "Running", "10.20.9.62", &t0)
	_ = unstructured.SetNestedField(podRepl1.Object, map[string]any{
		"kubevirt.io":               "virt-launcher",
		"vm.kubevirt.io/name":       "vm-repl-ctrl",
		"kubevirt.io/vm-generation": "1",
	}, "metadata", "labels")
	syncerRepl.HandlePodUpsert(podRepl1)

	vmRepl2 := makeGenerationTestVMManifest("vm-repl-ctrl", "10.20.9.62")
	vmRepl2.SetUID(types.UID("uid-vm-repl"))
	vmRepl2.SetGeneration(2)
	_ = unstructured.SetNestedField(vmRepl2.Object, int64(4), "spec", "vcpu")
	_ = unstructured.SetNestedField(vmRepl2.Object, "uid-vmi-2", "status", "vmiUID")
	syncerRepl.HandleVMUpsert(vmRepl2)

	vmiRepl2 := makeGenerationTestVMI("vmi-2", "uid-vmi-2", "vm-repl-ctrl", "Running", "10.20.9.62", &t0)
	_ = unstructured.SetNestedField(vmiRepl2.Object, map[string]any{
		"vm.kubevirt.io/name":       "vm-repl-ctrl",
		"kubevirt.io/vm-generation": "2",
	}, "metadata", "labels")
	_ = unstructured.SetNestedSlice(vmiRepl2.Object, []any{
		map[string]any{"kind": "VirtualMachine", "name": "vm-repl-ctrl", "uid": "uid-vm-repl"},
	}, "metadata", "ownerReferences")
	syncerRepl.HandleVMIUpsert(vmiRepl2)

	podRepl2 := makeGenerationTestLauncherPod("virt-launcher-2", "uid-pod-2", "vmi-2", "uid-vmi-2", "vm-repl-ctrl", "Running", "10.20.9.62", &t0)
	_ = unstructured.SetNestedField(podRepl2.Object, map[string]any{
		"kubevirt.io":               "virt-launcher",
		"vm.kubevirt.io/name":       "vm-repl-ctrl",
		"kubevirt.io/vm-generation": "2",
	}, "metadata", "labels")
	syncerRepl.HandlePodUpsert(podRepl2)

	podRepl1Fail := makeGenerationTestLauncherPod("virt-launcher-1", "uid-pod-1", "vmi-1", "uid-vmi-1", "vm-repl-ctrl", "Failed", "10.20.9.62", &t0)
	_ = unstructured.SetNestedField(podRepl1Fail.Object, map[string]any{
		"kubevirt.io":               "virt-launcher",
		"vm.kubevirt.io/name":       "vm-repl-ctrl",
		"kubevirt.io/vm-generation": "1",
	}, "metadata", "labels")
	syncerRepl.HandlePodUpsert(podRepl1Fail)

	for i, o := range obsRepl.snapshot() {
		if o.Status == arkv1.WorkloadStatus_WORKLOAD_STATUS_DEGRADED {
			t.Fatalf("repl obs[%d]: unexpected DEGRADED when gen-1 launcher fails after healthy gen-2 replacement exists: %+v", i, o)
		}
	}

	for _, tc := range []struct {
		name           string
		podVMIUID      string
		deletePodFirst bool
	}{
		{name: "launcher-active-uid", podVMIUID: "uid-vmi-1", deletePodFirst: false},
		{name: "launcher-deleted-uid", podVMIUID: "uid-vmi-1", deletePodFirst: true},
		{name: "launcher-name-only", podVMIUID: "", deletePodFirst: false},
	} {
		storeLFirst := cache.NewStore(true)
		syncerLFirst := NewClusterSyncer(nil, storeLFirst, "prod-core")
		obsLFirst := &recordedInformerObs{}
		syncerLFirst.SetBatchObserver(obsLFirst)

		vmLF1 := makeGenerationTestVMManifest("vm-lfirst-only", "10.20.9.63")
		vmLF1.SetUID(types.UID("uid-vm-lfonly"))
		vmLF1.SetGeneration(1)
		syncerLFirst.HandleVMUpsert(vmLF1)

		podLF1 := makeGenerationTestLauncherPod("virt-launcher-1", "uid-pod-lf1", "vmi-1", tc.podVMIUID, "vm-lfirst-only", "Running", "10.20.9.63", &t0)
		_ = unstructured.SetNestedField(podLF1.Object, map[string]any{
			"kubevirt.io":               "virt-launcher",
			"vm.kubevirt.io/name":       "vm-lfirst-only",
			"kubevirt.io/vm-generation": "1",
		}, "metadata", "labels")
		syncerLFirst.HandlePodUpsert(podLF1)

		if tc.deletePodFirst {
			syncerLFirst.HandlePodDelete(podLF1)
		}

		vmLF2 := makeGenerationTestVMManifest("vm-lfirst-only", "10.20.9.63")
		vmLF2.SetUID(types.UID("uid-vm-lfonly"))
		vmLF2.SetGeneration(2)
		syncerLFirst.HandleVMUpsert(vmLF2)

		vmiLF1Fail := makeGenerationTestVMI("vmi-1", "uid-vmi-1", "vm-lfirst-only", "Failed", "10.20.9.63", &t0)
		_ = unstructured.SetNestedField(vmiLF1Fail.Object, map[string]any{
			"vm.kubevirt.io/name":       "vm-lfirst-only",
			"kubevirt.io/vm-generation": "1",
		}, "metadata", "labels")
		_ = unstructured.SetNestedSlice(vmiLF1Fail.Object, []any{
			map[string]any{"kind": "VirtualMachine", "name": "vm-lfirst-only", "uid": "uid-vm-lfonly"},
		}, "metadata", "ownerReferences")
		syncerLFirst.HandleVMIUpsert(vmiLF1Fail)

		foundLFDegraded := false
		for _, o := range obsLFirst.snapshot() {
			if o.Status == arkv1.WorkloadStatus_WORKLOAD_STATUS_DEGRADED && o.StatusDetail == "Failed" {
				foundLFDegraded = true
				break
			}
		}
		if !foundLFDegraded {
			t.Fatalf("%s: expected DEGRADED/Failed when launcher pod established prior gen-1 VMI before first Failed VMI event", tc.name)
		}
	}
}

func hasDegradedFailedObs(list []watchdog.WorkloadObservation) bool {
	for _, o := range list {
		if o.Status == arkv1.WorkloadStatus_WORKLOAD_STATUS_DEGRADED && o.StatusDetail == "Failed" {
			return true
		}
	}
	return false
}

func makeOwnedGenerationVMI(name, uid, vmName, vmUID, genStr, phase, ip string, createdAt *time.Time) *unstructured.Unstructured {
	vmi := makeGenerationTestVMI(name, uid, vmName, phase, ip, createdAt)
	labels := map[string]any{"vm.kubevirt.io/name": vmName}
	if genStr != "" {
		labels["kubevirt.io/vm-generation"] = genStr
	}
	_ = unstructured.SetNestedField(vmi.Object, labels, "metadata", "labels")
	if vmUID != "" {
		_ = unstructured.SetNestedSlice(vmi.Object, []any{
			map[string]any{"kind": "VirtualMachine", "name": vmName, "uid": vmUID},
		}, "metadata", "ownerReferences")
	} else {
		_ = unstructured.SetNestedSlice(vmi.Object, []any{
			map[string]any{"kind": "VirtualMachine", "name": vmName},
		}, "metadata", "ownerReferences")
	}
	return vmi
}

func makeGenLabeledLauncherPod(name, uid, vmiName, vmiUID, vmName, genStr, phase, ip string, createdAt *time.Time) *unstructured.Unstructured {
	pod := makeGenerationTestLauncherPod(name, uid, vmiName, vmiUID, vmName, phase, ip, createdAt)
	labels := map[string]any{"kubevirt.io": "virt-launcher", "vm.kubevirt.io/name": vmName}
	if genStr != "" {
		labels["kubevirt.io/vm-generation"] = genStr
	}
	_ = unstructured.SetNestedField(pod.Object, labels, "metadata", "labels")
	return pod
}

func TestInformerSameGenReplacementLauncherFirstDeferredReeval(t *testing.T) {
	t0 := time.Date(2026, 12, 8, 1, 0, 0, 0, time.UTC)
	tLater := t0.Add(time.Minute)

	for _, tc := range []struct {
		name     string
		oldIP    string
		newIP    string
		podGen   string
		newTS    time.Time
	}{
		{name: "diff-ip-later-ts", oldIP: "10.20.9.66", newIP: "10.20.9.67", podGen: "2", newTS: tLater},
		{name: "same-ip-same-second", oldIP: "10.20.9.67", newIP: "10.20.9.67", podGen: "2", newTS: t0},
		{name: "same-ip-missing-pod-gen", oldIP: "10.20.9.67", newIP: "10.20.9.67", podGen: "", newTS: t0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := cache.NewStore(true)
			syncer := NewClusterSyncer(nil, store, "prod-core")
			obs := &recordedInformerObs{}
			syncer.SetBatchObserver(obs)

			vm := makeGenerationTestVMManifest("vm-samegen-lfirst", tc.newIP)
			vm.SetUID(types.UID("current-owner"))
			vm.SetGeneration(2)
			syncer.HandleVMUpsert(vm)

			vmiOld := makeOwnedGenerationVMI("vmi-old", "uid-vmi-old", "vm-samegen-lfirst", "current-owner", "2", "Running", tc.oldIP, &t0)
			syncer.HandleVMIUpsert(vmiOld)

			podNew := makeGenLabeledLauncherPod("virt-launcher-new", "uid-pod-new", "vmi-new", "uid-vmi-new", "vm-samegen-lfirst", tc.podGen, "Running", tc.newIP, &tc.newTS)
			syncer.HandlePodUpsert(podNew)

			vmiOldFail := makeOwnedGenerationVMI("vmi-old", "uid-vmi-old", "vm-samegen-lfirst", "current-owner", "2", "Failed", tc.oldIP, &t0)
			syncer.HandleVMIUpsert(vmiOldFail)

			if hasDegradedFailedObs(obs.snapshot()) {
				t.Fatalf("unexpected DEGRADED/Failed while same-gen replacement launcher is unverified pending parent VMI: %+v", obs.snapshot())
			}

			vmiNew := makeOwnedGenerationVMI("vmi-new", "uid-vmi-new", "vm-samegen-lfirst", "current-owner", "2", "Running", tc.newIP, &tc.newTS)
			syncer.HandleVMIUpsert(vmiNew)

			if hasDegradedFailedObs(obs.snapshot()) {
				t.Fatalf("unexpected DEGRADED/Failed after confirmed same-gen replacement VMI arrived: %+v", obs.snapshot())
			}

			syncer.mu.Lock()
			rt := syncer.vmRuntime["prod-core/vm-samegen-lfirst"]
			pendingLen := 0
			if rt != nil {
				pendingLen = len(rt.pendingFailures)
			}
			syncer.mu.Unlock()
			if pendingLen != 0 {
				t.Fatalf("expected pendingFailures cleared after confirmation, got %d", pendingLen)
			}
		})
	}

	for _, tc := range []struct {
		name     string
		disprove func(syncer *ClusterSyncer)
	}{
		{
			name: "foreign-owner-vmi",
			disprove: func(syncer *ClusterSyncer) {
				vmiForeign := makeOwnedGenerationVMI("vmi-new", "uid-vmi-new", "vm-disprove", "foreign-owner", "2", "Running", "10.20.9.68", &t0)
				syncer.HandleVMIUpsert(vmiForeign)
			},
		},
		{
			name: "empty-owner-vmi",
			disprove: func(syncer *ClusterSyncer) {
				vmiUnk := makeOwnedGenerationVMI("vmi-new", "uid-vmi-new", "vm-disprove", "", "2", "Running", "10.20.9.68", &t0)
				syncer.HandleVMIUpsert(vmiUnk)
			},
		},
		{
			name: "candidate-pod-failed",
			disprove: func(syncer *ClusterSyncer) {
				podNewFail := makeGenLabeledLauncherPod("virt-launcher-new", "uid-pod-new", "vmi-new", "uid-vmi-new", "vm-disprove", "2", "Failed", "10.20.9.68", &t0)
				syncer.HandlePodUpsert(podNewFail)
			},
		},
		{
			name: "candidate-pod-deleted",
			disprove: func(syncer *ClusterSyncer) {
				podNewDel := makeGenLabeledLauncherPod("virt-launcher-new", "uid-pod-new", "vmi-new", "uid-vmi-new", "vm-disprove", "2", "Running", "10.20.9.68", &t0)
				syncer.HandlePodDelete(podNewDel)
			},
		},
	} {
		t.Run("disprove-"+tc.name, func(t *testing.T) {
			store := cache.NewStore(true)
			syncer := NewClusterSyncer(nil, store, "prod-core")
			obs := &recordedInformerObs{}
			syncer.SetBatchObserver(obs)

			vm := makeGenerationTestVMManifest("vm-disprove", "10.20.9.68")
			vm.SetUID(types.UID("current-owner"))
			vm.SetGeneration(2)
			syncer.HandleVMUpsert(vm)

			vmiOld := makeOwnedGenerationVMI("vmi-old", "uid-vmi-old", "vm-disprove", "current-owner", "2", "Running", "10.20.9.68", &t0)
			syncer.HandleVMIUpsert(vmiOld)

			podNew := makeGenLabeledLauncherPod("virt-launcher-new", "uid-pod-new", "vmi-new", "uid-vmi-new", "vm-disprove", "2", "Running", "10.20.9.68", &t0)
			syncer.HandlePodUpsert(podNew)

			vmiOldFail := makeOwnedGenerationVMI("vmi-old", "uid-vmi-old", "vm-disprove", "current-owner", "2", "Failed", "10.20.9.68", &t0)
			syncer.HandleVMIUpsert(vmiOldFail)

			if hasDegradedFailedObs(obs.snapshot()) {
				t.Fatalf("expected initial deferral before disproving event, got %+v", obs.snapshot())
			}

			tc.disprove(syncer)
			if !hasDegradedFailedObs(obs.snapshot()) {
				t.Fatalf("expected DEGRADED/Failed flushed once candidate pod was disproved (%s), got %+v", tc.name, obs.snapshot())
			}
		})
	}

	t.Run("r3-unverified-high-gen-does-not-defer", func(t *testing.T) {
		store := cache.NewStore(true)
		syncer := NewClusterSyncer(nil, store, "prod-core")
		obs := &recordedInformerObs{}
		syncer.SetBatchObserver(obs)

		vm := makeGenerationTestVMManifest("vm-r3-highgen", "10.20.9.69")
		vm.SetUID(types.UID("current-owner"))
		vm.SetGeneration(2)
		syncer.HandleVMUpsert(vm)

		vmiOld := makeOwnedGenerationVMI("vmi-old", "uid-vmi-old", "vm-r3-highgen", "current-owner", "2", "Running", "10.20.9.69", &t0)
		syncer.HandleVMIUpsert(vmiOld)

		podStaleHigh := makeGenLabeledLauncherPod("virt-launcher-stale", "uid-pod-stale", "vmi-stale", "uid-vmi-stale", "vm-r3-highgen", "12", "Running", "10.20.9.69", &tLater)
		syncer.HandlePodUpsert(podStaleHigh)

		vmiOldFail := makeOwnedGenerationVMI("vmi-old", "uid-vmi-old", "vm-r3-highgen", "current-owner", "2", "Failed", "10.20.9.69", &t0)
		syncer.HandleVMIUpsert(vmiOldFail)

		if !hasDegradedFailedObs(obs.snapshot()) {
			t.Fatalf("expected immediate DEGRADED/Failed without deferral when candidate launcher has unverified higher gen 12 > vmGen 2, got %+v", obs.snapshot())
		}
	})
}

func runInformerEverystateConform(t *testing.T, tracePath string) {
	t.Helper()
	cmd := exec.Command(
		"everystate",
		"conform",
		"-config",
		"../../../ark-planning/specs/tla/InformerRuntimeOwnership.cfg",
		"-trace",
		tracePath,
		"../../../ark-planning/specs/tla/InformerRuntimeOwnership.tla",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("everystate conform failed: %v\n%s", err, string(out))
	}
}

func TestInformerRuntimeOwnershipConform(t *testing.T) {
	t0 := time.Date(2026, 12, 8, 2, 0, 0, 0, time.UTC)
	t1 := t0.Add(time.Second)

	for _, sc := range []struct {
		name           string
		vmName         string
		wantDegraded   bool
		wantFatalVM    bool
		runCallbacks   func(syncer *ClusterSyncer)
	}{
		{
			name:         "same_gen_replacement_launcher_first",
			vmName:       "vm-conform-01",
			wantDegraded: false,
			runCallbacks: func(syncer *ClusterSyncer) {
				vm := makeGenerationTestVMManifest("vm-conform-01", "10.20.9.71")
				vm.SetUID(types.UID("uid-u1"))
				vm.SetGeneration(2)
				syncer.HandleVMUpsert(vm)

				syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-1", "uid-vmi-1", "vm-conform-01", "uid-u1", "2", "Running", "10.20.9.70", &t0))
				syncer.HandlePodUpsert(makeGenLabeledLauncherPod("pod-2", "uid-pod-2", "vmi-2", "uid-vmi-2", "vm-conform-01", "2", "Running", "10.20.9.71", &t1))
				syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-1", "uid-vmi-1", "vm-conform-01", "uid-u1", "2", "Failed", "10.20.9.70", &t0))
				syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-2", "uid-vmi-2", "vm-conform-01", "uid-u1", "2", "Running", "10.20.9.71", &t1))
			},
		},
		{
			name:         "deferred_disproved_foreign_owner",
			vmName:       "vm-conform-02",
			wantDegraded: true,
			runCallbacks: func(syncer *ClusterSyncer) {
				vm := makeGenerationTestVMManifest("vm-conform-02", "10.20.9.72")
				vm.SetUID(types.UID("uid-u1"))
				vm.SetGeneration(2)
				syncer.HandleVMUpsert(vm)

				syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-1", "uid-vmi-1", "vm-conform-02", "uid-u1", "2", "Running", "10.20.9.72", &t0))
				syncer.HandlePodUpsert(makeGenLabeledLauncherPod("pod-2", "uid-pod-2", "vmi-2", "uid-vmi-2", "vm-conform-02", "2", "Running", "10.20.9.72", &t0))
				syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-1", "uid-vmi-1", "vm-conform-02", "uid-u1", "2", "Failed", "10.20.9.72", &t0))
				syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-2", "uid-vmi-2", "vm-conform-02", "uid-u2", "2", "Running", "10.20.9.72", &t0))
			},
		},
		{
			name:         "r3_recreate_unverified_high_gen",
			vmName:       "vm-conform-03",
			wantDegraded: true,
			runCallbacks: func(syncer *ClusterSyncer) {
				vm1 := makeGenerationTestVMManifest("vm-conform-03", "10.20.9.73")
				vm1.SetUID(types.UID("uid-u1"))
				vm1.SetGeneration(12)
				_ = unstructured.SetNestedField(vm1.Object, "uid-vmi-1", "status", "vmiUID")
				_ = unstructured.SetNestedField(vm1.Object, "vmi-1", "status", "vmiName")
				syncer.HandleVMUpsert(vm1)

				syncer.HandlePodUpsert(makeGenLabeledLauncherPod("pod-1", "uid-pod-1", "vmi-1", "uid-vmi-1", "vm-conform-03", "12", "Running", "10.20.9.73", &t1))
				syncer.HandleVMDelete(vm1)

				vm2 := makeGenerationTestVMManifest("vm-conform-03", "10.20.9.73")
				vm2.SetUID(types.UID("uid-u2"))
				vm2.SetGeneration(2)
				syncer.HandleVMUpsert(vm2)

				syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-2", "uid-vmi-2", "vm-conform-03", "uid-u2", "2", "Failed", "10.20.9.73", &t0))
			},
		},
		{
			name:         "r3_launcher_before_vmi_cold_historical",
			vmName:       "vm-conform-04",
			wantDegraded: true,
			runCallbacks: func(syncer *ClusterSyncer) {
				vm1 := makeGenerationTestVMManifest("vm-conform-04", "10.20.9.74")
				vm1.SetUID(types.UID("uid-u1"))
				vm1.SetGeneration(1)
				syncer.HandleVMUpsert(vm1)

				pod1 := makeGenLabeledLauncherPod("pod-1", "uid-pod-1", "vmi-1", "uid-vmi-1", "vm-conform-04", "1", "Running", "10.20.9.74", &t0)
				syncer.HandlePodUpsert(pod1)
				syncer.HandlePodDelete(pod1)

				vm1Gen2 := makeGenerationTestVMManifest("vm-conform-04", "10.20.9.74")
				vm1Gen2.SetUID(types.UID("uid-u1"))
				vm1Gen2.SetGeneration(2)
				syncer.HandleVMUpsert(vm1Gen2)

				syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-1", "uid-vmi-1", "vm-conform-04", "uid-u1", "1", "Failed", "10.20.9.74", &t0))
			},
		},
		{
			name:        "vm_callback_stale_and_fatal",
			vmName:      "vm-conform-05",
			wantFatalVM: true,
			runCallbacks: func(syncer *ClusterSyncer) {
				vm := makeGenerationTestVMManifest("vm-conform-05", "10.20.9.75")
				vm.SetUID(types.UID("uid-u1"))
				vm.SetGeneration(2)
				_ = unstructured.SetNestedField(vm.Object, "uid-vmi-1", "status", "vmiUID")
				_ = unstructured.SetNestedField(vm.Object, "vmi-1", "status", "vmiName")
				syncer.HandleVMUpsert(vm)

				vmStale := makeGenerationTestVMManifest("vm-conform-05", "10.20.9.76")
				vmStale.SetUID(types.UID("uid-u1"))
				vmStale.SetGeneration(1)
				syncer.HandleVMUpsert(vmStale)

				vmFatal := makeGenerationTestVMManifest("vm-conform-05", "10.20.9.75")
				vmFatal.SetUID(types.UID("uid-u1"))
				vmFatal.SetGeneration(2)
				_ = unstructured.SetNestedField(vmFatal.Object, "uid-vmi-1", "status", "vmiUID")
				_ = unstructured.SetNestedField(vmFatal.Object, "vmi-1", "status", "vmiName")
				_ = unstructured.SetNestedField(vmFatal.Object, "CrashLoopBackOff", "status", "printableStatus")
				syncer.HandleVMUpsert(vmFatal)
			},
		},
		{
			name:         "pending_vmi_confirms_ownership_empty_ip",
			vmName:       "vm-conform-06a",
			wantDegraded: false,
			runCallbacks: func(syncer *ClusterSyncer) {
				vm := makeGenerationTestVMManifest("vm-conform-06a", "10.20.9.71")
				vm.SetUID(types.UID("uid-u1"))
				vm.SetGeneration(2)
				syncer.HandleVMUpsert(vm)

				syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-1", "uid-vmi-1", "vm-conform-06a", "uid-u1", "2", "Running", "10.20.9.71", &t0))
				syncer.HandlePodUpsert(makeGenLabeledLauncherPod("pod-2", "uid-pod-2", "vmi-2", "uid-vmi-2", "vm-conform-06a", "2", "Running", "10.20.9.71", &t0))
				syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-1", "uid-vmi-1", "vm-conform-06a", "uid-u1", "2", "Failed", "10.20.9.71", &t0))
				syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-2", "uid-vmi-2", "vm-conform-06a", "uid-u1", "2", "Pending", "", &t0))
				syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-2", "uid-vmi-2", "vm-conform-06a", "uid-u1", "2", "Running", "10.20.9.71", &t0))
			},
		},
		{
			name:         "pending_vmi_confirms_ownership_with_ip",
			vmName:       "vm-conform-06b",
			wantDegraded: false,
			runCallbacks: func(syncer *ClusterSyncer) {
				vm := makeGenerationTestVMManifest("vm-conform-06b", "10.20.9.71")
				vm.SetUID(types.UID("uid-u1"))
				vm.SetGeneration(2)
				syncer.HandleVMUpsert(vm)

				syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-1", "uid-vmi-1", "vm-conform-06b", "uid-u1", "2", "Running", "10.20.9.71", &t0))
				syncer.HandlePodUpsert(makeGenLabeledLauncherPod("pod-2", "uid-pod-2", "vmi-2", "uid-vmi-2", "vm-conform-06b", "2", "Running", "10.20.9.71", &t0))
				syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-1", "uid-vmi-1", "vm-conform-06b", "uid-u1", "2", "Failed", "10.20.9.71", &t0))
				syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-2", "uid-vmi-2", "vm-conform-06b", "uid-u1", "2", "Pending", "10.20.9.71", &t0))
				syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-2", "uid-vmi-2", "vm-conform-06b", "uid-u1", "2", "Running", "10.20.9.71", &t0))
			},
		},
		{
			name:         "pending_vmi_foreign_owner_flushes",
			vmName:       "vm-conform-06c",
			wantDegraded: true,
			runCallbacks: func(syncer *ClusterSyncer) {
				vm := makeGenerationTestVMManifest("vm-conform-06c", "10.20.9.71")
				vm.SetUID(types.UID("uid-u1"))
				vm.SetGeneration(2)
				syncer.HandleVMUpsert(vm)

				syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-1", "uid-vmi-1", "vm-conform-06c", "uid-u1", "2", "Running", "10.20.9.71", &t0))
				syncer.HandlePodUpsert(makeGenLabeledLauncherPod("pod-2", "uid-pod-2", "vmi-2", "uid-vmi-2", "vm-conform-06c", "2", "Running", "10.20.9.71", &t0))
				syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-1", "uid-vmi-1", "vm-conform-06c", "uid-u1", "2", "Failed", "10.20.9.71", &t0))
				syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-2", "uid-vmi-2", "vm-conform-06c", "uid-u2", "2", "Pending", "", &t0))
			},
		},
		{
			name:         "name_reuse_distinct_uid_no_false_deferral",
			vmName:       "vm-conform-07",
			wantDegraded: true,
			runCallbacks: func(syncer *ClusterSyncer) {
				vm := makeGenerationTestVMManifest("vm-conform-07", "10.20.9.77")
				vm.SetUID(types.UID("uid-u1"))
				vm.SetGeneration(2)
				syncer.HandleVMUpsert(vm)

				pod1 := makeGenLabeledLauncherPod("pod-1", "uid-pod-1", "vmi-shared", "uid-vmi-1", "vm-conform-07", "2", "Running", "10.20.9.77", &t0)
				syncer.HandlePodUpsert(pod1)
				syncer.HandlePodDelete(pod1)

				syncer.HandlePodUpsert(makeGenLabeledLauncherPod("pod-2", "uid-pod-2", "vmi-other", "uid-vmi-2", "vm-conform-07", "2", "Running", "10.20.9.77", &t0))
				syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-shared", "uid-vmi-3", "vm-conform-07", "uid-u1", "2", "Running", "10.20.9.77", &t0))
				syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-shared", "uid-vmi-3", "vm-conform-07", "uid-u1", "2", "Failed", "10.20.9.77", &t0))
			},
		},
		{
			name:         "pending_vmi_earlier_than_launcher_empty_ip",
			vmName:       "vm-conform-08",
			wantDegraded: false,
			runCallbacks: func(syncer *ClusterSyncer) {
				vm := makeGenerationTestVMManifest("vm-conform-08", "10.20.9.71")
				vm.SetUID(types.UID("uid-u1"))
				vm.SetGeneration(2)
				syncer.HandleVMUpsert(vm)

				syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-1", "uid-vmi-1", "vm-conform-08", "uid-u1", "2", "Running", "10.20.9.71", &t0))
				syncer.HandlePodUpsert(makeGenLabeledLauncherPod("pod-2", "uid-pod-2", "vmi-2", "uid-vmi-2", "vm-conform-08", "2", "Running", "10.20.9.71", &t1))
				syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-1", "uid-vmi-1", "vm-conform-08", "uid-u1", "2", "Failed", "10.20.9.71", &t0))
				syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-2", "uid-vmi-2", "vm-conform-08", "uid-u1", "2", "Pending", "", &t0))
				syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-2", "uid-vmi-2", "vm-conform-08", "uid-u1", "2", "Running", "10.20.9.71", &t0))
			},
		},
		{
			name:         "pending_vmi_earlier_than_launcher_with_ip",
			vmName:       "vm-conform-09",
			wantDegraded: false,
			runCallbacks: func(syncer *ClusterSyncer) {
				vm := makeGenerationTestVMManifest("vm-conform-09", "10.20.9.71")
				vm.SetUID(types.UID("uid-u1"))
				vm.SetGeneration(2)
				syncer.HandleVMUpsert(vm)

				syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-1", "uid-vmi-1", "vm-conform-09", "uid-u1", "2", "Running", "10.20.9.71", &t0))
				syncer.HandlePodUpsert(makeGenLabeledLauncherPod("pod-2", "uid-pod-2", "vmi-2", "uid-vmi-2", "vm-conform-09", "2", "Running", "10.20.9.71", &t1))
				syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-1", "uid-vmi-1", "vm-conform-09", "uid-u1", "2", "Failed", "10.20.9.71", &t0))
				syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-2", "uid-vmi-2", "vm-conform-09", "uid-u1", "2", "Pending", "10.20.9.71", &t0))
				syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-2", "uid-vmi-2", "vm-conform-09", "uid-u1", "2", "Running", "10.20.9.71", &t0))
			},
		},
		{
			name:         "pending_vmi_earlier_than_launcher_foreign_owner",
			vmName:       "vm-conform-10",
			wantDegraded: true,
			runCallbacks: func(syncer *ClusterSyncer) {
				vm := makeGenerationTestVMManifest("vm-conform-10", "10.20.9.71")
				vm.SetUID(types.UID("uid-u1"))
				vm.SetGeneration(2)
				syncer.HandleVMUpsert(vm)

				syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-1", "uid-vmi-1", "vm-conform-10", "uid-u1", "2", "Running", "10.20.9.71", &t0))
				syncer.HandlePodUpsert(makeGenLabeledLauncherPod("pod-2", "uid-pod-2", "vmi-2", "uid-vmi-2", "vm-conform-10", "2", "Running", "10.20.9.71", &t1))
				syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-1", "uid-vmi-1", "vm-conform-10", "uid-u1", "2", "Failed", "10.20.9.71", &t0))
				syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-2", "uid-vmi-2", "vm-conform-10", "uid-u2", "2", "Pending", "", &t0))
			},
		},
		{
			name:         "active_uid_reused_name_cold_historical_vmi_suppressed",
			vmName:       "vm-conform-11",
			wantDegraded: false,
			runCallbacks: func(syncer *ClusterSyncer) {
				vm1 := makeGenerationTestVMManifest("vm-conform-11", "10.20.9.78")
				vm1.SetUID(types.UID("uid-u1"))
				vm1.SetGeneration(1)
				_ = unstructured.SetNestedField(vm1.Object, "uid-vmi-1", "status", "vmiUID")
				_ = unstructured.SetNestedField(vm1.Object, "vmi-shared", "status", "vmiName")
				syncer.HandleVMUpsert(vm1)

				vm2 := makeGenerationTestVMManifest("vm-conform-11", "10.20.9.78")
				vm2.SetUID(types.UID("uid-u1"))
				vm2.SetGeneration(2)
				_ = unstructured.SetNestedField(vm2.Object, "uid-vmi-2", "status", "vmiUID")
				_ = unstructured.SetNestedField(vm2.Object, "vmi-other", "status", "vmiName")
				syncer.HandleVMUpsert(vm2)

				vm3 := makeGenerationTestVMManifest("vm-conform-11", "10.20.9.78")
				vm3.SetUID(types.UID("uid-u1"))
				vm3.SetGeneration(2)
				_ = unstructured.SetNestedField(vm3.Object, "uid-vmi-3", "status", "vmiUID")
				_ = unstructured.SetNestedField(vm3.Object, "vmi-shared", "status", "vmiName")
				syncer.HandleVMUpsert(vm3)

				syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-shared", "uid-vmi-1", "vm-conform-11", "uid-u1", "1", "Failed", "10.20.9.78", &t0))
				syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-other", "uid-vmi-2", "vm-conform-11", "uid-u1", "1", "Failed", "10.20.9.78", &t0))
			},
		},
		{
			name:         "active_uid_reused_name_cold_historical_pod_suppressed",
			vmName:       "vm-conform-12",
			wantDegraded: false,
			runCallbacks: func(syncer *ClusterSyncer) {
				vm1 := makeGenerationTestVMManifest("vm-conform-12", "10.20.9.78")
				vm1.SetUID(types.UID("uid-u1"))
				vm1.SetGeneration(1)
				_ = unstructured.SetNestedField(vm1.Object, "uid-vmi-1", "status", "vmiUID")
				_ = unstructured.SetNestedField(vm1.Object, "vmi-shared", "status", "vmiName")
				syncer.HandleVMUpsert(vm1)

				vm2 := makeGenerationTestVMManifest("vm-conform-12", "10.20.9.78")
				vm2.SetUID(types.UID("uid-u1"))
				vm2.SetGeneration(2)
				_ = unstructured.SetNestedField(vm2.Object, "uid-vmi-2", "status", "vmiUID")
				_ = unstructured.SetNestedField(vm2.Object, "vmi-other", "status", "vmiName")
				syncer.HandleVMUpsert(vm2)

				vm3 := makeGenerationTestVMManifest("vm-conform-12", "10.20.9.78")
				vm3.SetUID(types.UID("uid-u1"))
				vm3.SetGeneration(2)
				_ = unstructured.SetNestedField(vm3.Object, "uid-vmi-3", "status", "vmiUID")
				_ = unstructured.SetNestedField(vm3.Object, "vmi-shared", "status", "vmiName")
				syncer.HandleVMUpsert(vm3)

				syncer.HandlePodUpsert(makeGenLabeledLauncherPod("pod-1", "uid-pod-1", "vmi-shared", "uid-vmi-1", "vm-conform-12", "1", "Failed", "10.20.9.78", &t0))
				syncer.HandlePodUpsert(makeGenLabeledLauncherPod("pod-2", "uid-pod-2", "vmi-other", "uid-vmi-2", "vm-conform-12", "1", "Failed", "10.20.9.78", &t0))
			},
		},
		{
			name:         "active_uid_cold_historical_control_emits_degraded",
			vmName:       "vm-conform-13",
			wantDegraded: true,
			runCallbacks: func(syncer *ClusterSyncer) {
				vm := makeGenerationTestVMManifest("vm-conform-13", "10.20.9.78")
				vm.SetUID(types.UID("uid-u1"))
				vm.SetGeneration(2)
				_ = unstructured.SetNestedField(vm.Object, "uid-vmi-1", "status", "vmiUID")
				_ = unstructured.SetNestedField(vm.Object, "vmi-shared", "status", "vmiName")
				syncer.HandleVMUpsert(vm)

				syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-shared", "uid-vmi-1", "vm-conform-13", "uid-u1", "1", "Failed", "10.20.9.78", &t0))
				syncer.HandlePodUpsert(makeGenLabeledLauncherPod("pod-1", "uid-pod-1", "vmi-shared", "uid-vmi-1", "vm-conform-13", "1", "Failed", "10.20.9.78", &t0))
			},
		},
	} {
		t.Run(sc.name, func(t *testing.T) {
			tracePath := filepath.Join(t.TempDir(), sc.name+".ndjson")
			rec, err := trace.NewFileRecorder(tracePath)
			if err != nil {
				t.Fatalf("NewFileRecorder: %v", err)
			}
			t.Cleanup(func() { _ = rec.Close() })

			store := cache.NewStore(true)
			syncer := NewClusterSyncer(nil, store, "prod-core")
			obs := &recordedInformerObs{}
			syncer.SetBatchObserver(obs)
			syncer.SetInformerTraceRecorder(rec, "prod-core", sc.vmName, t0)
			if err := syncer.RecordInitialInformerState(); err != nil {
				t.Fatalf("RecordInitialInformerState: %v", err)
			}

			sc.runCallbacks(syncer)
			_ = rec.Close()

			if got := hasDegradedFailedObs(obs.snapshot()); got != sc.wantDegraded {
				t.Fatalf("DEGRADED/Failed mismatch: got %v want %v (obs=%+v)", got, sc.wantDegraded, obs.snapshot())
			}
			if sc.wantFatalVM {
				foundFatal := false
				for _, o := range obs.snapshot() {
					if o.Status == arkv1.WorkloadStatus_WORKLOAD_STATUS_DEGRADED && o.StatusDetail == "CrashLoopBackOff" {
						foundFatal = true
						break
					}
				}
				if !foundFatal {
					t.Fatalf("expected DEGRADED/CrashLoopBackOff fatal VM observation, got %+v", obs.snapshot())
				}
			}

			runInformerEverystateConform(t, tracePath)
		})
	}
}

func TestInformerRuntimeNameReuseUIDIsolation(t *testing.T) {
	t0 := time.Date(2026, 12, 8, 3, 0, 0, 0, time.UTC)
	t1 := t0.Add(time.Second)

	rtSeq := &vmRuntimeState{
		vmiSeqByKey:     map[string]uint64{"uid-vmi-new": 5},
		podSeqByVMIName: map[string]uint64{"vmi-shared": 2},
	}
	if got := firstActiveRuntimeSeq(rtSeq, "uid-vmi-new", "vmi-shared", ""); got != 5 {
		t.Fatalf("expected UID-isolated seq 5, got %d", got)
	}
	if got := firstActiveRuntimeSeq(rtSeq, "", "vmi-shared", ""); got != 2 {
		t.Fatalf("expected fallback name seq 2 when vmiKey is empty, got %d", got)
	}

	for _, tc := range []struct {
		name    string
		curName string
	}{
		{name: "same-name-reused", curName: "vmi-shared"},
		{name: "distinct-name-control", curName: "vmi-distinct"},
	} {
		t.Run("vmi-failure/"+tc.name, func(t *testing.T) {
			store := cache.NewStore(true)
			syncer := NewClusterSyncer(nil, store, "prod-core")
			obs := &recordedInformerObs{}
			syncer.SetBatchObserver(obs)

			vm := makeGenerationTestVMManifest("vm-reuse", "10.20.9.77")
			vm.SetUID(types.UID("uid-u1"))
			vm.SetGeneration(2)
			syncer.HandleVMUpsert(vm)

			pod1 := makeGenLabeledLauncherPod("pod-1", "uid-pod-1", "vmi-shared", "uid-vmi-1", "vm-reuse", "2", "Running", "10.20.9.77", &t0)
			syncer.HandlePodUpsert(pod1)
			syncer.HandlePodDelete(pod1)

			pod2 := makeGenLabeledLauncherPod("pod-2", "uid-pod-2", "vmi-other", "uid-vmi-2", "vm-reuse", "2", "Running", "10.20.9.77", &t0)
			syncer.HandlePodUpsert(pod2)

			syncer.HandleVMIUpsert(makeOwnedGenerationVMI(tc.curName, "uid-vmi-3", "vm-reuse", "uid-u1", "2", "Running", "10.20.9.77", &t0))
			syncer.HandleVMIUpsert(makeOwnedGenerationVMI(tc.curName, "uid-vmi-3", "vm-reuse", "uid-u1", "2", "Failed", "10.20.9.77", &t0))

			if !hasDegradedFailedObs(obs.snapshot()) {
				t.Fatalf("%s: expected immediate DEGRADED/Failed without false deferral, got %+v", tc.name, obs.snapshot())
			}
			syncer.mu.Lock()
			pendingCount := 0
			if curRT := syncer.vmRuntime["prod-core/vm-reuse"]; curRT != nil {
				pendingCount = len(curRT.pendingFailures)
			}
			syncer.mu.Unlock()
			if pendingCount != 0 {
				t.Fatalf("%s: expected 0 pendingFailures, got %d", tc.name, pendingCount)
			}
		})
	}

	t.Run("pod-failure/same-name-reused", func(t *testing.T) {
		store := cache.NewStore(true)
		syncer := NewClusterSyncer(nil, store, "prod-core")
		obs := &recordedInformerObs{}
		syncer.SetBatchObserver(obs)

		vm := makeGenerationTestVMManifest("vm-pod-reuse", "10.20.9.78")
		vm.SetUID(types.UID("uid-u1"))
		vm.SetGeneration(2)
		syncer.HandleVMUpsert(vm)

		pod1 := makeGenLabeledLauncherPod("pod-1", "uid-pod-1", "vmi-shared", "uid-vmi-1", "vm-pod-reuse", "2", "Running", "10.20.9.78", &t0)
		syncer.HandlePodUpsert(pod1)
		syncer.HandlePodDelete(pod1)

		pod2 := makeGenLabeledLauncherPod("pod-2", "uid-pod-2", "vmi-other", "uid-vmi-2", "vm-pod-reuse", "2", "Running", "10.20.9.78", &t0)
		syncer.HandlePodUpsert(pod2)

		setOwnedRefs := func(p *unstructured.Unstructured) {
			_ = unstructured.SetNestedSlice(p.Object, []any{
				map[string]any{"kind": "VirtualMachineInstance", "name": "vmi-shared", "uid": "uid-vmi-3"},
				map[string]any{"kind": "VirtualMachine", "name": "vm-pod-reuse", "uid": "uid-u1"},
			}, "metadata", "ownerReferences")
		}
		pod3Run := makeGenLabeledLauncherPod("pod-3", "uid-pod-3", "vmi-shared", "uid-vmi-3", "vm-pod-reuse", "2", "Running", "10.20.9.78", &t0)
		setOwnedRefs(pod3Run)
		syncer.HandlePodUpsert(pod3Run)

		pod3Fail := makeGenLabeledLauncherPod("pod-3", "uid-pod-3", "vmi-shared", "uid-vmi-3", "vm-pod-reuse", "2", "Failed", "10.20.9.78", &t0)
		setOwnedRefs(pod3Fail)
		syncer.HandlePodUpsert(pod3Fail)

		if !hasDegradedFailedObs(obs.snapshot()) {
			t.Fatalf("expected immediate DEGRADED/Failed for reused-name launcher pod, got %+v", obs.snapshot())
		}
		syncer.mu.Lock()
		pendingCount := 0
		if curRT := syncer.vmRuntime["prod-core/vm-pod-reuse"]; curRT != nil {
			pendingCount = len(curRT.pendingFailures)
		}
		syncer.mu.Unlock()
		if pendingCount != 0 {
			t.Fatalf("expected 0 pendingFailures, got %d", pendingCount)
		}
	})

	for _, tc := range []struct {
		name         string
		owner        string
		pendingIP    string
		podTime      time.Time
		wantDegraded bool
	}{
		{name: "confirm-empty-ip", owner: "uid-u1", pendingIP: "", podTime: t0, wantDegraded: false},
		{name: "confirm-pod-ip", owner: "uid-u1", pendingIP: "10.20.9.78", podTime: t0, wantDegraded: false},
		{name: "foreign-owner-flushes", owner: "foreign-owner", pendingIP: "", podTime: t0, wantDegraded: true},
		{name: "split-ts-confirm-empty-ip", owner: "uid-u1", pendingIP: "", podTime: t1, wantDegraded: false},
		{name: "split-ts-confirm-pod-ip", owner: "uid-u1", pendingIP: "10.20.9.78", podTime: t1, wantDegraded: false},
		{name: "split-ts-foreign-owner-flushes", owner: "foreign-owner", pendingIP: "", podTime: t1, wantDegraded: true},
	} {
		t.Run("pending-vmi/"+tc.name, func(t *testing.T) {
			store := cache.NewStore(true)
			syncer := NewClusterSyncer(nil, store, "prod-core")
			obs := &recordedInformerObs{}
			syncer.SetBatchObserver(obs)

			vm := makeGenerationTestVMManifest("vm-pending-own", "10.20.9.78")
			vm.SetUID(types.UID("uid-u1"))
			vm.SetGeneration(2)
			syncer.HandleVMUpsert(vm)

			syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-1", "uid-vmi-1", "vm-pending-own", "uid-u1", "2", "Running", "10.20.9.78", &t0))
			syncer.HandlePodUpsert(makeGenLabeledLauncherPod("pod-2", "uid-pod-2", "vmi-2", "uid-vmi-2", "vm-pending-own", "2", "Running", "10.20.9.78", &tc.podTime))
			syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-1", "uid-vmi-1", "vm-pending-own", "uid-u1", "2", "Failed", "10.20.9.78", &t0))

			if hasDegradedFailedObs(obs.snapshot()) {
				t.Fatalf("expected initial deferral before Pending parent VMI arrived, got %+v", obs.snapshot())
			}

			syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-2", "uid-vmi-2", "vm-pending-own", tc.owner, "2", "Pending", tc.pendingIP, &t0))
			if got := hasDegradedFailedObs(obs.snapshot()); got != tc.wantDegraded {
				t.Fatalf("%s: DEGRADED/Failed mismatch: got %v want %v (obs=%+v)", tc.name, got, tc.wantDegraded, obs.snapshot())
			}

			syncer.mu.Lock()
			pendingCount := 0
			if curRT := syncer.vmRuntime["prod-core/vm-pending-own"]; curRT != nil {
				pendingCount = len(curRT.pendingFailures)
			}
			syncer.mu.Unlock()
			if pendingCount != 0 {
				t.Fatalf("%s: expected pendingFailures cleared after Pending VMI, got %d", tc.name, pendingCount)
			}
		})
	}

	t.Run("stale-active-vmi-name-isolated-by-uid", func(t *testing.T) {
		store := cache.NewStore(true)
		syncer := NewClusterSyncer(nil, store, "prod-core")
		obs := &recordedInformerObs{}
		syncer.SetBatchObserver(obs)

		vm1 := makeGenerationTestVMManifest("vm-stale-same", "10.20.9.79")
		vm1.SetUID(types.UID("uid-u1"))
		vm1.SetGeneration(1)
		_ = unstructured.SetNestedField(vm1.Object, "uid-vmi-1", "status", "vmiUID")
		_ = unstructured.SetNestedField(vm1.Object, "vm-same", "status", "vmiName")
		syncer.HandleVMUpsert(vm1)

		syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vm-same", "uid-vmi-1", "vm-stale-same", "uid-u1", "1", "Running", "10.20.9.79", &t0))

		vm2 := makeGenerationTestVMManifest("vm-stale-same", "10.20.9.79")
		vm2.SetUID(types.UID("uid-u1"))
		vm2.SetGeneration(2)
		syncer.HandleVMUpsert(vm2)

		syncer.HandlePodUpsert(makeGenLabeledLauncherPod("pod-2", "uid-pod-2", "vm-same", "uid-vmi-2", "vm-stale-same", "2", "Running", "10.20.9.79", &t0))
		syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vm-same", "uid-vmi-1", "vm-stale-same", "uid-u1", "1", "Failed", "10.20.9.79", &t0))

		if hasDegradedFailedObs(obs.snapshot()) {
			t.Fatalf("expected same-name new-UID candidate launcher pod to defer failure despite stale previous UID, got %+v", obs.snapshot())
		}
		syncer.mu.Lock()
		pendingCount := 0
		if curRT := syncer.vmRuntime["prod-core/vm-stale-same"]; curRT != nil {
			pendingCount = len(curRT.pendingFailures)
		}
		syncer.mu.Unlock()
		if pendingCount != 1 {
			t.Fatalf("expected 1 deferred failure while same-name replacement VMI pending, got %d", pendingCount)
		}

		syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vm-same", "uid-vmi-2", "vm-stale-same", "uid-u1", "2", "Running", "10.20.9.79", &t0))
		if hasDegradedFailedObs(obs.snapshot()) {
			t.Fatalf("expected no DEGRADED/Failed once same-name new-UID replacement VMI confirmed, got %+v", obs.snapshot())
		}
		syncer.mu.Lock()
		pendingCount = 0
		if curRT := syncer.vmRuntime["prod-core/vm-stale-same"]; curRT != nil {
			pendingCount = len(curRT.pendingFailures)
		}
		syncer.mu.Unlock()
		if pendingCount != 0 {
			t.Fatalf("expected pendingFailures cleared after confirmation, got %d", pendingCount)
		}
	})
}

func TestInformerColdHistoricalActiveUIDIsolation(t *testing.T) {
	t0 := time.Date(2026, 12, 8, 4, 0, 0, 0, time.UTC)

	for _, eventKind := range []string{"vmi", "pod"} {
		for _, tc := range []struct {
			name         string
			activeUID    string
			activeName   string
			failUID      string
			failName     string
			wantDegraded bool
		}{
			{
				name:         "same-name-older-uid-suppressed",
				activeUID:    "uid-vmi-3",
				activeName:   "vmi-shared",
				failUID:      "uid-vmi-1",
				failName:     "vmi-shared",
				wantDegraded: false,
			},
			{
				name:         "distinct-name-older-uid-suppressed",
				activeUID:    "uid-vmi-3",
				activeName:   "vmi-shared",
				failUID:      "uid-vmi-2",
				failName:     "vmi-other",
				wantDegraded: false,
			},
			{
				name:         "active-uid-emits-degraded",
				activeUID:    "uid-vmi-1",
				activeName:   "vmi-shared",
				failUID:      "uid-vmi-1",
				failName:     "vmi-shared",
				wantDegraded: true,
			},
			{
				name:         "uidless-name-fallback-emits-degraded",
				activeUID:    "",
				activeName:   "vmi-shared",
				failUID:      "",
				failName:     "vmi-shared",
				wantDegraded: true,
			},
		} {
			t.Run(eventKind+"/"+tc.name, func(t *testing.T) {
				store := cache.NewStore(true)
				syncer := NewClusterSyncer(nil, store, "prod-core")
				obs := &recordedInformerObs{}
				syncer.SetBatchObserver(obs)

				vm := makeGenerationTestVMManifest("vm-cold-uid", "10.20.9.80")
				vm.SetUID(types.UID("uid-u1"))
				vm.SetGeneration(2)
				if tc.activeUID != "" {
					_ = unstructured.SetNestedField(vm.Object, tc.activeUID, "status", "vmiUID")
				}
				if tc.activeName != "" {
					_ = unstructured.SetNestedField(vm.Object, tc.activeName, "status", "vmiName")
				}
				syncer.HandleVMUpsert(vm)

				if eventKind == "vmi" {
					syncer.HandleVMIUpsert(makeOwnedGenerationVMI(tc.failName, tc.failUID, "vm-cold-uid", "uid-u1", "1", "Failed", "10.20.9.80", &t0))
				} else {
					syncer.HandlePodUpsert(makeGenLabeledLauncherPod("pod-cold", "uid-pod-cold", tc.failName, tc.failUID, "vm-cold-uid", "1", "Failed", "10.20.9.80", &t0))
				}

				if got := hasDegradedFailedObs(obs.snapshot()); got != tc.wantDegraded {
					t.Fatalf("%s/%s: DEGRADED/Failed mismatch: got %v want %v (obs=%+v)", eventKind, tc.name, got, tc.wantDegraded, obs.snapshot())
				}
			})
		}
	}
}
