package k8s

import (
	"context"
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
