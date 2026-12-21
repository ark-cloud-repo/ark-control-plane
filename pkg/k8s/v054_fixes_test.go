package k8s

import (
	"context"
	"testing"
	"time"

	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	"github.com/ark-cloud-os/ark-control-plane/pkg/watchdog"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

type recordingBatchObs struct {
	observed int
}

func (r *recordingBatchObs) OnWorkloadObserved(_ context.Context, _ watchdog.WorkloadObservation) {
	r.observed++
}

func (r *recordingBatchObs) OnWorkloadDeleted(_ context.Context, _, _, _ string, _ arkv1.ResourceKind) {
}

func (r *recordingBatchObs) OnFluxKustomizationObserved(_ context.Context, _ watchdog.FluxReconcileObservation) {
}

func (r *recordingBatchObs) OnRuntimeSyncComplete(_ context.Context) {}

func (r *recordingBatchObs) IsIPHeldByActiveBatch(_ string) bool { return false }

func TestHandleVMUpsertPrePruneGuardBlocksResurrectionAndRecovers(t *testing.T) {
	store := cache.NewStore(true)
	syncer := NewClusterSyncer(nil, store, cache.DefaultTenant)
	obs := &recordingBatchObs{}
	syncer.SetBatchObserver(obs)

	oldCreated := metav1.NewTime(time.Now().UTC().Add(-10 * time.Second))
	vm := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "kubevirt.io/v1",
			"kind":       "VirtualMachine",
			"metadata": map[string]any{
				"name":      "vm-preprune",
				"namespace": cache.DefaultTenant,
				"labels":    map[string]any{"ark.cloud/tenant": cache.DefaultTenant},
			},
			"spec": map[string]any{},
			"status": map[string]any{
				"printableStatus": "Running",
			},
		},
	}
	vm.SetCreationTimestamp(oldCreated)

	store.UpsertWorkload(&arkv1.Workload{
		Id:       "vm-preprune",
		TenantId: cache.DefaultTenant,
		Name:     "vm-preprune",
		Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_VM,
	})
	if !store.MarkWorkloadDeleting(cache.DefaultTenant, "vm-preprune", "vm-preprune") {
		t.Fatal("expected MarkWorkloadDeleting to remove existing workload")
	}

	syncer.HandleVMUpsert(vm)
	if _, exists := store.GetWorkload(cache.DefaultTenant, "vm-preprune"); exists {
		t.Fatal("pre-prune VM upsert resurrected deleted workload")
	}
	if obs.observed != 0 {
		t.Fatalf("expected no fatal/runtime observation for pre-prune deleting VM, got %d", obs.observed)
	}

	syncer.onVMDelete(vm)
	if store.IsWorkloadDeleting(cache.DefaultTenant, "vm-preprune", oldCreated.Time) {
		t.Fatal("expected onVMDelete to clear deleting guard")
	}
	syncer.HandleVMUpsert(vm)
	if _, exists := store.GetWorkload(cache.DefaultTenant, "vm-preprune"); !exists {
		t.Fatal("expected VM upsert after onVMDelete to succeed")
	}

	if !store.MarkWorkloadDeleting(cache.DefaultTenant, "vm-preprune", "vm-preprune") {
		t.Fatal("expected second MarkWorkloadDeleting to remove workload")
	}
	recreated := vm.DeepCopy()
	recreated.SetCreationTimestamp(metav1.NewTime(time.Now().UTC().Add(2 * time.Second)))
	syncer.HandleVMUpsert(recreated)
	if _, exists := store.GetWorkload(cache.DefaultTenant, "vm-preprune"); !exists {
		t.Fatal("expected newer recreated VM timestamp to clear deleting guard and insert")
	}

	if !store.MarkWorkloadDeleting(cache.DefaultTenant, "vm-preprune", "vm-preprune") {
		t.Fatal("expected third MarkWorkloadDeleting to remove workload")
	}
	store.UpsertWorkload(&arkv1.Workload{
		Id:       "vm-preprune",
		TenantId: cache.DefaultTenant,
		Name:     "vm-preprune",
		Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_VM,
	})
	if _, exists := store.GetWorkload(cache.DefaultTenant, "vm-preprune"); !exists {
		t.Fatal("expected authoritative Git UpsertWorkload to clear deleting guard")
	}
}

func TestHandlePodUpsertPrePruneGuardBlocksResurrection(t *testing.T) {
	store := cache.NewStore(true)
	syncer := NewClusterSyncer(nil, store, cache.DefaultTenant)

	oldCreated := metav1.NewTime(time.Now().UTC().Add(-10 * time.Second))
	pod := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "v1",
			"kind":       "Pod",
			"metadata": map[string]any{
				"name":      "pod-preprune",
				"namespace": cache.DefaultTenant,
				"labels":    map[string]any{"ark.cloud/tenant": cache.DefaultTenant},
			},
			"spec": map[string]any{
				"containers": []any{map[string]any{"name": "app", "image": "busybox:1.36"}},
			},
			"status": map[string]any{"phase": "Running"},
		},
	}
	pod.SetCreationTimestamp(oldCreated)

	store.UpsertWorkload(&arkv1.Workload{
		Id:       "pod-preprune",
		TenantId: cache.DefaultTenant,
		Name:     "pod-preprune",
		Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_POD,
	})
	store.MarkWorkloadDeleting(cache.DefaultTenant, "pod-preprune", "pod-preprune")

	syncer.onPodUpsert(pod)
	if _, exists := store.GetWorkload(cache.DefaultTenant, "pod-preprune"); exists {
		t.Fatal("pre-prune Pod upsert resurrected deleted workload")
	}

	syncer.onPodDelete(pod)
	syncer.onPodUpsert(pod)
	if _, exists := store.GetWorkload(cache.DefaultTenant, "pod-preprune"); !exists {
		t.Fatal("expected Pod upsert after onPodDelete to succeed")
	}
}
