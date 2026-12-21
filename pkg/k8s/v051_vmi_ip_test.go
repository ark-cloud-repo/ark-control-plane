package k8s

import (
	"context"
	"errors"
	"testing"

	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	fakediscovery "k8s.io/client-go/discovery/fake"
	k8stesting "k8s.io/client-go/testing"
)

func TestVMIHydratesReassignsAndProtectsStaticCommit(t *testing.T) {
	store := cache.NewStore(true)
	store.UpsertWorkload(&arkv1.Workload{
		Id:       "vm-ipam",
		TenantId: cache.DefaultTenant,
		Name:     "vm-ipam",
		Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_VM,
		Revision: &arkv1.RevisionRef{Id: "rev-1"},
		Spec: &arkv1.WorkloadSpec{
			Vcpu:      1,
			MemoryMib: 512,
			Nics:      []*arkv1.NetworkAttachment{{NicName: "eth0", SubnetId: "test"}},
		},
	})

	syncer := NewClusterSyncer(nil, store, cache.DefaultTenant)
	makeVMI := func(ownerUID, ip, node string) *unstructured.Unstructured {
		return &unstructured.Unstructured{
			Object: map[string]any{
				"apiVersion": "kubevirt.io/v1",
				"kind":       "VirtualMachineInstance",
				"metadata": map[string]any{
					"name":      "vm-ipam",
					"namespace": cache.DefaultTenant,
					"uid":       "vmi-uid-1",
					"ownerReferences": []any{
						map[string]any{"kind": "VirtualMachine", "name": "vm-ipam", "uid": ownerUID},
					},
				},
				"status": map[string]any{
					"phase":    "Running",
					"nodeName": node,
					"interfaces": []any{
						map[string]any{"name": "default", "ipAddress": ip},
					},
				},
			},
		}
	}
	vm := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "kubevirt.io/v1",
			"kind":       "VirtualMachine",
			"metadata": map[string]any{
				"name":      "vm-ipam",
				"namespace": cache.DefaultTenant,
				"uid":       "vm-uid-1",
				"labels": map[string]any{
					"ark.cloud/tenant": cache.DefaultTenant,
				},
			},
			"spec": map[string]any{
				"template": map[string]any{
					"spec": map[string]any{
						"domain": map[string]any{
							"cpu":    map[string]any{"cores": int64(1)},
							"memory": map[string]any{"guest": "512Mi"},
						},
					},
				},
			},
			"status": map[string]any{
				"printableStatus": "Running",
			},
		},
	}

	syncer.HandleVMUpsert(vm)
	syncer.HandleVMIUpsert(makeVMI("vm-uid-1", "10.20.4.7", "ark-lab-01"))

	w, ok := store.GetWorkload(cache.DefaultTenant, "vm-ipam")
	if !ok {
		t.Fatal("expected vm-ipam in store")
	}
	if w.NodeName != "ark-lab-01" || w.Spec.Nics[0].IpAddress != "10.20.4.7" {
		t.Fatalf("expected live IP 10.20.4.7 on ark-lab-01, got node=%q nics=%+v", w.NodeName, w.Spec.Nics)
	}
	raw, _ := store.GetWorkloadRaw(cache.DefaultTenant, "vm-ipam")
	if raw.Spec.Nics[0].IpAddress != "" {
		t.Fatalf("expected raw spec IP untouched, got %q", raw.Spec.Nics[0].IpAddress)
	}

	syncer.HandleVMIUpsert(makeVMI("vm-uid-1", "10.20.4.9", "ark-lab-02"))
	wReassigned, _ := store.GetWorkload(cache.DefaultTenant, "vm-ipam")
	if wReassigned.NodeName != "ark-lab-02" || wReassigned.Spec.Nics[0].IpAddress != "10.20.4.9" {
		t.Fatalf("expected reassigned IP 10.20.4.9 on ark-lab-02, got node=%q nics=%+v", wReassigned.NodeName, wReassigned.Spec.Nics)
	}

	syncer.HandleVMIUpsert(makeVMI("vm-uid-stale", "10.99.99.99", "stale-node"))
	wAfterStaleOwner, _ := store.GetWorkload(cache.DefaultTenant, "vm-ipam")
	if wAfterStaleOwner.NodeName != "ark-lab-02" || wAfterStaleOwner.Spec.Nics[0].IpAddress != "10.20.4.9" {
		t.Fatalf("stale ownerVMUID overwrote store runtime: node=%q nics=%+v", wAfterStaleOwner.NodeName, wAfterStaleOwner.Spec.Nics)
	}

	syncer.HandleVMUpsert(vm)
	wAfterVM, _ := store.GetWorkload(cache.DefaultTenant, "vm-ipam")
	if wAfterVM.NodeName != "ark-lab-02" || wAfterVM.Spec.Nics[0].IpAddress != "10.20.4.9" {
		t.Fatalf("onVMUpsert wiped runtime fields: node=%q nics=%+v", wAfterVM.NodeName, wAfterVM.Spec.Nics)
	}

	store.UpsertWorkload(&arkv1.Workload{
		Id:       "vm-ipam",
		TenantId: cache.DefaultTenant,
		Name:     "vm-ipam",
		Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_VM,
		Revision: &arkv1.RevisionRef{Id: "rev-static"},
		Spec: &arkv1.WorkloadSpec{
			Vcpu:      1,
			MemoryMib: 512,
			Nics:      []*arkv1.NetworkAttachment{{NicName: "eth0", SubnetId: "test", IpAddress: "10.20.4.50"}},
		},
	})
	syncer.HandleVMIUpsert(makeVMI("vm-uid-1", "10.20.4.9", "ark-lab-03"))
	wStatic, _ := store.GetWorkload(cache.DefaultTenant, "vm-ipam")
	if wStatic.Revision.GetId() != "rev-static" || wStatic.Spec.Nics[0].IpAddress != "10.20.4.50" {
		t.Fatalf("late VMI overwrote committed static IP or revision: rev=%q nics=%+v", wStatic.Revision.GetId(), wStatic.Spec.Nics)
	}
	if wStatic.NodeName != "ark-lab-03" {
		t.Fatalf("expected runtime NodeName updated to ark-lab-03, got %q", wStatic.NodeName)
	}

	syncer.HandleVMIDelete(makeVMI("vm-uid-1", "10.20.4.9", "ark-lab-03"))
	store.UpsertWorkload(&arkv1.Workload{
		Id:       "vm-ipam",
		TenantId: cache.DefaultTenant,
		Name:     "vm-ipam",
		Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_VM,
		Revision: &arkv1.RevisionRef{Id: "rev-auto-again"},
		Spec: &arkv1.WorkloadSpec{
			Vcpu:      1,
			MemoryMib: 512,
			Nics:      []*arkv1.NetworkAttachment{{NicName: "eth0", SubnetId: "test"}},
		},
	})
	wAfterDel, _ := store.GetWorkload(cache.DefaultTenant, "vm-ipam")
	if wAfterDel.Spec.Nics[0].IpAddress != "" {
		t.Fatalf("expected runtime IP cleared after VMI delete, got %q", wAfterDel.Spec.Nics[0].IpAddress)
	}
}

type stubDiscoveryError struct {
	*fakediscovery.FakeDiscovery
	err error
}

func (d *stubDiscoveryError) ServerResourcesForGroupVersion(groupVersion string) (*metav1.APIResourceList, error) {
	if d.err != nil {
		return nil, d.err
	}
	return d.FakeDiscovery.ServerResourcesForGroupVersion(groupVersion)
}

func TestFaasDiscoveryTransientErrorDoesNotStopInformer(t *testing.T) {
	scheme := runtime.NewScheme()
	dyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(scheme, map[schema.GroupVersionResource]string{
		gvrArkFunction: "ArkFunctionList",
	})
	baseDisc := &fakediscovery.FakeDiscovery{Fake: &k8stesting.Fake{}}
	baseDisc.Resources = []*metav1.APIResourceList{{
		GroupVersion: "faas.ark.cloudos.io/v1alpha1",
		APIResources: []metav1.APIResource{{Name: "arkfunctions", Namespaced: true, Kind: "ArkFunction"}},
	}}
	disc := &stubDiscoveryError{FakeDiscovery: baseDisc}
	syncer := NewClusterSyncerWithFluxNamespace(dyn, disc, cache.NewStore(true), metav1.NamespaceAll, DefaultFluxNamespace)
	obs := &spyFaasObserver{reconciled: []*arkv1.FaasFunction{{Name: "fn-a"}}}
	syncer.SetFaasRuntimeObserver(obs)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	syncer.reconcileFaasInformer(ctx)
	if syncer.faasFactory == nil {
		t.Fatal("expected faasFactory started")
	}
	syncedLen := len(syncer.synced)

	disc.err = errors.New("temporary apiserver timeout")
	syncer.reconcileFaasInformer(ctx)
	if syncer.faasFactory == nil {
		t.Fatal("transient discovery error must not stop active faas informer")
	}

	disc.err = apierrors.NewNotFound(schema.GroupResource{Group: "faas.ark.cloudos.io", Resource: "arkfunctions"}, "")
	syncer.reconcileFaasInformer(ctx)
	if syncer.faasFactory != nil {
		t.Fatal("confirmed NotFound must stop active faas informer")
	}
	if obs.reconciled != nil {
		t.Fatalf("expected ReconcileArkFunctions(nil) on CRD removal, got %+v", obs.reconciled)
	}

	disc.err = nil
	syncer.reconcileFaasInformer(ctx)
	if syncer.faasFactory == nil {
		t.Fatal("expected faasFactory restarted when CRD reappears")
	}
	if len(syncer.synced) != syncedLen {
		t.Fatalf("expected global synced slice not to grow on dynamic faas restart, before=%d after=%d", syncedLen, len(syncer.synced))
	}
}
