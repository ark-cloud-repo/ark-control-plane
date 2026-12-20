package k8s

import (
	"testing"

	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

func TestVMIHydratesIPAMAutoVMAndSurvivesVMUpsert(t *testing.T) {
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
	vmi := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "kubevirt.io/v1",
			"kind":       "VirtualMachineInstance",
			"metadata": map[string]any{
				"name":      "vm-ipam",
				"namespace": cache.DefaultTenant,
				"uid":       "vmi-uid-1",
			},
			"status": map[string]any{
				"phase":    "Running",
				"nodeName": "ark-lab-01",
				"interfaces": []any{
					map[string]any{"name": "default", "ipAddress": "10.20.4.7"},
				},
			},
		},
	}
	syncer.HandleVMIUpsert(vmi)

	w, ok := store.GetWorkload(cache.DefaultTenant, "vm-ipam")
	if !ok {
		t.Fatal("expected vm-ipam in store")
	}
	if w.NodeName != "ark-lab-01" {
		t.Fatalf("expected NodeName ark-lab-01, got %q", w.NodeName)
	}
	if len(w.Spec.Nics) == 0 || w.Spec.Nics[0].IpAddress != "10.20.4.7" {
		t.Fatalf("expected live IP 10.20.4.7 populated on eth0, got %+v", w.Spec.Nics)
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

	w2, _ := store.GetWorkload(cache.DefaultTenant, "vm-ipam")
	if w2.NodeName != "ark-lab-01" {
		t.Fatalf("onVMUpsert wiped NodeName: got %q", w2.NodeName)
	}
	if len(w2.Spec.Nics) == 0 || w2.Spec.Nics[0].IpAddress != "10.20.4.7" {
		t.Fatalf("onVMUpsert wiped live IP: got %+v", w2.Spec.Nics)
	}
}
