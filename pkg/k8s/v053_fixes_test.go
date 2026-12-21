package k8s

import (
	"testing"
	"time"

	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

func TestHandleVMUpsertIgnoresDeletionTimestamp(t *testing.T) {
	store := cache.NewStore(true)
	syncer := NewClusterSyncer(nil, store, cache.DefaultTenant)
	now := metav1.NewTime(time.Now().UTC())
	vm := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "kubevirt.io/v1",
			"kind":       "VirtualMachine",
			"metadata": map[string]any{
				"name":      "vm-terminating",
				"namespace": cache.DefaultTenant,
				"labels":    map[string]any{"ark.cloud/tenant": cache.DefaultTenant},
			},
			"spec": map[string]any{},
		},
	}
	vm.SetDeletionTimestamp(&now)
	syncer.HandleVMUpsert(vm)

	if _, exists := store.GetWorkload(cache.DefaultTenant, "vm-terminating"); exists {
		t.Fatal("terminating VirtualMachine with DeletionTimestamp was re-inserted into store")
	}
}

func TestHandleNodeUpsertHonorsRolesAnnotationAndUpdateSeq(t *testing.T) {
	store := cache.NewStore(true)
	syncer := NewClusterSyncer(nil, store, cache.DefaultTenant)

	nodeWithAnn := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "v1",
			"kind":       "Node",
			"metadata": map[string]any{
				"name": "ark-lab-01",
				"labels": map[string]any{
					"node-role.kubernetes.io/control-plane": "",
					"node-role.cloudos.io/network-gw":       "true",
					"node-role.cloudos.io/storage":          "true",
					"node-role.cloudos.io/compute":          "true",
				},
				"annotations": map[string]any{
					"ark.cloud/roles":      `["CONTROLLER","STORAGE","COMPUTE"]`,
					"ark.cloud/update-seq": "2",
				},
			},
			"status": map[string]any{
				"conditions": []any{map[string]any{"type": "Ready", "status": "True"}},
				"capacity":   map[string]any{"cpu": "4", "memory": "8192Mi"},
			},
		},
	}
	syncer.onNodeUpsert(nodeWithAnn)

	got, ok := store.GetNode("ark-lab-01")
	if !ok {
		t.Fatal("ark-lab-01 missing from store")
	}
	for _, r := range got.Roles {
		if r == arkv1.NodeRole_NODE_ROLE_NETWORK_GW {
			t.Fatalf("expected ark.cloud/roles to override legacy label, got %v", got.Roles)
		}
	}

	staleNode := nodeWithAnn.DeepCopy()
	staleNode.SetAnnotations(nil)
	syncer.onNodeUpsert(staleNode)

	afterStale, _ := store.GetNode("ark-lab-01")
	for _, r := range afterStale.Roles {
		if r == arkv1.NodeRole_NODE_ROLE_NETWORK_GW {
			t.Fatalf("stale node event without update-seq reverted roles: %v", afterStale.Roles)
		}
	}
}
