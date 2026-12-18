package k8s

import (
	"testing"

	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

func TestOnSubnetUpsertSyncRequiresReadyAndExistingParentVpc(t *testing.T) {
	store := cache.NewStore(true)
	syncer := NewClusterSyncer(nil, store, "")

	broken := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "kubeovn.io/v1",
		"kind":       "Subnet",
		"metadata": map[string]any{
			"name":        "test",
			"annotations": map[string]any{"ark.cloud/tenant": "prod-core"},
		},
		"spec": map[string]any{
			"vpc":       "vpc-prod",
			"cidrBlock": "10.20.4.0/24",
		},
		"status": map[string]any{
			"conditions": []any{
				map[string]any{"type": "Ready", "status": "True"},
			},
		},
	}}
	syncer.onSubnetUpsert(broken)
	sub, ok := store.GetSubnet("prod-core", "test")
	if !ok {
		t.Fatalf("expected broken subnet to be stored")
	}
	if sub.Synced {
		t.Fatalf("expected subnet referencing missing vpc-prod to have Synced=false")
	}

	unreadyOvn := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "kubeovn.io/v1",
		"kind":       "Subnet",
		"metadata": map[string]any{
			"name":        "sub-unready",
			"annotations": map[string]any{"ark.cloud/tenant": "prod-core"},
		},
		"spec": map[string]any{
			"vpc":       "ovn-cluster",
			"cidrBlock": "10.20.5.0/24",
		},
		"status": map[string]any{
			"conditions": []any{
				map[string]any{"type": "Ready", "status": "False"},
			},
		},
	}}
	syncer.onSubnetUpsert(unreadyOvn)
	subUnready, _ := store.GetSubnet("prod-core", "sub-unready")
	if subUnready.Synced {
		t.Fatalf("expected Ready=False subnet to have Synced=false")
	}

	readyMissingCond := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "kubeovn.io/v1",
		"kind":       "Subnet",
		"metadata": map[string]any{
			"name":        "sub-nocond",
			"annotations": map[string]any{"ark.cloud/tenant": "prod-core"},
		},
		"spec": map[string]any{
			"vpc":       "ovn-cluster",
			"cidrBlock": "10.20.6.0/24",
		},
	}}
	syncer.onSubnetUpsert(readyMissingCond)
	subNoCond, _ := store.GetSubnet("prod-core", "sub-nocond")
	if subNoCond.Synced {
		t.Fatalf("expected subnet without Ready=True condition to have Synced=false")
	}

	readyOvn := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "kubeovn.io/v1",
		"kind":       "Subnet",
		"metadata": map[string]any{
			"name":        "sub-shared-ok",
			"annotations": map[string]any{"ark.cloud/tenant": "prod-core"},
		},
		"spec": map[string]any{
			"vpc":       "ovn-cluster",
			"cidrBlock": "10.20.7.0/24",
		},
		"status": map[string]any{
			"conditions": []any{
				map[string]any{"type": "Ready", "status": "True"},
			},
		},
	}}
	syncer.onSubnetUpsert(readyOvn)
	subOvn, _ := store.GetSubnet("prod-core", "sub-shared-ok")
	if !subOvn.Synced {
		t.Fatalf("expected ovn-cluster subnet with Ready=True to have Synced=true")
	}

	orderedSub := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "kubeovn.io/v1",
		"kind":       "Subnet",
		"metadata": map[string]any{
			"name":        "sub-ordered",
			"annotations": map[string]any{"ark.cloud/tenant": "prod-core"},
		},
		"spec": map[string]any{
			"vpc":       "vpc-ordered",
			"cidrBlock": "10.30.1.0/24",
		},
		"status": map[string]any{
			"conditions": []any{
				map[string]any{"type": "Ready", "status": "True"},
			},
		},
	}}
	syncer.onSubnetUpsert(orderedSub)
	if beforeVpc, _ := store.GetSubnet("prod-core", "sub-ordered"); beforeVpc.Synced {
		t.Fatalf("expected subnet arriving before parent VPC to initially have Synced=false")
	}

	parentVpc := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "kubeovn.io/v1",
		"kind":       "Vpc",
		"metadata": map[string]any{
			"name":        "vpc-ordered",
			"annotations": map[string]any{"ark.cloud/tenant": "prod-core"},
		},
		"spec": map[string]any{"cidr_block": "10.30.0.0/16"},
	}}
	syncer.onVpcUpsert(parentVpc)
	if afterVpc, _ := store.GetSubnet("prod-core", "sub-ordered"); !afterVpc.Synced {
		t.Fatalf("expected subnet to converge to Synced=true after parent VPC upsert")
	}

	syncer.onVpcDelete(parentVpc)
	if afterDel, _ := store.GetSubnet("prod-core", "sub-ordered"); afterDel.Synced {
		t.Fatalf("expected subnet to revert to Synced=false after parent VPC delete")
	}
}
