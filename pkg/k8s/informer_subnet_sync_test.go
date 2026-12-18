package k8s

import (
	"sync"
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

func TestOnVpcUpsertDoesNotResurrectOrOverwriteConcurrentSubnetChanges(t *testing.T) {
	store := cache.NewStore(true)
	syncer := NewClusterSyncer(nil, store, "")

	subDel := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "kubeovn.io/v1",
		"kind":       "Subnet",
		"metadata": map[string]any{
			"name":        "sub-interleave-del",
			"annotations": map[string]any{"ark.cloud/tenant": "prod-core"},
		},
		"spec": map[string]any{
			"vpc":       "vpc-race",
			"cidrBlock": "10.40.1.0/24",
		},
		"status": map[string]any{
			"conditions": []any{
				map[string]any{"type": "Ready", "status": "True"},
			},
		},
	}}
	syncer.onSubnetUpsert(subDel)

	hookCalled := false
	syncer.mu.Lock()
	syncer.afterSubnetListHook = func() {
		if !hookCalled {
			hookCalled = true
			store.DeleteSubnet("sub-interleave-del")
		}
	}
	syncer.mu.Unlock()

	vpcRace := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "kubeovn.io/v1",
		"kind":       "Vpc",
		"metadata": map[string]any{
			"name":        "vpc-race",
			"annotations": map[string]any{"ark.cloud/tenant": "prod-core"},
		},
		"spec": map[string]any{"cidr_block": "10.40.0.0/16"},
	}}
	syncer.onVpcUpsert(vpcRace)
	if _, ok := store.GetSubnet("prod-core", "sub-interleave-del"); ok {
		t.Fatalf("deleted subnet must not be resurrected by interleaved recomputeSubnetsForVpcLocked")
	}

	subMod := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "kubeovn.io/v1",
		"kind":       "Subnet",
		"metadata": map[string]any{
			"name":        "sub-interleave-mod",
			"annotations": map[string]any{"ark.cloud/tenant": "prod-core"},
		},
		"spec": map[string]any{
			"vpc":       "vpc-race-2",
			"cidrBlock": "10.41.1.0/24",
		},
		"status": map[string]any{
			"conditions": []any{
				map[string]any{"type": "Ready", "status": "True"},
			},
		},
	}}
	syncer.onSubnetUpsert(subMod)

	modHookCalled := false
	syncer.mu.Lock()
	syncer.afterSubnetListHook = func() {
		if !modHookCalled {
			modHookCalled = true
			cur, ok := store.GetSubnet("prod-core", "sub-interleave-mod")
			if ok {
				cur.VpcId = "vpc-moved"
				cur.Synced = false
				store.UpsertSubnet(cur)
			}
		}
	}
	syncer.mu.Unlock()

	vpcRace2 := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "kubeovn.io/v1",
		"kind":       "Vpc",
		"metadata": map[string]any{
			"name":        "vpc-race-2",
			"annotations": map[string]any{"ark.cloud/tenant": "prod-core"},
		},
		"spec": map[string]any{"cidr_block": "10.41.0.0/16"},
	}}
	syncer.onVpcUpsert(vpcRace2)
	gotMod, ok := store.GetSubnet("prod-core", "sub-interleave-mod")
	if !ok {
		t.Fatalf("expected sub-interleave-mod to exist")
	}
	if gotMod.VpcId != "vpc-moved" || gotMod.Synced {
		t.Fatalf("expected newer VpcId=vpc-moved and Synced=false to be preserved, got VpcId=%s Synced=%v", gotMod.VpcId, gotMod.Synced)
	}
}

func TestConcurrentVpcAndSubnetInformerCallbacksConverge(t *testing.T) {
	store := cache.NewStore(true)
	syncer := NewClusterSyncer(nil, store, "")

	vpcObj := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "kubeovn.io/v1",
		"kind":       "Vpc",
		"metadata": map[string]any{
			"name":        "vpc-conc",
			"annotations": map[string]any{"ark.cloud/tenant": "prod-core"},
		},
		"spec": map[string]any{"cidr_block": "10.42.0.0/16"},
	}}
	subObj := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "kubeovn.io/v1",
		"kind":       "Subnet",
		"metadata": map[string]any{
			"name":        "sub-conc",
			"annotations": map[string]any{"ark.cloud/tenant": "prod-core"},
		},
		"spec": map[string]any{
			"vpc":       "vpc-conc",
			"cidrBlock": "10.42.1.0/24",
		},
		"status": map[string]any{
			"conditions": []any{
				map[string]any{"type": "Ready", "status": "True"},
			},
		},
	}}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 40; i++ {
			syncer.onVpcUpsert(vpcObj)
			syncer.onVpcDelete(vpcObj)
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 40; i++ {
			syncer.onSubnetUpsert(subObj)
			syncer.onSubnetDelete(subObj)
		}
	}()
	wg.Wait()

	syncer.onSubnetUpsert(subObj)
	syncer.onVpcUpsert(vpcObj)
	if sub, ok := store.GetSubnet("prod-core", "sub-conc"); !ok || !sub.Synced {
		t.Fatalf("expected sub-conc Synced=true after concurrent convergence, got ok=%v sub=%+v", ok, sub)
	}
	syncer.onVpcDelete(vpcObj)
	if sub, ok := store.GetSubnet("prod-core", "sub-conc"); !ok || sub.Synced {
		t.Fatalf("expected sub-conc Synced=false after final VPC delete, got ok=%v sub=%+v", ok, sub)
	}
}
