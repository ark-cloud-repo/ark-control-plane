package watchdog

import (
	"testing"

	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
)

func TestApplyRollbackMembersToStoreTenantOwnership(t *testing.T) {
	store := cache.NewStore(true)
	bw := NewBatchWatchdog(store, nil, nil, nil)

	unlabeledVpc := []byte(`apiVersion: kubeovn.io/v1
kind: Vpc
metadata:
  name: priv
spec:
  cidr_block: 10.90.0.0/16
`)
	err := bw.applyRollbackMembersToStore(PendingBatchRecord{
		BatchID:  "b-inherit",
		TenantID: "tenant-a",
		Members: []BatchMember{
			{
				TenantID:  "tenant-a",
				Action:    arkv1.OperationAction_OPERATION_ACTION_DELETE,
				Kind:      arkv1.ResourceKind_RESOURCE_KIND_VPC,
				Name:      "priv",
				PriorYAML: unlabeledVpc,
			},
		},
	}, &arkv1.RevisionRef{Id: "rev-rb-1"})
	if err != nil {
		t.Fatalf("expected unlabeled cluster-scoped Vpc to inherit member tenant-a, got %v", err)
	}
	v, ok := store.GetVpc("tenant-a", "priv")
	if !ok || v.TenantId != "tenant-a" {
		t.Fatalf("expected Vpc priv restored under tenant-a, got ok=%v vpc=%+v", ok, v)
	}
	if _, leaked := store.GetVpc("system", "priv"); leaked {
		t.Fatal("unlabeled cluster-scoped Vpc leaked into system tenant")
	}

	store.UpsertVpc(&arkv1.Vpc{Id: "keep-me", TenantId: "tenant-a", Name: "keep-me", CidrBlock: "10.91.0.0/16"})
	mismatchedVpc := []byte(`apiVersion: kubeovn.io/v1
kind: Vpc
metadata:
  name: priv
  annotations:
    ark.cloud/tenant: tenant-b
spec:
  cidr_block: 10.90.0.0/16
`)
	err = bw.applyRollbackMembersToStore(PendingBatchRecord{
		BatchID:  "b-mismatch",
		TenantID: "tenant-a",
		Members: []BatchMember{
			{
				TenantID: "tenant-a",
				Action:   arkv1.OperationAction_OPERATION_ACTION_CREATE,
				Kind:     arkv1.ResourceKind_RESOURCE_KIND_VPC,
				Name:     "keep-me",
			},
			{
				TenantID:  "tenant-a",
				Action:    arkv1.OperationAction_OPERATION_ACTION_DELETE,
				Kind:      arkv1.ResourceKind_RESOURCE_KIND_VPC,
				Name:      "priv",
				PriorYAML: mismatchedVpc,
			},
		},
	}, &arkv1.RevisionRef{Id: "rev-rb-2"})
	if err == nil {
		t.Fatal("expected tenant mismatch error when PriorYAML declares tenant-b for tenant-a member")
	}
	if _, stillPresent := store.GetVpc("tenant-a", "keep-me"); !stillPresent {
		t.Fatal("failed rollback validation mutated store before rejecting")
	}
	if _, leaked := store.GetVpc("tenant-b", "priv"); leaked {
		t.Fatal("mismatched Vpc restored under tenant-b")
	}

	conflictingVpc := []byte(`apiVersion: kubeovn.io/v1
kind: Vpc
metadata:
  name: priv
  namespace: tenant-b
  annotations:
    ark.cloud/tenant: tenant-a
spec:
  cidr_block: 10.90.0.0/16
`)
	err = bw.applyRollbackMembersToStore(PendingBatchRecord{
		BatchID:  "b-conflict",
		TenantID: "tenant-a",
		Members: []BatchMember{
			{
				TenantID:  "tenant-a",
				Action:    arkv1.OperationAction_OPERATION_ACTION_DELETE,
				Kind:      arkv1.ResourceKind_RESOURCE_KIND_VPC,
				Name:      "priv",
				PriorYAML: conflictingVpc,
			},
		},
	}, &arkv1.RevisionRef{Id: "rev-rb-3"})
	if err == nil {
		t.Fatal("expected error when PriorYAML annotation tenant-a conflicts with namespace tenant-b")
	}
}
