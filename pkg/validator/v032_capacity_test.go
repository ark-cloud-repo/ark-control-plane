package validator

import (
	"context"
	"strings"
	"testing"

	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"google.golang.org/protobuf/types/known/structpb"
)

func TestClusterCapacityExcludesSystemNamespacesAndClampsUnderflow(t *testing.T) {
	store := cache.NewStore(true)
	store.UpsertNode(&arkv1.Node{
		Name:           "ark-lab-01",
		InternalIp:     "192.168.200.72",
		CpuCores:       4,
		MemoryTotalMib: 8192,
		Ready:          true,
	})

	sysNamespaces := []string{
		"kube-system", "kube-public", "kube-node-lease",
		"flux-system", "ark-system", "kubevirt",
		"cdi", "local-path-storage", "system",
	}
	for i, ns := range sysNamespaces {
		store.UpsertWorkload(&arkv1.Workload{
			Id:       ns + "/pod-" + string(rune('a'+i)),
			TenantId: ns,
			Name:     "sys-pod-" + ns,
			Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_POD,
			Status:   arkv1.WorkloadStatus_WORKLOAD_STATUS_RUNNING,
			Spec:     &arkv1.WorkloadSpec{Vcpu: 2, MemoryMib: 2048},
		})
	}

	val := NewValidator(store, StandaloneDryRunner{})
	spec, _ := structpb.NewStruct(map[string]any{
		"vcpu":       2,
		"memory_mib": 2048,
		"image_ref":  "quay.io/kubevirt/cirros-container-disk-demo:latest",
	})
	ok, _, results := val.ValidateOperations(context.Background(), []*arkv1.TransactionOperation{{
		OperationId: "op-vm-1",
		Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
		Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
		TenantId:    "prod-core",
		TargetName:  "vm-ok",
		Spec:        spec,
	}})
	if !ok || len(results) != 1 || !results[0].Passed {
		t.Fatalf("expected system pods excluded and 2vCPU VM allowed on 4-core node, got ok=%v results=%+v", ok, results)
	}

	store.UpsertWorkload(&arkv1.Workload{
		Id:       "prod-core/over-1",
		TenantId: "prod-core",
		Name:     "over-1",
		Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_VM,
		Status:   arkv1.WorkloadStatus_WORKLOAD_STATUS_RUNNING,
		Spec:     &arkv1.WorkloadSpec{Vcpu: 10, MemoryMib: 16384},
	})
	specSmall, _ := structpb.NewStruct(map[string]any{
		"vcpu":       1,
		"memory_mib": 512,
	})
	ok2, _, res2 := val.ValidateOperations(context.Background(), []*arkv1.TransactionOperation{{
		OperationId: "op-vm-over",
		Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
		Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
		TenantId:    "prod-core",
		TargetName:  "vm-fail",
		Spec:        specSmall,
	}})
	if ok2 || len(res2) != 1 || res2[0].ErrorCode != "CAPACITY_EXCEEDED" || !strings.Contains(res2[0].ErrorMessage, "available 0 vCPU") {
		t.Fatalf("expected clamped available 0 vCPU error without uint32 underflow, got ok=%v results=%+v", ok2, res2)
	}

	okZeroDelta, _, resZero := val.ValidateOperations(context.Background(), []*arkv1.TransactionOperation{{
		OperationId: "op-vm-zero-delta",
		Action:      arkv1.OperationAction_OPERATION_ACTION_UPDATE,
		Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
		TenantId:    "prod-core",
		TargetName:  "over-1",
		Spec:        specSmall,
	}})
	if !okZeroDelta || len(resZero) != 1 || !resZero[0].Passed {
		t.Fatalf("expected zero-delta update allowed on full cluster, got ok=%v res=%+v", okZeroDelta, resZero)
	}
}

func TestPreflightSubnetRejectsLeadingDigitName(t *testing.T) {
	store := cache.NewStore(true)
	val := NewValidator(store, StandaloneDryRunner{})
	spec, _ := structpb.NewStruct(map[string]any{
		"vpc_id":     "ovn-cluster",
		"cidr_block": "10.40.1.0/24",
	})
	ok, _, results := val.ValidateOperations(context.Background(), []*arkv1.TransactionOperation{{
		OperationId: "op-sub-digit",
		Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
		Kind:        arkv1.ResourceKind_RESOURCE_KIND_SUBNET,
		TenantId:    "prod-core",
		TargetName:  "1st-subnet",
		Spec:        spec,
	}})
	if ok || len(results) != 1 || results[0].ErrorCode != "INVALID_NAME" {
		t.Fatalf("expected INVALID_NAME for leading digit subnet name, got ok=%v results=%+v", ok, results)
	}
}
