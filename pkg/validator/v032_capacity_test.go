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

func TestClusterCapacityPreservesMillicoresFractionalPods(t *testing.T) {
	checkForPods := func(name string, podMillis []int64) {
		t.Run(name, func(t *testing.T) {
			store := cache.NewStore(true)
			store.UpsertNode(&arkv1.Node{
				Name: "node-4c", CpuCores: 4, MemoryTotalMib: 16384, Ready: true,
			})
			for i, m := range podMillis {
				id := "pod-" + string(rune('a'+i))
				store.UpsertWorkloadWithMilliCPU(&arkv1.Workload{
					Id:       "prod-core/" + id,
					TenantId: "prod-core",
					Name:     id,
					Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_POD,
					Status:   arkv1.WorkloadStatus_WORKLOAD_STATUS_RUNNING,
					Spec:     &arkv1.WorkloadSpec{Vcpu: uint32(m / 1000), MemoryMib: 256},
				}, m)
			}
			val := NewValidator(store, StandaloneDryRunner{})
			spec3, _ := structpb.NewStruct(map[string]any{"vcpu": 3, "memory_mib": 1024})
			ok3, _, res3 := val.ValidateOperations(context.Background(), []*arkv1.TransactionOperation{{
				OperationId: "op-3c",
				Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-3c",
				Spec:        spec3,
			}})
			if ok3 || len(res3) != 1 || res3[0].ErrorCode != "CAPACITY_EXCEEDED" {
				t.Fatalf("expected CAPACITY_EXCEEDED for 3 vCPU VM with %v used, got ok=%v res=%+v", podMillis, ok3, res3)
			}
			spec2, _ := structpb.NewStruct(map[string]any{"vcpu": 2, "memory_mib": 1024})
			ok2, _, res2 := val.ValidateOperations(context.Background(), []*arkv1.TransactionOperation{{
				OperationId: "op-2c",
				Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-2c",
				Spec:        spec2,
			}})
			if !ok2 || len(res2) != 1 || !res2[0].Passed {
				t.Fatalf("expected 2 vCPU VM allowed with %v used, got ok=%v res=%+v", podMillis, ok2, res2)
			}
		})
	}
	checkForPods("two_750m_pods", []int64{750, 750})
	checkForPods("single_1500m_pod", []int64{1500})
}

func TestClusterScopedVpcAndSubnetOwnershipAndReservedNames(t *testing.T) {
	store := cache.NewStore(true)
	store.UpsertVpc(&arkv1.Vpc{
		Id: "shared-net", TenantId: "tenant-a", Name: "shared-net", CidrBlock: "10.30.0.0/16",
	})
	store.UpsertSubnet(&arkv1.Subnet{
		Id: "shared-sub", TenantId: "tenant-a", VpcId: "shared-net", Name: "shared-sub", CidrBlock: "10.30.1.0/24",
	})
	val := NewValidator(store, StandaloneDryRunner{})

	vpcSpecB, _ := structpb.NewStruct(map[string]any{"cidr_block": "10.31.0.0/16"})
	for _, action := range []arkv1.OperationAction{
		arkv1.OperationAction_OPERATION_ACTION_CREATE,
		arkv1.OperationAction_OPERATION_ACTION_UPDATE,
		arkv1.OperationAction_OPERATION_ACTION_DELETE,
	} {
		ok, _, res := val.ValidateOperations(context.Background(), []*arkv1.TransactionOperation{{
			OperationId: "op-vpc-cross",
			Action:      action,
			Kind:        arkv1.ResourceKind_RESOURCE_KIND_VPC,
			TenantId:    "tenant-b",
			TargetName:  "shared-net",
			Spec:        vpcSpecB,
		}})
		if ok || len(res) != 1 || res[0].ErrorCode != "OWNER_CONFLICT" {
			t.Fatalf("expected OWNER_CONFLICT for tenant-b %v Vpc/shared-net, got ok=%v res=%+v", action, ok, res)
		}
	}

	subSpecB, _ := structpb.NewStruct(map[string]any{"vpc_id": "ovn-cluster", "cidr_block": "10.32.1.0/24"})
	for _, action := range []arkv1.OperationAction{
		arkv1.OperationAction_OPERATION_ACTION_CREATE,
		arkv1.OperationAction_OPERATION_ACTION_UPDATE,
		arkv1.OperationAction_OPERATION_ACTION_DELETE,
	} {
		ok, _, res := val.ValidateOperations(context.Background(), []*arkv1.TransactionOperation{{
			OperationId: "op-sub-cross",
			Action:      action,
			Kind:        arkv1.ResourceKind_RESOURCE_KIND_SUBNET,
			TenantId:    "tenant-b",
			TargetName:  "shared-sub",
			Spec:        subSpecB,
		}})
		if ok || len(res) != 1 || res[0].ErrorCode != "OWNER_CONFLICT" {
			t.Fatalf("expected OWNER_CONFLICT for tenant-b %v Subnet/shared-sub, got ok=%v res=%+v", action, ok, res)
		}
	}

	vpcBatchA, _ := structpb.NewStruct(map[string]any{"cidr_block": "10.40.0.0/16"})
	vpcBatchB, _ := structpb.NewStruct(map[string]any{"cidr_block": "10.41.0.0/16"})
	okBatchVpc, _, resBatchVpc := val.ValidateOperations(context.Background(), []*arkv1.TransactionOperation{
		{OperationId: "op-a", Action: arkv1.OperationAction_OPERATION_ACTION_CREATE, Kind: arkv1.ResourceKind_RESOURCE_KIND_VPC, TenantId: "tenant-a", TargetName: "batch-net", Spec: vpcBatchA},
		{OperationId: "op-b", Action: arkv1.OperationAction_OPERATION_ACTION_CREATE, Kind: arkv1.ResourceKind_RESOURCE_KIND_VPC, TenantId: "tenant-b", TargetName: "batch-net", Spec: vpcBatchB},
	})
	if okBatchVpc || resBatchVpc[1].ErrorCode != "OWNER_CONFLICT" {
		t.Fatalf("expected OWNER_CONFLICT for same-batch Vpc/batch-net across tenants, got ok=%v res=%+v", okBatchVpc, resBatchVpc)
	}

	subCrossRef, _ := structpb.NewStruct(map[string]any{"vpc_id": "batch-net", "cidr_block": "10.40.1.0/24"})
	okCrossRef, _, resCrossRef := val.ValidateOperations(context.Background(), []*arkv1.TransactionOperation{
		{OperationId: "op-a", Action: arkv1.OperationAction_OPERATION_ACTION_CREATE, Kind: arkv1.ResourceKind_RESOURCE_KIND_VPC, TenantId: "tenant-a", TargetName: "batch-net", Spec: vpcBatchA},
		{OperationId: "op-b", Action: arkv1.OperationAction_OPERATION_ACTION_CREATE, Kind: arkv1.ResourceKind_RESOURCE_KIND_SUBNET, TenantId: "tenant-b", TargetName: "sub-b", Spec: subCrossRef},
	})
	if okCrossRef || resCrossRef[1].ErrorCode != "OWNER_CONFLICT" {
		t.Fatalf("expected OWNER_CONFLICT for cross-tenant staged VPC reference, got ok=%v res=%+v", okCrossRef, resCrossRef)
	}

	subBatchA, _ := structpb.NewStruct(map[string]any{"vpc_id": "ovn-cluster", "cidr_block": "10.42.1.0/24"})
	subBatchB, _ := structpb.NewStruct(map[string]any{"vpc_id": "ovn-cluster", "cidr_block": "10.43.1.0/24"})
	okBatchSub, _, resBatchSub := val.ValidateOperations(context.Background(), []*arkv1.TransactionOperation{
		{OperationId: "op-a", Action: arkv1.OperationAction_OPERATION_ACTION_CREATE, Kind: arkv1.ResourceKind_RESOURCE_KIND_SUBNET, TenantId: "tenant-a", TargetName: "batch-sub", Spec: subBatchA},
		{OperationId: "op-b", Action: arkv1.OperationAction_OPERATION_ACTION_CREATE, Kind: arkv1.ResourceKind_RESOURCE_KIND_SUBNET, TenantId: "tenant-b", TargetName: "batch-sub", Spec: subBatchB},
	})
	if okBatchSub || resBatchSub[1].ErrorCode != "OWNER_CONFLICT" {
		t.Fatalf("expected OWNER_CONFLICT for same-batch Subnet/batch-sub across tenants, got ok=%v res=%+v", okBatchSub, resBatchSub)
	}

	for _, tc := range []struct {
		kind arkv1.ResourceKind
		name string
		spec *structpb.Struct
	}{
		{arkv1.ResourceKind_RESOURCE_KIND_VPC, "ovn-cluster", vpcBatchA},
		{arkv1.ResourceKind_RESOURCE_KIND_SUBNET, "ovn-default", subBatchA},
		{arkv1.ResourceKind_RESOURCE_KIND_SUBNET, "join", subBatchA},
	} {
		for _, action := range []arkv1.OperationAction{
			arkv1.OperationAction_OPERATION_ACTION_CREATE,
			arkv1.OperationAction_OPERATION_ACTION_UPDATE,
			arkv1.OperationAction_OPERATION_ACTION_DELETE,
		} {
			okResv, _, resResv := val.ValidateOperations(context.Background(), []*arkv1.TransactionOperation{{
				OperationId: "op-reserved",
				Action:      action,
				Kind:        tc.kind,
				TenantId:    "prod-core",
				TargetName:  tc.name,
				Spec:        tc.spec,
			}})
			if okResv || len(resResv) != 1 || resResv[0].ErrorCode != "RESERVED_NAME" {
				t.Fatalf("expected RESERVED_NAME for %v %s (%v), got ok=%v res=%+v", tc.kind, tc.name, action, okResv, resResv)
			}
		}
	}

	store.UpsertSubnet(&arkv1.Subnet{
		Id:        "ovn-default",
		TenantId:  "system",
		VpcId:     "ovn-cluster",
		Name:      "ovn-default",
		CidrBlock: "10.244.0.0/16",
	})
	vmNoIPPrimary, _ := structpb.NewStruct(map[string]any{
		"vcpu":       1,
		"memory_mib": 512,
		"nics":       []any{map[string]any{"nic_name": "eth0", "subnet_id": "shared-sub"}},
	})
	okPrimary, _, resPrimary := val.ValidateOperations(context.Background(), []*arkv1.TransactionOperation{{
		OperationId: "op-vm-noip-primary",
		Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
		Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
		TenantId:    "tenant-b",
		TargetName:  "vm-noip-primary",
		Spec:        vmNoIPPrimary,
	}})
	if okPrimary || len(resPrimary) != 1 || resPrimary[0].ErrorCode != "OWNER_CONFLICT" {
		t.Fatalf("expected OWNER_CONFLICT for VM primary NIC without IP on tenant-a subnet, got ok=%v res=%+v", okPrimary, resPrimary)
	}

	vmNoIPSecondary, _ := structpb.NewStruct(map[string]any{
		"vcpu":       1,
		"memory_mib": 512,
		"nics": []any{
			map[string]any{"nic_name": "eth0", "subnet_id": "ovn-default"},
			map[string]any{"nic_name": "eth1", "subnet_id": "shared-sub"},
		},
	})
	okSecondary, _, resSecondary := val.ValidateOperations(context.Background(), []*arkv1.TransactionOperation{{
		OperationId: "op-vm-noip-sec",
		Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
		Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
		TenantId:    "tenant-b",
		TargetName:  "vm-noip-sec",
		Spec:        vmNoIPSecondary,
	}})
	if okSecondary || len(resSecondary) != 1 || resSecondary[0].ErrorCode != "OWNER_CONFLICT" {
		t.Fatalf("expected OWNER_CONFLICT for VM secondary NIC without IP on tenant-a subnet, got ok=%v res=%+v", okSecondary, resSecondary)
	}

	vmTopSub, _ := structpb.NewStruct(map[string]any{"vcpu": 1, "memory_mib": 512, "subnet_id": "shared-sub"})
	okTopSub, _, resTopSub := val.ValidateOperations(context.Background(), []*arkv1.TransactionOperation{{
		OperationId: "op-vm-top-sub",
		Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
		Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
		TenantId:    "tenant-b",
		TargetName:  "vm-top-sub",
		Spec:        vmTopSub,
	}})
	if okTopSub || len(resTopSub) != 1 || resTopSub[0].ErrorCode != "OWNER_CONFLICT" {
		t.Fatalf("expected OWNER_CONFLICT for VM top-level subnet_id on tenant-a subnet, got ok=%v res=%+v", okTopSub, resTopSub)
	}

	vmTopVpc, _ := structpb.NewStruct(map[string]any{"vcpu": 1, "memory_mib": 512, "vpc_id": "shared-net"})
	okTopVpc, _, resTopVpc := val.ValidateOperations(context.Background(), []*arkv1.TransactionOperation{{
		OperationId: "op-vm-top-vpc",
		Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
		Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
		TenantId:    "tenant-b",
		TargetName:  "vm-top-vpc",
		Spec:        vmTopVpc,
	}})
	if okTopVpc || len(resTopVpc) != 1 || resTopVpc[0].ErrorCode != "OWNER_CONFLICT" {
		t.Fatalf("expected OWNER_CONFLICT for VM top-level vpc_id on tenant-a vpc, got ok=%v res=%+v", okTopVpc, resTopVpc)
	}

	vmSharedDefault, _ := structpb.NewStruct(map[string]any{
		"vcpu":       1,
		"memory_mib": 512,
		"nics":       []any{map[string]any{"nic_name": "eth0", "subnet_id": "ovn-default"}},
	})
	okShared, _, resShared := val.ValidateOperations(context.Background(), []*arkv1.TransactionOperation{{
		OperationId: "op-vm-shared-default",
		Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
		Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
		TenantId:    "tenant-b",
		TargetName:  "vm-shared-default",
		Spec:        vmSharedDefault,
	}})
	if !okShared || len(resShared) != 1 || !resShared[0].Passed {
		t.Fatalf("expected VM on shared ovn-default without explicit IP to pass, got ok=%v res=%+v", okShared, resShared)
	}
}

func TestDeletingStoppedVMDoesNotFreeActiveCapacity(t *testing.T) {
	store := cache.NewStore(true)
	store.UpsertNode(&arkv1.Node{Name: "node-4c", CpuCores: 4, MemoryTotalMib: 8192, Ready: true})
	store.UpsertWorkload(&arkv1.Workload{
		Id:       "prod-core/vm-run",
		TenantId: "prod-core",
		Name:     "vm-run",
		Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_VM,
		Status:   arkv1.WorkloadStatus_WORKLOAD_STATUS_RUNNING,
		Spec:     &arkv1.WorkloadSpec{Vcpu: 3, MemoryMib: 4096},
	})
	store.UpsertWorkload(&arkv1.Workload{
		Id:       "prod-core/vm-stop",
		TenantId: "prod-core",
		Name:     "vm-stop",
		Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_VM,
		Status:   arkv1.WorkloadStatus_WORKLOAD_STATUS_STOPPED,
		Spec:     &arkv1.WorkloadSpec{Vcpu: 3, MemoryMib: 4096},
	})

	val := NewValidator(store, StandaloneDryRunner{})
	newVMSpec, _ := structpb.NewStruct(map[string]any{"vcpu": 3, "memory_mib": 1024})
	okCPU, _, resCPU, _ := val.ValidateOperationsOrdered(context.Background(), []*arkv1.TransactionOperation{
		{OperationId: "op-del-stop", Action: arkv1.OperationAction_OPERATION_ACTION_DELETE, Kind: arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, TenantId: "prod-core", TargetName: "vm-stop"},
		{OperationId: "op-new-vm", Action: arkv1.OperationAction_OPERATION_ACTION_CREATE, Kind: arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, TenantId: "prod-core", TargetName: "vm-new", Spec: newVMSpec},
	})
	if okCPU || len(resCPU) != 2 || resCPU[1].ErrorCode != "CAPACITY_EXCEEDED" {
		t.Fatalf("deleting stopped VM must not free CPU capacity; expected CAPACITY_EXCEEDED, got ok=%v res=%+v", okCPU, resCPU)
	}

	storeMem := cache.NewStore(true)
	storeMem.UpsertNode(&arkv1.Node{Name: "node-mem", CpuCores: 8, MemoryTotalMib: 8192, Ready: true})
	storeMem.UpsertWorkload(&arkv1.Workload{
		Id:       "prod-core/vm-run-mem",
		TenantId: "prod-core",
		Name:     "vm-run-mem",
		Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_VM,
		Status:   arkv1.WorkloadStatus_WORKLOAD_STATUS_RUNNING,
		Spec:     &arkv1.WorkloadSpec{Vcpu: 1, MemoryMib: 6144},
	})
	storeMem.UpsertWorkload(&arkv1.Workload{
		Id:       "prod-core/vm-stop-mem",
		TenantId: "prod-core",
		Name:     "vm-stop-mem",
		Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_VM,
		Status:   arkv1.WorkloadStatus_WORKLOAD_STATUS_STOPPED,
		Spec:     &arkv1.WorkloadSpec{Vcpu: 1, MemoryMib: 6144},
	})
	valMem := NewValidator(storeMem, StandaloneDryRunner{})
	newMemSpec, _ := structpb.NewStruct(map[string]any{"vcpu": 1, "memory_mib": 4096})
	okMem, _, resMem, _ := valMem.ValidateOperationsOrdered(context.Background(), []*arkv1.TransactionOperation{
		{OperationId: "op-del-stop-mem", Action: arkv1.OperationAction_OPERATION_ACTION_DELETE, Kind: arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, TenantId: "prod-core", TargetName: "vm-stop-mem"},
		{OperationId: "op-new-vm-mem", Action: arkv1.OperationAction_OPERATION_ACTION_CREATE, Kind: arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, TenantId: "prod-core", TargetName: "vm-new-mem", Spec: newMemSpec},
	})
	if okMem || len(resMem) != 2 || resMem[1].ErrorCode != "CAPACITY_EXCEEDED" {
		t.Fatalf("deleting stopped VM must not free memory capacity; expected CAPACITY_EXCEEDED, got ok=%v res=%+v", okMem, resMem)
	}

	okDelRun, _, resDelRun, _ := val.ValidateOperationsOrdered(context.Background(), []*arkv1.TransactionOperation{
		{OperationId: "op-del-run", Action: arkv1.OperationAction_OPERATION_ACTION_DELETE, Kind: arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, TenantId: "prod-core", TargetName: "vm-run"},
		{OperationId: "op-new-vm-ok", Action: arkv1.OperationAction_OPERATION_ACTION_CREATE, Kind: arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, TenantId: "prod-core", TargetName: "vm-new-ok", Spec: newVMSpec},
	})
	if !okDelRun || len(resDelRun) != 2 || !resDelRun[0].Passed || !resDelRun[1].Passed {
		t.Fatalf("deleting running VM should free its active capacity for new VM, got ok=%v res=%+v", okDelRun, resDelRun)
	}
}

func TestCanonicalPowerAndResourceDefaultsInCapacityValidation(t *testing.T) {
	store := cache.NewStore(true)
	store.UpsertNode(&arkv1.Node{Name: "node-2c", CpuCores: 2, MemoryTotalMib: 2048, Ready: true})
	store.UpsertWorkload(&arkv1.Workload{
		Id:       "prod-core/vm-full",
		TenantId: "prod-core",
		Name:     "vm-full",
		Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_VM,
		Status:   arkv1.WorkloadStatus_WORKLOAD_STATUS_RUNNING,
		Spec:     &arkv1.WorkloadSpec{Vcpu: 2, MemoryMib: 2048},
	})
	val := NewValidator(store, StandaloneDryRunner{})

	tooBigSpec, _ := structpb.NewStruct(map[string]any{"vcpu": 3, "memory_mib": 4096})
	okBig, _, resBig, _ := val.ValidateOperationsOrdered(context.Background(), []*arkv1.TransactionOperation{{
		OperationId: "op-big",
		Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
		Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
		TenantId:    "prod-core",
		TargetName:  "vm-big",
		Spec:        tooBigSpec,
	}})
	if okBig || len(resBig) != 1 || resBig[0].ErrorCode != "CAPACITY_EXCEEDED" {
		t.Fatalf("expected 3 vCPU / 4096 MiB rejected with CAPACITY_EXCEEDED, got ok=%v res=%+v", okBig, resBig)
	}

	conflictSpec1, _ := structpb.NewStruct(map[string]any{
		"vcpu":         3,
		"memory_mib":   4096,
		"run_strategy": "Always",
		"running":      false,
	})
	okC1, _, resC1, _ := val.ValidateOperationsOrdered(context.Background(), []*arkv1.TransactionOperation{{
		OperationId: "op-conflict-1",
		Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
		Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
		TenantId:    "prod-core",
		TargetName:  "vm-conflict-1",
		Spec:        conflictSpec1,
	}})
	if okC1 || len(resC1) != 1 || resC1[0].ErrorCode != "INVALID_SPEC" {
		t.Fatalf("expected conflicting Always+running=false rejected with INVALID_SPEC, got ok=%v res=%+v", okC1, resC1)
	}

	conflictSpec2, _ := structpb.NewStruct(map[string]any{
		"vcpu":         3,
		"memory_mib":   4096,
		"run_strategy": "Halted",
		"running":      true,
	})
	okC2, _, resC2, _ := val.ValidateOperationsOrdered(context.Background(), []*arkv1.TransactionOperation{{
		OperationId: "op-conflict-2",
		Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
		Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
		TenantId:    "prod-core",
		TargetName:  "vm-conflict-2",
		Spec:        conflictSpec2,
	}})
	if okC2 || len(resC2) != 1 || resC2[0].ErrorCode != "INVALID_SPEC" {
		t.Fatalf("expected conflicting Halted+running=true rejected with INVALID_SPEC, got ok=%v res=%+v", okC2, resC2)
	}

	imgOnlyVMSpec, _ := structpb.NewStruct(map[string]any{"image_ref": "cirros:latest"})
	okDefVM, _, resDefVM, _ := val.ValidateOperationsOrdered(context.Background(), []*arkv1.TransactionOperation{{
		OperationId: "op-default-vm",
		Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
		Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
		TenantId:    "prod-core",
		TargetName:  "vm-default",
		Spec:        imgOnlyVMSpec,
	}})
	if okDefVM || len(resDefVM) != 1 || resDefVM[0].ErrorCode != "CAPACITY_EXCEEDED" {
		t.Fatalf("expected image_ref-only VM default (1 vCPU / 512 MiB) rejected with CAPACITY_EXCEEDED, got ok=%v res=%+v", okDefVM, resDefVM)
	}

	imgOnlyPodSpec, _ := structpb.NewStruct(map[string]any{"image_ref": "nginx:1.27"})
	okDefPod, _, resDefPod, _ := val.ValidateOperationsOrdered(context.Background(), []*arkv1.TransactionOperation{{
		OperationId: "op-default-pod",
		Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
		Kind:        arkv1.ResourceKind_RESOURCE_KIND_POD,
		TenantId:    "prod-core",
		TargetName:  "pod-default",
		Spec:        imgOnlyPodSpec,
	}})
	if okDefPod || len(resDefPod) != 1 || resDefPod[0].ErrorCode != "CAPACITY_EXCEEDED" {
		t.Fatalf("expected image_ref-only Pod default (1 vCPU / 256 MiB) rejected with CAPACITY_EXCEEDED, got ok=%v res=%+v", okDefPod, resDefPod)
	}

	haltedSpec, _ := structpb.NewStruct(map[string]any{
		"vcpu":         3,
		"memory_mib":   4096,
		"run_strategy": "Halted",
	})
	okHalted, _, resHalted, _ := val.ValidateOperationsOrdered(context.Background(), []*arkv1.TransactionOperation{{
		OperationId: "op-halted",
		Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
		Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
		TenantId:    "prod-core",
		TargetName:  "vm-halted-ctrl",
		Spec:        haltedSpec,
	}})
	if !okHalted || len(resHalted) != 1 || !resHalted[0].Passed {
		t.Fatalf("expected explicitly Halted VM control to pass validation, got ok=%v res=%+v", okHalted, resHalted)
	}
}
