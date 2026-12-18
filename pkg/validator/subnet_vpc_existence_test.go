package validator

import (
	"context"
	"testing"

	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"google.golang.org/protobuf/types/known/structpb"
)

func TestSubnetAndWorkloadRejectMissingVpcAndChainedMissingParentVpc(t *testing.T) {
	store := cache.NewStore(true)
	store.UpsertNode(&arkv1.Node{
		Name:           "ark-lab-01",
		InternalIp:     "192.168.200.72",
		CpuCores:       8,
		MemoryTotalMib: 16384,
		Ready:          true,
	})
	store.UpsertVpc(&arkv1.Vpc{
		Id:        "vpc-real",
		TenantId:  "prod-core",
		Name:      "vpc-real",
		CidrBlock: "10.50.0.0/16",
		Synced:    true,
	})
	store.UpsertVpc(&arkv1.Vpc{
		Id:        "vpc-other",
		TenantId:  "tenant-b",
		Name:      "vpc-other",
		CidrBlock: "10.60.0.0/16",
		Synced:    true,
	})
	store.UpsertSubnet(&arkv1.Subnet{
		Id:        "test",
		TenantId:  "prod-core",
		VpcId:     "vpc-prod",
		Name:      "test",
		CidrBlock: "10.20.4.0/24",
		GatewayIp: "10.20.4.1",
		Synced:    false,
	})
	store.UpsertSubnet(&arkv1.Subnet{
		Id:        "sub-ok",
		TenantId:  "prod-core",
		VpcId:     "ovn-cluster",
		Name:      "sub-ok",
		CidrBlock: "10.20.8.0/24",
		GatewayIp: "10.20.8.1",
		Synced:    true,
	})

	val := NewValidator(store, StandaloneDryRunner{})

	missingVpcSpec, _ := structpb.NewStruct(map[string]any{
		"vpc_id":     "vpc-prod",
		"cidr_block": "10.20.4.0/24",
		"gateway_ip": "10.20.4.1",
	})
	ok, _, res := val.ValidateOperations(context.Background(), []*arkv1.TransactionOperation{{
		OperationId: "op-sub-missing-vpc",
		Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
		Kind:        arkv1.ResourceKind_RESOURCE_KIND_SUBNET,
		TenantId:    "prod-core",
		TargetName:  "sub-bad",
		Spec:        missingVpcSpec,
	}})
	if ok || len(res) != 1 || res[0].ErrorCode != "VPC_NOT_FOUND" {
		t.Fatalf("expected VPC_NOT_FOUND, got ok=%v res=%+v", ok, res)
	}

	sharedVpcSpec, _ := structpb.NewStruct(map[string]any{
		"vpc_id":     "ovn-cluster",
		"cidr_block": "10.20.9.0/24",
		"gateway_ip": "10.20.9.1",
	})
	okShared, _, resShared := val.ValidateOperations(context.Background(), []*arkv1.TransactionOperation{{
		OperationId: "op-sub-ovn",
		Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
		Kind:        arkv1.ResourceKind_RESOURCE_KIND_SUBNET,
		TenantId:    "prod-core",
		TargetName:  "sub-ovn-new",
		Spec:        sharedVpcSpec,
	}})
	if !okShared {
		t.Fatalf("expected ovn-cluster subnet to pass, got res=%+v", resShared)
	}

	otherVpcSpec, _ := structpb.NewStruct(map[string]any{
		"vpc_id":     "vpc-other",
		"cidr_block": "10.60.1.0/24",
		"gateway_ip": "10.60.1.1",
	})
	okOwner, _, resOwner := val.ValidateOperations(context.Background(), []*arkv1.TransactionOperation{{
		OperationId: "op-sub-owner",
		Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
		Kind:        arkv1.ResourceKind_RESOURCE_KIND_SUBNET,
		TenantId:    "prod-core",
		TargetName:  "sub-owner-bad",
		Spec:        otherVpcSpec,
	}})
	if okOwner || len(resOwner) != 1 || resOwner[0].ErrorCode != "OWNER_CONFLICT" {
		t.Fatalf("expected OWNER_CONFLICT, got ok=%v res=%+v", okOwner, resOwner)
	}

	okDel, _, resDel := val.ValidateOperations(context.Background(), []*arkv1.TransactionOperation{{
		OperationId: "op-del-broken",
		Action:      arkv1.OperationAction_OPERATION_ACTION_DELETE,
		Kind:        arkv1.ResourceKind_RESOURCE_KIND_SUBNET,
		TenantId:    "prod-core",
		TargetName:  "test",
	}})
	if !okDel {
		t.Fatalf("expected delete of broken subnet test to be allowed for recovery, got res=%+v", resDel)
	}

	vmMissingSubSpec, _ := structpb.NewStruct(map[string]any{
		"vcpu":       2,
		"memory_mib": 1024,
		"image_ref":  "quay.io/kubevirt/cirros-container-disk-demo:latest",
		"nics": []any{
			map[string]any{"nic_name": "eth0", "subnet_id": "sub-does-not-exist", "ip_address": ""},
		},
	})
	okMissingSub, _, resMissingSub := val.ValidateOperations(context.Background(), []*arkv1.TransactionOperation{{
		OperationId: "op-vm-missing-sub",
		Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
		Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
		TenantId:    "prod-core",
		TargetName:  "vm-missing-sub",
		Spec:        vmMissingSubSpec,
	}})
	if okMissingSub || len(resMissingSub) != 1 || resMissingSub[0].ErrorCode != "SUBNET_NOT_FOUND" {
		t.Fatalf("expected SUBNET_NOT_FOUND for auto-IPAM VM on nonexistent subnet, got ok=%v res=%+v", okMissingSub, resMissingSub)
	}

	vmBrokenParentSpec, _ := structpb.NewStruct(map[string]any{
		"vcpu":       2,
		"memory_mib": 1024,
		"image_ref":  "quay.io/kubevirt/cirros-container-disk-demo:latest",
		"nics": []any{
			map[string]any{"nic_name": "eth0", "subnet_id": "test", "ip_address": ""},
		},
	})
	okBrokenParent, _, resBrokenParent := val.ValidateOperations(context.Background(), []*arkv1.TransactionOperation{{
		OperationId: "op-vm-broken-parent",
		Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
		Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
		TenantId:    "prod-core",
		TargetName:  "vm-broken-parent",
		Spec:        vmBrokenParentSpec,
	}})
	if okBrokenParent || len(resBrokenParent) != 1 || resBrokenParent[0].ErrorCode != "SUBNET_PARENT_VPC_NOT_FOUND" {
		t.Fatalf("expected SUBNET_PARENT_VPC_NOT_FOUND for VM on subnet with missing parent VPC, got ok=%v res=%+v", okBrokenParent, resBrokenParent)
	}

	vmValidSpec, _ := structpb.NewStruct(map[string]any{
		"vcpu":       2,
		"memory_mib": 1024,
		"image_ref":  "quay.io/kubevirt/cirros-container-disk-demo:latest",
		"nics": []any{
			map[string]any{"nic_name": "eth0", "subnet_id": "sub-ok", "ip_address": ""},
		},
	})
	okValid, _, resValid := val.ValidateOperations(context.Background(), []*arkv1.TransactionOperation{{
		OperationId: "op-vm-ok",
		Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
		Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
		TenantId:    "prod-core",
		TargetName:  "vm-ok",
		Spec:        vmValidSpec,
	}})
	if !okValid {
		t.Fatalf("expected VM on valid ovn-cluster subnet to pass, got res=%+v", resValid)
	}
}
