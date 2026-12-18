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

type recordingStagedVpcDryRunner struct {
	seenStagedVpcs map[string]string
}

func (r *recordingStagedVpcDryRunner) DryRun(ctx context.Context, kind arkv1.ResourceKind, manifest []byte) error {
	r.seenStagedVpcs = StagedVPCsFromContext(ctx)
	return StandaloneDryRunner{}.DryRun(ctx, kind, manifest)
}

func TestValidatorRejectsInvalidGitManifestsAndStaleStoreNetworks(t *testing.T) {
	store := cache.NewStore(true)
	store.UpsertVpcWithManaged(&arkv1.Vpc{
		Id:        "vpc-managed-stale",
		TenantId:  "prod-core",
		Name:      "vpc-managed-stale",
		CidrBlock: "10.71.0.0/16",
		Synced:    true,
	}, true)
	store.UpsertVpc(&arkv1.Vpc{
		Id:        "vpc-deleted-in-git",
		TenantId:  "prod-core",
		Name:      "vpc-deleted-in-git",
		CidrBlock: "10.72.0.0/16",
		Synced:    true,
	})
	store.UpsertVpc(&arkv1.Vpc{
		Id:        "vpc-external",
		TenantId:  "prod-core",
		Name:      "vpc-external",
		CidrBlock: "10.73.0.0/16",
		Synced:    true,
	})
	store.UpsertSubnetWithManaged(&arkv1.Subnet{
		Id:        "sub-managed-stale",
		TenantId:  "prod-core",
		VpcId:     "ovn-cluster",
		Name:      "sub-managed-stale",
		CidrBlock: "10.74.1.0/24",
		GatewayIp: "10.74.1.1",
		Synced:    true,
	}, true)
	store.UpsertSubnet(&arkv1.Subnet{
		Id:        "sub-deleted-in-git",
		TenantId:  "prod-core",
		VpcId:     "ovn-cluster",
		Name:      "sub-deleted-in-git",
		CidrBlock: "10.75.1.0/24",
		GatewayIp: "10.75.1.1",
		Synced:    true,
	})
	store.UpsertSubnet(&arkv1.Subnet{
		Id:        "sub-external",
		TenantId:  "prod-core",
		VpcId:     "ovn-cluster",
		Name:      "sub-external",
		CidrBlock: "10.76.1.0/24",
		GatewayIp: "10.76.1.1",
		Synced:    true,
	})

	gitFiles := map[string][]byte{
		"tenants/prod-core/vpc/vpc-good/manifest.yaml":       []byte("apiVersion: kubeovn.io/v1\nkind: Vpc\nmetadata:\n  name: vpc-good\n  annotations:\n    ark.cloud/tenant: prod-core\nspec:\n  cidr_block: 10.70.0.0/16\n"),
		"tenants/prod-core/vpc/vpc-corrupt/manifest.yaml":    []byte(":::bad-yaml\n\t["),
		"tenants/prod-core/vpc/vpc-wrongkind/manifest.yaml":  []byte("apiVersion: v1\nkind: Pod\nmetadata:\n  name: vpc-wrongkind\n  annotations:\n    ark.cloud/tenant: prod-core\nspec:\n  containers: []\n"),
		"tenants/prod-core/vpc/vpc-mismatch/manifest.yaml":   []byte("apiVersion: kubeovn.io/v1\nkind: Vpc\nmetadata:\n  name: vpc-other-name\n  annotations:\n    ark.cloud/tenant: prod-core\nspec:\n  cidr_block: 10.77.0.0/16\n"),
		"tenants/prod-core/subnet/sub-badkind/manifest.yaml": []byte("apiVersion: kubeovn.io/v1\nkind: Vpc\nmetadata:\n  name: sub-badkind\n  annotations:\n    ark.cloud/tenant: prod-core\nspec:\n  cidr_block: 10.78.0.0/16\n"),
	}
	deletedHistory := map[string]bool{
		"tenants/prod-core/vpc/vpc-deleted-in-git/manifest.yaml":    true,
		"tenants/prod-core/subnet/sub-deleted-in-git/manifest.yaml": true,
	}
	pathWasInGit := func(p string) bool {
		return deletedHistory[p]
	}

	dry := &recordingStagedVpcDryRunner{}
	val := NewValidator(store, dry)

	goodSubSpec, _ := structpb.NewStruct(map[string]any{
		"vpc_id":     "vpc-good",
		"cidr_block": "10.70.1.0/24",
		"gateway_ip": "10.70.1.1",
	})
	okGood, _, resGood, _ := val.ValidateOperationsOrderedWithGit(context.Background(), []*arkv1.TransactionOperation{{
		OperationId: "op-good-sub",
		Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
		Kind:        arkv1.ResourceKind_RESOURCE_KIND_SUBNET,
		TenantId:    "prod-core",
		TargetName:  "sub-on-good",
		Spec:        goodSubSpec,
	}}, gitFiles, pathWasInGit)
	if !okGood {
		t.Fatalf("expected valid Git VPC vpc-good to pass, got res=%+v", resGood)
	}
	if dry.seenStagedVpcs["vpc-good"] != "prod-core" {
		t.Fatalf("expected vpc-good in stagedVPCs, got %+v", dry.seenStagedVpcs)
	}
	for _, invalidName := range []string{"vpc-corrupt", "vpc-wrongkind", "vpc-mismatch"} {
		if _, present := dry.seenStagedVpcs[invalidName]; present {
			t.Fatalf("invalid Git VPC %s must not appear in stagedVPCs", invalidName)
		}
	}

	for _, invalidVpc := range []string{"vpc-corrupt", "vpc-wrongkind", "vpc-mismatch", "vpc-managed-stale", "vpc-deleted-in-git"} {
		spec, _ := structpb.NewStruct(map[string]any{
			"vpc_id":     invalidVpc,
			"cidr_block": "10.79.1.0/24",
			"gateway_ip": "10.79.1.1",
		})
		ok, _, res, _ := val.ValidateOperationsOrderedWithGit(context.Background(), []*arkv1.TransactionOperation{{
			OperationId: "op-bad-" + invalidVpc,
			Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
			Kind:        arkv1.ResourceKind_RESOURCE_KIND_SUBNET,
			TenantId:    "prod-core",
			TargetName:  "sub-bad-" + invalidVpc,
			Spec:        spec,
		}}, gitFiles, pathWasInGit)
		if ok || len(res) != 1 || res[0].ErrorCode != "VPC_NOT_FOUND" {
			t.Fatalf("expected VPC_NOT_FOUND for %s, got ok=%v res=%+v", invalidVpc, ok, res)
		}
	}

	for _, crossVpc := range []string{"vpc-corrupt", "vpc-mismatch"} {
		spec, _ := structpb.NewStruct(map[string]any{
			"vpc_id":     crossVpc,
			"cidr_block": "10.80.1.0/24",
			"gateway_ip": "10.80.1.1",
		})
		ok, _, res, _ := val.ValidateOperationsOrderedWithGit(context.Background(), []*arkv1.TransactionOperation{{
			OperationId: "op-cross-" + crossVpc,
			Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
			Kind:        arkv1.ResourceKind_RESOURCE_KIND_SUBNET,
			TenantId:    "staging-edge",
			TargetName:  "sub-cross-" + crossVpc,
			Spec:        spec,
		}}, gitFiles, pathWasInGit)
		if ok || len(res) != 1 || res[0].ErrorCode != "OWNER_CONFLICT" {
			t.Fatalf("expected OWNER_CONFLICT for cross-tenant %s, got ok=%v res=%+v", crossVpc, ok, res)
		}
	}

	for _, badSub := range []string{"sub-badkind", "sub-managed-stale", "sub-deleted-in-git"} {
		spec, _ := structpb.NewStruct(map[string]any{
			"vcpu":       2,
			"memory_mib": 1024,
			"image_ref":  "quay.io/kubevirt/cirros-container-disk-demo:latest",
			"nics": []any{
				map[string]any{"nic_name": "eth0", "subnet_id": badSub, "ip_address": ""},
			},
		})
		ok, _, res, _ := val.ValidateOperationsOrderedWithGit(context.Background(), []*arkv1.TransactionOperation{{
			OperationId: "op-bad-sub-" + badSub,
			Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
			Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
			TenantId:    "prod-core",
			TargetName:  "vm-bad-" + badSub,
			Spec:        spec,
		}}, gitFiles, pathWasInGit)
		if ok || len(res) != 1 || res[0].ErrorCode != "SUBNET_NOT_FOUND" {
			t.Fatalf("expected SUBNET_NOT_FOUND for %s, got ok=%v res=%+v", badSub, ok, res)
		}
	}

	extSubSpec, _ := structpb.NewStruct(map[string]any{
		"vpc_id":     "vpc-external",
		"cidr_block": "10.73.1.0/24",
		"gateway_ip": "10.73.1.1",
	})
	if okExtVpc, _, resExtVpc, _ := val.ValidateOperationsOrderedWithGit(context.Background(), []*arkv1.TransactionOperation{{
		OperationId: "op-ext-vpc",
		Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
		Kind:        arkv1.ResourceKind_RESOURCE_KIND_SUBNET,
		TenantId:    "prod-core",
		TargetName:  "sub-on-ext",
		Spec:        extSubSpec,
	}}, gitFiles, pathWasInGit); !okExtVpc {
		t.Fatalf("expected external VPC vpc-external to remain allowed, got %+v", resExtVpc)
	}

	extVmSpec, _ := structpb.NewStruct(map[string]any{
		"vcpu":       2,
		"memory_mib": 1024,
		"image_ref":  "quay.io/kubevirt/cirros-container-disk-demo:latest",
		"nics": []any{
			map[string]any{"nic_name": "eth0", "subnet_id": "sub-external", "ip_address": ""},
		},
	})
	if okExtSub, _, resExtSub, _ := val.ValidateOperationsOrderedWithGit(context.Background(), []*arkv1.TransactionOperation{{
		OperationId: "op-ext-sub",
		Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
		Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
		TenantId:    "prod-core",
		TargetName:  "vm-on-ext",
		Spec:        extVmSpec,
	}}, gitFiles, pathWasInGit); !okExtSub {
		t.Fatalf("expected external Subnet sub-external to remain allowed, got %+v", resExtSub)
	}
}
