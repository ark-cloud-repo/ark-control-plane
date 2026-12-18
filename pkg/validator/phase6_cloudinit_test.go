package validator

import (
	"context"
	"fmt"
	"testing"

	"github.com/ark-cloud-os/ark-control-plane/pkg/adapters"
	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"google.golang.org/protobuf/types/known/structpb"
)

func TestR2ValidateWorkloadCloudInitSecretRules(t *testing.T) {
	ctx := context.Background()
	store := cache.NewStore(true)
	store.UpsertNode(&arkv1.Node{
		Name:           "ark-lab-01",
		InternalIp:     "192.168.200.72",
		CpuCores:       8,
		MemoryTotalMib: 16384,
		Ready:          true,
	})
	store.UpsertVpc(&arkv1.Vpc{
		Id:        "ovn-cluster",
		TenantId:  "system",
		Name:      "ovn-cluster",
		CidrBlock: "10.20.0.0/16",
		Synced:    true,
	})
	store.UpsertSubnet(&arkv1.Subnet{
		Id:        "sub-app",
		TenantId:  "prod-core",
		VpcId:     "ovn-cluster",
		Name:      "sub-app",
		CidrBlock: "10.20.1.0/24",
		Synced:    true,
	})

	val := NewValidator(store, StandaloneDryRunner{})
	approvedSecrets := map[string]bool{"prod-core/vm-1/ci-vm-1-v2": true}
	val.SetCloudInitSecretValidator(func(_ context.Context, tenant, vmName, secretName string) error {
		if approvedSecrets[tenant+"/"+vmName+"/"+secretName] {
			return nil
		}
		if secretName == "ci-gc-gone" {
			return fmt.Errorf("CLOUD_INIT_SECRET_NOT_FOUND: deleted")
		}
		return fmt.Errorf("CLOUD_INIT_SECRET_UNAPPROVED: mismatch")
	})

	mkSpec := func(secretName string) *structpb.Struct {
		st, _ := structpb.NewStruct(map[string]any{
			"vcpu":       2,
			"memory_mib": 2048,
			"image_ref":  "ghcr.io/ark/ubuntu:24.04",
			"cloud_init": map[string]any{"username": "ark", "secret_name": secretName},
			"nics":       []any{map[string]any{"nic_name": "eth0", "subnet_id": "sub-app"}},
		})
		return st
	}

	okCreate, _, results, _ := val.ValidateOperationsOrderedWithGit(ctx, []*arkv1.TransactionOperation{{
		OperationId: "create-caller-secret",
		Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
		Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
		TenantId:    "prod-core",
		TargetName:  "vm-1",
		Spec:        mkSpec("ci-vm-1-v2"),
	}}, nil, nil)
	if okCreate || len(results) == 0 || results[0].ErrorCode != "CLOUD_INIT_SECRET_UNAPPROVED" {
		t.Fatalf("expected CLOUD_INIT_SECRET_UNAPPROVED for caller-supplied secret_name on CREATE, ok=%v results=%+v", okCreate, results)
	}

	vmPath, _ := adapters.ManifestPath("prod-core", arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "vm-1")
	store.UpsertWorkload(&arkv1.Workload{
		Id:       "vm-1",
		TenantId: "prod-core",
		Name:     "vm-1",
		Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_VM,
	})
	vmYAML, _ := adapters.BuildVirtualMachineYAML("prod-core", "vm-1", map[string]any{
		"vcpu":       2,
		"memory_mib": 2048,
		"image_ref":  "ghcr.io/ark/ubuntu:24.04",
		"cloud_init": map[string]any{"username": "ark", "secret_name": "ci-vm-1-v2"},
		"nics":       []any{map[string]any{"nic_name": "eth0", "subnet_id": "sub-app"}},
	})
	gitFiles := map[string][]byte{vmPath: vmYAML}

	okUpdate, _, resOK, _ := val.ValidateOperationsOrderedWithGit(ctx, []*arkv1.TransactionOperation{{
		OperationId: "update-matching-secret",
		Action:      arkv1.OperationAction_OPERATION_ACTION_UPDATE,
		Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
		TenantId:    "prod-core",
		TargetName:  "vm-1",
		Spec:        mkSpec("ci-vm-1-v2"),
	}}, gitFiles, nil)
	if !okUpdate {
		t.Fatalf("expected UPDATE preserving approved secret valid, results=%+v", resOK)
	}

	okHijack, _, resHijack, _ := val.ValidateOperationsOrderedWithGit(ctx, []*arkv1.TransactionOperation{{
		OperationId: "update-other-secret",
		Action:      arkv1.OperationAction_OPERATION_ACTION_UPDATE,
		Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
		TenantId:    "prod-core",
		TargetName:  "vm-1",
		Spec:        mkSpec("ci-other-vm-v1"),
	}}, gitFiles, nil)
	if okHijack || resHijack[0].ErrorCode != "CLOUD_INIT_SECRET_UNAPPROVED" {
		t.Fatalf("expected mismatched UPDATE secret rejected, ok=%v results=%+v", okHijack, resHijack)
	}

	store.DeleteWorkload("vm-1")
	restoreCtx := WithRestoreSecretValidation(ctx)
	okRestore, _, resRestoreOK, _ := val.ValidateOperationsOrderedWithGit(restoreCtx, []*arkv1.TransactionOperation{{
		OperationId: "restore-approved-secret",
		Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
		Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
		TenantId:    "prod-core",
		TargetName:  "vm-1",
		Spec:        mkSpec("ci-vm-1-v2"),
	}}, nil, nil)
	if !okRestore {
		t.Fatalf("expected restore CREATE allowed when validator approves secret, results=%+v", resRestoreOK)
	}

	okGone, _, resRestoreGone, _ := val.ValidateOperationsOrderedWithGit(restoreCtx, []*arkv1.TransactionOperation{{
		OperationId: "restore-gcd-secret",
		Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
		Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
		TenantId:    "prod-core",
		TargetName:  "vm-1",
		Spec:        mkSpec("ci-gc-gone"),
	}}, nil, nil)
	if okGone || resRestoreGone[0].ErrorCode != "CLOUD_INIT_SECRET_NOT_FOUND" {
		t.Fatalf("expected CLOUD_INIT_SECRET_NOT_FOUND for GCd restored secret, ok=%v results=%+v", okGone, resRestoreGone)
	}
}

func TestValidateWorkloadRejectsPlaintextCloudInitPasswords(t *testing.T) {
	ctx := context.Background()
	store := cache.NewStore(true)
	store.UpsertNode(&arkv1.Node{
		Name:           "ark-lab-01",
		InternalIp:     "192.168.200.72",
		CpuCores:       8,
		MemoryTotalMib: 16384,
		Ready:          true,
	})
	store.UpsertSubnet(&arkv1.Subnet{
		Id:        "sub-app",
		TenantId:  "prod-core",
		VpcId:     "ovn-cluster",
		Name:      "sub-app",
		CidrBlock: "10.20.1.0/24",
		Synced:    true,
	})
	val := NewValidator(store, StandaloneDryRunner{})

	cases := []struct {
		name  string
		extra map[string]any
	}{
		{"top-level password", map[string]any{"password": "pw"}},
		{"cloud_init_input", map[string]any{"cloud_init_input": map[string]any{"password": "pw"}}},
		{"cloud_init.password", map[string]any{"cloud_init": map[string]any{"password": "pw"}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fields := map[string]any{
				"vcpu":       2,
				"memory_mib": 2048,
				"image_ref":  "ghcr.io/ark/ubuntu:24.04",
				"nics":       []any{map[string]any{"nic_name": "eth0", "subnet_id": "sub-app"}},
			}
			for k, v := range tc.extra {
				fields[k] = v
			}
			st, _ := structpb.NewStruct(fields)
			ok, _, res, _ := val.ValidateOperationsOrderedWithGit(ctx, []*arkv1.TransactionOperation{{
				OperationId: "plain-op",
				Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-plain",
				Spec:        st,
			}}, nil, nil)
			if ok || len(res) == 0 || res[0].ErrorCode != "PLAINTEXT_SECRET_FORBIDDEN" {
				t.Fatalf("expected PLAINTEXT_SECRET_FORBIDDEN, got ok=%v res=%+v", ok, res)
			}
		})
	}
}

func TestRestoreFailClosedWhenCloudInitValidatorNil(t *testing.T) {
	ctx := context.Background()
	store := cache.NewStore(true)
	store.UpsertNode(&arkv1.Node{
		Name:           "ark-lab-01",
		InternalIp:     "192.168.200.72",
		CpuCores:       8,
		MemoryTotalMib: 16384,
		Ready:          true,
	})
	store.UpsertSubnet(&arkv1.Subnet{
		Id:        "sub-app",
		TenantId:  "prod-core",
		VpcId:     "ovn-cluster",
		Name:      "sub-app",
		CidrBlock: "10.20.1.0/24",
		Synced:    true,
	})

	val := NewValidator(store, StandaloneDryRunner{})
	restoreCtx := WithRestoreSecretValidation(ctx)

	specWithSecret, _ := structpb.NewStruct(map[string]any{
		"vcpu":       2,
		"memory_mib": 2048,
		"image_ref":  "ghcr.io/ark/ubuntu:24.04",
		"cloud_init": map[string]any{"username": "ark", "secret_name": "ci-vm-1-v1"},
		"nics":       []any{map[string]any{"nic_name": "eth0", "subnet_id": "sub-app"}},
	})
	okCreate, _, resCreate, _ := val.ValidateOperationsOrderedWithGit(restoreCtx, []*arkv1.TransactionOperation{{
		OperationId: "restore-create-nil-val",
		Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
		Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
		TenantId:    "prod-core",
		TargetName:  "vm-restore-1",
		Spec:        specWithSecret,
	}}, nil, nil)
	if okCreate || len(resCreate) == 0 || resCreate[0].ErrorCode != "CLOUD_INIT_SECRET_UNAPPROVED" {
		t.Fatalf("expected CLOUD_INIT_SECRET_UNAPPROVED for restore CREATE when validator is nil, ok=%v res=%+v", okCreate, resCreate)
	}

	specNoSecret, _ := structpb.NewStruct(map[string]any{
		"vcpu":       2,
		"memory_mib": 2048,
		"image_ref":  "ghcr.io/ark/ubuntu:24.04",
		"nics":       []any{map[string]any{"nic_name": "eth0", "subnet_id": "sub-app"}},
	})
	okNoSecret, _, resNoSecret, _ := val.ValidateOperationsOrderedWithGit(restoreCtx, []*arkv1.TransactionOperation{{
		OperationId: "restore-create-no-secret",
		Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
		Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
		TenantId:    "prod-core",
		TargetName:  "vm-restore-nosec",
		Spec:        specNoSecret,
	}}, nil, nil)
	if !okNoSecret {
		t.Fatalf("expected restore CREATE without cloud_init.secret_name to pass, res=%+v", resNoSecret)
	}

	store.UpsertWorkload(&arkv1.Workload{
		Id:       "vm-restore-2",
		TenantId: "prod-core",
		Name:     "vm-restore-2",
		Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_VM,
	})
	okUpdate, _, resUpdate, _ := val.ValidateOperationsOrderedWithGit(restoreCtx, []*arkv1.TransactionOperation{{
		OperationId: "restore-update-nil-val",
		Action:      arkv1.OperationAction_OPERATION_ACTION_UPDATE,
		Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
		TenantId:    "prod-core",
		TargetName:  "vm-restore-2",
		Spec:        specWithSecret,
	}}, nil, nil)
	if okUpdate || len(resUpdate) == 0 || resUpdate[0].ErrorCode != "CLOUD_INIT_SECRET_UNAPPROVED" {
		t.Fatalf("expected CLOUD_INIT_SECRET_UNAPPROVED for restore UPDATE when validator is nil, ok=%v res=%+v", okUpdate, resUpdate)
	}
}
