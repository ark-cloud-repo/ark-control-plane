package server

import (
	"context"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/ark-cloud-os/ark-control-plane/pkg/adapters"
	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	"github.com/ark-cloud-os/ark-control-plane/pkg/consoleproxy"
	"github.com/ark-cloud-os/ark-control-plane/pkg/gitengine"
	"github.com/ark-cloud-os/ark-control-plane/pkg/upgrade"
	"github.com/ark-cloud-os/ark-control-plane/pkg/validator"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"github.com/ark-cloud-os/ark-proto/gen/go/ark/v1/arkv1connect"
	"google.golang.org/protobuf/types/known/structpb"
)

func TestPhase6SubnetAndVpcExistenceAcrossGitAndServer(t *testing.T) {
	ctx := context.Background()
	eng, err := gitengine.OpenBare(filepath.Join(t.TempDir(), "state.git"), gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("OpenBare: %v", err)
	}

	gitOnlyVpcPath, _ := adapters.ManifestPath("prod-core", arkv1.ResourceKind_RESOURCE_KIND_VPC, "vpc-git-only")
	gitOnlyVpcYAML, _ := adapters.BuildVpcYAML("prod-core", "vpc-git-only", map[string]any{"cidr_block": "10.50.0.0/16"})
	vpcDelPath, _ := adapters.ManifestPath("prod-core", arkv1.ResourceKind_RESOURCE_KIND_VPC, "vpc-to-del")
	vpcDelYAML, _ := adapters.BuildVpcYAML("prod-core", "vpc-to-del", map[string]any{"cidr_block": "10.55.0.0/16"})
	brokenSubPath, _ := adapters.ManifestPath("prod-core", arkv1.ResourceKind_RESOURCE_KIND_SUBNET, "test")
	brokenSubYAML, _ := adapters.BuildSubnetYAML("prod-core", "test", map[string]any{
		"vpc_id":     "vpc-prod",
		"cidr_block": "10.20.4.0/24",
		"gateway_ip": "10.20.4.1",
	})
	if _, _, initErr := eng.CommitBundle(ctx, "system@ark", "127.0.0.1", "prod-core", "Seed phase6 network test state", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil, []gitengine.BundleOp{
		{Path: "tenants/.gitkeep", Content: []byte("")},
		{Path: gitOnlyVpcPath, Content: gitOnlyVpcYAML},
		{Path: vpcDelPath, Content: vpcDelYAML},
		{Path: brokenSubPath, Content: brokenSubYAML},
	}); initErr != nil {
		t.Fatalf("init CommitBundle: %v", initErr)
	}

	store := cache.NewStore(true)
	store.UpsertNode(&arkv1.Node{
		Name:           "ark-lab-01",
		InternalIp:     "192.168.200.72",
		CpuCores:       8,
		MemoryTotalMib: 16384,
		Ready:          true,
	})
	store.UpsertVpc(&arkv1.Vpc{
		Id:        "vpc-to-del",
		TenantId:  "prod-core",
		Name:      "vpc-to-del",
		CidrBlock: "10.55.0.0/16",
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
		Id:        "sub-ovn-ok",
		TenantId:  "prod-core",
		VpcId:     "ovn-cluster",
		Name:      "sub-ovn-ok",
		CidrBlock: "10.20.8.0/24",
		GatewayIp: "10.20.8.1",
		Synced:    true,
	})

	val := validator.NewValidator(store, validator.StandaloneDryRunner{})
	srv := NewServer(store, eng, val, upgrade.NewManager(store, eng, nil), consoleproxy.NewProxy([]byte("test-secret"), store, nil))
	srv.BatchWatchdog().SetStandaloneAutoSettle(true)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	netClient := arkv1connect.NewNetworkServiceClient(ts.Client(), ts.URL)
	wlClient := arkv1connect.NewWorkloadServiceClient(ts.Client(), ts.URL)
	txClient := arkv1connect.NewTransactionServiceClient(ts.Client(), ts.URL)

	headBeforeMissing, _ := eng.HeadRevision()
	if _, subErr := netClient.CreateSubnet(ctx, connect.NewRequest(&arkv1.CreateSubnetRequest{
		TenantId:  "prod-core",
		Name:      "sub-missing-vpc",
		VpcId:     "vpc-prod",
		CidrBlock: "10.20.4.0/24",
		GatewayIp: "10.20.4.1",
	})); subErr == nil || connect.CodeOf(subErr) != connect.CodeInvalidArgument || !strings.Contains(subErr.Error(), "VPC_NOT_FOUND") {
		t.Fatalf("expected CodeInvalidArgument VPC_NOT_FOUND for nonexistent vpc-prod, got %v", subErr)
	}
	if headNow, _ := eng.HeadRevision(); headNow != headBeforeMissing {
		t.Fatalf("HEAD changed on rejected CreateSubnet: %s -> %s", headBeforeMissing, headNow)
	}

	gitSubResp, err := netClient.CreateSubnet(ctx, connect.NewRequest(&arkv1.CreateSubnetRequest{
		TenantId:  "prod-core",
		Name:      "sub-on-git-vpc",
		VpcId:     "vpc-git-only",
		CidrBlock: "10.50.1.0/24",
		GatewayIp: "10.50.1.1",
	}))
	if err != nil {
		t.Fatalf("expected CreateSubnet on same-tenant Git-only VPC to succeed, got %v", err)
	}
	if gitSubResp.Msg.GetSubnet() == nil || gitSubResp.Msg.GetSubnet().GetVpcId() != "vpc-git-only" {
		t.Fatalf("unexpected subnet response for Git-only VPC: %+v", gitSubResp.Msg)
	}

	if _, vmErr := wlClient.CreateWorkload(ctx, connect.NewRequest(&arkv1.CreateWorkloadRequest{
		TenantId: "prod-core",
		Name:     "vm-broken-parent",
		Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_VM,
		Spec: &arkv1.WorkloadSpec{
			Vcpu:      2,
			MemoryMib: 1024,
			ImageRef:  "quay.io/kubevirt/cirros-container-disk-demo:latest",
			Nics: []*arkv1.NetworkAttachment{{
				NicName:  "eth0",
				SubnetId: "test",
			}},
		},
	})); vmErr == nil || connect.CodeOf(vmErr) != connect.CodeInvalidArgument || !strings.Contains(vmErr.Error(), "SUBNET_PARENT_VPC_NOT_FOUND") {
		t.Fatalf("expected CodeInvalidArgument SUBNET_PARENT_VPC_NOT_FOUND, got %v", vmErr)
	}

	if _, vmOK := wlClient.CreateWorkload(ctx, connect.NewRequest(&arkv1.CreateWorkloadRequest{
		TenantId: "prod-core",
		Name:     "vm-ovn-ok",
		Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_VM,
		Spec: &arkv1.WorkloadSpec{
			Vcpu:      2,
			MemoryMib: 1024,
			ImageRef:  "quay.io/kubevirt/cirros-container-disk-demo:latest",
			Nics: []*arkv1.NetworkAttachment{{
				NicName:  "eth0",
				SubnetId: "sub-ovn-ok",
			}},
		},
	})); vmOK != nil {
		t.Fatalf("expected CreateWorkload on valid ovn-cluster subnet to succeed, got %v", vmOK)
	}

	if _, delErr := netClient.DeleteSubnet(ctx, connect.NewRequest(&arkv1.DeleteSubnetRequest{
		TenantId: "prod-core",
		Id:       "test",
	})); delErr != nil {
		t.Fatalf("expected DeleteSubnet recovery on broken subnet test to succeed, got %v", delErr)
	}

	headBeforeBatch, _ := eng.HeadRevision()
	subDelVpcSpec, _ := structpb.NewStruct(map[string]any{
		"vpc_id":     "vpc-to-del",
		"cidr_block": "10.55.1.0/24",
		"gateway_ip": "10.55.1.1",
	})
	if _, batchErr := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:                   arkv1.TransactionMode_TRANSACTION_MODE_STAGED,
		ExpectedHeadRevisionId: headBeforeBatch,
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-create-sub-deleted-vpc",
				Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_SUBNET,
				TenantId:    "prod-core",
				TargetName:  "sub-deleted-vpc",
				Spec:        subDelVpcSpec,
			},
			{
				OperationId: "op-del-vpc",
				Action:      arkv1.OperationAction_OPERATION_ACTION_DELETE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VPC,
				TenantId:    "prod-core",
				TargetName:  "vpc-to-del",
			},
		},
	})); batchErr == nil || connect.CodeOf(batchErr) != connect.CodeInvalidArgument || !strings.Contains(batchErr.Error(), "VPC_NOT_FOUND") {
		t.Fatalf("expected CodeInvalidArgument VPC_NOT_FOUND when batch deletes referenced VPC, got %v", batchErr)
	}
	if headNow, _ := eng.HeadRevision(); headNow != headBeforeBatch {
		t.Fatalf("HEAD changed on rejected delete+create batch: %s -> %s", headBeforeBatch, headNow)
	}
}

func TestPhase6DelayedCacheResurrectionAndInvalidGitManifests(t *testing.T) {
	ctx := context.Background()
	eng, err := gitengine.OpenBare(filepath.Join(t.TempDir(), "state.git"), gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("OpenBare: %v", err)
	}

	vpcDelPath, _ := adapters.ManifestPath("prod-core", arkv1.ResourceKind_RESOURCE_KIND_VPC, "vpc-to-del")
	vpcDelYAML, _ := adapters.BuildVpcYAML("prod-core", "vpc-to-del", map[string]any{"cidr_block": "10.55.0.0/16"})
	subDelPath, _ := adapters.ManifestPath("prod-core", arkv1.ResourceKind_RESOURCE_KIND_SUBNET, "sub-to-del")
	subDelYAML, _ := adapters.BuildSubnetYAML("prod-core", "sub-to-del", map[string]any{
		"vpc_id":     "ovn-cluster",
		"cidr_block": "10.56.1.0/24",
		"gateway_ip": "10.56.1.1",
	})
	gitOnlyVpcPath, _ := adapters.ManifestPath("prod-core", arkv1.ResourceKind_RESOURCE_KIND_VPC, "vpc-git-only")
	gitOnlyVpcYAML, _ := adapters.BuildVpcYAML("prod-core", "vpc-git-only", map[string]any{"cidr_block": "10.57.0.0/16"})
	corruptPath, _ := adapters.ManifestPath("prod-core", arkv1.ResourceKind_RESOURCE_KIND_VPC, "vpc-corrupt")
	mismatchPath, _ := adapters.ManifestPath("prod-core", arkv1.ResourceKind_RESOURCE_KIND_VPC, "vpc-mismatch")
	wrongKindPath, _ := adapters.ManifestPath("prod-core", arkv1.ResourceKind_RESOURCE_KIND_VPC, "vpc-wrongkind")

	if _, _, initErr := eng.CommitBundle(ctx, "system@ark", "127.0.0.1", "prod-core", "Seed phase6 delayed cache and invalid manifest state", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil, []gitengine.BundleOp{
		{Path: "tenants/.gitkeep", Content: []byte("")},
		{Path: vpcDelPath, Content: vpcDelYAML},
		{Path: subDelPath, Content: subDelYAML},
		{Path: gitOnlyVpcPath, Content: gitOnlyVpcYAML},
		{Path: corruptPath, Content: []byte(":::not-valid-yaml:::\n\t[")},
		{Path: mismatchPath, Content: []byte("apiVersion: kubeovn.io/v1\nkind: Vpc\nmetadata:\n  name: vpc-other\n  annotations:\n    ark.cloud/tenant: prod-core\nspec:\n  cidr_block: 10.58.0.0/16\n")},
		{Path: wrongKindPath, Content: []byte("apiVersion: v1\nkind: Pod\nmetadata:\n  name: vpc-wrongkind\n  annotations:\n    ark.cloud/tenant: prod-core\nspec:\n  containers: []\n")},
	}); initErr != nil {
		t.Fatalf("init CommitBundle: %v", initErr)
	}

	store := cache.NewStore(true)
	store.UpsertNode(&arkv1.Node{
		Name:           "ark-lab-01",
		InternalIp:     "192.168.200.72",
		CpuCores:       8,
		MemoryTotalMib: 16384,
		Ready:          true,
	})
	prevVpc := &arkv1.Vpc{
		Id:        "vpc-to-del",
		TenantId:  "prod-core",
		Name:      "vpc-to-del",
		CidrBlock: "10.55.0.0/16",
		Synced:    true,
	}
	prevSub := &arkv1.Subnet{
		Id:        "sub-to-del",
		TenantId:  "prod-core",
		VpcId:     "ovn-cluster",
		Name:      "sub-to-del",
		CidrBlock: "10.56.1.0/24",
		GatewayIp: "10.56.1.1",
		Synced:    true,
	}
	store.UpsertVpc(prevVpc)
	store.UpsertSubnet(prevSub)
	store.UpsertVpc(&arkv1.Vpc{
		Id:        "vpc-ext",
		TenantId:  "prod-core",
		Name:      "vpc-ext",
		CidrBlock: "10.59.0.0/16",
		Synced:    true,
	})
	store.UpsertSubnet(&arkv1.Subnet{
		Id:        "sub-ext",
		TenantId:  "prod-core",
		VpcId:     "ovn-cluster",
		Name:      "sub-ext",
		CidrBlock: "10.60.1.0/24",
		GatewayIp: "10.60.1.1",
		Synced:    true,
	})

	val := validator.NewValidator(store, validator.StandaloneDryRunner{})
	srv := NewServer(store, eng, val, upgrade.NewManager(store, eng, nil), consoleproxy.NewProxy([]byte("test-secret"), store, nil))
	srv.BatchWatchdog().SetStandaloneAutoSettle(true)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	netClient := arkv1connect.NewNetworkServiceClient(ts.Client(), ts.URL)
	wlClient := arkv1connect.NewWorkloadServiceClient(ts.Client(), ts.URL)
	txClient := arkv1connect.NewTransactionServiceClient(ts.Client(), ts.URL)

	if _, delVpcErr := netClient.DeleteVpc(ctx, connect.NewRequest(&arkv1.DeleteVpcRequest{
		TenantId: "prod-core",
		Id:       "vpc-to-del",
	})); delVpcErr != nil {
		t.Fatalf("DeleteVpc failed: %v", delVpcErr)
	}
	if files, fErr := eng.CurrentTreeFiles(); fErr != nil {
		t.Fatalf("CurrentTreeFiles: %v", fErr)
	} else if _, exists := files[vpcDelPath]; exists {
		t.Fatalf("expected %s to be deleted from HEAD", vpcDelPath)
	}
	if _, inCache := store.GetVpc("prod-core", "vpc-to-del"); inCache {
		t.Fatalf("expected vpc-to-del to be removed from cache immediately after DeleteVpc")
	}

	headAfterDelVpc, _ := eng.HeadRevision()
	store.UpsertVpc(prevVpc)

	subOnDelVpcSpec, _ := structpb.NewStruct(map[string]any{
		"vpc_id":     "vpc-to-del",
		"cidr_block": "10.55.1.0/24",
		"gateway_ip": "10.55.1.1",
	})
	valVpcResp, valVpcErr := txClient.ValidateTransaction(ctx, connect.NewRequest(&arkv1.ValidateTransactionRequest{
		Operations: []*arkv1.TransactionOperation{{
			OperationId: "op-val-del-vpc",
			Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
			Kind:        arkv1.ResourceKind_RESOURCE_KIND_SUBNET,
			TenantId:    "prod-core",
			TargetName:  "sub-on-del-vpc",
			Spec:        subOnDelVpcSpec,
		}},
	}))
	if valVpcErr != nil {
		t.Fatalf("ValidateTransaction error: %v", valVpcErr)
	}
	if valVpcResp.Msg.Valid {
		t.Fatalf("expected ValidateTransaction to reject deleted VPC resurrected in cache")
	}
	if _, subErr := netClient.CreateSubnet(ctx, connect.NewRequest(&arkv1.CreateSubnetRequest{
		TenantId:  "prod-core",
		Name:      "sub-on-del-vpc",
		VpcId:     "vpc-to-del",
		CidrBlock: "10.55.1.0/24",
		GatewayIp: "10.55.1.1",
	})); subErr == nil || connect.CodeOf(subErr) != connect.CodeInvalidArgument || !strings.Contains(subErr.Error(), "VPC_NOT_FOUND") {
		t.Fatalf("expected CodeInvalidArgument VPC_NOT_FOUND for deleted VPC in stale cache, got %v", subErr)
	}
	if headNow, _ := eng.HeadRevision(); headNow != headAfterDelVpc {
		t.Fatalf("HEAD changed after rejected CreateSubnet on deleted VPC: %s -> %s", headAfterDelVpc, headNow)
	}

	if _, delSubErr := netClient.DeleteSubnet(ctx, connect.NewRequest(&arkv1.DeleteSubnetRequest{
		TenantId: "prod-core",
		Id:       "sub-to-del",
	})); delSubErr != nil {
		t.Fatalf("DeleteSubnet failed: %v", delSubErr)
	}
	if files, fErr := eng.CurrentTreeFiles(); fErr != nil {
		t.Fatalf("CurrentTreeFiles: %v", fErr)
	} else if _, exists := files[subDelPath]; exists {
		t.Fatalf("expected %s to be deleted from HEAD", subDelPath)
	}
	headAfterDelSub, _ := eng.HeadRevision()
	store.UpsertSubnet(prevSub)

	vmOnDelSubSpec, _ := structpb.NewStruct(map[string]any{
		"vcpu":       2,
		"memory_mib": 1024,
		"image_ref":  "quay.io/kubevirt/cirros-container-disk-demo:latest",
		"nics": []any{
			map[string]any{"nic_name": "eth0", "subnet_id": "sub-to-del", "ip_address": ""},
		},
	})
	valSubResp, valSubErr := txClient.ValidateTransaction(ctx, connect.NewRequest(&arkv1.ValidateTransactionRequest{
		Operations: []*arkv1.TransactionOperation{{
			OperationId: "op-val-del-sub",
			Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
			Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
			TenantId:    "prod-core",
			TargetName:  "vm-on-del-sub",
			Spec:        vmOnDelSubSpec,
		}},
	}))
	if valSubErr != nil {
		t.Fatalf("ValidateTransaction error: %v", valSubErr)
	}
	if valSubResp.Msg.Valid {
		t.Fatalf("expected ValidateTransaction to reject deleted Subnet resurrected in cache")
	}
	if _, vmErr := wlClient.CreateWorkload(ctx, connect.NewRequest(&arkv1.CreateWorkloadRequest{
		TenantId: "prod-core",
		Name:     "vm-on-del-sub",
		Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_VM,
		Spec: &arkv1.WorkloadSpec{
			Vcpu:      2,
			MemoryMib: 1024,
			ImageRef:  "quay.io/kubevirt/cirros-container-disk-demo:latest",
			Nics: []*arkv1.NetworkAttachment{{
				NicName:  "eth0",
				SubnetId: "sub-to-del",
			}},
		},
	})); vmErr == nil || connect.CodeOf(vmErr) != connect.CodeInvalidArgument || !strings.Contains(vmErr.Error(), "SUBNET_NOT_FOUND") {
		t.Fatalf("expected CodeInvalidArgument SUBNET_NOT_FOUND for deleted Subnet in stale cache, got %v", vmErr)
	}
	if headNow, _ := eng.HeadRevision(); headNow != headAfterDelSub {
		t.Fatalf("HEAD changed after rejected CreateWorkload on deleted Subnet: %s -> %s", headAfterDelSub, headNow)
	}

	if _, extSubErr := netClient.CreateSubnet(ctx, connect.NewRequest(&arkv1.CreateSubnetRequest{
		TenantId:  "prod-core",
		Name:      "sub-on-ext-vpc",
		VpcId:     "vpc-ext",
		CidrBlock: "10.59.1.0/24",
		GatewayIp: "10.59.1.1",
	})); extSubErr != nil {
		t.Fatalf("expected CreateSubnet on external VPC vpc-ext to succeed, got %v", extSubErr)
	}
	if _, gitSubErr := netClient.CreateSubnet(ctx, connect.NewRequest(&arkv1.CreateSubnetRequest{
		TenantId:  "prod-core",
		Name:      "sub-on-git-vpc-2",
		VpcId:     "vpc-git-only",
		CidrBlock: "10.57.1.0/24",
		GatewayIp: "10.57.1.1",
	})); gitSubErr != nil {
		t.Fatalf("expected CreateSubnet on Git-only VPC vpc-git-only to succeed, got %v", gitSubErr)
	}
	if _, extVmErr := wlClient.CreateWorkload(ctx, connect.NewRequest(&arkv1.CreateWorkloadRequest{
		TenantId: "prod-core",
		Name:     "vm-on-ext-sub",
		Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_VM,
		Spec: &arkv1.WorkloadSpec{
			Vcpu:      2,
			MemoryMib: 1024,
			ImageRef:  "quay.io/kubevirt/cirros-container-disk-demo:latest",
			Nics: []*arkv1.NetworkAttachment{{
				NicName:  "eth0",
				SubnetId: "sub-ext",
			}},
		},
	})); extVmErr != nil {
		t.Fatalf("expected CreateWorkload on external Subnet sub-ext to succeed, got %v", extVmErr)
	}

	headBeforeInvalid, _ := eng.HeadRevision()
	for _, invalidVpc := range []string{"vpc-corrupt", "vpc-mismatch", "vpc-wrongkind"} {
		if _, invErr := netClient.CreateSubnet(ctx, connect.NewRequest(&arkv1.CreateSubnetRequest{
			TenantId:  "prod-core",
			Name:      "sub-" + invalidVpc,
			VpcId:     invalidVpc,
			CidrBlock: "10.61.1.0/24",
			GatewayIp: "10.61.1.1",
		})); invErr == nil || connect.CodeOf(invErr) != connect.CodeInvalidArgument || !strings.Contains(invErr.Error(), "VPC_NOT_FOUND") {
			t.Fatalf("expected CodeInvalidArgument VPC_NOT_FOUND for invalid manifest %s, got %v", invalidVpc, invErr)
		}
	}
	for _, crossVpc := range []string{"vpc-corrupt", "vpc-mismatch"} {
		if _, crossErr := netClient.CreateSubnet(ctx, connect.NewRequest(&arkv1.CreateSubnetRequest{
			TenantId:  "staging-edge",
			Name:      "sub-cross-" + crossVpc,
			VpcId:     crossVpc,
			CidrBlock: "10.62.1.0/24",
			GatewayIp: "10.62.1.1",
		})); crossErr == nil || connect.CodeOf(crossErr) != connect.CodePermissionDenied || !strings.Contains(crossErr.Error(), "OWNER_CONFLICT") {
			t.Fatalf("expected CodePermissionDenied OWNER_CONFLICT for cross-tenant path %s, got %v", crossVpc, crossErr)
		}
	}
	if headNow, _ := eng.HeadRevision(); headNow != headBeforeInvalid {
		t.Fatalf("HEAD changed after invalid manifest rejections: %s -> %s", headBeforeInvalid, headNow)
	}
}
