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
