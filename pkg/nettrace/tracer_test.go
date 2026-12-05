package nettrace

import (
	"context"
	"strings"
	"testing"

	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	"github.com/ark-cloud-os/ark-control-plane/pkg/gitengine"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
)

func setupNetTraceStore(t *testing.T) *cache.Store {
	t.Helper()
	eng, err := gitengine.NewMemory(gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("NewMemory: %v", err)
	}
	store := cache.NewStore(true)
	if err := store.Seed(context.Background(), eng); err != nil {
		t.Fatalf("Seed: %v", err)
	}
	return store
}

func TestStandaloneSimulatorAllVerdicts(t *testing.T) {
	store := setupNetTraceStore(t)
	sim := NewStandaloneSimulator(store)
	ctx := context.Background()

	store.UpsertVpc(&arkv1.Vpc{
		Id:        "vpc-isolated",
		TenantId:  "prod-core",
		Name:      "vpc-isolated",
		CidrBlock: "10.99.0.0/16",
	})
	store.UpsertSubnet(&arkv1.Subnet{
		Id:          "sub-isolated",
		TenantId:    "prod-core",
		VpcId:       "vpc-isolated",
		Name:        "sub-isolated",
		CidrBlock:   "10.99.1.0/24",
		GatewayIp:   "10.99.1.1",
		VlanId:      99,
		NatOutgoing: false,
	})
	store.UpsertWorkload(&arkv1.Workload{
		Id:       "vm-iso",
		TenantId: "prod-core",
		Name:     "vm-iso",
		Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_VM,
		Status:   arkv1.WorkloadStatus_WORKLOAD_STATUS_RUNNING,
		Spec: &arkv1.WorkloadSpec{
			Vcpu:      2,
			MemoryMib: 2048,
			Nics: []*arkv1.NetworkAttachment{
				{NicName: "eth0", SubnetId: "sub-isolated", IpAddress: "10.99.1.10"},
			},
		},
	})

	sameSub, err := sim.Trace(ctx, &arkv1.TracePacketRequest{
		TenantId:              "prod-core",
		SourceWorkloadId:      "api-gateway-01",
		DestinationWorkloadId: "redis-cache",
		Protocol:              "tcp",
		DestinationPort:       443,
	})
	if err != nil {
		t.Fatalf("same subnet trace: %v", err)
	}
	if sameSub.FinalVerdict != arkv1.TraceVerdict_TRACE_VERDICT_ALLOW || len(sameSub.Hops) != 6 {
		t.Fatalf("expected 6-hop ALLOW, got %v (%d hops)", sameSub.FinalVerdict, len(sameSub.Hops))
	}

	extSnat, err := sim.Trace(ctx, &arkv1.TracePacketRequest{
		TenantId:         "prod-core",
		SourceWorkloadId: "api-gateway-01",
		DestinationIp:    "8.8.8.8",
		Protocol:         "udp",
		DestinationPort:  53,
	})
	if err != nil {
		t.Fatalf("external snat trace: %v", err)
	}
	if extSnat.FinalVerdict != arkv1.TraceVerdict_TRACE_VERDICT_REDIRECT_SNAT {
		t.Fatalf("expected REDIRECT_SNAT, got %v", extSnat.FinalVerdict)
	}

	crossVpc, err := sim.Trace(ctx, &arkv1.TracePacketRequest{
		TenantId:              "prod-core",
		SourceWorkloadId:      "api-gateway-01",
		DestinationWorkloadId: "vm-iso",
		Protocol:              "tcp",
		DestinationPort:       80,
	})
	if err != nil {
		t.Fatalf("cross vpc trace: %v", err)
	}
	if crossVpc.FinalVerdict != arkv1.TraceVerdict_TRACE_VERDICT_UNREACHABLE {
		t.Fatalf("expected UNREACHABLE across VPCs, got %v", crossVpc.FinalVerdict)
	}

	noNatDrop, err := sim.Trace(ctx, &arkv1.TracePacketRequest{
		TenantId:         "prod-core",
		SourceWorkloadId: "vm-iso",
		DestinationIp:    "1.1.1.1",
		Protocol:         "tcp",
		DestinationPort:  443,
	})
	if err != nil {
		t.Fatalf("no-nat trace: %v", err)
	}
	if noNatDrop.FinalVerdict != arkv1.TraceVerdict_TRACE_VERDICT_DROP {
		t.Fatalf("expected DROP with nat_outgoing=false, got %v", noNatDrop.FinalVerdict)
	}

	subProd, _ := store.GetSubnet("prod-core", "subnet-app")
	subProd.SecurityRules = append([]*arkv1.SecurityRule{{
		Id:          "deny-8443",
		Direction:   arkv1.RuleDirection_RULE_DIRECTION_INGRESS,
		Verdict:     arkv1.RuleVerdict_RULE_VERDICT_DENY,
		Protocol:    "tcp",
		PortRange:   "8443",
		Cidr:        "10.20.1.0/24",
		Description: "block 8443",
	}}, subProd.SecurityRules...)
	store.UpsertSubnet(subProd)

	aclDrop, err := sim.Trace(ctx, &arkv1.TracePacketRequest{
		TenantId:              "prod-core",
		SourceWorkloadId:      "api-gateway-01",
		DestinationWorkloadId: "redis-cache",
		Protocol:              "tcp",
		DestinationPort:       8443,
	})
	if err != nil {
		t.Fatalf("acl drop trace: %v", err)
	}
	if aclDrop.FinalVerdict != arkv1.TraceVerdict_TRACE_VERDICT_DROP {
		t.Fatalf("expected ACL DROP on 8443, got %v", aclDrop.FinalVerdict)
	}
}

type fakePodExec struct {
	argv []string
	out  string
}

func (f *fakePodExec) FindReadyPod(_ context.Context, _, _ string) (string, error) {
	return "ovn-central-0", nil
}

func (f *fakePodExec) Exec(_ context.Context, _, _, _ string, argv []string) (string, error) {
	f.argv = argv
	return f.out, nil
}

func TestKubeOVNTracerArgvAndParser(t *testing.T) {
	if _, err := BuildOvnTraceArgv("subnet-app; rm -rf /", "vm.prod", "10.20.1.10", "10.20.1.11", "tcp", 443); err == nil {
		t.Fatal("expected shell injection switch name to be rejected")
	}

	store := setupNetTraceStore(t)
	exec := &fakePodExec{
		out: `ingress(dp="subnet-app", inport="api-gateway-01.prod-core")
ct_snat(10.20.1.1)
output("redis-cache.prod-core")`,
	}
	tracer := NewKubeOVNTracer(store, exec)
	resp, err := tracer.Trace(context.Background(), &arkv1.TracePacketRequest{
		TenantId:              "prod-core",
		SourceWorkloadId:      "api-gateway-01",
		DestinationWorkloadId: "redis-cache",
		Protocol:              "tcp",
		DestinationPort:       443,
	})
	if err != nil {
		t.Fatalf("KubeOVNTracer.Trace: %v", err)
	}
	if len(exec.argv) != 4 || exec.argv[0] != "ovn-trace" || exec.argv[1] != "--minimal" {
		t.Fatalf("expected pure argv exec without shell, got %v", exec.argv)
	}
	if strings.Contains(exec.argv[3], ";") || resp.EngineMode != "kube-ovn-trace" || len(resp.Hops) != 3 {
		t.Fatalf("unexpected Kube-OVN trace response: %+v", resp)
	}
}
