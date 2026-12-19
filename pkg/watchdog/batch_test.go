package watchdog

import (
	"testing"

	"github.com/ark-cloud-os/ark-control-plane/pkg/adapters"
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

	namespacePrior := []byte("apiVersion: v1\nkind: Namespace\nmetadata:\n  name: tenant-b\n")
	podPluginPrior := []byte("apiVersion: v1\nkind: Pod\nmetadata:\n  name: priv\n  namespace: ark-system\n  annotations:\n    ark.cloud/kind: Plugin\n")
	for _, tc := range []struct {
		name string
		kind arkv1.ResourceKind
		yaml []byte
	}{
		{name: "namespace kind on vpc member", kind: arkv1.ResourceKind_RESOURCE_KIND_VPC, yaml: namespacePrior},
		{name: "pod with plugin annotation on vpc member", kind: arkv1.ResourceKind_RESOURCE_KIND_VPC, yaml: podPluginPrior},
		{name: "pod with plugin annotation on pod member", kind: arkv1.ResourceKind_RESOURCE_KIND_POD, yaml: podPluginPrior},
	} {
		err = bw.applyRollbackMembersToStore(PendingBatchRecord{
			BatchID:  "b-kind-" + tc.name,
			TenantID: "prod-core",
			Members: []BatchMember{
				{
					TenantID: "tenant-a",
					Action:   arkv1.OperationAction_OPERATION_ACTION_CREATE,
					Kind:     arkv1.ResourceKind_RESOURCE_KIND_VPC,
					Name:     "keep-me",
				},
				{
					TenantID:  "prod-core",
					Action:    arkv1.OperationAction_OPERATION_ACTION_DELETE,
					Kind:      tc.kind,
					Name:      "priv",
					PriorYAML: tc.yaml,
				},
			},
		}, &arkv1.RevisionRef{Id: "rev-rb-kind"})
		if err == nil {
			t.Fatalf("%s: expected kind/ownership rejection", tc.name)
		}
		if _, stillPresent := store.GetVpc("tenant-a", "keep-me"); !stillPresent {
			t.Fatalf("%s: rejected batch mutated store before failing", tc.name)
		}
	}

	validPluginYAML, err := adapters.BuildPluginYAML("prod-core", "ext-dns-dhcp", map[string]any{"status": "ACTIVE"})
	if err != nil {
		t.Fatalf("BuildPluginYAML: %v", err)
	}
	pluginDoc, err := adapters.ParseManifest(validPluginYAML)
	if err != nil {
		t.Fatalf("ParseManifest plugin: %v", err)
	}
	resolvedPluginTenant, err := pluginDoc.ResolveOwnedTenantForKind("prod-core", arkv1.ResourceKind_RESOURCE_KIND_PLUGIN)
	if err != nil || resolvedPluginTenant != "prod-core" {
		t.Fatalf("expected valid BuildPluginYAML to pass ResolveOwnedTenantForKind, got tenant=%q err=%v", resolvedPluginTenant, err)
	}
	if err := bw.applyRollbackMembersToStore(PendingBatchRecord{
		BatchID:  "b-valid-plugin",
		TenantID: "prod-core",
		Members: []BatchMember{
			{
				TenantID:  "prod-core",
				Action:    arkv1.OperationAction_OPERATION_ACTION_DELETE,
				Kind:      arkv1.ResourceKind_RESOURCE_KIND_PLUGIN,
				Name:      "ext-dns-dhcp",
				PriorYAML: validPluginYAML,
			},
		},
	}, &arkv1.RevisionRef{Id: "rev-rb-plugin"}); err != nil {
		t.Fatalf("expected valid BuildPluginYAML rollback member to succeed, got %v", err)
	}
}

func TestOnWorkloadObservedDegradedDeleteDoesNotRollback(t *testing.T) {
	ctx := t.Context()
	store := cache.NewStore(true)
	bw := NewBatchWatchdog(store, nil, nil, nil)
	fatalCalled := false
	bw.SetRuntimeHooks(RuntimeBatchHooks{
		OnFatalTrigger: func(_ PendingBatchRecord) { fatalCalled = true },
	})
	rec := PendingBatchRecord{
		BatchID:     "tx-del-degraded",
		TenantID:    "prod-core",
		CommitRevID: "rev-del-1",
		Phase:       "Monitoring",
		Members: []BatchMember{{
			OperationID: "op-del-1",
			TenantID:    "prod-core",
			Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
			Name:        "vm-degraded",
			OwnerID:     "vm-degraded",
			Action:      arkv1.OperationAction_OPERATION_ACTION_DELETE,
		}},
	}
	if err := bw.RegisterCommittedBatch(rec, nil); err != nil {
		t.Fatalf("RegisterCommittedBatch: %v", err)
	}
	bw.OnWorkloadObserved(ctx, WorkloadObservation{
		TenantID:     "prod-core",
		Name:         "vm-degraded",
		OwnerID:      "vm-degraded",
		Kind:         arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
		Status:       arkv1.WorkloadStatus_WORKLOAD_STATUS_DEGRADED,
		StatusDetail: "ErrorUnschedulable",
	})
	bw.OnWorkloadObserved(ctx, WorkloadObservation{
		TenantID:     "prod-core",
		Name:         "vm-degraded",
		OwnerID:      "vm-degraded",
		Kind:         arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
		Status:       arkv1.WorkloadStatus_WORKLOAD_STATUS_DEGRADED,
		StatusDetail: "Failed",
	})
	if fatalCalled {
		t.Fatal("deleting a degraded VM must not trigger fatal rollback")
	}
	if _, phase, ok := bw.ActiveBatch("tx-del-degraded"); !ok || phase != "Monitoring" {
		t.Fatalf("expected DELETE batch to remain Monitoring, got ok=%v phase=%q", ok, phase)
	}
	bw.OnWorkloadDeleted(ctx, "prod-core", "vm-degraded", "vm-degraded", arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE)
	recAfterDel, phaseAfterDel, ok := bw.ActiveBatch("tx-del-degraded")
	if !ok || phaseAfterDel != "Monitoring" || len(recAfterDel.Members) != 1 || !recAfterDel.Members[0].ObservedCutover {
		t.Fatalf("expected DELETE batch to mark ObservedCutover awaiting FluxApplied, got ok=%v phase=%q members=%+v", ok, phaseAfterDel, recAfterDel.Members)
	}
	bw.OnFluxKustomizationObserved(ctx, FluxReconcileObservation{
		Namespace:       "flux-system",
		Name:            "ark-tenants",
		SourceRefKind:   "GitRepository",
		SourceRefName:   "ark-state-git",
		Path:            "tenants",
		AppliedRevision: "main@sha1:rev-del-1",
		Ready:           true,
	})
	if _, phaseAfterFlux, ok := bw.ActiveBatch("tx-del-degraded"); !ok || phaseAfterFlux != "Done" {
		t.Fatalf("expected DELETE batch to settle to Done after OnWorkloadDeleted and FluxApplied, got ok=%v phase=%q", ok, phaseAfterFlux)
	}

	mixedFatal := false
	bw.SetRuntimeHooks(RuntimeBatchHooks{
		OnFatalTrigger: func(_ PendingBatchRecord) { mixedFatal = true },
	})
	vmAPrior, err := adapters.BuildManifest(arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "prod-core", "vm-a", map[string]any{"vcpu": 1, "memory_mib": 512})
	if err != nil {
		t.Fatalf("BuildManifest vm-a: %v", err)
	}
	mixed := PendingBatchRecord{
		BatchID:  "tx-mixed",
		TenantID: "prod-core",
		Phase:    "Monitoring",
		Members: []BatchMember{
			{
				OperationID: "op-del-a",
				TenantID:    "prod-core",
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				Name:        "vm-a",
				OwnerID:     "vm-a",
				Action:      arkv1.OperationAction_OPERATION_ACTION_DELETE,
				PriorYAML:   vmAPrior,
			},
			{
				OperationID: "op-create-b",
				TenantID:    "prod-core",
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				Name:        "vm-b",
				OwnerID:     "vm-b",
				Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
			},
		},
	}
	if err := bw.RegisterCommittedBatch(mixed, nil); err != nil {
		t.Fatalf("RegisterCommittedBatch mixed: %v", err)
	}
	bw.OnWorkloadObserved(ctx, WorkloadObservation{
		TenantID:     "prod-core",
		Name:         "vm-a",
		OwnerID:      "vm-a",
		Kind:         arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
		Status:       arkv1.WorkloadStatus_WORKLOAD_STATUS_DEGRADED,
		StatusDetail: "Failed",
	})
	if mixedFatal {
		t.Fatal("degraded DELETE member in mixed batch must not trigger rollback")
	}
	bw.OnWorkloadObserved(ctx, WorkloadObservation{
		TenantID:     "prod-core",
		Name:         "vm-b",
		OwnerID:      "vm-b",
		Kind:         arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
		Status:       arkv1.WorkloadStatus_WORKLOAD_STATUS_DEGRADED,
		StatusDetail: "Failed",
	})
	if !mixedFatal {
		t.Fatal("fatal CREATE member in mixed batch must still trigger rollback")
	}

	rb := PendingBatchRecord{
		BatchID:  "tx-del-rb",
		TenantID: "prod-core",
		Phase:    "RollingBackRuntime",
		Members: []BatchMember{{
			OperationID: "op-del-rb",
			TenantID:    "prod-core",
			Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
			Name:        "vm-rb",
			OwnerID:     "vm-rb",
			Action:      arkv1.OperationAction_OPERATION_ACTION_DELETE,
			PriorIP:     "10.20.4.10",
		}},
	}
	if err := bw.RegisterCommittedBatch(rb, nil); err != nil {
		t.Fatalf("RegisterCommittedBatch rb: %v", err)
	}
	bw.OnWorkloadObserved(ctx, WorkloadObservation{
		TenantID: "prod-core",
		Name:     "vm-rb",
		OwnerID:  "vm-rb",
		Kind:     arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
		Status:   arkv1.WorkloadStatus_WORKLOAD_STATUS_RUNNING,
		LiveIPs:  []string{"10.20.4.10"},
	})
	rbRec, _, ok := bw.ActiveBatch("tx-del-rb")
	if !ok || len(rbRec.Members) != 1 || !rbRec.Members[0].ObservedCutover {
		t.Fatalf("expected RollingBackRuntime DELETE member to mark ObservedCutover after restored RUNNING observation, got ok=%v members=%+v", ok, rbRec.Members)
	}
}
