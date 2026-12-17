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
	"github.com/ark-cloud-os/ark-control-plane/pkg/watchdog"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"github.com/ark-cloud-os/ark-proto/gen/go/ark/v1/arkv1connect"
	"google.golang.org/protobuf/types/known/structpb"
)

func settleServerBatchForTest(ctx context.Context, srv *Server, tenant, name string, kind arkv1.ResourceKind, revID string) {
	bw := srv.BatchWatchdog()
	if bw == nil {
		return
	}
	bw.OnWorkloadObserved(ctx, watchdog.WorkloadObservation{
		TenantID:     tenant,
		Name:         name,
		OwnerID:      name,
		Kind:         kind,
		Status:       arkv1.WorkloadStatus_WORKLOAD_STATUS_RUNNING,
		StatusDetail: "Healthy",
	})
	bw.OnFluxKustomizationObserved(ctx, watchdog.FluxReconcileObservation{
		Name:               "ark-tenants",
		Namespace:          "flux-system",
		SourceRefKind:      "GitRepository",
		SourceRefName:      "ark-state-git",
		SourceRefNamespace: "flux-system",
		Path:               "./tenants",
		Generation:         1,
		ObservedGeneration: 1,
		AppliedRevision:    "main@sha1:" + revID,
		ReadyObservedGen:   1,
		Ready:              true,
	})
}

func TestPowerActionPersistsRunStrategyAndNamespaceAutoEmit(t *testing.T) {
	ctx := context.Background()
	eng, err := gitengine.OpenBare(filepath.Join(t.TempDir(), "state.git"), gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("OpenBare: %v", err)
	}
	store := cache.NewStore(true)
	store.UpsertNode(&arkv1.Node{
		Name: "ark-lab-01", InternalIp: "192.168.200.72", CpuCores: 4, MemoryTotalMib: 8192, Ready: true,
	})
	store.UpsertStoragePool(&arkv1.StoragePool{
		Name: "local-path", CsiDriver: "rancher.io/local-path", DefaultPool: true,
	})
	if _, _, initErr := eng.CommitBundle(ctx, "system@ark", "127.0.0.1", "ark-system", "Init", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil, []gitengine.BundleOp{{Path: "tenants/.gitkeep", Content: []byte("")}}); initErr != nil {
		t.Fatalf("init CommitBundle: %v", initErr)
	}

	val := validator.NewValidator(store, validator.StandaloneDryRunner{})
	upg := upgrade.NewManager(store, eng, nil)
	proxy := consoleproxy.NewProxy([]byte("test-secret"), store, nil)
	srv := NewServer(store, eng, val, upg, proxy)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	spec, _ := structpb.NewStruct(map[string]any{
		"vcpu":       2,
		"memory_mib": 2048,
		"image_ref":  "quay.io/kubevirt/cirros-container-disk-demo:latest",
	})
	txClient := arkv1connect.NewTransactionServiceClient(ts.Client(), ts.URL)
	wlClient := arkv1connect.NewWorkloadServiceClient(ts.Client(), ts.URL)
	stClient := arkv1connect.NewStorageServiceClient(ts.Client(), ts.URL)

	createResp, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode: arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Operations: []*arkv1.TransactionOperation{{
			OperationId: "op-vm",
			Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
			Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
			TenantId:    "prod-core",
			TargetName:  "lab-vm-01",
			Spec:        spec,
		}},
	}))
	if err != nil {
		t.Fatalf("CommitTransaction create VM: %v", err)
	}

	headBeforeUnsettled, _ := eng.HeadRevision()
	if _, uErr := wlClient.PowerActionWorkload(ctx, connect.NewRequest(&arkv1.PowerActionWorkloadRequest{
		TenantId: "prod-core",
		Id:       "lab-vm-01",
		Action:   arkv1.PowerAction_POWER_ACTION_STOP,
	})); uErr == nil || connect.CodeOf(uErr) != connect.CodeFailedPrecondition {
		t.Fatalf("expected FailedPrecondition for STOP while CREATE unsettled, got err=%v", uErr)
	}
	if headNow, _ := eng.HeadRevision(); headNow != headBeforeUnsettled {
		t.Fatalf("HEAD changed during unsettled STOP rejection: %s -> %s", headBeforeUnsettled, headNow)
	}

	settleServerBatchForTest(ctx, srv, "prod-core", "lab-vm-01", arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, createResp.Msg.Receipt.Revision.Id)

	files, err := eng.CurrentTreeFiles()
	if err != nil {
		t.Fatalf("CurrentTreeFiles: %v", err)
	}
	nsBytes, hasNS := files[adapters.NamespaceManifestPath("prod-core")]
	if !hasNS || !strings.Contains(string(nsBytes), "pod-security.kubernetes.io/enforce: privileged") {
		t.Fatalf("expected auto-emitted privileged namespace.yaml, got has=%v:\n%s", hasNS, string(nsBytes))
	}
	vmPath, _ := adapters.ManifestPath("prod-core", arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "lab-vm-01")
	vmDoc, err := adapters.ParseManifest(files[vmPath])
	if err != nil {
		t.Fatalf("ParseManifest VM: %v", err)
	}
	if _, hasNode := vmDoc.Spec["node_name"]; hasNode {
		t.Fatalf("expected empty node_name omitted, got %+v", vmDoc.Spec)
	}
	if strings.Contains(string(files[vmPath]), "ark-node-01") {
		t.Fatalf("must not inject ark-node-01 when target node is empty:\n%s", string(files[vmPath]))
	}

	stopResp, err := wlClient.PowerActionWorkload(ctx, connect.NewRequest(&arkv1.PowerActionWorkloadRequest{
		TenantId: "prod-core",
		Id:       "lab-vm-01",
		Action:   arkv1.PowerAction_POWER_ACTION_STOP,
	}))
	if err != nil {
		t.Fatalf("PowerAction STOP: %v", err)
	}
	if stopResp.Msg.Workload.Status != arkv1.WorkloadStatus_WORKLOAD_STATUS_RECONCILING {
		t.Fatalf("expected WORKLOAD_STATUS_RECONCILING after STOP request, got %v", stopResp.Msg.Workload.Status)
	}
	stopFiles, _ := eng.CurrentTreeFiles()
	if !strings.Contains(string(stopFiles[vmPath]), "runStrategy: Halted") {
		t.Fatalf("expected runStrategy: Halted in Git after STOP:\n%s", string(stopFiles[vmPath]))
	}

	updResp, err := wlClient.UpdateWorkload(ctx, connect.NewRequest(&arkv1.UpdateWorkloadRequest{
		TenantId: "prod-core",
		Id:       "lab-vm-01",
		Spec: &arkv1.WorkloadSpec{
			Vcpu:      2,
			MemoryMib: 3072,
			ImageRef:  "quay.io/kubevirt/cirros-container-disk-demo:latest",
		},
	}))
	if err != nil {
		t.Fatalf("UpdateWorkload memory change on halted VM: %v", err)
	}
	settleServerBatchForTest(ctx, srv, "prod-core", "lab-vm-01", arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, updResp.Msg.Receipt.Revision.Id)

	afterUpdateFiles, _ := eng.CurrentTreeFiles()
	if !strings.Contains(string(afterUpdateFiles[vmPath]), "runStrategy: Halted") {
		t.Fatalf("UpdateWorkload must preserve runStrategy: Halted in Git:\n%s", string(afterUpdateFiles[vmPath]))
	}
	if !strings.Contains(string(afterUpdateFiles[vmPath]), "3072Mi") {
		t.Fatalf("UpdateWorkload must persist updated memory 3072Mi:\n%s", string(afterUpdateFiles[vmPath]))
	}
	reloadedStore := cache.NewStore(true)
	reloadedHead, _ := eng.HeadRevision()
	if err := reloadedStore.SyncFromGitTree(afterUpdateFiles, &arkv1.RevisionRef{Id: reloadedHead}); err != nil {
		t.Fatalf("SyncFromGitTree: %v", err)
	}
	reloadedVM, ok := reloadedStore.GetWorkload("prod-core", "lab-vm-01")
	if !ok || reloadedVM.Status != arkv1.WorkloadStatus_WORKLOAD_STATUS_STOPPED || reloadedVM.Spec.MemoryMib != 3072 {
		t.Fatalf("expected reloaded VM Stopped with 3072 MiB, got ok=%v wl=%+v", ok, reloadedVM)
	}

	startResp, err := wlClient.PowerActionWorkload(ctx, connect.NewRequest(&arkv1.PowerActionWorkloadRequest{
		TenantId: "prod-core",
		Id:       "lab-vm-01",
		Action:   arkv1.PowerAction_POWER_ACTION_START,
	}))
	if err != nil {
		t.Fatalf("PowerAction START: %v", err)
	}
	if startResp.Msg.Workload.Status != arkv1.WorkloadStatus_WORKLOAD_STATUS_RECONCILING {
		t.Fatalf("expected WORKLOAD_STATUS_RECONCILING after START request, got %v", startResp.Msg.Workload.Status)
	}
	startFiles, _ := eng.CurrentTreeFiles()
	if !strings.Contains(string(startFiles[vmPath]), "runStrategy: Always") {
		t.Fatalf("expected runStrategy: Always in Git after START:\n%s", string(startFiles[vmPath]))
	}

	headBeforeUnsupported, _ := eng.HeadRevision()
	for _, unsup := range []arkv1.PowerAction{arkv1.PowerAction_POWER_ACTION_PAUSE, arkv1.PowerAction_POWER_ACTION_RESTART} {
		if _, pErr := wlClient.PowerActionWorkload(ctx, connect.NewRequest(&arkv1.PowerActionWorkloadRequest{
			TenantId: "prod-core",
			Id:       "lab-vm-01",
			Action:   unsup,
		})); pErr == nil || connect.CodeOf(pErr) != connect.CodeUnimplemented {
			t.Fatalf("expected CodeUnimplemented for %v, got %v", unsup, pErr)
		}
	}
	if headNow, _ := eng.HeadRevision(); headNow != headBeforeUnsupported {
		t.Fatalf("HEAD changed during unsupported PAUSE/RESTART: %s -> %s", headBeforeUnsupported, headNow)
	}

	podResp, err := wlClient.CreateWorkload(ctx, connect.NewRequest(&arkv1.CreateWorkloadRequest{
		TenantId: "prod-core",
		Name:     "app-pod-01",
		Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_POD,
		Spec: &arkv1.WorkloadSpec{
			Vcpu:      1,
			MemoryMib: 512,
			ImageRef:  "nginx:1.27-alpine",
		},
	}))
	if err != nil {
		t.Fatalf("CreateWorkload Pod: %v", err)
	}
	settleServerBatchForTest(ctx, srv, "prod-core", "app-pod-01", arkv1.ResourceKind_RESOURCE_KIND_POD, podResp.Msg.Receipt.Revision.Id)

	headBeforePodPower, _ := eng.HeadRevision()
	if _, podPowerErr := wlClient.PowerActionWorkload(ctx, connect.NewRequest(&arkv1.PowerActionWorkloadRequest{
		TenantId: "prod-core",
		Id:       "app-pod-01",
		Action:   arkv1.PowerAction_POWER_ACTION_STOP,
	})); podPowerErr == nil || connect.CodeOf(podPowerErr) != connect.CodeUnimplemented {
		t.Fatalf("expected CodeUnimplemented for Pod STOP, got %v", podPowerErr)
	}
	if headNow, _ := eng.HeadRevision(); headNow != headBeforePodPower {
		t.Fatalf("HEAD changed on Pod power rejection: %s -> %s", headBeforePodPower, headNow)
	}

	volResp, err := stClient.CreateVolume(ctx, connect.NewRequest(&arkv1.CreateVolumeRequest{
		TenantId: "prod-core",
		Name:     "lab-vol-01",
		SizeGib:  10,
	}))
	if err != nil {
		t.Fatalf("CreateVolume default pool: %v", err)
	}
	if volResp.Msg.Volume.PoolName != "local-path" {
		t.Fatalf("expected dynamic default pool local-path, got %q", volResp.Msg.Volume.PoolName)
	}

	delResp, err := wlClient.DeleteWorkload(ctx, connect.NewRequest(&arkv1.DeleteWorkloadRequest{
		TenantId: "prod-core",
		Id:       "lab-vm-01",
	}))
	if err != nil {
		t.Fatalf("DeleteWorkload: %v", err)
	}
	_ = delResp
	afterDeleteFiles, _ := eng.CurrentTreeFiles()
	if _, nsStillPresent := afterDeleteFiles[adapters.NamespaceManifestPath("prod-core")]; !nsStillPresent {
		t.Fatalf("expected namespace.yaml preserved after deleting workload")
	}
}

func TestPowerActionRejectsOrphanCacheMissingAndInvalidGitManifest(t *testing.T) {
	ctx := context.Background()
	eng, err := gitengine.OpenBare(filepath.Join(t.TempDir(), "state.git"), gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("OpenBare: %v", err)
	}
	if _, _, initErr := eng.CommitBundle(ctx, "system@ark", "127.0.0.1", "ark-system", "Init", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil, []gitengine.BundleOp{{Path: "tenants/.gitkeep", Content: []byte("")}}); initErr != nil {
		t.Fatalf("init CommitBundle: %v", initErr)
	}

	store := cache.NewStore(true)
	store.UpsertWorkload(&arkv1.Workload{
		Id:       "orphan",
		TenantId: "prod-core",
		Name:     "orphan",
		Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_VM,
		Status:   arkv1.WorkloadStatus_WORKLOAD_STATUS_RUNNING,
		Spec:     &arkv1.WorkloadSpec{Vcpu: 2, MemoryMib: 2048},
	})

	val := validator.NewValidator(store, validator.StandaloneDryRunner{})
	srv := NewServer(store, eng, val, upgrade.NewManager(store, eng, nil), consoleproxy.NewProxy([]byte("test-secret"), store, nil))
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	wlClient := arkv1connect.NewWorkloadServiceClient(ts.Client(), ts.URL)
	headInit, _ := eng.HeadRevision()

	if _, pErr := wlClient.PowerActionWorkload(ctx, connect.NewRequest(&arkv1.PowerActionWorkloadRequest{
		TenantId: "prod-core",
		Id:       "orphan",
		Action:   arkv1.PowerAction_POWER_ACTION_START,
	})); pErr == nil || connect.CodeOf(pErr) != connect.CodeNotFound {
		t.Fatalf("expected CodeNotFound for orphan cache VM absent from Git, got %v", pErr)
	}
	if headNow, _ := eng.HeadRevision(); headNow != headInit {
		t.Fatalf("HEAD must stay unchanged on orphan START, got %s -> %s", headInit, headNow)
	}
	files, _ := eng.CurrentTreeFiles()
	orphanPath, _ := adapters.ManifestPath("prod-core", arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "orphan")
	if _, exists := files[orphanPath]; exists {
		t.Fatalf("PowerActionWorkload must never recreate missing VM manifest")
	}
	if _, exists := files[adapters.NamespaceManifestPath("prod-core")]; exists {
		t.Fatalf("PowerActionWorkload must never create namespace.yaml for orphan cache VM")
	}

	badPath, _ := adapters.ManifestPath("prod-core", arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "bad-yaml")
	if _, _, cErr := eng.CommitBundle(ctx, "admin", "127.0.0.1", "prod-core", "Seed invalid manifest", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil, []gitengine.BundleOp{{Path: badPath, Content: []byte("not: [valid")}}); cErr != nil {
		t.Fatalf("seed invalid YAML: %v", cErr)
	}
	store.UpsertWorkload(&arkv1.Workload{
		Id:       "bad-yaml",
		TenantId: "prod-core",
		Name:     "bad-yaml",
		Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_VM,
		Status:   arkv1.WorkloadStatus_WORKLOAD_STATUS_RUNNING,
		Spec:     &arkv1.WorkloadSpec{Vcpu: 1, MemoryMib: 1024},
	})
	headBeforeBad, _ := eng.HeadRevision()
	if _, pErr := wlClient.PowerActionWorkload(ctx, connect.NewRequest(&arkv1.PowerActionWorkloadRequest{
		TenantId: "prod-core",
		Id:       "bad-yaml",
		Action:   arkv1.PowerAction_POWER_ACTION_STOP,
	})); pErr == nil || connect.CodeOf(pErr) != connect.CodeFailedPrecondition {
		t.Fatalf("expected CodeFailedPrecondition for invalid Git manifest, got %v", pErr)
	}
	if headNow, _ := eng.HeadRevision(); headNow != headBeforeBad {
		t.Fatalf("HEAD must stay unchanged on invalid manifest STOP, got %s -> %s", headBeforeBad, headNow)
	}

	deletedPath, _ := adapters.ManifestPath("prod-core", arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "deleted-vm")
	deletedYAML, yErr := adapters.BuildManifest(arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "prod-core", "deleted-vm", map[string]any{
		"vcpu":       2,
		"memory_mib": 1024,
		"image_ref":  "quay.io/kubevirt/cirros-container-disk-demo:latest",
	})
	if yErr != nil {
		t.Fatalf("BuildManifest deleted-vm: %v", yErr)
	}
	if _, _, cErr := eng.CommitBundle(ctx, "admin", "127.0.0.1", "prod-core", "Seed deleted-vm", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil, []gitengine.BundleOp{{Path: deletedPath, Content: deletedYAML}}); cErr != nil {
		t.Fatalf("seed deleted-vm: %v", cErr)
	}
	store.UpsertWorkload(&arkv1.Workload{
		Id:       "deleted-vm",
		TenantId: "prod-core",
		Name:     "deleted-vm",
		Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_VM,
		Status:   arkv1.WorkloadStatus_WORKLOAD_STATUS_RUNNING,
		Spec:     &arkv1.WorkloadSpec{Vcpu: 2, MemoryMib: 1024},
	})
	if _, _, dErr := eng.CommitBundle(ctx, "admin", "127.0.0.1", "prod-core", "Delete deleted-vm in Git", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil, []gitengine.BundleOp{{Path: deletedPath, Delete: true}}); dErr != nil {
		t.Fatalf("delete deleted-vm in Git: %v", dErr)
	}
	headBeforeDeleted, _ := eng.HeadRevision()
	if _, pErr := wlClient.PowerActionWorkload(ctx, connect.NewRequest(&arkv1.PowerActionWorkloadRequest{
		TenantId: "prod-core",
		Id:       "deleted-vm",
		Action:   arkv1.PowerAction_POWER_ACTION_STOP,
	})); pErr == nil || connect.CodeOf(pErr) != connect.CodeNotFound {
		t.Fatalf("expected CodeNotFound for stale cache after Git delete, got %v", pErr)
	}
	if headNow, _ := eng.HeadRevision(); headNow != headBeforeDeleted {
		t.Fatalf("HEAD must stay unchanged on deleted-vm STOP, got %s -> %s", headBeforeDeleted, headNow)
	}

	foreignPath, _ := adapters.ManifestPath("prod-core", arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "foreign-vm")
	foreignYAML, fErr := adapters.BuildManifest(arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "other-tenant", "foreign-vm", map[string]any{
		"vcpu":       2,
		"memory_mib": 1024,
		"image_ref":  "quay.io/kubevirt/cirros-container-disk-demo:latest",
	})
	if fErr != nil {
		t.Fatalf("BuildManifest foreign-vm: %v", fErr)
	}
	if _, _, cErr := eng.CommitBundle(ctx, "admin", "127.0.0.1", "prod-core", "Seed foreign-vm", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil, []gitengine.BundleOp{{Path: foreignPath, Content: foreignYAML}}); cErr != nil {
		t.Fatalf("seed foreign-vm: %v", cErr)
	}
	store.UpsertWorkload(&arkv1.Workload{
		Id:       "foreign-vm",
		TenantId: "prod-core",
		Name:     "foreign-vm",
		Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_VM,
		Status:   arkv1.WorkloadStatus_WORKLOAD_STATUS_RUNNING,
		Spec:     &arkv1.WorkloadSpec{Vcpu: 2, MemoryMib: 1024},
	})
	headBeforeForeign, _ := eng.HeadRevision()
	if _, pErr := wlClient.PowerActionWorkload(ctx, connect.NewRequest(&arkv1.PowerActionWorkloadRequest{
		TenantId: "prod-core",
		Id:       "foreign-vm",
		Action:   arkv1.PowerAction_POWER_ACTION_STOP,
	})); pErr == nil || connect.CodeOf(pErr) != connect.CodeFailedPrecondition {
		t.Fatalf("expected CodeFailedPrecondition for ownership-mismatched Git manifest, got %v", pErr)
	}
	if headNow, _ := eng.HeadRevision(); headNow != headBeforeForeign {
		t.Fatalf("HEAD must stay unchanged on foreign-vm STOP, got %s -> %s", headBeforeForeign, headNow)
	}

	nsMismatchPath, _ := adapters.ManifestPath("prod-core", arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "ns-mismatch-vm")
	nsMismatchBase, mErr := adapters.BuildManifest(arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "prod-core", "ns-mismatch-vm", map[string]any{
		"vcpu":       2,
		"memory_mib": 1024,
		"image_ref":  "quay.io/kubevirt/cirros-container-disk-demo:latest",
	})
	if mErr != nil {
		t.Fatalf("BuildManifest ns-mismatch-vm: %v", mErr)
	}
	nsMismatchYAML := []byte(strings.Replace(string(nsMismatchBase), "namespace: prod-core", "namespace: other", 1))
	if _, _, cErr := eng.CommitBundle(ctx, "admin", "127.0.0.1", "prod-core", "Seed ns-mismatch-vm", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil, []gitengine.BundleOp{{Path: nsMismatchPath, Content: nsMismatchYAML}}); cErr != nil {
		t.Fatalf("seed ns-mismatch-vm: %v", cErr)
	}
	store.UpsertWorkload(&arkv1.Workload{
		Id:       "ns-mismatch-vm",
		TenantId: "prod-core",
		Name:     "ns-mismatch-vm",
		Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_VM,
		Status:   arkv1.WorkloadStatus_WORKLOAD_STATUS_RUNNING,
		Spec:     &arkv1.WorkloadSpec{Vcpu: 2, MemoryMib: 1024},
	})
	headBeforeNSMismatch, _ := eng.HeadRevision()
	if _, pErr := wlClient.PowerActionWorkload(ctx, connect.NewRequest(&arkv1.PowerActionWorkloadRequest{
		TenantId: "prod-core",
		Id:       "ns-mismatch-vm",
		Action:   arkv1.PowerAction_POWER_ACTION_STOP,
	})); pErr == nil || connect.CodeOf(pErr) != connect.CodeFailedPrecondition {
		t.Fatalf("expected CodeFailedPrecondition for namespace mismatch STOP, got %v", pErr)
	}
	if headNow, _ := eng.HeadRevision(); headNow != headBeforeNSMismatch {
		t.Fatalf("HEAD must stay unchanged on ns-mismatch-vm STOP, got %s -> %s", headBeforeNSMismatch, headNow)
	}
	filesAfterNSMismatch, _ := eng.CurrentTreeFiles()
	if string(filesAfterNSMismatch[nsMismatchPath]) != string(nsMismatchYAML) {
		t.Fatalf("ns-mismatch-vm raw bytes changed on rejected STOP")
	}

	noSpecPath, _ := adapters.ManifestPath("prod-core", arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "no-spec-vm")
	noSpecYAML := []byte("apiVersion: kubevirt.io/v1\nkind: VirtualMachine\nmetadata:\n  name: no-spec-vm\n  namespace: prod-core\n")
	if _, _, cErr := eng.CommitBundle(ctx, "admin", "127.0.0.1", "prod-core", "Seed no-spec-vm", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil, []gitengine.BundleOp{{Path: noSpecPath, Content: noSpecYAML}}); cErr != nil {
		t.Fatalf("seed no-spec-vm: %v", cErr)
	}
	store.UpsertWorkload(&arkv1.Workload{
		Id:       "no-spec-vm",
		TenantId: "prod-core",
		Name:     "no-spec-vm",
		Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_VM,
		Status:   arkv1.WorkloadStatus_WORKLOAD_STATUS_RUNNING,
		Spec:     &arkv1.WorkloadSpec{Vcpu: 1, MemoryMib: 512},
	})
	headBeforeNoSpec, _ := eng.HeadRevision()
	if _, pErr := wlClient.PowerActionWorkload(ctx, connect.NewRequest(&arkv1.PowerActionWorkloadRequest{
		TenantId: "prod-core",
		Id:       "no-spec-vm",
		Action:   arkv1.PowerAction_POWER_ACTION_STOP,
	})); pErr == nil || connect.CodeOf(pErr) != connect.CodeFailedPrecondition {
		t.Fatalf("expected CodeFailedPrecondition for spec-less VM STOP, got %v", pErr)
	}
	if headNow, _ := eng.HeadRevision(); headNow != headBeforeNoSpec {
		t.Fatalf("HEAD must stay unchanged on no-spec-vm STOP, got %s -> %s", headBeforeNoSpec, headNow)
	}
	filesAfterNoSpec, _ := eng.CurrentTreeFiles()
	if string(filesAfterNoSpec[noSpecPath]) != string(noSpecYAML) {
		t.Fatalf("no-spec-vm raw bytes changed on rejected STOP")
	}

	officialExtraPath, _ := adapters.ManifestPath("prod-core", arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "official-extra-vm")
	officialExtraYAML := []byte(`apiVersion: kubevirt.io/v1
kind: VirtualMachine
metadata:
  name: official-extra-vm
  namespace: prod-core
  annotations:
    ark.cloud/tenant: prod-core
    ark.cloud/run-strategy: Always
spec:
  runStrategy: Always
  template:
    spec:
      domain:
        cpu:
          cores: 2
        devices:
          rng: {}
        memory:
          guest: 1024Mi
      volumes:
        - name: containerdisk
          containerDisk:
            image: quay.io/kubevirt/cirros-container-disk-demo:latest
`)
	if _, _, cErr := eng.CommitBundle(ctx, "admin", "127.0.0.1", "prod-core", "Seed official-extra-vm", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil, []gitengine.BundleOp{{Path: officialExtraPath, Content: officialExtraYAML}}); cErr != nil {
		t.Fatalf("seed official-extra-vm: %v", cErr)
	}
	store.UpsertWorkload(&arkv1.Workload{
		Id:       "official-extra-vm",
		TenantId: "prod-core",
		Name:     "official-extra-vm",
		Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_VM,
		Status:   arkv1.WorkloadStatus_WORKLOAD_STATUS_RUNNING,
		Spec:     &arkv1.WorkloadSpec{Vcpu: 2, MemoryMib: 1024},
	})
	if _, pErr := wlClient.PowerActionWorkload(ctx, connect.NewRequest(&arkv1.PowerActionWorkloadRequest{
		TenantId: "prod-core",
		Id:       "official-extra-vm",
		Action:   arkv1.PowerAction_POWER_ACTION_STOP,
	})); pErr != nil {
		t.Fatalf("STOP official-extra-vm failed: %v", pErr)
	}
	filesAfterOfficial, _ := eng.CurrentTreeFiles()
	gotOfficial := string(filesAfterOfficial[officialExtraPath])
	if !strings.Contains(gotOfficial, "runStrategy: Halted") || !strings.Contains(gotOfficial, "ark.cloud/run-strategy: Halted") || !strings.Contains(gotOfficial, "rng: {}") {
		t.Fatalf("official KubeVirt VM power mutation must preserve rng: {} and update runStrategy, got:\n%s", gotOfficial)
	}

	legacyVMPath, _ := adapters.ManifestPath("prod-core", arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "legacy-power-vm")
	legacyVMYAML := []byte("apiVersion: kubevirt.io/v1\nkind: VirtualMachine\nmetadata:\n  name: legacy-power-vm\n  namespace: prod-core\nspec:\n  id: legacy-power-vm\n  vcpu: 2\n  memory_mib: 1024\n")
	if _, _, cErr := eng.CommitBundle(ctx, "admin", "127.0.0.1", "prod-core", "Seed legacy-power-vm", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil, []gitengine.BundleOp{{Path: legacyVMPath, Content: legacyVMYAML}}); cErr != nil {
		t.Fatalf("seed legacy-power-vm: %v", cErr)
	}
	store.UpsertWorkload(&arkv1.Workload{
		Id:       "legacy-power-vm",
		TenantId: "prod-core",
		Name:     "legacy-power-vm",
		Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_VM,
		Status:   arkv1.WorkloadStatus_WORKLOAD_STATUS_RUNNING,
		Spec:     &arkv1.WorkloadSpec{Vcpu: 2, MemoryMib: 1024},
	})
	if _, pErr := wlClient.PowerActionWorkload(ctx, connect.NewRequest(&arkv1.PowerActionWorkloadRequest{
		TenantId: "prod-core",
		Id:       "legacy-power-vm",
		Action:   arkv1.PowerAction_POWER_ACTION_STOP,
	})); pErr != nil {
		t.Fatalf("STOP legacy-power-vm failed: %v", pErr)
	}
	filesAfterLegacy, _ := eng.CurrentTreeFiles()
	if !strings.Contains(string(filesAfterLegacy[legacyVMPath]), "runStrategy: Halted") {
		t.Fatalf("legacy VM explicit conversion on STOP must set runStrategy: Halted, got:\n%s", string(filesAfterLegacy[legacyVMPath]))
	}
}

func TestNamespaceManagementCasesExistingBaselineDefaultAndNewManaged(t *testing.T) {
	ctx := context.Background()
	eng, err := gitengine.OpenBare(filepath.Join(t.TempDir(), "state.git"), gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("OpenBare: %v", err)
	}
	if _, _, initErr := eng.CommitBundle(ctx, "system@ark", "127.0.0.1", "ark-system", "Init", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil, []gitengine.BundleOp{{Path: "tenants/.gitkeep", Content: []byte("")}}); initErr != nil {
		t.Fatalf("init CommitBundle: %v", initErr)
	}

	store := cache.NewStore(true)
	store.UpsertNode(&arkv1.Node{Name: "ark-lab-01", InternalIp: "192.168.200.72", CpuCores: 16, MemoryTotalMib: 32768, Ready: true})
	store.UpsertStoragePool(&arkv1.StoragePool{Name: "local-path", CsiDriver: "rancher.io/local-path", DefaultPool: true})
	store.UpsertNamespace("existing-baseline", map[string]string{
		"kubernetes.io/metadata.name":        "existing-baseline",
		"pod-security.kubernetes.io/enforce": "baseline",
	}, nil)

	val := validator.NewValidator(store, validator.StandaloneDryRunner{})
	srv := NewServer(store, eng, val, upgrade.NewManager(store, eng, nil), consoleproxy.NewProxy([]byte("test-secret"), store, nil))
	srv.BatchWatchdog().SetStandaloneAutoSettle(true)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	wlClient := arkv1connect.NewWorkloadServiceClient(ts.Client(), ts.URL)
	stClient := arkv1connect.NewStorageServiceClient(ts.Client(), ts.URL)

	if _, err := wlClient.CreateWorkload(ctx, connect.NewRequest(&arkv1.CreateWorkloadRequest{
		TenantId: "existing-baseline",
		Name:     "pod-base",
		Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_POD,
		Spec:     &arkv1.WorkloadSpec{Vcpu: 1, MemoryMib: 256, ImageRef: "nginx:1.27-alpine"},
	})); err != nil {
		t.Fatalf("CreateWorkload in existing-baseline: %v", err)
	}
	if _, err := stClient.CreateVolume(ctx, connect.NewRequest(&arkv1.CreateVolumeRequest{
		TenantId: "existing-baseline", Name: "vol-base", SizeGib: 5,
	})); err != nil {
		t.Fatalf("CreateVolume in existing-baseline: %v", err)
	}

	if _, err := wlClient.CreateWorkload(ctx, connect.NewRequest(&arkv1.CreateWorkloadRequest{
		TenantId: "default",
		Name:     "pod-def",
		Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_POD,
		Spec:     &arkv1.WorkloadSpec{Vcpu: 1, MemoryMib: 256, ImageRef: "nginx:1.27-alpine"},
	})); err != nil {
		t.Fatalf("CreateWorkload in default: %v", err)
	}
	if _, err := stClient.CreateVolume(ctx, connect.NewRequest(&arkv1.CreateVolumeRequest{
		TenantId: "default", Name: "vol-def", SizeGib: 5,
	})); err != nil {
		t.Fatalf("CreateVolume in default: %v", err)
	}

	if _, err := wlClient.CreateWorkload(ctx, connect.NewRequest(&arkv1.CreateWorkloadRequest{
		TenantId: "new-managed",
		Name:     "vm-managed",
		Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_VM,
		Spec:     &arkv1.WorkloadSpec{Vcpu: 2, MemoryMib: 1024, ImageRef: "quay.io/kubevirt/cirros-container-disk-demo:latest"},
	})); err != nil {
		t.Fatalf("CreateWorkload in new-managed: %v", err)
	}

	files, _ := eng.CurrentTreeFiles()
	if _, exists := files[adapters.NamespaceManifestPath("existing-baseline")]; exists {
		t.Fatalf("existing external baseline namespace must never get managed namespace.yaml")
	}
	if _, exists := files[adapters.NamespaceManifestPath("default")]; exists {
		t.Fatalf("default namespace must never get managed namespace.yaml")
	}
	nsNew, exists := files[adapters.NamespaceManifestPath("new-managed")]
	if !exists || !strings.Contains(string(nsNew), "app.kubernetes.io/managed-by: ark-control-plane") || !strings.Contains(string(nsNew), "pod-security.kubernetes.io/enforce: privileged") {
		t.Fatalf("new managed tenant must receive privileged managed namespace.yaml, got exists=%v\n%s", exists, string(nsNew))
	}
}

func TestCrossTenantNetworkReferencesRejectedUnderLeaseAndRestore(t *testing.T) {
	ctx := context.Background()
	eng, err := gitengine.OpenBare(filepath.Join(t.TempDir(), "state.git"), gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("OpenBare: %v", err)
	}
	aNetPath, _ := adapters.ManifestPath("tenant-a", arkv1.ResourceKind_RESOURCE_KIND_VPC, "a-net")
	aNetYAML, _ := adapters.BuildVpcYAML("tenant-a", "a-net", map[string]any{"cidr_block": "10.60.0.0/16"})
	if _, _, initErr := eng.CommitBundle(ctx, "system@ark", "127.0.0.1", "tenant-a", "Seed tenant-a VPC in Git only", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil, []gitengine.BundleOp{
		{Path: "tenants/.gitkeep", Content: []byte("")},
		{Path: aNetPath, Content: aNetYAML},
	}); initErr != nil {
		t.Fatalf("init CommitBundle: %v", initErr)
	}

	bSubHistPath, _ := adapters.ManifestPath("tenant-b", arkv1.ResourceKind_RESOURCE_KIND_SUBNET, "restore-sub")
	bSubHistYAML, _ := adapters.BuildSubnetYAML("tenant-b", "restore-sub", map[string]any{
		"vpc_id":     "reclaimed-vpc",
		"cidr_block": "10.70.1.0/24",
	})
	_, histRev, histErr := eng.CommitBundle(ctx, "admin@b", "127.0.0.1", "tenant-b", "Historical tenant-b subnet", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil, []gitengine.BundleOp{
		{Path: bSubHistPath, Content: bSubHistYAML},
	})
	if histErr != nil {
		t.Fatalf("commit historical subnet: %v", histErr)
	}
	aReclaimedPath, _ := adapters.ManifestPath("tenant-a", arkv1.ResourceKind_RESOURCE_KIND_VPC, "reclaimed-vpc")
	aReclaimedYAML, _ := adapters.BuildVpcYAML("tenant-a", "reclaimed-vpc", map[string]any{"cidr_block": "10.70.0.0/16"})
	if _, _, rErr := eng.CommitBundle(ctx, "admin@a", "127.0.0.1", "tenant-a", "Claim reclaimed-vpc for tenant-a", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil, []gitengine.BundleOp{
		{Path: bSubHistPath, Delete: true},
		{Path: aReclaimedPath, Content: aReclaimedYAML},
	}); rErr != nil {
		t.Fatalf("commit tenant-a reclaimed-vpc: %v", rErr)
	}

	store := cache.NewStore(true)
	store.UpsertNode(&arkv1.Node{Name: "ark-lab-01", InternalIp: "192.168.200.72", CpuCores: 8, MemoryTotalMib: 16384, Ready: true})
	store.UpsertSubnet(&arkv1.Subnet{
		Id:        "private-a",
		TenantId:  "tenant-a",
		VpcId:     "a-net",
		Name:      "private-a",
		CidrBlock: "10.60.1.0/24",
	})
	store.UpsertSubnet(&arkv1.Subnet{
		Id:        "ovn-default",
		TenantId:  "system",
		VpcId:     "ovn-cluster",
		Name:      "ovn-default",
		CidrBlock: "10.244.0.0/16",
	})

	val := validator.NewValidator(store, validator.StandaloneDryRunner{})
	srv := NewServer(store, eng, val, upgrade.NewManager(store, eng, nil), consoleproxy.NewProxy([]byte("test-secret"), store, nil))
	srv.BatchWatchdog().SetStandaloneAutoSettle(true)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	txClient := arkv1connect.NewTransactionServiceClient(ts.Client(), ts.URL)
	tmClient := arkv1connect.NewTimeMachineServiceClient(ts.Client(), ts.URL)

	headBeforeSub, _ := eng.HeadRevision()
	subSpec, _ := structpb.NewStruct(map[string]any{
		"vpc_id":     "a-net",
		"cidr_block": "10.60.2.0/24",
	})
	if _, subErr := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode: arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Operations: []*arkv1.TransactionOperation{{
			OperationId: "op-sub-cross-git",
			Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
			Kind:        arkv1.ResourceKind_RESOURCE_KIND_SUBNET,
			TenantId:    "tenant-b",
			TargetName:  "b-sub",
			Spec:        subSpec,
		}},
	})); subErr == nil || connect.CodeOf(subErr) != connect.CodePermissionDenied {
		t.Fatalf("expected CodePermissionDenied for Subnet/b-sub referencing Git-only tenant-a Vpc/a-net, got %v", subErr)
	}
	if headNow, _ := eng.HeadRevision(); headNow != headBeforeSub {
		t.Fatalf("HEAD changed on rejected cross-tenant Subnet commit: %s -> %s", headBeforeSub, headNow)
	}

	vmNoIPSpec, _ := structpb.NewStruct(map[string]any{
		"vcpu":       1,
		"memory_mib": 512,
		"image_ref":  "quay.io/kubevirt/cirros-container-disk-demo:latest",
		"nics": []any{
			map[string]any{"nic_name": "eth0", "subnet_id": "private-a"},
		},
	})
	if _, vmErr := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode: arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Operations: []*arkv1.TransactionOperation{{
			OperationId: "op-vm-cross-noip",
			Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
			Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
			TenantId:    "tenant-b",
			TargetName:  "b-vm",
			Spec:        vmNoIPSpec,
		}},
	})); vmErr == nil || connect.CodeOf(vmErr) != connect.CodePermissionDenied {
		t.Fatalf("expected CodePermissionDenied for VM/b-vm referencing tenant-a Subnet/private-a without explicit IP, got %v", vmErr)
	}
	if headNow, _ := eng.HeadRevision(); headNow != headBeforeSub {
		t.Fatalf("HEAD changed on rejected cross-tenant VM commit: %s -> %s", headBeforeSub, headNow)
	}

	valCrossResp, valCrossErr := txClient.ValidateTransaction(ctx, connect.NewRequest(&arkv1.ValidateTransactionRequest{
		Mode: arkv1.TransactionMode_TRANSACTION_MODE_STAGED,
		Operations: []*arkv1.TransactionOperation{{
			OperationId: "op-val-cross",
			Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
			Kind:        arkv1.ResourceKind_RESOURCE_KIND_SUBNET,
			TenantId:    "tenant-b",
			TargetName:  "b-sub",
			Spec:        subSpec,
		}},
	}))
	if valCrossErr != nil || valCrossResp.Msg.Valid {
		t.Fatalf("expected ValidateTransaction Valid=false for Git-only cross-tenant VPC ref, got resp=%+v err=%v", valCrossResp, valCrossErr)
	}

	simResp, simErr := tmClient.SimulateCherryPickRestore(ctx, connect.NewRequest(&arkv1.SimulateCherryPickRestoreRequest{
		TenantId:         "tenant-b",
		SourceRevisionId: histRev.Id,
		ResourceKind:     "Subnet",
		TargetName:       "restore-sub",
	}))
	if simErr != nil {
		t.Fatalf("SimulateCherryPickRestore: %v", simErr)
	}
	if simResp.Msg.Impact.SafeDryRunPassed || simResp.Msg.Impact.ConflictCode != "OWNER_CONFLICT" {
		t.Fatalf("expected SafeDryRunPassed=false OWNER_CONFLICT on cross-tenant restore simulate, got %+v", simResp.Msg.Impact)
	}
	if _, execErr := tmClient.ExecuteCherryPickRestore(ctx, connect.NewRequest(&arkv1.ExecuteCherryPickRestoreRequest{
		TenantId:               "tenant-b",
		SourceRevisionId:       histRev.Id,
		ResourceKind:           "Subnet",
		TargetName:             "restore-sub",
		ExpectedHeadRevisionId: headBeforeSub,
	})); execErr == nil || connect.CodeOf(execErr) != connect.CodePermissionDenied {
		t.Fatalf("expected CodePermissionDenied on cross-tenant ExecuteCherryPickRestore, got %v", execErr)
	}
	if headNow, _ := eng.HeadRevision(); headNow != headBeforeSub {
		t.Fatalf("HEAD changed on rejected cherry-pick restore: %s -> %s", headBeforeSub, headNow)
	}

	sharedSubSpec, _ := structpb.NewStruct(map[string]any{
		"vpc_id":     "ovn-cluster",
		"cidr_block": "10.62.1.0/24",
	})
	if _, okSubErr := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode: arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Operations: []*arkv1.TransactionOperation{{
			OperationId: "op-shared-sub",
			Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
			Kind:        arkv1.ResourceKind_RESOURCE_KIND_SUBNET,
			TenantId:    "tenant-b",
			TargetName:  "b-shared-sub",
			Spec:        sharedSubSpec,
		}},
	})); okSubErr != nil {
		t.Fatalf("expected shared ovn-cluster Subnet create to succeed, got %v", okSubErr)
	}

	sharedVMSpec, _ := structpb.NewStruct(map[string]any{
		"vcpu":       1,
		"memory_mib": 512,
		"image_ref":  "quay.io/kubevirt/cirros-container-disk-demo:latest",
		"nics": []any{
			map[string]any{"nic_name": "eth0", "subnet_id": "ovn-default"},
		},
	})
	if _, okVMErr := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode: arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Operations: []*arkv1.TransactionOperation{{
			OperationId: "op-shared-vm",
			Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
			Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
			TenantId:    "tenant-b",
			TargetName:  "b-shared-vm",
			Spec:        sharedVMSpec,
		}},
	})); okVMErr != nil {
		t.Fatalf("expected shared ovn-default VM create without explicit IP to succeed, got %v", okVMErr)
	}
}

func TestCommitCanonicalCapacityAndPowerPrecedenceAndMultiDocPowerReject(t *testing.T) {
	ctx := context.Background()
	eng, err := gitengine.OpenBare(filepath.Join(t.TempDir(), "state.git"), gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("OpenBare: %v", err)
	}
	store := cache.NewStore(true)
	store.UpsertNode(&arkv1.Node{
		Name:           "node-2c",
		InternalIp:     "192.168.200.72",
		CpuCores:       2,
		MemoryTotalMib: 2048,
		Ready:          true,
	})
	store.UpsertWorkload(&arkv1.Workload{
		Id:       "prod-core/vm-existing",
		TenantId: "prod-core",
		Name:     "vm-existing",
		Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_VM,
		Status:   arkv1.WorkloadStatus_WORKLOAD_STATUS_RUNNING,
		Spec:     &arkv1.WorkloadSpec{Vcpu: 2, MemoryMib: 2048},
	})
	if _, _, initErr := eng.CommitBundle(ctx, "system@ark", "127.0.0.1", "ark-system", "Init", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil, []gitengine.BundleOp{{Path: "tenants/.gitkeep", Content: []byte("")}}); initErr != nil {
		t.Fatalf("init CommitBundle: %v", initErr)
	}
	val := validator.NewValidator(store, validator.StandaloneDryRunner{})
	srv := NewServer(store, eng, val, upgrade.NewManager(store, eng, nil), consoleproxy.NewProxy([]byte("test-secret"), store, nil))
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	txClient := arkv1connect.NewTransactionServiceClient(ts.Client(), ts.URL)
	wlClient := arkv1connect.NewWorkloadServiceClient(ts.Client(), ts.URL)

	headBefore, _ := eng.HeadRevision()
	rejectCases := []struct {
		name string
		spec map[string]any
	}{
		{
			name: "over_capacity_3vcpu_4096mib",
			spec: map[string]any{"vcpu": 3, "memory_mib": 4096},
		},
		{
			name: "conflicting_always_and_running_false",
			spec: map[string]any{"vcpu": 3, "memory_mib": 4096, "run_strategy": "Always", "running": false},
		},
		{
			name: "conflicting_halted_and_running_true",
			spec: map[string]any{"vcpu": 3, "memory_mib": 4096, "run_strategy": "Halted", "running": true},
		},
		{
			name: "image_ref_only_defaults_1vcpu_512mib",
			spec: map[string]any{"image_ref": "quay.io/kubevirt/cirros-container-disk-demo:latest"},
		},
	}
	for _, tc := range rejectCases {
		st, sErr := structpb.NewStruct(tc.spec)
		if sErr != nil {
			t.Fatalf("%s structpb: %v", tc.name, sErr)
		}
		if _, cErr := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
			Mode: arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
			Operations: []*arkv1.TransactionOperation{{
				OperationId: "op-" + tc.name,
				Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-" + tc.name,
				Spec:        st,
			}},
		})); cErr == nil {
			t.Fatalf("%s: expected CommitTransaction rejection", tc.name)
		}
		if headNow, _ := eng.HeadRevision(); headNow != headBefore {
			t.Fatalf("%s: HEAD changed on rejected CommitTransaction: %s -> %s", tc.name, headBefore, headNow)
		}
	}

	haltedSpec, _ := structpb.NewStruct(map[string]any{
		"vcpu":         3,
		"memory_mib":   4096,
		"run_strategy": "Halted",
		"image_ref":    "quay.io/kubevirt/cirros-container-disk-demo:latest",
	})
	commitResp, cErr := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode: arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Operations: []*arkv1.TransactionOperation{{
			OperationId: "op-halted-ctrl",
			Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
			Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
			TenantId:    "prod-core",
			TargetName:  "vm-halted-ctrl",
			Spec:        haltedSpec,
		}},
	}))
	if cErr != nil {
		t.Fatalf("expected explicitly Halted VM control to succeed, got %v", cErr)
	}
	if commitResp.Msg.Receipt.Revision.Id == headBefore {
		t.Fatalf("expected HEAD to advance for Halted VM control")
	}
	filesAfterHalted, _ := eng.CurrentTreeFiles()
	haltedPath, _ := adapters.ManifestPath("prod-core", arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "vm-halted-ctrl")
	if !strings.Contains(string(filesAfterHalted[haltedPath]), "runStrategy: Halted") {
		t.Fatalf("expected runStrategy: Halted in committed Git YAML:\n%s", string(filesAfterHalted[haltedPath]))
	}

	companion := `---
apiVersion: v1
kind: ConfigMap
metadata:
  name: companion-cfg
  namespace: prod-core
data:
  keep: "true"
`
	officialMulti := `apiVersion: kubevirt.io/v1
kind: VirtualMachine
metadata:
  name: vm-multi-doc
  namespace: prod-core
  annotations:
    ark.cloud/tenant: prod-core
    ark.cloud/run-strategy: Always
spec:
  runStrategy: Always
  template:
    spec:
      domain:
        devices:
          rng: {}
` + companion
	legacyMulti := `apiVersion: kubevirt.io/v1
kind: VirtualMachine
metadata:
  name: vm-legacy-multi
  namespace: prod-core
  annotations:
    ark.cloud/tenant: prod-core
spec:
  vcpu: 1
  memory_mib: 512
` + companion
	malformedMulti := `apiVersion: kubevirt.io/v1
kind: VirtualMachine
metadata:
  name: vm-malformed-trail
  namespace: prod-core
  annotations:
    ark.cloud/tenant: prod-core
spec:
  runStrategy: Always
  template:
    spec:
      domain:
        devices:
          rng: {}
---
: bad: [yaml
`
	multiCases := []struct {
		vmName  string
		rawYAML string
	}{
		{"vm-multi-doc", officialMulti},
		{"vm-legacy-multi", legacyMulti},
		{"vm-malformed-trail", malformedMulti},
	}
	for _, tc := range multiCases {
		store.UpsertWorkload(&arkv1.Workload{
			Id:       "prod-core/" + tc.vmName,
			TenantId: "prod-core",
			Name:     tc.vmName,
			Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_VM,
			Status:   arkv1.WorkloadStatus_WORKLOAD_STATUS_RUNNING,
			Spec:     &arkv1.WorkloadSpec{Vcpu: 1, MemoryMib: 512},
		})
		vmPath, _ := adapters.ManifestPath("prod-core", arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, tc.vmName)
		if _, _, wErr := eng.CommitBundle(ctx, "seed", "127.0.0.1", "prod-core", "seed "+tc.vmName, arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil,
			[]gitengine.BundleOp{{Path: vmPath, Content: []byte(tc.rawYAML)}}); wErr != nil {
			t.Fatalf("seed %s: %v", tc.vmName, wErr)
		}
		beforeMultiHead, _ := eng.HeadRevision()
		if _, pErr := wlClient.PowerActionWorkload(ctx, connect.NewRequest(&arkv1.PowerActionWorkloadRequest{
			TenantId: "prod-core",
			Id:       tc.vmName,
			Action:   arkv1.PowerAction_POWER_ACTION_STOP,
		})); pErr == nil || connect.CodeOf(pErr) != connect.CodeFailedPrecondition {
			t.Fatalf("%s: expected CodeFailedPrecondition on STOP for multi-doc YAML, got %v", tc.vmName, pErr)
		}
		if afterHead, _ := eng.HeadRevision(); afterHead != beforeMultiHead {
			t.Fatalf("%s: HEAD changed on rejected multi-doc STOP: %s -> %s", tc.vmName, beforeMultiHead, afterHead)
		}
		filesNow, _ := eng.CurrentTreeFiles()
		if string(filesNow[vmPath]) != tc.rawYAML {
			t.Fatalf("%s: multi-doc YAML bytes altered despite rejection:\n%s", tc.vmName, string(filesNow[vmPath]))
		}
	}
}
