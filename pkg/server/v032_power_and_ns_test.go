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

	_, err = txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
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

	if _, err := wlClient.PowerActionWorkload(ctx, connect.NewRequest(&arkv1.PowerActionWorkloadRequest{
		TenantId: "prod-core",
		Id:       "lab-vm-01",
		Action:   arkv1.PowerAction_POWER_ACTION_STOP,
	})); err != nil {
		t.Fatalf("PowerAction STOP: %v", err)
	}
	stopFiles, _ := eng.CurrentTreeFiles()
	if !strings.Contains(string(stopFiles[vmPath]), "runStrategy: Halted") {
		t.Fatalf("expected runStrategy: Halted in Git after STOP:\n%s", string(stopFiles[vmPath]))
	}

	if _, err := wlClient.PowerActionWorkload(ctx, connect.NewRequest(&arkv1.PowerActionWorkloadRequest{
		TenantId: "prod-core",
		Id:       "lab-vm-01",
		Action:   arkv1.PowerAction_POWER_ACTION_START,
	})); err != nil {
		t.Fatalf("PowerAction START: %v", err)
	}
	startFiles, _ := eng.CurrentTreeFiles()
	if !strings.Contains(string(startFiles[vmPath]), "runStrategy: Always") {
		t.Fatalf("expected runStrategy: Always in Git after START:\n%s", string(startFiles[vmPath]))
	}

	if _, err := wlClient.PowerActionWorkload(ctx, connect.NewRequest(&arkv1.PowerActionWorkloadRequest{
		TenantId: "prod-core",
		Id:       "lab-vm-01",
		Action:   arkv1.PowerAction_POWER_ACTION_PAUSE,
	})); err != nil {
		t.Fatalf("PowerAction PAUSE: %v", err)
	}
	pauseFiles, _ := eng.CurrentTreeFiles()
	if !strings.Contains(string(pauseFiles[vmPath]), "runStrategy: Always") || !strings.Contains(string(pauseFiles[vmPath]), `ark.cloud/paused: "true"`) {
		t.Fatalf("expected PAUSE to preserve runStrategy and annotate paused:\n%s", string(pauseFiles[vmPath]))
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

	if _, err := wlClient.DeleteWorkload(ctx, connect.NewRequest(&arkv1.DeleteWorkloadRequest{
		TenantId: "prod-core",
		Id:       "lab-vm-01",
	})); err != nil {
		t.Fatalf("DeleteWorkload: %v", err)
	}
	afterDeleteFiles, _ := eng.CurrentTreeFiles()
	if _, nsStillPresent := afterDeleteFiles[adapters.NamespaceManifestPath("prod-core")]; !nsStillPresent {
		t.Fatalf("expected namespace.yaml preserved after deleting workload")
	}
}
