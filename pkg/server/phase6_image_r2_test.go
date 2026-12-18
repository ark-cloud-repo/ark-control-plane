package server

import (
	"context"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/ark-cloud-os/ark-control-plane/pkg/adapters"
	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	"github.com/ark-cloud-os/ark-control-plane/pkg/gitengine"
	"github.com/ark-cloud-os/ark-control-plane/pkg/images"
	"github.com/ark-cloud-os/ark-control-plane/pkg/upgrade"
	"github.com/ark-cloud-os/ark-control-plane/pkg/validator"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"github.com/ark-cloud-os/ark-proto/gen/go/ark/v1/arkv1connect"
	"google.golang.org/protobuf/types/known/structpb"
	"gopkg.in/yaml.v3"
)

func newPhase6ServerR2Harness(t *testing.T) (
	*Server,
	*httptest.Server,
	*cache.Store,
	*gitengine.Engine,
	*images.Registry,
) {
	t.Helper()
	ctx := context.Background()
	eng, err := gitengine.OpenBare(filepath.Join(t.TempDir(), "state.git"), gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("OpenBare: %v", err)
	}
	store := cache.NewStore(true)
	if err := store.Seed(ctx, eng); err != nil {
		t.Fatalf("Seed: %v", err)
	}
	store.UpsertStoragePool(&arkv1.StoragePool{Name: "ceph-nvme-block", DefaultPool: true})
	store.UpsertVpc(&arkv1.Vpc{Id: "ovn-cluster", TenantId: "system", Name: "ovn-cluster", CidrBlock: "10.20.0.0/16", Synced: true})
	store.UpsertSubnet(&arkv1.Subnet{Id: "sub-app", TenantId: "prod-core", VpcId: "ovn-cluster", Name: "sub-app", CidrBlock: "10.20.1.0/24", GatewayIp: "10.20.1.1", Synced: true})
	store.UpsertNode(&arkv1.Node{Name: "ark-lab-01", InternalIp: "192.168.200.72", CpuCores: 16, MemoryTotalMib: 65536, Ready: true})

	reg := images.NewRegistry(images.RegistryOptions{
		Backend: images.NewMemoryBackend(),
		PoolExists: func(name string) bool {
			_, ok := store.GetStoragePool(name)
			return ok
		},
		DefaultPool: func() string { return "ceph-nvme-block" },
	})
	reg.SetLiveSynced(true)
	reg.SyncGitReferences(nil)

	val := validator.NewValidator(store, validator.StandaloneDryRunner{})
	val.SetImageLookup(reg.GetImage)
	upg := upgrade.NewManager(store, eng, nil)

	srv := NewServerWithOptions(store, eng, val, upg, nil, ServerOptions{
		DisableBatchWatchdog: true,
		ImageRegistry:        reg,
	})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return srv, ts, store, eng, reg
}

func TestR2ServerGitSerializationAndFailClosedDelete(t *testing.T) {
	ctx := context.Background()
	_, ts, _, _, reg := newPhase6ServerR2Harness(t)
	imgCli := arkv1connect.NewImageServiceClient(ts.Client(), ts.URL)
	wkCli := arkv1connect.NewWorkloadServiceClient(ts.Client(), ts.URL)

	regResp, err := imgCli.RegisterOciImage(ctx, connect.NewRequest(&arkv1.RegisterOciImageRequest{
		Name:   "failclosed-oci",
		OciRef: "ghcr.io/ark/debian:12",
	}))
	if err != nil {
		t.Fatalf("RegisterOciImage: %v", err)
	}
	imgID := regResp.Msg.Image.Id

	reg.MarkGitUnsynced()
	if _, err := imgCli.DeleteImage(ctx, connect.NewRequest(&arkv1.DeleteImageRequest{Id: imgID})); err == nil || connect.CodeOf(err) != connect.CodeUnavailable {
		t.Fatalf("expected CodeUnavailable when Git tree unsynced, got %v", err)
	}

	reg.SyncGitReferences(nil)
	if _, err := wkCli.CreateWorkload(ctx, connect.NewRequest(&arkv1.CreateWorkloadRequest{
		TenantId: "prod-core",
		Name:     "vm-git-lock",
		Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_VM,
		Spec: &arkv1.WorkloadSpec{
			Vcpu:      2,
			MemoryMib: 2048,
			ImageId:   imgID,
			Nics:      []*arkv1.NetworkAttachment{{NicName: "eth0", SubnetId: "sub-app", IpAddress: "10.20.1.41"}},
		},
	})); err != nil {
		t.Fatalf("CreateWorkload: %v", err)
	}

	cur, ok := reg.GetImage(imgID)
	if !ok || cur.ActiveClones != 1 {
		t.Fatalf("expected committed VM immediately reflected as ActiveClones=1 via OnCommitted tree observer, got ok=%v clones=%d", ok, cur.ActiveClones)
	}
	if _, err := imgCli.DeleteImage(ctx, connect.NewRequest(&arkv1.DeleteImageRequest{Id: imgID})); err == nil || connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("expected DeleteImage blocked while committed VM references image, got %v", err)
	}
}

func TestC1ServerRBACAndImporterDenyEgressAutoEmission(t *testing.T) {
	ctx := context.Background()
	rawYAML, err := os.ReadFile(filepath.Join("..", "..", "deploy", "k8s", "rbac.yaml"))
	if err != nil {
		t.Fatalf("read deploy/k8s/rbac.yaml: %v", err)
	}

	type k8sDoc struct {
		Kind     string `yaml:"kind"`
		Metadata struct {
			Name      string `yaml:"name"`
			Namespace string `yaml:"namespace"`
		} `yaml:"metadata"`
		Rules []struct {
			Resources []string `yaml:"resources"`
			Verbs     []string `yaml:"verbs"`
		} `yaml:"rules"`
		RoleRef struct {
			Kind string `yaml:"kind"`
			Name string `yaml:"name"`
		} `yaml:"roleRef"`
	}

	var foundControlPlaneCR bool
	for _, part := range strings.Split(string(rawYAML), "\n---") {
		if strings.TrimSpace(part) == "" {
			continue
		}
		var doc k8sDoc
		if err := yaml.Unmarshal([]byte(part), &doc); err != nil {
			t.Fatalf("unmarshal rbac doc: %v", err)
		}
		if doc.Kind == "ClusterRole" && doc.Metadata.Name == "ark-control-plane" {
			foundControlPlaneCR = true
			for _, rule := range doc.Rules {
				for _, res := range rule.Resources {
					if res == "secrets" {
						t.Fatalf("ClusterRole/ark-control-plane must not grant cluster-wide secrets access")
					}
				}
			}
		}
		if doc.Metadata.Name == "ark-cloudinit-secret-manager" || doc.RoleRef.Name == "ark-cloudinit-secret-manager" {
			t.Fatalf("unexpected cloud-init RBAC object in C1 split: %+v", doc)
		}
	}
	if !foundControlPlaneCR {
		t.Fatalf("missing ClusterRole/ark-control-plane")
	}

	_, ts, _, eng, _ := newPhase6ServerR2Harness(t)
	nsBytes, err := adapters.BuildNamespaceYAML("existing-managed")
	if err != nil {
		t.Fatalf("BuildNamespaceYAML: %v", err)
	}
	if _, _, err := eng.CommitBundle(ctx, "seed", "127.0.0.1", "existing-managed", "seed namespace without netpol", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil, []gitengine.BundleOp{
		{Path: adapters.NamespaceManifestPath("existing-managed"), Content: nsBytes},
	}); err != nil {
		t.Fatalf("seed existing-managed namespace: %v", err)
	}

	txCli := arkv1connect.NewTransactionServiceClient(ts.Client(), ts.URL)
	volSpec, _ := structpb.NewStruct(map[string]any{
		"size_gib":     10,
		"storage_pool": "ceph-nvme-block",
	})
	if _, err := txCli.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode: arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Operations: []*arkv1.TransactionOperation{{
			OperationId: "op-vol-existing-tenant",
			Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
			Kind:        arkv1.ResourceKind_RESOURCE_KIND_VOLUME,
			TenantId:    "existing-managed",
			TargetName:  "vol-existing",
			Spec:        volSpec,
		}},
	})); err != nil {
		t.Fatalf("CommitTransaction existing-managed: %v", err)
	}

	files, err := eng.CurrentTreeFiles()
	if err != nil {
		t.Fatalf("CurrentTreeFiles: %v", err)
	}
	if _, ok := files["tenants/existing-managed/cloudinit-rbac.yaml"]; ok {
		t.Fatalf("C1 split must not emit cloudinit-rbac.yaml")
	}
	if _, ok := files[adapters.TenantCDIImporterDenyEgressPath("existing-managed")]; !ok {
		t.Fatalf("expected auto-emitted %s for existing managed tenant", adapters.TenantCDIImporterDenyEgressPath("existing-managed"))
	}
}

func TestR2ServerWatchImagesSentinelAndOverflow(t *testing.T) {
	ctx := context.Background()
	_, ts, _, _, reg := newPhase6ServerR2Harness(t)
	imgCli := arkv1connect.NewImageServiceClient(ts.Client(), ts.URL)

	oci, err := imgCli.RegisterOciImage(ctx, connect.NewRequest(&arkv1.RegisterOciImageRequest{
		Name:   "watch-sentinel",
		OciRef: "ghcr.io/ark/alpine:3.20",
	}))
	if err != nil {
		t.Fatalf("RegisterOciImage: %v", err)
	}

	wCtx, cancelWatch := context.WithTimeout(ctx, 2*time.Second)
	defer cancelWatch()
	stream, err := imgCli.WatchImages(wCtx, connect.NewRequest(&arkv1.WatchImagesRequest{}))
	if err != nil {
		t.Fatalf("WatchImages: %v", err)
	}
	if !stream.Receive() {
		t.Fatalf("expected initial snapshot item, err=%v", stream.Err())
	}
	first := stream.Msg()
	if first.EventType != arkv1.WatchEventType_WATCH_EVENT_TYPE_SNAPSHOT || first.Image == nil || first.Image.Id != oci.Msg.Image.Id {
		t.Fatalf("unexpected first snapshot frame: %+v", first)
	}
	if !stream.Receive() {
		t.Fatalf("expected end-of-snapshot sentinel frame, err=%v", stream.Err())
	}
	sentinel := stream.Msg()
	if sentinel.EventType != arkv1.WatchEventType_WATCH_EVENT_TYPE_SNAPSHOT || sentinel.Image != nil || sentinel.DeletedId != "" {
		t.Fatalf("expected empty SNAPSHOT end-of-snapshot sentinel, got %+v", sentinel)
	}
	cancelWatch()
	_ = stream.Close()

	slowCtx, cancelSlow := context.WithTimeout(ctx, 3*time.Second)
	defer cancelSlow()
	slowStream, err := imgCli.WatchImages(slowCtx, connect.NewRequest(&arkv1.WatchImagesRequest{}))
	if err != nil {
		t.Fatalf("WatchImages slow: %v", err)
	}
	defer func() { _ = slowStream.Close() }()

	time.Sleep(50 * time.Millisecond)
	for i := 0; i < 80; i++ {
		_, rel, rErr := reg.ReserveClone(oci.Msg.Image.Id, "prod-core", "vm-burst")
		if rErr != nil {
			t.Fatalf("ReserveClone %d: %v", i, rErr)
		}
		rel(false)
	}

	for slowStream.Receive() {
	}
	if connect.CodeOf(slowStream.Err()) != connect.CodeAborted {
		t.Fatalf("expected connect.CodeAborted on WatchImages overflow, got code=%v err=%v", connect.CodeOf(slowStream.Err()), slowStream.Err())
	}
}

func TestR2ServerCatalogImageRefConflictAndPatchResolution(t *testing.T) {
	ctx := context.Background()
	_, ts, store, eng, reg := newPhase6ServerR2Harness(t)
	imgCli := arkv1connect.NewImageServiceClient(ts.Client(), ts.URL)
	wkCli := arkv1connect.NewWorkloadServiceClient(ts.Client(), ts.URL)
	txCli := arkv1connect.NewTransactionServiceClient(ts.Client(), ts.URL)

	regA, err := imgCli.RegisterOciImage(ctx, connect.NewRequest(&arkv1.RegisterOciImageRequest{
		Name:       "oci-a",
		OsFamily:   "Ubuntu 24.04",
		Arch:       "amd64",
		OciRef:     "ghcr.io/ark/ubuntu-a:24.04",
		MinDiskGib: 10,
	}))
	if err != nil {
		t.Fatalf("RegisterOciImage A: %v", err)
	}
	idA := regA.Msg.Image.Id

	if _, err := wkCli.CreateWorkload(ctx, connect.NewRequest(&arkv1.CreateWorkloadRequest{
		TenantId: "prod-core",
		Name:     "vm-conflict",
		Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_VM,
		Spec: &arkv1.WorkloadSpec{
			Vcpu:      2,
			MemoryMib: 2048,
			ImageId:   idA,
			ImageRef:  "ghcr.io/evil/b:latest",
			Nics:      []*arkv1.NetworkAttachment{{NicName: "eth0", SubnetId: "sub-app", IpAddress: "10.20.1.51"}},
		},
	})); err == nil || connect.CodeOf(err) != connect.CodeInvalidArgument || !strings.Contains(err.Error(), "IMAGE_REF_CONFLICT") {
		t.Fatalf("expected InvalidArgument IMAGE_REF_CONFLICT on CreateWorkload, got %v", err)
	}
	if curA, ok := reg.GetImage(idA); !ok || curA.ActiveClones != 0 {
		t.Fatalf("expected ActiveClones=0 after rejected CreateWorkload, got ok=%v clones=%d", ok, curA.ActiveClones)
	}

	conflictSpec, _ := structpb.NewStruct(map[string]any{
		"vcpu":       2,
		"memory_mib": 2048,
		"image_id":   idA,
		"image_ref":  "ghcr.io/evil/b:latest",
		"nics":       []any{map[string]any{"nic_name": "eth0", "subnet_id": "sub-app", "ip_address": "10.20.1.51"}},
	})
	if _, err := txCli.ValidateTransaction(ctx, connect.NewRequest(&arkv1.ValidateTransactionRequest{
		Mode: arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Operations: []*arkv1.TransactionOperation{{
			OperationId: "op-val-conflict",
			Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
			Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
			TenantId:    "prod-core",
			TargetName:  "vm-conflict",
			Spec:        conflictSpec,
		}},
	})); err == nil || connect.CodeOf(err) != connect.CodeInvalidArgument || !strings.Contains(err.Error(), "IMAGE_REF_CONFLICT") {
		t.Fatalf("expected InvalidArgument IMAGE_REF_CONFLICT on ValidateTransaction, got %v", err)
	}

	if _, err := wkCli.CreateWorkload(ctx, connect.NewRequest(&arkv1.CreateWorkloadRequest{
		TenantId: "prod-core",
		Name:     "vm-oci-clean",
		Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_VM,
		Spec: &arkv1.WorkloadSpec{
			Vcpu:      2,
			MemoryMib: 2048,
			ImageId:   idA,
			Nics:      []*arkv1.NetworkAttachment{{NicName: "eth0", SubnetId: "sub-app", IpAddress: "10.20.1.52"}},
		},
	})); err != nil {
		t.Fatalf("CreateWorkload clean OCI catalog: %v", err)
	}
	files, err := eng.CurrentTreeFiles()
	if err != nil {
		t.Fatalf("CurrentTreeFiles: %v", err)
	}
	cleanPath, err := adapters.ManifestPath("prod-core", arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "vm-oci-clean")
	if err != nil {
		t.Fatalf("ManifestPath vm-oci-clean: %v", err)
	}
	if cleanYAML := string(files[cleanPath]); !strings.Contains(cleanYAML, "ghcr.io/ark/ubuntu-a:24.04") {
		t.Fatalf("expected committed YAML to contain catalog OCI ref, got:\n%s", cleanYAML)
	}

	if _, err := wkCli.CreateWorkload(ctx, connect.NewRequest(&arkv1.CreateWorkloadRequest{
		TenantId: "prod-core",
		Name:     "vm-direct-b",
		Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_VM,
		Spec: &arkv1.WorkloadSpec{
			Vcpu:      2,
			MemoryMib: 2048,
			ImageRef:  "ghcr.io/legacy/b:1",
			Nics:      []*arkv1.NetworkAttachment{{NicName: "eth0", SubnetId: "sub-app", IpAddress: "10.20.1.53"}},
		},
	})); err != nil {
		t.Fatalf("CreateWorkload direct OCI B: %v", err)
	}

	if _, err := wkCli.UpdateWorkload(ctx, connect.NewRequest(&arkv1.UpdateWorkloadRequest{
		TenantId: "prod-core",
		Id:       "vm-direct-b",
		Spec: &arkv1.WorkloadSpec{
			Vcpu:      2,
			MemoryMib: 2048,
			ImageId:   idA,
			ImageRef:  "ghcr.io/legacy/b:1",
			Nics:      []*arkv1.NetworkAttachment{{NicName: "eth0", SubnetId: "sub-app", IpAddress: "10.20.1.53"}},
		},
	})); err == nil || connect.CodeOf(err) != connect.CodeInvalidArgument || !strings.Contains(err.Error(), "IMAGE_REF_CONFLICT") {
		t.Fatalf("expected InvalidArgument IMAGE_REF_CONFLICT on UpdateWorkload mixing A and B, got %v", err)
	}

	wlB, ok := store.GetWorkload("prod-core", "vm-direct-b")
	if !ok {
		t.Fatalf("missing vm-direct-b in store")
	}
	patchToA, _ := structpb.NewStruct(map[string]any{"image_id": idA})
	if _, err := txCli.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode: arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Operations: []*arkv1.TransactionOperation{{
			OperationId:                "op-patch-switch-a",
			Action:                     arkv1.OperationAction_OPERATION_ACTION_UPDATE,
			Kind:                       arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
			TenantId:                   "prod-core",
			TargetName:                 "vm-direct-b",
			ExpectedResourceRevisionId: wlB.Revision.Id,
			PatchUpdate:                true,
			Spec:                       patchToA,
		}},
	})); err != nil {
		t.Fatalf("PatchUpdate switching direct OCI B to catalog A: %v", err)
	}
	files, _ = eng.CurrentTreeFiles()
	patchedPath, _ := adapters.ManifestPath("prod-core", arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "vm-direct-b")
	patchedYAML := string(files[patchedPath])
	if !strings.Contains(patchedYAML, "ghcr.io/ark/ubuntu-a:24.04") || strings.Contains(patchedYAML, "ghcr.io/legacy/b:1") {
		t.Fatalf("expected PatchUpdate to resolve containerDisk to A and overwrite stale B, got:\n%s", patchedYAML)
	}

	wlB2, ok := store.GetWorkload("prod-core", "vm-direct-b")
	if !ok {
		t.Fatalf("missing vm-direct-b after patch")
	}
	patchConflictingRef, _ := structpb.NewStruct(map[string]any{"image_ref": "ghcr.io/evil/b:2"})
	if _, err := txCli.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode: arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Operations: []*arkv1.TransactionOperation{{
			OperationId:                "op-patch-conflict-ref",
			Action:                     arkv1.OperationAction_OPERATION_ACTION_UPDATE,
			Kind:                       arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
			TenantId:                   "prod-core",
			TargetName:                 "vm-direct-b",
			ExpectedResourceRevisionId: wlB2.Revision.Id,
			PatchUpdate:                true,
			Spec:                       patchConflictingRef,
		}},
	})); err == nil || connect.CodeOf(err) != connect.CodeInvalidArgument || !strings.Contains(err.Error(), "IMAGE_REF_CONFLICT") {
		t.Fatalf("expected InvalidArgument IMAGE_REF_CONFLICT on PatchUpdate injecting conflicting image_ref, got %v", err)
	}

	ch0, ch1, digest := makeTestQCOW2Stream(12, 4096)
	initGold, err := imgCli.InitImageUpload(ctx, connect.NewRequest(&arkv1.InitImageUploadRequest{
		Name:              "golden-ubuntu",
		OsFamily:          "Ubuntu",
		Arch:              "amd64",
		Format:            arkv1.ImageFormat_IMAGE_FORMAT_QCOW2,
		StoragePool:       "ceph-nvme-block",
		ExpectedSizeBytes: uint64(len(ch0) + len(ch1)),
		VirtualDiskGib:    12,
		Sha256Checksum:    digest,
	}))
	if err != nil {
		t.Fatalf("InitImageUpload golden: %v", err)
	}
	goldID := initGold.Msg.Image.Id
	goldTok := initGold.Msg.UploadSessionToken
	if _, err := imgCli.UploadImageChunk(ctx, connect.NewRequest(&arkv1.UploadImageChunkRequest{
		ImageId: goldID, UploadSessionToken: goldTok, SequenceNumber: 0, ByteOffset: 0, Data: ch0,
	})); err != nil {
		t.Fatalf("UploadImageChunk 0: %v", err)
	}
	if _, err := imgCli.UploadImageChunk(ctx, connect.NewRequest(&arkv1.UploadImageChunkRequest{
		ImageId: goldID, UploadSessionToken: goldTok, SequenceNumber: 1, ByteOffset: uint64(len(ch0)), Data: ch1,
	})); err != nil {
		t.Fatalf("UploadImageChunk 1: %v", err)
	}
	if _, err := imgCli.CompleteImageUpload(ctx, connect.NewRequest(&arkv1.CompleteImageUploadRequest{
		ImageId: goldID, UploadSessionToken: goldTok, TotalChunks: 2, TotalBytes: uint64(len(ch0) + len(ch1)), Sha256Checksum: digest,
	})); err != nil {
		t.Fatalf("CompleteImageUpload golden: %v", err)
	}

	if _, err := wkCli.CreateWorkload(ctx, connect.NewRequest(&arkv1.CreateWorkloadRequest{
		TenantId: "prod-core",
		Name:     "vm-golden-conflict",
		Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_VM,
		Spec: &arkv1.WorkloadSpec{
			Vcpu:      2,
			MemoryMib: 2048,
			ImageId:   goldID,
			ImageRef:  "ghcr.io/evil/b:2",
			Nics:      []*arkv1.NetworkAttachment{{NicName: "eth0", SubnetId: "sub-app", IpAddress: "10.20.1.54"}},
		},
	})); err == nil || connect.CodeOf(err) != connect.CodeInvalidArgument || !strings.Contains(err.Error(), "IMAGE_REF_CONFLICT") {
		t.Fatalf("expected InvalidArgument IMAGE_REF_CONFLICT for non-OCI golden + image_ref, got %v", err)
	}

	if _, err := wkCli.CreateWorkload(ctx, connect.NewRequest(&arkv1.CreateWorkloadRequest{
		TenantId: "prod-core",
		Name:     "vm-switch-to-golden",
		Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_VM,
		Spec: &arkv1.WorkloadSpec{
			Vcpu:      2,
			MemoryMib: 2048,
			ImageRef:  "ghcr.io/legacy/b:1",
			Nics:      []*arkv1.NetworkAttachment{{NicName: "eth0", SubnetId: "sub-app", IpAddress: "10.20.1.55"}},
		},
	})); err != nil {
		t.Fatalf("CreateWorkload vm-switch-to-golden: %v", err)
	}
	wlGold, ok := store.GetWorkload("prod-core", "vm-switch-to-golden")
	if !ok {
		t.Fatalf("missing vm-switch-to-golden in store")
	}
	patchToGolden, _ := structpb.NewStruct(map[string]any{"image_id": goldID})
	if _, err := txCli.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode: arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Operations: []*arkv1.TransactionOperation{{
			OperationId:                "op-patch-switch-golden",
			Action:                     arkv1.OperationAction_OPERATION_ACTION_UPDATE,
			Kind:                       arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
			TenantId:                   "prod-core",
			TargetName:                 "vm-switch-to-golden",
			ExpectedResourceRevisionId: wlGold.Revision.Id,
			PatchUpdate:                true,
			Spec:                       patchToGolden,
		}},
	})); err != nil {
		t.Fatalf("PatchUpdate switching direct OCI to golden image: %v", err)
	}
	files, _ = eng.CurrentTreeFiles()
	goldenPath, _ := adapters.ManifestPath("prod-core", arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "vm-switch-to-golden")
	goldenYAML := string(files[goldenPath])
	if !strings.Contains(goldenYAML, "dataVolumeTemplates") || strings.Contains(goldenYAML, "ghcr.io/legacy/b:1") {
		t.Fatalf("expected PatchUpdate to emit dataVolumeTemplates and strip stale image_ref, got:\n%s", goldenYAML)
	}
}
