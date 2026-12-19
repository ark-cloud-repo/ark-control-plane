package server

import (
	"context"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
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
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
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

func newPhase6ServerR2CloudInitHarness(t *testing.T) (
	*Server,
	*httptest.Server,
	*cache.Store,
	*gitengine.Engine,
	*images.Registry,
	*images.CloudInitManager,
	*images.MemoryCloudInitSecretStore,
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

	ciStore := images.NewMemoryCloudInitSecretStore()
	ciMgr := images.NewCloudInitManager(ciStore)
	ciMgr.SetLiveSynced(true)

	val := validator.NewValidator(store, validator.StandaloneDryRunner{})
	val.SetImageLookup(reg.GetImage)
	upg := upgrade.NewManager(store, eng, nil)

	srv := NewServerWithOptions(store, eng, val, upg, nil, ServerOptions{
		DisableBatchWatchdog: true,
		ImageRegistry:        reg,
		CloudInitManager:     ciMgr,
	})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return srv, ts, store, eng, reg, ciMgr, ciStore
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

	var foundControlPlaneCR, foundSecretMgrCR, foundDefaultRB bool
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
		if doc.Kind == "ClusterRole" && doc.Metadata.Name == "ark-cloudinit-secret-manager" {
			foundSecretMgrCR = true
			if len(doc.Rules) != 1 || len(doc.Rules[0].Resources) != 1 || doc.Rules[0].Resources[0] != "secrets" {
				t.Fatalf("unexpected rules in ClusterRole/ark-cloudinit-secret-manager: %+v", doc.Rules)
			}
		}
		if doc.Kind == "ClusterRoleBinding" && doc.RoleRef.Name == "ark-cloudinit-secret-manager" {
			t.Fatalf("ark-cloudinit-secret-manager must never have a ClusterRoleBinding")
		}
		if doc.Kind == "RoleBinding" && doc.Metadata.Name == "ark-cloudinit-secret-manager" && doc.Metadata.Namespace == "default" {
			foundDefaultRB = true
		}
	}
	if !foundControlPlaneCR || !foundSecretMgrCR || !foundDefaultRB {
		t.Fatalf("missing expected RBAC docs cp=%v secretMgr=%v defaultRB=%v", foundControlPlaneCR, foundSecretMgrCR, foundDefaultRB)
	}

	_, ts, _, eng, _ := newPhase6ServerR2Harness(t)
	nsBytes, err := adapters.BuildNamespaceYAML("existing-managed")
	if err != nil {
		t.Fatalf("BuildNamespaceYAML: %v", err)
	}
	if _, _, err := eng.CommitBundle(ctx, "seed", "127.0.0.1", "existing-managed", "seed namespace without policies", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil, []gitengine.BundleOp{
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
	if _, ok := files[adapters.TenantCloudInitRBACPath("existing-managed")]; !ok {
		t.Fatalf("expected auto-emitted %s for existing managed tenant", adapters.TenantCloudInitRBACPath("existing-managed"))
	}
	if _, ok := files[adapters.TenantCDIImporterDenyEgressPath("existing-managed")]; !ok {
		t.Fatalf("expected auto-emitted %s for existing managed tenant", adapters.TenantCDIImporterDenyEgressPath("existing-managed"))
	}
	if _, ok := files[adapters.TenantCDICloneRBACPath("existing-managed")]; !ok {
		t.Fatalf("expected auto-emitted %s for existing managed tenant", adapters.TenantCDICloneRBACPath("existing-managed"))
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

type leaseGate struct {
	mu      sync.Mutex
	armed   bool
	entered chan struct{}
	release chan struct{}
	inner   gitengine.Lease
}

func (g *leaseGate) arm() (entered <-chan struct{}, release func()) {
	g.mu.Lock()
	defer g.mu.Unlock()
	ent := make(chan struct{})
	rel := make(chan struct{})
	g.armed = true
	g.entered = ent
	g.release = rel
	return ent, func() {
		g.mu.Lock()
		g.armed = false
		g.mu.Unlock()
		close(rel)
	}
}

func (g *leaseGate) Acquire(ctx context.Context) error {
	g.mu.Lock()
	armed := g.armed
	ent := g.entered
	rel := g.release
	g.mu.Unlock()
	if armed {
		close(ent)
		select {
		case <-rel:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return g.inner.Acquire(ctx)
}

func (g *leaseGate) Release(ctx context.Context) error {
	return g.inner.Release(ctx)
}

func TestR3ServerLeaseWaitOCIOwnershipLossAndRefMutationAbortsCommit(t *testing.T) {
	ctx := context.Background()
	gate := &leaseGate{inner: gitengine.NewMutexLease()}
	eng, err := gitengine.OpenBare(filepath.Join(t.TempDir(), "state.git"), gate)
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

	imgCli := arkv1connect.NewImageServiceClient(ts.Client(), ts.URL)
	wkCli := arkv1connect.NewWorkloadServiceClient(ts.Client(), ts.URL)

	ociA, err := imgCli.RegisterOciImage(ctx, connect.NewRequest(&arkv1.RegisterOciImageRequest{
		Name:   "oci-lease-a",
		OciRef: "ghcr.io/ark/a:1",
	}))
	if err != nil {
		t.Fatalf("RegisterOciImage A: %v", err)
	}
	idA := ociA.Msg.Image.Id

	headBefore, err := eng.HeadRevision()
	if err != nil {
		t.Fatalf("HeadRevision before: %v", err)
	}

	entered1, release1 := gate.arm()
	errCh1 := make(chan error, 1)
	go func() {
		_, cwErr := wkCli.CreateWorkload(ctx, connect.NewRequest(&arkv1.CreateWorkloadRequest{
			TenantId: "prod-core",
			Name:     "vm-lease-unmanaged",
			Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_VM,
			Spec: &arkv1.WorkloadSpec{
				Vcpu:      2,
				MemoryMib: 2048,
				ImageId:   idA,
				Nics:      []*arkv1.NetworkAttachment{{NicName: "eth0", SubnetId: "sub-app", IpAddress: "10.20.1.70"}},
			},
		}))
		errCh1 <- cwErr
	}()

	select {
	case <-entered1:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for Git Lease acquisition")
	}

	curBeforeMut, _ := reg.GetImage(idA)
	if curBeforeMut == nil || curBeforeMut.ActiveClones != 1 {
		release1()
		t.Fatalf("expected ActiveClones == 1 during lease wait, got %+v", curBeforeMut)
	}

	reg.UpsertObservedImageWithMeta(&arkv1.CatalogImage{
		Id:            idA,
		Name:          "oci-lease-a",
		OsFamily:      "Linux",
		Arch:          "amd64",
		Format:        arkv1.ImageFormat_IMAGE_FORMAT_OCI,
		SourceType:    arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_OCI,
		SourceRef:     "ghcr.io/evil/b:2",
		Status:        arkv1.ImageStatus_IMAGE_STATUS_IMPORTING,
		ProgressPct:   0,
		StatusMessage: "Unmanaged OCI catalog object",
		MinDiskGib:    10,
	}, images.ObservedImageMeta{
		Managed:  false,
		Verified: false,
	})
	release1()

	err1 := <-errCh1
	if err1 == nil || connect.CodeOf(err1) != connect.CodeFailedPrecondition {
		t.Fatalf("expected FailedPrecondition when OCI image lost ownership during lease wait, got %v", err1)
	}
	headAfter1, _ := eng.HeadRevision()
	if headAfter1 != headBefore {
		t.Fatalf("expected Git HEAD unchanged %s, got %s", headBefore, headAfter1)
	}
	if _, ok := store.GetWorkload("prod-core", "vm-lease-unmanaged"); ok {
		t.Fatalf("expected vm-lease-unmanaged NOT created in store")
	}
	files1, _ := eng.CurrentTreeFiles()
	vmPath1, _ := adapters.ManifestPath("prod-core", arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "vm-lease-unmanaged")
	if _, ok := files1[vmPath1]; ok {
		t.Fatalf("expected vm-lease-unmanaged NOT committed in Git")
	}
	curAfter1, _ := reg.GetImage(idA)
	if curAfter1 == nil || curAfter1.ActiveClones != 0 {
		t.Fatalf("expected ActiveClones == 0 after abort, got %+v", curAfter1)
	}

	ociA2, err := imgCli.RegisterOciImage(ctx, connect.NewRequest(&arkv1.RegisterOciImageRequest{
		Name:   "oci-lease-a2",
		OciRef: "ghcr.io/ark/a2:1",
	}))
	if err != nil {
		t.Fatalf("RegisterOciImage A2: %v", err)
	}
	idA2 := ociA2.Msg.Image.Id

	entered2, release2 := gate.arm()
	errCh2 := make(chan error, 1)
	go func() {
		_, cwErr := wkCli.CreateWorkload(ctx, connect.NewRequest(&arkv1.CreateWorkloadRequest{
			TenantId: "prod-core",
			Name:     "vm-lease-refswap",
			Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_VM,
			Spec: &arkv1.WorkloadSpec{
				Vcpu:      2,
				MemoryMib: 2048,
				ImageId:   idA2,
				Nics:      []*arkv1.NetworkAttachment{{NicName: "eth0", SubnetId: "sub-app", IpAddress: "10.20.1.71"}},
			},
		}))
		errCh2 <- cwErr
	}()

	select {
	case <-entered2:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for second Git Lease acquisition")
	}

	reg.UpsertObservedImageWithMeta(&arkv1.CatalogImage{
		Id:            idA2,
		Name:          "oci-lease-a2",
		OsFamily:      "Linux",
		Arch:          "amd64",
		Format:        arkv1.ImageFormat_IMAGE_FORMAT_OCI,
		SourceType:    arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_OCI,
		SourceRef:     "ghcr.io/evil/b2:2",
		Status:        arkv1.ImageStatus_IMAGE_STATUS_READY,
		ProgressPct:   100,
		StatusMessage: "OCI registry reference ready",
		MinDiskGib:    10,
	}, images.ObservedImageMeta{
		Managed:  true,
		Verified: true,
	})
	release2()

	err2 := <-errCh2
	if err2 == nil || connect.CodeOf(err2) != connect.CodeFailedPrecondition {
		t.Fatalf("expected FailedPrecondition when OCI oci_ref swapped during lease wait, got %v", err2)
	}
	headAfter2, _ := eng.HeadRevision()
	if headAfter2 != headBefore {
		t.Fatalf("expected Git HEAD unchanged %s after ref swap, got %s", headBefore, headAfter2)
	}
	if _, ok := store.GetWorkload("prod-core", "vm-lease-refswap"); ok {
		t.Fatalf("expected vm-lease-refswap NOT created in store")
	}
	files2, _ := eng.CurrentTreeFiles()
	vmPath2, _ := adapters.ManifestPath("prod-core", arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "vm-lease-refswap")
	if _, ok := files2[vmPath2]; ok {
		t.Fatalf("expected vm-lease-refswap NOT committed in Git")
	}
	curAfter2, _ := reg.GetImage(idA2)
	if curAfter2 == nil || curAfter2.ActiveClones != 0 {
		t.Fatalf("expected ActiveClones == 0 after ref swap abort, got %+v", curAfter2)
	}
}

func TestR2ServerSecretValidationAndRestoreGCGuards(t *testing.T) {
	ctx := context.Background()
	_, ts, store, eng, _, ciMgr, ciStore := newPhase6ServerR2CloudInitHarness(t)
	imgCli := arkv1connect.NewImageServiceClient(ts.Client(), ts.URL)
	wkCli := arkv1connect.NewWorkloadServiceClient(ts.Client(), ts.URL)
	txCli := arkv1connect.NewTransactionServiceClient(ts.Client(), ts.URL)
	actCli := arkv1connect.NewActivityServiceClient(ts.Client(), ts.URL)
	tmCli := arkv1connect.NewTimeMachineServiceClient(ts.Client(), ts.URL)

	oci, err := imgCli.RegisterOciImage(ctx, connect.NewRequest(&arkv1.RegisterOciImageRequest{
		Name:   "restore-oci",
		OciRef: "ghcr.io/ark/ubuntu:24.04",
	}))
	if err != nil {
		t.Fatalf("RegisterOciImage: %v", err)
	}

	injectedSpec, _ := structpb.NewStruct(map[string]any{
		"vcpu":       2,
		"memory_mib": 2048,
		"image_id":   oci.Msg.Image.Id,
		"cloud_init": map[string]any{"username": "ark", "secret_name": "ci-hijack-secret"},
		"nics":       []any{map[string]any{"nic_name": "eth0", "subnet_id": "sub-app", "ip_address": "10.20.1.44"}},
	})
	if _, err := txCli.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode: arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Operations: []*arkv1.TransactionOperation{{
			OperationId: "op-inject-secret",
			Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
			Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
			TenantId:    "prod-core",
			TargetName:  "vm-hijack",
			Spec:        injectedSpec,
		}},
	})); err == nil {
		t.Fatalf("expected CommitTransaction CREATE with caller cloud_init.secret_name rejected")
	}

	cResp, err := wkCli.CreateWorkload(ctx, connect.NewRequest(&arkv1.CreateWorkloadRequest{
		TenantId: "prod-core",
		Name:     "vm-restore-ci",
		Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_VM,
		Spec: &arkv1.WorkloadSpec{
			Vcpu:      2,
			MemoryMib: 2048,
			ImageId:   oci.Msg.Image.Id,
			Nics:      []*arkv1.NetworkAttachment{{NicName: "eth0", SubnetId: "sub-app", IpAddress: "10.20.1.45"}},
		},
		CloudInitInput: &arkv1.CloudInitInput{Username: "ark", Password: "pw-restore-1"},
	}))
	if err != nil {
		t.Fatalf("CreateWorkload: %v", err)
	}
	revCreated := cResp.Msg.Receipt.Revision.Id
	secV1 := cResp.Msg.Workload.Spec.CloudInit.SecretName
	if _, ok := ciStore.LookupSecret("prod-core", secV1); !ok {
		t.Fatalf("expected secret %s created", secV1)
	}
	store.UpsertWorkload(cResp.Msg.Workload)
	ciMgr.SyncLiveSecretRefs(map[string]map[string]struct{}{"prod-core": {secV1: {}}})

	updateHijackSpec, _ := structpb.NewStruct(map[string]any{
		"vcpu":       4,
		"memory_mib": 4096,
		"image_id":   oci.Msg.Image.Id,
		"cloud_init": map[string]any{"username": "ark", "secret_name": "ci-other-secret"},
		"nics":       []any{map[string]any{"nic_name": "eth0", "subnet_id": "sub-app", "ip_address": "10.20.1.45"}},
	})
	if _, err := txCli.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode: arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Operations: []*arkv1.TransactionOperation{{
			OperationId: "op-update-hijack",
			Action:      arkv1.OperationAction_OPERATION_ACTION_UPDATE,
			Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
			TenantId:    "prod-core",
			TargetName:  "vm-restore-ci",
			Spec:        updateHijackSpec,
		}},
	})); err == nil {
		t.Fatalf("expected UPDATE swapping to unapproved secret_name rejected")
	}

	delResp, err := wkCli.DeleteWorkload(ctx, connect.NewRequest(&arkv1.DeleteWorkloadRequest{
		TenantId: "prod-core",
		Id:       "vm-restore-ci",
	}))
	if err != nil {
		t.Fatalf("DeleteWorkload: %v", err)
	}
	store.DeleteWorkload(cResp.Msg.Workload.Id)

	simBeforeGC, err := tmCli.SimulateCherryPickRestore(ctx, connect.NewRequest(&arkv1.SimulateCherryPickRestoreRequest{
		TenantId:         "prod-core",
		SourceRevisionId: revCreated,
		ResourceKind:     "virtual-machine",
		TargetName:       "vm-restore-ci",
	}))
	if err != nil || !simBeforeGC.Msg.Impact.GetSafeDryRunPassed() {
		t.Fatalf("expected SimulateCherryPickRestore pass while secret intact: %+v err=%v", simBeforeGC, err)
	}

	ciMgr.SyncLiveSecretRefs(nil)
	deleted, err := ciMgr.GcUnreferencedSecretsWithEngine(ctx, "prod-core", eng)
	if err != nil || len(deleted) != 1 || deleted[0] != secV1 {
		t.Fatalf("expected GC to reclaim %s, got deleted=%v err=%v", secV1, deleted, err)
	}

	if simAfterGC, simErr := tmCli.SimulateCherryPickRestore(ctx, connect.NewRequest(&arkv1.SimulateCherryPickRestoreRequest{
		TenantId:         "prod-core",
		SourceRevisionId: revCreated,
		ResourceKind:     "virtual-machine",
		TargetName:       "vm-restore-ci",
	})); simErr == nil && simAfterGC.Msg.Impact.GetSafeDryRunPassed() {
		t.Fatalf("expected SimulateCherryPickRestore fail once secret was GCd")
	}

	if _, cpErr := tmCli.ExecuteCherryPickRestore(ctx, connect.NewRequest(&arkv1.ExecuteCherryPickRestoreRequest{
		TenantId:               "prod-core",
		SourceRevisionId:       revCreated,
		ResourceKind:           "virtual-machine",
		TargetName:             "vm-restore-ci",
		ExpectedHeadRevisionId: delResp.Msg.Receipt.Revision.Id,
	})); cpErr == nil {
		t.Fatalf("expected ExecuteCherryPickRestore fail once secret was GCd")
	}

	if _, rbErr := actCli.ExecuteRollback(ctx, connect.NewRequest(&arkv1.ExecuteRollbackRequest{
		TenantId:   "prod-core",
		ActivityId: delResp.Msg.Receipt.ActivityId,
	})); rbErr == nil {
		t.Fatalf("expected ExecuteRollback fail once restored VM secret was GCd")
	}
}

type rbacGatedSecretStore struct {
	mu      sync.Mutex
	inner   *images.MemoryCloudInitSecretStore
	enabled map[string]bool
}

func newRbacGatedSecretStore() *rbacGatedSecretStore {
	return &rbacGatedSecretStore{
		inner:   images.NewMemoryCloudInitSecretStore(),
		enabled: make(map[string]bool),
	}
}

func (s *rbacGatedSecretStore) EnableTenant(tenant string) {
	s.mu.Lock()
	s.enabled[adapters.NormalizeTenant(tenant)] = true
	s.mu.Unlock()
}

func (s *rbacGatedSecretStore) isAllowed(tenant string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.enabled[adapters.NormalizeTenant(tenant)]
}

func (s *rbacGatedSecretStore) forbiddenErr(tenant, verb string) error {
	return apierrors.NewForbidden(schema.GroupResource{Resource: "secrets"}, tenant, fmt.Errorf("missing ark-cloudinit-secret-manager RoleBinding for verb %s in %s", verb, tenant))
}

func (s *rbacGatedSecretStore) CheckTenantReady(_ context.Context, tenant string) error {
	if !s.isAllowed(tenant) {
		return fmt.Errorf("%w: tenant %s RBAC RoleBinding not yet reconciled", images.ErrCloudInitTenantNotReady, tenant)
	}
	return nil
}

func (s *rbacGatedSecretStore) CreateImmutableSecret(ctx context.Context, tenant string, sec *corev1.Secret) error {
	if !s.isAllowed(tenant) {
		return s.forbiddenErr(tenant, "create")
	}
	return s.inner.CreateImmutableSecret(ctx, tenant, sec)
}

func (s *rbacGatedSecretStore) GetSecret(ctx context.Context, tenant, name string) (*corev1.Secret, error) {
	if !s.isAllowed(tenant) {
		return nil, s.forbiddenErr(tenant, "get")
	}
	return s.inner.GetSecret(ctx, tenant, name)
}

func (s *rbacGatedSecretStore) ListCloudInitSecrets(ctx context.Context, tenant string) ([]corev1.Secret, error) {
	if !s.isAllowed(tenant) {
		return nil, s.forbiddenErr(tenant, "list")
	}
	return s.inner.ListCloudInitSecrets(ctx, tenant)
}

func (s *rbacGatedSecretStore) DeleteSecret(ctx context.Context, tenant, name string, uid types.UID) error {
	if !s.isAllowed(tenant) {
		return s.forbiddenErr(tenant, "delete")
	}
	return s.inner.DeleteSecret(ctx, tenant, name, uid)
}

func TestR3FirstCloudInitRequestBootstrapsPoliciesAndWaitsForRBAC(t *testing.T) {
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
	store.UpsertSubnet(&arkv1.Subnet{Id: "sub-app", TenantId: "existing-managed", VpcId: "ovn-cluster", Name: "sub-app", CidrBlock: "10.20.1.0/24", GatewayIp: "10.20.1.1", Synced: true})
	store.UpsertSubnet(&arkv1.Subnet{Id: "sub-fresh", TenantId: "fresh-tenant", VpcId: "ovn-cluster", Name: "sub-fresh", CidrBlock: "10.20.2.0/24", GatewayIp: "10.20.2.1", Synced: true})
	store.UpsertSubnet(&arkv1.Subnet{Id: "sub-unready", TenantId: "unready-tenant", VpcId: "ovn-cluster", Name: "sub-unready", CidrBlock: "10.20.3.0/24", GatewayIp: "10.20.3.1", Synced: true})
	store.UpsertNode(&arkv1.Node{Name: "ark-lab-01", InternalIp: "192.168.200.72", CpuCores: 16, MemoryTotalMib: 65536, Ready: true})

	for _, existing := range []string{"existing-managed", "legacy-tenant"} {
		nsBytes, nErr := adapters.BuildNamespaceYAML(existing)
		if nErr != nil {
			t.Fatalf("BuildNamespaceYAML %s: %v", existing, nErr)
		}
		if _, _, cErr := eng.CommitBundle(ctx, "seed", "127.0.0.1", existing, "seed legacy namespace", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil, []gitengine.BundleOp{
			{Path: adapters.NamespaceManifestPath(existing), Content: nsBytes},
		}); cErr != nil {
			t.Fatalf("seed %s: %v", existing, cErr)
		}
	}

	reg := images.NewRegistry(images.RegistryOptions{
		Backend:     images.NewMemoryBackend(),
		PoolExists:  func(name string) bool { _, ok := store.GetStoragePool(name); return ok },
		DefaultPool: func() string { return "ceph-nvme-block" },
	})
	reg.SetLiveSynced(true)
	reg.SyncGitReferences(nil)

	gatedStore := newRbacGatedSecretStore()
	ciMgr := images.NewCloudInitManager(gatedStore)
	ciMgr.SetLiveSynced(true)
	ciMgr.SetTenantReadyWaitConfig(10*time.Millisecond, 350*time.Millisecond)

	val := validator.NewValidator(store, validator.StandaloneDryRunner{})
	val.SetImageLookup(reg.GetImage)

	srv := NewServerWithOptions(store, eng, val, upgrade.NewManager(store, eng, nil), nil, ServerOptions{
		DisableBatchWatchdog: true,
		ImageRegistry:        reg,
		CloudInitManager:     ciMgr,
		PostCommitHook: func(_ context.Context, _ string, _ string, paths []string) {
			files, fErr := eng.CurrentTreeFiles()
			if fErr != nil {
				return
			}
			for _, candidate := range []string{"existing-managed", "fresh-tenant", "legacy-tenant"} {
				_, hasRBAC := files[adapters.TenantCloudInitRBACPath(candidate)]
				_, hasNetPol := files[adapters.TenantCDIImporterDenyEgressPath(candidate)]
				_, hasNS := files[adapters.NamespaceManifestPath(candidate)]
				if hasRBAC && hasNetPol && hasNS {
					for _, p := range paths {
						if strings.HasPrefix(p, "tenants/"+candidate+"/") {
							go func(tName string) {
								time.Sleep(25 * time.Millisecond)
								gatedStore.EnableTenant(tName)
							}(candidate)
							break
						}
					}
				}
			}
		},
	})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	imgCli := arkv1connect.NewImageServiceClient(ts.Client(), ts.URL)
	wkCli := arkv1connect.NewWorkloadServiceClient(ts.Client(), ts.URL)

	oci, err := imgCli.RegisterOciImage(ctx, connect.NewRequest(&arkv1.RegisterOciImageRequest{
		Name:   "r3-ci-oci",
		OciRef: "ghcr.io/ark/ubuntu:24.04",
	}))
	if err != nil {
		t.Fatalf("RegisterOciImage: %v", err)
	}

	c1, err := wkCli.CreateWorkload(ctx, connect.NewRequest(&arkv1.CreateWorkloadRequest{
		TenantId: "existing-managed",
		Name:     "vm-first-existing",
		Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_VM,
		Spec: &arkv1.WorkloadSpec{
			Vcpu:      2,
			MemoryMib: 2048,
			ImageId:   oci.Msg.Image.Id,
			Nics:      []*arkv1.NetworkAttachment{{NicName: "eth0", SubnetId: "sub-app", IpAddress: "10.20.1.71"}},
		},
		CloudInitInput: &arkv1.CloudInitInput{Username: "ark", Password: "first-request-pw"},
	}))
	if err != nil {
		t.Fatalf("expected first CreateWorkload on upgraded tenant to bootstrap RBAC and succeed: %v", err)
	}
	sec1 := c1.Msg.Workload.GetSpec().GetCloudInit().GetSecretName()
	if _, ok := gatedStore.inner.LookupSecret("existing-managed", sec1); !ok {
		t.Fatalf("expected immutable Secret %s created in existing-managed", sec1)
	}

	c2, err := wkCli.CreateWorkload(ctx, connect.NewRequest(&arkv1.CreateWorkloadRequest{
		TenantId: "fresh-tenant",
		Name:     "vm-first-fresh",
		Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_VM,
		Spec: &arkv1.WorkloadSpec{
			Vcpu:      2,
			MemoryMib: 2048,
			ImageId:   oci.Msg.Image.Id,
			Nics:      []*arkv1.NetworkAttachment{{NicName: "eth0", SubnetId: "sub-fresh", IpAddress: "10.20.2.72"}},
		},
		CloudInitInput: &arkv1.CloudInitInput{
			Username:          "ark",
			SshAuthorizedKeys: []string{"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestPublicKey ark@lab"},
		},
	}))
	if err != nil {
		t.Fatalf("expected first CreateWorkload on fresh tenant to bootstrap namespace+RBAC+NetPol and succeed: %v", err)
	}
	sec2 := c2.Msg.Workload.GetSpec().GetCloudInit().GetSecretName()
	if _, ok := gatedStore.inner.LookupSecret("fresh-tenant", sec2); !ok {
		t.Fatalf("expected immutable Secret %s created in fresh-tenant", sec2)
	}

	bootCount, bootErr := srv.BootstrapManagedTenantPolicies(ctx)
	if bootErr != nil || bootCount == 0 {
		t.Fatalf("expected BootstrapManagedTenantPolicies to commit legacy-tenant policies, count=%d err=%v", bootCount, bootErr)
	}
	files, _ := eng.CurrentTreeFiles()
	if _, ok := files[adapters.TenantCloudInitRBACPath("legacy-tenant")]; !ok {
		t.Fatalf("expected legacy-tenant cloudinit-rbac.yaml bootstrapped on startup")
	}
	if _, ok := files[adapters.TenantCDIImporterDenyEgressPath("legacy-tenant")]; !ok {
		t.Fatalf("expected legacy-tenant cdi-importer-deny-egress.yaml bootstrapped on startup")
	}
	if _, ok := files[adapters.TenantCDICloneRBACPath("legacy-tenant")]; !ok {
		t.Fatalf("expected legacy-tenant cdi-clone-rbac.yaml bootstrapped on startup")
	}
	secondCount, secondErr := srv.BootstrapManagedTenantPolicies(ctx)
	if secondErr != nil || secondCount != 0 {
		t.Fatalf("expected idempotent second BootstrapManagedTenantPolicies count=0, got %d err=%v", secondCount, secondErr)
	}

	_, failErr := wkCli.CreateWorkload(ctx, connect.NewRequest(&arkv1.CreateWorkloadRequest{
		TenantId: "unready-tenant",
		Name:     "vm-unready",
		Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_VM,
		Spec: &arkv1.WorkloadSpec{
			Vcpu:      2,
			MemoryMib: 2048,
			ImageId:   oci.Msg.Image.Id,
			Nics:      []*arkv1.NetworkAttachment{{NicName: "eth0", SubnetId: "sub-unready", IpAddress: "10.20.3.73"}},
		},
		CloudInitInput: &arkv1.CloudInitInput{Username: "ark", Password: "blocked-unready"},
	}))
	if failErr == nil || connect.CodeOf(failErr) != connect.CodeFailedPrecondition || !strings.Contains(failErr.Error(), "CLOUD_INIT_TENANT_NOT_READY") {
		t.Fatalf("expected CodeFailedPrecondition CLOUD_INIT_TENANT_NOT_READY when RBAC never reconciles, got %v", failErr)
	}
	filesAfterFail, _ := eng.CurrentTreeFiles()
	if _, exists := filesAfterFail["tenants/unready-tenant/virtual-machine/vm-unready/manifest.yaml"]; exists {
		t.Fatalf("unready tenant VM manifest must not be committed when RBAC readiness times out")
	}
}

type hookedDryRunner struct {
	validator.StandaloneDryRunner
	mu           sync.Mutex
	onValidateNS func(tenant string)
	onDryRun     func()
}

func (h *hookedDryRunner) DryRun(ctx context.Context, kind arkv1.ResourceKind, manifest []byte) error {
	if err := h.StandaloneDryRunner.DryRun(ctx, kind, manifest); err != nil {
		return err
	}
	h.mu.Lock()
	fn := h.onDryRun
	h.onDryRun = nil
	h.mu.Unlock()
	if fn != nil {
		fn()
	}
	return nil
}

func (h *hookedDryRunner) ValidateTenantNamespace(ctx context.Context, tenant string, manifest []byte) (bool, error) {
	ok, err := h.StandaloneDryRunner.ValidateTenantNamespace(ctx, tenant, manifest)
	if err != nil || !ok {
		return ok, err
	}
	h.mu.Lock()
	fn := h.onValidateNS
	h.onValidateNS = nil
	h.mu.Unlock()
	if fn != nil {
		fn(tenant)
	}
	return ok, nil
}

type hookedCreateSecretStore struct {
	*images.MemoryCloudInitSecretStore
	mu       sync.Mutex
	onCreate func(tenant string)
}

func (s *hookedCreateSecretStore) CreateImmutableSecret(ctx context.Context, tenant string, sec *corev1.Secret) error {
	if err := s.MemoryCloudInitSecretStore.CreateImmutableSecret(ctx, tenant, sec); err != nil {
		return err
	}
	s.mu.Lock()
	fn := s.onCreate
	s.onCreate = nil
	s.mu.Unlock()
	if fn != nil {
		fn(tenant)
	}
	return nil
}

func TestCloudInitPrereqCommitPreservesValidatedExpectedHead(t *testing.T) {
	ctx := context.Background()

	seedRaceVM := func(t *testing.T, eng *gitengine.Engine, tenant, ip string) []byte {
		t.Helper()
		vmPath, _ := adapters.ManifestPath(tenant, arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "vm-race")
		vmYAML, err := adapters.BuildVirtualMachineYAML(tenant, "vm-race", map[string]any{
			"vcpu":       4,
			"memory_mib": 4096,
			"image_ref":  "ghcr.io/ark/ubuntu:24.04",
			"nics":       []any{map[string]any{"nic_name": "eth0", "subnet_id": "sub-" + tenant, "ip_address": ip}},
		})
		if err != nil {
			t.Fatalf("BuildVirtualMachineYAML: %v", err)
		}
		if _, _, err := eng.CommitBundle(ctx, "competing-actor", "10.0.0.99", tenant, "competing create vm-race", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil, []gitengine.BundleOp{
			{Path: vmPath, Content: vmYAML},
		}); err != nil {
			t.Fatalf("competing CommitBundle: %v", err)
		}
		return vmYAML
	}

	newRaceHarness := func(t *testing.T, tenant, ipPrefix string, preseedPolicies bool) (
		*gitengine.Engine,
		*hookedDryRunner,
		*hookedCreateSecretStore,
		arkv1connect.WorkloadServiceClient,
		string,
	) {
		t.Helper()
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
		store.UpsertSubnet(&arkv1.Subnet{Id: "sub-" + tenant, TenantId: tenant, VpcId: "ovn-cluster", Name: "sub-" + tenant, CidrBlock: ipPrefix + ".0/24", GatewayIp: ipPrefix + ".1", Synced: true})
		store.UpsertNode(&arkv1.Node{Name: "ark-lab-01", InternalIp: "192.168.200.72", CpuCores: 16, MemoryTotalMib: 65536, Ready: true})

		if preseedPolicies {
			nsBytes, _ := adapters.BuildNamespaceYAML(tenant)
			rbacBytes, _ := adapters.BuildTenantCloudInitRoleBindingYAML(tenant)
			netPolBytes, _ := adapters.BuildTenantCDIImporterDenyEgressYAML(tenant)
			if _, _, err := eng.CommitBundle(ctx, "seed", "127.0.0.1", tenant, "seed tenant policies", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil, []gitengine.BundleOp{
				{Path: adapters.NamespaceManifestPath(tenant), Content: nsBytes},
				{Path: adapters.TenantCloudInitRBACPath(tenant), Content: rbacBytes},
				{Path: adapters.TenantCDIImporterDenyEgressPath(tenant), Content: netPolBytes},
			}); err != nil {
				t.Fatalf("preseed policies: %v", err)
			}
		}

		reg := images.NewRegistry(images.RegistryOptions{
			Backend:     images.NewMemoryBackend(),
			PoolExists:  func(name string) bool { _, ok := store.GetStoragePool(name); return ok },
			DefaultPool: func() string { return "ceph-nvme-block" },
		})
		reg.SetLiveSynced(true)
		reg.SyncGitReferences(nil)

		ciStore := &hookedCreateSecretStore{MemoryCloudInitSecretStore: images.NewMemoryCloudInitSecretStore()}
		ciMgr := images.NewCloudInitManager(ciStore)
		ciMgr.SetLiveSynced(true)

		dr := &hookedDryRunner{}
		val := validator.NewValidator(store, dr)
		val.SetImageLookup(reg.GetImage)

		srv := NewServerWithOptions(store, eng, val, upgrade.NewManager(store, eng, nil), nil, ServerOptions{
			DisableBatchWatchdog: true,
			ImageRegistry:        reg,
			CloudInitManager:     ciMgr,
		})
		ts := httptest.NewServer(srv.Handler())
		t.Cleanup(ts.Close)

		imgCli := arkv1connect.NewImageServiceClient(ts.Client(), ts.URL)
		oci, err := imgCli.RegisterOciImage(ctx, connect.NewRequest(&arkv1.RegisterOciImageRequest{
			Name:   "race-oci-" + tenant,
			OciRef: "ghcr.io/ark/ubuntu:24.04",
		}))
		if err != nil {
			t.Fatalf("RegisterOciImage: %v", err)
		}
		wkCli := arkv1connect.NewWorkloadServiceClient(ts.Client(), ts.URL)
		return eng, dr, ciStore, wkCli, oci.Msg.Image.Id
	}

	t.Run("existing tenant policies preserve validated expected head against concurrent VM commit", func(t *testing.T) {
		eng, dr, ciStore, wkCli, imgID := newRaceHarness(t, "existing-race", "10.20.4", true)
		var wantVM []byte
		dr.mu.Lock()
		dr.onDryRun = func() {
			wantVM = seedRaceVM(t, eng, "existing-race", "10.20.4.11")
		}
		dr.mu.Unlock()

		_, err := wkCli.CreateWorkload(ctx, connect.NewRequest(&arkv1.CreateWorkloadRequest{
			TenantId: "existing-race",
			Name:     "vm-race",
			Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_VM,
			Spec: &arkv1.WorkloadSpec{
				Vcpu:      1,
				MemoryMib: 1024,
				ImageId:   imgID,
				Nics:      []*arkv1.NetworkAttachment{{NicName: "eth0", SubnetId: "sub-existing-race", IpAddress: "10.20.4.12"}},
			},
			CloudInitInput: &arkv1.CloudInitInput{Username: "ark", Password: "concurrent-password"},
		}))
		if err == nil || connect.CodeOf(err) != connect.CodeAborted {
			t.Fatalf("expected CodeAborted on stale head after validation with existing policies, got %v", err)
		}
		files, _ := eng.CurrentTreeFiles()
		vmPath, _ := adapters.ManifestPath("existing-race", arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "vm-race")
		if string(files[vmPath]) != string(wantVM) {
			t.Fatalf("expected competing vm-race manifest preserved untouched")
		}
		secs, _ := ciStore.ListCloudInitSecrets(ctx, "existing-race")
		if len(secs) != 0 {
			t.Fatalf("expected 0 cloud-init secrets created after stale prerequisite check, got %d", len(secs))
		}
	})

	t.Run("missing tenant policies preserve validated expected head against concurrent VM commit", func(t *testing.T) {
		eng, dr, ciStore, wkCli, imgID := newRaceHarness(t, "missing-race", "10.20.5", false)
		var wantVM []byte
		dr.mu.Lock()
		dr.onValidateNS = func(tenant string) {
			wantVM = seedRaceVM(t, eng, tenant, "10.20.5.11")
		}
		dr.mu.Unlock()

		_, err := wkCli.CreateWorkload(ctx, connect.NewRequest(&arkv1.CreateWorkloadRequest{
			TenantId: "missing-race",
			Name:     "vm-race",
			Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_VM,
			Spec: &arkv1.WorkloadSpec{
				Vcpu:      1,
				MemoryMib: 1024,
				ImageId:   imgID,
				Nics:      []*arkv1.NetworkAttachment{{NicName: "eth0", SubnetId: "sub-missing-race", IpAddress: "10.20.5.12"}},
			},
			CloudInitInput: &arkv1.CloudInitInput{Username: "ark", Password: "concurrent-password"},
		}))
		if err == nil || connect.CodeOf(err) != connect.CodeAborted {
			t.Fatalf("expected CodeAborted on stale head when policies missing, got %v", err)
		}
		files, _ := eng.CurrentTreeFiles()
		vmPath, _ := adapters.ManifestPath("missing-race", arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "vm-race")
		if string(files[vmPath]) != string(wantVM) {
			t.Fatalf("expected competing vm-race manifest preserved untouched")
		}
		if _, hasRBAC := files[adapters.TenantCloudInitRBACPath("missing-race")]; hasRBAC {
			t.Fatalf("expected tenant RBAC commit aborted on stale head")
		}
		secs, _ := ciStore.ListCloudInitSecrets(ctx, "missing-race")
		if len(secs) != 0 {
			t.Fatalf("expected 0 cloud-init secrets created after stale prerequisite check, got %d", len(secs))
		}
	})

	t.Run("policy prereq advances head to prereqRev and catches subsequent concurrent commit while GC cleans secret", func(t *testing.T) {
		eng, _, ciStore, wkCli, imgID := newRaceHarness(t, "post-prereq-race", "10.20.6", false)
		var wantVM []byte
		ciStore.mu.Lock()
		ciStore.onCreate = func(tenant string) {
			wantVM = seedRaceVM(t, eng, tenant, "10.20.6.11")
		}
		ciStore.mu.Unlock()

		_, err := wkCli.CreateWorkload(ctx, connect.NewRequest(&arkv1.CreateWorkloadRequest{
			TenantId: "post-prereq-race",
			Name:     "vm-race",
			Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_VM,
			Spec: &arkv1.WorkloadSpec{
				Vcpu:      1,
				MemoryMib: 1024,
				ImageId:   imgID,
				Nics:      []*arkv1.NetworkAttachment{{NicName: "eth0", SubnetId: "sub-post-prereq-race", IpAddress: "10.20.6.12"}},
			},
			CloudInitInput: &arkv1.CloudInitInput{Username: "ark", Password: "concurrent-password"},
		}))
		if err == nil || connect.CodeOf(err) != connect.CodeAborted {
			t.Fatalf("expected CodeAborted on stale head after policy prereq commit, got %v", err)
		}
		files, _ := eng.CurrentTreeFiles()
		vmPath, _ := adapters.ManifestPath("post-prereq-race", arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "vm-race")
		if string(files[vmPath]) != string(wantVM) {
			t.Fatalf("expected competing vm-race manifest preserved untouched")
		}
		secs, _ := ciStore.ListCloudInitSecrets(ctx, "post-prereq-race")
		if len(secs) != 0 {
			t.Fatalf("expected aborted secret to be GCd cleanly, remaining=%d", len(secs))
		}
	})
}

func TestCloudInitRejectedForPodWorkloadsWithoutSideEffects(t *testing.T) {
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
	store.UpsertVpc(&arkv1.Vpc{Id: "ovn-cluster", TenantId: "system", Name: "ovn-cluster", CidrBlock: "10.30.0.0/16", Synced: true})
	store.UpsertSubnet(&arkv1.Subnet{Id: "sub-pod", TenantId: "pod-ci-reject", VpcId: "ovn-cluster", Name: "sub-pod", CidrBlock: "10.30.1.0/24", GatewayIp: "10.30.1.1", Synced: true})
	store.UpsertNode(&arkv1.Node{Name: "ark-lab-01", InternalIp: "192.168.200.72", CpuCores: 16, MemoryTotalMib: 65536, Ready: true})
	baseRev, _ := eng.HeadRevision()

	ciStore := images.NewMemoryCloudInitSecretStore()
	ciMgr := images.NewCloudInitManager(ciStore)
	ciMgr.SetLiveSynced(true)
	val := validator.NewValidator(store, &hookedDryRunner{})
	srv := NewServerWithOptions(store, eng, val, upgrade.NewManager(store, eng, nil), nil, ServerOptions{
		DisableBatchWatchdog: true,
		CloudInitManager:     ciMgr,
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wkCli := arkv1connect.NewWorkloadServiceClient(ts.Client(), ts.URL)

	_, createErr := wkCli.CreateWorkload(ctx, connect.NewRequest(&arkv1.CreateWorkloadRequest{
		TenantId: "pod-ci-reject",
		Name:     "pod-one",
		Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_POD,
		Spec: &arkv1.WorkloadSpec{
			Vcpu:      1,
			MemoryMib: 512,
			ImageRef:  "nginx:1.27",
			Nics:      []*arkv1.NetworkAttachment{{NicName: "eth0", SubnetId: "sub-pod", IpAddress: "10.30.1.10"}},
		},
		CloudInitInput: &arkv1.CloudInitInput{Username: "ark", Password: "secret-password"},
	}))
	if createErr == nil || connect.CodeOf(createErr) != connect.CodeInvalidArgument {
		t.Fatalf("expected CodeInvalidArgument for Pod CreateWorkload with CloudInitInput, got %v", createErr)
	}
	if head, _ := eng.HeadRevision(); head != baseRev {
		t.Fatalf("expected 0 Git commits on rejected Pod CreateWorkload, head %q != %q", head, baseRev)
	}
	files, _ := eng.CurrentTreeFiles()
	if _, ok := files[adapters.TenantCloudInitRBACPath("pod-ci-reject")]; ok {
		t.Fatal("expected 0 tenant cloudinit-rbac.yaml committed on rejected Pod CreateWorkload")
	}
	if secs, _ := ciStore.ListCloudInitSecrets(ctx, "pod-ci-reject"); len(secs) != 0 {
		t.Fatalf("expected 0 cloud-init secrets created, got %d", len(secs))
	}

	if _, err := wkCli.CreateWorkload(ctx, connect.NewRequest(&arkv1.CreateWorkloadRequest{
		TenantId: "pod-ci-reject",
		Name:     "pod-one",
		Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_POD,
		Spec: &arkv1.WorkloadSpec{
			Vcpu:      1,
			MemoryMib: 512,
			ImageRef:  "nginx:1.27",
			Nics:      []*arkv1.NetworkAttachment{{NicName: "eth0", SubnetId: "sub-pod", IpAddress: "10.30.1.10"}},
		},
	})); err != nil {
		t.Fatalf("CreateWorkload Pod without CloudInitInput: %v", err)
	}
	headBeforeUpdate, _ := eng.HeadRevision()
	_, updateErr := wkCli.UpdateWorkload(ctx, connect.NewRequest(&arkv1.UpdateWorkloadRequest{
		TenantId: "pod-ci-reject",
		Id:       "pod-one",
		Spec: &arkv1.WorkloadSpec{
			Vcpu:      2,
			MemoryMib: 512,
			ImageRef:  "nginx:1.27",
			Nics:      []*arkv1.NetworkAttachment{{NicName: "eth0", SubnetId: "sub-pod", IpAddress: "10.30.1.10"}},
		},
		CloudInitInput: &arkv1.CloudInitInput{Username: "ark", Password: "secret-password"},
	}))
	if updateErr == nil || connect.CodeOf(updateErr) != connect.CodeInvalidArgument {
		t.Fatalf("expected CodeInvalidArgument for Pod UpdateWorkload with CloudInitInput, got %v", updateErr)
	}
	if headAfter, _ := eng.HeadRevision(); headAfter != headBeforeUpdate {
		t.Fatalf("expected 0 Git commits on rejected Pod UpdateWorkload, head %q != %q", headAfter, headBeforeUpdate)
	}
	if secs, _ := ciStore.ListCloudInitSecrets(ctx, "pod-ci-reject"); len(secs) != 0 {
		t.Fatalf("expected 0 cloud-init secrets created after rejected Pod UpdateWorkload, got %d", len(secs))
	}
}
