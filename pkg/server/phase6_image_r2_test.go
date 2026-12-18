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
	_, ts, _, _, reg, _, _ := newPhase6ServerR2Harness(t)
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

func TestR2ServerSecretValidationAndRestoreGCGuards(t *testing.T) {
	ctx := context.Background()
	_, ts, store, eng, _, ciMgr, ciStore := newPhase6ServerR2Harness(t)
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

func TestR2ServerRBACAndTenantAutoEmission(t *testing.T) {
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

	_, ts, _, eng, _, _, _ := newPhase6ServerR2Harness(t)
	nsBytes, err := adapters.BuildNamespaceYAML("existing-managed")
	if err != nil {
		t.Fatalf("BuildNamespaceYAML: %v", err)
	}
	if _, _, err := eng.CommitBundle(ctx, "seed", "127.0.0.1", "existing-managed", "seed namespace without r2 policies", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil, []gitengine.BundleOp{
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
}

func TestR2ServerWatchImagesSentinelAndOverflow(t *testing.T) {
	ctx := context.Background()
	_, ts, _, _, reg, _, _ := newPhase6ServerR2Harness(t)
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
