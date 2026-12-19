package storageadmin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	"github.com/ark-cloud-os/ark-control-plane/pkg/diskprobe"
	"github.com/ark-cloud-os/ark-control-plane/pkg/gitengine"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"google.golang.org/protobuf/types/known/timestamppb"
	"gopkg.in/yaml.v3"
	admissionv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	flowcontrolv1 "k8s.io/api/flowcontrol/v1"
	storagev1 "k8s.io/api/storage/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	dynfake "k8s.io/client-go/dynamic/fake"
	k8sfake "k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"
	k8stesting "k8s.io/client-go/testing"
)

type fakeSecretRecord struct {
	UID      types.UID
	Managed  bool
	PoolName string
	Data     map[string][]byte
}

type fakeFenceClient struct {
	mu                     sync.Mutex
	uidSeq                 int
	unsupportedReason      error
	dryRunErr              error
	failInstallFence       error
	listFencesErr          error
	baseline               *QuiescenceScopeBaseline
	scrapesQueue           [][]EndpointScrape
	scrapesDefault         []EndpointScrape
	fences                 map[string]FenceObjectSummary
	liveSCs                map[string]*StorageClassSummary
	liveSCGetErr           map[string]error
	liveSCGetHook          func(poolName string)
	beforeDeleteLiveSC     func(poolName string)
	pvcs                   []PVCStatusSummary
	secrets                map[string]*fakeSecretRecord
	workloadReadyErr       map[string]error
	tokenPodByToken        map[string]VerifiedProbePod
	legacyStamped          bool
	failDeleteFence        bool
	autoCreateLiveSCOnList bool
	onAfterInstallFence    func(poolName string, ref PoolFenceRef)
	preflightedUninstalls  []string
	cleanedUninstalls      []string
	liveHelmReleases       map[string]bool
	convergence            *FluxStorageInfraConvergence
	autoConvergeEng        *gitengine.Engine
	failPreflightUninstall error
	failCleanupUninstall   error
}

func (f *fakeFenceClient) PreflightHelmReleaseUninstall(_ context.Context, spec BackendSpec) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failPreflightUninstall != nil {
		return f.failPreflightUninstall
	}
	f.preflightedUninstalls = append(f.preflightedUninstalls, spec.Namespace+"/"+spec.ID)
	return nil
}

func (f *fakeFenceClient) HasLiveHelmRelease(_ context.Context, spec BackendSpec) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.liveHelmReleases == nil {
		return false, nil
	}
	return f.liveHelmReleases[spec.Namespace+"/"+spec.ID], nil
}

func (f *fakeFenceClient) ReadFluxStorageInfraConvergence(_ context.Context) (*FluxStorageInfraConvergence, error) {
	f.mu.Lock()
	eng := f.autoConvergeEng
	conv := f.convergence
	f.mu.Unlock()
	if conv == nil {
		if eng != nil {
			if head, err := eng.HeadRevision(); err == nil && head != "" {
				return &FluxStorageInfraConvergence{
					Ready:                true,
					Generation:           1,
					ObservedGeneration:   1,
					GitRevisionSHA:       head,
					AppliedRevisionSHA:   head,
					AttemptedRevisionSHA: head,
				}, nil
			}
		}
		return &FluxStorageInfraConvergence{}, nil
	}
	cp := *conv
	return &cp, nil
}

func (f *fakeFenceClient) CleanupOrphanedDisabledHelmRelease(_ context.Context, spec BackendSpec) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failCleanupUninstall != nil {
		return f.failCleanupUninstall
	}
	f.cleanedUninstalls = append(f.cleanedUninstalls, spec.Namespace+"/"+spec.ID)
	if f.liveHelmReleases != nil {
		delete(f.liveHelmReleases, spec.Namespace+"/"+spec.ID)
	}
	return nil
}

func newFakeFenceClient() *fakeFenceClient {
	return &fakeFenceClient{
		baseline: &QuiescenceScopeBaseline{
			Endpoints: []APIServerEndpointBaseline{
				{Address: "192.168.200.72:6443", NodeIP: "192.168.200.72", PodUID: "apiserver-uid-1", RestartCount: 0, ProcessStartTimeSeconds: 1700000100},
			},
		},
		scrapesDefault: []EndpointScrape{
			{
				Address:      "192.168.200.72:6443",
				PodUID:       "apiserver-uid-1",
				RestartCount: 0,
				Metrics: &APIServerMetricsSnapshot{
					ProcessStartTimeSeconds:    1700000100,
					HasFlowControlArkPVCCreate: true,
					HasFlowControlExempt:       true,
					HasRequestTotal:            true,
					HasRequestTerminations:     true,
					HasProcessStartTime:        true,
				},
			},
		},
		fences: map[string]FenceObjectSummary{},
		liveSCs: map[string]*StorageClassSummary{
			"local-path": {
				Name:            "local-path",
				UID:             "sc-uid-local-path",
				ResourceVersion: "1",
				Provisioner:     "rancher.io/local-path",
				Default:         true,
				Labels:          map[string]string{LabelManagedByArk: "true"},
				Annotations:     map[string]string{AnnotationStorageBackend: "local-path", AnnotationFluxPrune: "disabled"},
			},
		},
		liveSCGetErr:     map[string]error{},
		secrets:          map[string]*fakeSecretRecord{},
		workloadReadyErr: map[string]error{},
		tokenPodByToken:  map[string]VerifiedProbePod{},
	}
}

func (f *fakeFenceClient) VerifyQuiescenceScopeAndCaptureBaseline(_ context.Context) (*QuiescenceScopeBaseline, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.unsupportedReason != nil {
		return nil, f.unsupportedReason
	}
	return f.baseline, nil
}

func (f *fakeFenceClient) InstallPoolFence(_ context.Context, poolName string, isTombstone bool, ownerToken string) (PoolFenceRef, error) {
	f.mu.Lock()
	if f.failInstallFence != nil {
		f.mu.Unlock()
		return PoolFenceRef{}, f.failInstallFence
	}
	if _, exists := f.fences[poolName]; exists {
		f.mu.Unlock()
		return PoolFenceRef{}, fmt.Errorf("%w: fence %s already exists", ErrPoolAlreadyExists, poolName)
	}
	f.uidSeq++
	uid := types.UID("fence-uid-" + strconv.Itoa(f.uidSeq))
	bindUID := types.UID("bind-uid-" + strconv.Itoa(f.uidSeq))
	f.fences[poolName] = FenceObjectSummary{
		PoolName:          poolName,
		IsTombstone:       isTombstone,
		IsReserved:        !isTombstone,
		UID:               uid,
		BindingUID:        bindUID,
		Owner:             ownerToken,
		CreationTimestamp: time.Now(),
	}
	ref := PoolFenceRef{
		PolicyUID:   uid,
		BindingUID:  bindUID,
		IsTombstone: isTombstone,
		Owner:       strings.TrimSpace(ownerToken),
	}
	cb := f.onAfterInstallFence
	f.mu.Unlock()
	if cb != nil {
		cb(poolName, ref)
	}
	return ref, nil
}

func (f *fakeFenceClient) VerifyPoolFence(_ context.Context, poolName string, expected PoolFenceRef) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !expected.Valid() {
		return errors.New("expected fence UIDs are empty")
	}
	cur, ok := f.fences[poolName]
	if !ok {
		return errors.New("fence missing")
	}
	if cur.UID != expected.PolicyUID {
		return fmt.Errorf("fence UID mismatch (%s != %s)", cur.UID, expected.PolicyUID)
	}
	if cur.BindingUID != "" && cur.BindingUID != expected.BindingUID {
		return fmt.Errorf("fence binding UID mismatch (%s != %s)", cur.BindingUID, expected.BindingUID)
	}
	return nil
}

func (f *fakeFenceClient) DeletePoolFenceIfUID(_ context.Context, poolName string, expected PoolFenceRef) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failDeleteFence {
		return errors.New("delete fence failed")
	}
	if !expected.HasPolicyUID() {
		return errors.New("fence UID is required for deletion")
	}
	cur, ok := f.fences[poolName]
	if !ok {
		return nil
	}
	if cur.UID != expected.PolicyUID {
		return fmt.Errorf("refusing to delete fence %s: UID mismatch (%s != %s)", poolName, cur.UID, expected.PolicyUID)
	}
	if expected.BindingUID != "" && cur.BindingUID != "" && cur.BindingUID != expected.BindingUID {
		return fmt.Errorf("refusing to delete fence binding %s: UID mismatch (%s != %s)", poolName, cur.BindingUID, expected.BindingUID)
	}
	delete(f.fences, poolName)
	return nil
}

func (f *fakeFenceClient) DryRunFenceAllEndpoints(_ context.Context, _ *QuiescenceScopeBaseline, _ string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.dryRunErr
}

func (f *fakeFenceClient) ScrapeAllEndpoints(_ context.Context, _ *QuiescenceScopeBaseline) ([]EndpointScrape, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.scrapesQueue) > 0 {
		next := f.scrapesQueue[0]
		f.scrapesQueue = f.scrapesQueue[1:]
		return next, nil
	}
	return f.scrapesDefault, nil
}

func (f *fakeFenceClient) UncachedListPVCs(_ context.Context) ([]PVCStatusSummary, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]PVCStatusSummary(nil), f.pvcs...), nil
}

func cloneSCSummary(sc *StorageClassSummary) *StorageClassSummary {
	if sc == nil {
		return nil
	}
	cp := *sc
	if sc.Labels != nil {
		cp.Labels = make(map[string]string, len(sc.Labels))
		for k, v := range sc.Labels {
			cp.Labels[k] = v
		}
	}
	if sc.Annotations != nil {
		cp.Annotations = make(map[string]string, len(sc.Annotations))
		for k, v := range sc.Annotations {
			cp.Annotations[k] = v
		}
	}
	return &cp
}

func fakeAutoCreatedSCSummary(poolName string) *StorageClassSummary {
	prov := "nfs.csi.k8s.io"
	backend := "csi-driver-nfs"
	switch {
	case strings.HasPrefix(poolName, "local"):
		prov = "rancher.io/local-path"
		backend = "local-path"
	case strings.HasPrefix(poolName, "longhorn") || strings.HasPrefix(poolName, "lh-"):
		prov = "driver.longhorn.io"
		backend = "longhorn"
	case strings.HasPrefix(poolName, "ceph"):
		prov = "rook-ceph.rbd.csi.ceph.com"
		backend = "rook-ceph"
	case strings.HasPrefix(poolName, "iscsi") || strings.HasPrefix(poolName, "san"):
		prov = "org.democratic-csi.iscsi"
		backend = "democratic-csi"
	}
	return &StorageClassSummary{
		Name:            poolName,
		UID:             types.UID("sc-uid-" + poolName),
		ResourceVersion: "1",
		Provisioner:     prov,
		Labels:          map[string]string{LabelManagedByArk: "true"},
		Annotations:     map[string]string{AnnotationStorageBackend: backend, AnnotationFluxPrune: "disabled"},
	}
}

func (f *fakeFenceClient) LiveStorageClassExists(_ context.Context, poolName string) (bool, *StorageClassSummary, error) {
	f.mu.Lock()
	hook := f.liveSCGetHook
	f.mu.Unlock()
	if hook != nil {
		hook(poolName)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.liveSCGetErr[poolName]; err != nil {
		return false, nil, err
	}
	sc, ok := f.liveSCs[poolName]
	if !ok && f.autoCreateLiveSCOnList {
		sc = fakeAutoCreatedSCSummary(poolName)
		f.liveSCs[poolName] = sc
		return true, cloneSCSummary(sc), nil
	}
	return ok, cloneSCSummary(sc), nil
}

func (f *fakeFenceClient) DeleteLiveStorageClass(_ context.Context, poolName string, expectedUID types.UID, expectedResourceVersion string) error {
	if expectedUID == "" || strings.TrimSpace(expectedResourceVersion) == "" {
		return fmt.Errorf("%w: empty UID or resourceVersion precondition", ErrInvalidStorageArg)
	}
	f.mu.Lock()
	hook := f.beforeDeleteLiveSC
	f.mu.Unlock()
	if hook != nil {
		hook(poolName)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	cur, ok := f.liveSCs[poolName]
	if !ok || cur == nil {
		return fmt.Errorf("storageclasses.storage.k8s.io %q not found", poolName)
	}
	if cur.UID != expectedUID {
		return fmt.Errorf("storageclass %q UID mismatch (%s != %s)", poolName, cur.UID, expectedUID)
	}
	if cur.ResourceVersion != expectedResourceVersion {
		return fmt.Errorf("storageclass %q resourceVersion conflict (%s != %s)", poolName, cur.ResourceVersion, expectedResourceVersion)
	}
	delete(f.liveSCs, poolName)
	return nil
}

func (f *fakeFenceClient) ListPoolFences(_ context.Context) ([]FenceObjectSummary, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.listFencesErr != nil {
		return nil, f.listFencesErr
	}
	out := make([]FenceObjectSummary, 0, len(f.fences))
	for _, v := range f.fences {
		out = append(out, v)
	}
	return out, nil
}

func (f *fakeFenceClient) CreateManagedSecret(_ context.Context, ns, name, poolName string, data map[string][]byte) (types.UID, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := ns + "/" + name
	if _, exists := f.secrets[key]; exists {
		return "", fmt.Errorf("%w: secret %s already exists", ErrPoolAlreadyExists, key)
	}
	f.uidSeq++
	uid := types.UID("sec-uid-" + strconv.Itoa(f.uidSeq))
	cp := make(map[string][]byte, len(data))
	for k, v := range data {
		cp[k] = append([]byte(nil), v...)
	}
	f.secrets[key] = &fakeSecretRecord{
		UID:      uid,
		Managed:  true,
		PoolName: poolName,
		Data:     cp,
	}
	return uid, nil
}

func (f *fakeFenceClient) DeleteManagedSecretByUID(_ context.Context, ns, name, poolName string, expectedUID types.UID) error {
	if strings.TrimSpace(string(expectedUID)) == "" {
		return fmt.Errorf("refusing to delete secret %s/%s: expected UID is required", ns, name)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	key := ns + "/" + name
	rec, exists := f.secrets[key]
	if !exists {
		return nil
	}
	if !rec.Managed || rec.PoolName != poolName {
		return fmt.Errorf("refusing to delete unmanaged secret %s", key)
	}
	if rec.UID == "" || rec.UID != expectedUID {
		return fmt.Errorf("refusing to delete secret %s: UID mismatch", key)
	}
	delete(f.secrets, key)
	return nil
}

func (f *fakeFenceClient) DeleteCurrentPoolManagedSecret(_ context.Context, ns, name, poolName string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	key := ns + "/" + name
	rec, exists := f.secrets[key]
	if !exists {
		return nil
	}
	if !rec.Managed || rec.PoolName != poolName {
		return fmt.Errorf("refusing to delete unmanaged secret %s", key)
	}
	if rec.UID == "" {
		return fmt.Errorf("refusing to delete secret %s: existing secret missing UID", key)
	}
	delete(f.secrets, key)
	return nil
}

func (f *fakeFenceClient) VerifyBackendWorkloadReady(_ context.Context, backendID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.workloadReadyErr[backendID]
}

func (f *fakeFenceClient) VerifyProbeTokenAndPod(_ context.Context, bearerToken, reqNodeName string) (*VerifiedProbePod, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p, ok := f.tokenPodByToken[bearerToken]
	if !ok {
		return nil, errors.New("invalid token")
	}
	if p.NodeName != reqNodeName {
		return nil, errors.New("pod node mismatch")
	}
	return &p, nil
}

type fakeProbeClient struct {
	mu    sync.Mutex
	disks map[string][]*arkv1.NodeDisk
	err   error
}

func (p *fakeProbeClient) ProbeNodeDisks(_ context.Context, nodeName string, _ VerifiedProbeEndpoint) ([]*arkv1.NodeDisk, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.err != nil {
		return nil, p.err
	}
	return p.disks[nodeName], nil
}

type fakeTalosClient struct {
	configured bool
	applied    []string
	err        error
}

type funcTalos struct {
	fn   func(context.Context, string, string) error
	hook func(context.Context, string, string) error
}

func (f *funcTalos) Configured() bool { return true }

func (f *funcTalos) ApplyConfigurationNoReboot(ctx context.Context, nodeName, patchYAML string) error {
	if f.hook != nil {
		if err := f.hook(ctx, nodeName, patchYAML); err != nil {
			return err
		}
	}
	return f.fn(ctx, nodeName, patchYAML)
}

func (t *fakeTalosClient) Configured() bool { return t.configured }

func (t *fakeTalosClient) ApplyConfigurationNoReboot(_ context.Context, nodeName, patchYAML string) error {
	if t.err != nil {
		return t.err
	}
	t.applied = append(t.applied, nodeName+":"+patchYAML)
	return nil
}

func TestCreateDeletePoolPreFenceTwoStepQuiescenceAndTombstone(t *testing.T) {
	ctx := context.Background()
	store := cache.NewStore(true)
	store.UpsertNode(&arkv1.Node{Name: "ark-lab-01", InternalIp: "192.168.200.72", Ready: true})
	eng, err := gitengine.NewMemory(gitengine.NewMutexLease())
	if err != nil {
		t.Fatal(err)
	}
	fc := newFakeFenceClient()
	fc.autoCreateLiveSCOnList = true
	fc.autoConvergeEng = eng
	mgr := NewManager(ManagerOptions{
		Store:           store,
		Engine:          eng,
		FenceClient:     fc,
		LegacyStamper:   func(_ context.Context) error { fc.legacyStamped = true; return nil },
		PollTimeout:     300 * time.Millisecond,
		LiveSCWaitLimit: 200 * time.Millisecond,
		SingleNode:      true,
	})
	if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
		t.Fatalf("EnsureStorageInfraSeed: %v", err)
	}
	if !fc.legacyStamped {
		t.Fatal("expected legacy resource stamper to execute on initial seed")
	}

	fc.fences["stale-orphan"] = FenceObjectSummary{PoolName: "stale-orphan", IsReserved: true, UID: "uid-stale-orphan"}
	if err := mgr.ReconcileOrphanPoolCreateFences(ctx); err != nil {
		t.Fatalf("ReconcileOrphanPoolCreateFences: %v", err)
	}
	if _, still := fc.fences["stale-orphan"]; still {
		t.Fatal("expected orphan absent reservation fence to be cleaned")
	}

	if _, err := mgr.CreateStoragePool(ctx, "admin", "10.0.0.1", &arkv1.CreateStoragePoolRequest{
		Name:        "nfs-nas",
		BackendKind: arkv1.StorageBackendKind_STORAGE_BACKEND_KIND_NFS,
		Nfs:         &arkv1.NfsPoolConfig{Server: "192.168.200.10", Share: "/exports/ark"},
	}); err != nil {
		t.Fatalf("CreateStoragePool nfs-nas: %v", err)
	}
	if _, fenced := fc.fences["nfs-nas"]; fenced {
		t.Fatal("expected temporary create fence to be released after live SC appeared")
	}
	mgr.UpdateBackendRuntimeState("csi-driver-nfs", arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_READY, "", 1, 1)

	if _, err := mgr.SetDefaultStoragePool(ctx, "admin", "10.0.0.1", &arkv1.SetDefaultStoragePoolRequest{Name: "nfs-nas"}); err != nil {
		t.Fatalf("SetDefaultStoragePool: %v", err)
	}
	if got := mgr.GitDefaultPool(); got != "nfs-nas" {
		t.Fatalf("GitDefaultPool = %q, want nfs-nas", got)
	}
	if resolved, err := mgr.ResolveExplicitStoragePool(""); err != nil || resolved != "nfs-nas" {
		t.Fatalf("ResolveExplicitStoragePool('') = %q, err=%v", resolved, err)
	}

	if _, err := mgr.DeleteStoragePool(ctx, "admin", "10.0.0.1", &arkv1.DeleteStoragePoolRequest{Name: "local-path"}); !errors.Is(err, ErrProtectedSystemPool) {
		t.Fatalf("expected ErrProtectedSystemPool for local-path, got %v", err)
	}
	if _, err := mgr.DeleteStoragePool(ctx, "admin", "10.0.0.1", &arkv1.DeleteStoragePoolRequest{Name: "nfs-nas"}); !errors.Is(err, ErrCannotDeleteDefaultPool) {
		t.Fatalf("expected ErrCannotDeleteDefaultPool, got %v", err)
	}
	if _, err := mgr.SetDefaultStoragePool(ctx, "admin", "10.0.0.1", &arkv1.SetDefaultStoragePoolRequest{Name: "local-path"}); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.DeleteStoragePool(ctx, "admin", "10.0.0.1", &arkv1.DeleteStoragePoolRequest{Name: "nfs-nas"}); err != nil {
		t.Fatalf("DeleteStoragePool nfs-nas: %v", err)
	}
	if f, ok := fc.fences["nfs-nas"]; !ok || !f.IsTombstone {
		t.Fatalf("expected permanent tombstone fence for nfs-nas, got %+v", f)
	}
	if _, err := mgr.CreateStoragePool(ctx, "admin", "10.0.0.1", &arkv1.CreateStoragePoolRequest{
		Name:        "nfs-nas",
		BackendKind: arkv1.StorageBackendKind_STORAGE_BACKEND_KIND_NFS,
		Nfs:         &arkv1.NfsPoolConfig{Server: "192.168.200.10", Share: "/exports/ark"},
	}); !errors.Is(err, ErrPoolTombstoned) {
		t.Fatalf("expected ErrPoolTombstoned on deleted pool name reuse, got %v", err)
	}

	if _, err := mgr.SetStorageBackendEnabled(ctx, "admin", "10.0.0.1", &arkv1.SetStorageBackendEnabledRequest{
		BackendId: "csi-driver-nfs",
		Enabled:   false,
	}); err != nil {
		t.Fatalf("expected disabling csi-driver-nfs with only tombstoned pool and 0 PVCs to succeed, got %v", err)
	}

	if _, err := mgr.CreateStoragePool(ctx, "admin", "10.0.0.1", &arkv1.CreateStoragePoolRequest{
		Name:        "iscsi-san",
		BackendKind: arkv1.StorageBackendKind_STORAGE_BACKEND_KIND_ISCSI,
		Iscsi: &arkv1.IscsiPoolConfig{
			DriverType:   "freenas-api-iscsi",
			Portal:       "192.168.200.20:3260",
			Iqn:          "iqn.2026-01.io.ark:san01",
			FsType:       "xfs",
			ChapUsername: "ark-chap",
			ChapPassword: "TOP-SECRET-CHAP-VALUE",
		},
	}); err != nil {
		t.Fatalf("CreateStoragePool iscsi-san: %v", err)
	}
	files, _ := eng.CurrentTreeFiles()
	for p, content := range files {
		if strings.Contains(string(content), "TOP-SECRET-CHAP-VALUE") {
			t.Fatalf("plaintext CHAP secret leaked to state.git file %s", p)
		}
	}
	if _, ok := fc.secrets["democratic-csi/iscsi-san-driver-config"]; !ok {
		t.Fatal("expected isolated K8s Secret for iSCSI credentials")
	}
}

func TestAdversarialFenceQuiescenceFailuresSMUT11Through16c(t *testing.T) {
	ctx := context.Background()
	setupMgr := func(fc *fakeFenceClient) (*Manager, *gitengine.Engine) {
		eng, err := gitengine.NewMemory(gitengine.NewMutexLease())
		if err != nil {
			t.Fatal(err)
		}
		mgr := NewManager(ManagerOptions{
			Engine:          eng,
			FenceClient:     fc,
			PollTimeout:     180 * time.Millisecond,
			LiveSCWaitLimit: 100 * time.Millisecond,
			SingleNode:      true,
		})
		if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
			t.Fatal(err)
		}
		return mgr, eng
	}

	t.Run("SMUT-12 orphan PVC blocks pre-fenced pool creation", func(t *testing.T) {
		fc := newFakeFenceClient()
		fc.pvcs = []PVCStatusSummary{{Namespace: "default", Name: "orphan", StorageClassName: "nfs-nas"}}
		mgr, eng := setupMgr(fc)
		_, err := mgr.CreateStoragePool(ctx, "admin", "10.0.0.1", &arkv1.CreateStoragePoolRequest{
			Name:        "nfs-nas",
			BackendKind: arkv1.StorageBackendKind_STORAGE_BACKEND_KIND_NFS,
			Nfs:         &arkv1.NfsPoolConfig{Server: "192.168.200.10", Share: "/exports"},
		})
		if !errors.Is(err, ErrPoolHasOrphanPVCs) {
			t.Fatalf("expected ErrPoolHasOrphanPVCs, got %v", err)
		}
		files, _ := eng.CurrentTreeFiles()
		if _, exists := files[PoolGitPath("nfs-nas")]; exists {
			t.Fatal("nfs-nas must not exist in Git after orphan abort")
		}
		if _, fenced := fc.fences["nfs-nas"]; fenced {
			t.Fatal("reservation fence must be cleaned on abort")
		}
	})

	t.Run("SMUT-13a/15a executing SSA PATCH timeout aborts fail-closed", func(t *testing.T) {
		fc := newFakeFenceClient()
		fc.scrapesDefault = []EndpointScrape{{
			Address:      "192.168.200.72:6443",
			PodUID:       "apiserver-uid-1",
			RestartCount: 0,
			Metrics: &APIServerMetricsSnapshot{
				ProcessStartTimeSeconds:    1700000100,
				ExecutingArkPVCCreate:      1,
				HasFlowControlArkPVCCreate: true,
				HasFlowControlExempt:       true,
				HasRequestTotal:            true,
				HasRequestTerminations:     true,
				HasProcessStartTime:        true,
			},
		}}
		mgr, _ := setupMgr(fc)
		_, err := mgr.CreateStoragePool(ctx, "admin", "10.0.0.1", &arkv1.CreateStoragePoolRequest{
			Name:        "nfs-nas",
			BackendKind: arkv1.StorageBackendKind_STORAGE_BACKEND_KIND_NFS,
			Nfs:         &arkv1.NfsPoolConfig{Server: "192.168.200.10", Share: "/exports"},
		})
		if !errors.Is(err, ErrAPIServerInFlightNotDrained) {
			t.Fatalf("expected ErrAPIServerInFlightNotDrained, got %v", err)
		}
	})

	t.Run("SMUT-16b Gather tearing Pass-1 executing=0 then Pass-2 APPLY timeout aborts drain", func(t *testing.T) {
		fc := newFakeFenceClient()
		fc.autoCreateLiveSCOnList = true
		mgr, eng := setupMgr(fc)
		if _, err := mgr.CreateStoragePool(ctx, "admin", "10.0.0.1", &arkv1.CreateStoragePoolRequest{
			Name:        "nfs-nas",
			BackendKind: arkv1.StorageBackendKind_STORAGE_BACKEND_KIND_NFS,
			Nfs:         &arkv1.NfsPoolConfig{Server: "192.168.200.10", Share: "/exports"},
		}); err != nil {
			t.Fatal(err)
		}
		pass1Clean := []EndpointScrape{{
			Address:      "192.168.200.72:6443",
			PodUID:       "apiserver-uid-1",
			RestartCount: 0,
			Metrics: &APIServerMetricsSnapshot{
				ProcessStartTimeSeconds:    1700000100,
				ExecutingArkPVCCreate:      0,
				IndeterminatePVCWriteTotal: 0,
				HasFlowControlArkPVCCreate: true,
				HasFlowControlExempt:       true,
				HasRequestTotal:            true,
				HasRequestTerminations:     true,
				HasProcessStartTime:        true,
			},
		}}
		pass2Torn := []EndpointScrape{{
			Address:      "192.168.200.72:6443",
			PodUID:       "apiserver-uid-1",
			RestartCount: 0,
			Metrics: &APIServerMetricsSnapshot{
				ProcessStartTimeSeconds:    1700000100,
				ExecutingArkPVCCreate:      0,
				IndeterminatePVCWriteTotal: 1,
				HasFlowControlArkPVCCreate: true,
				HasFlowControlExempt:       true,
				HasRequestTotal:            true,
				HasRequestTerminations:     true,
				HasProcessStartTime:        true,
			},
		}}
		fc.scrapesQueue = [][]EndpointScrape{pass1Clean, pass2Torn}
		_, err := mgr.DeleteStoragePool(ctx, "admin", "10.0.0.1", &arkv1.DeleteStoragePoolRequest{Name: "nfs-nas"})
		if !errors.Is(err, ErrAPIServerPVCWriteIndeterminate) {
			t.Fatalf("expected ErrAPIServerPVCWriteIndeterminate on Pass-2 tearing, got %v", err)
		}
		files, _ := eng.CurrentTreeFiles()
		pool := parsePoolDoc("nfs-nas", files[PoolGitPath("nfs-nas")])
		if pool.Draining {
			t.Fatal("expected nfs-nas to be restored to Active after drain abort")
		}
	})

	t.Run("SMUT-16c apiserver restart between Pass-1 and Pass-2 aborts", func(t *testing.T) {
		fc := newFakeFenceClient()
		pass1 := []EndpointScrape{{
			Address:      "192.168.200.72:6443",
			PodUID:       "apiserver-uid-1",
			RestartCount: 0,
			Metrics: &APIServerMetricsSnapshot{
				ProcessStartTimeSeconds:    1700000100,
				HasFlowControlArkPVCCreate: true,
				HasFlowControlExempt:       true,
				HasRequestTotal:            true,
				HasRequestTerminations:     true,
				HasProcessStartTime:        true,
			},
		}}
		pass2Restarted := []EndpointScrape{{
			Address:      "192.168.200.72:6443",
			PodUID:       "apiserver-uid-2",
			RestartCount: 1,
			Metrics: &APIServerMetricsSnapshot{
				ProcessStartTimeSeconds:    1700000999,
				IndeterminatePVCWriteTotal: 0,
				HasFlowControlArkPVCCreate: true,
				HasFlowControlExempt:       true,
				HasRequestTotal:            true,
				HasRequestTerminations:     true,
				HasProcessStartTime:        true,
			},
		}}
		fc.scrapesQueue = [][]EndpointScrape{pass1, pass2Restarted}
		mgr, _ := setupMgr(fc)
		_, err := mgr.CreateStoragePool(ctx, "admin", "10.0.0.1", &arkv1.CreateStoragePoolRequest{
			Name:        "nfs-nas",
			BackendKind: arkv1.StorageBackendKind_STORAGE_BACKEND_KIND_NFS,
			Nfs:         &arkv1.NfsPoolConfig{Server: "192.168.200.10", Share: "/exports"},
		})
		if !errors.Is(err, ErrAPIServerPVCWriteIndeterminate) {
			t.Fatalf("expected ErrAPIServerPVCWriteIndeterminate on restart discontinuity, got %v", err)
		}
	})

	t.Run("Unsupported scope gate rejects dynamic pool create", func(t *testing.T) {
		fc := newFakeFenceClient()
		fc.unsupportedReason = ErrPoolQuiescenceUnsupported
		mgr, _ := setupMgr(fc)
		_, err := mgr.CreateStoragePool(ctx, "admin", "10.0.0.1", &arkv1.CreateStoragePoolRequest{
			Name:        "nfs-nas",
			BackendKind: arkv1.StorageBackendKind_STORAGE_BACKEND_KIND_NFS,
			Nfs:         &arkv1.NfsPoolConfig{Server: "192.168.200.10", Share: "/exports"},
		})
		if !errors.Is(err, ErrPoolQuiescenceUnsupported) {
			t.Fatalf("expected ErrPoolQuiescenceUnsupported, got %v", err)
		}
	})
}

func TestNodeDiskProbeIsolationSwapDegradedAndHCIProvisioning(t *testing.T) {
	ctx := context.Background()
	eng, err := gitengine.NewMemory(gitengine.NewMutexLease())
	if err != nil {
		t.Fatal(err)
	}
	fc := newFakeFenceClient()
	fc.autoCreateLiveSCOnList = true
	fc.tokenPodByToken["tok-n1"] = VerifiedProbePod{PodName: "ark-disk-probe-n1", PodUID: "pod-n1", PodIP: "10.244.0.11", NodeName: "n1"}

	probe := &fakeProbeClient{disks: map[string][]*arkv1.NodeDisk{}}
	talos := &fakeTalosClient{configured: false}
	mgr := NewManager(ManagerOptions{
		Engine:          eng,
		FenceClient:     fc,
		ProbeClient:     probe,
		TalosClient:     talos,
		PollTimeout:     200 * time.Millisecond,
		LiveSCWaitLimit: 100 * time.Millisecond,
		SingleNode:      true,
	})
	if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
		t.Fatal(err)
	}

	nowTS := timestamppb.New(time.Now().UTC())
	osDisk := &arkv1.NodeDisk{
		NodeName:       "n1",
		DevPath:        "/dev/sda",
		StableId:       "/dev/disk/by-id/scsi-0QEMU_HARDDISK_OS",
		Serial:         "OS",
		SizeBytes:      32 * diskprobe.MinHCIDiskBytes,
		Classification: arkv1.DiskClassification_DISK_CLASSIFICATION_OS_PROTECTED,
		ObservedAt:     nowTS,
	}
	rawDisk1 := &arkv1.NodeDisk{
		NodeName:       "n1",
		DevPath:        "/dev/sdb",
		StableId:       "/dev/disk/by-id/wwn-0x5000c500a1b2c3d4",
		Wwn:            "naa.5000c500a1b2c3d4",
		Serial:         "DISK-D1",
		SizeBytes:      100 * diskprobe.MinHCIDiskBytes,
		BusPath:        "pci-0000:00:1f.2-ata-2",
		Classification: arkv1.DiskClassification_DISK_CLASSIFICATION_FREE_RAW,
		ObservedAt:     nowTS,
	}
	rawDisk2 := &arkv1.NodeDisk{
		NodeName:       "n1",
		DevPath:        "/dev/sdc",
		StableId:       "/dev/disk/by-id/wwn-0x5000c500a1b2c3d5",
		Wwn:            "naa.5000c500a1b2c3d5",
		Serial:         "DISK-D2",
		SizeBytes:      100 * diskprobe.MinHCIDiskBytes,
		BusPath:        "pci-0000:00:1f.2-ata-3",
		Classification: arkv1.DiskClassification_DISK_CLASSIFICATION_FREE_RAW,
		ObservedAt:     nowTS,
	}
	probe.disks["n1"] = []*arkv1.NodeDisk{osDisk, rawDisk1, rawDisk2}

	if _, err := mgr.ReportNodeDisks(ctx, "tok-n1", "sha", 8444, &arkv1.ReportNodeDisksRequest{
		NodeName:         "n2",
		ReportGeneration: 1,
		ObservedAt:       nowTS,
		Disks:            []*arkv1.NodeDisk{rawDisk1},
	}); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("SMUT-6: expected ErrPermissionDenied for cross-node probe spoofing, got %v", err)
	}

	if _, err := mgr.ReportNodeDisks(ctx, "tok-n1", "sha", 8444, &arkv1.ReportNodeDisksRequest{
		NodeName:         "n1",
		ReportGeneration: 1,
		ObservedAt:       nowTS,
		Disks:            probe.disks["n1"],
	}); err != nil {
		t.Fatalf("ReportNodeDisks n1: %v", err)
	}

	if _, err := mgr.ProvisionNodeDisk(ctx, "admin", "10.0.0.1", &arkv1.ProvisionNodeDiskRequest{
		NodeName:          "n1",
		DevPath:           "/dev/sdb",
		StableId:          "/dev/disk/by-path/pci-0000:00:1f.2-ata-2",
		Target:            arkv1.HciProvisionTarget_HCI_PROVISION_TARGET_LONGHORN,
		PoolName:          "longhorn-rwx",
		ExpectedSizeBytes: rawDisk1.SizeBytes,
	}); !errors.Is(err, diskprobe.ErrDiskByPathForbidden) {
		t.Fatalf("expected ErrDiskByPathForbidden for by-path selector, got %v", err)
	}

	respLH, err := mgr.ProvisionNodeDisk(ctx, "admin", "10.0.0.1", &arkv1.ProvisionNodeDiskRequest{
		NodeName:          "n1",
		DevPath:           "/dev/sdb",
		StableId:          rawDisk1.StableId,
		Target:            arkv1.HciProvisionTarget_HCI_PROVISION_TARGET_LONGHORN,
		PoolName:          "longhorn-rwx",
		ExpectedSizeBytes: rawDisk1.SizeBytes,
	})
	if err != nil {
		t.Fatalf("ProvisionNodeDisk Longhorn: %v", err)
	}
	if respLH.TalosPatchApplied || respLH.Disk.ClaimPhase != arkv1.DiskClaimPhase_DISK_CLAIM_PHASE_AWAITING_TALOS_MOUNT {
		t.Fatalf("expected guided AWAITING_TALOS_MOUNT response, got %+v", respLH)
	}
	if !strings.Contains(respLH.GuidedTalosPatchYaml, `disk.wwid == "naa.5000c500a1b2c3d4"`) ||
		strings.Contains(respLH.GuidedTalosPatchYaml, "bus_path") {
		t.Fatalf("invalid guided Talos YAML:\n%s", respLH.GuidedTalosPatchYaml)
	}

	respCeph, err := mgr.ProvisionNodeDisk(ctx, "admin", "10.0.0.1", &arkv1.ProvisionNodeDiskRequest{
		NodeName:          "n1",
		DevPath:           "/dev/sdc",
		StableId:          rawDisk2.StableId,
		Target:            arkv1.HciProvisionTarget_HCI_PROVISION_TARGET_ROOK_CEPH,
		PoolName:          "ceph-rbd",
		ExpectedSizeBytes: rawDisk2.SizeBytes,
	})
	if err != nil {
		t.Fatalf("ProvisionNodeDisk RookCeph: %v", err)
	}
	if respCeph.Disk.ClaimPhase != arkv1.DiskClaimPhase_DISK_CLAIM_PHASE_PROVISIONING {
		t.Fatalf("expected PROVISIONING for Rook-Ceph, got %v", respCeph.Disk.ClaimPhase)
	}
	files, _ := eng.CurrentTreeFiles()
	cephYAML := string(files[RookCephClusterGitPath])
	if !strings.Contains(cephYAML, "useAllNodes: false") ||
		!strings.Contains(cephYAML, "useAllDevices: false") ||
		!strings.Contains(cephYAML, rawDisk2.StableId) ||
		strings.Contains(cephYAML, "by-path") {
		t.Fatalf("invalid CephCluster YAML:\n%s", cephYAML)
	}

	foreignSameSlot := &arkv1.NodeDisk{
		NodeName:       "n1",
		DevPath:        "/dev/sdb",
		StableId:       "/dev/disk/by-id/wwn-0x5000c500ffffffff",
		Wwn:            "naa.5000c500ffffffff",
		Serial:         "FOREIGN-SWAP",
		SizeBytes:      100 * diskprobe.MinHCIDiskBytes,
		BusPath:        "pci-0000:00:1f.2-ata-2",
		Filesystem:     "ext4",
		Classification: arkv1.DiskClassification_DISK_CLASSIFICATION_IN_USE,
		ObservedAt:     nowTS,
	}
	if _, err := mgr.ReportNodeDisks(ctx, "tok-n1", "sha", 8444, &arkv1.ReportNodeDisksRequest{
		NodeName:         "n1",
		ReportGeneration: 2,
		ObservedAt:       nowTS,
		Disks:            []*arkv1.NodeDisk{osDisk, foreignSameSlot, rawDisk2},
	}); err != nil {
		t.Fatalf("ReportNodeDisks post-swap: %v", err)
	}
	filesAfter, _ := eng.CurrentTreeFiles()
	claimsAfter := parseAllClaimsFromFiles(filesAfter)
	c1 := claimsAfter["n1::"+rawDisk1.StableId]
	if c1.ClaimPhase != arkv1.DiskClaimPhase_DISK_CLAIM_PHASE_DEGRADED {
		t.Fatalf("expected swapped slot claim to degrade, got %v", c1.ClaimPhase)
	}
	if _, foreignClaimed := claimsAfter["n1::"+foreignSameSlot.StableId]; foreignClaimed {
		t.Fatal("foreign swapped disk must never be claimed")
	}
}

type scannerProbeClient struct {
	scanner *diskprobe.HostScanner
}

func (p *scannerProbeClient) ProbeNodeDisks(ctx context.Context, _ string, _ VerifiedProbeEndpoint) ([]*arkv1.NodeDisk, error) {
	disks, _, _, err := p.scanner.Scan(ctx)
	return disks, err
}

func buildSyntheticProbeHostDir(t *testing.T, writeUdev, writeRO bool, mountContent string) (*diskprobe.HostScanner, string) {
	t.Helper()
	root := t.TempDir()
	hostRoot := filepath.Join(root, "host")
	for _, dir := range []string{
		filepath.Join(hostRoot, "sys", "block", "sda", "device"),
		filepath.Join(hostRoot, "sys", "block", "sda", "queue"),
		filepath.Join(hostRoot, "sys", "block", "sda", "holders"),
		filepath.Join(hostRoot, "sys", "block", "sda", "sda1"),
		filepath.Join(hostRoot, "sys", "block", "sdb", "device"),
		filepath.Join(hostRoot, "sys", "block", "sdb", "queue"),
		filepath.Join(hostRoot, "sys", "block", "sdb", "holders"),
		filepath.Join(hostRoot, "sys", "block", "sdc", "device"),
		filepath.Join(hostRoot, "sys", "block", "sdc", "queue"),
		filepath.Join(hostRoot, "sys", "block", "sdc", "holders"),
		filepath.Join(hostRoot, "udev"),
		filepath.Join(hostRoot, "dev-disk", "by-id"),
		filepath.Join(hostRoot, "dev-disk", "by-partlabel"),
	} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeF := func(p, content string) {
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	writeF(filepath.Join(hostRoot, "sys", "block", "sda", "dev"), "8:0\n")
	writeF(filepath.Join(hostRoot, "sys", "block", "sda", "size"), "67108864\n")
	writeF(filepath.Join(hostRoot, "sys", "block", "sda", "ro"), "0\n")
	writeF(filepath.Join(hostRoot, "sys", "block", "sda", "sda1", "partition"), "1\n")
	writeF(filepath.Join(hostRoot, "sys", "block", "sda", "sda1", "dev"), "8:1\n")
	_ = os.Symlink("../../sda1", filepath.Join(hostRoot, "dev-disk", "by-partlabel", "EPHEMERAL"))

	writeF(filepath.Join(hostRoot, "sys", "block", "sdb", "dev"), "8:16\n")
	writeF(filepath.Join(hostRoot, "sys", "block", "sdb", "size"), "209715200\n")
	writeF(filepath.Join(hostRoot, "sys", "block", "sdc", "dev"), "8:32\n")
	writeF(filepath.Join(hostRoot, "sys", "block", "sdc", "size"), "209715200\n")
	writeF(filepath.Join(hostRoot, "sys", "block", "sdc", "ro"), "0\n")
	if writeRO {
		writeF(filepath.Join(hostRoot, "sys", "block", "sdb", "ro"), "0\n")
	}
	if writeUdev {
		writeF(filepath.Join(hostRoot, "udev", "b8:16"), "E:ID_WWN_WITH_EXTENSION=naa.5000c500a1b2c3d9\nE:ID_SERIAL_SHORT=SN-SDB\n")
	}
	writeF(filepath.Join(hostRoot, "udev", "b8:32"), "E:ID_WWN_WITH_EXTENSION=naa.5000c500a1b2c3da\nE:ID_SERIAL_SHORT=SN-SDC\n")
	_ = os.Symlink("../../sdb", filepath.Join(hostRoot, "dev-disk", "by-id", "wwn-0x5000c500a1b2c3d9"))
	_ = os.Symlink("../../sdc", filepath.Join(hostRoot, "dev-disk", "by-id", "wwn-0x5000c500a1b2c3da"))

	mp := filepath.Join(root, "mountinfo")
	if mountContent != "" {
		writeF(mp, mountContent)
	}
	return &diskprobe.HostScanner{HostRoot: hostRoot, MountinfoPath: mp, NodeName: "n1"}, mp
}

func TestR2Block1IncompleteProbeObservationBlocksTalosAndCeph(t *testing.T) {
	ctx := context.Background()
	sdbID := "/dev/disk/by-id/wwn-0x5000c500a1b2c3d9"
	diskSize := uint64(209715200 * 512)

	runCase := func(t *testing.T, writeUdev, writeRO, removeMountinfo bool) {
		t.Helper()
		sc, mpPath := buildSyntheticProbeHostDir(t, writeUdev, writeRO, "22 1 8:1 / /host/var rw - ext4 /dev/sda1 rw\n")
		if removeMountinfo {
			_ = os.Remove(mpPath)
		}
		eng, err := gitengine.NewMemory(gitengine.NewMutexLease())
		if err != nil {
			t.Fatal(err)
		}
		fc := newFakeFenceClient()
		fc.autoCreateLiveSCOnList = true
		talos := &fakeTalosClient{configured: true}
		mgr := NewManager(ManagerOptions{
			Engine:          eng,
			FenceClient:     fc,
			ProbeClient:     &scannerProbeClient{scanner: sc},
			TalosClient:     talos,
			PollTimeout:     150 * time.Millisecond,
			LiveSCWaitLimit: 100 * time.Millisecond,
			SingleNode:      false,
		})
		if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
			t.Fatal(err)
		}
		mgr.invMu.Lock()
		mgr.probeEndpoints["n1"] = VerifiedProbeEndpoint{PodIP: "10.244.0.11", Port: 8444, PodUID: "pod-n1"}
		mgr.invMu.Unlock()

		if _, err := mgr.ProvisionNodeDisk(ctx, "admin", "10.0.0.1", &arkv1.ProvisionNodeDiskRequest{
			NodeName:          "n1",
			DevPath:           "/dev/sdb",
			StableId:          sdbID,
			Target:            arkv1.HciProvisionTarget_HCI_PROVISION_TARGET_LONGHORN,
			PoolName:          "longhorn-rwx",
			ExpectedSizeBytes: diskSize,
		}); err == nil {
			t.Fatal("expected incomplete observation to fail closed for Longhorn")
		}
		if _, err := mgr.ProvisionNodeDisk(ctx, "admin", "10.0.0.1", &arkv1.ProvisionNodeDiskRequest{
			NodeName:          "n1",
			DevPath:           "/dev/sdb",
			StableId:          sdbID,
			Target:            arkv1.HciProvisionTarget_HCI_PROVISION_TARGET_ROOK_CEPH,
			PoolName:          "ceph-rbd",
			ExpectedSizeBytes: diskSize,
		}); err == nil {
			t.Fatal("expected incomplete observation to fail closed for Rook-Ceph")
		}
		if len(talos.applied) != 0 {
			t.Fatalf("expected 0 Talos calls on incomplete probe, got %d", len(talos.applied))
		}
		files, _ := eng.CurrentTreeFiles()
		if len(parseAllClaimsFromFiles(files)) != 0 {
			t.Fatal("expected 0 disk claims on incomplete probe")
		}
		if _, ok := files[RookCephClusterGitPath]; ok {
			t.Fatal("expected 0 CephCluster commits on incomplete probe")
		}
		if _, ok := files[PoolGitPath("longhorn-rwx")]; ok {
			t.Fatal("expected 0 longhorn-rwx pool commits on incomplete probe")
		}
		if _, ok := files[PoolGitPath("ceph-rbd")]; ok {
			t.Fatal("expected 0 ceph-rbd pool commits on incomplete probe")
		}
	}

	t.Run("missing udev", func(t *testing.T) { runCase(t, false, true, false) })
	t.Run("missing ro", func(t *testing.T) { runCase(t, true, false, false) })
	t.Run("missing mountinfo", func(t *testing.T) { runCase(t, true, true, true) })
	t.Run("empty 0-byte udev", func(t *testing.T) {
		sc, _ := buildSyntheticProbeHostDir(t, false, true, "22 1 8:1 / /host/var rw - ext4 /dev/sda1 rw\n")
		if err := os.WriteFile(filepath.Join(sc.HostRoot, "udev", "b8:16"), []byte(""), 0o644); err != nil {
			t.Fatal(err)
		}
		disks, _, _, err := sc.Scan(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if disks[1].StableId != "" || disks[1].Classification == arkv1.DiskClassification_DISK_CLASSIFICATION_FREE_RAW {
			t.Fatalf("empty udev must leave stable_id empty and not FREE_RAW: %+v", disks[1])
		}
	})
	t.Run("corrupted udev", func(t *testing.T) {
		sc, _ := buildSyntheticProbeHostDir(t, false, true, "22 1 8:1 / /host/var rw - ext4 /dev/sda1 rw\n")
		if err := os.WriteFile(filepath.Join(sc.HostRoot, "udev", "b8:16"), []byte("corrupted\nE:BROKEN\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		disks, _, _, err := sc.Scan(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if disks[1].StableId != "" || disks[1].Classification == arkv1.DiskClassification_DISK_CLASSIFICATION_FREE_RAW {
			t.Fatalf("corrupted udev must leave stable_id empty and not FREE_RAW: %+v", disks[1])
		}
	})
}

func TestR2Block2DuplicateSerialPriority1BlocksAutoAndGuidedTalos(t *testing.T) {
	ctx := context.Background()
	nowTS := timestamppb.New(time.Now().UTC())
	osDisk := &arkv1.NodeDisk{NodeName: "n1", DevPath: "/dev/sda", StableId: "/dev/disk/by-id/scsi-0QEMU_OS", Serial: "OS-01", SizeBytes: 32 * diskprobe.MinHCIDiskBytes, Classification: arkv1.DiskClassification_DISK_CLASSIFICATION_OS_PROTECTED, ObservedAt: nowTS}
	nvme1 := &arkv1.NodeDisk{NodeName: "n1", DevPath: "/dev/nvme0n1", StableId: "/dev/disk/by-id/nvme-eui.0025388901001111", Serial: "DUP-SER-01", SizeBytes: 100 * diskprobe.MinHCIDiskBytes, Classification: arkv1.DiskClassification_DISK_CLASSIFICATION_FREE_RAW, ObservedAt: nowTS}
	nvme2 := &arkv1.NodeDisk{NodeName: "n1", DevPath: "/dev/nvme1n1", StableId: "/dev/disk/by-id/nvme-eui.0025388901002222", Serial: "DUP-SER-01", SizeBytes: 100 * diskprobe.MinHCIDiskBytes, Classification: arkv1.DiskClassification_DISK_CLASSIFICATION_FREE_RAW, ObservedAt: nowTS}

	for _, autoMode := range []bool{true, false} {
		eng, err := gitengine.NewMemory(gitengine.NewMutexLease())
		if err != nil {
			t.Fatal(err)
		}
		fc := newFakeFenceClient()
		fc.autoCreateLiveSCOnList = true
		fc.tokenPodByToken["tok-n1"] = VerifiedProbePod{PodName: "probe-n1", PodUID: "pod-n1", PodIP: "10.244.0.11", NodeName: "n1"}
		probe := &fakeProbeClient{disks: map[string][]*arkv1.NodeDisk{"n1": {osDisk, nvme1, nvme2}}}
		talos := &fakeTalosClient{configured: autoMode}
		mgr := NewManager(ManagerOptions{
			Engine:          eng,
			FenceClient:     fc,
			ProbeClient:     probe,
			TalosClient:     talos,
			PollTimeout:     150 * time.Millisecond,
			LiveSCWaitLimit: 100 * time.Millisecond,
		})
		if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := mgr.ReportNodeDisks(ctx, "tok-n1", "sha", 8444, &arkv1.ReportNodeDisksRequest{
			NodeName: "n1", ReportGeneration: 1, ObservedAt: nowTS, Disks: probe.disks["n1"],
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := mgr.ProvisionNodeDisk(ctx, "admin", "10.0.0.1", &arkv1.ProvisionNodeDiskRequest{
			NodeName:          "n1",
			DevPath:           "/dev/nvme0n1",
			StableId:          nvme1.StableId,
			Target:            arkv1.HciProvisionTarget_HCI_PROVISION_TARGET_LONGHORN,
			PoolName:          "longhorn-rwx",
			ExpectedSizeBytes: nvme1.SizeBytes,
		}); !errors.Is(err, diskprobe.ErrDiskStableIDUnavailable) {
			t.Fatalf("autoTalos=%v expected ErrDiskStableIDUnavailable, got %v", autoMode, err)
		}
		if len(talos.applied) != 0 {
			t.Fatalf("autoTalos=%v expected 0 Talos calls, got %d", autoMode, len(talos.applied))
		}
		files, _ := eng.CurrentTreeFiles()
		if len(parseAllClaimsFromFiles(files)) != 0 {
			t.Fatalf("autoTalos=%v expected 0 claim commits", autoMode)
		}
		if _, exists := files[PoolGitPath("longhorn-rwx")]; exists {
			t.Fatalf("autoTalos=%v expected 0 pool commits", autoMode)
		}
	}
}

func TestR2Block3MountGateExactPathNormalizationAndBothFlowPromotion(t *testing.T) {
	ctx := context.Background()
	sdbID := "/dev/disk/by-id/wwn-0x5000c500a1b2c3d9"
	sdcID := "/dev/disk/by-id/wwn-0x5000c500a1b2c3da"
	sdbMount := diskprobe.DeterministicMountPath(sdbID)
	sdcMount := diskprobe.DeterministicMountPath(sdcID)
	diskSize := uint64(209715200 * 512)

	sc, mpPath := buildSyntheticProbeHostDir(t, true, true, "22 1 8:1 / /host/var rw - ext4 /dev/sda1 rw\n")
	eng, err := gitengine.NewMemory(gitengine.NewMutexLease())
	if err != nil {
		t.Fatal(err)
	}
	fc := newFakeFenceClient()
	fc.autoCreateLiveSCOnList = true
	fc.tokenPodByToken["tok-n1"] = VerifiedProbePod{PodName: "probe-n1", PodUID: "pod-n1", PodIP: "10.244.0.11", NodeName: "n1"}
	talos := &fakeTalosClient{configured: false}
	mgr := NewManager(ManagerOptions{
		Engine:          eng,
		FenceClient:     fc,
		ProbeClient:     &scannerProbeClient{scanner: sc},
		TalosClient:     talos,
		PollTimeout:     150 * time.Millisecond,
		LiveSCWaitLimit: 100 * time.Millisecond,
	})
	if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
		t.Fatal(err)
	}
	initialDisks, gen1, obs1, err := sc.Scan(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.ReportNodeDisks(ctx, "tok-n1", "sha", 8444, &arkv1.ReportNodeDisksRequest{
		NodeName: "n1", ReportGeneration: gen1, ObservedAt: timestamppb.New(obs1), Disks: initialDisks,
	}); err != nil {
		t.Fatal(err)
	}

	respGuided, err := mgr.ProvisionNodeDisk(ctx, "admin", "10.0.0.1", &arkv1.ProvisionNodeDiskRequest{
		NodeName:          "n1",
		DevPath:           "/dev/sdb",
		StableId:          sdbID,
		Target:            arkv1.HciProvisionTarget_HCI_PROVISION_TARGET_LOCAL_PATH,
		PoolName:          "local-path",
		ExpectedSizeBytes: diskSize,
	})
	if err != nil {
		t.Fatalf("ProvisionNodeDisk guided local-path: %v", err)
	}
	if respGuided.Disk.ClaimPhase != arkv1.DiskClaimPhase_DISK_CLAIM_PHASE_AWAITING_TALOS_MOUNT {
		t.Fatalf("expected AWAITING_TALOS_MOUNT, got %v", respGuided.Disk.ClaimPhase)
	}

	talos.configured = true
	respAuto, err := mgr.ProvisionNodeDisk(ctx, "admin", "10.0.0.1", &arkv1.ProvisionNodeDiskRequest{
		NodeName:          "n1",
		DevPath:           "/dev/sdc",
		StableId:          sdcID,
		Target:            arkv1.HciProvisionTarget_HCI_PROVISION_TARGET_LONGHORN,
		PoolName:          "longhorn-rwx",
		ExpectedSizeBytes: diskSize,
	})
	if err != nil {
		t.Fatalf("ProvisionNodeDisk auto longhorn: %v", err)
	}
	if respAuto.Disk.ClaimPhase != arkv1.DiskClaimPhase_DISK_CLAIM_PHASE_PROVISIONING {
		t.Fatalf("expected PROVISIONING, got %v", respAuto.Disk.ClaimPhase)
	}

	filesPre, _ := eng.CurrentTreeFiles()
	if strings.Contains(string(filesPre[LocalPathConfigGitPath]), sdbMount) {
		t.Fatal("pre-mount guided local-path must NOT publish mount path to local-path-config.yaml")
	}
	if _, exists := filesPre[LonghornNodeGitPath("n1")]; exists {
		t.Fatal("pre-mount Longhorn must NOT publish longhorn-node-n1.yaml")
	}

	similarMP := "22 1 8:1 / /host/var rw - ext4 /dev/sda1 rw\n" +
		fmt.Sprintf("23 1 8:16 / /host%s0 rw - xfs /dev/sdb rw\n", sdbMount) +
		fmt.Sprintf("24 1 8:32 / /host%s0 rw - xfs /dev/sdc rw\n", sdcMount)
	if err := os.WriteFile(mpPath, []byte(similarMP), 0o644); err != nil {
		t.Fatal(err)
	}
	simDisks, gen2, obs2, err := sc.Scan(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.ReportNodeDisks(ctx, "tok-n1", "sha", 8444, &arkv1.ReportNodeDisksRequest{
		NodeName: "n1", ReportGeneration: gen2, ObservedAt: timestamppb.New(obs2), Disks: simDisks,
	}); err != nil {
		t.Fatal(err)
	}
	filesSim, _ := eng.CurrentTreeFiles()
	claimsSim := parseAllClaimsFromFiles(filesSim)
	if claimsSim["n1::"+sdbID].ClaimPhase == arkv1.DiskClaimPhase_DISK_CLAIM_PHASE_READY ||
		claimsSim["n1::"+sdcID].ClaimPhase == arkv1.DiskClaimPhase_DISK_CLAIM_PHASE_READY {
		t.Fatalf("similar-prefix mount must NOT promote claims: %+v", claimsSim)
	}

	exactMP := "22 1 8:1 / /host/var rw - ext4 /dev/sda1 rw\n" +
		fmt.Sprintf("23 1 8:16 / /host%s rw - xfs /dev/sdb rw\n", sdbMount) +
		fmt.Sprintf("24 1 8:32 / /host%s rw - xfs /dev/sdc rw\n", sdcMount)
	if err := os.WriteFile(mpPath, []byte(exactMP), 0o644); err != nil {
		t.Fatal(err)
	}
	sdbHolder := filepath.Join(sc.HostRoot, "sys", "block", "sdb", "holders", "dm-0")
	sdcHolder := filepath.Join(sc.HostRoot, "sys", "block", "sdc", "holders", "dm-0")
	if err := os.WriteFile(sdbHolder, []byte(""), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sdcHolder, []byte(""), 0o644); err != nil {
		t.Fatal(err)
	}
	heldDisks, genHeld, obsHeld, err := sc.Scan(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.ReportNodeDisks(ctx, "tok-n1", "sha", 8444, &arkv1.ReportNodeDisksRequest{
		NodeName: "n1", ReportGeneration: genHeld, ObservedAt: timestamppb.New(obsHeld), Disks: heldDisks,
	}); err != nil {
		t.Fatal(err)
	}
	listedHeld, err := mgr.ListNodeDisks(ctx, &arkv1.ListNodeDisksRequest{NodeName: "n1"})
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range listedHeld.Disks {
		if d.StableId == sdbID || d.StableId == sdcID {
			if d.Classification != arkv1.DiskClassification_DISK_CLASSIFICATION_IN_USE {
				t.Fatalf("held disk %s must remain IN_USE after normalization, got %v", d.DevPath, d.Classification)
			}
		}
	}
	filesHeld, _ := eng.CurrentTreeFiles()
	claimsHeld := parseAllClaimsFromFiles(filesHeld)
	if claimsHeld["n1::"+sdbID].ClaimPhase != arkv1.DiskClaimPhase_DISK_CLAIM_PHASE_AWAITING_TALOS_MOUNT {
		t.Fatalf("held guided disk must stay AWAITING_TALOS_MOUNT, got %+v", claimsHeld["n1::"+sdbID])
	}
	if claimsHeld["n1::"+sdcID].ClaimPhase != arkv1.DiskClaimPhase_DISK_CLAIM_PHASE_PROVISIONING {
		t.Fatalf("held auto disk must stay PROVISIONING, got %+v", claimsHeld["n1::"+sdcID])
	}
	if strings.Contains(string(filesHeld[LocalPathConfigGitPath]), sdbMount) {
		t.Fatal("held guided disk must NOT publish local-path mount")
	}
	if _, exists := filesHeld[LonghornNodeGitPath("n1")]; exists {
		t.Fatal("held auto disk must NOT publish longhorn node CR")
	}
	sanitizedDirect := sanitizeReportedDisks("n1", []*arkv1.NodeDisk{
		{
			NodeName: "n1", DevPath: "/dev/sda", StableId: "/dev/disk/by-id/scsi-0QEMU_OS",
			SizeBytes: 32 * diskprobe.MinHCIDiskBytes, Classification: arkv1.DiskClassification_DISK_CLASSIFICATION_OS_PROTECTED,
		},
		{
			NodeName: "n1", DevPath: "/dev/sdb", StableId: sdbID, Wwn: "naa.5000c500a1b2c3d9", Serial: "SN-SDB",
			SizeBytes: diskSize, Filesystem: "xfs", Mountpoint: "/var/mnt/ark-59f851b2",
			Classification: arkv1.DiskClassification_DISK_CLASSIFICATION_IN_USE,
		},
	}, timestamppb.New(obsHeld), 99)
	if sanitizedDirect[1].Classification != arkv1.DiskClassification_DISK_CLASSIFICATION_IN_USE {
		t.Fatalf("sanitizeReportedDisks promoted IN_USE ark-mounted disk to %v", sanitizedDirect[1].Classification)
	}
	if err := os.Remove(sdbHolder); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(sdcHolder); err != nil {
		t.Fatal(err)
	}
	exactDisks, gen3, obs3, err := sc.Scan(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.ReportNodeDisks(ctx, "tok-n1", "sha", 8444, &arkv1.ReportNodeDisksRequest{
		NodeName: "n1", ReportGeneration: gen3, ObservedAt: timestamppb.New(obs3), Disks: exactDisks,
	}); err != nil {
		t.Fatal(err)
	}
	filesPost, _ := eng.CurrentTreeFiles()
	claimsPost := parseAllClaimsFromFiles(filesPost)
	if claimsPost["n1::"+sdbID].ClaimPhase != arkv1.DiskClaimPhase_DISK_CLAIM_PHASE_READY {
		t.Fatalf("guided AWAITING_TALOS_MOUNT failed to promote on exact normalized mount: %+v", claimsPost["n1::"+sdbID])
	}
	if claimsPost["n1::"+sdcID].ClaimPhase != arkv1.DiskClaimPhase_DISK_CLAIM_PHASE_READY {
		t.Fatalf("auto PROVISIONING failed to promote on exact normalized mount: %+v", claimsPost["n1::"+sdcID])
	}
	if !strings.Contains(string(filesPost[LocalPathConfigGitPath]), sdbMount) {
		t.Fatal("expected exact local-path mount published to local-path-config.yaml")
	}
	lhNodeYAML := string(filesPost[LonghornNodeGitPath("n1")])
	if !strings.Contains(lhNodeYAML, "kind: Node") || !strings.Contains(lhNodeYAML, sdcMount) {
		t.Fatalf("expected Longhorn Node CR with exact mount %s, got:\n%s", sdcMount, lhNodeYAML)
	}
}

func TestR2Block4GitLeaseValidationConcurrencyFenceOwnershipAndPostTalosRecovery(t *testing.T) {
	ctx := context.Background()
	nowTS := timestamppb.New(time.Now().UTC())
	osDisk := &arkv1.NodeDisk{NodeName: "n1", DevPath: "/dev/sda", StableId: "/dev/disk/by-id/scsi-0QEMU_OS", Serial: "OS-01", SizeBytes: 32 * diskprobe.MinHCIDiskBytes, Classification: arkv1.DiskClassification_DISK_CLASSIFICATION_OS_PROTECTED, ObservedAt: nowTS}
	raw1 := &arkv1.NodeDisk{NodeName: "n1", DevPath: "/dev/sdb", StableId: "/dev/disk/by-id/wwn-0x5000c500a1b2c3d4", Wwn: "naa.5000c500a1b2c3d4", Serial: "D1", SizeBytes: 100 * diskprobe.MinHCIDiskBytes, Classification: arkv1.DiskClassification_DISK_CLASSIFICATION_FREE_RAW, ObservedAt: nowTS}

	t.Run("incompatible backend and draining pool block Talos", func(t *testing.T) {
		eng, _ := gitengine.NewMemory(gitengine.NewMutexLease())
		fc := newFakeFenceClient()
		fc.autoCreateLiveSCOnList = true
		fc.tokenPodByToken["tok-n1"] = VerifiedProbePod{PodName: "p1", PodUID: "pod-n1", PodIP: "10.244.0.11", NodeName: "n1"}
		talos := &fakeTalosClient{configured: true}
		probe := &fakeProbeClient{disks: map[string][]*arkv1.NodeDisk{"n1": {osDisk, raw1}}}
		mgr := NewManager(ManagerOptions{
			Engine: eng, FenceClient: fc, ProbeClient: probe, TalosClient: talos,
			PollTimeout: 120 * time.Millisecond, LiveSCWaitLimit: 80 * time.Millisecond,
		})
		if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := mgr.ReportNodeDisks(ctx, "tok-n1", "sha", 8444, &arkv1.ReportNodeDisksRequest{
			NodeName: "n1", ReportGeneration: 1, ObservedAt: nowTS, Disks: probe.disks["n1"],
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := mgr.CreateStoragePool(ctx, "admin", "10.0.0.1", &arkv1.CreateStoragePoolRequest{
			Name: "nfs-nas", BackendKind: arkv1.StorageBackendKind_STORAGE_BACKEND_KIND_NFS,
			Nfs: &arkv1.NfsPoolConfig{Server: "192.168.200.10", Share: "/exports"},
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := mgr.ProvisionNodeDisk(ctx, "admin", "10.0.0.1", &arkv1.ProvisionNodeDiskRequest{
			NodeName: "n1", DevPath: "/dev/sdb", StableId: raw1.StableId,
			Target: arkv1.HciProvisionTarget_HCI_PROVISION_TARGET_LONGHORN, PoolName: "nfs-nas", ExpectedSizeBytes: raw1.SizeBytes,
		}); !errors.Is(err, ErrInvalidStorageArg) {
			t.Fatalf("expected ErrInvalidStorageArg for nfs-nas with Longhorn, got %v", err)
		}
		drainingBytes, err := RenderStorageClassYAML("lh-draining", "driver.longhorn.io", "longhorn", "Delete", "WaitForFirstConsumer", false, true, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, _, err := eng.CommitWithLeaseCheck(ctx, "sys", "127.0.0.1", "system", "", "seed draining", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil,
			func(_ string, _ map[string][]byte, _ func(string) string) (*gitengine.LeaseCommitResult, error) {
				return &gitengine.LeaseCommitResult{Ops: []gitengine.BundleOp{{Path: PoolGitPath("lh-draining"), Content: drainingBytes}}}, nil
			}); err != nil {
			t.Fatal(err)
		}
		if _, err := mgr.ProvisionNodeDisk(ctx, "admin", "10.0.0.1", &arkv1.ProvisionNodeDiskRequest{
			NodeName: "n1", DevPath: "/dev/sdb", StableId: raw1.StableId,
			Target: arkv1.HciProvisionTarget_HCI_PROVISION_TARGET_LONGHORN, PoolName: "lh-draining", ExpectedSizeBytes: raw1.SizeBytes,
		}); !errors.Is(err, ErrPoolHasActivePVCs) {
			t.Fatalf("expected ErrPoolHasActivePVCs on draining pool, got %v", err)
		}
		if len(talos.applied) != 0 {
			t.Fatalf("expected 0 Talos calls, got %d", len(talos.applied))
		}
	})

	t.Run("two managers race on same disk claim", func(t *testing.T) {
		eng, _ := gitengine.NewMemory(gitengine.NewMutexLease())
		fc := newFakeFenceClient()
		fc.autoCreateLiveSCOnList = true
		fc.tokenPodByToken["tok-n1"] = VerifiedProbePod{PodName: "p1", PodUID: "pod-n1", PodIP: "10.244.0.11", NodeName: "n1"}
		probe := &fakeProbeClient{disks: map[string][]*arkv1.NodeDisk{"n1": {osDisk, raw1}}}
		tA := &fakeTalosClient{configured: true}
		tB := &fakeTalosClient{configured: true}
		mgrA := NewManager(ManagerOptions{Engine: eng, FenceClient: fc, ProbeClient: probe, TalosClient: tA, PollTimeout: 120 * time.Millisecond, LiveSCWaitLimit: 80 * time.Millisecond})
		mgrB := NewManager(ManagerOptions{Engine: eng, FenceClient: fc, ProbeClient: probe, TalosClient: tB, PollTimeout: 120 * time.Millisecond, LiveSCWaitLimit: 80 * time.Millisecond})
		if err := mgrA.EnsureStorageInfraSeed(ctx); err != nil {
			t.Fatal(err)
		}
		reqReport := &arkv1.ReportNodeDisksRequest{NodeName: "n1", ReportGeneration: 1, ObservedAt: nowTS, Disks: probe.disks["n1"]}
		_, _ = mgrA.ReportNodeDisks(ctx, "tok-n1", "sha", 8444, reqReport)
		_, _ = mgrB.ReportNodeDisks(ctx, "tok-n1", "sha", 8444, reqReport)

		reqProv := &arkv1.ProvisionNodeDiskRequest{
			NodeName: "n1", DevPath: "/dev/sdb", StableId: raw1.StableId,
			Target: arkv1.HciProvisionTarget_HCI_PROVISION_TARGET_LONGHORN, PoolName: "longhorn-rwx", ExpectedSizeBytes: raw1.SizeBytes,
		}
		var wg sync.WaitGroup
		var okCount, errCount atomic.Int32
		wg.Add(2)
		go func() {
			defer wg.Done()
			if _, err := mgrA.ProvisionNodeDisk(ctx, "admin", "10.0.0.1", reqProv); err == nil {
				okCount.Add(1)
			} else {
				errCount.Add(1)
			}
		}()
		go func() {
			defer wg.Done()
			if _, err := mgrB.ProvisionNodeDisk(ctx, "admin", "10.0.0.1", reqProv); err == nil {
				okCount.Add(1)
			} else {
				errCount.Add(1)
			}
		}()
		wg.Wait()
		if okCount.Load() != 1 || errCount.Load() != 1 {
			t.Fatalf("expected 1 success and 1 rejection under race, got ok=%d err=%d", okCount.Load(), errCount.Load())
		}
		if len(tA.applied)+len(tB.applied) != 1 {
			t.Fatalf("expected strictly 1 Talos apply under race, got %d+%d", len(tA.applied), len(tB.applied))
		}
	})

	t.Run("post-Talos git failure retains recoverable PROVISIONING claim and fence ownership guards apply", func(t *testing.T) {
		eng, _ := gitengine.NewMemory(gitengine.NewMutexLease())
		fc := newFakeFenceClient()
		fc.autoCreateLiveSCOnList = true
		fc.tokenPodByToken["tok-n1"] = VerifiedProbePod{PodName: "p1", PodUID: "pod-n1", PodIP: "10.244.0.11", NodeName: "n1"}
		probe := &fakeProbeClient{disks: map[string][]*arkv1.NodeDisk{"n1": {osDisk, raw1}}}
		talos := &fakeTalosClient{configured: true}
		mgrA := NewManager(ManagerOptions{Engine: eng, FenceClient: fc, ProbeClient: probe, TalosClient: talos, PollTimeout: 120 * time.Millisecond, LiveSCWaitLimit: 80 * time.Millisecond, OrphanFenceGrace: time.Hour})
		mgrB := NewManager(ManagerOptions{Engine: eng, FenceClient: fc, ProbeClient: probe, TalosClient: talos, PollTimeout: 120 * time.Millisecond, LiveSCWaitLimit: 80 * time.Millisecond, OrphanFenceGrace: time.Hour})
		if err := mgrA.EnsureStorageInfraSeed(ctx); err != nil {
			t.Fatal(err)
		}
		_, _ = mgrA.ReportNodeDisks(ctx, "tok-n1", "sha", 8444, &arkv1.ReportNodeDisksRequest{
			NodeName: "n1", ReportGeneration: 1, ObservedAt: nowTS, Disks: probe.disks["n1"],
		})

		otherRef, err := fc.InstallPoolFence(ctx, "fresh-pool", false, "other-mgr")
		if err != nil {
			t.Fatal(err)
		}
		if err := mgrB.ReconcileOrphanPoolCreateFences(ctx); err != nil {
			t.Fatal(err)
		}
		if err := fc.VerifyPoolFence(ctx, "fresh-pool", otherRef); err != nil {
			t.Fatalf("orphan sweeper deleted another manager's fresh fence: %v", err)
		}

		fc.onAfterInstallFence = func(poolName string, _ PoolFenceRef) {
			if poolName == "nfs-lost-fence" {
				fc.mu.Lock()
				delete(fc.fences, poolName)
				fc.fences[poolName] = FenceObjectSummary{PoolName: poolName, IsReserved: true, UID: "hijacked-uid", BindingUID: "hijacked-bind-uid", Owner: "other"}
				fc.mu.Unlock()
			}
		}
		if _, err := mgrA.CreateStoragePool(ctx, "admin", "10.0.0.1", &arkv1.CreateStoragePoolRequest{
			Name: "nfs-lost-fence", BackendKind: arkv1.StorageBackendKind_STORAGE_BACKEND_KIND_NFS,
			Nfs: &arkv1.NfsPoolConfig{Server: "192.168.200.10", Share: "/exports"},
		}); !errors.Is(err, ErrAPIServerFencePropagation) {
			t.Fatalf("expected ErrAPIServerFencePropagation when fence UID changes, got %v", err)
		}
		if err := fc.VerifyPoolFence(ctx, "nfs-lost-fence", PoolFenceRef{PolicyUID: "hijacked-uid", BindingUID: "hijacked-bind-uid", Owner: "other"}); err != nil {
			t.Fatalf("rollback deleted foreign fence with non-matching UID: %v", err)
		}

		talosWrap := &funcTalos{fn: talos.ApplyConfigurationNoReboot}
		talosWrap.hook = func(_ context.Context, _ string, _ string) error {
			fc.mu.Lock()
			delete(fc.fences, "longhorn-rwx")
			fc.mu.Unlock()
			return nil
		}
		mgrA.talosClient = talosWrap
		fc.onAfterInstallFence = nil
		if _, err := mgrA.ProvisionNodeDisk(ctx, "admin", "10.0.0.1", &arkv1.ProvisionNodeDiskRequest{
			NodeName: "n1", DevPath: "/dev/sdb", StableId: raw1.StableId,
			Target: arkv1.HciProvisionTarget_HCI_PROVISION_TARGET_LONGHORN, PoolName: "longhorn-rwx", ExpectedSizeBytes: raw1.SizeBytes,
		}); !errors.Is(err, ErrAPIServerFencePropagation) {
			t.Fatalf("expected second commit to fail on lost fence after Talos, got %v", err)
		}
		mgrA.talosClient = talos
		files, _ := eng.CurrentTreeFiles()
		claim := parseAllClaimsFromFiles(files)["n1::"+raw1.StableId]
		if claim.ClaimPhase != arkv1.DiskClaimPhase_DISK_CLAIM_PHASE_PROVISIONING {
			t.Fatalf("expected recoverable PROVISIONING claim after post-Talos failure, got %+v", claim)
		}

		mountPath := diskprobe.DeterministicMountPath(raw1.StableId)
		mountedDisk := &arkv1.NodeDisk{
			NodeName: "n1", DevPath: "/dev/sdb", StableId: raw1.StableId, Wwn: raw1.Wwn, Serial: raw1.Serial,
			SizeBytes: raw1.SizeBytes, Mountpoint: mountPath, Filesystem: "xfs",
			Classification: arkv1.DiskClassification_DISK_CLASSIFICATION_MOUNTED_ARK, ObservedAt: nowTS,
		}
		if _, err := mgrA.ReportNodeDisks(ctx, "tok-n1", "sha", 8444, &arkv1.ReportNodeDisksRequest{
			NodeName: "n1", ReportGeneration: 2, ObservedAt: nowTS, Disks: []*arkv1.NodeDisk{osDisk, mountedDisk},
		}); err != nil {
			t.Fatal(err)
		}
		filesRec, _ := eng.CurrentTreeFiles()
		if ph := parseAllClaimsFromFiles(filesRec)["n1::"+raw1.StableId].ClaimPhase; ph != arkv1.DiskClaimPhase_DISK_CLAIM_PHASE_READY {
			t.Fatalf("expected PROVISIONING claim to recover to READY on exact mount report, got %v", ph)
		}
	})
}

func TestR2Block5DefaultPoolSwitchStrictReadinessAndConcurrency(t *testing.T) {
	ctx := context.Background()
	eng, _ := gitengine.NewMemory(gitengine.NewMutexLease())
	fc := newFakeFenceClient()
	fc.autoCreateLiveSCOnList = true
	mgr1 := NewManager(ManagerOptions{Engine: eng, FenceClient: fc, PollTimeout: 120 * time.Millisecond, LiveSCWaitLimit: 80 * time.Millisecond, SingleNode: true})
	mgr2 := NewManager(ManagerOptions{Engine: eng, FenceClient: fc, PollTimeout: 120 * time.Millisecond, LiveSCWaitLimit: 80 * time.Millisecond, SingleNode: true})
	if err := mgr1.EnsureStorageInfraSeed(ctx); err != nil {
		t.Fatal(err)
	}

	if _, err := mgr1.CreateStoragePool(ctx, "admin", "10.0.0.1", &arkv1.CreateStoragePoolRequest{
		Name: "nfs-a", BackendKind: arkv1.StorageBackendKind_STORAGE_BACKEND_KIND_NFS,
		Nfs: &arkv1.NfsPoolConfig{Server: "192.168.200.10", Share: "/a"}, SetDefault: true,
	}); !errors.Is(err, ErrBackendNotReady) {
		t.Fatalf("expected SetDefault=true on new pool to fail with ErrBackendNotReady, got %v", err)
	}
	if def := mgr1.GitDefaultPool(); def != "local-path" {
		t.Fatalf("expected local-path to remain default, got %q", def)
	}

	for _, name := range []string{"nfs-a", "nfs-b"} {
		if _, err := mgr1.CreateStoragePool(ctx, "admin", "10.0.0.1", &arkv1.CreateStoragePoolRequest{
			Name: name, BackendKind: arkv1.StorageBackendKind_STORAGE_BACKEND_KIND_NFS,
			Nfs: &arkv1.NfsPoolConfig{Server: "192.168.200.10", Share: "/" + name},
		}); err != nil {
			t.Fatal(err)
		}
	}
	fc.mu.Lock()
	delete(fc.liveSCs, "nfs-a")
	fc.autoCreateLiveSCOnList = false
	fc.mu.Unlock()
	mgr1.UpdateBackendRuntimeState("csi-driver-nfs", arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_READY, "", 1, 1)
	mgr2.UpdateBackendRuntimeState("csi-driver-nfs", arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_READY, "", 1, 1)

	if _, err := mgr1.SetDefaultStoragePool(ctx, "admin", "10.0.0.1", &arkv1.SetDefaultStoragePoolRequest{Name: "nfs-a"}); !errors.Is(err, ErrBackendNotReady) {
		t.Fatalf("expected ErrBackendNotReady when live SC missing, got %v", err)
	}
	fc.mu.Lock()
	fc.liveSCs["nfs-a"] = &StorageClassSummary{Name: "nfs-a", UID: "sc-uid-nfs-a", ResourceVersion: "1", Provisioner: "nfs.csi.k8s.io", Labels: map[string]string{LabelManagedByArk: "true"}, Annotations: map[string]string{AnnotationStorageBackend: "csi-driver-nfs", AnnotationFluxPrune: "disabled"}}
	fc.liveSCs["nfs-b"] = &StorageClassSummary{Name: "nfs-b", UID: "sc-uid-nfs-b", ResourceVersion: "1", Provisioner: "nfs.csi.k8s.io", Labels: map[string]string{LabelManagedByArk: "true"}, Annotations: map[string]string{AnnotationStorageBackend: "csi-driver-nfs", AnnotationFluxPrune: "disabled"}}
	fc.liveSCs["lh-pool"] = &StorageClassSummary{Name: "lh-pool", UID: "sc-uid-lh-pool", ResourceVersion: "1", Provisioner: "driver.longhorn.io", Labels: map[string]string{LabelManagedByArk: "true"}, Annotations: map[string]string{AnnotationStorageBackend: "longhorn", AnnotationFluxPrune: "disabled"}}
	fc.liveSCs["ceph-pool"] = &StorageClassSummary{Name: "ceph-pool", UID: "sc-uid-ceph-pool", ResourceVersion: "1", Provisioner: "rook-ceph.rbd.csi.ceph.com", Labels: map[string]string{LabelManagedByArk: "true"}, Annotations: map[string]string{AnnotationStorageBackend: "rook-ceph", AnnotationFluxPrune: "disabled"}}
	fc.mu.Unlock()

	lhSC, _ := RenderStorageClassYAML("lh-pool", "driver.longhorn.io", "longhorn", "Delete", "WaitForFirstConsumer", false, false, nil, nil)
	cephSC, _ := RenderStorageClassYAML("ceph-pool", "rook-ceph.rbd.csi.ceph.com", "rook-ceph", "Delete", "WaitForFirstConsumer", false, false, nil, nil)
	_, _, _, _ = eng.CommitWithLeaseCheck(ctx, "sys", "127.0.0.1", "system", "", "seed hci sc", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil,
		func(_ string, _ map[string][]byte, _ func(string) string) (*gitengine.LeaseCommitResult, error) {
			return &gitengine.LeaseCommitResult{Ops: []gitengine.BundleOp{
				{Path: PoolGitPath("lh-pool"), Content: lhSC},
				{Path: PoolGitPath("ceph-pool"), Content: cephSC},
			}}, nil
		})
	mgr1.UpdateBackendRuntimeState("longhorn", arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_READY, "", 1, 1)
	mgr1.UpdateBackendRuntimeState("rook-ceph", arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_READY, "", 1, 1)

	if _, err := mgr1.SetDefaultStoragePool(ctx, "admin", "10.0.0.1", &arkv1.SetDefaultStoragePoolRequest{Name: "lh-pool"}); !errors.Is(err, ErrBackendNotReady) {
		t.Fatalf("expected Longhorn without READY disk to reject SetDefault, got %v", err)
	}
	if _, err := mgr1.SetDefaultStoragePool(ctx, "admin", "10.0.0.1", &arkv1.SetDefaultStoragePoolRequest{Name: "ceph-pool"}); !errors.Is(err, ErrBackendNotReady) {
		t.Fatalf("expected Rook-Ceph without CephCluster to reject SetDefault, got %v", err)
	}

	claimBytes, _ := RenderDiskClaimYAML("n1", "/dev/disk/by-id/wwn-0x5000c500a1b2c3d4", "naa.5000c500a1b2c3d4", "D1", 100*diskprobe.MinHCIDiskBytes, arkv1.HciProvisionTarget_HCI_PROVISION_TARGET_LONGHORN, "lh-pool", "/var/mnt/ark-12345678", arkv1.DiskClaimPhase_DISK_CLAIM_PHASE_READY)
	_, _, _, _ = eng.CommitWithLeaseCheck(ctx, "sys", "127.0.0.1", "system", "", "seed lh claim", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil,
		func(_ string, _ map[string][]byte, _ func(string) string) (*gitengine.LeaseCommitResult, error) {
			return &gitengine.LeaseCommitResult{Ops: []gitengine.BundleOp{{Path: ClaimGitPath("n1", "/dev/disk/by-id/wwn-0x5000c500a1b2c3d4"), Content: claimBytes}}}, nil
		})
	fc.workloadReadyErr["longhorn"] = fmt.Errorf("%w: zero ready longhorn disks", ErrBackendNotReady)
	if _, err := mgr1.SetDefaultStoragePool(ctx, "admin", "10.0.0.1", &arkv1.SetDefaultStoragePoolRequest{Name: "lh-pool"}); !errors.Is(err, ErrBackendNotReady) {
		t.Fatalf("expected live workload failure to block SetDefault, got %v", err)
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = mgr1.SetDefaultStoragePool(ctx, "admin", "10.0.0.1", &arkv1.SetDefaultStoragePoolRequest{Name: "nfs-a"})
	}()
	go func() {
		defer wg.Done()
		_, _ = mgr2.SetDefaultStoragePool(ctx, "admin", "10.0.0.1", &arkv1.SetDefaultStoragePoolRequest{Name: "nfs-b"})
	}()
	wg.Wait()
	files, _ := eng.CurrentTreeFiles()
	defCount := 0
	for _, p := range parseAllPoolsFromFiles(files) {
		if p.DefaultPool {
			defCount++
		}
	}
	if defCount != 1 {
		t.Fatalf("expected strictly 1 default pool after concurrent SetDefault, got %d", defCount)
	}
}

func attachFakeUIDReactor(cs *k8sfake.Clientset) {
	var seq atomic.Uint64
	cs.PrependReactor("create", "*", func(action k8stesting.Action) (bool, runtime.Object, error) {
		ca, ok := action.(k8stesting.CreateAction)
		if !ok {
			return false, nil, nil
		}
		if acc, ok := ca.GetObject().(metav1.Object); ok {
			if acc.GetUID() == "" {
				acc.SetUID(types.UID(fmt.Sprintf("fake-uid-%d", seq.Add(1))))
			}
			if acc.GetResourceVersion() == "" {
				acc.SetResourceVersion(strconv.FormatUint(seq.Add(1), 10))
			}
		}
		return false, nil, nil
	})
}

func newFakeAPIServerAndClient(
	t *testing.T,
	pleType flowcontrolv1.PriorityLevelEnablement,
	fsTargetPL string,
	fsSubjects []flowcontrolv1.Subject,
	fsNamespaces []string,
	metricsFn func(pass int) string,
) (*k8sfake.Clientset, *dynfake.FakeDynamicClient, *KubeFenceClusterClient, *httptest.Server, string, string) {
	t.Helper()
	var passCounter atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/metrics" {
			n := int(passCounter.Add(1))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(metricsFn(n)))
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/v1/namespaces/ark-images/persistentvolumeclaims") {
			parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/v1/namespaces/ark-images/persistentvolumeclaims"), "/")
			fenceName := "ark-pvc-fence-nfs-test"
			if len(parts) > 1 && parts[1] != "" {
				pool := strings.TrimPrefix(parts[1], "ark-fence-probe-")
				fenceName = PoolFenceName(pool)
			} else if rawBody, bErr := io.ReadAll(io.LimitReader(r.Body, 16*1024)); bErr == nil && len(bytes.TrimSpace(rawBody)) > 0 {
				var pvcDoc struct {
					Spec struct {
						StorageClassName string `json:"storageClassName"`
					} `json:"spec"`
				}
				if json.Unmarshal(rawBody, &pvcDoc) == nil && pvcDoc.Spec.StorageClassName != "" {
					fenceName = PoolFenceName(pvcDoc.Spec.StorageClassName)
				}
			}
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"message":"denied by ` + fenceName + `"}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(srv.Close)

	hostPort := strings.TrimPrefix(srv.URL, "https://")
	ip, portStr, _ := net.SplitHostPort(hostPort)
	portNum, _ := strconv.Atoi(portStr)
	port32 := int32(portNum)

	var shares int32 = 30
	var lim *flowcontrolv1.LimitedPriorityLevelConfiguration
	if pleType == flowcontrolv1.PriorityLevelEnablementLimited {
		lim = &flowcontrolv1.LimitedPriorityLevelConfiguration{NominalConcurrencyShares: &shares}
	}
	cs := k8sfake.NewSimpleClientset(
		&flowcontrolv1.PriorityLevelConfiguration{
			ObjectMeta: metav1.ObjectMeta{Name: "ark-pvc-create"},
			Spec:       flowcontrolv1.PriorityLevelConfigurationSpec{Type: pleType, Limited: lim},
		},
		&flowcontrolv1.FlowSchema{
			ObjectMeta: metav1.ObjectMeta{Name: "ark-pvc-create"},
			Spec: flowcontrolv1.FlowSchemaSpec{
				MatchingPrecedence:         3,
				PriorityLevelConfiguration: flowcontrolv1.PriorityLevelConfigurationReference{Name: fsTargetPL},
				Rules: []flowcontrolv1.PolicyRulesWithSubjects{{
					Subjects: fsSubjects,
					ResourceRules: []flowcontrolv1.ResourcePolicyRule{{
						APIGroups:  []string{""},
						Resources:  []string{"persistentvolumeclaims"},
						Namespaces: fsNamespaces,
						Verbs:      []string{"create", "patch"},
					}},
				}},
			},
		},
		&corev1.Node{
			ObjectMeta: metav1.ObjectMeta{Name: "cp-1", Labels: map[string]string{"node-role.kubernetes.io/control-plane": ""}},
			Status: corev1.NodeStatus{
				Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
				Addresses:  []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: ip}},
			},
		},
		&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "kube-apiserver-cp-1", Namespace: "kube-system", UID: "pod-uid-cp1", Labels: map[string]string{"component": "kube-apiserver"}},
			Status: corev1.PodStatus{
				HostIP:            ip,
				Conditions:        []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
				ContainerStatuses: []corev1.ContainerStatus{{RestartCount: 0}},
			},
		},
		&discoveryv1.EndpointSlice{
			ObjectMeta: metav1.ObjectMeta{Name: "kubernetes", Namespace: "default", Labels: map[string]string{"kubernetes.io/service-name": "kubernetes"}},
			Ports:      []discoveryv1.EndpointPort{{Port: &port32}},
			Endpoints:  []discoveryv1.Endpoint{{Addresses: []string{ip}}},
		},
		&corev1.Endpoints{
			ObjectMeta: metav1.ObjectMeta{Name: "kubernetes", Namespace: "default"},
			Subsets: []corev1.EndpointSubset{{
				Addresses: []corev1.EndpointAddress{{IP: ip}},
				Ports:     []corev1.EndpointPort{{Port: port32}},
			}},
		},
	)
	attachFakeUIDReactor(cs)

	scheme := runtime.NewScheme()
	dyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(scheme, map[schema.GroupVersionResource]string{
		{Group: "longhorn.io", Version: "v1beta2", Resource: "nodes"}:               "NodeList",
		{Group: "ceph.rook.io", Version: "v1", Resource: "cephclusters"}:            "CephClusterList",
		{Group: "source.toolkit.fluxcd.io", Version: "v1", Resource: "gitrepositories"}: "GitRepositoryList",
		{Group: "kustomize.toolkit.fluxcd.io", Version: "v1", Resource: "kustomizations"}: "KustomizationList",
	})
	rc := &rest.Config{
		Host:            srv.URL,
		TLSClientConfig: rest.TLSClientConfig{Insecure: true},
	}
	client := NewKubeFenceClusterClientWithDynamic(cs, dyn, rc)
	return cs, dyn, client, srv, ip, portStr
}

func standardHealthyMetrics() string {
	return `# TYPE process_start_time_seconds gauge
process_start_time_seconds 1700000100
# TYPE apiserver_flowcontrol_current_executing_requests gauge
apiserver_flowcontrol_current_executing_requests{flow_schema="ark-pvc-create",priority_level="ark-pvc-create"} 0
apiserver_flowcontrol_current_executing_requests{flow_schema="exempt",priority_level="exempt"} 0
# TYPE apiserver_request_total counter
apiserver_request_total{code="201",dry_run="",group="",resource="persistentvolumeclaims",subresource="",verb="POST",version="v1"} 1
# TYPE apiserver_request_terminations_total counter
`
}

func defaultSubjects() []flowcontrolv1.Subject {
	return []flowcontrolv1.Subject{
		{Kind: flowcontrolv1.SubjectKindGroup, Group: &flowcontrolv1.GroupSubject{Name: "system:authenticated"}},
		{Kind: flowcontrolv1.SubjectKindGroup, Group: &flowcontrolv1.GroupSubject{Name: "system:unauthenticated"}},
	}
}

func TestR2Block6KubeFenceClusterClientAPFDriftMalformedMetricsAndSizeCap(t *testing.T) {
	ctx := context.Background()
	newMgr := func(fc FenceClusterClient) (*Manager, *gitengine.Engine) {
		eng, _ := gitengine.NewMemory(gitengine.NewMutexLease())
		mgr := NewManager(ManagerOptions{Engine: eng, FenceClient: fc, PollTimeout: 120 * time.Millisecond, LiveSCWaitLimit: 50 * time.Millisecond})
		if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
			t.Fatal(err)
		}
		return mgr, eng
	}

	t.Run("wrong priorityLevelConfiguration rejects", func(t *testing.T) {
		_, _, client, _, _, _ := newFakeAPIServerAndClient(t, flowcontrolv1.PriorityLevelEnablementLimited, "workload-low", defaultSubjects(), []string{"*"}, func(int) string { return standardHealthyMetrics() })
		mgr, eng := newMgr(client)
		if _, err := mgr.CreateStoragePool(ctx, "admin", "10.0.0.1", &arkv1.CreateStoragePoolRequest{
			Name: "nfs-test", BackendKind: arkv1.StorageBackendKind_STORAGE_BACKEND_KIND_NFS, Nfs: &arkv1.NfsPoolConfig{Server: "192.168.200.10", Share: "/e"},
		}); !errors.Is(err, ErrPoolQuiescenceUnsupported) {
			t.Fatalf("expected ErrPoolQuiescenceUnsupported, got %v", err)
		}
		files, _ := eng.CurrentTreeFiles()
		if _, exists := files[PoolGitPath("nfs-test")]; exists {
			t.Fatal("expected 0 create commits")
		}
	})

	t.Run("missing system:unauthenticated subject rejects", func(t *testing.T) {
		subs := []flowcontrolv1.Subject{{Kind: flowcontrolv1.SubjectKindGroup, Group: &flowcontrolv1.GroupSubject{Name: "system:authenticated"}}}
		_, _, client, _, _, _ := newFakeAPIServerAndClient(t, flowcontrolv1.PriorityLevelEnablementLimited, "ark-pvc-create", subs, []string{"*"}, func(int) string { return standardHealthyMetrics() })
		mgr, eng := newMgr(client)
		if _, err := mgr.CreateStoragePool(ctx, "admin", "10.0.0.1", &arkv1.CreateStoragePoolRequest{
			Name: "nfs-test", BackendKind: arkv1.StorageBackendKind_STORAGE_BACKEND_KIND_NFS, Nfs: &arkv1.NfsPoolConfig{Server: "192.168.200.10", Share: "/e"},
		}); !errors.Is(err, ErrPoolQuiescenceUnsupported) {
			t.Fatalf("expected ErrPoolQuiescenceUnsupported, got %v", err)
		}
		files, _ := eng.CurrentTreeFiles()
		if _, exists := files[PoolGitPath("nfs-test")]; exists {
			t.Fatal("expected 0 create commits")
		}
	})

	t.Run("restricted namespace rejects", func(t *testing.T) {
		_, _, client, _, _, _ := newFakeAPIServerAndClient(t, flowcontrolv1.PriorityLevelEnablementLimited, "ark-pvc-create", defaultSubjects(), []string{"default"}, func(int) string { return standardHealthyMetrics() })
		mgr, eng := newMgr(client)
		if _, err := mgr.CreateStoragePool(ctx, "admin", "10.0.0.1", &arkv1.CreateStoragePoolRequest{
			Name: "nfs-test", BackendKind: arkv1.StorageBackendKind_STORAGE_BACKEND_KIND_NFS, Nfs: &arkv1.NfsPoolConfig{Server: "192.168.200.10", Share: "/e"},
		}); !errors.Is(err, ErrPoolQuiescenceUnsupported) {
			t.Fatalf("expected ErrPoolQuiescenceUnsupported, got %v", err)
		}
		files, _ := eng.CurrentTreeFiles()
		if _, exists := files[PoolGitPath("nfs-test")]; exists {
			t.Fatal("expected 0 create commits")
		}
	})

	t.Run("new API server added before Pass-2 rejects", func(t *testing.T) {
		var cs *k8sfake.Clientset
		var added atomic.Bool
		cs, _, client, _, _, _ := newFakeAPIServerAndClient(t, flowcontrolv1.PriorityLevelEnablementLimited, "ark-pvc-create", defaultSubjects(), []string{"*"}, func(pass int) string {
			if pass == 2 && added.CompareAndSwap(false, true) {
				_, _ = cs.CoreV1().Nodes().Create(ctx, &corev1.Node{
					ObjectMeta: metav1.ObjectMeta{Name: "cp-2", Labels: map[string]string{"node-role.kubernetes.io/control-plane": ""}},
					Status: corev1.NodeStatus{
						Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}},
						Addresses:  []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: "192.168.200.73"}},
					},
				}, metav1.CreateOptions{})
			}
			return standardHealthyMetrics()
		})
		mgr, eng := newMgr(client)
		if _, err := mgr.CreateStoragePool(ctx, "admin", "10.0.0.1", &arkv1.CreateStoragePoolRequest{
			Name: "nfs-test", BackendKind: arkv1.StorageBackendKind_STORAGE_BACKEND_KIND_NFS, Nfs: &arkv1.NfsPoolConfig{Server: "192.168.200.10", Share: "/e"},
		}); !errors.Is(err, ErrAPIServerPVCWriteIndeterminate) {
			t.Fatalf("expected ErrAPIServerPVCWriteIndeterminate on new API server before Pass-2, got %v", err)
		}
		files, _ := eng.CurrentTreeFiles()
		if _, exists := files[PoolGitPath("nfs-test")]; exists {
			t.Fatal("expected 0 create commits")
		}
	})

	t.Run("TYPE with malformed sample rejects", func(t *testing.T) {
		_, _, client, _, _, _ := newFakeAPIServerAndClient(t, flowcontrolv1.PriorityLevelEnablementLimited, "ark-pvc-create", defaultSubjects(), []string{"*"}, func(pass int) string {
			if pass >= 3 {
				return "# TYPE process_start_time_seconds gauge\nprocess_start_time_seconds 1700000100\n# TYPE apiserver_flowcontrol_current_executing_requests gauge\napiserver_flowcontrol_current_executing_requests{priority_level=\"ark-pvc-create\"} 0\n# TYPE apiserver_request_total counter\napiserver_request_total{broken} 1\n"
			}
			return standardHealthyMetrics()
		})
		mgr, eng := newMgr(client)
		if _, err := mgr.CreateStoragePool(ctx, "admin", "10.0.0.1", &arkv1.CreateStoragePoolRequest{
			Name: "nfs-test", BackendKind: arkv1.StorageBackendKind_STORAGE_BACKEND_KIND_NFS, Nfs: &arkv1.NfsPoolConfig{Server: "192.168.200.10", Share: "/e"},
		}); !errors.Is(err, ErrAPIServerPVCWriteIndeterminate) {
			t.Fatalf("expected ErrAPIServerPVCWriteIndeterminate on malformed sample, got %v", err)
		}
		files, _ := eng.CurrentTreeFiles()
		if _, exists := files[PoolGitPath("nfs-test")]; exists {
			t.Fatal("expected 0 create commits")
		}
	})

	t.Run("metrics exceeding maxMetricsResponseBytes rejects", func(t *testing.T) {
		origLimit := maxMetricsResponseBytes
		t.Cleanup(func() { maxMetricsResponseBytes = origLimit })
		_, _, client, _, _, _ := newFakeAPIServerAndClient(t, flowcontrolv1.PriorityLevelEnablementLimited, "ark-pvc-create", defaultSubjects(), []string{"*"}, func(pass int) string {
			if pass == 3 {
				maxMetricsResponseBytes = 512
				return standardHealthyMetrics() + "# " + strings.Repeat("X", 1024) + "\n"
			}
			return standardHealthyMetrics()
		})
		mgr, eng := newMgr(client)
		if _, err := mgr.CreateStoragePool(ctx, "admin", "10.0.0.1", &arkv1.CreateStoragePoolRequest{
			Name: "nfs-test", BackendKind: arkv1.StorageBackendKind_STORAGE_BACKEND_KIND_NFS, Nfs: &arkv1.NfsPoolConfig{Server: "192.168.200.10", Share: "/e"},
		}); !errors.Is(err, ErrAPIServerPVCWriteIndeterminate) {
			t.Fatalf("expected ErrAPIServerPVCWriteIndeterminate on oversized metrics response, got %v", err)
		}
		files, _ := eng.CurrentTreeFiles()
		if _, exists := files[PoolGitPath("nfs-test")]; exists {
			t.Fatal("expected 0 create commits")
		}
	})

	t.Run("VerifyBackendWorkloadReady checks Longhorn Node and CephCluster", func(t *testing.T) {
		cs, dyn, client, _, _, _ := newFakeAPIServerAndClient(t, flowcontrolv1.PriorityLevelEnablementLimited, "ark-pvc-create", defaultSubjects(), []string{"*"}, func(int) string { return standardHealthyMetrics() })
		if err := client.VerifyBackendWorkloadReady(ctx, "longhorn"); !errors.Is(err, ErrBackendNotReady) {
			t.Fatalf("expected empty Longhorn nodes to fail, got %v", err)
		}
		_, err := dyn.Resource(schema.GroupVersionResource{Group: "longhorn.io", Version: "v1beta2", Resource: "nodes"}).Namespace("longhorn-system").Create(ctx, &unstructured.Unstructured{
			Object: map[string]any{
				"apiVersion": "longhorn.io/v1beta2",
				"kind":       "Node",
				"metadata":   map[string]any{"name": "n1", "namespace": "longhorn-system"},
				"spec":       map[string]any{"disks": map[string]any{"ark-123": map[string]any{"allowScheduling": true, "path": "/var/mnt/ark-123"}}},
				"status": map[string]any{"diskStatus": map[string]any{"ark-123": map[string]any{"conditions": []any{
					map[string]any{"type": "Ready", "status": "True"},
					map[string]any{"type": "Schedulable", "status": "True"},
				}}}},
			},
		}, metav1.CreateOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if err := client.VerifyBackendWorkloadReady(ctx, "longhorn"); err != nil {
			t.Fatalf("expected ready Longhorn disk to pass, got %v", err)
		}

		if err := client.VerifyBackendWorkloadReady(ctx, "rook-ceph"); !errors.Is(err, ErrBackendNotReady) {
			t.Fatalf("expected missing CephCluster to fail, got %v", err)
		}
		_, err = dyn.Resource(schema.GroupVersionResource{Group: "ceph.rook.io", Version: "v1", Resource: "cephclusters"}).Namespace("rook-ceph").Create(ctx, &unstructured.Unstructured{
			Object: map[string]any{
				"apiVersion": "ceph.rook.io/v1",
				"kind":       "CephCluster",
				"metadata":   map[string]any{"name": "rook-ceph", "namespace": "rook-ceph"},
				"spec":       map[string]any{"storage": map[string]any{"nodes": []any{map[string]any{"name": "n1", "devices": []any{map[string]any{"name": "/dev/disk/by-id/wwn-0x5000"}}}}}},
				"status":     map[string]any{"phase": "Ready"},
			},
		}, metav1.CreateOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if err := client.VerifyBackendWorkloadReady(ctx, "rook-ceph"); !errors.Is(err, ErrBackendNotReady) {
			t.Fatalf("expected CephCluster without pods to fail, got %v", err)
		}
		mkRookPod := func(name, app, ownerKind string) *corev1.Pod {
			return &corev1.Pod{
				ObjectMeta: metav1.ObjectMeta{
					Name:            name,
					Namespace:       "rook-ceph",
					Labels:          map[string]string{"app": app},
					OwnerReferences: []metav1.OwnerReference{{Kind: ownerKind, Name: app}},
				},
				Status: corev1.PodStatus{
					Phase:      corev1.PodRunning,
					Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
				},
			}
		}
		if _, err := cs.CoreV1().Pods("rook-ceph").Create(ctx, mkRookPod("rook-ceph-operator-0", "rook-ceph-operator", "ReplicaSet"), metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
		if err := client.VerifyBackendWorkloadReady(ctx, "rook-ceph"); !errors.Is(err, ErrBackendNotReady) {
			t.Fatalf("expected operator-only rook-ceph to fail, got %v", err)
		}
		if _, err := cs.CoreV1().Pods("rook-ceph").Create(ctx, mkRookPod("csi-rbdplugin-provisioner-0", "csi-rbdplugin-provisioner", "ReplicaSet"), metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
		if err := client.VerifyBackendWorkloadReady(ctx, "rook-ceph"); !errors.Is(err, ErrBackendNotReady) {
			t.Fatalf("expected rook-ceph without csi-rbdplugin node pod to fail, got %v", err)
		}
		if _, err := cs.CoreV1().Pods("rook-ceph").Create(ctx, mkRookPod("csi-rbdplugin-0", "csi-rbdplugin", "DaemonSet"), metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
		if err := client.VerifyBackendWorkloadReady(ctx, "rook-ceph"); err != nil {
			t.Fatalf("expected ready CephCluster with operator+provisioner+node pods to pass, got %v", err)
		}
		if err := cs.CoreV1().Pods("rook-ceph").Delete(ctx, "csi-rbdplugin-provisioner-0", metav1.DeleteOptions{}); err != nil {
			t.Fatal(err)
		}
		if err := client.VerifyBackendWorkloadReady(ctx, "rook-ceph"); !errors.Is(err, ErrBackendNotReady) {
			t.Fatalf("expected deleting csi-rbdplugin-provisioner to fail, got %v", err)
		}
		if _, err := cs.CoreV1().Pods("rook-ceph").Create(ctx, mkRookPod("csi-rbdplugin-provisioner-0", "csi-rbdplugin-provisioner", "ReplicaSet"), metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
		if err := cs.CoreV1().Pods("rook-ceph").Delete(ctx, "csi-rbdplugin-0", metav1.DeleteOptions{}); err != nil {
			t.Fatal(err)
		}
		if err := client.VerifyBackendWorkloadReady(ctx, "rook-ceph"); !errors.Is(err, ErrBackendNotReady) {
			t.Fatalf("expected deleting csi-rbdplugin node pod to fail, got %v", err)
		}
		if _, err := cs.CoreV1().Pods("rook-ceph").Create(ctx, mkRookPod("csi-rbdplugin-0", "csi-rbdplugin", "DaemonSet"), metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
		if err := client.VerifyBackendWorkloadReady(ctx, "rook-ceph"); err != nil {
			t.Fatalf("expected rook-ceph to pass after both RBD pods restored, got %v", err)
		}
	})
}

func TestR2Block7ManagedSecretOwnershipConflictAndUIDScopedRollback(t *testing.T) {
	ctx := context.Background()
	cs, _, client, _, _, _ := newFakeAPIServerAndClient(t, flowcontrolv1.PriorityLevelEnablementLimited, "ark-pvc-create", defaultSubjects(), []string{"*"}, func(int) string { return standardHealthyMetrics() })

	foreignSec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "iscsi-conflict-driver-config", Namespace: "democratic-csi"},
		Data:       map[string][]byte{"driver-config-file.yaml": []byte("foreign: keep")},
	}
	if _, err := cs.CoreV1().Secrets("democratic-csi").Create(ctx, foreignSec, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	eng, _ := gitengine.NewMemory(gitengine.NewMutexLease())
	mgr := NewManager(ManagerOptions{Engine: eng, FenceClient: client, PollTimeout: 120 * time.Millisecond, LiveSCWaitLimit: 50 * time.Millisecond})
	_ = mgr.EnsureStorageInfraSeed(ctx)

	_, err := mgr.CreateStoragePool(ctx, "admin", "10.0.0.1", &arkv1.CreateStoragePoolRequest{
		Name: "iscsi-conflict", BackendKind: arkv1.StorageBackendKind_STORAGE_BACKEND_KIND_ISCSI,
		Iscsi: &arkv1.IscsiPoolConfig{DriverType: "freenas-api-iscsi", Portal: "192.168.200.20:3260", Iqn: "iqn.2026-01.io.ark:san01"},
	})
	if !errors.Is(err, ErrPoolAlreadyExists) {
		t.Fatalf("expected ErrPoolAlreadyExists for foreign secret collision, got %v", err)
	}
	gotForeign, err := cs.CoreV1().Secrets("democratic-csi").Get(ctx, "iscsi-conflict-driver-config", metav1.GetOptions{})
	if err != nil || string(gotForeign.Data["driver-config-file.yaml"]) != "foreign: keep" {
		t.Fatalf("foreign secret was modified or deleted: err=%v data=%v", err, gotForeign)
	}

	secUID, err := client.CreateManagedSecret(ctx, "democratic-csi", "iscsi-abort-driver-config", "iscsi-abort", map[string][]byte{"k": []byte("v")})
	if err != nil || secUID == "" {
		t.Fatalf("CreateManagedSecret failed: uid=%q err=%v", secUID, err)
	}
	if err := client.DeleteManagedSecretByUID(ctx, "democratic-csi", "iscsi-abort-driver-config", "iscsi-abort", secUID); err != nil {
		t.Fatalf("DeleteManagedSecretByUID exact UID failed: %v", err)
	}
	if _, err := cs.CoreV1().Secrets("democratic-csi").Get(ctx, "iscsi-abort-driver-config", metav1.GetOptions{}); err == nil {
		t.Fatal("expected exact UID delete to remove managed secret")
	}

	oldUID, err := client.CreateManagedSecret(ctx, "democratic-csi", "iscsi-replaced-driver-config", "iscsi-replaced", map[string][]byte{"k": []byte("v1")})
	if err != nil {
		t.Fatal(err)
	}
	_ = cs.CoreV1().Secrets("democratic-csi").Delete(ctx, "iscsi-replaced-driver-config", metav1.DeleteOptions{})
	newSec, err := cs.CoreV1().Secrets("democratic-csi").Create(ctx, &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "iscsi-replaced-driver-config",
			Namespace: "democratic-csi",
			Labels:    map[string]string{LabelManagedByArk: "true", LabelSecretPool: "iscsi-replaced"},
		},
		Data: map[string][]byte{"k": []byte("replacement")},
	}, metav1.CreateOptions{})
	if err != nil || newSec.UID == oldUID {
		t.Fatal(err)
	}
	if err := client.DeleteManagedSecretByUID(ctx, "democratic-csi", "iscsi-replaced-driver-config", "iscsi-replaced", oldUID); err == nil {
		t.Fatal("expected UID-mismatch delete to refuse removing replacement secret")
	}
	if _, err := cs.CoreV1().Secrets("democratic-csi").Get(ctx, "iscsi-replaced-driver-config", metav1.GetOptions{}); err != nil {
		t.Fatalf("replacement secret must still exist: %v", err)
	}
}

func TestR2Block9NFSAndISCSIDNSFailClosed(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name string
		fn   func(context.Context, string) ([]net.IPAddr, error)
	}{
		{"dns error", func(context.Context, string) ([]net.IPAddr, error) { return nil, errors.New("i/o timeout") }},
		{"empty dns", func(context.Context, string) ([]net.IPAddr, error) { return nil, nil }},
		{"multi-ip with metadata cidr", func(context.Context, string) ([]net.IPAddr, error) {
			return []net.IPAddr{{IP: net.ParseIP("192.168.200.10")}, {IP: net.ParseIP("169.254.169.254")}}, nil
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			eng, _ := gitengine.NewMemory(gitengine.NewMutexLease())
			fc := newFakeFenceClient()
			mgr := NewManager(ManagerOptions{
				Engine: eng, FenceClient: fc, LookupIP: tc.fn,
				PollTimeout: 100 * time.Millisecond, LiveSCWaitLimit: 50 * time.Millisecond,
			})
			_ = mgr.EnsureStorageInfraSeed(ctx)
			if _, err := mgr.CreateStoragePool(ctx, "admin", "10.0.0.1", &arkv1.CreateStoragePoolRequest{
				Name: "nfs-bad", BackendKind: arkv1.StorageBackendKind_STORAGE_BACKEND_KIND_NFS,
				Nfs: &arkv1.NfsPoolConfig{Server: "nas.example.com", Share: "/exports"},
			}); !errors.Is(err, ErrInvalidNFSEndpoint) {
				t.Fatalf("expected ErrInvalidNFSEndpoint, got %v", err)
			}
			if _, err := mgr.CreateStoragePool(ctx, "admin", "10.0.0.1", &arkv1.CreateStoragePoolRequest{
				Name: "iscsi-bad", BackendKind: arkv1.StorageBackendKind_STORAGE_BACKEND_KIND_ISCSI,
				Iscsi: &arkv1.IscsiPoolConfig{DriverType: "freenas-api-iscsi", Portal: "san.example.com:3260", Iqn: "iqn.2026-01.io.ark:san01"},
			}); !errors.Is(err, ErrInvalidISCSIConfig) {
				t.Fatalf("expected ErrInvalidISCSIConfig, got %v", err)
			}
			files, _ := eng.CurrentTreeFiles()
			if _, ok := files[PoolGitPath("nfs-bad")]; ok {
				t.Fatal("expected 0 commits for nfs-bad")
			}
			if _, ok := files[PoolGitPath("iscsi-bad")]; ok {
				t.Fatal("expected 0 commits for iscsi-bad")
			}
			if len(fc.fences) != 0 {
				t.Fatalf("expected 0 fences installed, got %d", len(fc.fences))
			}
		})
	}
}

type hookedLease struct {
	inner     gitengine.Lease
	mu        sync.Mutex
	calls     int
	onAcquire func(call int)
}

func (l *hookedLease) Acquire(ctx context.Context) error {
	l.mu.Lock()
	l.calls++
	c := l.calls
	fn := l.onAcquire
	l.mu.Unlock()
	if fn != nil {
		fn(c)
	}
	return l.inner.Acquire(ctx)
}

func (l *hookedLease) Release(ctx context.Context) error {
	return l.inner.Release(ctx)
}

type countingProbeClient struct {
	mu      sync.Mutex
	calls   int
	onProbe func(call int) ([]*arkv1.NodeDisk, error)
}

func (p *countingProbeClient) ProbeNodeDisks(_ context.Context, _ string, _ VerifiedProbeEndpoint) ([]*arkv1.NodeDisk, error) {
	p.mu.Lock()
	p.calls++
	c := p.calls
	fn := p.onProbe
	p.mu.Unlock()
	return fn(c)
}

func TestR3Block1FenceBindingReplacementAndInPlaceMutation(t *testing.T) {
	ctx := context.Background()

	t.Run("create rejects replaced binding pointing to foreign policy and never deletes replacement", func(t *testing.T) {
		cs, _, client, _, _, _ := newFakeAPIServerAndClient(t, flowcontrolv1.PriorityLevelEnablementLimited, "ark-pvc-create", defaultSubjects(), []string{"*"}, func(int) string { return standardHealthyMetrics() })
		hl := &hookedLease{inner: gitengine.NewMutexLease()}
		eng, _ := gitengine.NewMemory(hl)
		mgr := NewManager(ManagerOptions{Engine: eng, FenceClient: client, PollTimeout: 120 * time.Millisecond, LiveSCWaitLimit: 50 * time.Millisecond})
		if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
			t.Fatal(err)
		}

		hl.mu.Lock()
		hl.calls = 0
		hl.onAcquire = func(call int) {
			if call != 1 {
				return
			}
			fenceName := PoolFenceName("nfs-a")
			_ = cs.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Delete(ctx, fenceName, metav1.DeleteOptions{})
			_, _ = cs.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Create(ctx, &admissionv1.ValidatingAdmissionPolicyBinding{
				ObjectMeta: metav1.ObjectMeta{
					Name:   fenceName,
					UID:    "foreign-bind-uid",
					Labels: map[string]string{LabelManagedByArk: "true", LabelPoolFence: "nfs-a"},
				},
				Spec: admissionv1.ValidatingAdmissionPolicyBindingSpec{
					PolicyName:        "foreign-policy",
					ValidationActions: []admissionv1.ValidationAction{admissionv1.Deny},
				},
			}, metav1.CreateOptions{})
		}
		hl.mu.Unlock()
		_, err := mgr.CreateStoragePool(ctx, "admin", "10.0.0.1", &arkv1.CreateStoragePoolRequest{
			Name: "nfs-a", BackendKind: arkv1.StorageBackendKind_STORAGE_BACKEND_KIND_NFS,
			Nfs: &arkv1.NfsPoolConfig{Server: "192.168.200.10", Share: "/a"},
		})
		if !errors.Is(err, ErrAPIServerFencePropagation) {
			t.Fatalf("expected ErrAPIServerFencePropagation on replaced binding, got %v", err)
		}
		files, _ := eng.CurrentTreeFiles()
		if _, ok := files[PoolGitPath("nfs-a")]; ok {
			t.Fatal("expected 0 commits for nfs-a when binding replaced")
		}
		gotBind, bErr := cs.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Get(ctx, PoolFenceName("nfs-a"), metav1.GetOptions{})
		if bErr != nil || gotBind.UID != "foreign-bind-uid" {
			t.Fatalf("replacement binding must never be deleted: err=%v bind=%v", bErr, gotBind)
		}
		if _, vErr := cs.AdmissionregistrationV1().ValidatingAdmissionPolicies().Get(ctx, PoolFenceName("nfs-a"), metav1.GetOptions{}); vErr == nil {
			t.Fatal("expected original managed policy to be cleaned up")
		}
	})

	t.Run("missing policy fallback never deletes managed-labeled replacement binding", func(t *testing.T) {
		cs, _, client, _, _, _ := newFakeAPIServerAndClient(t, flowcontrolv1.PriorityLevelEnablementLimited, "ark-pvc-create", defaultSubjects(), []string{"*"}, func(int) string { return standardHealthyMetrics() })
		hl := &hookedLease{inner: gitengine.NewMutexLease()}
		eng, _ := gitengine.NewMemory(hl)
		mgr := NewManager(ManagerOptions{Engine: eng, FenceClient: client, PollTimeout: 120 * time.Millisecond, LiveSCWaitLimit: 50 * time.Millisecond})
		if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
			t.Fatal(err)
		}

		hl.mu.Lock()
		hl.calls = 0
		hl.onAcquire = func(call int) {
			if call != 1 {
				return
			}
			fenceName := PoolFenceName("nfs-b")
			_ = cs.AdmissionregistrationV1().ValidatingAdmissionPolicies().Delete(ctx, fenceName, metav1.DeleteOptions{})
			_ = cs.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Delete(ctx, fenceName, metav1.DeleteOptions{})
			_, _ = cs.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Create(ctx, &admissionv1.ValidatingAdmissionPolicyBinding{
				ObjectMeta: metav1.ObjectMeta{
					Name:   fenceName,
					UID:    "foreign-bind-uid-2",
					Labels: map[string]string{LabelManagedByArk: "true", LabelPoolFence: "nfs-b"},
				},
				Spec: admissionv1.ValidatingAdmissionPolicyBindingSpec{
					PolicyName:        "foreign-policy",
					ValidationActions: []admissionv1.ValidationAction{admissionv1.Deny},
				},
			}, metav1.CreateOptions{})
		}
		hl.mu.Unlock()
		_, err := mgr.CreateStoragePool(ctx, "admin", "10.0.0.1", &arkv1.CreateStoragePoolRequest{
			Name: "nfs-b", BackendKind: arkv1.StorageBackendKind_STORAGE_BACKEND_KIND_NFS,
			Nfs: &arkv1.NfsPoolConfig{Server: "192.168.200.10", Share: "/b"},
		})
		if !errors.Is(err, ErrAPIServerFencePropagation) {
			t.Fatalf("expected ErrAPIServerFencePropagation, got %v", err)
		}
		gotBind, bErr := cs.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Get(ctx, PoolFenceName("nfs-b"), metav1.GetOptions{})
		if bErr != nil || gotBind.UID != "foreign-bind-uid-2" {
			t.Fatalf("replacement binding with ark label must never be deleted: err=%v bind=%v", bErr, gotBind)
		}
	})

	t.Run("delete rejects replaced tombstone binding and preserves replacement", func(t *testing.T) {
		cs, dyn, client, _, _, _ := newFakeAPIServerAndClient(t, flowcontrolv1.PriorityLevelEnablementLimited, "ark-pvc-create", defaultSubjects(), []string{"*"}, func(int) string { return standardHealthyMetrics() })
		hl := &hookedLease{inner: gitengine.NewMutexLease()}
		eng, _ := gitengine.NewMemory(hl)
		syncFlux := func(_ context.Context, revID string, _ []string) {
			gitObj := &unstructured.Unstructured{Object: map[string]any{
				"apiVersion": "source.toolkit.fluxcd.io/v1",
				"kind":       "GitRepository",
				"metadata":   map[string]any{"name": "ark-state-git", "namespace": "flux-system", "generation": int64(1)},
				"spec":       map[string]any{"suspend": false},
				"status": map[string]any{
					"observedGeneration": int64(1),
					"artifact":           map[string]any{"revision": "main@sha1:" + revID},
					"conditions":         []any{map[string]any{"type": "Ready", "status": "True", "observedGeneration": int64(1)}},
				},
			}}
			ksObj := &unstructured.Unstructured{Object: map[string]any{
				"apiVersion": "kustomize.toolkit.fluxcd.io/v1",
				"kind":       "Kustomization",
				"metadata":   map[string]any{"name": "ark-storage-infra", "namespace": "flux-system", "generation": int64(1)},
				"spec": map[string]any{
					"suspend":   false,
					"prune":     true,
					"path":      "./storage/infra",
					"sourceRef": map[string]any{"kind": "GitRepository", "name": "ark-state-git", "namespace": "flux-system"},
				},
				"status": map[string]any{
					"observedGeneration":    int64(1),
					"lastAppliedRevision":   "main@sha1:" + revID,
					"lastAttemptedRevision": "main@sha1:" + revID,
					"conditions":            []any{map[string]any{"type": "Ready", "status": "True", "observedGeneration": int64(1)}},
				},
			}}
			_ = dyn.Tracker().Update(fluxGitRepositoryGVR, gitObj, "flux-system")
			_ = dyn.Tracker().Update(fluxKustomizationGVR, ksObj, "flux-system")
			if _, err := dyn.Resource(fluxGitRepositoryGVR).Namespace("flux-system").Get(ctx, "ark-state-git", metav1.GetOptions{}); err != nil {
				_, _ = dyn.Resource(fluxGitRepositoryGVR).Namespace("flux-system").Create(ctx, gitObj, metav1.CreateOptions{})
			}
			if _, err := dyn.Resource(fluxKustomizationGVR).Namespace("flux-system").Get(ctx, "ark-storage-infra", metav1.GetOptions{}); err != nil {
				_, _ = dyn.Resource(fluxKustomizationGVR).Namespace("flux-system").Create(ctx, ksObj, metav1.CreateOptions{})
			}
		}
		mgr := NewManager(ManagerOptions{Engine: eng, FenceClient: client, PostCommit: syncFlux, PollTimeout: 120 * time.Millisecond, LiveSCWaitLimit: 20 * time.Millisecond})
		if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := mgr.CreateStoragePool(ctx, "admin", "10.0.0.1", &arkv1.CreateStoragePoolRequest{
			Name: "nfs-del", BackendKind: arkv1.StorageBackendKind_STORAGE_BACKEND_KIND_NFS,
			Nfs: &arkv1.NfsPoolConfig{Server: "192.168.200.10", Share: "/del"},
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := cs.StorageV1().StorageClasses().Create(ctx, &storagev1.StorageClass{
			ObjectMeta: metav1.ObjectMeta{
				Name:        "nfs-del",
				Labels:      map[string]string{LabelManagedByArk: "true"},
				Annotations: map[string]string{AnnotationStorageBackend: "csi-driver-nfs", AnnotationFluxPrune: "disabled"},
			},
			Provisioner: "nfs.csi.k8s.io",
		}, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
		if err := mgr.ReconcileOrphanPoolCreateFences(ctx); err != nil {
			t.Fatal(err)
		}

		hl.mu.Lock()
		hl.calls = 0
		hl.onAcquire = func(call int) {
			if call != 2 {
				return
			}
			fenceName := PoolFenceName("nfs-del")
			_ = cs.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Delete(ctx, fenceName, metav1.DeleteOptions{})
			_, _ = cs.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Create(ctx, &admissionv1.ValidatingAdmissionPolicyBinding{
				ObjectMeta: metav1.ObjectMeta{
					Name:   fenceName,
					UID:    "foreign-tomb-bind",
					Labels: map[string]string{LabelManagedByArk: "true", LabelPoolFence: "nfs-del"},
				},
				Spec: admissionv1.ValidatingAdmissionPolicyBindingSpec{
					PolicyName:        "foreign-policy",
					ValidationActions: []admissionv1.ValidationAction{admissionv1.Deny},
				},
			}, metav1.CreateOptions{})
		}
		hl.mu.Unlock()

		_, err := mgr.DeleteStoragePool(ctx, "admin", "10.0.0.1", &arkv1.DeleteStoragePoolRequest{Name: "nfs-del"})
		if !errors.Is(err, ErrAPIServerFencePropagation) {
			t.Fatalf("expected ErrAPIServerFencePropagation on replaced tombstone binding, got %v", err)
		}
		files, _ := eng.CurrentTreeFiles()
		if _, tomb := files[TombstoneGitPath("nfs-del")]; tomb {
			t.Fatal("expected 0 tombstone commits when binding replaced")
		}
		gotBind, bErr := cs.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Get(ctx, PoolFenceName("nfs-del"), metav1.GetOptions{})
		if bErr != nil || gotBind.UID != "foreign-tomb-bind" {
			t.Fatalf("replacement tombstone binding must survive: err=%v bind=%v", bErr, gotBind)
		}
	})

	t.Run("same-UID in-place policy and binding mutations reject", func(t *testing.T) {
		cs, _, client, _, _, _ := newFakeAPIServerAndClient(t, flowcontrolv1.PriorityLevelEnablementLimited, "ark-pvc-create", defaultSubjects(), []string{"*"}, func(int) string { return standardHealthyMetrics() })
		ref, err := client.InstallPoolFence(ctx, "nfs-mut", false, "owner-a")
		if err != nil {
			t.Fatal(err)
		}
		if err := client.VerifyPoolFence(ctx, "nfs-mut", ref); err != nil {
			t.Fatalf("expected clean fence to pass VerifyPoolFence: %v", err)
		}
		fenceName := PoolFenceName("nfs-mut")
		origVAP, _ := cs.AdmissionregistrationV1().ValidatingAdmissionPolicies().Get(ctx, fenceName, metav1.GetOptions{})
		origBind, _ := cs.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Get(ctx, fenceName, metav1.GetOptions{})

		mutateBind := func(name string, fn func(*admissionv1.ValidatingAdmissionPolicyBinding)) {
			t.Run(name, func(t *testing.T) {
				b := origBind.DeepCopy()
				fn(b)
				if _, uErr := cs.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Update(ctx, b, metav1.UpdateOptions{}); uErr != nil {
					t.Fatal(uErr)
				}
				if vErr := client.VerifyPoolFence(ctx, "nfs-mut", ref); vErr == nil {
					t.Fatalf("expected same-UID binding mutation (%s) to fail VerifyPoolFence", name)
				}
				_, _ = cs.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Update(ctx, origBind.DeepCopy(), metav1.UpdateOptions{})
			})
		}
		mutateBind("retarget binding policyName", func(b *admissionv1.ValidatingAdmissionPolicyBinding) {
			b.Spec.PolicyName = "other-policy"
		})
		mutateBind("downgrade binding validationActions to Audit", func(b *admissionv1.ValidatingAdmissionPolicyBinding) {
			b.Spec.ValidationActions = []admissionv1.ValidationAction{admissionv1.Audit}
		})
		mutateBind("narrow binding matchResources namespaceSelector", func(b *admissionv1.ValidatingAdmissionPolicyBinding) {
			b.Spec.MatchResources = &admissionv1.MatchResources{
				NamespaceSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"env": "bypass"}},
			}
		})

		mutatePolicy := func(name string, fn func(*admissionv1.ValidatingAdmissionPolicy)) {
			t.Run(name, func(t *testing.T) {
				v := origVAP.DeepCopy()
				fn(v)
				if _, uErr := cs.AdmissionregistrationV1().ValidatingAdmissionPolicies().Update(ctx, v, metav1.UpdateOptions{}); uErr != nil {
					t.Fatal(uErr)
				}
				if vErr := client.VerifyPoolFence(ctx, "nfs-mut", ref); vErr == nil {
					t.Fatalf("expected same-UID policy mutation (%s) to fail VerifyPoolFence", name)
				}
				_, _ = cs.AdmissionregistrationV1().ValidatingAdmissionPolicies().Update(ctx, origVAP.DeepCopy(), metav1.UpdateOptions{})
			})
		}
		mutatePolicy("failurePolicy Ignore", func(v *admissionv1.ValidatingAdmissionPolicy) {
			ig := admissionv1.Ignore
			v.Spec.FailurePolicy = &ig
		})
		mutatePolicy("validation expression tampered", func(v *admissionv1.ValidatingAdmissionPolicy) {
			v.Spec.Validations[0].Expression = "true"
		})
		mutatePolicy("matchConditions added", func(v *admissionv1.ValidatingAdmissionPolicy) {
			v.Spec.MatchConditions = []admissionv1.MatchCondition{{Name: "skip", Expression: "false"}}
		})
		mutatePolicy("matchConstraints namespaceSelector added", func(v *admissionv1.ValidatingAdmissionPolicy) {
			v.Spec.MatchConstraints.NamespaceSelector = &metav1.LabelSelector{MatchLabels: map[string]string{"env": "bypass"}}
		})

		hl := &hookedLease{inner: gitengine.NewMutexLease()}
		eng, _ := gitengine.NewMemory(hl)
		mgr := NewManager(ManagerOptions{Engine: eng, FenceClient: client, PollTimeout: 120 * time.Millisecond, LiveSCWaitLimit: 50 * time.Millisecond})
		if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
			t.Fatal(err)
		}
		hl.mu.Lock()
		hl.calls = 0
		hl.onAcquire = func(call int) {
			if call != 1 {
				return
			}
			b, gErr := cs.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Get(ctx, PoolFenceName("nfs-mut-create"), metav1.GetOptions{})
			if gErr == nil {
				b.Spec.ValidationActions = []admissionv1.ValidationAction{admissionv1.Audit}
				_, _ = cs.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Update(ctx, b, metav1.UpdateOptions{})
			}
		}
		hl.mu.Unlock()
		_, cErr := mgr.CreateStoragePool(ctx, "admin", "10.0.0.1", &arkv1.CreateStoragePoolRequest{
			Name: "nfs-mut-create", BackendKind: arkv1.StorageBackendKind_STORAGE_BACKEND_KIND_NFS,
			Nfs: &arkv1.NfsPoolConfig{Server: "192.168.200.10", Share: "/mut"},
		})
		if !errors.Is(cErr, ErrAPIServerFencePropagation) {
			t.Fatalf("expected CreateStoragePool to reject same-UID binding audit mutation, got %v", cErr)
		}
		files, _ := eng.CurrentTreeFiles()
		if _, exists := files[PoolGitPath("nfs-mut-create")]; exists {
			t.Fatal("expected 0 commits for mutated fence binding")
		}
	})
}

func TestR3Block2LiveDiskChangesDuringGitLeaseAndPreTalosApply(t *testing.T) {
	ctx := context.Background()
	nowTS := timestamppb.New(time.Now().UTC())
	osDisk := &arkv1.NodeDisk{
		NodeName: "n1", DevPath: "/dev/sda", StableId: "/dev/disk/by-id/scsi-0QEMU_OS",
		Serial: "OS-01", SizeBytes: 32 * diskprobe.MinHCIDiskBytes,
		Classification: arkv1.DiskClassification_DISK_CLASSIFICATION_OS_PROTECTED, ObservedAt: nowTS,
	}
	baseDisk := func() *arkv1.NodeDisk {
		return &arkv1.NodeDisk{
			NodeName: "n1", DevPath: "/dev/sdb", StableId: "/dev/disk/by-id/scsi-0QEMU_HARDDISK_UNIQ-S1",
			Serial: "UNIQ-S1", SizeBytes: 100 * diskprobe.MinHCIDiskBytes,
			Classification: arkv1.DiskClassification_DISK_CLASSIFICATION_FREE_RAW, ObservedAt: nowTS,
		}
	}
	dupDisk := func() *arkv1.NodeDisk {
		return &arkv1.NodeDisk{
			NodeName: "n1", DevPath: "/dev/sdc", StableId: "/dev/disk/by-id/nvme-eui.0025388901009999",
			Serial: "UNIQ-S1", SizeBytes: 100 * diskprobe.MinHCIDiskBytes,
			Classification: arkv1.DiskClassification_DISK_CLASSIFICATION_FREE_RAW, ObservedAt: nowTS,
		}
	}
	inUseDisk := func() *arkv1.NodeDisk {
		d := baseDisk()
		d.Filesystem = "ext4"
		d.Classification = arkv1.DiskClassification_DISK_CLASSIFICATION_IN_USE
		return d
	}

	mutations := []struct {
		name string
		list []*arkv1.NodeDisk
	}{
		{"duplicate same-size serial added", []*arkv1.NodeDisk{osDisk, baseDisk(), dupDisk()}},
		{"target disk switched to IN_USE", []*arkv1.NodeDisk{osDisk, inUseDisk()}},
	}

	for _, mut := range mutations {
		t.Run("auto-Talos lease-wait "+mut.name, func(t *testing.T) {
			hl := &hookedLease{inner: gitengine.NewMutexLease()}
			eng, _ := gitengine.NewMemory(hl)
			fc := newFakeFenceClient()
			fc.autoCreateLiveSCOnList = true
			fc.tokenPodByToken["tok-n1"] = VerifiedProbePod{PodName: "p1", PodUID: "pod-n1", PodIP: "10.244.0.11", NodeName: "n1"}
			probe := &fakeProbeClient{disks: map[string][]*arkv1.NodeDisk{"n1": {osDisk, baseDisk()}}}
			talos := &fakeTalosClient{configured: true}
			mgr := NewManager(ManagerOptions{
				Engine: eng, FenceClient: fc, ProbeClient: probe, TalosClient: talos,
				PollTimeout: 120 * time.Millisecond, LiveSCWaitLimit: 50 * time.Millisecond,
			})
			if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
				t.Fatal(err)
			}
			_, _ = mgr.ReportNodeDisks(ctx, "tok-n1", "sha", 8444, &arkv1.ReportNodeDisksRequest{
				NodeName: "n1", ReportGeneration: 1, ObservedAt: nowTS, Disks: []*arkv1.NodeDisk{osDisk, baseDisk()},
			})
			hl.mu.Lock()
			hl.calls = 0
			hl.onAcquire = func(call int) {
				if call == 1 {
					probe.mu.Lock()
					probe.disks["n1"] = mut.list
					probe.mu.Unlock()
				}
			}
			hl.mu.Unlock()

			_, err := mgr.ProvisionNodeDisk(ctx, "admin", "10.0.0.1", &arkv1.ProvisionNodeDiskRequest{
				NodeName: "n1", DevPath: "/dev/sdb", StableId: baseDisk().StableId,
				Target: arkv1.HciProvisionTarget_HCI_PROVISION_TARGET_LONGHORN, PoolName: "longhorn-rwx", ExpectedSizeBytes: baseDisk().SizeBytes,
			})
			if err == nil {
				t.Fatalf("expected auto-Talos ProvisionNodeDisk to reject when %s during Git lease wait", mut.name)
			}
			if len(talos.applied) != 0 {
				t.Fatalf("expected 0 Talos applies, got %d", len(talos.applied))
			}
			files, _ := eng.CurrentTreeFiles()
			if len(parseAllClaimsFromFiles(files)) != 0 {
				t.Fatal("expected 0 claims committed")
			}
			if _, exists := files[PoolGitPath("longhorn-rwx")]; exists {
				t.Fatal("expected 0 pool commits")
			}
			if len(fc.fences) != 0 {
				t.Fatalf("expected 0 fences left behind, got %d", len(fc.fences))
			}
		})

		t.Run("auto-Talos pre-apply after reserve "+mut.name, func(t *testing.T) {
			eng, _ := gitengine.NewMemory(gitengine.NewMutexLease())
			fc := newFakeFenceClient()
			fc.autoCreateLiveSCOnList = true
			fc.tokenPodByToken["tok-n1"] = VerifiedProbePod{PodName: "p1", PodUID: "pod-n1", PodIP: "10.244.0.11", NodeName: "n1"}
			probe := &countingProbeClient{
				onProbe: func(call int) ([]*arkv1.NodeDisk, error) {
					if call <= 3 {
						return []*arkv1.NodeDisk{osDisk, baseDisk()}, nil
					}
					return mut.list, nil
				},
			}
			talos := &fakeTalosClient{configured: true}
			mgr := NewManager(ManagerOptions{
				Engine: eng, FenceClient: fc, ProbeClient: probe, TalosClient: talos,
				PollTimeout: 120 * time.Millisecond, LiveSCWaitLimit: 50 * time.Millisecond,
			})
			if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
				t.Fatal(err)
			}
			_, _ = mgr.ReportNodeDisks(ctx, "tok-n1", "sha", 8444, &arkv1.ReportNodeDisksRequest{
				NodeName: "n1", ReportGeneration: 1, ObservedAt: nowTS, Disks: []*arkv1.NodeDisk{osDisk, baseDisk()},
			})

			_, err := mgr.ProvisionNodeDisk(ctx, "admin", "10.0.0.1", &arkv1.ProvisionNodeDiskRequest{
				NodeName: "n1", DevPath: "/dev/sdb", StableId: baseDisk().StableId,
				Target: arkv1.HciProvisionTarget_HCI_PROVISION_TARGET_LONGHORN, PoolName: "longhorn-rwx", ExpectedSizeBytes: baseDisk().SizeBytes,
			})
			if err == nil {
				t.Fatalf("expected auto-Talos ProvisionNodeDisk to reject when %s immediately before apply", mut.name)
			}
			if len(talos.applied) != 0 {
				t.Fatalf("expected 0 Talos applies, got %d", len(talos.applied))
			}
			files, _ := eng.CurrentTreeFiles()
			if len(parseAllClaimsFromFiles(files)) != 0 {
				t.Fatalf("expected reserved claim to be rolled back, got %+v", parseAllClaimsFromFiles(files))
			}
			if _, exists := files[PoolGitPath("longhorn-rwx")]; exists {
				t.Fatal("expected 0 pool commits")
			}
			if len(fc.fences) != 0 {
				t.Fatalf("expected 0 fences left behind, got %d", len(fc.fences))
			}
		})

		t.Run("guided-Talos lease-wait "+mut.name, func(t *testing.T) {
			hl := &hookedLease{inner: gitengine.NewMutexLease()}
			eng, _ := gitengine.NewMemory(hl)
			fc := newFakeFenceClient()
			fc.autoCreateLiveSCOnList = true
			fc.tokenPodByToken["tok-n1"] = VerifiedProbePod{PodName: "p1", PodUID: "pod-n1", PodIP: "10.244.0.11", NodeName: "n1"}
			probe := &fakeProbeClient{disks: map[string][]*arkv1.NodeDisk{"n1": {osDisk, baseDisk()}}}
			mgr := NewManager(ManagerOptions{
				Engine: eng, FenceClient: fc, ProbeClient: probe, TalosClient: &fakeTalosClient{configured: false},
				PollTimeout: 120 * time.Millisecond, LiveSCWaitLimit: 50 * time.Millisecond,
			})
			if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
				t.Fatal(err)
			}
			_, _ = mgr.ReportNodeDisks(ctx, "tok-n1", "sha", 8444, &arkv1.ReportNodeDisksRequest{
				NodeName: "n1", ReportGeneration: 1, ObservedAt: nowTS, Disks: []*arkv1.NodeDisk{osDisk, baseDisk()},
			})
			hl.mu.Lock()
			hl.calls = 0
			hl.onAcquire = func(call int) {
				if call == 1 {
					probe.mu.Lock()
					probe.disks["n1"] = mut.list
					probe.mu.Unlock()
				}
			}
			hl.mu.Unlock()

			resp, err := mgr.ProvisionNodeDisk(ctx, "admin", "10.0.0.1", &arkv1.ProvisionNodeDiskRequest{
				NodeName: "n1", DevPath: "/dev/sdb", StableId: baseDisk().StableId,
				Target: arkv1.HciProvisionTarget_HCI_PROVISION_TARGET_LONGHORN, PoolName: "longhorn-rwx", ExpectedSizeBytes: baseDisk().SizeBytes,
			})
			if err == nil || resp != nil {
				t.Fatalf("expected guided-Talos rejection without patch return, got resp=%v err=%v", resp, err)
			}
			files, _ := eng.CurrentTreeFiles()
			if len(parseAllClaimsFromFiles(files)) != 0 {
				t.Fatal("expected 0 claims committed")
			}
			if len(fc.fences) != 0 {
				t.Fatalf("expected 0 fences left behind, got %d", len(fc.fences))
			}
		})

		t.Run("Rook-Ceph lease-wait "+mut.name, func(t *testing.T) {
			hl := &hookedLease{inner: gitengine.NewMutexLease()}
			eng, _ := gitengine.NewMemory(hl)
			fc := newFakeFenceClient()
			fc.autoCreateLiveSCOnList = true
			fc.tokenPodByToken["tok-n1"] = VerifiedProbePod{PodName: "p1", PodUID: "pod-n1", PodIP: "10.244.0.11", NodeName: "n1"}
			probe := &fakeProbeClient{disks: map[string][]*arkv1.NodeDisk{"n1": {osDisk, baseDisk()}}}
			mgr := NewManager(ManagerOptions{
				Engine: eng, FenceClient: fc, ProbeClient: probe,
				PollTimeout: 120 * time.Millisecond, LiveSCWaitLimit: 50 * time.Millisecond,
			})
			if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
				t.Fatal(err)
			}
			_, _ = mgr.ReportNodeDisks(ctx, "tok-n1", "sha", 8444, &arkv1.ReportNodeDisksRequest{
				NodeName: "n1", ReportGeneration: 1, ObservedAt: nowTS, Disks: []*arkv1.NodeDisk{osDisk, baseDisk()},
			})
			hl.mu.Lock()
			hl.calls = 0
			hl.onAcquire = func(call int) {
				if call == 1 {
					probe.mu.Lock()
					probe.disks["n1"] = mut.list
					probe.mu.Unlock()
				}
			}
			hl.mu.Unlock()

			_, err := mgr.ProvisionNodeDisk(ctx, "admin", "10.0.0.1", &arkv1.ProvisionNodeDiskRequest{
				NodeName: "n1", DevPath: "/dev/sdb", StableId: baseDisk().StableId,
				Target: arkv1.HciProvisionTarget_HCI_PROVISION_TARGET_ROOK_CEPH, PoolName: "ceph-rbd", ExpectedSizeBytes: baseDisk().SizeBytes,
			})
			if err == nil {
				t.Fatalf("expected Rook-Ceph rejection when %s during Git lease wait", mut.name)
			}
			files, _ := eng.CurrentTreeFiles()
			if len(parseAllClaimsFromFiles(files)) != 0 {
				t.Fatal("expected 0 claims committed")
			}
			if _, hasCeph := files[RookCephClusterGitPath]; hasCeph {
				t.Fatal("expected 0 CephCluster OSD commits")
			}
			if _, exists := files[PoolGitPath("ceph-rbd")]; exists {
				t.Fatal("expected 0 ceph-rbd pool commits")
			}
			if len(fc.fences) != 0 {
				t.Fatalf("expected 0 fences left behind, got %d", len(fc.fences))
			}
		})
	}
}

func TestR3Block4DefaultSwitchRejectsUnreleasedCreateFenceDrainingNilAndLookupErr(t *testing.T) {
	ctx := context.Background()
	eng, _ := gitengine.NewMemory(gitengine.NewMutexLease())
	fc := newFakeFenceClient()
	fc.autoCreateLiveSCOnList = false
	mgr := NewManager(ManagerOptions{
		Engine: eng, FenceClient: fc, PollTimeout: 120 * time.Millisecond, LiveSCWaitLimit: 20 * time.Millisecond, SingleNode: true,
	})
	if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
		t.Fatal(err)
	}

	if _, err := mgr.CreateStoragePool(ctx, "admin", "10.0.0.1", &arkv1.CreateStoragePoolRequest{
		Name: "nfs-nas", BackendKind: arkv1.StorageBackendKind_STORAGE_BACKEND_KIND_NFS,
		Nfs: &arkv1.NfsPoolConfig{Server: "192.168.200.10", Share: "/nas"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, fenced := fc.fences["nfs-nas"]; !fenced {
		t.Fatal("expected create fence to remain installed when live SC did not appear before wait expired")
	}

	fc.mu.Lock()
	fc.liveSCs["nfs-nas"] = &StorageClassSummary{Name: "nfs-nas", UID: "sc-uid-nfs-nas", ResourceVersion: "1", Provisioner: "nfs.csi.k8s.io", Labels: map[string]string{LabelManagedByArk: "true"}, Annotations: map[string]string{AnnotationStorageBackend: "csi-driver-nfs", AnnotationFluxPrune: "disabled"}}
	fc.liveSCs["nfs-other"] = &StorageClassSummary{Name: "nfs-other", UID: "sc-uid-nfs-other", ResourceVersion: "1", Provisioner: "nfs.csi.k8s.io", Labels: map[string]string{LabelManagedByArk: "true"}, Annotations: map[string]string{AnnotationStorageBackend: "csi-driver-nfs", AnnotationFluxPrune: "disabled"}}
	fc.mu.Unlock()
	otherSC, _ := RenderStorageClassYAML("nfs-other", "nfs.csi.k8s.io", "csi-driver-nfs", "Delete", "WaitForFirstConsumer", false, false, map[string]string{"server": "192.168.200.10", "share": "/other"}, nil)
	_, _, _, _ = eng.CommitWithLeaseCheck(ctx, "sys", "127.0.0.1", "system", "", "seed nfs-other", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil,
		func(_ string, _ map[string][]byte, _ func(string) string) (*gitengine.LeaseCommitResult, error) {
			return &gitengine.LeaseCommitResult{Ops: []gitengine.BundleOp{{Path: PoolGitPath("nfs-other"), Content: otherSC}}}, nil
		})
	mgr.UpdateBackendRuntimeState("csi-driver-nfs", arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_READY, "", 1, 1)

	if _, err := mgr.SetDefaultStoragePool(ctx, "admin", "10.0.0.1", &arkv1.SetDefaultStoragePoolRequest{Name: "nfs-nas"}); !errors.Is(err, ErrBackendNotReady) {
		t.Fatalf("expected ErrBackendNotReady while nfs-nas create fence unreleased, got %v", err)
	}
	if _, err := mgr.SetDefaultStoragePool(ctx, "admin", "10.0.0.1", &arkv1.SetDefaultStoragePoolRequest{Name: "nfs-other"}); !errors.Is(err, ErrBackendNotReady) {
		t.Fatalf("expected ErrBackendNotReady for sibling pool while nfs-nas create fence unreleased, got %v", err)
	}
	if def := mgr.GitDefaultPool(); def != "local-path" {
		t.Fatalf("expected local-path to remain default, got %q", def)
	}

	fc.mu.Lock()
	fc.listFencesErr = errors.New("apiserver list fences unavailable")
	fc.mu.Unlock()
	if _, err := mgr.SetDefaultStoragePool(ctx, "admin", "10.0.0.1", &arkv1.SetDefaultStoragePoolRequest{Name: "nfs-nas"}); !errors.Is(err, ErrPoolQuiescenceUnsupported) {
		t.Fatalf("expected ErrPoolQuiescenceUnsupported when ListPoolFences fails, got %v", err)
	}
	fc.mu.Lock()
	fc.listFencesErr = nil
	fc.mu.Unlock()

	nilMgr := NewManager(ManagerOptions{Engine: eng, FenceClient: nil, SingleNode: true})
	nilMgr.UpdateBackendRuntimeState("csi-driver-nfs", arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_READY, "", 1, 1)
	if _, err := nilMgr.SetDefaultStoragePool(ctx, "admin", "10.0.0.1", &arkv1.SetDefaultStoragePoolRequest{Name: "nfs-nas"}); !errors.Is(err, ErrPoolQuiescenceUnsupported) {
		t.Fatalf("expected nil FenceClient to fail closed on SetDefaultStoragePool, got %v", err)
	}

	if err := mgr.ReconcileOrphanPoolCreateFences(ctx); err != nil {
		t.Fatal(err)
	}
	if _, fenced := fc.fences["nfs-nas"]; fenced {
		t.Fatal("expected ReconcileOrphanPoolCreateFences to release nfs-nas fence once live SC exists")
	}

	drainingSC, _ := RenderStorageClassYAML("nfs-other", "nfs.csi.k8s.io", "csi-driver-nfs", "Delete", "WaitForFirstConsumer", false, true, map[string]string{"server": "192.168.200.10", "share": "/other"}, nil)
	_, _, _, _ = eng.CommitWithLeaseCheck(ctx, "sys", "127.0.0.1", "system", "", "drain nfs-other", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil,
		func(_ string, _ map[string][]byte, _ func(string) string) (*gitengine.LeaseCommitResult, error) {
			return &gitengine.LeaseCommitResult{Ops: []gitengine.BundleOp{{Path: PoolGitPath("nfs-other"), Content: drainingSC}}}, nil
		})
	if _, err := mgr.SetDefaultStoragePool(ctx, "admin", "10.0.0.1", &arkv1.SetDefaultStoragePoolRequest{Name: "nfs-nas"}); !errors.Is(err, ErrPoolHasActivePVCs) {
		t.Fatalf("expected draining sibling pool to block SetDefaultStoragePool, got %v", err)
	}

	activeSC, _ := RenderStorageClassYAML("nfs-other", "nfs.csi.k8s.io", "csi-driver-nfs", "Delete", "WaitForFirstConsumer", false, false, map[string]string{"server": "192.168.200.10", "share": "/other"}, nil)
	_, _, _, _ = eng.CommitWithLeaseCheck(ctx, "sys", "127.0.0.1", "system", "", "restore nfs-other", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil,
		func(_ string, _ map[string][]byte, _ func(string) string) (*gitengine.LeaseCommitResult, error) {
			return &gitengine.LeaseCommitResult{Ops: []gitengine.BundleOp{{Path: PoolGitPath("nfs-other"), Content: activeSC}}}, nil
		})
	if _, err := mgr.SetDefaultStoragePool(ctx, "admin", "10.0.0.1", &arkv1.SetDefaultStoragePoolRequest{Name: "nfs-nas"}); err != nil {
		t.Fatalf("expected SetDefaultStoragePool nfs-nas to succeed after fence cleanup, got %v", err)
	}
	if def := mgr.GitDefaultPool(); def != "nfs-nas" {
		t.Fatalf("expected nfs-nas to become sole default pool, got %q", def)
	}
}

func TestR3Block5MetricsPerQueueObservationAndProbesPVCInterception(t *testing.T) {
	ctx := context.Background()
	queueCases := []struct {
		name    string
		metrics string
	}{
		{
			name: "only workload-low queue present",
			metrics: `# TYPE process_start_time_seconds gauge
process_start_time_seconds 1700000100
# TYPE apiserver_flowcontrol_current_executing_requests gauge
apiserver_flowcontrol_current_executing_requests{flow_schema="workload-low",priority_level="workload-low"} 0
# TYPE apiserver_request_total counter
apiserver_request_total{code="201",dry_run="",group="",resource="persistentvolumeclaims",subresource="",verb="POST",version="v1"} 1
# TYPE apiserver_request_terminations_total counter
`,
		},
		{
			name: "only ark-pvc-create queue present without exempt",
			metrics: `# TYPE process_start_time_seconds gauge
process_start_time_seconds 1700000100
# TYPE apiserver_flowcontrol_current_executing_requests gauge
apiserver_flowcontrol_current_executing_requests{flow_schema="ark-pvc-create",priority_level="ark-pvc-create"} 0
# TYPE apiserver_request_total counter
apiserver_request_total{code="201",dry_run="",group="",resource="persistentvolumeclaims",subresource="",verb="POST",version="v1"} 1
# TYPE apiserver_request_terminations_total counter
`,
		},
		{
			name: "only exempt queue present without ark-pvc-create",
			metrics: `# TYPE process_start_time_seconds gauge
process_start_time_seconds 1700000100
# TYPE apiserver_flowcontrol_current_executing_requests gauge
apiserver_flowcontrol_current_executing_requests{flow_schema="exempt",priority_level="exempt"} 0
# TYPE apiserver_request_total counter
apiserver_request_total{code="201",dry_run="",group="",resource="persistentvolumeclaims",subresource="",verb="POST",version="v1"} 1
# TYPE apiserver_request_terminations_total counter
`,
		},
	}

	for _, tc := range queueCases {
		t.Run(tc.name, func(t *testing.T) {
			snap, pErr := ParseAPIServerMetrics(strings.NewReader(tc.metrics))
			if pErr != nil {
				t.Fatal(pErr)
			}
			if snap.HasRequiredFamilies() {
				t.Fatalf("expected HasRequiredFamilies == false for %s", tc.name)
			}
			_, _, client, _, _, _ := newFakeAPIServerAndClient(t, flowcontrolv1.PriorityLevelEnablementLimited, "ark-pvc-create", defaultSubjects(), []string{"*"}, func(int) string {
				return tc.metrics
			})
			eng, _ := gitengine.NewMemory(gitengine.NewMutexLease())
			mgr := NewManager(ManagerOptions{Engine: eng, FenceClient: client, PollTimeout: 100 * time.Millisecond, LiveSCWaitLimit: 20 * time.Millisecond})
			if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
				t.Fatal(err)
			}
			if _, err := mgr.CreateStoragePool(ctx, "admin", "10.0.0.1", &arkv1.CreateStoragePoolRequest{
				Name: "nfs-queue", BackendKind: arkv1.StorageBackendKind_STORAGE_BACKEND_KIND_NFS,
				Nfs: &arkv1.NfsPoolConfig{Server: "192.168.200.10", Share: "/q"},
			}); !errors.Is(err, ErrPoolQuiescenceUnsupported) {
				t.Fatalf("expected ErrPoolQuiescenceUnsupported for %s, got %v", tc.name, err)
			}
			files, _ := eng.CurrentTreeFiles()
			if _, exists := files[PoolGitPath("nfs-queue")]; exists {
				t.Fatalf("expected 0 commits for %s", tc.name)
			}
		})
	}

	t.Run("stock probes NonResourceRules passes while probes with PVC ResourceRules rejects", func(t *testing.T) {
		cs, _, client, _, _, _ := newFakeAPIServerAndClient(t, flowcontrolv1.PriorityLevelEnablementLimited, "ark-pvc-create", defaultSubjects(), []string{"*"}, func(int) string {
			return standardHealthyMetrics()
		})
		probesFS := &flowcontrolv1.FlowSchema{
			ObjectMeta: metav1.ObjectMeta{Name: "probes"},
			Spec: flowcontrolv1.FlowSchemaSpec{
				MatchingPrecedence:         2,
				PriorityLevelConfiguration: flowcontrolv1.PriorityLevelConfigurationReference{Name: "exempt"},
				Rules: []flowcontrolv1.PolicyRulesWithSubjects{{
					Subjects: defaultSubjects(),
					NonResourceRules: []flowcontrolv1.NonResourcePolicyRule{{
						NonResourceURLs: []string{"/healthz", "/readyz", "/livez"},
						Verbs:           []string{"get"},
					}},
				}},
			},
		}
		if _, err := cs.FlowcontrolV1().FlowSchemas().Create(ctx, probesFS, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
		if err := client.verifyFlowSchema(ctx); err != nil {
			t.Fatalf("expected stock NonResourceRules-only probes FlowSchema to pass, got %v", err)
		}

		probesFS.Spec.Rules[0].ResourceRules = []flowcontrolv1.ResourcePolicyRule{{
			APIGroups:  []string{""},
			Resources:  []string{"persistentvolumeclaims"},
			Namespaces: []string{"*"},
			Verbs:      []string{"create", "patch"},
		}}
		if _, err := cs.FlowcontrolV1().FlowSchemas().Update(ctx, probesFS, metav1.UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
		eng, _ := gitengine.NewMemory(gitengine.NewMutexLease())
		mgr := NewManager(ManagerOptions{Engine: eng, FenceClient: client, PollTimeout: 100 * time.Millisecond, LiveSCWaitLimit: 20 * time.Millisecond})
		if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := mgr.CreateStoragePool(ctx, "admin", "10.0.0.1", &arkv1.CreateStoragePoolRequest{
			Name: "nfs-probes-pvc", BackendKind: arkv1.StorageBackendKind_STORAGE_BACKEND_KIND_NFS,
			Nfs: &arkv1.NfsPoolConfig{Server: "192.168.200.10", Share: "/p"},
		}); !errors.Is(err, ErrPoolQuiescenceUnsupported) {
			t.Fatalf("expected probes FlowSchema intercepting PVC writes to fail with ErrPoolQuiescenceUnsupported, got %v", err)
		}
		files, _ := eng.CurrentTreeFiles()
		if _, exists := files[PoolGitPath("nfs-probes-pvc")]; exists {
			t.Fatal("expected 0 commits when probes intercepts PVC writes")
		}
	})
}

func TestC2A2ProvisionNodeDiskPreservesInitialBaselineAndRejectsZeroSize(t *testing.T) {
	ctx := context.Background()
	nowTS := timestamppb.New(time.Now().UTC())
	diskSize := 100 * diskprobe.MinHCIDiskBytes
	osDisk := &arkv1.NodeDisk{
		NodeName: "n1", DevPath: "/dev/sda", StableId: "/dev/disk/by-id/scsi-0QEMU_OS",
		Serial: "OS-01", SizeBytes: 32 * diskprobe.MinHCIDiskBytes,
		Classification: arkv1.DiskClassification_DISK_CLASSIFICATION_OS_PROTECTED, ObservedAt: nowTS,
	}
	origDisk := func() *arkv1.NodeDisk {
		return &arkv1.NodeDisk{
			NodeName: "n1", DevPath: "/dev/sdb", StableId: "/dev/disk/by-id/scsi-0QEMU_HARDDISK_UNIQ-S1",
			Wwn: "naa.5000c500a1b2c3d8", Serial: "UNIQ-S1", SizeBytes: diskSize,
			Classification: arkv1.DiskClassification_DISK_CLASSIFICATION_FREE_RAW, ObservedAt: nowTS,
		}
	}
	swappedWWNDisk := func() *arkv1.NodeDisk {
		d := origDisk()
		d.Wwn = "naa.5000c500a1b2c3d9"
		return d
	}

	t.Run("zero expected_size_bytes rejected at request entry", func(t *testing.T) {
		eng, _ := gitengine.NewMemory(gitengine.NewMutexLease())
		fc := newFakeFenceClient()
		fc.autoCreateLiveSCOnList = true
		fc.tokenPodByToken["tok-n1"] = VerifiedProbePod{PodName: "p1", PodUID: "pod-n1", PodIP: "10.244.0.11", NodeName: "n1"}
		probe := &fakeProbeClient{disks: map[string][]*arkv1.NodeDisk{"n1": {osDisk, origDisk()}}}
		talos := &fakeTalosClient{configured: true}
		mgr := NewManager(ManagerOptions{
			Engine: eng, FenceClient: fc, ProbeClient: probe, TalosClient: talos,
			PollTimeout: 120 * time.Millisecond, LiveSCWaitLimit: 50 * time.Millisecond,
		})
		if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
			t.Fatal(err)
		}
		_, _ = mgr.ReportNodeDisks(ctx, "tok-n1", "sha", 8444, &arkv1.ReportNodeDisksRequest{
			NodeName: "n1", ReportGeneration: 1, ObservedAt: nowTS, Disks: []*arkv1.NodeDisk{osDisk, origDisk()},
		})

		resp, err := mgr.ProvisionNodeDisk(ctx, "admin", "10.0.0.1", &arkv1.ProvisionNodeDiskRequest{
			NodeName: "n1", DevPath: "/dev/sdb", StableId: origDisk().StableId,
			Target: arkv1.HciProvisionTarget_HCI_PROVISION_TARGET_LONGHORN, PoolName: "longhorn-rwx",
		})
		if !errors.Is(err, ErrInvalidStorageArg) || resp != nil {
			t.Fatalf("expected ErrInvalidStorageArg and nil response for zero expected_size_bytes, got resp=%v err=%v", resp, err)
		}
		if len(talos.applied) != 0 {
			t.Fatalf("expected 0 Talos applies, got %d", len(talos.applied))
		}
		files, _ := eng.CurrentTreeFiles()
		if len(parseAllClaimsFromFiles(files)) != 0 {
			t.Fatal("expected 0 claims committed")
		}
		if _, exists := files[PoolGitPath("longhorn-rwx")]; exists {
			t.Fatal("expected 0 pool commits")
		}
	})

	t.Run("auto-Talos rejects WWN swap during Git lease wait without overwriting baseline", func(t *testing.T) {
		hl := &hookedLease{inner: gitengine.NewMutexLease()}
		eng, _ := gitengine.NewMemory(hl)
		fc := newFakeFenceClient()
		fc.autoCreateLiveSCOnList = true
		fc.tokenPodByToken["tok-n1"] = VerifiedProbePod{PodName: "p1", PodUID: "pod-n1", PodIP: "10.244.0.11", NodeName: "n1"}
		probe := &fakeProbeClient{disks: map[string][]*arkv1.NodeDisk{"n1": {osDisk, origDisk()}}}
		talos := &fakeTalosClient{configured: true}
		mgr := NewManager(ManagerOptions{
			Engine: eng, FenceClient: fc, ProbeClient: probe, TalosClient: talos,
			PollTimeout: 120 * time.Millisecond, LiveSCWaitLimit: 50 * time.Millisecond,
		})
		if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
			t.Fatal(err)
		}
		_, _ = mgr.ReportNodeDisks(ctx, "tok-n1", "sha", 8444, &arkv1.ReportNodeDisksRequest{
			NodeName: "n1", ReportGeneration: 1, ObservedAt: nowTS, Disks: []*arkv1.NodeDisk{osDisk, origDisk()},
		})
		hl.mu.Lock()
		hl.calls = 0
		hl.onAcquire = func(call int) {
			if call == 1 {
				probe.mu.Lock()
				probe.disks["n1"] = []*arkv1.NodeDisk{osDisk, swappedWWNDisk()}
				probe.mu.Unlock()
			}
		}
		hl.mu.Unlock()

		resp, err := mgr.ProvisionNodeDisk(ctx, "admin", "10.0.0.1", &arkv1.ProvisionNodeDiskRequest{
			NodeName: "n1", DevPath: "/dev/sdb", StableId: origDisk().StableId,
			Target: arkv1.HciProvisionTarget_HCI_PROVISION_TARGET_LONGHORN, PoolName: "longhorn-rwx", ExpectedSizeBytes: diskSize,
		})
		if !errors.Is(err, ErrDiskIdentityChanged) || resp != nil {
			t.Fatalf("expected ErrDiskIdentityChanged on WWN swap during Git lease wait, got resp=%v err=%v", resp, err)
		}
		if len(talos.applied) != 0 {
			t.Fatalf("expected 0 Talos applies, got %d", len(talos.applied))
		}
		files, _ := eng.CurrentTreeFiles()
		if len(parseAllClaimsFromFiles(files)) != 0 {
			t.Fatal("expected 0 claims committed")
		}
		if _, exists := files[PoolGitPath("longhorn-rwx")]; exists {
			t.Fatal("expected 0 pool commits")
		}
		if len(fc.fences) != 0 {
			t.Fatalf("expected 0 fences left behind, got %d", len(fc.fences))
		}
	})

	t.Run("auto-Talos rejects WWN swap right before ApplyConfigurationNoReboot and rolls back claim", func(t *testing.T) {
		eng, _ := gitengine.NewMemory(gitengine.NewMutexLease())
		fc := newFakeFenceClient()
		fc.autoCreateLiveSCOnList = true
		fc.tokenPodByToken["tok-n1"] = VerifiedProbePod{PodName: "p1", PodUID: "pod-n1", PodIP: "10.244.0.11", NodeName: "n1"}
		probe := &countingProbeClient{
			onProbe: func(call int) ([]*arkv1.NodeDisk, error) {
				if call <= 3 {
					return []*arkv1.NodeDisk{osDisk, origDisk()}, nil
				}
				return []*arkv1.NodeDisk{osDisk, swappedWWNDisk()}, nil
			},
		}
		talos := &fakeTalosClient{configured: true}
		mgr := NewManager(ManagerOptions{
			Engine: eng, FenceClient: fc, ProbeClient: probe, TalosClient: talos,
			PollTimeout: 120 * time.Millisecond, LiveSCWaitLimit: 50 * time.Millisecond,
		})
		if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
			t.Fatal(err)
		}
		_, _ = mgr.ReportNodeDisks(ctx, "tok-n1", "sha", 8444, &arkv1.ReportNodeDisksRequest{
			NodeName: "n1", ReportGeneration: 1, ObservedAt: nowTS, Disks: []*arkv1.NodeDisk{osDisk, origDisk()},
		})

		resp, err := mgr.ProvisionNodeDisk(ctx, "admin", "10.0.0.1", &arkv1.ProvisionNodeDiskRequest{
			NodeName: "n1", DevPath: "/dev/sdb", StableId: origDisk().StableId,
			Target: arkv1.HciProvisionTarget_HCI_PROVISION_TARGET_LONGHORN, PoolName: "longhorn-rwx", ExpectedSizeBytes: diskSize,
		})
		if !errors.Is(err, ErrDiskIdentityChanged) || resp != nil {
			t.Fatalf("expected ErrDiskIdentityChanged before Talos apply, got resp=%v err=%v", resp, err)
		}
		if len(talos.applied) != 0 {
			t.Fatalf("expected 0 Talos applies, got %d", len(talos.applied))
		}
		files, _ := eng.CurrentTreeFiles()
		if len(parseAllClaimsFromFiles(files)) != 0 {
			t.Fatalf("expected 0 surviving claims, got %+v", parseAllClaimsFromFiles(files))
		}
		if len(fc.fences) != 0 {
			t.Fatalf("expected 0 fences left behind, got %d", len(fc.fences))
		}
	})

	t.Run("guided-Talos rejects WWN swap during Git lease wait without issuing patch", func(t *testing.T) {
		hl := &hookedLease{inner: gitengine.NewMutexLease()}
		eng, _ := gitengine.NewMemory(hl)
		fc := newFakeFenceClient()
		fc.autoCreateLiveSCOnList = true
		fc.tokenPodByToken["tok-n1"] = VerifiedProbePod{PodName: "p1", PodUID: "pod-n1", PodIP: "10.244.0.11", NodeName: "n1"}
		probe := &fakeProbeClient{disks: map[string][]*arkv1.NodeDisk{"n1": {osDisk, origDisk()}}}
		mgr := NewManager(ManagerOptions{
			Engine: eng, FenceClient: fc, ProbeClient: probe, TalosClient: &fakeTalosClient{configured: false},
			PollTimeout: 120 * time.Millisecond, LiveSCWaitLimit: 50 * time.Millisecond,
		})
		if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
			t.Fatal(err)
		}
		_, _ = mgr.ReportNodeDisks(ctx, "tok-n1", "sha", 8444, &arkv1.ReportNodeDisksRequest{
			NodeName: "n1", ReportGeneration: 1, ObservedAt: nowTS, Disks: []*arkv1.NodeDisk{osDisk, origDisk()},
		})
		hl.mu.Lock()
		hl.calls = 0
		hl.onAcquire = func(call int) {
			if call == 1 {
				probe.mu.Lock()
				probe.disks["n1"] = []*arkv1.NodeDisk{osDisk, swappedWWNDisk()}
				probe.mu.Unlock()
			}
		}
		hl.mu.Unlock()

		resp, err := mgr.ProvisionNodeDisk(ctx, "admin", "10.0.0.1", &arkv1.ProvisionNodeDiskRequest{
			NodeName: "n1", DevPath: "/dev/sdb", StableId: origDisk().StableId,
			Target: arkv1.HciProvisionTarget_HCI_PROVISION_TARGET_LONGHORN, PoolName: "longhorn-rwx", ExpectedSizeBytes: diskSize,
		})
		if !errors.Is(err, ErrDiskIdentityChanged) || resp != nil {
			t.Fatalf("expected guided-Talos ErrDiskIdentityChanged and nil response, got resp=%v err=%v", resp, err)
		}
		files, _ := eng.CurrentTreeFiles()
		if len(parseAllClaimsFromFiles(files)) != 0 {
			t.Fatal("expected 0 claims committed")
		}
		if len(fc.fences) != 0 {
			t.Fatalf("expected 0 fences left behind, got %d", len(fc.fences))
		}
	})

	t.Run("Rook-Ceph rejects WWN swap during Git lease wait", func(t *testing.T) {
		hl := &hookedLease{inner: gitengine.NewMutexLease()}
		eng, _ := gitengine.NewMemory(hl)
		fc := newFakeFenceClient()
		fc.autoCreateLiveSCOnList = true
		fc.tokenPodByToken["tok-n1"] = VerifiedProbePod{PodName: "p1", PodUID: "pod-n1", PodIP: "10.244.0.11", NodeName: "n1"}
		probe := &fakeProbeClient{disks: map[string][]*arkv1.NodeDisk{"n1": {osDisk, origDisk()}}}
		mgr := NewManager(ManagerOptions{
			Engine: eng, FenceClient: fc, ProbeClient: probe,
			PollTimeout: 120 * time.Millisecond, LiveSCWaitLimit: 50 * time.Millisecond,
		})
		if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
			t.Fatal(err)
		}
		_, _ = mgr.ReportNodeDisks(ctx, "tok-n1", "sha", 8444, &arkv1.ReportNodeDisksRequest{
			NodeName: "n1", ReportGeneration: 1, ObservedAt: nowTS, Disks: []*arkv1.NodeDisk{osDisk, origDisk()},
		})
		hl.mu.Lock()
		hl.calls = 0
		hl.onAcquire = func(call int) {
			if call == 1 {
				probe.mu.Lock()
				probe.disks["n1"] = []*arkv1.NodeDisk{osDisk, swappedWWNDisk()}
				probe.mu.Unlock()
			}
		}
		hl.mu.Unlock()

		resp, err := mgr.ProvisionNodeDisk(ctx, "admin", "10.0.0.1", &arkv1.ProvisionNodeDiskRequest{
			NodeName: "n1", DevPath: "/dev/sdb", StableId: origDisk().StableId,
			Target: arkv1.HciProvisionTarget_HCI_PROVISION_TARGET_ROOK_CEPH, PoolName: "ceph-rbd", ExpectedSizeBytes: diskSize,
		})
		if !errors.Is(err, ErrDiskIdentityChanged) || resp != nil {
			t.Fatalf("expected Rook-Ceph ErrDiskIdentityChanged and nil response, got resp=%v err=%v", resp, err)
		}
		files, _ := eng.CurrentTreeFiles()
		if len(parseAllClaimsFromFiles(files)) != 0 {
			t.Fatal("expected 0 claims committed")
		}
		if _, hasCeph := files[RookCephClusterGitPath]; hasCeph {
			t.Fatal("expected 0 CephCluster OSD commits")
		}
		if len(fc.fences) != 0 {
			t.Fatalf("expected 0 fences left behind, got %d", len(fc.fences))
		}
	})

	t.Run("Talos v1.9.5 forces staged machine.disks guided patch even when talosClient configured", func(t *testing.T) {
		eng, _ := gitengine.NewMemory(gitengine.NewMutexLease())
		store := cache.NewStore(true)
		store.UpsertNode(&arkv1.Node{
			Name:         "ark-lab-01",
			InternalIp:   "192.168.200.72",
			TalosVersion: "Talos (v1.9.5)",
			Ready:        true,
		})
		fc := newFakeFenceClient()
		fc.autoCreateLiveSCOnList = true
		fc.tokenPodByToken["tok-lab"] = VerifiedProbePod{PodName: "p1", PodUID: "pod-lab", PodIP: "10.244.0.12", NodeName: "ark-lab-01"}
		disk10 := &arkv1.NodeDisk{
			NodeName: "ark-lab-01", DevPath: "/dev/sdb", StableId: origDisk().StableId,
			Wwn: origDisk().Wwn, Serial: origDisk().Serial, SizeBytes: diskSize,
			Classification: arkv1.DiskClassification_DISK_CLASSIFICATION_FREE_RAW,
		}
		osLab := &arkv1.NodeDisk{
			NodeName: "ark-lab-01", DevPath: "/dev/sda", SizeBytes: diskSize,
			Classification: arkv1.DiskClassification_DISK_CLASSIFICATION_OS_PROTECTED,
		}
		probe := &fakeProbeClient{disks: map[string][]*arkv1.NodeDisk{"ark-lab-01": {osLab, disk10}}}
		talos := &fakeTalosClient{configured: true}
		mgr := NewManager(ManagerOptions{
			Store: store, Engine: eng, FenceClient: fc, ProbeClient: probe, TalosClient: talos,
			PollTimeout: 120 * time.Millisecond, LiveSCWaitLimit: 50 * time.Millisecond,
		})
		if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := mgr.ReportNodeDisks(ctx, "tok-lab", "sha", 8444, &arkv1.ReportNodeDisksRequest{
			NodeName: "ark-lab-01", ReportGeneration: 1, ObservedAt: nowTS, Disks: []*arkv1.NodeDisk{osLab, disk10},
		}); err != nil {
			t.Fatal(err)
		}
		resp, err := mgr.ProvisionNodeDisk(ctx, "admin", "10.0.0.1", &arkv1.ProvisionNodeDiskRequest{
			NodeName: "ark-lab-01", DevPath: "/dev/sdb", StableId: origDisk().StableId,
			Target: arkv1.HciProvisionTarget_HCI_PROVISION_TARGET_LOCAL_PATH, PoolName: "local-path", ExpectedSizeBytes: diskSize,
		})
		if err != nil {
			t.Fatalf("ProvisionNodeDisk v1.9.5: %v", err)
		}
		if len(talos.applied) != 0 {
			t.Fatalf("expected 0 ApplyConfigurationNoReboot calls on Talos v1.9.5, got %v", talos.applied)
		}
		if resp.TalosPatchApplied {
			t.Fatal("expected TalosPatchApplied=false on Talos v1.9.5")
		}
		if resp.Disk.ClaimPhase != arkv1.DiskClaimPhase_DISK_CLAIM_PHASE_AWAITING_TALOS_MOUNT {
			t.Fatalf("expected AWAITING_TALOS_MOUNT, got %v", resp.Disk.ClaimPhase)
		}
		if !strings.Contains(resp.GuidedTalosPatchYaml, "disks:") ||
			!strings.Contains(resp.GuidedTalosPatchYaml, origDisk().StableId) ||
			strings.Contains(resp.GuidedTalosPatchYaml, "UserVolumeConfig") {
			t.Fatalf("unexpected v1.9.5 guided patch:\n%s", resp.GuidedTalosPatchYaml)
		}
		if !strings.Contains(resp.GuidedTalosctlCommand, "--mode=staged") {
			t.Fatalf("expected --mode=staged in guided command, got %q", resp.GuidedTalosctlCommand)
		}
	})
}

func TestC2A2DeletePoolLiveStorageClassGuards(t *testing.T) {
	ctx := context.Background()
	setup := func(t *testing.T, liveSC *StorageClassSummary) (*Manager, *gitengine.Engine, *fakeFenceClient) {
		t.Helper()
		eng, err := gitengine.NewMemory(gitengine.NewMutexLease())
		if err != nil {
			t.Fatal(err)
		}
		fc := newFakeFenceClient()
		fc.autoCreateLiveSCOnList = true
		fc.autoConvergeEng = eng
		mgr := NewManager(ManagerOptions{
			Engine: eng, FenceClient: fc,
			PollTimeout: 120 * time.Millisecond, LiveSCWaitLimit: 50 * time.Millisecond,
		})
		if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := mgr.CreateStoragePool(ctx, "admin", "10.0.0.1", &arkv1.CreateStoragePoolRequest{
			Name: "nfs-nas", BackendKind: arkv1.StorageBackendKind_STORAGE_BACKEND_KIND_NFS,
			Nfs: &arkv1.NfsPoolConfig{Server: "192.168.200.10", Share: "/exports"},
		}); err != nil {
			t.Fatal(err)
		}
		fc.autoCreateLiveSCOnList = false
		fc.mu.Lock()
		if liveSC == nil {
			delete(fc.liveSCs, "nfs-nas")
		} else {
			fc.liveSCs["nfs-nas"] = cloneSCSummary(liveSC)
		}
		fc.mu.Unlock()
		return mgr, eng, fc
	}

	assertIntact := func(t *testing.T, eng *gitengine.Engine, fc *fakeFenceClient, wantLiveExists bool, wantDefault bool) {
		t.Helper()
		files, _ := eng.CurrentTreeFiles()
		if _, tomb := files[TombstoneGitPath("nfs-nas")]; tomb {
			t.Fatal("expected 0 tombstone commits")
		}
		raw, ok := files[PoolGitPath("nfs-nas")]
		if !ok {
			t.Fatal("expected nfs-nas Git pool manifest preserved")
		}
		if parsePoolDoc("nfs-nas", raw).Draining {
			t.Fatal("expected nfs-nas Git pool not stuck draining")
		}
		fc.mu.Lock()
		sc, okLive := fc.liveSCs["nfs-nas"]
		fenceCount := len(fc.fences)
		fc.mu.Unlock()
		if fenceCount != 0 {
			t.Fatalf("expected 0 leftover fences, got %d", fenceCount)
		}
		if okLive != wantLiveExists {
			t.Fatalf("liveSC exists=%v, want %v", okLive, wantLiveExists)
		}
		if wantLiveExists && sc.Default != wantDefault {
			t.Fatalf("liveSC.Default=%v, want %v", sc.Default, wantDefault)
		}
	}

	baseLive := &StorageClassSummary{
		Name:            "nfs-nas",
		UID:             "sc-uid-nfs-nas",
		ResourceVersion: "10",
		Provisioner:     "nfs.csi.k8s.io",
		Default:         false,
		Labels:          map[string]string{LabelManagedByArk: "true"},
		Annotations:     map[string]string{AnnotationStorageBackend: "csi-driver-nfs", AnnotationFluxPrune: "disabled"},
	}

	t.Run("pre-drain LiveStorageClassExists error preserves live default SC and Git", func(t *testing.T) {
		liveDef := cloneSCSummary(baseLive)
		liveDef.Default = true
		mgr, eng, fc := setup(t, liveDef)
		fc.mu.Lock()
		fc.liveSCGetErr["nfs-nas"] = errors.New("apiserver timeout")
		fc.mu.Unlock()

		if _, err := mgr.DeleteStoragePool(ctx, "admin", "10.0.0.1", &arkv1.DeleteStoragePoolRequest{Name: "nfs-nas"}); err == nil {
			t.Fatal("expected DeleteStoragePool to fail when LiveStorageClassExists returns error")
		}
		assertIntact(t, eng, fc, true, true)
	})

	t.Run("pre-drain missing live StorageClass rejected without tombstone", func(t *testing.T) {
		mgr, eng, fc := setup(t, nil)
		if _, err := mgr.DeleteStoragePool(ctx, "admin", "10.0.0.1", &arkv1.DeleteStoragePoolRequest{Name: "nfs-nas"}); !errors.Is(err, ErrBackendNotReady) {
			t.Fatalf("expected ErrBackendNotReady for absent live SC, got %v", err)
		}
		assertIntact(t, eng, fc, false, false)
	})

	t.Run("pre-drain live SC marked default rejected", func(t *testing.T) {
		liveDef := cloneSCSummary(baseLive)
		liveDef.Default = true
		mgr, eng, fc := setup(t, liveDef)
		if _, err := mgr.DeleteStoragePool(ctx, "admin", "10.0.0.1", &arkv1.DeleteStoragePoolRequest{Name: "nfs-nas"}); !errors.Is(err, ErrCannotDeleteDefaultPool) {
			t.Fatalf("expected ErrCannotDeleteDefaultPool, got %v", err)
		}
		assertIntact(t, eng, fc, true, true)
	})

	t.Run("pre-drain unmanaged or wrong-target live SC rejected", func(t *testing.T) {
		unmanaged := cloneSCSummary(baseLive)
		unmanaged.Labels = nil
		mgr, eng, fc := setup(t, unmanaged)
		if _, err := mgr.DeleteStoragePool(ctx, "admin", "10.0.0.1", &arkv1.DeleteStoragePoolRequest{Name: "nfs-nas"}); !errors.Is(err, ErrBackendNotReady) {
			t.Fatalf("expected ErrBackendNotReady for unmanaged live SC, got %v", err)
		}
		assertIntact(t, eng, fc, true, false)

		wrongProv := cloneSCSummary(baseLive)
		wrongProv.Provisioner = "driver.longhorn.io"
		mgr2, eng2, fc2 := setup(t, wrongProv)
		if _, err := mgr2.DeleteStoragePool(ctx, "admin", "10.0.0.1", &arkv1.DeleteStoragePoolRequest{Name: "nfs-nas"}); !errors.Is(err, ErrBackendNotReady) {
			t.Fatalf("expected ErrBackendNotReady for mismatched provisioner, got %v", err)
		}
		assertIntact(t, eng2, fc2, true, false)
	})

	t.Run("pre-delete recheck catches default flip and UID replacement during drain", func(t *testing.T) {
		mgr, eng, fc := setup(t, baseLive)
		var getCalls atomic.Int32
		fc.mu.Lock()
		fc.liveSCGetHook = func(poolName string) {
			if poolName == "nfs-nas" && getCalls.Add(1) == 3 {
				fc.mu.Lock()
				fc.liveSCs[poolName].Default = true
				fc.mu.Unlock()
			}
		}
		fc.mu.Unlock()
		if _, err := mgr.DeleteStoragePool(ctx, "admin", "10.0.0.1", &arkv1.DeleteStoragePoolRequest{Name: "nfs-nas"}); !errors.Is(err, ErrCannotDeleteDefaultPool) {
			t.Fatalf("expected pre-delete ErrCannotDeleteDefaultPool, got %v", err)
		}
		assertIntact(t, eng, fc, true, true)

		mgr2, eng2, fc2 := setup(t, baseLive)
		var getCalls2 atomic.Int32
		fc2.mu.Lock()
		fc2.liveSCGetHook = func(poolName string) {
			if poolName == "nfs-nas" && getCalls2.Add(1) == 3 {
				fc2.mu.Lock()
				fc2.liveSCs[poolName].UID = "sc-uid-replaced"
				fc2.mu.Unlock()
			}
		}
		fc2.mu.Unlock()
		if _, err := mgr2.DeleteStoragePool(ctx, "admin", "10.0.0.1", &arkv1.DeleteStoragePoolRequest{Name: "nfs-nas"}); !errors.Is(err, ErrAPIServerFencePropagation) {
			t.Fatalf("expected pre-delete UID replacement ErrAPIServerFencePropagation, got %v", err)
		}
		assertIntact(t, eng2, fc2, true, false)
	})

	t.Run("UID and resourceVersion preconditions abort TOCTOU race right before delete", func(t *testing.T) {
		mgr, eng, fc := setup(t, baseLive)
		fc.mu.Lock()
		fc.beforeDeleteLiveSC = func(poolName string) {
			fc.mu.Lock()
			fc.liveSCs[poolName].ResourceVersion = "11"
			fc.liveSCs[poolName].Default = true
			fc.mu.Unlock()
		}
		fc.mu.Unlock()
		if _, err := mgr.DeleteStoragePool(ctx, "admin", "10.0.0.1", &arkv1.DeleteStoragePoolRequest{Name: "nfs-nas"}); err == nil {
			t.Fatal("expected resourceVersion precondition conflict")
		}
		assertIntact(t, eng, fc, true, true)

		mgr2, eng2, fc2 := setup(t, baseLive)
		fc2.mu.Lock()
		fc2.beforeDeleteLiveSC = func(poolName string) {
			fc2.mu.Lock()
			fc2.liveSCs[poolName].UID = "sc-uid-race"
			fc2.mu.Unlock()
		}
		fc2.mu.Unlock()
		if _, err := mgr2.DeleteStoragePool(ctx, "admin", "10.0.0.1", &arkv1.DeleteStoragePoolRequest{Name: "nfs-nas"}); err == nil {
			t.Fatal("expected UID precondition mismatch")
		}
		assertIntact(t, eng2, fc2, true, false)
	})
}

func TestEnsureStorageInfraSeedRepairsLegacyMalformedTombstones(t *testing.T) {
	ctx := context.Background()
	eng, err := gitengine.NewMemory(gitengine.NewMutexLease())
	if err != nil {
		t.Fatal(err)
	}
	var notified [][]string
	mgr := NewManager(ManagerOptions{
		Engine: eng,
		PostCommit: func(_ context.Context, _ string, paths []string) {
			notified = append(notified, append([]string(nil), paths...))
		},
	})
	if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
		t.Fatalf("initial EnsureStorageInfraSeed: %v", err)
	}
	notified = nil

	renderLegacy := func(pool string, mutateLabels func(map[string]string)) []byte {
		t.Helper()
		vap, bind := BuildPoolFenceObjects(pool, true, "")
		if mutateLabels != nil {
			mutateLabels(vap.Labels)
			mutateLabels(bind.Labels)
		}
		b1, err := yaml.Marshal(vap)
		if err != nil {
			t.Fatal(err)
		}
		b2, err := yaml.Marshal(bind)
		if err != nil {
			t.Fatal(err)
		}
		return append(append(b1, []byte("---\n")...), b2...)
	}

	legacyMalformed := renderLegacy("e2e-stage1-nfs", nil)
	if !IsLegacyMalformedTombstoneYAML("e2e-stage1-nfs", legacyMalformed) {
		t.Fatalf("expected legacy raw-struct tombstone to be detected:\n%s", string(legacyMalformed))
	}
	validTombstone, err := RenderTombstoneYAML("valid-old-pool")
	if err != nil {
		t.Fatal(err)
	}
	customDoc := []byte("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: custom\ndata:\n  keep: \"true\"\n")
	mismatchedLabelLegacy := renderLegacy("mismatch-pool", func(labels map[string]string) {
		labels[LabelPoolTombstone] = "other-pool"
	})

	_, _, _, err = eng.CommitWithLeaseCheck(ctx, "system", "127.0.0.1", "system", "", "seed tombstones",
		arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil,
		func(_ string, _ map[string][]byte, _ func(string) string) (*gitengine.LeaseCommitResult, error) {
			return &gitengine.LeaseCommitResult{
				Ops: []gitengine.BundleOp{
					{Path: TombstoneGitPath("e2e-stage1-nfs"), Content: legacyMalformed},
					{Path: TombstoneGitPath("valid-old-pool"), Content: validTombstone},
					{Path: TombstoneGitPath("custom"), Content: customDoc},
					{Path: TombstoneGitPath("mismatch-pool"), Content: mismatchedLabelLegacy},
				},
			}, nil
		})
	if err != nil {
		t.Fatal(err)
	}

	headBefore, err := eng.HeadRevision()
	if err != nil {
		t.Fatal(err)
	}
	if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
		t.Fatalf("repair EnsureStorageInfraSeed: %v", err)
	}
	headAfter, err := eng.HeadRevision()
	if err != nil {
		t.Fatal(err)
	}
	if headAfter == headBefore {
		t.Fatal("expected EnsureStorageInfraSeed to commit repaired tombstone YAML")
	}
	if len(notified) != 1 || len(notified[0]) != 1 || notified[0][0] != StorageInfraPrefix {
		t.Fatalf("expected postCommit notified with [%s], got %+v", StorageInfraPrefix, notified)
	}

	files, err := eng.CurrentTreeFiles()
	if err != nil {
		t.Fatal(err)
	}
	repaired := files[TombstoneGitPath("e2e-stage1-nfs")]
	if IsLegacyMalformedTombstoneYAML("e2e-stage1-nfs", repaired) || !strings.Contains(string(repaired), "apiVersion: admissionregistration.k8s.io/v1") || !strings.Contains(string(repaired), "metadata:") {
		t.Fatalf("expected repaired K8s YAML for e2e-stage1-nfs, got:\n%s", string(repaired))
	}
	if string(files[TombstoneGitPath("valid-old-pool")]) != string(validTombstone) {
		t.Fatal("expected valid-old-pool tombstone left untouched")
	}
	if string(files[TombstoneGitPath("custom")]) != string(customDoc) {
		t.Fatal("expected custom tombstone YAML left untouched")
	}
	if string(files[TombstoneGitPath("mismatch-pool")]) != string(mismatchedLabelLegacy) {
		t.Fatal("expected mismatched pool-tombstone label YAML left untouched")
	}

	notified = nil
	if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
		t.Fatalf("second EnsureStorageInfraSeed: %v", err)
	}
	headSecond, err := eng.HeadRevision()
	if err != nil {
		t.Fatal(err)
	}
	if headSecond != headAfter || len(notified) != 0 {
		t.Fatalf("expected idempotent second run (0 commits, 0 notify), head=%s->%s notified=%+v", headAfter, headSecond, notified)
	}
}

type racingRepairLease struct {
	inner           *gitengine.MutexLease
	armed           atomic.Bool
	fired           atomic.Bool
	onBeforeAcquire func()
}

func (l *racingRepairLease) Acquire(ctx context.Context) error {
	if l.armed.Load() && l.fired.CompareAndSwap(false, true) && l.onBeforeAcquire != nil {
		l.onBeforeAcquire()
	}
	return l.inner.Acquire(ctx)
}

func (l *racingRepairLease) Release(ctx context.Context) error {
	return l.inner.Release(ctx)
}

func TestEnsureStorageInfraSeedPreservesModifiedLegacyTombstones(t *testing.T) {
	ctx := context.Background()
	eng, err := gitengine.NewMemory(gitengine.NewMutexLease())
	if err != nil {
		t.Fatal(err)
	}
	var notified [][]string
	mgr := NewManager(ManagerOptions{
		Engine: eng,
		PostCommit: func(_ context.Context, _ string, paths []string) {
			notified = append(notified, append([]string(nil), paths...))
		},
	})
	if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
		t.Fatalf("initial EnsureStorageInfraSeed: %v", err)
	}
	notified = nil

	marshalPair := func(pool string, mutate func(*admissionv1.ValidatingAdmissionPolicy, *admissionv1.ValidatingAdmissionPolicyBinding)) []byte {
		t.Helper()
		vap, bind := BuildPoolFenceObjects(pool, true, "")
		if mutate != nil {
			mutate(vap, bind)
		}
		b1, err := yaml.Marshal(vap)
		if err != nil {
			t.Fatal(err)
		}
		b2, err := yaml.Marshal(bind)
		if err != nil {
			t.Fatal(err)
		}
		return append(append(b1, []byte("---\n")...), b2...)
	}

	rawBase := marshalPair("extra-field-pool", nil)
	modifiedCases := map[string][]byte{
		"mod-policy": marshalPair("mod-policy", func(vap *admissionv1.ValidatingAdmissionPolicy, _ *admissionv1.ValidatingAdmissionPolicyBinding) {
			vap.Spec.Validations[0].Expression = "true"
		}),
		"mod-binding": marshalPair("mod-binding", func(_ *admissionv1.ValidatingAdmissionPolicy, bind *admissionv1.ValidatingAdmissionPolicyBinding) {
			bind.Spec.PolicyName = "custom-policy"
		}),
		"extra-ann": marshalPair("extra-ann", func(vap *admissionv1.ValidatingAdmissionPolicy, _ *admissionv1.ValidatingAdmissionPolicyBinding) {
			vap.Annotations["user.example/note"] = "keep"
		}),
		"prepended-comment": append([]byte("# operator customization\n"), marshalPair("prepended-comment", nil)...),
		"trailing-comment":  append(marshalPair("trailing-comment", nil), []byte("# trailing note\n")...),
		"extra-field-pool":  append([]byte("extra: true\n"), rawBase...),
	}

	ops := make([]gitengine.BundleOp, 0, len(modifiedCases))
	for pool, content := range modifiedCases {
		if IsLegacyMalformedTombstoneYAML(pool, content) {
			t.Fatalf("expected modified legacy tombstone %q NOT to match exact legacy generator output", pool)
		}
		ops = append(ops, gitengine.BundleOp{Path: TombstoneGitPath(pool), Content: content})
	}
	_, _, _, err = eng.CommitWithLeaseCheck(ctx, "user", "127.0.0.1", "system", "", "seed modified legacy tombstones",
		arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil,
		func(_ string, _ map[string][]byte, _ func(string) string) (*gitengine.LeaseCommitResult, error) {
			return &gitengine.LeaseCommitResult{Ops: ops}, nil
		})
	if err != nil {
		t.Fatal(err)
	}
	headBefore, err := eng.HeadRevision()
	if err != nil {
		t.Fatal(err)
	}
	if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
		t.Fatalf("EnsureStorageInfraSeed: %v", err)
	}
	headAfter, err := eng.HeadRevision()
	if err != nil {
		t.Fatal(err)
	}
	if headAfter != headBefore || len(notified) != 0 {
		t.Fatalf("expected 0 commits and 0 notify for modified legacy tombstones, head=%s->%s notified=%+v", headBefore, headAfter, notified)
	}
	files, err := eng.CurrentTreeFiles()
	if err != nil {
		t.Fatal(err)
	}
	for pool, want := range modifiedCases {
		if string(files[TombstoneGitPath(pool)]) != string(want) {
			t.Fatalf("expected modified tombstone %q bytes preserved untouched", pool)
		}
	}
}

func TestRepairMalformedTombstonesSkipsCommitWhenAlreadyRepairedUnderLease(t *testing.T) {
	ctx := context.Background()
	lease := &racingRepairLease{inner: gitengine.NewMutexLease()}
	eng, err := gitengine.NewMemory(lease)
	if err != nil {
		t.Fatal(err)
	}
	var notified [][]string
	mgr := NewManager(ManagerOptions{
		Engine: eng,
		PostCommit: func(_ context.Context, _ string, paths []string) {
			notified = append(notified, append([]string(nil), paths...))
		},
	})
	if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
		t.Fatalf("initial EnsureStorageInfraSeed: %v", err)
	}
	notified = nil

	legacyMalformed, err := renderLegacyMalformedTombstoneYAML("e2e-stage1-nfs")
	if err != nil {
		t.Fatal(err)
	}
	_, _, _, err = eng.CommitWithLeaseCheck(ctx, "system", "127.0.0.1", "system", "", "seed legacy tombstone",
		arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil,
		func(_ string, _ map[string][]byte, _ func(string) string) (*gitengine.LeaseCommitResult, error) {
			return &gitengine.LeaseCommitResult{
				Ops: []gitengine.BundleOp{{Path: TombstoneGitPath("e2e-stage1-nfs"), Content: legacyMalformed}},
			}, nil
		})
	if err != nil {
		t.Fatal(err)
	}

	var competitorHead string
	lease.onBeforeAcquire = func() {
		repaired, rErr := RenderTombstoneYAML("e2e-stage1-nfs")
		if rErr != nil {
			t.Errorf("RenderTombstoneYAML: %v", rErr)
			return
		}
		_, rev, _, cErr := eng.CommitWithLeaseCheck(ctx, "peer", "127.0.0.1", "system", "", "peer repair",
			arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil,
			func(_ string, _ map[string][]byte, _ func(string) string) (*gitengine.LeaseCommitResult, error) {
				return &gitengine.LeaseCommitResult{
					Ops: []gitengine.BundleOp{{Path: TombstoneGitPath("e2e-stage1-nfs"), Content: repaired}},
				}, nil
			})
		if cErr != nil {
			t.Errorf("peer commit: %v", cErr)
			return
		}
		competitorHead = rev.Id
	}
	lease.armed.Store(true)

	if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
		t.Fatalf("racing EnsureStorageInfraSeed: %v", err)
	}
	if !lease.fired.Load() || competitorHead == "" {
		t.Fatal("expected racing repair hook to run before lease acquire")
	}
	finalHead, err := eng.HeadRevision()
	if err != nil {
		t.Fatal(err)
	}
	if finalHead != competitorHead || len(notified) != 0 {
		t.Fatalf("expected no empty commit or postCommit after peer repair, head=%s want=%s notified=%+v", finalHead, competitorHead, notified)
	}
}

func TestBackendUninstallSeedRepairAndDrainingState(t *testing.T) {
	ctx := context.Background()
	eng, err := gitengine.NewMemory(gitengine.NewMutexLease())
	if err != nil {
		t.Fatal(err)
	}
	fc := newFakeFenceClient()
	var notified [][]string
	mgr := NewManager(ManagerOptions{
		Engine:      eng,
		FenceClient: fc,
		SingleNode:  true,
		PostCommit: func(_ context.Context, _ string, paths []string) {
			notified = append(notified, append([]string(nil), paths...))
		},
	})
	if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
		t.Fatalf("EnsureStorageInfraSeed: %v", err)
	}
	files, err := eng.CurrentTreeFiles()
	if err != nil {
		t.Fatal(err)
	}
	for _, spec := range BuiltinBackends {
		if spec.ID == "local-path" {
			continue
		}
		if _, exists := files[BackendGitPath(spec.ID)]; exists {
			t.Fatalf("fresh seed must not create disabled HelmRelease %s", BackendGitPath(spec.ID))
		}
	}
	nfsSpec, _ := BackendSpecByID("csi-driver-nfs")
	hrYAML, err := RenderHelmReleaseYAML(nfsSpec, true)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(hrYAML), AnnotationFluxPrune) {
		t.Fatalf("RenderHelmReleaseYAML must omit prune=disabled:\n%s", string(hrYAML))
	}

	if _, err := mgr.SetStorageBackendEnabled(ctx, "admin", "10.0.0.1", &arkv1.SetStorageBackendEnabledRequest{
		BackendId: "csi-driver-nfs",
		Enabled:   true,
	}); err != nil {
		t.Fatalf("enable csi-driver-nfs: %v", err)
	}
	mgr.UpdateBackendRuntimeState("csi-driver-nfs", arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_READY, "", 2, 2)

	fc.failPreflightUninstall = errors.New("ambiguous release")
	if _, err := mgr.SetStorageBackendEnabled(ctx, "admin", "10.0.0.1", &arkv1.SetStorageBackendEnabledRequest{
		BackendId: "csi-driver-nfs",
		Enabled:   false,
	}); err == nil {
		t.Fatal("expected disable to fail closed when PreflightHelmReleaseUninstall fails")
	}
	files, _ = eng.CurrentTreeFiles()
	if _, still := files[BackendGitPath("csi-driver-nfs")]; !still {
		t.Fatal("failed preflight must not delete HelmRelease from state.git")
	}

	fc.failPreflightUninstall = nil
	disResp, err := mgr.SetStorageBackendEnabled(ctx, "admin", "10.0.0.1", &arkv1.SetStorageBackendEnabledRequest{
		BackendId: "csi-driver-nfs",
		Enabled:   false,
	})
	if err != nil {
		t.Fatalf("disable csi-driver-nfs: %v", err)
	}
	if disResp.Backend.Status != arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_SUSPENDING {
		t.Fatalf("expected SUSPENDING while pods still present, got %v", disResp.Backend.Status)
	}
	files, _ = eng.CurrentTreeFiles()
	if _, still := files[BackendGitPath("csi-driver-nfs")]; still {
		t.Fatal("expected disable to delete csi-driver-nfs HelmRelease YAML")
	}
	mgr.UpdateBackendRuntimeState("csi-driver-nfs", arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_ACTIVATING, "terminating", 0, 1)
	listResp, err := mgr.ListStorageBackends(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range listResp.Backends {
		if b.Id == "csi-driver-nfs" && b.Status != arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_SUSPENDING {
			t.Fatalf("expected disabled backend with terminating pod to report SUSPENDING, got %v", b.Status)
		}
	}
	mgr.UpdateBackendRuntimeState("csi-driver-nfs", arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_STANDBY, "", 0, 0)
	fc.preflightedUninstalls = nil
	headBeforeIdemp, _ := eng.HeadRevision()
	if _, err := mgr.SetStorageBackendEnabled(ctx, "admin", "10.0.0.1", &arkv1.SetStorageBackendEnabledRequest{
		BackendId: "csi-driver-nfs",
		Enabled:   false,
	}); err != nil {
		t.Fatalf("idempotent disable: %v", err)
	}
	headAfterIdemp, _ := eng.HeadRevision()
	if headBeforeIdemp != headAfterIdemp {
		t.Fatalf("idempotent disable must not create an empty commit")
	}
	if len(fc.preflightedUninstalls) != 0 {
		t.Fatalf("idempotent disable must not touch live HelmRelease, got %+v", fc.preflightedUninstalls)
	}

	reobsCases := []struct {
		name    string
		status  arkv1.StorageBackendStatus
		ready   uint32
		desired uint32
		want    arkv1.StorageBackendStatus
	}{
		{name: "unspecified-with-pods", status: arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_UNSPECIFIED, ready: 0, desired: 1, want: arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_SUSPENDING},
		{name: "ready-with-pods", status: arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_READY, ready: 2, desired: 2, want: arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_SUSPENDING},
		{name: "activating-with-pods", status: arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_ACTIVATING, ready: 0, desired: 1, want: arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_SUSPENDING},
		{name: "degraded-with-pods", status: arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_DEGRADED, ready: 1, desired: 1, want: arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_DEGRADED},
		{name: "ready-zero-pods", status: arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_READY, ready: 0, desired: 0, want: arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_STANDBY},
		{name: "unspecified-zero-pods", status: arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_UNSPECIFIED, ready: 0, desired: 0, want: arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_STANDBY},
	}
	for _, tc := range reobsCases {
		mgr.UpdateBackendRuntimeState("csi-driver-nfs", tc.status, "", tc.ready, tc.desired)
		resp, lErr := mgr.ListStorageBackends(ctx)
		if lErr != nil {
			t.Fatal(lErr)
		}
		var got arkv1.StorageBackendStatus
		for _, b := range resp.Backends {
			if b.Id == "csi-driver-nfs" {
				got = b.Status
				break
			}
		}
		if got != tc.want {
			t.Fatalf("re-observation %s: got %v want %v", tc.name, got, tc.want)
		}
	}

	legacySuspendedNFS, err := renderLegacySuspendedHelmReleaseYAML(nfsSpec)
	if err != nil {
		t.Fatal(err)
	}
	lhSpec, _ := BackendSpecByID("longhorn")
	legacySuspendedLH, err := renderLegacySuspendedHelmReleaseYAML(lhSpec)
	if err != nil {
		t.Fatal(err)
	}
	activePool, _ := RenderStorageClassYAML("lh-keep", lhSpec.CSIDriver, lhSpec.ID, "Delete", "WaitForFirstConsumer", false, false, nil, nil)
	malformedRook := []byte("kind: HelmRelease\nspec: [unclosed\n")
	if _, _, _, err := eng.CommitWithLeaseCheck(ctx, "system", "127.0.0.1", "system", "", "seed legacy suspended backends",
		arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil,
		func(_ string, _ map[string][]byte, _ func(string) string) (*gitengine.LeaseCommitResult, error) {
			return &gitengine.LeaseCommitResult{
				Ops: []gitengine.BundleOp{
					{Path: BackendGitPath("csi-driver-nfs"), Content: legacySuspendedNFS},
					{Path: BackendGitPath("longhorn"), Content: legacySuspendedLH},
					{Path: PoolGitPath("lh-keep"), Content: activePool},
					{Path: BackendGitPath("rook-ceph"), Content: malformedRook},
				},
			}, nil
		}); err != nil {
		t.Fatal(err)
	}
	fc.preflightedUninstalls = nil
	fc.cleanedUninstalls = nil
	notified = nil
	if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
		t.Fatalf("repair EnsureStorageInfraSeed: %v", err)
	}
	files, _ = eng.CurrentTreeFiles()
	if _, still := files[BackendGitPath("csi-driver-nfs")]; still {
		t.Fatal("expected legacy suspended csi-driver-nfs pruned on startup")
	}
	if _, still := files[BackendGitPath("longhorn")]; !still {
		t.Fatal("expected suspended longhorn with active pool lh-keep preserved")
	}
	if _, still := files[BackendGitPath("rook-ceph")]; !still {
		t.Fatal("expected malformed YAML in storage/infra/backends/rook-ceph.yaml preserved")
	}
	if len(fc.preflightedUninstalls) != 1 || fc.preflightedUninstalls[0] != "csi-nfs/csi-driver-nfs" || len(fc.cleanedUninstalls) != 0 || len(notified) != 1 {
		t.Fatalf("unexpected preflight=%+v cleaned=%+v notified=%+v", fc.preflightedUninstalls, fc.cleanedUninstalls, notified)
	}
}

type hookLease struct {
	inner     gitengine.Lease
	onAcquire func()
}

func (l *hookLease) Acquire(ctx context.Context) error {
	if l.onAcquire != nil {
		fn := l.onAcquire
		l.onAcquire = nil
		fn()
	}
	return l.inner.Acquire(ctx)
}

func (l *hookLease) Release(ctx context.Context) error {
	return l.inner.Release(ctx)
}

type realUninstallFenceClient struct {
	*fakeFenceClient
	kube *KubeFenceClusterClient
}

func (r *realUninstallFenceClient) PreflightHelmReleaseUninstall(ctx context.Context, spec BackendSpec) error {
	return r.kube.PreflightHelmReleaseUninstall(ctx, spec)
}

func (r *realUninstallFenceClient) HasLiveHelmRelease(ctx context.Context, spec BackendSpec) (bool, error) {
	return r.kube.HasLiveHelmRelease(ctx, spec)
}

func (r *realUninstallFenceClient) ReadFluxStorageInfraConvergence(ctx context.Context) (*FluxStorageInfraConvergence, error) {
	return r.kube.ReadFluxStorageInfraConvergence(ctx)
}

func (r *realUninstallFenceClient) CleanupOrphanedDisabledHelmRelease(ctx context.Context, spec BackendSpec) error {
	return r.kube.CleanupOrphanedDisabledHelmRelease(ctx, spec)
}

func TestLegacyBackendRepairRejectsUserModifiedMultiDocAndLeaseRace(t *testing.T) {
	ctx := context.Background()
	nfsSpec, _ := BackendSpecByID("csi-driver-nfs")
	legacyNFS, err := renderLegacySuspendedHelmReleaseYAML(nfsSpec)
	if err != nil {
		t.Fatal(err)
	}
	newGenNoPrune, _ := RenderHelmReleaseYAML(nfsSpec, false)
	wrongChart := []byte(strings.ReplaceAll(string(legacyNFS), "chart: csi-driver-nfs", "chart: custom-nfs"))
	wrongName := []byte(strings.ReplaceAll(string(legacyNFS), "name: csi-driver-nfs", "name: other-nfs"))
	missingLabel := []byte(strings.ReplaceAll(string(legacyNFS), "ark.cloudos.io/managed: \"true\"\n", ""))
	withComment := append([]byte("# keep me\n"), legacyNFS...)
	multiDoc := append(append([]byte(nil), legacyNFS...), []byte("---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: user-cm\n")...)

	cases := []struct {
		name    string
		content []byte
	}{
		{name: "new-generator-no-prune-annotation", content: newGenNoPrune},
		{name: "modified-chart", content: wrongChart},
		{name: "wrong-name", content: wrongName},
		{name: "missing-managed-label", content: missingLabel},
		{name: "with-comment", content: withComment},
		{name: "multi-doc", content: multiDoc},
	}
	for _, tc := range cases {
		eng, err := gitengine.NewMemory(gitengine.NewMutexLease())
		if err != nil {
			t.Fatal(err)
		}
		fc := newFakeFenceClient()
		mgr := NewManager(ManagerOptions{Engine: eng, FenceClient: fc, SingleNode: true})
		if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
			t.Fatal(err)
		}
		if _, _, err := eng.CommitBundle(ctx, "admin", "127.0.0.1", "system", "user backend", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil, []gitengine.BundleOp{
			{Path: BackendGitPath("csi-driver-nfs"), Content: tc.content},
		}); err != nil {
			t.Fatal(err)
		}
		headBefore, _ := eng.HeadRevision()
		if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
			t.Fatalf("case %s: EnsureStorageInfraSeed: %v", tc.name, err)
		}
		headAfter, _ := eng.HeadRevision()
		if headBefore != headAfter || len(fc.preflightedUninstalls) != 0 {
			t.Fatalf("case %s: expected 0 commits and 0 preflights, headChanged=%v preflights=%+v", tc.name, headBefore != headAfter, fc.preflightedUninstalls)
		}
		files, _ := eng.CurrentTreeFiles()
		if !bytes.Equal(files[BackendGitPath("csi-driver-nfs")], tc.content) {
			t.Fatalf("case %s: user file modified", tc.name)
		}
	}

	hl := &hookLease{inner: gitengine.NewMutexLease()}
	eng, err := gitengine.NewMemory(hl)
	if err != nil {
		t.Fatal(err)
	}
	fc := newFakeFenceClient()
	mgr := NewManager(ManagerOptions{Engine: eng, FenceClient: fc, SingleNode: true})
	if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
		t.Fatal(err)
	}
	if _, _, err := eng.CommitBundle(ctx, "admin", "127.0.0.1", "system", "seed legacy", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil, []gitengine.BundleOp{
		{Path: BackendGitPath("csi-driver-nfs"), Content: legacyNFS},
	}); err != nil {
		t.Fatal(err)
	}
	hl.onAcquire = func() {
		_, _, _ = eng.CommitBundle(ctx, "admin", "127.0.0.1", "system", "concurrent user edit", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil, []gitengine.BundleOp{
			{Path: BackendGitPath("csi-driver-nfs"), Content: withComment},
		})
	}
	if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
		t.Fatalf("lease race EnsureStorageInfraSeed: %v", err)
	}
	if len(fc.preflightedUninstalls) != 0 {
		t.Fatalf("expected 0 preflights after concurrent lease edit, got %+v", fc.preflightedUninstalls)
	}
	files, _ := eng.CurrentTreeFiles()
	if !bytes.Equal(files[BackendGitPath("csi-driver-nfs")], withComment) {
		t.Fatalf("concurrent user edit was overwritten or deleted")
	}
}

func TestStaleRevisionRaceConvergedUninstallAndGuards(t *testing.T) {
	ctx := context.Background()
	nfsSpec, _ := BackendSpecByID("csi-driver-nfs")
	iscsiSpec, _ := BackendSpecByID("democratic-csi")
	lhSpec, _ := BackendSpecByID("longhorn")
	rookSpec, _ := BackendSpecByID("rook-ceph")

	hrGVR := schema.GroupVersionResource{Group: "helm.toolkit.fluxcd.io", Version: "v2", Resource: "helmreleases"}
	gitGVR := schema.GroupVersionResource{Group: "source.toolkit.fluxcd.io", Version: "v1", Resource: "gitrepositories"}
	ksGVR := schema.GroupVersionResource{Group: "kustomize.toolkit.fluxcd.io", Version: "v1", Resource: "kustomizations"}
	listKinds := map[schema.GroupVersionResource]string{
		hrGVR:  "HelmReleaseList",
		gitGVR: "GitRepositoryList",
		ksGVR:  "KustomizationList",
	}

	newTestHR := func(spec BackendSpec, rv, uid string, status map[string]any, managed bool) *unstructured.Unstructured {
		labels := map[string]any{}
		if managed {
			labels[LabelManagedByArk] = "true"
			labels["kustomize.toolkit.fluxcd.io/name"] = "ark-storage-infra"
			labels["kustomize.toolkit.fluxcd.io/namespace"] = "flux-system"
		}
		obj := map[string]any{
			"apiVersion": "helm.toolkit.fluxcd.io/v2",
			"kind":       "HelmRelease",
			"metadata": map[string]any{
				"name":            spec.ID,
				"namespace":       spec.Namespace,
				"resourceVersion": rv,
				"uid":             uid,
				"labels":          labels,
				"annotations":     map[string]any{AnnotationFluxPrune: "disabled"},
			},
			"spec": map[string]any{
				"suspend": true,
				"chart": map[string]any{
					"spec": map[string]any{
						"chart":   spec.ChartName,
						"version": spec.ChartVer,
						"sourceRef": map[string]any{
							"kind":      "HelmRepository",
							"name":      spec.RepoName,
							"namespace": "flux-system",
						},
					},
				},
			},
		}
		if status != nil {
			obj["status"] = status
		}
		return &unstructured.Unstructured{Object: obj}
	}
	deployedStatus := map[string]any{
		"storageNamespace": nfsSpec.Namespace,
		"history":          []any{map[string]any{"version": int64(1), "status": "deployed"}},
		"conditions": []any{
			map[string]any{"type": "Released", "status": "True", "reason": "InstallSucceeded"},
		},
	}
	setFluxRevs := func(t *testing.T, dyn *dynfake.FakeDynamicClient, gitRev, appliedRev, attemptedRev string) {
		t.Helper()
		gitObj := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "source.toolkit.fluxcd.io/v1",
			"kind":       "GitRepository",
			"metadata":   map[string]any{"name": "ark-state-git", "namespace": "flux-system", "generation": int64(1)},
			"spec":       map[string]any{"suspend": false},
			"status": map[string]any{
				"observedGeneration": int64(1),
				"artifact":           map[string]any{"revision": "main@sha1:" + gitRev},
				"conditions":         []any{map[string]any{"type": "Ready", "status": "True", "observedGeneration": int64(1)}},
			},
		}}
		ksObj := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "kustomize.toolkit.fluxcd.io/v1",
			"kind":       "Kustomization",
			"metadata":   map[string]any{"name": "ark-storage-infra", "namespace": "flux-system", "generation": int64(1)},
			"spec": map[string]any{
				"suspend":   false,
				"prune":     true,
				"path":      "./storage/infra",
				"sourceRef": map[string]any{"kind": "GitRepository", "name": "ark-state-git", "namespace": "flux-system"},
			},
			"status": map[string]any{
				"observedGeneration":    int64(1),
				"lastAppliedRevision":   "main@sha1:" + appliedRev,
				"lastAttemptedRevision": "main@sha1:" + attemptedRev,
				"conditions":            []any{map[string]any{"type": "Ready", "status": "True", "observedGeneration": int64(1)}},
			},
		}}
		for _, o := range []*unstructured.Unstructured{gitObj, ksObj} {
			gvr := gitGVR
			if o.GetKind() == "Kustomization" {
				gvr = ksGVR
			}
			if _, err := dyn.Tracker().Get(gvr, "flux-system", o.GetName()); err == nil {
				if err := dyn.Tracker().Update(gvr, o, "flux-system"); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := dyn.Tracker().Create(gvr, o, "flux-system"); err != nil {
					t.Fatal(err)
				}
			}
		}
	}

	t.Run("stale-revision race holds live mutations until Flux converges", func(t *testing.T) {
		eng, err := gitengine.NewMemory(gitengine.NewMutexLease())
		if err != nil {
			t.Fatal(err)
		}
		dyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(
			runtime.NewScheme(),
			listKinds,
			newTestHR(nfsSpec, "1", "uid-nfs", deployedStatus, true),
			newTestHR(iscsiSpec, "2", "uid-iscsi", nil, true),
			newTestHR(lhSpec, "3", "uid-lh", nil, true),
			newTestHR(rookSpec, "4", "uid-rook", nil, true),
		)
		var patched []string
		rvSeq := 10
		dyn.PrependReactor("patch", "helmreleases", func(action k8stesting.Action) (bool, runtime.Object, error) {
			pa := action.(k8stesting.PatchAction)
			patched = append(patched, pa.GetNamespace()+"/"+pa.GetName())
			curObj, _ := dyn.Tracker().Get(hrGVR, pa.GetNamespace(), pa.GetName())
			u := curObj.(*unstructured.Unstructured).DeepCopy()
			rvSeq++
			u.SetResourceVersion(strconv.Itoa(rvSeq))
			_ = unstructured.SetNestedField(u.Object, false, "spec", "suspend")
			anns := u.GetAnnotations()
			delete(anns, AnnotationFluxPrune)
			u.SetAnnotations(anns)
			_ = dyn.Tracker().Update(hrGVR, u, pa.GetNamespace())
			return true, u.DeepCopy(), nil
		})
		wrappedDyn := &preconditionDynamicClient{inner: dyn, requirePreconditions: true}
		baseFC := newFakeFenceClient()
		fc := &realUninstallFenceClient{
			fakeFenceClient: baseFC,
			kube:            NewKubeFenceClusterClientWithDynamic(k8sfake.NewSimpleClientset(), wrappedDyn, &rest.Config{}),
		}
		mgr := NewManager(ManagerOptions{Engine: eng, FenceClient: fc, SingleNode: true})
		if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
			t.Fatal(err)
		}
		var seedOps []gitengine.BundleOp
		for _, spec := range []BackendSpec{nfsSpec, iscsiSpec, lhSpec, rookSpec} {
			raw, _ := renderLegacySuspendedHelmReleaseYAML(spec)
			seedOps = append(seedOps, gitengine.BundleOp{Path: BackendGitPath(spec.ID), Content: raw})
		}
		_, staleRev, err := eng.CommitBundle(ctx, "system", "127.0.0.1", "system", "legacy 4", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil, seedOps)
		if err != nil {
			t.Fatal(err)
		}
		setFluxRevs(t, dyn, staleRev.Id, staleRev.Id, staleRev.Id)

		if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
			t.Fatalf("prune EnsureStorageInfraSeed: %v", err)
		}
		if len(patched) != 0 || len(wrappedDyn.deleted) != 0 {
			t.Fatalf("must not mutate live HelmReleases before Flux converges, patched=%+v deleted=%+v", patched, wrappedDyn.deleted)
		}
		delRev, err := eng.HeadRevision()
		if err != nil || delRev == staleRev.Id {
			t.Fatalf("expected deletion commit in state.git, delRev=%s stale=%s err=%v", delRev, staleRev.Id, err)
		}

		setFluxRevs(t, dyn, delRev, staleRev.Id, staleRev.Id)
		if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
			t.Fatalf("unconverged EnsureStorageInfraSeed: %v", err)
		}
		if len(patched) != 0 || len(wrappedDyn.deleted) != 0 {
			t.Fatalf("must hold while ark-storage-infra still at stale revision, patched=%+v deleted=%+v", patched, wrappedDyn.deleted)
		}

		setFluxRevs(t, dyn, delRev, delRev, delRev)
		if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
			t.Fatalf("converged EnsureStorageInfraSeed: %v", err)
		}
		if len(patched) != 1 || patched[0] != "csi-nfs/csi-driver-nfs" {
			t.Fatalf("only installed csi-driver-nfs may be unsuspended, got %+v", patched)
		}
		wantDeleted := []recordedDelete{
			{target: "csi-nfs/csi-driver-nfs", uid: "uid-nfs", rv: "11"},
			{target: "democratic-csi/democratic-csi", uid: "uid-iscsi", rv: "2"},
			{target: "longhorn-system/longhorn", uid: "uid-lh", rv: "3"},
			{target: "rook-ceph/rook-ceph", uid: "uid-rook", rv: "4"},
		}
		if !reflect.DeepEqual(wrappedDyn.deleted, wantDeleted) {
			t.Fatalf("deleted=%+v want=%+v", wrappedDyn.deleted, wantDeleted)
		}
	})

	t.Run("disable git commit failure performs zero live mutations", func(t *testing.T) {
		eng, err := gitengine.NewMemory(gitengine.NewMutexLease())
		if err != nil {
			t.Fatal(err)
		}
		dyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), listKinds, newTestHR(nfsSpec, "1", "uid-nfs", deployedStatus, true))
		muts := 0
		dyn.PrependReactor("patch", "helmreleases", func(_ k8stesting.Action) (bool, runtime.Object, error) { muts++; return false, nil, nil })
		dyn.PrependReactor("delete", "helmreleases", func(_ k8stesting.Action) (bool, runtime.Object, error) { muts++; return false, nil, nil })
		fc := &realUninstallFenceClient{
			fakeFenceClient: newFakeFenceClient(),
			kube:            NewKubeFenceClusterClientWithDynamic(k8sfake.NewSimpleClientset(), dyn, &rest.Config{}),
		}
		mgr := NewManager(ManagerOptions{Engine: eng, FenceClient: fc, SingleNode: true})
		if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
			t.Fatal(err)
		}
		legacyNFS, _ := renderLegacySuspendedHelmReleaseYAML(nfsSpec)
		if _, _, err := eng.CommitBundle(ctx, "admin", "127.0.0.1", "system", "seed nfs", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil, []gitengine.BundleOp{
			{Path: BackendGitPath("csi-driver-nfs"), Content: legacyNFS},
		}); err != nil {
			t.Fatal(err)
		}
		eng.InjectNextCommitError(errors.New("injected git failure"))
		if _, err := mgr.SetStorageBackendEnabled(ctx, "admin", "10.0.0.1", &arkv1.SetStorageBackendEnabledRequest{BackendId: "csi-driver-nfs", Enabled: false}); err == nil {
			t.Fatal("expected disable commit error")
		}
		if muts != 0 {
			t.Fatalf("expected 0 live mutations on git commit failure, got %d", muts)
		}
	})

	t.Run("ambiguous backend isolates other cleanups and orphan fences; PVC-bound backend stays untouched", func(t *testing.T) {
		eng, err := gitengine.NewMemory(gitengine.NewMutexLease())
		if err != nil {
			t.Fatal(err)
		}
		ambStatus := map[string]any{
			"history": []any{map[string]any{"version": int64(1), "status": "uninstalling", "deleted": "2026-12-19T10:00:00Z"}},
		}
		dyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(
			runtime.NewScheme(),
			listKinds,
			newTestHR(nfsSpec, "1", "uid-amb", ambStatus, true),
			newTestHR(iscsiSpec, "2", "uid-iscsi-ok", nil, true),
			newTestHR(lhSpec, "3", "uid-lh-pvc", nil, true),
		)
		var deleted []string
		dyn.PrependReactor("delete", "helmreleases", func(action k8stesting.Action) (bool, runtime.Object, error) {
			da := action.(k8stesting.DeleteAction)
			deleted = append(deleted, da.GetNamespace()+"/"+da.GetName())
			return false, nil, nil
		})
		baseFC := newFakeFenceClient()
		fc := &realUninstallFenceClient{
			fakeFenceClient: baseFC,
			kube:            NewKubeFenceClusterClientWithDynamic(k8sfake.NewSimpleClientset(), dyn, &rest.Config{}),
		}
		mgr := NewManager(ManagerOptions{Engine: eng, FenceClient: fc, SingleNode: true, OrphanFenceGrace: 5 * time.Minute})
		if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
			t.Fatal(err)
		}
		convRev, err := eng.HeadRevision()
		if err != nil {
			t.Fatal(err)
		}
		baseFC.liveSCs["fast-block"] = &StorageClassSummary{
			Name:        "fast-block",
			Provisioner: lhSpec.CSIDriver,
		}
		baseFC.pvcs = []PVCStatusSummary{{Namespace: "prod-core", Name: "vm-boot", StorageClassName: "fast-block", Phase: corev1.ClaimBound}}
		setFluxRevs(t, dyn, convRev, convRev, convRev)
		baseFC.fences["other-pool"] = FenceObjectSummary{
			PoolName:          "other-pool",
			IsReserved:        true,
			IsTombstone:       false,
			UID:               "fence-uid-other",
			Owner:             "other-instance",
			CreationTimestamp: time.Now().Add(-10 * time.Minute),
		}

		err = mgr.EnsureStorageInfraSeed(ctx)
		if !errors.Is(err, ErrHelmReleaseStateAmbiguous) {
			t.Fatalf("expected ErrHelmReleaseStateAmbiguous, got %v", err)
		}
		if len(deleted) != 1 || deleted[0] != "democratic-csi/democratic-csi" {
			t.Fatalf("expected only democratic-csi deleted (ambiguous nfs and pvc-bound longhorn skipped), got %+v", deleted)
		}
		if _, still := baseFC.fences["other-pool"]; still {
			t.Fatal("expected expired orphan create fence other-pool cleaned up despite ambiguous backend")
		}
	})

	t.Run("external non-Git StorageClass provisioner protects Bound and Pending PVCs across all uninstall paths", func(t *testing.T) {
		for _, phase := range []corev1.PersistentVolumeClaimPhase{corev1.ClaimBound, corev1.ClaimPending} {
			eng, err := gitengine.NewMemory(gitengine.NewMutexLease())
			if err != nil {
				t.Fatal(err)
			}
			dyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(
				runtime.NewScheme(),
				listKinds,
				newTestHR(nfsSpec, "1", "uid-nfs-ext", deployedStatus, true),
			)
			muts := 0
			dyn.PrependReactor("patch", "helmreleases", func(_ k8stesting.Action) (bool, runtime.Object, error) { muts++; return false, nil, nil })
			dyn.PrependReactor("delete", "helmreleases", func(_ k8stesting.Action) (bool, runtime.Object, error) { muts++; return false, nil, nil })
			baseFC := newFakeFenceClient()
			baseFC.liveSCs["nas-fast"] = &StorageClassSummary{Name: "nas-fast", Provisioner: "nfs.csi.k8s.io"}
			baseFC.liveSCs["unrelated-lh"] = &StorageClassSummary{Name: "unrelated-lh", Provisioner: "driver.longhorn.io"}
			baseFC.pvcs = []PVCStatusSummary{{Namespace: "prod", Name: "data", StorageClassName: "nas-fast", Phase: phase}}
			fc := &realUninstallFenceClient{
				fakeFenceClient: baseFC,
				kube:            NewKubeFenceClusterClientWithDynamic(k8sfake.NewSimpleClientset(), dyn, &rest.Config{}),
			}
			mgr := NewManager(ManagerOptions{Engine: eng, FenceClient: fc, SingleNode: true})
			if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
				t.Fatal(err)
			}
			legacyNFS, _ := renderLegacySuspendedHelmReleaseYAML(nfsSpec)
			_, rev, err := eng.CommitBundle(ctx, "admin", "127.0.0.1", "system", "seed nfs", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil, []gitengine.BundleOp{
				{Path: BackendGitPath("csi-driver-nfs"), Content: legacyNFS},
			})
			if err != nil {
				t.Fatal(err)
			}
			setFluxRevs(t, dyn, rev.Id, rev.Id, rev.Id)

			if _, err := mgr.SetStorageBackendEnabled(ctx, "admin", "10.0.0.1", &arkv1.SetStorageBackendEnabledRequest{BackendId: "csi-driver-nfs", Enabled: false}); !errors.Is(err, ErrBackendHasActivePVCs) {
				t.Fatalf("phase %s: expected ErrBackendHasActivePVCs on disable, got %v", phase, err)
			}
			files, _ := eng.CurrentTreeFiles()
			if _, still := files[BackendGitPath("csi-driver-nfs")]; !still {
				t.Fatalf("phase %s: disable must preserve Git file when external SC PVC exists", phase)
			}
			if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
				t.Fatalf("phase %s: legacy prune EnsureStorageInfraSeed: %v", phase, err)
			}
			files, _ = eng.CurrentTreeFiles()
			if _, still := files[BackendGitPath("csi-driver-nfs")]; !still {
				t.Fatalf("phase %s: legacy prune must preserve Git file when external SC PVC exists", phase)
			}
			_, delRev, err := eng.CommitBundle(ctx, "admin", "127.0.0.1", "system", "force remove nfs", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil, []gitengine.BundleOp{
				{Path: BackendGitPath("csi-driver-nfs"), Delete: true},
			})
			if err != nil {
				t.Fatal(err)
			}
			setFluxRevs(t, dyn, delRev.Id, delRev.Id, delRev.Id)
			if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
				t.Fatalf("phase %s: post-convergence EnsureStorageInfraSeed: %v", phase, err)
			}
			if muts != 0 {
				t.Fatalf("phase %s: expected 0 live mutations when external SC PVC exists, got %d", phase, muts)
			}
		}

		eng, err := gitengine.NewMemory(gitengine.NewMutexLease())
		if err != nil {
			t.Fatal(err)
		}
		dyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), listKinds, newTestHR(nfsSpec, "1", "uid-nfs-unrel", nil, true))
		var deleted []string
		dyn.PrependReactor("delete", "helmreleases", func(action k8stesting.Action) (bool, runtime.Object, error) {
			da := action.(k8stesting.DeleteAction)
			deleted = append(deleted, da.GetNamespace()+"/"+da.GetName())
			return false, nil, nil
		})
		baseFC := newFakeFenceClient()
		baseFC.liveSCs["unrelated-lh"] = &StorageClassSummary{Name: "unrelated-lh", Provisioner: "driver.longhorn.io"}
		baseFC.pvcs = []PVCStatusSummary{{Namespace: "prod", Name: "lh-data", StorageClassName: "unrelated-lh", Phase: corev1.ClaimBound}}
		fc := &realUninstallFenceClient{
			fakeFenceClient: baseFC,
			kube:            NewKubeFenceClusterClientWithDynamic(k8sfake.NewSimpleClientset(), dyn, &rest.Config{}),
		}
		mgr := NewManager(ManagerOptions{Engine: eng, FenceClient: fc, SingleNode: true})
		if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
			t.Fatal(err)
		}
		head, _ := eng.HeadRevision()
		setFluxRevs(t, dyn, head, head, head)
		if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
			t.Fatalf("unrelated SC cleanup: %v", err)
		}
		if len(deleted) != 1 || deleted[0] != "csi-nfs/csi-driver-nfs" {
			t.Fatalf("expected unrelated Longhorn SC not to block nfs cleanup, deleted=%+v", deleted)
		}
	})

	t.Run("StorageClass lookup failure and missing SC for Bound PVC fail closed across all uninstall paths", func(t *testing.T) {
		cases := []struct {
			name    string
			setupFC func(*fakeFenceClient)
		}{
			{
				name: "live-sc-lookup-error",
				setupFC: func(fc *fakeFenceClient) {
					fc.liveSCGetErr["nas-fast"] = errors.New("apiserver timeout")
					fc.pvcs = []PVCStatusSummary{{Namespace: "prod", Name: "data", StorageClassName: "nas-fast", Phase: corev1.ClaimBound}}
				},
			},
			{
				name: "bound-pvc-missing-sc-no-provisioner",
				setupFC: func(fc *fakeFenceClient) {
					fc.pvcs = []PVCStatusSummary{{Namespace: "prod", Name: "data", StorageClassName: "deleted-sc", Phase: corev1.ClaimBound}}
				},
			},
			{
				name: "bound-pvc-missing-sc-mismatched-provisioner",
				setupFC: func(fc *fakeFenceClient) {
					fc.pvcs = []PVCStatusSummary{{Namespace: "prod", Name: "data", StorageClassName: "deleted-sc", Provisioner: "driver.longhorn.io", Phase: corev1.ClaimBound}}
				},
			},
			{
				name: "terminating-pvc-missing-sc-mismatched-provisioner",
				setupFC: func(fc *fakeFenceClient) {
					fc.pvcs = []PVCStatusSummary{{Namespace: "prod", Name: "data", StorageClassName: "deleted-sc", Provisioner: "driver.longhorn.io", Phase: corev1.ClaimPending, Terminating: true}}
				},
			},
		}
		for _, tc := range cases {
			eng, err := gitengine.NewMemory(gitengine.NewMutexLease())
			if err != nil {
				t.Fatal(err)
			}
			dyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), listKinds, newTestHR(nfsSpec, "1", "uid-nfs-fc", nil, true))
			muts := 0
			dyn.PrependReactor("patch", "helmreleases", func(_ k8stesting.Action) (bool, runtime.Object, error) { muts++; return false, nil, nil })
			dyn.PrependReactor("delete", "helmreleases", func(_ k8stesting.Action) (bool, runtime.Object, error) { muts++; return false, nil, nil })
			baseFC := newFakeFenceClient()
			tc.setupFC(baseFC)
			fc := &realUninstallFenceClient{
				fakeFenceClient: baseFC,
				kube:            NewKubeFenceClusterClientWithDynamic(k8sfake.NewSimpleClientset(), dyn, &rest.Config{}),
			}
			mgr := NewManager(ManagerOptions{Engine: eng, FenceClient: fc, SingleNode: true})
			if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
				t.Fatal(err)
			}
			legacyNFS, _ := renderLegacySuspendedHelmReleaseYAML(nfsSpec)
			_, rev, err := eng.CommitBundle(ctx, "admin", "127.0.0.1", "system", "seed nfs", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil, []gitengine.BundleOp{
				{Path: BackendGitPath("csi-driver-nfs"), Content: legacyNFS},
			})
			if err != nil {
				t.Fatal(err)
			}
			setFluxRevs(t, dyn, rev.Id, rev.Id, rev.Id)
			headBefore, _ := eng.HeadRevision()

			if _, err := mgr.SetStorageBackendEnabled(ctx, "admin", "10.0.0.1", &arkv1.SetStorageBackendEnabledRequest{BackendId: "csi-driver-nfs", Enabled: false}); err == nil {
				t.Fatalf("case %s: expected disable error", tc.name)
			}
			if headAfter, _ := eng.HeadRevision(); headAfter != headBefore {
				t.Fatalf("case %s: disable must not commit Git deletion", tc.name)
			}
			if err := mgr.EnsureStorageInfraSeed(ctx); err == nil {
				t.Fatalf("case %s: expected legacy prune error", tc.name)
			}
			if headAfter, _ := eng.HeadRevision(); headAfter != headBefore {
				t.Fatalf("case %s: legacy prune must not commit Git deletion", tc.name)
			}
			files, _ := eng.CurrentTreeFiles()
			if _, still := files[BackendGitPath("csi-driver-nfs")]; !still {
				t.Fatalf("case %s: Git file must be preserved", tc.name)
			}
			_, delRev, err := eng.CommitBundle(ctx, "admin", "127.0.0.1", "system", "remove nfs", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil, []gitengine.BundleOp{
				{Path: BackendGitPath("csi-driver-nfs"), Delete: true},
			})
			if err != nil {
				t.Fatal(err)
			}
			setFluxRevs(t, dyn, delRev.Id, delRev.Id, delRev.Id)
			if err := mgr.EnsureStorageInfraSeed(ctx); err == nil {
				t.Fatalf("case %s: expected post-convergence cleanup error", tc.name)
			}
			if muts != 0 {
				t.Fatalf("case %s: expected 0 live mutations, got %d", tc.name, muts)
			}
		}
	})

	t.Run("external CephFS StorageClass blocks rook-ceph cleanup", func(t *testing.T) {
		eng, err := gitengine.NewMemory(gitengine.NewMutexLease())
		if err != nil {
			t.Fatal(err)
		}
		dyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), listKinds, newTestHR(rookSpec, "1", "uid-rook-fs", nil, true))
		muts := 0
		dyn.PrependReactor("delete", "helmreleases", func(_ k8stesting.Action) (bool, runtime.Object, error) { muts++; return false, nil, nil })
		baseFC := newFakeFenceClient()
		baseFC.liveSCs["shared-fs"] = &StorageClassSummary{Name: "shared-fs", Provisioner: "rook-ceph.cephfs.csi.ceph.com"}
		baseFC.pvcs = []PVCStatusSummary{{Namespace: "apps", Name: "media", StorageClassName: "shared-fs", Phase: corev1.ClaimBound}}
		fc := &realUninstallFenceClient{
			fakeFenceClient: baseFC,
			kube:            NewKubeFenceClusterClientWithDynamic(k8sfake.NewSimpleClientset(), dyn, &rest.Config{}),
		}
		mgr := NewManager(ManagerOptions{Engine: eng, FenceClient: fc, SingleNode: true})
		if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
			t.Fatal(err)
		}
		head, _ := eng.HeadRevision()
		setFluxRevs(t, dyn, head, head, head)
		if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
			t.Fatalf("EnsureStorageInfraSeed: %v", err)
		}
		if muts != 0 {
			t.Fatalf("expected CephFS PVC to block rook-ceph cleanup, got %d mutations", muts)
		}
	})

	t.Run("whitespace-padded prune annotation blocks disable and legacy prune", func(t *testing.T) {
		eng, err := gitengine.NewMemory(gitengine.NewMutexLease())
		if err != nil {
			t.Fatal(err)
		}
		wsHR := newTestHR(nfsSpec, "1", "uid-nfs-ws", deployedStatus, true)
		wsHR.SetAnnotations(map[string]string{AnnotationFluxPrune: " disabled "})
		dyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), listKinds, wsHR)
		muts := 0
		dyn.PrependReactor("patch", "helmreleases", func(_ k8stesting.Action) (bool, runtime.Object, error) { muts++; return false, nil, nil })
		dyn.PrependReactor("delete", "helmreleases", func(_ k8stesting.Action) (bool, runtime.Object, error) { muts++; return false, nil, nil })
		fc := &realUninstallFenceClient{
			fakeFenceClient: newFakeFenceClient(),
			kube:            NewKubeFenceClusterClientWithDynamic(k8sfake.NewSimpleClientset(), dyn, &rest.Config{}),
		}
		mgr := NewManager(ManagerOptions{Engine: eng, FenceClient: fc, SingleNode: true})
		if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
			t.Fatal(err)
		}
		legacyNFS, _ := renderLegacySuspendedHelmReleaseYAML(nfsSpec)
		if _, _, err := eng.CommitBundle(ctx, "admin", "127.0.0.1", "system", "seed nfs", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil, []gitengine.BundleOp{
			{Path: BackendGitPath("csi-driver-nfs"), Content: legacyNFS},
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := mgr.SetStorageBackendEnabled(ctx, "admin", "10.0.0.1", &arkv1.SetStorageBackendEnabledRequest{BackendId: "csi-driver-nfs", Enabled: false}); !errors.Is(err, ErrHelmReleaseStateAmbiguous) {
			t.Fatalf("expected ErrHelmReleaseStateAmbiguous on disable, got %v", err)
		}
		if err := mgr.EnsureStorageInfraSeed(ctx); !errors.Is(err, ErrHelmReleaseStateAmbiguous) {
			t.Fatalf("expected ErrHelmReleaseStateAmbiguous on legacy prune, got %v", err)
		}
		files, _ := eng.CurrentTreeFiles()
		if _, still := files[BackendGitPath("csi-driver-nfs")]; !still {
			t.Fatal("expected Git file preserved when prune annotation has whitespace")
		}
		if muts != 0 {
			t.Fatalf("expected 0 live mutations, got %d", muts)
		}
	})

	t.Run("never-existed Git path requires both Flux ownership labels", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			labels  map[string]string
			wantErr error
			wantDel bool
		}{
			{
				name:    "managed-only",
				labels:  map[string]string{LabelManagedByArk: "true"},
				wantErr: ErrHelmReleaseNotArkManaged,
			},
			{
				name: "single-flux-label",
				labels: map[string]string{
					LabelManagedByArk:                  "true",
					"kustomize.toolkit.fluxcd.io/name": "ark-storage-infra",
				},
				wantErr: ErrHelmReleaseNotArkManaged,
			},
			{
				name: "both-flux-labels",
				labels: map[string]string{
					LabelManagedByArk:                       "true",
					"kustomize.toolkit.fluxcd.io/name":      "ark-storage-infra",
					"kustomize.toolkit.fluxcd.io/namespace": "flux-system",
				},
				wantDel: true,
			},
		} {
			eng, err := gitengine.NewMemory(gitengine.NewMutexLease())
			if err != nil {
				t.Fatal(err)
			}
			hr := newTestHR(nfsSpec, "1", "uid-never-"+tc.name, nil, false)
			hr.SetLabels(tc.labels)
			dyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), listKinds, hr)
			muts := 0
			dyn.PrependReactor("delete", "helmreleases", func(_ k8stesting.Action) (bool, runtime.Object, error) { muts++; return false, nil, nil })
			fc := &realUninstallFenceClient{
				fakeFenceClient: newFakeFenceClient(),
				kube:            NewKubeFenceClusterClientWithDynamic(k8sfake.NewSimpleClientset(), dyn, &rest.Config{}),
			}
			mgr := NewManager(ManagerOptions{Engine: eng, FenceClient: fc, SingleNode: true})
			if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
				t.Fatal(err)
			}
			head, _ := eng.HeadRevision()
			setFluxRevs(t, dyn, head, head, head)
			err = mgr.EnsureStorageInfraSeed(ctx)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("case %s: got err=%v want=%v", tc.name, err, tc.wantErr)
				}
				if muts != 0 {
					t.Fatalf("case %s: expected 0 mutations, got %d", tc.name, muts)
				}
			} else {
				if err != nil {
					t.Fatalf("case %s: unexpected err=%v", tc.name, err)
				}
				if !tc.wantDel || muts != 1 {
					t.Fatalf("case %s: expected 1 delete mutation, got %d", tc.name, muts)
				}
			}
		}
	})

	t.Run("corrupted state.git history aborts post-convergence cleanup with 0 live mutations", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "state.git")
		eng, err := gitengine.OpenBare(dir, gitengine.NewMutexLease())
		if err != nil {
			t.Fatal(err)
		}
		dyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), listKinds, newTestHR(nfsSpec, "1", "uid-nfs-corrupt", nil, true))
		muts := 0
		dyn.PrependReactor("patch", "helmreleases", func(_ k8stesting.Action) (bool, runtime.Object, error) { muts++; return false, nil, nil })
		dyn.PrependReactor("delete", "helmreleases", func(_ k8stesting.Action) (bool, runtime.Object, error) { muts++; return false, nil, nil })
		fc := &realUninstallFenceClient{
			fakeFenceClient: newFakeFenceClient(),
			kube:            NewKubeFenceClusterClientWithDynamic(k8sfake.NewSimpleClientset(), dyn, &rest.Config{}),
		}
		mgr := NewManager(ManagerOptions{Engine: eng, FenceClient: fc, SingleNode: true})
		if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
			t.Fatal(err)
		}
		legacyNFS, _ := renderLegacySuspendedHelmReleaseYAML(nfsSpec)
		_, parentRev, err := eng.CommitBundle(ctx, "admin", "127.0.0.1", "system", "seed nfs", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil, []gitengine.BundleOp{
			{Path: BackendGitPath("csi-driver-nfs"), Content: legacyNFS},
		})
		if err != nil {
			t.Fatal(err)
		}
		_, delRev, err := eng.CommitBundle(ctx, "admin", "127.0.0.1", "system", "del nfs", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil, []gitengine.BundleOp{
			{Path: BackendGitPath("csi-driver-nfs"), Delete: true},
		})
		if err != nil {
			t.Fatal(err)
		}
		setFluxRevs(t, dyn, delRev.Id, delRev.Id, delRev.Id)
		objPath := filepath.Join(dir, "objects", parentRev.Id[:2], parentRev.Id[2:])
		if err := os.Remove(objPath); err != nil {
			t.Fatalf("remove parent commit object %s: %v", objPath, err)
		}
		if err := mgr.EnsureStorageInfraSeed(ctx); err == nil {
			t.Fatal("expected error from corrupted state.git parent history")
		}
		if muts != 0 {
			t.Fatalf("expected 0 live mutations on corrupted history, got %d", muts)
		}
	})
}

func TestDrainPoolMovesOutOfInfraAndWaitsForFluxConvergence(t *testing.T) {
	ctx := context.Background()

	upsertFlux := func(t *testing.T, dyn *dynfake.FakeDynamicClient, revID string, suspended bool) {
		t.Helper()
		gitObj := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "source.toolkit.fluxcd.io/v1",
			"kind":       "GitRepository",
			"metadata":   map[string]any{"name": "ark-state-git", "namespace": "flux-system", "generation": int64(1)},
			"spec":       map[string]any{"suspend": false},
			"status": map[string]any{
				"observedGeneration": int64(1),
				"artifact":           map[string]any{"revision": "main@sha1:" + revID},
				"conditions":         []any{map[string]any{"type": "Ready", "status": "True", "observedGeneration": int64(1)}},
			},
		}}
		ksObj := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "kustomize.toolkit.fluxcd.io/v1",
			"kind":       "Kustomization",
			"metadata":   map[string]any{"name": "ark-storage-infra", "namespace": "flux-system", "generation": int64(1)},
			"spec": map[string]any{
				"suspend":   suspended,
				"prune":     true,
				"path":      "./storage/infra",
				"sourceRef": map[string]any{"kind": "GitRepository", "name": "ark-state-git", "namespace": "flux-system"},
			},
			"status": map[string]any{
				"observedGeneration":    int64(1),
				"lastAppliedRevision":   "main@sha1:" + revID,
				"lastAttemptedRevision": "main@sha1:" + revID,
				"conditions":            []any{map[string]any{"type": "Ready", "status": "True", "observedGeneration": int64(1)}},
			},
		}}
		for _, item := range []struct {
			gvr schema.GroupVersionResource
			obj *unstructured.Unstructured
		}{
			{gvr: fluxGitRepositoryGVR, obj: gitObj},
			{gvr: fluxKustomizationGVR, obj: ksObj},
		} {
			if _, err := dyn.Resource(item.gvr).Namespace("flux-system").Get(ctx, item.obj.GetName(), metav1.GetOptions{}); err != nil {
				if _, cErr := dyn.Resource(item.gvr).Namespace("flux-system").Create(ctx, item.obj, metav1.CreateOptions{}); cErr != nil {
					t.Fatal(cErr)
				}
			} else if err := dyn.Tracker().Update(item.gvr, item.obj, "flux-system"); err != nil {
				t.Fatal(err)
			}
		}
	}

	setupReal := func(t *testing.T, postCommit func(context.Context, string, []string), pollTimeout time.Duration) (*Manager, *gitengine.Engine, *k8sfake.Clientset, *dynfake.FakeDynamicClient, string) {
		t.Helper()
		cs, dyn, client, _, _, _ := newFakeAPIServerAndClient(t, flowcontrolv1.PriorityLevelEnablementLimited, "ark-pvc-create", defaultSubjects(), []string{"*"}, func(int) string { return standardHealthyMetrics() })
		eng, err := gitengine.NewMemory(gitengine.NewMutexLease())
		if err != nil {
			t.Fatal(err)
		}
		mgr := NewManager(ManagerOptions{
			Engine:          eng,
			FenceClient:     client,
			PostCommit:      postCommit,
			PollTimeout:     pollTimeout,
			LiveSCWaitLimit: 20 * time.Millisecond,
		})
		if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := mgr.CreateStoragePool(ctx, "admin", "10.0.0.1", &arkv1.CreateStoragePoolRequest{
			Name:        "nfs-nas",
			BackendKind: arkv1.StorageBackendKind_STORAGE_BACKEND_KIND_NFS,
			Nfs:         &arkv1.NfsPoolConfig{Server: "192.168.200.10", Share: "/exports"},
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := cs.StorageV1().StorageClasses().Create(ctx, &storagev1.StorageClass{
			ObjectMeta: metav1.ObjectMeta{
				Name:        "nfs-nas",
				Labels:      map[string]string{LabelManagedByArk: "true"},
				Annotations: map[string]string{AnnotationStorageBackend: "csi-driver-nfs", AnnotationFluxPrune: "disabled"},
			},
			Provisioner: "nfs.csi.k8s.io",
		}, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
		if err := mgr.ReconcileOrphanPoolCreateFences(ctx); err != nil {
			t.Fatal(err)
		}
		preDrainRev, err := eng.HeadRevision()
		if err != nil {
			t.Fatal(err)
		}
		upsertFlux(t, dyn, preDrainRev, false)
		return mgr, eng, cs, dyn, preDrainRev
	}

	t.Run("moves draining manifest out of infra and holds live SC delete until Flux converges", func(t *testing.T) {
		var engRef *gitengine.Engine
		var csRef *k8sfake.Clientset
		var dynRef *dynfake.FakeDynamicClient
		var drainCommitChecked atomic.Bool
		doneCh := make(chan struct{})
		defer close(doneCh)

		postCommit := func(_ context.Context, revID string, _ []string) {
			if engRef == nil || drainCommitChecked.Load() {
				return
			}
			files, err := engRef.CurrentTreeFiles()
			if err != nil {
				return
			}
			rawDrain, hasDrain := files[DrainingPoolGitPath("nfs-nas")]
			if !hasDrain {
				return
			}
			drainCommitChecked.Store(true)
			if _, stillInfra := files[PoolGitPath("nfs-nas")]; stillInfra {
				t.Errorf("draining pool must be deleted from %s", PoolGitPath("nfs-nas"))
			}
			parsed := parsePoolDoc("nfs-nas", rawDrain)
			if !parsed.Draining || parsed.DefaultPool {
				t.Errorf("unexpected draining doc: %+v", parsed)
			}
			for p, content := range files {
				if strings.HasPrefix(p, StorageInfraPrefix) && strings.Contains(string(content), "ssa: Ignore") {
					t.Errorf("storage/infra manifest %s must not contain ssa: Ignore", p)
				}
			}
			go func() {
				time.Sleep(40 * time.Millisecond)
				select {
				case <-doneCh:
					return
				default:
				}
				if _, err := csRef.StorageV1().StorageClasses().Get(context.Background(), "nfs-nas", metav1.GetOptions{}); err != nil {
					t.Errorf("live StorageClass must not be deleted before ark-storage-infra converges: %v", err)
				}
				upsertFlux(t, dynRef, revID, false)
			}()
		}

		mgr, eng, cs, dyn, _ := setupReal(t, postCommit, 400*time.Millisecond)
		engRef, csRef, dynRef = eng, cs, dyn

		if _, err := mgr.DeleteStoragePool(ctx, "admin", "10.0.0.1", &arkv1.DeleteStoragePoolRequest{Name: "nfs-nas"}); err != nil {
			t.Fatalf("DeleteStoragePool: %v", err)
		}
		if !drainCommitChecked.Load() {
			t.Fatal("expected postCommit drain check to run")
		}
		if _, err := cs.StorageV1().StorageClasses().Get(ctx, "nfs-nas", metav1.GetOptions{}); err == nil {
			t.Fatal("expected live StorageClass deleted after convergence")
		}
		files, _ := eng.CurrentTreeFiles()
		if _, ok := files[DrainingPoolGitPath("nfs-nas")]; ok {
			t.Fatal("expected draining manifest deleted after tombstone commit")
		}
		if _, ok := files[PoolGitPath("nfs-nas")]; ok {
			t.Fatal("expected infra pool manifest deleted after tombstone commit")
		}
		if _, ok := files[TombstoneGitPath("nfs-nas")]; !ok {
			t.Fatal("expected permanent tombstone manifest written")
		}
	})

	t.Run("unconverged or suspended ark-storage-infra times out fail-closed and restores active pool", func(t *testing.T) {
		for _, tc := range []struct {
			name      string
			suspended bool
		}{
			{name: "stale-revision", suspended: false},
			{name: "suspended-kustomization", suspended: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				mgr, eng, cs, dyn, preDrainRev := setupReal(t, nil, 120*time.Millisecond)
				upsertFlux(t, dyn, preDrainRev, tc.suspended)

				_, err := mgr.DeleteStoragePool(ctx, "admin", "10.0.0.1", &arkv1.DeleteStoragePoolRequest{Name: "nfs-nas"})
				if !errors.Is(err, ErrAPIServerFencePropagation) {
					t.Fatalf("expected ErrAPIServerFencePropagation, got %v", err)
				}
				if _, gErr := cs.StorageV1().StorageClasses().Get(ctx, "nfs-nas", metav1.GetOptions{}); gErr != nil {
					t.Fatalf("live StorageClass must remain intact on convergence failure: %v", gErr)
				}
				files, _ := eng.CurrentTreeFiles()
				if _, ok := files[DrainingPoolGitPath("nfs-nas")]; ok {
					t.Fatal("expected draining manifest removed after abort")
				}
				restoredRaw, ok := files[PoolGitPath("nfs-nas")]
				if !ok {
					t.Fatal("expected active pool manifest restored to storage/infra/pools")
				}
				restored := parsePoolDoc("nfs-nas", restoredRaw)
				if restored.Draining {
					t.Fatal("expected restored pool draining=false")
				}
				if !strings.Contains(string(restoredRaw), "ssa: Override") {
					t.Fatalf("expected restored pool ssa: Override, got:\n%s", string(restoredRaw))
				}
				if _, fErr := cs.AdmissionregistrationV1().ValidatingAdmissionPolicies().Get(ctx, PoolFenceName("nfs-nas"), metav1.GetOptions{}); fErr == nil {
					t.Fatal("expected temporary fence deleted after abort")
				}
			})
		}
	})

	t.Run("fence lost during Flux convergence wait aborts before live StorageClass delete", func(t *testing.T) {
		var csRef *k8sfake.Clientset
		var dynRef *dynfake.FakeDynamicClient
		var engRef *gitengine.Engine
		var injected atomic.Bool

		postCommit := func(_ context.Context, revID string, _ []string) {
			if engRef == nil || injected.Load() {
				return
			}
			files, _ := engRef.CurrentTreeFiles()
			if _, hasDrain := files[DrainingPoolGitPath("nfs-nas")]; !hasDrain {
				return
			}
			injected.Store(true)
			go func() {
				time.Sleep(30 * time.Millisecond)
				_ = csRef.AdmissionregistrationV1().ValidatingAdmissionPolicies().Delete(context.Background(), PoolFenceName("nfs-nas"), metav1.DeleteOptions{})
				upsertFlux(t, dynRef, revID, false)
			}()
		}

		mgr, eng, cs, dyn, _ := setupReal(t, postCommit, 400*time.Millisecond)
		engRef, csRef, dynRef = eng, cs, dyn

		_, err := mgr.DeleteStoragePool(ctx, "admin", "10.0.0.1", &arkv1.DeleteStoragePoolRequest{Name: "nfs-nas"})
		if !errors.Is(err, ErrAPIServerFencePropagation) {
			t.Fatalf("expected ErrAPIServerFencePropagation when fence lost during convergence wait, got %v", err)
		}
		if _, gErr := cs.StorageV1().StorageClasses().Get(ctx, "nfs-nas", metav1.GetOptions{}); gErr != nil {
			t.Fatalf("live StorageClass must survive when fence lost: %v", gErr)
		}
		files, _ := eng.CurrentTreeFiles()
		if _, ok := files[DrainingPoolGitPath("nfs-nas")]; ok {
			t.Fatal("expected draining manifest deleted after abort")
		}
		if raw, ok := files[PoolGitPath("nfs-nas")]; !ok || parsePoolDoc("nfs-nas", raw).Draining {
			t.Fatal("expected active pool restored after abort")
		}
	})

	t.Run("EnsureStorageInfraSeed migrates legacy draining pool and drops tombstoned duplicate", func(t *testing.T) {
		eng, err := gitengine.NewMemory(gitengine.NewMutexLease())
		if err != nil {
			t.Fatal(err)
		}
		fc := newFakeFenceClient()
		mgr := NewManager(ManagerOptions{Engine: eng, FenceClient: fc, SingleNode: true})
		if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
			t.Fatal(err)
		}
		legacyDrain, _ := RenderStorageClassYAML("legacy-drain", "nfs.csi.k8s.io", "csi-driver-nfs", "Delete", "WaitForFirstConsumer", false, true, map[string]string{"server": "192.168.200.10", "share": "/d"}, nil)
		legacyTomb, _ := RenderStorageClassYAML("legacy-tomb", "nfs.csi.k8s.io", "csi-driver-nfs", "Delete", "WaitForFirstConsumer", false, true, map[string]string{"server": "192.168.200.10", "share": "/t"}, nil)
		tombYAML, _ := RenderTombstoneYAML("legacy-tomb")
		if _, _, err := eng.CommitBundle(ctx, "admin", "127.0.0.1", "system", "seed legacy draining", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil, []gitengine.BundleOp{
			{Path: PoolGitPath("legacy-drain"), Content: legacyDrain},
			{Path: PoolGitPath("legacy-tomb"), Content: legacyTomb},
			{Path: TombstoneGitPath("legacy-tomb"), Content: tombYAML},
		}); err != nil {
			t.Fatal(err)
		}
		if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
			t.Fatal(err)
		}
		files, _ := eng.CurrentTreeFiles()
		if _, ok := files[PoolGitPath("legacy-drain")]; ok {
			t.Fatal("expected legacy-drain removed from storage/infra/pools")
		}
		if _, ok := files[DrainingPoolGitPath("legacy-drain")]; !ok {
			t.Fatal("expected legacy-drain migrated to storage/draining")
		}
		if _, ok := files[PoolGitPath("legacy-tomb")]; ok {
			t.Fatal("expected legacy-tomb removed from storage/infra/pools")
		}
		if _, ok := files[DrainingPoolGitPath("legacy-tomb")]; ok {
			t.Fatal("expected legacy-tomb dropped instead of migrating alongside tombstone")
		}
	})

	t.Run("all lifecycle guards respect storage/draining path", func(t *testing.T) {
		eng, err := gitengine.NewMemory(gitengine.NewMutexLease())
		if err != nil {
			t.Fatal(err)
		}
		fc := newFakeFenceClient()
		fc.tokenPodByToken["tok-n1"] = VerifiedProbePod{PodName: "probe-n1", PodUID: "pod-n1", PodIP: "10.244.0.11", NodeName: "n1"}
		nowTS := timestamppb.New(time.Now().UTC())
		osDisk := &arkv1.NodeDisk{NodeName: "n1", DevPath: "/dev/sda", StableId: "/dev/disk/by-id/scsi-0QEMU_HARDDISK_OS", Serial: "OS", SizeBytes: 32 * diskprobe.MinHCIDiskBytes, Classification: arkv1.DiskClassification_DISK_CLASSIFICATION_OS_PROTECTED, ObservedAt: nowTS}
		freeDisk := &arkv1.NodeDisk{NodeName: "n1", DevPath: "/dev/sdb", StableId: "/dev/disk/by-id/wwn-0x5000c500a1b2c3d9", Wwn: "naa.5000c500a1b2c3d9", Serial: "FREE9", SizeBytes: 10 * diskprobe.MinHCIDiskBytes, Classification: arkv1.DiskClassification_DISK_CLASSIFICATION_FREE_RAW, ObservedAt: nowTS}
		probe := &fakeProbeClient{disks: map[string][]*arkv1.NodeDisk{"n1": {osDisk, freeDisk}}}
		mgr := NewManager(ManagerOptions{Engine: eng, FenceClient: fc, ProbeClient: probe, TalosClient: &fakeTalosClient{configured: true}, SingleNode: true})
		if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := mgr.ReportNodeDisks(ctx, "tok-n1", "sha", 8444, &arkv1.ReportNodeDisksRequest{
			NodeName: "n1", ReportGeneration: 1, ObservedAt: nowTS, Disks: probe.disks["n1"],
		}); err != nil {
			t.Fatal(err)
		}
		drainSC, _ := RenderStorageClassYAML("nfs-drain", "nfs.csi.k8s.io", "csi-driver-nfs", "Delete", "WaitForFirstConsumer", false, true, map[string]string{"server": "192.168.200.10", "share": "/exports"}, nil)
		alphaDrain, _ := RenderStorageClassYAML("aaa-drain", "nfs.csi.k8s.io", "csi-driver-nfs", "Delete", "WaitForFirstConsumer", true, true, map[string]string{"server": "192.168.200.10", "share": "/alpha"}, nil)
		if _, _, err := eng.CommitBundle(ctx, "admin", "127.0.0.1", "system", "commit draining pool", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil, []gitengine.BundleOp{
			{Path: DrainingPoolGitPath("nfs-drain"), Content: drainSC},
			{Path: DrainingPoolGitPath("aaa-drain"), Content: alphaDrain},
		}); err != nil {
			t.Fatal(err)
		}

		if _, err := mgr.CreateStoragePool(ctx, "admin", "10.0.0.1", &arkv1.CreateStoragePoolRequest{
			Name: "nfs-drain", BackendKind: arkv1.StorageBackendKind_STORAGE_BACKEND_KIND_NFS,
			Nfs: &arkv1.NfsPoolConfig{Server: "192.168.200.10", Share: "/exports"},
		}); !errors.Is(err, ErrPoolAlreadyExists) {
			t.Fatalf("CreateStoragePool: got %v, want ErrPoolAlreadyExists", err)
		}
		if _, err := mgr.UpdateStoragePool(ctx, "admin", "10.0.0.1", &arkv1.UpdateStoragePoolRequest{
			Name: "nfs-drain",
			Nfs:  &arkv1.NfsPoolConfig{Server: "192.168.200.11", Share: "/exports"},
		}); !errors.Is(err, ErrPoolHasActivePVCs) {
			t.Fatalf("UpdateStoragePool: got %v, want ErrPoolHasActivePVCs", err)
		}
		if _, err := mgr.SetDefaultStoragePool(ctx, "admin", "10.0.0.1", &arkv1.SetDefaultStoragePoolRequest{Name: "nfs-drain"}); !errors.Is(err, ErrPoolHasActivePVCs) {
			t.Fatalf("SetDefaultStoragePool: got %v, want ErrPoolHasActivePVCs", err)
		}
		if _, err := mgr.DeleteStoragePool(ctx, "admin", "10.0.0.1", &arkv1.DeleteStoragePoolRequest{Name: "nfs-drain"}); !errors.Is(err, ErrPoolHasActivePVCs) {
			t.Fatalf("DeleteStoragePool: got %v, want ErrPoolHasActivePVCs", err)
		}
		if _, err := mgr.ProvisionNodeDisk(ctx, "admin", "10.0.0.1", &arkv1.ProvisionNodeDiskRequest{
			NodeName: "n1", StableId: freeDisk.StableId, ExpectedSizeBytes: freeDisk.SizeBytes,
			Target: arkv1.HciProvisionTarget_HCI_PROVISION_TARGET_LOCAL_PATH, PoolName: "nfs-drain",
		}); !errors.Is(err, ErrPoolHasActivePVCs) {
			t.Fatalf("ProvisionNodeDisk: got %v, want ErrPoolHasActivePVCs", err)
		}
		if _, err := mgr.SetStorageBackendEnabled(ctx, "admin", "10.0.0.1", &arkv1.SetStorageBackendEnabledRequest{
			BackendId: "csi-driver-nfs", Enabled: false,
		}); !errors.Is(err, ErrBackendHasActivePools) {
			t.Fatalf("SetStorageBackendEnabled(false): got %v, want ErrBackendHasActivePools", err)
		}
		files, _ := eng.CurrentTreeFiles()
		if found, err := ValidatePoolInGitFiles("nfs-drain", files); !found || !errors.Is(err, ErrPoolHasActivePVCs) {
			t.Fatalf("ValidatePoolInGitFiles: found=%v err=%v", found, err)
		}
		delete(files, PoolGitPath("local-path"))
		if def := DefaultPoolFromFiles(files, nil); def != "local-path" {
			t.Fatalf("DefaultPoolFromFiles must skip draining aaa-drain, got %q", def)
		}
		nfsSpec, _ := BackendSpecByID("csi-driver-nfs")
		if claimed, err := mgr.findPVCClaimingBackend(ctx, []PVCStatusSummary{{Namespace: "default", Name: "p1", StorageClassName: "nfs-drain"}}, files, nfsSpec, map[string]liveSCLookupResult{}); err != nil || claimed == nil {
			t.Fatalf("findPVCClaimingBackend: claimed=%v err=%v", claimed, err)
		}
	})
}

type countingLeaseHook struct {
	inner      gitengine.Lease
	calls      int
	onAcquire  func(call int)
	acquireErr func(call int) error
}

func (l *countingLeaseHook) Acquire(ctx context.Context) error {
	l.calls++
	if l.acquireErr != nil {
		if err := l.acquireErr(l.calls); err != nil {
			return err
		}
	}
	if l.onAcquire != nil {
		l.onAcquire(l.calls)
	}
	return l.inner.Acquire(ctx)
}

func (l *countingLeaseHook) Release(ctx context.Context) error {
	return l.inner.Release(ctx)
}

func TestDrainPoolR2SafetyAndConflictGuards(t *testing.T) {
	ctx := context.Background()

	upsertFlux := func(t *testing.T, dyn *dynfake.FakeDynamicClient, revID string) {
		t.Helper()
		gitObj := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "source.toolkit.fluxcd.io/v1",
			"kind":       "GitRepository",
			"metadata":   map[string]any{"name": "ark-state-git", "namespace": "flux-system", "generation": int64(1)},
			"spec":       map[string]any{"suspend": false},
			"status": map[string]any{
				"observedGeneration": int64(1),
				"artifact":           map[string]any{"revision": "main@sha1:" + revID},
				"conditions":         []any{map[string]any{"type": "Ready", "status": "True", "observedGeneration": int64(1)}},
			},
		}}
		ksObj := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "kustomize.toolkit.fluxcd.io/v1",
			"kind":       "Kustomization",
			"metadata":   map[string]any{"name": "ark-storage-infra", "namespace": "flux-system", "generation": int64(1)},
			"spec": map[string]any{
				"suspend":   false,
				"prune":     true,
				"path":      "./storage/infra",
				"sourceRef": map[string]any{"kind": "GitRepository", "name": "ark-state-git", "namespace": "flux-system"},
			},
			"status": map[string]any{
				"observedGeneration":    int64(1),
				"lastAppliedRevision":   "main@sha1:" + revID,
				"lastAttemptedRevision": "main@sha1:" + revID,
				"conditions":            []any{map[string]any{"type": "Ready", "status": "True", "observedGeneration": int64(1)}},
			},
		}}
		for _, item := range []struct {
			gvr schema.GroupVersionResource
			obj *unstructured.Unstructured
		}{
			{gvr: fluxGitRepositoryGVR, obj: gitObj},
			{gvr: fluxKustomizationGVR, obj: ksObj},
		} {
			if _, err := dyn.Resource(item.gvr).Namespace("flux-system").Get(ctx, item.obj.GetName(), metav1.GetOptions{}); err != nil {
				if _, cErr := dyn.Resource(item.gvr).Namespace("flux-system").Create(ctx, item.obj, metav1.CreateOptions{}); cErr != nil {
					t.Fatal(cErr)
				}
			} else if err := dyn.Tracker().Update(item.gvr, item.obj, "flux-system"); err != nil {
				t.Fatal(err)
			}
		}
	}

	setupFluxDelete := func(t *testing.T, lease gitengine.Lease, postCommit func(context.Context, string, []string), pruneVal *string) (*Manager, *gitengine.Engine, *k8sfake.Clientset, *dynfake.FakeDynamicClient) {
		t.Helper()
		cs, dyn, client, _, _, _ := newFakeAPIServerAndClient(t, flowcontrolv1.PriorityLevelEnablementLimited, "ark-pvc-create", defaultSubjects(), []string{"*"}, func(int) string { return standardHealthyMetrics() })
		eng, err := gitengine.NewMemory(lease)
		if err != nil {
			t.Fatal(err)
		}
		mgr := NewManager(ManagerOptions{
			Engine:          eng,
			FenceClient:     client,
			PostCommit:      postCommit,
			PollTimeout:     400 * time.Millisecond,
			LiveSCWaitLimit: 20 * time.Millisecond,
		})
		if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := mgr.CreateStoragePool(ctx, "admin", "10.0.0.1", &arkv1.CreateStoragePoolRequest{
			Name:        "nfs-nas",
			BackendKind: arkv1.StorageBackendKind_STORAGE_BACKEND_KIND_NFS,
			Nfs:         &arkv1.NfsPoolConfig{Server: "192.168.200.10", Share: "/exports"},
		}); err != nil {
			t.Fatal(err)
		}
		anns := map[string]string{AnnotationStorageBackend: "csi-driver-nfs"}
		if pruneVal != nil {
			anns[AnnotationFluxPrune] = *pruneVal
		}
		if _, err := cs.StorageV1().StorageClasses().Create(ctx, &storagev1.StorageClass{
			ObjectMeta:  metav1.ObjectMeta{Name: "nfs-nas", Labels: map[string]string{LabelManagedByArk: "true"}, Annotations: anns},
			Provisioner: "nfs.csi.k8s.io",
		}, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
		if err := mgr.ReconcileOrphanPoolCreateFences(ctx); err != nil {
			t.Fatal(err)
		}
		preDrainRev, err := eng.HeadRevision()
		if err != nil {
			t.Fatal(err)
		}
		upsertFlux(t, dyn, preDrainRev)
		return mgr, eng, cs, dyn
	}

	strPtr := func(s string) *string { return &s }

	captureFenceUIDs := func(cs *k8sfake.Clientset, poolName string) (func(t *testing.T)) {
		fenceName := PoolFenceName(poolName)
		var policyUID, bindingUID types.UID
		var seq atomic.Uint64
		cs.PrependReactor("create", "*", func(action k8stesting.Action) (bool, runtime.Object, error) {
			res := action.GetResource().Resource
			if res != "validatingadmissionpolicies" && res != "validatingadmissionpolicybindings" {
				return false, nil, nil
			}
			ca, ok := action.(k8stesting.CreateAction)
			if !ok {
				return false, nil, nil
			}
			metaObj, ok := ca.GetObject().(metav1.Object)
			if !ok || metaObj.GetName() != fenceName {
				return false, nil, nil
			}
			if metaObj.GetUID() == "" {
				metaObj.SetUID(types.UID(fmt.Sprintf("captured-%s-%d", res, seq.Add(1))))
			}
			if res == "validatingadmissionpolicies" {
				policyUID = metaObj.GetUID()
			} else {
				bindingUID = metaObj.GetUID()
			}
			return false, nil, nil
		})
		return func(t *testing.T) {
			t.Helper()
			for _, act := range cs.Actions() {
				res := act.GetResource().Resource
				if (res == "validatingadmissionpolicies" || res == "validatingadmissionpolicybindings") && act.GetVerb() == "delete" {
					t.Fatalf("unexpected fence delete action on %s", res)
				}
			}
			if policyUID == "" || bindingUID == "" {
				t.Fatalf("expected created fence UIDs recorded, policy=%q binding=%q", policyUID, bindingUID)
			}
			vap, pErr := cs.AdmissionregistrationV1().ValidatingAdmissionPolicies().Get(ctx, fenceName, metav1.GetOptions{})
			if pErr != nil || vap.UID != policyUID {
				t.Fatalf("expected fence policy UID %q preserved, got err=%v uid=%q", policyUID, pErr, vap.UID)
			}
			bind, bErr := cs.AdmissionregistrationV1().ValidatingAdmissionPolicyBindings().Get(ctx, fenceName, metav1.GetOptions{})
			if bErr != nil || bind.UID != bindingUID {
				t.Fatalf("expected fence binding UID %q preserved, got err=%v uid=%q", bindingUID, bErr, bind.UID)
			}
		}
	}

	t.Run("prune annotation removed or replaced while waiting for drain lease aborts with zero Git change", func(t *testing.T) {
		cases := []struct {
			name    string
			mutate  func(t *testing.T, cs *k8sfake.Clientset)
			wantErr error
		}{
			{
				name: "removed",
				mutate: func(t *testing.T, cs *k8sfake.Clientset) {
					sc, err := cs.StorageV1().StorageClasses().Get(ctx, "nfs-nas", metav1.GetOptions{})
					if err != nil {
						t.Errorf("get StorageClass: %v", err)
						return
					}
					delete(sc.Annotations, AnnotationFluxPrune)
					if _, err := cs.StorageV1().StorageClasses().Update(ctx, sc, metav1.UpdateOptions{}); err != nil {
						t.Errorf("update StorageClass: %v", err)
					}
				},
				wantErr: ErrBackendNotReady,
			},
			{
				name: "whitespace-padded",
				mutate: func(t *testing.T, cs *k8sfake.Clientset) {
					sc, err := cs.StorageV1().StorageClasses().Get(ctx, "nfs-nas", metav1.GetOptions{})
					if err != nil {
						t.Errorf("get StorageClass: %v", err)
						return
					}
					sc.Annotations[AnnotationFluxPrune] = " disabled"
					if _, err := cs.StorageV1().StorageClasses().Update(ctx, sc, metav1.UpdateOptions{}); err != nil {
						t.Errorf("update StorageClass: %v", err)
					}
				},
				wantErr: ErrBackendNotReady,
			},
			{
				name: "uid-replaced",
				mutate: func(t *testing.T, cs *k8sfake.Clientset) {
					if err := cs.StorageV1().StorageClasses().Delete(ctx, "nfs-nas", metav1.DeleteOptions{}); err != nil {
						t.Errorf("delete StorageClass: %v", err)
						return
					}
					if _, err := cs.StorageV1().StorageClasses().Create(ctx, &storagev1.StorageClass{
						ObjectMeta: metav1.ObjectMeta{
							Name:        "nfs-nas",
							UID:         "sc-uid-replaced-in-lease",
							Labels:      map[string]string{LabelManagedByArk: "true"},
							Annotations: map[string]string{AnnotationStorageBackend: "csi-driver-nfs", AnnotationFluxPrune: "disabled"},
						},
						Provisioner: "nfs.csi.k8s.io",
					}, metav1.CreateOptions{}); err != nil {
						t.Errorf("recreate StorageClass: %v", err)
					}
				},
				wantErr: ErrAPIServerFencePropagation,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				lease := &countingLeaseHook{inner: gitengine.NewMutexLease()}
				mgr, eng, cs, _ := setupFluxDelete(t, lease, nil, strPtr("disabled"))
				beforeHead, err := eng.HeadRevision()
				if err != nil {
					t.Fatal(err)
				}
				lease.calls = 0
				lease.onAcquire = func(call int) {
					if call != 1 {
						return
					}
					lease.onAcquire = nil
					tc.mutate(t, cs)
				}
				if _, err := mgr.DeleteStoragePool(ctx, "admin", "10.0.0.1", &arkv1.DeleteStoragePoolRequest{Name: "nfs-nas"}); !errors.Is(err, tc.wantErr) {
					t.Fatalf("expected %v, got %v", tc.wantErr, err)
				}
				afterHead, err := eng.HeadRevision()
				if err != nil {
					t.Fatal(err)
				}
				if afterHead != beforeHead {
					t.Fatalf("expected zero Git commits on lease recheck failure, head %s != %s", afterHead, beforeHead)
				}
				files, _ := eng.CurrentTreeFiles()
				if _, ok := files[PoolGitPath("nfs-nas")]; !ok {
					t.Fatal("expected PoolGitPath intact")
				}
				if _, ok := files[DrainingPoolGitPath("nfs-nas")]; ok {
					t.Fatal("expected DrainingPoolGitPath absent")
				}
				fences, fErr := cs.AdmissionregistrationV1().ValidatingAdmissionPolicies().List(ctx, metav1.ListOptions{LabelSelector: LabelPoolFence})
				if fErr != nil || len(fences.Items) != 0 {
					t.Fatalf("expected zero fences, got count=%d err=%v", len(fences.Items), fErr)
				}
			})
		}
	})

	t.Run("DeleteStoragePool requires exact prune disabled annotation without trimming", func(t *testing.T) {
		rejectCases := []struct {
			name     string
			pruneVal *string
		}{
			{name: "missing", pruneVal: nil},
			{name: "leading-space", pruneVal: strPtr(" disabled")},
			{name: "trailing-space", pruneVal: strPtr("disabled ")},
			{name: "leading-tab", pruneVal: strPtr("\tdisabled")},
			{name: "trailing-newline", pruneVal: strPtr("disabled\n")},
		}
		for _, tc := range rejectCases {
			t.Run(tc.name, func(t *testing.T) {
				mgr, eng, cs, _ := setupFluxDelete(t, gitengine.NewMutexLease(), nil, tc.pruneVal)
				_, err := mgr.DeleteStoragePool(ctx, "admin", "10.0.0.1", &arkv1.DeleteStoragePoolRequest{Name: "nfs-nas"})
				if !errors.Is(err, ErrBackendNotReady) {
					t.Fatalf("expected ErrBackendNotReady, got %v", err)
				}
				files, _ := eng.CurrentTreeFiles()
				if _, ok := files[PoolGitPath("nfs-nas")]; !ok {
					t.Fatal("expected PoolGitPath preserved when prune protection missing or padded")
				}
				if _, ok := files[DrainingPoolGitPath("nfs-nas")]; ok {
					t.Fatal("expected DrainingPoolGitPath absent when prune protection missing or padded")
				}
				if _, gErr := cs.StorageV1().StorageClasses().Get(ctx, "nfs-nas", metav1.GetOptions{}); gErr != nil {
					t.Fatalf("expected live StorageClass intact: %v", gErr)
				}
				fences, fErr := cs.AdmissionregistrationV1().ValidatingAdmissionPolicies().List(ctx, metav1.ListOptions{LabelSelector: LabelPoolFence})
				if fErr != nil || len(fences.Items) != 0 {
					t.Fatalf("expected zero fences, got count=%d err=%v", len(fences.Items), fErr)
				}
			})
		}

		t.Run("case-insensitive DISABLED accepted", func(t *testing.T) {
			var dynRef *dynfake.FakeDynamicClient
			var engRef *gitengine.Engine
			var converged atomic.Bool
			postCommit := func(_ context.Context, revID string, _ []string) {
				if engRef == nil || converged.Load() {
					return
				}
				files, _ := engRef.CurrentTreeFiles()
				if _, ok := files[DrainingPoolGitPath("nfs-nas")]; !ok {
					return
				}
				converged.Store(true)
				upsertFlux(t, dynRef, revID)
			}
			mgr, eng, cs, dyn := setupFluxDelete(t, gitengine.NewMutexLease(), postCommit, strPtr("DISABLED"))
			engRef, dynRef = eng, dyn
			if _, err := mgr.DeleteStoragePool(ctx, "admin", "10.0.0.1", &arkv1.DeleteStoragePoolRequest{Name: "nfs-nas"}); err != nil {
				t.Fatalf("expected DISABLED to pass prune check, got %v", err)
			}
			if _, gErr := cs.StorageV1().StorageClasses().Get(ctx, "nfs-nas", metav1.GetOptions{}); gErr == nil {
				t.Fatal("expected live StorageClass deleted")
			}
		})
	})

	t.Run("EnsureStorageInfraSeed legacy draining checks prune protection without trimming", func(t *testing.T) {
		cases := []struct {
			name     string
			pruneVal *string
			wantErr  error
		}{
			{name: "missing", pruneVal: nil, wantErr: ErrBackendNotReady},
			{name: "leading-space", pruneVal: strPtr(" disabled"), wantErr: ErrBackendNotReady},
			{name: "trailing-space", pruneVal: strPtr("disabled "), wantErr: ErrBackendNotReady},
			{name: "lowercase-disabled", pruneVal: strPtr("disabled"), wantErr: nil},
			{name: "uppercase-DISABLED", pruneVal: strPtr("DISABLED"), wantErr: nil},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				eng, err := gitengine.NewMemory(gitengine.NewMutexLease())
				if err != nil {
					t.Fatal(err)
				}
				fc := newFakeFenceClient()
				anns := map[string]string{AnnotationStorageBackend: "csi-driver-nfs"}
				if tc.pruneVal != nil {
					anns[AnnotationFluxPrune] = *tc.pruneVal
				}
				fc.liveSCs["legacy-drain"] = &StorageClassSummary{
					Name: "legacy-drain", UID: "sc-uid-legacy", ResourceVersion: "1",
					Provisioner: "nfs.csi.k8s.io", Labels: map[string]string{LabelManagedByArk: "true"}, Annotations: anns,
				}
				mgr := NewManager(ManagerOptions{Engine: eng, FenceClient: fc, SingleNode: true})
				if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
					t.Fatal(err)
				}
				legacyDrain, _ := RenderStorageClassYAML("legacy-drain", "nfs.csi.k8s.io", "csi-driver-nfs", "Delete", "WaitForFirstConsumer", false, true, map[string]string{"server": "192.168.200.10", "share": "/d"}, nil)
				if _, _, err := eng.CommitBundle(ctx, "admin", "127.0.0.1", "system", "seed legacy", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil, []gitengine.BundleOp{
					{Path: PoolGitPath("legacy-drain"), Content: legacyDrain},
				}); err != nil {
					t.Fatal(err)
				}
				err = mgr.EnsureStorageInfraSeed(ctx)
				if tc.wantErr != nil {
					if !errors.Is(err, tc.wantErr) {
						t.Fatalf("expected %v, got %v", tc.wantErr, err)
					}
					files, _ := eng.CurrentTreeFiles()
					if raw, ok := files[PoolGitPath("legacy-drain")]; !ok || !bytes.Equal(raw, legacyDrain) {
						t.Fatal("expected legacy draining manifest preserved when prune unprotected")
					}
					if _, ok := files[DrainingPoolGitPath("legacy-drain")]; ok {
						t.Fatal("expected DrainingPoolGitPath absent when prune unprotected")
					}
					return
				}
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				files, _ := eng.CurrentTreeFiles()
				if _, ok := files[PoolGitPath("legacy-drain")]; ok {
					t.Fatal("expected legacy draining removed from infra")
				}
				if _, ok := files[DrainingPoolGitPath("legacy-drain")]; !ok {
					t.Fatal("expected legacy draining migrated to storage/draining")
				}
			})
		}
	})

	t.Run("restored active default pool during convergence wait preserves both paths", func(t *testing.T) {
		var engRef *gitengine.Engine
		var injected atomic.Bool
		restoredDefault, _ := RenderStorageClassYAML("nfs-nas", "nfs.csi.k8s.io", "csi-driver-nfs", "Delete", "WaitForFirstConsumer", true, false, map[string]string{"server": "192.168.200.20", "share": "/restored"}, nil)
		var origDraining []byte

		postCommit := func(_ context.Context, _ string, _ []string) {
			if engRef == nil || injected.Load() {
				return
			}
			files, _ := engRef.CurrentTreeFiles()
			raw, ok := files[DrainingPoolGitPath("nfs-nas")]
			if !ok {
				return
			}
			injected.Store(true)
			origDraining = append([]byte(nil), raw...)
			_, _, err := engRef.CommitBundle(context.Background(), "other", "10.0.0.2", "system", "restore default nfs-nas", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil, []gitengine.BundleOp{
				{Path: PoolGitPath("nfs-nas"), Content: restoredDefault},
			})
			if err != nil {
				t.Errorf("inject restored default pool: %v", err)
			}
		}

		mgr, eng, cs, _ := setupFluxDelete(t, gitengine.NewMutexLease(), postCommit, strPtr("disabled"))
		engRef = eng
		cs.ClearActions()
		assertFencePreserved := captureFenceUIDs(cs, "nfs-nas")
		_, err := mgr.DeleteStoragePool(ctx, "admin", "10.0.0.1", &arkv1.DeleteStoragePoolRequest{Name: "nfs-nas"})
		if !errors.Is(err, ErrPoolAlreadyExists) {
			t.Fatalf("expected ErrPoolAlreadyExists, got %v", err)
		}
		files, _ := eng.CurrentTreeFiles()
		if raw, ok := files[PoolGitPath("nfs-nas")]; !ok || !bytes.Equal(raw, restoredDefault) {
			t.Fatalf("expected restored default PoolGitPath preserved verbatim, got exists=%v raw=%s", ok, string(raw))
		}
		if raw, ok := files[DrainingPoolGitPath("nfs-nas")]; !ok || !bytes.Equal(raw, origDraining) {
			t.Fatalf("expected draining manifest preserved verbatim, got exists=%v", ok)
		}
		if _, tomb := files[TombstoneGitPath("nfs-nas")]; tomb {
			t.Fatal("expected zero tombstone commit")
		}
		if _, gErr := cs.StorageV1().StorageClasses().Get(ctx, "nfs-nas", metav1.GetOptions{}); gErr != nil {
			t.Fatalf("expected live StorageClass intact: %v", gErr)
		}
		assertFencePreserved(t)
	})

	t.Run("restored active default pool right before tombstone commit preserves both paths", func(t *testing.T) {
		lease := &countingLeaseHook{inner: gitengine.NewMutexLease()}
		var dynRef *dynfake.FakeDynamicClient
		var engRef *gitengine.Engine
		var origDraining []byte
		var converged atomic.Bool
		restoredDefault, _ := RenderStorageClassYAML("nfs-nas", "nfs.csi.k8s.io", "csi-driver-nfs", "Delete", "WaitForFirstConsumer", true, false, map[string]string{"server": "192.168.200.21", "share": "/recreated"}, nil)

		postCommit := func(_ context.Context, revID string, _ []string) {
			if engRef == nil || converged.Load() {
				return
			}
			files, _ := engRef.CurrentTreeFiles()
			raw, ok := files[DrainingPoolGitPath("nfs-nas")]
			if !ok {
				return
			}
			converged.Store(true)
			origDraining = append([]byte(nil), raw...)
			upsertFlux(t, dynRef, revID)
		}

		mgr, eng, cs, dyn := setupFluxDelete(t, lease, postCommit, strPtr("disabled"))
		engRef, dynRef = eng, dyn
		cs.ClearActions()
		assertFencePreserved := captureFenceUIDs(cs, "nfs-nas")
		lease.calls = 0
		lease.onAcquire = func(call int) {
			if call != 2 {
				return
			}
			lease.onAcquire = nil
			_, _, err := engRef.CommitBundle(context.Background(), "other", "10.0.0.2", "system", "restore default before tombstone", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil, []gitengine.BundleOp{
				{Path: PoolGitPath("nfs-nas"), Content: restoredDefault},
			})
			if err != nil {
				t.Errorf("inject restored default pool: %v", err)
			}
		}

		_, err := mgr.DeleteStoragePool(ctx, "admin", "10.0.0.1", &arkv1.DeleteStoragePoolRequest{Name: "nfs-nas"})
		if !errors.Is(err, ErrPoolAlreadyExists) {
			t.Fatalf("expected ErrPoolAlreadyExists, got %v", err)
		}
		files, _ := eng.CurrentTreeFiles()
		if raw, ok := files[PoolGitPath("nfs-nas")]; !ok || !bytes.Equal(raw, restoredDefault) {
			t.Fatalf("expected restored default PoolGitPath preserved verbatim, got exists=%v", ok)
		}
		if raw, ok := files[DrainingPoolGitPath("nfs-nas")]; !ok || !bytes.Equal(raw, origDraining) {
			t.Fatalf("expected DrainingPoolGitPath preserved verbatim, got exists=%v", ok)
		}
		if _, tomb := files[TombstoneGitPath("nfs-nas")]; tomb {
			t.Fatal("expected zero tombstone commit")
		}
		assertFencePreserved(t)
	})

	t.Run("concurrent draining manifest edit blocks both abort overwrite and tombstone delete", func(t *testing.T) {
		t.Run("during convergence wait", func(t *testing.T) {
			var engRef *gitengine.Engine
			var injected atomic.Bool
			modifiedDrain, _ := RenderStorageClassYAML("nfs-nas", "nfs.csi.k8s.io", "csi-driver-nfs", "Delete", "WaitForFirstConsumer", false, true, map[string]string{"server": "192.168.200.99", "share": "/modified"}, nil)

			postCommit := func(_ context.Context, _ string, _ []string) {
				if engRef == nil || injected.Load() {
					return
				}
				files, _ := engRef.CurrentTreeFiles()
				if _, ok := files[DrainingPoolGitPath("nfs-nas")]; !ok {
					return
				}
				injected.Store(true)
				_, _, err := engRef.CommitBundle(context.Background(), "other", "10.0.0.2", "system", "edit draining", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil, []gitengine.BundleOp{
					{Path: DrainingPoolGitPath("nfs-nas"), Content: modifiedDrain},
				})
				if err != nil {
					t.Errorf("inject draining edit: %v", err)
				}
			}

			mgr, eng, cs, _ := setupFluxDelete(t, gitengine.NewMutexLease(), postCommit, strPtr("disabled"))
			engRef = eng
			cs.ClearActions()
			assertFencePreserved := captureFenceUIDs(cs, "nfs-nas")
			_, err := mgr.DeleteStoragePool(ctx, "admin", "10.0.0.1", &arkv1.DeleteStoragePoolRequest{Name: "nfs-nas"})
			if !errors.Is(err, ErrPoolAlreadyExists) {
				t.Fatalf("expected ErrPoolAlreadyExists, got %v", err)
			}
			files, _ := eng.CurrentTreeFiles()
			if raw, ok := files[DrainingPoolGitPath("nfs-nas")]; !ok || !bytes.Equal(raw, modifiedDrain) {
				t.Fatalf("expected modified draining manifest preserved verbatim, got exists=%v", ok)
			}
			if _, ok := files[PoolGitPath("nfs-nas")]; ok {
				t.Fatal("expected PoolGitPath not restored when draining manifest changed")
			}
			if _, tomb := files[TombstoneGitPath("nfs-nas")]; tomb {
				t.Fatal("expected zero tombstone commit")
			}
			if _, gErr := cs.StorageV1().StorageClasses().Get(ctx, "nfs-nas", metav1.GetOptions{}); gErr != nil {
				t.Fatalf("expected live StorageClass intact: %v", gErr)
			}
			assertFencePreserved(t)
		})

		t.Run("right before tombstone commit", func(t *testing.T) {
			lease := &countingLeaseHook{inner: gitengine.NewMutexLease()}
			var dynRef *dynfake.FakeDynamicClient
			var engRef *gitengine.Engine
			var converged atomic.Bool
			modifiedDrain, _ := RenderStorageClassYAML("nfs-nas", "nfs.csi.k8s.io", "csi-driver-nfs", "Delete", "WaitForFirstConsumer", false, true, map[string]string{"server": "192.168.200.98", "share": "/modified-final"}, nil)

			postCommit := func(_ context.Context, revID string, _ []string) {
				if engRef == nil || converged.Load() {
					return
				}
				files, _ := engRef.CurrentTreeFiles()
				if _, ok := files[DrainingPoolGitPath("nfs-nas")]; !ok {
					return
				}
				converged.Store(true)
				upsertFlux(t, dynRef, revID)
			}

			mgr, eng, cs, dyn := setupFluxDelete(t, lease, postCommit, strPtr("disabled"))
			engRef, dynRef = eng, dyn
			cs.ClearActions()
			assertFencePreserved := captureFenceUIDs(cs, "nfs-nas")
			lease.calls = 0
			lease.onAcquire = func(call int) {
				if call != 2 {
					return
				}
				lease.onAcquire = nil
				_, _, err := engRef.CommitBundle(context.Background(), "other", "10.0.0.2", "system", "edit draining before tombstone", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil, []gitengine.BundleOp{
					{Path: DrainingPoolGitPath("nfs-nas"), Content: modifiedDrain},
				})
				if err != nil {
					t.Errorf("inject draining edit: %v", err)
				}
			}

			_, err := mgr.DeleteStoragePool(ctx, "admin", "10.0.0.1", &arkv1.DeleteStoragePoolRequest{Name: "nfs-nas"})
			if !errors.Is(err, ErrPoolAlreadyExists) {
				t.Fatalf("expected ErrPoolAlreadyExists, got %v", err)
			}
			files, _ := eng.CurrentTreeFiles()
			if raw, ok := files[DrainingPoolGitPath("nfs-nas")]; !ok || !bytes.Equal(raw, modifiedDrain) {
				t.Fatalf("expected modified draining manifest preserved verbatim, got exists=%v", ok)
			}
			if _, ok := files[PoolGitPath("nfs-nas")]; ok {
				t.Fatal("expected PoolGitPath not restored when draining manifest changed")
			}
			if _, tomb := files[TombstoneGitPath("nfs-nas")]; tomb {
				t.Fatal("expected zero tombstone commit")
			}
			assertFencePreserved(t)
		})
	})

	t.Run("abort restore Git write or lease failure keeps fence policy and binding UIDs intact", func(t *testing.T) {
		t.Run("git-write-error", func(t *testing.T) {
			var engRef *gitengine.Engine
			var injected atomic.Bool
			writeErr := errors.New("disk full")

			postCommit := func(_ context.Context, _ string, _ []string) {
				if engRef == nil || injected.Load() {
					return
				}
				files, _ := engRef.CurrentTreeFiles()
				if _, ok := files[DrainingPoolGitPath("nfs-nas")]; !ok {
					return
				}
				injected.Store(true)
				engRef.InjectNextCommitError(writeErr)
			}

			mgr, eng, cs, _ := setupFluxDelete(t, gitengine.NewMutexLease(), postCommit, strPtr("disabled"))
			engRef = eng
			cs.ClearActions()
			assertFencePreserved := captureFenceUIDs(cs, "nfs-nas")
			_, err := mgr.DeleteStoragePool(ctx, "admin", "10.0.0.1", &arkv1.DeleteStoragePoolRequest{Name: "nfs-nas"})
			if !errors.Is(err, ErrAPIServerFencePropagation) || !errors.Is(err, writeErr) {
				t.Fatalf("expected ErrAPIServerFencePropagation and writeErr, got %v", err)
			}
			files, _ := eng.CurrentTreeFiles()
			if _, ok := files[DrainingPoolGitPath("nfs-nas")]; !ok {
				t.Fatal("expected DrainingPoolGitPath preserved on abort write error")
			}
			if _, ok := files[PoolGitPath("nfs-nas")]; ok {
				t.Fatal("expected PoolGitPath absent on abort write error")
			}
			assertFencePreserved(t)
		})

		t.Run("lease-acquire-error", func(t *testing.T) {
			lease := &countingLeaseHook{inner: gitengine.NewMutexLease()}
			leaseErr := errors.New("lease lost")

			mgr, eng, cs, _ := setupFluxDelete(t, lease, nil, strPtr("disabled"))
			cs.ClearActions()
			assertFencePreserved := captureFenceUIDs(cs, "nfs-nas")
			lease.calls = 0
			lease.acquireErr = func(call int) error {
				if call == 2 {
					return leaseErr
				}
				return nil
			}
			_, err := mgr.DeleteStoragePool(ctx, "admin", "10.0.0.1", &arkv1.DeleteStoragePoolRequest{Name: "nfs-nas"})
			if !errors.Is(err, ErrAPIServerFencePropagation) || !errors.Is(err, leaseErr) {
				t.Fatalf("expected ErrAPIServerFencePropagation and leaseErr, got %v", err)
			}
			files, _ := eng.CurrentTreeFiles()
			if _, ok := files[DrainingPoolGitPath("nfs-nas")]; !ok {
				t.Fatal("expected DrainingPoolGitPath preserved on abort lease error")
			}
			if _, ok := files[PoolGitPath("nfs-nas")]; ok {
				t.Fatal("expected PoolGitPath absent on abort lease error")
			}
			assertFencePreserved(t)
		})
	})

	t.Run("legacy draining migration deduplicates identical copy and rejects divergent or raced copies", func(t *testing.T) {
		t.Run("identical duplicate removed", func(t *testing.T) {
			eng, err := gitengine.NewMemory(gitengine.NewMutexLease())
			if err != nil {
				t.Fatal(err)
			}
			mgr := NewManager(ManagerOptions{Engine: eng, FenceClient: newFakeFenceClient(), SingleNode: true})
			if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
				t.Fatal(err)
			}
			legacySame, _ := RenderStorageClassYAML("legacy-same", "nfs.csi.k8s.io", "csi-driver-nfs", "Delete", "WaitForFirstConsumer", false, true, map[string]string{"server": "192.168.200.10", "share": "/same"}, nil)
			if _, _, err := eng.CommitBundle(ctx, "admin", "127.0.0.1", "system", "seed identical duplicate", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil, []gitengine.BundleOp{
				{Path: PoolGitPath("legacy-same"), Content: legacySame},
				{Path: DrainingPoolGitPath("legacy-same"), Content: legacySame},
			}); err != nil {
				t.Fatal(err)
			}
			if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
				t.Fatalf("expected identical duplicate deduped cleanly, got %v", err)
			}
			files, _ := eng.CurrentTreeFiles()
			if _, ok := files[PoolGitPath("legacy-same")]; ok {
				t.Fatal("expected duplicate removed from storage/infra/pools")
			}
			if raw, ok := files[DrainingPoolGitPath("legacy-same")]; !ok || !bytes.Equal(raw, legacySame) {
				t.Fatal("expected draining copy preserved verbatim")
			}
		})

		t.Run("divergent duplicate returns conflict and preserves both", func(t *testing.T) {
			eng, err := gitengine.NewMemory(gitengine.NewMutexLease())
			if err != nil {
				t.Fatal(err)
			}
			mgr := NewManager(ManagerOptions{Engine: eng, FenceClient: newFakeFenceClient(), SingleNode: true})
			if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
				t.Fatal(err)
			}
			legacyDiff, _ := RenderStorageClassYAML("legacy-diff", "nfs.csi.k8s.io", "csi-driver-nfs", "Delete", "WaitForFirstConsumer", false, true, map[string]string{"server": "192.168.200.10", "share": "/old"}, nil)
			existingDrain, _ := RenderStorageClassYAML("legacy-diff", "nfs.csi.k8s.io", "csi-driver-nfs", "Delete", "WaitForFirstConsumer", false, true, map[string]string{"server": "192.168.200.10", "share": "/new"}, nil)
			if _, _, err := eng.CommitBundle(ctx, "admin", "127.0.0.1", "system", "seed divergent duplicate", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil, []gitengine.BundleOp{
				{Path: PoolGitPath("legacy-diff"), Content: legacyDiff},
				{Path: DrainingPoolGitPath("legacy-diff"), Content: existingDrain},
			}); err != nil {
				t.Fatal(err)
			}
			if err := mgr.EnsureStorageInfraSeed(ctx); !errors.Is(err, ErrPoolAlreadyExists) {
				t.Fatalf("expected ErrPoolAlreadyExists, got %v", err)
			}
			files, _ := eng.CurrentTreeFiles()
			if raw, ok := files[PoolGitPath("legacy-diff")]; !ok || !bytes.Equal(raw, legacyDiff) {
				t.Fatal("expected legacy infra file preserved verbatim")
			}
			if raw, ok := files[DrainingPoolGitPath("legacy-diff")]; !ok || !bytes.Equal(raw, existingDrain) {
				t.Fatal("expected draining file preserved verbatim")
			}
		})

		t.Run("concurrently modified legacy infra file returns conflict without migrating", func(t *testing.T) {
			lease := &hookLease{inner: gitengine.NewMutexLease()}
			eng, err := gitengine.NewMemory(lease)
			if err != nil {
				t.Fatal(err)
			}
			mgr := NewManager(ManagerOptions{Engine: eng, FenceClient: newFakeFenceClient(), SingleNode: true})
			if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
				t.Fatal(err)
			}
			legacyOrig, _ := RenderStorageClassYAML("legacy-race", "nfs.csi.k8s.io", "csi-driver-nfs", "Delete", "WaitForFirstConsumer", false, true, map[string]string{"server": "192.168.200.10", "share": "/orig"}, nil)
			legacyUpdated, _ := RenderStorageClassYAML("legacy-race", "nfs.csi.k8s.io", "csi-driver-nfs", "Delete", "WaitForFirstConsumer", false, true, map[string]string{"server": "192.168.200.10", "share": "/updated"}, nil)
			if _, _, err := eng.CommitBundle(ctx, "admin", "127.0.0.1", "system", "seed race file", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil, []gitengine.BundleOp{
				{Path: PoolGitPath("legacy-race"), Content: legacyOrig},
			}); err != nil {
				t.Fatal(err)
			}
			lease.onAcquire = func() {
				_, _, cErr := eng.CommitBundle(context.Background(), "other", "10.0.0.2", "system", "update legacy-race", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil, []gitengine.BundleOp{
					{Path: PoolGitPath("legacy-race"), Content: legacyUpdated},
				})
				if cErr != nil {
					t.Errorf("concurrent update failed: %v", cErr)
				}
			}
			if err := mgr.EnsureStorageInfraSeed(ctx); !errors.Is(err, ErrPoolAlreadyExists) {
				t.Fatalf("expected ErrPoolAlreadyExists, got %v", err)
			}
			files, _ := eng.CurrentTreeFiles()
			if raw, ok := files[PoolGitPath("legacy-race")]; !ok || !bytes.Equal(raw, legacyUpdated) {
				t.Fatal("expected concurrently updated legacy infra file preserved verbatim")
			}
			if _, ok := files[DrainingPoolGitPath("legacy-race")]; ok {
				t.Fatal("expected no draining file created on concurrent edit conflict")
			}
		})
	})
}
