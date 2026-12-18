package storageadmin

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	"github.com/ark-cloud-os/ark-control-plane/pkg/diskprobe"
	"github.com/ark-cloud-os/ark-control-plane/pkg/gitengine"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type fakeFenceClient struct {
	mu                     sync.Mutex
	unsupportedReason      error
	dryRunErr              error
	baseline               *QuiescenceScopeBaseline
	scrapesQueue           [][]EndpointScrape
	scrapesDefault         []EndpointScrape
	fences                 map[string]FenceObjectSummary
	liveSCs                map[string]*StorageClassSummary
	pvcs                   []PVCStatusSummary
	secrets                map[string]map[string][]byte
	tokenPodByToken        map[string]VerifiedProbePod
	legacyStamped          bool
	failDeleteFence        bool
	autoCreateLiveSCOnList bool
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
					ProcessStartTimeSeconds: 1700000100,
					HasFlowControlExecuting: true,
					HasRequestTotal:         true,
					HasRequestTerminations:  true,
					HasProcessStartTime:     true,
				},
			},
		},
		fences: map[string]FenceObjectSummary{},
		liveSCs: map[string]*StorageClassSummary{
			"local-path": {Name: "local-path", Default: true},
		},
		secrets:         map[string]map[string][]byte{},
		tokenPodByToken: map[string]VerifiedProbePod{},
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

func (f *fakeFenceClient) InstallPoolFence(_ context.Context, poolName string, isTombstone bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fences[poolName] = FenceObjectSummary{PoolName: poolName, IsTombstone: isTombstone, IsReserved: !isTombstone}
	return nil
}

func (f *fakeFenceClient) DeletePoolFence(_ context.Context, poolName string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failDeleteFence {
		return errors.New("delete fence failed")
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

func (f *fakeFenceClient) LiveStorageClassExists(_ context.Context, poolName string) (bool, *StorageClassSummary, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	sc, ok := f.liveSCs[poolName]
	if !ok && f.autoCreateLiveSCOnList {
		sc = &StorageClassSummary{Name: poolName}
		f.liveSCs[poolName] = sc
		return true, sc, nil
	}
	return ok, sc, nil
}

func (f *fakeFenceClient) DeleteLiveStorageClass(_ context.Context, poolName string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.liveSCs, poolName)
	return nil
}

func (f *fakeFenceClient) ListPoolFences(_ context.Context) ([]FenceObjectSummary, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]FenceObjectSummary, 0, len(f.fences))
	for _, v := range f.fences {
		out = append(out, v)
	}
	return out, nil
}

func (f *fakeFenceClient) UpsertSecret(_ context.Context, ns, name string, data map[string][]byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.secrets[ns+"/"+name] = data
	return nil
}

func (f *fakeFenceClient) DeleteSecret(_ context.Context, ns, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.secrets, ns+"/"+name)
	return nil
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

func (t *fakeTalosClient) Configured() bool { return t.configured }

func (t *fakeTalosClient) ApplyConfigurationNoReboot(_ context.Context, nodeName, patchYAML string) error {
	if t.err != nil {
		return t.err
	}
	t.applied = append(t.applied, nodeName+":"+patchYAML)
	return nil
}

func TestMetricsParserCreatePatchApplyGatherAndEtcdErrors(t *testing.T) {
	raw := `# TYPE process_start_time_seconds gauge
process_start_time_seconds 1700000123.5
# TYPE apiserver_flowcontrol_current_executing_requests gauge
apiserver_flowcontrol_current_executing_requests{flow_schema="ark-pvc-create",priority_level="ark-pvc-create"} 2
apiserver_flowcontrol_current_executing_requests{flow_schema="exempt",priority_level="exempt"} 1
# TYPE apiserver_request_terminations_total counter
# TYPE apiserver_request_total counter
apiserver_request_total{code="201",dry_run="",group="",resource="persistentvolumeclaims",subresource="",verb="POST",version="v1"} 5
apiserver_request_total{code="504",dry_run="",group="",resource="persistentvolumeclaims",subresource="",verb="APPLY",version="v1"} 1
apiserver_request_total{code="403",dry_run="All",group="",resource="persistentvolumeclaims",subresource="",verb="APPLY",version="v1"} 4
apiserver_request_total{code="500",dry_run="",group="",resource="persistentvolumeclaims",subresource="status",verb="PATCH",version="v1"} 3
etcd_request_errors_total{operation="patch",type="persistentvolumeclaims"} 2
etcd_request_errors_total{operation="get",type="persistentvolumeclaims"} 9
`
	snap, err := ParseAPIServerMetrics(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("ParseAPIServerMetrics: %v", err)
	}
	if !snap.HasRequiredFamilies() {
		t.Fatal("expected HasRequiredFamilies == true even with 0 termination samples")
	}
	if snap.ExecutingArkPVCCreate != 2 || snap.ExecutingExempt != 1 {
		t.Fatalf("unexpected executing counts: %+v", snap)
	}
	if snap.IndeterminatePVCWriteTotal != 3 {
		t.Fatalf("IndeterminatePVCWriteTotal = %v, want 3 (1 APPLY 504 + 2 etcd patch errors)", snap.IndeterminatePVCWriteTotal)
	}
}

func TestStorageManifestValidatorsSSRFAndProtectedPaths(t *testing.T) {
	nodeIPs := []net.IP{net.ParseIP("192.168.200.72")}
	for _, badServer := range []string{"169.254.169.254", "127.0.0.1", "10.244.0.1", "10.96.0.1", "100.64.1.10", "192.168.200.72", "localhost"} {
		_, err := ValidateAndNormalizeNFSConfig(context.Background(), &arkv1.NfsPoolConfig{
			Server: badServer,
			Share:  "/exports/vm",
		}, nodeIPs, nil)
		if !errors.Is(err, ErrInvalidNFSEndpoint) {
			t.Fatalf("expected SSRF reject for %q, got %v", badServer, err)
		}
	}
	if _, err := ValidateAndNormalizeNFSConfig(context.Background(), &arkv1.NfsPoolConfig{
		Server:       "192.168.200.10",
		Share:        "/exports/vm",
		MountOptions: []string{"nfsvers=4.2", "hard", "rsize=1048576", "wsize=1048576"},
	}, nodeIPs, nil); err != nil {
		t.Fatalf("expected valid LAN NFS config to pass, got %v", err)
	}
	if _, err := ValidateAndNormalizeNFSConfig(context.Background(), &arkv1.NfsPoolConfig{
		Server:       "192.168.200.10",
		Share:        "/exports/vm",
		MountOptions: []string{"exec", "suid"},
	}, nodeIPs, nil); !errors.Is(err, ErrInvalidNFSOptions) {
		t.Fatalf("expected disallowed NFS options error, got %v", err)
	}

	for _, badPath := range []string{"/var/lib/etcd", "/var/lib/kubelet/pods", "/var/lib/rook", "/var/lib/openvswitch", "/tmp/data", "/var/mnt/../etc"} {
		if _, err := ValidateAndNormalizeLocalPathEntries([]*arkv1.LocalPathNodeEntry{
			{Node: "n1", Paths: []string{badPath}},
		}); !errors.Is(err, ErrInvalidLocalPath) {
			t.Fatalf("expected protected local path %q to be rejected, got %v", badPath, err)
		}
	}

	if _, err := ValidateAndNormalizeLocalPathEntries([]*arkv1.LocalPathNodeEntry{
		{Node: "n1", Paths: []string{"/var/mnt/ark-fast-01"}},
	}); err != nil {
		t.Fatalf("expected valid /var/mnt/ark-fast-01 to pass, got %v", err)
	}

	patchYAML, cmd, mountPath, err := RenderTalosUserVolumePatch(
		"ark-lab-01",
		"/dev/disk/by-id/wwn-0x5000c500a1b2c3d9",
		85899345920,
		"naa.5000c500a1b2c3d9",
		"ARK-04",
	)
	if err != nil {
		t.Fatalf("RenderTalosUserVolumePatch: %v", err)
	}
	if mountPath != "/var/mnt/ark-59f851b2" {
		t.Fatalf("mountPath = %q, want /var/mnt/ark-59f851b2", mountPath)
	}
	if !strings.Contains(patchYAML, `disk.wwid == "naa.5000c500a1b2c3d9"`) ||
		strings.Contains(patchYAML, "bus_path") ||
		strings.Contains(patchYAML, "/dev/sd") ||
		!strings.Contains(cmd, "talosctl -n ark-lab-01") {
		t.Fatalf("unexpected Talos patch/cmd:\n%s\n%s", patchYAML, cmd)
	}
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

	fc.fences["stale-orphan"] = FenceObjectSummary{PoolName: "stale-orphan", IsReserved: true}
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
				ProcessStartTimeSeconds: 1700000100,
				ExecutingArkPVCCreate:   1,
				HasFlowControlExecuting: true,
				HasRequestTotal:         true,
				HasRequestTerminations:  true,
				HasProcessStartTime:     true,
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
				HasFlowControlExecuting:    true,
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
				HasFlowControlExecuting:    true,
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
				ProcessStartTimeSeconds: 1700000100,
				HasFlowControlExecuting: true,
				HasRequestTotal:         true,
				HasRequestTerminations:  true,
				HasProcessStartTime:     true,
			},
		}}
		pass2Restarted := []EndpointScrape{{
			Address:      "192.168.200.72:6443",
			PodUID:       "apiserver-uid-2",
			RestartCount: 1,
			Metrics: &APIServerMetricsSnapshot{
				ProcessStartTimeSeconds:    1700000999,
				IndeterminatePVCWriteTotal: 0,
				HasFlowControlExecuting:    true,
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
