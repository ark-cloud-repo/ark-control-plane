package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/ark-cloud-os/ark-control-plane/pkg/auth"
	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	"github.com/ark-cloud-os/ark-control-plane/pkg/consoleproxy"
	"github.com/ark-cloud-os/ark-control-plane/pkg/diskprobe"
	"github.com/ark-cloud-os/ark-control-plane/pkg/gitengine"
	"github.com/ark-cloud-os/ark-control-plane/pkg/storageadmin"
	"github.com/ark-cloud-os/ark-control-plane/pkg/upgrade"
	"github.com/ark-cloud-os/ark-control-plane/pkg/validator"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"github.com/ark-cloud-os/ark-proto/gen/go/ark/v1/arkv1connect"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"
	"k8s.io/apimachinery/pkg/types"
)

type serverStubFenceClient struct {
	mu      sync.Mutex
	tokens  map[string]storageadmin.VerifiedProbePod
	liveSCs map[string]*storageadmin.StorageClassSummary
	fences  map[string]storageadmin.FenceObjectSummary
}

func newServerStubFenceClient() *serverStubFenceClient {
	return &serverStubFenceClient{
		tokens: map[string]storageadmin.VerifiedProbePod{},
		liveSCs: map[string]*storageadmin.StorageClassSummary{
			"local-path": {
				Name:            "local-path",
				UID:             "sc-uid-local",
				ResourceVersion: "1",
				Provisioner:     "rancher.io/local-path",
				Default:         true,
				Labels:          map[string]string{storageadmin.LabelManagedByArk: "true"},
				Annotations:     map[string]string{storageadmin.AnnotationStorageBackend: "local-path"},
			},
		},
		fences: map[string]storageadmin.FenceObjectSummary{},
	}
}

func (f *serverStubFenceClient) VerifyQuiescenceScopeAndCaptureBaseline(_ context.Context) (*storageadmin.QuiescenceScopeBaseline, error) {
	return &storageadmin.QuiescenceScopeBaseline{
		Endpoints: []storageadmin.APIServerEndpointBaseline{
			{Address: "127.0.0.1:6443", NodeIP: "127.0.0.1", PodUID: "apiserver-1", ProcessStartTimeSeconds: 1700000000},
		},
	}, nil
}

func (f *serverStubFenceClient) InstallPoolFence(_ context.Context, poolName string, isTombstone bool, ownerToken string) (storageadmin.PoolFenceRef, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	uid := types.UID("fence-uid-" + poolName)
	buid := types.UID("fence-bind-" + poolName)
	f.fences[poolName] = storageadmin.FenceObjectSummary{
		PoolName:          poolName,
		IsTombstone:       isTombstone,
		IsReserved:        !isTombstone,
		UID:               uid,
		BindingUID:        buid,
		Owner:             ownerToken,
		CreationTimestamp: time.Now().UTC(),
	}
	return storageadmin.PoolFenceRef{PolicyUID: uid, BindingUID: buid, IsTombstone: isTombstone, Owner: ownerToken}, nil
}

func (f *serverStubFenceClient) DeletePoolFenceIfUID(_ context.Context, poolName string, expected storageadmin.PoolFenceRef) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if cur, ok := f.fences[poolName]; ok && cur.UID == expected.PolicyUID {
		delete(f.fences, poolName)
	}
	return nil
}

func (f *serverStubFenceClient) VerifyPoolFence(_ context.Context, _ string, _ storageadmin.PoolFenceRef) error {
	return nil
}

func (f *serverStubFenceClient) DryRunFenceAllEndpoints(_ context.Context, _ *storageadmin.QuiescenceScopeBaseline, _ string) error {
	return nil
}

func (f *serverStubFenceClient) ScrapeAllEndpoints(_ context.Context, _ *storageadmin.QuiescenceScopeBaseline) ([]storageadmin.EndpointScrape, error) {
	return []storageadmin.EndpointScrape{
		{
			Address: "127.0.0.1:6443",
			PodUID:  "apiserver-1",
			Metrics: &storageadmin.APIServerMetricsSnapshot{
				ProcessStartTimeSeconds:    1700000000,
				HasFlowControlArkPVCCreate: true,
				HasFlowControlExempt:       true,
				HasRequestTotal:            true,
				HasRequestTerminations:     true,
				HasProcessStartTime:        true,
			},
		},
	}, nil
}

func (f *serverStubFenceClient) UncachedListPVCs(_ context.Context) ([]storageadmin.PVCStatusSummary, error) {
	return nil, nil
}

func (f *serverStubFenceClient) LiveStorageClassExists(_ context.Context, poolName string) (bool, *storageadmin.StorageClassSummary, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	sc, ok := f.liveSCs[poolName]
	if !ok {
		return false, nil, nil
	}
	cp := *sc
	return true, &cp, nil
}

func (f *serverStubFenceClient) DeleteLiveStorageClass(_ context.Context, poolName string, expectedUID types.UID, expectedResourceVersion string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	sc, ok := f.liveSCs[poolName]
	if !ok {
		return storageadmin.ErrPoolNotFound
	}
	if sc.UID != expectedUID || sc.ResourceVersion != expectedResourceVersion {
		return errors.New("precondition conflict")
	}
	delete(f.liveSCs, poolName)
	return nil
}

func (f *serverStubFenceClient) ListPoolFences(_ context.Context) ([]storageadmin.FenceObjectSummary, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]storageadmin.FenceObjectSummary, 0, len(f.fences))
	for _, v := range f.fences {
		out = append(out, v)
	}
	return out, nil
}

func (f *serverStubFenceClient) CreateManagedSecret(_ context.Context, _, name, _ string, _ map[string][]byte) (types.UID, error) {
	return types.UID("sec-" + name), nil
}

func (f *serverStubFenceClient) DeleteManagedSecretByUID(_ context.Context, _, _, _ string, _ types.UID) error {
	return nil
}

func (f *serverStubFenceClient) DeleteCurrentPoolManagedSecret(_ context.Context, _, _, _ string) error {
	return nil
}

func (f *serverStubFenceClient) VerifyProbeTokenAndPod(_ context.Context, bearerToken, reqNodeName string) (*storageadmin.VerifiedProbePod, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p, ok := f.tokens[bearerToken]
	if !ok {
		return nil, errors.New("invalid probe token")
	}
	if p.NodeName != reqNodeName {
		return nil, fmt.Errorf("pod node %q != %q", p.NodeName, reqNodeName)
	}
	return &p, nil
}

func (f *serverStubFenceClient) VerifyBackendWorkloadReady(_ context.Context, _ string) error {
	return nil
}

func newPhase6StorageAdminTestHarness(t *testing.T, requireAuth bool) (*Server, *httptest.Server, *cache.Store, *gitengine.Engine, *serverStubFenceClient, string) {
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
	store.UpsertStoragePool(&arkv1.StoragePool{
		Name:        "local-path",
		CsiDriver:   "rancher.io/local-path",
		DefaultPool: true,
	})
	fence := newServerStubFenceClient()
	mgr := storageadmin.NewManager(storageadmin.ManagerOptions{
		Store:           store,
		Engine:          eng,
		FenceClient:     fence,
		PollTimeout:     50 * time.Millisecond,
		LiveSCWaitLimit: 50 * time.Millisecond,
		SingleNode:      true,
		LookupIP: func(_ context.Context, host string) ([]net.IPAddr, error) {
			ip := net.ParseIP(host)
			if ip == nil {
				ip = net.ParseIP("192.168.100.20")
			}
			return []net.IPAddr{{IP: ip}}, nil
		},
	})
	if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
		t.Fatalf("EnsureStorageInfraSeed: %v", err)
	}

	tm, err := auth.NewTokenManager([]byte("phase6-storage-admin-test-secret-key"))
	if err != nil {
		t.Fatalf("NewTokenManager: %v", err)
	}
	jwtTok, _, err := tm.Sign("admin@ark", auth.DefaultGroups, time.Hour)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	val := validator.NewValidator(store, validator.StandaloneDryRunner{})
	upg := upgrade.NewManager(store, eng, nil)
	proxy := consoleproxy.NewProxy([]byte("test-secret"), store, nil)
	srv := NewServerWithOptions(store, eng, val, upg, proxy, ServerOptions{
		TokenManager: tm,
		RequireAuth:  requireAuth,
		StorageAdmin: mgr,
	})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return srv, ts, store, eng, fence, jwtTok
}

type bearerTransport struct {
	base  http.RoundTripper
	token string
}

func (t bearerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	clone := r.Clone(r.Context())
	if t.token != "" {
		clone.Header.Set("Authorization", "Bearer "+t.token)
	}
	return t.base.RoundTrip(clone)
}

func clientWithBearer(base *http.Client, token string) *http.Client {
	tr := base.Transport
	if tr == nil {
		tr = http.DefaultTransport
	}
	return &http.Client{
		Transport: bearerTransport{base: tr, token: token},
		Timeout:   base.Timeout,
	}
}

func TestStorageAdminAndProbeAuthMatrixAndReportNodeDisks(t *testing.T) {
	if arkv1connect.NodeDiskProbeServiceReportNodeDisksProcedure != "/ark.v1.NodeDiskProbeService/ReportNodeDisks" {
		t.Fatalf("unexpected ReportNodeDisks procedure path: %q", arkv1connect.NodeDiskProbeServiceReportNodeDisksProcedure)
	}

	ctx := context.Background()
	_, ts, _, _, fence, jwtTok := newPhase6StorageAdminTestHarness(t, true)

	unauthAdminCli := arkv1connect.NewStorageAdminServiceClient(ts.Client(), ts.URL)
	if _, err := unauthAdminCli.ListStorageBackends(ctx, connect.NewRequest(&arkv1.ListStorageBackendsRequest{})); err == nil || connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("expected Unauthenticated for StorageAdminService without JWT, got %v", err)
	}

	unauthProbeCli := arkv1connect.NewNodeDiskProbeServiceClient(ts.Client(), ts.URL)
	if _, err := unauthProbeCli.ProbeNodeDisks(ctx, connect.NewRequest(&arkv1.ProbeNodeDisksRequest{})); err == nil || connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("expected Unauthenticated for ProbeNodeDisks without JWT, got %v", err)
	}

	jwtProbeCli := arkv1connect.NewNodeDiskProbeServiceClient(clientWithBearer(ts.Client(), jwtTok), ts.URL)
	if _, err := jwtProbeCli.ProbeNodeDisks(ctx, connect.NewRequest(&arkv1.ProbeNodeDisksRequest{})); err == nil || connect.CodeOf(err) != connect.CodeUnimplemented {
		t.Fatalf("expected CodeUnimplemented on control-plane ProbeNodeDisks with JWT, got %v", err)
	}

	if _, err := unauthProbeCli.ReportNodeDisks(ctx, connect.NewRequest(&arkv1.ReportNodeDisksRequest{NodeName: "ark-lab-01"})); err == nil || connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("expected Unauthenticated on ReportNodeDisks without Bearer header, got %v", err)
	}

	fence.mu.Lock()
	fence.tokens["probe-k8s-sa-token"] = storageadmin.VerifiedProbePod{
		PodName:  "ark-disk-probe-xyz",
		PodUID:   "probe-pod-uid-1",
		PodIP:    "10.244.0.15",
		NodeName: "ark-lab-01",
	}
	fence.mu.Unlock()

	badPortReq := connect.NewRequest(&arkv1.ReportNodeDisksRequest{NodeName: "ark-lab-01"})
	badPortReq.Header().Set("Authorization", "Bearer probe-k8s-sa-token")
	badPortReq.Header().Set(diskprobe.HeaderProbePort, "70000")
	if _, err := unauthProbeCli.ReportNodeDisks(ctx, badPortReq); err == nil || connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("expected CodeInvalidArgument for invalid X-Ark-Probe-Port, got %v", err)
	}

	reportReq := connect.NewRequest(&arkv1.ReportNodeDisksRequest{
		NodeName:         "ark-lab-01",
		ReportGeneration: 1,
		ObservedAt:       timestamppb.Now(),
		Disks: []*arkv1.NodeDisk{
			{
				NodeName:       "ark-lab-01",
				DevPath:        "/dev/vda",
				StableId:       "/dev/disk/by-id/wwn-0x5000c50000000001",
				Wwn:            "naa.5000c50000000001",
				Mountpoint:     "/",
				SizeBytes:      32 * 1024 * 1024 * 1024,
				Classification: arkv1.DiskClassification_DISK_CLASSIFICATION_OS_PROTECTED,
			},
			{
				NodeName:       "ark-lab-01",
				DevPath:        "/dev/vdb",
				StableId:       "/dev/disk/by-id/wwn-0x5000c50012345678",
				Wwn:            "naa.5000c50012345678",
				SizeBytes:      100 * 1024 * 1024 * 1024,
				Classification: arkv1.DiskClassification_DISK_CLASSIFICATION_FREE_RAW,
			},
		},
	})
	reportReq.Header().Set("Authorization", "Bearer probe-k8s-sa-token")
	reportReq.Header().Set(diskprobe.HeaderProbeCertSHA256, "deadbeef")
	reportReq.Header().Set(diskprobe.HeaderProbePort, "8444")
	repResp, err := unauthProbeCli.ReportNodeDisks(ctx, reportReq)
	if err != nil || !repResp.Msg.Accepted {
		t.Fatalf("ReportNodeDisks failed: resp=%+v err=%v", repResp, err)
	}

	jwtAdminCli := arkv1connect.NewStorageAdminServiceClient(clientWithBearer(ts.Client(), jwtTok), ts.URL)
	disksResp, err := jwtAdminCli.ListNodeDisks(ctx, connect.NewRequest(&arkv1.ListNodeDisksRequest{NodeName: "ark-lab-01"}))
	if err != nil || len(disksResp.Msg.Disks) != 2 || disksResp.Msg.Disks[1].StableId != "/dev/disk/by-id/wwn-0x5000c50012345678" || disksResp.Msg.Disks[1].Classification != arkv1.DiskClassification_DISK_CLASSIFICATION_FREE_RAW {
		t.Fatalf("ListNodeDisks mismatch: resp=%+v err=%v", disksResp, err)
	}
}

func TestWatchStorageBackendsAndNodeDisksSentinelLiveAndOverflow(t *testing.T) {
	ctx := context.Background()
	srv, ts, _, _, fence, jwtTok := newPhase6StorageAdminTestHarness(t, true)
	adminCli := arkv1connect.NewStorageAdminServiceClient(clientWithBearer(ts.Client(), jwtTok), ts.URL)
	probeCli := arkv1connect.NewNodeDiskProbeServiceClient(ts.Client(), ts.URL)

	watchDiskCtx, cancelDiskWatch := context.WithTimeout(ctx, 3*time.Second)
	defer cancelDiskWatch()
	diskStream, err := adminCli.WatchNodeDisks(watchDiskCtx, connect.NewRequest(&arkv1.WatchNodeDisksRequest{NodeName: "ark-lab-01"}))
	if err != nil {
		t.Fatalf("WatchNodeDisks: %v", err)
	}
	if !diskStream.Receive() {
		t.Fatalf("expected trailing empty SNAPSHOT sentinel on empty WatchNodeDisks, err=%v", diskStream.Err())
	}
	emptySentinel := diskStream.Msg()
	if emptySentinel.EventType != arkv1.WatchEventType_WATCH_EVENT_TYPE_SNAPSHOT || emptySentinel.Disk != nil || emptySentinel.StableId != "" {
		t.Fatalf("expected empty SNAPSHOT sentinel, got %+v", emptySentinel)
	}

	fence.mu.Lock()
	fence.tokens["tok-node1"] = storageadmin.VerifiedProbePod{PodName: "p1", PodUID: "u1", PodIP: "10.244.0.10", NodeName: "ark-lab-01"}
	fence.tokens["tok-node2"] = storageadmin.VerifiedProbePod{PodName: "p2", PodUID: "u2", PodIP: "10.244.0.11", NodeName: "ark-lab-02"}
	fence.mu.Unlock()

	r2 := connect.NewRequest(&arkv1.ReportNodeDisksRequest{
		NodeName:         "ark-lab-02",
		ReportGeneration: 1,
		ObservedAt:       timestamppb.Now(),
		Disks: []*arkv1.NodeDisk{{
			NodeName: "ark-lab-02", DevPath: "/dev/vdc", StableId: "wwn-0x2222", Wwn: "naa.2222",
			SizeBytes: 50 * 1024 * 1024 * 1024, Classification: arkv1.DiskClassification_DISK_CLASSIFICATION_FREE_RAW,
		}},
	})
	r2.Header().Set("Authorization", "Bearer tok-node2")
	if _, err := probeCli.ReportNodeDisks(ctx, r2); err != nil {
		t.Fatalf("ReportNodeDisks node2: %v", err)
	}

	r1 := connect.NewRequest(&arkv1.ReportNodeDisksRequest{
		NodeName:         "ark-lab-01",
		ReportGeneration: 1,
		ObservedAt:       timestamppb.Now(),
		Disks: []*arkv1.NodeDisk{{
			NodeName: "ark-lab-01", DevPath: "/dev/vdb", StableId: "wwn-0x1111", Wwn: "naa.1111",
			SizeBytes: 50 * 1024 * 1024 * 1024, Classification: arkv1.DiskClassification_DISK_CLASSIFICATION_FREE_RAW,
		}},
	})
	r1.Header().Set("Authorization", "Bearer tok-node1")
	if _, err := probeCli.ReportNodeDisks(ctx, r1); err != nil {
		t.Fatalf("ReportNodeDisks node1: %v", err)
	}

	if !diskStream.Receive() {
		t.Fatalf("expected live UPSERT for ark-lab-01, err=%v", diskStream.Err())
	}
	if diskStream.Msg().EventType != arkv1.WatchEventType_WATCH_EVENT_TYPE_UPSERT || diskStream.Msg().NodeName != "ark-lab-01" {
		t.Fatalf("expected filtered ark-lab-01 UPSERT, got %+v", diskStream.Msg())
	}
	cancelDiskWatch()

	if _, err := adminCli.SetStorageBackendEnabled(ctx, connect.NewRequest(&arkv1.SetStorageBackendEnabledRequest{
		BackendId: "csi-driver-nfs",
		Enabled:   true,
	})); err != nil {
		t.Fatalf("enable csi-driver-nfs: %v", err)
	}
	watchBackCtx, cancelBackWatch := context.WithTimeout(ctx, 3*time.Second)
	defer cancelBackWatch()
	backStream, err := adminCli.WatchStorageBackends(watchBackCtx, connect.NewRequest(&arkv1.WatchStorageBackendsRequest{}))
	if err != nil {
		t.Fatalf("WatchStorageBackends: %v", err)
	}
	sawEOF := false
	snapBackends := 0
	snapPools := 0
	for backStream.Receive() {
		m := backStream.Msg()
		if m.EventType != arkv1.WatchEventType_WATCH_EVENT_TYPE_SNAPSHOT {
			t.Fatalf("expected SNAPSHOT phase first, got %+v", m)
		}
		if m.Backend == nil && m.Pool == nil && m.DeletedPoolName == "" {
			sawEOF = true
			break
		}
		if m.Backend != nil {
			snapBackends++
		}
		if m.Pool != nil {
			snapPools++
		}
	}
	if !sawEOF || snapBackends == 0 || snapPools == 0 {
		t.Fatalf("expected SNAPSHOT backends, pools and trailing EOF sentinel, got eof=%v b=%d p=%d err=%v", sawEOF, snapBackends, snapPools, backStream.Err())
	}

	srv.StorageAdmin().UpdateBackendRuntimeState("csi-driver-nfs", arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_READY, "", 2, 2)
	srv.PublishBackendRuntimeUpdate(ctx, "csi-driver-nfs")
	if !backStream.Receive() {
		t.Fatalf("expected live backend runtime UPSERT, err=%v", backStream.Err())
	}
	if backStream.Msg().Backend == nil || backStream.Msg().Backend.Id != "csi-driver-nfs" || backStream.Msg().Backend.Status != arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_READY {
		t.Fatalf("unexpected backend runtime update: %+v", backStream.Msg())
	}
	cancelBackWatch()

	ovBackCtx, cancelOvBack := context.WithTimeout(ctx, 3*time.Second)
	defer cancelOvBack()
	ovBackStream, err := adminCli.WatchStorageBackends(ovBackCtx, connect.NewRequest(&arkv1.WatchStorageBackendsRequest{}))
	if err != nil {
		t.Fatalf("WatchStorageBackends overflow: %v", err)
	}
	for ovBackStream.Receive() {
		m := ovBackStream.Msg()
		if m.Backend == nil && m.Pool == nil && m.DeletedPoolName == "" {
			break
		}
	}
	for i := 0; i < storageWatchSubscriberBuffer+16; i++ {
		srv.storageHub.PublishBackend(arkv1.WatchEventType_WATCH_EVENT_TYPE_UPSERT, &arkv1.StorageBackend{Id: fmt.Sprintf("b-%d", i)}, nil, "")
	}
	for ovBackStream.Receive() {
	}
	if connect.CodeOf(ovBackStream.Err()) != connect.CodeAborted {
		t.Fatalf("expected CodeAborted on WatchStorageBackends overflow, got %v", ovBackStream.Err())
	}

	ovDiskCtx, cancelOvDisk := context.WithTimeout(ctx, 3*time.Second)
	defer cancelOvDisk()
	ovDiskStream, err := adminCli.WatchNodeDisks(ovDiskCtx, connect.NewRequest(&arkv1.WatchNodeDisksRequest{}))
	if err != nil {
		t.Fatalf("WatchNodeDisks overflow: %v", err)
	}
	for ovDiskStream.Receive() {
		m := ovDiskStream.Msg()
		if m.Disk == nil && m.StableId == "" {
			break
		}
	}
	for i := 0; i < storageWatchSubscriberBuffer+16; i++ {
		srv.storageHub.PublishDisk(arkv1.WatchEventType_WATCH_EVENT_TYPE_UPSERT, "ark-lab-01", fmt.Sprintf("id-%d", i), &arkv1.NodeDisk{NodeName: "ark-lab-01", StableId: fmt.Sprintf("id-%d", i)})
	}
	for ovDiskStream.Receive() {
	}
	if connect.CodeOf(ovDiskStream.Err()) != connect.CodeAborted {
		t.Fatalf("expected CodeAborted on WatchNodeDisks overflow, got %v", ovDiskStream.Err())
	}
}

func TestStorageAdminErrorCodesAndExplicitPoolResolution(t *testing.T) {
	ctx := context.Background()
	_, ts, store, _, fence, jwtTok := newPhase6StorageAdminTestHarness(t, true)
	authClient := clientWithBearer(ts.Client(), jwtTok)
	adminCli := arkv1connect.NewStorageAdminServiceClient(authClient, ts.URL)
	stCli := arkv1connect.NewStorageServiceClient(authClient, ts.URL)
	wlCli := arkv1connect.NewWorkloadServiceClient(authClient, ts.URL)
	txCli := arkv1connect.NewTransactionServiceClient(authClient, ts.URL)

	cases := []struct {
		err  error
		want connect.Code
	}{
		{storageadmin.ErrPoolTombstoned, connect.CodeFailedPrecondition},
		{storageadmin.ErrPoolNotFound, connect.CodeNotFound},
		{storageadmin.ErrPoolAlreadyExists, connect.CodeAlreadyExists},
		{storageadmin.ErrInvalidNFSEndpoint, connect.CodeInvalidArgument},
		{storageadmin.ErrDiskVerificationUnavailable, connect.CodeUnavailable},
		{storageadmin.ErrPermissionDenied, connect.CodePermissionDenied},
		{errors.New("secret-chap-password-leak"), connect.CodeInternal},
	}
	for _, tc := range cases {
		cErr := storageAdminConnectError(tc.err)
		if connect.CodeOf(cErr) != tc.want {
			t.Fatalf("storageAdminConnectError(%v) code = %v, want %v", tc.err, connect.CodeOf(cErr), tc.want)
		}
		if tc.want == connect.CodeInternal && cErr.Error() != "internal: internal storage administration error" {
			t.Fatalf("expected redacted internal error, got %q", cErr.Error())
		}
	}

	if _, err := adminCli.SetStorageBackendEnabled(ctx, connect.NewRequest(&arkv1.SetStorageBackendEnabledRequest{
		BackendId: "csi-driver-nfs",
		Enabled:   true,
	})); err != nil {
		t.Fatalf("SetStorageBackendEnabled: %v", err)
	}
	if _, err := adminCli.CreateStoragePool(ctx, connect.NewRequest(&arkv1.CreateStoragePoolRequest{
		Name:        "nfs-fast",
		BackendKind: arkv1.StorageBackendKind_STORAGE_BACKEND_KIND_NFS,
		Nfs: &arkv1.NfsPoolConfig{
			Server: "192.168.100.20",
			Share:  "/exports/fast",
		},
	})); err != nil {
		t.Fatalf("CreateStoragePool: %v", err)
	}
	fence.mu.Lock()
	fence.liveSCs["nfs-fast"] = &storageadmin.StorageClassSummary{
		Name:            "nfs-fast",
		UID:             "sc-uid-nfs-fast",
		ResourceVersion: "1",
		Provisioner:     "nfs.csi.k8s.io",
		Labels:          map[string]string{storageadmin.LabelManagedByArk: "true"},
		Annotations:     map[string]string{storageadmin.AnnotationStorageBackend: "csi-driver-nfs", storageadmin.AnnotationFluxPrune: "disabled"},
	}
	fence.mu.Unlock()
	store.UpsertStoragePool(&arkv1.StoragePool{
		Name:      "nfs-fast",
		CsiDriver: "nfs.csi.k8s.io",
		BackendId: "csi-driver-nfs",
	})

	poolsResp, err := stCli.ListStoragePools(ctx, connect.NewRequest(&arkv1.ListStoragePoolsRequest{}))
	if err != nil {
		t.Fatalf("ListStoragePools: %v", err)
	}
	foundNFS := false
	for _, p := range poolsResp.Msg.Pools {
		if p.Name == "nfs-fast" && p.BackendId == "csi-driver-nfs" {
			foundNFS = true
		}
	}
	if !foundNFS {
		t.Fatalf("expected merged nfs-fast pool in ListStoragePools, got %+v", poolsResp.Msg.Pools)
	}

	if _, err := adminCli.DeleteStoragePool(ctx, connect.NewRequest(&arkv1.DeleteStoragePoolRequest{Name: "nfs-fast"})); err != nil {
		t.Fatalf("DeleteStoragePool: %v", err)
	}

	afterTombstonePools, err := stCli.ListStoragePools(ctx, connect.NewRequest(&arkv1.ListStoragePoolsRequest{}))
	if err != nil {
		t.Fatalf("ListStoragePools after tombstone: %v", err)
	}
	for _, p := range afterTombstonePools.Msg.Pools {
		if p.Name == "nfs-fast" {
			t.Fatalf("tombstoned pool nfs-fast must be excluded from ListStoragePools even while stale in store")
		}
	}

	valTomb, err := txCli.ValidateTransaction(ctx, connect.NewRequest(&arkv1.ValidateTransactionRequest{
		Mode: arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Operations: []*arkv1.TransactionOperation{{
			OperationId: "op-val-tomb",
			Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
			Kind:        arkv1.ResourceKind_RESOURCE_KIND_VOLUME,
			TenantId:    "prod-core",
			TargetName:  "vol-val-tomb",
			Spec: func() *structpb.Struct {
				s, _ := structpb.NewStruct(map[string]any{"pool_name": "nfs-fast", "size_gib": 5})
				return s
			}(),
		}},
	}))
	if err != nil {
		t.Fatalf("ValidateTransaction tombstoned pool: %v", err)
	}
	if valTomb.Msg.Valid || len(valTomb.Msg.Results) == 0 || valTomb.Msg.Results[0].ErrorCode != "POOL_NAME_TOMBSTONED" {
		t.Fatalf("expected Valid=false with POOL_NAME_TOMBSTONED, got valid=%v results=%+v", valTomb.Msg.Valid, valTomb.Msg.Results)
	}

	vmAttachTombSpec, _ := structpb.NewStruct(map[string]any{
		"vcpu":       1,
		"memory_mib": 1024,
		"image_ref":  "ubuntu:24.04",
		"volumes": []any{
			map[string]any{"volume_id": "data-1", "storage_pool": "nfs-fast", "size_gib": 5},
		},
	})
	if _, err := txCli.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode: arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Operations: []*arkv1.TransactionOperation{{
			OperationId: "op-vm-vol-tomb",
			Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
			Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
			TenantId:    "prod-core",
			TargetName:  "vm-vol-tomb",
			Spec:        vmAttachTombSpec,
		}},
	})); err == nil || connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("expected FailedPrecondition committing VM with attached volume on tombstoned pool, got %v", err)
	}

	drainingPoolYAML, _ := storageadmin.RenderStorageClassYAML("nfs-draining", "nfs.csi.k8s.io", "csi-driver-nfs", "Delete", "Immediate", false, true, nil, nil)
	drainingFiles := map[string][]byte{
		storageadmin.PoolGitPath("nfs-draining"): drainingPoolYAML,
	}
	if err := validateOpStoragePoolsAgainstGitFiles(&arkv1.TransactionOperation{
		OperationId: "op-lease-drain",
		Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
		Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
		TenantId:    "prod-core",
		TargetName:  "vm-lease-drain",
	}, map[string]any{
		"boot_storage_pool": "nfs-draining",
	}, drainingFiles); err == nil || connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("expected CodeFailedPrecondition from lease check on draining pool, got %v", err)
	}

	if _, err := stCli.CreateVolume(ctx, connect.NewRequest(&arkv1.CreateVolumeRequest{
		TenantId: "prod-core",
		Name:     "vol-tomb",
		PoolName: "nfs-fast",
		SizeGib:  5,
	})); err == nil || connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("expected FailedPrecondition creating volume on tombstoned pool, got %v", err)
	}

	if _, err := wlCli.CreateWorkload(ctx, connect.NewRequest(&arkv1.CreateWorkloadRequest{
		TenantId: "prod-core",
		Name:     "vm-tomb",
		Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_VM,
		Spec: &arkv1.WorkloadSpec{
			Vcpu:            1,
			MemoryMib:       1024,
			BootStoragePool: "nfs-fast",
		},
	})); err == nil || connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("expected FailedPrecondition creating VM on tombstoned pool, got %v", err)
	}

	tombVolSpec, _ := structpb.NewStruct(map[string]any{"pool_name": "nfs-fast", "size_gib": 5})
	if _, err := txCli.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode: arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Operations: []*arkv1.TransactionOperation{{
			OperationId: "op-tomb-vol",
			Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
			Kind:        arkv1.ResourceKind_RESOURCE_KIND_VOLUME,
			TenantId:    "prod-core",
			TargetName:  "vol-tx-tomb",
			Spec:        tombVolSpec,
		}},
	})); err == nil || connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("expected FailedPrecondition committing Volume tx on tombstoned pool, got %v", err)
	}

	if _, err := stCli.CreateVolume(ctx, connect.NewRequest(&arkv1.CreateVolumeRequest{
		TenantId: "prod-core",
		Name:     "vol-missing",
		PoolName: "nonexistent-pool",
		SizeGib:  5,
	})); err == nil || connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("expected NotFound creating volume on unknown pool, got %v", err)
	}

	if _, err := adminCli.CreateStoragePool(ctx, connect.NewRequest(&arkv1.CreateStoragePoolRequest{
		Name:        "nfs-fast",
		BackendKind: arkv1.StorageBackendKind_STORAGE_BACKEND_KIND_NFS,
		Nfs: &arkv1.NfsPoolConfig{
			Server: "192.168.100.20",
			Share:  "/exports/reused",
		},
	})); err == nil || connect.CodeOf(err) != connect.CodeAlreadyExists {
		t.Fatalf("expected AlreadyExists recreating tombstoned pool via CreateStoragePool, got %v", err)
	}

	if _, err := adminCli.SetDefaultStoragePool(ctx, connect.NewRequest(&arkv1.SetDefaultStoragePoolRequest{
		Name: "nfs-fast",
	})); err == nil || connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("expected FailedPrecondition setting tombstoned pool as default, got %v", err)
	}

	if _, err := adminCli.ProvisionNodeDisk(ctx, connect.NewRequest(&arkv1.ProvisionNodeDiskRequest{
		NodeName:          "ark-lab-01",
		StableId:          "/dev/disk/by-id/wwn-0x5000c50000001111",
		ExpectedSizeBytes: 100 * 1024 * 1024 * 1024,
		Target:            arkv1.HciProvisionTarget_HCI_PROVISION_TARGET_LONGHORN,
		PoolName:          "nfs-fast",
	})); err == nil || connect.CodeOf(err) != connect.CodeAlreadyExists {
		t.Fatalf("expected AlreadyExists provisioning disk into tombstoned pool, got %v", err)
	}
}

type swappingStubProbeClient struct {
	mu    sync.Mutex
	calls int
}

func (p *swappingStubProbeClient) ProbeNodeDisks(_ context.Context, nodeName string, _ storageadmin.VerifiedProbeEndpoint) ([]*arkv1.NodeDisk, error) {
	p.mu.Lock()
	p.calls++
	call := p.calls
	p.mu.Unlock()
	serial := "SER-ORIG"
	if call >= 2 {
		serial = "SER-SWAPPED"
	}
	return []*arkv1.NodeDisk{
		{
			NodeName:       nodeName,
			DevPath:        "/dev/sda",
			StableId:       "/dev/disk/by-id/wwn-0x5000c50000000001",
			Wwn:            "naa.5000c50000000001",
			Serial:         "OS-SER",
			SizeBytes:      32 * 1024 * 1024 * 1024,
			Classification: arkv1.DiskClassification_DISK_CLASSIFICATION_OS_PROTECTED,
		},
		{
			NodeName:       nodeName,
			DevPath:        "/dev/sdb",
			StableId:       "/dev/disk/by-id/wwn-0x5000c50000001111",
			Wwn:            "naa.5000c50000001111",
			Serial:         serial,
			SizeBytes:      100 * 1024 * 1024 * 1024,
			Classification: arkv1.DiskClassification_DISK_CLASSIFICATION_FREE_RAW,
		},
	}, nil
}

func TestProvisionNodeDiskIdentityChangedReturnsAborted(t *testing.T) {
	ctx := context.Background()
	eng, err := gitengine.OpenBare(filepath.Join(t.TempDir(), "state.git"), gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("OpenBare: %v", err)
	}
	store := cache.NewStore(true)
	fence := newServerStubFenceClient()
	fence.tokens["tok-node1"] = storageadmin.VerifiedProbePod{PodName: "p1", PodUID: "u1", PodIP: "10.244.0.10", NodeName: "ark-lab-01"}
	mgr := storageadmin.NewManager(storageadmin.ManagerOptions{
		Store:           store,
		Engine:          eng,
		FenceClient:     fence,
		ProbeClient:     &swappingStubProbeClient{},
		PollTimeout:     50 * time.Millisecond,
		LiveSCWaitLimit: 50 * time.Millisecond,
		SingleNode:      true,
	})
	if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
		t.Fatalf("EnsureStorageInfraSeed: %v", err)
	}
	if _, err := mgr.ReportNodeDisks(ctx, "tok-node1", "sha256:abc", 8444, &arkv1.ReportNodeDisksRequest{
		NodeName:         "ark-lab-01",
		ReportGeneration: 1,
		ObservedAt:       timestamppb.Now(),
		Disks: []*arkv1.NodeDisk{
			{NodeName: "ark-lab-01", DevPath: "/dev/sda", StableId: "/dev/disk/by-id/wwn-0x5000c50000000001", Wwn: "naa.5000c50000000001", Serial: "OS-SER", SizeBytes: 32 * 1024 * 1024 * 1024, Classification: arkv1.DiskClassification_DISK_CLASSIFICATION_OS_PROTECTED},
			{NodeName: "ark-lab-01", DevPath: "/dev/sdb", StableId: "/dev/disk/by-id/wwn-0x5000c50000001111", Wwn: "naa.5000c50000001111", Serial: "SER-ORIG", SizeBytes: 100 * 1024 * 1024 * 1024, Classification: arkv1.DiskClassification_DISK_CLASSIFICATION_FREE_RAW},
		},
	}); err != nil {
		t.Fatalf("ReportNodeDisks: %v", err)
	}

	srv := NewServerWithOptions(store, eng, validator.NewValidator(store, validator.StandaloneDryRunner{}), upgrade.NewManager(store, eng, nil), consoleproxy.NewProxy([]byte("test-secret"), store, nil), ServerOptions{
		StorageAdmin: mgr,
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	adminCli := arkv1connect.NewStorageAdminServiceClient(ts.Client(), ts.URL)

	_, err = adminCli.ProvisionNodeDisk(ctx, connect.NewRequest(&arkv1.ProvisionNodeDiskRequest{
		NodeName:          "ark-lab-01",
		StableId:          "/dev/disk/by-id/wwn-0x5000c50000001111",
		ExpectedSizeBytes: 100 * 1024 * 1024 * 1024,
		Target:            arkv1.HciProvisionTarget_HCI_PROVISION_TARGET_LOCAL_PATH,
		PoolName:          "local-path",
	}))
	if err == nil || connect.CodeOf(err) != connect.CodeAborted {
		t.Fatalf("expected CodeAborted on disk identity change, got %v", err)
	}
}

func TestWatchStorageBackendsDemotesPreviousDefaultPool(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	srv, ts, _, _, fence, jwtTok := newPhase6StorageAdminTestHarness(t, true)
	adminCli := arkv1connect.NewStorageAdminServiceClient(clientWithBearer(ts.Client(), jwtTok), ts.URL)

	if _, err := adminCli.SetStorageBackendEnabled(ctx, connect.NewRequest(&arkv1.SetStorageBackendEnabledRequest{
		BackendId: "csi-driver-nfs",
		Enabled:   true,
	})); err != nil {
		t.Fatalf("SetStorageBackendEnabled: %v", err)
	}
	srv.StorageAdmin().UpdateBackendRuntimeState("csi-driver-nfs", arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_READY, "", 2, 2)
	fence.mu.Lock()
	fence.liveSCs["nfs-fast"] = &storageadmin.StorageClassSummary{
		Name:            "nfs-fast",
		UID:             "sc-uid-nfs-fast",
		ResourceVersion: "1",
		Provisioner:     "nfs.csi.k8s.io",
		Labels:          map[string]string{storageadmin.LabelManagedByArk: "true"},
		Annotations:     map[string]string{storageadmin.AnnotationStorageBackend: "csi-driver-nfs", storageadmin.AnnotationFluxPrune: "disabled"},
	}
	fence.mu.Unlock()
	if _, err := adminCli.CreateStoragePool(ctx, connect.NewRequest(&arkv1.CreateStoragePoolRequest{
		Name:        "nfs-fast",
		BackendKind: arkv1.StorageBackendKind_STORAGE_BACKEND_KIND_NFS,
		Nfs: &arkv1.NfsPoolConfig{
			Server: "192.168.100.20",
			Share:  "/exports/fast",
		},
	})); err != nil {
		t.Fatalf("CreateStoragePool: %v", err)
	}

	stream, err := adminCli.WatchStorageBackends(ctx, connect.NewRequest(&arkv1.WatchStorageBackendsRequest{}))
	if err != nil {
		t.Fatalf("WatchStorageBackends: %v", err)
	}
	byName := make(map[string]*arkv1.StoragePool)
	for stream.Receive() {
		m := stream.Msg()
		if m.Pool != nil {
			byName[m.Pool.Name] = m.Pool
		}
		if m.EventType == arkv1.WatchEventType_WATCH_EVENT_TYPE_SNAPSHOT && m.Backend == nil && m.Pool == nil && m.DeletedPoolName == "" {
			break
		}
	}
	if byName["local-path"] == nil || !byName["local-path"].DefaultPool || byName["nfs-fast"] == nil || byName["nfs-fast"].DefaultPool {
		t.Fatalf("unexpected initial snapshot defaults: local-path=%+v nfs-fast=%+v", byName["local-path"], byName["nfs-fast"])
	}

	if _, err := adminCli.SetDefaultStoragePool(ctx, connect.NewRequest(&arkv1.SetDefaultStoragePoolRequest{Name: "nfs-fast"})); err != nil {
		t.Fatalf("SetDefaultStoragePool: %v", err)
	}

	sawDemoted := false
	sawPromoted := false
	for !(sawDemoted && sawPromoted) {
		if !stream.Receive() {
			t.Fatalf("stream ended before both demoted and promoted UPSERTs arrived (demoted=%v promoted=%v err=%v)", sawDemoted, sawPromoted, stream.Err())
		}
		m := stream.Msg()
		if m.EventType == arkv1.WatchEventType_WATCH_EVENT_TYPE_UPSERT && m.Pool != nil {
			byName[m.Pool.Name] = m.Pool
			if m.Pool.Name == "local-path" && !m.Pool.DefaultPool {
				sawDemoted = true
			}
			if m.Pool.Name == "nfs-fast" && m.Pool.DefaultPool {
				sawPromoted = true
			}
		}
	}
	defaultCount := 0
	for _, p := range byName {
		if p.DefaultPool {
			defaultCount++
		}
	}
	if defaultCount != 1 || byName["local-path"].DefaultPool || !byName["nfs-fast"].DefaultPool {
		t.Fatalf("expected single default pool nfs-fast after switch, count=%d local-path=%+v nfs-fast=%+v", defaultCount, byName["local-path"], byName["nfs-fast"])
	}
}
