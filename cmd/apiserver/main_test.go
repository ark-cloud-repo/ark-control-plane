package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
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
	"github.com/ark-cloud-os/ark-control-plane/pkg/consoleproxy"
	"github.com/ark-cloud-os/ark-control-plane/pkg/gitengine"
	"github.com/ark-cloud-os/ark-control-plane/pkg/images"
	"github.com/ark-cloud-os/ark-control-plane/pkg/server"
	"github.com/ark-cloud-os/ark-control-plane/pkg/storageadmin"
	"github.com/ark-cloud-os/ark-control-plane/pkg/tlsutil"
	"github.com/ark-cloud-os/ark-control-plane/pkg/upgrade"
	"github.com/ark-cloud-os/ark-control-plane/pkg/validator"
	"github.com/ark-cloud-os/ark-control-plane/pkg/watchdog"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"github.com/ark-cloud-os/ark-proto/gen/go/ark/v1/arkv1connect"
	"golang.org/x/net/http2"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/types/known/timestamppb"
	"k8s.io/apimachinery/pkg/types"
	k8sfake "k8s.io/client-go/kubernetes/fake"
)

func TestBuildProductionImageSSRFPolicyBlocksAllNodeIPsAndUnsynced(t *testing.T) {
	ctx := context.Background()
	store := cache.NewStore(true)
	store.UpsertNode(&arkv1.Node{
		Name:           "ark-lab-01",
		InternalIp:     "192.168.200.72",
		CpuCores:       8,
		MemoryTotalMib: 16384,
		Ready:          true,
	})
	store.SetNodeInternalIPs("ark-lab-01", []string{"192.168.200.72", "10.96.0.72"})

	synced := false
	policy, err := buildProductionImageSSRFPolicy(
		true,
		false,
		"192.168.200.0/24,10.0.0.0/8",
		true,
		func() bool { return synced },
		store,
	)
	if err != nil {
		t.Fatalf("buildProductionImageSSRFPolicy: %v", err)
	}

	if _, _, _, err := images.ResolveAndSelectPinnedIP(ctx, "https://192.168.200.55/ok.qcow2", policy); !errors.Is(err, images.ErrSSRFBlockedTarget) {
		t.Fatalf("expected ErrSSRFBlockedTarget while node list unsynced, got %v", err)
	}

	synced = true
	for _, nodeIP := range []string{"192.168.200.72", "10.96.0.72"} {
		if _, _, _, err := images.ResolveAndSelectPinnedIP(ctx, "https://"+nodeIP+":30443/api.qcow2", policy); !errors.Is(err, images.ErrSSRFBlockedTarget) {
			t.Fatalf("expected node IP %s blocked even when allowLAN=true, got %v", nodeIP, err)
		}
	}

	if _, _, cls, err := images.ResolveAndSelectPinnedIP(ctx, "https://192.168.200.55/ok.qcow2", policy); err != nil || cls != images.IPClassPrivateLAN {
		t.Fatalf("expected non-node LAN IP allowed once synced, cls=%v err=%v", cls, err)
	}

	if _, parseErr := buildProductionImageSSRFPolicy(false, false, "not-a-cidr", true, func() bool { return true }, store); parseErr == nil || !strings.Contains(parseErr.Error(), "parse CIDR") {
		t.Fatalf("expected CIDR parse failure, got %v", parseErr)
	}
}

func TestExtractProbeCAPEMAndClusterStorageObserver(t *testing.T) {
	dir := t.TempDir()
	bundle, err := tlsutil.EnsureOrLoadTLS(dir, "", "", nil)
	if err != nil {
		t.Fatalf("EnsureOrLoadTLS: %v", err)
	}
	gotPEM := extractProbeCAPEM(bundle, "")
	blk, _ := pem.Decode(gotPEM)
	if blk == nil || blk.Type != "CERTIFICATE" {
		t.Fatalf("expected PEM CERTIFICATE from bundle.CACert")
	}
	parsed, err := x509.ParseCertificate(blk.Bytes)
	if err != nil || !parsed.Equal(bundle.CACert) {
		t.Fatalf("extracted CA cert mismatch: err=%v", err)
	}

	fallbackDir := t.TempDir()
	wantCA := []byte("-----BEGIN CERTIFICATE-----\nCHAIN_CERT_1\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nCHAIN_CERT_2\n-----END CERTIFICATE-----\n")
	if err := os.WriteFile(filepath.Join(fallbackDir, "ca.crt"), wantCA, 0o644); err != nil {
		t.Fatalf("WriteFile ca.crt: %v", err)
	}
	if got := extractProbeCAPEM(bundle, filepath.Join(fallbackDir, "tls.crt")); string(got) != string(wantCA) {
		t.Fatalf("expected ca.crt chain preferred over bundle.CACert when tlsCertPath is set, got %q", string(got))
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	eng, err := gitengine.OpenBare(filepath.Join(t.TempDir(), "state.git"), gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("OpenBare: %v", err)
	}
	store := cache.NewStore(true)
	mgr := storageadmin.NewManager(storageadmin.ManagerOptions{Store: store, Engine: eng, SingleNode: true})
	val := validator.NewValidator(store, validator.StandaloneDryRunner{})
	srv := server.NewServerWithOptions(store, eng, val, upgrade.NewManager(store, eng, nil), consoleproxy.NewProxy([]byte("test-secret"), store, nil), server.ServerOptions{
		StorageAdmin: mgr,
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	if _, err := mgr.SetStorageBackendEnabled(ctx, "admin", "127.0.0.1", &arkv1.SetStorageBackendEnabledRequest{
		BackendId: "csi-driver-nfs",
		Enabled:   true,
	}); err != nil {
		t.Fatalf("enable csi-driver-nfs: %v", err)
	}
	cli := arkv1connect.NewStorageAdminServiceClient(ts.Client(), ts.URL)
	stream, err := cli.WatchStorageBackends(ctx, connect.NewRequest(&arkv1.WatchStorageBackendsRequest{}))
	if err != nil {
		t.Fatalf("WatchStorageBackends: %v", err)
	}
	for stream.Receive() {
		m := stream.Msg()
		if m.Backend == nil && m.Pool == nil && m.DeletedPoolName == "" {
			break
		}
	}

	obs := &clusterStorageObserver{ctx: ctx, mgr: mgr, srv: srv}
	obs.UpdateBackendRuntimeState("csi-driver-nfs", 1, arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_READY, true, "", 1, 1)
	if !stream.Receive() {
		t.Fatalf("expected broadcast on changed backend runtime state, err=%v", stream.Err())
	}
	if stream.Msg().Backend == nil || stream.Msg().Backend.Id != "csi-driver-nfs" || stream.Msg().Backend.Status != arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_READY {
		t.Fatalf("unexpected WatchStorageBackends message: %+v", stream.Msg())
	}

	obs.UpdateBackendRuntimeState("csi-driver-nfs", 2, arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_DEGRADED, false, "helm failed", 0, 1)
	if !stream.Receive() {
		t.Fatalf("expected broadcast on DEGRADED state, err=%v", stream.Err())
	}
	if stream.Msg().Backend == nil || stream.Msg().Backend.Status != arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_DEGRADED {
		t.Fatalf("expected DEGRADED update, got %+v", stream.Msg())
	}

	obs.UpdateBackendRuntimeState("csi-driver-nfs", 1, arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_READY, true, "", 1, 1)
	obs.UpdateBackendRuntimeState("csi-driver-nfs", 2, arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_DEGRADED, false, "helm failed", 0, 1)
	dupCtx, dupCancel := context.WithTimeout(ctx, 150*time.Millisecond)
	defer dupCancel()
	dupDone := make(chan bool, 1)
	go func() {
		dupDone <- stream.Receive()
	}()
	select {
	case <-dupCtx.Done():
	case got := <-dupDone:
		if got {
			t.Fatalf("expected stale/duplicate runtime state rejected without broadcast, got %+v", stream.Msg())
		}
	}
	snap, _ := mgr.GetBackendSnapshot(ctx, "csi-driver-nfs")
	if snap == nil || snap.Status != arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_DEGRADED {
		t.Fatalf("expected DEGRADED preserved after stale READY seq, got %+v", snap)
	}
}

type mainStubFenceClient struct{}

func (mainStubFenceClient) VerifyQuiescenceScopeAndCaptureBaseline(_ context.Context) (*storageadmin.QuiescenceScopeBaseline, error) {
	return &storageadmin.QuiescenceScopeBaseline{}, nil
}
func (mainStubFenceClient) InstallPoolFence(_ context.Context, _ string, _ bool, _ string) (storageadmin.PoolFenceRef, error) {
	return storageadmin.PoolFenceRef{}, nil
}
func (mainStubFenceClient) DeletePoolFenceIfUID(_ context.Context, _ string, _ storageadmin.PoolFenceRef) error {
	return nil
}
func (mainStubFenceClient) VerifyPoolFence(_ context.Context, _ string, _ storageadmin.PoolFenceRef) error {
	return nil
}
func (mainStubFenceClient) DryRunFenceAllEndpoints(_ context.Context, _ *storageadmin.QuiescenceScopeBaseline, _ string) error {
	return nil
}
func (mainStubFenceClient) ScrapeAllEndpoints(_ context.Context, _ *storageadmin.QuiescenceScopeBaseline) ([]storageadmin.EndpointScrape, error) {
	return nil, nil
}
func (mainStubFenceClient) UncachedListPVCs(_ context.Context) ([]storageadmin.PVCStatusSummary, error) {
	return nil, nil
}
func (mainStubFenceClient) LiveStorageClassExists(_ context.Context, poolName string) (bool, *storageadmin.StorageClassSummary, error) {
	return true, &storageadmin.StorageClassSummary{Name: poolName, UID: "sc-uid", ResourceVersion: "1"}, nil
}
func (mainStubFenceClient) DeleteLiveStorageClass(_ context.Context, _ string, _ types.UID, _ string) error {
	return nil
}
func (mainStubFenceClient) ListPoolFences(_ context.Context) ([]storageadmin.FenceObjectSummary, error) {
	return nil, nil
}
func (mainStubFenceClient) CreateManagedSecret(_ context.Context, _, _, _ string, _ map[string][]byte) (types.UID, error) {
	return "sec-uid", nil
}
func (mainStubFenceClient) DeleteManagedSecretByUID(_ context.Context, _, _, _ string, _ types.UID) error {
	return nil
}
func (mainStubFenceClient) DeleteCurrentPoolManagedSecret(_ context.Context, _, _, _ string) error {
	return nil
}
func (mainStubFenceClient) VerifyProbeTokenAndPod(_ context.Context, bearerToken, reqNodeName string) (*storageadmin.VerifiedProbePod, error) {
	if bearerToken != "tok-node1" {
		return nil, errors.New("invalid token")
	}
	return &storageadmin.VerifiedProbePod{PodName: "probe-1", PodUID: "uid-1", PodIP: "10.244.0.9", NodeName: reqNodeName}, nil
}
func (mainStubFenceClient) VerifyBackendWorkloadReady(_ context.Context, _ string) error {
	return nil
}

type mainStubProbeClient struct{}

func (mainStubProbeClient) ProbeNodeDisks(_ context.Context, nodeName string, _ storageadmin.VerifiedProbeEndpoint) ([]*arkv1.NodeDisk, error) {
	return []*arkv1.NodeDisk{
		{NodeName: nodeName, DevPath: "/dev/sda", StableId: "/dev/disk/by-id/wwn-0x5000c50000000001", Wwn: "naa.5000c50000000001", Serial: "OS-1", SizeBytes: 32 * 1024 * 1024 * 1024, Classification: arkv1.DiskClassification_DISK_CLASSIFICATION_OS_PROTECTED},
		{NodeName: nodeName, DevPath: "/dev/sdb", StableId: "/dev/disk/by-id/wwn-0x5000c50000002222", Wwn: "naa.5000c50000002222", Serial: "DATA-1", SizeBytes: 100 * 1024 * 1024 * 1024, Classification: arkv1.DiskClassification_DISK_CLASSIFICATION_FREE_RAW},
	}, nil
}

func startMainFakeTalosServer(t *testing.T, failApply bool) (string, *int, func()) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "main-talos-ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, BasicConstraintsValid: true, IsCA: true,
	}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	caCert, _ := x509.ParseCertificate(caDER)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	mkLeaf := func(serial int64, eku x509.ExtKeyUsage, ips []net.IP) ([]byte, []byte) {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "leaf"},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{eku}, IPAddresses: ips,
		}
		der, _ := x509.CreateCertificate(rand.Reader, tmpl, caCert, &k.PublicKey, caKey)
		kDER, _ := x509.MarshalECPrivateKey(k)
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
			pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kDER})
	}
	srvPEM, srvKey := mkLeaf(2, x509.ExtKeyUsageServerAuth, []net.IP{net.ParseIP("127.0.0.1")})
	srvCert, _ := tls.X509KeyPair(srvPEM, srvKey)
	cliPEM, cliKey := mkLeaf(3, x509.ExtKeyUsageClientAuth, nil)
	caPool := x509.NewCertPool()
	caPool.AppendCertsFromPEM(caPEM)

	var mu sync.Mutex
	applyCalls := 0
	frame := func(p []byte) []byte {
		b := make([]byte, 5+len(p))
		binary.BigEndian.PutUint32(b[1:5], uint32(len(p)))
		copy(b[5:], p)
		return b
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/grpc")
		w.Header().Add("Trailer", "Grpc-Status")
		w.Header().Add("Trailer", "Grpc-Message")
		if r.URL.Path == "/cosi.resource.State/Get" {
			mc := []byte("version: v1alpha1\nmachine:\n  type: controlplane\n")
			var mcSpec, spec, res, resp []byte
			mcSpec = protowire.AppendBytes(protowire.AppendTag(mcSpec, 1, protowire.BytesType), mc)
			spec = protowire.AppendBytes(protowire.AppendTag(spec, 1, protowire.BytesType), mcSpec)
			res = protowire.AppendBytes(protowire.AppendTag(res, 2, protowire.BytesType), spec)
			resp = protowire.AppendBytes(protowire.AppendTag(resp, 1, protowire.BytesType), res)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(frame(resp))
			w.Header().Set("Grpc-Status", "0")
			return
		}
		mu.Lock()
		applyCalls++
		mu.Unlock()
		if failApply {
			w.WriteHeader(http.StatusOK)
			w.Header().Set("Grpc-Status", "9")
			w.Header().Set("Grpc-Message", "talos%20apply%20rejected")
			return
		}
		var entry, resp []byte
		entry = protowire.AppendBytes(protowire.AppendTag(entry, 1, protowire.BytesType), nil)
		resp = protowire.AppendBytes(protowire.AppendTag(resp, 1, protowire.BytesType), entry)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(frame(resp))
		w.Header().Set("Grpc-Status", "0")
	}))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{srvCert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: caPool, NextProtos: []string{"h2"}}
	if err := http2.ConfigureServer(srv.Config, &http2.Server{}); err != nil {
		t.Fatalf("ConfigureServer: %v", err)
	}
	srv.StartTLS()
	cfg := "context: ark\ncontexts:\n  ark:\n    endpoints:\n      - " + srv.Listener.Addr().String() + "\n" +
		"    ca: " + base64.StdEncoding.EncodeToString(caPEM) + "\n" +
		"    crt: " + base64.StdEncoding.EncodeToString(cliPEM) + "\n" +
		"    key: " + base64.StdEncoding.EncodeToString(cliKey) + "\n"
	cfgPath := filepath.Join(t.TempDir(), "talosconfig")
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatalf("write talosconfig: %v", err)
	}
	return cfgPath, &applyCalls, srv.Close
}

func TestConfigureStorageAdminOptionsTalosAutoAndGuidedPaths(t *testing.T) {
	ctx := context.Background()
	setup := func(t *testing.T, talosCfgPath string) (*storageadmin.Manager, storageadmin.ManagerOptions) {
		t.Helper()
		eng, err := gitengine.OpenBare(filepath.Join(t.TempDir(), "state.git"), gitengine.NewMutexLease())
		if err != nil {
			t.Fatalf("OpenBare: %v", err)
		}
		store := cache.NewStore(true)
		store.UpsertNode(&arkv1.Node{Name: "ark-lab-01", InternalIp: "192.168.200.72", Ready: true})
		opts := configureStorageAdminOptions("kubernetes", store, eng, k8sfake.NewSimpleClientset(), nil, nil, mainStubProbeClient{}, talosCfgPath, nil)
		if opts.FenceClient == nil || opts.TalosClient == nil || opts.LegacyStamper == nil || opts.ProbeClient == nil {
			t.Fatalf("expected kubernetes storage opts wired (fence/talos/legacy/probe), got %+v", opts)
		}
		if fc, ok := opts.FenceClient.(*storageadmin.KubeFenceClusterClient); !ok {
			t.Fatalf("expected *storageadmin.KubeFenceClusterClient, got %T", opts.FenceClient)
		} else if fc.WithFluxConvergenceTarget("flux-custom", "src-custom", "ks-custom") != fc {
			t.Fatal("expected WithFluxConvergenceTarget to return receiver")
		}
		opts.FenceClient = mainStubFenceClient{}
		mgr := storageadmin.NewManager(opts)
		if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
			t.Fatalf("EnsureStorageInfraSeed: %v", err)
		}
		if _, err := mgr.ReportNodeDisks(ctx, "tok-node1", "sha256:abc", 8444, &arkv1.ReportNodeDisksRequest{
			NodeName:         "ark-lab-01",
			ReportGeneration: 1,
			ObservedAt:       timestamppb.Now(),
			Disks: []*arkv1.NodeDisk{
				{NodeName: "ark-lab-01", DevPath: "/dev/sda", StableId: "/dev/disk/by-id/wwn-0x5000c50000000001", Wwn: "naa.5000c50000000001", Serial: "OS-1", SizeBytes: 32 * 1024 * 1024 * 1024, Classification: arkv1.DiskClassification_DISK_CLASSIFICATION_OS_PROTECTED},
				{NodeName: "ark-lab-01", DevPath: "/dev/sdb", StableId: "/dev/disk/by-id/wwn-0x5000c50000002222", Wwn: "naa.5000c50000002222", Serial: "DATA-1", SizeBytes: 100 * 1024 * 1024 * 1024, Classification: arkv1.DiskClassification_DISK_CLASSIFICATION_FREE_RAW},
			},
		}); err != nil {
			t.Fatalf("ReportNodeDisks: %v", err)
		}
		return mgr, opts
	}

	t.Run("missing_talosconfig_uses_guided_manual_path", func(t *testing.T) {
		mgr, opts := setup(t, filepath.Join(t.TempDir(), "missing-talosconfig"))
		if opts.TalosClient.Configured() {
			t.Fatalf("expected TalosClient.Configured()=false when file absent")
		}
		listResp, err := mgr.ListStorageBackends(ctx)
		if err != nil || listResp.TalosInClusterApiAvailable {
			t.Fatalf("expected TalosInClusterApiAvailable=false, got avail=%v err=%v", listResp.TalosInClusterApiAvailable, err)
		}
		provResp, err := mgr.ProvisionNodeDisk(ctx, "admin", "127.0.0.1", &arkv1.ProvisionNodeDiskRequest{
			NodeName: "ark-lab-01", StableId: "/dev/disk/by-id/wwn-0x5000c50000002222",
			ExpectedSizeBytes: 100 * 1024 * 1024 * 1024, Target: arkv1.HciProvisionTarget_HCI_PROVISION_TARGET_LOCAL_PATH, PoolName: "local-path",
		})
		if err != nil || provResp.TalosPatchApplied || provResp.Disk.ClaimPhase != arkv1.DiskClaimPhase_DISK_CLAIM_PHASE_AWAITING_TALOS_MOUNT {
			t.Fatalf("expected guided AWAITING_TALOS_MOUNT, got resp=%+v err=%v", provResp, err)
		}
	})

	t.Run("configured_talosconfig_applies_once_automatically", func(t *testing.T) {
		cfgPath, applyCalls, closeFn := startMainFakeTalosServer(t, false)
		defer closeFn()
		mgr, opts := setup(t, cfgPath)
		if !opts.TalosClient.Configured() {
			t.Fatalf("expected TalosClient.Configured()=true")
		}
		listResp, err := mgr.ListStorageBackends(ctx)
		if err != nil || !listResp.TalosInClusterApiAvailable {
			t.Fatalf("expected TalosInClusterApiAvailable=true, got avail=%v err=%v", listResp.TalosInClusterApiAvailable, err)
		}
		provResp, err := mgr.ProvisionNodeDisk(ctx, "admin", "127.0.0.1", &arkv1.ProvisionNodeDiskRequest{
			NodeName: "ark-lab-01", StableId: "/dev/disk/by-id/wwn-0x5000c50000002222",
			ExpectedSizeBytes: 100 * 1024 * 1024 * 1024, Target: arkv1.HciProvisionTarget_HCI_PROVISION_TARGET_LOCAL_PATH, PoolName: "local-path",
		})
		if err != nil || !provResp.TalosPatchApplied || *applyCalls != 1 {
			t.Fatalf("expected single automatic Talos apply, calls=%d resp=%+v err=%v", *applyCalls, provResp, err)
		}
	})

	t.Run("configured_talos_api_failure_returns_error_and_marks_degraded", func(t *testing.T) {
		cfgPath, applyCalls, closeFn := startMainFakeTalosServer(t, true)
		defer closeFn()
		mgr, _ := setup(t, cfgPath)
		_, err := mgr.ProvisionNodeDisk(ctx, "admin", "127.0.0.1", &arkv1.ProvisionNodeDiskRequest{
			NodeName: "ark-lab-01", StableId: "/dev/disk/by-id/wwn-0x5000c50000002222",
			ExpectedSizeBytes: 100 * 1024 * 1024 * 1024, Target: arkv1.HciProvisionTarget_HCI_PROVISION_TARGET_LOCAL_PATH, PoolName: "local-path",
		})
		if !errors.Is(err, storageadmin.ErrTalosPatchFailed) || *applyCalls != 1 {
			t.Fatalf("expected ErrTalosPatchFailed after 1 call, got calls=%d err=%v", *applyCalls, err)
		}
		disks, _ := mgr.ListNodeDisks(ctx, &arkv1.ListNodeDisksRequest{NodeName: "ark-lab-01"})
		var foundDegraded bool
		for _, d := range disks.Disks {
			if d.StableId == "/dev/disk/by-id/wwn-0x5000c50000002222" && d.ClaimPhase == arkv1.DiskClaimPhase_DISK_CLAIM_PHASE_DEGRADED {
				foundDegraded = true
			}
		}
		if !foundDegraded {
			t.Fatalf("expected failed Talos claim marked DEGRADED, got %+v", disks.Disks)
		}
	})
}

func TestWireWatchdogRollbackNotify(t *testing.T) {
	ctx := context.Background()
	store := cache.NewStore(true)
	eng, err := gitengine.NewMemory(gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("NewMemory: %v", err)
	}
	bw := watchdog.NewBatchWatchdog(store, eng, nil, nil)
	var mu sync.Mutex
	var gotRev, gotTenant string
	var gotPaths []string
	calls := 0
	wireWatchdogRollbackNotify(bw, func(_ context.Context, revID, tenantID string, paths []string) {
		mu.Lock()
		defer mu.Unlock()
		calls++
		gotRev = revID
		gotTenant = tenantID
		gotPaths = append([]string(nil), paths...)
	})
	vmPath, err := adapters.ManifestPath("prod-core", arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "vm-notify")
	if err != nil {
		t.Fatalf("ManifestPath: %v", err)
	}
	vmYAML, err := adapters.BuildManifest(arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "prod-core", "vm-notify", map[string]any{"vcpu": 1, "memory_mib": 512})
	if err != nil {
		t.Fatalf("BuildManifest: %v", err)
	}
	_, rev, err := eng.CommitBundle(ctx, "admin", "127.0.0.1", "prod-core", "seed vm-notify", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil, []gitengine.BundleOp{{Path: vmPath, Content: vmYAML}})
	if err != nil {
		t.Fatalf("CommitBundle: %v", err)
	}
	rec := watchdog.PendingBatchRecord{
		BatchID:     "tx-rb-notify",
		TenantID:    "prod-core",
		CommitRevID: rev.Id,
		Phase:       "Monitoring",
		Members: []watchdog.BatchMember{
			{
				OperationID: "op-1",
				TenantID:    "prod-core",
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				Name:        "vm-notify",
				OwnerID:     "vm-notify",
				Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
			},
			{
				OperationID: "op-dup",
				TenantID:    "prod-core",
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				Name:        "vm-notify",
				OwnerID:     "vm-notify",
				Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
			},
		},
	}
	if err := bw.RegisterCommittedBatch(rec, nil); err != nil {
		t.Fatalf("RegisterCommittedBatch: %v", err)
	}
	bw.OnWorkloadObserved(ctx, watchdog.WorkloadObservation{
		TenantID:     "prod-core",
		Name:         "vm-notify",
		OwnerID:      "vm-notify",
		Kind:         arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
		Status:       arkv1.WorkloadStatus_WORKLOAD_STATUS_DEGRADED,
		StatusDetail: "Failed",
	})
	mu.Lock()
	defer mu.Unlock()
	if calls != 1 || gotRev == "" || gotTenant != "prod-core" || len(gotPaths) != 1 || !strings.HasPrefix(gotPaths[0], "tenants/prod-core/") {
		t.Fatalf("unexpected rollback notify calls=%d rev=%q tenant=%q paths=%+v", calls, gotRev, gotTenant, gotPaths)
	}
}
