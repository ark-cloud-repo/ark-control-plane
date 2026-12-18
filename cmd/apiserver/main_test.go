package main

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	"github.com/ark-cloud-os/ark-control-plane/pkg/consoleproxy"
	"github.com/ark-cloud-os/ark-control-plane/pkg/gitengine"
	"github.com/ark-cloud-os/ark-control-plane/pkg/images"
	"github.com/ark-cloud-os/ark-control-plane/pkg/server"
	"github.com/ark-cloud-os/ark-control-plane/pkg/storageadmin"
	"github.com/ark-cloud-os/ark-control-plane/pkg/tlsutil"
	"github.com/ark-cloud-os/ark-control-plane/pkg/upgrade"
	"github.com/ark-cloud-os/ark-control-plane/pkg/validator"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"github.com/ark-cloud-os/ark-proto/gen/go/ark/v1/arkv1connect"
	"net/http/httptest"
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
	obs.UpdateBackendRuntimeState("csi-driver-nfs", arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_READY, "", 1, 1)
	if !stream.Receive() {
		t.Fatalf("expected broadcast on changed backend runtime state, err=%v", stream.Err())
	}
	if stream.Msg().Backend == nil || stream.Msg().Backend.Id != "csi-driver-nfs" || stream.Msg().Backend.Status != arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_READY {
		t.Fatalf("unexpected WatchStorageBackends message: %+v", stream.Msg())
	}

	obs.UpdateBackendRuntimeState("csi-driver-nfs", arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_READY, "", 1, 1)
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
			t.Fatalf("expected no duplicate broadcast for identical runtime state, got %+v", stream.Msg())
		}
	}
}
