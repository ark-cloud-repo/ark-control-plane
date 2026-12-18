package images

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	kubefake "k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

func r2PoolExists(string) bool {
	return true
}

func r2DefaultPool() string {
	return "ceph-nvme-block"
}

func r2DynamicListKinds() map[schema.GroupVersionResource]string {
	return map[schema.GroupVersionResource]string{
		gvrDataVolume:         "DataVolumeList",
		gvrDataSource:         "DataSourceList",
		gvrUploadTokenRequest: "UploadTokenRequestList",
	}
}

func TestR2ConcurrentCloneReservationsKeepLockUntilAllRelease(t *testing.T) {
	ctx := context.Background()
	reg := NewRegistry(RegistryOptions{
		Backend:     NewMemoryBackend(),
		PoolExists:  r2PoolExists,
		DefaultPool: r2DefaultPool,
	})
	reg.SetLiveSynced(true)
	reg.SyncGitReferences(nil)

	img, err := reg.RegisterOciImage(ctx, &arkv1.RegisterOciImageRequest{
		Name:   "ubuntu-oci-clone",
		OciRef: "ghcr.io/ark/ubuntu:24.04",
	})
	if err != nil {
		t.Fatalf("RegisterOciImage: %v", err)
	}

	res1, rel1, err := reg.ReserveClone(img.Id, "prod-core", "vm-1")
	if err != nil {
		t.Fatalf("ReserveClone 1: %v", err)
	}
	res2, rel2, err := reg.ReserveClone(img.Id, "prod-core", "vm-1")
	if err != nil {
		t.Fatalf("ReserveClone 2: %v", err)
	}
	if res1.ID == 0 || res2.ID == 0 || res1.ID == res2.ID {
		t.Fatalf("expected unique non-zero reservation IDs, got %+v and %+v", res1, res2)
	}

	cur, ok := reg.GetImage(img.Id)
	if !ok || cur.ActiveClones != 1 {
		t.Fatalf("expected ActiveClones=1 for duplicate reservation on same VM, got ok=%v clones=%d", ok, cur.ActiveClones)
	}
	_, rel3, err := reg.ReserveClone(img.Id, "prod-core", "vm-2")
	if err != nil {
		t.Fatalf("ReserveClone 3: %v", err)
	}
	cur, _ = reg.GetImage(img.Id)
	if cur.ActiveClones != 2 {
		t.Fatalf("expected ActiveClones=2 once second VM reserved, got %d", cur.ActiveClones)
	}
	rel3(false)
	cur, _ = reg.GetImage(img.Id)
	if cur.ActiveClones != 1 {
		t.Fatalf("expected ActiveClones=1 after vm-2 release, got %d", cur.ActiveClones)
	}

	rel1(false)
	cur, _ = reg.GetImage(img.Id)
	if cur.ActiveClones != 1 {
		t.Fatalf("expected ActiveClones=1 after releasing handle 1, got %d", cur.ActiveClones)
	}
	if err := reg.DeleteImage(ctx, img.Id); !errors.Is(err, ErrImageInUse) {
		t.Fatalf("expected ErrImageInUse while handle 2 remains active, got %v", err)
	}

	rel2(false)
	cur, _ = reg.GetImage(img.Id)
	if cur.ActiveClones != 0 {
		t.Fatalf("expected ActiveClones=0 after releasing handle 2, got %d", cur.ActiveClones)
	}
	if err := reg.DeleteImage(ctx, img.Id); err != nil {
		t.Fatalf("DeleteImage after all reservations released: %v", err)
	}
}

func TestR2SSRFNodeMultiIPsRedirectIPAndUnsyncedFailClosed(t *testing.T) {
	ctx := context.Background()
	_, lanNet1, _ := net.ParseCIDR("192.168.0.0/16")
	_, lanNet2, _ := net.ParseCIDR("10.0.0.0/8")

	synced := false
	policy := SSRFPolicy{
		AllowPrivateLAN:       true,
		AllowedCIDRs:          []*net.IPNet{lanNet1, lanNet2},
		RequireClusterNodeIPs: true,
		ClusterNodeIPsSynced:  func() bool { return synced },
		ClusterNodeIPs: func() []net.IP {
			return []net.IP{net.ParseIP("192.168.200.72"), net.ParseIP("10.96.0.72")}
		},
		LookupIPAddr: func(_ context.Context, host string) ([]net.IPAddr, error) {
			return []net.IPAddr{{IP: net.ParseIP("1.1.1.1")}}, nil
		},
	}

	if _, _, _, err := ResolveAndSelectPinnedIP(ctx, "https://public.example.invalid/img.qcow2", policy); !errors.Is(err, ErrSSRFBlockedTarget) {
		t.Fatalf("expected ErrSSRFBlockedTarget when node list unsynced, got %v", err)
	}

	synced = true
	policy.LookupIPAddr = func(_ context.Context, host string) ([]net.IPAddr, error) {
		switch host {
		case "node-primary.local":
			return []net.IPAddr{{IP: net.ParseIP("192.168.200.72")}}, nil
		case "node-secondary.local":
			return []net.IPAddr{{IP: net.ParseIP("10.96.0.72")}}, nil
		default:
			return []net.IPAddr{{IP: net.ParseIP("192.168.200.55")}}, nil
		}
	}

	for _, u := range []string{
		"https://node-primary.local/disk.qcow2",
		"https://node-secondary.local/disk.qcow2",
		"https://192.168.200.72/disk.qcow2",
		"https://10.96.0.72/disk.qcow2",
	} {
		if _, _, _, err := ResolveAndSelectPinnedIP(ctx, u, policy); !errors.Is(err, ErrSSRFBlockedTarget) {
			t.Fatalf("expected cluster node IP target %s blocked even with AllowPrivateLAN, got %v", u, err)
		}
	}

	if _, _, cls, err := ResolveAndSelectPinnedIP(ctx, "https://repo.lan.local/ubuntu.qcow2", policy); err != nil || cls != IPClassPrivateLAN {
		t.Fatalf("expected non-node LAN target allowed, cls=%v err=%v", cls, err)
	}

	client := NewPinnedHTTPClient(policy, 5*time.Second, nil)
	prevReq, _ := http.NewRequest(http.MethodGet, "https://repo.lan.local/ubuntu.qcow2", nil)
	redirReq, _ := http.NewRequest(http.MethodGet, "https://10.96.0.72/internal.qcow2", nil)
	if err := client.CheckRedirect(redirReq, []*http.Request{prevReq}); !errors.Is(err, ErrSSRFBlockedTarget) {
		t.Fatalf("expected CheckRedirect IP literal targeting node IP rejected, got %v", err)
	}
}

func TestR2SignedURLRedactionAcrossErrorAndCatalogStreams(t *testing.T) {
	ctx := context.Background()

	if msg := SanitizePublicMessage("dial https://admin:topsecret@files.example.com/a.qcow2?X-Amz-Signature=deadbeef failed"); strings.Contains(msg, "topsecret") || strings.Contains(msg, "deadbeef") {
		t.Fatalf("SanitizePublicMessage leaked secret: %q", msg)
	}
	wrapped := SanitizePublicError(errors.Join(ErrSSRFBlockedTarget, errors.New("GET https://u:p@169.254.169.254/x?token=secret999")))
	if strings.Contains(wrapped.Error(), "secret999") || strings.Contains(wrapped.Error(), "169.254.169.254") {
		t.Fatalf("SanitizePublicError leaked secret URL: %v", wrapped)
	}

	reg := NewRegistry(RegistryOptions{
		Backend:     NewMemoryBackend(),
		PoolExists:  r2PoolExists,
		DefaultPool: r2DefaultPool,
	})
	_, err := reg.CreateImageFromUrl(ctx, &arkv1.CreateImageFromUrlRequest{
		Name:        "blocked-signed",
		Format:      arkv1.ImageFormat_IMAGE_FORMAT_QCOW2,
		SourceUrl:   "https://user:secretpass@127.0.0.1:9443/disk.qcow2?X-Amz-Signature=topsecret123",
		StoragePool: "ceph-nvme-block",
	})
	if err == nil || strings.Contains(err.Error(), "secretpass") || strings.Contains(err.Error(), "topsecret123") || strings.Contains(err.Error(), "127.0.0.1") {
		t.Fatalf("CreateImageFromUrl error leaked signed URL details: %v", err)
	}

	redirectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data?token=meta_secret", http.StatusFound)
	}))
	defer redirectSrv.Close()

	redirReg := NewRegistry(RegistryOptions{
		Backend:     NewMemoryBackend(),
		PoolExists:  r2PoolExists,
		DefaultPool: r2DefaultPool,
		SSRFPolicy: SSRFPolicy{
			AllowHTTP: true,
			LookupIPAddr: func(_ context.Context, _ string) ([]net.IPAddr, error) {
				return []net.IPAddr{{IP: net.ParseIP("198.51.100.42")}}, nil
			},
			DialContext: func(dCtx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(dCtx, network, redirectSrv.Listener.Addr().String())
			},
		},
	})
	watchCtx, watchCancel := context.WithCancel(ctx)
	defer watchCancel()
	watchCh, _ := redirReg.SubscribeAndSnapshot(watchCtx)

	_, redirErr := redirReg.CreateImageFromUrl(ctx, &arkv1.CreateImageFromUrlRequest{
		Name:        "redir-signed",
		Format:      arkv1.ImageFormat_IMAGE_FORMAT_QCOW2,
		SourceUrl:   "http://alice:pw987@cdn.example.invalid/image.qcow2?X-Amz-Signature=url_sig_xyz",
		StoragePool: "ceph-nvme-block",
	})
	if redirErr == nil || strings.Contains(redirErr.Error(), "pw987") || strings.Contains(redirErr.Error(), "url_sig_xyz") || strings.Contains(redirErr.Error(), "meta_secret") {
		t.Fatalf("redirect CreateImageFromUrl leaked secrets: %v", redirErr)
	}

	for _, img := range redirReg.ListImages(arkv1.ImageStatus_IMAGE_STATUS_UNSPECIFIED, arkv1.ImageFormat_IMAGE_FORMAT_UNSPECIFIED, "") {
		if strings.Contains(img.SourceRef, "pw987") || strings.Contains(img.SourceRef, "url_sig_xyz") ||
			strings.Contains(img.StatusMessage, "pw987") || strings.Contains(img.StatusMessage, "url_sig_xyz") || strings.Contains(img.StatusMessage, "meta_secret") {
			t.Fatalf("ListImages leaked secret in catalog entry: %+v", img)
		}
	}

	var failedSeen bool
	for range 4 {
		select {
		case ev := <-watchCh:
			if ev != nil && ev.Image != nil {
				if strings.Contains(ev.Image.SourceRef, "pw987") || strings.Contains(ev.Image.StatusMessage, "meta_secret") || strings.Contains(ev.Image.StatusMessage, "url_sig_xyz") {
					t.Fatalf("WatchImages leaked secret in event: %+v", ev.Image)
				}
				if ev.Image.Status == arkv1.ImageStatus_IMAGE_STATUS_FAILED {
					failedSeen = true
				}
			}
		case <-time.After(100 * time.Millisecond):
		}
	}
	if !failedSeen {
		t.Fatalf("expected FAILED WatchImages event after SSRF redirect rejection")
	}
}

func TestR2WaitDataSourceReadyAndMarkImageVerified(t *testing.T) {
	ctx := context.Background()
	dyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), r2DynamicListKinds())
	kube := kubefake.NewSimpleClientset()
	kb := NewK8sBackend(kube, dyn, "https://upload.cdi.local")

	if err := kb.WaitDataSourceReady(ctx, "missing-img"); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("expected immediate not-found error, got %v", err)
	}

	dvFailed := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "cdi.kubevirt.io/v1beta1",
		"kind":       "DataVolume",
		"metadata":   map[string]any{"name": "img-failed", "namespace": ImagesNamespace},
		"status":     map[string]any{"phase": "Failed"},
	}}
	_, _ = dyn.Resource(gvrDataVolume).Namespace(ImagesNamespace).Create(ctx, dvFailed, metav1.CreateOptions{})
	if err := kb.WaitDataSourceReady(ctx, "img-failed"); err == nil || !strings.Contains(err.Error(), "Failed") {
		t.Fatalf("expected immediate Failed error, got %v", err)
	}

	dv := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "cdi.kubevirt.io/v1beta1",
		"kind":       "DataVolume",
		"metadata":   map[string]any{"name": "img-ready", "namespace": ImagesNamespace},
		"status":     map[string]any{"phase": "ImportInProgress"},
	}}
	ds := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "cdi.kubevirt.io/v1beta1",
		"kind":       "DataSource",
		"metadata":   map[string]any{"name": "img-ready", "namespace": ImagesNamespace},
		"status": map[string]any{
			"conditions": []any{map[string]any{"type": "Ready", "status": "True"}},
		},
	}}
	_, _ = dyn.Resource(gvrDataVolume).Namespace(ImagesNamespace).Create(ctx, dv, metav1.CreateOptions{})
	_, _ = dyn.Resource(gvrDataSource).Namespace(ImagesNamespace).Create(ctx, ds, metav1.CreateOptions{})

	shortCtx, cancelShort := context.WithTimeout(ctx, 150*time.Millisecond)
	err := kb.WaitDataSourceReady(shortCtx, "img-ready")
	cancelShort()
	if err == nil {
		t.Fatalf("WaitDataSourceReady must NOT return ready while DV phase is ImportInProgress")
	}

	doneCh := make(chan error, 1)
	waitCtx, cancelWait := context.WithTimeout(ctx, 3*time.Second)
	defer cancelWait()
	go func() {
		doneCh <- kb.WaitDataSourceReady(waitCtx, "img-ready")
	}()

	time.Sleep(100 * time.Millisecond)
	dv.Object["status"] = map[string]any{"phase": "Succeeded"}
	_, _ = dyn.Resource(gvrDataVolume).Namespace(ImagesNamespace).Update(ctx, dv, metav1.UpdateOptions{})

	if err := <-doneCh; err != nil {
		t.Fatalf("expected WaitDataSourceReady to succeed once both DV=Succeeded and DS=Ready: %v", err)
	}

	if err := kb.MarkImageVerified(ctx, "img-ready", "deadbeef", 1234, 20); err != nil {
		t.Fatalf("MarkImageVerified: %v", err)
	}
	gotDS, err := dyn.Resource(gvrDataSource).Namespace(ImagesNamespace).Get(ctx, "img-ready", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get verified DataSource: %v", err)
	}
	if gotDS.GetAnnotations()["ark.cloud/image-verified"] != "true" {
		t.Fatalf("expected verified annotation on DataSource, got %v", gotDS.GetAnnotations())
	}
	gotDV, err := dyn.Resource(gvrDataVolume).Namespace(ImagesNamespace).Get(ctx, "img-ready", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get verified DataVolume: %v", err)
	}
	if gotDV.GetAnnotations()["ark.cloud/image-verified"] != "true" {
		t.Fatalf("expected verified annotation on DataVolume, got %v", gotDV.GetAnnotations())
	}
}

func TestR2UploadCancelUnblocksPipeSweepAndExpiredComplete(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(1700000000, 0)
	var nowMu sync.Mutex

	backend := NewMemoryBackend()
	var uploadStarted atomic.Bool
	unblockCh := make(chan struct{})
	backend.OnUploadHook = func(hookCtx context.Context, _ string, _ io.Reader) ([]byte, error) {
		uploadStarted.Store(true)
		<-hookCtx.Done()
		close(unblockCh)
		return nil, hookCtx.Err()
	}

	reg := NewRegistry(RegistryOptions{
		Backend:           backend,
		PoolExists:        r2PoolExists,
		DefaultPool:       r2DefaultPool,
		MaxUploadSlots:    1,
		UploadIdleTimeout: 5 * time.Minute,
		Now: func() time.Time {
			nowMu.Lock()
			defer nowMu.Unlock()
			return now
		},
	})

	payload := makeQCOW2Bytes(1<<30, 512)
	initRes, err := reg.InitImageUpload(ctx, "ops@ark", &arkv1.InitImageUploadRequest{
		Name:              "stalled-upload",
		Format:            arkv1.ImageFormat_IMAGE_FORMAT_QCOW2,
		StoragePool:       "ceph-nvme-block",
		ExpectedSizeBytes: uint64(len(payload)),
		VirtualDiskGib:    10,
	})
	if err != nil {
		t.Fatalf("InitImageUpload: %v", err)
	}

	chunkErrCh := make(chan error, 1)
	go func() {
		_, cErr := reg.UploadImageChunk(ctx, "ops@ark", &arkv1.UploadImageChunkRequest{
			ImageId:            initRes.Image.Id,
			UploadSessionToken: initRes.UploadSessionToken,
			SequenceNumber:     0,
			ByteOffset:         0,
			Data:               payload,
		})
		chunkErrCh <- cErr
	}()

	deadline := time.Now().Add(2 * time.Second)
	for !uploadStarted.Load() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !uploadStarted.Load() {
		t.Fatalf("expected blocking backend upload hook to start")
	}

	aborted, err := reg.AbortImageUpload(ctx, "ops@ark", &arkv1.AbortImageUploadRequest{
		ImageId:            initRes.Image.Id,
		UploadSessionToken: initRes.UploadSessionToken,
		Reason:             "operator abort",
	})
	if err != nil {
		t.Fatalf("AbortImageUpload must succeed without blocking on pipe write lock: %v", err)
	}
	if aborted.Status != arkv1.ImageStatus_IMAGE_STATUS_FAILED {
		t.Fatalf("expected FAILED status, got %v", aborted.Status)
	}

	select {
	case cErr := <-chunkErrCh:
		if cErr == nil {
			t.Fatalf("expected stalled UploadImageChunk to fail after pipe abort")
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("stalled UploadImageChunk remained blocked after AbortImageUpload")
	}
	select {
	case <-unblockCh:
	case <-time.After(2 * time.Second):
		t.Fatalf("backend upload goroutine did not unblock")
	}
	if _, exists := backend.Volumes[initRes.Image.Id]; exists {
		t.Fatalf("expected aborted backend volume deleted")
	}

	backend.OnUploadHook = nil
	small := makeQCOW2Bytes(1<<30, 512)
	sum := sha256.Sum256(small)
	init2, err := reg.InitImageUpload(ctx, "ops@ark", &arkv1.InitImageUploadRequest{
		Name:              "expired-before-sweep",
		Format:            arkv1.ImageFormat_IMAGE_FORMAT_QCOW2,
		StoragePool:       "ceph-nvme-block",
		ExpectedSizeBytes: uint64(len(small)),
		VirtualDiskGib:    10,
	})
	if err != nil {
		t.Fatalf("InitImageUpload 2 (slot must be free after abort): %v", err)
	}
	if _, err := reg.UploadImageChunk(ctx, "ops@ark", &arkv1.UploadImageChunkRequest{
		ImageId:            init2.Image.Id,
		UploadSessionToken: init2.UploadSessionToken,
		SequenceNumber:     0,
		ByteOffset:         0,
		Data:               small,
	}); err != nil {
		t.Fatalf("UploadImageChunk 2: %v", err)
	}

	nowMu.Lock()
	now = now.Add(6 * time.Minute)
	nowMu.Unlock()

	if _, err := reg.CompleteImageUpload(ctx, "ops@ark", &arkv1.CompleteImageUploadRequest{
		ImageId:            init2.Image.Id,
		UploadSessionToken: init2.UploadSessionToken,
		TotalChunks:        1,
		TotalBytes:         uint64(len(small)),
		Sha256Checksum:     hex.EncodeToString(sum[:]),
	}); !errors.Is(err, ErrUploadSessionExpired) {
		t.Fatalf("expected ErrUploadSessionExpired in CompleteImageUpload even before SweepExpiredUploads, got %v", err)
	}
}

func TestR2QCOW2Exact36864HeaderBoundaryBytes(t *testing.T) {
	ctx := context.Background()
	backend := NewMemoryBackend()
	reg := NewRegistry(RegistryOptions{
		Backend:     backend,
		PoolExists:  r2PoolExists,
		DefaultPool: r2DefaultPool,
	})

	payload := makeQCOW2Bytes(2<<30, 16+HeaderProbeBytes+128)
	for i := 112; i < len(payload); i++ {
		payload[i] = byte((i*31 + 7) & 0xff)
	}
	sum := sha256.Sum256(payload)
	wantSHA := hex.EncodeToString(sum[:])

	initRes, err := reg.InitImageUpload(ctx, "ops@ark", &arkv1.InitImageUploadRequest{
		Name:              "boundary-qcow2",
		Format:            arkv1.ImageFormat_IMAGE_FORMAT_QCOW2,
		StoragePool:       "ceph-nvme-block",
		ExpectedSizeBytes: uint64(len(payload)),
		VirtualDiskGib:    10,
		Sha256Checksum:    wantSHA,
	})
	if err != nil {
		t.Fatalf("InitImageUpload: %v", err)
	}

	split1 := 16
	split2 := 16 + HeaderProbeBytes
	if _, err := reg.UploadImageChunk(ctx, "ops@ark", &arkv1.UploadImageChunkRequest{
		ImageId:            initRes.Image.Id,
		UploadSessionToken: initRes.UploadSessionToken,
		SequenceNumber:     0,
		ByteOffset:         0,
		Data:               payload[:split1],
	}); err != nil {
		t.Fatalf("chunk 0 (16B): %v", err)
	}
	if _, err := reg.UploadImageChunk(ctx, "ops@ark", &arkv1.UploadImageChunkRequest{
		ImageId:            initRes.Image.Id,
		UploadSessionToken: initRes.UploadSessionToken,
		SequenceNumber:     1,
		ByteOffset:         uint64(split1),
		Data:               payload[split1:split2],
	}); err != nil {
		t.Fatalf("chunk 1 (36864B boundary): %v", err)
	}
	if _, err := reg.UploadImageChunk(ctx, "ops@ark", &arkv1.UploadImageChunkRequest{
		ImageId:            initRes.Image.Id,
		UploadSessionToken: initRes.UploadSessionToken,
		SequenceNumber:     2,
		ByteOffset:         uint64(split2),
		Data:               payload[split2:],
	}); err != nil {
		t.Fatalf("chunk 2 (tail 128B): %v", err)
	}

	doneImg, err := reg.CompleteImageUpload(ctx, "ops@ark", &arkv1.CompleteImageUploadRequest{
		ImageId:            initRes.Image.Id,
		UploadSessionToken: initRes.UploadSessionToken,
		TotalChunks:        3,
		TotalBytes:         uint64(len(payload)),
		Sha256Checksum:     wantSHA,
	})
	if err != nil {
		t.Fatalf("CompleteImageUpload: %v", err)
	}
	if doneImg.Status != arkv1.ImageStatus_IMAGE_STATUS_READY || doneImg.VirtualDiskGib != 2 {
		t.Fatalf("unexpected completed image state: %+v", doneImg)
	}
	gotData := backend.Volumes[initRes.Image.Id].Data
	if !bytes.Equal(gotData, payload) {
		t.Fatalf("backend byte stream mismatch across 36864B boundary: got %d bytes want %d bytes", len(gotData), len(payload))
	}
}

func TestR2WatchOverflowAndActiveClonesBroadcast(t *testing.T) {
	ctx := context.Background()
	reg := NewRegistry(RegistryOptions{
		Backend:     NewMemoryBackend(),
		PoolExists:  r2PoolExists,
		DefaultPool: r2DefaultPool,
	})
	img, err := reg.RegisterOciImage(ctx, &arkv1.RegisterOciImageRequest{
		Name:   "watch-oci",
		OciRef: "ghcr.io/ark/debian:12",
	})
	if err != nil {
		t.Fatalf("RegisterOciImage: %v", err)
	}

	watchCtx, cancelWatch := context.WithCancel(ctx)
	defer cancelWatch()
	healthyCh, snap := reg.SubscribeAndSnapshot(watchCtx)
	if len(snap) != 1 || snap[0].Id != img.Id {
		t.Fatalf("expected 1 snapshot image, got %+v", snap)
	}
	slowCh, _ := reg.SubscribeAndSnapshot(watchCtx)

	_, rel, err := reg.ReserveClone(img.Id, "prod-core", "vm-watch")
	if err != nil {
		t.Fatalf("ReserveClone: %v", err)
	}

	select {
	case ev := <-healthyCh:
		if ev == nil || ev.EventType != arkv1.WatchEventType_WATCH_EVENT_TYPE_UPSERT || ev.Image == nil || ev.Image.ActiveClones != 1 {
			t.Fatalf("expected UPSERT ActiveClones=1, got %+v", ev)
		}
	case <-time.After(time.Second):
		t.Fatalf("timed out waiting for ActiveClones=1 UPSERT")
	}

	rel(false)
	select {
	case ev := <-healthyCh:
		if ev == nil || ev.EventType != arkv1.WatchEventType_WATCH_EVENT_TYPE_UPSERT || ev.Image == nil || ev.Image.ActiveClones != 0 {
			t.Fatalf("expected UPSERT ActiveClones=0 on release, got %+v", ev)
		}
	case <-time.After(time.Second):
		t.Fatalf("timed out waiting for ActiveClones=0 UPSERT")
	}

	for i := 0; i < 80; i++ {
		_, rFn, rErr := reg.ReserveClone(img.Id, "prod-core", "vm-burst")
		if rErr != nil {
			t.Fatalf("ReserveClone burst %d: %v", i, rErr)
		}
		select {
		case <-healthyCh:
		default:
		}
		rFn(false)
		select {
		case <-healthyCh:
		default:
		}
	}

	closed := false
	for i := 0; i < 80; i++ {
		_, ok := <-slowCh
		if !ok {
			closed = true
			break
		}
	}
	if !closed {
		t.Fatalf("expected non-draining slow watcher channel to be evicted and closed on overflow")
	}
}

func TestR3CompleteUploadProtectedAgainstConcurrentDeleteAndInformer(t *testing.T) {
	ctx := context.Background()
	backend := NewMemoryBackend()
	payload := makeQCOW2Bytes(2<<30, 4096)
	sum := sha256.Sum256(payload)
	wantSHA := hex.EncodeToString(sum[:])

	var reg *Registry
	var hookErr error
	backend.OnMarkVerifiedHook = func(hCtx context.Context, id string) error {
		reg.UpsertObservedImage(&arkv1.CatalogImage{
			Id:     id,
			Status: arkv1.ImageStatus_IMAGE_STATUS_READY,
		})
		if delErr := reg.DeleteImage(hCtx, id); !errors.Is(delErr, ErrImageInUse) {
			hookErr = delErr
		}
		reg.RemoveObservedImage(id)
		return nil
	}

	reg = NewRegistry(RegistryOptions{
		Backend:        backend,
		PoolExists:     r2PoolExists,
		DefaultPool:    r2DefaultPool,
		MaxUploadSlots: 1,
	})
	reg.SetLiveSynced(true)
	reg.SyncGitReferences(nil)

	initRes, err := reg.InitImageUpload(ctx, "ops@ark", &arkv1.InitImageUploadRequest{
		Name:              "complete-race",
		Format:            arkv1.ImageFormat_IMAGE_FORMAT_QCOW2,
		StoragePool:       "ceph-nvme-block",
		ExpectedSizeBytes: uint64(len(payload)),
		VirtualDiskGib:    10,
		Sha256Checksum:    wantSHA,
	})
	if err != nil {
		t.Fatalf("InitImageUpload: %v", err)
	}
	if _, err := reg.UploadImageChunk(ctx, "ops@ark", &arkv1.UploadImageChunkRequest{
		ImageId:            initRes.Image.Id,
		UploadSessionToken: initRes.UploadSessionToken,
		SequenceNumber:     0,
		ByteOffset:         0,
		Data:               payload,
	}); err != nil {
		t.Fatalf("UploadImageChunk: %v", err)
	}
	doneImg, err := reg.CompleteImageUpload(ctx, "ops@ark", &arkv1.CompleteImageUploadRequest{
		ImageId:            initRes.Image.Id,
		UploadSessionToken: initRes.UploadSessionToken,
		TotalChunks:        1,
		TotalBytes:         uint64(len(payload)),
		Sha256Checksum:     wantSHA,
	})
	if err != nil {
		t.Fatalf("CompleteImageUpload: %v", err)
	}
	if hookErr != nil {
		t.Fatalf("expected DeleteImage blocked with ErrImageInUse during upload completion, hook saw err=%v", hookErr)
	}
	if doneImg.Status != arkv1.ImageStatus_IMAGE_STATUS_READY {
		t.Fatalf("expected READY image, got %+v", doneImg)
	}

	backend.OnMarkVerifiedHook = nil
	if err := reg.DeleteImage(ctx, initRes.Image.Id); err != nil {
		t.Fatalf("expected DeleteImage to succeed once upload completed, got %v", err)
	}

	init2, err := reg.InitImageUpload(ctx, "ops@ark", &arkv1.InitImageUploadRequest{
		Name:              "slot-released",
		Format:            arkv1.ImageFormat_IMAGE_FORMAT_QCOW2,
		StoragePool:       "ceph-nvme-block",
		ExpectedSizeBytes: uint64(len(payload)),
		VirtualDiskGib:    10,
	})
	if err != nil {
		t.Fatalf("InitImageUpload 2: %v", err)
	}
	if _, err := reg.UploadImageChunk(ctx, "ops@ark", &arkv1.UploadImageChunkRequest{
		ImageId:            init2.Image.Id,
		UploadSessionToken: init2.UploadSessionToken,
		SequenceNumber:     0,
		ByteOffset:         0,
		Data:               payload,
	}); err != nil {
		t.Fatalf("expected upload slot released after CompleteImageUpload, got %v", err)
	}
}

func TestR3WatchEventsMaintainFIFOOrderingWithSnapshot(t *testing.T) {
	ctx := context.Background()
	reg := NewRegistry(RegistryOptions{
		Backend:     NewMemoryBackend(),
		PoolExists:  r2PoolExists,
		DefaultPool: r2DefaultPool,
	})
	reg.SetLiveSynced(true)
	reg.SyncGitReferences(nil)

	img, err := reg.RegisterOciImage(ctx, &arkv1.RegisterOciImageRequest{
		Name:   "fifo-oci",
		OciRef: "ghcr.io/ark/alpine:3.20",
	})
	if err != nil {
		t.Fatalf("RegisterOciImage: %v", err)
	}

	watchCtx, cancelWatch := context.WithCancel(ctx)
	defer cancelWatch()

	for round := 0; round < 30; round++ {
		_, rel, rErr := reg.ReserveClone(img.Id, "prod-core", "vm-fifo")
		if rErr != nil {
			t.Fatalf("ReserveClone round %d: %v", round, rErr)
		}
		subCh, snap := reg.SubscribeAndSnapshot(watchCtx)
		if len(snap) != 1 || snap[0].ActiveClones != 1 {
			t.Fatalf("round %d: expected snapshot ActiveClones=1, got %+v", round, snap)
		}
		reg.SyncLiveReferences(map[string]map[string]struct{}{
			img.Id: {"prod-core/vm-live-extra": {}},
		})
		rel(false)
		reg.SyncLiveReferences(nil)

		ev1 := <-subCh
		ev2 := <-subCh
		ev3 := <-subCh
		if ev1.Image.ActiveClones != 2 || ev2.Image.ActiveClones != 1 || ev3.Image.ActiveClones != 0 {
			t.Fatalf("round %d: out-of-order ActiveClones watch events [%d, %d, %d]", round, ev1.Image.ActiveClones, ev2.Image.ActiveClones, ev3.Image.ActiveClones)
		}
	}
}

func TestR3AbortCleanupFailurePropagatedAndRetriedBySweep(t *testing.T) {
	ctx := context.Background()
	backend := NewMemoryBackend()
	var failDelete atomic.Bool
	failDelete.Store(true)
	backend.OnDeleteHook = func(_ context.Context, _ string, _ arkv1.ImageSourceType) error {
		if failDelete.Load() {
			return errors.New("simulated k8s apiserver transient error")
		}
		return nil
	}

	reg := NewRegistry(RegistryOptions{
		Backend:     backend,
		PoolExists:  r2PoolExists,
		DefaultPool: r2DefaultPool,
	})

	payload := makeQCOW2Bytes(1<<30, 512)
	initRes, err := reg.InitImageUpload(ctx, "ops@ark", &arkv1.InitImageUploadRequest{
		Name:              "cleanup-retry",
		Format:            arkv1.ImageFormat_IMAGE_FORMAT_QCOW2,
		StoragePool:       "ceph-nvme-block",
		ExpectedSizeBytes: uint64(len(payload)),
		VirtualDiskGib:    10,
	})
	if err != nil {
		t.Fatalf("InitImageUpload: %v", err)
	}

	_, abortErr := reg.AbortImageUpload(ctx, "ops@ark", &arkv1.AbortImageUploadRequest{
		ImageId:            initRes.Image.Id,
		UploadSessionToken: initRes.UploadSessionToken,
		Reason:             "operator cancel",
	})
	if !errors.Is(abortErr, ErrUploadCleanupFailed) {
		t.Fatalf("expected ErrUploadCleanupFailed when DeleteImageObjects fails, got %v", abortErr)
	}
	if _, stillExists := backend.Volumes[initRes.Image.Id]; !stillExists {
		t.Fatalf("expected backend volume retained while delete failing")
	}

	failDelete.Store(false)
	swept := reg.SweepExpiredUploads(ctx)
	if swept < 1 {
		t.Fatalf("expected SweepExpiredUploads to retry pending cleanup and report >=1 swept, got %d", swept)
	}
	if _, stillExists := backend.Volumes[initRes.Image.Id]; stillExists {
		t.Fatalf("expected SweepExpiredUploads to finish deleting leftover volume")
	}

	dyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), r2DynamicListKinds())
	kube := kubefake.NewSimpleClientset()
	managedLabels := map[string]any{
		"ark.cloud/catalog-image":      "true",
		"app.kubernetes.io/managed-by": "ark-control-plane",
	}
	managedStrLabels := map[string]string{
		"ark.cloud/catalog-image":      "true",
		"app.kubernetes.io/managed-by": "ark-control-plane",
	}
	_, _ = dyn.Resource(gvrDataSource).Namespace(ImagesNamespace).Create(ctx, &unstructured.Unstructured{
		Object: map[string]any{"apiVersion": "cdi.kubevirt.io/v1beta1", "kind": "DataSource", "metadata": map[string]any{"name": "partial-id", "namespace": ImagesNamespace, "uid": "uid-ds-partial-id", "labels": managedLabels}},
	}, metav1.CreateOptions{})
	_, _ = dyn.Resource(gvrDataVolume).Namespace(ImagesNamespace).Create(ctx, &unstructured.Unstructured{
		Object: map[string]any{"apiVersion": "cdi.kubevirt.io/v1beta1", "kind": "DataVolume", "metadata": map[string]any{"name": "partial-id", "namespace": ImagesNamespace, "uid": "uid-dv-partial-id", "labels": managedLabels}},
	}, metav1.CreateOptions{})
	_, _ = kube.CoreV1().PersistentVolumeClaims(ImagesNamespace).Create(ctx, &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{Name: "partial-id", Namespace: ImagesNamespace, UID: types.UID("uid-pvc-partial-id"), Labels: managedStrLabels},
	}, metav1.CreateOptions{})

	dyn.PrependReactor("delete", "datasources", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("datasource delete blocked")
	})

	kb := NewK8sBackend(kube, dyn, "https://upload.cdi.local")
	delErr := kb.DeleteImageObjects(ctx, "partial-id", arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_UPLOAD)
	if delErr == nil || !strings.Contains(delErr.Error(), "datasource delete blocked") {
		t.Fatalf("expected datasource delete error propagated, got %v", delErr)
	}
	if _, dvErr := dyn.Resource(gvrDataVolume).Namespace(ImagesNamespace).Get(ctx, "partial-id", metav1.GetOptions{}); dvErr == nil {
		t.Fatalf("expected DataVolume deleted even when DataSource delete failed")
	}
	if _, pvcErr := kube.CoreV1().PersistentVolumeClaims(ImagesNamespace).Get(ctx, "partial-id", metav1.GetOptions{}); pvcErr == nil {
		t.Fatalf("expected PVC deleted even when DataSource delete failed")
	}
}

func TestR4PendingCleanupBlocksDelayedReadyResurrectionCloneAndSweepCancellation(t *testing.T) {
	ctx := context.Background()
	dyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), r2DynamicListKinds())
	kube := kubefake.NewSimpleClientset()
	_, _ = dyn.Resource(gvrDataSource).Namespace(ImagesNamespace).Create(ctx, &unstructured.Unstructured{
		Object: map[string]any{"apiVersion": "cdi.kubevirt.io/v1beta1", "kind": "DataSource", "metadata": map[string]any{"name": "dv-fail", "namespace": ImagesNamespace}},
	}, metav1.CreateOptions{})
	dyn.PrependReactor("patch", "datavolumes", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("simulated dv patch failure")
	})
	kb := NewK8sBackend(kube, dyn, "https://upload.cdi.local")
	if err := kb.MarkImageVerified(ctx, "dv-fail", "deadbeef", 1024, 10); err == nil {
		t.Fatalf("expected MarkImageVerified to fail when DataVolume patch fails")
	}
	dsObj, dsGetErr := dyn.Resource(gvrDataSource).Namespace(ImagesNamespace).Get(ctx, "dv-fail", metav1.GetOptions{})
	if dsGetErr != nil {
		t.Fatalf("get DataSource dv-fail: %v", dsGetErr)
	}
	if dsObj.GetAnnotations()["ark.cloud/image-verified"] == "true" {
		t.Fatalf("DataSource must not be stamped ark.cloud/image-verified when DataVolume patch failed")
	}

	mem := NewMemoryBackend()
	var failDelete atomic.Bool
	failDelete.Store(true)
	delEntered := make(chan struct{})
	delResume := make(chan struct{})
	var delBlockOnce sync.Once
	var blockDelete atomic.Bool

	mem.OnDeleteHook = func(_ context.Context, _ string, _ arkv1.ImageSourceType) error {
		if blockDelete.Load() {
			delBlockOnce.Do(func() {
				close(delEntered)
				<-delResume
			})
		}
		if failDelete.Load() {
			return errors.New("simulated delete timeout")
		}
		return nil
	}

	reg := NewRegistry(RegistryOptions{
		Backend:     mem,
		PoolExists:  r2PoolExists,
		DefaultPool: r2DefaultPool,
	})
	reg.SetLiveSynced(true)
	reg.SyncGitReferences(nil)

	payload := makeQCOW2Bytes(1<<30, 1024)
	init1, err := reg.InitImageUpload(ctx, "ops@ark", &arkv1.InitImageUploadRequest{
		Name:              "pending-cleanup-no-resurrect",
		Format:            arkv1.ImageFormat_IMAGE_FORMAT_QCOW2,
		StoragePool:       "ceph-nvme-block",
		ExpectedSizeBytes: uint64(len(payload)),
		VirtualDiskGib:    10,
	})
	if err != nil {
		t.Fatalf("InitImageUpload 1: %v", err)
	}
	id1 := init1.Image.Id

	if _, abortErr := reg.AbortImageUpload(ctx, "ops@ark", &arkv1.AbortImageUploadRequest{
		ImageId:            id1,
		UploadSessionToken: init1.UploadSessionToken,
		Reason:             "operator abort",
	}); !errors.Is(abortErr, ErrUploadCleanupFailed) {
		t.Fatalf("expected ErrUploadCleanupFailed, got %v", abortErr)
	}

	cur, ok := reg.GetImage(id1)
	if !ok || cur.Status != arkv1.ImageStatus_IMAGE_STATUS_FAILED || !strings.Contains(cur.StatusMessage, "(cleanup pending retry)") {
		t.Fatalf("expected FAILED with pending retry suffix, got ok=%v cur=%+v", ok, cur)
	}

	reg.UpsertObservedImage(&arkv1.CatalogImage{
		Id:          id1,
		Name:        "pending-cleanup-no-resurrect",
		SourceType:  arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_UPLOAD,
		StoragePool: "ceph-nvme-block",
		Status:      arkv1.ImageStatus_IMAGE_STATUS_READY,
	})
	cur, ok = reg.GetImage(id1)
	if !ok || cur.Status != arkv1.ImageStatus_IMAGE_STATUS_FAILED {
		t.Fatalf("delayed READY upsert must not resurrect pending-cleanup image, got ok=%v cur=%+v", ok, cur)
	}
	if _, _, cloneErr := reg.ReserveClone(id1, "prod-core", "vm-1"); !errors.Is(cloneErr, ErrImageNotReady) {
		t.Fatalf("expected ReserveClone rejected while pending cleanup exists, got %v", cloneErr)
	}

	failDelete.Store(false)
	blockDelete.Store(true)
	sweepDone := make(chan int, 1)
	go func() {
		sweepDone <- reg.SweepExpiredUploads(ctx)
	}()

	<-delEntered
	reg.UpsertObservedImage(&arkv1.CatalogImage{
		Id:          id1,
		Name:        "pending-cleanup-no-resurrect",
		SourceType:  arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_UPLOAD,
		StoragePool: "ceph-nvme-block",
		Status:      arkv1.ImageStatus_IMAGE_STATUS_READY,
	})
	cur, ok = reg.GetImage(id1)
	if !ok || cur.Status == arkv1.ImageStatus_IMAGE_STATUS_READY {
		t.Fatalf("active cleanupInFlight must block READY upsert, got ok=%v cur=%+v", ok, cur)
	}
	if _, _, cloneErr := reg.ReserveClone(id1, "prod-core", "vm-1"); cloneErr == nil {
		t.Fatalf("expected ReserveClone blocked while cleanupInFlight")
	}

	close(delResume)
	if swept := <-sweepDone; swept < 1 {
		t.Fatalf("expected SweepExpiredUploads >= 1, got %d", swept)
	}

	reg.UpsertObservedImage(&arkv1.CatalogImage{
		Id:          id1,
		Name:        "pending-cleanup-no-resurrect",
		SourceType:  arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_UPLOAD,
		StoragePool: "ceph-nvme-block",
		Status:      arkv1.ImageStatus_IMAGE_STATUS_READY,
	})
	if after, exists := reg.GetImage(id1); exists && after.Status == arkv1.ImageStatus_IMAGE_STATUS_READY {
		t.Fatalf("aborted/swept image must stay immune to delayed READY upsert, got %+v", after)
	}
}

func TestR4AbortAndCompleteRaceNeverReturnsFalseSuccessWithoutCleanup(t *testing.T) {
	ctx := context.Background()
	mem := NewMemoryBackend()
	var failVerify atomic.Bool
	var failDelete atomic.Bool
	verifyEntered := make(chan struct{})
	verifyResume := make(chan struct{})
	var gateVerify atomic.Bool
	var verifyOnce sync.Once

	mem.OnMarkVerifiedHook = func(_ context.Context, _ string) error {
		if gateVerify.Load() {
			verifyOnce.Do(func() {
				close(verifyEntered)
				<-verifyResume
			})
		}
		if failVerify.Load() {
			return errors.New("simulated mark verified failure")
		}
		return nil
	}

	abortEntered := make(chan struct{})
	abortResume := make(chan struct{})
	var gateDelete atomic.Bool
	var deleteOnce sync.Once
	mem.OnDeleteHook = func(_ context.Context, _ string, _ arkv1.ImageSourceType) error {
		if gateDelete.Load() {
			deleteOnce.Do(func() {
				close(abortEntered)
				<-abortResume
			})
		}
		if failDelete.Load() {
			return errors.New("simulated DeleteImageObjects failure")
		}
		return nil
	}

	reg := NewRegistry(RegistryOptions{
		Backend:     mem,
		PoolExists:  r2PoolExists,
		DefaultPool: r2DefaultPool,
	})
	reg.SetLiveSynced(true)
	reg.SyncGitReferences(nil)

	payload := makeQCOW2Bytes(2<<30, 2048)
	sum := sha256.Sum256(payload)
	wantSHA := hex.EncodeToString(sum[:])

	initA, err := reg.InitImageUpload(ctx, "ops@ark", &arkv1.InitImageUploadRequest{
		Name:              "verify-fail-cleanup-fail",
		Format:            arkv1.ImageFormat_IMAGE_FORMAT_QCOW2,
		StoragePool:       "ceph-nvme-block",
		ExpectedSizeBytes: uint64(len(payload)),
		VirtualDiskGib:    10,
		Sha256Checksum:    wantSHA,
	})
	if err != nil {
		t.Fatalf("InitImageUpload A: %v", err)
	}
	if _, err := reg.UploadImageChunk(ctx, "ops@ark", &arkv1.UploadImageChunkRequest{
		ImageId:            initA.Image.Id,
		UploadSessionToken: initA.UploadSessionToken,
		SequenceNumber:     0,
		ByteOffset:         0,
		Data:               payload,
	}); err != nil {
		t.Fatalf("UploadImageChunk A: %v", err)
	}

	failVerify.Store(true)
	failDelete.Store(true)
	_, compErrA := reg.CompleteImageUpload(ctx, "ops@ark", &arkv1.CompleteImageUploadRequest{
		ImageId:            initA.Image.Id,
		UploadSessionToken: initA.UploadSessionToken,
		TotalChunks:        1,
		TotalBytes:         uint64(len(payload)),
		Sha256Checksum:     wantSHA,
	})
	if !errors.Is(compErrA, ErrUploadCleanupFailed) {
		t.Fatalf("expected ErrUploadCleanupFailed when MarkImageVerified rollback delete fails, got %v", compErrA)
	}
	curA, okA := reg.GetImage(initA.Image.Id)
	if !okA || curA.Status != arkv1.ImageStatus_IMAGE_STATUS_FAILED || !strings.Contains(curA.StatusMessage, "(cleanup pending retry)") {
		t.Fatalf("expected FAILED with pending retry suffix, got ok=%v cur=%+v", okA, curA)
	}
	reg.UpsertObservedImage(&arkv1.CatalogImage{
		Id:     initA.Image.Id,
		Status: arkv1.ImageStatus_IMAGE_STATUS_READY,
	})
	if cur, ok := reg.GetImage(initA.Image.Id); !ok || cur.Status == arkv1.ImageStatus_IMAGE_STATUS_READY {
		t.Fatalf("delayed READY upsert must not resurrect pending-cleanup image, got ok=%v cur=%+v", ok, cur)
	}
	if _, _, cloneErr := reg.ReserveClone(initA.Image.Id, "prod-core", "vm-a"); !errors.Is(cloneErr, ErrImageNotReady) {
		t.Fatalf("expected ReserveClone rejected while pending cleanup exists, got %v", cloneErr)
	}
	failDelete.Store(false)
	if swept := reg.SweepExpiredUploads(ctx); swept < 1 {
		t.Fatalf("expected SweepExpiredUploads >= 1, got %d", swept)
	}
	if afterSweep, ok := reg.GetImage(initA.Image.Id); ok && strings.Contains(afterSweep.StatusMessage, "(cleanup pending retry)") {
		t.Fatalf("expected pending retry suffix cleared after sweep, got %+v", afterSweep)
	}
	reg.UpsertObservedImage(&arkv1.CatalogImage{
		Id:     initA.Image.Id,
		Status: arkv1.ImageStatus_IMAGE_STATUS_READY,
	})
	if afterReady, ok := reg.GetImage(initA.Image.Id); ok && afterReady.Status == arkv1.ImageStatus_IMAGE_STATUS_READY {
		t.Fatalf("swept failed image must stay immune to delayed READY upsert, got %+v", afterReady)
	}

	failVerify.Store(false)
	gateVerify.Store(true)
	initB, err := reg.InitImageUpload(ctx, "ops@ark", &arkv1.InitImageUploadRequest{
		Name:              "complete-wins-abort-race",
		Format:            arkv1.ImageFormat_IMAGE_FORMAT_QCOW2,
		StoragePool:       "ceph-nvme-block",
		ExpectedSizeBytes: uint64(len(payload)),
		VirtualDiskGib:    10,
		Sha256Checksum:    wantSHA,
	})
	if err != nil {
		t.Fatalf("InitImageUpload B: %v", err)
	}
	if _, err := reg.UploadImageChunk(ctx, "ops@ark", &arkv1.UploadImageChunkRequest{
		ImageId:            initB.Image.Id,
		UploadSessionToken: initB.UploadSessionToken,
		SequenceNumber:     0,
		ByteOffset:         0,
		Data:               payload,
	}); err != nil {
		t.Fatalf("UploadImageChunk B: %v", err)
	}

	type completeRes struct {
		img *arkv1.CatalogImage
		err error
	}
	compChB := make(chan completeRes, 1)
	go func() {
		img, cErr := reg.CompleteImageUpload(ctx, "ops@ark", &arkv1.CompleteImageUploadRequest{
			ImageId:            initB.Image.Id,
			UploadSessionToken: initB.UploadSessionToken,
			TotalChunks:        1,
			TotalBytes:         uint64(len(payload)),
			Sha256Checksum:     wantSHA,
		})
		compChB <- completeRes{img: img, err: cErr}
	}()

	<-verifyEntered
	if _, abortErrB := reg.AbortImageUpload(ctx, "ops@ark", &arkv1.AbortImageUploadRequest{
		ImageId:            initB.Image.Id,
		UploadSessionToken: initB.UploadSessionToken,
		Reason:             "racing cancel",
	}); !errors.Is(abortErrB, ErrUploadSessionInvalid) {
		t.Fatalf("expected ErrUploadSessionInvalid on AbortImageUpload while completing, got %v", abortErrB)
	}
	reg.mu.Lock()
	sessB := reg.uploads[initB.Image.Id]
	reg.mu.Unlock()
	if sessB == nil {
		t.Fatalf("expected upload session retained while CompleteImageUpload in verification")
	}
	if _, sweepAbortErr := reg.abortSession(ctx, sessB, "sweep race"); !errors.Is(sweepAbortErr, ErrUploadSessionInvalid) {
		t.Fatalf("expected ErrUploadSessionInvalid on abortSession while completing, got %v", sweepAbortErr)
	}

	close(verifyResume)
	resB := <-compChB
	if resB.err != nil || resB.img == nil || resB.img.Status != arkv1.ImageStatus_IMAGE_STATUS_READY {
		t.Fatalf("expected CompleteImageUpload to succeed with READY, got img=%+v err=%v", resB.img, resB.err)
	}
	if afterB, ok := reg.GetImage(initB.Image.Id); !ok || afterB.Status != arkv1.ImageStatus_IMAGE_STATUS_READY {
		t.Fatalf("expected READY image preserved, got ok=%v cur=%+v", ok, afterB)
	}

	gateVerify.Store(false)
	gateDelete.Store(true)
	initC, err := reg.InitImageUpload(ctx, "ops@ark", &arkv1.InitImageUploadRequest{
		Name:              "abort-wins-complete-race",
		Format:            arkv1.ImageFormat_IMAGE_FORMAT_QCOW2,
		StoragePool:       "ceph-nvme-block",
		ExpectedSizeBytes: uint64(len(payload)),
		VirtualDiskGib:    10,
		Sha256Checksum:    wantSHA,
	})
	if err != nil {
		t.Fatalf("InitImageUpload C: %v", err)
	}
	if _, err := reg.UploadImageChunk(ctx, "ops@ark", &arkv1.UploadImageChunkRequest{
		ImageId:            initC.Image.Id,
		UploadSessionToken: initC.UploadSessionToken,
		SequenceNumber:     0,
		ByteOffset:         0,
		Data:               payload,
	}); err != nil {
		t.Fatalf("UploadImageChunk C: %v", err)
	}

	type abortRes struct {
		img *arkv1.CatalogImage
		err error
	}
	abortChC := make(chan abortRes, 1)
	go func() {
		img, aErr := reg.AbortImageUpload(ctx, "ops@ark", &arkv1.AbortImageUploadRequest{
			ImageId:            initC.Image.Id,
			UploadSessionToken: initC.UploadSessionToken,
			Reason:             "operator abort",
		})
		abortChC <- abortRes{img: img, err: aErr}
	}()

	<-abortEntered
	if _, compErrC := reg.CompleteImageUpload(ctx, "ops@ark", &arkv1.CompleteImageUploadRequest{
		ImageId:            initC.Image.Id,
		UploadSessionToken: initC.UploadSessionToken,
		TotalChunks:        1,
		TotalBytes:         uint64(len(payload)),
		Sha256Checksum:     wantSHA,
	}); !errors.Is(compErrC, ErrUploadSessionInvalid) {
		t.Fatalf("expected ErrUploadSessionInvalid on CompleteImageUpload while aborting, got %v", compErrC)
	}

	close(abortResume)
	resC := <-abortChC
	if resC.err != nil {
		t.Fatalf("expected AbortImageUpload to succeed cleanly, got %v", resC.err)
	}
	if afterC, ok := reg.GetImage(initC.Image.Id); !ok || afterC.Status != arkv1.ImageStatus_IMAGE_STATUS_FAILED {
		t.Fatalf("expected FAILED image after Abort won, got ok=%v cur=%+v", ok, afterC)
	}
}

func TestR4RestartRecoversOrphanedUnverifiedAndCleanupRetryObjects(t *testing.T) {
	ctx := context.Background()

	t.Run("dv_verified_ds_patch_fail_delete_fail_restart_new_registry", func(t *testing.T) {
		mem := NewMemoryBackend()
		var failDSPatch atomic.Bool
		var failDelete atomic.Bool
		failDSPatch.Store(true)
		failDelete.Store(true)

		mem.OnMarkVerifiedHook = func(_ context.Context, _ string) error {
			if failDSPatch.Load() {
				return errors.New("simulated DataSource patch failure after DataVolume verified patch")
			}
			return nil
		}
		mem.OnDeleteHook = func(_ context.Context, _ string, _ arkv1.ImageSourceType) error {
			if failDelete.Load() {
				return errors.New("simulated transient delete failure")
			}
			return nil
		}

		reg1 := NewRegistry(RegistryOptions{
			Backend:     mem,
			PoolExists:  r2PoolExists,
			DefaultPool: r2DefaultPool,
		})
		reg1.SetLiveSynced(true)
		reg1.SyncGitReferences(nil)

		payload := makeQCOW2Bytes(2<<30, 2048)
		sum := sha256.Sum256(payload)
		wantSHA := hex.EncodeToString(sum[:])

		initRes, err := reg1.InitImageUpload(ctx, "ops@ark", &arkv1.InitImageUploadRequest{
			Name:              "restart-orphan-verify-fail",
			Format:            arkv1.ImageFormat_IMAGE_FORMAT_QCOW2,
			StoragePool:       "ceph-nvme-block",
			ExpectedSizeBytes: uint64(len(payload)),
			VirtualDiskGib:    10,
			Sha256Checksum:    wantSHA,
		})
		if err != nil {
			t.Fatalf("InitImageUpload: %v", err)
		}
		imgID := initRes.Image.Id
		if _, err := reg1.UploadImageChunk(ctx, "ops@ark", &arkv1.UploadImageChunkRequest{
			ImageId:            imgID,
			UploadSessionToken: initRes.UploadSessionToken,
			SequenceNumber:     0,
			ByteOffset:         0,
			Data:               payload,
		}); err != nil {
			t.Fatalf("UploadImageChunk: %v", err)
		}
		_, compErr := reg1.CompleteImageUpload(ctx, "ops@ark", &arkv1.CompleteImageUploadRequest{
			ImageId:            imgID,
			UploadSessionToken: initRes.UploadSessionToken,
			TotalChunks:        1,
			TotalBytes:         uint64(len(payload)),
			Sha256Checksum:     wantSHA,
		})
		if !errors.Is(compErr, ErrUploadCleanupFailed) {
			t.Fatalf("expected ErrUploadCleanupFailed before simulated restart, got %v", compErr)
		}
		if _, exists := mem.Volumes[imgID]; !exists {
			t.Fatalf("expected backing object retained when DeleteImageObjects failed")
		}

		reg2 := NewRegistry(RegistryOptions{
			Backend:         mem,
			StartRecovering: true,
			PoolExists:      r2PoolExists,
			DefaultPool:     r2DefaultPool,
		})
		reg2.UpsertObservedImageWithMeta(&arkv1.CatalogImage{
			Id:             imgID,
			Name:           "restart-orphan-verify-fail",
			Format:         arkv1.ImageFormat_IMAGE_FORMAT_QCOW2,
			SourceType:     arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_UPLOAD,
			StoragePool:    "ceph-nvme-block",
			Status:         arkv1.ImageStatus_IMAGE_STATUS_IMPORTING,
			StatusMessage:  "Awaiting verification and DataSource readiness",
			VirtualDiskGib: 10,
		}, ObservedImageMeta{Managed: true, UnverifiedOrphan: true})
		reg2.SyncGitReferences(nil)
		reg2.SetLiveSynced(true)
		reg2.CompleteRestartRecovery()

		cur, ok := reg2.GetImage(imgID)
		if !ok || cur.Status != arkv1.ImageStatus_IMAGE_STATUS_FAILED || !strings.Contains(cur.StatusMessage, "(cleanup pending retry)") {
			t.Fatalf("expected FAILED with cleanup pending retry after restart recovery, got ok=%v cur=%+v", ok, cur)
		}
		if _, _, cloneErr := reg2.ReserveClone(imgID, "prod-core", "vm-1"); !errors.Is(cloneErr, ErrImageNotReady) {
			t.Fatalf("expected ReserveClone rejected for recovered orphan, got %v", cloneErr)
		}
		reg2.UpsertObservedImage(&arkv1.CatalogImage{
			Id:            imgID,
			Status:        arkv1.ImageStatus_IMAGE_STATUS_READY,
			StatusMessage: "Ready",
		})
		if afterReady, _ := reg2.GetImage(imgID); afterReady.Status == arkv1.ImageStatus_IMAGE_STATUS_READY {
			t.Fatalf("delayed READY must be blocked while cleanup retry pending, got %+v", afterReady)
		}

		if swept := reg2.SweepExpiredUploads(ctx); swept != 0 {
			t.Fatalf("expected 0 swept while delete still failing, got %d", swept)
		}
		if _, exists := mem.Volumes[imgID]; !exists {
			t.Fatalf("expected backing object still present after failed sweep")
		}
		if stillPending, _ := reg2.GetImage(imgID); !strings.Contains(stillPending.StatusMessage, "(cleanup pending retry)") {
			t.Fatalf("expected cleanup pending retry retained after failed sweep, got %+v", stillPending)
		}

		failDelete.Store(false)
		if swept := reg2.SweepExpiredUploads(ctx); swept < 1 {
			t.Fatalf("expected SweepExpiredUploads >= 1 once delete succeeds, got %d", swept)
		}
		if _, exists := mem.Volumes[imgID]; exists {
			t.Fatalf("expected backing object deleted after recovery sweep")
		}
		if afterClean, ok := reg2.GetImage(imgID); !ok || afterClean.Status != arkv1.ImageStatus_IMAGE_STATUS_FAILED || strings.Contains(afterClean.StatusMessage, "(cleanup pending retry)") {
			t.Fatalf("expected clean FAILED status after sweep cleanup, got ok=%v cur=%+v", ok, afterClean)
		}
		if err := reg2.DeleteImage(ctx, imgID); err != nil {
			t.Fatalf("DeleteImage after recovered cleanup failed: %v", err)
		}
	})

	t.Run("upload_ready_orphan_and_referenced_orphan_on_restart", func(t *testing.T) {
		mem := NewMemoryBackend()
		unreferencedID := "img-uploadready-orphan"
		referencedID := "img-git-referenced-orphan"
		mem.Volumes[unreferencedID] = &MemoryVolumeRecord{ID: unreferencedID, StoragePool: "ceph-nvme-block"}
		mem.Volumes[referencedID] = &MemoryVolumeRecord{ID: referencedID, StoragePool: "ceph-nvme-block"}

		reg := NewRegistry(RegistryOptions{
			Backend:         mem,
			StartRecovering: true,
			PoolExists:      r2PoolExists,
			DefaultPool:     r2DefaultPool,
		})
		reg.UpsertObservedImageWithMeta(&arkv1.CatalogImage{
			Id:            unreferencedID,
			Name:          "upload-ready-leftover",
			SourceType:    arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_UPLOAD,
			StoragePool:   "ceph-nvme-block",
			Status:        arkv1.ImageStatus_IMAGE_STATUS_IMPORTING,
			StatusMessage: "Awaiting upload stream",
		}, ObservedImageMeta{Managed: true, UnverifiedOrphan: true})
		reg.UpsertObservedImageWithMeta(&arkv1.CatalogImage{
			Id:            referencedID,
			Name:          "referenced-unverified",
			SourceType:    arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_UPLOAD,
			StoragePool:   "ceph-nvme-block",
			Status:        arkv1.ImageStatus_IMAGE_STATUS_IMPORTING,
			StatusMessage: "Awaiting upload stream",
		}, ObservedImageMeta{Managed: true, UnverifiedOrphan: true})
		reg.SyncGitReferences(map[string][]byte{
			"tenants/prod-core/virtualmachines/vm-ref/manifest.yaml": []byte("apiVersion: kubevirt.io/v1\nkind: VirtualMachine\nmetadata:\n  name: vm-ref\n  namespace: prod-core\n  annotations:\n    ark.cloud/image-id: " + referencedID + "\n"),
		})
		reg.SetLiveSynced(true)
		reg.CompleteRestartRecovery()

		unrefCur, okUnref := reg.GetImage(unreferencedID)
		if !okUnref || unrefCur.Status != arkv1.ImageStatus_IMAGE_STATUS_FAILED {
			t.Fatalf("expected unreferenced UploadReady orphan transitioned to FAILED, got ok=%v cur=%+v", okUnref, unrefCur)
		}
		refCur, okRef := reg.GetImage(referencedID)
		if !okRef || refCur.Status != arkv1.ImageStatus_IMAGE_STATUS_FAILED {
			t.Fatalf("expected Git-referenced unverified orphan transitioned to FAILED, got ok=%v cur=%+v", okRef, refCur)
		}
		if _, _, cloneErr := reg.ReserveClone(referencedID, "prod-core", "vm-2"); !errors.Is(cloneErr, ErrImageNotReady) {
			t.Fatalf("expected ReserveClone rejected for referenced unverified orphan, got %v", cloneErr)
		}

		if swept := reg.SweepExpiredUploads(ctx); swept < 1 {
			t.Fatalf("expected SweepExpiredUploads >= 1 to delete unreferenced UploadReady orphan, got %d", swept)
		}
		if _, exists := mem.Volumes[unreferencedID]; exists {
			t.Fatalf("expected unreferenced UploadReady orphan volume deleted by sweep")
		}
		if _, exists := mem.Volumes[referencedID]; !exists {
			t.Fatalf("expected Git-referenced orphan volume preserved by sweep")
		}
	})
}

func TestR5CleanupRetryDefersWhenLateLiveOrGitReferenceOrRecoveryAppears(t *testing.T) {
	ctx := context.Background()

	t.Run("late_live_git_and_recovery_gates_defer_pending_retry", func(t *testing.T) {
		mem := NewMemoryBackend()
		imgID := "img-late-ref-retry"
		mem.Volumes[imgID] = &MemoryVolumeRecord{ID: imgID, StoragePool: "ceph-nvme-block"}

		var failDelete atomic.Bool
		failDelete.Store(true)
		var deleteCalls atomic.Int32
		mem.OnDeleteHook = func(_ context.Context, _ string, _ arkv1.ImageSourceType) error {
			deleteCalls.Add(1)
			if failDelete.Load() {
				return errors.New("simulated transient delete error")
			}
			return nil
		}

		reg := NewRegistry(RegistryOptions{
			Backend:         mem,
			StartRecovering: true,
			PoolExists:      r2PoolExists,
			DefaultPool:     r2DefaultPool,
		})
		reg.UpsertObservedImageWithMeta(&arkv1.CatalogImage{
			Id:            imgID,
			Name:          "late-ref-orphan",
			SourceType:    arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_UPLOAD,
			StoragePool:   "ceph-nvme-block",
			Status:        arkv1.ImageStatus_IMAGE_STATUS_IMPORTING,
			StatusMessage: "Awaiting upload stream",
		}, ObservedImageMeta{Managed: true, UnverifiedOrphan: true})
		reg.SyncGitReferences(nil)
		reg.SetLiveSynced(true)
		reg.CompleteRestartRecovery()

		if swept := reg.SweepExpiredUploads(ctx); swept != 0 || deleteCalls.Load() != 1 {
			t.Fatalf("expected initial failed sweep (0 swept, 1 delete call), got swept=%d calls=%d", swept, deleteCalls.Load())
		}
		if _, exists := mem.Volumes[imgID]; !exists {
			t.Fatalf("expected volume preserved after failed delete")
		}

		failDelete.Store(false)

		reg.SyncLiveReferences(map[string]map[string]struct{}{
			imgID: {"prod-core/vm-late": {}},
		})
		if swept := reg.SweepExpiredUploads(ctx); swept != 0 || deleteCalls.Load() != 1 {
			t.Fatalf("expected 0 retries when live ref appeared, got swept=%d calls=%d", swept, deleteCalls.Load())
		}
		if _, exists := mem.Volumes[imgID]; !exists || !reg.HasPendingCleanups() {
			t.Fatalf("expected volume and pending cleanup kept while live ref present")
		}

		reg.SyncLiveReferences(nil)
		reg.SyncGitReferences(map[string][]byte{
			"tenants/prod-core/virtualmachines/vm-git-late/manifest.yaml": []byte("apiVersion: kubevirt.io/v1\nkind: VirtualMachine\nmetadata:\n  name: vm-git-late\n  namespace: prod-core\n  annotations:\n    ark.cloud/image-id: " + imgID + "\n"),
		})
		if swept := reg.SweepExpiredUploads(ctx); swept != 0 || deleteCalls.Load() != 1 {
			t.Fatalf("expected 0 retries when Git ref appeared, got swept=%d calls=%d", swept, deleteCalls.Load())
		}
		if _, exists := mem.Volumes[imgID]; !exists {
			t.Fatalf("expected volume preserved while Git ref present")
		}

		reg.SyncGitReferences(nil)
		reg.SetLiveSynced(false)
		if swept := reg.SweepExpiredUploads(ctx); swept != 0 || deleteCalls.Load() != 1 {
			t.Fatalf("expected 0 retries when liveSynced=false, got swept=%d calls=%d", swept, deleteCalls.Load())
		}
		reg.SetLiveSynced(true)
		reg.MarkGitUnsynced()
		if swept := reg.SweepExpiredUploads(ctx); swept != 0 || deleteCalls.Load() != 1 {
			t.Fatalf("expected 0 retries when gitSynced=false, got swept=%d calls=%d", swept, deleteCalls.Load())
		}
		reg.SyncGitReferences(nil)
		reg.BeginRestartRecovery()
		if swept := reg.SweepExpiredUploads(ctx); swept != 0 || deleteCalls.Load() != 1 {
			t.Fatalf("expected 0 retries during BeginRestartRecovery, got swept=%d calls=%d", swept, deleteCalls.Load())
		}
		reg.CompleteRestartRecovery()

		if swept := reg.SweepExpiredUploads(ctx); swept != 1 || deleteCalls.Load() != 2 {
			t.Fatalf("expected cleanup to succeed once refs cleared and synced, got swept=%d calls=%d", swept, deleteCalls.Load())
		}
		if _, exists := mem.Volumes[imgID]; exists || reg.HasPendingCleanups() {
			t.Fatalf("expected volume deleted and pending cleanups empty after successful sweep")
		}
	})

	t.Run("multi_item_sweep_rechecks_refs_before_second_delete", func(t *testing.T) {
		mem := NewMemoryBackend()
		imgA := "img-a-first"
		imgB := "img-b-second"
		mem.Volumes[imgA] = &MemoryVolumeRecord{ID: imgA, StoragePool: "ceph-nvme-block"}
		mem.Volumes[imgB] = &MemoryVolumeRecord{ID: imgB, StoragePool: "ceph-nvme-block"}

		reg := NewRegistry(RegistryOptions{
			Backend:         mem,
			StartRecovering: true,
			PoolExists:      r2PoolExists,
			DefaultPool:     r2DefaultPool,
		})

		var failInitial atomic.Bool
		failInitial.Store(true)
		deleteCounts := map[string]int{}
		var mu sync.Mutex
		mem.OnDeleteHook = func(_ context.Context, id string, _ arkv1.ImageSourceType) error {
			if failInitial.Load() {
				return errors.New("initial transient failure")
			}
			mu.Lock()
			deleteCounts[id]++
			mu.Unlock()
			if id == imgA {
				reg.SyncLiveReferences(map[string]map[string]struct{}{
					imgB: {"prod-core/vm-late-claim": {}},
				})
			}
			return nil
		}

		for _, id := range []string{imgA, imgB} {
			reg.UpsertObservedImageWithMeta(&arkv1.CatalogImage{
				Id:            id,
				Name:          id,
				SourceType:    arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_UPLOAD,
				StoragePool:   "ceph-nvme-block",
				Status:        arkv1.ImageStatus_IMAGE_STATUS_IMPORTING,
				StatusMessage: "Awaiting upload stream",
			}, ObservedImageMeta{Managed: true, UnverifiedOrphan: true})
		}
		reg.SyncGitReferences(nil)
		reg.SetLiveSynced(true)
		reg.CompleteRestartRecovery()

		if swept := reg.SweepExpiredUploads(ctx); swept != 0 {
			t.Fatalf("expected 0 swept during initial transient failure, got %d", swept)
		}

		failInitial.Store(false)
		if swept := reg.SweepExpiredUploads(ctx); swept != 1 {
			t.Fatalf("expected only imgA swept after live ref added to imgB mid-sweep, got %d", swept)
		}
		mu.Lock()
		countA := deleteCounts[imgA]
		countB := deleteCounts[imgB]
		mu.Unlock()
		if countA != 1 || countB != 0 {
			t.Fatalf("expected imgA=1 imgB=0 deletes, got imgA=%d imgB=%d", countA, countB)
		}
		if _, existsB := mem.Volumes[imgB]; !existsB {
			t.Fatalf("expected imgB volume preserved while referenced")
		}

		reg.SyncLiveReferences(nil)
		if swept := reg.SweepExpiredUploads(ctx); swept != 1 {
			t.Fatalf("expected imgB swept once live ref cleared, got %d", swept)
		}
		mu.Lock()
		countB = deleteCounts[imgB]
		mu.Unlock()
		if countB != 1 {
			t.Fatalf("expected imgB=1 delete after live ref cleared, got %d", countB)
		}
		if _, existsB := mem.Volumes[imgB]; existsB {
			t.Fatalf("expected imgB volume deleted after second sweep")
		}
	})
}

type recordedDynamicDelete struct {
	resource  string
	namespace string
	name      string
	options   metav1.DeleteOptions
}

type recordingDynamicClient struct {
	*dynamicfake.FakeDynamicClient
	mu      sync.Mutex
	deletes []recordedDynamicDelete
}

func (c *recordingDynamicClient) Resource(resource schema.GroupVersionResource) dynamic.NamespaceableResourceInterface {
	return &recordingNamespaceableDynamicResource{
		NamespaceableResourceInterface: c.FakeDynamicClient.Resource(resource),
		parent:                         c,
		resource:                       resource.Resource,
	}
}

func (c *recordingDynamicClient) DeleteCalls() []recordedDynamicDelete {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]recordedDynamicDelete, len(c.deletes))
	copy(out, c.deletes)
	return out
}

type recordingNamespaceableDynamicResource struct {
	dynamic.NamespaceableResourceInterface
	parent   *recordingDynamicClient
	resource string
}

func (r *recordingNamespaceableDynamicResource) Namespace(ns string) dynamic.ResourceInterface {
	return &recordingDynamicResource{
		ResourceInterface: r.NamespaceableResourceInterface.Namespace(ns),
		parent:            r.parent,
		resource:          r.resource,
		namespace:         ns,
	}
}

type recordingDynamicResource struct {
	dynamic.ResourceInterface
	parent    *recordingDynamicClient
	resource  string
	namespace string
}

func (r *recordingDynamicResource) Delete(ctx context.Context, name string, options metav1.DeleteOptions, subresources ...string) error {
	r.parent.mu.Lock()
	r.parent.deletes = append(r.parent.deletes, recordedDynamicDelete{
		resource:  r.resource,
		namespace: r.namespace,
		name:      name,
		options:   options,
	})
	r.parent.mu.Unlock()
	return r.ResourceInterface.Delete(ctx, name, options, subresources...)
}

func TestR6MixedOwnershipRegistryAndK8sBackendDeleteProtection(t *testing.T) {
	ctx := context.Background()

	t.Run("managed_terminating_then_unmanaged_terminating_blocks_cleanup", func(t *testing.T) {
		mem := NewMemoryBackend()
		imgID := "img-r6-repro"
		mem.Volumes[imgID] = &MemoryVolumeRecord{ID: imgID, StoragePool: "ceph-nvme-block"}
		var deleteCalls int
		mem.OnDeleteHook = func(_ context.Context, _ string, _ arkv1.ImageSourceType) error {
			deleteCalls++
			return nil
		}

		reg := NewRegistry(RegistryOptions{
			Backend:         mem,
			StartRecovering: true,
			PoolExists:      r2PoolExists,
			DefaultPool:     r2DefaultPool,
		})
		reg.UpsertObservedImageWithMeta(&arkv1.CatalogImage{
			Id:          imgID,
			Name:        "r6-repro",
			SourceType:  arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_UPLOAD,
			StoragePool: "ceph-nvme-block",
			Status:      arkv1.ImageStatus_IMAGE_STATUS_DELETING,
		}, ObservedImageMeta{Managed: true, Terminating: true})
		reg.UpsertObservedImageWithMeta(&arkv1.CatalogImage{
			Id:          imgID,
			Name:        "r6-repro",
			SourceType:  arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_UPLOAD,
			StoragePool: "ceph-nvme-block",
			Status:      arkv1.ImageStatus_IMAGE_STATUS_DELETING,
		}, ObservedImageMeta{Managed: false, Terminating: true})

		reg.SyncGitReferences(nil)
		reg.SetLiveSynced(true)
		reg.CompleteRestartRecovery()

		cur, ok := reg.GetImage(imgID)
		if !ok || cur.Status != arkv1.ImageStatus_IMAGE_STATUS_DELETING {
			t.Fatalf("expected DELETING status retained, got ok=%v cur=%+v", ok, cur)
		}
		if _, _, cloneErr := reg.ReserveClone(imgID, "prod-core", "vm-1"); !errors.Is(cloneErr, ErrImageNotReady) {
			t.Fatalf("expected ErrImageNotReady for terminating image, got %v", cloneErr)
		}
		if reg.HasPendingCleanups() {
			t.Fatalf("expected no pending cleanup when latest observation is Managed=false")
		}
		if swept := reg.SweepExpiredUploads(ctx); swept != 0 || deleteCalls != 0 {
			t.Fatalf("expected 0 deletes, got swept=%d deleteCalls=%d", swept, deleteCalls)
		}
		if _, exists := mem.Volumes[imgID]; !exists {
			t.Fatalf("expected volume preserved when Managed=false")
		}
	})

	t.Run("managed_terminating_then_unmanaged_nonterminating_keeps_deleting_without_cleanup", func(t *testing.T) {
		mem := NewMemoryBackend()
		imgID := "img-r6-nonterm-unmanaged"
		mem.Volumes[imgID] = &MemoryVolumeRecord{ID: imgID, StoragePool: "ceph-nvme-block"}
		var deleteCalls int
		mem.OnDeleteHook = func(_ context.Context, _ string, _ arkv1.ImageSourceType) error {
			deleteCalls++
			return nil
		}

		reg := NewRegistry(RegistryOptions{
			Backend:         mem,
			StartRecovering: true,
			PoolExists:      r2PoolExists,
			DefaultPool:     r2DefaultPool,
		})
		reg.UpsertObservedImageWithMeta(&arkv1.CatalogImage{
			Id:          imgID,
			Name:        "r6-nonterm-unmanaged",
			SourceType:  arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_UPLOAD,
			StoragePool: "ceph-nvme-block",
			Status:      arkv1.ImageStatus_IMAGE_STATUS_DELETING,
		}, ObservedImageMeta{Managed: true, Terminating: true})
		reg.UpsertObservedImageWithMeta(&arkv1.CatalogImage{
			Id:          imgID,
			Name:        "r6-nonterm-unmanaged",
			SourceType:  arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_UPLOAD,
			StoragePool: "ceph-nvme-block",
			Status:      arkv1.ImageStatus_IMAGE_STATUS_READY,
		}, ObservedImageMeta{Managed: false, Verified: true, Terminating: false})

		reg.SyncGitReferences(nil)
		reg.SetLiveSynced(true)
		reg.CompleteRestartRecovery()

		cur, ok := reg.GetImage(imgID)
		if !ok || cur.Status != arkv1.ImageStatus_IMAGE_STATUS_DELETING {
			t.Fatalf("expected sticky DELETING status, got ok=%v cur=%+v", ok, cur)
		}
		if _, _, cloneErr := reg.ReserveClone(imgID, "prod-core", "vm-1"); !errors.Is(cloneErr, ErrImageNotReady) {
			t.Fatalf("expected ErrImageNotReady while deleting, got %v", cloneErr)
		}
		if reg.HasPendingCleanups() {
			t.Fatalf("expected no pending cleanup when latest observation is Managed=false")
		}
		if swept := reg.SweepExpiredUploads(ctx); swept != 0 || deleteCalls != 0 {
			t.Fatalf("expected 0 deletes, got swept=%d deleteCalls=%d", swept, deleteCalls)
		}
	})

	t.Run("late_unmanaged_observation_cancels_queued_pending_cleanup_without_ready_resurrection", func(t *testing.T) {
		mem := NewMemoryBackend()
		imgID := "img-r6-late-unmanaged"
		mem.Volumes[imgID] = &MemoryVolumeRecord{ID: imgID, StoragePool: "ceph-nvme-block"}
		var deleteCalls int
		mem.OnDeleteHook = func(_ context.Context, _ string, _ arkv1.ImageSourceType) error {
			deleteCalls++
			return nil
		}

		reg := NewRegistry(RegistryOptions{
			Backend:         mem,
			StartRecovering: true,
			PoolExists:      r2PoolExists,
			DefaultPool:     r2DefaultPool,
		})
		reg.UpsertObservedImageWithMeta(&arkv1.CatalogImage{
			Id:          imgID,
			Name:        "r6-late",
			SourceType:  arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_UPLOAD,
			StoragePool: "ceph-nvme-block",
			Status:      arkv1.ImageStatus_IMAGE_STATUS_IMPORTING,
		}, ObservedImageMeta{Managed: true, UnverifiedOrphan: true})
		reg.SyncGitReferences(nil)
		reg.SetLiveSynced(true)
		reg.CompleteRestartRecovery()

		if !reg.HasPendingCleanups() {
			t.Fatalf("expected pending cleanup queued initially for managed orphan")
		}

		reg.UpsertObservedImageWithMeta(&arkv1.CatalogImage{
			Id:            imgID,
			Name:          "r6-late",
			SourceType:    arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_UPLOAD,
			StoragePool:   "ceph-nvme-block",
			Status:        arkv1.ImageStatus_IMAGE_STATUS_READY,
			StatusMessage: "Ready",
		}, ObservedImageMeta{Managed: false, Verified: true})

		cur, _ := reg.GetImage(imgID)
		if cur.Status == arkv1.ImageStatus_IMAGE_STATUS_READY {
			t.Fatalf("expected READY resurrection blocked even when late observation sets Managed=false")
		}
		if reg.HasPendingCleanups() {
			t.Fatalf("expected pending cleanup cleared by late Managed=false observation")
		}
		if swept := reg.SweepExpiredUploads(ctx); swept != 0 || deleteCalls != 0 {
			t.Fatalf("expected 0 deletes after late Managed=false, got swept=%d deleteCalls=%d", swept, deleteCalls)
		}
	})

	t.Run("delete_image_rejects_observed_unmanaged_image", func(t *testing.T) {
		mem := NewMemoryBackend()
		imgID := "img-r6-explicit-delete"
		mem.Volumes[imgID] = &MemoryVolumeRecord{ID: imgID, StoragePool: "ceph-nvme-block"}
		var deleteCalls int
		mem.OnDeleteHook = func(_ context.Context, _ string, _ arkv1.ImageSourceType) error {
			deleteCalls++
			return nil
		}

		reg := NewRegistry(RegistryOptions{
			Backend:     mem,
			PoolExists:  r2PoolExists,
			DefaultPool: r2DefaultPool,
		})
		reg.UpsertObservedImageWithMeta(&arkv1.CatalogImage{
			Id:          imgID,
			Name:        "r6-unmanaged",
			SourceType:  arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_UPLOAD,
			StoragePool: "ceph-nvme-block",
			Status:      arkv1.ImageStatus_IMAGE_STATUS_READY,
		}, ObservedImageMeta{Managed: false, Verified: true})

		err := reg.DeleteImage(ctx, imgID)
		if !errors.Is(err, ErrImageOwnershipUncertain) {
			t.Fatalf("expected ErrImageOwnershipUncertain, got %v", err)
		}
		if deleteCalls != 0 {
			t.Fatalf("expected 0 DeleteImageObjects calls, got %d", deleteCalls)
		}
	})

	t.Run("k8s_backend_verifies_per_object_ownership_before_any_delete", func(t *testing.T) {
		managedLabels := map[string]any{
			"ark.cloud/catalog-image":      "true",
			"app.kubernetes.io/managed-by": "ark-control-plane",
		}
		managedStrLabels := map[string]string{
			"ark.cloud/catalog-image":      "true",
			"app.kubernetes.io/managed-by": "ark-control-plane",
		}

		setupFixture := func(id string, dsManaged, dvManaged, pvcManaged, pvcOwnerRef bool) (*dynamicfake.FakeDynamicClient, *kubefake.Clientset) {
			dyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), r2DynamicListKinds())
			kube := kubefake.NewSimpleClientset()

			dsMeta := map[string]any{"name": id, "namespace": ImagesNamespace, "uid": "uid-ds-" + id}
			if dsManaged {
				dsMeta["labels"] = managedLabels
			}
			_, _ = dyn.Resource(gvrDataSource).Namespace(ImagesNamespace).Create(ctx, &unstructured.Unstructured{
				Object: map[string]any{"apiVersion": "cdi.kubevirt.io/v1beta1", "kind": "DataSource", "metadata": dsMeta},
			}, metav1.CreateOptions{})

			dvMeta := map[string]any{"name": id, "namespace": ImagesNamespace, "uid": "uid-dv-" + id}
			if dvManaged {
				dvMeta["labels"] = managedLabels
			}
			_, _ = dyn.Resource(gvrDataVolume).Namespace(ImagesNamespace).Create(ctx, &unstructured.Unstructured{
				Object: map[string]any{"apiVersion": "cdi.kubevirt.io/v1beta1", "kind": "DataVolume", "metadata": dvMeta},
			}, metav1.CreateOptions{})

			pvcMeta := metav1.ObjectMeta{Name: id, Namespace: ImagesNamespace, UID: types.UID("uid-pvc-" + id)}
			if pvcManaged {
				pvcMeta.Labels = managedStrLabels
			}
			if pvcOwnerRef {
				pvcMeta.OwnerReferences = []metav1.OwnerReference{{
					APIVersion: "cdi.kubevirt.io/v1beta1",
					Kind:       "DataVolume",
					Name:       id,
					UID:        types.UID("uid-dv-" + id),
				}}
			}
			_, _ = kube.CoreV1().PersistentVolumeClaims(ImagesNamespace).Create(ctx, &corev1.PersistentVolumeClaim{
				ObjectMeta: pvcMeta,
			}, metav1.CreateOptions{})
			return dyn, kube
		}

		assertAllPreserved := func(t *testing.T, dyn *dynamicfake.FakeDynamicClient, kube *kubefake.Clientset, id string) {
			t.Helper()
			if _, err := dyn.Resource(gvrDataSource).Namespace(ImagesNamespace).Get(ctx, id, metav1.GetOptions{}); err != nil {
				t.Fatalf("expected DataSource %s preserved: %v", id, err)
			}
			if _, err := dyn.Resource(gvrDataVolume).Namespace(ImagesNamespace).Get(ctx, id, metav1.GetOptions{}); err != nil {
				t.Fatalf("expected DataVolume %s preserved: %v", id, err)
			}
			if _, err := kube.CoreV1().PersistentVolumeClaims(ImagesNamespace).Get(ctx, id, metav1.GetOptions{}); err != nil {
				t.Fatalf("expected PVC %s preserved: %v", id, err)
			}
		}

		for _, tc := range []struct {
			name       string
			dsManaged  bool
			dvManaged  bool
			pvcManaged bool
		}{
			{name: "managed_dv_unmanaged_ds_blocks_all_deletes", dsManaged: false, dvManaged: true, pvcManaged: true},
			{name: "unmanaged_dv_managed_ds_blocks_all_deletes", dsManaged: true, dvManaged: false, pvcManaged: true},
			{name: "unmanaged_pvc_blocks_all_deletes", dsManaged: true, dvManaged: true, pvcManaged: false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				id := "id-" + tc.name
				dyn, kube := setupFixture(id, tc.dsManaged, tc.dvManaged, tc.pvcManaged, false)
				kb := NewK8sBackend(kube, dyn, "https://upload.cdi.local")
				err := kb.DeleteImageObjects(ctx, id, arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_UPLOAD)
				if !errors.Is(err, ErrImageOwnershipUncertain) {
					t.Fatalf("expected ErrImageOwnershipUncertain, got %v", err)
				}
				assertAllPreserved(t, dyn, kube, id)
			})
		}

		assertDeleteActionUID := func(t *testing.T, actions []k8stesting.Action, resource, name string, wantUID types.UID) {
			t.Helper()
			for _, act := range actions {
				if act.GetVerb() == "delete" && act.GetResource().Resource == resource {
					delAct, ok := act.(k8stesting.DeleteAction)
					if !ok {
						continue
					}
					if delAct.GetName() != name {
						continue
					}
					opts := delAct.GetDeleteOptions()
					if opts.Preconditions == nil || opts.Preconditions.UID == nil || *opts.Preconditions.UID != wantUID {
						t.Fatalf("expected delete %s/%s Preconditions.UID=%q, got %+v", resource, name, wantUID, opts.Preconditions)
					}
					return
				}
			}
			t.Fatalf("expected delete action for %s/%s with UID %q", resource, name, wantUID)
		}

		assertNoDeleteActions := func(t *testing.T, actions []k8stesting.Action, label string) {
			t.Helper()
			for _, act := range actions {
				if act.GetVerb() == "delete" {
					t.Fatalf("expected 0 delete actions on %s, got %+v", label, act)
				}
			}
		}

		assertDynamicDeleteUID := func(t *testing.T, deletes []recordedDynamicDelete, resource, name string, wantUID types.UID) {
			t.Helper()
			for _, del := range deletes {
				if del.resource == resource && del.name == name {
					if del.options.Preconditions == nil || del.options.Preconditions.UID == nil || *del.options.Preconditions.UID != wantUID {
						t.Fatalf("expected dynamic delete %s/%s Preconditions.UID=%q, got %+v", resource, name, wantUID, del.options.Preconditions)
					}
					return
				}
			}
			t.Fatalf("expected dynamic delete action for %s/%s with UID %q", resource, name, wantUID)
		}

		t.Run("cdi_ownerref_pvc_with_managed_dv_and_ds_deletes_all", func(t *testing.T) {
			id := "id-ownerref-ok"
			baseDyn, kube := setupFixture(id, true, true, false, true)
			recDyn := &recordingDynamicClient{FakeDynamicClient: baseDyn}
			kb := NewK8sBackend(kube, recDyn, "https://upload.cdi.local")
			if err := kb.DeleteImageObjects(ctx, id, arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_UPLOAD); err != nil {
				t.Fatalf("expected ownerRef PVC deletion to succeed, got %v", err)
			}
			assertDynamicDeleteUID(t, recDyn.DeleteCalls(), "datasources", id, types.UID("uid-ds-"+id))
			assertDynamicDeleteUID(t, recDyn.DeleteCalls(), "datavolumes", id, types.UID("uid-dv-"+id))
			assertDeleteActionUID(t, kube.Actions(), "persistentvolumeclaims", id, types.UID("uid-pvc-"+id))
			if _, err := baseDyn.Resource(gvrDataSource).Namespace(ImagesNamespace).Get(ctx, id, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
				t.Fatalf("expected DataSource deleted, got %v", err)
			}
			if _, err := baseDyn.Resource(gvrDataVolume).Namespace(ImagesNamespace).Get(ctx, id, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
				t.Fatalf("expected DataVolume deleted, got %v", err)
			}
			if _, err := kube.CoreV1().PersistentVolumeClaims(ImagesNamespace).Get(ctx, id, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
				t.Fatalf("expected PVC deleted, got %v", err)
			}
		})

		t.Run("unmanaged_oci_configmap_preserved_and_managed_deleted", func(t *testing.T) {
			kube := kubefake.NewSimpleClientset()
			_, _ = kube.CoreV1().ConfigMaps(ImagesNamespace).Create(ctx, &corev1.ConfigMap{
				ObjectMeta: metav1.ObjectMeta{Name: "img-oci-unmanaged", Namespace: ImagesNamespace, UID: "uid-cm-unmanaged"},
			}, metav1.CreateOptions{})
			_, _ = kube.CoreV1().ConfigMaps(ImagesNamespace).Create(ctx, &corev1.ConfigMap{
				ObjectMeta: metav1.ObjectMeta{Name: "img-oci-managed", Namespace: ImagesNamespace, UID: "uid-cm-managed", Labels: managedStrLabels},
			}, metav1.CreateOptions{})

			kb := NewK8sBackend(kube, nil, "https://upload.cdi.local")
			if err := kb.DeleteImageObjects(ctx, "unmanaged", arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_OCI); !errors.Is(err, ErrImageOwnershipUncertain) {
				t.Fatalf("expected ErrImageOwnershipUncertain for unmanaged OCI ConfigMap, got %v", err)
			}
			assertNoDeleteActions(t, kube.Actions(), "kube-unmanaged-oci")
			if _, err := kube.CoreV1().ConfigMaps(ImagesNamespace).Get(ctx, "img-oci-unmanaged", metav1.GetOptions{}); err != nil {
				t.Fatalf("expected unmanaged OCI ConfigMap preserved: %v", err)
			}
			if err := kb.DeleteImageObjects(ctx, "managed", arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_OCI); err != nil {
				t.Fatalf("expected managed OCI ConfigMap deleted cleanly, got %v", err)
			}
			assertDeleteActionUID(t, kube.Actions(), "configmaps", "img-oci-managed", types.UID("uid-cm-managed"))
			if _, err := kube.CoreV1().ConfigMaps(ImagesNamespace).Get(ctx, "img-oci-managed", metav1.GetOptions{}); !apierrors.IsNotFound(err) {
				t.Fatalf("expected managed OCI ConfigMap deleted, got %v", err)
			}
		})

		t.Run("missing_uid_on_ds_dv_or_pvc_blocks_all_deletes", func(t *testing.T) {
			for _, missing := range []string{"ds", "dv", "pvc"} {
				t.Run("missing_"+missing, func(t *testing.T) {
					id := "id-missing-uid-" + missing
					dyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), r2DynamicListKinds())
					kube := kubefake.NewSimpleClientset()

					dsMeta := map[string]any{"name": id, "namespace": ImagesNamespace, "labels": managedLabels}
					if missing != "ds" {
						dsMeta["uid"] = "uid-ds-" + id
					}
					_, _ = dyn.Resource(gvrDataSource).Namespace(ImagesNamespace).Create(ctx, &unstructured.Unstructured{
						Object: map[string]any{"apiVersion": "cdi.kubevirt.io/v1beta1", "kind": "DataSource", "metadata": dsMeta},
					}, metav1.CreateOptions{})

					dvMeta := map[string]any{"name": id, "namespace": ImagesNamespace, "labels": managedLabels}
					if missing != "dv" {
						dvMeta["uid"] = "uid-dv-" + id
					}
					_, _ = dyn.Resource(gvrDataVolume).Namespace(ImagesNamespace).Create(ctx, &unstructured.Unstructured{
						Object: map[string]any{"apiVersion": "cdi.kubevirt.io/v1beta1", "kind": "DataVolume", "metadata": dvMeta},
					}, metav1.CreateOptions{})

					pvcMeta := metav1.ObjectMeta{Name: id, Namespace: ImagesNamespace, Labels: managedStrLabels}
					if missing != "pvc" {
						pvcMeta.UID = types.UID("uid-pvc-" + id)
					}
					_, _ = kube.CoreV1().PersistentVolumeClaims(ImagesNamespace).Create(ctx, &corev1.PersistentVolumeClaim{
						ObjectMeta: pvcMeta,
					}, metav1.CreateOptions{})

					dyn.ClearActions()
					kube.ClearActions()
					kb := NewK8sBackend(kube, dyn, "https://upload.cdi.local")
					err := kb.DeleteImageObjects(ctx, id, arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_UPLOAD)
					if !errors.Is(err, ErrImageOwnershipUncertain) {
						t.Fatalf("expected ErrImageOwnershipUncertain when %s UID missing, got %v", missing, err)
					}
					assertNoDeleteActions(t, dyn.Actions(), "dyn-"+missing)
					assertNoDeleteActions(t, kube.Actions(), "kube-"+missing)
					assertAllPreserved(t, dyn, kube, id)
				})
			}
		})

		t.Run("missing_uid_on_oci_configmap_blocks_delete", func(t *testing.T) {
			kube := kubefake.NewSimpleClientset()
			_, _ = kube.CoreV1().ConfigMaps(ImagesNamespace).Create(ctx, &corev1.ConfigMap{
				ObjectMeta: metav1.ObjectMeta{Name: "img-oci-no-uid", Namespace: ImagesNamespace, Labels: managedStrLabels},
			}, metav1.CreateOptions{})
			kube.ClearActions()
			kb := NewK8sBackend(kube, nil, "https://upload.cdi.local")
			err := kb.DeleteImageObjects(ctx, "no-uid", arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_OCI)
			if !errors.Is(err, ErrImageOwnershipUncertain) {
				t.Fatalf("expected ErrImageOwnershipUncertain when OCI ConfigMap UID missing, got %v", err)
			}
			assertNoDeleteActions(t, kube.Actions(), "kube-oci-no-uid")
			if _, getErr := kube.CoreV1().ConfigMaps(ImagesNamespace).Get(ctx, "img-oci-no-uid", metav1.GetOptions{}); getErr != nil {
				t.Fatalf("expected OCI ConfigMap without UID preserved: %v", getErr)
			}
		})
	})
}
