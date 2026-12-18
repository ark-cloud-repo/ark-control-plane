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

	"github.com/ark-cloud-os/ark-control-plane/pkg/adapters"
	"github.com/ark-cloud-os/ark-control-plane/pkg/gitengine"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	authorizationv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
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

func TestR2CloudInitSecretGCAndVerifyGuards(t *testing.T) {
	ctx := context.Background()
	store := NewMemoryCloudInitSecretStore()
	mgr := NewCloudInitManager(store)

	ref, rel, err := mgr.PrepareSecret(ctx, "prod-core", "vm-1", &arkv1.CloudInitInput{
		Username: "ark",
		Password: "pw-one",
	}, false)
	if err != nil {
		t.Fatalf("PrepareSecret: %v", err)
	}

	if err := mgr.VerifyExistingSecret(ctx, "kube-system", "vm-1", ref.SecretName); !errors.Is(err, ErrCloudInitSystemNamespaceForbidden) {
		t.Fatalf("expected system namespace rejection, got %v", err)
	}
	if err := mgr.VerifyExistingSecret(ctx, "ark-images", "vm-1", ref.SecretName); !errors.Is(err, ErrCloudInitSystemNamespaceForbidden) {
		t.Fatalf("expected ark-images rejection, got %v", err)
	}
	if err := mgr.VerifyExistingSecret(ctx, "prod-core", "vm-2", ref.SecretName); !errors.Is(err, ErrCloudInitSecretUnapproved) {
		t.Fatalf("expected cross-VM secret rejection, got %v", err)
	}
	if err := mgr.VerifyExistingSecret(ctx, "prod-core", "vm-1", "missing-secret"); !errors.Is(err, ErrCloudInitSecretNotFound) {
		t.Fatalf("expected missing secret rejection, got %v", err)
	}

	mutable := false
	store.PutRawSecretForTest("prod-core", &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "ci-mutable",
			Namespace: "prod-core",
			Labels: map[string]string{
				LabelCloudInitSecret: "true",
				LabelCloudInitWork:   "vm-1",
			},
		},
		Immutable: &mutable,
		Data:      map[string][]byte{"userdata": []byte("#cloud-config\n")},
	})
	if err := mgr.VerifyExistingSecret(ctx, "prod-core", "vm-1", "ci-mutable"); !errors.Is(err, ErrCloudInitSecretUnapproved) {
		t.Fatalf("expected non-immutable secret rejection, got %v", err)
	}

	immutable := true
	store.PutRawSecretForTest("prod-core", &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "ci-empty-userdata",
			Namespace: "prod-core",
			Labels: map[string]string{
				LabelCloudInitSecret: "true",
				LabelCloudInitWork:   "vm-1",
			},
		},
		Immutable: &immutable,
		Data:      map[string][]byte{},
	})
	if err := mgr.VerifyExistingSecret(ctx, "prod-core", "vm-1", "ci-empty-userdata"); !errors.Is(err, ErrCloudInitSecretUnapproved) {
		t.Fatalf("expected empty userdata rejection, got %v", err)
	}

	eng, err := gitengine.NewMemory(gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("NewMemory: %v", err)
	}
	rel(true)

	relVerify, err := mgr.VerifyAndReserveExistingSecret(ctx, "prod-core", "vm-1", ref.SecretName)
	if err != nil {
		t.Fatalf("VerifyAndReserveExistingSecret: %v", err)
	}
	deleted, err := mgr.GcUnreferencedSecretsWithEngine(ctx, "prod-core", eng)
	if err != nil {
		t.Fatalf("GcUnreferencedSecretsWithEngine reserved: %v", err)
	}
	for _, d := range deleted {
		if d == ref.SecretName {
			t.Fatalf("GC deleted in-flight VerifyAndReserveExistingSecret %s", d)
		}
	}
	relVerify()

	mgr.SetLiveSynced(false)
	deleted, err = mgr.GcUnreferencedSecretsWithEngine(ctx, "prod-core", eng)
	if err != nil || len(deleted) != 0 {
		t.Fatalf("expected GC skipped while unsynced, got deleted=%v err=%v", deleted, err)
	}
	mgr.SetLiveSynced(true)

	vmPath, _ := adapters.ManifestPath("prod-core", arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "vm-1")
	vmYAML, _ := adapters.BuildVirtualMachineYAML("prod-core", "vm-1", map[string]any{
		"vcpu":       2,
		"memory_mib": 2048,
		"image_ref":  "ghcr.io/ark/ubuntu:24.04",
		"cloud_init": map[string]any{"username": "ark", "secret_name": ref.SecretName},
	})
	mgr.SetBeforeVerifyDeleteHookForTest(func(tenant, secretName string) {
		if tenant == "prod-core" && secretName == ref.SecretName {
			_, _, _ = eng.CommitBundle(ctx, "test", "127.0.0.1", "prod-core", "commit secret before verify", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil, []gitengine.BundleOp{
				{Path: vmPath, Content: vmYAML},
			})
		}
	})
	deleted, err = mgr.GcUnreferencedSecretsWithEngine(ctx, "prod-core", eng)
	if err != nil {
		t.Fatalf("GcUnreferencedSecretsWithEngine race hook: %v", err)
	}
	for _, d := range deleted {
		if d == ref.SecretName {
			t.Fatalf("GC must not delete concurrently committed secret %s", ref.SecretName)
		}
	}
	if _, ok := store.LookupSecret("prod-core", ref.SecretName); !ok {
		t.Fatalf("expected secret %s preserved in store", ref.SecretName)
	}

	staleRef, staleRel, err := mgr.PrepareSecret(ctx, "prod-core", "vm-stale", &arkv1.CloudInitInput{
		Username: "ark",
		Password: "pw-stale",
	}, false)
	if err != nil {
		t.Fatalf("PrepareSecret stale: %v", err)
	}
	staleRel(false)

	mgr.SetBeforeVerifyDeleteHookForTest(func(tenant, secretName string) {
		if tenant == "prod-core" && secretName == staleRef.SecretName {
			store.PutRawSecretForTest("prod-core", &corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{
					Name:      staleRef.SecretName,
					Namespace: "prod-core",
					UID:       types.UID("uid-replaced-999"),
					Labels: map[string]string{
						LabelCloudInitSecret: "true",
						LabelCloudInitWork:   "vm-stale",
					},
				},
				Immutable: &immutable,
				Data:      map[string][]byte{"userdata": []byte("#cloud-config\n")},
			})
		}
	})
	deleted, err = mgr.GcUnreferencedSecretsWithEngine(ctx, "prod-core", eng)
	if err != nil {
		t.Fatalf("GcUnreferencedSecretsWithEngine UID conflict: %v", err)
	}
	for _, d := range deleted {
		if d == staleRef.SecretName {
			t.Fatalf("UID precondition must prevent deleting replaced secret %s", d)
		}
	}
	if _, ok := store.LookupSecret("prod-core", staleRef.SecretName); !ok {
		t.Fatalf("expected UID-replaced secret %s preserved", staleRef.SecretName)
	}

	mgr.SetBeforeVerifyDeleteHookForTest(nil)
	deleted, err = mgr.GcUnreferencedSecretsWithEngine(ctx, "prod-core", eng)
	if err != nil {
		t.Fatalf("GcUnreferencedSecretsWithEngine final cleanup: %v", err)
	}
	if _, ok := store.LookupSecret("prod-core", ref.SecretName); !ok {
		t.Fatalf("expected committed secret %s preserved during cleanup", ref.SecretName)
	}
	if _, ok := store.LookupSecret("prod-core", staleRef.SecretName); ok {
		t.Fatalf("expected unreferenced stale secret %s deleted, deleted=%v", staleRef.SecretName, deleted)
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

type blockingDeleteCloudInitStore struct {
	*MemoryCloudInitSecretStore
	enteredCh chan struct{}
	resumeCh  chan struct{}
	once      sync.Once
}

func (b *blockingDeleteCloudInitStore) DeleteSecret(ctx context.Context, tenant, name string, uid types.UID) error {
	b.once.Do(func() {
		close(b.enteredCh)
		<-b.resumeCh
	})
	return b.MemoryCloudInitSecretStore.DeleteSecret(ctx, tenant, name, uid)
}

func TestR3CloudInitGCBlocksConcurrentRestoreAndTerminatingSecret(t *testing.T) {
	ctx := context.Background()
	mem := NewMemoryCloudInitSecretStore()
	blocking := &blockingDeleteCloudInitStore{
		MemoryCloudInitSecretStore: mem,
		enteredCh:                  make(chan struct{}),
		resumeCh:                   make(chan struct{}),
	}
	mgr := NewCloudInitManager(blocking)
	eng, err := gitengine.NewMemory(gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("NewMemory: %v", err)
	}

	ref, rel, err := mgr.PrepareSecret(ctx, "prod-core", "vm-1", &arkv1.CloudInitInput{
		Username: "ark",
		Password: "pw-gc-race",
	}, false)
	if err != nil {
		t.Fatalf("PrepareSecret: %v", err)
	}
	rel(true)

	gcErrCh := make(chan error, 1)
	go func() {
		_, gErr := mgr.GcUnreferencedSecretsWithEngine(ctx, "prod-core", eng)
		gcErrCh <- gErr
	}()

	<-blocking.enteredCh

	if _, err := mgr.VerifyAndReserveExistingSecret(ctx, "prod-core", "vm-1", ref.SecretName); !errors.Is(err, ErrCloudInitSecretNotFound) {
		t.Fatalf("expected VerifyAndReserveExistingSecret rejected while DeleteSecret in flight, got %v", err)
	}
	if err := mgr.VerifyExistingSecret(ctx, "prod-core", "vm-1", ref.SecretName); !errors.Is(err, ErrCloudInitSecretNotFound) {
		t.Fatalf("expected VerifyExistingSecret rejected while DeleteSecret in flight, got %v", err)
	}

	close(blocking.resumeCh)
	if gErr := <-gcErrCh; gErr != nil {
		t.Fatalf("GcUnreferencedSecretsWithEngine: %v", gErr)
	}
	if _, exists := mem.LookupSecret("prod-core", ref.SecretName); exists {
		t.Fatalf("expected GC to finish deleting %s", ref.SecretName)
	}

	immutable := true
	termTime := metav1.NewTime(time.Now())
	mem.PutRawSecretForTest("prod-core", &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "vm-term-cloudinit-v1-11223344",
			Namespace:         "prod-core",
			DeletionTimestamp: &termTime,
			Labels: map[string]string{
				LabelCloudInitSecret: "true",
				LabelCloudInitWork:   "vm-term",
			},
		},
		Immutable: &immutable,
		Data:      map[string][]byte{"userdata": []byte("#cloud-config\n")},
	})
	if err := mgr.VerifyExistingSecret(ctx, "prod-core", "vm-term", "vm-term-cloudinit-v1-11223344"); !errors.Is(err, ErrCloudInitSecretNotFound) {
		t.Fatalf("expected terminating Secret rejected by VerifyExistingSecret, got %v", err)
	}
	if _, err := mgr.VerifyAndReserveExistingSecret(ctx, "prod-core", "vm-term", "vm-term-cloudinit-v1-11223344"); !errors.Is(err, ErrCloudInitSecretNotFound) {
		t.Fatalf("expected terminating Secret rejected by VerifyAndReserveExistingSecret, got %v", err)
	}
}

func TestR3K8sCloudInitStoreCheckTenantReady(t *testing.T) {
	ctx := context.Background()
	kube := kubefake.NewSimpleClientset()
	store := NewK8sCloudInitSecretStore(kube)

	var deniedVerb string
	kube.PrependReactor("create", "selfsubjectaccessreviews", func(action k8stesting.Action) (bool, runtime.Object, error) {
		createAct := action.(k8stesting.CreateAction)
		sar := createAct.GetObject().(*authorizationv1.SelfSubjectAccessReview).DeepCopy()
		verb := sar.Spec.ResourceAttributes.Verb
		sar.Status.Allowed = (verb != deniedVerb)
		return true, sar, nil
	})

	if err := store.CheckTenantReady(ctx, "tenant-a"); !errors.Is(err, ErrCloudInitTenantNotReady) {
		t.Fatalf("expected missing namespace rejected with ErrCloudInitTenantNotReady, got %v", err)
	}

	termTime := metav1.NewTime(time.Now())
	_, _ = kube.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{Name: "tenant-term", DeletionTimestamp: &termTime},
	}, metav1.CreateOptions{})
	if err := store.CheckTenantReady(ctx, "tenant-term"); !errors.Is(err, ErrCloudInitTenantNotReady) {
		t.Fatalf("expected terminating namespace rejected, got %v", err)
	}

	_, _ = kube.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{Name: "tenant-a"},
		Status:     corev1.NamespaceStatus{Phase: corev1.NamespaceActive},
	}, metav1.CreateOptions{})
	deniedVerb = "delete"
	if err := store.CheckTenantReady(ctx, "tenant-a"); !errors.Is(err, ErrCloudInitTenantNotReady) {
		t.Fatalf("expected partial RBAC denial on delete rejected, got %v", err)
	}

	deniedVerb = ""
	if err := store.CheckTenantReady(ctx, "tenant-a"); err != nil {
		t.Fatalf("expected active namespace with full 4-verb approval ready, got %v", err)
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
	_, _ = dyn.Resource(gvrDataSource).Namespace(ImagesNamespace).Create(ctx, &unstructured.Unstructured{
		Object: map[string]any{"apiVersion": "cdi.kubevirt.io/v1beta1", "kind": "DataSource", "metadata": map[string]any{"name": "partial-id", "namespace": ImagesNamespace}},
	}, metav1.CreateOptions{})
	_, _ = dyn.Resource(gvrDataVolume).Namespace(ImagesNamespace).Create(ctx, &unstructured.Unstructured{
		Object: map[string]any{"apiVersion": "cdi.kubevirt.io/v1beta1", "kind": "DataVolume", "metadata": map[string]any{"name": "partial-id", "namespace": ImagesNamespace}},
	}, metav1.CreateOptions{})
	_, _ = kube.CoreV1().PersistentVolumeClaims(ImagesNamespace).Create(ctx, &corev1.PersistentVolumeClaim{
		ObjectMeta: metav1.ObjectMeta{Name: "partial-id", Namespace: ImagesNamespace},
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
