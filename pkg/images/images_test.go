package images

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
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
)

func makeQCOW2Bytes(virtualSizeBytes uint64, totalLen int) []byte {
	if totalLen < 128 {
		totalLen = 128
	}
	buf := make([]byte, totalLen)
	copy(buf[0:4], []byte{'Q', 'F', 'I', 0xfb})
	binary.BigEndian.PutUint32(buf[4:8], 3)
	binary.BigEndian.PutUint64(buf[24:32], virtualSizeBytes)
	return buf
}

func makeISOBytes(totalLen int) []byte {
	if totalLen < 36*1024 {
		totalLen = 36 * 1024
	}
	buf := make([]byte, totalLen)
	copy(buf[32769:32774], []byte("CD001"))
	return buf
}

func TestQCOW2BoundaryAndDiskSizeOverflow(t *testing.T) {
	pvcGiB, maxBytes, err := ComputePvcGiBAndMaxVirtualBytes(1024*1024, 10, DefaultMaxPvcGiB)
	if err != nil {
		t.Fatalf("ComputePvcGiBAndMaxVirtualBytes(10GiB): %v", err)
	}
	if pvcGiB != 10 || maxBytes != 10*GiB {
		t.Fatalf("got pvcGiB=%d maxBytes=%d, want 10 and %d", pvcGiB, maxBytes, 10*GiB)
	}

	if _, err := InspectImageHeader(arkv1.ImageFormat_IMAGE_FORMAT_QCOW2, makeQCOW2Bytes(10*GiB-1, 128), maxBytes); err != nil {
		t.Fatalf("10GiB - 1B must allow, got %v", err)
	}
	if _, err := InspectImageHeader(arkv1.ImageFormat_IMAGE_FORMAT_QCOW2, makeQCOW2Bytes(10*GiB, 128), maxBytes); err != nil {
		t.Fatalf("10GiB + 0B must allow, got %v", err)
	}
	if _, err := InspectImageHeader(arkv1.ImageFormat_IMAGE_FORMAT_QCOW2, makeQCOW2Bytes(10*GiB+1, 128), maxBytes); !errors.Is(err, ErrVirtualSizeExceedsDisk) {
		t.Fatalf("10GiB + 1B must reject with VIRTUAL_SIZE_EXCEEDS_DISK, got %v", err)
	}

	if _, _, err := ComputePvcGiBAndMaxVirtualBytes(0, ^uint64(0), DefaultMaxPvcGiB); !errors.Is(err, ErrDiskSizeOverflow) {
		t.Fatalf("uint64 overflow must fail with DISK_SIZE_OVERFLOW, got %v", err)
	}
	if _, _, err := ComputePvcGiBAndMaxVirtualBytes(0, DefaultMaxPvcGiB+1, DefaultMaxPvcGiB); !errors.Is(err, ErrDiskSizeOverflow) {
		t.Fatalf("exceeding maxPvcGiB must fail with DISK_SIZE_OVERFLOW, got %v", err)
	}
	if _, err := InspectImageHeader(arkv1.ImageFormat_IMAGE_FORMAT_ISO, makeISOBytes(36*1024), 10*GiB); err != nil {
		t.Fatalf("valid ISO9660 header must pass, got %v", err)
	}
	if _, err := InspectImageHeader(arkv1.ImageFormat_IMAGE_FORMAT_ISO, make([]byte, 36*1024), 10*GiB); !errors.Is(err, ErrInvalidImageHeader) {
		t.Fatalf("invalid ISO header must fail, got %v", err)
	}
}

func TestSHA512CryptReferenceVector(t *testing.T) {
	// SAFETY: Reference vector from Ulrich Drepper SHA-crypt specification ensures glibc shadow compatibility.
	got, err := HashSHA512Crypt("Hello world!", "saltstring", 5000)
	if err != nil {
		t.Fatalf("HashSHA512Crypt: %v", err)
	}
	want := "$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1"
	if got != want {
		t.Fatalf("HashSHA512Crypt mismatch:\ngot:  %s\nwant: %s", got, want)
	}

	gotCustom, err := HashSHA512Crypt("Hello world!", "saltstringsaltst", 10000)
	if err != nil {
		t.Fatalf("HashSHA512Crypt 10000 rounds: %v", err)
	}
	wantCustom := "$6$rounds=10000$saltstringsaltst$OW1/O6BYHV6BcXZu8QVeXbDWra3Oeqh0sbHbbMCVNSnCM/UrjmM0Dp8vOuZeHBy/YTBmSK6H9qs/y3RnOaw5v."
	if gotCustom != wantCustom {
		t.Fatalf("HashSHA512Crypt 10000 rounds mismatch:\ngot:  %s\nwant: %s", gotCustom, wantCustom)
	}
}

func TestChunkedUploadLifecycleAndGuards(t *testing.T) {
	now := time.Unix(1700000000, 0)
	backend := NewMemoryBackend()
	reg := NewRegistry(RegistryOptions{
		Backend: backend,
		PoolExists: func(p string) bool {
			return p == "local-path"
		},
		DefaultPool: func() string { return "local-path" },
		Now:         func() time.Time { return now },
	})

	payload := makeQCOW2Bytes(2*GiB, 1024)
	sum := sha256.Sum256(payload)
	hexSum := hex.EncodeToString(sum[:])

	initResp, err := reg.InitImageUpload(context.Background(), "admin", &arkv1.InitImageUploadRequest{
		Name:              "ubuntu-test",
		OsFamily:          "Ubuntu",
		Arch:              "amd64",
		Format:            arkv1.ImageFormat_IMAGE_FORMAT_QCOW2,
		StoragePool:       "local-path",
		ExpectedSizeBytes: uint64(len(payload)),
		VirtualDiskGib:    10,
		Sha256Checksum:    hexSum,
	})
	if err != nil {
		t.Fatalf("InitImageUpload: %v", err)
	}
	imgID := initResp.Image.Id
	tok := initResp.UploadSessionToken

	if _, err := reg.UploadImageChunk(context.Background(), "admin", &arkv1.UploadImageChunkRequest{
		ImageId:            imgID,
		UploadSessionToken: "wrong-token",
		SequenceNumber:     0,
		ByteOffset:         0,
		Data:               payload[:512],
	}); !errors.Is(err, ErrUploadSessionInvalid) {
		t.Fatalf("expected ErrUploadSessionInvalid, got %v", err)
	}

	if _, err := reg.UploadImageChunk(context.Background(), "admin", &arkv1.UploadImageChunkRequest{
		ImageId:            imgID,
		UploadSessionToken: tok,
		SequenceNumber:     1,
		ByteOffset:         0,
		Data:               payload[:512],
	}); !errors.Is(err, ErrChunkSequenceMismatch) {
		t.Fatalf("expected ErrChunkSequenceMismatch, got %v", err)
	}

	if _, err := reg.UploadImageChunk(context.Background(), "admin", &arkv1.UploadImageChunkRequest{
		ImageId:            imgID,
		UploadSessionToken: tok,
		SequenceNumber:     0,
		ByteOffset:         0,
		Data:               make([]byte, MaxChunkBytes+1),
	}); !errors.Is(err, ErrChunkSizeExceeded) {
		t.Fatalf("expected ErrChunkSizeExceeded, got %v", err)
	}

	if _, err := reg.UploadImageChunk(context.Background(), "admin", &arkv1.UploadImageChunkRequest{
		ImageId:            imgID,
		UploadSessionToken: tok,
		SequenceNumber:     0,
		ByteOffset:         0,
		Data:               payload[:512],
	}); err != nil {
		t.Fatalf("chunk 0: %v", err)
	}
	if _, err := reg.UploadImageChunk(context.Background(), "admin", &arkv1.UploadImageChunkRequest{
		ImageId:            imgID,
		UploadSessionToken: tok,
		SequenceNumber:     1,
		ByteOffset:         500,
		Data:               payload[512:],
	}); !errors.Is(err, ErrChunkOffsetMismatch) {
		t.Fatalf("expected ErrChunkOffsetMismatch, got %v", err)
	}
	if _, err := reg.UploadImageChunk(context.Background(), "admin", &arkv1.UploadImageChunkRequest{
		ImageId:            imgID,
		UploadSessionToken: tok,
		SequenceNumber:     1,
		ByteOffset:         512,
		Data:               payload[512:],
	}); err != nil {
		t.Fatalf("chunk 1: %v", err)
	}

	doneImg, err := reg.CompleteImageUpload(context.Background(), "admin", &arkv1.CompleteImageUploadRequest{
		ImageId:            imgID,
		UploadSessionToken: tok,
		TotalChunks:        2,
		TotalBytes:         uint64(len(payload)),
		Sha256Checksum:     hexSum,
	})
	if err != nil {
		t.Fatalf("CompleteImageUpload: %v", err)
	}
	if doneImg.Status != arkv1.ImageStatus_IMAGE_STATUS_READY || !bytes.Equal(backend.Volumes[imgID].Data, payload) {
		t.Fatalf("uploaded image not Ready or payload mismatch")
	}

	abortInit, err := reg.InitImageUpload(context.Background(), "admin", &arkv1.InitImageUploadRequest{
		Name:              "abort-img",
		Format:            arkv1.ImageFormat_IMAGE_FORMAT_QCOW2,
		StoragePool:       "local-path",
		ExpectedSizeBytes: uint64(len(payload)),
		VirtualDiskGib:    10,
	})
	if err != nil {
		t.Fatalf("abortInit: %v", err)
	}
	if _, err := reg.UploadImageChunk(context.Background(), "admin", &arkv1.UploadImageChunkRequest{
		ImageId:            abortInit.Image.Id,
		UploadSessionToken: abortInit.UploadSessionToken,
		SequenceNumber:     0,
		ByteOffset:         0,
		Data:               payload[:512],
	}); err != nil {
		t.Fatalf("abort chunk 0: %v", err)
	}
	if _, err := reg.AbortImageUpload(context.Background(), "admin", &arkv1.AbortImageUploadRequest{
		ImageId:            abortInit.Image.Id,
		UploadSessionToken: abortInit.UploadSessionToken,
		Reason:             "cancelled",
	}); err != nil {
		t.Fatalf("AbortImageUpload: %v", err)
	}
	if _, exists := backend.Volumes[abortInit.Image.Id]; exists {
		t.Fatalf("expected aborted DataVolume/PVC to be deleted")
	}

	expInit, err := reg.InitImageUpload(context.Background(), "admin", &arkv1.InitImageUploadRequest{
		Name:              "idle-img",
		Format:            arkv1.ImageFormat_IMAGE_FORMAT_QCOW2,
		StoragePool:       "local-path",
		ExpectedSizeBytes: uint64(len(payload)),
		VirtualDiskGib:    10,
	})
	if err != nil {
		t.Fatalf("expInit: %v", err)
	}
	now = now.Add(DefaultUploadIdleTimeout + time.Minute)
	if swept := reg.SweepExpiredUploads(context.Background()); swept != 1 {
		t.Fatalf("expected 1 swept upload, got %d", swept)
	}
	if _, exists := backend.Volumes[expInit.Image.Id]; exists {
		t.Fatalf("expected expired upload DataVolume/PVC to be deleted")
	}
}

func TestSSRFPolicyDNSRebindingAndRedirects(t *testing.T) {
	nodeIP := net.ParseIP("192.168.200.72")
	blockedTargets := []string{
		"169.254.169.254",
		"127.0.0.1",
		"::1",
		"10.244.0.5",
		"10.96.0.1",
		"100.64.0.1",
		"192.168.200.72",
	}
	for _, rawIP := range blockedTargets {
		if cls := ClassifyIP(net.ParseIP(rawIP), []net.IP{nodeIP}); cls != IPClassBlocked {
			t.Fatalf("ClassifyIP(%s) = %s, want %s", rawIP, cls, IPClassBlocked)
		}
	}
	if cls := ClassifyIP(net.ParseIP("192.168.1.50"), []net.IP{nodeIP}); cls != IPClassPrivateLAN {
		t.Fatalf("ClassifyIP(192.168.1.50) = %s, want %s", cls, IPClassPrivateLAN)
	}
	if cls := ClassifyIP(net.ParseIP("93.184.216.34"), []net.IP{nodeIP}); cls != IPClassPublic {
		t.Fatalf("ClassifyIP(93.184.216.34) = %s, want %s", cls, IPClassPublic)
	}

	var lookupCount atomic.Int32
	var dialedMu sync.Mutex
	var dialedAddrs []string
	policy := SSRFPolicy{
		AllowPrivateLAN: false,
		AllowHTTP:       true,
		ClusterNodeIPs:  func() []net.IP { return []net.IP{nodeIP} },
		LookupIPAddr: func(_ context.Context, host string) ([]net.IPAddr, error) {
			n := lookupCount.Add(1)
			if host == "rebind.example.com" {
				if n == 1 {
					return []net.IPAddr{{IP: net.ParseIP("93.184.216.34")}}, nil
				}
				return []net.IPAddr{{IP: net.ParseIP("169.254.169.254")}}, nil
			}
			return []net.IPAddr{{IP: net.ParseIP("93.184.216.34")}}, nil
		},
	}

	if _, _, _, err := ResolveAndSelectPinnedIP(context.Background(), "http://metadata.cluster.local/img.qcow2", policy); !errors.Is(err, ErrSSRFBlockedTarget) {
		t.Fatalf("expected *.cluster.local blocked, got %v", err)
	}
	if _, _, _, err := ResolveAndSelectPinnedIP(context.Background(), "http://192.168.1.50:8080/img.qcow2", policy); !errors.Is(err, ErrPrivateLANDisallowed) {
		t.Fatalf("expected PrivateLAN disabled rejection, got %v", err)
	}
	lanPolicy := policy
	lanPolicy.AllowPrivateLAN = true
	if _, _, cls, err := ResolveAndSelectPinnedIP(context.Background(), "http://192.168.1.50:8080/img.qcow2", lanPolicy); err != nil || cls != IPClassPrivateLAN {
		t.Fatalf("expected PrivateLAN allowed when enabled, got cls=%s err=%v", cls, err)
	}

	client := NewPinnedHTTPClient(policy, 2*time.Second, func(cls IPClass) {
		dialedMu.Lock()
		dialedAddrs = append(dialedAddrs, string(cls))
		dialedMu.Unlock()
	})
	if _, _, _, err := ResolveAndSelectPinnedIP(context.Background(), "http://rebind.example.com:8080/img.qcow2", policy); err != nil {
		t.Fatalf("expected first preflight check to pass on 93.184.216.34, got %v", err)
	}
	_, dialErr := client.Get("http://rebind.example.com:8080/img.qcow2")
	if !errors.Is(dialErr, ErrSSRFBlockedTarget) {
		t.Fatalf("expected DialContext to block rebind target 169.254.169.254, got %v", dialErr)
	}

	redirTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/step1" {
			http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
			return
		}
		_, _ = io.WriteString(w, "ok")
	}))
	defer redirTarget.Close()

	_, port, _ := net.SplitHostPort(strings.TrimPrefix(redirTarget.URL, "http://"))
	pubLikePolicy := SSRFPolicy{
		AllowPrivateLAN: true,
		AllowHTTP:       true,
		LookupIPAddr: func(_ context.Context, _ string) ([]net.IPAddr, error) {
			return []net.IPAddr{{IP: net.ParseIP("192.168.10.20")}}, nil
		},
	}
	redirClient := NewPinnedHTTPClient(pubLikePolicy, 2*time.Second, nil)
	_, redirErr := redirClient.Get("http://127.0.0.1:" + port + "/step1")
	if !errors.Is(redirErr, ErrSSRFBlockedTarget) {
		t.Fatalf("expected redirect to metadata IP blocked, got %v", redirErr)
	}

	tooManySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/loop", http.StatusFound)
	}))
	defer tooManySrv.Close()
	_, loopPort, _ := net.SplitHostPort(strings.TrimPrefix(tooManySrv.URL, "http://"))
	loopPolicy := SSRFPolicy{
		AllowPrivateLAN: true,
		AllowHTTP:       true,
		LookupIPAddr: func(_ context.Context, _ string) ([]net.IPAddr, error) {
			return []net.IPAddr{{IP: net.ParseIP("192.168.10.20")}}, nil
		},
	}
	loopClient := NewPinnedHTTPClient(loopPolicy, 2*time.Second, nil)
	var via []*http.Request
	for i := 0; i <= MaxRedirectHops; i++ {
		r, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("https://example.com/%d", i), nil)
		via = append(via, r)
	}
	nextReq, _ := http.NewRequest(http.MethodGet, "https://example.com/6", nil)
	if err := loopClient.CheckRedirect(nextReq, via); !errors.Is(err, ErrSSRFTooManyRedirects) {
		t.Fatalf("expected ErrSSRFTooManyRedirects, got %v", err)
	}
	httpDowngradeReq, _ := http.NewRequest(http.MethodGet, "http://example.com/plain", nil)
	strictHTTPSClient := NewPinnedHTTPClient(SSRFPolicy{AllowHTTP: false}, 2*time.Second, nil)
	if err := strictHTTPSClient.CheckRedirect(httpDowngradeReq, via[:1]); !errors.Is(err, ErrHTTPDowngradeRejected) {
		t.Fatalf("expected ErrHTTPDowngradeRejected, got %v", err)
	}
	_ = loopPort
}

func TestCloneReservationLockAndRestartRecovery(t *testing.T) {
	backend := NewMemoryBackend()
	reg := NewRegistry(RegistryOptions{
		Backend:         backend,
		StartRecovering: false,
		PoolExists:      func(p string) bool { return p == "local-path" },
		DefaultPool:     func() string { return "local-path" },
	})
	payload := makeQCOW2Bytes(2*GiB, 512)
	initResp, err := reg.InitImageUpload(context.Background(), "admin", &arkv1.InitImageUploadRequest{
		Name:              "clone-lock",
		Format:            arkv1.ImageFormat_IMAGE_FORMAT_QCOW2,
		StoragePool:       "local-path",
		ExpectedSizeBytes: uint64(len(payload)),
		VirtualDiskGib:    10,
	})
	if err != nil {
		t.Fatalf("InitImageUpload: %v", err)
	}
	if _, err := reg.UploadImageChunk(context.Background(), "admin", &arkv1.UploadImageChunkRequest{
		ImageId:            initResp.Image.Id,
		UploadSessionToken: initResp.UploadSessionToken,
		SequenceNumber:     0,
		ByteOffset:         0,
		Data:               payload,
	}); err != nil {
		t.Fatalf("UploadImageChunk: %v", err)
	}
	if _, err := reg.CompleteImageUpload(context.Background(), "admin", &arkv1.CompleteImageUploadRequest{
		ImageId:            initResp.Image.Id,
		UploadSessionToken: initResp.UploadSessionToken,
		TotalChunks:        1,
		TotalBytes:         uint64(len(payload)),
	}); err != nil {
		t.Fatalf("CompleteImageUpload: %v", err)
	}
	imgID := initResp.Image.Id

	_, release, err := reg.ReserveClone(imgID, "prod-core", "vm-1")
	if err != nil {
		t.Fatalf("ReserveClone: %v", err)
	}
	if err := reg.DeleteImage(context.Background(), imgID); !errors.Is(err, ErrImageInUse) {
		t.Fatalf("DeleteImage must fail while ReserveClone active, got %v", err)
	}

	gitFiles := map[string][]byte{
		"tenants/prod-core/virtualmachines/vm-1/manifest.yaml": []byte(fmt.Sprintf(`
apiVersion: kubevirt.io/v1
kind: VirtualMachine
metadata:
  name: vm-1
  namespace: prod-core
  annotations:
    ark.cloud/image-id: %s
`, imgID)),
	}
	reg.SyncGitReferencesAndRelease(gitFiles, []CloneReservation{{ImageID: imgID, Tenant: "prod-core", VMName: "vm-1"}})
	release(true)
	if err := reg.DeleteImage(context.Background(), imgID); !errors.Is(err, ErrImageInUse) {
		t.Fatalf("DeleteImage must fail while Git reference exists, got %v", err)
	}

	reg.BeginRestartRecovery()
	if err := reg.DeleteImage(context.Background(), imgID); !errors.Is(err, ErrImageRegistryRecovery) {
		t.Fatalf("DeleteImage must fail while recovering, got %v", err)
	}
	reg.CompleteRestartRecovery()

	reg.SyncLiveReferences(map[string]map[string]struct{}{
		imgID: {"prod-core/vm-1": {}},
	})
	reg.SyncGitReferences(nil)
	if err := reg.DeleteImage(context.Background(), imgID); !errors.Is(err, ErrImageInUse) {
		t.Fatalf("DeleteImage must fail while live reference exists, got %v", err)
	}

	reg.SyncLiveReferences(nil)
	if err := reg.DeleteImage(context.Background(), imgID); err != nil {
		t.Fatalf("DeleteImage after all 3 ref sets empty failed: %v", err)
	}
}

func TestCloudInitManagerVersioningAndSafeGC(t *testing.T) {
	store := NewMemoryCloudInitSecretStore()
	mgr := NewCloudInitManager(store)

	if err := ValidateCloudInitInput(&arkv1.CloudInitInput{
		Username:          "ubuntu",
		SshAuthorizedKeys: []string{"-----BEGIN OPENSSH PRIVATE KEY-----"},
	}); err == nil || !strings.Contains(err.Error(), "PRIVATE_KEY_FORBIDDEN") {
		t.Fatalf("expected private key rejection, got %v", err)
	}

	ref1, rel1, err := mgr.PrepareSecret(context.Background(), "prod-core", "vm-1", &arkv1.CloudInitInput{
		Username: "ubuntu",
		Password: "secret-password-1",
	}, false)
	if err != nil {
		t.Fatalf("PrepareSecret v1: %v", err)
	}
	sec1, ok := store.LookupSecret("prod-core", ref1.SecretName)
	if !ok || sec1.Immutable == nil || !*sec1.Immutable {
		t.Fatalf("expected immutable secret v1")
	}
	userdata1 := string(sec1.Data["userdata"])
	if strings.Contains(userdata1, "secret-password-1") || !strings.Contains(userdata1, "$6$rounds=656000$") {
		t.Fatalf("expected SHA-512 crypt hash without plaintext password, got %s", userdata1)
	}
	rel1(true)

	ref2, rel2, err := mgr.PrepareSecret(context.Background(), "prod-core", "vm-1", &arkv1.CloudInitInput{
		Username: "ark",
		Password: "secret-password-2",
	}, false)
	if err != nil {
		t.Fatalf("PrepareSecret v2: %v", err)
	}
	if ref2.SecretName == ref1.SecretName {
		t.Fatalf("expected new versioned secret name, got %s", ref2.SecretName)
	}
	deleted, err := mgr.GcUnreferencedSecrets(context.Background(), "prod-core", map[string]struct{}{ref1.SecretName: {}})
	if err != nil || len(deleted) != 0 {
		t.Fatalf("GC must not delete Git ref or in-flight secret, deleted=%v err=%v", deleted, err)
	}

	rel2(false)
	deleted, err = mgr.GcUnreferencedSecrets(context.Background(), "prod-core", map[string]struct{}{ref1.SecretName: {}})
	if err != nil || len(deleted) != 1 || deleted[0] != ref2.SecretName {
		t.Fatalf("expected GC to delete only aborted v2 (%s), got %v err=%v", ref2.SecretName, deleted, err)
	}
	if _, stillExists := store.LookupSecret("prod-core", ref1.SecretName); !stillExists {
		t.Fatalf("expected committed v1 secret %s to remain intact", ref1.SecretName)
	}
}

func TestMultiChunkISOHeaderProbeAndConcurrentSweep(t *testing.T) {
	now := time.Unix(1700000000, 0)
	var nowMu sync.Mutex
	backend := NewMemoryBackend()
	reg := NewRegistry(RegistryOptions{
		Backend:     backend,
		PoolExists:  func(p string) bool { return p == "local-path" },
		DefaultPool: func() string { return "local-path" },
		Now: func() time.Time {
			nowMu.Lock()
			defer nowMu.Unlock()
			return now
		},
	})

	isoPayload := makeISOBytes(36 * 1024)
	initResp, err := reg.InitImageUpload(context.Background(), "admin", &arkv1.InitImageUploadRequest{
		Name:              "iso-multichunk",
		Format:            arkv1.ImageFormat_IMAGE_FORMAT_ISO,
		StoragePool:       "local-path",
		ExpectedSizeBytes: uint64(len(isoPayload)),
		VirtualDiskGib:    10,
	})
	if err != nil {
		t.Fatalf("InitImageUpload: %v", err)
	}

	c1 := isoPayload[0 : 16*1024]
	c2 := isoPayload[16*1024 : 32*1024]
	c3 := isoPayload[32*1024:]

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 10; i++ {
			_ = reg.SweepExpiredUploads(context.Background())
			time.Sleep(time.Millisecond)
		}
	}()

	for seq, chunk := range [][]byte{c1, c2, c3} {
		offset := uint64(seq * 16 * 1024)
		if _, err := reg.UploadImageChunk(context.Background(), "admin", &arkv1.UploadImageChunkRequest{
			ImageId:            initResp.Image.Id,
			UploadSessionToken: initResp.UploadSessionToken,
			SequenceNumber:     uint64(seq),
			ByteOffset:         offset,
			Data:               chunk,
		}); err != nil {
			t.Fatalf("chunk %d: %v", seq, err)
		}
	}
	wg.Wait()

	doneImg, err := reg.CompleteImageUpload(context.Background(), "admin", &arkv1.CompleteImageUploadRequest{
		ImageId:            initResp.Image.Id,
		UploadSessionToken: initResp.UploadSessionToken,
		TotalChunks:        3,
		TotalBytes:         uint64(len(isoPayload)),
	})
	if err != nil {
		t.Fatalf("CompleteImageUpload ISO: %v", err)
	}
	if doneImg.Status != arkv1.ImageStatus_IMAGE_STATUS_READY || !bytes.Equal(backend.Volumes[initResp.Image.Id].Data, isoPayload) {
		t.Fatalf("ISO multi-chunk upload mismatch")
	}
}
