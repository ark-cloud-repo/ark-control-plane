package server

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	"github.com/ark-cloud-os/ark-control-plane/pkg/gitengine"
	"github.com/ark-cloud-os/ark-control-plane/pkg/images"
	"github.com/ark-cloud-os/ark-control-plane/pkg/validator"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"github.com/ark-cloud-os/ark-proto/gen/go/ark/v1/arkv1connect"
)

type tlaImageState struct {
	AcceptedChunks          map[string][]int    `json:"acceptedChunks"`
	ActiveClones            map[string]int      `json:"activeClones"`
	ActiveUploads           int                 `json:"activeUploads"`
	AllowPrivateLan         bool                `json:"allowPrivateLan"`
	CdiStreamOpen           map[string]bool     `json:"cdiStreamOpen"`
	ChunkSeq                map[string]int      `json:"chunkSeq"`
	CloneReserved           map[string]string   `json:"cloneReserved"`
	CtrlRecovering          bool                `json:"ctrlRecovering"`
	DeleteStartedRecovering map[string]bool     `json:"deleteStartedRecovering"`
	DsReady                 map[string]bool     `json:"dsReady"`
	DvExists                map[string]bool     `json:"dvExists"`
	DvSourceKind            map[string]string   `json:"dvSourceKind"`
	GitPlaintextSecret      map[string]bool     `json:"gitPlaintextSecret"`
	ImgSource               map[string]string   `json:"imgSource"`
	ImgStatus               map[string]string   `json:"imgStatus"`
	ImgUrlClass             map[string]string   `json:"imgUrlClass"`
	LastDialedClass         map[string]string   `json:"lastDialedClass"`
	SecretApproved          map[string][]string `json:"secretApproved"`
	SecretExists            map[string][]string `json:"secretExists"`
	SessionToken            map[string]string   `json:"sessionToken"`
	UrlHopCount             map[string]int      `json:"urlHopCount"`
	VmClonerRole            map[string]string   `json:"vmClonerRole"`
	VmGitImage              map[string]string   `json:"vmGitImage"`
	VmGitSecretRef          map[string]string   `json:"vmGitSecretRef"`
	VmLiveImage             map[string]string   `json:"vmLiveImage"`
	VmLiveSecretRef         map[string]string   `json:"vmLiveSecretRef"`
	VmPendingSecret         map[string]string   `json:"vmPendingSecret"`
	VmPhase                 map[string]string   `json:"vmPhase"`
}

type imageTraceRecorder struct {
	mu           sync.Mutex
	lines        []string
	state        tlaImageState
	imgAlias     map[string]string
	vmAlias      map[string]string
	tokAlias     map[string]string
	secAliasByVM map[string]map[string]string
	nextSecIdx   map[string]int
}

func newImageTraceRecorder(allowLAN bool) *imageTraceRecorder {
	r := &imageTraceRecorder{
		imgAlias:     make(map[string]string),
		vmAlias:      make(map[string]string),
		tokAlias:     make(map[string]string),
		secAliasByVM: map[string]map[string]string{"vm1": make(map[string]string), "vm2": make(map[string]string)},
		nextSecIdx:   map[string]int{"vm1": 0, "vm2": 0},
		state: tlaImageState{
			AcceptedChunks:          map[string][]int{"img1": {}, "img2": {}},
			ActiveClones:            map[string]int{"img1": 0, "img2": 0},
			AllowPrivateLan:         allowLAN,
			CdiStreamOpen:           map[string]bool{"img1": false, "img2": false},
			ChunkSeq:                map[string]int{"img1": 0, "img2": 0},
			CloneReserved:           map[string]string{"vm1": "None", "vm2": "None"},
			DeleteStartedRecovering: map[string]bool{"img1": false, "img2": false},
			DsReady:                 map[string]bool{"img1": false, "img2": false},
			DvExists:                map[string]bool{"img1": false, "img2": false},
			DvSourceKind:            map[string]string{"img1": "None", "img2": "None"},
			GitPlaintextSecret:      map[string]bool{"vm1": false, "vm2": false},
			ImgSource:               map[string]string{"img1": "None", "img2": "None"},
			ImgStatus:               map[string]string{"img1": "Absent", "img2": "Absent"},
			ImgUrlClass:             map[string]string{"img1": "None", "img2": "None"},
			LastDialedClass:         map[string]string{"img1": "None", "img2": "None"},
			SecretApproved:          map[string][]string{"vm1": {}, "vm2": {}},
			SecretExists:            map[string][]string{"vm1": {}, "vm2": {}},
			SessionToken:            map[string]string{"img1": "None", "img2": "None"},
			UrlHopCount:             map[string]int{"img1": 0, "img2": 0},
			VmClonerRole:            map[string]string{"vm1": "None", "vm2": "None"},
			VmGitImage:              map[string]string{"vm1": "None", "vm2": "None"},
			VmGitSecretRef:          map[string]string{"vm1": "None", "vm2": "None"},
			VmLiveImage:             map[string]string{"vm1": "None", "vm2": "None"},
			VmLiveSecretRef:         map[string]string{"vm1": "None", "vm2": "None"},
			VmPendingSecret:         map[string]string{"vm1": "None", "vm2": "None"},
			VmPhase:                 map[string]string{"vm1": "Absent", "vm2": "Absent"},
		},
	}
	r.recordLocked("", nil)
	return r
}

func (r *imageTraceRecorder) tlaImgLocked(id string) string {
	if a, ok := r.imgAlias[id]; ok {
		return a
	}
	alias := "img1"
	if len(r.imgAlias) >= 1 {
		alias = "img2"
	}
	r.imgAlias[id] = alias
	return alias
}

func (r *imageTraceRecorder) tlaVMLocked(vm string) string {
	if a, ok := r.vmAlias[vm]; ok {
		return a
	}
	switch vm {
	case "vm1", "vm-one", "vm-cloud":
		r.vmAlias[vm] = "vm1"
	case "vm2", "vm-two", "vm-oci":
		r.vmAlias[vm] = "vm2"
	default:
		if len(r.vmAlias) == 0 {
			r.vmAlias[vm] = "vm1"
		} else {
			r.vmAlias[vm] = "vm2"
		}
	}
	return r.vmAlias[vm]
}

func (r *imageTraceRecorder) tlaTokenLocked(tok string) string {
	if a, ok := r.tokAlias[tok]; ok {
		return a
	}
	alias := "s1"
	if len(r.tokAlias) >= 1 {
		alias = "s2"
	}
	r.tokAlias[tok] = alias
	return alias
}

func (r *imageTraceRecorder) tlaSecretLocked(vmAlias, secName string) string {
	m := r.secAliasByVM[vmAlias]
	if m == nil {
		m = make(map[string]string)
		r.secAliasByVM[vmAlias] = m
	}
	if a, ok := m[secName]; ok {
		return a
	}
	r.nextSecIdx[vmAlias]++
	alias := "v1"
	if r.nextSecIdx[vmAlias] == 2 {
		alias = "v2"
	}
	m[secName] = alias
	return alias
}

func appendUniqueSorted(slice []string, item string) []string {
	for _, s := range slice {
		if s == item {
			return slice
		}
	}
	out := append(append([]string(nil), slice...), item)
	sort.Strings(out)
	return out
}

func removeFromSlice(slice []string, item string) []string {
	out := make([]string, 0, len(slice))
	for _, s := range slice {
		if s != item {
			out = append(out, s)
		}
	}
	return out
}

func (r *imageTraceRecorder) recordLocked(action string, params []any) {
	entry := map[string]any{"state": r.state}
	if action != "" {
		entry["action"] = action
		if len(params) > 0 {
			entry["params"] = params
		}
	}
	raw, _ := json.Marshal(entry)
	r.lines = append(r.lines, string(raw))
}

func (r *imageTraceRecorder) OnInitImageUpload(id, token string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	img := r.tlaImgLocked(id)
	tok := r.tlaTokenLocked(token)
	r.state.ImgSource[img] = "Upload"
	r.state.ImgStatus[img] = "PendingUpload"
	r.state.DvExists[img] = true
	r.state.DvSourceKind[img] = "Upload"
	r.state.DsReady[img] = false
	r.state.SessionToken[img] = tok
	r.state.AcceptedChunks[img] = []int{}
	r.state.ChunkSeq[img] = 0
	r.recordLocked("InitImageUpload", []any{img, tok})
}

func (r *imageTraceRecorder) OnUploadChunk(id, token string, seq uint64, firstChunk bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	img := r.tlaImgLocked(id)
	tok := r.tlaTokenLocked(token)
	if firstChunk {
		r.state.ActiveUploads++
		r.state.CdiStreamOpen[img] = true
	}
	r.state.ImgStatus[img] = "Uploading"
	r.state.AcceptedChunks[img] = append(append([]int(nil), r.state.AcceptedChunks[img]...), int(seq))
	r.state.ChunkSeq[img] = int(seq) + 1
	r.recordLocked("UploadImageChunk", []any{img, tok, int(seq)})
}

func (r *imageTraceRecorder) OnCompleteImageUpload(id, token string, totalChunks uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	img := r.tlaImgLocked(id)
	tok := r.tlaTokenLocked(token)
	if r.state.CdiStreamOpen[img] && r.state.ActiveUploads > 0 {
		r.state.ActiveUploads--
	}
	r.state.CdiStreamOpen[img] = false
	r.state.ImgStatus[img] = "Ready"
	r.state.DsReady[img] = true
	r.state.SessionToken[img] = "None"
	r.recordLocked("CompleteImageUpload", []any{img, tok, int(totalChunks)})
}

func (r *imageTraceRecorder) OnAbortImageUpload(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	img := r.tlaImgLocked(id)
	if r.state.CdiStreamOpen[img] && r.state.ActiveUploads > 0 {
		r.state.ActiveUploads--
	}
	r.state.CdiStreamOpen[img] = false
	r.state.ImgStatus[img] = "Failed"
	r.state.SessionToken[img] = "None"
	r.state.DvExists[img] = false
	r.state.DvSourceKind[img] = "None"
	r.state.AcceptedChunks[img] = []int{}
	r.state.ChunkSeq[img] = 0
	r.recordLocked("AbortImageUpload", []any{img})
}

func tlaIPClassStr(c images.IPClass) string {
	switch c {
	case images.IPClassPrivateLAN:
		return "PrivateLAN"
	case images.IPClassPublic:
		return "PublicHTTPS"
	default:
		return "MetadataOrClusterInternal"
	}
}

func (r *imageTraceRecorder) OnCreateImageFromUrl(id string, initialClass images.IPClass) {
	r.mu.Lock()
	defer r.mu.Unlock()
	img := r.tlaImgLocked(id)
	cls := tlaIPClassStr(initialClass)
	r.state.ImgSource[img] = "URL"
	r.state.ImgStatus[img] = "Importing"
	r.state.DvExists[img] = true
	r.state.DvSourceKind[img] = "Upload"
	r.state.DsReady[img] = false
	r.state.ImgUrlClass[img] = cls
	r.state.LastDialedClass[img] = "None"
	r.state.UrlHopCount[img] = 0
	r.recordLocked("CreateImageFromUrl", []any{img, cls})
}

func (r *imageTraceRecorder) OnUrlHop(id string, resolvedClass images.IPClass) {
	r.mu.Lock()
	defer r.mu.Unlock()
	img := r.tlaImgLocked(id)
	cls := tlaIPClassStr(resolvedClass)
	r.state.CdiStreamOpen[img] = true
	r.state.LastDialedClass[img] = cls
	r.state.UrlHopCount[img]++
	r.recordLocked("ConnectOrRedirectUrlHop", []any{img, cls})
}

func (r *imageTraceRecorder) OnCompleteUrlImport(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	img := r.tlaImgLocked(id)
	r.state.CdiStreamOpen[img] = false
	r.state.ImgStatus[img] = "Ready"
	r.state.DsReady[img] = true
	r.state.UrlHopCount[img] = 0
	r.recordLocked("CompleteUrlImport", []any{img})
}

func (r *imageTraceRecorder) OnFailUrlImport(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	img := r.tlaImgLocked(id)
	r.state.CdiStreamOpen[img] = false
	r.state.DvExists[img] = false
	r.state.DvSourceKind[img] = "None"
	r.state.ImgStatus[img] = "Failed"
	r.state.UrlHopCount[img] = 0
	r.recordLocked("FailUrlImport", []any{img})
}

func (r *imageTraceRecorder) OnRegisterOciImage(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	img := r.tlaImgLocked(id)
	r.state.ImgSource[img] = "OCI"
	r.state.ImgStatus[img] = "Ready"
	r.recordLocked("RegisterOciImage", []any{img})
}

func (r *imageTraceRecorder) OnReserveClone(vmName, imageID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	vm := r.tlaVMLocked(vmName)
	img := r.tlaImgLocked(imageID)
	r.state.CloneReserved[vm] = img
	r.recordLocked("ReserveClone", []any{vm, img})
}

func (r *imageTraceRecorder) OnAbortCloneReservation(vmName string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	vm := r.tlaVMLocked(vmName)
	r.state.CloneReserved[vm] = "None"
	r.recordLocked("AbortCloneReservation", []any{vm})
}

func (r *imageTraceRecorder) OnBeginDeleteImage(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	img := r.tlaImgLocked(id)
	r.state.ImgStatus[img] = "Deleting"
	r.state.DsReady[img] = false
	r.state.DeleteStartedRecovering[img] = r.state.CtrlRecovering
	r.recordLocked("BeginDeleteImage", []any{img})
}

func (r *imageTraceRecorder) OnFinalizeDeleteImage(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	img := r.tlaImgLocked(id)
	r.state.ImgStatus[img] = "Absent"
	r.state.ImgSource[img] = "None"
	r.state.DvExists[img] = false
	r.state.DvSourceKind[img] = "None"
	r.state.DsReady[img] = false
	r.state.AcceptedChunks[img] = []int{}
	r.state.ChunkSeq[img] = 0
	r.state.SessionToken[img] = "None"
	r.state.ImgUrlClass[img] = "None"
	r.state.LastDialedClass[img] = "None"
	r.state.UrlHopCount[img] = 0
	r.state.DeleteStartedRecovering[img] = false
	r.recordLocked("FinalizeDeleteImage", []any{img})
}

func (r *imageTraceRecorder) OnRestartControlPlane() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.state.CtrlRecovering = true
	for img, st := range r.state.ImgStatus {
		if st == "PendingUpload" || st == "Uploading" || st == "Importing" {
			if r.state.CdiStreamOpen[img] && r.state.ActiveUploads > 0 {
				r.state.ActiveUploads--
			}
			r.state.CdiStreamOpen[img] = false
			r.state.ImgStatus[img] = "Failed"
			r.state.SessionToken[img] = "None"
		}
	}
	for vm := range r.state.CloneReserved {
		r.state.CloneReserved[vm] = "None"
	}
	for vm := range r.state.VmPendingSecret {
		r.state.VmPendingSecret[vm] = "None"
	}
	r.recordLocked("RestartControlPlane", []any{})
}

func (r *imageTraceRecorder) OnCompleteRestartRecovery() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.state.CtrlRecovering = false
	for img := range r.state.DeleteStartedRecovering {
		r.state.DeleteStartedRecovering[img] = false
	}
	r.recordLocked("CompleteRestartRecovery", []any{})
}

func (r *imageTraceRecorder) OnPrepareCloudInitSecret(vmName, secretName string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	vm := r.tlaVMLocked(vmName)
	sv := r.tlaSecretLocked(vm, secretName)
	r.state.SecretExists[vm] = appendUniqueSorted(r.state.SecretExists[vm], sv)
	r.state.VmPendingSecret[vm] = sv
	r.recordLocked("PrepareCloudInitSecret", []any{vm, sv})
}

func (r *imageTraceRecorder) OnFailCloudInitCommit(vmName, _ string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	vm := r.tlaVMLocked(vmName)
	r.state.VmPendingSecret[vm] = "None"
	r.recordLocked("FailVmCloudInitCommit", []any{vm})
}

func (r *imageTraceRecorder) OnGcCloudInitSecret(vmName, secretName string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	vm := r.tlaVMLocked(vmName)
	sv := r.tlaSecretLocked(vm, secretName)
	r.state.SecretExists[vm] = removeFromSlice(r.state.SecretExists[vm], sv)
	r.state.SecretApproved[vm] = removeFromSlice(r.state.SecretApproved[vm], sv)
	r.recordLocked("GcUnreferencedCloudInitSecret", []any{vm, sv})
}

func (r *imageTraceRecorder) RecordCommitVmCloudInit(vmName, imageID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	vm := r.tlaVMLocked(vmName)
	img := r.tlaImgLocked(imageID)
	sv := r.state.VmPendingSecret[vm]
	r.state.CloneReserved[vm] = "None"
	r.state.VmGitImage[vm] = img
	r.state.VmGitSecretRef[vm] = sv
	if sv != "" && sv != "None" {
		r.state.SecretApproved[vm] = appendUniqueSorted(r.state.SecretApproved[vm], sv)
	}
	r.state.VmPendingSecret[vm] = "None"
	if r.state.VmPhase[vm] == "Absent" {
		r.state.VmPhase[vm] = "Committed"
	}
	r.recordLocked("CommitVmCloudInit", []any{vm, img, "ApprovedController"})
}

func (r *imageTraceRecorder) RecordLaunchVmWithoutCloudInit(vmName, imageID string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	vm := r.tlaVMLocked(vmName)
	img := r.tlaImgLocked(imageID)
	r.state.CloneReserved[vm] = "None"
	r.state.VmGitImage[vm] = img
	r.state.VmLiveImage[vm] = img
	r.state.VmPhase[vm] = "Running"
	r.recordLocked("LaunchVmWithoutCloudInit", []any{vm, img, "ApprovedController"})
}

func (r *imageTraceRecorder) RecordStartLiveVmClone(vmName string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	vm := r.tlaVMLocked(vmName)
	img := r.state.VmGitImage[vm]
	r.state.VmPhase[vm] = "Cloning"
	r.state.VmLiveImage[vm] = img
	r.state.VmLiveSecretRef[vm] = r.state.VmGitSecretRef[vm]
	r.state.VmClonerRole[vm] = "ApprovedController"
	if r.state.ImgSource[img] != "OCI" {
		r.state.ActiveClones[img]++
	}
	r.recordLocked("StartLiveVmClone", []any{vm, "ApprovedController"})
}

func (r *imageTraceRecorder) RecordFinishVmClone(vmName string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	vm := r.tlaVMLocked(vmName)
	img := r.state.VmLiveImage[vm]
	r.state.VmPhase[vm] = "Running"
	if r.state.ActiveClones[img] > 0 {
		r.state.ActiveClones[img]--
	}
	r.recordLocked("FinishVmClone", []any{vm})
}

func (r *imageTraceRecorder) RecordSyncVmLiveCloudInit(vmName string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	vm := r.tlaVMLocked(vmName)
	r.state.VmLiveSecretRef[vm] = r.state.VmGitSecretRef[vm]
	r.recordLocked("SyncVmLiveCloudInit", []any{vm})
}

func (r *imageTraceRecorder) RecordDeleteVmFromGit(vmName string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	vm := r.tlaVMLocked(vmName)
	r.state.VmGitImage[vm] = "None"
	r.state.VmGitSecretRef[vm] = "None"
	r.recordLocked("DeleteVmFromGit", []any{vm})
}

func (r *imageTraceRecorder) RecordPruneLiveVm(vmName string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	vm := r.tlaVMLocked(vmName)
	r.state.VmPhase[vm] = "Absent"
	r.state.VmLiveImage[vm] = "None"
	r.state.VmLiveSecretRef[vm] = "None"
	r.state.VmClonerRole[vm] = "None"
	r.recordLocked("PruneLiveVm", []any{vm})
}

func (r *imageTraceRecorder) WriteFile(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "trace.ndjson")
	if err := os.WriteFile(p, []byte(strings.Join(r.lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatalf("write trace: %v", err)
	}
	return p
}

func imageLifecycleTlaPaths(t *testing.T) (string, string) {
	t.Helper()
	cfg := filepath.Join("..", "..", "..", "ark-planning", "specs", "tla", "ImageLifecycle.cfg")
	tla := filepath.Join("..", "..", "..", "ark-planning", "specs", "tla", "ImageLifecycle.tla")
	if _, err := os.Stat(tla); err != nil {
		t.Fatalf("ImageLifecycle.tla not found at %s: %v", tla, err)
	}
	return cfg, tla
}

func setupPhase6Server(
	t *testing.T,
	ssrfPolicy images.SSRFPolicy,
	allowLAN bool,
) (*Server, arkv1connect.ImageServiceClient, arkv1connect.WorkloadServiceClient, *images.MemoryCloudInitSecretStore, *imageTraceRecorder) {
	t.Helper()
	store := cache.NewStore(true)
	store.UpsertNode(&arkv1.Node{
		Name:           "ark-lab-01",
		InternalIp:     "192.168.200.72",
		CpuCores:       8,
		MemoryTotalMib: 16384,
		Ready:          true,
	})
	store.UpsertVpc(&arkv1.Vpc{
		Id:        "ovn-cluster",
		TenantId:  "system",
		Name:      "ovn-cluster",
		CidrBlock: "10.20.0.0/16",
		Synced:    true,
	})
	store.UpsertSubnet(&arkv1.Subnet{
		Id:        "sub-app",
		TenantId:  "default",
		VpcId:     "ovn-cluster",
		Name:      "sub-app",
		CidrBlock: "10.20.1.0/24",
		Synced:    true,
	})
	store.UpsertStoragePool(&arkv1.StoragePool{
		Name:        "ceph-nvme-block",
		CsiDriver:   "rook-ceph.rbd.csi.ceph.com",
		DefaultPool: true,
	})

	eng, err := gitengine.NewMemory(gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("NewMemory gitengine: %v", err)
	}
	rec := newImageTraceRecorder(allowLAN)
	imgReg := images.NewRegistry(images.RegistryOptions{
		Backend:        images.NewMemoryBackend(),
		MaxUploadSlots: 2,
		SSRFPolicy:     ssrfPolicy,
		Observer:       rec,
		PoolExists: func(name string) bool {
			_, ok := store.GetStoragePool(name)
			return ok
		},
		DefaultPool: func() string { return "ceph-nvme-block" },
	})
	ciStore := images.NewMemoryCloudInitSecretStore()
	ciMgr := images.NewCloudInitManager(ciStore)
	ciMgr.SetObserver(rec)

	val := validator.NewValidator(store, validator.StandaloneDryRunner{})
	srv := NewServerWithOptions(store, eng, val, nil, nil, ServerOptions{
		DisableBatchWatchdog: true,
		ImageRegistry:        imgReg,
		CloudInitManager:     ciMgr,
	})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	imgCli := arkv1connect.NewImageServiceClient(ts.Client(), ts.URL)
	wkCli := arkv1connect.NewWorkloadServiceClient(ts.Client(), ts.URL)
	return srv, imgCli, wkCli, ciStore, rec
}

func makeTestQCOW2Stream(virtualGiB uint64, chunkSize int) ([]byte, []byte, string) {
	total := chunkSize + 256
	buf := make([]byte, total)
	copy(buf[:4], []byte{'Q', 'F', 'I', 0xfb})
	binary.BigEndian.PutUint32(buf[4:8], 3)
	binary.BigEndian.PutUint64(buf[24:32], virtualGiB*(1<<30))
	for i := 72; i < total; i++ {
		buf[i] = byte(i%251 + 1)
	}
	sum := sha256.Sum256(buf)
	return buf[:chunkSize], buf[chunkSize:], hex.EncodeToString(sum[:])
}

func TestPhase6ImageLifecycleConformScenarios(t *testing.T) {
	cfgPath, tlaPath := imageLifecycleTlaPaths(t)
	ctx := context.Background()

	t.Run("scenario1_upload_stream_cloudinit_rotation_and_fail_commit_gc", func(t *testing.T) {
		srv, imgCli, wkCli, ciStore, rec := setupPhase6Server(t, images.SSRFPolicy{}, false)
		ch0, ch1, digest := makeTestQCOW2Stream(20, 4096)

		initResp, err := imgCli.InitImageUpload(ctx, connect.NewRequest(&arkv1.InitImageUploadRequest{
			Name:              "ubuntu-2404",
			OsFamily:          "Ubuntu",
			Arch:              "amd64",
			Format:            arkv1.ImageFormat_IMAGE_FORMAT_QCOW2,
			StoragePool:       "ceph-nvme-block",
			ExpectedSizeBytes: uint64(len(ch0) + len(ch1)),
			VirtualDiskGib:    20,
			Sha256Checksum:    digest,
		}))
		if err != nil {
			t.Fatalf("InitImageUpload: %v", err)
		}
		imgID := initResp.Msg.Image.Id
		tok := initResp.Msg.UploadSessionToken

		if _, err := imgCli.UploadImageChunk(ctx, connect.NewRequest(&arkv1.UploadImageChunkRequest{
			ImageId:            imgID,
			UploadSessionToken: tok,
			SequenceNumber:     0,
			ByteOffset:         0,
			Data:               ch0,
		})); err != nil {
			t.Fatalf("UploadImageChunk 0: %v", err)
		}
		if _, err := imgCli.UploadImageChunk(ctx, connect.NewRequest(&arkv1.UploadImageChunkRequest{
			ImageId:            imgID,
			UploadSessionToken: tok,
			SequenceNumber:     1,
			ByteOffset:         uint64(len(ch0)),
			Data:               ch1,
		})); err != nil {
			t.Fatalf("UploadImageChunk 1: %v", err)
		}
		if _, err := imgCli.CompleteImageUpload(ctx, connect.NewRequest(&arkv1.CompleteImageUploadRequest{
			ImageId:            imgID,
			UploadSessionToken: tok,
			TotalChunks:        2,
			TotalBytes:         uint64(len(ch0) + len(ch1)),
			Sha256Checksum:     digest,
		})); err != nil {
			t.Fatalf("CompleteImageUpload: %v", err)
		}

		cResp, err := wkCli.CreateWorkload(ctx, connect.NewRequest(&arkv1.CreateWorkloadRequest{
			TenantId: "default",
			Name:     "vm1",
			Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_VM,
			Spec: &arkv1.WorkloadSpec{
				Vcpu:            2,
				MemoryMib:       2048,
				ImageId:         imgID,
				BootDiskGib:     25,
				BootStoragePool: "ceph-nvme-block",
				Nics: []*arkv1.NetworkAttachment{{
					NicName:   "eth0",
					SubnetId:  "sub-app",
					IpAddress: "10.20.1.31",
				}},
			},
			CloudInitInput: &arkv1.CloudInitInput{
				Username: "ubuntu",
				Password: "initial-secret-password",
			},
		}))
		if err != nil {
			t.Fatalf("CreateWorkload: %v", err)
		}
		rec.RecordCommitVmCloudInit("vm1", imgID)

		secNameV1 := cResp.Msg.Workload.Spec.CloudInit.SecretName
		secV1, ok := ciStore.LookupSecret("default", secNameV1)
		if !ok || secV1.Immutable == nil || !*secV1.Immutable || !strings.Contains(string(secV1.Data["userdata"]), "$6$") {
			t.Fatalf("expected immutable Secret with $6$ hash, got ok=%v sec=%+v", ok, secV1)
		}
		if strings.Contains(string(secV1.Data["userdata"]), "initial-secret-password") {
			t.Fatalf("cloud-init Secret leaked plaintext password")
		}
		files, _ := srv.engine.CurrentTreeFiles()
		if strings.Contains(string(files["tenants/default/virtual-machine/vm1/manifest.yaml"]), "initial-secret-password") {
			t.Fatalf("Git manifest leaked plaintext password")
		}

		rec.RecordStartLiveVmClone("vm1")
		rec.RecordFinishVmClone("vm1")

		badLease := srv.engine
		_ = badLease
		if _, err := wkCli.UpdateWorkload(ctx, connect.NewRequest(&arkv1.UpdateWorkloadRequest{
			TenantId: "default",
			Id:       "vm1",
			Spec: &arkv1.WorkloadSpec{
				Vcpu:            2,
				MemoryMib:       2048,
				ImageId:         "nonexistent-image",
				BootDiskGib:     25,
				BootStoragePool: "ceph-nvme-block",
			},
			CloudInitInput: &arkv1.CloudInitInput{
				Username: "ubuntu",
				Password: "should-not-create-secret-before-preflight",
			},
		})); err == nil {
			t.Fatalf("expected preflight rejection for nonexistent image")
		}

		ciRefV2, relFn, err := srv.CloudInitManager().PrepareSecret(ctx, "default", "vm1", &arkv1.CloudInitInput{
			Username: "ubuntu",
			Password: "rotated-password-that-fails-commit",
		}, false)
		if err != nil {
			t.Fatalf("PrepareSecret v2: %v", err)
		}
		relFn(false)
		curFiles, _ := srv.engine.CurrentTreeFiles()
		if _, gcErr := srv.CloudInitManager().GcUnreferencedSecrets(ctx, "default", map[string]struct{}{secNameV1: {}}); gcErr != nil {
			t.Fatalf("GcUnreferencedSecrets: %v", gcErr)
		}
		_ = curFiles
		if _, stillThere := ciStore.LookupSecret("default", ciRefV2.SecretName); stillThere {
			t.Fatalf("expected failed-commit Secret %s to be GC'd", ciRefV2.SecretName)
		}

		runServerEverystateConform(t, cfgPath, tlaPath, rec.WriteFile(t))
	})

	t.Run("scenario2_abort_frees_upload_and_oci_launch_blocks_delete", func(t *testing.T) {
		_, imgCli, wkCli, _, rec := setupPhase6Server(t, images.SSRFPolicy{}, false)
		ch0, _, digest := makeTestQCOW2Stream(10, 4096)

		initResp, err := imgCli.InitImageUpload(ctx, connect.NewRequest(&arkv1.InitImageUploadRequest{
			Name:              "aborted-iso",
			OsFamily:          "Linux",
			Arch:              "amd64",
			Format:            arkv1.ImageFormat_IMAGE_FORMAT_QCOW2,
			StoragePool:       "ceph-nvme-block",
			ExpectedSizeBytes: uint64(len(ch0) + 100),
			VirtualDiskGib:    10,
			Sha256Checksum:    digest,
		}))
		if err != nil {
			t.Fatalf("InitImageUpload: %v", err)
		}
		imgID1 := initResp.Msg.Image.Id
		tok1 := initResp.Msg.UploadSessionToken

		if _, err := imgCli.UploadImageChunk(ctx, connect.NewRequest(&arkv1.UploadImageChunkRequest{
			ImageId:            imgID1,
			UploadSessionToken: tok1,
			SequenceNumber:     0,
			ByteOffset:         0,
			Data:               ch0,
		})); err != nil {
			t.Fatalf("UploadImageChunk 0: %v", err)
		}
		if _, err := imgCli.AbortImageUpload(ctx, connect.NewRequest(&arkv1.AbortImageUploadRequest{
			ImageId:            imgID1,
			UploadSessionToken: tok1,
			Reason:             "client disconnect",
		})); err != nil {
			t.Fatalf("AbortImageUpload: %v", err)
		}
		if _, err := imgCli.DeleteImage(ctx, connect.NewRequest(&arkv1.DeleteImageRequest{Id: imgID1})); err != nil {
			t.Fatalf("DeleteImage aborted: %v", err)
		}

		ociResp, err := imgCli.RegisterOciImage(ctx, connect.NewRequest(&arkv1.RegisterOciImageRequest{
			Name:       "ubuntu-oci",
			OsFamily:   "Ubuntu",
			Arch:       "amd64",
			OciRef:     "quay.io/containerdisks/ubuntu:24.04",
			MinDiskGib: 10,
		}))
		if err != nil {
			t.Fatalf("RegisterOciImage: %v", err)
		}
		imgID2 := ociResp.Msg.Image.Id

		if _, err := wkCli.CreateWorkload(ctx, connect.NewRequest(&arkv1.CreateWorkloadRequest{
			TenantId: "default",
			Name:     "vm2",
			Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_VM,
			Spec: &arkv1.WorkloadSpec{
				Vcpu:      2,
				MemoryMib: 2048,
				ImageId:   imgID2,
				Nics: []*arkv1.NetworkAttachment{{
					NicName:   "eth0",
					SubnetId:  "sub-app",
					IpAddress: "10.20.1.32",
				}},
			},
		})); err != nil {
			t.Fatalf("CreateWorkload OCI: %v", err)
		}
		rec.RecordLaunchVmWithoutCloudInit("vm2", imgID2)

		if _, err := imgCli.DeleteImage(ctx, connect.NewRequest(&arkv1.DeleteImageRequest{Id: imgID2})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
			t.Fatalf("expected FailedPrecondition deleting in-use OCI image, got %v", err)
		}

		runServerEverystateConform(t, cfgPath, tlaPath, rec.WriteFile(t))
	})

	t.Run("scenario3_lan_url_import_rotation_and_safe_delete", func(t *testing.T) {
		ch0, ch1, digest := makeTestQCOW2Stream(10, 2048)
		payload := append(ch0, ch1...)

		lanSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/redirect" {
				http.Redirect(w, r, "http://lan.internal.test/ubuntu.qcow2", http.StatusFound)
				return
			}
			w.Header().Set("Content-Length", "2304")
			_, _ = w.Write(payload)
		}))
		defer lanSrv.Close()
		lanAddr := lanSrv.Listener.Addr().String()

		policy := images.SSRFPolicy{
			AllowPrivateLAN: true,
			AllowHTTP:       true,
			LookupIPAddr: func(_ context.Context, host string) ([]net.IPAddr, error) {
				if host == "public.example.test" {
					return []net.IPAddr{{IP: net.ParseIP("93.184.216.34")}}, nil
				}
				return []net.IPAddr{{IP: net.ParseIP("192.168.100.50")}}, nil
			},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, lanAddr)
			},
		}
		srv, imgCli, wkCli, ciStore, rec := setupPhase6Server(t, policy, true)

		urlResp, err := imgCli.CreateImageFromUrl(ctx, connect.NewRequest(&arkv1.CreateImageFromUrlRequest{
			Name:           "ubuntu-lan",
			OsFamily:       "Ubuntu",
			Arch:           "amd64",
			Format:         arkv1.ImageFormat_IMAGE_FORMAT_QCOW2,
			SourceUrl:      "http://public.example.test/redirect",
			StoragePool:    "ceph-nvme-block",
			VirtualDiskGib: 10,
			Sha256Checksum: digest,
		}))
		if err != nil {
			t.Fatalf("CreateImageFromUrl: %v", err)
		}
		imgID := urlResp.Msg.Image.Id

		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if cur, ok := srv.ImageRegistry().GetImage(imgID); ok && cur.Status == arkv1.ImageStatus_IMAGE_STATUS_READY {
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
		if cur, ok := srv.ImageRegistry().GetImage(imgID); !ok || cur.Status != arkv1.ImageStatus_IMAGE_STATUS_READY {
			t.Fatalf("expected URL image READY, got ok=%v cur=%+v", ok, cur)
		}

		c1, err := wkCli.CreateWorkload(ctx, connect.NewRequest(&arkv1.CreateWorkloadRequest{
			TenantId: "default",
			Name:     "vm1",
			Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_VM,
			Spec: &arkv1.WorkloadSpec{
				Vcpu:            2,
				MemoryMib:       2048,
				ImageId:         imgID,
				BootDiskGib:     15,
				BootStoragePool: "ceph-nvme-block",
				Nics: []*arkv1.NetworkAttachment{{
					NicName:   "eth0",
					SubnetId:  "sub-app",
					IpAddress: "10.20.1.33",
				}},
			},
			CloudInitInput: &arkv1.CloudInitInput{Username: "ubuntu", Password: "pw1"},
		}))
		if err != nil {
			t.Fatalf("CreateWorkload: %v", err)
		}
		secV1 := c1.Msg.Workload.Spec.CloudInit.SecretName
		rec.RecordCommitVmCloudInit("vm1", imgID)
		rec.RecordStartLiveVmClone("vm1")
		srv.ImageRegistry().SyncLiveReferences(map[string]map[string]struct{}{imgID: {"default/vm1": {}}})
		srv.CloudInitManager().SyncLiveSecretRefs(map[string]map[string]struct{}{"default": {secV1: {}}})
		rec.RecordFinishVmClone("vm1")

		u1, err := wkCli.UpdateWorkload(ctx, connect.NewRequest(&arkv1.UpdateWorkloadRequest{
			TenantId: "default",
			Id:       "vm1",
			Spec: &arkv1.WorkloadSpec{
				Vcpu:            2,
				MemoryMib:       2048,
				ImageId:         imgID,
				BootDiskGib:     15,
				BootStoragePool: "ceph-nvme-block",
				Nics: []*arkv1.NetworkAttachment{{
					NicName:   "eth0",
					SubnetId:  "sub-app",
					IpAddress: "10.20.1.33",
				}},
			},
			CloudInitInput: &arkv1.CloudInitInput{Username: "ubuntu", Password: "pw2"},
		}))
		if err != nil {
			t.Fatalf("UpdateWorkload rotation: %v", err)
		}
		secV2 := u1.Msg.Workload.Spec.CloudInit.SecretName
		rec.RecordCommitVmCloudInit("vm1", imgID)

		if _, stillV1 := ciStore.LookupSecret("default", secV1); !stillV1 {
			t.Fatalf("expected old Secret %s kept while live VM still uses it", secV1)
		}

		srv.CloudInitManager().SyncLiveSecretRefs(map[string]map[string]struct{}{"default": {secV2: {}}})
		rec.RecordSyncVmLiveCloudInit("vm1")
		files, _ := srv.engine.CurrentTreeFiles()
		_, _ = srv.CloudInitManager().GcUnreferencedSecrets(ctx, "default", map[string]struct{}{secV2: {}})
		_ = files
		if _, goneV1 := ciStore.LookupSecret("default", secV1); goneV1 {
			t.Fatalf("expected rotated-out Secret %s to be GC'd once live VM synced", secV1)
		}

		if _, err := wkCli.DeleteWorkload(ctx, connect.NewRequest(&arkv1.DeleteWorkloadRequest{TenantId: "default", Id: "vm1"})); err != nil {
			t.Fatalf("DeleteWorkload: %v", err)
		}
		rec.RecordDeleteVmFromGit("vm1")

		if _, err := imgCli.DeleteImage(ctx, connect.NewRequest(&arkv1.DeleteImageRequest{Id: imgID})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
			t.Fatalf("expected DeleteImage blocked while live VM reference exists, got %v", err)
		}

		srv.ImageRegistry().SyncLiveReferences(nil)
		srv.CloudInitManager().SyncLiveSecretRefs(nil)
		rec.RecordPruneLiveVm("vm1")

		if _, err := imgCli.DeleteImage(ctx, connect.NewRequest(&arkv1.DeleteImageRequest{Id: imgID})); err != nil {
			t.Fatalf("DeleteImage after prune: %v", err)
		}

		runServerEverystateConform(t, cfgPath, tlaPath, rec.WriteFile(t))
	})

	t.Run("scenario4_restart_recovery_blocks_delete_and_handoff_preserves_refs", func(t *testing.T) {
		srv, imgCli, wkCli, _, rec := setupPhase6Server(t, images.SSRFPolicy{}, false)
		ch0, ch1, digest := makeTestQCOW2Stream(10, 4096)

		initResp, err := imgCli.InitImageUpload(ctx, connect.NewRequest(&arkv1.InitImageUploadRequest{
			Name:              "recovery-img",
			OsFamily:          "Debian",
			Arch:              "amd64",
			Format:            arkv1.ImageFormat_IMAGE_FORMAT_QCOW2,
			StoragePool:       "ceph-nvme-block",
			ExpectedSizeBytes: uint64(len(ch0) + len(ch1)),
			VirtualDiskGib:    10,
			Sha256Checksum:    digest,
		}))
		if err != nil {
			t.Fatalf("InitImageUpload: %v", err)
		}
		imgID := initResp.Msg.Image.Id
		tok := initResp.Msg.UploadSessionToken
		_, _ = imgCli.UploadImageChunk(ctx, connect.NewRequest(&arkv1.UploadImageChunkRequest{
			ImageId: imgID, UploadSessionToken: tok, SequenceNumber: 0, ByteOffset: 0, Data: ch0,
		}))
		_, _ = imgCli.UploadImageChunk(ctx, connect.NewRequest(&arkv1.UploadImageChunkRequest{
			ImageId: imgID, UploadSessionToken: tok, SequenceNumber: 1, ByteOffset: uint64(len(ch0)), Data: ch1,
		}))
		_, _ = imgCli.CompleteImageUpload(ctx, connect.NewRequest(&arkv1.CompleteImageUploadRequest{
			ImageId: imgID, UploadSessionToken: tok, TotalChunks: 2, TotalBytes: uint64(len(ch0) + len(ch1)), Sha256Checksum: digest,
		}))

		c4, err := wkCli.CreateWorkload(ctx, connect.NewRequest(&arkv1.CreateWorkloadRequest{
			TenantId: "default",
			Name:     "vm1",
			Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_VM,
			Spec: &arkv1.WorkloadSpec{
				Vcpu:            2,
				MemoryMib:       2048,
				ImageId:         imgID,
				BootDiskGib:     15,
				BootStoragePool: "ceph-nvme-block",
				Nics: []*arkv1.NetworkAttachment{{
					NicName:   "eth0",
					SubnetId:  "sub-app",
					IpAddress: "10.20.1.34",
				}},
			},
			CloudInitInput: &arkv1.CloudInitInput{Username: "debian", Password: "pw"},
		}))
		if err != nil {
			t.Fatalf("CreateWorkload: %v", err)
		}
		secV1 := c4.Msg.Workload.Spec.CloudInit.SecretName
		rec.RecordCommitVmCloudInit("vm1", imgID)

		srv.ImageRegistry().BeginRestartRecovery()
		if _, err := imgCli.DeleteImage(ctx, connect.NewRequest(&arkv1.DeleteImageRequest{Id: imgID})); connect.CodeOf(err) != connect.CodeUnavailable {
			t.Fatalf("expected Unavailable during restart recovery, got %v", err)
		}
		if err := srv.ImageRegistry().SyncGitReferencesFromEngine(srv.engine); err != nil {
			t.Fatalf("SyncGitReferencesFromEngine: %v", err)
		}
		srv.ImageRegistry().CompleteRestartRecovery()

		if _, err := imgCli.DeleteImage(ctx, connect.NewRequest(&arkv1.DeleteImageRequest{Id: imgID})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
			t.Fatalf("expected FailedPrecondition after recovery because VM still in Git, got %v", err)
		}

		rec.RecordStartLiveVmClone("vm1")
		srv.ImageRegistry().SyncLiveReferences(map[string]map[string]struct{}{imgID: {"default/vm1": {}}})
		srv.CloudInitManager().SyncLiveSecretRefs(map[string]map[string]struct{}{"default": {secV1: {}}})
		rec.RecordFinishVmClone("vm1")

		if _, err := wkCli.DeleteWorkload(ctx, connect.NewRequest(&arkv1.DeleteWorkloadRequest{TenantId: "default", Id: "vm1"})); err != nil {
			t.Fatalf("DeleteWorkload: %v", err)
		}
		rec.RecordDeleteVmFromGit("vm1")

		srv.ImageRegistry().SyncLiveReferences(nil)
		srv.CloudInitManager().SyncLiveSecretRefs(nil)
		rec.RecordPruneLiveVm("vm1")
		if _, err := imgCli.DeleteImage(ctx, connect.NewRequest(&arkv1.DeleteImageRequest{Id: imgID})); err != nil {
			t.Fatalf("DeleteImage after prune: %v", err)
		}

		runServerEverystateConform(t, cfgPath, tlaPath, rec.WriteFile(t))
	})
}
