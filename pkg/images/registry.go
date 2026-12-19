package images

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ark-cloud-os/ark-control-plane/pkg/adapters"
	"github.com/ark-cloud-os/ark-control-plane/pkg/gitengine"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
	DefaultMaxUploadSlots    = 2
	DefaultUploadIdleTimeout = 15 * time.Minute
)

var (
	ErrImageNotFound           = errors.New("IMAGE_NOT_FOUND")
	ErrImageExists             = errors.New("IMAGE_ALREADY_EXISTS")
	ErrImageNotReady           = errors.New("IMAGE_NOT_READY")
	ErrImageInUse              = errors.New("IMAGE_IN_USE")
	ErrImageRegistryRecovery   = errors.New("IMAGE_REGISTRY_RECOVERING")
	ErrImageWatchOverflow      = errors.New("WATCH_STREAM_OVERFLOW")
	ErrUploadSessionInvalid    = errors.New("UPLOAD_SESSION_INVALID")
	ErrUploadSessionExpired    = errors.New("UPLOAD_SESSION_EXPIRED")
	ErrChunkSequenceMismatch   = errors.New("CHUNK_SEQUENCE_MISMATCH")
	ErrChunkOffsetMismatch     = errors.New("CHUNK_OFFSET_MISMATCH")
	ErrChunkSizeExceeded       = errors.New("CHUNK_SIZE_EXCEEDED")
	ErrUploadBytesExceeded     = errors.New("UPLOAD_BYTES_EXCEEDED")
	ErrUploadCompleteMismatch  = errors.New("UPLOAD_COMPLETE_MISMATCH")
	ErrChecksumMismatch        = errors.New("CHECKSUM_MISMATCH")
	ErrStoragePoolRequired     = errors.New("STORAGE_POOL_REQUIRED")
	ErrStoragePoolNotFound     = errors.New("STORAGE_POOL_NOT_FOUND")
	ErrUploadCleanupFailed     = errors.New("UPLOAD_CLEANUP_FAILED")
	ErrImageOwnershipUncertain = errors.New("IMAGE_OWNERSHIP_UNCERTAIN")
)

var imageIDPattern = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)

type TraceObserver interface {
	OnInitImageUpload(id, token string)
	OnUploadChunk(id, token string, seq uint64, firstChunk bool)
	OnCompleteImageUpload(id, token string, totalChunks uint64)
	OnAbortImageUpload(id string)
	OnCreateImageFromUrl(id string, initialClass IPClass)
	OnUrlHop(id string, resolvedClass IPClass)
	OnCompleteUrlImport(id string)
	OnFailUrlImport(id string)
	OnRegisterOciImage(id string)
	OnReserveClone(vmName, imageID string)
	OnAbortCloneReservation(vmName string)
	OnBeginDeleteImage(id string)
	OnFinalizeDeleteImage(id string)
	OnRestartControlPlane()
	OnCompleteRestartRecovery()
}

type ObservedImageMeta struct {
	Managed          bool
	Verified         bool
	Terminating      bool
	ConfirmedAborted bool
	ConfirmedFailed  bool
	UnverifiedOrphan bool
}

type RegistryOptions struct {
	Backend            Backend
	StartRecovering    bool
	MaxUploadSlots     int
	MaxPvcGiB          uint64
	MaxUploadBytes     uint64
	UploadIdleTimeout  time.Duration
	UploadReadyTimeout time.Duration
	SSRFPolicy         SSRFPolicy
	PoolExists         func(pool string) bool
	DefaultPool        func() string
	Now                func() time.Time
	Observer           TraceObserver
}

type CloneReservation struct {
	ID      uint64
	ImageID string
	Tenant  string
	VMName  string
}

type uploadSession struct {
	mu              sync.Mutex
	imageID         string
	token           string
	actor           string
	format          arkv1.ImageFormat
	storagePool     string
	expectedBytes   uint64
	maxVirtualBytes uint64
	maxUploadBytes  uint64
	expiresAt       time.Time
	nextSeq         uint64
	bytesReceived   uint64
	headerBuf       []byte
	headerValidated bool
	slotAcquired    bool
	streamOpened    bool
	writeInFlight   bool
	cancelCh        chan struct{}
	cancelOnce      sync.Once
	streamCancel    context.CancelFunc
	pipeReader      *io.PipeReader
	pipeWriter      *io.PipeWriter
	streamDone      chan error
	hasher          hash.Hash
	closed          bool
	completing      bool
	abortDone       chan struct{}
	abortErr        error
}

type Registry struct {
	mu                 sync.Mutex
	backend            Backend
	images             map[string]*arkv1.CatalogImage
	uploads            map[string]*uploadSession
	activeImports      map[string]bool
	creatingImages     map[string]bool
	pendingCleanups    map[string]arkv1.ImageSourceType
	cleaningUp         map[string]bool
	abortedImages      map[string]bool
	terminatingImages  map[string]bool
	observedRemoved    map[string]bool
	observedMeta       map[string]ObservedImageMeta
	localManaged       map[string]bool
	uploadSem          chan struct{}
	watchers           map[uint64]chan *arkv1.WatchImagesResponse
	nextWatchID        uint64
	recovering         bool
	gitSynced          bool
	liveSynced         bool
	orphansReconciled  bool
	nextReservationID  uint64
	cloneReservations  map[string]map[uint64]string
	gitRefs            map[string]map[string]struct{}
	liveRefs           map[string]map[string]struct{}
	maxUploadSlots     int
	maxPvcGiB          uint64
	maxUploadBytes     uint64
	uploadIdleTimeout  time.Duration
	uploadReadyTimeout time.Duration
	ssrfPolicy         SSRFPolicy
	poolExists         func(string) bool
	defaultPool        func() string
	now                func() time.Time
	observer           TraceObserver
}

func NewRegistry(opts RegistryOptions) *Registry {
	backend := opts.Backend
	if backend == nil {
		backend = NewMemoryBackend()
	}
	slots := opts.MaxUploadSlots
	if slots <= 0 {
		slots = DefaultMaxUploadSlots
	}
	maxPvc := opts.MaxPvcGiB
	if maxPvc == 0 {
		maxPvc = DefaultMaxPvcGiB
	}
	maxUp := opts.MaxUploadBytes
	if maxUp == 0 {
		maxUp = DefaultMaxUploadBytes
	}
	idle := opts.UploadIdleTimeout
	if idle <= 0 {
		idle = DefaultUploadIdleTimeout
	}
	readyTimeout := opts.UploadReadyTimeout
	if readyTimeout <= 0 {
		readyTimeout = DefaultUploadReadyTimeout
	}
	if kb, ok := backend.(*K8sBackend); ok && opts.UploadReadyTimeout > 0 {
		kb.SetUploadReadyTimeout(opts.UploadReadyTimeout)
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	return &Registry{
		backend:            backend,
		images:             make(map[string]*arkv1.CatalogImage),
		uploads:            make(map[string]*uploadSession),
		activeImports:      make(map[string]bool),
		creatingImages:     make(map[string]bool),
		pendingCleanups:    make(map[string]arkv1.ImageSourceType),
		cleaningUp:         make(map[string]bool),
		abortedImages:      make(map[string]bool),
		terminatingImages:  make(map[string]bool),
		observedRemoved:    make(map[string]bool),
		observedMeta:       make(map[string]ObservedImageMeta),
		localManaged:       make(map[string]bool),
		uploadSem:          make(chan struct{}, slots),
		watchers:           make(map[uint64]chan *arkv1.WatchImagesResponse),
		recovering:         opts.StartRecovering,
		gitSynced:          !opts.StartRecovering,
		liveSynced:         !opts.StartRecovering,
		orphansReconciled:  !opts.StartRecovering,
		cloneReservations:  make(map[string]map[uint64]string),
		gitRefs:            make(map[string]map[string]struct{}),
		liveRefs:           make(map[string]map[string]struct{}),
		maxUploadSlots:     slots,
		maxPvcGiB:          maxPvc,
		maxUploadBytes:     maxUp,
		uploadIdleTimeout:  idle,
		uploadReadyTimeout: readyTimeout,
		ssrfPolicy:         opts.SSRFPolicy,
		poolExists:         opts.PoolExists,
		defaultPool:        opts.DefaultPool,
		now:                nowFn,
		observer:           opts.Observer,
	}
}

func (r *Registry) Backend() Backend {
	return r.backend
}

func (r *Registry) SetObserver(obs TraceObserver) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.observer = obs
}

func (r *Registry) BeginRestartRecovery() {
	r.mu.Lock()
	r.recovering = true
	r.orphansReconciled = false
	r.cloneReservations = make(map[string]map[uint64]string)
	changed := r.recomputeActiveClonesLocked()
	r.publishWatchListLocked(changed)
	obs := r.observer
	r.mu.Unlock()
	if obs != nil {
		obs.OnRestartControlPlane()
	}
}

func (r *Registry) SetLiveSynced(synced bool) {
	r.mu.Lock()
	r.liveSynced = synced
	r.maybeReconcileOrphansLocked()
	r.mu.Unlock()
}

func (r *Registry) MarkGitUnsynced() {
	r.mu.Lock()
	r.gitSynced = false
	r.mu.Unlock()
}

func (r *Registry) CompleteRestartRecovery() {
	r.mu.Lock()
	r.recovering = false
	r.maybeReconcileOrphansLocked()
	obs := r.observer
	r.mu.Unlock()
	if obs != nil {
		obs.OnCompleteRestartRecovery()
	}
}

func (r *Registry) HasPendingCleanups() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.pendingCleanups) > 0
}

func (r *Registry) maybeReconcileOrphansLocked() {
	if r.recovering || !r.gitSynced || !r.liveSynced || r.orphansReconciled {
		return
	}
	r.orphansReconciled = true
	r.reconcileOrphanedImagesLocked()
}

func (r *Registry) hasAnyReferenceLocked(id string) bool {
	if len(r.cloneReservations[id]) > 0 || len(r.gitRefs[id]) > 0 || len(r.liveRefs[id]) > 0 {
		return true
	}
	if img, ok := r.images[id]; ok && img != nil && img.ActiveClones > 0 {
		return true
	}
	return false
}

func (r *Registry) hasPendingCleanupLocked(id string) bool {
	_, ok := r.pendingCleanups[id]
	return ok
}

func (r *Registry) isManagedForCleanupLocked(id string) bool {
	if meta, hasObs := r.observedMeta[id]; hasObs {
		return meta.Managed
	}
	return r.localManaged[id]
}

func (r *Registry) canRunPendingCleanupLocked(id string) (arkv1.ImageSourceType, bool) {
	srcType, pending := r.pendingCleanups[id]
	if !pending {
		return arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_UNSPECIFIED, false
	}
	if r.recovering || !r.gitSynced || !r.liveSynced {
		return arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_UNSPECIFIED, false
	}
	if r.uploads[id] != nil || r.activeImports[id] || r.creatingImages[id] || r.cleaningUp[id] {
		return arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_UNSPECIFIED, false
	}
	if r.hasAnyReferenceLocked(id) {
		return arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_UNSPECIFIED, false
	}
	if !r.isManagedForCleanupLocked(id) {
		return arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_UNSPECIFIED, false
	}
	return srcType, true
}

func (r *Registry) reconcileOrphanedImagesLocked() {
	for id, img := range r.images {
		if img == nil || r.uploads[id] != nil || r.activeImports[id] || r.creatingImages[id] || r.cleaningUp[id] {
			continue
		}
		meta := r.observedMeta[id]
		hasRefs := r.hasAnyReferenceLocked(id)
		managed := r.isManagedForCleanupLocked(id)
		srcType := img.SourceType
		switch {
		case img.Status == arkv1.ImageStatus_IMAGE_STATUS_DELETING || r.terminatingImages[id] || meta.Terminating:
			r.terminatingImages[id] = true
			img.Status = arkv1.ImageStatus_IMAGE_STATUS_DELETING
			img.ProgressPct = 0
			img.StatusMessage = "Deleting catalog image"
			if managed && !hasRefs && srcType != arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_UNSPECIFIED {
				r.pendingCleanups[id] = srcType
			} else {
				delete(r.pendingCleanups, id)
			}
			snapshot := proto.Clone(img).(*arkv1.CatalogImage)
			r.publishWatchLocked(arkv1.WatchEventType_WATCH_EVENT_TYPE_UPSERT, snapshot, "")
		case meta.Verified:
			continue
		case !managed:
			continue
		case srcType != arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_UPLOAD && srcType != arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_URL:
			continue
		case meta.ConfirmedAborted || meta.UnverifiedOrphan:
			img.Status = arkv1.ImageStatus_IMAGE_STATUS_FAILED
			img.ProgressPct = 0
			if hasRefs {
				img.StatusMessage = "Orphaned unverified image referenced by workload"
			} else {
				img.StatusMessage = "Upload interrupted before verification (cleanup pending retry)"
				r.pendingCleanups[id] = srcType
				r.abortedImages[id] = true
			}
			snapshot := proto.Clone(img).(*arkv1.CatalogImage)
			r.publishWatchLocked(arkv1.WatchEventType_WATCH_EVENT_TYPE_UPSERT, snapshot, "")
		case meta.ConfirmedFailed:
			img.Status = arkv1.ImageStatus_IMAGE_STATUS_FAILED
			img.ProgressPct = 0
			if !hasRefs {
				if _, already := r.pendingCleanups[id]; !already && !r.abortedImages[id] {
					r.pendingCleanups[id] = srcType
					r.abortedImages[id] = true
					if !strings.HasSuffix(img.StatusMessage, " (cleanup pending retry)") {
						if strings.TrimSpace(img.StatusMessage) == "" {
							img.StatusMessage = "DataVolume import failed (cleanup pending retry)"
						} else {
							img.StatusMessage += " (cleanup pending retry)"
						}
					}
					snapshot := proto.Clone(img).(*arkv1.CatalogImage)
					r.publishWatchLocked(arkv1.WatchEventType_WATCH_EVENT_TYPE_UPSERT, snapshot, "")
				}
			}
		}
	}
}

func (r *Registry) IsRecovering() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.recovering || !r.gitSynced || !r.liveSynced
}

func (r *Registry) SyncGitReferencesFromEngine(engine *gitengine.Engine) error {
	if engine == nil {
		return nil
	}
	err := engine.WithTreeSnapshotLocked(func(_ string, files map[string][]byte) error {
		r.SyncGitReferences(files)
		return nil
	})
	if err != nil {
		r.MarkGitUnsynced()
		return err
	}
	return nil
}

func (r *Registry) SyncGitReferences(files map[string][]byte) {
	refs := ExtractGitImageReferences(files)
	r.mu.Lock()
	r.gitRefs = refs
	r.gitSynced = true
	r.maybeReconcileOrphansLocked()
	changed := r.recomputeActiveClonesLocked()
	r.publishWatchListLocked(changed)
	r.mu.Unlock()
}

func (r *Registry) SyncGitReferencesAndRelease(files map[string][]byte, reservations []CloneReservation) {
	refs := ExtractGitImageReferences(files)
	r.mu.Lock()
	r.gitRefs = refs
	r.gitSynced = true
	r.maybeReconcileOrphansLocked()
	for _, res := range reservations {
		imgID := strings.TrimSpace(res.ImageID)
		if imgID == "" {
			continue
		}
		m := r.cloneReservations[imgID]
		if m == nil {
			continue
		}
		if res.ID != 0 {
			delete(m, res.ID)
		} else {
			ownerKey := adapters.NormalizeTenant(res.Tenant) + "/" + strings.TrimSpace(res.VMName)
			for rid, owner := range m {
				if owner == ownerKey {
					delete(m, rid)
				}
			}
		}
		if len(m) == 0 {
			delete(r.cloneReservations, imgID)
		}
	}
	changed := r.recomputeActiveClonesLocked()
	r.publishWatchListLocked(changed)
	r.mu.Unlock()
}

func (r *Registry) SyncLiveReferences(refs map[string]map[string]struct{}) {
	copied := make(map[string]map[string]struct{}, len(refs))
	for imgID, owners := range refs {
		inner := make(map[string]struct{}, len(owners))
		for o := range owners {
			inner[o] = struct{}{}
		}
		copied[imgID] = inner
	}
	r.mu.Lock()
	r.liveRefs = copied
	changed := r.recomputeActiveClonesLocked()
	r.publishWatchListLocked(changed)
	r.mu.Unlock()
}

func ExtractGitImageReferences(files map[string][]byte) map[string]map[string]struct{} {
	refs := make(map[string]map[string]struct{})
	for p, raw := range files {
		if !strings.HasPrefix(p, "tenants/") || !strings.HasSuffix(p, "/manifest.yaml") {
			continue
		}
		doc, err := adapters.ParseManifest(raw)
		if err != nil || doc == nil || doc.Kind != "VirtualMachine" {
			continue
		}
		vmKey := doc.EffectiveTenant() + "/" + doc.Metadata.Name
		for _, imgID := range ExtractImageIDsFromManifest(doc) {
			if refs[imgID] == nil {
				refs[imgID] = make(map[string]struct{})
			}
			refs[imgID][vmKey] = struct{}{}
		}
	}
	return refs
}

func ExtractImageIDsFromManifest(doc *adapters.ManifestDocument) []string {
	if doc == nil {
		return nil
	}
	seen := make(map[string]bool)
	var out []string
	addID := func(id string) {
		trimmed := strings.TrimSpace(id)
		if trimmed == "" || seen[trimmed] {
			return
		}
		seen[trimmed] = true
		out = append(out, trimmed)
	}
	if doc.Metadata.Annotations != nil {
		addID(doc.Metadata.Annotations["ark.cloud/image-id"])
	}
	rawSpec := doc.RawSpec
	if rawSpec == nil {
		rawSpec = doc.Spec
	}
	if rawSpec != nil {
		addID(stringAny(rawSpec["image_id"]))
		if dvTemplates, ok := rawSpec["dataVolumeTemplates"].([]any); ok {
			for _, item := range dvTemplates {
				m, ok := item.(map[string]any)
				if !ok {
					continue
				}
				spec, _ := m["spec"].(map[string]any)
				src, _ := spec["sourceRef"].(map[string]any)
				if src == nil {
					continue
				}
				if stringAny(src["kind"]) == "DataSource" && stringAny(src["namespace"]) == ImagesNamespace {
					addID(stringAny(src["name"]))
				}
			}
		}
	}
	return out
}

func (r *Registry) recomputeActiveClonesLocked() []*arkv1.CatalogImage {
	var changed []*arkv1.CatalogImage
	for id, img := range r.images {
		union := make(map[string]struct{})
		for _, owner := range r.cloneReservations[id] {
			union[owner] = struct{}{}
		}
		for owner := range r.gitRefs[id] {
			union[owner] = struct{}{}
		}
		for owner := range r.liveRefs[id] {
			union[owner] = struct{}{}
		}
		nextCount := uint32(len(union))
		if img.ActiveClones != nextCount {
			img.ActiveClones = nextCount
			changed = append(changed, proto.Clone(img).(*arkv1.CatalogImage))
		}
	}
	return changed
}

func (r *Registry) publishWatchListLocked(items []*arkv1.CatalogImage) {
	for _, item := range items {
		r.publishWatchLocked(arkv1.WatchEventType_WATCH_EVENT_TYPE_UPSERT, item, "")
	}
}

func (r *Registry) GetImage(id string) (*arkv1.CatalogImage, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	img, ok := r.images[strings.TrimSpace(id)]
	if !ok {
		return nil, false
	}
	return proto.Clone(img).(*arkv1.CatalogImage), true
}

func (r *Registry) isCleanupGuardedLocked(id string) bool {
	if r.cleaningUp[id] || r.abortedImages[id] || r.terminatingImages[id] {
		return true
	}
	_, pending := r.pendingCleanups[id]
	return pending
}

func (r *Registry) UpsertObservedImage(img *arkv1.CatalogImage) {
	r.upsertObservedImage(img, ObservedImageMeta{}, false)
}

func (r *Registry) UpsertObservedImageWithMeta(img *arkv1.CatalogImage, meta ObservedImageMeta) {
	r.upsertObservedImage(img, meta, true)
}

func (r *Registry) upsertObservedImage(img *arkv1.CatalogImage, meta ObservedImageMeta, hasMeta bool) {
	if img == nil || strings.TrimSpace(img.Id) == "" {
		return
	}
	r.mu.Lock()
	cloned := proto.Clone(img).(*arkv1.CatalogImage)
	if r.uploads[cloned.Id] != nil || r.activeImports[cloned.Id] || r.creatingImages[cloned.Id] || r.cleaningUp[cloned.Id] {
		r.mu.Unlock()
		return
	}
	if r.abortedImages[cloned.Id] || r.hasPendingCleanupLocked(cloned.Id) {
		if hasMeta {
			updatedMeta := meta
			if r.terminatingImages[cloned.Id] {
				updatedMeta.Terminating = true
			}
			r.observedMeta[cloned.Id] = updatedMeta
			if !updatedMeta.Managed {
				delete(r.pendingCleanups, cloned.Id)
			}
		}
		r.mu.Unlock()
		return
	}
	delete(r.observedRemoved, cloned.Id)
	existing, exists := r.images[cloned.Id]
	if cloned.Status == arkv1.ImageStatus_IMAGE_STATUS_DELETING || meta.Terminating {
		r.terminatingImages[cloned.Id] = true
		if hasMeta {
			meta.Terminating = true
			r.observedMeta[cloned.Id] = meta
			if !meta.Managed {
				delete(r.pendingCleanups, cloned.Id)
			}
		}
		if exists && existing != nil {
			mergeObservedImageMetadata(cloned, existing)
		}
		cloned.Status = arkv1.ImageStatus_IMAGE_STATUS_DELETING
		cloned.ProgressPct = 0
		cloned.StatusMessage = "Deleting catalog image"
		r.images[cloned.Id] = cloned
		r.recomputeActiveClonesLocked()
		snapshot := proto.Clone(r.images[cloned.Id]).(*arkv1.CatalogImage)
		r.publishWatchLocked(arkv1.WatchEventType_WATCH_EVENT_TYPE_UPSERT, snapshot, "")
		r.mu.Unlock()
		return
	}
	if r.terminatingImages[cloned.Id] || (exists && existing != nil && existing.Status == arkv1.ImageStatus_IMAGE_STATUS_DELETING) {
		if hasMeta {
			updatedMeta := meta
			updatedMeta.Terminating = true
			r.observedMeta[cloned.Id] = updatedMeta
			if !updatedMeta.Managed {
				delete(r.pendingCleanups, cloned.Id)
			}
		}
		r.mu.Unlock()
		return
	}
	if hasMeta {
		r.observedMeta[cloned.Id] = meta
	}
	if exists && existing != nil {
		mergeObservedImageMetadata(cloned, existing)
	}
	r.images[cloned.Id] = cloned
	r.recomputeActiveClonesLocked()
	snapshot := proto.Clone(r.images[cloned.Id]).(*arkv1.CatalogImage)
	r.publishWatchLocked(arkv1.WatchEventType_WATCH_EVENT_TYPE_UPSERT, snapshot, "")
	r.mu.Unlock()
}

func mergeObservedImageMetadata(dst, src *arkv1.CatalogImage) {
	if dst.Name == "" {
		dst.Name = src.Name
	}
	if dst.OsFamily == "" {
		dst.OsFamily = src.OsFamily
	}
	if dst.Arch == "" {
		dst.Arch = src.Arch
	}
	if dst.Format == arkv1.ImageFormat_IMAGE_FORMAT_UNSPECIFIED {
		dst.Format = src.Format
	}
	if dst.SourceType == arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_UNSPECIFIED {
		dst.SourceType = src.SourceType
	}
	if dst.SourceRef == "" {
		dst.SourceRef = src.SourceRef
	}
	if dst.StoragePool == "" {
		dst.StoragePool = src.StoragePool
	}
	if dst.SizeBytes == 0 {
		dst.SizeBytes = src.SizeBytes
	}
	if dst.VirtualDiskGib == 0 {
		dst.VirtualDiskGib = src.VirtualDiskGib
	}
	if dst.MinDiskGib == 0 {
		dst.MinDiskGib = src.MinDiskGib
	}
	if dst.Sha256Checksum == "" {
		dst.Sha256Checksum = src.Sha256Checksum
	}
	if dst.CreatedAt == nil {
		dst.CreatedAt = src.CreatedAt
	}
}

func (r *Registry) RemoveObservedImage(id string) {
	trimmed := strings.TrimSpace(id)
	if trimmed == "" {
		return
	}
	r.mu.Lock()
	if _, ok := r.uploads[trimmed]; ok || r.activeImports[trimmed] || r.creatingImages[trimmed] {
		r.mu.Unlock()
		return
	}
	if _, pending := r.pendingCleanups[trimmed]; pending || r.cleaningUp[trimmed] {
		r.observedRemoved[trimmed] = true
		r.mu.Unlock()
		return
	}
	delete(r.terminatingImages, trimmed)
	delete(r.observedRemoved, trimmed)
	delete(r.observedMeta, trimmed)
	delete(r.localManaged, trimmed)
	if _, ok := r.images[trimmed]; !ok {
		r.mu.Unlock()
		return
	}
	delete(r.images, trimmed)
	r.publishWatchLocked(arkv1.WatchEventType_WATCH_EVENT_TYPE_DELETE, nil, trimmed)
	r.mu.Unlock()
}

func (r *Registry) ListImages(statusFilter arkv1.ImageStatus, formatFilter arkv1.ImageFormat, query string) []*arkv1.CatalogImage {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.listImagesLocked(statusFilter, formatFilter, query)
}

func (r *Registry) listImagesLocked(statusFilter arkv1.ImageStatus, formatFilter arkv1.ImageFormat, query string) []*arkv1.CatalogImage {
	q := strings.ToLower(strings.TrimSpace(query))
	out := make([]*arkv1.CatalogImage, 0, len(r.images))
	for _, img := range r.images {
		if statusFilter != arkv1.ImageStatus_IMAGE_STATUS_UNSPECIFIED && img.Status != statusFilter {
			continue
		}
		if formatFilter != arkv1.ImageFormat_IMAGE_FORMAT_UNSPECIFIED && img.Format != formatFilter {
			continue
		}
		if q != "" && !strings.Contains(strings.ToLower(img.Name), q) &&
			!strings.Contains(strings.ToLower(img.OsFamily), q) &&
			!strings.Contains(strings.ToLower(img.SourceRef), q) {
			continue
		}
		out = append(out, proto.Clone(img).(*arkv1.CatalogImage))
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Name < out[j].Name || (out[i].Name == out[j].Name && out[i].Id < out[j].Id)
	})
	return out
}

func (r *Registry) ReserveClone(imageID, tenant, vmName string) (CloneReservation, func(committed bool), error) {
	trimmedID := strings.TrimSpace(imageID)
	if trimmedID == "" {
		return CloneReservation{}, func(bool) {}, nil
	}
	normTenant := adapters.NormalizeTenant(tenant)
	trimmedVM := strings.TrimSpace(vmName)
	ownerKey := normTenant + "/" + trimmedVM
	r.mu.Lock()
	if r.recovering || !r.gitSynced || !r.liveSynced {
		r.mu.Unlock()
		return CloneReservation{}, nil, fmt.Errorf("%w: image registry is recovering state", ErrImageRegistryRecovery)
	}
	img, ok := r.images[trimmedID]
	if !ok {
		r.mu.Unlock()
		return CloneReservation{}, nil, fmt.Errorf("%w: image %s not found", ErrImageNotFound, trimmedID)
	}
	if r.isCleanupGuardedLocked(trimmedID) {
		r.mu.Unlock()
		return CloneReservation{}, nil, fmt.Errorf("%w: image %s is pending cleanup or failed", ErrImageNotReady, trimmedID)
	}
	if img.Status != arkv1.ImageStatus_IMAGE_STATUS_READY {
		r.mu.Unlock()
		return CloneReservation{}, nil, fmt.Errorf("%w: image %s is in status %s", ErrImageNotReady, trimmedID, img.Status.String())
	}
	_, alreadyInGit := r.gitRefs[trimmedID][ownerKey]
	alreadyReserved := false
	for _, owner := range r.cloneReservations[trimmedID] {
		if owner == ownerKey {
			alreadyReserved = true
			break
		}
	}
	r.nextReservationID++
	resID := r.nextReservationID
	if r.cloneReservations[trimmedID] == nil {
		r.cloneReservations[trimmedID] = make(map[uint64]string)
	}
	r.cloneReservations[trimmedID][resID] = ownerKey
	changed := r.recomputeActiveClonesLocked()
	r.publishWatchListLocked(changed)
	obs := r.observer
	r.mu.Unlock()

	if obs != nil && !alreadyInGit && !alreadyReserved {
		obs.OnReserveClone(vmName, trimmedID)
	}

	res := CloneReservation{
		ID:      resID,
		ImageID: trimmedID,
		Tenant:  normTenant,
		VMName:  trimmedVM,
	}
	var releaseOnce sync.Once
	return res, func(committed bool) {
		releaseOnce.Do(func() {
			r.mu.Lock()
			stillReservedBySameOwner := false
			if m := r.cloneReservations[trimmedID]; m != nil {
				delete(m, resID)
				for _, owner := range m {
					if owner == ownerKey {
						stillReservedBySameOwner = true
						break
					}
				}
				if len(m) == 0 {
					delete(r.cloneReservations, trimmedID)
				}
			}
			relChanged := r.recomputeActiveClonesLocked()
			r.publishWatchListLocked(relChanged)
			relObs := r.observer
			r.mu.Unlock()
			if !committed && !alreadyInGit && !stillReservedBySameOwner && relObs != nil {
				relObs.OnAbortCloneReservation(vmName)
			}
		})
	}, nil
}

func (r *Registry) RegisterOciImage(ctx context.Context, req *arkv1.RegisterOciImageRequest) (*arkv1.CatalogImage, error) {
	if req == nil || strings.TrimSpace(req.Name) == "" {
		return nil, fmt.Errorf("image name is required")
	}
	ociRef := strings.TrimSpace(req.OciRef)
	if ociRef == "" || strings.HasPrefix(strings.ToLower(ociRef), "http://") || strings.HasPrefix(strings.ToLower(ociRef), "https://") {
		return nil, fmt.Errorf("invalid oci_ref %q: expected container registry reference", req.OciRef)
	}
	id := allocateImageID(req.Name)
	minDisk := req.MinDiskGib
	if minDisk == 0 {
		minDisk = 10
	}
	img := &arkv1.CatalogImage{
		Id:          id,
		Name:        strings.TrimSpace(req.Name),
		OsFamily:    firstNonEmptyStr(req.OsFamily, "Linux"),
		Arch:        firstNonEmptyStr(req.Arch, "amd64"),
		Format:      arkv1.ImageFormat_IMAGE_FORMAT_OCI,
		SourceType:  arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_OCI,
		SourceRef:   ociRef,
		MinDiskGib:  minDisk,
		Status:      arkv1.ImageStatus_IMAGE_STATUS_READY,
		ProgressPct: 100,
		CreatedAt:   timestamppb.New(r.now()),
	}
	r.mu.Lock()
	if _, dup := r.images[id]; dup || r.creatingImages[id] {
		r.mu.Unlock()
		return nil, fmt.Errorf("%w: image %s already exists", ErrImageExists, id)
	}
	r.creatingImages[id] = true
	r.localManaged[id] = true
	r.mu.Unlock()
	if err := r.backend.CreateOciConfigMap(ctx, img); err != nil {
		r.mu.Lock()
		delete(r.creatingImages, id)
		delete(r.localManaged, id)
		r.mu.Unlock()
		return nil, err
	}
	r.mu.Lock()
	delete(r.creatingImages, id)
	delete(r.abortedImages, id)
	r.images[id] = proto.Clone(img).(*arkv1.CatalogImage)
	r.publishWatchLocked(arkv1.WatchEventType_WATCH_EVENT_TYPE_UPSERT, img, "")
	obs := r.observer
	r.mu.Unlock()
	if obs != nil {
		obs.OnRegisterOciImage(id)
	}
	return img, nil
}

func (r *Registry) DeleteImage(ctx context.Context, imageID string) error {
	trimmedID := strings.TrimSpace(imageID)
	if trimmedID == "" {
		return fmt.Errorf("%w: image id is required", ErrImageNotFound)
	}
	r.mu.Lock()
	if r.recovering || !r.gitSynced || !r.liveSynced {
		r.mu.Unlock()
		return fmt.Errorf("%w: image registry recovery is still in progress", ErrImageRegistryRecovery)
	}
	img, ok := r.images[trimmedID]
	if !ok {
		r.mu.Unlock()
		return fmt.Errorf("%w: image %s not found", ErrImageNotFound, trimmedID)
	}
	if _, uploading := r.uploads[trimmedID]; uploading || r.activeImports[trimmedID] || r.creatingImages[trimmedID] || r.cleaningUp[trimmedID] {
		r.mu.Unlock()
		return fmt.Errorf("%w: image %s has an active upload, import, or cleanup session", ErrImageInUse, trimmedID)
	}
	if img.Status != arkv1.ImageStatus_IMAGE_STATUS_READY &&
		img.Status != arkv1.ImageStatus_IMAGE_STATUS_FAILED &&
		img.Status != arkv1.ImageStatus_IMAGE_STATUS_DELETING {
		r.mu.Unlock()
		return fmt.Errorf("%w: image %s cannot be deleted in status %s", ErrImageInUse, trimmedID, img.Status.String())
	}
	if r.hasAnyReferenceLocked(trimmedID) {
		r.mu.Unlock()
		return fmt.Errorf("%w: image %s is still referenced by active or committed workloads", ErrImageInUse, trimmedID)
	}
	if meta, hasObs := r.observedMeta[trimmedID]; hasObs && !meta.Managed {
		r.mu.Unlock()
		return fmt.Errorf("%w: image %s is not managed by ark-control-plane", ErrImageOwnershipUncertain, trimmedID)
	}
	prevStatus := img.Status
	sourceType := img.SourceType
	img.Status = arkv1.ImageStatus_IMAGE_STATUS_DELETING
	img.ProgressPct = 0
	img.StatusMessage = "Deleting catalog image"
	r.cleaningUp[trimmedID] = true
	r.terminatingImages[trimmedID] = true
	snap := proto.Clone(img).(*arkv1.CatalogImage)
	r.publishWatchLocked(arkv1.WatchEventType_WATCH_EVENT_TYPE_UPSERT, snap, "")
	obs := r.observer
	r.mu.Unlock()

	if obs != nil && prevStatus != arkv1.ImageStatus_IMAGE_STATUS_DELETING {
		obs.OnBeginDeleteImage(trimmedID)
	}

	if err := r.backend.DeleteImageObjects(ctx, trimmedID, sourceType); err != nil {
		r.mu.Lock()
		delete(r.cleaningUp, trimmedID)
		r.pendingCleanups[trimmedID] = sourceType
		r.mu.Unlock()
		return err
	}

	r.mu.Lock()
	delete(r.cleaningUp, trimmedID)
	delete(r.images, trimmedID)
	delete(r.pendingCleanups, trimmedID)
	delete(r.terminatingImages, trimmedID)
	delete(r.observedRemoved, trimmedID)
	delete(r.observedMeta, trimmedID)
	delete(r.localManaged, trimmedID)
	r.abortedImages[trimmedID] = true
	r.publishWatchLocked(arkv1.WatchEventType_WATCH_EVENT_TYPE_DELETE, nil, trimmedID)
	obs = r.observer
	r.mu.Unlock()
	if obs != nil {
		obs.OnFinalizeDeleteImage(trimmedID)
	}
	return nil
}

func (r *Registry) WatchImages(ctx context.Context) <-chan *arkv1.WatchImagesResponse {
	ch, _ := r.SubscribeAndSnapshot(ctx)
	return ch
}

func (r *Registry) SubscribeAndSnapshot(ctx context.Context) (<-chan *arkv1.WatchImagesResponse, []*arkv1.CatalogImage) {
	ch := make(chan *arkv1.WatchImagesResponse, 64)
	r.mu.Lock()
	r.nextWatchID++
	id := r.nextWatchID
	r.watchers[id] = ch
	snapshot := r.listImagesLocked(arkv1.ImageStatus_IMAGE_STATUS_UNSPECIFIED, arkv1.ImageFormat_IMAGE_FORMAT_UNSPECIFIED, "")
	r.mu.Unlock()
	go func() {
		<-ctx.Done()
		r.mu.Lock()
		if existing, ok := r.watchers[id]; ok {
			delete(r.watchers, id)
			close(existing)
		}
		r.mu.Unlock()
	}()
	return ch, snapshot
}

func (r *Registry) publishWatchLocked(evType arkv1.WatchEventType, img *arkv1.CatalogImage, deletedID string) {
	msg := &arkv1.WatchImagesResponse{
		EventType: evType,
		DeletedId: deletedID,
	}
	if img != nil {
		msg.Image = proto.Clone(img).(*arkv1.CatalogImage)
	}
	for id, ch := range r.watchers {
		select {
		case ch <- msg:
		default:
			delete(r.watchers, id)
			close(ch)
		}
	}
}

func (r *Registry) resolveAndValidatePool(requested string) (string, error) {
	pool := strings.TrimSpace(requested)
	if pool == "" && r.defaultPool != nil {
		pool = strings.TrimSpace(r.defaultPool())
	}
	if pool == "" {
		return "", fmt.Errorf("%w: no target storage pool specified and no default pool configured", ErrStoragePoolRequired)
	}
	if r.poolExists != nil && !r.poolExists(pool) {
		return "", fmt.Errorf("%w: storage pool %q does not exist", ErrStoragePoolNotFound, pool)
	}
	return pool, nil
}

func allocateImageID(name string) string {
	base := strings.ToLower(strings.TrimSpace(name))
	var b strings.Builder
	prevDash := false
	for _, ch := range base {
		if (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') {
			b.WriteRune(ch)
			prevDash = false
		} else if !prevDash && b.Len() > 0 {
			b.WriteByte('-')
			prevDash = true
		}
		if b.Len() >= 36 {
			break
		}
	}
	clean := strings.Trim(b.String(), "-")
	if clean == "" || !imageIDPattern.MatchString(clean) {
		clean = "img"
	}
	var rnd [4]byte
	_, _ = rand.Read(rnd[:])
	return fmt.Sprintf("%s-%s", clean, hex.EncodeToString(rnd[:]))
}

func randomSessionToken() (string, error) {
	var raw [24]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}

func tokensEqual(a, b string) bool {
	return a != "" && b != "" && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

func stringAny(v any) string {
	s, _ := v.(string)
	return s
}

func newSHA256() hash.Hash {
	return sha256.New()
}
