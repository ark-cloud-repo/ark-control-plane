package storageadmin

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect"
	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	"github.com/ark-cloud-os/ark-control-plane/pkg/diskprobe"
	"github.com/ark-cloud-os/ark-control-plane/pkg/gitengine"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"github.com/ark-cloud-os/ark-proto/gen/go/ark/v1/arkv1connect"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
	"gopkg.in/yaml.v3"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
)

type TalosApplyClient interface {
	Configured() bool
	ApplyConfigurationNoReboot(ctx context.Context, nodeName, patchYAML string) error
}

type ProbeLiveClient interface {
	ProbeNodeDisks(ctx context.Context, nodeName string, endpoint VerifiedProbeEndpoint) ([]*arkv1.NodeDisk, error)
}

type VerifiedProbeEndpoint struct {
	PodIP      string
	Port       int
	CertSHA256 string
	PodUID     string
}

type PostCommitNotifyFunc func(ctx context.Context, revID string, paths []string)

type TraceObserver interface {
	OnBeginCreatePool(poolName string)
	OnFencePartial(poolName string)
	OnAllEnforced(poolName string)
	OnWaitTimerExpired(poolName string)
	OnInFlightZeroObserved(poolName string)
	OnQuiesced(poolName string)
	OnVerifyZeroOrphanPVCs(poolName string)
	OnCommitCreatePool(poolName, backendID string)
	OnAbortCreatePool(poolName string)
	OnReleaseCreateFence(poolName string)
	OnBeginDrainPool(poolName string)
	OnFenceLiveSC(poolName string)
	OnVerifyZeroPVCsForDelete(poolName string)
	OnCommitDeletePool(poolName string)
	OnAbortDrainPool(poolName string)
	OnSetDefaultPool(poolName string)
	OnEnableBackend(backendID string)
	OnDisableBackend(backendID string)
	OnReportNodeDisks(podNode, targetNode string)
	OnProvisionDiskLonghorn(nodeName, stableID, poolName string, autoTalos bool)
	OnProvisionDiskRookCeph(nodeName, stableID, poolName string)
	OnDiskSwappedDegraded(nodeName, stableID string)
	OnDiskMountedReady(nodeName, stableID string)
}

type ManagerOptions struct {
	Store            *cache.Store
	Engine           *gitengine.Engine
	FenceClient      FenceClusterClient
	ProbeClient      ProbeLiveClient
	TalosClient      TalosApplyClient
	PostCommit       PostCommitNotifyFunc
	LegacyStamper    func(ctx context.Context) error
	LookupIP         func(ctx context.Context, host string) ([]net.IPAddr, error)
	PollTimeout      time.Duration
	LiveSCWaitLimit  time.Duration
	OrphanFenceGrace time.Duration
	SingleNode       bool
	Trace            TraceObserver
}

type Manager struct {
	mu               sync.Mutex
	invMu            sync.RWMutex
	instanceID       string
	store            *cache.Store
	engine           *gitengine.Engine
	fenceClient      FenceClusterClient
	probeClient      ProbeLiveClient
	talosClient      TalosApplyClient
	postCommit       PostCommitNotifyFunc
	legacyStamper    func(ctx context.Context) error
	lookupIP         func(ctx context.Context, host string) ([]net.IPAddr, error)
	pollTimeout      time.Duration
	liveSCWaitLimit  time.Duration
	orphanFenceGrace time.Duration
	singleNode       bool
	trace            TraceObserver

	disksByNode    map[string][]*arkv1.NodeDisk
	probeEndpoints map[string]VerifiedProbeEndpoint
	lastGenByNode  map[string]uint64
	backendStates  map[string]backendRuntimeState
	onBackendEvent func(arkv1.WatchEventType, *arkv1.StorageBackend, *arkv1.StoragePool, string)
	onDiskEvent    func(arkv1.WatchEventType, string, string, *arkv1.NodeDisk)
}

type backendRuntimeState struct {
	Seq          uint64
	Status       arkv1.StorageBackendStatus
	DriverReady  bool
	StatusDetail string
	ReadyPods    uint32
	DesiredPods  uint32
}

type parsedPoolDoc struct {
	Name          string
	Provisioner   string
	BackendID     string
	ReclaimPolicy string
	BindingMode   string
	DefaultPool   bool
	Draining      bool
	Parameters    map[string]string
	MountOptions  []string
}

type parsedClaimDoc struct {
	NodeName          string
	StableID          string
	WWN               string
	Serial            string
	ExpectedSizeBytes uint64
	Target            arkv1.HciProvisionTarget
	PoolName          string
	MountPath         string
	ClaimPhase        arkv1.DiskClaimPhase
}

func newManagerInstanceID() string {
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 16)
	}
	return hex.EncodeToString(raw[:])
}

func NewManager(opts ManagerOptions) *Manager {
	pollTimeout := opts.PollTimeout
	if pollTimeout <= 0 {
		pollTimeout = DefaultFencePollTimeout
	}
	scWait := opts.LiveSCWaitLimit
	if scWait <= 0 {
		scWait = 2 * time.Second
	}
	orphanGrace := opts.OrphanFenceGrace
	if orphanGrace <= 0 {
		orphanGrace = 5 * time.Minute
	}
	return &Manager{
		instanceID:       newManagerInstanceID(),
		store:            opts.Store,
		engine:           opts.Engine,
		fenceClient:      opts.FenceClient,
		probeClient:      opts.ProbeClient,
		talosClient:      opts.TalosClient,
		postCommit:       opts.PostCommit,
		legacyStamper:    opts.LegacyStamper,
		lookupIP:         opts.LookupIP,
		pollTimeout:      pollTimeout,
		liveSCWaitLimit:  scWait,
		orphanFenceGrace: orphanGrace,
		singleNode:       opts.SingleNode,
		trace:            opts.Trace,
		disksByNode:      make(map[string][]*arkv1.NodeDisk),
		probeEndpoints:   make(map[string]VerifiedProbeEndpoint),
		lastGenByNode:    make(map[string]uint64),
		backendStates: map[string]backendRuntimeState{
			"local-path": {
				Status:      arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_READY,
				DriverReady: true,
				ReadyPods:   1,
				DesiredPods: 1,
			},
		},
	}
}

func (m *Manager) SetBackendObserver(fn func(arkv1.WatchEventType, *arkv1.StorageBackend, *arkv1.StoragePool, string)) {
	m.invMu.Lock()
	m.onBackendEvent = fn
	m.invMu.Unlock()
}

func (m *Manager) SetDiskObserver(fn func(arkv1.WatchEventType, string, string, *arkv1.NodeDisk)) {
	m.invMu.Lock()
	m.onDiskEvent = fn
	m.invMu.Unlock()
}

func (m *Manager) UpdateBackendRuntimeState(backendID string, status arkv1.StorageBackendStatus, detail string, readyPods, desiredPods uint32) bool {
	driverReady := status == arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_READY
	return m.UpdateBackendRuntimeStateVersioned(backendID, 0, status, driverReady, detail, readyPods, desiredPods)
}

func (m *Manager) UpdateBackendRuntimeStateVersioned(backendID string, seq uint64, status arkv1.StorageBackendStatus, driverReady bool, detail string, readyPods, desiredPods uint32) bool {
	if status != arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_READY {
		driverReady = false
	}
	m.invMu.Lock()
	prev, had := m.backendStates[backendID]
	if seq > 0 && had && prev.Seq > 0 && seq <= prev.Seq {
		m.invMu.Unlock()
		return false
	}
	effSeq := seq
	if effSeq == 0 {
		effSeq = prev.Seq
	}
	changed := !had || prev.Status != status || prev.DriverReady != driverReady || prev.StatusDetail != detail || prev.ReadyPods != readyPods || prev.DesiredPods != desiredPods
	m.backendStates[backendID] = backendRuntimeState{
		Seq:          effSeq,
		Status:       status,
		DriverReady:  driverReady,
		StatusDetail: detail,
		ReadyPods:    readyPods,
		DesiredPods:  desiredPods,
	}
	m.invMu.Unlock()
	return changed
}

func (m *Manager) GetBackendSnapshot(ctx context.Context, backendID string) (*arkv1.StorageBackend, bool) {
	resp, err := m.ListStorageBackends(ctx)
	if err != nil || resp == nil {
		return nil, false
	}
	for _, b := range resp.Backends {
		if b != nil && b.Id == backendID {
			return b, true
		}
	}
	return nil, false
}

func (m *Manager) EnsureStorageInfraSeed(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.engine == nil {
		return nil
	}
	files, err := m.engine.CurrentTreeFiles()
	if err != nil {
		return err
	}
	if _, seeded := files[LocalPathPoolGitPath]; !seeded {
		if m.legacyStamper != nil {
			if err := m.legacyStamper(ctx); err != nil {
				return err
			}
		}
		ops, err := buildInitialStorageSeedOps()
		if err != nil {
			return err
		}
		_, rev, _, err := m.engine.CommitWithLeaseCheck(
			ctx,
			"system",
			"127.0.0.1",
			"system",
			"",
			"Seed Day-2 storage infrastructure in state.git",
			arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED,
			"",
			nil,
			nil,
			func(_ string, cur map[string][]byte, _ func(string) string) (*gitengine.LeaseCommitResult, error) {
				if _, already := cur[LocalPathPoolGitPath]; already {
					return &gitengine.LeaseCommitResult{}, nil
				}
				return &gitengine.LeaseCommitResult{Ops: ops}, nil
			},
		)
		if err != nil {
			return err
		}
		if m.postCommit != nil && rev != nil {
			m.postCommit(ctx, rev.Id, []string{StorageInfraPrefix, StorageClustersPrefix})
		}
	}
	var repairErrs []error
	if err := m.repairMalformedTombstonesLocked(ctx); err != nil {
		repairErrs = append(repairErrs, err)
	}
	if err := m.repairLegacyDrainingPoolsLocked(ctx); err != nil {
		repairErrs = append(repairErrs, err)
	}
	if err := m.repairSuspendedBackendsLocked(ctx); err != nil {
		repairErrs = append(repairErrs, err)
	}
	if err := m.reconcileDisabledBackendHelmReleasesLocked(ctx); err != nil {
		repairErrs = append(repairErrs, err)
	}
	if err := m.reconcileOrphanCreateFencesLocked(ctx); err != nil {
		repairErrs = append(repairErrs, err)
	}
	return errors.Join(repairErrs...)
}

func malformedTombstonePaths(files map[string][]byte) []string {
	var paths []string
	for p, raw := range files {
		if path.Dir(p) != "storage/infra/tombstones" || !strings.HasSuffix(p, ".yaml") {
			continue
		}
		poolName := strings.TrimSuffix(path.Base(p), ".yaml")
		if ValidatePoolName(poolName) != nil {
			continue
		}
		if IsLegacyMalformedTombstoneYAML(poolName, raw) {
			paths = append(paths, p)
		}
	}
	sort.Strings(paths)
	return paths
}

var errNoTombstoneRepairNeeded = errors.New("no legacy tombstone repair needed")
var errNoDrainingRepairNeeded = errors.New("no legacy draining pool repair needed")
var errNoSuspendedBackendRepairNeeded = errors.New("no legacy suspended backend repair needed")
var errNoBackendChangeNeeded = errors.New("no storage backend change needed")
var errAbortDrainNoOp = errors.New("abort drain no-op")

func backendHasStateGitRefs(files map[string][]byte, id string) bool {
	for _, p := range parseAllPoolsFromFiles(files) {
		if p.BackendID == id {
			return true
		}
	}
	for _, c := range parseAllClaimsFromFiles(files) {
		if (id == "longhorn" && c.Target == arkv1.HciProvisionTarget_HCI_PROVISION_TARGET_LONGHORN) ||
			(id == "rook-ceph" && c.Target == arkv1.HciProvisionTarget_HCI_PROVISION_TARGET_ROOK_CEPH) {
			return true
		}
	}
	if id == "rook-ceph" {
		if _, hasCluster := files[RookCephClusterGitPath]; hasCluster {
			return true
		}
	}
	return false
}

func (m *Manager) repairSuspendedBackendsLocked(ctx context.Context) error {
	if m.engine == nil {
		return nil
	}
	files, err := m.engine.CurrentTreeFiles()
	if err != nil {
		return err
	}
	origByPath := make(map[string][]byte)
	for _, spec := range BuiltinBackends {
		if spec.ID == "local-path" {
			continue
		}
		p := BackendGitPath(spec.ID)
		raw, exists := files[p]
		if !exists {
			continue
		}
		if !IsLegacySuspendedBackendYAML(spec, raw) {
			continue
		}
		if backendHasStateGitRefs(files, spec.ID) {
			continue
		}
		origByPath[p] = append([]byte(nil), raw...)
	}
	if len(origByPath) == 0 {
		return nil
	}
	_, rev, _, err := m.engine.CommitWithLeaseCheck(
		ctx,
		"system",
		"127.0.0.1",
		"system",
		"",
		"Prune legacy suspended storage backend HelmReleases",
		arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED,
		"",
		nil,
		nil,
		func(_ string, cur map[string][]byte, _ func(string) string) (*gitengine.LeaseCommitResult, error) {
			var pvcs []PVCStatusSummary
			hasPVCsLoaded := false
			scCache := make(map[string]liveSCLookupResult)
			var leaseCandidates []BackendSpec
			for _, spec := range BuiltinBackends {
				if spec.ID == "local-path" {
					continue
				}
				p := BackendGitPath(spec.ID)
				origRaw, tracked := origByPath[p]
				if !tracked {
					continue
				}
				curRaw, exists := cur[p]
				if !exists || !bytes.Equal(curRaw, origRaw) {
					continue
				}
				if !IsLegacySuspendedBackendYAML(spec, curRaw) || backendHasStateGitRefs(cur, spec.ID) {
					continue
				}
				if m.fenceClient != nil && !hasPVCsLoaded {
					var pErr error
					pvcs, pErr = m.fenceClient.UncachedListPVCs(ctx)
					if pErr != nil {
						return nil, pErr
					}
					hasPVCsLoaded = true
				}
				claiming, cErr := m.findPVCClaimingBackend(ctx, pvcs, cur, spec, scCache)
				if cErr != nil {
					return nil, cErr
				}
				if claiming != nil {
					continue
				}
				leaseCandidates = append(leaseCandidates, spec)
			}
			if len(leaseCandidates) == 0 {
				return nil, errNoSuspendedBackendRepairNeeded
			}
			mgr, hasMgr := m.fenceClient.(HelmReleaseUninstallManager)
			ops := make([]gitengine.BundleOp, 0, len(leaseCandidates))
			for _, spec := range leaseCandidates {
				if hasMgr {
					if pErr := mgr.PreflightHelmReleaseUninstall(ctx, spec); pErr != nil {
						return nil, pErr
					}
				}
				ops = append(ops, gitengine.BundleOp{Path: BackendGitPath(spec.ID), Delete: true})
			}
			return &gitengine.LeaseCommitResult{Ops: ops}, nil
		},
	)
	if errors.Is(err, errNoSuspendedBackendRepairNeeded) {
		return nil
	}
	if err != nil {
		return err
	}
	if m.postCommit != nil && rev != nil {
		m.postCommit(ctx, rev.Id, []string{StorageInfraPrefix})
	}
	return nil
}

func (m *Manager) reconcileDisabledBackendHelmReleasesLocked(ctx context.Context) error {
	if m.engine == nil || m.fenceClient == nil {
		return nil
	}
	mgr, ok := m.fenceClient.(HelmReleaseUninstallManager)
	if !ok {
		return nil
	}
	files, err := m.engine.CurrentTreeFiles()
	if err != nil {
		return err
	}
	var errs []error
	var liveSpecs []BackendSpec
	for _, spec := range BuiltinBackends {
		if spec.ID == "local-path" {
			continue
		}
		if _, exists := files[BackendGitPath(spec.ID)]; exists {
			continue
		}
		if backendHasStateGitRefs(files, spec.ID) {
			continue
		}
		live, hErr := mgr.HasLiveHelmRelease(ctx, spec)
		if hErr != nil {
			errs = append(errs, hErr)
			continue
		}
		if live {
			liveSpecs = append(liveSpecs, spec)
		}
	}
	if len(liveSpecs) == 0 {
		return errors.Join(errs...)
	}
	leaseErr := m.engine.WithLease(ctx, func() error {
		cur, cErr := m.engine.CurrentTreeFiles()
		if cErr != nil {
			return cErr
		}
		conv, rErr := mgr.ReadFluxStorageInfraConvergence(ctx)
		if rErr != nil {
			return rErr
		}
		if conv == nil || !conv.Ready || conv.Suspended || conv.Generation <= 0 || conv.ObservedGeneration != conv.Generation || conv.GitRevisionSHA == "" || conv.AppliedRevisionSHA == "" {
			return nil
		}
		pvcs, pErr := m.fenceClient.UncachedListPVCs(ctx)
		if pErr != nil {
			return pErr
		}
		scCache := make(map[string]liveSCLookupResult)
		var innerErrs []error
		for _, spec := range liveSpecs {
			p := BackendGitPath(spec.ID)
			if _, exists := cur[p]; exists {
				continue
			}
			if backendHasStateGitRefs(cur, spec.ID) {
				continue
			}
			claiming, cErr := m.findPVCClaimingBackend(ctx, pvcs, cur, spec, scCache)
			if cErr != nil {
				innerErrs = append(innerErrs, cErr)
				continue
			}
			if claiming != nil {
				continue
			}
			pathConv, gErr := m.engine.IsPathDeletedAndConverged(p, conv.GitRevisionSHA, conv.AppliedRevisionSHA, conv.AttemptedRevisionSHA)
			if gErr != nil {
				innerErrs = append(innerErrs, gErr)
				continue
			}
			if !pathConv.Converged {
				continue
			}
			if clErr := mgr.CleanupOrphanedDisabledHelmRelease(ctx, spec); clErr != nil {
				innerErrs = append(innerErrs, clErr)
			}
		}
		return errors.Join(innerErrs...)
	})
	if leaseErr != nil {
		errs = append(errs, leaseErr)
	}
	return errors.Join(errs...)
}

func (m *Manager) repairMalformedTombstonesLocked(ctx context.Context) error {
	if m.engine == nil {
		return nil
	}
	files, err := m.engine.CurrentTreeFiles()
	if err != nil {
		return err
	}
	if len(malformedTombstonePaths(files)) == 0 {
		return nil
	}
	_, rev, _, err := m.engine.CommitWithLeaseCheck(
		ctx,
		"system",
		"127.0.0.1",
		"system",
		"",
		"Repair legacy storage tombstone YAML manifests",
		arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED,
		"",
		nil,
		nil,
		func(_ string, cur map[string][]byte, _ func(string) string) (*gitengine.LeaseCommitResult, error) {
			targets := malformedTombstonePaths(cur)
			if len(targets) == 0 {
				return nil, errNoTombstoneRepairNeeded
			}
			ops := make([]gitengine.BundleOp, 0, len(targets))
			for _, p := range targets {
				poolName := strings.TrimSuffix(path.Base(p), ".yaml")
				repaired, rErr := RenderTombstoneYAML(poolName)
				if rErr != nil {
					return nil, rErr
				}
				ops = append(ops, gitengine.BundleOp{Path: p, Content: repaired})
			}
			return &gitengine.LeaseCommitResult{Ops: ops}, nil
		},
	)
	if errors.Is(err, errNoTombstoneRepairNeeded) {
		return nil
	}
	if err != nil {
		return err
	}
	if m.postCommit != nil && rev != nil {
		m.postCommit(ctx, rev.Id, []string{StorageInfraPrefix})
	}
	return nil
}

func legacyDrainingPoolPaths(files map[string][]byte) []string {
	var paths []string
	for p, raw := range files {
		if path.Dir(p) != "storage/infra/pools" || !strings.HasSuffix(p, ".yaml") {
			continue
		}
		poolName := strings.TrimSuffix(path.Base(p), ".yaml")
		if poolName == "local-path" || ValidatePoolName(poolName) != nil {
			continue
		}
		if isLegacyDrainingPoolYAML(poolName, raw) {
			paths = append(paths, p)
		}
	}
	sort.Strings(paths)
	return paths
}

func (m *Manager) repairLegacyDrainingPoolsLocked(ctx context.Context) error {
	if m.engine == nil {
		return nil
	}
	files, err := m.engine.CurrentTreeFiles()
	if err != nil {
		return err
	}
	targets := legacyDrainingPoolPaths(files)
	if len(targets) == 0 {
		return nil
	}
	origByPath := make(map[string][]byte, len(targets))
	for _, p := range targets {
		origByPath[p] = append([]byte(nil), files[p]...)
	}
	var conflictErrs []error
	_, rev, _, err := m.engine.CommitWithLeaseCheck(
		ctx,
		"system",
		"127.0.0.1",
		"system",
		"",
		"Migrate legacy draining storage pools out of storage/infra",
		arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED,
		"",
		nil,
		nil,
		func(_ string, cur map[string][]byte, _ func(string) string) (*gitengine.LeaseCommitResult, error) {
			conflictErrs = nil
			ops := make([]gitengine.BundleOp, 0, len(targets)*2)
			for _, p := range targets {
				poolName := strings.TrimSuffix(path.Base(p), ".yaml")
				curRaw, exists := cur[p]
				if !exists {
					continue
				}
				if !bytes.Equal(curRaw, origByPath[p]) {
					conflictErrs = append(conflictErrs, fmt.Errorf("%w: legacy draining manifest %s changed concurrently", ErrPoolAlreadyExists, p))
					continue
				}
				if !isLegacyDrainingPoolYAML(poolName, curRaw) {
					conflictErrs = append(conflictErrs, fmt.Errorf("%w: legacy draining manifest %s is no longer draining", ErrPoolAlreadyExists, p))
					continue
				}
				_, hasTomb := cur[TombstoneGitPath(poolName)]
				drainRaw, hasDrain := cur[DrainingPoolGitPath(poolName)]
				if !hasTomb && hasDrain && !equalLegacyDrainingPoolYAML(poolName, curRaw, drainRaw) {
					conflictErrs = append(conflictErrs, fmt.Errorf("%w: legacy draining manifest %s conflicts with %s", ErrPoolAlreadyExists, p, DrainingPoolGitPath(poolName)))
					continue
				}
				if m.fenceClient == nil {
					conflictErrs = append(conflictErrs, fmt.Errorf("%w: Kubernetes fence client unavailable to verify prune protection for %q", ErrPoolQuiescenceUnsupported, poolName))
					continue
				}
				liveExists, liveSC, liveErr := m.fenceClient.LiveStorageClassExists(ctx, poolName)
				if liveErr != nil {
					conflictErrs = append(conflictErrs, fmt.Errorf("verify live StorageClass %q before migrating legacy drain: %w", poolName, liveErr))
					continue
				}
				if liveExists {
					if liveSC == nil {
						conflictErrs = append(conflictErrs, fmt.Errorf("%w: live StorageClass %q unavailable during legacy drain migration", ErrBackendNotReady, poolName))
						continue
					}
					if liveSC.Default ||
						liveSC.Annotations["storageclass.kubernetes.io/is-default-class"] == "true" ||
						liveSC.Annotations["storageclass.beta.kubernetes.io/is-default-class"] == "true" {
						conflictErrs = append(conflictErrs, fmt.Errorf("%w: live StorageClass %q still marked default during legacy drain migration", ErrCannotDeleteDefaultPool, poolName))
						continue
					}
					if _, protected := isFluxPruneDisabled(liveSC.Annotations); !protected {
						conflictErrs = append(conflictErrs, fmt.Errorf("%w: live StorageClass %q lacks %s=disabled", ErrBackendNotReady, poolName, AnnotationFluxPrune))
						continue
					}
				}
				ops = append(ops, gitengine.BundleOp{Path: p, Delete: true})
				if !hasTomb && !hasDrain {
					ops = append(ops, gitengine.BundleOp{Path: DrainingPoolGitPath(poolName), Content: curRaw})
				}
			}
			if len(ops) == 0 {
				return nil, errNoDrainingRepairNeeded
			}
			return &gitengine.LeaseCommitResult{Ops: ops}, nil
		},
	)
	if err != nil && !errors.Is(err, errNoDrainingRepairNeeded) {
		conflictErrs = append(conflictErrs, err)
		return errors.Join(conflictErrs...)
	}
	if m.postCommit != nil && rev != nil {
		m.postCommit(ctx, rev.Id, []string{StorageInfraPrefix})
	}
	return errors.Join(conflictErrs...)
}

func (m *Manager) ReconcileOrphanPoolCreateFences(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.reconcileOrphanCreateFencesLocked(ctx)
}

func (m *Manager) reconcileOrphanCreateFencesLocked(ctx context.Context) error {
	if m.fenceClient == nil || m.engine == nil {
		return nil
	}
	fences, err := m.fenceClient.ListPoolFences(ctx)
	if err != nil {
		return err
	}
	files, err := m.engine.CurrentTreeFiles()
	if err != nil {
		return err
	}
	for _, f := range fences {
		if f.IsTombstone || !f.IsReserved {
			continue
		}
		if _, tomb := files[TombstoneGitPath(f.PoolName)]; tomb {
			continue
		}
		if _, drainingInGit := files[DrainingPoolGitPath(f.PoolName)]; drainingInGit {
			continue
		}
		_, activeInGit := files[PoolGitPath(f.PoolName)]
		if !activeInGit {
			isOwnedOrLegacy := f.Owner == "" || f.Owner == m.instanceID
			isExpired := !f.CreationTimestamp.IsZero() && time.Since(f.CreationTimestamp) >= m.orphanFenceGrace
			if !isOwnedOrLegacy && !isExpired {
				continue
			}
			fenceRef := PoolFenceRef{PolicyUID: f.UID, BindingUID: f.BindingUID, IsTombstone: f.IsTombstone, Owner: f.Owner}
			if err := m.fenceClient.DeletePoolFenceIfUID(ctx, f.PoolName, fenceRef); err != nil {
				return err
			}
			continue
		}
		exists, _, err := m.fenceClient.LiveStorageClassExists(ctx, f.PoolName)
		if err != nil {
			return err
		}
		if exists {
			fenceRef := PoolFenceRef{PolicyUID: f.UID, BindingUID: f.BindingUID, IsTombstone: f.IsTombstone, Owner: f.Owner}
			if err := m.fenceClient.DeletePoolFenceIfUID(ctx, f.PoolName, fenceRef); err != nil {
				return err
			}
			if m.trace != nil {
				m.trace.OnReleaseCreateFence(f.PoolName)
			}
		}
	}
	return nil
}

func buildInitialStorageSeedOps() ([]gitengine.BundleOp, error) {
	var ops []gitengine.BundleOp
	lpConfig, err := RenderLocalPathConfigYAML([]*arkv1.LocalPathNodeEntry{
		{Node: "DEFAULT_PATH_FOR_NON_LISTED_NODES", Paths: []string{"/var/lib/local-path-provisioner"}},
	})
	if err != nil {
		return nil, err
	}
	ops = append(ops, gitengine.BundleOp{Path: LocalPathConfigGitPath, Content: lpConfig})

	lpPool, err := RenderStorageClassYAML("local-path", "rancher.io/local-path", "local-path", "Delete", "WaitForFirstConsumer", true, false, nil, nil)
	if err != nil {
		return nil, err
	}
	ops = append(ops, gitengine.BundleOp{Path: LocalPathPoolGitPath, Content: lpPool})
	ops = append(ops, gitengine.BundleOp{Path: ClustersGitKeepPath, Content: []byte("")})
	return ops, nil
}

func DefaultPoolFromFiles(files map[string][]byte, store *cache.Store) string {
	if len(files) > 0 {
		pools := parseAllPoolsFromFiles(files)
		for _, p := range pools {
			if p.DefaultPool && !p.Draining {
				return p.Name
			}
		}
		if p, ok := pools["local-path"]; ok && !p.Draining {
			return p.Name
		}
		var fallback string
		for _, p := range pools {
			if p.Draining {
				continue
			}
			if fallback == "" || p.Name < fallback {
				fallback = p.Name
			}
		}
		if fallback != "" {
			return fallback
		}
	}
	if store != nil {
		for _, p := range store.ListStoragePools() {
			if p != nil && p.DefaultPool && !p.Draining {
				return p.Name
			}
		}
	}
	return "local-path"
}

func (m *Manager) GitDefaultPool() string {
	var files map[string][]byte
	if m.engine != nil {
		if f, err := m.engine.CurrentTreeFiles(); err == nil {
			files = f
		}
	}
	return DefaultPoolFromFiles(files, m.store)
}

func ValidatePoolInGitFiles(poolName string, files map[string][]byte) (bool, error) {
	trimmed := strings.TrimSpace(poolName)
	if trimmed == "" {
		return false, nil
	}
	if err := ValidatePoolName(trimmed); err != nil {
		return false, err
	}
	if files == nil {
		return false, nil
	}
	if _, tomb := files[TombstoneGitPath(trimmed)]; tomb {
		return true, ErrPoolTombstoned
	}
	if _, draining := files[DrainingPoolGitPath(trimmed)]; draining {
		return true, ErrPoolHasActivePVCs
	}
	if raw, ok := files[PoolGitPath(trimmed)]; ok {
		parsed := parsePoolDoc(trimmed, raw)
		if parsed.Draining {
			return true, ErrPoolHasActivePVCs
		}
		return true, nil
	}
	return false, nil
}

func (m *Manager) ResolveExplicitStoragePool(requested string) (string, error) {
	trimmed := strings.TrimSpace(requested)
	if trimmed != "" {
		if err := ValidatePoolName(trimmed); err != nil {
			return "", err
		}
		if m.engine != nil {
			files, err := m.engine.CurrentTreeFiles()
			if err == nil {
				found, gErr := ValidatePoolInGitFiles(trimmed, files)
				if gErr != nil {
					return "", gErr
				}
				if found {
					return trimmed, nil
				}
			}
		}
		if m.store != nil {
			if sp, ok := m.store.GetStoragePool(trimmed); ok && !sp.Draining {
				return trimmed, nil
			}
		}
		return "", ErrPoolNotFound
	}
	def := m.GitDefaultPool()
	if def == "" {
		return "", ErrPoolNotFound
	}
	return def, nil
}

func (m *Manager) ListStorageBackends(ctx context.Context) (*arkv1.ListStorageBackendsResponse, error) {
	var files map[string][]byte
	if m.engine != nil {
		f, err := m.engine.CurrentTreeFiles()
		if err != nil {
			return nil, err
		}
		files = f
	}
	var pvcs []PVCStatusSummary
	if m.fenceClient != nil {
		if list, err := m.fenceClient.UncachedListPVCs(ctx); err == nil {
			pvcs = list
		}
	}

	poolsMap := parseAllPoolsFromFiles(files)
	pvcByPool := make(map[string]uint32)
	for _, pvc := range pvcs {
		if pvc.StorageClassName != "" {
			pvcByPool[pvc.StorageClassName]++
		}
	}

	localPathMap := parseLocalPathMapFromFiles(files)
	livePoolsByName := make(map[string]*arkv1.StoragePool)
	if m.store != nil {
		for _, sp := range m.store.ListStoragePools() {
			if sp != nil {
				livePoolsByName[sp.Name] = sp
			}
		}
	}

	poolsOut := make([]*arkv1.StoragePool, 0, len(poolsMap))
	poolCountByBackend := make(map[string]uint32)
	pvcCountByBackend := make(map[string]uint32)
	for _, p := range poolsMap {
		live := livePoolsByName[p.Name]
		var totalBytes, usedBytes uint64
		if live != nil {
			totalBytes = live.TotalBytes
			usedBytes = live.UsedBytes
		}
		boundCount := pvcByPool[p.Name]
		if boundCount == 0 && live != nil {
			boundCount = live.BoundPvcCount
		}
		spec, hasSpec := BackendSpecByID(p.BackendID)
		supportsRWX := hasSpec && spec.SupportsRWX
		poolsOut = append(poolsOut, &arkv1.StoragePool{
			Name:              p.Name,
			CsiDriver:         p.Provisioner,
			TotalBytes:        totalBytes,
			UsedBytes:         usedBytes,
			SupportsRwx:       supportsRWX,
			DefaultPool:       p.DefaultPool,
			BackendId:         p.BackendID,
			BoundPvcCount:     boundCount,
			ReclaimPolicy:     p.ReclaimPolicy,
			VolumeBindingMode: p.BindingMode,
			Parameters:        p.Parameters,
			Draining:          p.Draining,
		})
		poolCountByBackend[p.BackendID]++
		pvcCountByBackend[p.BackendID] += boundCount
	}
	sort.Slice(poolsOut, func(i, j int) bool { return poolsOut[i].Name < poolsOut[j].Name })

	m.invMu.RLock()
	rtCopy := make(map[string]backendRuntimeState, len(m.backendStates))
	for k, v := range m.backendStates {
		rtCopy[k] = v
	}
	m.invMu.RUnlock()

	backendsOut := make([]*arkv1.StorageBackend, 0, len(BuiltinBackends))
	for _, spec := range BuiltinBackends {
		enabled := spec.ID == "local-path" || isBackendEnabledInFiles(files, spec.ID)
		rt := rtCopy[spec.ID]
		status := rt.Status
		statusDetail := rt.StatusDetail
		if !enabled {
			if rt.DesiredPods > 0 || rt.ReadyPods > 0 {
				if status != arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_DEGRADED {
					status = arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_SUSPENDING
					if strings.TrimSpace(statusDetail) == "" ||
						rt.Status == arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_READY ||
						rt.Status == arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_ACTIVATING ||
						rt.Status == arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_UNSPECIFIED ||
						rt.Status == arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_STANDBY {
						podCount := rt.DesiredPods
						if rt.ReadyPods > podCount {
							podCount = rt.ReadyPods
						}
						statusDetail = fmt.Sprintf("draining %d pod(s)", podCount)
					}
				}
			} else if status == arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_UNSPECIFIED ||
				status == arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_READY ||
				status == arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_ACTIVATING {
				status = arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_STANDBY
				statusDetail = ""
			}
		} else if status == arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_UNSPECIFIED {
			status = arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_ACTIVATING
		}
		var lp []*arkv1.LocalPathNodeEntry
		if spec.ID == "local-path" {
			lp = localPathMap
		}
		backendsOut = append(backendsOut, &arkv1.StorageBackend{
			Id:              spec.ID,
			DisplayName:     spec.DisplayName,
			Kind:            spec.Kind,
			CsiDriver:       spec.CSIDriver,
			Namespace:       spec.Namespace,
			Enabled:         enabled,
			SystemProtected: spec.ID == "local-path",
			SupportsRwx:     spec.SupportsRWX,
			Status:          status,
			StatusDetail:    statusDetail,
			ReadyPods:       rt.ReadyPods,
			DesiredPods:     rt.DesiredPods,
			PoolCount:       poolCountByBackend[spec.ID],
			BoundPvcCount:   pvcCountByBackend[spec.ID],
			LocalPathMap:    lp,
		})
	}

	singleNode := m.isSingleNodeCluster()
	talosAvail := m.talosClient != nil && m.talosClient.Configured()
	return &arkv1.ListStorageBackendsResponse{
		Backends:                   backendsOut,
		Pools:                      poolsOut,
		TalosInClusterApiAvailable: talosAvail,
		SingleNodeCluster:          singleNode,
	}, nil
}

func (m *Manager) SetStorageBackendEnabled(
	ctx context.Context,
	actor, sourceIP string,
	req *arkv1.SetStorageBackendEnabledRequest,
) (*arkv1.SetStorageBackendEnabledResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if req == nil || strings.TrimSpace(req.BackendId) == "" {
		return nil, fmt.Errorf("%w: backend_id is required", ErrInvalidStorageArg)
	}
	spec, ok := BackendSpecByID(strings.TrimSpace(req.BackendId))
	if !ok {
		return nil, fmt.Errorf("%w: backend %q not found", ErrBackendNotFound, req.BackendId)
	}
	if spec.ID == "local-path" && !req.Enabled {
		return nil, fmt.Errorf("%w: local-path is a protected system backend", ErrProtectedSystemPool)
	}
	if spec.ID == "local-path" && req.Enabled {
		resp, err := m.ListStorageBackends(ctx)
		if err != nil {
			return nil, err
		}
		for _, b := range resp.Backends {
			if b.Id == spec.ID {
				return &arkv1.SetStorageBackendEnabledResponse{Backend: b}, nil
			}
		}
	}

	var hrBytes []byte
	var err error
	if req.Enabled {
		hrBytes, err = RenderHelmReleaseYAML(spec, true)
		if err != nil {
			return nil, err
		}
	}
	actionType := arkv1.ActionType_ACTION_TYPE_ENABLE_STORAGE_BACKEND
	summary := fmt.Sprintf("Enable storage backend %s", spec.ID)
	if !req.Enabled {
		actionType = arkv1.ActionType_ACTION_TYPE_DISABLE_STORAGE_BACKEND
		summary = fmt.Sprintf("Disable storage backend %s", spec.ID)
	}
	ev, rev, _, err := m.engine.CommitWithLeaseCheck(
		ctx, actor, sourceIP, "system", "", summary,
		arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil,
		func(_ string, cur map[string][]byte, _ func(string) string) (*gitengine.LeaseCommitResult, error) {
			if !req.Enabled {
				for _, p := range parseAllPoolsFromFiles(cur) {
					if p.BackendID == spec.ID {
						return nil, fmt.Errorf("%w: backend %s still owns pool %s", ErrBackendHasActivePools, spec.ID, p.Name)
					}
				}
				for _, c := range parseAllClaimsFromFiles(cur) {
					if (spec.ID == "longhorn" && c.Target == arkv1.HciProvisionTarget_HCI_PROVISION_TARGET_LONGHORN) ||
						(spec.ID == "rook-ceph" && c.Target == arkv1.HciProvisionTarget_HCI_PROVISION_TARGET_ROOK_CEPH) {
						return nil, fmt.Errorf("%w: backend %s still has claimed HCI disk %s", ErrBackendHasClaimedDisks, spec.ID, c.StableID)
					}
				}
				if spec.ID == "rook-ceph" {
					if _, hasCluster := cur[RookCephClusterGitPath]; hasCluster {
						return nil, fmt.Errorf("%w: CephCluster still exists in state.git", ErrBackendHasClaimedDisks)
					}
				}
				if _, exists := cur[BackendGitPath(spec.ID)]; !exists {
					return nil, errNoBackendChangeNeeded
				}
				if m.fenceClient != nil {
					pvcs, pErr := m.fenceClient.UncachedListPVCs(ctx)
					if pErr != nil {
						return nil, pErr
					}
					scCache := make(map[string]liveSCLookupResult)
					claiming, cErr := m.findPVCClaimingBackend(ctx, pvcs, cur, spec, scCache)
					if cErr != nil {
						return nil, cErr
					}
					if claiming != nil {
						return nil, fmt.Errorf("%w: active PVC %s/%s references backend %s", ErrBackendHasActivePVCs, claiming.Namespace, claiming.Name, spec.ID)
					}
				}
				if mgr, ok := m.fenceClient.(HelmReleaseUninstallManager); ok {
					if pErr := mgr.PreflightHelmReleaseUninstall(ctx, spec); pErr != nil {
						return nil, pErr
					}
				}
				return &gitengine.LeaseCommitResult{
					Ops: []gitengine.BundleOp{{Path: BackendGitPath(spec.ID), Delete: true}},
					Actions: []*arkv1.ActionItem{{
						ActionType: actionType,
						TargetKind: "StorageBackend",
						TargetName: spec.ID,
						Summary:    summary,
					}},
				}, nil
			}
			return &gitengine.LeaseCommitResult{
				Ops: []gitengine.BundleOp{{Path: BackendGitPath(spec.ID), Content: hrBytes}},
				Actions: []*arkv1.ActionItem{{
					ActionType: actionType,
					TargetKind: "StorageBackend",
					TargetName: spec.ID,
					Summary:    summary,
				}},
			}, nil
		},
	)
	if errors.Is(err, errNoBackendChangeNeeded) {
		listResp, listErr := m.ListStorageBackends(ctx)
		if listErr != nil {
			return nil, listErr
		}
		var outBackend *arkv1.StorageBackend
		for _, b := range listResp.Backends {
			if b.Id == spec.ID {
				outBackend = b
				break
			}
		}
		return &arkv1.SetStorageBackendEnabledResponse{Backend: outBackend}, nil
	}
	if err != nil {
		return nil, err
	}
	if req.Enabled {
		m.UpdateBackendRuntimeState(spec.ID, arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_ACTIVATING, "Deploying HelmRelease", 0, 1)
		if m.trace != nil {
			m.trace.OnEnableBackend(spec.ID)
		}
	} else {
		m.invMu.RLock()
		rt := m.backendStates[spec.ID]
		m.invMu.RUnlock()
		if rt.DesiredPods > 0 || rt.ReadyPods > 0 {
			m.UpdateBackendRuntimeState(spec.ID, arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_SUSPENDING, "Uninstalling HelmRelease", rt.ReadyPods, rt.DesiredPods)
		} else {
			m.UpdateBackendRuntimeState(spec.ID, arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_STANDBY, "", 0, 0)
		}
		if m.trace != nil {
			m.trace.OnDisableBackend(spec.ID)
		}
	}
	if m.postCommit != nil && rev != nil {
		m.postCommit(ctx, rev.Id, []string{StorageInfraPrefix})
	}
	listResp, err := m.ListStorageBackends(ctx)
	if err != nil {
		return nil, err
	}
	var outBackend *arkv1.StorageBackend
	for _, b := range listResp.Backends {
		if b.Id == spec.ID {
			outBackend = b
			break
		}
	}
	m.emitBackendEvent(arkv1.WatchEventType_WATCH_EVENT_TYPE_UPSERT, outBackend, nil, "")
	return &arkv1.SetStorageBackendEnabledResponse{
		Backend: outBackend,
		Receipt: receiptFromCommit(ev, rev),
	}, nil
}

func (m *Manager) CreateStoragePool(
	ctx context.Context,
	actor, sourceIP string,
	req *arkv1.CreateStoragePoolRequest,
) (*arkv1.CreateStoragePoolResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if req == nil {
		return nil, fmt.Errorf("%w: request required", ErrInvalidStorageArg)
	}
	poolName := strings.TrimSpace(req.Name)
	if err := ValidatePoolName(poolName); err != nil {
		return nil, err
	}
	spec, ok := BackendSpecByKind(req.BackendKind)
	if !ok {
		return nil, fmt.Errorf("%w: unsupported storage backend kind %v", ErrInvalidStorageArg, req.BackendKind)
	}
	if req.SetDefault {
		return nil, fmt.Errorf("%w: newly created pool %q cannot become default before backend and live StorageClass are ready", ErrBackendNotReady, poolName)
	}
	files, err := m.engine.CurrentTreeFiles()
	if err != nil {
		return nil, err
	}
	if _, tomb := files[TombstoneGitPath(poolName)]; tomb {
		return nil, fmt.Errorf("%w: pool name %q was permanently tombstoned", ErrPoolTombstoned, poolName)
	}
	if _, draining := files[DrainingPoolGitPath(poolName)]; draining {
		return nil, fmt.Errorf("%w: pool %q already exists and is draining", ErrPoolAlreadyExists, poolName)
	}
	if _, exists := files[PoolGitPath(poolName)]; exists {
		return nil, fmt.Errorf("%w: pool %q already exists", ErrPoolAlreadyExists, poolName)
	}
	if m.fenceClient != nil {
		if fences, fErr := m.fenceClient.ListPoolFences(ctx); fErr == nil {
			for _, f := range fences {
				if f.PoolName == poolName && f.IsTombstone {
					return nil, fmt.Errorf("%w: live tombstone fence active for %q", ErrPoolTombstoned, poolName)
				}
			}
		}
	}

	clusterNodeIPs := m.clusterNodeIPs()
	var poolParams map[string]string
	var mountOpts []string
	var localPathMap []*arkv1.LocalPathNodeEntry
	var createdSecretName string
	var createdSecretNS string
	var createdSecretUID types.UID

	switch req.BackendKind {
	case arkv1.StorageBackendKind_STORAGE_BACKEND_KIND_NFS:
		nfsCfg, err := ValidateAndNormalizeNFSConfig(ctx, req.Nfs, clusterNodeIPs, m.lookupIP)
		if err != nil {
			return nil, err
		}
		poolParams = map[string]string{
			"server": nfsCfg.Server,
			"share":  nfsCfg.Share,
		}
		mountOpts = nfsCfg.MountOptions
	case arkv1.StorageBackendKind_STORAGE_BACKEND_KIND_ISCSI:
		if err := ValidateISCSIConfig(ctx, req.Iscsi, clusterNodeIPs, m.lookupIP); err != nil {
			return nil, err
		}
		secName, secData, err := RenderISCSISecretData(poolName, req.Iscsi)
		if err != nil {
			return nil, err
		}
		createdSecretName = secName
		createdSecretNS = "democratic-csi"
		if m.fenceClient != nil {
			secUID, err := m.fenceClient.CreateManagedSecret(ctx, createdSecretNS, createdSecretName, poolName, secData)
			if err != nil {
				return nil, err
			}
			createdSecretUID = secUID
		}
		fsType := strings.TrimSpace(req.Iscsi.FsType)
		if fsType == "" {
			fsType = "ext4"
		}
		poolParams = map[string]string{
			"fsType":                        fsType,
			"existingConfigSecret":          createdSecretName,
			"existingConfigSecretNamespace": createdSecretNS,
		}
	case arkv1.StorageBackendKind_STORAGE_BACKEND_KIND_LOCAL_PATH:
		if req.LocalPath != nil && len(req.LocalPath.NodePathMap) > 0 {
			if _, err := ValidateAndNormalizeLocalPathEntries(req.LocalPath.NodePathMap); err != nil {
				return nil, err
			}
			localPathMap = req.LocalPath.NodePathMap
		}
	case arkv1.StorageBackendKind_STORAGE_BACKEND_KIND_LONGHORN:
		reps := uint32(1)
		if req.Longhorn != nil && req.Longhorn.NumberOfReplicas > 0 {
			reps = req.Longhorn.NumberOfReplicas
		} else if !m.isSingleNodeCluster() {
			reps = 3
		}
		poolParams = map[string]string{
			"numberOfReplicas": strconv.FormatUint(uint64(reps), 10),
		}
		if req.Longhorn != nil {
			poolParams["migratable"] = strconv.FormatBool(req.Longhorn.Migratable)
			if strings.TrimSpace(req.Longhorn.DiskSelector) != "" {
				poolParams["diskSelector"] = strings.TrimSpace(req.Longhorn.DiskSelector)
			}
		}
	case arkv1.StorageBackendKind_STORAGE_BACKEND_KIND_ROOK_CEPH:
		poolParams = map[string]string{
			"pool":          poolName,
			"imageFormat":   "2",
			"imageFeatures": "layering",
		}
	}

	cleanupSecret := func() {
		if createdSecretName != "" && createdSecretUID != "" && m.fenceClient != nil {
			_ = m.fenceClient.DeleteManagedSecretByUID(context.Background(), createdSecretNS, createdSecretName, poolName, createdSecretUID)
		}
	}

	fenceRef, err := m.runPreCreateFenceProtocolLocked(ctx, poolName)
	if err != nil {
		cleanupSecret()
		return nil, err
	}

	scBytes, err := RenderStorageClassYAML(
		poolName, spec.CSIDriver, spec.ID, req.ReclaimPolicy, "WaitForFirstConsumer",
		false, false, poolParams, mountOpts,
	)
	if err != nil {
		m.abortCreateFenceLocked(poolName, fenceRef)
		cleanupSecret()
		return nil, err
	}
	var hrBytes []byte
	if spec.ID != "local-path" {
		hrBytes, err = RenderHelmReleaseYAML(spec, true)
		if err != nil {
			m.abortCreateFenceLocked(poolName, fenceRef)
			cleanupSecret()
			return nil, err
		}
	}

	summary := fmt.Sprintf("Create storage pool %s (%s)", poolName, spec.ID)
	var preCommitEnabled bool
	ev, rev, _, err := m.engine.CommitWithLeaseCheck(
		ctx, actor, sourceIP, "system", "", summary,
		arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil,
		func(_ string, cur map[string][]byte, _ func(string) string) (*gitengine.LeaseCommitResult, error) {
			if _, tomb := cur[TombstoneGitPath(poolName)]; tomb {
				return nil, ErrPoolTombstoned
			}
			if _, draining := cur[DrainingPoolGitPath(poolName)]; draining {
				return nil, ErrPoolAlreadyExists
			}
			if _, exists := cur[PoolGitPath(poolName)]; exists {
				return nil, ErrPoolAlreadyExists
			}
			if m.fenceClient != nil {
				if err := m.fenceClient.VerifyPoolFence(ctx, poolName, fenceRef); err != nil {
					return nil, fmt.Errorf("%w: reservation fence lost (%v)", ErrAPIServerFencePropagation, err)
				}
			}
			ops := make([]gitengine.BundleOp, 0, 4)
			if len(localPathMap) > 0 {
				lpBytes, err := RenderLocalPathConfigYAMLPreserving(localPathMap, cur[LocalPathConfigGitPath])
				if err != nil {
					return nil, err
				}
				ops = append(ops, gitengine.BundleOp{Path: LocalPathConfigGitPath, Content: lpBytes})
			}
			ops = append(ops, gitengine.BundleOp{Path: PoolGitPath(poolName), Content: scBytes})
			if len(hrBytes) > 0 {
				ops = append(ops, gitengine.BundleOp{Path: BackendGitPath(spec.ID), Content: hrBytes})
			}
			preCommitEnabled = isBackendEnabledInFiles(cur, spec.ID)
			return &gitengine.LeaseCommitResult{
				Ops: ops,
				Actions: []*arkv1.ActionItem{{
					ActionType: arkv1.ActionType_ACTION_TYPE_CREATE_STORAGE_POOL,
					TargetKind: "StoragePool",
					TargetName: poolName,
					Summary:    summary,
				}},
			}, nil
		},
	)
	if err != nil {
		m.abortCreateFenceLocked(poolName, fenceRef)
		cleanupSecret()
		return nil, err
	}
	if spec.ID != "local-path" && !preCommitEnabled {
		m.UpdateBackendRuntimeState(spec.ID, arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_ACTIVATING, "Deploying HelmRelease", 0, 1)
	}
	if m.trace != nil {
		m.trace.OnCommitCreatePool(poolName, spec.ID)
	}
	if m.postCommit != nil && rev != nil {
		m.postCommit(ctx, rev.Id, []string{StorageInfraPrefix})
	}
	m.releaseCreateFenceIfLiveSCReadyLocked(ctx, poolName, fenceRef)

	resp, err := m.ListStorageBackends(ctx)
	if err != nil {
		return nil, err
	}
	var outPool *arkv1.StoragePool
	var outBackend *arkv1.StorageBackend
	for _, p := range resp.Pools {
		if p.Name == poolName {
			outPool = p
			break
		}
	}
	for _, b := range resp.Backends {
		if b.Id == spec.ID {
			outBackend = b
			break
		}
	}
	m.emitBackendEvent(arkv1.WatchEventType_WATCH_EVENT_TYPE_UPSERT, outBackend, outPool, "")
	return &arkv1.CreateStoragePoolResponse{
		Pool:    outPool,
		Backend: outBackend,
		Receipt: receiptFromCommit(ev, rev),
	}, nil
}

func (m *Manager) UpdateStoragePool(
	ctx context.Context,
	actor, sourceIP string,
	req *arkv1.UpdateStoragePoolRequest,
) (*arkv1.UpdateStoragePoolResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if req == nil || strings.TrimSpace(req.Name) == "" {
		return nil, fmt.Errorf("%w: pool name is required", ErrInvalidStorageArg)
	}
	poolName := strings.TrimSpace(req.Name)
	files, err := m.engine.CurrentTreeFiles()
	if err != nil {
		return nil, err
	}
	if _, tomb := files[TombstoneGitPath(poolName)]; tomb {
		return nil, fmt.Errorf("%w: pool %q is tombstoned", ErrPoolTombstoned, poolName)
	}
	if _, draining := files[DrainingPoolGitPath(poolName)]; draining {
		return nil, fmt.Errorf("%w: pool %q is draining", ErrPoolHasActivePVCs, poolName)
	}
	raw, exists := files[PoolGitPath(poolName)]
	if !exists {
		return nil, fmt.Errorf("%w: pool %q not found", ErrPoolNotFound, poolName)
	}
	parsed := parsePoolDoc(poolName, raw)
	if parsed.Draining {
		return nil, fmt.Errorf("%w: pool %q is draining", ErrPoolHasActivePVCs, poolName)
	}

	var nfsCfg *arkv1.NfsPoolConfig
	if req.Nfs != nil {
		if parsed.BackendID != "csi-driver-nfs" {
			return nil, fmt.Errorf("%w: nfs update requires NFS pool", ErrInvalidStorageArg)
		}
		nfsCfg, err = ValidateAndNormalizeNFSConfig(ctx, req.Nfs, m.clusterNodeIPs(), m.lookupIP)
		if err != nil {
			return nil, err
		}
	}
	if req.LocalPath != nil {
		if parsed.BackendID != "local-path" {
			return nil, fmt.Errorf("%w: local_path update requires local-path pool", ErrInvalidStorageArg)
		}
		if _, err := ValidateAndNormalizeLocalPathEntries(req.LocalPath.NodePathMap); err != nil {
			return nil, err
		}
	}
	if req.LocalPath == nil && req.Nfs == nil {
		return nil, fmt.Errorf("%w: no updatable fields supplied", ErrInvalidStorageArg)
	}

	summary := fmt.Sprintf("Update storage pool %s", poolName)
	ev, rev, _, err := m.engine.CommitWithLeaseCheck(
		ctx, actor, sourceIP, "system", "", summary,
		arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil,
		func(_ string, cur map[string][]byte, _ func(string) string) (*gitengine.LeaseCommitResult, error) {
			if _, tomb := cur[TombstoneGitPath(poolName)]; tomb {
				return nil, ErrPoolTombstoned
			}
			if _, draining := cur[DrainingPoolGitPath(poolName)]; draining {
				return nil, fmt.Errorf("%w: pool %q is draining", ErrPoolHasActivePVCs, poolName)
			}
			curRaw, exists := cur[PoolGitPath(poolName)]
			if !exists {
				return nil, ErrPoolNotFound
			}
			curParsed := parsePoolDoc(poolName, curRaw)
			if curParsed.Draining {
				return nil, ErrPoolHasActivePVCs
			}
			var ops []gitengine.BundleOp
			if req.LocalPath != nil {
				lpBytes, err := RenderLocalPathConfigYAMLPreserving(req.LocalPath.NodePathMap, cur[LocalPathConfigGitPath])
				if err != nil {
					return nil, err
				}
				ops = append(ops, gitengine.BundleOp{Path: LocalPathConfigGitPath, Content: lpBytes})
			}
			if nfsCfg != nil {
				scBytes, err := RenderStorageClassYAML(
					poolName, curParsed.Provisioner, curParsed.BackendID, curParsed.ReclaimPolicy, curParsed.BindingMode,
					curParsed.DefaultPool, false,
					map[string]string{"server": nfsCfg.Server, "share": nfsCfg.Share},
					nfsCfg.MountOptions,
				)
				if err != nil {
					return nil, err
				}
				ops = append(ops, gitengine.BundleOp{Path: PoolGitPath(poolName), Content: scBytes})
			}
			return &gitengine.LeaseCommitResult{
				Ops: ops,
				Actions: []*arkv1.ActionItem{{
					ActionType: arkv1.ActionType_ACTION_TYPE_UPDATE_STORAGE_POOL,
					TargetKind: "StoragePool",
					TargetName: poolName,
					Summary:    summary,
				}},
			}, nil
		},
	)
	if err != nil {
		return nil, err
	}
	if m.postCommit != nil && rev != nil {
		m.postCommit(ctx, rev.Id, []string{StorageInfraPrefix})
	}
	resp, err := m.ListStorageBackends(ctx)
	if err != nil {
		return nil, err
	}
	var outPool *arkv1.StoragePool
	var outBackend *arkv1.StorageBackend
	for _, p := range resp.Pools {
		if p.Name == poolName {
			outPool = p
			break
		}
	}
	for _, b := range resp.Backends {
		if b.Id == parsed.BackendID {
			outBackend = b
			break
		}
	}
	m.emitBackendEvent(arkv1.WatchEventType_WATCH_EVENT_TYPE_UPSERT, outBackend, outPool, "")
	return &arkv1.UpdateStoragePoolResponse{
		Pool:    outPool,
		Backend: outBackend,
		Receipt: receiptFromCommit(ev, rev),
	}, nil
}

func (m *Manager) DeleteStoragePool(
	ctx context.Context,
	actor, sourceIP string,
	req *arkv1.DeleteStoragePoolRequest,
) (*arkv1.DeleteStoragePoolResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if req == nil || strings.TrimSpace(req.Name) == "" {
		return nil, fmt.Errorf("%w: pool name is required", ErrInvalidStorageArg)
	}
	poolName := strings.TrimSpace(req.Name)
	if poolName == "local-path" {
		return nil, fmt.Errorf("%w: local-path cannot be deleted", ErrProtectedSystemPool)
	}
	files, err := m.engine.CurrentTreeFiles()
	if err != nil {
		return nil, err
	}
	if _, tomb := files[TombstoneGitPath(poolName)]; tomb {
		return nil, fmt.Errorf("%w: pool %q already tombstoned", ErrPoolTombstoned, poolName)
	}
	if _, draining := files[DrainingPoolGitPath(poolName)]; draining {
		return nil, fmt.Errorf("%w: pool %q is already draining", ErrPoolHasActivePVCs, poolName)
	}
	raw, exists := files[PoolGitPath(poolName)]
	if !exists {
		return nil, fmt.Errorf("%w: pool %q not found", ErrPoolNotFound, poolName)
	}
	parsed := parsePoolDoc(poolName, raw)
	if parsed.DefaultPool {
		return nil, fmt.Errorf("%w: switch default pool before deleting %q", ErrCannotDeleteDefaultPool, poolName)
	}
	for _, c := range parseAllClaimsFromFiles(files) {
		if c.PoolName == poolName {
			return nil, fmt.Errorf("%w: pool %q still owns HCI disk claim %s", ErrBackendHasClaimedDisks, poolName, c.StableID)
		}
	}
	if parsed.BackendID == "rook-ceph" {
		if _, hasCluster := files[RookCephClusterGitPath]; hasCluster {
			return nil, fmt.Errorf("%w: CephCluster still active for pool %q", ErrBackendHasClaimedDisks, poolName)
		}
	}
	if m.fenceClient == nil {
		return nil, fmt.Errorf("%w: Kubernetes fence client unavailable", ErrPoolQuiescenceUnsupported)
	}
	liveExists, liveSC, liveErr := m.fenceClient.LiveStorageClassExists(ctx, poolName)
	initialLiveSC, err := verifyLiveStorageClassForDelete(poolName, parsed, liveExists, liveSC, liveErr, "")
	if err != nil {
		return nil, err
	}
	pvcs, err := m.fenceClient.UncachedListPVCs(ctx)
	if err != nil {
		return nil, err
	}
	if countPVCsForPool(pvcs, poolName) > 0 {
		return nil, fmt.Errorf("%w: pool %q still has bound/pending/terminating PVCs", ErrPoolHasActivePVCs, poolName)
	}
	baseline, err := m.fenceClient.VerifyQuiescenceScopeAndCaptureBaseline(ctx)
	if err != nil {
		return nil, err
	}

	var drainRevID string
	var committedDrainingSC []byte
	if _, rev, _, err := m.engine.CommitWithLeaseCheck(
		ctx, actor, sourceIP, "system", "", fmt.Sprintf("Drain storage pool %s", poolName),
		arkv1.ActivityStatus_ACTIVITY_STATUS_RECONCILING, "", nil, nil,
		func(_ string, cur map[string][]byte, _ func(string) string) (*gitengine.LeaseCommitResult, error) {
			if _, tomb := cur[TombstoneGitPath(poolName)]; tomb {
				return nil, fmt.Errorf("%w: pool %q already tombstoned", ErrPoolTombstoned, poolName)
			}
			if _, draining := cur[DrainingPoolGitPath(poolName)]; draining {
				return nil, fmt.Errorf("%w: pool %q is already draining", ErrPoolHasActivePVCs, poolName)
			}
			curRaw, exists := cur[PoolGitPath(poolName)]
			if !exists {
				return nil, fmt.Errorf("%w: pool %q not found", ErrPoolNotFound, poolName)
			}
			curParsed := parsePoolDoc(poolName, curRaw)
			if curParsed.DefaultPool {
				return nil, fmt.Errorf("%w: switch default pool before deleting %q", ErrCannotDeleteDefaultPool, poolName)
			}
			if curParsed.Draining {
				return nil, fmt.Errorf("%w: pool %q is already draining", ErrPoolHasActivePVCs, poolName)
			}
			leaseLiveExists, leaseLiveSC, leaseLiveErr := m.fenceClient.LiveStorageClassExists(ctx, poolName)
			if _, vErr := verifyLiveStorageClassForDelete(poolName, curParsed, leaseLiveExists, leaseLiveSC, leaseLiveErr, initialLiveSC.UID); vErr != nil {
				return nil, vErr
			}
			for _, c := range parseAllClaimsFromFiles(cur) {
				if c.PoolName == poolName {
					return nil, fmt.Errorf("%w: pool %q still owns HCI disk claim %s", ErrBackendHasClaimedDisks, poolName, c.StableID)
				}
			}
			if curParsed.BackendID == "rook-ceph" {
				if _, hasCluster := cur[RookCephClusterGitPath]; hasCluster {
					return nil, fmt.Errorf("%w: CephCluster still active for pool %q", ErrBackendHasClaimedDisks, poolName)
				}
			}
			drainingSC, rErr := RenderStorageClassYAML(
				poolName, curParsed.Provisioner, curParsed.BackendID, curParsed.ReclaimPolicy, curParsed.BindingMode,
				false, true, curParsed.Parameters, curParsed.MountOptions,
			)
			if rErr != nil {
				return nil, rErr
			}
			parsed = curParsed
			committedDrainingSC = append([]byte(nil), drainingSC...)
			// WHY: Flux kustomize-controller v1.5.1 WaitForSet hangs on classStage when ssa:Ignore meets a deleted StorageClass, so draining manifests live outside ./storage/infra.
			return &gitengine.LeaseCommitResult{
				Ops: []gitengine.BundleOp{
					{Path: PoolGitPath(poolName), Delete: true},
					{Path: DrainingPoolGitPath(poolName), Content: drainingSC},
				},
			}, nil
		},
	); err != nil {
		return nil, err
	} else if rev != nil {
		drainRevID = rev.Id
		if m.postCommit != nil {
			m.postCommit(ctx, rev.Id, []string{StorageInfraPrefix})
		}
	}
	if m.trace != nil {
		m.trace.OnBeginDrainPool(poolName)
	}

	var tombFenceRef PoolFenceRef
	abortAndWrap := func(origErr error) error {
		abortErr := m.abortDrainPoolLocked(actor, sourceIP, poolName, committedDrainingSC, tombFenceRef)
		if abortErr == nil {
			return origErr
		}
		if errors.Is(origErr, ErrPoolAlreadyExists) && errors.Is(abortErr, ErrPoolAlreadyExists) {
			return origErr
		}
		return errors.Join(origErr, abortErr)
	}

	cb := m.quiescenceCallbacks(poolName)
	tombFenceRef, err = activateAndVerifyPoolFenceWithBaseline(ctx, m.fenceClient, baseline, poolName, m.pollTimeout, true, m.instanceID, cb)
	if err != nil {
		return nil, abortAndWrap(err)
	}
	if mgr, ok := m.fenceClient.(HelmReleaseUninstallManager); ok {
		if err := m.waitForDrainPoolFluxConvergenceLocked(ctx, mgr, poolName, drainRevID, committedDrainingSC); err != nil {
			return nil, abortAndWrap(err)
		}
		if tombFenceRef.HasPolicyUID() {
			if err := m.fenceClient.VerifyPoolFence(ctx, poolName, tombFenceRef); err != nil {
				return nil, abortAndWrap(fmt.Errorf("%w: fence lost while waiting for Flux convergence (%v)", ErrAPIServerFencePropagation, err))
			}
		}
	}

	preDeleteExists, curLiveSC, preDeleteErr := m.fenceClient.LiveStorageClassExists(ctx, poolName)
	verifiedLiveSC, err := verifyLiveStorageClassForDelete(poolName, parsed, preDeleteExists, curLiveSC, preDeleteErr, initialLiveSC.UID)
	if err != nil {
		return nil, abortAndWrap(err)
	}
	if curFiles, fErr := m.engine.CurrentTreeFiles(); fErr != nil {
		return nil, abortAndWrap(fErr)
	} else if cErr := checkDrainPathsUnchanged(poolName, curFiles, committedDrainingSC); cErr != nil {
		return nil, abortAndWrap(cErr)
	}
	if err := m.fenceClient.DeleteLiveStorageClass(ctx, poolName, verifiedLiveSC.UID, verifiedLiveSC.ResourceVersion); err != nil {
		return nil, abortAndWrap(err)
	}
	if m.trace != nil {
		m.trace.OnFenceLiveSC(poolName)
	}

	pvcs, err = m.fenceClient.UncachedListPVCs(ctx)
	if err != nil {
		return nil, abortAndWrap(err)
	}
	if countPVCsForPool(pvcs, poolName) > 0 {
		return nil, abortAndWrap(fmt.Errorf("%w: external PVC admitted before fence quiescence on %q", ErrPoolHasActivePVCs, poolName))
	}
	if m.trace != nil {
		m.trace.OnVerifyZeroPVCsForDelete(poolName)
	}

	tombYAML, err := RenderTombstoneYAML(poolName)
	if err != nil {
		return nil, abortAndWrap(err)
	}
	delSummary := fmt.Sprintf("Delete storage pool %s and record permanent tombstone", poolName)
	ev, rev, _, err := m.engine.CommitWithLeaseCheck(
		ctx, actor, sourceIP, "system", "", delSummary,
		arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil,
		func(_ string, cur map[string][]byte, _ func(string) string) (*gitengine.LeaseCommitResult, error) {
			if _, tomb := cur[TombstoneGitPath(poolName)]; tomb {
				return nil, ErrPoolTombstoned
			}
			if _, activeExists := cur[PoolGitPath(poolName)]; activeExists {
				return nil, fmt.Errorf("%w: active pool manifest %s reappeared during delete of %q", ErrPoolAlreadyExists, PoolGitPath(poolName), poolName)
			}
			curRaw, drainingExists := cur[DrainingPoolGitPath(poolName)]
			if !drainingExists {
				return nil, ErrPoolNotFound
			}
			if len(committedDrainingSC) == 0 || !bytes.Equal(curRaw, committedDrainingSC) {
				return nil, fmt.Errorf("%w: draining manifest for pool %q changed concurrently during delete", ErrPoolAlreadyExists, poolName)
			}
			curParsed := parsePoolDoc(poolName, curRaw)
			if curParsed.DefaultPool {
				return nil, ErrCannotDeleteDefaultPool
			}
			if !curParsed.Draining {
				return nil, fmt.Errorf("%w: pool %q is no longer draining", ErrPoolHasActivePVCs, poolName)
			}
			if tombFenceRef.HasPolicyUID() {
				if err := m.fenceClient.VerifyPoolFence(ctx, poolName, tombFenceRef); err != nil {
					return nil, fmt.Errorf("%w: tombstone fence lost (%v)", ErrAPIServerFencePropagation, err)
				}
			}
			for _, c := range parseAllClaimsFromFiles(cur) {
				if c.PoolName == poolName {
					return nil, ErrBackendHasClaimedDisks
				}
			}
			if curParsed.BackendID == "rook-ceph" {
				if _, hasCluster := cur[RookCephClusterGitPath]; hasCluster {
					return nil, fmt.Errorf("%w: CephCluster still active for pool %q", ErrBackendHasClaimedDisks, poolName)
				}
			}
			return &gitengine.LeaseCommitResult{
				Ops: []gitengine.BundleOp{
					{Path: DrainingPoolGitPath(poolName), Delete: true},
					{Path: TombstoneGitPath(poolName), Content: tombYAML},
				},
				Actions: []*arkv1.ActionItem{{
					ActionType: arkv1.ActionType_ACTION_TYPE_DELETE_STORAGE_POOL,
					TargetKind: "StoragePool",
					TargetName: poolName,
					Summary:    delSummary,
				}},
			}, nil
		},
	)
	if err != nil {
		return nil, abortAndWrap(err)
	}
	if parsed.BackendID == "democratic-csi" {
		if secName := parsed.Parameters["existingConfigSecret"]; secName != "" {
			_ = m.fenceClient.DeleteCurrentPoolManagedSecret(ctx, "democratic-csi", secName, poolName)
		}
	}
	if m.trace != nil {
		m.trace.OnCommitDeletePool(poolName)
	}
	if m.postCommit != nil && rev != nil {
		m.postCommit(ctx, rev.Id, []string{StorageInfraPrefix})
	}
	m.emitBackendEvent(arkv1.WatchEventType_WATCH_EVENT_TYPE_DELETE, nil, nil, poolName)
	return &arkv1.DeleteStoragePoolResponse{Receipt: receiptFromCommit(ev, rev)}, nil
}

func (m *Manager) verifyPoolReadyForDefault(ctx context.Context, cur map[string][]byte, target parsedPoolDoc) error {
	if target.Draining {
		return fmt.Errorf("%w: pool %q is draining", ErrPoolHasActivePVCs, target.Name)
	}
	if m.fenceClient == nil {
		return fmt.Errorf("%w: Kubernetes fence client unavailable to verify pool readiness", ErrPoolQuiescenceUnsupported)
	}
	for _, p := range parseAllPoolsFromFiles(cur) {
		if p.Draining {
			return fmt.Errorf("%w: pool %q is currently draining", ErrPoolHasActivePVCs, p.Name)
		}
	}
	fences, err := m.fenceClient.ListPoolFences(ctx)
	if err != nil {
		return fmt.Errorf("%w: list active pool fences: %v", ErrPoolQuiescenceUnsupported, err)
	}
	for _, f := range fences {
		if f.PoolName == target.Name {
			return fmt.Errorf("%w: pool %q still has active admission fence", ErrBackendNotReady, target.Name)
		}
		if f.IsReserved {
			return fmt.Errorf("%w: unreleased create reservation fence exists for pool %q", ErrBackendNotReady, f.PoolName)
		}
		if _, tombInGit := cur[TombstoneGitPath(f.PoolName)]; !tombInGit {
			return fmt.Errorf("%w: active lifecycle fence exists for non-tombstoned pool %q", ErrBackendNotReady, f.PoolName)
		}
		if _, activeInGit := cur[PoolGitPath(f.PoolName)]; activeInGit {
			return fmt.Errorf("%w: active pool %q is currently fenced", ErrBackendNotReady, f.PoolName)
		}
	}
	exists, _, err := m.fenceClient.LiveStorageClassExists(ctx, target.Name)
	if err != nil {
		return err
	}
	if !exists {
		return fmt.Errorf("%w: live StorageClass %q does not exist yet", ErrBackendNotReady, target.Name)
	}
	m.invMu.RLock()
	rt := m.backendStates[target.BackendID]
	m.invMu.RUnlock()
	if rt.Status != arkv1.StorageBackendStatus_STORAGE_BACKEND_STATUS_READY {
		return fmt.Errorf("%w: backend %s is %s (must be READY)", ErrBackendNotReady, target.BackendID, rt.Status.String())
	}
	if !rt.DriverReady {
		return fmt.Errorf("%w: backend %s CSI driver pods are not ready for default pool", ErrBackendNotReady, target.BackendID)
	}
	switch target.BackendID {
	case "longhorn":
		hasReadyDisk := false
		for _, c := range parseAllClaimsFromFiles(cur) {
			if c.Target == arkv1.HciProvisionTarget_HCI_PROVISION_TARGET_LONGHORN && c.ClaimPhase == arkv1.DiskClaimPhase_DISK_CLAIM_PHASE_READY {
				hasReadyDisk = true
				break
			}
		}
		if !hasReadyDisk {
			return fmt.Errorf("%w: Longhorn requires at least one READY mounted disk before becoming default", ErrBackendNotReady)
		}
		if err := m.fenceClient.VerifyBackendWorkloadReady(ctx, "longhorn"); err != nil {
			return err
		}
	case "rook-ceph":
		if _, hasCluster := cur[RookCephClusterGitPath]; !hasCluster {
			return fmt.Errorf("%w: CephCluster/rook-ceph not configured in state.git", ErrBackendNotReady)
		}
		if err := m.fenceClient.VerifyBackendWorkloadReady(ctx, "rook-ceph"); err != nil {
			return err
		}
	}
	return nil
}

func (m *Manager) SetDefaultStoragePool(
	ctx context.Context,
	actor, sourceIP string,
	req *arkv1.SetDefaultStoragePoolRequest,
) (*arkv1.SetDefaultStoragePoolResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if req == nil || strings.TrimSpace(req.Name) == "" {
		return nil, fmt.Errorf("%w: pool name is required", ErrInvalidStorageArg)
	}
	poolName := strings.TrimSpace(req.Name)

	summary := fmt.Sprintf("Set default storage pool to %s", poolName)
	var demotedNames []string
	ev, rev, _, err := m.engine.CommitWithLeaseCheck(
		ctx, actor, sourceIP, "system", "", summary,
		arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil,
		func(_ string, cur map[string][]byte, _ func(string) string) (*gitengine.LeaseCommitResult, error) {
			demotedNames = nil
			if _, tomb := cur[TombstoneGitPath(poolName)]; tomb {
				return nil, fmt.Errorf("%w: pool %q is tombstoned", ErrPoolTombstoned, poolName)
			}
			if _, draining := cur[DrainingPoolGitPath(poolName)]; draining {
				return nil, fmt.Errorf("%w: pool %q is draining", ErrPoolHasActivePVCs, poolName)
			}
			raw, exists := cur[PoolGitPath(poolName)]
			if !exists {
				return nil, fmt.Errorf("%w: pool %q not found", ErrPoolNotFound, poolName)
			}
			target := parsePoolDoc(poolName, raw)
			if err := m.verifyPoolReadyForDefault(ctx, cur, target); err != nil {
				return nil, err
			}
			ops, demoted, err := buildDemoteDefaultPoolOps(cur, poolName)
			if err != nil {
				return nil, err
			}
			demotedNames = demoted
			promoteBytes, err := RenderStorageClassYAML(
				target.Name, target.Provisioner, target.BackendID, target.ReclaimPolicy, target.BindingMode,
				true, false, target.Parameters, target.MountOptions,
			)
			if err != nil {
				return nil, err
			}
			ops = append(ops, gitengine.BundleOp{Path: PoolGitPath(poolName), Content: promoteBytes})
			return &gitengine.LeaseCommitResult{
				Ops: ops,
				Actions: []*arkv1.ActionItem{{
					ActionType: arkv1.ActionType_ACTION_TYPE_SET_DEFAULT_STORAGE_POOL,
					TargetKind: "StoragePool",
					TargetName: poolName,
					Summary:    summary,
				}},
			}, nil
		},
	)
	if err != nil {
		return nil, err
	}
	if m.trace != nil {
		m.trace.OnSetDefaultPool(poolName)
	}
	if m.postCommit != nil && rev != nil {
		m.postCommit(ctx, rev.Id, []string{StorageInfraPrefix})
	}
	resp, err := m.ListStorageBackends(ctx)
	if err != nil {
		return nil, err
	}
	var outPool *arkv1.StoragePool
	for _, p := range resp.Pools {
		if p.Name == poolName {
			outPool = p
			break
		}
	}
	m.emitPoolDefaultSwitchEvents(resp.Pools, demotedNames, outPool)
	return &arkv1.SetDefaultStoragePoolResponse{
		DefaultPool: outPool,
		Receipt:     receiptFromCommit(ev, rev),
	}, nil
}

func (m *Manager) ListNodeDisks(_ context.Context, req *arkv1.ListNodeDisksRequest) (*arkv1.ListNodeDisksResponse, error) {
	nodeFilter := ""
	if req != nil {
		nodeFilter = strings.TrimSpace(req.NodeName)
	}
	var claims map[string]parsedClaimDoc
	if m.engine != nil {
		if files, err := m.engine.CurrentTreeFiles(); err == nil {
			claims = parseAllClaimsFromFiles(files)
		}
	}

	m.invMu.RLock()
	var out []*arkv1.NodeDisk
	for nodeName, list := range m.disksByNode {
		if nodeFilter != "" && nodeName != nodeFilter {
			continue
		}
		for _, d := range list {
			cloned := cloneNodeDisk(d)
			applyClaimToDisk(cloned, claims)
			out = append(out, cloned)
		}
	}
	m.invMu.RUnlock()

	sort.Slice(out, func(i, j int) bool {
		if out[i].NodeName != out[j].NodeName {
			return out[i].NodeName < out[j].NodeName
		}
		return out[i].DevPath < out[j].DevPath
	})
	return &arkv1.ListNodeDisksResponse{
		Disks:                      out,
		TalosInClusterApiAvailable: m.talosClient != nil && m.talosClient.Configured(),
		SingleNodeCluster:          m.isSingleNodeCluster(),
	}, nil
}

func (m *Manager) ReportNodeDisks(
	ctx context.Context,
	bearerToken, certSHA256 string,
	probePort int,
	req *arkv1.ReportNodeDisksRequest,
) (*arkv1.ReportNodeDisksResponse, error) {
	if req == nil || strings.TrimSpace(req.NodeName) == "" {
		return nil, fmt.Errorf("%w: node_name is required", ErrInvalidStorageArg)
	}
	if m.fenceClient == nil {
		return nil, fmt.Errorf("%w: TokenReview verifier unavailable", ErrPermissionDenied)
	}
	verified, err := m.fenceClient.VerifyProbeTokenAndPod(ctx, bearerToken, req.NodeName)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPermissionDenied, err)
	}
	if m.trace != nil {
		m.trace.OnReportNodeDisks(verified.NodeName, req.NodeName)
	}

	m.invMu.Lock()
	prevEp, hasPrevEp := m.probeEndpoints[req.NodeName]
	lastGen := m.lastGenByNode[req.NodeName]
	if hasPrevEp && prevEp.PodUID == verified.PodUID && req.ReportGeneration <= lastGen {
		m.invMu.Unlock()
		return &arkv1.ReportNodeDisksResponse{
			Accepted:           false,
			AcceptedGeneration: lastGen,
		}, nil
	}
	if probePort <= 0 {
		probePort = 8444
	}
	m.probeEndpoints[req.NodeName] = VerifiedProbeEndpoint{
		PodIP:      verified.PodIP,
		Port:       probePort,
		CertSHA256: strings.TrimSpace(certSHA256),
		PodUID:     verified.PodUID,
	}
	m.lastGenByNode[req.NodeName] = req.ReportGeneration

	normalized := sanitizeReportedDisks(req.NodeName, req.Disks, req.ObservedAt, req.ReportGeneration)
	m.disksByNode[req.NodeName] = normalized
	m.invMu.Unlock()

	if m.engine != nil {
		m.reconcileClaimsAgainstReport(ctx, req.NodeName, normalized)
	}
	for _, d := range normalized {
		m.emitDiskEvent(arkv1.WatchEventType_WATCH_EVENT_TYPE_UPSERT, d.NodeName, d.StableId, d)
	}
	return &arkv1.ReportNodeDisksResponse{
		Accepted:           true,
		AcceptedGeneration: req.ReportGeneration,
	}, nil
}

func backendSpecForHCITarget(target arkv1.HciProvisionTarget) (BackendSpec, bool) {
	switch target {
	case arkv1.HciProvisionTarget_HCI_PROVISION_TARGET_LOCAL_PATH:
		return BackendSpecByID("local-path")
	case arkv1.HciProvisionTarget_HCI_PROVISION_TARGET_LONGHORN:
		return BackendSpecByID("longhorn")
	case arkv1.HciProvisionTarget_HCI_PROVISION_TARGET_ROOK_CEPH:
		return BackendSpecByID("rook-ceph")
	default:
		return BackendSpec{}, false
	}
}

func buildHCIPoolStorageClassBytes(
	poolName string,
	target arkv1.HciProvisionTarget,
	targetBackend BackendSpec,
	singleNode, isDefault bool,
) ([]byte, error) {
	params := map[string]string{}
	if target == arkv1.HciProvisionTarget_HCI_PROVISION_TARGET_LONGHORN {
		reps := "1"
		if !singleNode {
			reps = "3"
		}
		params["numberOfReplicas"] = reps
	} else if target == arkv1.HciProvisionTarget_HCI_PROVISION_TARGET_ROOK_CEPH {
		params["pool"] = poolName
		params["imageFormat"] = "2"
		params["imageFeatures"] = "layering"
	}
	return RenderStorageClassYAML(
		poolName, targetBackend.CSIDriver, targetBackend.ID, "Delete", "WaitForFirstConsumer",
		isDefault, false, params, nil,
	)
}

func (m *Manager) validateProvisionPoolInTreeLocked(
	ctx context.Context,
	cur map[string][]byte,
	poolName string,
	targetBackend BackendSpec,
	claimKey string,
	setDefault bool,
	createdFence bool,
	fenceRef PoolFenceRef,
) (poolExists bool, existingPool parsedPoolDoc, err error) {
	if _, tomb := cur[TombstoneGitPath(poolName)]; tomb {
		return false, parsedPoolDoc{}, fmt.Errorf("%w: pool %q is permanently tombstoned", ErrPoolTombstoned, poolName)
	}
	if _, draining := cur[DrainingPoolGitPath(poolName)]; draining {
		return true, parsedPoolDoc{}, fmt.Errorf("%w: pool %q is draining", ErrPoolHasActivePVCs, poolName)
	}
	claims := parseAllClaimsFromFiles(cur)
	if _, already := claims[claimKey]; already {
		return false, parsedPoolDoc{}, fmt.Errorf("%w: disk already claimed", ErrDiskAlreadyClaimed)
	}
	raw, exists := cur[PoolGitPath(poolName)]
	if exists {
		if createdFence {
			return true, parsedPoolDoc{}, fmt.Errorf("%w: pool %q created concurrently", ErrPoolAlreadyExists, poolName)
		}
		parsed := parsePoolDoc(poolName, raw)
		if parsed.BackendID != targetBackend.ID {
			return true, parsed, fmt.Errorf("%w: pool %q belongs to backend %s, incompatible with %s", ErrInvalidStorageArg, poolName, parsed.BackendID, targetBackend.ID)
		}
		if parsed.Draining {
			return true, parsed, fmt.Errorf("%w: pool %q is draining", ErrPoolHasActivePVCs, poolName)
		}
		if setDefault {
			if err := m.verifyPoolReadyForDefault(ctx, cur, parsed); err != nil {
				return true, parsed, err
			}
		}
		return true, parsed, nil
	}
	if setDefault {
		return false, parsedPoolDoc{}, fmt.Errorf("%w: newly created pool %q cannot become default before backend and live StorageClass are ready", ErrBackendNotReady, poolName)
	}
	if createdFence && m.fenceClient != nil {
		if err := m.fenceClient.VerifyPoolFence(ctx, poolName, fenceRef); err != nil {
			return false, parsedPoolDoc{}, fmt.Errorf("%w: reservation fence lost (%v)", ErrAPIServerFencePropagation, err)
		}
	}
	return false, parsedPoolDoc{}, nil
}

func (m *Manager) nodeTalosVersion(nodeName string) string {
	if m == nil || m.store == nil {
		return ""
	}
	for _, n := range m.store.ListNodes() {
		if n != nil && n.Name == nodeName {
			return n.TalosVersion
		}
	}
	return ""
}

func (m *Manager) ProvisionNodeDisk(
	ctx context.Context,
	actor, sourceIP string,
	req *arkv1.ProvisionNodeDiskRequest,
) (*arkv1.ProvisionNodeDiskResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if req == nil || strings.TrimSpace(req.NodeName) == "" {
		return nil, fmt.Errorf("%w: node_name is required", ErrInvalidStorageArg)
	}
	nodeName := strings.TrimSpace(req.NodeName)
	poolName := strings.TrimSpace(req.PoolName)
	if err := ValidatePoolName(poolName); err != nil {
		return nil, err
	}
	targetBackend, ok := backendSpecForHCITarget(req.Target)
	if !ok {
		return nil, fmt.Errorf("%w: unsupported target %v", ErrInvalidStorageArg, req.Target)
	}
	if err := diskprobe.ValidateHardwareStableID(req.StableId); err != nil {
		return nil, err
	}
	if req.ExpectedSizeBytes == 0 {
		return nil, fmt.Errorf("%w: expected_size_bytes must be > 0", ErrInvalidStorageArg)
	}

	files, err := m.engine.CurrentTreeFiles()
	if err != nil {
		return nil, err
	}
	if _, tomb := files[TombstoneGitPath(poolName)]; tomb {
		return nil, fmt.Errorf("%w: pool %q is permanently tombstoned", ErrPoolTombstoned, poolName)
	}
	if _, draining := files[DrainingPoolGitPath(poolName)]; draining {
		return nil, fmt.Errorf("%w: pool %q is draining", ErrPoolHasActivePVCs, poolName)
	}
	claims := parseAllClaimsFromFiles(files)
	claimKey := nodeName + "::" + strings.TrimSpace(req.StableId)
	if _, already := claims[claimKey]; already {
		return nil, fmt.Errorf("%w: disk %s on %s is already claimed", ErrDiskAlreadyClaimed, req.StableId, nodeName)
	}

	if poolRaw, poolExistsPre := files[PoolGitPath(poolName)]; poolExistsPre {
		prePool := parsePoolDoc(poolName, poolRaw)
		if prePool.BackendID != targetBackend.ID {
			return nil, fmt.Errorf("%w: pool %q belongs to backend %s, incompatible with %s", ErrInvalidStorageArg, poolName, prePool.BackendID, targetBackend.ID)
		}
		if prePool.Draining {
			return nil, fmt.Errorf("%w: pool %q is draining", ErrPoolHasActivePVCs, poolName)
		}
		if req.SetDefault {
			if err := m.verifyPoolReadyForDefault(ctx, files, prePool); err != nil {
				return nil, err
			}
		}
	} else if req.SetDefault {
		return nil, fmt.Errorf("%w: newly created pool %q cannot become default before backend and live StorageClass are ready", ErrBackendNotReady, poolName)
	}

	liveDisk, liveList, err := m.liveVerifyFreeDisk(ctx, nodeName, req.StableId, req.ExpectedSizeBytes)
	if err != nil {
		return nil, err
	}
	baseline := captureDiskIdentityBaseline(liveDisk)
	isTalosTarget := req.Target == arkv1.HciProvisionTarget_HCI_PROVISION_TARGET_LOCAL_PATH ||
		req.Target == arkv1.HciProvisionTarget_HCI_PROVISION_TARGET_LONGHORN
	if isTalosTarget {
		if err := ValidateTalosSelectorUniqueness(liveDisk, liveList); err != nil {
			return nil, err
		}
	}

	_, poolExists := files[PoolGitPath(poolName)]
	createdFence := false
	var fenceRef PoolFenceRef
	if !poolExists {
		fenceRef, err = m.runPreCreateFenceProtocolLocked(ctx, poolName)
		if err != nil {
			return nil, err
		}
		createdFence = true
		postFenceDisk, postFenceList, lErr := m.liveVerifyFreeDisk(ctx, nodeName, baseline.StableID, baseline.SizeBytes)
		if lErr != nil {
			m.abortCreateFenceLocked(poolName, fenceRef)
			return nil, lErr
		}
		if mErr := baseline.matches(postFenceDisk); mErr != nil {
			m.abortCreateFenceLocked(poolName, fenceRef)
			return nil, mErr
		}
		if isTalosTarget {
			if uErr := ValidateTalosSelectorUniqueness(postFenceDisk, postFenceList); uErr != nil {
				m.abortCreateFenceLocked(poolName, fenceRef)
				return nil, uErr
			}
		}
	}

	var talosPatchApplied bool
	var guidedYAML, guidedCmd string
	claimPhase := arkv1.DiskClaimPhase_DISK_CLAIM_PHASE_PROVISIONING
	mountPath := ""
	uvSupported := IsTalosUserVolumeSupported(m.nodeTalosVersion(nodeName))
	autoTalos := isTalosTarget && uvSupported && m.talosClient != nil && m.talosClient.Configured()

	if isTalosTarget && !autoTalos {
		claimPhase = arkv1.DiskClaimPhase_DISK_CLAIM_PHASE_AWAITING_TALOS_MOUNT
	}

	summary := fmt.Sprintf("Provision HCI disk %s on %s for %s (%s)", liveDisk.DevPath, nodeName, poolName, req.Target.String())
	var ev *arkv1.ActivityEvent
	var rev *arkv1.RevisionRef
	var demotedNames []string

	if autoTalos {
		ev, rev, _, err = m.engine.CommitWithLeaseCheck(
			ctx, actor, sourceIP, "system", "", summary+" (reserve claim)",
			arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil,
			func(_ string, cur map[string][]byte, _ func(string) string) (*gitengine.LeaseCommitResult, error) {
				if _, _, vErr := m.validateProvisionPoolInTreeLocked(ctx, cur, poolName, targetBackend, claimKey, req.SetDefault, createdFence, fenceRef); vErr != nil {
					return nil, vErr
				}
				freshDisk, freshList, lErr := m.liveVerifyFreeDisk(ctx, nodeName, baseline.StableID, baseline.SizeBytes)
				if lErr != nil {
					return nil, lErr
				}
				if mErr := baseline.matches(freshDisk); mErr != nil {
					return nil, mErr
				}
				if uErr := ValidateTalosSelectorUniqueness(freshDisk, freshList); uErr != nil {
					return nil, uErr
				}
				yamlText, cmd, mp, rErr := RenderTalosUserVolumePatch(nodeName, baseline.StableID, baseline.SizeBytes, baseline.WWN, baseline.Serial)
				if rErr != nil {
					return nil, rErr
				}
				cBytes, cErr := RenderDiskClaimYAML(
					nodeName, baseline.StableID, baseline.WWN, baseline.Serial,
					baseline.SizeBytes, req.Target, poolName, mp, arkv1.DiskClaimPhase_DISK_CLAIM_PHASE_PROVISIONING,
				)
				if cErr != nil {
					return nil, cErr
				}
				guidedYAML = yamlText
				guidedCmd = cmd
				mountPath = mp
				return &gitengine.LeaseCommitResult{
					Ops: []gitengine.BundleOp{{Path: ClaimGitPath(nodeName, baseline.StableID), Content: cBytes}},
					Actions: []*arkv1.ActionItem{{
						ActionType: arkv1.ActionType_ACTION_TYPE_PROVISION_NODE_DISK,
						TargetKind: "NodeDisk",
						TargetName: nodeName + ":" + liveDisk.DevPath,
						Summary:    summary,
					}},
				}, nil
			},
		)
		if err != nil {
			if createdFence {
				m.abortCreateFenceLocked(poolName, fenceRef)
			}
			return nil, err
		}

		preApplyDisk, preApplyList, pErr := m.liveVerifyFreeDisk(ctx, nodeName, baseline.StableID, baseline.SizeBytes)
		if pErr == nil {
			pErr = baseline.matches(preApplyDisk)
		}
		if pErr == nil {
			pErr = ValidateTalosSelectorUniqueness(preApplyDisk, preApplyList)
		}
		if pErr != nil {
			m.rollbackUnappliedDiskClaimLocked(actor, sourceIP, nodeName, baseline.StableID, poolName, req.Target, mountPath)
			if createdFence {
				m.abortCreateFenceLocked(poolName, fenceRef)
			}
			return nil, pErr
		}

		if tErr := m.talosClient.ApplyConfigurationNoReboot(ctx, nodeName, guidedYAML); tErr != nil {
			if degBytes, dErr := RenderDiskClaimYAML(
				nodeName, baseline.StableID, baseline.WWN, baseline.Serial,
				baseline.SizeBytes, req.Target, poolName, mountPath, arkv1.DiskClaimPhase_DISK_CLAIM_PHASE_DEGRADED,
			); dErr == nil {
				_, _, _, _ = m.engine.CommitWithLeaseCheck(
					context.Background(), actor, sourceIP, "system", "",
					fmt.Sprintf("Mark disk claim %s degraded after Talos patch failure", baseline.StableID),
					arkv1.ActivityStatus_ACTIVITY_STATUS_DEGRADED, tErr.Error(), nil, nil,
					func(_ string, cur map[string][]byte, _ func(string) string) (*gitengine.LeaseCommitResult, error) {
						if _, ok := cur[ClaimGitPath(nodeName, baseline.StableID)]; !ok {
							return &gitengine.LeaseCommitResult{}, nil
						}
						return &gitengine.LeaseCommitResult{
							Ops: []gitengine.BundleOp{{Path: ClaimGitPath(nodeName, baseline.StableID), Content: degBytes}},
						}, nil
					},
				)
			}
			if createdFence {
				m.abortCreateFenceLocked(poolName, fenceRef)
			}
			return nil, fmt.Errorf("%w: %v", ErrTalosPatchFailed, tErr)
		}
		talosPatchApplied = true

		needPoolCommit := req.Target == arkv1.HciProvisionTarget_HCI_PROVISION_TARGET_LONGHORN || createdFence || req.SetDefault
		if needPoolCommit {
			ev2, rev2, _, cErr := m.engine.CommitWithLeaseCheck(
				ctx, actor, sourceIP, "system", "", summary,
				arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil,
				func(_ string, cur map[string][]byte, _ func(string) string) (*gitengine.LeaseCommitResult, error) {
					demotedNames = nil
					if _, tomb := cur[TombstoneGitPath(poolName)]; tomb {
						return nil, fmt.Errorf("%w: pool %q is permanently tombstoned", ErrPoolTombstoned, poolName)
					}
					if _, draining := cur[DrainingPoolGitPath(poolName)]; draining {
						return nil, fmt.Errorf("%w: pool %q is draining", ErrPoolHasActivePVCs, poolName)
					}
					var ops []gitengine.BundleOp
					if req.Target == arkv1.HciProvisionTarget_HCI_PROVISION_TARGET_LONGHORN {
						hrBytes, hrErr := RenderHelmReleaseYAML(targetBackend, true)
						if hrErr != nil {
							return nil, hrErr
						}
						ops = append(ops, gitengine.BundleOp{Path: BackendGitPath(targetBackend.ID), Content: hrBytes})
					}
					if raw, exists := cur[PoolGitPath(poolName)]; !exists {
						if createdFence && m.fenceClient != nil {
							if fErr := m.fenceClient.VerifyPoolFence(ctx, poolName, fenceRef); fErr != nil {
								return nil, fmt.Errorf("%w: reservation fence lost (%v)", ErrAPIServerFencePropagation, fErr)
							}
						}
						scBytes, scErr := buildHCIPoolStorageClassBytes(poolName, req.Target, targetBackend, m.isSingleNodeCluster(), false)
						if scErr != nil {
							return nil, scErr
						}
						ops = append(ops, gitengine.BundleOp{Path: PoolGitPath(poolName), Content: scBytes})
					} else {
						parsed := parsePoolDoc(poolName, raw)
						if parsed.BackendID != targetBackend.ID {
							return nil, fmt.Errorf("%w: pool %q belongs to backend %s, incompatible with %s", ErrInvalidStorageArg, poolName, parsed.BackendID, targetBackend.ID)
						}
						if parsed.Draining {
							return nil, fmt.Errorf("%w: pool %q is draining", ErrPoolHasActivePVCs, poolName)
						}
						if req.SetDefault {
							if vErr := m.verifyPoolReadyForDefault(ctx, cur, parsed); vErr != nil {
								return nil, vErr
							}
							demoteOps, demoted, dErr := buildDemoteDefaultPoolOps(cur, poolName)
							if dErr != nil {
								return nil, dErr
							}
							demotedNames = demoted
							ops = append(ops, demoteOps...)
							promoteBytes, pErr := RenderStorageClassYAML(
								parsed.Name, parsed.Provisioner, parsed.BackendID, parsed.ReclaimPolicy, parsed.BindingMode,
								true, false, parsed.Parameters, parsed.MountOptions,
							)
							if pErr != nil {
								return nil, pErr
							}
							ops = append(ops, gitengine.BundleOp{Path: PoolGitPath(poolName), Content: promoteBytes})
						}
					}
					return &gitengine.LeaseCommitResult{Ops: ops}, nil
				},
			)
			if cErr != nil {
				if createdFence {
					m.abortCreateFenceLocked(poolName, fenceRef)
				}
				return nil, cErr
			}
			if ev2 != nil {
				ev = ev2
			}
			if rev2 != nil {
				rev = rev2
			}
		}
	} else {
		ev, rev, _, err = m.engine.CommitWithLeaseCheck(
			ctx, actor, sourceIP, "system", "", summary,
			arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil,
			func(_ string, cur map[string][]byte, _ func(string) string) (*gitengine.LeaseCommitResult, error) {
				demotedNames = nil
				curPoolExists, curPool, vErr := m.validateProvisionPoolInTreeLocked(ctx, cur, poolName, targetBackend, claimKey, req.SetDefault, createdFence, fenceRef)
				if vErr != nil {
					return nil, vErr
				}
				freshDisk, freshList, lErr := m.liveVerifyFreeDisk(ctx, nodeName, baseline.StableID, baseline.SizeBytes)
				if lErr != nil {
					return nil, lErr
				}
				if mErr := baseline.matches(freshDisk); mErr != nil {
					return nil, mErr
				}
				if isTalosTarget {
					if uErr := ValidateTalosSelectorUniqueness(freshDisk, freshList); uErr != nil {
						return nil, uErr
					}
					var yamlText, cmd, mp string
					var rErr error
					if uvSupported {
						yamlText, cmd, mp, rErr = RenderTalosUserVolumePatch(nodeName, baseline.StableID, baseline.SizeBytes, baseline.WWN, baseline.Serial)
					} else {
						yamlText, cmd, mp, rErr = RenderTalosV19MachineDiskPatch(nodeName, baseline.StableID, baseline.SizeBytes)
					}
					if rErr != nil {
						return nil, rErr
					}
					guidedYAML = yamlText
					guidedCmd = cmd
					mountPath = mp
				}
				cBytes, cErr := RenderDiskClaimYAML(
					nodeName, baseline.StableID, baseline.WWN, baseline.Serial,
					baseline.SizeBytes, req.Target, poolName, mountPath, claimPhase,
				)
				if cErr != nil {
					return nil, cErr
				}
				var ops []gitengine.BundleOp
				switch req.Target {
				case arkv1.HciProvisionTarget_HCI_PROVISION_TARGET_LONGHORN:
					hrBytes, hrErr := RenderHelmReleaseYAML(targetBackend, true)
					if hrErr != nil {
						return nil, hrErr
					}
					ops = append(ops, gitengine.BundleOp{Path: BackendGitPath(targetBackend.ID), Content: hrBytes})
				case arkv1.HciProvisionTarget_HCI_PROVISION_TARGET_ROOK_CEPH:
					hrBytes, hrErr := RenderHelmReleaseYAML(targetBackend, true)
					if hrErr != nil {
						return nil, hrErr
					}
					ops = append(ops, gitengine.BundleOp{Path: BackendGitPath(targetBackend.ID), Content: hrBytes})

					cephDevs := parseRookCephDevicesFromFiles(cur)
					cephDevs[nodeName] = appendUniqueString(cephDevs[nodeName], baseline.StableID)
					singleNode := m.isSingleNodeCluster()
					clusterBytes, cErr := RenderRookCephClusterYAML(cephDevs, singleNode)
					if cErr != nil {
						return nil, cErr
					}
					ops = append(ops, gitengine.BundleOp{Path: RookCephClusterGitPath, Content: clusterBytes})

					poolCRBytes, pErr := RenderRookCephBlockPoolYAML(poolName, singleNode)
					if pErr != nil {
						return nil, pErr
					}
					ops = append(ops, gitengine.BundleOp{Path: "storage/clusters/rook-ceph-pool-" + poolName + ".yaml", Content: poolCRBytes})
				}
				ops = append(ops, gitengine.BundleOp{Path: ClaimGitPath(nodeName, baseline.StableID), Content: cBytes})
				if !curPoolExists {
					scBytes, scErr := buildHCIPoolStorageClassBytes(poolName, req.Target, targetBackend, m.isSingleNodeCluster(), false)
					if scErr != nil {
						return nil, scErr
					}
					ops = append(ops, gitengine.BundleOp{Path: PoolGitPath(poolName), Content: scBytes})
				} else if req.SetDefault {
					demoteOps, demoted, dErr := buildDemoteDefaultPoolOps(cur, poolName)
					if dErr != nil {
						return nil, dErr
					}
					demotedNames = demoted
					ops = append(ops, demoteOps...)
					promoteBytes, pErr := RenderStorageClassYAML(
						curPool.Name, curPool.Provisioner, curPool.BackendID, curPool.ReclaimPolicy, curPool.BindingMode,
						true, false, curPool.Parameters, curPool.MountOptions,
					)
					if pErr != nil {
						return nil, pErr
					}
					ops = append(ops, gitengine.BundleOp{Path: PoolGitPath(poolName), Content: promoteBytes})
				}
				return &gitengine.LeaseCommitResult{
					Ops: ops,
					Actions: []*arkv1.ActionItem{{
						ActionType: arkv1.ActionType_ACTION_TYPE_PROVISION_NODE_DISK,
						TargetKind: "NodeDisk",
						TargetName: nodeName + ":" + liveDisk.DevPath,
						Summary:    summary,
					}},
				}, nil
			},
		)
		if err != nil {
			if createdFence {
				m.abortCreateFenceLocked(poolName, fenceRef)
			}
			return nil, err
		}
	}

	if m.trace != nil {
		if req.Target == arkv1.HciProvisionTarget_HCI_PROVISION_TARGET_ROOK_CEPH {
			m.trace.OnProvisionDiskRookCeph(nodeName, liveDisk.StableId, poolName)
		} else if req.Target == arkv1.HciProvisionTarget_HCI_PROVISION_TARGET_LONGHORN {
			m.trace.OnProvisionDiskLonghorn(nodeName, liveDisk.StableId, poolName, talosPatchApplied)
		}
	}
	if m.postCommit != nil && rev != nil {
		m.postCommit(ctx, rev.Id, []string{StorageInfraPrefix, StorageClustersPrefix})
	}
	if createdFence {
		m.releaseCreateFenceIfLiveSCReadyLocked(ctx, poolName, fenceRef)
	}

	m.invMu.Lock()
	for _, d := range m.disksByNode[nodeName] {
		if d.StableId == liveDisk.StableId {
			d.ClaimedBy = poolName
			d.ClaimPhase = claimPhase
		}
	}
	m.invMu.Unlock()

	liveDisk.ClaimedBy = poolName
	liveDisk.ClaimPhase = claimPhase
	m.emitDiskEvent(arkv1.WatchEventType_WATCH_EVENT_TYPE_UPSERT, nodeName, liveDisk.StableId, liveDisk)

	respList, _ := m.ListStorageBackends(ctx)
	var outPool *arkv1.StoragePool
	var outBackend *arkv1.StorageBackend
	if respList != nil {
		for _, p := range respList.Pools {
			if p.Name == poolName {
				outPool = p
				break
			}
		}
		for _, b := range respList.Backends {
			if b.Id == targetBackend.ID {
				outBackend = b
				break
			}
		}
	}
	if respList != nil && req.SetDefault && outPool != nil {
		m.emitPoolDefaultSwitchEvents(respList.Pools, demotedNames, outPool)
	}
	return &arkv1.ProvisionNodeDiskResponse{
		Disk:                  liveDisk,
		Backend:               outBackend,
		Pool:                  outPool,
		TalosPatchApplied:     talosPatchApplied,
		GuidedTalosPatchYaml:  guidedYAML,
		GuidedTalosctlCommand: guidedCmd,
		Receipt:               receiptFromCommit(ev, rev),
	}, nil
}

func (m *Manager) rollbackUnappliedDiskClaimLocked(
	actor, sourceIP, nodeName, stableID, poolName string,
	target arkv1.HciProvisionTarget,
	mountPath string,
) {
	if m.engine == nil {
		return
	}
	claimPath := ClaimGitPath(nodeName, stableID)
	var rolledBack bool
	_, rev, _, err := m.engine.CommitWithLeaseCheck(
		context.Background(), actor, sourceIP, "system", "",
		fmt.Sprintf("Rollback unapplied disk claim %s", stableID),
		arkv1.ActivityStatus_ACTIVITY_STATUS_ROLLED_BACK, "pre-Talos live disk check failed", nil, nil,
		func(_ string, cur map[string][]byte, _ func(string) string) (*gitengine.LeaseCommitResult, error) {
			curClaim, ok := parseAllClaimsFromFiles(cur)[nodeName+"::"+stableID]
			if !ok {
				return &gitengine.LeaseCommitResult{}, nil
			}
			if curClaim.PoolName != poolName || curClaim.Target != target || curClaim.MountPath != mountPath ||
				curClaim.ClaimPhase == arkv1.DiskClaimPhase_DISK_CLAIM_PHASE_READY {
				return &gitengine.LeaseCommitResult{}, nil
			}
			rolledBack = true
			return &gitengine.LeaseCommitResult{
				Ops: []gitengine.BundleOp{{Path: claimPath, Delete: true}},
			}, nil
		},
	)
	if err == nil && rolledBack && m.postCommit != nil && rev != nil {
		m.postCommit(context.Background(), rev.Id, []string{StorageInfraPrefix})
	}
}

func (m *Manager) runPreCreateFenceProtocolLocked(ctx context.Context, poolName string) (PoolFenceRef, error) {
	if m.trace != nil {
		m.trace.OnBeginCreatePool(poolName)
	}
	cb := m.quiescenceCallbacks(poolName)
	fenceRef, err := ActivateAndVerifyPoolFenceQuiescence(ctx, m.fenceClient, poolName, m.pollTimeout, false, m.instanceID, cb)
	if err != nil {
		if fenceRef.HasPolicyUID() {
			m.abortCreateFenceLocked(poolName, fenceRef)
		}
		return PoolFenceRef{}, err
	}
	pvcs, err := m.fenceClient.UncachedListPVCs(ctx)
	if err != nil {
		m.abortCreateFenceLocked(poolName, fenceRef)
		return PoolFenceRef{}, err
	}
	if countPVCsForPool(pvcs, poolName) > 0 {
		m.abortCreateFenceLocked(poolName, fenceRef)
		return PoolFenceRef{}, fmt.Errorf("%w: orphan PVCs exist targeting %q", ErrPoolHasOrphanPVCs, poolName)
	}
	if m.trace != nil {
		m.trace.OnVerifyZeroOrphanPVCs(poolName)
	}
	return fenceRef, nil
}

func (m *Manager) abortCreateFenceLocked(poolName string, fenceRef PoolFenceRef) {
	if m.fenceClient != nil && fenceRef.HasPolicyUID() {
		_ = m.fenceClient.DeletePoolFenceIfUID(context.Background(), poolName, fenceRef)
	}
	if m.trace != nil {
		m.trace.OnAbortCreatePool(poolName)
	}
}

func (m *Manager) releaseCreateFenceIfLiveSCReadyLocked(ctx context.Context, poolName string, fenceRef PoolFenceRef) {
	if m.fenceClient == nil || !fenceRef.HasPolicyUID() {
		return
	}
	deadline := time.Now().Add(m.liveSCWaitLimit)
	for {
		exists, _, err := m.fenceClient.LiveStorageClassExists(ctx, poolName)
		if err == nil && exists {
			if delErr := m.fenceClient.DeletePoolFenceIfUID(ctx, poolName, fenceRef); delErr == nil && m.trace != nil {
				m.trace.OnReleaseCreateFence(poolName)
			}
			return
		}
		if time.Now().After(deadline) {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(50 * time.Millisecond):
		}
	}
}

func checkDrainPathsUnchanged(poolName string, cur map[string][]byte, expectedDrainingSC []byte) error {
	if _, tomb := cur[TombstoneGitPath(poolName)]; tomb {
		return fmt.Errorf("%w: pool %q already tombstoned", ErrPoolTombstoned, poolName)
	}
	if _, activeExists := cur[PoolGitPath(poolName)]; activeExists {
		return fmt.Errorf("%w: active pool manifest %s reappeared during drain of %q", ErrPoolAlreadyExists, PoolGitPath(poolName), poolName)
	}
	curRaw, drainingExists := cur[DrainingPoolGitPath(poolName)]
	if !drainingExists || len(expectedDrainingSC) == 0 || !bytes.Equal(curRaw, expectedDrainingSC) {
		return fmt.Errorf("%w: draining manifest for pool %q changed concurrently during drain", ErrPoolAlreadyExists, poolName)
	}
	return nil
}

func (m *Manager) waitForDrainPoolFluxConvergenceLocked(
	ctx context.Context,
	mgr HelmReleaseUninstallManager,
	poolName, drainRevID string,
	expectedDrainingSC []byte,
) error {
	if m.engine == nil {
		return fmt.Errorf("%w: git engine unavailable to verify drain convergence for %q", ErrAPIServerFencePropagation, poolName)
	}
	timeout := m.pollTimeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	pollInterval := 100 * time.Millisecond
	if timeout < 500*time.Millisecond {
		pollInterval = 10 * time.Millisecond
	}
	poolPath := PoolGitPath(poolName)
	deadline := time.Now().Add(timeout)
	lastNotify := time.Now()
	lastReason := "ark-storage-infra convergence not yet observed"

	for {
		if cur, cErr := m.engine.CurrentTreeFiles(); cErr == nil {
			if conflictErr := checkDrainPathsUnchanged(poolName, cur, expectedDrainingSC); conflictErr != nil {
				return conflictErr
			}
		}
		conv, rErr := mgr.ReadFluxStorageInfraConvergence(ctx)
		if rErr != nil {
			lastReason = fmt.Sprintf("read flux convergence: %v", rErr)
		} else if conv == nil || !conv.Ready || conv.Suspended || conv.Generation <= 0 || conv.ObservedGeneration != conv.Generation || conv.GitRevisionSHA == "" || conv.AppliedRevisionSHA == "" {
			lastReason = "ark-storage-infra not ready or stale generation"
		} else {
			pathConv, gErr := m.engine.IsPathDeletedAndConverged(poolPath, conv.GitRevisionSHA, conv.AppliedRevisionSHA, conv.AttemptedRevisionSHA)
			if gErr != nil {
				lastReason = fmt.Sprintf("check path deletion convergence: %v", gErr)
			} else if pathConv.Converged && pathConv.DeletedInGit {
				return nil
			} else {
				lastReason = fmt.Sprintf("applied=%s attempted=%s still precedes deletion of %s", conv.AppliedRevisionSHA, conv.AttemptedRevisionSHA, poolPath)
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%w: wait for ark-storage-infra to converge drain of %q: %s", ErrAPIServerFencePropagation, poolName, lastReason)
		}
		if m.postCommit != nil && drainRevID != "" && time.Since(lastNotify) >= 2*time.Second {
			m.postCommit(ctx, drainRevID, []string{StorageInfraPrefix})
			lastNotify = time.Now()
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("%w: wait for ark-storage-infra drain convergence canceled for %q: %v", ErrAPIServerFencePropagation, poolName, ctx.Err())
		case <-time.After(pollInterval):
		}
	}
}

func (m *Manager) abortDrainPoolLocked(actor, sourceIP, poolName string, expectedDrainingSC []byte, fenceRef PoolFenceRef) error {
	var rev *arkv1.RevisionRef
	var err error
	restored := false
	if m.engine != nil {
		_, rev, _, err = m.engine.CommitWithLeaseCheck(
			context.Background(), actor, sourceIP, "system", "",
			fmt.Sprintf("Abort drain and restore pool %s", poolName),
			arkv1.ActivityStatus_ACTIVITY_STATUS_DEGRADED, "drain aborted fail-closed", nil, nil,
			func(_ string, cur map[string][]byte, _ func(string) string) (*gitengine.LeaseCommitResult, error) {
				if _, tomb := cur[TombstoneGitPath(poolName)]; tomb {
					return nil, errAbortDrainNoOp
				}
				if _, activeExists := cur[PoolGitPath(poolName)]; activeExists {
					return nil, fmt.Errorf("%w: active pool manifest %s reappeared while aborting drain of %q", ErrPoolAlreadyExists, PoolGitPath(poolName), poolName)
				}
				curRaw, drainingExists := cur[DrainingPoolGitPath(poolName)]
				if !drainingExists || len(expectedDrainingSC) == 0 || !bytes.Equal(curRaw, expectedDrainingSC) {
					return nil, fmt.Errorf("%w: draining manifest for pool %q changed concurrently while aborting drain", ErrPoolAlreadyExists, poolName)
				}
				curParsed := parsePoolDoc(poolName, curRaw)
				if !curParsed.Draining {
					return nil, fmt.Errorf("%w: draining manifest for pool %q is no longer draining while aborting drain", ErrPoolAlreadyExists, poolName)
				}
				restoredSC, rErr := RenderStorageClassYAML(
					curParsed.Name, curParsed.Provisioner, curParsed.BackendID, curParsed.ReclaimPolicy, curParsed.BindingMode,
					false, false, curParsed.Parameters, curParsed.MountOptions,
				)
				if rErr != nil {
					return nil, rErr
				}
				return &gitengine.LeaseCommitResult{
					Ops: []gitengine.BundleOp{
						{Path: PoolGitPath(poolName), Content: restoredSC},
						{Path: DrainingPoolGitPath(poolName), Delete: true},
					},
				}, nil
			},
		)
		restored = err == nil && rev != nil
	}
	if !restored {
		if err != nil && !errors.Is(err, errAbortDrainNoOp) {
			return err
		}
		return nil
	}
	if m.fenceClient != nil && fenceRef.HasPolicyUID() {
		_ = m.fenceClient.DeletePoolFenceIfUID(context.Background(), poolName, fenceRef)
	}
	if m.postCommit != nil && rev != nil {
		m.postCommit(context.Background(), rev.Id, []string{StorageInfraPrefix})
	}
	if m.trace != nil {
		m.trace.OnAbortDrainPool(poolName)
	}
	return nil
}

type diskIdentityBaseline struct {
	StableID  string
	SizeBytes uint64
	WWN       string
	Serial    string
}

func captureDiskIdentityBaseline(d *arkv1.NodeDisk) diskIdentityBaseline {
	return diskIdentityBaseline{
		StableID:  strings.TrimSpace(d.StableId),
		SizeBytes: d.SizeBytes,
		WWN:       strings.TrimSpace(d.Wwn),
		Serial:    strings.TrimSpace(d.Serial),
	}
}

func (b diskIdentityBaseline) matches(d *arkv1.NodeDisk) error {
	if d == nil {
		return fmt.Errorf("%w: live disk disappeared", ErrDiskIdentityChanged)
	}
	if strings.TrimSpace(d.StableId) != b.StableID {
		return fmt.Errorf("%w: disk stable_id changed (%q != %q)", ErrDiskIdentityChanged, d.StableId, b.StableID)
	}
	if d.SizeBytes != b.SizeBytes {
		return fmt.Errorf("%w: disk size changed (%d != %d)", ErrDiskIdentityChanged, d.SizeBytes, b.SizeBytes)
	}
	if !strings.EqualFold(strings.TrimSpace(d.Wwn), b.WWN) {
		return fmt.Errorf("%w: disk WWN changed (%q != %q)", ErrDiskIdentityChanged, d.Wwn, b.WWN)
	}
	if !strings.EqualFold(strings.TrimSpace(d.Serial), b.Serial) {
		return fmt.Errorf("%w: disk serial changed (%q != %q)", ErrDiskIdentityChanged, d.Serial, b.Serial)
	}
	return nil
}

func (m *Manager) liveVerifyFreeDisk(ctx context.Context, nodeName, stableID string, expectedSize uint64) (*arkv1.NodeDisk, []*arkv1.NodeDisk, error) {
	m.invMu.RLock()
	ep, hasEp := m.probeEndpoints[nodeName]
	m.invMu.RUnlock()
	if !hasEp || m.probeClient == nil {
		return nil, nil, fmt.Errorf("%w: live probe for node %s unavailable", ErrDiskVerificationUnavailable, nodeName)
	}
	probeCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	liveList, err := m.probeClient.ProbeNodeDisks(probeCtx, nodeName, ep)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: live ProbeNodeDisks on %s failed: %v", ErrDiskVerificationUnavailable, nodeName, err)
	}

	var matched []*arkv1.NodeDisk
	for _, d := range liveList {
		if d != nil && d.StableId == stableID {
			matched = append(matched, d)
		}
	}
	if len(matched) != 1 {
		return nil, nil, fmt.Errorf("%w: expected 1 live disk with stable_id %s on %s, found %d", ErrDiskIdentityChanged, stableID, nodeName, len(matched))
	}
	disk := matched[0]
	if expectedSize == 0 || disk.SizeBytes != expectedSize {
		return nil, nil, fmt.Errorf("%w: disk size changed (%d != %d)", ErrDiskIdentityChanged, disk.SizeBytes, expectedSize)
	}
	if disk.Classification == arkv1.DiskClassification_DISK_CLASSIFICATION_OS_PROTECTED || len(liveList) <= 1 {
		return nil, nil, fmt.Errorf("%w: disk %s is OS-protected", ErrDiskOSProtected, disk.DevPath)
	}
	if disk.Classification != arkv1.DiskClassification_DISK_CLASSIFICATION_FREE_RAW ||
		disk.PartitionCount > 0 ||
		strings.TrimSpace(disk.Filesystem) != "" ||
		strings.TrimSpace(disk.Mountpoint) != "" {
		return nil, nil, fmt.Errorf("%w: disk %s is no longer FREE_RAW", ErrDiskAlreadyClaimed, disk.DevPath)
	}
	if err := diskprobe.ValidateHardwareStableID(disk.StableId); err != nil {
		return nil, nil, err
	}
	if wwn := strings.TrimSpace(disk.Wwn); wwn != "" {
		if !diskprobe.IsValidHardwareWWN(wwn) {
			return nil, nil, fmt.Errorf("%w: disk %s WWN %q is invalid", diskprobe.ErrDiskStableIDUnavailable, disk.DevPath, wwn)
		}
		wwnMatches := 0
		for _, d := range liveList {
			if d != nil && strings.EqualFold(strings.TrimSpace(d.Wwn), wwn) {
				wwnMatches++
			}
		}
		if wwnMatches != 1 {
			return nil, nil, fmt.Errorf("%w: WWN %q matched %d live disks on %s (must be 1)", diskprobe.ErrDiskStableIDUnavailable, wwn, wwnMatches, nodeName)
		}
	} else if ser := strings.TrimSpace(disk.Serial); ser != "" {
		serMatches := 0
		for _, d := range liveList {
			if d != nil && strings.EqualFold(strings.TrimSpace(d.Serial), ser) {
				serMatches++
			}
		}
		if serMatches != 1 {
			return nil, nil, fmt.Errorf("%w: serial %q matched %d live disks on %s (must be 1)", diskprobe.ErrDiskStableIDUnavailable, ser, serMatches, nodeName)
		}
	}
	return cloneNodeDisk(disk), liveList, nil
}

func (m *Manager) reconcileClaimsAgainstReport(ctx context.Context, nodeName string, reported []*arkv1.NodeDisk) {
	files, err := m.engine.CurrentTreeFiles()
	if err != nil {
		return
	}
	claims := parseAllClaimsFromFiles(files)
	byStable := make(map[string]*arkv1.NodeDisk, len(reported))
	for _, d := range reported {
		if d.StableId != "" {
			byStable[d.StableId] = d
		}
	}
	for _, c := range claims {
		if c.NodeName != nodeName {
			continue
		}
		liveDisk, present := byStable[c.StableID]
		identityMismatch := !present ||
			c.ExpectedSizeBytes == 0 ||
			liveDisk.SizeBytes != c.ExpectedSizeBytes ||
			(c.WWN != "" && !strings.EqualFold(strings.TrimSpace(liveDisk.Wwn), strings.TrimSpace(c.WWN))) ||
			(c.Serial != "" && !strings.EqualFold(strings.TrimSpace(liveDisk.Serial), strings.TrimSpace(c.Serial)))
		if identityMismatch {
			if c.ClaimPhase != arkv1.DiskClaimPhase_DISK_CLAIM_PHASE_DEGRADED {
				if degradedBytes, err := RenderDiskClaimYAML(
					c.NodeName, c.StableID, c.WWN, c.Serial, c.ExpectedSizeBytes,
					c.Target, c.PoolName, c.MountPath, arkv1.DiskClaimPhase_DISK_CLAIM_PHASE_DEGRADED,
				); err == nil {
					_, _, _, _ = m.engine.CommitWithLeaseCheck(
						ctx, "system", "127.0.0.1", "system", "",
						fmt.Sprintf("Mark disk claim %s degraded after hardware swap/loss", c.StableID),
						arkv1.ActivityStatus_ACTIVITY_STATUS_DEGRADED, "hardware identity mismatch", nil, nil,
						func(_ string, cur map[string][]byte, _ func(string) string) (*gitengine.LeaseCommitResult, error) {
							if _, exists := parseAllClaimsFromFiles(cur)[c.NodeName+"::"+c.StableID]; !exists {
								return &gitengine.LeaseCommitResult{}, nil
							}
							return &gitengine.LeaseCommitResult{
								Ops: []gitengine.BundleOp{{Path: ClaimGitPath(c.NodeName, c.StableID), Content: degradedBytes}},
							}, nil
						},
					)
				}
				if m.trace != nil {
					m.trace.OnDiskSwappedDegraded(c.NodeName, c.StableID)
				}
			}
			continue
		}
		awaitingMount := c.ClaimPhase == arkv1.DiskClaimPhase_DISK_CLAIM_PHASE_AWAITING_TALOS_MOUNT ||
			c.ClaimPhase == arkv1.DiskClaimPhase_DISK_CLAIM_PHASE_PROVISIONING
		if !awaitingMount ||
			c.Target == arkv1.HciProvisionTarget_HCI_PROVISION_TARGET_ROOK_CEPH ||
			!diskprobe.IsExactArkMountPath(c.MountPath) ||
			liveDisk.Classification != arkv1.DiskClassification_DISK_CLASSIFICATION_MOUNTED_ARK ||
			path.Clean(strings.TrimSpace(liveDisk.Mountpoint)) != path.Clean(strings.TrimSpace(c.MountPath)) {
			continue
		}

		readyBytes, err := RenderDiskClaimYAML(
			c.NodeName, c.StableID, c.WWN, c.Serial, c.ExpectedSizeBytes,
			c.Target, c.PoolName, c.MountPath, arkv1.DiskClaimPhase_DISK_CLAIM_PHASE_READY,
		)
		if err != nil {
			continue
		}
		var promoted bool
		_, rev, _, cErr := m.engine.CommitWithLeaseCheck(
			ctx, "system", "127.0.0.1", "system", "",
			fmt.Sprintf("Promote disk claim %s to READY after Talos mount", c.StableID),
			arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil,
			func(_ string, cur map[string][]byte, _ func(string) string) (*gitengine.LeaseCommitResult, error) {
				curClaims := parseAllClaimsFromFiles(cur)
				curClaim, ok := curClaims[c.NodeName+"::"+c.StableID]
				if !ok || (curClaim.ClaimPhase != arkv1.DiskClaimPhase_DISK_CLAIM_PHASE_AWAITING_TALOS_MOUNT &&
					curClaim.ClaimPhase != arkv1.DiskClaimPhase_DISK_CLAIM_PHASE_PROVISIONING) {
					return &gitengine.LeaseCommitResult{}, nil
				}
				ops := []gitengine.BundleOp{
					{Path: ClaimGitPath(c.NodeName, c.StableID), Content: readyBytes},
				}
				switch c.Target {
				case arkv1.HciProvisionTarget_HCI_PROVISION_TARGET_LOCAL_PATH:
					lpEntries := appendNodePathToLocalPath(parseLocalPathMapFromFiles(cur), c.NodeName, c.MountPath)
					lpBytes, err := RenderLocalPathConfigYAMLPreserving(lpEntries, cur[LocalPathConfigGitPath])
					if err != nil {
						return nil, err
					}
					ops = append(ops, gitengine.BundleOp{Path: LocalPathConfigGitPath, Content: lpBytes})
				case arkv1.HciProvisionTarget_HCI_PROVISION_TARGET_LONGHORN:
					lhPaths := appendUniqueString(parseLonghornNodeDisksFromFiles(cur, c.NodeName), c.MountPath)
					lhBytes, err := RenderLonghornNodeYAML(c.NodeName, lhPaths)
					if err != nil {
						return nil, err
					}
					ops = append(ops, gitengine.BundleOp{Path: LonghornNodeGitPath(c.NodeName), Content: lhBytes})
				}
				promoted = true
				return &gitengine.LeaseCommitResult{Ops: ops}, nil
			},
		)
		if cErr == nil && promoted {
			if m.postCommit != nil && rev != nil {
				m.postCommit(ctx, rev.Id, []string{StorageInfraPrefix, StorageClustersPrefix})
			}
			if m.trace != nil {
				m.trace.OnDiskMountedReady(c.NodeName, c.StableID)
			}
		}
	}
}

func (m *Manager) quiescenceCallbacks(poolName string) QuiescenceCallbacks {
	return QuiescenceCallbacks{
		OnFencePartial: func() {
			if m.trace != nil {
				m.trace.OnFencePartial(poolName)
			}
		},
		OnAllEnforced: func() {
			if m.trace != nil {
				m.trace.OnAllEnforced(poolName)
			}
		},
		OnWaitTimerExpired: func() {
			if m.trace != nil {
				m.trace.OnWaitTimerExpired(poolName)
			}
		},
		OnInFlightZero: func() {
			if m.trace != nil {
				m.trace.OnInFlightZeroObserved(poolName)
			}
		},
		OnQuiesced: func() {
			if m.trace != nil {
				m.trace.OnQuiesced(poolName)
			}
		},
	}
}

func (m *Manager) clusterNodeIPs() []net.IP {
	if m.store == nil {
		return nil
	}
	return m.store.ListAllNodeInternalIPs()
}

func (m *Manager) isSingleNodeCluster() bool {
	if m.store != nil {
		return m.store.SingleNodeCluster()
	}
	return m.singleNode
}

func (m *Manager) emitBackendEvent(evType arkv1.WatchEventType, b *arkv1.StorageBackend, p *arkv1.StoragePool, deleted string) {
	m.invMu.RLock()
	fn := m.onBackendEvent
	m.invMu.RUnlock()
	if fn != nil {
		fn(evType, b, p, deleted)
	}
}

func (m *Manager) emitDiskEvent(evType arkv1.WatchEventType, nodeName, stableID string, d *arkv1.NodeDisk) {
	m.invMu.RLock()
	fn := m.onDiskEvent
	m.invMu.RUnlock()
	if fn != nil {
		fn(evType, nodeName, stableID, d)
	}
}

type HTTPMTLSProbeClient struct {
	caPool     *x509.CertPool
	clientCert tls.Certificate
}

func NewHTTPMTLSProbeClient(caPEM []byte, clientCert tls.Certificate) (*HTTPMTLSProbeClient, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("invalid CA PEM for probe mTLS client")
	}
	return &HTTPMTLSProbeClient{caPool: pool, clientCert: clientCert}, nil
}

func (c *HTTPMTLSProbeClient) ProbeNodeDisks(ctx context.Context, _ string, ep VerifiedProbeEndpoint) ([]*arkv1.NodeDisk, error) {
	if ep.PodIP == "" || ep.Port <= 0 {
		return nil, errors.New("probe endpoint address missing")
	}
	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		Certificates:       []tls.Certificate{c.clientCert},
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 || ep.CertSHA256 == "" {
				return errors.New("missing probe server certificate pin")
			}
			sum := sha256.Sum256(rawCerts[0])
			if !strings.EqualFold(hex.EncodeToString(sum[:]), ep.CertSHA256) {
				return errors.New("probe server cert SHA-256 mismatch")
			}
			return nil
		},
	}
	httpClient := &http.Client{
		Timeout:   3 * time.Second,
		Transport: &http.Transport{TLSClientConfig: tlsCfg},
	}
	baseURL := "https://" + net.JoinHostPort(ep.PodIP, strconv.Itoa(ep.Port))
	client := arkv1connect.NewNodeDiskProbeServiceClient(httpClient, baseURL)
	resp, err := client.ProbeNodeDisks(ctx, connect.NewRequest(&arkv1.ProbeNodeDisksRequest{}))
	if err != nil {
		return nil, err
	}
	return resp.Msg.Disks, nil
}

func parseAllPoolsFromFiles(files map[string][]byte) map[string]parsedPoolDoc {
	out := make(map[string]parsedPoolDoc)
	for p, raw := range files {
		if path.Dir(p) != "storage/infra/pools" || !strings.HasSuffix(p, ".yaml") {
			continue
		}
		name := strings.TrimSuffix(path.Base(p), ".yaml")
		if ValidatePoolName(name) != nil {
			continue
		}
		out[name] = parsePoolDoc(name, raw)
	}
	for p, raw := range files {
		if path.Dir(p) != "storage/draining" || !strings.HasSuffix(p, ".yaml") {
			continue
		}
		name := strings.TrimSuffix(path.Base(p), ".yaml")
		if ValidatePoolName(name) != nil {
			continue
		}
		doc := parsePoolDoc(name, raw)
		doc.Draining = true
		doc.DefaultPool = false
		out[name] = doc
	}
	return out
}

func parsePoolDoc(name string, raw []byte) parsedPoolDoc {
	var doc map[string]any
	_ = yaml.Unmarshal(raw, &doc)
	meta, _ := doc["metadata"].(map[string]any)
	anns, _ := meta["annotations"].(map[string]any)
	params := make(map[string]string)
	if rawParams, ok := doc["parameters"].(map[string]any); ok {
		for k, v := range rawParams {
			params[k] = fmt.Sprint(v)
		}
	}
	var mountOpts []string
	if rawOpts, ok := doc["mountOptions"].([]any); ok {
		for _, item := range rawOpts {
			mountOpts = append(mountOpts, fmt.Sprint(item))
		}
	}
	prov, _ := doc["provisioner"].(string)
	reclaim, _ := doc["reclaimPolicy"].(string)
	binding, _ := doc["volumeBindingMode"].(string)
	backendID, _ := anns[AnnotationStorageBackend].(string)
	if backendID == "" {
		backendID = inferBackendFromProvisioner(prov)
	}
	isDef := anns["storageclass.kubernetes.io/is-default-class"] == "true"
	draining := anns[AnnotationStorageDraining] == "true"
	return parsedPoolDoc{
		Name:          name,
		Provisioner:   prov,
		BackendID:     backendID,
		ReclaimPolicy: reclaim,
		BindingMode:   binding,
		DefaultPool:   isDef,
		Draining:      draining,
		Parameters:    params,
		MountOptions:  mountOpts,
	}
}

func inferBackendFromProvisioner(prov string) string {
	switch {
	case strings.Contains(prov, "nfs"):
		return "csi-driver-nfs"
	case strings.Contains(prov, "democratic-csi"):
		return "democratic-csi"
	case strings.Contains(prov, "longhorn"):
		return "longhorn"
	case strings.Contains(prov, "ceph"):
		return "rook-ceph"
	default:
		return "local-path"
	}
}

func isBackendEnabledInFiles(files map[string][]byte, id string) bool {
	raw, ok := files[BackendGitPath(id)]
	if !ok {
		return false
	}
	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return false
	}
	spec, _ := doc["spec"].(map[string]any)
	suspend, _ := spec["suspend"].(bool)
	return !suspend
}

func parseLocalPathMapFromFiles(files map[string][]byte) []*arkv1.LocalPathNodeEntry {
	raw, ok := files[LocalPathConfigGitPath]
	if !ok {
		return nil
	}
	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil
	}
	data, _ := doc["data"].(map[string]any)
	cfgJSON, _ := data["config.json"].(string)
	if strings.TrimSpace(cfgJSON) == "" {
		return nil
	}
	var parsed struct {
		NodePathMap []struct {
			Node  string   `json:"node"`
			Paths []string `json:"paths"`
		} `json:"nodePathMap"`
	}
	if err := json.Unmarshal([]byte(cfgJSON), &parsed); err != nil {
		return nil
	}
	out := make([]*arkv1.LocalPathNodeEntry, 0, len(parsed.NodePathMap))
	for _, entry := range parsed.NodePathMap {
		out = append(out, &arkv1.LocalPathNodeEntry{Node: entry.Node, Paths: entry.Paths})
	}
	return out
}

func parseAllClaimsFromFiles(files map[string][]byte) map[string]parsedClaimDoc {
	out := make(map[string]parsedClaimDoc)
	for p, raw := range files {
		if !strings.HasPrefix(p, "storage/infra/claims/") || !strings.HasSuffix(p, ".yaml") {
			continue
		}
		var doc map[string]any
		if err := yaml.Unmarshal(raw, &doc); err != nil {
			continue
		}
		data, _ := doc["data"].(map[string]any)
		node, _ := data["node_name"].(string)
		sid, _ := data["stable_id"].(string)
		if node == "" || sid == "" {
			continue
		}
		sz, _ := strconv.ParseUint(fmt.Sprint(data["expected_size_bytes"]), 10, 64)
		wwn, _ := data["wwn"].(string)
		serial, _ := data["serial"].(string)
		pool, _ := data["pool_name"].(string)
		mp, _ := data["mount_path"].(string)
		target := parseHciTarget(fmt.Sprint(data["target"]))
		phase := parseClaimPhase(fmt.Sprint(data["claim_phase"]))
		out[node+"::"+sid] = parsedClaimDoc{
			NodeName:          node,
			StableID:          sid,
			WWN:               wwn,
			Serial:            serial,
			ExpectedSizeBytes: sz,
			Target:            target,
			PoolName:          pool,
			MountPath:         mp,
			ClaimPhase:        phase,
		}
	}
	return out
}

func parseHciTarget(raw string) arkv1.HciProvisionTarget {
	if v, ok := arkv1.HciProvisionTarget_value[raw]; ok {
		return arkv1.HciProvisionTarget(v)
	}
	return arkv1.HciProvisionTarget_HCI_PROVISION_TARGET_UNSPECIFIED
}

func parseClaimPhase(raw string) arkv1.DiskClaimPhase {
	if v, ok := arkv1.DiskClaimPhase_value[raw]; ok {
		return arkv1.DiskClaimPhase(v)
	}
	return arkv1.DiskClaimPhase_DISK_CLAIM_PHASE_UNCLAIMED
}

func parseLonghornNodeDisksFromFiles(files map[string][]byte, nodeName string) []string {
	var out []string
	raw, ok := files[LonghornNodeGitPath(nodeName)]
	if !ok {
		return out
	}
	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return out
	}
	spec, _ := doc["spec"].(map[string]any)
	disks, _ := spec["disks"].(map[string]any)
	for _, rawCfg := range disks {
		cfg, _ := rawCfg.(map[string]any)
		if p, _ := cfg["path"].(string); strings.TrimSpace(p) != "" {
			out = appendUniqueString(out, strings.TrimSpace(p))
		}
	}
	sort.Strings(out)
	return out
}

func parseRookCephDevicesFromFiles(files map[string][]byte) map[string][]string {
	out := make(map[string][]string)
	raw, ok := files[RookCephClusterGitPath]
	if !ok {
		return out
	}
	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return out
	}
	spec, _ := doc["spec"].(map[string]any)
	storage, _ := spec["storage"].(map[string]any)
	nodes, _ := storage["nodes"].([]any)
	for _, nRaw := range nodes {
		nm, _ := nRaw.(map[string]any)
		nodeName, _ := nm["name"].(string)
		devs, _ := nm["devices"].([]any)
		for _, dRaw := range devs {
			dm, _ := dRaw.(map[string]any)
			if devName, _ := dm["name"].(string); devName != "" {
				out[nodeName] = appendUniqueString(out[nodeName], devName)
			}
		}
	}
	return out
}

func (m *Manager) emitPoolDefaultSwitchEvents(pools []*arkv1.StoragePool, demotedNames []string, promoted *arkv1.StoragePool) {
	if len(demotedNames) > 0 {
		byName := make(map[string]*arkv1.StoragePool, len(pools))
		for _, p := range pools {
			if p != nil {
				byName[p.Name] = p
			}
		}
		for _, name := range demotedNames {
			if p, ok := byName[name]; ok {
				m.emitBackendEvent(arkv1.WatchEventType_WATCH_EVENT_TYPE_UPSERT, nil, p, "")
			}
		}
	}
	if promoted != nil {
		m.emitBackendEvent(arkv1.WatchEventType_WATCH_EVENT_TYPE_UPSERT, nil, promoted, "")
	}
}

func buildDemoteDefaultPoolOps(files map[string][]byte, keepPool string) ([]gitengine.BundleOp, []string, error) {
	var ops []gitengine.BundleOp
	var demotedNames []string
	for _, p := range parseAllPoolsFromFiles(files) {
		if p.Name == keepPool || !p.DefaultPool || p.Draining {
			continue
		}
		scBytes, err := RenderStorageClassYAML(
			p.Name, p.Provisioner, p.BackendID, p.ReclaimPolicy, p.BindingMode,
			false, p.Draining, p.Parameters, p.MountOptions,
		)
		if err != nil {
			return nil, nil, err
		}
		ops = append(ops, gitengine.BundleOp{Path: PoolGitPath(p.Name), Content: scBytes})
		demotedNames = append(demotedNames, p.Name)
	}
	sort.Strings(demotedNames)
	return ops, demotedNames, nil
}

func appendNodePathToLocalPath(entries []*arkv1.LocalPathNodeEntry, nodeName, mountPath string) []*arkv1.LocalPathNodeEntry {
	found := false
	out := make([]*arkv1.LocalPathNodeEntry, 0, len(entries)+1)
	for _, e := range entries {
		cp := &arkv1.LocalPathNodeEntry{Node: e.Node, Paths: append([]string(nil), e.Paths...)}
		if cp.Node == nodeName {
			cp.Paths = appendUniqueString(cp.Paths, mountPath)
			found = true
		}
		out = append(out, cp)
	}
	if !found {
		out = append(out, &arkv1.LocalPathNodeEntry{Node: nodeName, Paths: []string{mountPath}})
	}
	return out
}

func appendUniqueString(list []string, val string) []string {
	for _, item := range list {
		if item == val {
			return list
		}
	}
	return append(list, val)
}

func countPVCsForPool(pvcs []PVCStatusSummary, poolName string) int {
	n := 0
	for _, pvc := range pvcs {
		if pvc.StorageClassName == poolName {
			n++
		}
	}
	return n
}

type liveSCLookupResult struct {
	exists bool
	sc     *StorageClassSummary
	err    error
}

func backendMatchesProvisioner(spec BackendSpec, provisioner string) bool {
	p := strings.TrimSpace(provisioner)
	if p == "" {
		return false
	}
	if spec.CSIDriver != "" && p == spec.CSIDriver {
		return true
	}
	return spec.ID == "rook-ceph" && p == "rook-ceph.cephfs.csi.ceph.com"
}

func parseAuthoritativeGitPool(raw []byte) (backendID, provisioner string, ok bool) {
	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return "", "", false
	}
	meta, _ := doc["metadata"].(map[string]any)
	anns, _ := meta["annotations"].(map[string]any)
	backendID = strings.TrimSpace(fmt.Sprint(anns[AnnotationStorageBackend]))
	if anns[AnnotationStorageBackend] == nil {
		backendID = ""
	}
	provisioner, _ = doc["provisioner"].(string)
	provisioner = strings.TrimSpace(provisioner)
	if backendID == "" && provisioner == "" {
		return "", "", false
	}
	return backendID, provisioner, true
}

func (m *Manager) findPVCClaimingBackend(
	ctx context.Context,
	pvcs []PVCStatusSummary,
	files map[string][]byte,
	spec BackendSpec,
	scCache map[string]liveSCLookupResult,
) (*PVCStatusSummary, error) {
	for i := range pvcs {
		pvc := &pvcs[i]
		if backendMatchesProvisioner(spec, pvc.Provisioner) {
			return pvc, nil
		}
		scName := strings.TrimSpace(pvc.StorageClassName)
		if scName == "" {
			continue
		}
		if scName == "local-path" && spec.ID == "local-path" {
			return pvc, nil
		}
		if raw, exists := files[PoolGitPath(scName)]; exists {
			if gitBackend, gitProv, ok := parseAuthoritativeGitPool(raw); ok {
				if gitBackend == spec.ID || backendMatchesProvisioner(spec, gitProv) {
					return pvc, nil
				}
				continue
			}
		}
		if raw, exists := files[DrainingPoolGitPath(scName)]; exists {
			if gitBackend, gitProv, ok := parseAuthoritativeGitPool(raw); ok {
				if gitBackend == spec.ID || backendMatchesProvisioner(spec, gitProv) {
					return pvc, nil
				}
				continue
			}
		}
		if m.fenceClient == nil {
			return nil, fmt.Errorf("verify live StorageClass %q for PVC %s/%s: cluster client unavailable", scName, pvc.Namespace, pvc.Name)
		}
		res, cached := scCache[scName]
		if !cached {
			exists, sc, err := m.fenceClient.LiveStorageClassExists(ctx, scName)
			res = liveSCLookupResult{exists: exists, sc: sc, err: err}
			scCache[scName] = res
		}
		if res.err != nil {
			return nil, fmt.Errorf("verify live StorageClass %q for PVC %s/%s: %w", scName, pvc.Namespace, pvc.Name, res.err)
		}
		if res.exists && res.sc != nil {
			if backendMatchesProvisioner(spec, res.sc.Provisioner) || strings.TrimSpace(res.sc.Annotations[AnnotationStorageBackend]) == spec.ID {
				return pvc, nil
			}
			if strings.TrimSpace(res.sc.Provisioner) == "" && strings.TrimSpace(res.sc.Annotations[AnnotationStorageBackend]) == "" {
				return nil, fmt.Errorf("live StorageClass %q for PVC %s/%s missing provisioner", scName, pvc.Namespace, pvc.Name)
			}
			continue
		}
		if pvc.Phase == corev1.ClaimBound || pvc.Phase == corev1.ClaimLost || pvc.Terminating {
			return nil, fmt.Errorf("cannot verify provisioner for active PVC %s/%s referencing missing StorageClass %q", pvc.Namespace, pvc.Name, scName)
		}
		if strings.Contains(scName, spec.ID) {
			return pvc, nil
		}
	}
	return nil, nil
}

func verifyLiveStorageClassForDelete(
	poolName string,
	parsed parsedPoolDoc,
	exists bool,
	liveSC *StorageClassSummary,
	err error,
	expectedUID types.UID,
) (*StorageClassSummary, error) {
	if err != nil {
		return nil, fmt.Errorf("verify live StorageClass %q before delete: %w", poolName, err)
	}
	if !exists || liveSC == nil {
		return nil, fmt.Errorf("%w: live StorageClass %q does not exist", ErrBackendNotReady, poolName)
	}
	if liveSC.Name != "" && liveSC.Name != poolName {
		return nil, fmt.Errorf("%w: live StorageClass name mismatch (%q != %q)", ErrBackendNotReady, liveSC.Name, poolName)
	}
	if liveSC.Default ||
		liveSC.Annotations["storageclass.kubernetes.io/is-default-class"] == "true" ||
		liveSC.Annotations["storageclass.beta.kubernetes.io/is-default-class"] == "true" {
		return nil, fmt.Errorf("%w: live StorageClass %q still marked default", ErrCannotDeleteDefaultPool, poolName)
	}
	if liveSC.Labels[LabelManagedByArk] != "true" {
		return nil, fmt.Errorf("%w: live StorageClass %q is not managed by ark", ErrBackendNotReady, poolName)
	}
	if _, protected := isFluxPruneDisabled(liveSC.Annotations); !protected {
		return nil, fmt.Errorf("%w: live StorageClass %q lacks %s=disabled", ErrBackendNotReady, poolName, AnnotationFluxPrune)
	}
	if parsed.Provisioner != "" && liveSC.Provisioner != parsed.Provisioner {
		return nil, fmt.Errorf("%w: live StorageClass %q provisioner mismatch (%q != %q)", ErrBackendNotReady, poolName, liveSC.Provisioner, parsed.Provisioner)
	}
	if parsed.BackendID != "" && strings.TrimSpace(liveSC.Annotations[AnnotationStorageBackend]) != parsed.BackendID {
		return nil, fmt.Errorf("%w: live StorageClass %q backend mismatch (%q != %q)", ErrBackendNotReady, poolName, liveSC.Annotations[AnnotationStorageBackend], parsed.BackendID)
	}
	if liveSC.UID == "" || strings.TrimSpace(liveSC.ResourceVersion) == "" {
		return nil, fmt.Errorf("%w: live StorageClass %q missing UID or resourceVersion", ErrBackendNotReady, poolName)
	}
	if expectedUID != "" && liveSC.UID != expectedUID {
		return nil, fmt.Errorf("%w: live StorageClass %q replaced during drain (%s != %s)", ErrAPIServerFencePropagation, poolName, liveSC.UID, expectedUID)
	}
	return liveSC, nil
}

func sanitizeReportedDisks(nodeName string, disks []*arkv1.NodeDisk, obsAt *timestamppb.Timestamp, gen uint64) []*arkv1.NodeDisk {
	raws := make([]diskprobe.RawDisk, 0, len(disks))
	var ts time.Time
	if obsAt != nil {
		ts = obsAt.AsTime()
	}
	for _, d := range disks {
		if d == nil {
			continue
		}
		var byIDs []string
		if d.StableId != "" {
			byIDs = []string{d.StableId}
		}
		reportedInUse := d.Classification == arkv1.DiskClassification_DISK_CLASSIFICATION_IN_USE
		incomplete := d.Classification == arkv1.DiskClassification_DISK_CLASSIFICATION_UNSPECIFIED ||
			(reportedInUse &&
				d.PartitionCount == 0 &&
				strings.TrimSpace(d.Filesystem) == "" &&
				strings.TrimSpace(d.Mountpoint) == "")
		hasHoldersOrLocked := reportedInUse ||
			(d.Classification != arkv1.DiskClassification_DISK_CLASSIFICATION_MOUNTED_ARK &&
				diskprobe.IsExactArkMountPath(strings.TrimSpace(d.Mountpoint)))
		raws = append(raws, diskprobe.RawDisk{
			NodeName:              nodeName,
			DevPath:               d.DevPath,
			ByIDLinks:             byIDs,
			WWN:                   d.Wwn,
			Serial:                d.Serial,
			Model:                 d.Model,
			SizeBytes:             d.SizeBytes,
			Rotational:            d.Rotational,
			Transport:             d.Transport,
			PartitionCount:        d.PartitionCount,
			Filesystem:            d.Filesystem,
			Mountpoint:            d.Mountpoint,
			BusPath:               d.BusPath,
			ReadOnly:              d.Classification == arkv1.DiskClassification_DISK_CLASSIFICATION_OS_PROTECTED && d.SizeBytes >= diskprobe.MinHCIDiskBytes && len(disks) > 1,
			BackingOS:             d.Classification == arkv1.DiskClassification_DISK_CLASSIFICATION_OS_PROTECTED,
			HasHolders:            hasHoldersOrLocked,
			HasProtectedPartLabel: false,
			ObservationIncomplete: incomplete,
			ObservedAt:            ts,
			ReportGeneration:      gen,
		})
	}
	return diskprobe.NormalizeAndClassifyDisks(raws)
}

func applyClaimToDisk(d *arkv1.NodeDisk, claims map[string]parsedClaimDoc) {
	if d == nil || d.StableId == "" {
		return
	}
	if c, ok := claims[d.NodeName+"::"+d.StableId]; ok {
		d.ClaimedBy = c.PoolName
		d.ClaimPhase = c.ClaimPhase
	}
}

func cloneNodeDisk(d *arkv1.NodeDisk) *arkv1.NodeDisk {
	if d == nil {
		return nil
	}
	return proto.Clone(d).(*arkv1.NodeDisk)
}

func receiptFromCommit(ev *arkv1.ActivityEvent, rev *arkv1.RevisionRef) *arkv1.MutationReceipt {
	var actID string
	var revID string
	if ev != nil {
		actID = ev.Id
	}
	if rev != nil {
		revID = rev.Id
	}
	return &arkv1.MutationReceipt{
		ActivityId: actID,
		Revision:   &arkv1.RevisionRef{Id: revID},
	}
}
