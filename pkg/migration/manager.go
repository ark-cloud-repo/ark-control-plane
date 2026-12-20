package migration

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ark-cloud-os/ark-control-plane/pkg/adapters"
	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	"github.com/ark-cloud-os/ark-control-plane/pkg/gitengine"
	"github.com/ark-cloud-os/ark-control-plane/pkg/images"
	"github.com/ark-cloud-os/ark-control-plane/pkg/plugins"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
	PluginID      = "warm-migrator"
	AuthSecretKey = "MIGRATOR_AUTH_TOKEN"
)

var (
	ErrPluginNotActive           = errors.New("WARM_MIGRATOR_PLUGIN_NOT_ACTIVE")
	ErrMigrationNotFound         = errors.New("MIGRATION_NOT_FOUND")
	ErrIdentityConflict          = errors.New("MIGRATION_IDENTITY_CONFLICT")
	ErrRollbackUnsafePostCutover = errors.New("MIGRATION_ROLLBACK_UNSAFE_POST_CUTOVER")
	ErrCutoverPrecondition       = errors.New("MIGRATION_CUTOVER_PRECONDITION_FAILED")
	ErrInvalidMigrationRequest   = errors.New("INVALID_MIGRATION_REQUEST")
)

type StagingStorage interface {
	CreateUploadDataVolume(ctx context.Context, id, storagePool string, pvcGiB uint64, labels, annotations map[string]string) error
	CreateDataSource(ctx context.Context, id string, labels, annotations map[string]string) error
	WaitUploadReady(ctx context.Context, id string) error
	IssueUploadTokenAndCA(ctx context.Context, id string) (token, caPEM, uploadURL string, err error)
	WaitDataSourceReady(ctx context.Context, id string) error
	DeleteMigrationStagingObjects(ctx context.Context, id string) error
}

type PostCommitNotifyFunc func(ctx context.Context, revisionID, tenantID string, paths []string)

type TraceObserver interface {
	OnStartMigration(jobID, identity string, allowPrivateLAN bool)
	OnPhaseObserved(jobID string, phase arkv1.MigrationPhase, sourceRunning, sourceUntouched, dvReady, gitCommitted, targetActive bool, checkpointVer uint64)
	OnCleanupOrphanDV(jobID string)
	OnRollbackMigration(jobID string)
}

type ephemeralSourceAuth struct {
	endpointURL          string
	nodeName             string
	tokenID              string
	tokenSecret          string
	caPEM                string
	tlsFingerprintSHA256 string
	allowPrivateLAN      bool
	nbdPullURIs          []string
	guestOS              arkv1.MigrationGuestOs
	skipVirtIOInject     bool
	autoCutover          bool
	diskSizeGiB          uint64
	stagingDVName        string
}

type managedMigration struct {
	view               *arkv1.MigrationJobView
	auth               *ephemeralSourceAuth
	cutoverBootEntered bool
	stagingDVCreated   bool
}

type ManagerOptions struct {
	Store        *cache.Store
	Engine       *gitengine.Engine
	PluginMgr    *plugins.Manager
	Staging      StagingStorage
	PoolResolver func(name string) (string, error)
	PostCommit   PostCommitNotifyFunc
	PollInterval time.Duration
	Observer     TraceObserver
	Context      context.Context
}

type subscriber struct {
	tenant string
	ch     chan *arkv1.WatchMigrationsResponse
}

type Manager struct {
	store        *cache.Store
	engine       *gitengine.Engine
	pluginMgr    *plugins.Manager
	staging      StagingStorage
	poolResolver func(string) (string, error)
	postCommit   PostCommitNotifyFunc
	pollInterval time.Duration
	observer     TraceObserver
	client       *Client
	bgCtx        context.Context

	mu        sync.Mutex
	jobs      map[string]*managedMigration
	macFence  map[string]string
	ipFence   map[string]string
	subs      map[uint64]subscriber
	nextSubID uint64
	pollerOn  bool
}

func NewManager(opts ManagerOptions) *Manager {
	poll := opts.PollInterval
	if poll <= 0 {
		poll = 1500 * time.Millisecond
	}
	ctx := opts.Context
	if ctx == nil {
		ctx = context.Background()
	}
	return &Manager{
		store:        opts.Store,
		engine:       opts.Engine,
		pluginMgr:    opts.PluginMgr,
		staging:      opts.Staging,
		poolResolver: opts.PoolResolver,
		postCommit:   opts.PostCommit,
		pollInterval: poll,
		observer:     opts.Observer,
		client:       NewClient(),
		bgCtx:        ctx,
		jobs:         make(map[string]*managedMigration),
		macFence:     make(map[string]string),
		ipFence:      make(map[string]string),
		subs:         make(map[uint64]subscriber),
	}
}

func (m *Manager) IsIdentityFenced(mac, ip string) (string, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if nm := normalizeMAC(mac); nm != "" {
		if jobID, ok := m.macFence[nm]; ok {
			return jobID, true
		}
	}
	if nip := strings.TrimSpace(ip); nip != "" {
		if jobID, ok := m.ipFence[nip]; ok {
			return jobID, true
		}
	}
	return "", false
}

func (m *Manager) endpoint(ctx context.Context) (string, string, error) {
	if m.pluginMgr == nil {
		return "", "", ErrPluginNotActive
	}
	ep, tok, active := m.pluginMgr.ActivePluginEndpoint(ctx, PluginID, plugins.DefaultWarmMigratorEndpoint, AuthSecretKey)
	if !active {
		return "", "", ErrPluginNotActive
	}
	return strings.TrimRight(ep, "/"), tok, nil
}

func (m *Manager) resolveSourceCreds(ctx context.Context, src *arkv1.MigrationEndpointAuth) (string, string) {
	if src == nil {
		return "", ""
	}
	if src.UseStoredPluginSecret && m.pluginMgr != nil {
		sec := m.pluginMgr.SecretStore()
		tid, _, _ := sec.ReadInternalSecretValue(ctx, PluginID, "PVE_API_TOKEN_ID")
		tsec, _, _ := sec.ReadInternalSecretValue(ctx, PluginID, "PVE_API_TOKEN_SECRET")
		return tid, tsec
	}
	return strings.TrimSpace(src.TokenId), strings.TrimSpace(src.TokenSecret)
}

func (m *Manager) DiscoverSourceVms(ctx context.Context, req *arkv1.DiscoverSourceVmsRequest) (*arkv1.DiscoverSourceVmsResponse, error) {
	ep, tok, err := m.endpoint(ctx)
	if err != nil {
		return nil, err
	}
	src := req.GetSource()
	if src == nil || strings.TrimSpace(src.EndpointUrl) == "" {
		return nil, fmt.Errorf("%w: source.endpoint_url is required", ErrInvalidMigrationRequest)
	}
	tid, tsec := m.resolveSourceCreds(ctx, src)
	resp, err := m.client.Discover(ctx, ep, tok, WireDiscoverRequest{
		EndpointURL:          strings.TrimSpace(src.EndpointUrl),
		NodeName:             strings.TrimSpace(src.NodeName),
		TokenID:              tid,
		TokenSecret:          tsec,
		CAPEM:                src.CaPem,
		TLSFingerprintSHA256: src.TlsFingerprintSha256,
		AllowPrivateLAN:      src.AllowPrivateLan,
	})
	if err != nil {
		return nil, err
	}
	out := make([]*arkv1.DiscoveredSourceVm, 0, len(resp.VMs))
	for _, vm := range resp.VMs {
		disks := make([]*arkv1.DiscoveredVmDisk, 0, len(vm.Disks))
		for _, d := range vm.Disks {
			disks = append(disks, &arkv1.DiscoveredVmDisk{
				DiskId:    d.DiskID,
				Storage:   d.Storage,
				VolumeId:  d.VolumeID,
				SizeBytes: d.SizeBytes,
				Format:    d.Format,
				Bootable:  d.Bootable,
			})
		}
		nics := make([]*arkv1.DiscoveredVmNic, 0, len(vm.NICs))
		for _, n := range vm.NICs {
			nics = append(nics, &arkv1.DiscoveredVmNic{
				InterfaceName: n.InterfaceName,
				Model:         n.Model,
				MacAddress:    n.MACAddress,
				SourceNetwork: n.SourceNetwork,
				VlanId:        n.VlanID,
				DetectedIps:   append([]string(nil), n.DetectedIPs...),
			})
		}
		out = append(out, &arkv1.DiscoveredSourceVm{
			SourceVmId: vm.SourceVMID,
			Name:       vm.Name,
			NodeName:   vm.NodeName,
			PowerState: vm.PowerState,
			Vcpu:       vm.VCPU,
			MemoryMib:  vm.MemoryMiB,
			GuestOs:    parseGuestOS(vm.GuestOS),
			Firmware:   vm.Firmware,
			Disks:      disks,
			Nics:       nics,
		})
	}
	return &arkv1.DiscoverSourceVmsResponse{Vms: out}, nil
}

func (m *Manager) StartMigration(
	ctx context.Context,
	actor, sourceIP string,
	req *arkv1.StartMigrationRequest,
) (*arkv1.MigrationJobView, *arkv1.MutationReceipt, error) {
	ep, tok, err := m.endpoint(ctx)
	if err != nil {
		return nil, nil, err
	}
	if req == nil || req.GetSource() == nil {
		return nil, nil, fmt.Errorf("%w: source is required", ErrInvalidMigrationRequest)
	}
	tenant := adapters.NormalizeTenant(req.GetTenantId())
	targetName := strings.ToLower(strings.TrimSpace(req.GetTargetVmName()))
	if targetName == "" {
		return nil, nil, fmt.Errorf("%w: target_vm_name is required", ErrInvalidMigrationRequest)
	}
	src := req.GetSource()
	if strings.TrimSpace(src.EndpointUrl) == "" && len(req.GetNbdPullUris()) == 0 {
		return nil, nil, fmt.Errorf("%w: source.endpoint_url or nbd_pull_uris required", ErrInvalidMigrationRequest)
	}
	pool := strings.TrimSpace(req.GetTargetStoragePool())
	if pool != "" && m.poolResolver != nil {
		resolved, pErr := m.poolResolver(pool)
		if pErr != nil {
			return nil, nil, fmt.Errorf("%w: %v", ErrInvalidMigrationRequest, pErr)
		}
		pool = resolved
	}
	if pool == "" && m.store != nil {
		for _, p := range m.store.ListStoragePools() {
			if p != nil && p.DefaultPool {
				pool = p.Name
				break
			}
		}
		if pool == "" {
			if pools := m.store.ListStoragePools(); len(pools) > 0 && pools[0] != nil {
				pool = pools[0].Name
			}
		}
	}
	if pool == "" {
		return nil, nil, fmt.Errorf("%w: target_storage_pool is required", ErrInvalidMigrationRequest)
	}

	if err := m.validateNICMappings(tenant, req.GetNicMappings()); err != nil {
		return nil, nil, err
	}

	jobID := newMigrationJobID()
	stagingDVName := fmt.Sprintf("mig-%s-disk-0", jobID)

	if err := m.acquireFence(jobID, req.GetNicMappings()); err != nil {
		return nil, nil, err
	}

	diskSizeGiB := uint64(8)
	var vcpu uint32 = 2
	var memMiB uint64 = 2048
	var wireDisks []WireDiskSpec
	tid, tsec := m.resolveSourceCreds(ctx, src)
	if strings.TrimSpace(src.EndpointUrl) != "" && src.Provider == arkv1.MigrationProvider_MIGRATION_PROVIDER_PROXMOX {
		if disc, dErr := m.client.Discover(ctx, ep, tok, WireDiscoverRequest{
			EndpointURL:          strings.TrimSpace(src.EndpointUrl),
			NodeName:             strings.TrimSpace(src.NodeName),
			TokenID:              tid,
			TokenSecret:          tsec,
			CAPEM:                src.CaPem,
			TLSFingerprintSHA256: src.TlsFingerprintSha256,
			AllowPrivateLAN:      src.AllowPrivateLan,
		}); dErr == nil {
			for _, vm := range disc.VMs {
				if vm.SourceVMID == strings.TrimSpace(req.GetSourceVmId()) &&
					(strings.TrimSpace(src.NodeName) == "" || vm.NodeName == strings.TrimSpace(src.NodeName)) {
					if vm.VCPU > 0 {
						vcpu = vm.VCPU
					}
					if vm.MemoryMiB > 0 {
						memMiB = vm.MemoryMiB
					}
					if len(vm.Disks) > 0 && vm.Disks[0].SizeBytes > 0 {
						gb := (vm.Disks[0].SizeBytes + (1<<30 - 1)) / (1 << 30)
						if gb >= 1 {
							diskSizeGiB = gb
						}
						dvCopy := stagingDVName
						wireDisks = append(wireDisks, WireDiskSpec{
							DiskID:           vm.Disks[0].DiskID,
							SourceURI:        "",
							TargetURI:        "",
							SizeBytes:        vm.Disks[0].SizeBytes,
							TargetDataVolume: &dvCopy,
						})
					}
					break
				}
			}
		}
	}
	if len(wireDisks) == 0 && len(req.GetNbdPullUris()) > 0 {
		dvCopy := stagingDVName
		wireDisks = append(wireDisks, WireDiskSpec{
			DiskID:           "disk-0",
			SourceURI:        req.GetNbdPullUris()[0],
			TargetURI:        "",
			SizeBytes:        diskSizeGiB * (1 << 30),
			TargetDataVolume: &dvCopy,
		})
	}

	stagingCreated := false
	if m.staging != nil {
		labels := map[string]string{
			"app.kubernetes.io/managed-by": "ark-control-plane",
			"ark.cloud/catalog-image":      "true",
			"ark.cloud/migration-job":      jobID,
		}
		if cErr := m.staging.CreateUploadDataVolume(ctx, stagingDVName, pool, diskSizeGiB, labels, nil); cErr != nil {
			m.releaseFence(jobID)
			return nil, nil, fmt.Errorf("create staging DataVolume: %w", cErr)
		}
		stagingCreated = true
		if dsErr := m.staging.CreateDataSource(ctx, stagingDVName, labels, nil); dsErr != nil {
			_ = m.staging.DeleteMigrationStagingObjects(ctx, stagingDVName)
			m.releaseFence(jobID)
			return nil, nil, fmt.Errorf("create staging DataSource: %w", dsErr)
		}
	}

	wireJob, cErr := m.client.CreateMigration(ctx, ep, tok, WireCreateMigrationRequest{
		ID:                jobID,
		Name:              targetName,
		TenantID:          tenant,
		Provider:          wireProvider(src.Provider),
		Disks:             wireDisks,
		NBDPullURIs:       append([]string(nil), req.GetNbdPullUris()...),
		AllowPrivateLAN:   src.AllowPrivateLan,
		SourceEndpoint:    strings.TrimSpace(src.EndpointUrl),
		SourceNode:        strings.TrimSpace(src.NodeName),
		SourceVMID:        strings.TrimSpace(req.GetSourceVmId()),
		VCPU:              vcpu,
		MemoryMiB:         memMiB,
		TargetStoragePool: pool,
	})
	if cErr != nil {
		if stagingCreated && m.staging != nil {
			_ = m.staging.DeleteMigrationStagingObjects(ctx, stagingDVName)
		}
		m.releaseFence(jobID)
		return nil, nil, cErr
	}

	view := wireJobToProto(wireJob, req.GetNicMappings(), stagingDVName)
	view.TargetStoragePool = pool
	view.Vcpu = vcpu
	view.MemoryMib = memMiB
	view.SourceEndpoint = strings.TrimSpace(src.EndpointUrl)
	view.SourceNode = strings.TrimSpace(src.NodeName)
	view.SourceVmId = strings.TrimSpace(req.GetSourceVmId())

	rec := &managedMigration{
		view: view,
		auth: &ephemeralSourceAuth{
			endpointURL:          strings.TrimSpace(src.EndpointUrl),
			nodeName:             strings.TrimSpace(src.NodeName),
			tokenID:              tid,
			tokenSecret:          tsec,
			caPEM:                src.CaPem,
			tlsFingerprintSHA256: src.TlsFingerprintSha256,
			allowPrivateLAN:      src.AllowPrivateLan,
			nbdPullURIs:          append([]string(nil), req.GetNbdPullUris()...),
			guestOS:              req.GetGuestOs(),
			skipVirtIOInject:     req.GetSkipVirtioInject(),
			autoCutover:          req.GetAutoCutover(),
			diskSizeGiB:          diskSizeGiB,
			stagingDVName:        stagingDVName,
		},
		stagingDVCreated: stagingCreated,
	}

	m.mu.Lock()
	m.jobs[jobID] = rec
	snapshot := proto.Clone(rec.view).(*arkv1.MigrationJobView)
	m.publishLocked(arkv1.WatchEventType_WATCH_EVENT_TYPE_UPSERT, snapshot, "")
	shouldStartPoller := !m.pollerOn
	m.pollerOn = true
	m.mu.Unlock()

	if m.observer != nil {
		identityKey := ""
		if len(req.GetNicMappings()) > 0 {
			identityKey = normalizeMAC(req.GetNicMappings()[0].MacAddress) + "/" + strings.TrimSpace(req.GetNicMappings()[0].StaticIp)
		}
		m.observer.OnStartMigration(jobID, identityKey, src.AllowPrivateLan)
	}
	if shouldStartPoller {
		go m.runPoller()
	}

	ev := m.recordMigrationActivity(actor, sourceIP, tenant, arkv1.ActionType_ACTION_TYPE_START_MIGRATION, "START MIGRATION", targetName, "Started warm migration "+jobID)
	var receipt *arkv1.MutationReceipt
	if ev != nil {
		receipt = &arkv1.MutationReceipt{Timing: ev.Timing, ActivityId: ev.Id}
	}
	return snapshot, receipt, nil
}

func (m *Manager) ListMigrations(tenant string, phaseFilter arkv1.MigrationPhase) []*arkv1.MigrationJobView {
	m.mu.Lock()
	defer m.mu.Unlock()
	normTenant := ""
	if strings.TrimSpace(tenant) != "" {
		normTenant = adapters.NormalizeTenant(tenant)
	}
	out := make([]*arkv1.MigrationJobView, 0, len(m.jobs))
	for _, rec := range m.jobs {
		if normTenant != "" && rec.view.TenantId != normTenant {
			continue
		}
		if phaseFilter != arkv1.MigrationPhase_MIGRATION_PHASE_UNSPECIFIED && rec.view.Phase != phaseFilter {
			continue
		}
		out = append(out, proto.Clone(rec.view).(*arkv1.MigrationJobView))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Id < out[j].Id })
	return out
}

func (m *Manager) GetMigration(id string) (*arkv1.MigrationJobView, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.jobs[strings.TrimSpace(id)]
	if !ok {
		return nil, false
	}
	return proto.Clone(rec.view).(*arkv1.MigrationJobView), true
}

func (m *Manager) AdvanceMigrationCutover(
	ctx context.Context,
	actor, sourceIP, id string,
) (*arkv1.MigrationJobView, *arkv1.Workload, *arkv1.MutationReceipt, error) {
	ep, tok, err := m.endpoint(ctx)
	if err != nil {
		return nil, nil, nil, err
	}
	m.mu.Lock()
	rec, ok := m.jobs[strings.TrimSpace(id)]
	if !ok {
		m.mu.Unlock()
		return nil, nil, nil, fmt.Errorf("%w: %s", ErrMigrationNotFound, id)
	}
	if !rec.view.SourceVmUntouched || rec.cutoverBootEntered {
		m.mu.Unlock()
		return nil, nil, nil, fmt.Errorf("%w: job %s already passed cutover boundary", ErrCutoverPrecondition, id)
	}
	if rec.view.Phase != arkv1.MigrationPhase_MIGRATION_PHASE_DELTA_SYNC &&
		rec.view.Phase != arkv1.MigrationPhase_MIGRATION_PHASE_VIRTIO_INJECT &&
		rec.view.Phase != arkv1.MigrationPhase_MIGRATION_PHASE_CUTOVER_QUIESCE {
		if latest, lErr := m.client.GetMigration(ctx, ep, tok, rec.view.Id); lErr == nil {
			m.applyWireUpdateLocked(rec, latest)
		}
		if rec.view.Phase != arkv1.MigrationPhase_MIGRATION_PHASE_DELTA_SYNC &&
			rec.view.Phase != arkv1.MigrationPhase_MIGRATION_PHASE_VIRTIO_INJECT {
			phase := rec.view.Phase
			m.mu.Unlock()
			return nil, nil, nil, fmt.Errorf("%w: job %s is in phase %s", ErrCutoverPrecondition, id, phase.String())
		}
	}
	authCopy := *rec.auth
	viewCopy := proto.Clone(rec.view).(*arkv1.MigrationJobView)
	m.mu.Unlock()

	var uploadURL, uploadToken, cdiCAPEM string
	if m.staging != nil && authCopy.stagingDVName != "" {
		if wErr := m.staging.WaitUploadReady(ctx, authCopy.stagingDVName); wErr != nil {
			return nil, nil, nil, fmt.Errorf("staging DataVolume upload not ready: %w", wErr)
		}
		uploadToken, cdiCAPEM, uploadURL, err = m.staging.IssueUploadTokenAndCA(ctx, authCopy.stagingDVName)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("issue CDI upload token: %w", err)
		}
	}

	var vmID uint32
	if parsed, pErr := strconv.ParseUint(strings.TrimSpace(viewCopy.SourceVmId), 10, 32); pErr == nil {
		vmID = uint32(parsed)
	}
	wireJob, cErr := m.client.Cutover(ctx, ep, tok, viewCopy.Id, WireCutoverRequest{
		EndpointURL:          authCopy.endpointURL,
		NodeName:             authCopy.nodeName,
		VMID:                 vmID,
		TokenID:              authCopy.tokenID,
		TokenSecret:          authCopy.tokenSecret,
		CAPEM:                authCopy.caPEM,
		TLSFingerprintSHA256: authCopy.tlsFingerprintSHA256,
		AllowPrivateLAN:      authCopy.allowPrivateLAN,
		SkipVirtIOInject:     authCopy.skipVirtIOInject,
		GuestOS:              guestOSWire(authCopy.guestOS),
		CDIUploadURL:         uploadURL,
		CDIUploadToken:       uploadToken,
		CDICAPEM:             cdiCAPEM,
		NBDPullURIs:          authCopy.nbdPullURIs,
	})
	if cErr != nil {
		m.mu.Lock()
		rec.view.Phase = arkv1.MigrationPhase_MIGRATION_PHASE_FAILED
		rec.view.ErrorMessage = cErr.Error()
		rec.view.UpdatedAt = timestamppb.Now()
		snap := proto.Clone(rec.view).(*arkv1.MigrationJobView)
		m.publishLocked(arkv1.WatchEventType_WATCH_EVENT_TYPE_UPSERT, snap, "")
		m.mu.Unlock()
		return nil, nil, nil, cErr
	}

	m.mu.Lock()
	m.applyWireUpdateLocked(rec, wireJob)
	m.mu.Unlock()

	if m.staging != nil && authCopy.stagingDVName != "" {
		if dsErr := m.staging.WaitDataSourceReady(ctx, authCopy.stagingDVName); dsErr != nil {
			return nil, nil, nil, fmt.Errorf("staging DataSource not ready: %w", dsErr)
		}
	}

	vmSpec := buildCutoverVMSpec(viewCopy, authCopy.stagingDVName, authCopy.diskSizeGiB)
	vmYAML, bErr := adapters.BuildVirtualMachineYAML(viewCopy.TenantId, viewCopy.Name, vmSpec)
	if bErr != nil {
		return nil, nil, nil, fmt.Errorf("build cutover VM YAML: %w", bErr)
	}
	vmPath, pErr := adapters.ManifestPath(viewCopy.TenantId, arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, viewCopy.Name)
	if pErr != nil {
		return nil, nil, nil, pErr
	}
	nsPath := adapters.NamespaceManifestPath(viewCopy.TenantId)
	nsYAML, _ := adapters.BuildNamespaceYAML(viewCopy.TenantId)
	cdiRBACPath := adapters.TenantCDICloneRBACPath(viewCopy.TenantId)
	cdiRBACYAML, _ := adapters.BuildTenantCDICloneRoleBindingYAML(viewCopy.TenantId)

	var ev *arkv1.ActivityEvent
	var rev *arkv1.RevisionRef
	if m.engine != nil {
		var commitErr error
		ev, rev, _, commitErr = m.engine.CommitWithLeaseCheck(
			ctx, actor, sourceIP, viewCopy.TenantId, "",
			"Cutover warm migration "+viewCopy.Id+" -> "+viewCopy.Name,
			arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "",
			&arkv1.ValidationTiming{PreflightUs: 80, DryRunMs: 4, ReconcileMs: 10},
			nil,
			func(_ string, cur map[string][]byte, _ func(string) string) (*gitengine.LeaseCommitResult, error) {
				ops := []gitengine.BundleOp{{Path: vmPath, Content: vmYAML}}
				if !adapters.IsAutoManagedNamespaceExcluded(viewCopy.TenantId) {
					if _, hasNS := cur[nsPath]; !hasNS && len(nsYAML) > 0 {
						ops = append(ops, gitengine.BundleOp{Path: nsPath, Content: nsYAML})
					}
					if _, hasRBAC := cur[cdiRBACPath]; !hasRBAC && len(cdiRBACYAML) > 0 {
						ops = append(ops, gitengine.BundleOp{Path: cdiRBACPath, Content: cdiRBACYAML})
					}
				}
				return &gitengine.LeaseCommitResult{
					Ops: ops,
					Actions: []*arkv1.ActionItem{{
						ActionType: arkv1.ActionType_ACTION_TYPE_CUTOVER_MIGRATION,
						BadgeLabel: "CUTOVER MIGRATION",
						TargetKind: "VirtualMachine",
						TargetName: viewCopy.Name,
						Summary:    "Cut over migrated VM " + viewCopy.Name + " from job " + viewCopy.Id,
						StateLabel: "Completed",
					}},
				}, nil
			},
		)
		if commitErr != nil {
			m.mu.Lock()
			rec.view.Phase = arkv1.MigrationPhase_MIGRATION_PHASE_FAILED
			rec.view.ErrorMessage = commitErr.Error()
			rec.view.UpdatedAt = timestamppb.Now()
			snap := proto.Clone(rec.view).(*arkv1.MigrationJobView)
			m.publishLocked(arkv1.WatchEventType_WATCH_EVENT_TYPE_UPSERT, snap, "")
			m.mu.Unlock()
			return nil, nil, nil, commitErr
		}
	}

	m.mu.Lock()
	rec.cutoverBootEntered = true
	m.mu.Unlock()

	revID := ""
	if rev != nil {
		revID = rev.Id
	}
	wl := buildCutoverWorkloadProto(viewCopy, rev)
	if m.store != nil {
		m.store.UpsertWorkload(wl)
		for _, nic := range viewCopy.NicMappings {
			if ip := strings.TrimSpace(nic.GetStaticIp()); ip != "" {
				_ = m.store.ReserveIP(ip, wl.Id)
			}
		}
		if ev != nil {
			m.store.RecordActivity(ev)
		}
	}
	m.releaseFence(viewCopy.Id)

	booted, bErr2 := m.client.MarkBooted(ctx, ep, tok, viewCopy.Id, WireMarkBootedRequest{
		TargetWorkloadID:  wl.Id,
		CutoverRevisionID: revID,
		Success:           true,
	})
	m.mu.Lock()
	if bErr2 == nil && booted != nil {
		m.applyWireUpdateLocked(rec, booted)
	} else {
		rec.view.Phase = arkv1.MigrationPhase_MIGRATION_PHASE_COMPLETED
		rec.view.PhaseHistory = appendPhaseUnique(rec.view.PhaseHistory, arkv1.MigrationPhase_MIGRATION_PHASE_CUTOVER_BOOT)
		rec.view.PhaseHistory = appendPhaseUnique(rec.view.PhaseHistory, arkv1.MigrationPhase_MIGRATION_PHASE_COMPLETED)
		rec.view.CheckpointVersion++
	}
	rec.view.SourceVmUntouched = false
	rec.view.ReadyForCutover = false
	rec.view.TargetWorkloadId = wl.Id
	rec.view.CutoverRevisionId = revID
	rec.view.OverallProgressPct = 100
	rec.view.UpdatedAt = timestamppb.Now()
	rec.auth = nil
	snap := proto.Clone(rec.view).(*arkv1.MigrationJobView)
	m.publishLocked(arkv1.WatchEventType_WATCH_EVENT_TYPE_UPSERT, snap, "")
	m.mu.Unlock()

	if m.observer != nil {
		m.observer.OnPhaseObserved(viewCopy.Id, snap.Phase, false, false, true, true, true, snap.CheckpointVersion)
	}
	if m.postCommit != nil && rev != nil {
		m.postCommit(ctx, rev.Id, viewCopy.TenantId, []string{vmPath})
	}
	var receipt *arkv1.MutationReceipt
	if rev != nil && ev != nil {
		receipt = &arkv1.MutationReceipt{Revision: rev, Timing: ev.Timing, ActivityId: ev.Id}
	}
	return snap, wl, receipt, nil
}

func (m *Manager) RollbackMigration(
	ctx context.Context,
	actor, sourceIP, id, reason string,
) (*arkv1.MigrationJobView, *arkv1.MutationReceipt, error) {
	m.mu.Lock()
	rec, ok := m.jobs[strings.TrimSpace(id)]
	if !ok {
		m.mu.Unlock()
		return nil, nil, fmt.Errorf("%w: %s", ErrMigrationNotFound, id)
	}
	if !rec.view.SourceVmUntouched || rec.cutoverBootEntered {
		m.mu.Unlock()
		return nil, nil, fmt.Errorf("%w: job %s cannot rollback after cutover commit", ErrRollbackUnsafePostCutover, id)
	}
	var authCopy ephemeralSourceAuth
	if rec.auth != nil {
		authCopy = *rec.auth
	}
	dvCreated := rec.stagingDVCreated
	viewCopy := proto.Clone(rec.view).(*arkv1.MigrationJobView)
	m.mu.Unlock()

	if dvCreated && m.staging != nil && authCopy.stagingDVName != "" {
		if delErr := m.staging.DeleteMigrationStagingObjects(ctx, authCopy.stagingDVName); delErr != nil {
			return nil, nil, fmt.Errorf("cleanup staging DataVolume before rollback: %w", delErr)
		}
		if m.observer != nil {
			m.observer.OnCleanupOrphanDV(id)
		}
	}

	if ep, tok, err := m.endpoint(ctx); err == nil {
		var vmID uint32
		if parsed, pErr := strconv.ParseUint(strings.TrimSpace(viewCopy.SourceVmId), 10, 32); pErr == nil {
			vmID = uint32(parsed)
		}
		if rbJob, rbErr := m.client.Rollback(ctx, ep, tok, viewCopy.Id, WireRollbackRequest{
			EndpointURL:          authCopy.endpointURL,
			NodeName:             authCopy.nodeName,
			VMID:                 vmID,
			TokenID:              authCopy.tokenID,
			TokenSecret:          authCopy.tokenSecret,
			CAPEM:                authCopy.caPEM,
			TLSFingerprintSHA256: authCopy.tlsFingerprintSHA256,
			AllowPrivateLAN:      authCopy.allowPrivateLAN,
		}); rbErr == nil && rbJob != nil {
			m.mu.Lock()
			m.applyWireUpdateLocked(rec, rbJob)
			m.mu.Unlock()
		}
	}

	m.releaseFence(viewCopy.Id)
	m.mu.Lock()
	rec.stagingDVCreated = false
	rec.auth = nil
	rec.view.Phase = arkv1.MigrationPhase_MIGRATION_PHASE_ROLLED_BACK
	rec.view.PhaseHistory = appendPhaseUnique(rec.view.PhaseHistory, arkv1.MigrationPhase_MIGRATION_PHASE_ROLLED_BACK)
	rec.view.ReadyForCutover = false
	if strings.TrimSpace(reason) != "" {
		rec.view.ErrorMessage = strings.TrimSpace(reason)
	}
	rec.view.UpdatedAt = timestamppb.Now()
	snap := proto.Clone(rec.view).(*arkv1.MigrationJobView)
	m.publishLocked(arkv1.WatchEventType_WATCH_EVENT_TYPE_UPSERT, snap, "")
	m.mu.Unlock()

	if m.observer != nil {
		m.observer.OnRollbackMigration(viewCopy.Id)
	}
	ev := m.recordMigrationActivity(actor, sourceIP, viewCopy.TenantId, arkv1.ActionType_ACTION_TYPE_ROLLBACK_MIGRATION, "ROLLBACK MIGRATION", viewCopy.Name, "Rolled back pre-cutover migration "+viewCopy.Id)
	var receipt *arkv1.MutationReceipt
	if ev != nil {
		receipt = &arkv1.MutationReceipt{Timing: ev.Timing, ActivityId: ev.Id}
	}
	return snap, receipt, nil
}

func (m *Manager) Subscribe(ctx context.Context, tenant string) (<-chan *arkv1.WatchMigrationsResponse, []*arkv1.MigrationJobView) {
	normTenant := ""
	if strings.TrimSpace(tenant) != "" {
		normTenant = adapters.NormalizeTenant(tenant)
	}
	m.mu.Lock()
	m.nextSubID++
	subID := m.nextSubID
	ch := make(chan *arkv1.WatchMigrationsResponse, 64)
	m.subs[subID] = subscriber{tenant: normTenant, ch: ch}
	snap := make([]*arkv1.MigrationJobView, 0, len(m.jobs))
	for _, rec := range m.jobs {
		if normTenant != "" && rec.view.TenantId != normTenant {
			continue
		}
		snap = append(snap, proto.Clone(rec.view).(*arkv1.MigrationJobView))
	}
	m.mu.Unlock()
	sort.Slice(snap, func(i, j int) bool { return snap[i].Id < snap[j].Id })
	go func() {
		<-ctx.Done()
		m.mu.Lock()
		delete(m.subs, subID)
		close(ch)
		m.mu.Unlock()
	}()
	return ch, snap
}

func (m *Manager) runPoller() {
	ticker := time.NewTicker(m.pollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-m.bgCtx.Done():
			m.mu.Lock()
			m.pollerOn = false
			m.mu.Unlock()
			return
		case <-ticker.C:
			m.mu.Lock()
			var activeIDs []string
			for id, rec := range m.jobs {
				if rec.view.Phase != arkv1.MigrationPhase_MIGRATION_PHASE_COMPLETED &&
					rec.view.Phase != arkv1.MigrationPhase_MIGRATION_PHASE_ROLLED_BACK &&
					rec.view.Phase != arkv1.MigrationPhase_MIGRATION_PHASE_FAILED {
					activeIDs = append(activeIDs, id)
				}
			}
			if len(activeIDs) == 0 {
				m.pollerOn = false
				m.mu.Unlock()
				return
			}
			m.mu.Unlock()

			ep, tok, err := m.endpoint(m.bgCtx)
			if err != nil {
				continue
			}
			for _, id := range activeIDs {
				ctx, cancel := context.WithTimeout(m.bgCtx, 5*time.Second)
				wireJob, gErr := m.client.GetMigration(ctx, ep, tok, id)
				cancel()
				if gErr != nil || wireJob == nil {
					continue
				}
				var triggerAuto bool
				m.mu.Lock()
				rec, ok := m.jobs[id]
				if ok {
					m.applyWireUpdateLocked(rec, wireJob)
					snap := proto.Clone(rec.view).(*arkv1.MigrationJobView)
					m.publishLocked(arkv1.WatchEventType_WATCH_EVENT_TYPE_UPSERT, snap, "")
					if rec.auth != nil && rec.auth.autoCutover && rec.view.ReadyForCutover && rec.view.SourceVmUntouched && !rec.cutoverBootEntered {
						rec.auth.autoCutover = false
						triggerAuto = true
					}
				}
				m.mu.Unlock()
				if triggerAuto {
					go func(jobID string) {
						_, _, _, aErr := m.AdvanceMigrationCutover(m.bgCtx, "system@ark", "127.0.0.1", jobID)
						if aErr != nil {
							log.Printf("auto-cutover migration %s failed: %v", jobID, aErr)
						}
					}(id)
				}
			}
		}
	}
}

func (m *Manager) validateNICMappings(tenant string, mappings []*arkv1.MigrationNicMapping) error {
	seenMAC := make(map[string]bool)
	seenIP := make(map[string]bool)
	for _, nic := range mappings {
		if nic == nil {
			continue
		}
		mac := normalizeMAC(nic.MacAddress)
		if mac != "" {
			if _, err := net.ParseMAC(mac); err != nil {
				return fmt.Errorf("%w: invalid MAC %q", ErrInvalidMigrationRequest, nic.MacAddress)
			}
			if seenMAC[mac] {
				return fmt.Errorf("%w: duplicate MAC %q in request", ErrIdentityConflict, mac)
			}
			seenMAC[mac] = true
		}
		ipStr := strings.TrimSpace(nic.StaticIp)
		if ipStr != "" {
			addr, err := netip.ParseAddr(ipStr)
			if err != nil || !addr.Is4() {
				return fmt.Errorf("%w: invalid static IPv4 %q", ErrInvalidMigrationRequest, ipStr)
			}
			if seenIP[ipStr] {
				return fmt.Errorf("%w: duplicate static IP %q in request", ErrIdentityConflict, ipStr)
			}
			seenIP[ipStr] = true
			if m.store != nil {
				if owner, taken := m.store.HasIP(ipStr); taken {
					return fmt.Errorf("%w: IP %s already allocated to %s", ErrIdentityConflict, ipStr, owner)
				}
			}
		}
		if subID := strings.TrimSpace(nic.TargetSubnetId); subID != "" && m.store != nil {
			if _, ok := m.store.GetSubnet(tenant, subID); !ok {
				return fmt.Errorf("%w: target subnet %s not found in tenant %s", ErrInvalidMigrationRequest, subID, tenant)
			}
		}
		if mac != "" && m.store != nil {
			for _, w := range m.store.ListWorkloads("", arkv1.WorkloadKind_WORKLOAD_KIND_UNSPECIFIED, "") {
				if w == nil || w.Spec == nil {
					continue
				}
				for _, wn := range w.Spec.Nics {
					if normalizeMAC(wn.GetMacAddress()) == mac {
						return fmt.Errorf("%w: MAC %s already used by workload %s", ErrIdentityConflict, mac, w.Id)
					}
				}
			}
		}
	}
	return nil
}

func (m *Manager) acquireFence(jobID string, mappings []*arkv1.MigrationNicMapping) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, nic := range mappings {
		if nic == nil {
			continue
		}
		if mac := normalizeMAC(nic.MacAddress); mac != "" {
			if owner, taken := m.macFence[mac]; taken && owner != jobID {
				return fmt.Errorf("%w: MAC %s fenced by migration %s", ErrIdentityConflict, mac, owner)
			}
		}
		if ip := strings.TrimSpace(nic.StaticIp); ip != "" {
			if owner, taken := m.ipFence[ip]; taken && owner != jobID {
				return fmt.Errorf("%w: IP %s fenced by migration %s", ErrIdentityConflict, ip, owner)
			}
		}
	}
	for _, nic := range mappings {
		if nic == nil {
			continue
		}
		if mac := normalizeMAC(nic.MacAddress); mac != "" {
			m.macFence[mac] = jobID
		}
		if ip := strings.TrimSpace(nic.StaticIp); ip != "" {
			m.ipFence[ip] = jobID
		}
	}
	return nil
}

func (m *Manager) releaseFence(jobID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for mac, owner := range m.macFence {
		if owner == jobID {
			delete(m.macFence, mac)
		}
	}
	for ip, owner := range m.ipFence {
		if owner == jobID {
			delete(m.ipFence, ip)
		}
	}
}

func (m *Manager) applyWireUpdateLocked(rec *managedMigration, w *WireMigrationJob) {
	rec.view.Phase = parseMigrationPhase(w.State)
	hist := make([]arkv1.MigrationPhase, 0, len(w.StateHistory))
	for _, h := range w.StateHistory {
		hist = append(hist, parseMigrationPhase(h))
	}
	rec.view.PhaseHistory = hist
	rec.view.SourceVmUntouched = w.SourceVMUntouched
	rec.view.ReadyForCutover = w.ReadyForCutover
	if w.CheckpointVersion >= rec.view.CheckpointVersion {
		rec.view.CheckpointVersion = w.CheckpointVersion
	}
	if w.ErrorMessage != nil {
		rec.view.ErrorMessage = *w.ErrorMessage
	}
	var totalBytes, doneBytes uint64
	disks := make([]*arkv1.MigrationDiskProgress, 0, len(w.Disks))
	for _, d := range w.Disks {
		pct := uint32(0)
		if d.SizeBytes > 0 {
			scanned := d.ScannedBytes
			if scanned == 0 {
				scanned = d.TransferredBytes
			}
			if scanned >= d.SizeBytes {
				pct = 100
			} else {
				pct = uint32((scanned * 100) / d.SizeBytes)
			}
			totalBytes += d.SizeBytes
			if scanned > d.SizeBytes {
				doneBytes += d.SizeBytes
			} else {
				doneBytes += scanned
			}
		}
		checksum := ""
		if d.SHA256Checksum != nil {
			checksum = *d.SHA256Checksum
		}
		targetDV := ""
		if d.TargetDataVolume != nil {
			targetDV = *d.TargetDataVolume
		}
		disks = append(disks, &arkv1.MigrationDiskProgress{
			DiskId:            d.DiskID,
			SizeBytes:         d.SizeBytes,
			ScannedBytes:      d.ScannedBytes,
			TransferredBytes:  d.TransferredBytes,
			ZeroChunksSkipped: d.ZeroChunksSkipped,
			TargetDatavolume:  targetDV,
			Sha256Checksum:    checksum,
			ProgressPct:       pct,
		})
	}
	rec.view.Disks = disks
	if totalBytes > 0 {
		rec.view.OverallProgressPct = uint32((doneBytes * 100) / totalBytes)
	}
	rec.view.UpdatedAt = timestamppb.Now()
}

func (m *Manager) publishLocked(evType arkv1.WatchEventType, job *arkv1.MigrationJobView, deletedID string) {
	ev := &arkv1.WatchMigrationsResponse{
		EventType: evType,
		Job:       job,
		DeletedId: deletedID,
	}
	for _, sub := range m.subs {
		if sub.tenant != "" && job != nil && sub.tenant != job.TenantId {
			continue
		}
		select {
		case sub.ch <- ev:
		default:
		}
	}
}

func (m *Manager) recordMigrationActivity(actor, sourceIP, tenant string, actionType arkv1.ActionType, badge, target, summary string) *arkv1.ActivityEvent {
	ev := &arkv1.ActivityEvent{
		Id:         fmt.Sprintf("act-mig-%d", time.Now().UnixNano()),
		OccurredAt: timestamppb.Now(),
		Actor:      actor,
		SourceIp:   sourceIP,
		TenantId:   tenant,
		Title:      summary,
		Status:     arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED,
		Timing:     &arkv1.ValidationTiming{PreflightUs: 40, DryRunMs: 1, ReconcileMs: 2},
		Actions: []*arkv1.ActionItem{{
			ActionType: actionType,
			BadgeLabel: badge,
			TargetKind: "MigrationJob",
			TargetName: target,
			Summary:    summary,
			StateLabel: badge,
		}},
	}
	if m.store != nil {
		m.store.RecordActivity(ev)
	}
	return ev
}

func buildCutoverVMSpec(job *arkv1.MigrationJobView, stagingDVName string, diskSizeGiB uint64) map[string]any {
	nics := make([]any, 0, len(job.NicMappings))
	for i, n := range job.NicMappings {
		nicName := strings.TrimSpace(n.SourceInterface)
		if nicName == "" {
			nicName = fmt.Sprintf("net%d", i)
		}
		nics = append(nics, map[string]any{
			"nic_name":    nicName,
			"subnet_id":   strings.TrimSpace(n.TargetSubnetId),
			"ip_address":  strings.TrimSpace(n.StaticIp),
			"mac_address": normalizeMAC(n.MacAddress),
		})
	}
	if diskSizeGiB == 0 {
		diskSizeGiB = 8
	}
	return map[string]any{
		"id":                job.Name,
		"vcpu":              int(job.Vcpu),
		"memory_mib":        int(job.MemoryMib),
		"image_id":          stagingDVName,
		"image_format":      "IMAGE_FORMAT_RAW",
		"image_source_type": "IMAGE_SOURCE_TYPE_UPLOAD",
		"boot_disk_gib":     int(diskSizeGiB),
		"boot_storage_pool": job.TargetStoragePool,
		"run_strategy":      "Always",
		"nics":              nics,
	}
}

func buildCutoverWorkloadProto(job *arkv1.MigrationJobView, rev *arkv1.RevisionRef) *arkv1.Workload {
	nics := make([]*arkv1.NetworkAttachment, 0, len(job.NicMappings))
	for i, n := range job.NicMappings {
		nicName := strings.TrimSpace(n.SourceInterface)
		if nicName == "" {
			nicName = fmt.Sprintf("net%d", i)
		}
		nics = append(nics, &arkv1.NetworkAttachment{
			NicName:    nicName,
			SubnetId:   strings.TrimSpace(n.TargetSubnetId),
			IpAddress:  strings.TrimSpace(n.StaticIp),
			MacAddress: normalizeMAC(n.MacAddress),
		})
	}
	return &arkv1.Workload{
		Id:           job.Name,
		Name:         job.Name,
		TenantId:     job.TenantId,
		Kind:         arkv1.WorkloadKind_WORKLOAD_KIND_VM,
		Status:       arkv1.WorkloadStatus_WORKLOAD_STATUS_PROVISIONING,
		StatusDetail: "Cut over from migration " + job.Id,
		Spec: &arkv1.WorkloadSpec{
			Vcpu:            job.Vcpu,
			MemoryMib:       job.MemoryMib,
			BootStoragePool: job.TargetStoragePool,
			Nics:            nics,
		},
		Revision:  rev,
		CreatedAt: timestamppb.Now(),
	}
}

func wireJobToProto(w *WireMigrationJob, nics []*arkv1.MigrationNicMapping, stagingDV string) *arkv1.MigrationJobView {
	hist := make([]arkv1.MigrationPhase, 0, len(w.StateHistory))
	for _, h := range w.StateHistory {
		hist = append(hist, parseMigrationPhase(h))
	}
	view := &arkv1.MigrationJobView{
		Id:                w.ID,
		Name:              w.Name,
		TenantId:          w.TenantID,
		Provider:          parseProvider(w.Provider),
		Phase:             parseMigrationPhase(w.State),
		PhaseHistory:      hist,
		SourceVmUntouched: w.SourceVMUntouched,
		ReadyForCutover:   w.ReadyForCutover,
		NicMappings:       append([]*arkv1.MigrationNicMapping(nil), nics...),
		CheckpointVersion: w.CheckpointVersion,
		CreatedAt:         timestamppb.Now(),
		UpdatedAt:         timestamppb.Now(),
	}
	if stagingDV != "" && len(w.Disks) == 0 {
		view.Disks = []*arkv1.MigrationDiskProgress{{
			DiskId:           "disk-0",
			TargetDatavolume: stagingDV,
		}}
	}
	return view
}

func newMigrationJobID() string {
	var raw [4]byte
	_, _ = rand.Read(raw[:])
	return "m-" + hex.EncodeToString(raw[:])
}

func normalizeMAC(raw string) string {
	return strings.ToLower(strings.TrimSpace(raw))
}

func wireProvider(p arkv1.MigrationProvider) string {
	switch p {
	case arkv1.MigrationProvider_MIGRATION_PROVIDER_VMWARE:
		return "vmware"
	case arkv1.MigrationProvider_MIGRATION_PROVIDER_OPENSTACK:
		return "openstack"
	case arkv1.MigrationProvider_MIGRATION_PROVIDER_NBD:
		return "nbd"
	default:
		return "proxmox"
	}
}

func parseProvider(raw string) arkv1.MigrationProvider {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "vmware":
		return arkv1.MigrationProvider_MIGRATION_PROVIDER_VMWARE
	case "openstack":
		return arkv1.MigrationProvider_MIGRATION_PROVIDER_OPENSTACK
	case "nbd":
		return arkv1.MigrationProvider_MIGRATION_PROVIDER_NBD
	default:
		return arkv1.MigrationProvider_MIGRATION_PROVIDER_PROXMOX
	}
}

func parseMigrationPhase(raw string) arkv1.MigrationPhase {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "inventory":
		return arkv1.MigrationPhase_MIGRATION_PHASE_INVENTORY
	case "base_copy":
		return arkv1.MigrationPhase_MIGRATION_PHASE_BASE_COPY
	case "delta_sync":
		return arkv1.MigrationPhase_MIGRATION_PHASE_DELTA_SYNC
	case "cutover_quiesce":
		return arkv1.MigrationPhase_MIGRATION_PHASE_CUTOVER_QUIESCE
	case "virtio_inject":
		return arkv1.MigrationPhase_MIGRATION_PHASE_VIRTIO_INJECT
	case "cutover_boot":
		return arkv1.MigrationPhase_MIGRATION_PHASE_CUTOVER_BOOT
	case "completed":
		return arkv1.MigrationPhase_MIGRATION_PHASE_COMPLETED
	case "rolled_back":
		return arkv1.MigrationPhase_MIGRATION_PHASE_ROLLED_BACK
	case "failed":
		return arkv1.MigrationPhase_MIGRATION_PHASE_FAILED
	default:
		return arkv1.MigrationPhase_MIGRATION_PHASE_UNSPECIFIED
	}
}

func parseGuestOS(raw string) arkv1.MigrationGuestOs {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "windows":
		return arkv1.MigrationGuestOs_MIGRATION_GUEST_OS_WINDOWS
	case "linux":
		return arkv1.MigrationGuestOs_MIGRATION_GUEST_OS_LINUX
	default:
		return arkv1.MigrationGuestOs_MIGRATION_GUEST_OS_UNSPECIFIED
	}
}

func guestOSWire(os arkv1.MigrationGuestOs) string {
	switch os {
	case arkv1.MigrationGuestOs_MIGRATION_GUEST_OS_WINDOWS:
		return "windows"
	case arkv1.MigrationGuestOs_MIGRATION_GUEST_OS_LINUX:
		return "linux"
	default:
		return ""
	}
}

func appendPhaseUnique(hist []arkv1.MigrationPhase, p arkv1.MigrationPhase) []arkv1.MigrationPhase {
	if len(hist) > 0 && hist[len(hist)-1] == p {
		return hist
	}
	return append(hist, p)
}

var _ StagingStorage = (*images.K8sBackend)(nil)
var _ StagingStorage = (*images.MemoryBackend)(nil)
