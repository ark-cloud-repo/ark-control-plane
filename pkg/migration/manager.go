package migration

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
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
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
	"gopkg.in/yaml.v3"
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

type resolvedSource struct {
	provider             arkv1.MigrationProvider
	endpointURL          string
	nodeName             string
	tokenID              string
	tokenSecret          string
	caPEM                string
	tlsFingerprintSHA256 string
	allowPrivateLAN      bool
	useStoredSecret      bool
}

type ephemeralSourceAuth struct {
	provider             arkv1.MigrationProvider
	endpointURL          string
	nodeName             string
	tokenID              string
	tokenSecret          string
	caPEM                string
	tlsFingerprintSHA256 string
	allowPrivateLAN      bool
	useStoredSecret      bool
	nbdPullURIs          []string
	guestOS              arkv1.MigrationGuestOs
	skipVirtIOInject     bool
	autoCutover          bool
	diskSizeGiB          uint64
	stagingDVName        string
}

type managedMigration struct {
	view                 *arkv1.MigrationJobView
	auth                 *ephemeralSourceAuth
	inFlightOp           string
	cutoverCommitPending bool
	cutoverBootEntered   bool
	stagingDVCreated     bool
	pendingMarkBooted    bool
}

type persistedMigrationRecord struct {
	ViewJSON             json.RawMessage `json:"view"`
	Provider             int32           `json:"provider"`
	EndpointURL          string          `json:"endpoint_url,omitempty"`
	NodeName             string          `json:"node_name,omitempty"`
	AllowPrivateLAN      bool            `json:"allow_private_lan"`
	UseStoredSecret      bool            `json:"use_stored_secret"`
	NBDPullURIs          []string        `json:"nbd_pull_uris,omitempty"`
	GuestOS              int32           `json:"guest_os"`
	SkipVirtIOInject     bool            `json:"skip_virtio_inject"`
	AutoCutover          bool            `json:"auto_cutover"`
	DiskSizeGiB          uint64          `json:"disk_size_gib"`
	StagingDVName        string          `json:"staging_dv_name,omitempty"`
	CutoverCommitPending bool            `json:"cutover_commit_pending"`
	CutoverBootEntered   bool            `json:"cutover_boot_entered"`
	StagingDVCreated     bool            `json:"staging_dv_created"`
	PendingMarkBooted    bool            `json:"pending_mark_booted"`
}

type ManagerOptions struct {
	Store             *cache.Store
	Engine            *gitengine.Engine
	PluginMgr         *plugins.Manager
	Staging           StagingStorage
	PoolResolver      func(name string) (string, error)
	PostCommit        PostCommitNotifyFunc
	PollInterval      time.Duration
	Observer          TraceObserver
	Context           context.Context
	StatePath         string
	WaitForTargetBoot bool
	TargetBootChecker func(ctx context.Context, tenant, name, revID string) (bool, error)
}

type subscriber struct {
	tenant string
	ch     chan *arkv1.WatchMigrationsResponse
}

type Manager struct {
	store             *cache.Store
	engine            *gitengine.Engine
	pluginMgr         *plugins.Manager
	staging           StagingStorage
	poolResolver      func(string) (string, error)
	postCommit        PostCommitNotifyFunc
	pollInterval      time.Duration
	observer          TraceObserver
	client            *Client
	bgCtx             context.Context
	statePath         string
	waitForTargetBoot bool
	targetBootChecker func(ctx context.Context, tenant, name, revID string) (bool, error)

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
		store:             opts.Store,
		engine:            opts.Engine,
		pluginMgr:         opts.PluginMgr,
		staging:           opts.Staging,
		poolResolver:      opts.PoolResolver,
		postCommit:        opts.PostCommit,
		pollInterval:      poll,
		observer:          opts.Observer,
		client:            NewClient(),
		bgCtx:             ctx,
		statePath:         strings.TrimSpace(opts.StatePath),
		waitForTargetBoot: opts.WaitForTargetBoot,
		targetBootChecker: opts.TargetBootChecker,
		jobs:              make(map[string]*managedMigration),
		macFence:          make(map[string]string),
		ipFence:           make(map[string]string),
		subs:              make(map[uint64]subscriber),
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

func (m *Manager) RehydrateFromDiskAndGit(ctx context.Context) error {
	if m == nil || m.statePath == "" {
		return nil
	}
	raw, err := os.ReadFile(m.statePath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read migration state %s: %w", m.statePath, err)
	}
	var records []persistedMigrationRecord
	if err := json.Unmarshal(raw, &records); err != nil {
		return fmt.Errorf("decode migration state %s: %w", m.statePath, err)
	}
	var files map[string][]byte
	if m.engine != nil {
		files, _ = m.engine.CurrentTreeFiles()
	}

	m.mu.Lock()
	var startPoller bool
	for _, recData := range records {
		var view arkv1.MigrationJobView
		if err := protojson.Unmarshal(recData.ViewJSON, &view); err != nil {
			continue
		}
		if view.Id == "" {
			continue
		}
		vmPath, _ := adapters.ManifestPath(view.TenantId, arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, view.Name)
		_, vmInGit := files[vmPath]
		cutoverEntered := recData.CutoverBootEntered
		commitPending := recData.CutoverCommitPending
		pendingMark := recData.PendingMarkBooted
		if commitPending {
			if vmInGit {
				cutoverEntered = true
				commitPending = false
				pendingMark = true
				view.SourceVmUntouched = false
				view.ReadyForCutover = false
				view.Phase = arkv1.MigrationPhase_MIGRATION_PHASE_CUTOVER_BOOT
				view.PhaseHistory = appendPhaseUnique(view.PhaseHistory, arkv1.MigrationPhase_MIGRATION_PHASE_CUTOVER_BOOT)
			} else {
				commitPending = false
				view.Phase = arkv1.MigrationPhase_MIGRATION_PHASE_FAILED
				view.ErrorMessage = "cutover git commit did not land before restart"
			}
		}
		if cutoverEntered && m.store != nil && view.TargetWorkloadId != "" {
			for _, nic := range view.NicMappings {
				if ip := strings.TrimSpace(nic.GetStaticIp()); ip != "" {
					_ = m.store.ReserveIP(ip, view.TargetWorkloadId)
				}
			}
		}
		var authObj *ephemeralSourceAuth
		if !cutoverEntered && view.SourceVmUntouched {
			authObj = &ephemeralSourceAuth{
				provider:         arkv1.MigrationProvider(recData.Provider),
				endpointURL:      recData.EndpointURL,
				nodeName:         recData.NodeName,
				allowPrivateLAN:  recData.AllowPrivateLAN,
				useStoredSecret:  recData.UseStoredSecret,
				nbdPullURIs:      append([]string(nil), recData.NBDPullURIs...),
				guestOS:          arkv1.MigrationGuestOs(recData.GuestOS),
				skipVirtIOInject: recData.SkipVirtIOInject,
				autoCutover:      recData.AutoCutover,
				diskSizeGiB:      recData.DiskSizeGiB,
				stagingDVName:    recData.StagingDVName,
			}
		}
		m.jobs[view.Id] = &managedMigration{
			view:                 &view,
			auth:                 authObj,
			cutoverCommitPending: commitPending,
			cutoverBootEntered:   cutoverEntered,
			stagingDVCreated:     recData.StagingDVCreated,
			pendingMarkBooted:    pendingMark,
		}
		if view.SourceVmUntouched && !cutoverEntered &&
			view.Phase != arkv1.MigrationPhase_MIGRATION_PHASE_COMPLETED &&
			view.Phase != arkv1.MigrationPhase_MIGRATION_PHASE_ROLLED_BACK {
			for _, nic := range view.NicMappings {
				if nic == nil {
					continue
				}
				if mac := normalizeMAC(nic.MacAddress); mac != "" {
					m.macFence[mac] = view.Id
				}
				if ip := strings.TrimSpace(nic.StaticIp); ip != "" {
					m.ipFence[ip] = view.Id
				}
			}
		}
		if view.Phase != arkv1.MigrationPhase_MIGRATION_PHASE_COMPLETED &&
			view.Phase != arkv1.MigrationPhase_MIGRATION_PHASE_ROLLED_BACK &&
			view.Phase != arkv1.MigrationPhase_MIGRATION_PHASE_FAILED {
			startPoller = true
		}
		if pendingMark {
			startPoller = true
		}
	}
	if startPoller && !m.pollerOn {
		m.pollerOn = true
		go m.runPoller()
	}
	m.mu.Unlock()
	_ = ctx
	return nil
}

func (m *Manager) persistState() {
	if m == nil || m.statePath == "" {
		return
	}
	m.mu.Lock()
	records := make([]persistedMigrationRecord, 0, len(m.jobs))
	for _, rec := range m.jobs {
		rawView, err := protojson.Marshal(rec.view)
		if err != nil {
			continue
		}
		pr := persistedMigrationRecord{
			ViewJSON:             rawView,
			Provider:             int32(rec.view.Provider),
			CutoverCommitPending: rec.cutoverCommitPending,
			CutoverBootEntered:   rec.cutoverBootEntered,
			StagingDVCreated:     rec.stagingDVCreated,
			PendingMarkBooted:    rec.pendingMarkBooted,
		}
		if rec.auth != nil {
			pr.Provider = int32(rec.auth.provider)
			pr.EndpointURL = rec.auth.endpointURL
			pr.NodeName = rec.auth.nodeName
			pr.AllowPrivateLAN = rec.auth.allowPrivateLAN
			pr.UseStoredSecret = rec.auth.useStoredSecret
			pr.NBDPullURIs = append([]string(nil), rec.auth.nbdPullURIs...)
			pr.GuestOS = int32(rec.auth.guestOS)
			pr.SkipVirtIOInject = rec.auth.skipVirtIOInject
			pr.AutoCutover = rec.auth.autoCutover
			pr.DiskSizeGiB = rec.auth.diskSizeGiB
			pr.StagingDVName = rec.auth.stagingDVName
		}
		records = append(records, pr)
	}
	m.mu.Unlock()
	sort.Slice(records, func(i, j int) bool {
		return string(records[i].ViewJSON) < string(records[j].ViewJSON)
	})
	payload, err := json.MarshalIndent(records, "", "  ")
	if err != nil {
		log.Printf("marshal migration state: %v", err)
		return
	}
	if err := os.MkdirAll(filepath.Dir(m.statePath), 0o700); err != nil {
		log.Printf("mkdir migration state dir: %v", err)
		return
	}
	tmpPath := fmt.Sprintf("%s.tmp.%d", m.statePath, time.Now().UnixNano())
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		log.Printf("open migration state temp: %v", err)
		return
	}
	if _, err := f.Write(payload); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return
	}
	_ = f.Close()
	if err := os.Rename(tmpPath, m.statePath); err != nil {
		_ = os.Remove(tmpPath)
		log.Printf("rename migration state: %v", err)
	}
}

func validateCleanHTTPSURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("%w: endpoint_url is required", ErrInvalidMigrationRequest)
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Scheme != "https" || strings.TrimSpace(u.Host) == "" {
		return "", fmt.Errorf("%w: endpoint_url must be a valid https URL", ErrInvalidMigrationRequest)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("%w: credentials, query, or fragment in endpoint_url are forbidden", ErrInvalidMigrationRequest)
	}
	return strings.TrimRight(u.String(), "/"), nil
}

func validateNBDPullURI(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("%w: nbd_pull_uri is required", ErrInvalidMigrationRequest)
	}
	if strings.HasPrefix(trimmed, "nbds://") || strings.HasPrefix(trimmed, "nbds+unix://") {
		return "", fmt.Errorf("%w: nbds:// TLS transport is not yet supported", ErrInvalidMigrationRequest)
	}
	if !strings.HasPrefix(trimmed, "nbd://") {
		return "", fmt.Errorf("%w: nbd_pull_uri must use nbd:// scheme", ErrInvalidMigrationRequest)
	}
	if strings.ContainsAny(trimmed, " \t\r\n?#@") {
		return "", fmt.Errorf("%w: credentials, query, fragment, or whitespace in nbd_pull_uri are forbidden", ErrInvalidMigrationRequest)
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Scheme != "nbd" || strings.TrimSpace(u.Host) == "" {
		return "", fmt.Errorf("%w: invalid nbd_pull_uri", ErrInvalidMigrationRequest)
	}
	return trimmed, nil
}

func (m *Manager) resolveSourceConfig(ctx context.Context, src *arkv1.MigrationEndpointAuth) (resolvedSource, error) {
	if src == nil {
		return resolvedSource{}, fmt.Errorf("%w: source is required", ErrInvalidMigrationRequest)
	}
	switch src.Provider {
	case arkv1.MigrationProvider_MIGRATION_PROVIDER_PROXMOX:
	case arkv1.MigrationProvider_MIGRATION_PROVIDER_NBD:
		ep := ""
		if strings.TrimSpace(src.EndpointUrl) != "" {
			clean, err := validateCleanHTTPSURL(src.EndpointUrl)
			if err != nil {
				return resolvedSource{}, err
			}
			ep = clean
		}
		return resolvedSource{
			provider:        src.Provider,
			endpointURL:     ep,
			nodeName:        strings.TrimSpace(src.NodeName),
			allowPrivateLAN: src.AllowPrivateLan,
		}, nil
	default:
		return resolvedSource{}, fmt.Errorf("%w: unsupported provider; supported providers are proxmox and nbd", ErrInvalidMigrationRequest)
	}

	if src.UseStoredPluginSecret {
		if m.pluginMgr == nil {
			return resolvedSource{}, fmt.Errorf("%w: plugin secret store unavailable", ErrInvalidMigrationRequest)
		}
		sec := m.pluginMgr.SecretStore()
		tid, hasTID, err := sec.ReadInternalSecretValue(ctx, PluginID, "PVE_API_TOKEN_ID")
		if err != nil {
			return resolvedSource{}, fmt.Errorf("read stored PVE_API_TOKEN_ID: %w", err)
		}
		tsec, hasTSec, err := sec.ReadInternalSecretValue(ctx, PluginID, "PVE_API_TOKEN_SECRET")
		if err != nil {
			return resolvedSource{}, fmt.Errorf("read stored PVE_API_TOKEN_SECRET: %w", err)
		}
		rawEP, hasEP, err := sec.ReadInternalSecretValue(ctx, PluginID, "PVE_ENDPOINT_URL")
		if err != nil {
			return resolvedSource{}, fmt.Errorf("read stored PVE_ENDPOINT_URL: %w", err)
		}
		caPEM, _, err := sec.ReadInternalSecretValue(ctx, PluginID, "PVE_CA_PEM")
		if err != nil {
			return resolvedSource{}, fmt.Errorf("read stored PVE_CA_PEM: %w", err)
		}
		tlsFP, _, err := sec.ReadInternalSecretValue(ctx, PluginID, "PVE_TLS_FINGERPRINT_SHA256")
		if err != nil {
			return resolvedSource{}, fmt.Errorf("read stored PVE_TLS_FINGERPRINT_SHA256: %w", err)
		}
		if !hasTID || strings.TrimSpace(tid) == "" || !hasTSec || strings.TrimSpace(tsec) == "" {
			return resolvedSource{}, fmt.Errorf("%w: stored PVE_API_TOKEN_ID and PVE_API_TOKEN_SECRET are required", ErrInvalidMigrationRequest)
		}
		if !hasEP || strings.TrimSpace(rawEP) == "" {
			return resolvedSource{}, fmt.Errorf("%w: stored PVE_ENDPOINT_URL must be configured with stored Proxmox credentials", ErrInvalidMigrationRequest)
		}
		pinnedEP, err := validateCleanHTTPSURL(rawEP)
		if err != nil {
			return resolvedSource{}, err
		}
		if callerEP := strings.TrimSpace(src.EndpointUrl); callerEP != "" {
			normCaller, err := validateCleanHTTPSURL(callerEP)
			if err != nil {
				return resolvedSource{}, err
			}
			if normCaller != pinnedEP {
				return resolvedSource{}, fmt.Errorf("%w: stored Proxmox secret forbids caller-supplied endpoint_url override", ErrInvalidMigrationRequest)
			}
		}
		if callerCA := strings.TrimSpace(src.CaPem); callerCA != "" && callerCA != strings.TrimSpace(caPEM) {
			return resolvedSource{}, fmt.Errorf("%w: stored Proxmox secret forbids caller-supplied ca_pem override", ErrInvalidMigrationRequest)
		}
		if callerFP := strings.TrimSpace(src.TlsFingerprintSha256); callerFP != "" && !strings.EqualFold(callerFP, strings.TrimSpace(tlsFP)) {
			return resolvedSource{}, fmt.Errorf("%w: stored Proxmox secret forbids caller-supplied tls_fingerprint_sha256 override", ErrInvalidMigrationRequest)
		}
		return resolvedSource{
			provider:             src.Provider,
			endpointURL:          pinnedEP,
			nodeName:             strings.TrimSpace(src.NodeName),
			tokenID:              strings.TrimSpace(tid),
			tokenSecret:          strings.TrimSpace(tsec),
			caPEM:                strings.TrimSpace(caPEM),
			tlsFingerprintSHA256: strings.TrimSpace(tlsFP),
			allowPrivateLAN:      src.AllowPrivateLan,
			useStoredSecret:      true,
		}, nil
	}

	ep, err := validateCleanHTTPSURL(src.EndpointUrl)
	if err != nil {
		return resolvedSource{}, err
	}
	tid := strings.TrimSpace(src.TokenId)
	tsec := strings.TrimSpace(src.TokenSecret)
	if tid == "" || tsec == "" {
		return resolvedSource{}, fmt.Errorf("%w: Proxmox token_id and token_secret are required", ErrInvalidMigrationRequest)
	}
	return resolvedSource{
		provider:             src.Provider,
		endpointURL:          ep,
		nodeName:             strings.TrimSpace(src.NodeName),
		tokenID:              tid,
		tokenSecret:          tsec,
		caPEM:                strings.TrimSpace(src.CaPem),
		tlsFingerprintSHA256: strings.TrimSpace(src.TlsFingerprintSha256),
		allowPrivateLAN:      src.AllowPrivateLan,
		useStoredSecret:      false,
	}, nil
}

func (m *Manager) DiscoverSourceVms(ctx context.Context, req *arkv1.DiscoverSourceVmsRequest) (*arkv1.DiscoverSourceVmsResponse, error) {
	ep, tok, err := m.endpoint(ctx)
	if err != nil {
		return nil, err
	}
	src := req.GetSource()
	if src == nil || src.Provider != arkv1.MigrationProvider_MIGRATION_PROVIDER_PROXMOX {
		return nil, fmt.Errorf("%w: source VM discovery currently supports proxmox only", ErrInvalidMigrationRequest)
	}
	resolved, err := m.resolveSourceConfig(ctx, src)
	if err != nil {
		return nil, err
	}
	wireReq := WireDiscoverRequest{
		Provider:        "proxmox",
		NodeName:        resolved.nodeName,
		AllowPrivateLAN: resolved.allowPrivateLAN,
	}
	if !resolved.useStoredSecret {
		wireReq.EndpointURL = resolved.endpointURL
		wireReq.TokenID = resolved.tokenID
		wireReq.TokenSecret = resolved.tokenSecret
		wireReq.CAPEM = resolved.caPEM
		wireReq.TLSFingerprintSHA256 = resolved.tlsFingerprintSHA256
	}
	resp, err := m.client.Discover(ctx, ep, tok, wireReq)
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
	resolved, rErr := m.resolveSourceConfig(ctx, src)
	if rErr != nil {
		return nil, nil, rErr
	}
	if len(req.GetNbdPullUris()) == 0 {
		return nil, nil, fmt.Errorf("%w: at least one nbd:// pull URI is required", ErrInvalidMigrationRequest)
	}
	if len(req.GetNbdPullUris()) > 1 {
		return nil, nil, fmt.Errorf("%w: multi-disk warm migration is not yet supported", ErrInvalidMigrationRequest)
	}
	nbdURI, nErr := validateNBDPullURI(req.GetNbdPullUris()[0])
	if nErr != nil {
		return nil, nil, nErr
	}
	pool := strings.TrimSpace(req.GetTargetStoragePool())
	if pool != "" && m.poolResolver != nil {
		resolvedPool, pErr := m.poolResolver(pool)
		if pErr != nil {
			return nil, nil, fmt.Errorf("%w: %v", ErrInvalidMigrationRequest, pErr)
		}
		pool = resolvedPool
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
	vmPath, pathErr := adapters.ManifestPath(tenant, arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, targetName)
	if pathErr != nil {
		return nil, nil, pathErr
	}
	if m.engine != nil {
		if cur, treeErr := m.engine.CurrentTreeFiles(); treeErr == nil {
			if err := checkGitManifestCollisions(cur, vmPath, req.GetNicMappings()); err != nil {
				return nil, nil, err
			}
		}
	}

	jobID := newMigrationJobID()
	stagingDVName := fmt.Sprintf("mig-%s-disk-0", jobID)

	diskSizeGiB := uint64(8)
	var vcpu uint32 = 2
	var memMiB uint64 = 2048
	nodeName := resolved.nodeName
	sourceVMID := strings.TrimSpace(req.GetSourceVmId())
	var wireDisks []WireDiskSpec
	if resolved.provider == arkv1.MigrationProvider_MIGRATION_PROVIDER_PROXMOX {
		parsedID, pErr := strconv.ParseUint(sourceVMID, 10, 32)
		if pErr != nil || parsedID == 0 {
			return nil, nil, fmt.Errorf("%w: numeric source_vm_id is required for proxmox migrations", ErrInvalidMigrationRequest)
		}
		discReq := WireDiscoverRequest{
			Provider:        "proxmox",
			NodeName:        nodeName,
			AllowPrivateLAN: resolved.allowPrivateLAN,
		}
		if !resolved.useStoredSecret {
			discReq.EndpointURL = resolved.endpointURL
			discReq.TokenID = resolved.tokenID
			discReq.TokenSecret = resolved.tokenSecret
			discReq.CAPEM = resolved.caPEM
			discReq.TLSFingerprintSHA256 = resolved.tlsFingerprintSHA256
		}
		disc, dErr := m.client.Discover(ctx, ep, tok, discReq)
		if dErr != nil {
			return nil, nil, dErr
		}
		for _, vm := range disc.VMs {
			if vm.SourceVMID == sourceVMID && (nodeName == "" || vm.NodeName == nodeName) {
				if len(vm.Disks) > 1 {
					return nil, nil, fmt.Errorf("%w: multi-disk VM (%d disks) is not yet supported", ErrInvalidMigrationRequest, len(vm.Disks))
				}
				if nodeName == "" {
					nodeName = vm.NodeName
				}
				if vm.VCPU > 0 {
					vcpu = vm.VCPU
				}
				if vm.MemoryMiB > 0 {
					memMiB = vm.MemoryMiB
				}
				if len(vm.Disks) == 1 {
					if vm.Disks[0].SizeBytes > 0 {
						gb := (vm.Disks[0].SizeBytes + (1<<30 - 1)) / (1 << 30)
						if gb >= 1 {
							diskSizeGiB = gb
						}
					}
					dvCopy := stagingDVName
					wireDisks = append(wireDisks, WireDiskSpec{
						DiskID:           vm.Disks[0].DiskID,
						SourceURI:        nbdURI,
						TargetURI:        "",
						SizeBytes:        vm.Disks[0].SizeBytes,
						Extents:          []any{},
						TargetDataVolume: &dvCopy,
					})
				}
				break
			}
		}
		if nodeName == "" {
			return nil, nil, fmt.Errorf("%w: source_node is required for proxmox migrations", ErrInvalidMigrationRequest)
		}
	}
	if len(wireDisks) == 0 {
		dvCopy := stagingDVName
		wireDisks = append(wireDisks, WireDiskSpec{
			DiskID:           "disk-0",
			SourceURI:        nbdURI,
			TargetURI:        "",
			SizeBytes:        diskSizeGiB * (1 << 30),
			Extents:          []any{},
			TargetDataVolume: &dvCopy,
		})
	}

	if err := m.acquireFence(jobID, req.GetNicMappings()); err != nil {
		return nil, nil, err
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
		Provider:          wireProvider(resolved.provider),
		Disks:             wireDisks,
		NBDPullURIs:       []string{nbdURI},
		AllowPrivateLAN:   resolved.allowPrivateLAN,
		SourceEndpoint:    resolved.endpointURL,
		SourceNode:        nodeName,
		SourceVMID:        sourceVMID,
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
	view.SourceEndpoint = resolved.endpointURL
	view.SourceNode = nodeName
	view.SourceVmId = sourceVMID

	rec := &managedMigration{
		view: view,
		auth: &ephemeralSourceAuth{
			provider:             resolved.provider,
			endpointURL:          resolved.endpointURL,
			nodeName:             nodeName,
			tokenID:              resolved.tokenID,
			tokenSecret:          resolved.tokenSecret,
			caPEM:                resolved.caPEM,
			tlsFingerprintSHA256: resolved.tlsFingerprintSHA256,
			allowPrivateLAN:      resolved.allowPrivateLAN,
			useStoredSecret:      resolved.useStoredSecret,
			nbdPullURIs:          []string{nbdURI},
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
	m.persistState()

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
	if rec.inFlightOp != "" {
		m.mu.Unlock()
		return nil, nil, nil, fmt.Errorf("%w: job %s has %s in progress", ErrCutoverPrecondition, id, rec.inFlightOp)
	}
	if !rec.view.SourceVmUntouched || rec.cutoverBootEntered || rec.cutoverCommitPending {
		m.mu.Unlock()
		return nil, nil, nil, fmt.Errorf("%w: job %s already passed cutover boundary", ErrCutoverPrecondition, id)
	}
	if rec.auth == nil {
		m.mu.Unlock()
		return nil, nil, nil, fmt.Errorf("%w: job %s missing source metadata", ErrCutoverPrecondition, id)
	}
	rec.inFlightOp = "cutover"
	authCopy := *rec.auth
	curPhase := rec.view.Phase
	jobID := rec.view.Id
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		rec.inFlightOp = ""
		m.mu.Unlock()
	}()

	if curPhase != arkv1.MigrationPhase_MIGRATION_PHASE_DELTA_SYNC &&
		curPhase != arkv1.MigrationPhase_MIGRATION_PHASE_VIRTIO_INJECT &&
		curPhase != arkv1.MigrationPhase_MIGRATION_PHASE_CUTOVER_QUIESCE {
		if latest, lErr := m.client.GetMigration(ctx, ep, tok, jobID); lErr == nil {
			m.mu.Lock()
			m.applyWireUpdateLocked(rec, latest)
			curPhase = rec.view.Phase
			m.mu.Unlock()
		}
		if curPhase != arkv1.MigrationPhase_MIGRATION_PHASE_DELTA_SYNC &&
			curPhase != arkv1.MigrationPhase_MIGRATION_PHASE_VIRTIO_INJECT {
			return nil, nil, nil, fmt.Errorf("%w: job %s is in phase %s", ErrCutoverPrecondition, id, curPhase.String())
		}
	}

	m.mu.Lock()
	viewCopy := proto.Clone(rec.view).(*arkv1.MigrationJobView)
	m.mu.Unlock()

	var cutoverReq WireCutoverRequest
	cutoverReq.AllowPrivateLAN = authCopy.allowPrivateLAN
	cutoverReq.SkipVirtIOInject = authCopy.skipVirtIOInject
	cutoverReq.GuestOS = guestOSWire(authCopy.guestOS)
	cutoverReq.NBDPullURIs = append([]string(nil), authCopy.nbdPullURIs...)
	cutoverReq.NodeName = authCopy.nodeName
	if authCopy.provider == arkv1.MigrationProvider_MIGRATION_PROVIDER_PROXMOX {
		parsedVMID, pErr := strconv.ParseUint(strings.TrimSpace(viewCopy.SourceVmId), 10, 32)
		if pErr != nil || parsedVMID == 0 {
			return nil, nil, nil, fmt.Errorf("%w: numeric source_vm_id is required for proxmox cutover", ErrCutoverPrecondition)
		}
		cutoverReq.VMID = uint32(parsedVMID)
		if authCopy.useStoredSecret {
			if _, err := m.resolveSourceConfig(ctx, &arkv1.MigrationEndpointAuth{
				Provider:              arkv1.MigrationProvider_MIGRATION_PROVIDER_PROXMOX,
				UseStoredPluginSecret: true,
				AllowPrivateLan:       authCopy.allowPrivateLAN,
			}); err != nil {
				return nil, nil, nil, err
			}
		} else {
			if strings.TrimSpace(authCopy.tokenID) == "" || strings.TrimSpace(authCopy.tokenSecret) == "" || strings.TrimSpace(authCopy.endpointURL) == "" {
				return nil, nil, nil, fmt.Errorf("%w: proxmox credentials required for cutover", ErrCutoverPrecondition)
			}
			cutoverReq.EndpointURL = authCopy.endpointURL
			cutoverReq.TokenID = authCopy.tokenID
			cutoverReq.TokenSecret = authCopy.tokenSecret
			cutoverReq.CAPEM = authCopy.caPEM
			cutoverReq.TLSFingerprintSHA256 = authCopy.tlsFingerprintSHA256
		}
	}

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
	cutoverReq.CDIUploadURL = uploadURL
	cutoverReq.CDIUploadToken = uploadToken
	cutoverReq.CDICAPEM = cdiCAPEM

	wireJob, cErr := m.client.Cutover(ctx, ep, tok, viewCopy.Id, cutoverReq)
	if cErr != nil {
		m.mu.Lock()
		rec.view.Phase = arkv1.MigrationPhase_MIGRATION_PHASE_FAILED
		rec.view.ErrorMessage = cErr.Error()
		rec.view.UpdatedAt = timestamppb.Now()
		snap := proto.Clone(rec.view).(*arkv1.MigrationJobView)
		m.publishLocked(arkv1.WatchEventType_WATCH_EVENT_TYPE_UPSERT, snap, "")
		m.mu.Unlock()
		m.persistState()
		return nil, nil, nil, cErr
	}

	m.mu.Lock()
	m.applyWireUpdateLocked(rec, wireJob)
	m.mu.Unlock()
	m.persistState()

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

	m.mu.Lock()
	rec.cutoverCommitPending = true
	m.mu.Unlock()
	m.persistState()

	var ev *arkv1.ActivityEvent
	var rev *arkv1.RevisionRef
	var commitErr error
	if m.engine != nil {
		ev, rev, _, commitErr = m.engine.CommitWithLeaseCheck(
			ctx, actor, sourceIP, viewCopy.TenantId, "",
			"Cutover warm migration "+viewCopy.Id+" -> "+viewCopy.Name,
			arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "",
			&arkv1.ValidationTiming{PreflightUs: 80, DryRunMs: 4, ReconcileMs: 10},
			nil,
			func(_ string, cur map[string][]byte, _ func(string) string) (*gitengine.LeaseCommitResult, error) {
				if err := checkGitManifestCollisions(cur, vmPath, viewCopy.NicMappings); err != nil {
					return nil, err
				}
				if m.store != nil {
					for _, nic := range viewCopy.NicMappings {
						if ip := strings.TrimSpace(nic.GetStaticIp()); ip != "" {
							if owner, taken := m.store.HasIP(ip); taken && owner != viewCopy.Name {
								return nil, fmt.Errorf("%w: IP %s already allocated to %s", ErrIdentityConflict, ip, owner)
							}
						}
					}
				}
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
						StateLabel: "CutoverBoot",
					}},
				}, nil
			},
		)
		if commitErr != nil {
			landed := false
			if !errors.Is(commitErr, ErrIdentityConflict) {
				if curAfter, tErr := m.engine.CurrentTreeFiles(); tErr == nil {
					if raw, ok := curAfter[vmPath]; ok && bytes.Equal(raw, vmYAML) {
						landed = true
					}
				}
			}
			if !landed {
				m.mu.Lock()
				rec.cutoverCommitPending = false
				rec.view.Phase = arkv1.MigrationPhase_MIGRATION_PHASE_FAILED
				rec.view.ErrorMessage = commitErr.Error()
				rec.view.UpdatedAt = timestamppb.Now()
				snap := proto.Clone(rec.view).(*arkv1.MigrationJobView)
				m.publishLocked(arkv1.WatchEventType_WATCH_EVENT_TYPE_UPSERT, snap, "")
				m.mu.Unlock()
				m.persistState()
				return nil, nil, nil, commitErr
			}
		}
	}

	revID := ""
	if rev != nil {
		revID = rev.Id
	}
	wl := buildCutoverWorkloadProto(viewCopy, rev)
	if m.store != nil {
		m.store.UpsertWorkload(wl)
		for _, nic := range viewCopy.NicMappings {
			if ip := strings.TrimSpace(nic.GetStaticIp()); ip != "" {
				if rErr := m.store.ReserveIP(ip, wl.Id); rErr != nil {
					log.Printf("reserve cutover ip %s for %s: %v", ip, wl.Id, rErr)
				}
			}
		}
		if ev != nil {
			m.store.RecordActivity(ev)
		}
	}
	m.releaseFence(viewCopy.Id)

	m.mu.Lock()
	rec.cutoverCommitPending = false
	rec.cutoverBootEntered = true
	rec.pendingMarkBooted = true
	rec.view.SourceVmUntouched = false
	rec.view.ReadyForCutover = false
	rec.view.TargetWorkloadId = wl.Id
	rec.view.CutoverRevisionId = revID
	rec.view.Phase = arkv1.MigrationPhase_MIGRATION_PHASE_CUTOVER_BOOT
	rec.view.PhaseHistory = appendPhaseUnique(rec.view.PhaseHistory, arkv1.MigrationPhase_MIGRATION_PHASE_CUTOVER_BOOT)
	rec.view.UpdatedAt = timestamppb.Now()
	rec.auth = nil
	shouldStartPoller := !m.pollerOn
	m.pollerOn = true
	snap := proto.Clone(rec.view).(*arkv1.MigrationJobView)
	m.publishLocked(arkv1.WatchEventType_WATCH_EVENT_TYPE_UPSERT, snap, "")
	m.mu.Unlock()
	m.persistState()
	if shouldStartPoller {
		go m.runPoller()
	}

	if m.postCommit != nil && rev != nil {
		m.postCommit(ctx, rev.Id, viewCopy.TenantId, []string{vmPath})
	}
	var receipt *arkv1.MutationReceipt
	if rev != nil && ev != nil {
		receipt = &arkv1.MutationReceipt{Revision: rev, Timing: ev.Timing, ActivityId: ev.Id}
	}

	if m.waitForTargetBoot {
		ready, _ := m.isTargetBootReady(ctx, viewCopy.TenantId, viewCopy.Name, revID)
		if !ready {
			return snap, wl, receipt, nil
		}
	}

	finalSnap, mbErr := m.tryFinalizeMarkBooted(ctx, ep, tok, rec, wl.Id, revID)
	if mbErr != nil {
		return snap, wl, receipt, mbErr
	}
	if m.observer != nil {
		m.observer.OnPhaseObserved(viewCopy.Id, finalSnap.Phase, false, false, true, true, true, finalSnap.CheckpointVersion)
	}
	return finalSnap, wl, receipt, nil
}

func (m *Manager) isTargetBootReady(ctx context.Context, tenant, name, revID string) (bool, error) {
	if m.targetBootChecker != nil {
		return m.targetBootChecker(ctx, tenant, name, revID)
	}
	if m.store == nil {
		return false, nil
	}
	wl, ok := m.store.GetWorkload(tenant, name)
	if !ok || wl == nil {
		return false, nil
	}
	if revID != "" && wl.Revision != nil && wl.Revision.Id != "" && wl.Revision.Id != revID {
		return false, nil
	}
	return wl.Status == arkv1.WorkloadStatus_WORKLOAD_STATUS_RUNNING, nil
}

func (m *Manager) tryFinalizeMarkBooted(
	ctx context.Context,
	ep, tok string,
	rec *managedMigration,
	targetWorkloadID, revID string,
) (*arkv1.MigrationJobView, error) {
	booted, err := m.client.MarkBooted(ctx, ep, tok, rec.view.Id, WireMarkBootedRequest{
		TargetWorkloadID:  targetWorkloadID,
		CutoverRevisionID: revID,
		Success:           true,
	})
	if err != nil {
		m.mu.Lock()
		rec.pendingMarkBooted = true
		rec.view.ErrorMessage = err.Error()
		rec.view.UpdatedAt = timestamppb.Now()
		snap := proto.Clone(rec.view).(*arkv1.MigrationJobView)
		m.publishLocked(arkv1.WatchEventType_WATCH_EVENT_TYPE_UPSERT, snap, "")
		m.mu.Unlock()
		m.persistState()
		return snap, err
	}
	m.mu.Lock()
	if booted != nil {
		m.applyWireUpdateLocked(rec, booted)
	}
	rec.pendingMarkBooted = false
	rec.view.Phase = arkv1.MigrationPhase_MIGRATION_PHASE_COMPLETED
	rec.view.PhaseHistory = appendPhaseUnique(rec.view.PhaseHistory, arkv1.MigrationPhase_MIGRATION_PHASE_CUTOVER_BOOT)
	rec.view.PhaseHistory = appendPhaseUnique(rec.view.PhaseHistory, arkv1.MigrationPhase_MIGRATION_PHASE_COMPLETED)
	rec.view.SourceVmUntouched = false
	rec.view.ReadyForCutover = false
	rec.view.TargetWorkloadId = targetWorkloadID
	rec.view.CutoverRevisionId = revID
	rec.view.OverallProgressPct = 100
	rec.view.ErrorMessage = ""
	rec.view.UpdatedAt = timestamppb.Now()
	snap := proto.Clone(rec.view).(*arkv1.MigrationJobView)
	m.publishLocked(arkv1.WatchEventType_WATCH_EVENT_TYPE_UPSERT, snap, "")
	m.mu.Unlock()
	m.persistState()
	return snap, nil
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
	if rec.inFlightOp != "" {
		m.mu.Unlock()
		return nil, nil, fmt.Errorf("%w: job %s has %s in progress", ErrCutoverPrecondition, id, rec.inFlightOp)
	}
	if !rec.view.SourceVmUntouched || rec.cutoverBootEntered || rec.cutoverCommitPending {
		m.mu.Unlock()
		return nil, nil, fmt.Errorf("%w: job %s cannot rollback after cutover commit", ErrRollbackUnsafePostCutover, id)
	}
	rec.inFlightOp = "rollback"
	var authCopy ephemeralSourceAuth
	if rec.auth != nil {
		authCopy = *rec.auth
	}
	dvCreated := rec.stagingDVCreated
	viewCopy := proto.Clone(rec.view).(*arkv1.MigrationJobView)
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		rec.inFlightOp = ""
		m.mu.Unlock()
	}()

	ep, tok, err := m.endpoint(ctx)
	if err != nil {
		return nil, nil, err
	}

	if dvCreated && m.staging != nil && authCopy.stagingDVName != "" {
		if delErr := m.staging.DeleteMigrationStagingObjects(ctx, authCopy.stagingDVName); delErr != nil {
			return nil, nil, fmt.Errorf("cleanup staging DataVolume before rollback: %w", delErr)
		}
		m.mu.Lock()
		rec.stagingDVCreated = false
		m.mu.Unlock()
		m.persistState()
		if m.observer != nil {
			m.observer.OnCleanupOrphanDV(id)
		}
	}

	rbReq := WireRollbackRequest{
		NodeName:        authCopy.nodeName,
		AllowPrivateLAN: authCopy.allowPrivateLAN,
	}
	if parsed, pErr := strconv.ParseUint(strings.TrimSpace(viewCopy.SourceVmId), 10, 32); pErr == nil {
		rbReq.VMID = uint32(parsed)
	}
	if authCopy.provider == arkv1.MigrationProvider_MIGRATION_PROVIDER_PROXMOX && !authCopy.useStoredSecret {
		rbReq.EndpointURL = authCopy.endpointURL
		rbReq.TokenID = authCopy.tokenID
		rbReq.TokenSecret = authCopy.tokenSecret
		rbReq.CAPEM = authCopy.caPEM
		rbReq.TLSFingerprintSHA256 = authCopy.tlsFingerprintSHA256
	}
	rbJob, rbErr := m.client.Rollback(ctx, ep, tok, viewCopy.Id, rbReq)
	if rbErr != nil {
		return nil, nil, rbErr
	}

	m.releaseFence(viewCopy.Id)
	m.mu.Lock()
	if rbJob != nil {
		m.applyWireUpdateLocked(rec, rbJob)
	}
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
	m.persistState()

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
			var finalizeIDs []string
			for id, rec := range m.jobs {
				if rec.inFlightOp != "" {
					continue
				}
				if rec.pendingMarkBooted && rec.view.Phase == arkv1.MigrationPhase_MIGRATION_PHASE_CUTOVER_BOOT {
					finalizeIDs = append(finalizeIDs, id)
					continue
				}
				if rec.view.Phase != arkv1.MigrationPhase_MIGRATION_PHASE_COMPLETED &&
					rec.view.Phase != arkv1.MigrationPhase_MIGRATION_PHASE_ROLLED_BACK &&
					rec.view.Phase != arkv1.MigrationPhase_MIGRATION_PHASE_FAILED {
					activeIDs = append(activeIDs, id)
				}
			}
			if len(activeIDs) == 0 && len(finalizeIDs) == 0 {
				m.pollerOn = false
				m.mu.Unlock()
				return
			}
			m.mu.Unlock()

			ep, tok, err := m.endpoint(m.bgCtx)
			if err != nil {
				continue
			}
			for _, id := range finalizeIDs {
				m.mu.Lock()
				rec, ok := m.jobs[id]
				if !ok || rec.inFlightOp != "" || !rec.pendingMarkBooted {
					m.mu.Unlock()
					continue
				}
				rec.inFlightOp = "mark-booted"
				tenant := rec.view.TenantId
				name := rec.view.Name
				wlID := rec.view.TargetWorkloadId
				revID := rec.view.CutoverRevisionId
				m.mu.Unlock()
				ctx, cancel := context.WithTimeout(m.bgCtx, 5*time.Second)
				ready := true
				if m.waitForTargetBoot {
					ready, _ = m.isTargetBootReady(ctx, tenant, name, revID)
				}
				if ready {
					_, _ = m.tryFinalizeMarkBooted(ctx, ep, tok, rec, wlID, revID)
				}
				cancel()
				m.mu.Lock()
				rec.inFlightOp = ""
				m.mu.Unlock()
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
				if ok && rec.inFlightOp == "" {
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

func checkGitManifestCollisions(cur map[string][]byte, vmPath string, mappings []*arkv1.MigrationNicMapping) error {
	if _, exists := cur[vmPath]; exists {
		return fmt.Errorf("%w: manifest %s already exists", ErrIdentityConflict, vmPath)
	}
	wantMACs := make(map[string]bool)
	wantIPs := make(map[string]bool)
	for _, nic := range mappings {
		if nic == nil {
			continue
		}
		if mac := normalizeMAC(nic.MacAddress); mac != "" {
			wantMACs[mac] = true
		}
		if ip := strings.TrimSpace(nic.StaticIp); ip != "" {
			wantIPs[ip] = true
		}
	}
	if len(wantMACs) == 0 && len(wantIPs) == 0 {
		return nil
	}
	for path, raw := range cur {
		if !strings.HasPrefix(path, "tenants/") || !strings.HasSuffix(path, ".yaml") {
			continue
		}
		var doc any
		if err := yaml.Unmarshal(raw, &doc); err != nil {
			continue
		}
		if foundMAC, foundIP := findIdentityCollision(doc, wantMACs, wantIPs); foundMAC != "" {
			return fmt.Errorf("%w: MAC %s already exists in %s", ErrIdentityConflict, foundMAC, path)
		} else if foundIP != "" {
			return fmt.Errorf("%w: IP %s already exists in %s", ErrIdentityConflict, foundIP, path)
		}
	}
	return nil
}

func findIdentityCollision(node any, wantMACs, wantIPs map[string]bool) (string, string) {
	switch typed := node.(type) {
	case map[string]any:
		for k, v := range typed {
			if s, ok := v.(string); ok {
				switch k {
				case "macAddress", "mac_address", "ovn.kubernetes.io/mac_address":
					if nm := normalizeMAC(s); wantMACs[nm] {
						return nm, ""
					}
				case "ip_address", "ovn.kubernetes.io/ip_address":
					if ip := strings.TrimSpace(s); wantIPs[ip] {
						return "", ip
					}
				}
			}
			if mac, ip := findIdentityCollision(v, wantMACs, wantIPs); mac != "" || ip != "" {
				return mac, ip
			}
		}
	case []any:
		for _, elem := range typed {
			if mac, ip := findIdentityCollision(elem, wantMACs, wantIPs); mac != "" || ip != "" {
				return mac, ip
			}
		}
	}
	return "", ""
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
