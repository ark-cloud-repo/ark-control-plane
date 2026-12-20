package plugins

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	"github.com/ark-cloud-os/ark-control-plane/pkg/gitengine"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"google.golang.org/protobuf/types/known/timestamppb"
)

var (
	ErrPluginNotFound = errors.New("PLUGIN_NOT_FOUND")
)

type HelmRuntimeState string

const (
	HelmStateAbsent          HelmRuntimeState = "Absent"
	HelmStateInstalling      HelmRuntimeState = "Installing"
	HelmStateReady           HelmRuntimeState = "Ready"
	HelmStateDegraded        HelmRuntimeState = "Degraded"
	HelmStateSuspendedOrphan HelmRuntimeState = "SuspendedOrphan"
	HelmStateUninstalling    HelmRuntimeState = "Uninstalling"
)

type PostCommitNotifyFunc func(ctx context.Context, revisionID string, paths []string)

type TraceObserver interface {
	OnUpsertSecret(pluginID string)
	OnAcquireEnableLease(actor, pluginID string)
	OnCommitEnableOrConfigure(actor, pluginID string)
	OnAcquireDisableLease(actor, pluginID string)
	OnCommitDisablePlugin(actor, pluginID string)
	OnAbortLease(actor string)
	OnCleanupOrphanHelm(pluginID string)
}

type pluginRuntime struct {
	desiredInGit     bool
	everDeleted      bool
	helmState        HelmRuntimeState
	helmReady        bool
	helmSeq          uint64
	podSeq           uint64
	secretSeq        uint64
	readyPods        uint32
	desiredPods      uint32
	statusDetail     string
	configJSON       string
	secretRevision   string
	secretKeys       []*arkv1.PluginSecretKeyStatus
	lastReconciledAt time.Time
}

type ManagerOptions struct {
	Store                *cache.Store
	Engine               *gitengine.Engine
	SecretStore          SecretStore
	ClusterClient        PluginClusterClient
	CatalogEntries       []*CatalogEntry
	StandaloneAutoSettle bool
	PostCommit           PostCommitNotifyFunc
	Observer             TraceObserver
	NodeIPsFunc          func() []string
}

type Manager struct {
	mu                   sync.Mutex
	store                *cache.Store
	engine               *gitengine.Engine
	secrets              SecretStore
	cluster              PluginClusterClient
	entries              map[string]*CatalogEntry
	runtime              map[string]*pluginRuntime
	standaloneAutoSettle bool
	postCommit           PostCommitNotifyFunc
	observer             TraceObserver
	nodeIPsFunc          func() []string
	jevRouteResolver     func() string
	endpointOverrides    map[string]string
	opLocks              map[string]*sync.Mutex
}

func (m *Manager) lockPluginOp(id string) func() {
	m.mu.Lock()
	mu, ok := m.opLocks[id]
	if !ok {
		mu = &sync.Mutex{}
		m.opLocks[id] = mu
	}
	m.mu.Unlock()
	mu.Lock()
	return mu.Unlock
}

func NewManager(opts ManagerOptions) *Manager {
	secStore := opts.SecretStore
	if secStore == nil {
		secStore = NewMemorySecretStore()
	}
	entries := opts.CatalogEntries
	if len(entries) == 0 {
		loaded, err := LoadEmbeddedEntries()
		if err == nil {
			entries = loaded
		}
	}
	m := &Manager{
		store:                opts.Store,
		engine:               opts.Engine,
		secrets:              secStore,
		cluster:              opts.ClusterClient,
		entries:              make(map[string]*CatalogEntry, len(entries)),
		runtime:              make(map[string]*pluginRuntime, len(entries)),
		standaloneAutoSettle: opts.StandaloneAutoSettle,
		postCommit:           opts.PostCommit,
		observer:             opts.Observer,
		nodeIPsFunc:          opts.NodeIPsFunc,
		endpointOverrides:    make(map[string]string),
		opLocks:              make(map[string]*sync.Mutex),
	}
	for _, entry := range entries {
		m.entries[entry.Manifest.Id] = entry
		m.runtime[entry.Manifest.Id] = &pluginRuntime{
			helmState:  HelmStateAbsent,
			configJSON: "{}",
			secretKeys: buildSecretKeyStatuses(entry.Secrets, nil, time.Time{}),
		}
	}
	if m.store != nil {
		for _, entry := range entries {
			m.publishPlugin(entry.Manifest.Id)
		}
	}
	return m
}

func (m *Manager) RegisterEntries(entries []*CatalogEntry) {
	ids := make([]string, 0, len(entries))
	m.mu.Lock()
	for _, entry := range entries {
		id := entry.Manifest.Id
		m.entries[id] = entry
		if _, exists := m.runtime[id]; !exists {
			m.runtime[id] = &pluginRuntime{
				helmState:  HelmStateAbsent,
				configJSON: "{}",
				secretKeys: buildSecretKeyStatuses(entry.Secrets, nil, time.Time{}),
			}
		}
		ids = append(ids, id)
	}
	m.mu.Unlock()
	for _, id := range ids {
		m.publishPlugin(id)
	}
}

func (m *Manager) SetJevRouteResolver(fn func() string) {
	m.mu.Lock()
	m.jevRouteResolver = fn
	_, hasJev := m.entries["ai-jev-mcp"]
	m.mu.Unlock()
	if hasJev {
		m.publishPlugin("ai-jev-mcp")
	}
}

func (m *Manager) SetEndpointOverride(pluginID, endpoint string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.endpointOverrides[pluginID] = strings.TrimSpace(endpoint)
}

func (m *Manager) SecretStore() SecretStore {
	return m.secrets
}

func (m *Manager) CatalogEntry(id string) (*CatalogEntry, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	entry, ok := m.entries[strings.TrimSpace(id)]
	return entry, ok
}

func (m *Manager) EnsurePluginsGitSeed(ctx context.Context) error {
	if m == nil || m.engine == nil {
		return nil
	}
	files, err := m.engine.CurrentTreeFiles()
	if err != nil {
		return err
	}
	if _, ok := files[PluginsGitKeepPath]; ok {
		return nil
	}
	_, rev, _, err := m.engine.CommitWithLeaseCheck(
		ctx,
		"system",
		"127.0.0.1",
		"system",
		"",
		"Seed plugins/.gitkeep directory in state.git",
		arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED,
		"",
		nil,
		nil,
		func(_ string, cur map[string][]byte, _ func(string) string) (*gitengine.LeaseCommitResult, error) {
			if _, already := cur[PluginsGitKeepPath]; already {
				return &gitengine.LeaseCommitResult{}, nil
			}
			return &gitengine.LeaseCommitResult{
				Ops: []gitengine.BundleOp{{Path: PluginsGitKeepPath, Content: []byte("")}},
			}, nil
		},
	)
	if err != nil {
		return err
	}
	if m.postCommit != nil && rev != nil {
		m.postCommit(ctx, rev.Id, []string{PluginsGitKeepPath})
	}
	return nil
}

func (m *Manager) RehydrateFromGitAndCluster(ctx context.Context) error {
	if m == nil {
		return nil
	}
	var files map[string][]byte
	if m.engine != nil {
		var err error
		files, err = m.engine.CurrentTreeFiles()
		if err != nil {
			return err
		}
	}

	m.mu.Lock()
	ids := make([]string, 0, len(m.entries))
	for id := range m.entries {
		ids = append(ids, id)
	}
	m.mu.Unlock()
	sort.Strings(ids)

	for _, id := range ids {
		entry, _ := m.CatalogEntry(id)
		secStatuses, nonce, err := m.secrets.GetSecretStatus(ctx, id, entry.Secrets)
		if err != nil {
			return err
		}
		m.mu.Lock()
		rt := m.runtime[id]
		if rt == nil {
			rt = &pluginRuntime{helmState: HelmStateAbsent, configJSON: "{}"}
			m.runtime[id] = rt
		}
		if raw, exists := files[PluginGitPath(id)]; exists {
			rt.desiredInGit = true
			if cfgJSON, gitRev, ok := ExtractPluginConfigFromHelmReleaseYAML(id, raw); ok {
				rt.configJSON = cfgJSON
				if gitRev != "" {
					rt.secretRevision = gitRev
				}
			}
			if m.standaloneAutoSettle && rt.helmState == HelmStateAbsent {
				rt.helmState = HelmStateReady
				rt.helmReady = true
				rt.readyPods = 1
				rt.desiredPods = 1
			}
		} else {
			rt.desiredInGit = false
		}
		if len(secStatuses) > 0 {
			rt.secretKeys = secStatuses
		}
		if rt.secretRevision == "" && nonce != "" {
			rt.secretRevision = nonce
		}
		m.mu.Unlock()
		m.publishPlugin(id)
	}
	return nil
}

func (m *Manager) EnablePlugin(
	ctx context.Context,
	actor, sourceIP string,
	req *arkv1.EnablePluginRequest,
) (*arkv1.PluginManifest, *arkv1.MutationReceipt, error) {
	return m.applyEnableOrConfigure(ctx, actor, sourceIP, req.GetId(), req.GetConfigJson(), req.GetSecretValues(), nil, arkv1.ActionType_ACTION_TYPE_ENABLE_PLUGIN, "ENABLE PLUGIN", "Enable plugin ")
}

func (m *Manager) UpdatePluginConfig(
	ctx context.Context,
	actor, sourceIP string,
	req *arkv1.UpdatePluginConfigRequest,
) (*arkv1.PluginManifest, *arkv1.MutationReceipt, error) {
	return m.applyEnableOrConfigure(ctx, actor, sourceIP, req.GetId(), req.GetConfigJson(), req.GetSecretValues(), req.GetDeleteSecretKeys(), arkv1.ActionType_ACTION_TYPE_CONFIGURE_PLUGIN, "CONFIGURE PLUGIN", "Configure plugin ")
}

func (m *Manager) applyEnableOrConfigure(
	ctx context.Context,
	actor, sourceIP, id, configJSON string,
	secretUpdates map[string]string,
	deleteSecretKeys []string,
	actionType arkv1.ActionType,
	badgeLabel, commitPrefix string,
) (*arkv1.PluginManifest, *arkv1.MutationReceipt, error) {
	entry, ok := m.CatalogEntry(id)
	if !ok {
		return nil, nil, fmt.Errorf("%w: %s", ErrPluginNotFound, id)
	}
	unlock := m.lockPluginOp(id)
	defer unlock()
	effectiveConfigJSON := strings.TrimSpace(configJSON)
	if effectiveConfigJSON == "" {
		m.mu.Lock()
		if rt := m.runtime[id]; rt != nil && strings.TrimSpace(rt.configJSON) != "" {
			effectiveConfigJSON = rt.configJSON
		} else {
			effectiveConfigJSON = "{}"
		}
		m.mu.Unlock()
	}
	validatedCfg, err := ValidateConfigJSON(entry, effectiveConfigJSON)
	if err != nil {
		return nil, nil, err
	}
	normalizedCfgBytes, err := json.Marshal(validatedCfg)
	if err != nil {
		return nil, nil, err
	}
	normalizedCfgJSON := string(normalizedCfgBytes)

	nonce, secStatuses, err := m.secrets.UpsertSecret(ctx, id, entry.Secrets, secretUpdates, deleteSecretKeys)
	if err != nil {
		return nil, nil, err
	}
	if m.observer != nil {
		m.observer.OnUpsertSecret(id)
	}

	var nodeIPs []string
	if m.nodeIPsFunc != nil {
		nodeIPs = m.nodeIPsFunc()
	}
	hrYAML, err := BuildPluginHelmReleaseYAMLWithOptions(entry, validatedCfg, nonce, BuildHelmReleaseOptions{ClusterNodeIPs: nodeIPs})
	if err != nil {
		return nil, nil, err
	}

	gitPath := PluginGitPath(id)
	var ev *arkv1.ActivityEvent
	var rev *arkv1.RevisionRef
	if m.engine != nil {
		var commitErr error
		ev, rev, _, commitErr = m.engine.CommitWithLeaseCheck(
			ctx, actor, sourceIP, "system", "",
			commitPrefix+id,
			arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "",
			&arkv1.ValidationTiming{PreflightUs: 50, DryRunMs: 2, ReconcileMs: 5},
			func() {
				if m.observer != nil {
					m.observer.OnAcquireEnableLease(actor, id)
				}
			},
			func(_ string, cur map[string][]byte, _ func(string) string) (*gitengine.LeaseCommitResult, error) {
				curMeta, exists, metaErr := m.secrets.GetSecretMeta(ctx, id)
				if metaErr != nil {
					return nil, metaErr
				}
				if !exists || curMeta.Nonce != nonce {
					return nil, ErrSecretModifiedConcurrently
				}
				ops := []gitengine.BundleOp{{Path: gitPath, Content: hrYAML}}
				if _, hasKeep := cur[PluginsGitKeepPath]; !hasKeep {
					ops = append(ops, gitengine.BundleOp{Path: PluginsGitKeepPath, Content: []byte("")})
				}
				return &gitengine.LeaseCommitResult{
					Ops: ops,
					Actions: []*arkv1.ActionItem{{
						ActionType: actionType,
						BadgeLabel: badgeLabel,
						TargetKind: "Plugin",
						TargetName: id,
						Summary:    commitPrefix + entry.Manifest.DisplayName,
						StateLabel: "Reconciling",
					}},
				}, nil
			},
		)
		if commitErr != nil {
			if m.observer != nil {
				m.observer.OnAbortLease(actor)
			}
			return nil, nil, commitErr
		}
		if m.observer != nil {
			m.observer.OnCommitEnableOrConfigure(actor, id)
		}
		if m.store != nil && ev != nil {
			m.store.RecordActivity(ev)
		}
	}

	m.mu.Lock()
	rt := m.runtime[id]
	rt.desiredInGit = true
	rt.configJSON = normalizedCfgJSON
	rt.secretRevision = nonce
	rt.secretKeys = secStatuses
	rt.lastReconciledAt = time.Now().UTC()
	if m.standaloneAutoSettle {
		rt.helmState = HelmStateReady
		rt.helmReady = true
		rt.readyPods = 1
		rt.desiredPods = 1
		rt.statusDetail = "Active (standalone mode)"
	} else if rt.helmState != HelmStateReady {
		rt.helmState = HelmStateInstalling
		rt.helmReady = false
		rt.statusDetail = "Reconciling HelmRelease"
	}
	m.mu.Unlock()
	manifest := m.publishPlugin(id)

	if m.postCommit != nil && rev != nil {
		m.postCommit(ctx, rev.Id, []string{gitPath})
	}
	var receipt *arkv1.MutationReceipt
	if rev != nil && ev != nil {
		receipt = &arkv1.MutationReceipt{Revision: rev, Timing: ev.Timing, ActivityId: ev.Id}
	}
	return manifest, receipt, nil
}

func (m *Manager) DisablePlugin(
	ctx context.Context,
	actor, sourceIP string,
	req *arkv1.DisablePluginRequest,
) (*arkv1.PluginManifest, *arkv1.MutationReceipt, error) {
	id := req.GetId()
	entry, ok := m.CatalogEntry(id)
	if !ok {
		return nil, nil, fmt.Errorf("%w: %s", ErrPluginNotFound, id)
	}
	unlock := m.lockPluginOp(id)
	defer unlock()
	var preMeta SecretMeta
	var hadSecret bool
	if req.GetPurgeSecrets() {
		var metaErr error
		preMeta, hadSecret, metaErr = m.secrets.GetSecretMeta(ctx, id)
		if metaErr != nil {
			return nil, nil, metaErr
		}
	}
	gitPath := PluginGitPath(id)
	var ev *arkv1.ActivityEvent
	var rev *arkv1.RevisionRef
	if m.engine != nil {
		var commitErr error
		ev, rev, _, commitErr = m.engine.CommitWithLeaseCheck(
			ctx, actor, sourceIP, "system", "",
			"Disable plugin "+id,
			arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "",
			&arkv1.ValidationTiming{PreflightUs: 45, DryRunMs: 2, ReconcileMs: 4},
			func() {
				if m.observer != nil {
					m.observer.OnAcquireDisableLease(actor, id)
				}
			},
			func(_ string, cur map[string][]byte, _ func(string) string) (*gitengine.LeaseCommitResult, error) {
				if m.cluster != nil {
					if pfErr := m.cluster.PreflightPluginUninstall(ctx, entry); pfErr != nil {
						return nil, pfErr
					}
				}
				ops := []gitengine.BundleOp{}
				if _, exists := cur[gitPath]; exists {
					ops = append(ops, gitengine.BundleOp{Path: gitPath, Delete: true})
				}
				if _, hasKeep := cur[PluginsGitKeepPath]; !hasKeep {
					ops = append(ops, gitengine.BundleOp{Path: PluginsGitKeepPath, Content: []byte("")})
				}
				return &gitengine.LeaseCommitResult{
					Ops: ops,
					Actions: []*arkv1.ActionItem{{
						ActionType: arkv1.ActionType_ACTION_TYPE_DISABLE_PLUGIN,
						BadgeLabel: "DISABLE PLUGIN",
						TargetKind: "Plugin",
						TargetName: id,
						Summary:    "Disabled plugin " + entry.Manifest.DisplayName,
						StateLabel: "Disabled",
					}},
				}, nil
			},
		)
		if commitErr != nil {
			if m.observer != nil {
				m.observer.OnAbortLease(actor)
			}
			return nil, nil, commitErr
		}
		if m.observer != nil {
			m.observer.OnCommitDisablePlugin(actor, id)
		}
		if m.store != nil && ev != nil {
			m.store.RecordActivity(ev)
		}
	}

	if req.GetPurgeSecrets() && hadSecret {
		purgeFn := func() error {
			if m.engine != nil {
				files, fErr := m.engine.CurrentTreeFiles()
				if fErr != nil {
					return fErr
				}
				if _, reEnabled := files[gitPath]; reEnabled {
					return ErrSecretModifiedConcurrently
				}
			}
			return m.secrets.DeleteSecretConditional(ctx, id, preMeta)
		}
		var delErr error
		if m.engine != nil {
			delErr = m.engine.WithLease(ctx, purgeFn)
		} else {
			delErr = purgeFn()
		}
		if delErr != nil {
			return nil, nil, delErr
		}
	}

	m.mu.Lock()
	rt := m.runtime[id]
	rt.desiredInGit = false
	rt.everDeleted = true
	rt.lastReconciledAt = time.Now().UTC()
	if req.GetPurgeSecrets() {
		rt.secretRevision = ""
		rt.secretKeys = buildSecretKeyStatuses(entry.Secrets, nil, time.Time{})
	}
	if m.standaloneAutoSettle {
		rt.helmState = HelmStateAbsent
		rt.helmReady = false
		rt.readyPods = 0
		rt.desiredPods = 0
		rt.statusDetail = "Disabled"
	} else if rt.helmState != HelmStateAbsent {
		rt.statusDetail = "Uninstalling HelmRelease"
	}
	m.mu.Unlock()
	manifest := m.publishPlugin(id)

	if m.postCommit != nil && rev != nil {
		m.postCommit(ctx, rev.Id, []string{gitPath})
	}
	var receipt *arkv1.MutationReceipt
	if rev != nil && ev != nil {
		receipt = &arkv1.MutationReceipt{Revision: rev, Timing: ev.Timing, ActivityId: ev.Id}
	}
	return manifest, receipt, nil
}

func (m *Manager) ReconcileDisabledPluginHelmReleases(ctx context.Context) error {
	if m == nil || m.engine == nil || m.cluster == nil {
		return nil
	}
	return m.engine.WithLease(ctx, func() error {
		files, err := m.engine.CurrentTreeFiles()
		if err != nil {
			return err
		}
		conv, err := m.cluster.ReadFluxPluginConvergence(ctx)
		if err != nil {
			return err
		}
		if !conv.Ready {
			return nil
		}
		m.mu.Lock()
		ids := make([]string, 0, len(m.entries))
		for id, rt := range m.runtime {
			if _, stillInGit := files[PluginGitPath(id)]; stillInGit {
				continue
			}
			if rt.helmState != HelmStateAbsent {
				ids = append(ids, id)
			}
		}
		m.mu.Unlock()
		sort.Strings(ids)

		var errs []error
		for _, id := range ids {
			check, cErr := m.engine.IsPathDeletedAndConverged(
				PluginGitPath(id),
				conv.GitRevisionSHA,
				conv.AppliedRevisionSHA,
				conv.AttemptedRevisionSHA,
			)
			if cErr != nil {
				errs = append(errs, cErr)
				continue
			}
			if !check.Converged {
				continue
			}
			entry, ok := m.CatalogEntry(id)
			if !ok {
				continue
			}
			if delErr := m.cluster.CleanupOrphanedDisabledPluginHelmRelease(ctx, entry); delErr != nil {
				errs = append(errs, delErr)
				continue
			}
			if m.observer != nil {
				m.observer.OnCleanupOrphanHelm(id)
			}
		}
		return errors.Join(errs...)
	})
}

func (m *Manager) UpdateHelmReleaseRuntimeVersioned(pluginID string, seq uint64, state HelmRuntimeState, ready bool, detail string) bool {
	m.mu.Lock()
	rt, ok := m.runtime[pluginID]
	if !ok || seq <= rt.helmSeq {
		m.mu.Unlock()
		return false
	}
	rt.helmSeq = seq
	rt.helmState = state
	rt.helmReady = ready
	if detail != "" {
		rt.statusDetail = detail
	}
	rt.lastReconciledAt = time.Now().UTC()
	m.mu.Unlock()
	m.publishPlugin(pluginID)
	return true
}

func (m *Manager) UpdatePodRuntimeVersioned(pluginID string, seq uint64, readyPods, desiredPods uint32) bool {
	m.mu.Lock()
	rt, ok := m.runtime[pluginID]
	if !ok || seq <= rt.podSeq {
		m.mu.Unlock()
		return false
	}
	rt.podSeq = seq
	rt.readyPods = readyPods
	rt.desiredPods = desiredPods
	m.mu.Unlock()
	m.publishPlugin(pluginID)
	return true
}

func (m *Manager) UpdateSecretKeysRuntimeVersioned(pluginID string, seq uint64, presentKeys []string, nonce string) bool {
	m.mu.Lock()
	entry, hasEntry := m.entries[pluginID]
	rt, ok := m.runtime[pluginID]
	if !hasEntry || !ok || seq <= rt.secretSeq {
		m.mu.Unlock()
		return false
	}
	rt.secretSeq = seq
	present := make(map[string]bool, len(presentKeys))
	for _, k := range presentKeys {
		present[k] = true
	}
	rt.secretKeys = buildSecretKeyStatuses(entry.Secrets, present, time.Now().UTC())
	if strings.TrimSpace(nonce) != "" && rt.secretRevision == "" {
		rt.secretRevision = strings.TrimSpace(nonce)
	}
	m.mu.Unlock()
	m.publishPlugin(pluginID)
	return true
}

func (m *Manager) RefreshPluginView(pluginID string) {
	m.mu.Lock()
	_, ok := m.entries[pluginID]
	m.mu.Unlock()
	if ok {
		m.publishPlugin(pluginID)
	}
}

func (m *Manager) ActivePluginEndpoint(ctx context.Context, pluginID, defaultURL, authKey string) (endpoint string, authToken string, active bool) {
	m.mu.Lock()
	rt, ok := m.runtime[pluginID]
	override := m.endpointOverrides[pluginID]
	if !ok {
		m.mu.Unlock()
		return "", "", false
	}
	ready := rt.desiredInGit && rt.helmState == HelmStateReady && rt.helmReady && rt.readyPods >= 1
	m.mu.Unlock()
	if !ready {
		return "", "", false
	}
	tok := ""
	if authKey != "" {
		var has bool
		tok, has, _ = m.secrets.ReadInternalSecretValue(ctx, pluginID, authKey)
		if !has || strings.TrimSpace(tok) == "" {
			return "", "", false
		}
	}
	ep := defaultURL
	if override != "" {
		ep = override
	}
	return ep, tok, true
}

func (m *Manager) IsPluginActive(pluginID string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	rt, ok := m.runtime[pluginID]
	if !ok {
		return false
	}
	return ComputePluginStatus(rt.desiredInGit, rt.helmState, rt.everDeleted) == arkv1.PluginStatus_PLUGIN_STATUS_ACTIVE
}

func ComputePluginStatus(desiredInGit bool, helmState HelmRuntimeState, everDeleted bool) arkv1.PluginStatus {
	if desiredInGit {
		switch helmState {
		case HelmStateReady:
			return arkv1.PluginStatus_PLUGIN_STATUS_ACTIVE
		case HelmStateDegraded:
			return arkv1.PluginStatus_PLUGIN_STATUS_DEGRADED
		default:
			return arkv1.PluginStatus_PLUGIN_STATUS_RECONCILING
		}
	}
	if helmState == HelmStateAbsent {
		if everDeleted {
			return arkv1.PluginStatus_PLUGIN_STATUS_DISABLED
		}
		return arkv1.PluginStatus_PLUGIN_STATUS_AVAILABLE
	}
	return arkv1.PluginStatus_PLUGIN_STATUS_RECONCILING
}

func (m *Manager) publishPlugin(id string) *arkv1.PluginManifest {
	var resolver func() string
	if id == "ai-jev-mcp" {
		m.mu.Lock()
		resolver = m.jevRouteResolver
		m.mu.Unlock()
	}
	var resolvedJev string
	if resolver != nil {
		resolvedJev = resolver()
	}
	m.mu.Lock()
	out := m.buildPluginManifestLocked(id, resolvedJev)
	m.mu.Unlock()
	if m.store != nil && out != nil {
		m.store.UpsertPlugin(out)
	}
	return out
}

func (m *Manager) buildPluginManifestLocked(id, resolvedJevEndpoint string) *arkv1.PluginManifest {
	entry := m.entries[id]
	rt := m.runtime[id]
	if entry == nil || rt == nil {
		return nil
	}
	status := ComputePluginStatus(rt.desiredInGit, rt.helmState, rt.everDeleted)
	detail := rt.statusDetail
	if detail == "" {
		switch status {
		case arkv1.PluginStatus_PLUGIN_STATUS_ACTIVE:
			detail = "Ready"
		case arkv1.PluginStatus_PLUGIN_STATUS_RECONCILING:
			detail = "Reconciling"
		case arkv1.PluginStatus_PLUGIN_STATUS_DISABLED:
			detail = "Disabled"
		default:
			detail = "Available"
		}
	}
	endpoint := ""
	switch id {
	case "ai-jev-mcp":
		if m.jevRouteResolver != nil {
			endpoint = resolvedJevEndpoint
		} else if status == arkv1.PluginStatus_PLUGIN_STATUS_ACTIVE {
			endpoint = DefaultAiJevMcpEndpoint
		}
	case "ext-dns-dhcp":
		if status == arkv1.PluginStatus_PLUGIN_STATUS_ACTIVE {
			endpoint = firstNonEmptyStr(m.endpointOverrides[id], DefaultExtDnsDhcpEndpoint)
		}
	case "faas-kata":
		if status == arkv1.PluginStatus_PLUGIN_STATUS_ACTIVE {
			endpoint = firstNonEmptyStr(m.endpointOverrides[id], DefaultFaasKataEndpoint)
		}
	case "warm-migrator":
		if status == arkv1.PluginStatus_PLUGIN_STATUS_ACTIVE {
			endpoint = firstNonEmptyStr(m.endpointOverrides[id], DefaultWarmMigratorEndpoint)
		}
	}
	var lastRec *timestamppb.Timestamp
	if !rt.lastReconciledAt.IsZero() {
		lastRec = timestamppb.New(rt.lastReconciledAt)
	}
	secCopy := make([]*arkv1.PluginSecretKeyStatus, 0, len(rt.secretKeys))
	for _, s := range rt.secretKeys {
		cp := &arkv1.PluginSecretKeyStatus{
			Key:         s.Key,
			Configured:  s.Configured,
			Required:    s.Required,
			Description: s.Description,
			UpdatedAt:   s.UpdatedAt,
		}
		secCopy = append(secCopy, cp)
	}
	return &arkv1.PluginManifest{
		Id:                   entry.Manifest.Id,
		DisplayName:          entry.Manifest.DisplayName,
		Version:              entry.Manifest.Version,
		Description:          entry.Manifest.Description,
		ChartRef:             entry.Manifest.ChartRef,
		Status:               status,
		RequiredCapabilities: append([]string(nil), entry.Manifest.RequiredCapabilities...),
		UiHooks:              entry.Manifest.UiHooks,
		ConfigJson:           rt.configJSON,
		StatusDetail:         detail,
		ReadyPods:            rt.readyPods,
		DesiredPods:          rt.desiredPods,
		SecretKeys:           secCopy,
		ActiveEndpoint:       endpoint,
		HelmReleaseReady:     rt.helmReady,
		LastReconciledAt:     lastRec,
	}
}

func firstNonEmptyStr(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return strings.TrimSpace(a)
	}
	return b
}
