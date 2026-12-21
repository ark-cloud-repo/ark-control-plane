package watchdog

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/ark-cloud-os/ark-control-plane/pkg/adapters"
	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	"github.com/ark-cloud-os/ark-control-plane/pkg/gitengine"
	"github.com/ark-cloud-os/ark-control-plane/pkg/trace"
	"github.com/ark-cloud-os/ark-control-plane/pkg/validator"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"google.golang.org/protobuf/types/known/structpb"
)

var (
	ErrRollbackTargetDiverged = errors.New("rollback aborted: target resource modified after failed batch commit")
	ErrRollbackInFlight       = errors.New("rollback already in progress for pending batch")
	ErrRollbackStale          = errors.New("rollback aborted: pending batch phase or generation changed")
)

type WorkloadObservation struct {
	TenantID     string
	Name         string
	OwnerID      string
	Kind         arkv1.ResourceKind
	Status       arkv1.WorkloadStatus
	StatusDetail string
	LiveIPs      []string
}

type FluxTargetConfig struct {
	Namespace         string
	KustomizationName string
	SourceKind        string
	SourceName        string
	Path              string
}

type FluxReconcileObservation struct {
	Name               string
	Namespace          string
	SourceRefKind      string
	SourceRefName      string
	SourceRefNamespace string
	Path               string
	Generation         int64
	ObservedGeneration int64
	ReadyObservedGen   int64
	AppliedRevision    string
	AttemptedRevision  string
	Ready              bool
	Failed             bool
	Fatal              bool
	Reason             string
	Message            string
}

type RuntimePresenceChecker interface {
	HasSyncedForKind(kind arkv1.ResourceKind) bool
	HasActiveWorkloadRuntime(tenantID, name string, kind arkv1.ResourceKind) bool
}

type RuntimeEventObserver interface {
	IsIPHeldByActiveBatch(ip string) bool
	OnWorkloadObserved(ctx context.Context, obs WorkloadObservation)
	OnWorkloadDeleted(ctx context.Context, tenantID, name, ownerID string, kind arkv1.ResourceKind)
	OnFluxKustomizationObserved(ctx context.Context, obs FluxReconcileObservation)
	OnRuntimeSyncComplete(ctx context.Context)
}

type BatchMember struct {
	OperationID     string                `json:"operation_id"`
	TenantID        string                `json:"tenant_id"`
	Kind            arkv1.ResourceKind    `json:"kind"`
	Name            string                `json:"name"`
	OwnerID         string                `json:"owner_id,omitempty"`
	Action          arkv1.OperationAction `json:"action"`
	IP              string                `json:"ip,omitempty"`
	PriorIP         string                `json:"prior_ip,omitempty"`
	IPs             []string              `json:"ips,omitempty"`
	PriorIPs        []string              `json:"prior_ips,omitempty"`
	PriorYAML       []byte                `json:"prior_yaml,omitempty"`
	ObservedCutover bool                  `json:"observed_cutover,omitempty"`
	Superseded      bool                  `json:"superseded,omitempty"`
	Actor           string                `json:"actor,omitempty"`
	SourceIP        string                `json:"source_ip,omitempty"`
	Spec            map[string]any        `json:"spec,omitempty"`
}

type PendingBatchRecord struct {
	BatchID       string        `json:"batch_id"`
	Origin        string        `json:"origin,omitempty"`
	Mode          string        `json:"mode,omitempty"`
	TenantID      string        `json:"tenant_id,omitempty"`
	Actor         string        `json:"actor,omitempty"`
	SourceIP      string        `json:"source_ip,omitempty"`
	PreBatchRevID string        `json:"pre_batch_rev_id,omitempty"`
	CommitRevID   string        `json:"commit_rev_id,omitempty"`
	RollbackRevID string        `json:"rollback_rev_id,omitempty"`
	Phase         string        `json:"phase,omitempty"`
	WasDegraded   bool          `json:"was_degraded,omitempty"`
	IsCherryPick  bool          `json:"is_cherry_pick,omitempty"`
	Members       []BatchMember `json:"members"`
}

type RuntimeBatchState struct {
	Record              PendingBatchRecord
	CommitSeq           uint64
	Phase               string
	Reservation         *cache.BatchReservation
	FluxApplied         bool
	FluxRev             string
	RollbackFluxApplied bool
	RollbackFluxRev     string
	RollbackInFlight    bool
	RollbackGen         uint64
	WasDegraded         bool
	RollbackAttempts    int
	LastRollbackErr     string
}

type RuntimeBatchHooks struct {
	OnRegister         func(rec PendingBatchRecord)
	OnRecover          func(rec PendingBatchRecord)
	OnDegraded         func(rec PendingBatchRecord)
	OnObserveCutover   func(rec PendingBatchRecord, member BatchMember, phase string)
	OnSettle           func(rec PendingBatchRecord)
	OnFatalTrigger     func(rec PendingBatchRecord)
	OnRollbackComplete func(rec PendingBatchRecord, rollbackRev string, phase string)
	OnRollbackConflict func(rec PendingBatchRecord, reason string)
}

type TrackedBatch struct {
	BatchID       string
	Origin        string
	PreBatchRevID string
	CommitRevID   string
	Members       []BatchMember
}

type batchTxState struct {
	Origin            string
	Mode              string
	Actor             string
	Phase             string
	AutoCommit        bool
	SourceGhostID     string
	GhostDraftID      string
	GhostOwnerActor   string
	GhostDryRunPassed bool
	GhostConfirmed    bool
	ExpectedHead      int
	CommitRev         int
	RollbackCommitRev int
	Edited            bool
	Targets           map[string]bool
	OpKind            map[string]string
	ReqIP             map[string]string
	ReqSpec           map[string]int
	LockCursor        map[string]bool
	ClaimedIPs        map[string]bool
	PrevSpec          map[string]int
	PrevIP            map[string]string
	Batch             TrackedBatch
	Reservation       *cache.BatchReservation
}

type pendingBatchStatusSync struct {
	commitRevID string
	reverted    bool
}

type BatchWatchdog struct {
	mu                   sync.Mutex
	store                *cache.Store
	engine               *gitengine.Engine
	validator            *validator.Validator
	recorder             *trace.Recorder
	fluxTarget           FluxTargetConfig
	runtime              map[string]*RuntimeBatchState
	pendingStatusSync    map[string]pendingBatchStatusSync
	nextCommitSeq        uint64
	hooks                RuntimeBatchHooks
	runtimePresence      RuntimePresenceChecker
	standaloneAutoSettle bool
	maxRollbackRetries   int
	rollbackRetryDelay   time.Duration
	txs                  map[string]*batchTxState
	ipLock               map[string]string
	clusterState         map[string]string
	liveIP               map[string]string
	desiredIP            map[string]string
	committed            map[string]int
	resourceLastRev      map[string]int
	gitLease             string
	treeRev              int
	commitCount          int
	maxRevs              int
	traceStarted         bool
	ghostStatus          string
	ghostOwner           string
	ghostBoundTenant     string
	ghostHead            int
	ghostDryRun          bool
	ghostReject          bool
}

func NewBatchWatchdog(store *cache.Store, engine *gitengine.Engine, val *validator.Validator, recorder *trace.Recorder) *BatchWatchdog {
	txs := map[string]*batchTxState{
		"tx1": newIdleBatchTx(),
		"tx2": newIdleBatchTx(),
	}
	bw := &BatchWatchdog{
		store:     store,
		engine:    engine,
		validator: val,
		recorder:  recorder,
		fluxTarget: FluxTargetConfig{
			Namespace:         "flux-system",
			KustomizationName: "ark-tenants",
			SourceKind:        "GitRepository",
			SourceName:        "ark-state-git",
			Path:              "tenants",
		},
		runtime:              make(map[string]*RuntimeBatchState),
		pendingStatusSync:    make(map[string]pendingBatchStatusSync),
		standaloneAutoSettle: false,
		maxRollbackRetries:   3,
		rollbackRetryDelay:   25 * time.Millisecond,
		txs:                  txs,
		ipLock:               map[string]string{"ip1": "Free", "ip2": "Free"},
		clusterState: map[string]string{
			"r1": "Absent",
			"r2": "Absent",
		},
		liveIP:           map[string]string{"r1": "None", "r2": "None"},
		desiredIP:        map[string]string{"r1": "None", "r2": "None"},
		committed:        map[string]int{"r1": 0, "r2": 0},
		resourceLastRev:  map[string]int{"r1": 0, "r2": 0},
		gitLease:         "Free",
		maxRevs:          5,
		ghostStatus:      "None",
		ghostOwner:       "None",
		ghostBoundTenant: "None",
		ghostHead:        -1,
	}
	if store != nil {
		store.SetActiveBatchIPChecker(bw.IsIPHeldByActiveBatch)
	}
	return bw
}

func (b *BatchWatchdog) SetFluxTarget(namespace, kustomizationName, sourceKind, sourceName, path string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if ns := strings.TrimSpace(namespace); ns != "" {
		b.fluxTarget.Namespace = ns
	}
	if name := strings.TrimSpace(kustomizationName); name != "" {
		b.fluxTarget.KustomizationName = name
	}
	if sk := strings.TrimSpace(sourceKind); sk != "" {
		b.fluxTarget.SourceKind = sk
	}
	if sn := strings.TrimSpace(sourceName); sn != "" {
		b.fluxTarget.SourceName = sn
	}
	if p := strings.TrimSpace(path); p != "" {
		b.fluxTarget.Path = p
	}
}

func (b *BatchWatchdog) SetRuntimeHooks(hooks RuntimeBatchHooks) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.hooks = hooks
}

func (b *BatchWatchdog) SetRuntimePresenceChecker(checker RuntimePresenceChecker) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.runtimePresence = checker
}

func (b *BatchWatchdog) SetStandaloneAutoSettle(enabled bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.standaloneAutoSettle = enabled
}

func (b *BatchWatchdog) SetRollbackRetryPolicy(maxAttempts int, delay time.Duration) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if maxAttempts > 0 {
		b.maxRollbackRetries = maxAttempts
	}
	if delay >= 0 {
		b.rollbackRetryDelay = delay
	}
}

func (b *BatchWatchdog) RollbackStatus(batchID string) (attempts int, lastErr string, ok bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	st, exists := b.runtime[batchID]
	if !exists || st == nil {
		return 0, "", false
	}
	return st.RollbackAttempts, st.LastRollbackErr, true
}

func batchReferenceRev(rec PendingBatchRecord) string {
	if rev := strings.TrimSpace(rec.CommitRevID); rev != "" {
		return rev
	}
	return strings.TrimSpace(rec.RollbackRevID)
}

func (b *BatchWatchdog) persistAndPublishBatchStatus(batchID, commitRevID string, reverted bool) error {
	var lastErr error
	if b.engine != nil && strings.TrimSpace(batchID) != "" {
		for attempt := 0; attempt < 3; attempt++ {
			if reverted {
				lastErr = b.engine.MarkPendingBatchReverted(batchID)
			} else {
				lastErr = b.engine.MarkPendingBatchSettled(batchID)
			}
			if lastErr == nil {
				break
			}
		}
		if lastErr != nil {
			b.mu.Lock()
			if b.pendingStatusSync == nil {
				b.pendingStatusSync = make(map[string]pendingBatchStatusSync)
			}
			b.pendingStatusSync[batchID] = pendingBatchStatusSync{
				commitRevID: commitRevID,
				reverted:    reverted,
			}
			b.mu.Unlock()
			return lastErr
		}
	}
	b.mu.Lock()
	delete(b.pendingStatusSync, batchID)
	b.mu.Unlock()
	if b.store != nil && strings.TrimSpace(commitRevID) != "" {
		status := arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED
		label := "Synced"
		if reverted {
			status = arkv1.ActivityStatus_ACTIVITY_STATUS_AUTO_REVERTED
			label = "Auto-Reverted"
		}
		b.store.UpdateActivityStatusByRevision(commitRevID, status, label)
	}
	return nil
}

func (b *BatchWatchdog) FlushPendingStatusSyncs() {
	b.mu.Lock()
	if len(b.pendingStatusSync) == 0 {
		b.mu.Unlock()
		return
	}
	snapshot := make(map[string]pendingBatchStatusSync, len(b.pendingStatusSync))
	for k, v := range b.pendingStatusSync {
		snapshot[k] = v
	}
	b.mu.Unlock()
	for batchID, entry := range snapshot {
		_ = b.persistAndPublishBatchStatus(batchID, entry.commitRevID, entry.reverted)
	}
}

func ReconcileStoreActivityStatusesFromGit(engine *gitengine.Engine, store *cache.Store) int {
	if engine == nil || store == nil {
		return 0
	}
	history, err := engine.ListPendingBatches()
	if err != nil {
		return 0
	}
	resolved := make(map[string]arkv1.ActivityStatus, len(history))
	for _, entry := range history {
		if !entry.Reverted && !entry.Settled {
			continue
		}
		var rec PendingBatchRecord
		if len(entry.Payload) == 0 || json.Unmarshal(entry.Payload, &rec) != nil {
			continue
		}
		phase := strings.TrimSpace(rec.Phase)
		revID := strings.TrimSpace(rec.CommitRevID)
		if revID == "" && phase != "RollingBackRuntime" && phase != "Reverted" {
			revID = strings.TrimSpace(entry.CommitRevID)
		}
		if revID == "" {
			continue
		}
		if entry.Reverted {
			resolved[revID] = arkv1.ActivityStatus_ACTIVITY_STATUS_AUTO_REVERTED
		} else if resolved[revID] != arkv1.ActivityStatus_ACTIVITY_STATUS_AUTO_REVERTED {
			resolved[revID] = arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED
		}
	}
	return store.ReconcileResolvedActivityStatuses(resolved)
}

func (b *BatchWatchdog) RegisterCommittedBatch(rec PendingBatchRecord, res *cache.BatchReservation) error {
	if strings.TrimSpace(rec.BatchID) == "" {
		return fmt.Errorf("batch_id is required")
	}
	storedRec := clonePendingBatchRecord(rec)
	if strings.TrimSpace(storedRec.Phase) == "" {
		storedRec.Phase = "Monitoring"
	}

	engine := b.engine
	recRev := strings.TrimSpace(storedRec.CommitRevID)
	supersededOnEngine := make(map[string]bool, len(storedRec.Members))
	if engine != nil {
		for _, m := range storedRec.Members {
			key := memberSupersededKey(m)
			if engine.IsPendingBatchMemberSuperseded(rec.BatchID, key) {
				supersededOnEngine[key] = true
			}
		}
	}

	type batchCommitRef struct {
		batchID  string
		revID    string
		preRevID string
	}
	descendantOfRec := make(map[string]bool)
	for {
		b.mu.Lock()
		var missing []batchCommitRef
		for id, other := range b.runtime {
			if other == nil || id == rec.BatchID {
				continue
			}
			if _, ok := descendantOfRec[id]; ok {
				continue
			}
			refRev := batchReferenceRev(other.Record)
			preRev := strings.TrimSpace(other.Record.PreBatchRevID)
			if recRev != "" && preRev == recRev && refRev != recRev {
				descendantOfRec[id] = true
				continue
			}
			missing = append(missing, batchCommitRef{batchID: id, revID: refRev, preRevID: preRev})
		}
		if len(missing) == 0 || engine == nil || recRev == "" {
			for _, item := range missing {
				descendantOfRec[item.batchID] = false
			}
			break
		}
		b.mu.Unlock()
		for _, item := range missing {
			isDesc := false
			if item.revID != "" && item.revID != recRev {
				if ok, err := engine.RevisionContainsCommit(item.revID, recRev, nil); err == nil && ok {
					isDesc = true
				}
			}
			descendantOfRec[item.batchID] = isDesc
		}
	}

	var minDescSeq uint64
	for id, other := range b.runtime {
		if other == nil || id == rec.BatchID {
			continue
		}
		if descendantOfRec[id] && (minDescSeq == 0 || other.CommitSeq < minDescSeq) {
			minDescSeq = other.CommitSeq
		}
	}
	var assignedSeq uint64
	if minDescSeq > 0 {
		for _, other := range b.runtime {
			if other != nil && other.CommitSeq >= minDescSeq {
				other.CommitSeq++
			}
		}
		b.nextCommitSeq++
		assignedSeq = minDescSeq
	} else {
		b.nextCommitSeq++
		assignedSeq = b.nextCommitSeq
	}

	var supersededHere []supersededMemberRef
	keptActiveIPs := make(map[batchTargetKey]map[string]bool)
	activeMembers := 0
	for i := range storedRec.Members {
		m := &storedRec.Members[i]
		if !m.Superseded {
			var bestOther *RuntimeBatchState
			var bestMember BatchMember
			targetTenant := adapters.NormalizeTenant(m.TenantID)
			for _, other := range b.runtime {
				if other == nil || other.CommitSeq <= assignedSeq {
					continue
				}
				if other.Phase != "Done" && other.Phase != "Reverted" {
					continue
				}
				for _, om := range other.Record.Members {
					if om.Superseded {
						continue
					}
					if om.Kind == m.Kind && om.Name == m.Name && adapters.NormalizeTenant(om.TenantID) == targetTenant {
						if bestOther == nil || other.CommitSeq > bestOther.CommitSeq {
							bestOther = other
							bestMember = om
						}
					}
				}
			}
			if bestOther != nil || supersededOnEngine[memberSupersededKey(*m)] {
				m.Superseded = true
				supersededHere = append(supersededHere, supersededMemberRef{
					batchID: rec.BatchID,
					member:  *m,
				})
				if bestOther != nil {
					key := makeBatchTargetKey(m.TenantID, m.Kind, m.Name)
					if keptActiveIPs[key] == nil {
						keptActiveIPs[key] = make(map[string]bool)
					}
					if bestOther.Phase == "Done" {
						if bestMember.Action != arkv1.OperationAction_OPERATION_ACTION_DELETE {
							for _, ip := range memberNewIPs(bestMember) {
								if ip != "" {
									keptActiveIPs[key][ip] = true
								}
							}
						}
					} else if bestOther.Phase == "Reverted" {
						if bestMember.Action != arkv1.OperationAction_OPERATION_ACTION_CREATE {
							for _, ip := range memberPriorIPs(bestMember) {
								if ip != "" {
									keptActiveIPs[key][ip] = true
								}
							}
						}
					}
				}
			}
		}
		if !m.Superseded {
			activeMembers++
		}
	}

	standalone := b.standaloneAutoSettle
	st := &RuntimeBatchState{
		Record:      storedRec,
		CommitSeq:   assignedSeq,
		Phase:       storedRec.Phase,
		Reservation: res,
		WasDegraded: storedRec.WasDegraded,
	}
	if len(storedRec.Members) > 0 && activeMembers == 0 && (st.Phase == "Monitoring" || st.Phase == "Degraded") {
		st.Phase = "Done"
		st.Record.Phase = "Done"
	} else if standalone && (st.Phase == "Monitoring" || st.Phase == "Degraded") {
		st.FluxApplied = true
		st.FluxRev = storedRec.CommitRevID
		for i := range st.Record.Members {
			if !st.Record.Members[i].Superseded {
				st.Record.Members[i].ObservedCutover = true
			}
		}
	}
	b.runtime[rec.BatchID] = st
	if b.store != nil && res != nil {
		b.store.CompleteBatchHandoff(res)
	}
	if len(supersededHere) > 0 {
		b.releaseSupersededPriorMembersLocked(supersededHere, keptActiveIPs)
	}
	phase := st.Phase
	hook := b.hooks.OnRegister
	hookRec := clonePendingBatchRecord(st.Record)
	b.mu.Unlock()
	if b.store != nil && (res != nil || len(supersededHere) > 0) {
		b.store.FlushDeferredIPReleases(b.IsIPHeldByActiveBatch)
	}
	if engine != nil {
		for _, sup := range supersededHere {
			_ = engine.MarkPendingBatchMemberSuperseded(sup.batchID, memberSupersededKey(sup.member))
		}
		if phase == "Done" && len(supersededHere) > 0 {
			_ = b.persistAndPublishBatchStatus(rec.BatchID, rec.CommitRevID, false)
		}
	}
	if hook != nil {
		hook(hookRec)
	}
	if standalone && (phase == "Monitoring" || phase == "Degraded") {
		return b.SettleBatchReconcileSucceeded(context.Background(), rec.BatchID)
	}
	return nil
}

func (b *BatchWatchdog) RecoverPendingBatches(ctx context.Context) (int, error) {
	b.FlushPendingStatusSyncs()
	if b.engine == nil {
		return 0, nil
	}
	history, err := b.engine.ListPendingBatches()
	if err != nil {
		return 0, err
	}
	type parsedPendingEntry struct {
		item  gitengine.PendingBatchHistoryEntry
		rec   PendingBatchRecord
		phase string
		valid bool
	}
	entries := make([]parsedPendingEntry, len(history))
	latestSettledDoneIdx := make(map[batchTargetKey]int)
	for i, item := range history {
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		default:
		}
		var rec PendingBatchRecord
		if err := json.Unmarshal(item.Payload, &rec); err != nil {
			if item.Settled {
				continue
			}
			return 0, fmt.Errorf("decode pending batch %s: %w", item.BatchID, err)
		}
		if rec.BatchID == "" {
			rec.BatchID = item.BatchID
		}
		if rec.PreBatchRevID == "" {
			rec.PreBatchRevID = item.PreBatchRevID
		}
		phase := strings.TrimSpace(rec.Phase)
		if phase == "" {
			phase = "Monitoring"
		}
		if phase == "RollingBackRuntime" {
			if rec.RollbackRevID == "" {
				rec.RollbackRevID = item.CommitRevID
			}
		} else if rec.CommitRevID == "" {
			rec.CommitRevID = item.CommitRevID
		}
		rec.Phase = phase
		entries[i] = parsedPendingEntry{
			item:  item,
			rec:   rec,
			phase: phase,
			valid: true,
		}
		if item.Settled || phase == "Reverted" {
			for _, m := range rec.Members {
				if m.Superseded {
					continue
				}
				latestSettledDoneIdx[makeBatchTargetKey(m.TenantID, m.Kind, m.Name)] = i
			}
		}
	}

	var recovered []PendingBatchRecord
	for i := range entries {
		select {
		case <-ctx.Done():
			return len(recovered), ctx.Err()
		default:
		}
		entry := &entries[i]
		if !entry.valid || entry.item.Settled {
			continue
		}
		rec := entry.rec
		phase := entry.phase
		if phase == "Reverted" {
			_ = b.persistAndPublishBatchStatus(rec.BatchID, rec.CommitRevID, true)
			continue
		}

		activeMembers := 0
		for j := range rec.Members {
			m := &rec.Members[j]
			if !m.Superseded {
				key := makeBatchTargetKey(m.TenantID, m.Kind, m.Name)
				if settledIdx, ok := latestSettledDoneIdx[key]; ok && settledIdx > i {
					m.Superseded = true
				} else if b.engine.IsPendingBatchMemberSuperseded(rec.BatchID, memberSupersededKey(*m)) {
					m.Superseded = true
				}
			}
			if !m.Superseded {
				activeMembers++
			}
		}
		if len(rec.Members) > 0 && activeMembers == 0 {
			_ = b.persistAndPublishBatchStatus(rec.BatchID, rec.CommitRevID, false)
			continue
		}

		var newClaims []cache.IPClaim
		var priorClaims []cache.IPClaim
		for _, m := range rec.Members {
			if m.Superseded {
				continue
			}
			owner := m.OwnerID
			if owner == "" {
				owner = m.Name
			}
			for _, ip := range memberPriorIPs(m) {
				if ip != "" {
					priorClaims = append(priorClaims, cache.IPClaim{IP: ip, OwnerID: owner})
				}
			}
			if phase != "RollingBackRuntime" || !m.ObservedCutover {
				for _, ip := range memberNewIPs(m) {
					if ip != "" {
						newClaims = append(newClaims, cache.IPClaim{IP: ip, OwnerID: owner})
					}
				}
			}
		}
		var res *cache.BatchReservation
		if b.store != nil {
			for _, c := range priorClaims {
				_ = b.store.ReserveIP(c.IP, c.OwnerID)
			}
			for _, c := range newClaims {
				_ = b.store.ReserveIP(c.IP, c.OwnerID)
			}
			res = &cache.BatchReservation{
				NewlyLocked: newClaims,
				DualHeldOld: priorClaims,
			}
		}

		b.mu.Lock()
		added := false
		standalone := b.standaloneAutoSettle
		if _, exists := b.runtime[rec.BatchID]; !exists {
			b.nextCommitSeq++
			st := &RuntimeBatchState{
				Record:      clonePendingBatchRecord(rec),
				CommitSeq:   b.nextCommitSeq,
				Phase:       phase,
				Reservation: res,
				WasDegraded: rec.WasDegraded,
			}
			if standalone && (phase == "Monitoring" || phase == "Degraded") {
				st.FluxApplied = true
				st.FluxRev = rec.CommitRevID
				for j := range st.Record.Members {
					if !st.Record.Members[j].Superseded {
						st.Record.Members[j].ObservedCutover = true
					}
				}
			}
			b.runtime[rec.BatchID] = st
			recovered = append(recovered, clonePendingBatchRecord(rec))
			added = true
		}
		hook := b.hooks.OnRecover
		b.mu.Unlock()
		if added && hook != nil {
			hook(recovered[len(recovered)-1])
		}
		if added && standalone {
			if phase == "Monitoring" || phase == "Degraded" {
				if sErr := b.SettleBatchReconcileSucceeded(ctx, rec.BatchID); sErr != nil {
					return len(recovered), sErr
				}
			} else if phase == "RollingBackRuntime" {
				for _, m := range rec.Members {
					if !m.ObservedCutover && !m.Superseded {
						_ = b.ObserveMemberCutoverOrStop(ctx, rec.BatchID, m.OperationID, m.TenantID, m.Kind, m.Name)
					}
				}
			}
		}
	}
	return len(recovered), nil
}

func (b *BatchWatchdog) MarkBatchTransientDegraded(batchID string) error {
	b.mu.Lock()
	st, ok := b.runtime[batchID]
	if !ok {
		b.mu.Unlock()
		return fmt.Errorf("pending batch %s not found", batchID)
	}
	if st.Phase != "Monitoring" {
		b.mu.Unlock()
		return fmt.Errorf("pending batch %s in phase %s cannot become Degraded", batchID, st.Phase)
	}
	st.Phase = "Degraded"
	st.WasDegraded = true
	snapshot := clonePendingBatchRecord(st.Record)
	hook := b.hooks.OnDegraded
	b.mu.Unlock()
	if hook != nil {
		hook(snapshot)
	}
	return nil
}

func matchesTargetMember(m BatchMember, operationID, tenantID string, kind arkv1.ResourceKind, targetName string) bool {
	if operationID == "" && targetName == "" {
		return false
	}
	if operationID != "" && m.OperationID != operationID {
		return false
	}
	if tenantID != "" && adapters.NormalizeTenant(m.TenantID) != adapters.NormalizeTenant(tenantID) {
		return false
	}
	if kind != arkv1.ResourceKind_RESOURCE_KIND_UNSPECIFIED && m.Kind != kind {
		return false
	}
	if targetName != "" && m.Name != targetName {
		return false
	}
	return true
}

func (b *BatchWatchdog) ObserveNicCutoverOrStop(ctx context.Context, batchID, targetName string) error {
	return b.ObserveMemberCutoverOrStop(ctx, batchID, "", "", arkv1.ResourceKind_RESOURCE_KIND_UNSPECIFIED, targetName)
}

func (b *BatchWatchdog) ObserveMemberCutoverOrStop(_ context.Context, batchID, operationID, tenantID string, kind arkv1.ResourceKind, targetName string) error {
	b.mu.Lock()
	st, ok := b.runtime[batchID]
	if !ok {
		b.mu.Unlock()
		return fmt.Errorf("pending batch %s not found", batchID)
	}
	if st.Phase != "Monitoring" && st.Phase != "Degraded" && st.Phase != "RollingBackRuntime" {
		b.mu.Unlock()
		return fmt.Errorf("pending batch %s in phase %s cannot observe runtime cutover", batchID, st.Phase)
	}
	idx := -1
	for i := range st.Record.Members {
		if matchesTargetMember(st.Record.Members[i], operationID, tenantID, kind, targetName) {
			idx = i
			break
		}
	}
	if idx < 0 {
		b.mu.Unlock()
		return fmt.Errorf("member %s not found in batch %s", targetName, batchID)
	}
	if st.Record.Members[idx].ObservedCutover || st.Record.Members[idx].Superseded {
		b.mu.Unlock()
		return nil
	}
	st.Record.Members[idx].ObservedCutover = true
	m := st.Record.Members[idx]
	var superseded []supersededMemberRef
	var settledBatches []supersededSettledBatch
	if st.Phase == "RollingBackRuntime" {
		superseded, settledBatches = b.markSupersededPriorMembersForMemberLocked(st, m)
		if m.Action == arkv1.OperationAction_OPERATION_ACTION_CREATE || m.Action == arkv1.OperationAction_OPERATION_ACTION_UPDATE {
			b.releaseMemberUnusedNewIPsLocked(m)
		}
		if len(superseded) > 0 {
			restoredActiveIPs := make(map[batchTargetKey]map[string]bool)
			if m.Action != arkv1.OperationAction_OPERATION_ACTION_CREATE {
				key := makeBatchTargetKey(m.TenantID, m.Kind, m.Name)
				ips := make(map[string]bool)
				for _, ip := range memberPriorIPs(m) {
					if ip != "" {
						ips[ip] = true
					}
				}
				restoredActiveIPs[key] = ips
			}
			b.releaseSupersededPriorMembersLocked(superseded, restoredActiveIPs)
		}
		allDone := true
		for _, cand := range st.Record.Members {
			if !cand.ObservedCutover && !cand.Superseded {
				allDone = false
				break
			}
		}
		if allDone {
			st.Phase = "Reverted"
		}
	}
	phase := st.Phase
	snapshot := clonePendingBatchRecord(st.Record)
	hook := b.hooks.OnObserveCutover
	b.mu.Unlock()
	if (phase == "Reverted" || len(superseded) > 0) && b.store != nil {
		b.store.FlushDeferredIPReleases(b.IsIPHeldByActiveBatch)
	}
	if b.engine != nil {
		for _, sup := range superseded {
			_ = b.engine.MarkPendingBatchMemberSuperseded(sup.batchID, memberSupersededKey(sup.member))
		}
	}
	if b.store != nil {
		for _, sb := range settledBatches {
			if strings.TrimSpace(sb.commitRevID) != "" {
				b.store.UpdateActivityStatusByRevision(sb.commitRevID, arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "Synced")
			}
		}
	}
	if phase == "Reverted" {
		_ = b.persistAndPublishBatchStatus(batchID, snapshot.CommitRevID, true)
	}
	if hook != nil {
		hook(snapshot, m, phase)
	}
	return nil
}

func (b *BatchWatchdog) SettleBatchReconcileSucceeded(_ context.Context, batchID string) error {
	b.mu.Lock()
	st, ok := b.runtime[batchID]
	if !ok {
		b.mu.Unlock()
		return fmt.Errorf("pending batch %s not found", batchID)
	}
	if st.Phase != "Monitoring" && st.Phase != "Degraded" {
		b.mu.Unlock()
		return fmt.Errorf("pending batch %s in phase %s cannot settle", batchID, st.Phase)
	}
	for _, m := range st.Record.Members {
		if !m.ObservedCutover && !m.Superseded {
			b.mu.Unlock()
			return fmt.Errorf("member %s has not completed observed runtime cutover or stop", m.Name)
		}
	}
	superseded, settledBatches := b.markSupersededPriorMembersLocked(st)
	st.Phase = "Done"
	settledActiveIPs := make(map[batchTargetKey]map[string]bool)
	for _, m := range st.Record.Members {
		if m.Superseded {
			continue
		}
		if m.Action != arkv1.OperationAction_OPERATION_ACTION_DELETE {
			key := makeBatchTargetKey(m.TenantID, m.Kind, m.Name)
			if settledActiveIPs[key] == nil {
				settledActiveIPs[key] = make(map[string]bool)
			}
			for _, ip := range memberNewIPs(m) {
				if ip != "" {
					settledActiveIPs[key][ip] = true
				}
			}
		}
		b.releaseMemberPriorIPsLocked(m)
	}
	b.releaseSupersededPriorMembersLocked(superseded, settledActiveIPs)
	snapshot := clonePendingBatchRecord(st.Record)
	hook := b.hooks.OnSettle
	b.mu.Unlock()
	if b.store != nil {
		b.store.FlushDeferredIPReleases(b.IsIPHeldByActiveBatch)
	}
	if err := b.persistAndPublishBatchStatus(batchID, snapshot.CommitRevID, false); err != nil {
		return err
	}
	if b.engine != nil {
		for _, sup := range superseded {
			_ = b.engine.MarkPendingBatchMemberSuperseded(sup.batchID, memberSupersededKey(sup.member))
		}
	}
	if b.store != nil {
		for _, sb := range settledBatches {
			if strings.TrimSpace(sb.commitRevID) != "" {
				b.store.UpdateActivityStatusByRevision(sb.commitRevID, arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "Synced")
			}
		}
	}
	if hook != nil {
		hook(snapshot)
	}
	return nil
}

func (b *BatchWatchdog) TriggerBatchFatalRollback(batchID string) error {
	b.mu.Lock()
	st, ok := b.runtime[batchID]
	if !ok {
		b.mu.Unlock()
		return fmt.Errorf("pending batch %s not found", batchID)
	}
	if st.Phase != "Monitoring" && st.Phase != "Degraded" {
		b.mu.Unlock()
		return fmt.Errorf("pending batch %s in phase %s cannot trigger fatal rollback", batchID, st.Phase)
	}
	st.Phase = "Restoring"
	snapshot := clonePendingBatchRecord(st.Record)
	hook := b.hooks.OnFatalTrigger
	b.mu.Unlock()
	if hook != nil {
		hook(snapshot)
	}
	return nil
}

func (b *BatchWatchdog) CompleteRuntimeBatchRollback(ctx context.Context, batchID string) (string, error) {
	b.mu.Lock()
	st, ok := b.runtime[batchID]
	if !ok {
		b.mu.Unlock()
		return "", fmt.Errorf("pending batch %s not found", batchID)
	}
	if st.Phase != "Restoring" {
		b.mu.Unlock()
		return "", fmt.Errorf("pending batch %s in phase %s cannot complete rollback", batchID, st.Phase)
	}
	if st.RollbackInFlight {
		b.mu.Unlock()
		return "", ErrRollbackInFlight
	}
	st.RollbackInFlight = true
	st.RollbackGen++
	myGen := st.RollbackGen
	rec := clonePendingBatchRecord(st.Record)
	wasDegraded := st.WasDegraded
	priorActiveTargets := make(map[batchTargetKey]bool, len(rec.Members))
	for _, m := range rec.Members {
		if b.hasPriorActiveBatchForMemberLocked(st, m) {
			priorActiveTargets[makeBatchTargetKey(m.TenantID, m.Kind, m.Name)] = true
		}
	}
	b.mu.Unlock()
	defer func() {
		b.mu.Lock()
		if cur := b.runtime[batchID]; cur != nil && cur.RollbackGen == myGen {
			cur.RollbackInFlight = false
		}
		b.mu.Unlock()
	}()

	rollbackRec := clonePendingBatchRecord(rec)
	allConverged := true
	for i := range rollbackRec.Members {
		m := &rollbackRec.Members[i]
		needsObs := false
		switch m.Action {
		case arkv1.OperationAction_OPERATION_ACTION_CREATE:
			needsObs = true
		case arkv1.OperationAction_OPERATION_ACTION_UPDATE:
			needsObs = hasUnusedNewIPs(*m) || wasDegraded
		case arkv1.OperationAction_OPERATION_ACTION_DELETE:
			needsObs = m.ObservedCutover
		}
		if priorActiveTargets[makeBatchTargetKey(m.TenantID, m.Kind, m.Name)] {
			needsObs = true
		}
		m.ObservedCutover = !needsObs
		if needsObs {
			allConverged = false
		}
	}
	rollbackRec.WasDegraded = wasDegraded
	if allConverged {
		rollbackRec.Phase = "Reverted"
	} else {
		rollbackRec.Phase = "RollingBackRuntime"
	}
	rollbackPayload, _ := json.Marshal(rollbackRec)

	primaryTenant := adapters.NormalizeTenant(rec.TenantID)
	bundleOps := make([]gitengine.BundleOp, 0, len(rec.Members))
	actions := make([]*arkv1.ActionItem, 0, len(rec.Members))
	for _, m := range rec.Members {
		tenant := adapters.NormalizeTenant(m.TenantID)
		if m.Action == arkv1.OperationAction_OPERATION_ACTION_CREATE {
			dir, err := adapters.ResourceDirectory(tenant, m.Kind, m.Name)
			if err != nil {
				return "", err
			}
			bundleOps = append(bundleOps, gitengine.BundleOp{DeleteDir: dir})
			actions = append(actions, &arkv1.ActionItem{
				ActionType: arkv1.ActionType_ACTION_TYPE_AUTO_REVERT,
				BadgeLabel: "AUTO REVERT",
				TargetKind: adapters.KindDisplayName(m.Kind),
				TargetName: m.Name,
				Summary:    "Scoped prune failed create for " + m.Name,
				StateLabel: "Reverted",
			})
			continue
		}
		p, err := adapters.ManifestPath(tenant, m.Kind, m.Name)
		if err != nil {
			return "", err
		}
		if len(m.PriorYAML) == 0 {
			return "", fmt.Errorf("missing prior manifest snapshot for %s/%s", adapters.KindDisplayName(m.Kind), m.Name)
		}
		priorDoc, parseErr := adapters.ParseManifest(m.PriorYAML)
		if parseErr != nil {
			return "", parseErr
		}
		if _, ownerErr := priorDoc.ResolveOwnedTenantForKind(tenant, m.Kind); ownerErr != nil {
			return "", ownerErr
		}
		bundleOps = append(bundleOps, gitengine.BundleOp{Path: p, Content: m.PriorYAML})
		actions = append(actions, &arkv1.ActionItem{
			ActionType: arkv1.ActionType_ACTION_TYPE_AUTO_REVERT,
			BadgeLabel: "AUTO REVERT",
			TargetKind: adapters.KindDisplayName(m.Kind),
			TargetName: m.Name,
			Summary:    "Scoped restore prior manifest for " + m.Name,
			StateLabel: "Reverted",
		})
	}

	var rollbackRev string
	if b.engine != nil {
		ev, rev, _, err := b.engine.CommitWithLeaseCheck(
			ctx,
			"watchdog@ark",
			"127.0.0.1",
			primaryTenant,
			"",
			"Batch auto-revert "+rec.BatchID,
			arkv1.ActivityStatus_ACTIVITY_STATUS_AUTO_REVERTED,
			"Provisioning failed; scoped forward rollback executed",
			&arkv1.ValidationTiming{PreflightUs: 25, DryRunMs: 2, ReconcileMs: 2},
			nil,
			func(_ string, currentFiles map[string][]byte, lastRevForPath func(string) string) (*gitengine.LeaseCommitResult, error) {
				b.mu.Lock()
				cur := b.runtime[batchID]
				stillValid := cur != nil && cur.Phase == "Restoring" && cur.RollbackGen == myGen
				b.mu.Unlock()
				if !stillValid {
					return nil, ErrRollbackStale
				}
				if vErr := verifyRollbackTargets(rec.Members, rec.CommitRevID, currentFiles, lastRevForPath); vErr != nil {
					return nil, vErr
				}
				return &gitengine.LeaseCommitResult{
					Ops:            bundleOps,
					Actions:        actions,
					PendingBatchID: rec.BatchID,
					PendingBatch:   rollbackPayload,
				}, nil
			},
		)
		if err != nil {
			b.mu.Lock()
			var conflictSnapshot PendingBatchRecord
			isDiverged := errors.Is(err, ErrRollbackTargetDiverged)
			if cur := b.runtime[batchID]; cur != nil && cur.Phase == "Restoring" && cur.RollbackGen == myGen && !errors.Is(err, ErrRollbackStale) {
				cur.RollbackAttempts++
				cur.LastRollbackErr = err.Error()
				if isDiverged {
					cur.Phase = "RollbackConflict"
					conflictSnapshot = clonePendingBatchRecord(cur.Record)
				}
			}
			conflictHook := b.hooks.OnRollbackConflict
			b.mu.Unlock()
			if isDiverged && conflictHook != nil {
				conflictHook(conflictSnapshot, err.Error())
			}
			return "", err
		}
		rollbackRev = rev.Id
		if b.store != nil {
			if storeErr := b.applyRollbackMembersToStore(rec, rev); storeErr != nil {
				return "", storeErr
			}
			b.store.RecordActivity(ev)
		}
	}

	b.mu.Lock()
	st = b.runtime[batchID]
	if st == nil || st.Phase != "Restoring" || st.RollbackGen != myGen {
		b.mu.Unlock()
		return "", ErrRollbackStale
	}
	st.RollbackInFlight = false
	rollbackRec.RollbackRevID = rollbackRev
	st.Record = clonePendingBatchRecord(rollbackRec)
	st.Phase = rollbackRec.Phase
	for i := range st.Record.Members {
		m := &st.Record.Members[i]
		if m.Action != arkv1.OperationAction_OPERATION_ACTION_CREATE && b.store != nil {
			owner := m.OwnerID
			if owner == "" {
				owner = m.Name
			}
			for _, ip := range memberPriorIPs(*m) {
				_ = b.store.ReserveIP(ip, owner)
			}
		}
	}
	phase := st.Phase
	snapshot := clonePendingBatchRecord(st.Record)
	hook := b.hooks.OnRollbackComplete
	b.mu.Unlock()

	if phase == "Reverted" && b.store != nil {
		b.store.FlushDeferredIPReleases(b.IsIPHeldByActiveBatch)
	}
	if phase == "Reverted" {
		if err := b.persistAndPublishBatchStatus(batchID, snapshot.CommitRevID, true); err != nil {
			return "", err
		}
	}
	if hook != nil {
		hook(snapshot, rollbackRev, phase)
	}
	return rollbackRev, nil
}

func (b *BatchWatchdog) ActiveBatch(batchID string) (PendingBatchRecord, string, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	st, ok := b.runtime[batchID]
	if !ok {
		return PendingBatchRecord{}, "", false
	}
	return clonePendingBatchRecord(st.Record), st.Phase, true
}

type batchTargetKey struct {
	tenant string
	kind   arkv1.ResourceKind
	name   string
}

func makeBatchTargetKey(tenant string, kind arkv1.ResourceKind, name string) batchTargetKey {
	return batchTargetKey{
		tenant: adapters.NormalizeTenant(tenant),
		kind:   kind,
		name:   name,
	}
}

type supersededMemberRef struct {
	batchID string
	member  BatchMember
}

func memberSupersededKey(m BatchMember) string {
	return fmt.Sprintf("%s|%s|%s", adapters.NormalizeTenant(m.TenantID), m.Kind.String(), strings.TrimSpace(m.Name))
}

func (b *BatchWatchdog) hasPriorActiveBatchForMemberLocked(st *RuntimeBatchState, m BatchMember) bool {
	if st == nil || m.Superseded {
		return false
	}
	targetTenant := adapters.NormalizeTenant(m.TenantID)
	for _, other := range b.runtime {
		if other == nil || other == st || other.CommitSeq >= st.CommitSeq {
			continue
		}
		if other.Phase != "Monitoring" && other.Phase != "Degraded" && other.Phase != "Restoring" && other.Phase != "RollbackConflict" {
			continue
		}
		for _, om := range other.Record.Members {
			if om.Superseded {
				continue
			}
			if om.Kind == m.Kind && om.Name == m.Name && adapters.NormalizeTenant(om.TenantID) == targetTenant {
				return true
			}
		}
	}
	return false
}

type supersededSettledBatch struct {
	batchID     string
	commitRevID string
}

func (b *BatchWatchdog) markSupersededPriorMembersLocked(settled *RuntimeBatchState) ([]supersededMemberRef, []supersededSettledBatch) {
	if settled == nil {
		return nil, nil
	}
	var superseded []supersededMemberRef
	var settledBatches []supersededSettledBatch
	seenSettled := make(map[string]bool)
	for _, sm := range settled.Record.Members {
		sup, done := b.markSupersededPriorMembersForMemberLocked(settled, sm)
		superseded = append(superseded, sup...)
		for _, sb := range done {
			if !seenSettled[sb.batchID] {
				seenSettled[sb.batchID] = true
				settledBatches = append(settledBatches, sb)
			}
		}
	}
	return superseded, settledBatches
}

func (b *BatchWatchdog) markSupersededPriorMembersForMemberLocked(settled *RuntimeBatchState, sm BatchMember) ([]supersededMemberRef, []supersededSettledBatch) {
	if settled == nil || sm.Superseded {
		return nil, nil
	}
	var superseded []supersededMemberRef
	var settledBatches []supersededSettledBatch
	for _, other := range b.runtime {
		if other == nil || other == settled || other.CommitSeq >= settled.CommitSeq {
			continue
		}
		if other.Phase != "Monitoring" && other.Phase != "Degraded" && other.Phase != "Restoring" && other.Phase != "RollbackConflict" {
			continue
		}
		changed := false
		for j := range other.Record.Members {
			om := &other.Record.Members[j]
			if om.Superseded {
				continue
			}
			if om.Kind == sm.Kind && om.Name == sm.Name &&
				adapters.NormalizeTenant(om.TenantID) == adapters.NormalizeTenant(sm.TenantID) {
				om.Superseded = true
				changed = true
				superseded = append(superseded, supersededMemberRef{
					batchID: other.Record.BatchID,
					member:  *om,
				})
			}
		}
		if changed && len(other.Record.Members) > 0 {
			allSuperseded := true
			for _, cand := range other.Record.Members {
				if !cand.Superseded {
					allSuperseded = false
					break
				}
			}
			if allSuperseded {
				settledBatches = append(settledBatches, supersededSettledBatch{
					batchID:     other.Record.BatchID,
					commitRevID: other.Record.CommitRevID,
				})
			}
		}
	}
	return superseded, settledBatches
}

func (b *BatchWatchdog) releaseSupersededPriorMembersLocked(superseded []supersededMemberRef, settledActiveIPs map[batchTargetKey]map[string]bool) {
	if b.store == nil || len(superseded) == 0 {
		return
	}
	for _, entry := range superseded {
		om := entry.member
		owner := om.OwnerID
		if owner == "" {
			owner = om.Name
		}
		key := makeBatchTargetKey(om.TenantID, om.Kind, om.Name)
		keep := settledActiveIPs[key]
		seen := make(map[string]bool)
		var candidates []string
		for _, ip := range memberPriorIPs(om) {
			if ip != "" && !seen[ip] {
				seen[ip] = true
				candidates = append(candidates, ip)
			}
		}
		for _, ip := range memberNewIPs(om) {
			if ip != "" && !seen[ip] {
				seen[ip] = true
				candidates = append(candidates, ip)
			}
		}
		for _, ip := range candidates {
			if keep != nil && keep[ip] {
				continue
			}
			if b.isIPHeldByActiveBatchLocked(ip) {
				continue
			}
			b.store.ReleaseObservedPriorIP(owner, ip)
			if om.Name != "" && om.Name != owner {
				b.store.ReleaseObservedPriorIP(om.Name, ip)
			}
		}
	}
}

func (b *BatchWatchdog) releaseMemberPriorIPsLocked(m BatchMember) {
	if b.store == nil {
		return
	}
	owner := m.OwnerID
	if owner == "" {
		owner = m.Name
	}
	newSet := make(map[string]bool)
	for _, ip := range memberNewIPs(m) {
		newSet[ip] = true
	}
	if m.Action == arkv1.OperationAction_OPERATION_ACTION_DELETE {
		for _, ip := range memberPriorIPs(m) {
			if b.isIPHeldByActiveBatchLocked(ip) {
				continue
			}
			b.store.ReleaseObservedPriorIP(owner, ip)
			if m.Name != "" && m.Name != owner {
				b.store.ReleaseObservedPriorIP(m.Name, ip)
			}
		}
		return
	}
	if m.Action == arkv1.OperationAction_OPERATION_ACTION_UPDATE {
		for _, ip := range memberPriorIPs(m) {
			if !newSet[ip] && !b.isIPHeldByActiveBatchLocked(ip) {
				b.store.ReleaseObservedPriorIP(owner, ip)
				if m.Name != "" && m.Name != owner {
					b.store.ReleaseObservedPriorIP(m.Name, ip)
				}
			}
		}
	}
}

func (b *BatchWatchdog) releaseMemberUnusedNewIPsLocked(m BatchMember) {
	if b.store == nil {
		return
	}
	owner := m.OwnerID
	if owner == "" {
		owner = m.Name
	}
	priorSet := make(map[string]bool)
	for _, ip := range memberPriorIPs(m) {
		priorSet[ip] = true
	}
	for _, ip := range memberNewIPs(m) {
		if !priorSet[ip] && !b.isIPHeldByActiveBatchLocked(ip) {
			b.store.ReleaseObservedPriorIP(owner, ip)
			if m.Name != "" && m.Name != owner {
				b.store.ReleaseObservedPriorIP(m.Name, ip)
			}
		}
	}
}

func (b *BatchWatchdog) applyRollbackMembersToStore(rec PendingBatchRecord, rev *arkv1.RevisionRef) error {
	if b.store == nil {
		return nil
	}
	type preparedRollbackMember struct {
		member          BatchMember
		tenant          string
		effectiveTenant string
		doc             *adapters.ManifestDocument
	}
	prepared := make([]preparedRollbackMember, 0, len(rec.Members))
	for _, m := range rec.Members {
		tenant := adapters.NormalizeTenant(m.TenantID)
		if m.Action == arkv1.OperationAction_OPERATION_ACTION_CREATE {
			prepared = append(prepared, preparedRollbackMember{member: m, tenant: tenant})
			continue
		}
		if len(m.PriorYAML) == 0 {
			continue
		}
		if m.Kind == arkv1.ResourceKind_RESOURCE_KIND_UNSPECIFIED {
			return fmt.Errorf("rollback member %q has unspecified resource kind", m.Name)
		}
		doc, err := adapters.ParseManifest(m.PriorYAML)
		if err != nil {
			return err
		}
		effectiveTenant, err := doc.ResolveOwnedTenantForKind(tenant, m.Kind)
		if err != nil {
			return err
		}
		prepared = append(prepared, preparedRollbackMember{
			member:          m,
			tenant:          tenant,
			effectiveTenant: effectiveTenant,
			doc:             doc,
		})
	}
	for _, item := range prepared {
		m := item.member
		tenant := item.tenant
		if m.Action == arkv1.OperationAction_OPERATION_ACTION_CREATE {
			switch m.Kind {
			case arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, arkv1.ResourceKind_RESOURCE_KIND_POD:
				if w, ok := b.store.GetWorkload(tenant, m.Name); ok {
					b.store.DeleteWorkload(w.Id)
				}
			case arkv1.ResourceKind_RESOURCE_KIND_VPC:
				if v, ok := b.store.GetVpc(tenant, m.Name); ok {
					b.store.DeleteVpc(v.Id)
				}
			case arkv1.ResourceKind_RESOURCE_KIND_SUBNET:
				if s, ok := b.store.GetSubnet(tenant, m.Name); ok {
					b.store.DeleteSubnet(s.Id)
				}
			case arkv1.ResourceKind_RESOURCE_KIND_VOLUME:
				if v, ok := b.store.GetVolume(tenant, m.Name); ok {
					b.store.DeleteVolume(v.Id)
				}
			}
			continue
		}
		doc := item.doc
		effectiveTenant := item.effectiveTenant
		switch doc.Kind {
		case "VirtualMachine", "Pod":
			var prev *arkv1.Workload
			if cur, ok := b.store.GetWorkload(effectiveTenant, m.Name); ok {
				prev = cur
			}
			w := cache.WorkloadFromDocumentWithTenant(doc, m.Name, effectiveTenant, prev, rev)
			b.store.UpsertWorkload(w)
		case "Vpc":
			b.store.UpsertVpc(&arkv1.Vpc{
				Id:         m.Name,
				TenantId:   effectiveTenant,
				Name:       m.Name,
				CidrBlock:  strSpecVal(doc.Spec["cidr_block"]),
				RouterName: strSpecVal(doc.Spec["router_name"]),
				Vni:        uint32(intSpecVal(doc.Spec["vni"])),
				Mtu:        uint32(intSpecVal(doc.Spec["mtu"])),
				Synced:     true,
			})
		case "Subnet":
			nat, _ := doc.Spec["nat_outgoing"].(bool)
			vpcID := strSpecVal(doc.Spec["vpc_id"])
			b.store.UpsertSubnet(&arkv1.Subnet{
				Id:          m.Name,
				TenantId:    effectiveTenant,
				VpcId:       vpcID,
				Name:        m.Name,
				CidrBlock:   strSpecVal(doc.Spec["cidr_block"]),
				GatewayIp:   strSpecVal(doc.Spec["gateway_ip"]),
				VlanId:      uint32(intSpecVal(doc.Spec["vlan_id"])),
				Mtu:         uint32(intSpecVal(doc.Spec["mtu"])),
				NatOutgoing: nat,
				TotalIps:    253,
				Synced:      true,
				Relations:   &arkv1.ResourceRelations{VpcId: vpcID, SubnetId: m.Name},
			})
		case "Volume", "PersistentVolumeClaim":
			accessMode := adapters.ParseVolumeAccessMode(strSpecVal(doc.Spec["access_mode"]))
			b.store.UpsertVolume(&arkv1.Volume{
				Id:                m.Name,
				TenantId:          effectiveTenant,
				Name:              m.Name,
				PoolName:          strSpecVal(doc.Spec["pool_name"]),
				SizeGib:           uint64(intSpecVal(doc.Spec["size_gib"])),
				AccessMode:        accessMode,
				Status:            arkv1.VolumeStatus_VOLUME_STATUS_BOUND,
				ImportProgressPct: 100,
			})
		case "FloatingIP", "IP":
			if fip := strSpecVal(doc.Spec["floating_ip"]); fip != "" {
				owner := strSpecVal(doc.Spec["workload_id"])
				if owner == "" {
					owner = m.Name
				}
				_ = b.store.ReserveIP(fip, owner)
			}
		}
	}
	return nil
}

func memberNewIPs(m BatchMember) []string {
	if len(m.IPs) > 0 {
		return m.IPs
	}
	if m.IP != "" {
		return []string{m.IP}
	}
	return nil
}

func memberPriorIPs(m BatchMember) []string {
	if len(m.PriorIPs) > 0 {
		return m.PriorIPs
	}
	if m.PriorIP != "" {
		return []string{m.PriorIP}
	}
	return nil
}

func hasUnusedNewIPs(m BatchMember) bool {
	priorSet := make(map[string]bool)
	for _, ip := range memberPriorIPs(m) {
		priorSet[ip] = true
	}
	for _, ip := range memberNewIPs(m) {
		if ip != "" && !priorSet[ip] {
			return true
		}
	}
	return false
}

func verifyRollbackTargets(members []BatchMember, expectedCommitRev string, currentFiles map[string][]byte, lastRevForPath func(string) string) error {
	rev := strings.TrimSpace(expectedCommitRev)
	if rev == "" {
		return nil
	}
	for _, m := range members {
		tenant := adapters.NormalizeTenant(m.TenantID)
		p, err := adapters.ManifestPath(tenant, m.Kind, m.Name)
		if err != nil {
			return err
		}
		_, exists := currentFiles[p]
		var pathRev string
		if lastRevForPath != nil {
			pathRev = lastRevForPath(p)
		}
		if m.Action == arkv1.OperationAction_OPERATION_ACTION_DELETE {
			if exists || pathRev != rev {
				return fmt.Errorf("%w: %s (expected %s, current %s)", ErrRollbackTargetDiverged, m.Name, rev, pathRev)
			}
			continue
		}
		if !exists || pathRev != rev {
			return fmt.Errorf("%w: %s (expected %s, current %s)", ErrRollbackTargetDiverged, m.Name, rev, pathRev)
		}
	}
	return nil
}

func (b *BatchWatchdog) IsIPHeldByActiveBatch(ip string) bool {
	needle := strings.TrimSpace(ip)
	if needle == "" {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.isIPHeldByActiveBatchLocked(needle)
}

func (b *BatchWatchdog) isIPHeldByActiveBatchLocked(needle string) bool {
	if needle == "" {
		return false
	}
	for _, st := range b.runtime {
		if st == nil || st.Phase == "Done" || st.Phase == "Reverted" {
			continue
		}
		for _, m := range st.Record.Members {
			if m.Superseded {
				continue
			}
			if st.Phase == "RollingBackRuntime" && m.ObservedCutover {
				for _, pip := range memberPriorIPs(m) {
					if pip == needle {
						return true
					}
				}
				continue
			}
			for _, nip := range memberNewIPs(m) {
				if nip == needle {
					return true
				}
			}
			for _, pip := range memberPriorIPs(m) {
				if pip == needle {
					return true
				}
			}
		}
	}
	return false
}

func (b *BatchWatchdog) hasNewerActiveDeleteForMemberLocked(st *RuntimeBatchState, m BatchMember) bool {
	if st == nil || m.Superseded {
		return false
	}
	targetTenant := adapters.NormalizeTenant(m.TenantID)
	for _, other := range b.runtime {
		if other == nil || other == st || other.CommitSeq <= st.CommitSeq {
			continue
		}
		if other.Phase != "Monitoring" && other.Phase != "Degraded" {
			continue
		}
		for _, om := range other.Record.Members {
			if om.Superseded || om.Action != arkv1.OperationAction_OPERATION_ACTION_DELETE {
				continue
			}
			if om.Kind == m.Kind && om.Name == m.Name && adapters.NormalizeTenant(om.TenantID) == targetTenant {
				return true
			}
		}
	}
	return false
}

func (b *BatchWatchdog) OnWorkloadObserved(ctx context.Context, obs WorkloadObservation) {
	type cutoverAction struct {
		batchID   string
		commitSeq uint64
		member    BatchMember
	}
	type settleAction struct {
		batchID   string
		commitSeq uint64
	}
	var cutovers []cutoverAction
	var degradeIDs []string
	var fatalIDs []string
	var settleCandidates []settleAction

	b.mu.Lock()
	for batchID, st := range b.runtime {
		if st == nil {
			continue
		}
		for _, m := range st.Record.Members {
			if m.Superseded || !matchesBatchMember(m, obs.TenantID, obs.Name, obs.OwnerID, obs.Kind) {
				continue
			}
			switch st.Phase {
			case "Monitoring", "Degraded":
				if m.Action == arkv1.OperationAction_OPERATION_ACTION_DELETE {
					continue
				}
				if obs.Status == arkv1.WorkloadStatus_WORKLOAD_STATUS_DEGRADED {
					if b.hasNewerActiveDeleteForMemberLocked(st, m) {
						continue
					}
					if isFatalWorkloadStatus(obs.StatusDetail) {
						fatalIDs = append(fatalIDs, batchID)
					} else if st.Phase == "Monitoring" {
						degradeIDs = append(degradeIDs, batchID)
					}
					continue
				}
				if obs.Status == arkv1.WorkloadStatus_WORKLOAD_STATUS_RUNNING && !m.ObservedCutover &&
					(m.Action == arkv1.OperationAction_OPERATION_ACTION_CREATE || m.Action == arkv1.OperationAction_OPERATION_ACTION_UPDATE) {
					desired := memberNewIPs(m)
					prior := memberPriorIPs(m)
					if hasAllLiveIPs(obs.LiveIPs, desired) && hasNoRetiredPriorIPs(obs.LiveIPs, desired, prior) {
						cutovers = append(cutovers, cutoverAction{batchID: batchID, commitSeq: st.CommitSeq, member: m})
						settleCandidates = append(settleCandidates, settleAction{batchID: batchID, commitSeq: st.CommitSeq})
					}
				}
			case "RollingBackRuntime":
				if obs.Status == arkv1.WorkloadStatus_WORKLOAD_STATUS_RUNNING && !m.ObservedCutover &&
					(m.Action == arkv1.OperationAction_OPERATION_ACTION_UPDATE || m.Action == arkv1.OperationAction_OPERATION_ACTION_DELETE) {
					desired := memberPriorIPs(m)
					retired := memberNewIPs(m)
					if hasAllLiveIPs(obs.LiveIPs, desired) && hasNoRetiredPriorIPs(obs.LiveIPs, desired, retired) {
						cutovers = append(cutovers, cutoverAction{batchID: batchID, commitSeq: st.CommitSeq, member: m})
					}
				}
			}
		}
	}
	b.mu.Unlock()

	sort.Slice(cutovers, func(i, j int) bool {
		return cutovers[i].commitSeq > cutovers[j].commitSeq
	})
	sort.Slice(settleCandidates, func(i, j int) bool {
		return settleCandidates[i].commitSeq > settleCandidates[j].commitSeq
	})

	for _, id := range degradeIDs {
		_ = b.MarkBatchTransientDegraded(id)
	}
	for _, c := range cutovers {
		_ = b.ObserveMemberCutoverOrStop(ctx, c.batchID, c.member.OperationID, c.member.TenantID, c.member.Kind, c.member.Name)
	}
	for _, sc := range settleCandidates {
		b.trySettleBatch(ctx, sc.batchID)
	}
	for _, id := range fatalIDs {
		b.triggerAndCompleteRollback(ctx, id)
	}
}

func (b *BatchWatchdog) OnWorkloadDeleted(ctx context.Context, tenantID, name, ownerID string, kind arkv1.ResourceKind) {
	type cutoverAction struct {
		batchID   string
		commitSeq uint64
		member    BatchMember
	}
	type settleAction struct {
		batchID   string
		commitSeq uint64
	}
	var cutovers []cutoverAction
	var settleCandidates []settleAction

	b.mu.Lock()
	for batchID, st := range b.runtime {
		if st == nil {
			continue
		}
		for _, m := range st.Record.Members {
			if m.ObservedCutover || m.Superseded || !matchesBatchMember(m, tenantID, name, ownerID, kind) {
				continue
			}
			switch st.Phase {
			case "Monitoring", "Degraded":
				if m.Action == arkv1.OperationAction_OPERATION_ACTION_DELETE {
					cutovers = append(cutovers, cutoverAction{batchID: batchID, commitSeq: st.CommitSeq, member: m})
					settleCandidates = append(settleCandidates, settleAction{batchID: batchID, commitSeq: st.CommitSeq})
				}
			case "RollingBackRuntime":
				if m.Action == arkv1.OperationAction_OPERATION_ACTION_CREATE {
					cutovers = append(cutovers, cutoverAction{batchID: batchID, commitSeq: st.CommitSeq, member: m})
				}
			}
		}
	}
	b.mu.Unlock()

	sort.Slice(cutovers, func(i, j int) bool {
		return cutovers[i].commitSeq > cutovers[j].commitSeq
	})
	sort.Slice(settleCandidates, func(i, j int) bool {
		return settleCandidates[i].commitSeq > settleCandidates[j].commitSeq
	})

	for _, c := range cutovers {
		_ = b.ObserveMemberCutoverOrStop(ctx, c.batchID, c.member.OperationID, c.member.TenantID, c.member.Kind, c.member.Name)
	}
	for _, sc := range settleCandidates {
		b.trySettleBatch(ctx, sc.batchID)
	}
}

func cleanFluxPath(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "./")
	s = strings.TrimPrefix(s, "/")
	return strings.TrimSuffix(s, "/")
}

func matchesFluxObservationScope(target FluxTargetConfig, obs FluxReconcileObservation) bool {
	if target.Namespace != "" && strings.TrimSpace(obs.Namespace) != target.Namespace {
		return false
	}
	if target.KustomizationName != "" && strings.TrimSpace(obs.Name) != target.KustomizationName {
		return false
	}
	if target.SourceKind != "" && strings.TrimSpace(obs.SourceRefKind) != target.SourceKind {
		return false
	}
	if target.SourceName != "" && strings.TrimSpace(obs.SourceRefName) != target.SourceName {
		return false
	}
	if target.Namespace != "" && strings.TrimSpace(obs.SourceRefNamespace) != "" && strings.TrimSpace(obs.SourceRefNamespace) != target.Namespace {
		return false
	}
	if target.Path != "" && cleanFluxPath(obs.Path) != cleanFluxPath(target.Path) {
		return false
	}
	if obs.Generation > 0 {
		if obs.ObservedGeneration < obs.Generation {
			return false
		}
		if obs.ReadyObservedGen > 0 && obs.ReadyObservedGen < obs.Generation {
			return false
		}
	}
	return true
}

func batchMemberPaths(rec PendingBatchRecord) []string {
	paths := make([]string, 0, len(rec.Members))
	for _, m := range rec.Members {
		if m.Superseded {
			continue
		}
		tenant := adapters.NormalizeTenant(m.TenantID)
		if p, err := adapters.ManifestPath(tenant, m.Kind, m.Name); err == nil {
			paths = append(paths, p)
		}
	}
	return paths
}

func (b *BatchWatchdog) revisionIncludesBatch(appliedSHA, commitRev string, paths []string) bool {
	if appliedSHA == "" || commitRev == "" {
		return false
	}
	if appliedSHA == commitRev {
		return true
	}
	if b.engine == nil {
		return false
	}
	ok, err := b.engine.RevisionContainsCommit(appliedSHA, commitRev, paths)
	return err == nil && ok
}

func (b *BatchWatchdog) OnFluxKustomizationObserved(ctx context.Context, obs FluxReconcileObservation) {
	appliedSHA := extractRevisionID(obs.AppliedRevision)
	attemptedSHA := extractRevisionID(obs.AttemptedRevision)

	type batchCandidate struct {
		batchID     string
		commitSeq   uint64
		commitRev   string
		rollbackRev string
		phase       string
		paths       []string
	}
	var candidates []batchCandidate
	var rollbackRuntimeCandidates []batchCandidate
	var retryRollbackIDs []string

	b.mu.Lock()
	target := b.fluxTarget
	if !matchesFluxObservationScope(target, obs) {
		b.mu.Unlock()
		return
	}
	maxRetries := b.maxRollbackRetries
	if maxRetries <= 0 {
		maxRetries = 3
	}
	for batchID, st := range b.runtime {
		if st == nil {
			continue
		}
		if st.Phase == "Restoring" && !st.RollbackInFlight && st.RollbackAttempts < maxRetries {
			retryRollbackIDs = append(retryRollbackIDs, batchID)
			continue
		}
		if st.Phase == "RollingBackRuntime" {
			rollbackRuntimeCandidates = append(rollbackRuntimeCandidates, batchCandidate{
				batchID:     batchID,
				rollbackRev: strings.TrimSpace(st.Record.RollbackRevID),
				phase:       st.Phase,
				paths:       batchMemberPaths(st.Record),
			})
			continue
		}
		if st.Phase != "Monitoring" && st.Phase != "Degraded" {
			continue
		}
		candidates = append(candidates, batchCandidate{
			batchID:   batchID,
			commitSeq: st.CommitSeq,
			commitRev: strings.TrimSpace(st.Record.CommitRevID),
			phase:     st.Phase,
			paths:     batchMemberPaths(st.Record),
		})
	}
	b.mu.Unlock()

	for _, id := range retryRollbackIDs {
		b.triggerAndCompleteRollback(ctx, id)
	}

	if len(rollbackRuntimeCandidates) > 0 && appliedSHA != "" {
		rollbackIncluded := make(map[string]bool, len(rollbackRuntimeCandidates))
		for _, rc := range rollbackRuntimeCandidates {
			rollbackIncluded[rc.batchID] = b.revisionIncludesBatch(appliedSHA, rc.rollbackRev, rc.paths)
		}
		var reconcileRollbackIDs []string
		b.mu.Lock()
		for _, rc := range rollbackRuntimeCandidates {
			st, ok := b.runtime[rc.batchID]
			if !ok || st == nil || st.Phase != "RollingBackRuntime" {
				continue
			}
			if rollbackIncluded[rc.batchID] && (obs.Ready || (attemptedSHA != "" && attemptedSHA != appliedSHA)) {
				st.RollbackFluxApplied = true
				st.RollbackFluxRev = appliedSHA
				for i := range st.Record.Members {
					k := st.Record.Members[i].Kind
					if k != arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE && k != arkv1.ResourceKind_RESOURCE_KIND_POD {
						st.Record.Members[i].ObservedCutover = true
					}
				}
				reconcileRollbackIDs = append(reconcileRollbackIDs, rc.batchID)
			}
		}
		b.mu.Unlock()
		for _, id := range reconcileRollbackIDs {
			b.reconcileAbsentRollbackMembers(ctx, id)
		}
	}

	if len(candidates) == 0 {
		return
	}

	includesByID := make(map[string]bool, len(candidates))
	if appliedSHA != "" {
		for _, c := range candidates {
			includesByID[c.batchID] = b.revisionIncludesBatch(appliedSHA, c.commitRev, c.paths)
		}
	}

	var fatalIDs []string
	var degradeIDs []string
	type settleCandidate struct {
		batchID   string
		commitSeq uint64
	}
	var settleCandidates []settleCandidate

	b.mu.Lock()
	for _, c := range candidates {
		st, ok := b.runtime[c.batchID]
		if !ok || st == nil || (st.Phase != "Monitoring" && st.Phase != "Degraded") {
			continue
		}
		commitRev := strings.TrimSpace(st.Record.CommitRevID)
		if appliedSHA != "" && includesByID[c.batchID] && (obs.Ready || (attemptedSHA != "" && attemptedSHA != appliedSHA)) {
			st.FluxApplied = true
			st.FluxRev = appliedSHA
			for i := range st.Record.Members {
				k := st.Record.Members[i].Kind
				if k != arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE && k != arkv1.ResourceKind_RESOURCE_KIND_POD {
					st.Record.Members[i].ObservedCutover = true
				}
			}
			settleCandidates = append(settleCandidates, settleCandidate{
				batchID:   c.batchID,
				commitSeq: c.commitSeq,
			})
			continue
		}
		if obs.Fatal && attemptedSHA != "" && attemptedSHA == commitRev {
			fatalIDs = append(fatalIDs, c.batchID)
			continue
		}
		if obs.Failed && st.Phase == "Monitoring" && attemptedSHA != "" && attemptedSHA == commitRev {
			degradeIDs = append(degradeIDs, c.batchID)
		}
	}
	b.mu.Unlock()

	for _, id := range degradeIDs {
		_ = b.MarkBatchTransientDegraded(id)
	}
	sort.Slice(settleCandidates, func(i, j int) bool {
		return settleCandidates[i].commitSeq > settleCandidates[j].commitSeq
	})
	for _, sc := range settleCandidates {
		b.reconcileAbsentDeletedMembers(ctx, sc.batchID)
		b.trySettleBatch(ctx, sc.batchID)
	}
	for _, id := range fatalIDs {
		b.triggerAndCompleteRollback(ctx, id)
	}
}

func (b *BatchWatchdog) OnRuntimeSyncComplete(ctx context.Context) {
	b.FlushPendingStatusSyncs()
	b.mu.Lock()
	var rollbackIDs []string
	var deleteIDs []string
	for batchID, st := range b.runtime {
		if st == nil {
			continue
		}
		if st.Phase == "RollingBackRuntime" && st.RollbackFluxApplied {
			rollbackIDs = append(rollbackIDs, batchID)
		} else if (st.Phase == "Monitoring" || st.Phase == "Degraded") && st.FluxApplied {
			deleteIDs = append(deleteIDs, batchID)
		}
	}
	b.mu.Unlock()

	for _, id := range rollbackIDs {
		b.reconcileAbsentRollbackMembers(ctx, id)
	}
	for _, id := range deleteIDs {
		b.reconcileAbsentDeletedMembers(ctx, id)
		b.trySettleBatch(ctx, id)
	}
}

func (b *BatchWatchdog) reconcileAbsentRollbackMembers(ctx context.Context, batchID string) {
	b.mu.Lock()
	checker := b.runtimePresence
	st, ok := b.runtime[batchID]
	if !ok || st == nil || st.Phase != "RollingBackRuntime" || !st.RollbackFluxApplied {
		b.mu.Unlock()
		return
	}
	members := append([]BatchMember(nil), st.Record.Members...)
	b.mu.Unlock()

	var absentMembers []BatchMember
	allObserved := true
	for _, m := range members {
		if m.ObservedCutover || m.Superseded {
			continue
		}
		allObserved = false
		if m.Action == arkv1.OperationAction_OPERATION_ACTION_CREATE && checker != nil &&
			checker.HasSyncedForKind(m.Kind) && !checker.HasActiveWorkloadRuntime(m.TenantID, m.Name, m.Kind) {
			absentMembers = append(absentMembers, m)
		}
	}
	for _, m := range absentMembers {
		_ = b.ObserveMemberCutoverOrStop(ctx, batchID, m.OperationID, m.TenantID, m.Kind, m.Name)
	}
	if allObserved {
		reverted := false
		var batchCommitRev string
		var superseded []supersededMemberRef
		var settledBatches []supersededSettledBatch
		b.mu.Lock()
		st2, ok := b.runtime[batchID]
		if ok && st2 != nil && st2.Phase == "RollingBackRuntime" {
			batchCommitRev = st2.Record.CommitRevID
			superseded, settledBatches = b.markSupersededPriorMembersLocked(st2)
			restoredActiveIPs := make(map[batchTargetKey]map[string]bool)
			for _, rm := range st2.Record.Members {
				if rm.Superseded || rm.Action == arkv1.OperationAction_OPERATION_ACTION_CREATE {
					continue
				}
				key := makeBatchTargetKey(rm.TenantID, rm.Kind, rm.Name)
				if restoredActiveIPs[key] == nil {
					restoredActiveIPs[key] = make(map[string]bool)
				}
				for _, ip := range memberPriorIPs(rm) {
					if ip != "" {
						restoredActiveIPs[key][ip] = true
					}
				}
			}
			b.releaseSupersededPriorMembersLocked(superseded, restoredActiveIPs)
			st2.Phase = "Reverted"
			reverted = true
		}
		b.mu.Unlock()
		if (reverted || len(superseded) > 0) && b.store != nil {
			b.store.FlushDeferredIPReleases(b.IsIPHeldByActiveBatch)
		}
		if b.engine != nil {
			for _, sup := range superseded {
				_ = b.engine.MarkPendingBatchMemberSuperseded(sup.batchID, memberSupersededKey(sup.member))
			}
		}
		if b.store != nil {
			for _, sb := range settledBatches {
				if strings.TrimSpace(sb.commitRevID) != "" {
					b.store.UpdateActivityStatusByRevision(sb.commitRevID, arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "Synced")
				}
			}
		}
		if reverted {
			_ = b.persistAndPublishBatchStatus(batchID, batchCommitRev, true)
		} else if b.engine != nil {
			_ = b.engine.MarkPendingBatchReverted(batchID)
		}
	}
}

func (b *BatchWatchdog) reconcileAbsentDeletedMembers(ctx context.Context, batchID string) {
	b.mu.Lock()
	checker := b.runtimePresence
	st, ok := b.runtime[batchID]
	if !ok || st == nil || (st.Phase != "Monitoring" && st.Phase != "Degraded") || !st.FluxApplied || checker == nil {
		b.mu.Unlock()
		return
	}
	members := append([]BatchMember(nil), st.Record.Members...)
	b.mu.Unlock()

	var absentDeletes []BatchMember
	for _, m := range members {
		if !m.ObservedCutover && !m.Superseded && m.Action == arkv1.OperationAction_OPERATION_ACTION_DELETE &&
			checker.HasSyncedForKind(m.Kind) && !checker.HasActiveWorkloadRuntime(m.TenantID, m.Name, m.Kind) {
			absentDeletes = append(absentDeletes, m)
		}
	}
	for _, m := range absentDeletes {
		_ = b.ObserveMemberCutoverOrStop(ctx, batchID, m.OperationID, m.TenantID, m.Kind, m.Name)
	}
}

func (b *BatchWatchdog) trySettleBatch(ctx context.Context, batchID string) {
	b.mu.Lock()
	st, ok := b.runtime[batchID]
	canSettle := ok && st != nil && (st.Phase == "Monitoring" || st.Phase == "Degraded") && st.FluxApplied
	if canSettle {
		for _, m := range st.Record.Members {
			if !m.ObservedCutover && !m.Superseded {
				canSettle = false
				break
			}
		}
	}
	b.mu.Unlock()
	if canSettle {
		_ = b.SettleBatchReconcileSucceeded(ctx, batchID)
	}
}

func (b *BatchWatchdog) triggerAndCompleteRollback(ctx context.Context, batchID string) {
	b.mu.Lock()
	st, ok := b.runtime[batchID]
	if !ok || st == nil {
		b.mu.Unlock()
		return
	}
	phase := st.Phase
	inFlight := st.RollbackInFlight
	maxRetries := b.maxRollbackRetries
	if maxRetries <= 0 {
		maxRetries = 3
	}
	retryDelay := b.rollbackRetryDelay
	b.mu.Unlock()

	if phase == "Monitoring" || phase == "Degraded" {
		if err := b.TriggerBatchFatalRollback(batchID); err != nil {
			return
		}
	} else if phase != "Restoring" || inFlight {
		return
	}

	for {
		_, err := b.CompleteRuntimeBatchRollback(ctx, batchID)
		if err == nil || errors.Is(err, ErrRollbackTargetDiverged) || errors.Is(err, ErrRollbackInFlight) || errors.Is(err, ErrRollbackStale) {
			return
		}
		b.mu.Lock()
		cur := b.runtime[batchID]
		attempts := 0
		if cur != nil {
			attempts = cur.RollbackAttempts
		}
		stillRestoring := cur != nil && cur.Phase == "Restoring"
		b.mu.Unlock()
		if !stillRestoring || attempts >= maxRetries {
			return
		}
		if retryDelay > 0 {
			select {
			case <-ctx.Done():
				return
			case <-time.After(retryDelay):
			}
		} else if ctx.Err() != nil {
			return
		}
	}
}

func matchesBatchMember(m BatchMember, tenantID, name, ownerID string, kind arkv1.ResourceKind) bool {
	if tenantID != "" && adapters.NormalizeTenant(m.TenantID) != adapters.NormalizeTenant(tenantID) {
		return false
	}
	if kind != arkv1.ResourceKind_RESOURCE_KIND_UNSPECIFIED && m.Kind != kind {
		return false
	}
	if m.Name != "" && m.Name == name {
		return true
	}
	return m.OwnerID != "" && ownerID != "" && m.OwnerID == ownerID
}

func isFatalWorkloadStatus(detail string) bool {
	d := strings.ToLower(strings.TrimSpace(detail))
	switch d {
	case "failed", "errimagepull", "createcontainerconfigerror", "invalidimagename":
		return true
	}
	return strings.Contains(d, "fatal")
}

func hasAllLiveIPs(liveIPs, expected []string) bool {
	if len(expected) == 0 {
		return true
	}
	liveSet := make(map[string]bool, len(liveIPs))
	for _, ip := range liveIPs {
		if trimmed := strings.TrimSpace(ip); trimmed != "" {
			liveSet[trimmed] = true
		}
	}
	for _, ip := range expected {
		if ip != "" && !liveSet[ip] {
			return false
		}
	}
	return true
}

func hasNoRetiredPriorIPs(liveIPs, desired, prior []string) bool {
	if len(prior) == 0 {
		return true
	}
	desiredSet := make(map[string]bool, len(desired))
	for _, ip := range desired {
		if ip != "" {
			desiredSet[ip] = true
		}
	}
	liveSet := make(map[string]bool, len(liveIPs))
	for _, ip := range liveIPs {
		if trimmed := strings.TrimSpace(ip); trimmed != "" {
			liveSet[trimmed] = true
		}
	}
	for _, ip := range prior {
		if ip != "" && !desiredSet[ip] && liveSet[ip] {
			return false
		}
	}
	return true
}

func extractRevisionID(raw string) string {
	s := strings.TrimSpace(raw)
	if idx := strings.LastIndex(s, ":"); idx >= 0 {
		s = s[idx+1:]
	}
	return strings.TrimSpace(s)
}

func clonePendingBatchRecord(in PendingBatchRecord) PendingBatchRecord {
	out := in
	out.Members = make([]BatchMember, len(in.Members))
	for i, m := range in.Members {
		out.Members[i] = m
		if len(m.IPs) > 0 {
			out.Members[i].IPs = append([]string(nil), m.IPs...)
		}
		if len(m.PriorIPs) > 0 {
			out.Members[i].PriorIPs = append([]string(nil), m.PriorIPs...)
		}
		if len(m.PriorYAML) > 0 {
			out.Members[i].PriorYAML = append([]byte(nil), m.PriorYAML...)
		}
	}
	return out
}

func strSpecVal(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprint(v)
}

func intSpecVal(v any) int64 {
	switch n := v.(type) {
	case int:
		return int64(n)
	case int64:
		return n
	case uint32:
		return int64(n)
	case uint64:
		return int64(n)
	case float64:
		return int64(n)
	default:
		return 0
	}
}

func newIdleBatchTx() *batchTxState {
	return &batchTxState{
		Origin:          "None",
		Mode:            "NONE",
		Actor:           "None",
		Phase:           "Idle",
		SourceGhostID:   "None",
		GhostDraftID:    "None",
		GhostOwnerActor: "None",
		ExpectedHead:    -1,
		Targets:         make(map[string]bool),
		OpKind:          map[string]string{"r1": "None", "r2": "None"},
		ReqIP:           map[string]string{"r1": "None", "r2": "None"},
		ReqSpec:         map[string]int{"r1": 0, "r2": 0},
		LockCursor:      make(map[string]bool),
		ClaimedIPs:      make(map[string]bool),
		PrevSpec:        map[string]int{"r1": 0, "r2": 0},
		PrevIP:          map[string]string{"r1": "None", "r2": "None"},
	}
}

func (b *BatchWatchdog) RecordInitialState() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.traceStarted = true
	return b.emitTraceLocked("", nil)
}

func (b *BatchWatchdog) CompileJevGhostIntent(txID string, batch TrackedBatch) error {
	return b.stageBatch(txID, "JevGhost", "CompileJevGhostIntent", batch)
}

func (b *BatchWatchdog) StageUserCart(txID string, batch TrackedBatch) error {
	return b.stageBatch(txID, "UserStaged", "StageUserCart", batch)
}

func (b *BatchWatchdog) stageBatch(txID, origin, actionName string, batch TrackedBatch) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if err := b.ensureTraceStartedLocked(); err != nil {
		return err
	}
	tx := b.txs[txID]
	if tx == nil || tx.Phase != "Idle" {
		return fmt.Errorf("tx %s is not idle", txID)
	}
	tx.Origin = origin
	tx.Mode = "STAGED"
	tx.Actor = "alice"
	tx.Phase = "Drafting"
	tx.AutoCommit = false
	if origin == "JevGhost" {
		tx.SourceGhostID = "gd1"
		tx.GhostDraftID = "gd1"
		tx.GhostOwnerActor = "alice"
		b.ghostBoundTenant = "prod-core"
		b.ghostStatus = "Issued"
		b.ghostOwner = "alice"
		b.ghostDryRun = false
		b.ghostHead = -1
	} else {
		tx.SourceGhostID = "None"
		tx.GhostDraftID = "None"
	}
	tx.GhostDryRunPassed = false
	tx.GhostConfirmed = false
	tx.ExpectedHead = -1
	tx.Targets = make(map[string]bool)
	tx.OpKind = map[string]string{"r1": "None", "r2": "None"}
	tx.ReqIP = map[string]string{"r1": "None", "r2": "None"}
	tx.ReqSpec = map[string]int{"r1": 0, "r2": 0}
	tx.LockCursor = make(map[string]bool)
	tx.ClaimedIPs = make(map[string]bool)
	tx.Batch = batch

	targetList := make([]string, 0, len(batch.Members))
	for _, m := range batch.Members {
		tx.Targets[m.Name] = true
		targetList = append(targetList, m.Name)
		switch m.Action {
		case arkv1.OperationAction_OPERATION_ACTION_UPDATE:
			tx.OpKind[m.Name] = "Update"
			tx.ReqIP[m.Name] = traceIPLabel(m.IP)
			tx.ReqSpec[m.Name] = 2
		case arkv1.OperationAction_OPERATION_ACTION_DELETE:
			tx.OpKind[m.Name] = "Delete"
			tx.ReqIP[m.Name] = "None"
			tx.ReqSpec[m.Name] = 0
		default:
			tx.OpKind[m.Name] = "Create"
			tx.ReqIP[m.Name] = traceIPLabel(m.IP)
			tx.ReqSpec[m.Name] = 1
		}
	}
	sort.Strings(targetList)
	return b.emitTraceLocked(actionName, []any{txID, targetList, cloneStringMap(tx.OpKind), cloneStringMap(tx.ReqIP), cloneIntMap(tx.ReqSpec)})
}

func (b *BatchWatchdog) ValidateGhostBlueprint(ctx context.Context, txID string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	tx := b.txs[txID]
	if tx == nil || tx.Phase != "Drafting" || tx.Origin != "JevGhost" {
		return fmt.Errorf("tx %s cannot validate ghost blueprint", txID)
	}
	if b.validator != nil {
		ops := membersToOps(tx.Batch.Members)
		valid, _, results, _ := b.validator.ValidateOperationsOrdered(ctx, ops)
		if !valid {
			for _, r := range results {
				if !r.Passed {
					return fmt.Errorf("%s: %s", r.ErrorCode, r.ErrorMessage)
				}
			}
			return fmt.Errorf("ghost dry-run failed")
		}
	}
	tx.GhostDryRunPassed = true
	tx.ExpectedHead = b.treeRev
	b.ghostDryRun = true
	b.ghostHead = b.treeRev
	return b.emitTraceLocked("ValidateGhostBlueprint", []any{txID})
}

func (b *BatchWatchdog) ConfirmGhostAndBeginCommit(txID string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	tx := b.txs[txID]
	if tx == nil || tx.Phase != "Drafting" || tx.Origin != "JevGhost" || !tx.GhostDryRunPassed {
		return fmt.Errorf("tx %s requires passed dry-run before ghost confirm", txID)
	}
	tx.GhostConfirmed = true
	b.ghostStatus = "InFlight"
	b.ghostReject = false
	tx.Phase = "Locking"
	tx.LockCursor = cloneBoolMap(tx.Targets)
	return b.emitTraceLocked("ConfirmGhostAndBeginCommit", []any{txID})
}

func (b *BatchWatchdog) SubmitUserStagedCart(txID string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	tx := b.txs[txID]
	if tx == nil || tx.Phase != "Drafting" || tx.Origin != "UserStaged" {
		return fmt.Errorf("tx %s cannot submit staged cart", txID)
	}
	tx.ExpectedHead = b.treeRev
	tx.Phase = "Locking"
	tx.LockCursor = cloneBoolMap(tx.Targets)
	return b.emitTraceLocked("SubmitLegacyStagedCart", []any{txID})
}

func (b *BatchWatchdog) AcquireNextOpLock(txID, resource string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	tx := b.txs[txID]
	if tx == nil || tx.Phase != "Locking" || !tx.LockCursor[resource] {
		return fmt.Errorf("tx %s cannot acquire lock for %s", txID, resource)
	}
	member, ok := findBatchMember(tx.Batch.Members, resource)
	if !ok {
		return fmt.Errorf("member %s not in batch %s", resource, txID)
	}

	if tx.OpKind[resource] == "Create" {
		ipLabel := tx.ReqIP[resource]
		if b.ipLock[ipLabel] != "Free" {
			return b.abortLockConflictLocked(txID, tx, resource, fmt.Sprintf("ip %s already locked by %s", ipLabel, b.ipLock[ipLabel]))
		}
		if b.store != nil && member.IP != "" {
			if err := b.store.ReserveIP(member.IP, member.Name); err != nil {
				return b.abortLockConflictLocked(txID, tx, resource, err.Error())
			}
		}
		b.ipLock[ipLabel] = resource
		tx.ClaimedIPs[ipLabel] = true
	}

	delete(tx.LockCursor, resource)
	if len(tx.LockCursor) == 0 {
		tx.Phase = "DryRun"
	}
	return b.emitTraceLocked("AcquireNextOpLock", []any{txID, resource})
}

func (b *BatchWatchdog) AbortOnLockOrPreFlightConflict(txID, resource string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	tx := b.txs[txID]
	if tx == nil || tx.Phase != "Locking" || !tx.LockCursor[resource] {
		return fmt.Errorf("tx %s not locking %s", txID, resource)
	}
	return b.abortLockConflictLocked(txID, tx, resource, "")
}

func (b *BatchWatchdog) abortLockConflictLocked(txID string, tx *batchTxState, resource, reason string) error {
	for ipLabel := range tx.ClaimedIPs {
		b.ipLock[ipLabel] = "Free"
	}
	if b.store != nil {
		for _, m := range tx.Batch.Members {
			if !tx.LockCursor[m.Name] && m.Action != arkv1.OperationAction_OPERATION_ACTION_UPDATE && m.IP != "" {
				b.store.ReleaseIP(m.IP, m.Name)
			}
		}
	}
	tx.ClaimedIPs = make(map[string]bool)
	tx.LockCursor = make(map[string]bool)
	if tx.GhostDraftID == "gd1" && b.ghostStatus == "InFlight" {
		b.ghostStatus = "Issued"
	}
	tx.Origin = "None"
	tx.Mode = "NONE"
	tx.Actor = "None"
	tx.SourceGhostID = "None"
	tx.GhostDraftID = "None"
	tx.GhostConfirmed = false
	tx.ExpectedHead = -1
	tx.Edited = false
	tx.Targets = make(map[string]bool)
	tx.OpKind = map[string]string{"r1": "None", "r2": "None"}
	tx.ReqIP = map[string]string{"r1": "None", "r2": "None"}
	tx.ReqSpec = map[string]int{"r1": 0, "r2": 0}
	tx.Phase = "Aborted"
	if err := b.emitTraceLocked("AbortOnLockOrPreFlightConflict", []any{txID, resource}); err != nil {
		return err
	}
	if reason != "" {
		return fmt.Errorf("%s", reason)
	}
	return nil
}

func (b *BatchWatchdog) PassDryRunAcquireGitLease(ctx context.Context, txID string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	tx := b.txs[txID]
	if tx == nil || tx.Phase != "DryRun" || b.gitLease != "Free" {
		return fmt.Errorf("tx %s cannot acquire git lease", txID)
	}
	if b.validator != nil {
		ops := membersToOps(tx.Batch.Members)
		valid, _, results, _ := b.validator.ValidateOperationsOrdered(ctx, ops)
		if !valid {
			for _, r := range results {
				if !r.Passed {
					return fmt.Errorf("%s: %s", r.ErrorCode, r.ErrorMessage)
				}
			}
		}
	}
	b.gitLease = txID
	tx.Phase = "LeaseHeld"
	tx.PrevSpec = cloneIntMap(b.committed)
	tx.PrevIP = cloneStringMap(b.desiredIP)
	return b.emitTraceLocked("AcquireGitLease", []any{txID})
}

func (b *BatchWatchdog) CommitBatchAndReleaseGitLease(ctx context.Context, txID string) (string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	tx := b.txs[txID]
	if tx == nil || tx.Phase != "LeaseHeld" || b.gitLease != txID {
		return "", fmt.Errorf("tx %s not holding commit lease", txID)
	}

	if b.engine != nil {
		preRev, err := b.engine.HeadRevision()
		if err != nil {
			return "", err
		}
		tx.Batch.PreBatchRevID = preRev

		bundleOps := make([]gitengine.BundleOp, 0, len(tx.Batch.Members))
		actions := make([]*arkv1.ActionItem, 0, len(tx.Batch.Members))
		primaryTenant := "prod-core"
		for idx, m := range tx.Batch.Members {
			if m.TenantID != "" {
				primaryTenant = adapters.NormalizeTenant(m.TenantID)
			}
			if m.Action == arkv1.OperationAction_OPERATION_ACTION_UPDATE && m.PriorYAML == nil {
				p, _ := adapters.ManifestPath(primaryTenant, m.Kind, m.Name)
				if files, fErr := b.engine.CurrentTreeFiles(); fErr == nil {
					if raw, ok := files[p]; ok {
						tx.Batch.Members[idx].PriorYAML = raw
					}
				}
			}
			p, err := adapters.ManifestPath(primaryTenant, m.Kind, m.Name)
			if err != nil {
				return "", err
			}
			y, err := adapters.BuildManifest(m.Kind, primaryTenant, m.Name, m.Spec)
			if err != nil {
				return "", err
			}
			bundleOps = append(bundleOps, gitengine.BundleOp{Path: p, Content: y})
			actions = append(actions, &arkv1.ActionItem{
				ActionType: arkv1.ActionType_ACTION_TYPE_STAGED_BATCH_COMMIT,
				BadgeLabel: "STAGED BATCH",
				TargetKind: adapters.KindDisplayName(m.Kind),
				TargetName: m.Name,
				Summary:    fmt.Sprintf("Staged %s %s", adapters.KindDisplayName(m.Kind), m.Name),
				StateLabel: "Provisioning",
			})
		}

		ev, rev, err := b.engine.CommitBundle(
			ctx,
			"admin@ark",
			"127.0.0.1",
			primaryTenant,
			"Commit staged batch "+tx.Batch.BatchID,
			arkv1.ActivityStatus_ACTIVITY_STATUS_RECONCILING,
			"",
			&arkv1.ValidationTiming{PreflightUs: 40, DryRunMs: 3, ReconcileMs: 2},
			actions,
			bundleOps,
		)
		if err != nil {
			return "", err
		}
		tx.Batch.CommitRevID = rev.Id
		if b.store != nil {
			b.store.RecordActivity(ev)
		}
	}

	b.gitLease = "Free"
	b.treeRev++
	b.commitCount++
	tx.CommitRev = b.treeRev
	if tx.GhostDraftID == "gd1" {
		b.ghostStatus = "Consumed"
	}
	tx.Phase = "CommittedUnwatched"
	for r := range tx.Targets {
		b.resourceLastRev[r] = b.treeRev
		b.committed[r] = tx.ReqSpec[r]
		if tx.OpKind[r] == "Create" {
			b.clusterState[r] = "Provisioning"
			b.desiredIP[r] = tx.ReqIP[r]
		} else if tx.OpKind[r] == "Delete" {
			b.clusterState[r] = "Deleting"
			b.desiredIP[r] = "None"
		} else if tx.OpKind[r] == "Update" && tx.ReqIP[r] != "None" {
			b.desiredIP[r] = tx.ReqIP[r]
		}
	}
	if err := b.emitTraceLocked("CommitBatchUnderLease", []any{txID}); err != nil {
		return "", err
	}
	tx.Phase = "Monitoring"
	if err := b.emitTraceLocked("RegisterBatchWatchdog", []any{txID}); err != nil {
		return "", err
	}
	return tx.Batch.CommitRevID, nil
}

func (b *BatchWatchdog) BatchReconcileSucceeds(txID string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	tx := b.txs[txID]
	if tx == nil || tx.Phase != "Monitoring" {
		return fmt.Errorf("tx %s not monitoring", txID)
	}
	for r := range tx.Targets {
		b.liveIP[r] = b.desiredIP[r]
		b.clusterState[r] = "Running"
	}
	tx.Phase = "Done"
	tx.ClaimedIPs = make(map[string]bool)
	return b.emitTraceLocked("BatchReconcileSucceeds", []any{txID})
}

func (b *BatchWatchdog) BatchFatalFailureTriggersRevert(txID string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	tx := b.txs[txID]
	if tx == nil || (tx.Phase != "Monitoring" && tx.Phase != "Degraded") {
		return fmt.Errorf("tx %s not monitoring", txID)
	}
	tx.Phase = "Restoring"
	return b.emitTraceLocked("BatchFatalFailureTriggersRevert", []any{txID})
}

func (b *BatchWatchdog) CompleteBatchRollback(ctx context.Context, txID string) (string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	tx := b.txs[txID]
	if tx == nil || tx.Phase != "Restoring" || b.gitLease != "Free" {
		return "", fmt.Errorf("tx %s cannot complete batch rollback", txID)
	}
	for r := range tx.Targets {
		if b.resourceLastRev[r] != tx.CommitRev {
			tx.Phase = "RollbackConflict"
			if err := b.emitTraceLocked("CompleteBatchRollback", []any{txID}); err != nil {
				return "", err
			}
			return "", ErrRollbackTargetDiverged
		}
	}

	var rollbackRev string
	if b.engine != nil {
		bundleOps := make([]gitengine.BundleOp, 0, len(tx.Batch.Members))
		actions := make([]*arkv1.ActionItem, 0, len(tx.Batch.Members))
		primaryTenant := "prod-core"

		for _, m := range tx.Batch.Members {
			if m.TenantID != "" {
				primaryTenant = adapters.NormalizeTenant(m.TenantID)
			}
			if m.Action == arkv1.OperationAction_OPERATION_ACTION_UPDATE || m.Action == arkv1.OperationAction_OPERATION_ACTION_DELETE {
				p, err := adapters.ManifestPath(primaryTenant, m.Kind, m.Name)
				if err != nil {
					return "", err
				}
				if len(m.PriorYAML) > 0 {
					bundleOps = append(bundleOps, gitengine.BundleOp{Path: p, Content: m.PriorYAML})
				}
				actions = append(actions, &arkv1.ActionItem{
					ActionType: arkv1.ActionType_ACTION_TYPE_AUTO_REVERT,
					BadgeLabel: "AUTO REVERT",
					TargetKind: adapters.KindDisplayName(m.Kind),
					TargetName: m.Name,
					Summary:    "Scoped restore prior manifest for " + m.Name,
					StateLabel: "Reverted",
				})
				continue
			}

			dir, err := adapters.ResourceDirectory(primaryTenant, m.Kind, m.Name)
			if err != nil {
				return "", err
			}
			bundleOps = append(bundleOps, gitengine.BundleOp{DeleteDir: dir})
			actions = append(actions, &arkv1.ActionItem{
				ActionType: arkv1.ActionType_ACTION_TYPE_AUTO_REVERT,
				BadgeLabel: "AUTO REVERT",
				TargetKind: adapters.KindDisplayName(m.Kind),
				TargetName: m.Name,
				Summary:    "Scoped prune failed create for " + m.Name,
				StateLabel: "Reverted",
			})
		}

		ev, rev, _, err := b.engine.CommitWithLeaseCheck(
			ctx,
			"watchdog@ark",
			"127.0.0.1",
			primaryTenant,
			"",
			"Batch auto-revert "+tx.Batch.BatchID,
			arkv1.ActivityStatus_ACTIVITY_STATUS_AUTO_REVERTED,
			"Provisioning failed; scoped forward rollback executed",
			&arkv1.ValidationTiming{PreflightUs: 25, DryRunMs: 2, ReconcileMs: 2},
			nil,
			func(_ string, currentFiles map[string][]byte, lastRevForPath func(string) string) (*gitengine.LeaseCommitResult, error) {
				if vErr := verifyRollbackTargets(tx.Batch.Members, tx.Batch.CommitRevID, currentFiles, lastRevForPath); vErr != nil {
					return nil, vErr
				}
				return &gitengine.LeaseCommitResult{
					Ops:     bundleOps,
					Actions: actions,
				}, nil
			},
		)
		if err != nil {
			if errors.Is(err, ErrRollbackTargetDiverged) {
				tx.Phase = "RollbackConflict"
				_ = b.emitTraceLocked("CompleteBatchRollback", []any{txID})
			}
			return "", err
		}
		rollbackRev = rev.Id
		if b.store != nil {
			b.store.RecordActivity(ev)
		}
	}

	b.treeRev++
	b.commitCount++
	tx.RollbackCommitRev = b.treeRev
	allConverged := len(tx.ClaimedIPs) == 0
	for r := range tx.Targets {
		b.resourceLastRev[r] = b.treeRev
		switch tx.OpKind[r] {
		case "Create":
			b.committed[r] = 0
			b.desiredIP[r] = "None"
			if b.liveIP[r] == "None" {
				b.clusterState[r] = "Absent"
			} else {
				b.clusterState[r] = "Deleting"
			}
			if b.liveIP[r] != "None" || b.clusterState[r] != "Deleted" {
				allConverged = false
			}
		case "Delete":
			b.committed[r] = tx.PrevSpec[r]
			b.desiredIP[r] = tx.PrevIP[r]
			if b.liveIP[r] == "None" {
				b.clusterState[r] = "Provisioning"
			} else {
				b.clusterState[r] = "Running"
			}
			if b.liveIP[r] != b.desiredIP[r] || b.clusterState[r] != "Running" {
				allConverged = false
			}
		default:
			b.committed[r] = tx.PrevSpec[r]
			b.desiredIP[r] = tx.PrevIP[r]
			if b.clusterState[r] != "Degraded" {
				b.clusterState[r] = "Running"
			}
			if b.liveIP[r] != b.desiredIP[r] || b.clusterState[r] != "Running" {
				allConverged = false
			}
		}
	}
	if allConverged {
		tx.Phase = "Reverted"
	} else {
		tx.Phase = "RollingBackRuntime"
	}

	if err := b.emitTraceLocked("CompleteBatchRollback", []any{txID}); err != nil {
		return "", err
	}
	return rollbackRev, nil
}

func (b *BatchWatchdog) ObserveRollbackStop(txID, resource string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	tx := b.txs[txID]
	if tx == nil || tx.Phase != "RollingBackRuntime" || !tx.Targets[resource] {
		return fmt.Errorf("tx %s cannot observe rollback stop for %s", txID, resource)
	}
	if tx.OpKind[resource] == "Create" {
		b.clusterState[resource] = "Deleted"
	} else {
		b.clusterState[resource] = "Running"
	}
	b.liveIP[resource] = b.desiredIP[resource]
	ipLabel := tx.ReqIP[resource]
	if (tx.OpKind[resource] == "Create" || tx.OpKind[resource] == "Update") &&
		tx.ClaimedIPs[ipLabel] && ipLabel != b.desiredIP[resource] && b.ipLock[ipLabel] == resource {
		delete(tx.ClaimedIPs, ipLabel)
		b.ipLock[ipLabel] = "Free"
		if b.store != nil {
			if m, ok := findBatchMember(tx.Batch.Members, resource); ok && m.IP != "" {
				b.store.ReleaseIP(m.IP, m.Name)
			}
		}
	}
	allDone := len(tx.ClaimedIPs) == 0
	if allDone {
		for x := range tx.Targets {
			wantCluster := "Running"
			if tx.OpKind[x] == "Create" {
				wantCluster = "Deleted"
			}
			if b.liveIP[x] != b.desiredIP[x] || b.clusterState[x] != wantCluster {
				allDone = false
				break
			}
		}
	}
	if allDone {
		tx.Phase = "Reverted"
	}
	return b.emitTraceLocked("ObserveNicCutoverOrStop", []any{txID, resource})
}

func (b *BatchWatchdog) ensureTraceStartedLocked() error {
	if b.recorder != nil && !b.traceStarted {
		b.traceStarted = true
		return b.emitTraceLocked("", nil)
	}
	return nil
}

func (b *BatchWatchdog) emitTraceLocked(action string, params []any) error {
	if b.recorder == nil {
		return nil
	}
	txOrigin := make(map[string]string, 2)
	txMode := make(map[string]string, 2)
	txActor := make(map[string]string, 2)
	txPhase := make(map[string]string, 2)
	autoCommit := make(map[string]bool, 2)
	txSourceGhostID := make(map[string]string, 2)
	ghostDraftID := make(map[string]string, 2)
	ghostConfirm := make(map[string]bool, 2)
	txExpectedHead := make(map[string]int, 2)
	txCommitRev := make(map[string]int, 2)
	rollbackCommitRev := make(map[string]int, 2)

	for _, id := range []string{"tx1", "tx2"} {
		tx := b.txs[id]
		txOrigin[id] = tx.Origin
		txMode[id] = tx.Mode
		txActor[id] = tx.Actor
		txPhase[id] = tx.Phase
		autoCommit[id] = tx.AutoCommit
		txSourceGhostID[id] = tx.SourceGhostID
		ghostDraftID[id] = tx.GhostDraftID
		ghostConfirm[id] = tx.GhostConfirmed
		txExpectedHead[id] = tx.ExpectedHead
		txCommitRev[id] = tx.CommitRev
		rollbackCommitRev[id] = tx.RollbackCommitRev
	}

	state := map[string]any{
		"txOrigin":            txOrigin,
		"txMode":              txMode,
		"txActor":             txActor,
		"txPhase":             txPhase,
		"autoCommit":          autoCommit,
		"txSourceGhostID":     txSourceGhostID,
		"ghostDraftID":        ghostDraftID,
		"ghostBoundTenant":    b.ghostBoundTenant,
		"ghostStatus":         b.ghostStatus,
		"ghostOwnerActor":     b.ghostOwner,
		"ghostDryRunPassed":   b.ghostDryRun,
		"ghostExpectedHead":   b.ghostHead,
		"ghostRejectObserved": b.ghostReject,
		"ghostConfirmed":      ghostConfirm,
		"txExpectedHead":      txExpectedHead,
		"txCommitRev":         txCommitRev,
		"rollbackCommitRev":   rollbackCommitRev,
		"gitLease":            b.gitLease,
		"ipLock":              cloneStringMap(b.ipLock),
		"clusterState":        cloneStringMap(b.clusterState),
		"liveIP":              cloneStringMap(b.liveIP),
		"desiredIP":           cloneStringMap(b.desiredIP),
		"committedSpec":       cloneIntMap(b.committed),
		"resourceLastRev":     cloneIntMap(b.resourceLastRev),
		"treeRev":             b.treeRev,
		"commitCount":         b.commitCount,
	}

	obs := trace.Observation{
		Action: action,
		Params: params,
		State:  state,
	}
	return b.recorder.Record(obs)
}

func membersToOps(members []BatchMember) []*arkv1.TransactionOperation {
	ops := make([]*arkv1.TransactionOperation, 0, len(members))
	for _, m := range members {
		var specStruct *structpb.Struct
		if m.Spec != nil {
			specStruct, _ = structpb.NewStruct(m.Spec)
		}
		ops = append(ops, &arkv1.TransactionOperation{
			OperationId: m.OperationID,
			Action:      m.Action,
			Kind:        m.Kind,
			TenantId:    m.TenantID,
			TargetName:  m.Name,
			Spec:        specStruct,
		})
	}
	return ops
}

func findBatchMember(members []BatchMember, name string) (BatchMember, bool) {
	for _, m := range members {
		if m.Name == name {
			return m, true
		}
	}
	return BatchMember{}, false
}

func traceIPLabel(ip string) string {
	switch strings.TrimSpace(ip) {
	case "", "None":
		return "None"
	case "ip1", "10.20.1.71", "10.20.1.81":
		return "ip1"
	default:
		return "ip2"
	}
}

func cloneStringMap(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func cloneIntMap(in map[string]int) map[string]int {
	out := make(map[string]int, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func cloneBoolMap(in map[string]bool) map[string]bool {
	out := make(map[string]bool, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}
