package watchdog

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/ark-cloud-os/ark-control-plane/pkg/adapters"
	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	"github.com/ark-cloud-os/ark-control-plane/pkg/gitengine"
	"github.com/ark-cloud-os/ark-control-plane/pkg/trace"
	"github.com/ark-cloud-os/ark-control-plane/pkg/validator"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"google.golang.org/protobuf/types/known/structpb"
)

type BatchMember struct {
	OperationID string
	TenantID    string
	Kind        arkv1.ResourceKind
	Name        string
	Action      arkv1.OperationAction
	IP          string
	PriorIP     string
	PriorYAML   []byte
	Actor       string
	SourceIP    string
	Spec        map[string]any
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
	Phase             string
	AutoCommit        bool
	GhostDraftID      string
	GhostBoundTenant  string
	GhostDryRunPassed bool
	GhostConfirmed    bool
	ExpectedHead      int
	CommitRev         int
	Targets           map[string]bool
	OpKind            map[string]string
	ReqIP             map[string]string
	LockCursor        map[string]bool
	ClaimedIPs        map[string]bool
	PrevSpec          map[string]int
	Batch             TrackedBatch
	Reservation       *cache.BatchReservation
}

type BatchWatchdog struct {
	mu           sync.Mutex
	store        *cache.Store
	engine       *gitengine.Engine
	validator    *validator.Validator
	recorder     *trace.Recorder
	txs          map[string]*batchTxState
	ipLock       map[string]string
	clusterState map[string]string
	liveIP       map[string]string
	committed    map[string]int
	gitLease     string
	treeRev      int
	commitCount  int
	maxRevs      int
	traceStarted bool
}

func NewBatchWatchdog(store *cache.Store, engine *gitengine.Engine, val *validator.Validator, recorder *trace.Recorder) *BatchWatchdog {
	txs := map[string]*batchTxState{
		"tx1": newIdleBatchTx(),
		"tx2": newIdleBatchTx(),
	}
	return &BatchWatchdog{
		store:     store,
		engine:    engine,
		validator: val,
		recorder:  recorder,
		txs:       txs,
		ipLock:    map[string]string{"ip1": "Free", "ip2": "Free"},
		clusterState: map[string]string{
			"r1": "Absent",
			"r2": "Absent",
		},
		liveIP:    map[string]string{"r1": "None", "r2": "None"},
		committed: map[string]int{"r1": 0, "r2": 0},
		gitLease:  "Free",
		maxRevs:   5,
	}
}

func newIdleBatchTx() *batchTxState {
	return &batchTxState{
		Origin:           "None",
		Mode:             "NONE",
		Phase:            "Idle",
		GhostDraftID:     "None",
		GhostBoundTenant: "None",
		ExpectedHead:     -1,
		Targets:          make(map[string]bool),
		OpKind:           map[string]string{"r1": "None", "r2": "None"},
		ReqIP:            map[string]string{"r1": "None", "r2": "None"},
		LockCursor:       make(map[string]bool),
		ClaimedIPs:       make(map[string]bool),
		PrevSpec:         map[string]int{"r1": 0, "r2": 0},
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
	tx.Phase = "Drafting"
	tx.AutoCommit = false
	if origin == "JevGhost" {
		tx.GhostDraftID = txID
		tx.GhostBoundTenant = "prod-core"
	} else {
		tx.GhostDraftID = "None"
		tx.GhostBoundTenant = "None"
	}
	tx.GhostDryRunPassed = false
	tx.GhostConfirmed = false
	tx.ExpectedHead = -1
	tx.Targets = make(map[string]bool)
	tx.OpKind = map[string]string{"r1": "None", "r2": "None"}
	tx.ReqIP = map[string]string{"r1": "None", "r2": "None"}
	tx.LockCursor = make(map[string]bool)
	tx.ClaimedIPs = make(map[string]bool)
	tx.Batch = batch

	targetList := make([]string, 0, len(batch.Members))
	for _, m := range batch.Members {
		tx.Targets[m.Name] = true
		targetList = append(targetList, m.Name)
		if m.Action == arkv1.OperationAction_OPERATION_ACTION_UPDATE {
			tx.OpKind[m.Name] = "Update"
			tx.ReqIP[m.Name] = "None"
		} else {
			tx.OpKind[m.Name] = "Create"
			tx.ReqIP[m.Name] = traceIPLabel(m.IP)
		}
	}
	sort.Strings(targetList)
	return b.emitTraceLocked(actionName, []any{txID, targetList, cloneStringMap(tx.OpKind), cloneStringMap(tx.ReqIP)})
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
	tx.Phase = "CommittedUnwatched"
	for r := range tx.Targets {
		b.committed[r]++
		if tx.OpKind[r] == "Create" {
			b.clusterState[r] = "Provisioning"
			b.liveIP[r] = tx.ReqIP[r]
		} else if tx.OpKind[r] == "Update" && tx.ReqIP[r] != "None" {
			b.liveIP[r] = tx.ReqIP[r]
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
	tx.Phase = "Done"
	tx.ClaimedIPs = make(map[string]bool)
	for r := range tx.Targets {
		b.clusterState[r] = "Running"
	}
	return b.emitTraceLocked("BatchReconcileSucceeds", []any{txID})
}

func (b *BatchWatchdog) BatchFatalFailureTriggersRevert(txID string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	tx := b.txs[txID]
	if tx == nil || tx.Phase != "Monitoring" {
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

	var rollbackRev string
	if b.engine != nil {
		bundleOps := make([]gitengine.BundleOp, 0, len(tx.Batch.Members))
		actions := make([]*arkv1.ActionItem, 0, len(tx.Batch.Members))
		primaryTenant := "prod-core"

		for _, m := range tx.Batch.Members {
			if m.TenantID != "" {
				primaryTenant = adapters.NormalizeTenant(m.TenantID)
			}
			if m.Action == arkv1.OperationAction_OPERATION_ACTION_UPDATE {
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
			if b.store != nil && m.IP != "" {
				b.store.ReleaseIP(m.IP, m.Name)
			}
			actions = append(actions, &arkv1.ActionItem{
				ActionType: arkv1.ActionType_ACTION_TYPE_AUTO_REVERT,
				BadgeLabel: "AUTO REVERT",
				TargetKind: adapters.KindDisplayName(m.Kind),
				TargetName: m.Name,
				Summary:    "Scoped prune failed create for " + m.Name,
				StateLabel: "Reverted",
			})
		}

		ev, rev, err := b.engine.CommitBundle(
			ctx,
			"watchdog@ark",
			"127.0.0.1",
			primaryTenant,
			"Batch auto-revert "+tx.Batch.BatchID,
			arkv1.ActivityStatus_ACTIVITY_STATUS_AUTO_REVERTED,
			"Provisioning failed; scoped forward rollback executed",
			&arkv1.ValidationTiming{PreflightUs: 25, DryRunMs: 2, ReconcileMs: 2},
			actions,
			bundleOps,
		)
		if err != nil {
			return "", err
		}
		rollbackRev = rev.Id
		if b.store != nil {
			b.store.RecordActivity(ev)
		}
	}

	tx.Phase = "Reverted"
	b.treeRev++
	b.commitCount++
	for ipLabel := range tx.ClaimedIPs {
		b.ipLock[ipLabel] = "Free"
	}
	tx.ClaimedIPs = make(map[string]bool)
	for r := range tx.Targets {
		if tx.OpKind[r] == "Create" {
			b.clusterState[r] = "Deleted"
			b.committed[r] = 0
			b.liveIP[r] = "None"
		} else {
			b.clusterState[r] = "Running"
			b.committed[r] = tx.PrevSpec[r]
		}
	}

	if err := b.emitTraceLocked("CompleteBatchRollback", []any{txID}); err != nil {
		return "", err
	}
	return rollbackRev, nil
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
	txPhase := make(map[string]string, 2)
	autoCommit := make(map[string]bool, 2)
	ghostDraftID := make(map[string]string, 2)
	ghostBoundTenant := make(map[string]string, 2)
	ghostDryRun := make(map[string]bool, 2)
	ghostConfirm := make(map[string]bool, 2)
	txExpectedHead := make(map[string]int, 2)
	txCommitRev := make(map[string]int, 2)

	for _, id := range []string{"tx1", "tx2"} {
		tx := b.txs[id]
		txOrigin[id] = tx.Origin
		txMode[id] = tx.Mode
		txPhase[id] = tx.Phase
		autoCommit[id] = tx.AutoCommit
		ghostDraftID[id] = tx.GhostDraftID
		ghostBoundTenant[id] = tx.GhostBoundTenant
		ghostDryRun[id] = tx.GhostDryRunPassed
		ghostConfirm[id] = tx.GhostConfirmed
		txExpectedHead[id] = tx.ExpectedHead
		txCommitRev[id] = tx.CommitRev
	}

	state := map[string]any{
		"txOrigin":          txOrigin,
		"txMode":            txMode,
		"txPhase":           txPhase,
		"autoCommit":        autoCommit,
		"ghostDraftID":      ghostDraftID,
		"ghostBoundTenant":  ghostBoundTenant,
		"ghostDryRunPassed": ghostDryRun,
		"ghostConfirmed":    ghostConfirm,
		"txExpectedHead":    txExpectedHead,
		"txCommitRev":       txCommitRev,
		"gitLease":          b.gitLease,
		"ipLock":            cloneStringMap(b.ipLock),
		"clusterState":      cloneStringMap(b.clusterState),
		"liveIP":            cloneStringMap(b.liveIP),
		"committedSpec":     cloneIntMap(b.committed),
		"treeRev":           b.treeRev,
		"commitCount":       b.commitCount,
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
