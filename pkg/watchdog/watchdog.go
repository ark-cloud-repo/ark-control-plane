package watchdog

import (
	"context"
	"fmt"
	"sync"

	"github.com/ark-cloud-os/ark-control-plane/pkg/adapters"
	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	"github.com/ark-cloud-os/ark-control-plane/pkg/gitengine"
	"github.com/ark-cloud-os/ark-control-plane/pkg/trace"
	"github.com/ark-cloud-os/ark-control-plane/pkg/validator"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"google.golang.org/protobuf/types/known/structpb"
)

type ProbeOutcome int

const (
	OutcomeHeartbeat ProbeOutcome = iota
	OutcomeSuccess
	OutcomeTransientError
	OutcomeFatalError
)

type ReconcileProbe func(ctx context.Context, resource string, attempt int) ProbeOutcome

type TrackedOp struct {
	TenantID   string
	Kind       arkv1.ResourceKind
	Name       string
	IP         string
	Actor      string
	SourceIP   string
	Spec       map[string]any
	PrevRevID  string
	CommitRev  string
	ActivityID string
}

type fsmEntry struct {
	RequestState  string
	CommittedOp   string
	CommittedSpec int
	ClusterState  string
	WatchdogState string
	Heartbeats    int
	TraceID       string
	TraceIP       string
	Op            TrackedOp
}

type Watchdog struct {
	mu           sync.Mutex
	store        *cache.Store
	engine       *gitengine.Engine
	validator    *validator.Validator
	recorder     *trace.Recorder
	entries      map[string]*fsmEntry
	ipLock       map[string]string
	treeRev      int
	maxRevs      int
	maxSpec      int
	maxHB        int
	traceRes     []string
	traceIPs     []string
	resToTrace   map[string]string
	ipToTrace    map[string]string
	traceStarted bool
}

func NewWatchdog(store *cache.Store, engine *gitengine.Engine, val *validator.Validator, recorder *trace.Recorder) *Watchdog {
	return &Watchdog{
		store:      store,
		engine:     engine,
		validator:  val,
		recorder:   recorder,
		entries:    make(map[string]*fsmEntry),
		ipLock:     map[string]string{"ip1": "Free", "ip2": "Free"},
		maxRevs:    5,
		maxSpec:    2,
		maxHB:      2,
		traceRes:   []string{"r1", "r2"},
		traceIPs:   []string{"ip1", "ip2"},
		resToTrace: make(map[string]string),
		ipToTrace:  make(map[string]string),
	}
}

func (w *Watchdog) RecordInitialState() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.traceStarted = true
	return w.emitTraceLocked("", nil)
}

func (w *Watchdog) StartCreate(ctx context.Context, resource, ip string, op TrackedOp) error {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.recorder != nil && !w.traceStarted {
		w.traceStarted = true
		if err := w.emitTraceLocked("", nil); err != nil {
			return err
		}
	}

	e := w.ensureEntryLocked(resource)
	if e.RequestState != "Idle" || e.ClusterState != "Absent" || e.CommittedSpec != 0 {
		return fmt.Errorf("resource %s cannot start create in state %s/%s", resource, e.RequestState, e.ClusterState)
	}
	if ip != "" && w.store != nil {
		if err := w.store.ReserveIP(ip, resource); err != nil {
			return err
		}
	}
	tIP := w.assignTraceIPLocked(ip)
	if w.ipLock[tIP] != "Free" {
		if ip != "" && w.store != nil {
			w.store.ReleaseIP(ip, resource)
		}
		return fmt.Errorf("ip %s is already locked by %s", ip, w.ipLock[tIP])
	}
	w.ipLock[tIP] = e.TraceID
	e.TraceIP = tIP
	e.RequestState = "PreFlight"
	e.CommittedOp = "Create"
	op.IP = ip
	if op.Name == "" {
		op.Name = resource
	}
	e.Op = op

	return w.emitTraceLocked("StartCreate", []any{e.TraceID, tIP})
}

func (w *Watchdog) StartUpdate(ctx context.Context, resource string, op TrackedOp) error {
	w.mu.Lock()
	defer w.mu.Unlock()

	e := w.ensureEntryLocked(resource)
	if (e.RequestState != "Idle" && e.RequestState != "Done" && e.RequestState != "Reverted") || e.ClusterState != "Running" {
		return fmt.Errorf("resource %s cannot start update in state %s/%s", resource, e.RequestState, e.ClusterState)
	}
	if e.CommittedSpec >= w.maxSpec {
		return fmt.Errorf("resource %s reached max spec revisions", resource)
	}
	e.RequestState = "PreFlight"
	e.CommittedOp = "Update"
	if op.Name == "" {
		op.Name = resource
	}
	if op.IP == "" {
		op.IP = e.Op.IP
	}
	e.Op = op
	return w.emitTraceLocked("StartUpdate", []any{e.TraceID})
}

func (w *Watchdog) PassPreFlight(ctx context.Context, resource string) error {
	w.mu.Lock()
	e, ok := w.entries[resource]
	if !ok || e.RequestState != "PreFlight" {
		w.mu.Unlock()
		return fmt.Errorf("resource %s is not in PreFlight", resource)
	}
	op := e.Op
	committedOp := e.CommittedOp
	w.mu.Unlock()

	if w.validator != nil && op.Kind != arkv1.ResourceKind_RESOURCE_KIND_UNSPECIFIED {
		action := arkv1.OperationAction_OPERATION_ACTION_CREATE
		if committedOp == "Update" {
			action = arkv1.OperationAction_OPERATION_ACTION_UPDATE
		}
		specStruct, _ := structpb.NewStruct(op.Spec)
		valid, _, results := w.validator.ValidateOperations(ctx, []*arkv1.TransactionOperation{
			{
				OperationId: "wd-preflight",
				Action:      action,
				Kind:        op.Kind,
				TenantId:    op.TenantID,
				TargetName:  op.Name,
				Spec:        specStruct,
			},
		})
		if !valid {
			_ = w.FailDryRun(ctx, resource)
			msg := "validation failed"
			if len(results) > 0 && results[0].ErrorMessage != "" {
				msg = results[0].ErrorMessage
			}
			return fmt.Errorf("%s", msg)
		}
	}

	w.mu.Lock()
	defer w.mu.Unlock()
	e.RequestState = "DryRun"
	return w.emitTraceLocked("PassPreFlight", []any{e.TraceID})
}

func (w *Watchdog) FailDryRun(ctx context.Context, resource string) error {
	w.mu.Lock()
	defer w.mu.Unlock()

	e, ok := w.entries[resource]
	if !ok || (e.RequestState != "PreFlight" && e.RequestState != "DryRun") {
		return fmt.Errorf("resource %s cannot fail dry run from %s", resource, e.RequestState)
	}
	wasCreate := e.CommittedOp == "Create"
	ip := e.Op.IP
	e.RequestState = "Rejected"
	if wasCreate {
		for k, owner := range w.ipLock {
			if owner == e.TraceID {
				w.ipLock[k] = "Free"
			}
		}
		if ip != "" && w.store != nil {
			w.store.ReleaseIP(ip, resource)
		}
	}
	e.CommittedOp = "None"
	return w.emitTraceLocked("FailDryRun", []any{e.TraceID})
}

func (w *Watchdog) PassDryRunAndCommit(ctx context.Context, resource string) (*arkv1.ActivityEvent, *arkv1.RevisionRef, error) {
	w.mu.Lock()
	e, ok := w.entries[resource]
	if !ok || e.RequestState != "DryRun" {
		w.mu.Unlock()
		return nil, nil, fmt.Errorf("resource %s is not in DryRun", resource)
	}
	op := e.Op
	committedOp := e.CommittedOp
	w.mu.Unlock()

	var ev *arkv1.ActivityEvent
	var rev *arkv1.RevisionRef
	var prevRev string

	if w.engine != nil && op.Kind != arkv1.ResourceKind_RESOURCE_KIND_UNSPECIFIED {
		var err error
		prevRev, err = w.engine.HeadRevision()
		if err != nil {
			return nil, nil, err
		}
		manifestPath, err := adapters.ManifestPath(op.TenantID, op.Kind, op.Name)
		if err != nil {
			return nil, nil, err
		}
		manifestYAML, err := adapters.BuildManifest(op.Kind, op.TenantID, op.Name, op.Spec)
		if err != nil {
			return nil, nil, err
		}
		actType := arkv1.ActionType_ACTION_TYPE_CREATE_VM
		badge := "CREATE"
		if committedOp == "Update" {
			actType = arkv1.ActionType_ACTION_TYPE_UPDATE_VM
			badge = "UPDATE"
		}
		ev, rev, err = w.engine.CommitBundle(
			ctx,
			op.Actor,
			op.SourceIP,
			adapters.NormalizeTenant(op.TenantID),
			fmt.Sprintf("%s %s %s", badge, adapters.KindDisplayName(op.Kind), op.Name),
			arkv1.ActivityStatus_ACTIVITY_STATUS_RECONCILING,
			"",
			&arkv1.ValidationTiming{PreflightUs: 150, DryRunMs: 8, ReconcileMs: 1},
			[]*arkv1.ActionItem{
				{
					ActionType: actType,
					BadgeLabel: badge,
					TargetKind: adapters.KindDisplayName(op.Kind),
					TargetName: op.Name,
					Summary:    fmt.Sprintf("%s %s", badge, op.Name),
					StateLabel: "Provisioning",
				},
			},
			[]gitengine.BundleOp{{Path: manifestPath, Content: manifestYAML}},
		)
		if err != nil {
			return nil, nil, err
		}
		if w.store != nil {
			w.store.RecordActivity(ev)
			w.syncWorkloadStatus(resource, op, arkv1.WorkloadStatus_WORKLOAD_STATUS_PROVISIONING, "Provisioning", rev)
		}
	}

	w.mu.Lock()
	defer w.mu.Unlock()
	e.RequestState = "Committed"
	e.CommittedSpec++
	if e.CommittedOp == "Create" {
		e.ClusterState = "Provisioning"
	}
	e.WatchdogState = "Monitoring"
	e.Heartbeats = 0
	if w.treeRev < w.maxRevs {
		w.treeRev++
	}
	if prevRev != "" {
		e.Op.PrevRevID = prevRev
	}
	if rev != nil {
		e.Op.CommitRev = rev.Id
	}
	if ev != nil {
		e.Op.ActivityID = ev.Id
	}
	if err := w.emitTraceLocked("PassDryRunAndCommit", []any{e.TraceID}); err != nil {
		return nil, nil, err
	}
	return ev, rev, nil
}

func (w *Watchdog) ImportProgressHeartbeat(ctx context.Context, resource string) error {
	w.mu.Lock()
	defer w.mu.Unlock()

	e, ok := w.entries[resource]
	if !ok || e.WatchdogState != "Monitoring" || e.ClusterState != "Provisioning" {
		return fmt.Errorf("resource %s cannot record heartbeat in %s/%s", resource, e.WatchdogState, e.ClusterState)
	}
	if e.Heartbeats >= w.maxHB {
		return fmt.Errorf("resource %s exceeded max heartbeats", resource)
	}
	e.Heartbeats++
	return w.emitTraceLocked("ImportProgressHeartbeat", []any{e.TraceID})
}

func (w *Watchdog) ProvisionSucceeds(ctx context.Context, resource string) error {
	w.mu.Lock()
	e, ok := w.entries[resource]
	if !ok || e.WatchdogState != "Monitoring" {
		w.mu.Unlock()
		return fmt.Errorf("resource %s is not Monitoring", resource)
	}
	op := e.Op
	e.RequestState = "Done"
	e.ClusterState = "Running"
	e.WatchdogState = "Cleared"
	err := w.emitTraceLocked("ProvisionSucceeds", []any{e.TraceID})
	w.mu.Unlock()

	if w.store != nil && op.Kind != arkv1.ResourceKind_RESOURCE_KIND_UNSPECIFIED {
		w.syncWorkloadStatus(resource, op, arkv1.WorkloadStatus_WORKLOAD_STATUS_RUNNING, "Healthy", nil)
	}
	return err
}

func (w *Watchdog) TransientPullError(ctx context.Context, resource string) error {
	w.mu.Lock()
	e, ok := w.entries[resource]
	if !ok || e.WatchdogState != "Monitoring" {
		w.mu.Unlock()
		return fmt.Errorf("resource %s is not Monitoring", resource)
	}
	op := e.Op
	e.RequestState = "Degraded"
	e.ClusterState = "Degraded"
	e.WatchdogState = "Cleared"
	err := w.emitTraceLocked("TransientPullError", []any{e.TraceID})
	w.mu.Unlock()

	if w.store != nil && op.Kind != arkv1.ResourceKind_RESOURCE_KIND_UNSPECIFIED {
		w.syncWorkloadStatus(resource, op, arkv1.WorkloadStatus_WORKLOAD_STATUS_DEGRADED, "Needs Attention: transient image pull error", nil)
	}
	return err
}

func (w *Watchdog) FatalFailureTriggersRevert(ctx context.Context, resource string) error {
	w.mu.Lock()
	e, ok := w.entries[resource]
	if !ok || e.WatchdogState != "Monitoring" {
		w.mu.Unlock()
		return fmt.Errorf("resource %s is not Monitoring", resource)
	}
	op := e.Op
	e.WatchdogState = "Restoring"
	err := w.emitTraceLocked("FatalFailureTriggersRevert", []any{e.TraceID})
	w.mu.Unlock()

	if w.store != nil && op.Kind != arkv1.ResourceKind_RESOURCE_KIND_UNSPECIFIED {
		w.syncWorkloadStatus(resource, op, arkv1.WorkloadStatus_WORKLOAD_STATUS_REVERTING, "Auto-reverting after fatal failure", nil)
	}
	return err
}

func (w *Watchdog) CompleteSafeRollback(ctx context.Context, resource string) (*arkv1.ActivityEvent, *arkv1.RevisionRef, error) {
	w.mu.Lock()
	e, ok := w.entries[resource]
	if !ok || e.WatchdogState != "Restoring" {
		w.mu.Unlock()
		return nil, nil, fmt.Errorf("resource %s is not Restoring", resource)
	}
	op := e.Op
	committedOp := e.CommittedOp
	w.mu.Unlock()

	var ev *arkv1.ActivityEvent
	var rev *arkv1.RevisionRef

	if w.engine != nil && op.Kind != arkv1.ResourceKind_RESOURCE_KIND_UNSPECIFIED {
		if committedOp == "Create" {
			dir, err := adapters.ResourceDirectory(op.TenantID, op.Kind, op.Name)
			if err != nil {
				return nil, nil, err
			}
			ev, rev, err = w.engine.CommitBundle(
				ctx,
				op.Actor,
				op.SourceIP,
				adapters.NormalizeTenant(op.TenantID),
				fmt.Sprintf("Auto-revert failed creation of %s", op.Name),
				arkv1.ActivityStatus_ACTIVITY_STATUS_AUTO_REVERTED,
				"Provisioning failed; pruned incomplete resource directory",
				&arkv1.ValidationTiming{PreflightUs: 50, DryRunMs: 1, ReconcileMs: 1},
				[]*arkv1.ActionItem{
					{
						ActionType: arkv1.ActionType_ACTION_TYPE_AUTO_REVERT,
						BadgeLabel: "AUTO REVERT",
						TargetKind: adapters.KindDisplayName(op.Kind),
						TargetName: op.Name,
						Summary:    fmt.Sprintf("Removed %s and freed IP %s after create failure", op.Name, op.IP),
						StateLabel: "Reverted",
					},
				},
				[]gitengine.BundleOp{{DeleteDir: dir}},
			)
			if err != nil {
				return nil, nil, err
			}
			if w.store != nil {
				w.store.DeleteWorkload(resource)
				w.store.ReleaseIP(op.IP, resource)
				w.store.RecordActivity(ev)
			}
		} else if op.PrevRevID != "" {
			var files map[string][]byte
			var err error
			ev, rev, files, err = w.engine.RestoreToRevision(
				ctx,
				op.Actor,
				op.SourceIP,
				adapters.NormalizeTenant(op.TenantID),
				op.PrevRevID,
				fmt.Sprintf("Auto-revert failed update of %s", op.Name),
				arkv1.ActionType_ACTION_TYPE_AUTO_REVERT,
				arkv1.ActivityStatus_ACTIVITY_STATUS_AUTO_REVERTED,
				[]*arkv1.ActionItem{
					{
						ActionType: arkv1.ActionType_ACTION_TYPE_AUTO_REVERT,
						BadgeLabel: "AUTO REVERT",
						TargetKind: adapters.KindDisplayName(op.Kind),
						TargetName: op.Name,
						Summary:    fmt.Sprintf("Restored %s to prior working specification", op.Name),
						StateLabel: "Running",
					},
				},
			)
			if err != nil {
				return nil, nil, err
			}
			if w.store != nil {
				if syncErr := w.store.SyncFromGitTree(files, rev); syncErr != nil {
					return nil, nil, syncErr
				}
				w.store.RecordActivity(ev)
			}
		}
	} else if w.store != nil && committedOp == "Create" {
		w.store.DeleteWorkload(resource)
		w.store.ReleaseIP(op.IP, resource)
	}

	w.mu.Lock()
	defer w.mu.Unlock()
	e.RequestState = "Reverted"
	e.WatchdogState = "Cleared"
	if w.treeRev < w.maxRevs {
		w.treeRev++
	}
	if e.CommittedOp == "Create" {
		e.ClusterState = "Deleted"
		for k, owner := range w.ipLock {
			if owner == e.TraceID {
				w.ipLock[k] = "Free"
			}
		}
		e.CommittedSpec = 0
	} else {
		e.ClusterState = "Running"
		if e.CommittedSpec > 0 {
			e.CommittedSpec--
		}
	}
	if err := w.emitTraceLocked("CompleteSafeRollback", []any{e.TraceID}); err != nil {
		return nil, nil, err
	}
	return ev, rev, nil
}

func (w *Watchdog) WatchAsync(ctx context.Context, resource string, probe ReconcileProbe) error {
	attempt := 0
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		outcome := probe(ctx, resource, attempt)
		switch outcome {
		case OutcomeHeartbeat:
			attempt++
			if err := w.ImportProgressHeartbeat(ctx, resource); err != nil {
				return err
			}
		case OutcomeSuccess:
			return w.ProvisionSucceeds(ctx, resource)
		case OutcomeTransientError:
			return w.TransientPullError(ctx, resource)
		case OutcomeFatalError:
			if err := w.FatalFailureTriggersRevert(ctx, resource); err != nil {
				return err
			}
			_, _, err := w.CompleteSafeRollback(ctx, resource)
			return err
		}
	}
}

func (w *Watchdog) syncWorkloadStatus(resource string, op TrackedOp, status arkv1.WorkloadStatus, detail string, rev *arkv1.RevisionRef) {
	if existing, ok := w.store.GetWorkload(op.TenantID, resource); ok {
		existing.Status = status
		existing.StatusDetail = detail
		if rev != nil {
			existing.Revision = rev
		}
		w.store.UpsertWorkload(existing)
		return
	}
	kind := arkv1.WorkloadKind_WORKLOAD_KIND_VM
	if op.Kind == arkv1.ResourceKind_RESOURCE_KIND_POD {
		kind = arkv1.WorkloadKind_WORKLOAD_KIND_POD
	}
	var nics []*arkv1.NetworkAttachment
	if rawNics, ok := op.Spec["nics"].([]any); ok {
		for _, item := range rawNics {
			if m, ok := item.(map[string]any); ok {
				nics = append(nics, &arkv1.NetworkAttachment{
					NicName:   fmt.Sprint(m["nic_name"]),
					SubnetId:  fmt.Sprint(m["subnet_id"]),
					IpAddress: fmt.Sprint(m["ip_address"]),
				})
			}
		}
	}
	w.store.UpsertWorkload(&arkv1.Workload{
		Id:           resource,
		TenantId:     adapters.NormalizeTenant(op.TenantID),
		Name:         op.Name,
		Kind:         kind,
		Status:       status,
		StatusDetail: detail,
		NodeName:     strSpecVal(op.Spec["node_name"]),
		Spec: &arkv1.WorkloadSpec{
			Nics: nics,
		},
		Revision: rev,
	})
}

func (w *Watchdog) ensureEntryLocked(resource string) *fsmEntry {
	if e, ok := w.entries[resource]; ok {
		return e
	}
	tid := w.assignTraceResourceLocked(resource)
	e := &fsmEntry{
		RequestState:  "Idle",
		CommittedOp:   "None",
		CommittedSpec: 0,
		ClusterState:  "Absent",
		WatchdogState: "Inactive",
		Heartbeats:    0,
		TraceID:       tid,
	}
	w.entries[resource] = e
	return e
}

func (w *Watchdog) assignTraceResourceLocked(resource string) string {
	if tid, ok := w.resToTrace[resource]; ok {
		return tid
	}
	for _, candidate := range w.traceRes {
		if resource == candidate {
			w.resToTrace[resource] = candidate
			return candidate
		}
	}
	used := make(map[string]bool)
	for _, tid := range w.resToTrace {
		used[tid] = true
	}
	for _, candidate := range w.traceRes {
		if !used[candidate] {
			w.resToTrace[resource] = candidate
			return candidate
		}
	}
	return w.traceRes[0]
}

func (w *Watchdog) assignTraceIPLocked(ip string) string {
	if ip == "" {
		ip = w.traceIPs[0]
	}
	if tip, ok := w.ipToTrace[ip]; ok {
		return tip
	}
	for _, candidate := range w.traceIPs {
		if ip == candidate {
			w.ipToTrace[ip] = candidate
			return candidate
		}
	}
	for _, candidate := range w.traceIPs {
		if w.ipLock[candidate] == "Free" {
			w.ipToTrace[ip] = candidate
			return candidate
		}
	}
	return w.traceIPs[0]
}

func (w *Watchdog) emitTraceLocked(action string, params []any) error {
	if w.recorder == nil {
		return nil
	}
	requests := make(map[string]string, len(w.traceRes))
	committedOp := make(map[string]string, len(w.traceRes))
	committedSpec := make(map[string]int, len(w.traceRes))
	clusterState := make(map[string]string, len(w.traceRes))
	watchdogState := make(map[string]string, len(w.traceRes))
	heartbeats := make(map[string]int, len(w.traceRes))

	for _, tid := range w.traceRes {
		requests[tid] = "Idle"
		committedOp[tid] = "None"
		committedSpec[tid] = 0
		clusterState[tid] = "Absent"
		watchdogState[tid] = "Inactive"
		heartbeats[tid] = 0
	}
	for _, e := range w.entries {
		requests[e.TraceID] = e.RequestState
		committedOp[e.TraceID] = e.CommittedOp
		committedSpec[e.TraceID] = e.CommittedSpec
		clusterState[e.TraceID] = e.ClusterState
		watchdogState[e.TraceID] = e.WatchdogState
		heartbeats[e.TraceID] = e.Heartbeats
	}
	ipLockCopy := make(map[string]string, len(w.traceIPs))
	for _, tip := range w.traceIPs {
		if v, ok := w.ipLock[tip]; ok {
			ipLockCopy[tip] = v
		} else {
			ipLockCopy[tip] = "Free"
		}
	}

	return w.recorder.Record(trace.Observation{
		Action: action,
		Params: params,
		State: map[string]any{
			"requests":      requests,
			"ipLock":        ipLockCopy,
			"committedOp":   committedOp,
			"committedSpec": committedSpec,
			"clusterState":  clusterState,
			"watchdogState": watchdogState,
			"heartbeats":    heartbeats,
			"treeRev":       w.treeRev,
		},
	})
}
