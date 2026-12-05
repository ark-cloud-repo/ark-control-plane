package watchdog

import (
	"context"
	"encoding/json"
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
	IsCherryPick  bool          `json:"is_cherry_pick,omitempty"`
	Members       []BatchMember `json:"members"`
}

type RuntimeBatchState struct {
	Record      PendingBatchRecord
	Phase       string
	Reservation *cache.BatchReservation
}

type RuntimeBatchHooks struct {
	OnRegister         func(rec PendingBatchRecord)
	OnRecover          func(rec PendingBatchRecord)
	OnDegraded         func(rec PendingBatchRecord)
	OnObserveCutover   func(rec PendingBatchRecord, member BatchMember, phase string)
	OnSettle           func(rec PendingBatchRecord)
	OnFatalTrigger     func(rec PendingBatchRecord)
	OnRollbackComplete func(rec PendingBatchRecord, rollbackRev string, phase string)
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
	LockCursor        map[string]bool
	ClaimedIPs        map[string]bool
	PrevSpec          map[string]int
	PrevIP            map[string]string
	Batch             TrackedBatch
	Reservation       *cache.BatchReservation
}

type BatchWatchdog struct {
	mu               sync.Mutex
	store            *cache.Store
	engine           *gitengine.Engine
	validator        *validator.Validator
	recorder         *trace.Recorder
	runtime          map[string]*RuntimeBatchState
	hooks            RuntimeBatchHooks
	txs              map[string]*batchTxState
	ipLock           map[string]string
	clusterState     map[string]string
	liveIP           map[string]string
	desiredIP        map[string]string
	committed        map[string]int
	gitLease         string
	treeRev          int
	commitCount      int
	maxRevs          int
	traceStarted     bool
	ghostStatus      string
	ghostOwner       string
	ghostBoundTenant string
	ghostHead        int
	ghostDryRun      bool
	ghostReject      bool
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
		runtime:   make(map[string]*RuntimeBatchState),
		txs:       txs,
		ipLock:    map[string]string{"ip1": "Free", "ip2": "Free"},
		clusterState: map[string]string{
			"r1": "Absent",
			"r2": "Absent",
		},
		liveIP:           map[string]string{"r1": "None", "r2": "None"},
		desiredIP:        map[string]string{"r1": "None", "r2": "None"},
		committed:        map[string]int{"r1": 0, "r2": 0},
		gitLease:         "Free",
		maxRevs:          5,
		ghostStatus:      "None",
		ghostOwner:       "None",
		ghostBoundTenant: "None",
		ghostHead:        -1,
	}
}

func (b *BatchWatchdog) SetRuntimeHooks(hooks RuntimeBatchHooks) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.hooks = hooks
}

func (b *BatchWatchdog) RegisterCommittedBatch(rec PendingBatchRecord, res *cache.BatchReservation) error {
	if strings.TrimSpace(rec.BatchID) == "" {
		return fmt.Errorf("batch_id is required")
	}
	b.mu.Lock()
	b.runtime[rec.BatchID] = &RuntimeBatchState{
		Record:      clonePendingBatchRecord(rec),
		Phase:       "Monitoring",
		Reservation: res,
	}
	hook := b.hooks.OnRegister
	b.mu.Unlock()
	if hook != nil {
		hook(clonePendingBatchRecord(rec))
	}
	return nil
}

func (b *BatchWatchdog) RecoverPendingBatches(ctx context.Context) (int, error) {
	if b.engine == nil {
		return 0, nil
	}
	pending, err := b.engine.ListUnsettledPendingBatches()
	if err != nil {
		return 0, err
	}
	var recovered []PendingBatchRecord
	for _, item := range pending {
		select {
		case <-ctx.Done():
			return len(recovered), ctx.Err()
		default:
		}
		var rec PendingBatchRecord
		if err := json.Unmarshal(item.Payload, &rec); err != nil {
			return len(recovered), fmt.Errorf("decode pending batch %s: %w", item.BatchID, err)
		}
		if rec.BatchID == "" {
			rec.BatchID = item.BatchID
		}
		if rec.CommitRevID == "" {
			rec.CommitRevID = item.CommitRevID
		}
		if rec.PreBatchRevID == "" {
			rec.PreBatchRevID = item.PreBatchRevID
		}
		var newClaims []cache.IPClaim
		var priorClaims []cache.IPClaim
		for _, m := range rec.Members {
			owner := m.OwnerID
			if owner == "" {
				owner = m.Name
			}
			for _, ip := range memberNewIPs(m) {
				if ip != "" {
					newClaims = append(newClaims, cache.IPClaim{IP: ip, OwnerID: owner})
				}
			}
			for _, ip := range memberPriorIPs(m) {
				if ip != "" {
					priorClaims = append(priorClaims, cache.IPClaim{IP: ip, OwnerID: owner})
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
		if _, exists := b.runtime[rec.BatchID]; !exists {
			b.runtime[rec.BatchID] = &RuntimeBatchState{
				Record:      clonePendingBatchRecord(rec),
				Phase:       "Monitoring",
				Reservation: res,
			}
			recovered = append(recovered, clonePendingBatchRecord(rec))
		}
		hook := b.hooks.OnRecover
		b.mu.Unlock()
		if hook != nil && len(recovered) > 0 {
			hook(recovered[len(recovered)-1])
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
	for _, m := range st.Record.Members {
		if m.ObservedCutover {
			b.releaseMemberPriorIPsLocked(m)
		}
	}
	snapshot := clonePendingBatchRecord(st.Record)
	hook := b.hooks.OnDegraded
	b.mu.Unlock()
	if hook != nil {
		hook(snapshot)
	}
	return nil
}

func (b *BatchWatchdog) ObserveNicCutoverOrStop(_ context.Context, batchID, targetName string) error {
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
		if st.Record.Members[i].Name == targetName {
			idx = i
			break
		}
	}
	if idx < 0 {
		b.mu.Unlock()
		return fmt.Errorf("member %s not found in batch %s", targetName, batchID)
	}
	st.Record.Members[idx].ObservedCutover = true
	m := st.Record.Members[idx]
	switch st.Phase {
	case "Degraded":
		b.releaseMemberPriorIPsLocked(m)
	case "RollingBackRuntime":
		if m.Action == arkv1.OperationAction_OPERATION_ACTION_CREATE || m.Action == arkv1.OperationAction_OPERATION_ACTION_UPDATE {
			b.releaseMemberUnusedNewIPsLocked(m)
		}
		allDone := true
		for _, cand := range st.Record.Members {
			if !cand.ObservedCutover {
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
	if phase == "Reverted" && b.engine != nil {
		_ = b.engine.MarkPendingBatchSettled(batchID)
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
		if !m.ObservedCutover {
			b.mu.Unlock()
			return fmt.Errorf("member %s has not completed observed runtime cutover or stop", m.Name)
		}
	}
	for _, m := range st.Record.Members {
		b.releaseMemberPriorIPsLocked(m)
	}
	st.Phase = "Done"
	snapshot := clonePendingBatchRecord(st.Record)
	hook := b.hooks.OnSettle
	b.mu.Unlock()
	if b.engine != nil {
		if err := b.engine.MarkPendingBatchSettled(batchID); err != nil {
			return err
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
	if st.Phase != "Monitoring" {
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
	rec := clonePendingBatchRecord(st.Record)
	b.mu.Unlock()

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
			func(_ string, _ map[string][]byte, _ func(string) string) (*gitengine.LeaseCommitResult, error) {
				return &gitengine.LeaseCommitResult{
					Ops:     bundleOps,
					Actions: actions,
				}, nil
			},
		)
		if err != nil {
			return "", err
		}
		rollbackRev = rev.Id
		if b.store != nil {
			b.applyRollbackMembersToStore(rec, rev)
			b.store.RecordActivity(ev)
		}
	}

	b.mu.Lock()
	st = b.runtime[batchID]
	allConverged := true
	for i := range st.Record.Members {
		m := &st.Record.Members[i]
		if !m.ObservedCutover {
			b.releaseMemberUnusedNewIPsLocked(*m)
		} else {
			allConverged = false
			m.ObservedCutover = false
		}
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
	if allConverged {
		st.Phase = "Reverted"
	} else {
		st.Phase = "RollingBackRuntime"
	}
	phase := st.Phase
	snapshot := clonePendingBatchRecord(st.Record)
	hook := b.hooks.OnRollbackComplete
	b.mu.Unlock()

	if phase == "Reverted" && b.engine != nil {
		if err := b.engine.MarkPendingBatchSettled(batchID); err != nil {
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
			b.store.ReleaseObservedPriorIP(owner, ip)
			if m.Name != "" && m.Name != owner {
				b.store.ReleaseObservedPriorIP(m.Name, ip)
			}
		}
		return
	}
	if m.Action == arkv1.OperationAction_OPERATION_ACTION_UPDATE {
		for _, ip := range memberPriorIPs(m) {
			if !newSet[ip] {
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
		if !priorSet[ip] {
			b.store.ReleaseObservedPriorIP(owner, ip)
			if m.Name != "" && m.Name != owner {
				b.store.ReleaseObservedPriorIP(m.Name, ip)
			}
		}
	}
}

func (b *BatchWatchdog) applyRollbackMembersToStore(rec PendingBatchRecord, rev *arkv1.RevisionRef) {
	if b.store == nil {
		return
	}
	for _, m := range rec.Members {
		tenant := adapters.NormalizeTenant(m.TenantID)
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
		if len(m.PriorYAML) == 0 {
			continue
		}
		doc, err := adapters.ParseManifest(m.PriorYAML)
		if err != nil {
			continue
		}
		switch doc.Kind {
		case "VirtualMachine", "Pod":
			var prev *arkv1.Workload
			if cur, ok := b.store.GetWorkload(tenant, m.Name); ok {
				prev = cur
			}
			w := cache.WorkloadFromDocument(doc, m.Name, prev, rev)
			b.store.UpsertWorkload(w)
		case "Vpc":
			b.store.UpsertVpc(&arkv1.Vpc{
				Id:         m.Name,
				TenantId:   tenant,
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
				TenantId:    tenant,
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
		case "Volume":
			accessMode := arkv1.VolumeAccessMode_VOLUME_ACCESS_MODE_RWO
			if strings.EqualFold(strSpecVal(doc.Spec["access_mode"]), "RWX") || strings.EqualFold(strSpecVal(doc.Spec["access_mode"]), "VOLUME_ACCESS_MODE_RWX") {
				accessMode = arkv1.VolumeAccessMode_VOLUME_ACCESS_MODE_RWX
			}
			b.store.UpsertVolume(&arkv1.Volume{
				Id:                m.Name,
				TenantId:          tenant,
				Name:              m.Name,
				PoolName:          strSpecVal(doc.Spec["pool_name"]),
				SizeGib:           uint64(intSpecVal(doc.Spec["size_gib"])),
				AccessMode:        accessMode,
				Status:            arkv1.VolumeStatus_VOLUME_STATUS_BOUND,
				ImportProgressPct: 100,
			})
		}
	}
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
	tx.LockCursor = make(map[string]bool)
	tx.ClaimedIPs = make(map[string]bool)
	tx.Batch = batch

	targetList := make([]string, 0, len(batch.Members))
	for _, m := range batch.Members {
		tx.Targets[m.Name] = true
		targetList = append(targetList, m.Name)
		if m.Action == arkv1.OperationAction_OPERATION_ACTION_UPDATE {
			tx.OpKind[m.Name] = "Update"
			tx.ReqIP[m.Name] = traceIPLabel(m.IP)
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
		b.committed[r]++
		if tx.OpKind[r] == "Create" {
			b.clusterState[r] = "Provisioning"
			b.desiredIP[r] = tx.ReqIP[r]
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

	b.treeRev++
	b.commitCount++
	tx.RollbackCommitRev = b.treeRev
	tx.Phase = "Reverted"
	for ipLabel := range tx.ClaimedIPs {
		b.ipLock[ipLabel] = "Free"
	}
	tx.ClaimedIPs = make(map[string]bool)
	for r := range tx.Targets {
		if tx.OpKind[r] == "Create" {
			b.clusterState[r] = "Deleted"
			b.committed[r] = 0
			b.desiredIP[r] = "None"
			b.liveIP[r] = "None"
		} else {
			b.clusterState[r] = "Running"
			b.committed[r] = tx.PrevSpec[r]
			b.desiredIP[r] = tx.PrevIP[r]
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
