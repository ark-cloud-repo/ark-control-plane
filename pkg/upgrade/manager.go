package upgrade

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect"
	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	"github.com/ark-cloud-os/ark-control-plane/pkg/gitengine"
	"github.com/ark-cloud-os/ark-control-plane/pkg/trace"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
)

type HealthChecker func(ctx context.Context, nodeName, targetSlot string) bool

type upgradeRun struct {
	id           string
	nodeName     string
	targetVer    string
	singleNode   bool
	phase        string
	userConfirm  bool
	runningVMs   int
	runningPods  int
	maxVMs       int
	maxPods      int
	slotActive   string
	healthStatus string
	vmIDs        []string
	podIDs       []string
	done         chan struct{}
}

type Manager struct {
	mu            sync.Mutex
	store         *cache.Store
	engine        *gitengine.Engine
	recorder      *trace.Recorder
	stepDelay     time.Duration
	healthChecker HealthChecker
	plans         map[string]*arkv1.UpgradePlan
	runs          map[string]*upgradeRun
	activeRun     *upgradeRun
	traceStarted  bool
}

func NewManager(store *cache.Store, engine *gitengine.Engine, recorder *trace.Recorder) *Manager {
	return &Manager{
		store:     store,
		engine:    engine,
		recorder:  recorder,
		stepDelay: 25 * time.Millisecond,
		healthChecker: func(_ context.Context, _, _ string) bool {
			return true
		},
		plans: make(map[string]*arkv1.UpgradePlan),
		runs:  make(map[string]*upgradeRun),
	}
}

func (m *Manager) SetStepDelay(d time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stepDelay = d
}

func (m *Manager) SetHealthChecker(fn HealthChecker) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if fn != nil {
		m.healthChecker = fn
	}
}

func (m *Manager) PlanUpgrade(nodeName, targetTalosVersion string) (*arkv1.UpgradePlan, error) {
	if m.store == nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("store not initialized"))
	}
	node, ok := m.store.GetNode(nodeName)
	if !ok {
		return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("node %s not found", nodeName))
	}
	if strings.TrimSpace(targetTalosVersion) == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("target_talos_version is required"))
	}

	singleNode := m.store.SingleNodeCluster()
	workloads := m.store.ListWorkloads("", arkv1.WorkloadKind_WORKLOAD_KIND_UNSPECIFIED, "")
	var vmNames []string
	var vmIDs []string
	var podIDs []string
	for _, w := range workloads {
		if w.NodeName != nodeName || w.Status == arkv1.WorkloadStatus_WORKLOAD_STATUS_STOPPED {
			continue
		}
		if w.Kind == arkv1.WorkloadKind_WORKLOAD_KIND_POD {
			podIDs = append(podIDs, w.Id)
		} else {
			vmNames = append(vmNames, w.Name)
			vmIDs = append(vmIDs, w.Id)
		}
	}

	targetSlot := "B"
	if node.ActiveSlot == "B" {
		targetSlot = "A"
	}
	mode := arkv1.UpgradeMode_UPGRADE_MODE_MULTI_NODE_LIVE_MIGRATE
	if singleNode {
		mode = arkv1.UpgradeMode_UPGRADE_MODE_SINGLE_NODE_SAFE_SHUTDOWN
	}

	digestInput := fmt.Sprintf("%s|%s|%s|%s|%d|%s|%d", node.Name, node.TalosVersion, targetTalosVersion, node.ActiveSlot, mode, strings.Join(vmNames, ","), len(podIDs))
	sum := sha256.Sum256([]byte(digestInput))
	digest := hex.EncodeToString(sum[:16])

	var steps []*arkv1.UpgradeStep
	if singleNode {
		steps = []*arkv1.UpgradeStep{
			{Order: 1, Title: "Confirm Safe Shutdown", Detail: "Require explicit operator confirmation for single-node VM shutdown", Status: "pending"},
			{Order: 2, Title: "Drain Virtual Machines", Detail: fmt.Sprintf("Graceful ACPI shutdown of %d VMs", len(vmIDs)), Status: "pending"},
			{Order: 3, Title: "Quiesce Pods", Detail: fmt.Sprintf("Cordon node and quiesce %d pods", len(podIDs)), Status: "pending"},
			{Order: 4, Title: "Talos A/B Reboot", Detail: fmt.Sprintf("Switch slot %s -> %s (%s)", node.ActiveSlot, targetSlot, targetTalosVersion), Status: "pending"},
			{Order: 5, Title: "Health Check & Restore", Detail: "Verify kubelet/etcd health and restore workloads (auto-rollback on failure)", Status: "pending"},
		}
	} else {
		steps = []*arkv1.UpgradeStep{
			{Order: 1, Title: "Live Migrate VMs", Detail: fmt.Sprintf("Live-evict %d VMs to peer nodes", len(vmIDs)), Status: "pending"},
			{Order: 2, Title: "Talos A/B Reboot", Detail: fmt.Sprintf("Switch slot %s -> %s (%s)", node.ActiveSlot, targetSlot, targetTalosVersion), Status: "pending"},
			{Order: 3, Title: "Health Check", Detail: "Verify node readiness post-reboot", Status: "pending"},
		}
	}

	plan := &arkv1.UpgradePlan{
		NodeName:                     node.Name,
		CurrentTalosVersion:          node.TalosVersion,
		TargetTalosVersion:           targetTalosVersion,
		CurrentSlot:                  node.ActiveSlot,
		TargetSlot:                   targetSlot,
		Mode:                         mode,
		RequiresShutdownConfirmation: singleNode,
		ImpactedVmNames:              vmNames,
		ImpactedPodCount:             uint32(len(podIDs)),
		Steps:                        steps,
		PlanDigest:                   digest,
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	m.plans[digest] = plan

	run := &upgradeRun{
		id:           newUpgradeID(),
		nodeName:     node.Name,
		targetVer:    targetTalosVersion,
		singleNode:   singleNode,
		phase:        "Idle",
		userConfirm:  false,
		runningVMs:   len(vmIDs),
		runningPods:  len(podIDs),
		maxVMs:       len(vmIDs),
		maxPods:      len(podIDs),
		slotActive:   node.ActiveSlot,
		healthStatus: "Unknown",
		vmIDs:        vmIDs,
		podIDs:       podIDs,
		done:         make(chan struct{}),
	}
	if err := m.emitTraceLocked("", run); err != nil {
		return nil, err
	}
	if singleNode {
		run.phase = "AwaitingConfirm"
	} else {
		run.phase = "MigratingVMs"
	}
	if err := m.emitTraceLocked("RequestUpgrade", run); err != nil {
		return nil, err
	}
	m.activeRun = run
	m.runs[run.id] = run

	return plan, nil
}

func (m *Manager) StartUpgrade(ctx context.Context, req *arkv1.StartNodeUpgradeRequest) (*arkv1.StartNodeUpgradeResponse, error) {
	if req == nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("request is required"))
	}
	m.mu.Lock()
	plan, ok := m.plans[req.PlanDigest]
	if !ok || req.PlanDigest == "" || plan.NodeName != req.Name || plan.TargetTalosVersion != req.TargetTalosVersion {
		m.mu.Unlock()
		return nil, connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("invalid or stale plan_digest"))
	}
	if plan.RequiresShutdownConfirmation && !req.ConfirmVmShutdown {
		m.mu.Unlock()
		return nil, connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("single-node upgrade requires confirm_vm_shutdown=true"))
	}
	run := m.activeRun
	if run == nil {
		m.mu.Unlock()
		return nil, connect.NewError(connect.CodeFailedPrecondition, fmt.Errorf("no planned upgrade run active"))
	}
	if run.singleNode {
		run.userConfirm = true
		run.phase = "DrainingVMs"
		if err := m.emitTraceLocked("ConfirmSingleNodeShutdown", run); err != nil {
			m.mu.Unlock()
			return nil, err
		}
	}
	upgradeID := run.id
	initialPhase := toProtoPhase(run.phase)
	delay := m.stepDelay
	checker := m.healthChecker
	m.mu.Unlock()

	m.publishPhase(run.nodeName, initialPhase, 2, "Starting upgrade workflow", false)
	go m.executeRun(run, delay, checker)

	return &arkv1.StartNodeUpgradeResponse{
		Phase:     initialPhase,
		UpgradeId: upgradeID,
	}, nil
}

func (m *Manager) Wait(upgradeID string) {
	m.mu.Lock()
	run, ok := m.runs[upgradeID]
	m.mu.Unlock()
	if ok {
		<-run.done
	}
}

func (m *Manager) executeRun(run *upgradeRun, delay time.Duration, checker HealthChecker) {
	defer close(run.done)
	ctx := context.Background()

	sleepStep := func() {
		if delay > 0 {
			time.Sleep(delay)
		}
	}

	if run.singleNode {
		for i := 0; i < len(run.vmIDs); i++ {
			sleepStep()
			vmID := run.vmIDs[i]
			if w, ok := m.store.GetWorkload("", vmID); ok {
				w.Status = arkv1.WorkloadStatus_WORKLOAD_STATUS_STOPPED
				w.StatusDetail = "Stopped for node upgrade"
				m.store.UpsertWorkload(w)
			}
			m.mu.Lock()
			run.runningVMs--
			_ = m.emitTraceLocked("ShutdownNextVM", run)
			m.mu.Unlock()
			m.publishPhase(run.nodeName, arkv1.UpgradePhase_UPGRADE_PHASE_DRAINING_VMS, 2, fmt.Sprintf("Shut down VM %s", vmID), false)
		}

		sleepStep()
		m.mu.Lock()
		run.phase = "QuiescingPods"
		_ = m.emitTraceLocked("FinishVMShutdown", run)
		m.mu.Unlock()
		m.publishPhase(run.nodeName, arkv1.UpgradePhase_UPGRADE_PHASE_QUIESCING_PODS, 3, "Cordoning node and quiescing pods", false)

		for i := 0; i < len(run.podIDs); i++ {
			sleepStep()
			podID := run.podIDs[i]
			if w, ok := m.store.GetWorkload("", podID); ok {
				w.Status = arkv1.WorkloadStatus_WORKLOAD_STATUS_STOPPED
				w.StatusDetail = "Quiesced for node upgrade"
				m.store.UpsertWorkload(w)
			}
			m.mu.Lock()
			run.runningPods--
			_ = m.emitTraceLocked("QuiesceNextPod", run)
			m.mu.Unlock()
			m.publishPhase(run.nodeName, arkv1.UpgradePhase_UPGRADE_PHASE_QUIESCING_PODS, 3, fmt.Sprintf("Quiesced pod %s", podID), false)
		}

		sleepStep()
		m.mu.Lock()
		run.phase = "RebootingAB"
		run.slotActive = flipSlot(run.slotActive)
		targetSlot := run.slotActive
		_ = m.emitTraceLocked("StartSingleNodeReboot", run)
		m.mu.Unlock()
		m.publishPhase(run.nodeName, arkv1.UpgradePhase_UPGRADE_PHASE_REBOOTING_AB, 4, fmt.Sprintf("Rebooting into Talos slot %s", targetSlot), false)
	} else {
		sleepStep()
		m.mu.Lock()
		run.runningVMs = 0
		run.phase = "RebootingAB"
		run.slotActive = flipSlot(run.slotActive)
		targetSlot := run.slotActive
		_ = m.emitTraceLocked("FinishMultiNodeMigrate", run)
		m.mu.Unlock()
		m.publishPhase(run.nodeName, arkv1.UpgradePhase_UPGRADE_PHASE_REBOOTING_AB, 2, fmt.Sprintf("Rebooting into Talos slot %s", targetSlot), false)
	}

	sleepStep()
	m.mu.Lock()
	run.phase = "HealthChecking"
	targetSlot := run.slotActive
	_ = m.emitTraceLocked("EnterHealthCheck", run)
	m.mu.Unlock()
	m.publishPhase(run.nodeName, arkv1.UpgradePhase_UPGRADE_PHASE_HEALTH_CHECKING, 5, "Running post-reboot health verification", false)

	sleepStep()
	healthy := checker(ctx, run.nodeName, targetSlot)
	if !healthy {
		m.mu.Lock()
		run.healthStatus = "Unhealthy"
		run.slotActive = flipSlot(run.slotActive)
		run.phase = "RolledBack"
		revertedSlot := run.slotActive
		_ = m.emitTraceLocked("HealthFailsTriggersRollback", run)
		m.mu.Unlock()
		if node, ok := m.store.GetNode(run.nodeName); ok {
			node.ActiveSlot = revertedSlot
			m.store.UpsertNode(node)
		}
		m.publishPhase(run.nodeName, arkv1.UpgradePhase_UPGRADE_PHASE_ROLLED_BACK, 5, fmt.Sprintf("Health check failed; rolled back bootloader to slot %s", revertedSlot), true)
		return
	}

	m.mu.Lock()
	run.healthStatus = "Healthy"
	run.phase = "Restoring"
	_ = m.emitTraceLocked("HealthPasses", run)
	m.mu.Unlock()
	m.publishPhase(run.nodeName, arkv1.UpgradePhase_UPGRADE_PHASE_RESTORING, 5, "Health check passed; restoring workloads", false)

	sleepStep()
	for _, podID := range run.podIDs {
		if w, ok := m.store.GetWorkload("", podID); ok {
			w.Status = arkv1.WorkloadStatus_WORKLOAD_STATUS_RUNNING
			w.StatusDetail = "Ready 1/1"
			m.store.UpsertWorkload(w)
		}
	}
	for _, vmID := range run.vmIDs {
		if w, ok := m.store.GetWorkload("", vmID); ok {
			w.Status = arkv1.WorkloadStatus_WORKLOAD_STATUS_RUNNING
			w.StatusDetail = "Healthy"
			m.store.UpsertWorkload(w)
		}
	}
	if node, ok := m.store.GetNode(run.nodeName); ok {
		node.TalosVersion = run.targetVer
		node.ActiveSlot = run.slotActive
		m.store.UpsertNode(node)
	}

	m.mu.Lock()
	run.runningPods = run.maxPods
	run.runningVMs = run.maxVMs
	run.phase = "Done"
	_ = m.emitTraceLocked("CompleteRestore", run)
	m.mu.Unlock()
	m.publishPhase(run.nodeName, arkv1.UpgradePhase_UPGRADE_PHASE_DONE, 5, fmt.Sprintf("Node %s upgraded to %s on slot %s", run.nodeName, run.targetVer, run.slotActive), false)
}

func (m *Manager) publishPhase(nodeName string, phase arkv1.UpgradePhase, step uint32, msg string, rolledBack bool) {
	if m.store == nil {
		return
	}
	m.store.PublishUpgradeEvent(&arkv1.UpgradeStatusEvent{
		NodeName:             nodeName,
		Phase:                phase,
		ActiveStep:           step,
		Message:              msg,
		BootloaderRolledBack: rolledBack,
	})
}

func (m *Manager) emitTraceLocked(action string, run *upgradeRun) error {
	if m.recorder == nil {
		return nil
	}
	m.traceStarted = true
	return m.recorder.Record(trace.Observation{
		Action: action,
		State: map[string]any{
			"phase":         run.phase,
			"userConfirmed": run.userConfirm,
			"runningVMs":    run.runningVMs,
			"runningPods":   run.runningPods,
			"slotActive":    run.slotActive,
			"healthStatus":  run.healthStatus,
		},
	})
}

func flipSlot(slot string) string {
	if slot == "B" {
		return "A"
	}
	return "B"
}

func toProtoPhase(phase string) arkv1.UpgradePhase {
	switch phase {
	case "Idle":
		return arkv1.UpgradePhase_UPGRADE_PHASE_IDLE
	case "AwaitingConfirm":
		return arkv1.UpgradePhase_UPGRADE_PHASE_AWAITING_CONFIRM
	case "MigratingVMs":
		return arkv1.UpgradePhase_UPGRADE_PHASE_MIGRATING_VMS
	case "DrainingVMs":
		return arkv1.UpgradePhase_UPGRADE_PHASE_DRAINING_VMS
	case "QuiescingPods":
		return arkv1.UpgradePhase_UPGRADE_PHASE_QUIESCING_PODS
	case "RebootingAB":
		return arkv1.UpgradePhase_UPGRADE_PHASE_REBOOTING_AB
	case "HealthChecking":
		return arkv1.UpgradePhase_UPGRADE_PHASE_HEALTH_CHECKING
	case "Restoring":
		return arkv1.UpgradePhase_UPGRADE_PHASE_RESTORING
	case "RolledBack":
		return arkv1.UpgradePhase_UPGRADE_PHASE_ROLLED_BACK
	case "Done":
		return arkv1.UpgradePhase_UPGRADE_PHASE_DONE
	default:
		return arkv1.UpgradePhase_UPGRADE_PHASE_UNSPECIFIED
	}
}

func newUpgradeID() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return "upg-" + hex.EncodeToString(b[:])
}
