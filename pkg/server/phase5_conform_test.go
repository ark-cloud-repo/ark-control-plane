package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"sort"
	"sync"
	"testing"

	"connectrpc.com/connect"
	"github.com/ark-cloud-os/ark-control-plane/pkg/adapters"
	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	"github.com/ark-cloud-os/ark-control-plane/pkg/gitengine"
	"github.com/ark-cloud-os/ark-control-plane/pkg/jevbridge"
	"github.com/ark-cloud-os/ark-control-plane/pkg/k8s"
	"github.com/ark-cloud-os/ark-control-plane/pkg/trace"
	"github.com/ark-cloud-os/ark-control-plane/pkg/upgrade"
	"github.com/ark-cloud-os/ark-control-plane/pkg/validator"
	"github.com/ark-cloud-os/ark-control-plane/pkg/watchdog"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"github.com/ark-cloud-os/ark-proto/gen/go/ark/v1/arkv1connect"
	"google.golang.org/protobuf/proto"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

func runServerEverystateConform(t *testing.T, cfgPath, tlaPath, tracePath string) {
	t.Helper()
	cmd := exec.Command(
		"everystate",
		"conform",
		"-config",
		cfgPath,
		"-trace",
		tracePath,
		tlaPath,
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("everystate conform failed: %v\n%s", err, string(out))
	}
}

func tlaResourceID(name string) string {
	switch name {
	case "vm-r1", "r1":
		return "r1"
	case "vm-r2", "r2":
		return "r2"
	default:
		return name
	}
}

func tlaIPID(ip string) string {
	switch ip {
	case "10.20.1.71":
		return "ip1"
	case "10.20.1.72":
		return "ip2"
	case "10.20.1.73":
		return "ip3"
	default:
		return "None"
	}
}

func tlaOpKind(action arkv1.OperationAction) string {
	switch action {
	case arkv1.OperationAction_OPERATION_ACTION_CREATE:
		return "Create"
	case arkv1.OperationAction_OPERATION_ACTION_UPDATE:
		return "Update"
	case arkv1.OperationAction_OPERATION_ACTION_DELETE:
		return "Delete"
	default:
		return "None"
	}
}

func extractOpIPForTrace(op *arkv1.TransactionOperation) string {
	if op == nil || op.Spec == nil {
		return "None"
	}
	spec := op.Spec.AsMap()
	if rawNics, ok := spec["nics"].([]any); ok {
		for _, item := range rawNics {
			if nic, ok := item.(map[string]any); ok {
				if ip, _ := nic["ip_address"].(string); ip != "" {
					return tlaIPID(ip)
				}
			}
		}
	}
	return "None"
}

func opSpecForTrace(op *arkv1.TransactionOperation) int {
	if op == nil || op.Action == arkv1.OperationAction_OPERATION_ACTION_DELETE {
		return 0
	}
	if op.Spec != nil {
		spec := op.Spec.AsMap()
		if v, ok := spec["vcpu"].(float64); ok && v >= 4 {
			return 2
		}
		if v, ok := spec["vcpu"].(int); ok && v >= 4 {
			return 2
		}
		if v, ok := spec["vcpu"].(int64); ok && v >= 4 {
			return 2
		}
	}
	return 1
}

func makeVMCR(tenant, name, statusStr string, vcpu int64) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "kubevirt.io/v1",
		"kind":       "VirtualMachine",
		"metadata": map[string]any{
			"name":        name,
			"namespace":   adapters.NormalizeTenant(tenant),
			"annotations": map[string]any{"ark.cloud/tenant": adapters.NormalizeTenant(tenant)},
		},
		"spec": map[string]any{
			"vcpu":       vcpu,
			"memory_mib": int64(2048),
			"image_ref":  "ubuntu:24.04",
		},
		"status": map[string]any{
			"printableStatus": statusStr,
		},
	}}
}

func makeVMIUnstructured(tenant, vmName, uid, phase string, liveIPs []string) *unstructured.Unstructured {
	ifaces := make([]any, 0, len(liveIPs))
	for _, ip := range liveIPs {
		ifaces = append(ifaces, map[string]any{"ipAddress": ip})
	}
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "kubevirt.io/v1",
		"kind":       "VirtualMachineInstance",
		"metadata": map[string]any{
			"name":        vmName,
			"namespace":   adapters.NormalizeTenant(tenant),
			"uid":         uid,
			"annotations": map[string]any{"ark.cloud/tenant": adapters.NormalizeTenant(tenant)},
			"ownerReferences": []any{
				map[string]any{
					"apiVersion": "kubevirt.io/v1",
					"kind":       "VirtualMachine",
					"name":       vmName,
				},
			},
		},
		"status": map[string]any{
			"phase":      phase,
			"interfaces": ifaces,
		},
	}}
}

func makeFluxKustomizationUnstructured(appliedRev, attemptedRev string, ready, stalled bool, reason string) *unstructured.Unstructured {
	readyStatus := "False"
	if ready {
		readyStatus = "True"
	}
	conds := []any{
		map[string]any{"type": "Ready", "status": readyStatus, "reason": reason, "observedGeneration": int64(1)},
	}
	if stalled {
		conds = append(conds, map[string]any{"type": "Stalled", "status": "True", "reason": reason, "observedGeneration": int64(1)})
	}
	statusObj := map[string]any{
		"observedGeneration": int64(1),
		"conditions":         conds,
	}
	if appliedRev != "" {
		statusObj["lastAppliedRevision"] = appliedRev
	}
	if attemptedRev != "" {
		statusObj["lastAttemptedRevision"] = attemptedRev
	}
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "kustomize.toolkit.fluxcd.io/v1",
		"kind":       "Kustomization",
		"metadata":   map[string]any{"name": "ark-tenants", "namespace": "flux-system", "generation": int64(1)},
		"spec": map[string]any{
			"path": "./tenants",
			"sourceRef": map[string]any{
				"kind": "GitRepository",
				"name": "ark-state-git",
			},
		},
		"status": statusObj,
	}}
}

type stagedRPCTraceBridge struct {
	t               *testing.T
	rec             *trace.Recorder
	store           *cache.Store
	mu              sync.Mutex
	batchToTx       map[string]string
	batchTargets    map[string]map[string]bool
	lockRemaining   map[string]map[string]bool
	activeGhostTx   string
	lastBatchID     string
	lastRevID       string
	nextRev         int
	revMap          map[string]int
	commitCount     int
	txPhase         map[string]string
	txOrigin        map[string]string
	txMode          map[string]string
	txActor         map[string]string
	txTenant        map[string]string
	txSourceG       map[string]string
	ghostDraft      map[string]string
	ghostConf       map[string]bool
	txExpHead       map[string]int
	txCommitRev     map[string]int
	txRollback      map[string]int
	txEdited        map[string]bool
	stagedVal       map[string]bool
	clusterState    map[string]string
	liveIP          map[string]string
	desiredIP       map[string]string
	commSpec        map[string]int
	resLastRev      map[string]int
	txReqSpec       map[string]map[string]int
	suppressEvents  bool
	singleRes3IP    bool
	onCommitHandoff func(batchID string)
	overlapHoldRes  string
	overlapHoldIP   string
	deferredRelease []string
}

func newStagedRPCTraceBridge(t *testing.T, rec *trace.Recorder, store *cache.Store, seedHead string) *stagedRPCTraceBridge {
	b := &stagedRPCTraceBridge{
		t:               t,
		rec:             rec,
		store:           store,
		batchToTx:       make(map[string]string),
		batchTargets:    make(map[string]map[string]bool),
		lockRemaining:   make(map[string]map[string]bool),
		revMap:          map[string]int{seedHead: 0},
		overlapHoldRes:  "None",
		overlapHoldIP:   "None",
		deferredRelease: []string{},
		txPhase:         map[string]string{"tx1": "Idle", "tx2": "Idle"},
		txOrigin:        map[string]string{"tx1": "None", "tx2": "None"},
		txMode:          map[string]string{"tx1": "NONE", "tx2": "NONE"},
		txActor:         map[string]string{"tx1": "None", "tx2": "None"},
		txTenant:        map[string]string{"tx1": "None", "tx2": "None"},
		txSourceG:       map[string]string{"tx1": "None", "tx2": "None"},
		ghostDraft:      map[string]string{"tx1": "None", "tx2": "None"},
		ghostConf:       map[string]bool{"tx1": false, "tx2": false},
		txExpHead:       map[string]int{"tx1": -1, "tx2": -1},
		txCommitRev:     map[string]int{"tx1": 0, "tx2": 0},
		txRollback:      map[string]int{"tx1": 0, "tx2": 0},
		txEdited:        map[string]bool{"tx1": false, "tx2": false},
		stagedVal:       map[string]bool{"tx1": false, "tx2": false},
		clusterState:    map[string]string{"r1": "Absent", "r2": "Absent"},
		liveIP:          map[string]string{"r1": "None", "r2": "None"},
		desiredIP:       map[string]string{"r1": "None", "r2": "None"},
		commSpec:        map[string]int{"r1": 0, "r2": 0},
		resLastRev:      map[string]int{"r1": 0, "r2": 0},
		txReqSpec: map[string]map[string]int{
			"tx1": {"r1": 0, "r2": 0},
			"tx2": {"r1": 0, "r2": 0},
		},
	}
	b.record("", nil, map[string]any{
		"txPhase":         cloneStrMap(b.txPhase),
		"ghostStatus":     "None",
		"gitLease":        "Free",
		"ipLock":          b.liveIPLocks(),
		"clusterState":    cloneStrMap(b.clusterState),
		"liveIP":          cloneStrMap(b.liveIP),
		"desiredIP":       cloneStrMap(b.desiredIP),
		"resourceLastRev": cloneIntMap(b.resLastRev),
		"treeRev":         0,
		"commitCount":     0,
	})
	return b
}

func newStagedRPCTraceBridge3IP(t *testing.T, rec *trace.Recorder, store *cache.Store, seedHead string) *stagedRPCTraceBridge {
	b := &stagedRPCTraceBridge{
		t:               t,
		rec:             rec,
		store:           store,
		singleRes3IP:    true,
		batchToTx:       make(map[string]string),
		batchTargets:    make(map[string]map[string]bool),
		lockRemaining:   make(map[string]map[string]bool),
		revMap:          map[string]int{seedHead: 0},
		overlapHoldRes:  "None",
		overlapHoldIP:   "None",
		deferredRelease: []string{},
		txPhase:         map[string]string{"tx1": "Idle", "tx2": "Idle"},
		txOrigin:        map[string]string{"tx1": "None", "tx2": "None"},
		txMode:          map[string]string{"tx1": "NONE", "tx2": "NONE"},
		txActor:         map[string]string{"tx1": "None", "tx2": "None"},
		txTenant:        map[string]string{"tx1": "None", "tx2": "None"},
		txSourceG:       map[string]string{"tx1": "None", "tx2": "None"},
		ghostDraft:      map[string]string{"tx1": "None", "tx2": "None"},
		ghostConf:       map[string]bool{"tx1": false, "tx2": false},
		txExpHead:       map[string]int{"tx1": -1, "tx2": -1},
		txCommitRev:     map[string]int{"tx1": 0, "tx2": 0},
		txRollback:      map[string]int{"tx1": 0, "tx2": 0},
		txEdited:        map[string]bool{"tx1": false, "tx2": false},
		stagedVal:       map[string]bool{"tx1": false, "tx2": false},
		clusterState:    map[string]string{"r1": "Absent"},
		liveIP:          map[string]string{"r1": "None"},
		desiredIP:       map[string]string{"r1": "None"},
		commSpec:        map[string]int{"r1": 0},
		resLastRev:      map[string]int{"r1": 0},
		txReqSpec: map[string]map[string]int{
			"tx1": {"r1": 0},
			"tx2": {"r1": 0},
		},
	}
	b.record("", nil, map[string]any{
		"txPhase":           cloneStrMap(b.txPhase),
		"ghostStatus":       "None",
		"gitLease":          "Free",
		"ipLock":            b.liveIPLocks(),
		"clusterState":      cloneStrMap(b.clusterState),
		"liveIP":            cloneStrMap(b.liveIP),
		"desiredIP":         cloneStrMap(b.desiredIP),
		"committedSpec":     cloneIntMap(b.commSpec),
		"resourceLastRev":   cloneIntMap(b.resLastRev),
		"treeRev":           0,
		"commitCount":       0,
		"overlapHoldRes":    "None",
		"overlapHoldIP":     "None",
		"deferredReleaseIP": []string{},
		"overlapProbeUsed":  false,
	})
	return b
}

func (b *stagedRPCTraceBridge) zeroResIntMap() map[string]int {
	if b.singleRes3IP {
		return map[string]int{"r1": 0}
	}
	return map[string]int{"r1": 0, "r2": 0}
}

func (b *stagedRPCTraceBridge) noneResStrMap() map[string]string {
	if b.singleRes3IP {
		return map[string]string{"r1": "None"}
	}
	return map[string]string{"r1": "None", "r2": "None"}
}

func cloneStrMap(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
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

func cloneIntMap(in map[string]int) map[string]int {
	out := make(map[string]int, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func (b *stagedRPCTraceBridge) liveIPLocks() map[string]string {
	ownerFor := func(ip string) string {
		if owner, taken := b.store.HasIP(ip); taken {
			return tlaResourceID(owner)
		}
		return "Free"
	}
	locks := map[string]string{
		"ip1": ownerFor("10.20.1.71"),
		"ip2": ownerFor("10.20.1.72"),
	}
	if b.singleRes3IP {
		locks["ip3"] = ownerFor("10.20.1.73")
	}
	return locks
}

func (b *stagedRPCTraceBridge) record(action string, params any, state map[string]any) {
	b.t.Helper()
	if err := b.rec.Record(trace.Observation{Action: action, Params: params, State: state}); err != nil {
		b.t.Fatalf("record trace %s: %v", action, err)
	}
}

func (b *stagedRPCTraceBridge) txForBatchLocked(batchID string) string {
	if tx, ok := b.batchToTx[batchID]; ok {
		return tx
	}
	if b.activeGhostTx != "" {
		b.batchToTx[batchID] = b.activeGhostTx
		return b.activeGhostTx
	}
	if b.txPhase["tx1"] == "Idle" || b.txPhase["tx1"] == "Drafting" {
		b.batchToTx[batchID] = "tx1"
		return "tx1"
	}
	b.batchToTx[batchID] = "tx2"
	return "tx2"
}

func (b *stagedRPCTraceBridge) opsSummary(ops []*arkv1.TransactionOperation) ([]string, map[string]string, map[string]string, map[string]int) {
	targets := make([]string, 0, len(ops))
	opMap := b.noneResStrMap()
	ipMap := b.noneResStrMap()
	specMap := b.zeroResIntMap()
	seen := make(map[string]bool)
	for _, op := range ops {
		if op == nil {
			continue
		}
		r := tlaResourceID(op.TargetName)
		if !seen[r] {
			seen[r] = true
			targets = append(targets, r)
		}
		opMap[r] = tlaOpKind(op.Action)
		ipMap[r] = extractOpIPForTrace(op)
		specMap[r] = opSpecForTrace(op)
	}
	sort.Strings(targets)
	return targets, opMap, ipMap, specMap
}

func (b *stagedRPCTraceBridge) txReqSpecSnapshot() map[string]map[string]int {
	return map[string]map[string]int{
		"tx1": cloneIntMap(b.txReqSpec["tx1"]),
		"tx2": cloneIntMap(b.txReqSpec["tx2"]),
	}
}

func (b *stagedRPCTraceBridge) OnCompileGhostIntent(_ string, _ string, _ string, _ string, ops []*arkv1.TransactionOperation) {
	b.mu.Lock()
	defer b.mu.Unlock()
	tx := "tx2"
	b.activeGhostTx = tx
	targets, opMap, ipMap, specMap := b.opsSummary(ops)
	b.txOrigin[tx] = "JevGhost"
	b.txMode[tx] = "STAGED"
	b.txActor[tx] = "alice"
	b.txTenant[tx] = "prod-core"
	b.txPhase[tx] = "Drafting"
	b.txSourceG[tx] = "gd1"
	b.ghostDraft[tx] = "gd1"
	b.txExpHead[tx] = -1
	b.txReqSpec[tx] = cloneIntMap(specMap)
	b.record("CompileJevGhostIntent", []any{tx, targets, opMap, ipMap, specMap}, map[string]any{
		"txOrigin":          cloneStrMap(b.txOrigin),
		"txMode":            cloneStrMap(b.txMode),
		"txActor":           cloneStrMap(b.txActor),
		"txTenant":          cloneStrMap(b.txTenant),
		"txPhase":           cloneStrMap(b.txPhase),
		"txSourceGhostID":   cloneStrMap(b.txSourceG),
		"ghostDraftID":      cloneStrMap(b.ghostDraft),
		"ghostStatus":       "Issued",
		"ghostOwnerActor":   "alice",
		"ghostDryRunPassed": false,
		"ghostBoundReqSpec": cloneIntMap(specMap),
		"txReqSpec":         b.txReqSpecSnapshot(),
		"txExpectedHead":    cloneIntMap(b.txExpHead),
	})
}

func (b *stagedRPCTraceBridge) OnValidateGhostBlueprint(_ string, headRev string, _ []*arkv1.TransactionOperation) {
	b.mu.Lock()
	defer b.mu.Unlock()
	tx := b.activeGhostTx
	if tx == "" {
		tx = "tx2"
	}
	h := b.revMap[headRev]
	b.txExpHead[tx] = h
	b.record("ValidateGhostBlueprint", []any{tx}, map[string]any{
		"ghostDryRunPassed": true,
		"ghostExpectedHead": h,
		"txExpectedHead":    cloneIntMap(b.txExpHead),
	})
}

func (b *stagedRPCTraceBridge) recordClientEditCart(tx string, ops []*arkv1.TransactionOperation) {
	b.mu.Lock()
	defer b.mu.Unlock()
	targets, opMap, ipMap, specMap := b.opsSummary(ops)
	b.ghostConf[tx] = false
	b.txExpHead[tx] = -1
	b.txEdited[tx] = true
	b.stagedVal[tx] = false
	b.txReqSpec[tx] = cloneIntMap(specMap)
	b.record("EditDraftCart", []any{tx, targets, opMap, ipMap, specMap}, map[string]any{
		"txSourceGhostID":   cloneStrMap(b.txSourceG),
		"txReqSpec":         b.txReqSpecSnapshot(),
		"ghostDryRunPassed": false,
		"ghostConfirmed":    cloneBoolMap(b.ghostConf),
		"ghostExpectedHead": -1,
		"txExpectedHead":    cloneIntMap(b.txExpHead),
		"txEdited":          cloneBoolMap(b.txEdited),
	})
}

func (b *stagedRPCTraceBridge) recordClientStageUserCart(tx string, ops []*arkv1.TransactionOperation) {
	b.mu.Lock()
	defer b.mu.Unlock()
	targets, opMap, ipMap, specMap := b.opsSummary(ops)
	b.txOrigin[tx] = "UserStaged"
	b.txMode[tx] = "STAGED"
	b.txActor[tx] = "alice"
	b.txTenant[tx] = "prod-core"
	b.txPhase[tx] = "Drafting"
	b.txSourceG[tx] = "None"
	b.ghostDraft[tx] = "None"
	b.ghostConf[tx] = false
	b.txExpHead[tx] = -1
	b.txCommitRev[tx] = 0
	b.txRollback[tx] = 0
	b.txEdited[tx] = false
	b.stagedVal[tx] = false
	b.txReqSpec[tx] = cloneIntMap(specMap)
	b.record("StageUserCart", []any{tx, targets, opMap, ipMap, specMap}, map[string]any{
		"txOrigin":        cloneStrMap(b.txOrigin),
		"txMode":          cloneStrMap(b.txMode),
		"txActor":         cloneStrMap(b.txActor),
		"txPhase":         cloneStrMap(b.txPhase),
		"txTenant":        cloneStrMap(b.txTenant),
		"txSourceGhostID": cloneStrMap(b.txSourceG),
		"ghostDraftID":    cloneStrMap(b.ghostDraft),
		"ghostConfirmed":  cloneBoolMap(b.ghostConf),
		"stagedValidated": cloneBoolMap(b.stagedVal),
		"txReqSpec":       b.txReqSpecSnapshot(),
		"txExpectedHead":  cloneIntMap(b.txExpHead),
		"txCommitRev":     cloneIntMap(b.txCommitRev),
		"txEdited":        cloneBoolMap(b.txEdited),
	})
}

func (b *stagedRPCTraceBridge) recordClientValidateUserCart(tx string, headRev string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	h := b.revMap[headRev]
	b.txExpHead[tx] = h
	b.stagedVal[tx] = true
	b.record("ValidateUserStagedCart", []any{tx}, map[string]any{
		"stagedValidated": cloneBoolMap(b.stagedVal),
		"txExpectedHead":  cloneIntMap(b.txExpHead),
	})
}

func (b *stagedRPCTraceBridge) OnRevalidateGhostDraft(_ string, headRev string, ops []*arkv1.TransactionOperation) {
	b.mu.Lock()
	defer b.mu.Unlock()
	tx := b.activeGhostTx
	if tx == "" {
		tx = "tx2"
	}
	_, _, _, specMap := b.opsSummary(ops)
	h := b.revMap[headRev]
	b.txExpHead[tx] = h
	b.record("RevalidateGhostDraft", []any{tx}, map[string]any{
		"ghostDryRunPassed": true,
		"ghostExpectedHead": h,
		"ghostBoundReqSpec": cloneIntMap(specMap),
		"txExpectedHead":    cloneIntMap(b.txExpHead),
	})
}

func (b *stagedRPCTraceBridge) OnRejectGhostWithoutID(_ string, _ []*arkv1.TransactionOperation) {
	b.mu.Lock()
	defer b.mu.Unlock()
	tx := b.activeGhostTx
	if tx == "" {
		tx = "tx2"
	}
	b.record("RejectDraftGhostCommitWithoutID", []any{tx}, map[string]any{
		"ghostRejectObserved": true,
		"ghostConfirmed":      cloneBoolMap(b.ghostConf),
		"txPhase":             cloneStrMap(b.txPhase),
		"ghostStatus":         "Issued",
	})
}

func (b *stagedRPCTraceBridge) OnConfirmGhostBeginCommit(_ string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	tx := b.activeGhostTx
	if tx == "" {
		tx = "tx2"
	}
	b.ghostConf[tx] = true
	b.txPhase[tx] = "Locking"
	b.lockRemaining[tx] = map[string]bool{"r1": true}
	b.record("ConfirmGhostAndBeginCommit", []any{tx}, map[string]any{
		"ghostConfirmed":      cloneBoolMap(b.ghostConf),
		"ghostRejectObserved": false,
		"ghostStatus":         "InFlight",
		"txPhase":             cloneStrMap(b.txPhase),
	})
}

func (b *stagedRPCTraceBridge) setSuppressEvents(v bool) {
	b.mu.Lock()
	b.suppressEvents = v
	b.mu.Unlock()
}

func (b *stagedRPCTraceBridge) setOnCommitHandoff(fn func(batchID string)) {
	b.mu.Lock()
	b.onCommitHandoff = fn
	b.mu.Unlock()
}

func (b *stagedRPCTraceBridge) recordPriorPodDeleteDuringHandoff(batchID, target string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	tx := b.txForBatchLocked(batchID)
	r := tlaResourceID(target)
	if b.clusterState[r] != "Deleted" {
		b.clusterState[r] = "Provisioning"
	}
	b.liveIP[r] = "None"
	b.record("ObservePriorPodDeleteDuringHandoff", []any{tx, r}, map[string]any{
		"txPhase":      cloneStrMap(b.txPhase),
		"clusterState": cloneStrMap(b.clusterState),
		"desiredIP":    cloneStrMap(b.desiredIP),
		"liveIP":       cloneStrMap(b.liveIP),
		"ipLock":       b.liveIPLocks(),
	})
}

func (b *stagedRPCTraceBridge) recordCompetingIPClaimDuringHandoff(batchID, otherTarget, ip string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	tx := b.txForBatchLocked(batchID)
	otherRes := tlaResourceID(otherTarget)
	ipID := tlaIPID(ip)
	b.record("AttemptCompetingIPClaimDuringHandoff", []any{tx, otherRes, ipID}, map[string]any{
		"handoffCompetingClaimChecked": true,
		"txPhase":                      cloneStrMap(b.txPhase),
		"ipLock":                       b.liveIPLocks(),
	})
}

func (b *stagedRPCTraceBridge) recordAcquireOverlappingPriorIPHold(batchID, target, ip string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	tx := b.txForBatchLocked(batchID)
	r := tlaResourceID(target)
	ipID := tlaIPID(ip)
	b.overlapHoldRes = r
	b.overlapHoldIP = ipID
	b.deferredRelease = []string{}
	b.record("AcquireOverlappingPriorIPHold", []any{tx, r}, map[string]any{
		"txPhase":           cloneStrMap(b.txPhase),
		"overlapProbeUsed":  true,
		"overlapHoldRes":    r,
		"overlapHoldIP":     ipID,
		"deferredReleaseIP": []string{},
		"ipLock":            b.liveIPLocks(),
	})
}

func (b *stagedRPCTraceBridge) recordAbortOverlappingPriorIPHold() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.overlapHoldRes = "None"
	b.overlapHoldIP = "None"
	b.deferredRelease = []string{}
	b.record("AbortOverlappingPriorIPHold", nil, map[string]any{
		"txPhase":           cloneStrMap(b.txPhase),
		"overlapHoldRes":    "None",
		"overlapHoldIP":     "None",
		"deferredReleaseIP": []string{},
		"clusterState":      cloneStrMap(b.clusterState),
		"desiredIP":         cloneStrMap(b.desiredIP),
		"liveIP":            cloneStrMap(b.liveIP),
		"ipLock":            b.liveIPLocks(),
	})
}

func (b *stagedRPCTraceBridge) OnStartImmediateOp(batchID string, ops []*arkv1.TransactionOperation, headRev string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.suppressEvents {
		return
	}
	tx := b.txForBatchLocked(batchID)
	r := tlaResourceID(ops[0].TargetName)
	ip := extractOpIPForTrace(ops[0])
	opKind := tlaOpKind(ops[0].Action)
	sp := opSpecForTrace(ops[0])
	b.txOrigin[tx] = "UserImmediate"
	b.txMode[tx] = "IMMEDIATE"
	b.txActor[tx] = "alice"
	b.txTenant[tx] = "prod-core"
	b.txPhase[tx] = "Locking"
	b.txExpHead[tx] = b.revMap[headRev]
	b.txReqSpec[tx] = b.zeroResIntMap()
	b.txReqSpec[tx][r] = sp
	b.lockRemaining[tx] = map[string]bool{r: true}
	b.record("StartImmediateSingleOp", []any{tx, r, opKind, ip, sp}, map[string]any{
		"txOrigin":       cloneStrMap(b.txOrigin),
		"txMode":         cloneStrMap(b.txMode),
		"txActor":        cloneStrMap(b.txActor),
		"txTenant":       cloneStrMap(b.txTenant),
		"txPhase":        cloneStrMap(b.txPhase),
		"txReqSpec":      b.txReqSpecSnapshot(),
		"txExpectedHead": cloneIntMap(b.txExpHead),
	})
}

func (b *stagedRPCTraceBridge) OnSubmitStagedCart(batchID string, ops []*arkv1.TransactionOperation, _ string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	tx := b.txForBatchLocked(batchID)
	b.txPhase[tx] = "Locking"
	rem := make(map[string]bool)
	for _, op := range ops {
		if op != nil {
			rem[tlaResourceID(op.TargetName)] = true
		}
	}
	b.lockRemaining[tx] = rem
	b.record("SubmitValidatedStagedCart", []any{tx}, map[string]any{
		"txPhase": cloneStrMap(b.txPhase),
	})
}

func (b *stagedRPCTraceBridge) OnAcquireOpLock(batchID, target string, _ *cache.BatchReservation, _ []*arkv1.TransactionOperation) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.suppressEvents {
		return
	}
	tx := b.txForBatchLocked(batchID)
	r := tlaResourceID(target)
	rem := b.lockRemaining[tx]
	if rem == nil {
		rem = map[string]bool{}
		b.lockRemaining[tx] = rem
	}
	delete(rem, r)
	if len(rem) == 0 {
		b.txPhase[tx] = "DryRun"
	}
	locks := b.liveIPLocks()
	for ipKey, owner := range locks {
		if rem[owner] {
			locks[ipKey] = "Free"
		}
	}
	b.record("AcquireNextOpLock", []any{tx, r}, map[string]any{
		"ipLock":  locks,
		"txPhase": cloneStrMap(b.txPhase),
	})
}

func (b *stagedRPCTraceBridge) OnAbortLockConflict(batchID, target string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.suppressEvents {
		return
	}
	tx := b.txForBatchLocked(batchID)
	r := tlaResourceID(target)
	delete(b.batchToTx, batchID)
	delete(b.lockRemaining, tx)
	b.txOrigin[tx] = "None"
	b.txMode[tx] = "NONE"
	b.txActor[tx] = "None"
	b.txTenant[tx] = "None"
	b.txSourceG[tx] = "None"
	b.ghostDraft[tx] = "None"
	b.ghostConf[tx] = false
	b.stagedVal[tx] = false
	b.txExpHead[tx] = -1
	b.txEdited[tx] = false
	b.txReqSpec[tx] = b.zeroResIntMap()
	b.txPhase[tx] = "Aborted"
	b.record("AbortOnLockOrPreFlightConflict", []any{tx, r}, map[string]any{
		"txOrigin":        cloneStrMap(b.txOrigin),
		"txMode":          cloneStrMap(b.txMode),
		"txActor":         cloneStrMap(b.txActor),
		"txTenant":        cloneStrMap(b.txTenant),
		"txSourceGhostID": cloneStrMap(b.txSourceG),
		"ghostDraftID":    cloneStrMap(b.ghostDraft),
		"ghostConfirmed":  cloneBoolMap(b.ghostConf),
		"stagedValidated": cloneBoolMap(b.stagedVal),
		"txExpectedHead":  cloneIntMap(b.txExpHead),
		"txEdited":        cloneBoolMap(b.txEdited),
		"txReqSpec":       b.txReqSpecSnapshot(),
		"txPhase":         cloneStrMap(b.txPhase),
		"ipLock":          b.liveIPLocks(),
	})
}

func (b *stagedRPCTraceBridge) OnAcquireGitLease(batchID string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.suppressEvents {
		return
	}
	tx := b.txForBatchLocked(batchID)
	b.txPhase[tx] = "LeaseHeld"
	b.record("AcquireGitLease", []any{tx}, map[string]any{
		"gitLease": tx,
		"txPhase":  cloneStrMap(b.txPhase),
	})
}

func (b *stagedRPCTraceBridge) OnStaleHead(batchID string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.suppressEvents {
		return
	}
	tx := b.txForBatchLocked(batchID)
	delete(b.batchToTx, batchID)
	delete(b.lockRemaining, tx)
	b.txOrigin[tx] = "None"
	b.txMode[tx] = "NONE"
	b.txActor[tx] = "None"
	b.txTenant[tx] = "None"
	b.txSourceG[tx] = "None"
	b.ghostDraft[tx] = "None"
	b.ghostConf[tx] = false
	b.stagedVal[tx] = false
	b.txExpHead[tx] = -1
	b.txEdited[tx] = false
	b.txReqSpec[tx] = b.zeroResIntMap()
	b.txPhase[tx] = "RejectedStaleHead"
	b.record("RejectStaleHeadUnderLease", []any{tx}, map[string]any{
		"gitLease":        "Free",
		"txOrigin":        cloneStrMap(b.txOrigin),
		"txMode":          cloneStrMap(b.txMode),
		"txActor":         cloneStrMap(b.txActor),
		"txTenant":        cloneStrMap(b.txTenant),
		"txSourceGhostID": cloneStrMap(b.txSourceG),
		"ghostDraftID":    cloneStrMap(b.ghostDraft),
		"ghostConfirmed":  cloneBoolMap(b.ghostConf),
		"stagedValidated": cloneBoolMap(b.stagedVal),
		"txExpectedHead":  cloneIntMap(b.txExpHead),
		"txEdited":        cloneBoolMap(b.txEdited),
		"txReqSpec":       b.txReqSpecSnapshot(),
		"txPhase":         cloneStrMap(b.txPhase),
		"ipLock":          b.liveIPLocks(),
	})
}

func (b *stagedRPCTraceBridge) OnAbortGitCommitFailure(batchID string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.suppressEvents {
		return
	}
	tx := b.txForBatchLocked(batchID)
	delete(b.batchToTx, batchID)
	b.ghostConf[tx] = false
	b.stagedVal[tx] = false
	b.txPhase[tx] = "Drafting"
	b.record("AbortGitCommitFailure", []any{tx}, map[string]any{
		"gitLease":       "Free",
		"ipLock":         b.liveIPLocks(),
		"ghostStatus":    "Issued",
		"ghostConfirmed": cloneBoolMap(b.ghostConf),
		"txPhase":        cloneStrMap(b.txPhase),
	})
}

func (b *stagedRPCTraceBridge) OnCommitBatchUnderLease(batchID, commitRevID string, ops []*arkv1.TransactionOperation) {
	b.mu.Lock()
	if b.suppressEvents {
		b.mu.Unlock()
		return
	}
	tx := b.txForBatchLocked(batchID)
	b.lastBatchID = batchID
	b.lastRevID = commitRevID
	b.nextRev++
	b.revMap[commitRevID] = b.nextRev
	b.commitCount++
	b.txCommitRev[tx] = b.nextRev
	b.txPhase[tx] = "CommittedUnwatched"
	for _, op := range ops {
		if op == nil {
			continue
		}
		r := tlaResourceID(op.TargetName)
		b.resLastRev[r] = b.nextRev
		b.commSpec[r] = opSpecForTrace(op)
		switch op.Action {
		case arkv1.OperationAction_OPERATION_ACTION_CREATE:
			b.clusterState[r] = "Provisioning"
			b.desiredIP[r] = extractOpIPForTrace(op)
		case arkv1.OperationAction_OPERATION_ACTION_UPDATE:
			b.clusterState[r] = "Running"
			b.desiredIP[r] = extractOpIPForTrace(op)
		case arkv1.OperationAction_OPERATION_ACTION_DELETE:
			b.clusterState[r] = "Deleting"
			b.desiredIP[r] = "None"
		}
	}
	state := map[string]any{
		"gitLease":        "Free",
		"treeRev":         b.nextRev,
		"commitCount":     b.commitCount,
		"txCommitRev":     cloneIntMap(b.txCommitRev),
		"resourceLastRev": cloneIntMap(b.resLastRev),
		"committedSpec":   cloneIntMap(b.commSpec),
		"txPhase":         cloneStrMap(b.txPhase),
		"clusterState":    cloneStrMap(b.clusterState),
		"desiredIP":       cloneStrMap(b.desiredIP),
		"liveIP":          cloneStrMap(b.liveIP),
		"ipLock":          b.liveIPLocks(),
	}
	if b.ghostDraft[tx] == "gd1" {
		state["ghostStatus"] = "Consumed"
	}
	b.record("CommitBatchUnderLease", []any{tx}, state)
	fn := b.onCommitHandoff
	b.mu.Unlock()
	if fn != nil {
		fn(batchID)
	}
}

func (b *stagedRPCTraceBridge) OnPostCommitCrashBeforeWatchdog(batchID string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	tx := b.txForBatchLocked(batchID)
	b.lastBatchID = batchID
	b.txPhase[tx] = "CrashedUnwatched"
	b.record("PostCommitCrashBeforeWatchdog", []any{tx}, map[string]any{
		"txPhase":   cloneStrMap(b.txPhase),
		"crashUsed": true,
		"ipLock":    b.liveIPLocks(),
	})
}

func (b *stagedRPCTraceBridge) watchdogHooks() watchdog.RuntimeBatchHooks {
	return watchdog.RuntimeBatchHooks{
		OnRegister: func(rec watchdog.PendingBatchRecord) {
			b.mu.Lock()
			defer b.mu.Unlock()
			if b.suppressEvents {
				return
			}
			tx := b.txForBatchLocked(rec.BatchID)
			b.lastBatchID = rec.BatchID
			if rec.Phase == "Done" {
				b.txPhase[tx] = "Done"
				b.txEdited[tx] = false
				b.stagedVal[tx] = false
				if b.ghostDraft[tx] == "None" {
					b.txOrigin[tx] = "None"
					b.txMode[tx] = "NONE"
					b.txActor[tx] = "None"
					b.txTenant[tx] = "None"
					b.txReqSpec[tx] = b.zeroResIntMap()
				}
				b.record("RegisterBatchWatchdog", []any{tx}, map[string]any{
					"txPhase":     cloneStrMap(b.txPhase),
					"txCommitRev": cloneIntMap(b.txCommitRev),
					"txEdited":    cloneBoolMap(b.txEdited),
					"txOrigin":    cloneStrMap(b.txOrigin),
					"txMode":      cloneStrMap(b.txMode),
					"txActor":     cloneStrMap(b.txActor),
					"txTenant":    cloneStrMap(b.txTenant),
					"txReqSpec":   b.txReqSpecSnapshot(),
					"ipLock":      b.liveIPLocks(),
				})
				return
			}
			b.txPhase[tx] = "Monitoring"
			b.record("RegisterBatchWatchdog", []any{tx}, map[string]any{
				"txPhase":     cloneStrMap(b.txPhase),
				"txCommitRev": cloneIntMap(b.txCommitRev),
				"ipLock":      b.liveIPLocks(),
			})
		},
		OnRecover: func(rec watchdog.PendingBatchRecord) {
			b.mu.Lock()
			defer b.mu.Unlock()
			if rec.Phase == "RollingBackRuntime" {
				return
			}
			tx := b.txForBatchLocked(rec.BatchID)
			b.txPhase[tx] = "Monitoring"
			b.record("PostCommitCrashRecover", []any{tx}, map[string]any{
				"txPhase": cloneStrMap(b.txPhase),
				"ipLock":  b.liveIPLocks(),
			})
		},
		OnDegraded: func(rec watchdog.PendingBatchRecord) {
			b.mu.Lock()
			defer b.mu.Unlock()
			if b.suppressEvents {
				return
			}
			tx := b.txForBatchLocked(rec.BatchID)
			b.txPhase[tx] = "Degraded"
			for _, m := range rec.Members {
				if m.Action != arkv1.OperationAction_OPERATION_ACTION_DELETE {
					b.clusterState[tlaResourceID(m.Name)] = "Degraded"
				}
			}
			b.record("BatchTransientDegraded", []any{tx}, map[string]any{
				"txPhase":      cloneStrMap(b.txPhase),
				"clusterState": cloneStrMap(b.clusterState),
				"desiredIP":    cloneStrMap(b.desiredIP),
				"liveIP":       cloneStrMap(b.liveIP),
				"ipLock":       b.liveIPLocks(),
			})
		},
		OnObserveCutover: func(rec watchdog.PendingBatchRecord, member watchdog.BatchMember, phase string) {
			b.mu.Lock()
			defer b.mu.Unlock()
			if b.suppressEvents {
				return
			}
			tx := b.txForBatchLocked(rec.BatchID)
			r := tlaResourceID(member.Name)
			wasRollingBack := b.txPhase[tx] == "RollingBackRuntime"
			b.txPhase[tx] = phase
			if wasRollingBack {
				if member.Action == arkv1.OperationAction_OPERATION_ACTION_CREATE {
					b.clusterState[r] = "Deleted"
					b.liveIP[r] = "None"
				} else {
					b.clusterState[r] = "Running"
					b.liveIP[r] = b.desiredIP[r]
				}
			} else if member.Action == arkv1.OperationAction_OPERATION_ACTION_DELETE {
				b.clusterState[r] = "Deleted"
				b.liveIP[r] = "None"
			} else {
				b.clusterState[r] = "Running"
				b.liveIP[r] = b.desiredIP[r]
			}
			b.record("ObserveNicCutoverOrStop", []any{tx, r}, map[string]any{
				"txPhase":      cloneStrMap(b.txPhase),
				"clusterState": cloneStrMap(b.clusterState),
				"liveIP":       cloneStrMap(b.liveIP),
				"desiredIP":    cloneStrMap(b.desiredIP),
				"ipLock":       b.liveIPLocks(),
			})
		},
		OnSettle: func(rec watchdog.PendingBatchRecord) {
			b.mu.Lock()
			defer b.mu.Unlock()
			if b.suppressEvents {
				return
			}
			tx := b.txForBatchLocked(rec.BatchID)
			b.txPhase[tx] = "Done"
			b.txEdited[tx] = false
			b.stagedVal[tx] = false
			if b.ghostDraft[tx] == "None" {
				b.txOrigin[tx] = "None"
				b.txMode[tx] = "NONE"
				b.txActor[tx] = "None"
				b.txTenant[tx] = "None"
				b.txReqSpec[tx] = b.zeroResIntMap()
			}
			settleState := map[string]any{
				"txPhase":       cloneStrMap(b.txPhase),
				"txEdited":      cloneBoolMap(b.txEdited),
				"txOrigin":      cloneStrMap(b.txOrigin),
				"txMode":        cloneStrMap(b.txMode),
				"txActor":       cloneStrMap(b.txActor),
				"txTenant":      cloneStrMap(b.txTenant),
				"txReqSpec":     b.txReqSpecSnapshot(),
				"ipLock":        b.liveIPLocks(),
				"committedSpec": cloneIntMap(b.commSpec),
			}
			if b.overlapHoldIP != "None" {
				b.deferredRelease = []string{b.overlapHoldIP}
				settleState["overlapHoldRes"] = b.overlapHoldRes
				settleState["overlapHoldIP"] = b.overlapHoldIP
				settleState["deferredReleaseIP"] = append([]string(nil), b.deferredRelease...)
			}
			b.record("BatchReconcileSucceeds", []any{tx}, settleState)
		},
		OnFatalTrigger: func(rec watchdog.PendingBatchRecord) {
			b.mu.Lock()
			defer b.mu.Unlock()
			tx := b.txForBatchLocked(rec.BatchID)
			b.txPhase[tx] = "Restoring"
			b.record("BatchFatalFailureTriggersRevert", []any{tx}, map[string]any{
				"txPhase": cloneStrMap(b.txPhase),
			})
		},
		OnRollbackComplete: func(rec watchdog.PendingBatchRecord, rollbackRev string, phase string) {
			b.mu.Lock()
			defer b.mu.Unlock()
			tx := b.txForBatchLocked(rec.BatchID)
			b.lastRevID = rollbackRev
			b.nextRev++
			b.revMap[rollbackRev] = b.nextRev
			b.commitCount++
			b.txRollback[tx] = b.nextRev
			for _, m := range rec.Members {
				r := tlaResourceID(m.Name)
				b.resLastRev[r] = b.nextRev
				switch m.Action {
				case arkv1.OperationAction_OPERATION_ACTION_CREATE:
					b.commSpec[r] = 0
					b.desiredIP[r] = "None"
					if b.liveIP[r] == "None" {
						b.clusterState[r] = "Absent"
					} else {
						b.clusterState[r] = "Deleting"
					}
				case arkv1.OperationAction_OPERATION_ACTION_DELETE:
					b.commSpec[r] = 1
					b.desiredIP[r] = tlaIPID(m.PriorIP)
					if b.liveIP[r] == "None" {
						b.clusterState[r] = "Provisioning"
					} else {
						b.clusterState[r] = "Running"
					}
				default:
					b.commSpec[r] = 1
					b.desiredIP[r] = tlaIPID(m.PriorIP)
					if b.clusterState[r] != "Degraded" {
						b.clusterState[r] = "Running"
					}
				}
			}
			b.txPhase[tx] = phase
			b.record("CompleteBatchRollback", []any{tx}, map[string]any{
				"treeRev":           b.nextRev,
				"commitCount":       b.commitCount,
				"rollbackCommitRev": cloneIntMap(b.txRollback),
				"resourceLastRev":   cloneIntMap(b.resLastRev),
				"ipLock":            b.liveIPLocks(),
				"desiredIP":         cloneStrMap(b.desiredIP),
				"committedSpec":     cloneIntMap(b.commSpec),
				"clusterState":      cloneStrMap(b.clusterState),
				"txPhase":           cloneStrMap(b.txPhase),
			})
		},
		OnRollbackConflict: func(rec watchdog.PendingBatchRecord, _ string) {
			b.mu.Lock()
			defer b.mu.Unlock()
			tx := b.txForBatchLocked(rec.BatchID)
			b.txPhase[tx] = "RollbackConflict"
			b.record("CompleteBatchRollback", []any{tx}, map[string]any{
				"txPhase": cloneStrMap(b.txPhase),
				"ipLock":  b.liveIPLocks(),
			})
		},
	}
}

func TestRealRPCStagedTransactionConformGhostRetryCrashDegraded(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	repoDir := filepath.Join(tmpDir, "state.git")
	tracePath := filepath.Join(tmpDir, "rpc_staged_ghost.ndjson")
	rec, err := trace.NewFileRecorder(tracePath)
	if err != nil {
		t.Fatalf("NewFileRecorder: %v", err)
	}
	t.Cleanup(func() { _ = rec.Close() })

	mockMCP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0",
			"id":      1,
			"result": map[string]any{
				"isError": false,
				"structuredContent": map[string]any{
					"mode":          "TRANSACTION_MODE_STAGED",
					"comment":       "Jev update vm-r1",
					"engine_source": "DECISION_ENGINE_SOURCE_GEMINI",
					"model_id":      "gemini-3.5-flash-lite",
					"operations": []map[string]any{
						{
							"operation_id": "op-ghost-upd",
							"action":       "OPERATION_ACTION_UPDATE",
							"kind":         "RESOURCE_KIND_VIRTUAL_MACHINE",
							"tenant_id":    "prod-core",
							"target_name":  "vm-r1",
							"patch_update": true,
							"spec": map[string]any{
								"id":   "vm-r1",
								"vcpu": 4,
							},
						},
					},
					"ghost_state": map[string]any{
						"staged_only":           true,
						"auto_commit":           false,
						"requires_confirmation": true,
						"decision_summary":      "Inspect vm-r1 before edit",
					},
				},
			},
		})
	}))
	defer mockMCP.Close()

	eng1, err := gitengine.OpenBare(repoDir, gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("OpenBare eng1: %v", err)
	}
	store1 := cache.NewStore(true)
	if err := store1.Seed(ctx, eng1); err != nil {
		t.Fatalf("Seed store1: %v", err)
	}
	seedHead, err := eng1.HeadRevision()
	if err != nil {
		t.Fatalf("HeadRevision: %v", err)
	}
	bridge := newStagedRPCTraceBridge(t, rec, store1, seedHead)

	val1 := validator.NewValidator(store1, validator.StandaloneDryRunner{})
	bw1 := watchdog.NewBatchWatchdog(store1, eng1, val1, nil)
	bw1.SetRuntimeHooks(bridge.watchdogHooks())
	syncer1 := k8s.NewClusterSyncer(nil, store1, "")
	syncer1.SetBatchObserver(bw1)
	srv1 := NewServerWithOptions(store1, eng1, val1, upgrade.NewManager(store1, eng1, nil), nil, ServerOptions{
		JevBridge:      jevbridge.NewClient(mockMCP.URL),
		BatchWatchdog:  bw1,
		StagedObserver: bridge,
	})
	ts1 := httptest.NewServer(srv1.Handler())
	defer ts1.Close()

	txClient1 := arkv1connect.NewTransactionServiceClient(ts1.Client(), ts1.URL)
	intentClient1 := arkv1connect.NewIntentServiceClient(ts1.Client(), ts1.URL)

	createReq := connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "Create vm-r1",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-create-r1",
				Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-r1",
				Spec: makeStruct(t, map[string]any{
					"id": "vm-r1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
					"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.71"}},
				}),
			},
		},
	})
	createReq.Header().Set("Authorization", "Bearer user:alice@ark.io")
	c1Resp, err := txClient1.CommitTransaction(ctx, createReq)
	if err != nil {
		t.Fatalf("tx1 create vm-r1: %v", err)
	}
	c1Rev := c1Resp.Msg.Receipt.Revision.Id
	syncer1.HandleVMUpsert(makeVMCR("prod-core", "vm-r1", "Running", 2))
	syncer1.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-staged-r1-c1", "Running", []string{"10.20.1.71"}))
	syncer1.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+c1Rev, "", true, false, "ReconciliationSucceeded"))

	compReq := connect.NewRequest(&arkv1.CompileIntentRequest{
		TenantId: "prod-core",
		Prompt:   "resize vm-r1",
	})
	compReq.Header().Set("Authorization", "Bearer user:alice@ark.io")
	compResp, err := intentClient1.CompileIntent(ctx, compReq)
	if err != nil {
		t.Fatalf("CompileIntent tx2: %v", err)
	}
	draftID := compResp.Msg.GhostPreview.GhostDraftId

	editedOp := proto.Clone(compResp.Msg.Operations[0]).(*arkv1.TransactionOperation)
	editedSpec := editedOp.Spec.AsMap()
	editedSpec["vcpu"] = 4
	editedSpec["nics"].([]any)[0].(map[string]any)["ip_address"] = "10.20.1.72"
	editedOp.Spec = makeStruct(t, editedSpec)
	bridge.recordClientEditCart("tx2", []*arkv1.TransactionOperation{editedOp})

	rejectReq := connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:                   arkv1.TransactionMode_TRANSACTION_MODE_STAGED,
		Comment:                "Reject without GhostDraftId",
		Operations:             []*arkv1.TransactionOperation{editedOp},
		ExpectedHeadRevisionId: compResp.Msg.GhostPreview.HeadRevisionId,
	})
	rejectReq.Header().Set("Authorization", "Bearer user:alice@ark.io")
	if _, err := txClient1.CommitTransaction(ctx, rejectReq); err == nil || connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("expected CodeFailedPrecondition when omitting GhostDraftId, got %v", err)
	}

	revalReq := connect.NewRequest(&arkv1.ValidateTransactionRequest{
		Mode:         arkv1.TransactionMode_TRANSACTION_MODE_STAGED,
		Comment:      "Revalidate edited Ghost draft",
		Operations:   []*arkv1.TransactionOperation{editedOp},
		GhostDraftId: draftID,
	})
	revalReq.Header().Set("Authorization", "Bearer user:alice@ark.io")
	revalResp, err := txClient1.ValidateTransaction(ctx, revalReq)
	if err != nil || !revalResp.Msg.Valid {
		t.Fatalf("ValidateTransaction revalidate = (%+v, %v)", revalResp, err)
	}

	eng1.InjectNextCommitError(errors.New("transient git commit write failure"))
	failReq := connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:                   arkv1.TransactionMode_TRANSACTION_MODE_STAGED,
		Comment:                "Commit fails under lease",
		Operations:             []*arkv1.TransactionOperation{editedOp},
		ExpectedHeadRevisionId: revalResp.Msg.HeadRevisionId,
		GhostDraftId:           draftID,
		GhostConfirmed:         true,
	})
	failReq.Header().Set("Authorization", "Bearer user:alice@ark.io")
	if _, err := txClient1.CommitTransaction(ctx, failReq); err == nil {
		t.Fatal("expected injected git error")
	}

	srv1.SetSimulateCrashBeforeWatchdog(true)
	retryReq := connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:                   arkv1.TransactionMode_TRANSACTION_MODE_STAGED,
		Comment:                "Retry Ghost draft commit then crash before watchdog",
		Operations:             []*arkv1.TransactionOperation{editedOp},
		ExpectedHeadRevisionId: revalResp.Msg.HeadRevisionId,
		GhostDraftId:           draftID,
		GhostConfirmed:         true,
	})
	retryReq.Header().Set("Authorization", "Bearer user:alice@ark.io")
	retryResp, err := txClient1.CommitTransaction(ctx, retryReq)
	if err != nil {
		t.Fatalf("retry ghost commit failed: %v", err)
	}
	c2Rev := retryResp.Msg.Receipt.Revision.Id
	tx2BatchID := bridge.lastBatchID

	eng2, err := gitengine.OpenBare(repoDir, gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("OpenBare eng2: %v", err)
	}
	store2 := cache.NewStore(true)
	files2, err := eng2.CurrentTreeFiles()
	if err != nil {
		t.Fatalf("CurrentTreeFiles eng2: %v", err)
	}
	head2, err := eng2.HeadRevision()
	if err != nil {
		t.Fatalf("HeadRevision eng2: %v", err)
	}
	store2.SyncFromGitTree(files2, &arkv1.RevisionRef{Id: head2})
	val2 := validator.NewValidator(store2, validator.StandaloneDryRunner{})
	bw2 := watchdog.NewBatchWatchdog(store2, eng2, val2, nil)
	bridge.mu.Lock()
	bridge.store = store2
	bridge.mu.Unlock()
	bw2.SetRuntimeHooks(bridge.watchdogHooks())
	syncer2 := k8s.NewClusterSyncer(nil, store2, "")
	syncer2.SetBatchObserver(bw2)

	recovered, err := bw2.RecoverPendingBatches(ctx)
	if err != nil || recovered != 1 {
		t.Fatalf("RecoverPendingBatches = (%d, %v), want (1, nil)", recovered, err)
	}
	if _, ok1 := store2.HasIP("10.20.1.71"); !ok1 {
		t.Fatal("expected old IP 10.20.1.71 dual-held after crash recovery")
	}
	if _, ok2 := store2.HasIP("10.20.1.72"); !ok2 {
		t.Fatal("expected new IP 10.20.1.72 locked after crash recovery")
	}

	syncer2.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("", "main@sha1:"+c2Rev, false, false, "ReconciliationFailed"))
	if _, phase, ok := bw2.ActiveBatch(tx2BatchID); !ok || phase != "Degraded" {
		t.Fatalf("expected tx2 phase Degraded after transient Flux failure, got (%q, %v)", phase, ok)
	}
	if _, ok1 := store2.HasIP("10.20.1.71"); !ok1 {
		t.Fatal("expected old IP 10.20.1.71 still locked during Degraded before cutover")
	}
	if _, ok2 := store2.HasIP("10.20.1.72"); !ok2 {
		t.Fatal("expected new IP 10.20.1.72 still locked during Degraded")
	}

	syncer2.HandleVMUpsert(makeVMCR("prod-core", "vm-r1", "Running", 4))
	syncer2.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-staged-r1-c2", "Running", []string{"10.20.1.72"}))
	if owner, stillTaken := store2.HasIP("10.20.1.71"); !stillTaken || owner != "vm-r1" {
		t.Fatalf("expected old IP 10.20.1.71 retained during Degraded until Done settle, got (%q, %v)", owner, stillTaken)
	}
	if _, ok2 := store2.HasIP("10.20.1.72"); !ok2 {
		t.Fatal("expected new IP 10.20.1.72 kept locked after cutover")
	}

	syncer2.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+c2Rev, "", true, false, "ReconciliationSucceeded"))
	if _, phase, ok := bw2.ActiveBatch(tx2BatchID); !ok || phase != "Done" {
		t.Fatalf("expected tx2 phase Done after Flux settle, got (%q, %v)", phase, ok)
	}
	if owner, stillTaken := store2.HasIP("10.20.1.71"); stillTaken {
		t.Fatalf("expected old IP 10.20.1.71 released after settle to Done, held by %s", owner)
	}
	if _, ok2 := store2.HasIP("10.20.1.72"); !ok2 {
		t.Fatal("expected new IP 10.20.1.72 retained after settle to Done")
	}

	_ = rec.Close()
	runServerEverystateConform(
		t,
		"../../../ark-planning/specs/tla/StagedTransaction.cfg",
		"../../../ark-planning/specs/tla/StagedTransaction.tla",
		tracePath,
	)
}

func TestRealRPCStagedTransactionConformScopedRollback(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	tracePath := filepath.Join(tmpDir, "rpc_staged_rollback.ndjson")
	rec, err := trace.NewFileRecorder(tracePath)
	if err != nil {
		t.Fatalf("NewFileRecorder: %v", err)
	}
	t.Cleanup(func() { _ = rec.Close() })

	eng, err := gitengine.OpenBare(filepath.Join(tmpDir, "state.git"), gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("OpenBare: %v", err)
	}
	store := cache.NewStore(true)
	if err := store.Seed(ctx, eng); err != nil {
		t.Fatalf("Seed: %v", err)
	}
	seedHead, err := eng.HeadRevision()
	if err != nil {
		t.Fatalf("HeadRevision: %v", err)
	}
	bridge := newStagedRPCTraceBridge(t, rec, store, seedHead)

	val := validator.NewValidator(store, validator.StandaloneDryRunner{})
	bw := watchdog.NewBatchWatchdog(store, eng, val, nil)
	bw.SetRuntimeHooks(bridge.watchdogHooks())
	syncer := k8s.NewClusterSyncer(nil, store, "")
	syncer.SetBatchObserver(bw)
	srv := NewServerWithOptions(store, eng, val, upgrade.NewManager(store, eng, nil), nil, ServerOptions{
		BatchWatchdog:  bw,
		StagedObserver: bridge,
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	txClient := arkv1connect.NewTransactionServiceClient(ts.Client(), ts.URL)

	c1Req := connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "Create baseline vm-r1",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-rb-r1",
				Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-r1",
				Spec: makeStruct(t, map[string]any{
					"id": "vm-r1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
					"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.71"}},
				}),
			},
		},
	})
	c1Req.Header().Set("Authorization", "Bearer user:alice@ark.io")
	c1Resp, err := txClient.CommitTransaction(ctx, c1Req)
	if err != nil {
		t.Fatalf("commit baseline vm-r1: %v", err)
	}
	c1Rev := c1Resp.Msg.Receipt.Revision.Id
	syncer.HandleVMUpsert(makeVMCR("prod-core", "vm-r1", "Running", 2))
	syncer.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-rb-r1", "Running", []string{"10.20.1.71"}))
	syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+c1Rev, "", true, false, "ReconciliationSucceeded"))

	batchOps := []*arkv1.TransactionOperation{
		{
			OperationId: "op-rb-upd-r1",
			Action:      arkv1.OperationAction_OPERATION_ACTION_UPDATE,
			Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
			TenantId:    "prod-core",
			TargetName:  "vm-r1",
			Spec: makeStruct(t, map[string]any{
				"id": "vm-r1", "vcpu": 4, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
				"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.71"}},
			}),
		},
		{
			OperationId: "op-rb-add-r2",
			Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
			Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
			TenantId:    "prod-core",
			TargetName:  "vm-r2",
			Spec: makeStruct(t, map[string]any{
				"id": "vm-r2", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
				"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.72"}},
			}),
		},
	}

	bridge.recordClientStageUserCart("tx2", batchOps)
	valReq := connect.NewRequest(&arkv1.ValidateTransactionRequest{
		Mode:       arkv1.TransactionMode_TRANSACTION_MODE_STAGED,
		Comment:    "Validate 2-op staged batch",
		Operations: batchOps,
	})
	valReq.Header().Set("Authorization", "Bearer user:alice@ark.io")
	valResp, err := txClient.ValidateTransaction(ctx, valReq)
	if err != nil || !valResp.Msg.Valid {
		t.Fatalf("ValidateTransaction tx2 = (%+v, %v)", valResp, err)
	}
	bridge.recordClientValidateUserCart("tx2", valResp.Msg.HeadRevisionId)

	c2Req := connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:                   arkv1.TransactionMode_TRANSACTION_MODE_STAGED,
		Comment:                "Commit 2-op staged batch",
		Operations:             batchOps,
		ExpectedHeadRevisionId: valResp.Msg.HeadRevisionId,
	})
	c2Req.Header().Set("Authorization", "Bearer user:alice@ark.io")
	c2Resp, err := txClient.CommitTransaction(ctx, c2Req)
	if err != nil {
		t.Fatalf("CommitTransaction tx2: %v", err)
	}
	c2Rev := c2Resp.Msg.Receipt.Revision.Id
	tx2BatchID := bridge.lastBatchID

	syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("", "main@sha1:"+c2Rev, false, true, "ApplyFailed"))
	if _, phase, ok := bw.ActiveBatch(tx2BatchID); !ok || phase != "RollingBackRuntime" {
		t.Fatalf("expected RollingBackRuntime before vm-r2 delete observed, got (%q, %v)", phase, ok)
	}
	if owner, taken := store.HasIP("10.20.1.72"); !taken || owner != "vm-r2" {
		t.Fatalf("expected 10.20.1.72 kept locked during RollingBackRuntime, got (%q, %v)", owner, taken)
	}
	syncer.HandleVMDelete(makeVMCR("prod-core", "vm-r2", "Stopped", 2))
	if _, phase, ok := bw.ActiveBatch(tx2BatchID); !ok || phase != "Reverted" {
		t.Fatalf("expected Reverted after vm-r2 delete observed, got (%q, %v)", phase, ok)
	}

	if _, existsR2 := store.GetWorkload("prod-core", "vm-r2"); existsR2 {
		t.Fatal("expected vm-r2 pruned from store on rollback")
	}
	if owner, taken := store.HasIP("10.20.1.72"); taken {
		t.Fatalf("expected 10.20.1.72 freed on rollback, held by %s", owner)
	}
	r1After, ok := store.GetWorkload("prod-core", "vm-r1")
	if !ok || r1After.Spec.Vcpu != 2 {
		t.Fatalf("expected vm-r1 restored to 2 vcpu, got %+v", r1After)
	}
	if owner, taken := store.HasIP("10.20.1.71"); !taken || owner != "vm-r1" {
		t.Fatalf("expected 10.20.1.71 intact for vm-r1, got (%q, %v)", owner, taken)
	}
	treeFiles, err := eng.CurrentTreeFiles()
	if err != nil {
		t.Fatalf("CurrentTreeFiles: %v", err)
	}
	if _, exists := treeFiles["tenants/prod-core/virtual-machine/vm-r2/manifest.yaml"]; exists {
		t.Fatal("expected vm-r2 manifest pruned from Git tree")
	}
	if _, exists := treeFiles["tenants/prod-core/virtual-machine/api-gateway-01/manifest.yaml"]; !exists {
		t.Fatal("expected unrelated api-gateway-01 untouched in Git tree")
	}

	_ = rec.Close()
	runServerEverystateConform(
		t,
		"../../../ark-planning/specs/tla/StagedTransaction.cfg",
		"../../../ark-planning/specs/tla/StagedTransaction.tla",
		tracePath,
	)
}

func TestRealRPCStagedTransactionConformDegradedEscalatesToFatalRollback(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	tracePath := filepath.Join(tmpDir, "rpc_staged_degraded_fatal.ndjson")
	rec, err := trace.NewFileRecorder(tracePath)
	if err != nil {
		t.Fatalf("NewFileRecorder: %v", err)
	}
	t.Cleanup(func() { _ = rec.Close() })

	eng, err := gitengine.OpenBare(filepath.Join(tmpDir, "state.git"), gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("OpenBare: %v", err)
	}
	store := cache.NewStore(true)
	if err := store.Seed(ctx, eng); err != nil {
		t.Fatalf("Seed: %v", err)
	}
	seedHead, err := eng.HeadRevision()
	if err != nil {
		t.Fatalf("HeadRevision: %v", err)
	}
	bridge := newStagedRPCTraceBridge(t, rec, store, seedHead)

	val := validator.NewValidator(store, validator.StandaloneDryRunner{})
	bw := watchdog.NewBatchWatchdog(store, eng, val, nil)
	bw.SetRuntimeHooks(bridge.watchdogHooks())
	syncer := k8s.NewClusterSyncer(nil, store, "")
	syncer.SetBatchObserver(bw)
	srv := NewServerWithOptions(store, eng, val, upgrade.NewManager(store, eng, nil), nil, ServerOptions{
		BatchWatchdog:  bw,
		StagedObserver: bridge,
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	txClient := arkv1connect.NewTransactionServiceClient(ts.Client(), ts.URL)

	c1Req := connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "Create baseline vm-r1",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-df-c1",
				Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-r1",
				Spec: makeStruct(t, map[string]any{
					"id": "vm-r1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
					"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.71"}},
				}),
			},
		},
	})
	c1Req.Header().Set("Authorization", "Bearer user:alice@ark.io")
	c1Resp, err := txClient.CommitTransaction(ctx, c1Req)
	if err != nil {
		t.Fatalf("commit baseline vm-r1: %v", err)
	}
	c1Rev := c1Resp.Msg.Receipt.Revision.Id
	syncer.HandleVMUpsert(makeVMCR("prod-core", "vm-r1", "Running", 2))
	syncer.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-df-r1-c1", "Running", []string{"10.20.1.71"}))
	syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+c1Rev, "", true, false, "ReconciliationSucceeded"))

	batchOps := []*arkv1.TransactionOperation{
		{
			OperationId: "op-df-del-r1",
			Action:      arkv1.OperationAction_OPERATION_ACTION_DELETE,
			Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
			TenantId:    "prod-core",
			TargetName:  "vm-r1",
		},
		{
			OperationId: "op-df-add-r2",
			Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
			Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
			TenantId:    "prod-core",
			TargetName:  "vm-r2",
			Spec: makeStruct(t, map[string]any{
				"id": "vm-r2", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
				"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.72"}},
			}),
		},
	}
	bridge.recordClientStageUserCart("tx2", batchOps)
	valReq := connect.NewRequest(&arkv1.ValidateTransactionRequest{
		Mode:       arkv1.TransactionMode_TRANSACTION_MODE_STAGED,
		Comment:    "Validate delete+create batch",
		Operations: batchOps,
	})
	valReq.Header().Set("Authorization", "Bearer user:alice@ark.io")
	valResp, err := txClient.ValidateTransaction(ctx, valReq)
	if err != nil || !valResp.Msg.Valid {
		t.Fatalf("ValidateTransaction tx2 = (%+v, %v)", valResp, err)
	}
	bridge.recordClientValidateUserCart("tx2", valResp.Msg.HeadRevisionId)

	c2Req := connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:                   arkv1.TransactionMode_TRANSACTION_MODE_STAGED,
		Comment:                "Commit delete+create batch",
		Operations:             batchOps,
		ExpectedHeadRevisionId: valResp.Msg.HeadRevisionId,
	})
	c2Req.Header().Set("Authorization", "Bearer user:alice@ark.io")
	c2Resp, err := txClient.CommitTransaction(ctx, c2Req)
	if err != nil {
		t.Fatalf("CommitTransaction tx2: %v", err)
	}
	c2Rev := c2Resp.Msg.Receipt.Revision.Id
	tx2BatchID := bridge.lastBatchID

	syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("", "main@sha1:"+c2Rev, false, false, "ReconciliationFailed"))
	if _, phase, ok := bw.ActiveBatch(tx2BatchID); !ok || phase != "Degraded" {
		t.Fatalf("expected Degraded after Flux failure, got (%q, %v)", phase, ok)
	}

	syncer.HandleVMDelete(makeVMCR("prod-core", "vm-r1", "Stopped", 2))
	syncer.HandleVMIDelete(makeVMIUnstructured("prod-core", "vm-r1", "vmi-df-r1-c1", "Succeeded", nil))
	if owner, ok := store.HasIP("10.20.1.71"); !ok || owner != "vm-r1" {
		t.Fatalf("expected 10.20.1.71 kept locked during Degraded after vm-r1 stop observed, got (%q, %v)", owner, ok)
	}

	syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("", "main@sha1:"+c2Rev, false, true, "ApplyFailed"))
	if _, phase, ok := bw.ActiveBatch(tx2BatchID); !ok || phase != "RollingBackRuntime" {
		t.Fatalf("expected RollingBackRuntime after fatal rollback from Degraded, got (%q, %v)", phase, ok)
	}
	if owner, ok := store.HasIP("10.20.1.71"); !ok || owner != "vm-r1" {
		t.Fatalf("expected 10.20.1.71 retained during RollingBackRuntime, got (%q, %v)", owner, ok)
	}
	if owner, ok := store.HasIP("10.20.1.72"); !ok || owner != "vm-r2" {
		t.Fatalf("expected 10.20.1.72 retained during RollingBackRuntime until vm-r2 delete observed, got (%q, %v)", owner, ok)
	}

	syncer.HandleVMDelete(makeVMCR("prod-core", "vm-r2", "Stopped", 2))
	if owner, stillTaken := store.HasIP("10.20.1.72"); stillTaken {
		t.Fatalf("expected 10.20.1.72 released after vm-r2 delete observed, held by %s", owner)
	}
	if _, phase, ok := bw.ActiveBatch(tx2BatchID); !ok || phase != "RollingBackRuntime" {
		t.Fatalf("expected RollingBackRuntime until restored vm-r1 Running observed, got (%q, %v)", phase, ok)
	}

	syncer.HandleVMUpsert(makeVMCR("prod-core", "vm-r1", "Running", 2))
	syncer.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-df-r1-restored", "Running", []string{"10.20.1.71"}))
	if _, phase, ok := bw.ActiveBatch(tx2BatchID); !ok || phase != "Reverted" {
		t.Fatalf("expected Reverted after restored vm-r1 Running observed, got (%q, %v)", phase, ok)
	}
	if owner, ok := store.HasIP("10.20.1.71"); !ok || owner != "vm-r1" {
		t.Fatalf("expected 10.20.1.71 owned by restored vm-r1, got (%q, %v)", owner, ok)
	}
	treeFiles, err := eng.CurrentTreeFiles()
	if err != nil {
		t.Fatalf("CurrentTreeFiles: %v", err)
	}
	if _, exists := treeFiles["tenants/prod-core/virtual-machine/vm-r1/manifest.yaml"]; !exists {
		t.Fatal("expected vm-r1 manifest restored in Git tree")
	}
	if _, exists := treeFiles["tenants/prod-core/virtual-machine/vm-r2/manifest.yaml"]; exists {
		t.Fatal("expected vm-r2 manifest pruned in Git tree")
	}

	_ = rec.Close()
	runServerEverystateConform(
		t,
		"../../../ark-planning/specs/tla/StagedTransaction.cfg",
		"../../../ark-planning/specs/tla/StagedTransaction.tla",
		tracePath,
	)
}

type cpRPCTraceBridge struct {
	t                   *testing.T
	rec                 *trace.Recorder
	store               *cache.Store
	mu                  sync.Mutex
	nextRev             int
	revMap              map[string]int
	commitCount         int
	desiredPresent      map[string]bool
	desiredIP           map[string]string
	desiredSpec         map[string]int
	liveState           map[string]string
	liveIP              map[string]string
	liveSpec            map[string]int
	cpTarget            string
	cpDesiredIP         string
	cpDesiredSpec       int
	cpPrevPresent       bool
	cpPrevIP            string
	cpPrevSpec          int
	cpClaimedNewIP      string
	lastBatchID         string
	onCommitHandoff     func(target string)
	priorSwapActive     bool
	priorSwapRegistered bool
	priorSwapOldIP      string
	onLeaseAcquired     func()
	singleRes3IP        bool
	snapIPByRev         map[int]string
}

func newCPRPCTraceBridge(t *testing.T, rec *trace.Recorder, store *cache.Store, seedHead string) *cpRPCTraceBridge {
	b := &cpRPCTraceBridge{
		t:              t,
		rec:            rec,
		store:          store,
		revMap:         map[string]int{seedHead: 0},
		snapIPByRev:    make(map[int]string),
		desiredPresent: map[string]bool{"r1": false, "r2": false},
		desiredIP:      map[string]string{"r1": "None", "r2": "None"},
		desiredSpec:    map[string]int{"r1": 0, "r2": 0},
		liveState:      map[string]string{"r1": "Absent", "r2": "Absent"},
		liveIP:         map[string]string{"r1": "None", "r2": "None"},
		liveSpec:       map[string]int{"r1": 0, "r2": 0},
		cpTarget:       "None",
		cpDesiredIP:    "None",
		cpPrevIP:       "None",
		cpClaimedNewIP: "None",
		priorSwapOldIP: "None",
	}
	b.record("", nil, map[string]any{
		"rev":                 0,
		"commitCount":         0,
		"cpPhase":             "Idle",
		"gitLease":            "Free",
		"ipLock":              b.liveIPLocks(),
		"desiredPresent":      cloneBoolMap(b.desiredPresent),
		"desiredIP":           cloneStrMap(b.desiredIP),
		"desiredSpec":         cloneIntMap(b.desiredSpec),
		"liveState":           cloneStrMap(b.liveState),
		"liveIP":              cloneStrMap(b.liveIP),
		"liveSpec":            cloneIntMap(b.liveSpec),
		"priorSwapRegistered": false,
	})
	return b
}

func newCPRPCTraceBridge3IP(t *testing.T, rec *trace.Recorder, store *cache.Store, seedHead string) *cpRPCTraceBridge {
	b := &cpRPCTraceBridge{
		t:              t,
		rec:            rec,
		store:          store,
		singleRes3IP:   true,
		revMap:         map[string]int{seedHead: 0},
		snapIPByRev:    make(map[int]string),
		desiredPresent: map[string]bool{"r1": false},
		desiredIP:      map[string]string{"r1": "None"},
		desiredSpec:    map[string]int{"r1": 0},
		liveState:      map[string]string{"r1": "Absent"},
		liveIP:         map[string]string{"r1": "None"},
		liveSpec:       map[string]int{"r1": 0},
		cpTarget:       "None",
		cpDesiredIP:    "None",
		cpPrevIP:       "None",
		cpClaimedNewIP: "None",
		priorSwapOldIP: "None",
	}
	b.record("", nil, map[string]any{
		"rev":                 0,
		"commitCount":         0,
		"cpPhase":             "Idle",
		"gitLease":            "Free",
		"ipLock":              b.liveIPLocks(),
		"desiredPresent":      cloneBoolMap(b.desiredPresent),
		"desiredIP":           cloneStrMap(b.desiredIP),
		"desiredSpec":         cloneIntMap(b.desiredSpec),
		"liveState":           cloneStrMap(b.liveState),
		"liveIP":              cloneStrMap(b.liveIP),
		"liveSpec":            cloneIntMap(b.liveSpec),
		"priorSwapRes":        "None",
		"priorSwapOldIP":      "None",
		"priorSwapNewIP":      "None",
		"priorSwapActive":     false,
		"priorSwapRegistered": false,
		"cpDeferredReleaseIP": "None",
		"priorSwapUsed":       false,
	})
	return b
}

func (b *cpRPCTraceBridge) liveIPLocks() map[string]string {
	ownerFor := func(ip string) string {
		if owner, taken := b.store.HasIP(ip); taken {
			return tlaResourceID(owner)
		}
		return "Free"
	}
	locks := map[string]string{
		"ip1": ownerFor("10.20.1.71"),
		"ip2": ownerFor("10.20.1.72"),
	}
	if b.singleRes3IP {
		locks["ip3"] = ownerFor("10.20.1.73")
	}
	return locks
}

func (b *cpRPCTraceBridge) record(action string, params any, state map[string]any) {
	b.t.Helper()
	if err := b.rec.Record(trace.Observation{Action: action, Params: params, State: state}); err != nil {
		b.t.Fatalf("record cp trace %s: %v", action, err)
	}
}

func (b *cpRPCTraceBridge) recordLiveCreate(revSHA, target, ip string, sp int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.nextRev++
	b.revMap[revSHA] = b.nextRev
	b.commitCount++
	r := tlaResourceID(target)
	tIP := tlaIPID(ip)
	b.desiredPresent[r] = true
	b.desiredIP[r] = tIP
	b.desiredSpec[r] = sp
	b.liveState[r] = "Running"
	b.liveIP[r] = tIP
	b.liveSpec[r] = sp
	b.snapIPByRev[b.nextRev] = tIP
	b.record("LiveCreate", []any{r, tIP, sp}, map[string]any{
		"rev":            b.nextRev,
		"commitCount":    b.commitCount,
		"desiredPresent": cloneBoolMap(b.desiredPresent),
		"desiredIP":      cloneStrMap(b.desiredIP),
		"desiredSpec":    cloneIntMap(b.desiredSpec),
		"liveState":      cloneStrMap(b.liveState),
		"liveIP":         cloneStrMap(b.liveIP),
		"liveSpec":       cloneIntMap(b.liveSpec),
		"ipLock":         b.liveIPLocks(),
	})
}

func (b *cpRPCTraceBridge) recordLiveDelete(revSHA, target string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.nextRev++
	b.revMap[revSHA] = b.nextRev
	b.commitCount++
	r := tlaResourceID(target)
	b.desiredPresent[r] = false
	b.desiredIP[r] = "None"
	b.desiredSpec[r] = 0
	b.liveState[r] = "Deleted"
	b.liveIP[r] = "None"
	b.liveSpec[r] = 0
	b.record("LiveDelete", []any{r}, map[string]any{
		"rev":            b.nextRev,
		"commitCount":    b.commitCount,
		"desiredPresent": cloneBoolMap(b.desiredPresent),
		"desiredIP":      cloneStrMap(b.desiredIP),
		"desiredSpec":    cloneIntMap(b.desiredSpec),
		"liveState":      cloneStrMap(b.liveState),
		"liveIP":         cloneStrMap(b.liveIP),
		"liveSpec":       cloneIntMap(b.liveSpec),
		"ipLock":         b.liveIPLocks(),
	})
}

func (b *cpRPCTraceBridge) recordLiveBeginIPSwap(revSHA, target, newIP string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.nextRev++
	b.revMap[revSHA] = b.nextRev
	b.commitCount++
	r := tlaResourceID(target)
	oldIP := b.liveIP[r]
	nIP := tlaIPID(newIP)
	b.desiredIP[r] = nIP
	b.priorSwapActive = true
	b.priorSwapRegistered = false
	b.priorSwapOldIP = oldIP
	b.record("LiveBeginIPSwap", []any{r, nIP}, map[string]any{
		"rev":                 b.nextRev,
		"commitCount":         b.commitCount,
		"desiredPresent":      cloneBoolMap(b.desiredPresent),
		"desiredIP":           cloneStrMap(b.desiredIP),
		"desiredSpec":         cloneIntMap(b.desiredSpec),
		"liveState":           cloneStrMap(b.liveState),
		"liveIP":              cloneStrMap(b.liveIP),
		"liveSpec":            cloneIntMap(b.liveSpec),
		"priorSwapActive":     true,
		"priorSwapRegistered": false,
		"priorSwapRes":        r,
		"priorSwapOldIP":      oldIP,
		"priorSwapNewIP":      nIP,
		"priorSwapUsed":       true,
		"ipLock":              b.liveIPLocks(),
	})
}

func (b *cpRPCTraceBridge) recordRegisterPriorSwapWatchdog() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.priorSwapRegistered = true
	b.record("RegisterPriorSwapWatchdog", nil, map[string]any{
		"priorSwapActive":     true,
		"priorSwapRegistered": true,
		"ipLock":              b.liveIPLocks(),
	})
}

func (b *cpRPCTraceBridge) recordLiveSwapSettledIP(revSHA, target, newIP string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.nextRev++
	b.revMap[revSHA] = b.nextRev
	b.commitCount++
	r := tlaResourceID(target)
	nIP := tlaIPID(newIP)
	b.desiredIP[r] = nIP
	b.liveIP[r] = nIP
	b.snapIPByRev[b.nextRev] = nIP
	b.record("LiveSwapSettledIP", []any{r, nIP}, map[string]any{
		"rev":            b.nextRev,
		"commitCount":    b.commitCount,
		"desiredPresent": cloneBoolMap(b.desiredPresent),
		"desiredIP":      cloneStrMap(b.desiredIP),
		"desiredSpec":    cloneIntMap(b.desiredSpec),
		"liveState":      cloneStrMap(b.liveState),
		"liveIP":         cloneStrMap(b.liveIP),
		"liveSpec":       cloneIntMap(b.liveSpec),
		"ipLock":         b.liveIPLocks(),
	})
}

func (b *cpRPCTraceBridge) recordSettleLiveIPSwap(target, oldIP, newIP string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	r := tlaResourceID(target)
	b.liveIP[r] = tlaIPID(newIP)
	b.priorSwapActive = false
	b.priorSwapRegistered = false
	b.priorSwapOldIP = "None"
	b.record("SettleLiveIPSwap", nil, map[string]any{
		"cpPhase":             "LeaseHeld",
		"gitLease":            "CherryPicker",
		"liveState":           cloneStrMap(b.liveState),
		"liveIP":              cloneStrMap(b.liveIP),
		"desiredIP":           cloneStrMap(b.desiredIP),
		"priorSwapActive":     false,
		"priorSwapRegistered": false,
		"priorSwapRes":        "None",
		"priorSwapOldIP":      "None",
		"priorSwapNewIP":      "None",
		"cpDeferredReleaseIP": tlaIPID(oldIP),
		"ipLock":              b.liveIPLocks(),
	})
}

func (b *cpRPCTraceBridge) recordAbortGitCommitFailure() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.cpClaimedNewIP = "None"
	b.record("AbortGitCommitFailure", nil, map[string]any{
		"cpPhase":             "Aborted",
		"gitLease":            "Free",
		"cpClaimedNewIP":      "None",
		"cpDeferredReleaseIP": "None",
		"liveState":           cloneStrMap(b.liveState),
		"liveIP":              cloneStrMap(b.liveIP),
		"desiredIP":           cloneStrMap(b.desiredIP),
		"ipLock":              b.liveIPLocks(),
	})
}

func (b *cpRPCTraceBridge) recordCandidateAttached(target, ip string, sp int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	r := tlaResourceID(target)
	if b.cpPrevPresent {
		b.liveState[r] = "Running"
	} else {
		b.liveState[r] = "Provisioning"
	}
	b.liveIP[r] = tlaIPID(ip)
	b.liveSpec[r] = sp
	b.record("ObserveCandidatePodAttachedNewIP", nil, map[string]any{
		"cpPhase":   "Reconciling",
		"desiredIP": cloneStrMap(b.desiredIP),
		"liveState": cloneStrMap(b.liveState),
		"liveIP":    cloneStrMap(b.liveIP),
		"liveSpec":  cloneIntMap(b.liveSpec),
		"ipLock":    b.liveIPLocks(),
	})
}

func (b *cpRPCTraceBridge) OnScrubRevisionSnapshot(sourceRevID, _ string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	k := b.revMap[sourceRevID]
	ip := b.snapIPByRev[k]
	if ip == "" {
		ip = "ip1"
	}
	b.cpTarget = "r1"
	b.cpDesiredIP = ip
	b.cpDesiredSpec = 1
	b.record("ScrubRevisionSnapshot", []any{k, "r1"}, map[string]any{
		"cpPhase":       "Scrubbed",
		"cpSnapRev":     k,
		"cpBaseHead":    -1,
		"cpTarget":      b.cpTarget,
		"cpDesiredIP":   b.cpDesiredIP,
		"cpDesiredSpec": b.cpDesiredSpec,
	})
}

func (b *cpRPCTraceBridge) OnSimulateCherryPick(_, headRevID, _ string, ok bool, _ string) {
	if !ok {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.record("SimulateCherryPickPass", nil, map[string]any{
		"cpPhase":    "SimulatedPass",
		"cpBaseHead": b.revMap[headRevID],
	})
}

func (b *cpRPCTraceBridge) OnAcquireCherryPickLease(target, desiredIP, _ string) {
	b.mu.Lock()
	r := tlaResourceID(target)
	b.cpTarget = r
	if b.priorSwapActive {
		b.cpPrevPresent = b.desiredPresent[r]
		b.cpPrevIP = b.desiredIP[r]
		b.cpPrevSpec = b.desiredSpec[r]
		tDesired := tlaIPID(desiredIP)
		if tDesired != "None" && tDesired != b.priorSwapOldIP && tDesired != b.desiredIP[r] {
			b.cpClaimedNewIP = tDesired
		} else {
			b.cpClaimedNewIP = "None"
		}
	} else {
		b.cpPrevPresent = (b.liveState[r] == "Running")
		b.cpPrevIP = b.liveIP[r]
		b.cpPrevSpec = b.liveSpec[r]
		tDesired := tlaIPID(desiredIP)
		if tDesired != "None" && tDesired != b.liveIP[r] {
			b.cpClaimedNewIP = tDesired
		} else {
			b.cpClaimedNewIP = "None"
		}
	}
	state := map[string]any{
		"cpPhase":        "LeaseHeld",
		"gitLease":       "CherryPicker",
		"cpClaimedNewIP": b.cpClaimedNewIP,
		"cpPrevPresent":  b.cpPrevPresent,
		"cpPrevIP":       b.cpPrevIP,
		"cpPrevSpec":     b.cpPrevSpec,
		"ipLock":         b.liveIPLocks(),
	}
	if b.priorSwapActive {
		state["priorSwapActive"] = true
		state["priorSwapRegistered"] = b.priorSwapRegistered
		state["cpDeferredReleaseIP"] = "None"
	}
	b.record("AcquireCherryPickLockAndLease", nil, state)
	fn := b.onLeaseAcquired
	b.mu.Unlock()
	if fn != nil {
		fn()
	}
}

func (b *cpRPCTraceBridge) setOnLeaseAcquired(fn func()) {
	b.mu.Lock()
	b.onLeaseAcquired = fn
	b.mu.Unlock()
}

func (b *cpRPCTraceBridge) setOnCommitHandoff(fn func(target string)) {
	b.mu.Lock()
	b.onCommitHandoff = fn
	b.mu.Unlock()
}

func (b *cpRPCTraceBridge) recordPriorPodDeleteDuringCherryPickHandoff(target string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	r := tlaResourceID(target)
	b.liveState[r] = "Deleted"
	b.liveIP[r] = "None"
	b.liveSpec[r] = 0
	b.record("ObservePriorPodDeleteDuringCherryPickHandoff", nil, map[string]any{
		"cpPhase":   "CommittedUnwatched",
		"desiredIP": cloneStrMap(b.desiredIP),
		"liveState": cloneStrMap(b.liveState),
		"liveIP":    cloneStrMap(b.liveIP),
		"liveSpec":  cloneIntMap(b.liveSpec),
		"ipLock":    b.liveIPLocks(),
	})
}

func (b *cpRPCTraceBridge) recordCompetingIPClaimDuringCherryPickHandoff(otherTarget, ip string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	r := tlaResourceID(otherTarget)
	ipID := tlaIPID(ip)
	b.record("AttemptCompetingIPClaimDuringCherryPickHandoff", []any{r, ipID}, map[string]any{
		"cpPhase":                 "CommittedUnwatched",
		"cpCompetingClaimChecked": true,
		"ipLock":                  b.liveIPLocks(),
	})
}

func (b *cpRPCTraceBridge) OnCommitCherryPickUnderLease(target, commitRevID string) {
	b.mu.Lock()
	b.nextRev++
	b.revMap[commitRevID] = b.nextRev
	b.commitCount++
	r := tlaResourceID(target)
	b.desiredPresent[r] = true
	b.desiredIP[r] = b.cpDesiredIP
	b.desiredSpec[r] = b.cpDesiredSpec
	state := map[string]any{
		"rev":            b.nextRev,
		"commitCount":    b.commitCount,
		"cpCommitRev":    b.nextRev,
		"cpPhase":        "CommittedUnwatched",
		"gitLease":       "Free",
		"desiredPresent": cloneBoolMap(b.desiredPresent),
		"desiredIP":      cloneStrMap(b.desiredIP),
		"desiredSpec":    cloneIntMap(b.desiredSpec),
		"liveState":      cloneStrMap(b.liveState),
		"liveIP":         cloneStrMap(b.liveIP),
		"liveSpec":       cloneIntMap(b.liveSpec),
		"ipLock":         b.liveIPLocks(),
	}
	if b.priorSwapActive {
		state["priorSwapActive"] = true
		state["priorSwapRegistered"] = b.priorSwapRegistered
		state["cpClaimedNewIP"] = b.cpClaimedNewIP
		state["cpDeferredReleaseIP"] = "None"
	}
	b.record("CommitCherryPickUnderLease", nil, state)
	fn := b.onCommitHandoff
	b.mu.Unlock()
	if fn != nil {
		fn(target)
	}
}

func (b *cpRPCTraceBridge) OnPostCommitCrashBeforeWatchdog(batchID string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.lastBatchID = batchID
	b.record("PostCommitCrashBeforeWatchdog", nil, map[string]any{
		"cpPhase":   "CrashedUnwatched",
		"crashUsed": true,
	})
}

func (b *cpRPCTraceBridge) liveHooks(targetStore *cache.Store) watchdog.RuntimeBatchHooks {
	return watchdog.RuntimeBatchHooks{
		OnRegister: func(rec watchdog.PendingBatchRecord) {
			b.mu.Lock()
			defer b.mu.Unlock()
			b.store = targetStore
			if !rec.IsCherryPick {
				if b.priorSwapActive && !b.priorSwapRegistered {
					if rec.Phase == "Done" {
						b.priorSwapActive = false
						b.priorSwapRegistered = false
						b.priorSwapOldIP = "None"
						b.record("RegisterPriorSwapWatchdog", nil, map[string]any{
							"priorSwapActive":     false,
							"priorSwapRegistered": false,
							"priorSwapRes":        "None",
							"priorSwapOldIP":      "None",
							"priorSwapNewIP":      "None",
							"ipLock":              b.liveIPLocks(),
						})
					} else {
						b.priorSwapRegistered = true
						b.record("RegisterPriorSwapWatchdog", nil, map[string]any{
							"priorSwapActive":     true,
							"priorSwapRegistered": true,
							"ipLock":              b.liveIPLocks(),
						})
					}
				}
				return
			}
			b.lastBatchID = rec.BatchID
			state := map[string]any{
				"cpPhase": "Reconciling",
				"ipLock":  b.liveIPLocks(),
			}
			if b.priorSwapActive {
				state["priorSwapActive"] = true
				state["priorSwapRegistered"] = b.priorSwapRegistered
			}
			b.record("RegisterCherryPickWatchdog", nil, state)
		},
		OnSettle: func(rec watchdog.PendingBatchRecord) {
			if !rec.IsCherryPick {
				return
			}
			b.mu.Lock()
			defer b.mu.Unlock()
			r := b.cpTarget
			wasPriorSwap := b.priorSwapActive
			b.cpClaimedNewIP = "None"
			b.liveState[r] = "Running"
			b.liveIP[r] = b.cpDesiredIP
			b.liveSpec[r] = b.cpDesiredSpec
			state := map[string]any{
				"cpPhase":        "Completed",
				"cpClaimedNewIP": "None",
				"liveState":      cloneStrMap(b.liveState),
				"liveIP":         cloneStrMap(b.liveIP),
				"liveSpec":       cloneIntMap(b.liveSpec),
				"ipLock":         b.liveIPLocks(),
			}
			if wasPriorSwap {
				state["desiredIP"] = cloneStrMap(b.desiredIP)
				state["cpDeferredReleaseIP"] = "None"
				state["priorSwapActive"] = true
				state["priorSwapRegistered"] = b.priorSwapRegistered
			}
			b.record("ObserveCherryPickCutover", nil, state)
		},
		OnRollbackComplete: func(rec watchdog.PendingBatchRecord, rollbackRev, phase string) {
			if !rec.IsCherryPick {
				return
			}
			b.mu.Lock()
			defer b.mu.Unlock()
			if phase != "RollingBackRuntime" {
				return
			}
			b.nextRev++
			b.revMap[rollbackRev] = b.nextRev
			b.commitCount++
			r := b.cpTarget
			b.desiredPresent[r] = b.cpPrevPresent
			if b.cpPrevPresent {
				b.desiredIP[r] = b.cpPrevIP
				b.desiredSpec[r] = b.cpPrevSpec
			} else {
				b.desiredIP[r] = "None"
				b.desiredSpec[r] = 0
				if b.liveIP[r] != "None" {
					b.liveState[r] = "Deleting"
				}
			}
			state := map[string]any{
				"rev":            b.nextRev,
				"commitCount":    b.commitCount,
				"cpRollbackRev":  b.nextRev,
				"cpPhase":        "RollingBackRuntime",
				"cpClaimedNewIP": b.cpClaimedNewIP,
				"desiredPresent": cloneBoolMap(b.desiredPresent),
				"desiredIP":      cloneStrMap(b.desiredIP),
				"desiredSpec":    cloneIntMap(b.desiredSpec),
				"liveState":      cloneStrMap(b.liveState),
				"liveIP":         cloneStrMap(b.liveIP),
				"liveSpec":       cloneIntMap(b.liveSpec),
				"ipLock":         b.liveIPLocks(),
			}
			if b.priorSwapActive {
				state["priorSwapActive"] = true
				state["priorSwapRegistered"] = b.priorSwapRegistered
			}
			b.record("CherryPickWatchdogRevert", nil, state)
		},
		OnObserveCutover: func(rec watchdog.PendingBatchRecord, _ watchdog.BatchMember, phase string) {
			if !rec.IsCherryPick {
				return
			}
			b.mu.Lock()
			defer b.mu.Unlock()
			if phase != "Reverted" {
				return
			}
			r := b.cpTarget
			b.cpClaimedNewIP = "None"
			if b.cpPrevPresent {
				b.liveState[r] = "Running"
				b.liveIP[r] = b.cpPrevIP
				b.liveSpec[r] = b.cpPrevSpec
			} else {
				b.liveState[r] = "Deleted"
				b.liveIP[r] = "None"
				b.liveSpec[r] = 0
			}
			state := map[string]any{
				"cpPhase":        "RolledBack",
				"cpClaimedNewIP": "None",
				"desiredIP":      cloneStrMap(b.desiredIP),
				"liveState":      cloneStrMap(b.liveState),
				"liveIP":         cloneStrMap(b.liveIP),
				"liveSpec":       cloneIntMap(b.liveSpec),
				"ipLock":         b.liveIPLocks(),
			}
			if b.priorSwapActive {
				state["priorSwapActive"] = true
				state["priorSwapRegistered"] = b.priorSwapRegistered
			}
			b.record("ObserveRollbackCutoverOrStop", nil, state)
		},
	}
}

func (b *cpRPCTraceBridge) recordPostRollbackRestartRecover(targetStore *cache.Store) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.store = targetStore
	b.priorSwapActive = false
	b.priorSwapRegistered = false
	b.priorSwapOldIP = "None"
	b.record("PostSettleRestartRecover", nil, map[string]any{
		"crashUsed":           true,
		"cpPhase":             "RolledBack",
		"priorSwapActive":     false,
		"priorSwapRegistered": false,
		"priorSwapRes":        "None",
		"priorSwapOldIP":      "None",
		"priorSwapNewIP":      "None",
		"ipLock":              b.liveIPLocks(),
	})
}

func (b *cpRPCTraceBridge) recordPostSettleRestartRecover(targetStore *cache.Store) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.store = targetStore
	b.priorSwapActive = false
	b.priorSwapRegistered = false
	b.priorSwapOldIP = "None"
	b.record("PostSettleRestartRecover", nil, map[string]any{
		"crashUsed":           true,
		"cpPhase":             "Completed",
		"priorSwapActive":     false,
		"priorSwapRegistered": false,
		"priorSwapRes":        "None",
		"priorSwapOldIP":      "None",
		"priorSwapNewIP":      "None",
		"ipLock":              b.liveIPLocks(),
	})
}

func (b *cpRPCTraceBridge) recoverHooks(targetStore *cache.Store) watchdog.RuntimeBatchHooks {
	return watchdog.RuntimeBatchHooks{
		OnRecover: func(rec watchdog.PendingBatchRecord) {
			b.mu.Lock()
			defer b.mu.Unlock()
			b.store = targetStore
			b.lastBatchID = rec.BatchID
			if rec.Phase == "RollingBackRuntime" {
				return
			}
			b.record("PostCommitCrashRecover", nil, map[string]any{
				"cpPhase": "Reconciling",
				"ipLock":  b.liveIPLocks(),
			})
		},
		OnSettle: func(_ watchdog.PendingBatchRecord) {
			b.mu.Lock()
			defer b.mu.Unlock()
			r := b.cpTarget
			b.cpClaimedNewIP = "None"
			b.liveState[r] = "Running"
			b.liveIP[r] = b.cpDesiredIP
			b.liveSpec[r] = b.cpDesiredSpec
			b.record("ObserveCherryPickCutover", nil, map[string]any{
				"cpPhase":        "Completed",
				"cpClaimedNewIP": "None",
				"liveState":      cloneStrMap(b.liveState),
				"liveIP":         cloneStrMap(b.liveIP),
				"liveSpec":       cloneIntMap(b.liveSpec),
				"ipLock":         b.liveIPLocks(),
			})
		},
		OnRollbackComplete: func(_ watchdog.PendingBatchRecord, rollbackRev, phase string) {
			b.mu.Lock()
			defer b.mu.Unlock()
			if phase != "RollingBackRuntime" {
				return
			}
			b.nextRev++
			b.revMap[rollbackRev] = b.nextRev
			b.commitCount++
			r := b.cpTarget
			b.desiredPresent[r] = b.cpPrevPresent
			if b.cpPrevPresent {
				b.desiredIP[r] = b.cpPrevIP
				b.desiredSpec[r] = b.cpPrevSpec
			} else {
				b.desiredIP[r] = "None"
				b.desiredSpec[r] = 0
				if b.liveIP[r] != "None" {
					b.liveState[r] = "Deleting"
				}
			}
			b.record("CherryPickWatchdogRevert", nil, map[string]any{
				"rev":            b.nextRev,
				"commitCount":    b.commitCount,
				"cpRollbackRev":  b.nextRev,
				"cpPhase":        "RollingBackRuntime",
				"cpClaimedNewIP": b.cpClaimedNewIP,
				"desiredPresent": cloneBoolMap(b.desiredPresent),
				"desiredIP":      cloneStrMap(b.desiredIP),
				"desiredSpec":    cloneIntMap(b.desiredSpec),
				"liveState":      cloneStrMap(b.liveState),
				"liveIP":         cloneStrMap(b.liveIP),
				"liveSpec":       cloneIntMap(b.liveSpec),
				"ipLock":         b.liveIPLocks(),
			})
		},
		OnObserveCutover: func(_ watchdog.PendingBatchRecord, _ watchdog.BatchMember, phase string) {
			b.mu.Lock()
			defer b.mu.Unlock()
			if phase != "Reverted" {
				return
			}
			r := b.cpTarget
			b.cpClaimedNewIP = "None"
			if b.cpPrevPresent {
				b.liveState[r] = "Running"
				b.liveIP[r] = b.cpPrevIP
				b.liveSpec[r] = b.cpPrevSpec
			} else {
				b.liveState[r] = "Deleted"
				b.liveIP[r] = "None"
				b.liveSpec[r] = 0
			}
			b.record("ObserveRollbackCutoverOrStop", nil, map[string]any{
				"cpPhase":        "RolledBack",
				"cpClaimedNewIP": "None",
				"desiredIP":      cloneStrMap(b.desiredIP),
				"liveState":      cloneStrMap(b.liveState),
				"liveIP":         cloneStrMap(b.liveIP),
				"liveSpec":       cloneIntMap(b.liveSpec),
				"ipLock":         b.liveIPLocks(),
			})
		},
	}
}

func TestRealRPCCherryPickConformCrashRecovery(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	repoDir := filepath.Join(tmpDir, "state.git")
	tracePath := filepath.Join(tmpDir, "rpc_cherrypick_crash.ndjson")
	rec, err := trace.NewFileRecorder(tracePath)
	if err != nil {
		t.Fatalf("NewFileRecorder: %v", err)
	}
	t.Cleanup(func() { _ = rec.Close() })

	eng1, err := gitengine.OpenBare(repoDir, gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("OpenBare eng1: %v", err)
	}
	store1 := cache.NewStore(true)
	if err := store1.Seed(ctx, eng1); err != nil {
		t.Fatalf("Seed store1: %v", err)
	}
	seedHead, err := eng1.HeadRevision()
	if err != nil {
		t.Fatalf("HeadRevision: %v", err)
	}

	cpBridge := newCPRPCTraceBridge(t, rec, store1, seedHead)
	val1 := validator.NewValidator(store1, validator.StandaloneDryRunner{})
	bw1 := watchdog.NewBatchWatchdog(store1, eng1, val1, nil)
	syncer1 := k8s.NewClusterSyncer(nil, store1, "")
	syncer1.SetBatchObserver(bw1)

	srv1 := NewServerWithOptions(store1, eng1, val1, upgrade.NewManager(store1, eng1, nil), nil, ServerOptions{
		BatchWatchdog:      bw1,
		CherryPickObserver: cpBridge,
	})
	ts1 := httptest.NewServer(srv1.Handler())
	defer ts1.Close()

	txClient1 := arkv1connect.NewTransactionServiceClient(ts1.Client(), ts1.URL)
	actClient1 := arkv1connect.NewActivityServiceClient(ts1.Client(), ts1.URL)
	tmClient1 := arkv1connect.NewTimeMachineServiceClient(ts1.Client(), ts1.URL)

	c1, err := txClient1.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "Create vm-r1 at 10.20.1.71",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-cp-c1",
				Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-r1",
				Spec: makeStruct(t, map[string]any{
					"id": "vm-r1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
					"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.71"}},
				}),
			},
		},
	}))
	if err != nil {
		t.Fatalf("c1 create vm-r1: %v", err)
	}
	rev1 := c1.Msg.Receipt.Revision.Id
	syncer1.HandleVMUpsert(makeVMCR("prod-core", "vm-r1", "Running", 2))
	syncer1.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-cp-r1-c1", "Running", []string{"10.20.1.71"}))
	syncer1.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+rev1, "", true, false, "ReconciliationSucceeded"))
	cpBridge.recordLiveCreate(rev1, "vm-r1", "10.20.1.71", 1)

	c2, err := txClient1.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "Delete vm-r1",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-cp-d1",
				Action:      arkv1.OperationAction_OPERATION_ACTION_DELETE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-r1",
			},
		},
	}))
	if err != nil {
		t.Fatalf("c2 delete vm-r1: %v", err)
	}
	syncer1.HandleVMDelete(makeVMCR("prod-core", "vm-r1", "Stopped", 2))
	syncer1.HandleVMIDelete(makeVMIUnstructured("prod-core", "vm-r1", "vmi-cp-r1-c1", "Succeeded", nil))
	syncer1.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+c2.Msg.Receipt.Revision.Id, "", true, false, "ReconciliationSucceeded"))
	cpBridge.recordLiveDelete(c2.Msg.Receipt.Revision.Id, "vm-r1")

	c3, err := txClient1.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "Recreate vm-r1 at 10.20.1.72",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-cp-c3",
				Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-r1",
				Spec: makeStruct(t, map[string]any{
					"id": "vm-r1", "vcpu": 4, "memory_mib": 4096, "image_ref": "ubuntu:24.04",
					"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.72"}},
				}),
			},
		},
	}))
	if err != nil {
		t.Fatalf("c3 recreate vm-r1: %v", err)
	}
	syncer1.HandleVMUpsert(makeVMCR("prod-core", "vm-r1", "Running", 4))
	syncer1.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-cp-r1-c3", "Running", []string{"10.20.1.72"}))
	syncer1.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+c3.Msg.Receipt.Revision.Id, "", true, false, "ReconciliationSucceeded"))
	cpBridge.recordLiveCreate(c3.Msg.Receipt.Revision.Id, "vm-r1", "10.20.1.72", 2)

	snapResp, err := actClient1.GetRevisionSnapshot(ctx, connect.NewRequest(&arkv1.GetRevisionSnapshotRequest{
		TenantId:   "prod-core",
		RevisionId: rev1,
	}))
	if err != nil || snapResp.Msg.HeadRevisionId == "" {
		t.Fatalf("GetRevisionSnapshot = (%+v, %v)", snapResp, err)
	}

	simResp, err := tmClient1.SimulateCherryPickRestore(ctx, connect.NewRequest(&arkv1.SimulateCherryPickRestoreRequest{
		TenantId:         "prod-core",
		SourceRevisionId: rev1,
		ResourceKind:     "virtual-machine",
		TargetName:       "vm-r1",
	}))
	if err != nil || !simResp.Msg.Impact.GetSafeDryRunPassed() {
		t.Fatalf("SimulateCherryPickRestore = (%+v, %v)", simResp, err)
	}

	srv1.SetSimulateCrashBeforeWatchdog(true)
	cpResp, err := tmClient1.ExecuteCherryPickRestore(ctx, connect.NewRequest(&arkv1.ExecuteCherryPickRestoreRequest{
		TenantId:               "prod-core",
		SourceRevisionId:       rev1,
		ResourceKind:           "virtual-machine",
		TargetName:             "vm-r1",
		ExpectedHeadRevisionId: simResp.Msg.Impact.HeadRevisionId,
	}))
	if err != nil {
		t.Fatalf("ExecuteCherryPickRestore: %v", err)
	}
	cpRev := cpResp.Msg.Receipt.Revision.Id

	eng2, err := gitengine.OpenBare(repoDir, gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("OpenBare eng2: %v", err)
	}
	store2 := cache.NewStore(true)
	files2, err := eng2.CurrentTreeFiles()
	if err != nil {
		t.Fatalf("CurrentTreeFiles eng2: %v", err)
	}
	head2, err := eng2.HeadRevision()
	if err != nil {
		t.Fatalf("HeadRevision eng2: %v", err)
	}
	store2.SyncFromGitTree(files2, &arkv1.RevisionRef{Id: head2})
	val2 := validator.NewValidator(store2, validator.StandaloneDryRunner{})
	bw2 := watchdog.NewBatchWatchdog(store2, eng2, val2, nil)
	bw2.SetRuntimeHooks(cpBridge.recoverHooks(store2))
	syncer2 := k8s.NewClusterSyncer(nil, store2, "")
	syncer2.SetBatchObserver(bw2)

	recovered, err := bw2.RecoverPendingBatches(ctx)
	if err != nil || recovered != 1 {
		t.Fatalf("RecoverPendingBatches = (%d, %v), want (1, nil)", recovered, err)
	}
	if _, ok1 := store2.HasIP("10.20.1.71"); !ok1 {
		t.Fatal("expected restored IP 10.20.1.71 locked after recovery")
	}
	if _, ok2 := store2.HasIP("10.20.1.72"); !ok2 {
		t.Fatal("expected previous IP 10.20.1.72 dual-held until cutover settled")
	}

	syncer2.HandleVMUpsert(makeVMCR("prod-core", "vm-r1", "Running", 2))
	syncer2.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-cp-r1-restored", "Running", []string{"10.20.1.71"}))
	syncer2.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+cpRev, "", true, false, "ReconciliationSucceeded"))
	if owner, stillTaken := store2.HasIP("10.20.1.72"); stillTaken {
		t.Fatalf("expected 10.20.1.72 released after cherry-pick settle, held by %s", owner)
	}
	if owner, ok1 := store2.HasIP("10.20.1.71"); !ok1 || owner != "vm-r1" {
		t.Fatalf("expected 10.20.1.71 held by vm-r1, got (%q, %v)", owner, ok1)
	}
	apiGW, ok := store2.GetWorkload("prod-core", "api-gateway-01")
	if !ok || apiGW.Spec.Nics[0].IpAddress != "10.20.1.10" {
		t.Fatalf("expected unrelated api-gateway-01 untouched after cherry-pick, got %+v", apiGW)
	}

	_ = rec.Close()
	runServerEverystateConform(
		t,
		"../../../ark-planning/specs/tla/CherryPickRestore.cfg",
		"../../../ark-planning/specs/tla/CherryPickRestore.tla",
		tracePath,
	)
}

func TestRealRPCCherryPickConformDelayedRollbackCutover(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	repoDir := filepath.Join(tmpDir, "state.git")
	tracePath := filepath.Join(tmpDir, "rpc_cherrypick_delayed_rollback.ndjson")
	rec, err := trace.NewFileRecorder(tracePath)
	if err != nil {
		t.Fatalf("NewFileRecorder: %v", err)
	}
	t.Cleanup(func() { _ = rec.Close() })

	eng1, err := gitengine.OpenBare(repoDir, gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("OpenBare eng1: %v", err)
	}
	store1 := cache.NewStore(true)
	if err := store1.Seed(ctx, eng1); err != nil {
		t.Fatalf("Seed store1: %v", err)
	}
	seedHead, err := eng1.HeadRevision()
	if err != nil {
		t.Fatalf("HeadRevision: %v", err)
	}

	cpBridge := newCPRPCTraceBridge(t, rec, store1, seedHead)
	val1 := validator.NewValidator(store1, validator.StandaloneDryRunner{})
	bw1 := watchdog.NewBatchWatchdog(store1, eng1, val1, nil)
	syncer1 := k8s.NewClusterSyncer(nil, store1, "")
	syncer1.SetBatchObserver(bw1)

	srv1 := NewServerWithOptions(store1, eng1, val1, upgrade.NewManager(store1, eng1, nil), nil, ServerOptions{
		BatchWatchdog:      bw1,
		CherryPickObserver: cpBridge,
	})
	ts1 := httptest.NewServer(srv1.Handler())
	defer ts1.Close()

	txClient1 := arkv1connect.NewTransactionServiceClient(ts1.Client(), ts1.URL)
	actClient1 := arkv1connect.NewActivityServiceClient(ts1.Client(), ts1.URL)
	tmClient1 := arkv1connect.NewTimeMachineServiceClient(ts1.Client(), ts1.URL)

	c1, err := txClient1.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "Create vm-r1 at 10.20.1.71",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-dr-c1",
				Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-r1",
				Spec: makeStruct(t, map[string]any{
					"id": "vm-r1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
					"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.71"}},
				}),
			},
		},
	}))
	if err != nil {
		t.Fatalf("c1 create vm-r1: %v", err)
	}
	rev1 := c1.Msg.Receipt.Revision.Id
	syncer1.HandleVMUpsert(makeVMCR("prod-core", "vm-r1", "Running", 2))
	syncer1.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-dr-c1", "Running", []string{"10.20.1.71"}))
	syncer1.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+rev1, "", true, false, "ReconciliationSucceeded"))
	cpBridge.recordLiveCreate(rev1, "vm-r1", "10.20.1.71", 1)

	c2, err := txClient1.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "Delete vm-r1",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-dr-d1",
				Action:      arkv1.OperationAction_OPERATION_ACTION_DELETE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-r1",
			},
		},
	}))
	if err != nil {
		t.Fatalf("c2 delete vm-r1: %v", err)
	}
	syncer1.HandleVMDelete(makeVMCR("prod-core", "vm-r1", "Stopped", 2))
	syncer1.HandleVMIDelete(makeVMIUnstructured("prod-core", "vm-r1", "vmi-dr-c1", "Succeeded", nil))
	syncer1.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+c2.Msg.Receipt.Revision.Id, "", true, false, "ReconciliationSucceeded"))
	cpBridge.recordLiveDelete(c2.Msg.Receipt.Revision.Id, "vm-r1")

	c3, err := txClient1.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "Recreate vm-r1 at 10.20.1.72",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-dr-c3",
				Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-r1",
				Spec: makeStruct(t, map[string]any{
					"id": "vm-r1", "vcpu": 4, "memory_mib": 4096, "image_ref": "ubuntu:24.04",
					"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.72"}},
				}),
			},
		},
	}))
	if err != nil {
		t.Fatalf("c3 recreate vm-r1: %v", err)
	}
	rev3 := c3.Msg.Receipt.Revision.Id
	syncer1.HandleVMUpsert(makeVMCR("prod-core", "vm-r1", "Running", 4))
	syncer1.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-r1-c3", "Running", []string{"10.20.1.72"}))
	syncer1.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+rev3, "", true, false, "ReconciliationSucceeded"))
	cpBridge.recordLiveCreate(rev3, "vm-r1", "10.20.1.72", 2)

	snapResp, err := actClient1.GetRevisionSnapshot(ctx, connect.NewRequest(&arkv1.GetRevisionSnapshotRequest{
		TenantId:   "prod-core",
		RevisionId: rev1,
	}))
	if err != nil || snapResp.Msg.HeadRevisionId == "" {
		t.Fatalf("GetRevisionSnapshot = (%+v, %v)", snapResp, err)
	}
	simResp, err := tmClient1.SimulateCherryPickRestore(ctx, connect.NewRequest(&arkv1.SimulateCherryPickRestoreRequest{
		TenantId:         "prod-core",
		SourceRevisionId: rev1,
		ResourceKind:     "virtual-machine",
		TargetName:       "vm-r1",
	}))
	if err != nil || !simResp.Msg.Impact.GetSafeDryRunPassed() {
		t.Fatalf("SimulateCherryPickRestore = (%+v, %v)", simResp, err)
	}

	srv1.SetSimulateCrashBeforeWatchdog(true)
	cpResp, err := tmClient1.ExecuteCherryPickRestore(ctx, connect.NewRequest(&arkv1.ExecuteCherryPickRestoreRequest{
		TenantId:               "prod-core",
		SourceRevisionId:       rev1,
		ResourceKind:           "virtual-machine",
		TargetName:             "vm-r1",
		ExpectedHeadRevisionId: simResp.Msg.Impact.HeadRevisionId,
	}))
	if err != nil {
		t.Fatalf("ExecuteCherryPickRestore: %v", err)
	}
	cpRev := cpResp.Msg.Receipt.Revision.Id

	eng2, err := gitengine.OpenBare(repoDir, gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("OpenBare eng2: %v", err)
	}
	store2 := cache.NewStore(true)
	files2, err := eng2.CurrentTreeFiles()
	if err != nil {
		t.Fatalf("CurrentTreeFiles eng2: %v", err)
	}
	head2, err := eng2.HeadRevision()
	if err != nil {
		t.Fatalf("HeadRevision eng2: %v", err)
	}
	store2.SyncFromGitTree(files2, &arkv1.RevisionRef{Id: head2})
	val2 := validator.NewValidator(store2, validator.StandaloneDryRunner{})
	bw2 := watchdog.NewBatchWatchdog(store2, eng2, val2, nil)
	bw2.SetRuntimeHooks(cpBridge.recoverHooks(store2))
	syncer2 := k8s.NewClusterSyncer(nil, store2, "")
	syncer2.SetBatchObserver(bw2)

	recovered, err := bw2.RecoverPendingBatches(ctx)
	if err != nil || recovered != 1 {
		t.Fatalf("RecoverPendingBatches = (%d, %v), want (1, nil)", recovered, err)
	}
	cpBatchID := cpBridge.lastBatchID

	syncer2.HandleVMUpsert(makeVMCR("prod-core", "vm-r1", "Running", 4))
	syncer2.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-r1-c3", "Running", []string{"10.20.1.72"}))
	syncer2.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-r1-cp", "Running", []string{"10.20.1.71"}))
	if _, phase, ok := bw2.ActiveBatch(cpBatchID); !ok || phase != "Monitoring" {
		t.Fatalf("expected Monitoring during dual-UID VMI overlap, got (%q, %v)", phase, ok)
	}
	cpBridge.recordCandidateAttached("vm-r1", "10.20.1.71", 1)

	syncer2.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+rev3, "main@sha1:"+cpRev, false, true, "ApplyFailed"))
	if _, phase, ok := bw2.ActiveBatch(cpBatchID); !ok || phase != "RollingBackRuntime" {
		t.Fatalf("expected RollingBackRuntime while candidate VMI overlaps rollback, got (%q, %v)", phase, ok)
	}
	if _, ok1 := store2.HasIP("10.20.1.71"); !ok1 {
		t.Fatal("expected candidate IP 10.20.1.71 kept locked during RollingBackRuntime")
	}
	if _, ok2 := store2.HasIP("10.20.1.72"); !ok2 {
		t.Fatal("expected restored IP 10.20.1.72 kept locked during RollingBackRuntime")
	}

	syncer2.HandleVMIDelete(makeVMIUnstructured("prod-core", "vm-r1", "vmi-r1-cp", "Succeeded", nil))
	if _, phase, ok := bw2.ActiveBatch(cpBatchID); !ok || phase != "Reverted" {
		t.Fatalf("expected Reverted once candidate VMI deleted, got (%q, %v)", phase, ok)
	}
	if owner, stillTaken := store2.HasIP("10.20.1.71"); stillTaken {
		t.Fatalf("expected candidate IP 10.20.1.71 freed after rollback cutover, held by %s", owner)
	}
	if owner, ok2 := store2.HasIP("10.20.1.72"); !ok2 || owner != "vm-r1" {
		t.Fatalf("expected restored IP 10.20.1.72 retained by vm-r1, got (%q, %v)", owner, ok2)
	}
	headFiles, err := eng2.CurrentTreeFiles()
	if err != nil {
		t.Fatalf("CurrentTreeFiles after rollback: %v", err)
	}
	vmPath, _ := adapters.ManifestPath("prod-core", arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "vm-r1")
	parsed, err := adapters.ParseManifest(headFiles[vmPath])
	if err != nil {
		t.Fatalf("ParseManifest after rollback: %v", err)
	}
	if vcpu, _ := parsed.Spec["vcpu"].(int); vcpu != 4 {
		if fv, _ := parsed.Spec["vcpu"].(float64); int(fv) != 4 {
			t.Fatalf("expected vm-r1 Git manifest restored to vcpu=4, got %+v", parsed.Spec["vcpu"])
		}
	}

	_ = rec.Close()
	runServerEverystateConform(
		t,
		"../../../ark-planning/specs/tla/CherryPickRestore.cfg",
		"../../../ark-planning/specs/tla/CherryPickRestore.tla",
		tracePath,
	)
}

func TestRealRPCCherryPickConformRestartDuringRollingBackRuntime(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	repoDir := filepath.Join(tmpDir, "state.git")
	tracePath := filepath.Join(tmpDir, "rpc_cherrypick_restart_rolling_back.ndjson")
	rec, err := trace.NewFileRecorder(tracePath)
	if err != nil {
		t.Fatalf("NewFileRecorder: %v", err)
	}
	t.Cleanup(func() { _ = rec.Close() })

	eng1, err := gitengine.OpenBare(repoDir, gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("OpenBare eng1: %v", err)
	}
	store1 := cache.NewStore(true)
	if err := store1.Seed(ctx, eng1); err != nil {
		t.Fatalf("Seed store1: %v", err)
	}
	seedHead, err := eng1.HeadRevision()
	if err != nil {
		t.Fatalf("HeadRevision: %v", err)
	}

	cpBridge := newCPRPCTraceBridge(t, rec, store1, seedHead)
	val1 := validator.NewValidator(store1, validator.StandaloneDryRunner{})
	bw1 := watchdog.NewBatchWatchdog(store1, eng1, val1, nil)
	syncer1 := k8s.NewClusterSyncer(nil, store1, "")
	syncer1.SetBatchObserver(bw1)

	srv1 := NewServerWithOptions(store1, eng1, val1, upgrade.NewManager(store1, eng1, nil), nil, ServerOptions{
		BatchWatchdog:      bw1,
		CherryPickObserver: cpBridge,
	})
	ts1 := httptest.NewServer(srv1.Handler())
	defer ts1.Close()

	txClient1 := arkv1connect.NewTransactionServiceClient(ts1.Client(), ts1.URL)
	actClient1 := arkv1connect.NewActivityServiceClient(ts1.Client(), ts1.URL)
	tmClient1 := arkv1connect.NewTimeMachineServiceClient(ts1.Client(), ts1.URL)

	c1, err := txClient1.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "Create vm-r1 at 10.20.1.71",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-rrb-c1",
				Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-r1",
				Spec: makeStruct(t, map[string]any{
					"id": "vm-r1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
					"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.71"}},
				}),
			},
		},
	}))
	if err != nil {
		t.Fatalf("c1 create vm-r1: %v", err)
	}
	rev1 := c1.Msg.Receipt.Revision.Id
	syncer1.HandleVMUpsert(makeVMCR("prod-core", "vm-r1", "Running", 2))
	syncer1.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-rrb-c1", "Running", []string{"10.20.1.71"}))
	syncer1.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+rev1, "", true, false, "ReconciliationSucceeded"))
	cpBridge.recordLiveCreate(rev1, "vm-r1", "10.20.1.71", 1)

	c2, err := txClient1.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "Delete vm-r1",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-rrb-d1",
				Action:      arkv1.OperationAction_OPERATION_ACTION_DELETE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-r1",
			},
		},
	}))
	if err != nil {
		t.Fatalf("c2 delete vm-r1: %v", err)
	}
	syncer1.HandleVMDelete(makeVMCR("prod-core", "vm-r1", "Stopped", 2))
	syncer1.HandleVMIDelete(makeVMIUnstructured("prod-core", "vm-r1", "vmi-rrb-c1", "Succeeded", nil))
	syncer1.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+c2.Msg.Receipt.Revision.Id, "", true, false, "ReconciliationSucceeded"))
	cpBridge.recordLiveDelete(c2.Msg.Receipt.Revision.Id, "vm-r1")

	c3, err := txClient1.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "Recreate vm-r1 at 10.20.1.72",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-rrb-c3",
				Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-r1",
				Spec: makeStruct(t, map[string]any{
					"id": "vm-r1", "vcpu": 4, "memory_mib": 4096, "image_ref": "ubuntu:24.04",
					"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.72"}},
				}),
			},
		},
	}))
	if err != nil {
		t.Fatalf("c3 recreate vm-r1: %v", err)
	}
	rev3 := c3.Msg.Receipt.Revision.Id
	syncer1.HandleVMUpsert(makeVMCR("prod-core", "vm-r1", "Running", 4))
	syncer1.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-rrb-c3", "Running", []string{"10.20.1.72"}))
	syncer1.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+rev3, "", true, false, "ReconciliationSucceeded"))
	cpBridge.recordLiveCreate(rev3, "vm-r1", "10.20.1.72", 2)

	snapResp, err := actClient1.GetRevisionSnapshot(ctx, connect.NewRequest(&arkv1.GetRevisionSnapshotRequest{
		TenantId:   "prod-core",
		RevisionId: rev1,
	}))
	if err != nil || snapResp.Msg.HeadRevisionId == "" {
		t.Fatalf("GetRevisionSnapshot = (%+v, %v)", snapResp, err)
	}
	simResp, err := tmClient1.SimulateCherryPickRestore(ctx, connect.NewRequest(&arkv1.SimulateCherryPickRestoreRequest{
		TenantId:         "prod-core",
		SourceRevisionId: rev1,
		ResourceKind:     "virtual-machine",
		TargetName:       "vm-r1",
	}))
	if err != nil || !simResp.Msg.Impact.GetSafeDryRunPassed() {
		t.Fatalf("SimulateCherryPickRestore = (%+v, %v)", simResp, err)
	}

	srv1.SetSimulateCrashBeforeWatchdog(true)
	cpResp, err := tmClient1.ExecuteCherryPickRestore(ctx, connect.NewRequest(&arkv1.ExecuteCherryPickRestoreRequest{
		TenantId:               "prod-core",
		SourceRevisionId:       rev1,
		ResourceKind:           "virtual-machine",
		TargetName:             "vm-r1",
		ExpectedHeadRevisionId: simResp.Msg.Impact.HeadRevisionId,
	}))
	if err != nil {
		t.Fatalf("ExecuteCherryPickRestore: %v", err)
	}
	cpRev := cpResp.Msg.Receipt.Revision.Id

	eng2, err := gitengine.OpenBare(repoDir, gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("OpenBare eng2: %v", err)
	}
	store2 := cache.NewStore(true)
	files2, err := eng2.CurrentTreeFiles()
	if err != nil {
		t.Fatalf("CurrentTreeFiles eng2: %v", err)
	}
	head2, err := eng2.HeadRevision()
	if err != nil {
		t.Fatalf("HeadRevision eng2: %v", err)
	}
	store2.SyncFromGitTree(files2, &arkv1.RevisionRef{Id: head2})
	val2 := validator.NewValidator(store2, validator.StandaloneDryRunner{})
	bw2 := watchdog.NewBatchWatchdog(store2, eng2, val2, nil)
	bw2.SetRuntimeHooks(cpBridge.recoverHooks(store2))
	syncer2 := k8s.NewClusterSyncer(nil, store2, "")
	syncer2.SetBatchObserver(bw2)

	recovered, err := bw2.RecoverPendingBatches(ctx)
	if err != nil || recovered != 1 {
		t.Fatalf("RecoverPendingBatches #2 = (%d, %v), want (1, nil)", recovered, err)
	}
	cpBatchID := cpBridge.lastBatchID

	syncer2.HandleVMUpsert(makeVMCR("prod-core", "vm-r1", "Running", 4))
	syncer2.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-rrb-c3", "Running", []string{"10.20.1.72"}))
	syncer2.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-rrb-cp", "Running", []string{"10.20.1.71"}))
	cpBridge.recordCandidateAttached("vm-r1", "10.20.1.71", 1)

	syncer2.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+rev3, "main@sha1:"+cpRev, false, true, "ApplyFailed"))
	if _, phase, ok := bw2.ActiveBatch(cpBatchID); !ok || phase != "RollingBackRuntime" {
		t.Fatalf("expected RollingBackRuntime before restart, got (%q, %v)", phase, ok)
	}

	eng3, err := gitengine.OpenBare(repoDir, gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("OpenBare eng3: %v", err)
	}
	store3 := cache.NewStore(true)
	files3, err := eng3.CurrentTreeFiles()
	if err != nil {
		t.Fatalf("CurrentTreeFiles eng3: %v", err)
	}
	head3, err := eng3.HeadRevision()
	if err != nil {
		t.Fatalf("HeadRevision eng3: %v", err)
	}
	store3.SyncFromGitTree(files3, &arkv1.RevisionRef{Id: head3})
	val3 := validator.NewValidator(store3, validator.StandaloneDryRunner{})
	bw3 := watchdog.NewBatchWatchdog(store3, eng3, val3, nil)
	bw3.SetRuntimeHooks(cpBridge.recoverHooks(store3))
	syncer3 := k8s.NewClusterSyncer(nil, store3, "")
	syncer3.SetBatchObserver(bw3)

	recovered3, err := bw3.RecoverPendingBatches(ctx)
	if err != nil || recovered3 != 1 {
		t.Fatalf("RecoverPendingBatches #3 during RollingBackRuntime = (%d, %v), want (1, nil)", recovered3, err)
	}
	rec3, phase3, ok := bw3.ActiveBatch(cpBatchID)
	if !ok || phase3 != "RollingBackRuntime" || rec3.RollbackRevID == "" {
		t.Fatalf("expected recovered phase=RollingBackRuntime with RollbackRevID, got (%+v, %q, %v)", rec3, phase3, ok)
	}
	if _, ok1 := store3.HasIP("10.20.1.71"); !ok1 {
		t.Fatal("expected candidate IP 10.20.1.71 still locked after restart in RollingBackRuntime")
	}
	if _, ok2 := store3.HasIP("10.20.1.72"); !ok2 {
		t.Fatal("expected restored IP 10.20.1.72 locked after restart in RollingBackRuntime")
	}

	syncer3.HandleVMUpsert(makeVMCR("prod-core", "vm-r1", "Running", 4))
	syncer3.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-rrb-cp", "Running", []string{"10.20.1.71"}))
	syncer3.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-rrb-c3", "Running", []string{"10.20.1.72"}))
	if _, phaseSync, _ := bw3.ActiveBatch(cpBatchID); phaseSync != "RollingBackRuntime" {
		t.Fatalf("expected phase RollingBackRuntime while candidate VMI active after restart, got %q", phaseSync)
	}

	syncer3.HandleVMIDelete(makeVMIUnstructured("prod-core", "vm-r1", "vmi-rrb-cp", "Succeeded", nil))
	if _, phaseAfterDel, ok := bw3.ActiveBatch(cpBatchID); !ok || phaseAfterDel != "Reverted" {
		t.Fatalf("expected Reverted after post-restart candidate VMI delete, got (%q, %v)", phaseAfterDel, ok)
	}
	if owner, stillTaken := store3.HasIP("10.20.1.71"); stillTaken {
		t.Fatalf("expected candidate IP 10.20.1.71 freed after post-restart VMI delete, held by %s", owner)
	}
	if owner, ok2 := store3.HasIP("10.20.1.72"); !ok2 || owner != "vm-r1" {
		t.Fatalf("expected restored IP 10.20.1.72 retained by vm-r1, got (%q, %v)", owner, ok2)
	}
	unsettled, err := eng3.ListUnsettledPendingBatches()
	if err != nil || len(unsettled) != 0 {
		t.Fatalf("expected 0 unsettled batches after post-restart convergence, got (%d, %v)", len(unsettled), err)
	}

	_ = rec.Close()
	runServerEverystateConform(
		t,
		"../../../ark-planning/specs/tla/CherryPickRestore.cfg",
		"../../../ark-planning/specs/tla/CherryPickRestore.tla",
		tracePath,
	)
}

type blockingRollbackLease struct {
	inner         *gitengine.MutexLease
	mu            sync.Mutex
	armBlockNext  bool
	armFailErr    error
	acquireCalled chan struct{}
	unblockCh     chan struct{}
}

func newBlockingRollbackLease() *blockingRollbackLease {
	return &blockingRollbackLease{
		inner:         gitengine.NewMutexLease(),
		acquireCalled: make(chan struct{}),
		unblockCh:     make(chan struct{}),
	}
}

func (l *blockingRollbackLease) ArmBlockNext() {
	l.mu.Lock()
	l.armBlockNext = true
	l.armFailErr = nil
	l.mu.Unlock()
}

func (l *blockingRollbackLease) ArmBlockAndFailNext(err error) {
	l.mu.Lock()
	l.armBlockNext = true
	l.armFailErr = err
	l.mu.Unlock()
}

func (l *blockingRollbackLease) Acquire(ctx context.Context) error {
	l.mu.Lock()
	block := l.armBlockNext
	failErr := l.armFailErr
	if block {
		l.armBlockNext = false
		l.armFailErr = nil
	}
	l.mu.Unlock()
	if block {
		close(l.acquireCalled)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-l.unblockCh:
		}
		if failErr != nil {
			return failErr
		}
	}
	return l.inner.Acquire(ctx)
}

func (l *blockingRollbackLease) Release(ctx context.Context) error {
	return l.inner.Release(ctx)
}

func TestRealRPCStagedConformConcurrentRollbackEventsNoConflict(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	tracePath := filepath.Join(tmpDir, "rpc_staged_concurrent_rollback.ndjson")
	rec, err := trace.NewFileRecorder(tracePath)
	if err != nil {
		t.Fatalf("NewFileRecorder: %v", err)
	}
	t.Cleanup(func() { _ = rec.Close() })

	lease := newBlockingRollbackLease()
	eng, err := gitengine.OpenBare(filepath.Join(tmpDir, "state.git"), lease)
	if err != nil {
		t.Fatalf("OpenBare: %v", err)
	}
	store := cache.NewStore(true)
	if err := store.Seed(ctx, eng); err != nil {
		t.Fatalf("Seed: %v", err)
	}
	seedHead, err := eng.HeadRevision()
	if err != nil {
		t.Fatalf("HeadRevision: %v", err)
	}
	bridge := newStagedRPCTraceBridge(t, rec, store, seedHead)

	var conflictMu sync.Mutex
	var conflicts []string
	hooks := bridge.watchdogHooks()
	origConflict := hooks.OnRollbackConflict
	hooks.OnRollbackConflict = func(rec watchdog.PendingBatchRecord, reason string) {
		conflictMu.Lock()
		conflicts = append(conflicts, reason)
		conflictMu.Unlock()
		if origConflict != nil {
			origConflict(rec, reason)
		}
	}

	val := validator.NewValidator(store, validator.StandaloneDryRunner{})
	bw := watchdog.NewBatchWatchdog(store, eng, val, nil)
	bw.SetRuntimeHooks(hooks)
	syncer := k8s.NewClusterSyncer(nil, store, "")
	syncer.SetBatchObserver(bw)
	srv := NewServerWithOptions(store, eng, val, upgrade.NewManager(store, eng, nil), nil, ServerOptions{
		BatchWatchdog:  bw,
		StagedObserver: bridge,
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	txClient := arkv1connect.NewTransactionServiceClient(ts.Client(), ts.URL)
	ops := []*arkv1.TransactionOperation{
		{
			OperationId: "op-conc-c1",
			Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
			Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
			TenantId:    "prod-core",
			TargetName:  "vm-r1",
			Spec: makeStruct(t, map[string]any{
				"id": "vm-r1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
				"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.71"}},
			}),
		},
	}
	bridge.recordClientStageUserCart("tx1", ops)
	valReq := connect.NewRequest(&arkv1.ValidateTransactionRequest{
		Mode:       arkv1.TransactionMode_TRANSACTION_MODE_STAGED,
		Comment:    "Validate concurrent rollback batch",
		Operations: ops,
	})
	valReq.Header().Set("Authorization", "Bearer user:alice@ark.io")
	valResp, err := txClient.ValidateTransaction(ctx, valReq)
	if err != nil || !valResp.Msg.Valid {
		t.Fatalf("ValidateTransaction: (%+v, %v)", valResp, err)
	}
	bridge.recordClientValidateUserCart("tx1", valResp.Msg.HeadRevisionId)

	cReq := connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:                   arkv1.TransactionMode_TRANSACTION_MODE_STAGED,
		Comment:                "Commit concurrent rollback batch",
		Operations:             ops,
		ExpectedHeadRevisionId: valResp.Msg.HeadRevisionId,
	})
	cReq.Header().Set("Authorization", "Bearer user:alice@ark.io")
	cResp, err := txClient.CommitTransaction(ctx, cReq)
	if err != nil {
		t.Fatalf("CommitTransaction: %v", err)
	}
	cRev := cResp.Msg.Receipt.Revision.Id
	batchID := bridge.lastBatchID

	actsBefore, err := eng.ListActivities("prod-core", "", arkv1.ActionType_ACTION_TYPE_UNSPECIFIED, 20)
	if err != nil {
		t.Fatalf("ListActivities before rollback: %v", err)
	}

	lease.ArmBlockNext()
	doneA := make(chan struct{})
	go func() {
		defer close(doneA)
		syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("", "main@sha1:"+cRev, false, true, "ApplyFailed"))
	}()

	<-lease.acquireCalled

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		syncer.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-conc-1", "Failed", nil))
	}()
	go func() {
		defer wg.Done()
		syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("", "main@sha1:"+cRev, false, true, "ApplyFailed"))
	}()
	wg.Wait()

	if _, phase, ok := bw.ActiveBatch(batchID); !ok || phase != "Restoring" {
		t.Fatalf("expected Restoring while rollback lease held, got (%q, %v)", phase, ok)
	}

	close(lease.unblockCh)
	<-doneA

	conflictMu.Lock()
	if len(conflicts) != 0 {
		conflictMu.Unlock()
		t.Fatalf("unexpected rollback conflicts: %v", conflicts)
	}
	conflictMu.Unlock()

	batchRec, phase, ok := bw.ActiveBatch(batchID)
	if !ok || phase != "RollingBackRuntime" {
		t.Fatalf("expected RollingBackRuntime after lease release, got (%q, %v)", phase, ok)
	}
	rollbackRev := batchRec.RollbackRevID
	attempts, lastErr, hasRB := bw.RollbackStatus(batchID)
	if !hasRB || rollbackRev == "" || attempts != 0 || lastErr != "" {
		t.Fatalf("unexpected rollback status = (rev=%q, attempts=%d, err=%q, ok=%v)", rollbackRev, attempts, lastErr, hasRB)
	}
	headAfterRollback, err := eng.HeadRevision()
	if err != nil || headAfterRollback != rollbackRev {
		t.Fatalf("HeadRevision = (%q, %v), want %q", headAfterRollback, err, rollbackRev)
	}
	actsAfter, err := eng.ListActivities("prod-core", "", arkv1.ActionType_ACTION_TYPE_UNSPECIFIED, 20)
	if err != nil {
		t.Fatalf("ListActivities after rollback: %v", err)
	}
	if len(actsAfter) != len(actsBefore)+1 {
		t.Fatalf("expected single rollback commit (%d -> %d), got %d", len(actsBefore), len(actsBefore)+1, len(actsAfter))
	}

	syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+rollbackRev, "", true, false, "ReconciliationSucceeded"))
	syncer.HandleVMIDelete(makeVMIUnstructured("prod-core", "vm-r1", "vmi-conc-1", "Failed", nil))
	syncer.HandleVMDelete(makeVMCR("prod-core", "vm-r1", "Stopped", 2))

	if _, phase, ok := bw.ActiveBatch(batchID); !ok || phase != "Reverted" {
		t.Fatalf("expected Reverted after VMI exit and Flux rollback ready, got (%q, %v)", phase, ok)
	}
	if owner, taken := store.HasIP("10.20.1.71"); taken {
		t.Fatalf("expected IP 10.20.1.71 released, held by %s", owner)
	}
	unsettled, err := eng.ListUnsettledPendingBatches()
	if err != nil || len(unsettled) != 0 {
		t.Fatalf("ListUnsettledPendingBatches = (%d, %v), want (0, nil)", len(unsettled), err)
	}

	_ = rec.Close()
	runServerEverystateConform(
		t,
		"../../../ark-planning/specs/tla/StagedTransaction.cfg",
		"../../../ark-planning/specs/tla/StagedTransaction.tla",
		tracePath,
	)
}

func TestRealRPCStagedConformRollbackNeverCreatedTarget(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	tracePath := filepath.Join(tmpDir, "rpc_staged_never_created.ndjson")
	rec, err := trace.NewFileRecorder(tracePath)
	if err != nil {
		t.Fatalf("NewFileRecorder: %v", err)
	}
	t.Cleanup(func() { _ = rec.Close() })

	eng, err := gitengine.OpenBare(filepath.Join(tmpDir, "state.git"), gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("OpenBare: %v", err)
	}
	store := cache.NewStore(true)
	if err := store.Seed(ctx, eng); err != nil {
		t.Fatalf("Seed: %v", err)
	}
	seedHead, err := eng.HeadRevision()
	if err != nil {
		t.Fatalf("HeadRevision: %v", err)
	}
	bridge := newStagedRPCTraceBridge(t, rec, store, seedHead)

	val := validator.NewValidator(store, validator.StandaloneDryRunner{})
	bw := watchdog.NewBatchWatchdog(store, eng, val, nil)
	bw.SetRuntimeHooks(bridge.watchdogHooks())
	syncer := k8s.NewClusterSyncer(nil, store, "")
	syncer.SetBatchObserver(bw)
	srv := NewServerWithOptions(store, eng, val, upgrade.NewManager(store, eng, nil), nil, ServerOptions{
		BatchWatchdog:  bw,
		StagedObserver: bridge,
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	txClient := arkv1connect.NewTransactionServiceClient(ts.Client(), ts.URL)
	ops := []*arkv1.TransactionOperation{
		{
			OperationId: "op-never-c1",
			Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
			Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
			TenantId:    "prod-core",
			TargetName:  "vm-r1",
			Spec: makeStruct(t, map[string]any{
				"id": "vm-r1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
				"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.71"}},
			}),
		},
	}
	bridge.recordClientStageUserCart("tx1", ops)
	valReq := connect.NewRequest(&arkv1.ValidateTransactionRequest{
		Mode:       arkv1.TransactionMode_TRANSACTION_MODE_STAGED,
		Comment:    "Validate never-created create batch",
		Operations: ops,
	})
	valReq.Header().Set("Authorization", "Bearer user:alice@ark.io")
	valResp, err := txClient.ValidateTransaction(ctx, valReq)
	if err != nil || !valResp.Msg.Valid {
		t.Fatalf("ValidateTransaction: (%+v, %v)", valResp, err)
	}
	bridge.recordClientValidateUserCart("tx1", valResp.Msg.HeadRevisionId)

	cReq := connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:                   arkv1.TransactionMode_TRANSACTION_MODE_STAGED,
		Comment:                "Commit never-created create batch",
		Operations:             ops,
		ExpectedHeadRevisionId: valResp.Msg.HeadRevisionId,
	})
	cReq.Header().Set("Authorization", "Bearer user:alice@ark.io")
	cResp, err := txClient.CommitTransaction(ctx, cReq)
	if err != nil {
		t.Fatalf("CommitTransaction: %v", err)
	}
	cRev := cResp.Msg.Receipt.Revision.Id
	batchID := bridge.lastBatchID

	syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("", "main@sha1:"+cRev, false, true, "ApplyFailed"))
	batchRec, phase, ok := bw.ActiveBatch(batchID)
	if !ok || phase != "RollingBackRuntime" {
		t.Fatalf("expected RollingBackRuntime after fatal trigger, got (%q, %v)", phase, ok)
	}
	rollbackRev := batchRec.RollbackRevID
	if rollbackRev == "" {
		t.Fatal("expected rollback revision")
	}
	if owner, taken := store.HasIP("10.20.1.71"); !taken || owner != "vm-r1" {
		t.Fatalf("expected candidate IP 10.20.1.71 held before Flux Ready at rollbackRev, got (%q, %v)", owner, taken)
	}

	syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+rollbackRev, "", true, false, "ReconciliationSucceeded"))
	if owner, taken := store.HasIP("10.20.1.71"); !taken || owner != "vm-r1" {
		t.Fatalf("expected candidate IP 10.20.1.71 held before informer initial sync, got (%q, %v)", owner, taken)
	}

	syncer.HandleInitialSyncComplete(ctx)
	if _, phase, ok := bw.ActiveBatch(batchID); !ok || phase != "Reverted" {
		t.Fatalf("expected Reverted after Flux Ready and HandleInitialSyncComplete, got (%q, %v)", phase, ok)
	}
	if owner, taken := store.HasIP("10.20.1.71"); taken {
		t.Fatalf("expected candidate IP 10.20.1.71 freed after settle, held by %s", owner)
	}
	unsettled, err := eng.ListUnsettledPendingBatches()
	if err != nil || len(unsettled) != 0 {
		t.Fatalf("ListUnsettledPendingBatches = (%d, %v), want (0, nil)", len(unsettled), err)
	}

	_ = rec.Close()
	runServerEverystateConform(
		t,
		"../../../ark-planning/specs/tla/StagedTransaction.cfg",
		"../../../ark-planning/specs/tla/StagedTransaction.tla",
		tracePath,
	)
}

func TestRealRPCStagedConformRestartRollbackTargetDeletedOffline(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	repoDir := filepath.Join(tmpDir, "state.git")
	tracePath := filepath.Join(tmpDir, "rpc_staged_restart_offline_delete.ndjson")
	rec, err := trace.NewFileRecorder(tracePath)
	if err != nil {
		t.Fatalf("NewFileRecorder: %v", err)
	}
	t.Cleanup(func() { _ = rec.Close() })

	eng1, err := gitengine.OpenBare(repoDir, gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("OpenBare eng1: %v", err)
	}
	store1 := cache.NewStore(true)
	if err := store1.Seed(ctx, eng1); err != nil {
		t.Fatalf("Seed eng1: %v", err)
	}
	seedHead, err := eng1.HeadRevision()
	if err != nil {
		t.Fatalf("HeadRevision eng1: %v", err)
	}
	bridge := newStagedRPCTraceBridge(t, rec, store1, seedHead)

	val1 := validator.NewValidator(store1, validator.StandaloneDryRunner{})
	bw1 := watchdog.NewBatchWatchdog(store1, eng1, val1, nil)
	bw1.SetRuntimeHooks(bridge.watchdogHooks())
	syncer1 := k8s.NewClusterSyncer(nil, store1, "")
	syncer1.SetBatchObserver(bw1)
	srv1 := NewServerWithOptions(store1, eng1, val1, upgrade.NewManager(store1, eng1, nil), nil, ServerOptions{
		BatchWatchdog:  bw1,
		StagedObserver: bridge,
	})
	ts1 := httptest.NewServer(srv1.Handler())
	defer ts1.Close()

	txClient1 := arkv1connect.NewTransactionServiceClient(ts1.Client(), ts1.URL)
	ops := []*arkv1.TransactionOperation{
		{
			OperationId: "op-off-c1",
			Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
			Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
			TenantId:    "prod-core",
			TargetName:  "vm-r1",
			Spec: makeStruct(t, map[string]any{
				"id": "vm-r1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
				"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.71"}},
			}),
		},
	}
	bridge.recordClientStageUserCart("tx1", ops)
	valReq := connect.NewRequest(&arkv1.ValidateTransactionRequest{
		Mode:       arkv1.TransactionMode_TRANSACTION_MODE_STAGED,
		Comment:    "Validate create before offline rollback restart",
		Operations: ops,
	})
	valReq.Header().Set("Authorization", "Bearer user:alice@ark.io")
	valResp, err := txClient1.ValidateTransaction(ctx, valReq)
	if err != nil || !valResp.Msg.Valid {
		t.Fatalf("ValidateTransaction: (%+v, %v)", valResp, err)
	}
	bridge.recordClientValidateUserCart("tx1", valResp.Msg.HeadRevisionId)

	cReq := connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:                   arkv1.TransactionMode_TRANSACTION_MODE_STAGED,
		Comment:                "Commit create before offline rollback restart",
		Operations:             ops,
		ExpectedHeadRevisionId: valResp.Msg.HeadRevisionId,
	})
	cReq.Header().Set("Authorization", "Bearer user:alice@ark.io")
	cResp, err := txClient1.CommitTransaction(ctx, cReq)
	if err != nil {
		t.Fatalf("CommitTransaction: %v", err)
	}
	cRev := cResp.Msg.Receipt.Revision.Id
	batchID := bridge.lastBatchID

	syncer1.HandleVMUpsert(makeVMCR("prod-core", "vm-r1", "Running", 2))
	syncer1.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-off-1", "Running", []string{"10.20.1.71"}))
	syncer1.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("", "main@sha1:"+cRev, false, true, "ApplyFailed"))
	batchRec, phase, ok := bw1.ActiveBatch(batchID)
	if !ok || phase != "RollingBackRuntime" {
		t.Fatalf("expected RollingBackRuntime before restart, got (%q, %v)", phase, ok)
	}
	rollbackRev := batchRec.RollbackRevID
	if rollbackRev == "" {
		t.Fatal("expected rollback revision before restart")
	}

	eng2, err := gitengine.OpenBare(repoDir, gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("OpenBare eng2: %v", err)
	}
	store2 := cache.NewStore(true)
	files2, err := eng2.CurrentTreeFiles()
	if err != nil {
		t.Fatalf("CurrentTreeFiles eng2: %v", err)
	}
	head2, err := eng2.HeadRevision()
	if err != nil {
		t.Fatalf("HeadRevision eng2: %v", err)
	}
	store2.SyncFromGitTree(files2, &arkv1.RevisionRef{Id: head2})
	val2 := validator.NewValidator(store2, validator.StandaloneDryRunner{})
	bw2 := watchdog.NewBatchWatchdog(store2, eng2, val2, nil)
	bridge.mu.Lock()
	bridge.store = store2
	bridge.mu.Unlock()
	bw2.SetRuntimeHooks(bridge.watchdogHooks())
	syncer2 := k8s.NewClusterSyncer(nil, store2, "")
	syncer2.SetBatchObserver(bw2)

	recovered, err := bw2.RecoverPendingBatches(ctx)
	if err != nil || recovered != 1 {
		t.Fatalf("RecoverPendingBatches = (%d, %v), want (1, nil)", recovered, err)
	}
	if _, phase, ok := bw2.ActiveBatch(batchID); !ok || phase != "RollingBackRuntime" {
		t.Fatalf("expected RollingBackRuntime after restart recovery, got (%q, %v)", phase, ok)
	}
	if owner, taken := store2.HasIP("10.20.1.71"); !taken || owner != "vm-r1" {
		t.Fatalf("expected candidate IP 10.20.1.71 held before informer sync and Flux Ready, got (%q, %v)", owner, taken)
	}

	syncer2.HandleInitialSyncComplete(ctx)
	if _, phase, ok := bw2.ActiveBatch(batchID); !ok || phase != "RollingBackRuntime" {
		t.Fatalf("expected RollingBackRuntime before Flux Ready at rollbackRev, got (%q, %v)", phase, ok)
	}
	if owner, taken := store2.HasIP("10.20.1.71"); !taken || owner != "vm-r1" {
		t.Fatalf("expected candidate IP 10.20.1.71 held before Flux Ready at rollbackRev, got (%q, %v)", owner, taken)
	}

	syncer2.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+rollbackRev, "", true, false, "ReconciliationSucceeded"))
	if _, phase, ok := bw2.ActiveBatch(batchID); !ok || phase != "Reverted" {
		t.Fatalf("expected Reverted after informer sync and Flux rollback Ready, got (%q, %v)", phase, ok)
	}
	if owner, taken := store2.HasIP("10.20.1.71"); taken {
		t.Fatalf("expected candidate IP 10.20.1.71 freed after offline delete rollback settle, held by %s", owner)
	}
	unsettled, err := eng2.ListUnsettledPendingBatches()
	if err != nil || len(unsettled) != 0 {
		t.Fatalf("ListUnsettledPendingBatches = (%d, %v), want (0, nil)", len(unsettled), err)
	}

	_ = rec.Close()
	runServerEverystateConform(
		t,
		"../../../ark-planning/specs/tla/StagedTransaction.cfg",
		"../../../ark-planning/specs/tla/StagedTransaction.tla",
		tracePath,
	)
}

func TestRealRPCStagedConformCompetingCommitAndStaleHeadCleanup(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	tracePath := filepath.Join(tmpDir, "rpc_staged_competing_stale_head.ndjson")
	rec, err := trace.NewFileRecorder(tracePath)
	if err != nil {
		t.Fatalf("NewFileRecorder: %v", err)
	}
	t.Cleanup(func() { _ = rec.Close() })

	lease := newBlockingRollbackLease()
	eng, err := gitengine.OpenBare(filepath.Join(tmpDir, "state.git"), lease)
	if err != nil {
		t.Fatalf("OpenBare: %v", err)
	}
	store := cache.NewStore(true)
	if err := store.Seed(ctx, eng); err != nil {
		t.Fatalf("Seed: %v", err)
	}
	seedHead, err := eng.HeadRevision()
	if err != nil {
		t.Fatalf("HeadRevision: %v", err)
	}
	bridge := newStagedRPCTraceBridge(t, rec, store, seedHead)

	val := validator.NewValidator(store, validator.StandaloneDryRunner{})
	bw := watchdog.NewBatchWatchdog(store, eng, val, nil)
	bw.SetRuntimeHooks(bridge.watchdogHooks())
	syncer := k8s.NewClusterSyncer(nil, store, "")
	syncer.SetBatchObserver(bw)
	srv := NewServerWithOptions(store, eng, val, upgrade.NewManager(store, eng, nil), nil, ServerOptions{
		BatchWatchdog:  bw,
		StagedObserver: bridge,
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	txClient := arkv1connect.NewTransactionServiceClient(ts.Client(), ts.URL)

	lease.ArmBlockNext()
	tx1ErrCh := make(chan error, 1)
	go func() {
		req1 := connect.NewRequest(&arkv1.CommitTransactionRequest{
			Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
			Comment: "Immediate create vm-r1 paused before lease",
			Operations: []*arkv1.TransactionOperation{
				{
					OperationId: "op-stale-1",
					Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
					Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
					TenantId:    "prod-core",
					TargetName:  "vm-r1",
					Spec: makeStruct(t, map[string]any{
						"id": "vm-r1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
						"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.71"}},
					}),
				},
			},
		})
		req1.Header().Set("Authorization", "Bearer user:alice@ark.io")
		_, cErr := txClient.CommitTransaction(ctx, req1)
		tx1ErrCh <- cErr
	}()

	<-lease.acquireCalled

	req2 := connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "Competing create vm-r2",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-stale-2",
				Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-r2",
				Spec: makeStruct(t, map[string]any{
					"id": "vm-r2", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
					"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.72"}},
				}),
			},
		},
	})
	req2.Header().Set("Authorization", "Bearer user:alice@ark.io")
	tx2Resp, err := txClient.CommitTransaction(ctx, req2)
	if err != nil {
		t.Fatalf("competing tx2 CommitTransaction: %v", err)
	}
	tx2Rev := tx2Resp.Msg.Receipt.Revision.Id

	close(lease.unblockCh)
	tx1Err := <-tx1ErrCh
	if tx1Err == nil || connect.CodeOf(tx1Err) != connect.CodeAborted {
		t.Fatalf("expected tx1 CodeAborted on stale head, got %v", tx1Err)
	}
	if owner, taken := store.HasIP("10.20.1.71"); taken {
		t.Fatalf("expected stale-head tx1 IP 10.20.1.71 released, still held by %q", owner)
	}
	if owner, taken := store.HasIP("10.20.1.72"); !taken || owner != "vm-r2" {
		t.Fatalf("expected winner tx2 IP 10.20.1.72 preserved for vm-r2, got (%q, %v)", owner, taken)
	}

	syncer.HandleVMUpsert(makeVMCR("prod-core", "vm-r2", "Running", 2))
	syncer.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r2", "vmi-stale-2", "Running", []string{"10.20.1.72"}))
	syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+tx2Rev, "", true, false, "ReconciliationSucceeded"))

	_ = rec.Close()
	runServerEverystateConform(
		t,
		"../../../ark-planning/specs/tla/StagedTransaction.cfg",
		"../../../ark-planning/specs/tla/StagedTransaction.tla",
		tracePath,
	)
}

func TestRealRPCStagedConformOverlappingSameWorkloadLockConflict(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	tracePath := filepath.Join(tmpDir, "rpc_staged_overlap_lock_conflict.ndjson")
	rec, err := trace.NewFileRecorder(tracePath)
	if err != nil {
		t.Fatalf("NewFileRecorder: %v", err)
	}
	t.Cleanup(func() { _ = rec.Close() })

	lease := newBlockingRollbackLease()
	eng, err := gitengine.OpenBare(filepath.Join(tmpDir, "state.git"), lease)
	if err != nil {
		t.Fatalf("OpenBare: %v", err)
	}
	store := cache.NewStore(true)
	if err := store.Seed(ctx, eng); err != nil {
		t.Fatalf("Seed: %v", err)
	}
	seedHead, err := eng.HeadRevision()
	if err != nil {
		t.Fatalf("HeadRevision: %v", err)
	}
	bridge := newStagedRPCTraceBridge(t, rec, store, seedHead)

	val := validator.NewValidator(store, validator.StandaloneDryRunner{})
	bw := watchdog.NewBatchWatchdog(store, eng, val, nil)
	bw.SetRuntimeHooks(bridge.watchdogHooks())
	syncer := k8s.NewClusterSyncer(nil, store, "")
	syncer.SetBatchObserver(bw)
	srv := NewServerWithOptions(store, eng, val, upgrade.NewManager(store, eng, nil), nil, ServerOptions{
		BatchWatchdog:  bw,
		StagedObserver: bridge,
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	txClient := arkv1connect.NewTransactionServiceClient(ts.Client(), ts.URL)

	lease.ArmBlockNext()
	type tx1Out struct {
		rev string
		err error
	}
	tx1Ch := make(chan tx1Out, 1)
	go func() {
		req1 := connect.NewRequest(&arkv1.CommitTransactionRequest{
			Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
			Comment: "Overlap create vm-r1 paused before lease",
			Operations: []*arkv1.TransactionOperation{
				{
					OperationId: "op-ovl-1",
					Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
					Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
					TenantId:    "prod-core",
					TargetName:  "vm-r1",
					Spec: makeStruct(t, map[string]any{
						"id": "vm-r1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
						"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.71"}},
					}),
				},
			},
		})
		req1.Header().Set("Authorization", "Bearer user:alice@ark.io")
		resp, cErr := txClient.CommitTransaction(ctx, req1)
		rev := ""
		if resp != nil && resp.Msg.Receipt != nil && resp.Msg.Receipt.Revision != nil {
			rev = resp.Msg.Receipt.Revision.Id
		}
		tx1Ch <- tx1Out{rev: rev, err: cErr}
	}()

	<-lease.acquireCalled

	req2 := connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "Overlapping duplicate create vm-r1",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-ovl-2",
				Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-r1",
				Spec: makeStruct(t, map[string]any{
					"id": "vm-r1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
					"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.71"}},
				}),
			},
		},
	})
	req2.Header().Set("Authorization", "Bearer user:alice@ark.io")
	_, tx2Err := txClient.CommitTransaction(ctx, req2)
	if tx2Err == nil || connect.CodeOf(tx2Err) != connect.CodeAlreadyExists {
		t.Fatalf("expected overlapping tx2 CodeAlreadyExists, got %v", tx2Err)
	}
	if owner, taken := store.HasIP("10.20.1.71"); !taken || owner != "vm-r1" {
		t.Fatalf("expected 10.20.1.71 still held by vm-r1 after tx2 lock conflict, got (%q, %v)", owner, taken)
	}

	close(lease.unblockCh)
	res1 := <-tx1Ch
	if res1.err != nil {
		t.Fatalf("tx1 CommitTransaction: %v", res1.err)
	}

	syncer.HandleVMUpsert(makeVMCR("prod-core", "vm-r1", "Running", 2))
	syncer.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-ovl-1", "Running", []string{"10.20.1.71"}))
	syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+res1.rev, "", true, false, "ReconciliationSucceeded"))

	if owner, taken := store.HasIP("10.20.1.71"); !taken || owner != "vm-r1" {
		t.Fatalf("expected 10.20.1.71 still held by vm-r1 after settle, got (%q, %v)", owner, taken)
	}

	_ = rec.Close()
	runServerEverystateConform(
		t,
		"../../../ark-planning/specs/tla/StagedTransaction.cfg",
		"../../../ark-planning/specs/tla/StagedTransaction.tla",
		tracePath,
	)
}

func TestRealRPCCherryPickConformOverlappingRestoreConflictPreservesWinnerIP(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	tracePath := filepath.Join(tmpDir, "rpc_cherrypick_overlap_conflict.ndjson")
	rec, err := trace.NewFileRecorder(tracePath)
	if err != nil {
		t.Fatalf("NewFileRecorder: %v", err)
	}
	t.Cleanup(func() { _ = rec.Close() })

	lease := newBlockingRollbackLease()
	eng, err := gitengine.OpenBare(filepath.Join(tmpDir, "state.git"), lease)
	if err != nil {
		t.Fatalf("OpenBare: %v", err)
	}
	store := cache.NewStore(true)
	if err := store.Seed(ctx, eng); err != nil {
		t.Fatalf("Seed: %v", err)
	}
	seedHead, err := eng.HeadRevision()
	if err != nil {
		t.Fatalf("HeadRevision: %v", err)
	}

	cpBridge := newCPRPCTraceBridge(t, rec, store, seedHead)
	val := validator.NewValidator(store, validator.StandaloneDryRunner{})
	bw := watchdog.NewBatchWatchdog(store, eng, val, nil)
	syncer := k8s.NewClusterSyncer(nil, store, "")
	syncer.SetBatchObserver(bw)

	srv := NewServerWithOptions(store, eng, val, upgrade.NewManager(store, eng, nil), nil, ServerOptions{
		BatchWatchdog:      bw,
		CherryPickObserver: cpBridge,
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	txClient := arkv1connect.NewTransactionServiceClient(ts.Client(), ts.URL)
	actClient := arkv1connect.NewActivityServiceClient(ts.Client(), ts.URL)
	tmClient := arkv1connect.NewTimeMachineServiceClient(ts.Client(), ts.URL)

	c1, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "Create vm-r1 at 10.20.1.71",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-cpov-c1",
				Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-r1",
				Spec: makeStruct(t, map[string]any{
					"id": "vm-r1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
					"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.71"}},
				}),
			},
		},
	}))
	if err != nil {
		t.Fatalf("c1 create vm-r1: %v", err)
	}
	rev1 := c1.Msg.Receipt.Revision.Id
	syncer.HandleVMUpsert(makeVMCR("prod-core", "vm-r1", "Running", 2))
	syncer.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-cpov-c1", "Running", []string{"10.20.1.71"}))
	syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+rev1, "", true, false, "ReconciliationSucceeded"))
	cpBridge.recordLiveCreate(rev1, "vm-r1", "10.20.1.71", 1)

	c2, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "Delete vm-r1",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-cpov-d1",
				Action:      arkv1.OperationAction_OPERATION_ACTION_DELETE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-r1",
			},
		},
	}))
	if err != nil {
		t.Fatalf("c2 delete vm-r1: %v", err)
	}
	syncer.HandleVMDelete(makeVMCR("prod-core", "vm-r1", "Stopped", 2))
	syncer.HandleVMIDelete(makeVMIUnstructured("prod-core", "vm-r1", "vmi-cpov-c1", "Succeeded", nil))
	syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+c2.Msg.Receipt.Revision.Id, "", true, false, "ReconciliationSucceeded"))
	cpBridge.recordLiveDelete(c2.Msg.Receipt.Revision.Id, "vm-r1")

	c3, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "Recreate vm-r1 at 10.20.1.72",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-cpov-c3",
				Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-r1",
				Spec: makeStruct(t, map[string]any{
					"id": "vm-r1", "vcpu": 4, "memory_mib": 4096, "image_ref": "ubuntu:24.04",
					"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.72"}},
				}),
			},
		},
	}))
	if err != nil {
		t.Fatalf("c3 recreate vm-r1: %v", err)
	}
	rev3 := c3.Msg.Receipt.Revision.Id
	syncer.HandleVMUpsert(makeVMCR("prod-core", "vm-r1", "Running", 4))
	syncer.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-cpov-c3", "Running", []string{"10.20.1.72"}))
	syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+rev3, "", true, false, "ReconciliationSucceeded"))
	cpBridge.recordLiveCreate(rev3, "vm-r1", "10.20.1.72", 2)

	snapResp, err := actClient.GetRevisionSnapshot(ctx, connect.NewRequest(&arkv1.GetRevisionSnapshotRequest{
		TenantId:   "prod-core",
		RevisionId: rev1,
	}))
	if err != nil || snapResp.Msg.HeadRevisionId == "" {
		t.Fatalf("GetRevisionSnapshot = (%+v, %v)", snapResp, err)
	}
	simResp, err := tmClient.SimulateCherryPickRestore(ctx, connect.NewRequest(&arkv1.SimulateCherryPickRestoreRequest{
		TenantId:         "prod-core",
		SourceRevisionId: rev1,
		ResourceKind:     "virtual-machine",
		TargetName:       "vm-r1",
	}))
	if err != nil || !simResp.Msg.Impact.GetSafeDryRunPassed() {
		t.Fatalf("SimulateCherryPickRestore = (%+v, %v)", simResp, err)
	}

	bw.SetRuntimeHooks(cpBridge.liveHooks(store))

	lease.ArmBlockNext()
	type cpOut struct {
		rev string
		err error
	}
	cp1Ch := make(chan cpOut, 1)
	go func() {
		resp, cErr := tmClient.ExecuteCherryPickRestore(ctx, connect.NewRequest(&arkv1.ExecuteCherryPickRestoreRequest{
			TenantId:               "prod-core",
			SourceRevisionId:       rev1,
			ResourceKind:           "virtual-machine",
			TargetName:             "vm-r1",
			ExpectedHeadRevisionId: simResp.Msg.Impact.HeadRevisionId,
		}))
		rev := ""
		if resp != nil && resp.Msg.Receipt != nil && resp.Msg.Receipt.Revision != nil {
			rev = resp.Msg.Receipt.Revision.Id
		}
		cp1Ch <- cpOut{rev: rev, err: cErr}
	}()

	<-lease.acquireCalled

	if _, err := tmClient.ExecuteCherryPickRestore(ctx, connect.NewRequest(&arkv1.ExecuteCherryPickRestoreRequest{
		TenantId:               "prod-core",
		SourceRevisionId:       rev1,
		ResourceKind:           "virtual-machine",
		TargetName:             "vm-r1",
		ExpectedHeadRevisionId: simResp.Msg.Impact.HeadRevisionId,
	})); err == nil || connect.CodeOf(err) != connect.CodeAlreadyExists {
		t.Fatalf("expected overlapping CP2 CodeAlreadyExists, got %v", err)
	}
	if owner, taken := store.HasIP("10.20.1.71"); !taken || owner != "vm-r1" {
		t.Fatalf("expected 10.20.1.71 still reserved for vm-r1 after CP2 conflict, got (%q, %v)", owner, taken)
	}

	rivalReq := connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "Rival claiming 10.20.1.71 during CP1",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-cpov-rival",
				Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-r2",
				Spec: makeStruct(t, map[string]any{
					"id": "vm-r2", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
					"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.71"}},
				}),
			},
		},
	})
	rivalReq.Header().Set("Authorization", "Bearer user:alice@ark.io")
	if _, err := txClient.CommitTransaction(ctx, rivalReq); err == nil || connect.CodeOf(err) != connect.CodeAlreadyExists {
		t.Fatalf("expected rival CodeAlreadyExists during CP1, got %v", err)
	}
	if owner, taken := store.HasIP("10.20.1.71"); !taken || owner != "vm-r1" {
		t.Fatalf("expected 10.20.1.71 still reserved for vm-r1 after rival conflict, got (%q, %v)", owner, taken)
	}

	close(lease.unblockCh)
	cpRes := <-cp1Ch
	if cpRes.err != nil {
		t.Fatalf("CP1 ExecuteCherryPickRestore: %v", cpRes.err)
	}

	syncer.HandleVMUpsert(makeVMCR("prod-core", "vm-r1", "Running", 2))
	syncer.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-cpov-restored", "Running", []string{"10.20.1.71"}))
	syncer.HandleVMIDelete(makeVMIUnstructured("prod-core", "vm-r1", "vmi-cpov-c3", "Succeeded", nil))
	syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+cpRes.rev, "", true, false, "ReconciliationSucceeded"))

	if owner, taken := store.HasIP("10.20.1.71"); !taken || owner != "vm-r1" {
		t.Fatalf("expected 10.20.1.71 locked to vm-r1 after cutover, got (%q, %v)", owner, taken)
	}
	if owner, stillTaken := store.HasIP("10.20.1.72"); stillTaken {
		t.Fatalf("expected old IP 10.20.1.72 released after cutover, still held by %q", owner)
	}

	_ = rec.Close()
	runServerEverystateConform(
		t,
		"../../../ark-planning/specs/tla/CherryPickRestore.cfg",
		"../../../ark-planning/specs/tla/CherryPickRestore.tla",
		tracePath,
	)
}

func TestRealRPCStagedConformPriorPodDeleteDuringHandoff(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	tracePath := filepath.Join(tmpDir, "rpc_staged_handoff_delete.ndjson")
	rec, err := trace.NewFileRecorder(tracePath)
	if err != nil {
		t.Fatalf("NewFileRecorder: %v", err)
	}
	t.Cleanup(func() { _ = rec.Close() })

	eng, err := gitengine.OpenBare(filepath.Join(tmpDir, "state.git"), gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("OpenBare: %v", err)
	}
	store := cache.NewStore(true)
	if err := store.Seed(ctx, eng); err != nil {
		t.Fatalf("Seed: %v", err)
	}
	seedHead, err := eng.HeadRevision()
	if err != nil {
		t.Fatalf("HeadRevision: %v", err)
	}
	bridge := newStagedRPCTraceBridge(t, rec, store, seedHead)

	val := validator.NewValidator(store, validator.StandaloneDryRunner{})
	bw := watchdog.NewBatchWatchdog(store, eng, val, nil)
	bw.SetRuntimeHooks(bridge.watchdogHooks())
	syncer := k8s.NewClusterSyncer(nil, store, "")
	syncer.SetBatchObserver(bw)
	srv := NewServerWithOptions(store, eng, val, upgrade.NewManager(store, eng, nil), nil, ServerOptions{
		BatchWatchdog:  bw,
		StagedObserver: bridge,
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	txClient := arkv1connect.NewTransactionServiceClient(ts.Client(), ts.URL)

	c1, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "Create vm-r1 at 10.20.1.71",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-hd-c1",
				Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-r1",
				Spec: makeStruct(t, map[string]any{
					"id": "vm-r1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
					"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.71"}},
				}),
			},
		},
	}))
	if err != nil {
		t.Fatalf("c1 create vm-r1: %v", err)
	}
	rev1 := c1.Msg.Receipt.Revision.Id
	syncer.HandleVMUpsert(makeVMCR("prod-core", "vm-r1", "Running", 2))
	syncer.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-hd-1", "Running", []string{"10.20.1.71"}))
	syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+rev1, "", true, false, "ReconciliationSucceeded"))

	var handoffFailure string
	bridge.setOnCommitHandoff(func(batchID string) {
		bridge.setOnCommitHandoff(nil)
		if _, _, active := bw.ActiveBatch(batchID); active {
			handoffFailure = "expected batch unregistered during CommittedUnwatched handoff window"
			return
		}
		syncer.HandleVMDelete(makeVMCR("prod-core", "vm-r1", "Stopped", 2))
		syncer.HandleVMIDelete(makeVMIUnstructured("prod-core", "vm-r1", "vmi-hd-1", "Succeeded", nil))
		store.ReleaseUnprotectedWorkloadIPs("vm-r1", "vm-r1", bw.IsIPHeldByActiveBatch)
		if o, ok := store.HasIP("10.20.1.72"); !ok || o != "vm-r1" {
			handoffFailure = "expected replacement IP 10.20.1.72 protected during handoff delete"
			return
		}
		if o, ok := store.HasIP("10.20.1.71"); !ok || o != "vm-r1" {
			handoffFailure = "expected prior IP 10.20.1.71 protected during handoff delete"
			return
		}
		bridge.recordPriorPodDeleteDuringHandoff(batchID, "vm-r1")

		bridge.setSuppressEvents(true)
		rivalReq := connect.NewRequest(&arkv1.CommitTransactionRequest{
			Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
			Comment: "Competing claim on 10.20.1.72 during handoff",
			Operations: []*arkv1.TransactionOperation{
				{
					OperationId: "op-hd-rival",
					Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
					Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
					TenantId:    "prod-core",
					TargetName:  "vm-r2",
					Spec: makeStruct(t, map[string]any{
						"id": "vm-r2", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
						"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.72"}},
					}),
				},
			},
		})
		rivalReq.Header().Set("Authorization", "Bearer user:alice@ark.io")
		_, rErr := txClient.CommitTransaction(ctx, rivalReq)
		bridge.setSuppressEvents(false)
		if rErr == nil || connect.CodeOf(rErr) != connect.CodeAlreadyExists {
			handoffFailure = "expected competing CommitTransaction CodeAlreadyExists during handoff"
			return
		}
		bridge.recordCompetingIPClaimDuringHandoff(batchID, "vm-r2", "10.20.1.72")
	})

	uReq := connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "Update vm-r1 to 10.20.1.72",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-hd-u1",
				Action:      arkv1.OperationAction_OPERATION_ACTION_UPDATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-r1",
				Spec: makeStruct(t, map[string]any{
					"id": "vm-r1", "vcpu": 4, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
					"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.72"}},
				}),
			},
		},
	})
	uReq.Header().Set("Authorization", "Bearer user:alice@ark.io")
	uResp, err := txClient.CommitTransaction(ctx, uReq)
	if err != nil {
		t.Fatalf("uReq CommitTransaction: %v", err)
	}
	if handoffFailure != "" {
		t.Fatal(handoffFailure)
	}
	rev2 := uResp.Msg.Receipt.Revision.Id
	syncer.HandleVMUpsert(makeVMCR("prod-core", "vm-r1", "Running", 4))
	syncer.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-hd-2", "Running", []string{"10.20.1.72"}))
	syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+rev2, "", true, false, "ReconciliationSucceeded"))

	if _, taken := store.HasIP("10.20.1.71"); taken {
		t.Fatal("expected prior IP 10.20.1.71 released after settle")
	}
	if owner, taken := store.HasIP("10.20.1.72"); !taken || owner != "vm-r1" {
		t.Fatalf("expected 10.20.1.72 held by vm-r1 after settle, got (%q, %v)", owner, taken)
	}

	_ = rec.Close()
	runServerEverystateConform(
		t,
		"../../../ark-planning/specs/tla/StagedTransaction.cfg",
		"../../../ark-planning/specs/tla/StagedTransaction.tla",
		tracePath,
	)
}

func TestRealRPCStagedConformPriorSettleWhileOverlappingRequestAborts(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	tracePath := filepath.Join(tmpDir, "rpc_staged_deferred_release.ndjson")
	rec, err := trace.NewFileRecorder(tracePath)
	if err != nil {
		t.Fatalf("NewFileRecorder: %v", err)
	}
	t.Cleanup(func() { _ = rec.Close() })

	lease := newBlockingRollbackLease()
	eng, err := gitengine.OpenBare(filepath.Join(tmpDir, "state.git"), lease)
	if err != nil {
		t.Fatalf("OpenBare: %v", err)
	}
	store := cache.NewStore(true)
	if err := store.Seed(ctx, eng); err != nil {
		t.Fatalf("Seed: %v", err)
	}
	seedHead, err := eng.HeadRevision()
	if err != nil {
		t.Fatalf("HeadRevision: %v", err)
	}
	bridge := newStagedRPCTraceBridge(t, rec, store, seedHead)

	val := validator.NewValidator(store, validator.StandaloneDryRunner{})
	bw := watchdog.NewBatchWatchdog(store, eng, val, nil)
	bw.SetRuntimeHooks(bridge.watchdogHooks())
	syncer := k8s.NewClusterSyncer(nil, store, "")
	syncer.SetBatchObserver(bw)
	srv := NewServerWithOptions(store, eng, val, upgrade.NewManager(store, eng, nil), nil, ServerOptions{
		BatchWatchdog:  bw,
		StagedObserver: bridge,
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	txClient := arkv1connect.NewTransactionServiceClient(ts.Client(), ts.URL)

	c1Req := connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "Create vm-r1 at 10.20.1.71",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-sc-c1",
				Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-r1",
				Spec: makeStruct(t, map[string]any{
					"id": "vm-r1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
					"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.71"}},
				}),
			},
		},
	})
	c1Req.Header().Set("Authorization", "Bearer user:alice@ark.io")
	c1Resp, err := txClient.CommitTransaction(ctx, c1Req)
	if err != nil {
		t.Fatalf("c1 CommitTransaction: %v", err)
	}
	rev1 := c1Resp.Msg.Receipt.Revision.Id
	syncer.HandleVMUpsert(makeVMCR("prod-core", "vm-r1", "Running", 2))
	syncer.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-sc-1", "Running", []string{"10.20.1.71"}))
	syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+rev1, "", true, false, "ReconciliationSucceeded"))

	swapReq := connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "Update vm-r1 to 10.20.1.72",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-sc-swap",
				Action:      arkv1.OperationAction_OPERATION_ACTION_UPDATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-r1",
				Spec: makeStruct(t, map[string]any{
					"id": "vm-r1", "vcpu": 4, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
					"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.72"}},
				}),
			},
		},
	})
	swapReq.Header().Set("Authorization", "Bearer user:alice@ark.io")
	swapResp, err := txClient.CommitTransaction(ctx, swapReq)
	if err != nil {
		t.Fatalf("swap CommitTransaction: %v", err)
	}
	rev2 := swapResp.Msg.Receipt.Revision.Id

	bridge.mu.Lock()
	swapBatchID := bridge.lastBatchID
	bridge.mu.Unlock()

	syncer.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-sc-2", "Running", []string{"10.20.1.72"}))
	syncer.HandleVMIDelete(makeVMIUnstructured("prod-core", "vm-r1", "vmi-sc-1", "Succeeded", nil))

	bridge.setSuppressEvents(true)
	lease.ArmBlockAndFailNext(errors.New("simulated git lease outage"))
	req2ErrCh := make(chan error, 1)
	go func() {
		ovlReq := connect.NewRequest(&arkv1.CommitTransactionRequest{
			Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
			Comment: "Overlapping update back to 10.20.1.71",
			Operations: []*arkv1.TransactionOperation{
				{
					OperationId: "op-sc-ovl",
					Action:      arkv1.OperationAction_OPERATION_ACTION_UPDATE,
					Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
					TenantId:    "prod-core",
					TargetName:  "vm-r1",
					Spec: makeStruct(t, map[string]any{
						"id": "vm-r1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
						"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.71"}},
					}),
				},
			},
		})
		ovlReq.Header().Set("Authorization", "Bearer user:alice@ark.io")
		_, rErr := txClient.CommitTransaction(ctx, ovlReq)
		req2ErrCh <- rErr
	}()

	<-lease.acquireCalled
	bridge.setSuppressEvents(false)
	bridge.recordAcquireOverlappingPriorIPHold(swapBatchID, "vm-r1", "10.20.1.71")

	syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+rev2, "", true, false, "ReconciliationSucceeded"))
	if owner, taken := store.HasIP("10.20.1.71"); !taken || owner != "vm-r1" {
		t.Fatalf("expected retired IP 10.20.1.71 still protected while overlap holds, got (%q, %v)", owner, taken)
	}

	bridge.setSuppressEvents(true)
	close(lease.unblockCh)
	if rErr := <-req2ErrCh; rErr == nil || connect.CodeOf(rErr) != connect.CodeInternal {
		t.Fatalf("expected overlapping lease abort CodeInternal, got %v", rErr)
	}
	bridge.setSuppressEvents(false)

	if owner, taken := store.HasIP("10.20.1.71"); taken {
		t.Fatalf("expected deferred retired IP 10.20.1.71 released after overlap abort, held by %q", owner)
	}
	if owner, taken := store.HasIP("10.20.1.72"); !taken || owner != "vm-r1" {
		t.Fatalf("expected active IP 10.20.1.72 preserved for vm-r1, got (%q, %v)", owner, taken)
	}
	bridge.recordAbortOverlappingPriorIPHold()

	_ = rec.Close()
	runServerEverystateConform(
		t,
		"../../../ark-planning/specs/tla/StagedTransaction.cfg",
		"../../../ark-planning/specs/tla/StagedTransaction.tla",
		tracePath,
	)

	bridge.setSuppressEvents(true)
	reuseReq := connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "Reuse freed 10.20.1.71 for vm-r2",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-sc-reuse",
				Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-r2",
				Spec: makeStruct(t, map[string]any{
					"id": "vm-r2", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
					"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.71"}},
				}),
			},
		},
	})
	reuseReq.Header().Set("Authorization", "Bearer user:alice@ark.io")
	if _, err := txClient.CommitTransaction(ctx, reuseReq); err != nil {
		t.Fatalf("expected reuse of freed IP 10.20.1.71 after conform, got %v", err)
	}
}

func TestRealRPCCherryPickConformPriorPodDeleteDuringHandoff(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	tracePath := filepath.Join(tmpDir, "rpc_cherrypick_handoff_delete.ndjson")
	rec, err := trace.NewFileRecorder(tracePath)
	if err != nil {
		t.Fatalf("NewFileRecorder: %v", err)
	}
	t.Cleanup(func() { _ = rec.Close() })

	eng, err := gitengine.OpenBare(filepath.Join(tmpDir, "state.git"), gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("OpenBare: %v", err)
	}
	store := cache.NewStore(true)
	if err := store.Seed(ctx, eng); err != nil {
		t.Fatalf("Seed: %v", err)
	}
	seedHead, err := eng.HeadRevision()
	if err != nil {
		t.Fatalf("HeadRevision: %v", err)
	}

	cpBridge := newCPRPCTraceBridge(t, rec, store, seedHead)
	val := validator.NewValidator(store, validator.StandaloneDryRunner{})
	bw := watchdog.NewBatchWatchdog(store, eng, val, nil)
	syncer := k8s.NewClusterSyncer(nil, store, "")
	syncer.SetBatchObserver(bw)

	srv := NewServerWithOptions(store, eng, val, upgrade.NewManager(store, eng, nil), nil, ServerOptions{
		BatchWatchdog:      bw,
		CherryPickObserver: cpBridge,
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	txClient := arkv1connect.NewTransactionServiceClient(ts.Client(), ts.URL)
	actClient := arkv1connect.NewActivityServiceClient(ts.Client(), ts.URL)
	tmClient := arkv1connect.NewTimeMachineServiceClient(ts.Client(), ts.URL)

	c1, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "Create vm-r1 at 10.20.1.71",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-cphd-c1",
				Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-r1",
				Spec: makeStruct(t, map[string]any{
					"id": "vm-r1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
					"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.71"}},
				}),
			},
		},
	}))
	if err != nil {
		t.Fatalf("c1 create vm-r1: %v", err)
	}
	rev1 := c1.Msg.Receipt.Revision.Id
	syncer.HandleVMUpsert(makeVMCR("prod-core", "vm-r1", "Running", 2))
	syncer.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-cphd-c1", "Running", []string{"10.20.1.71"}))
	syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+rev1, "", true, false, "ReconciliationSucceeded"))
	cpBridge.recordLiveCreate(rev1, "vm-r1", "10.20.1.71", 1)

	c2, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "Delete vm-r1",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-cphd-d1",
				Action:      arkv1.OperationAction_OPERATION_ACTION_DELETE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-r1",
			},
		},
	}))
	if err != nil {
		t.Fatalf("c2 delete vm-r1: %v", err)
	}
	syncer.HandleVMDelete(makeVMCR("prod-core", "vm-r1", "Stopped", 2))
	syncer.HandleVMIDelete(makeVMIUnstructured("prod-core", "vm-r1", "vmi-cphd-c1", "Succeeded", nil))
	syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+c2.Msg.Receipt.Revision.Id, "", true, false, "ReconciliationSucceeded"))
	cpBridge.recordLiveDelete(c2.Msg.Receipt.Revision.Id, "vm-r1")

	c3, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "Recreate vm-r1 at 10.20.1.72",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-cphd-c3",
				Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-r1",
				Spec: makeStruct(t, map[string]any{
					"id": "vm-r1", "vcpu": 4, "memory_mib": 4096, "image_ref": "ubuntu:24.04",
					"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.72"}},
				}),
			},
		},
	}))
	if err != nil {
		t.Fatalf("c3 recreate vm-r1: %v", err)
	}
	rev3 := c3.Msg.Receipt.Revision.Id
	syncer.HandleVMUpsert(makeVMCR("prod-core", "vm-r1", "Running", 4))
	syncer.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-cphd-c3", "Running", []string{"10.20.1.72"}))
	syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+rev3, "", true, false, "ReconciliationSucceeded"))
	cpBridge.recordLiveCreate(rev3, "vm-r1", "10.20.1.72", 2)

	snapResp, err := actClient.GetRevisionSnapshot(ctx, connect.NewRequest(&arkv1.GetRevisionSnapshotRequest{
		TenantId:   "prod-core",
		RevisionId: rev1,
	}))
	if err != nil || snapResp.Msg.HeadRevisionId == "" {
		t.Fatalf("GetRevisionSnapshot = (%+v, %v)", snapResp, err)
	}
	simResp, err := tmClient.SimulateCherryPickRestore(ctx, connect.NewRequest(&arkv1.SimulateCherryPickRestoreRequest{
		TenantId:         "prod-core",
		SourceRevisionId: rev1,
		ResourceKind:     "virtual-machine",
		TargetName:       "vm-r1",
	}))
	if err != nil || !simResp.Msg.Impact.GetSafeDryRunPassed() {
		t.Fatalf("SimulateCherryPickRestore = (%+v, %v)", simResp, err)
	}

	bw.SetRuntimeHooks(cpBridge.liveHooks(store))

	var cpHandoffFailure string
	cpBridge.setOnCommitHandoff(func(target string) {
		cpBridge.setOnCommitHandoff(nil)
		if bw.IsIPHeldByActiveBatch("10.20.1.71") {
			cpHandoffFailure = "expected watchdog not yet holding 10.20.1.71 during CommittedUnwatched handoff"
			return
		}
		syncer.HandleVMDelete(makeVMCR("prod-core", "vm-r1", "Stopped", 4))
		syncer.HandleVMIDelete(makeVMIUnstructured("prod-core", "vm-r1", "vmi-cphd-c3", "Succeeded", nil))
		store.ReleaseUnprotectedWorkloadIPs("vm-r1", "vm-r1", bw.IsIPHeldByActiveBatch)
		if o, ok := store.HasIP("10.20.1.71"); !ok || o != "vm-r1" {
			cpHandoffFailure = "expected desired restore IP 10.20.1.71 preserved during cherry-pick handoff"
			return
		}
		if o, ok := store.HasIP("10.20.1.72"); !ok || o != "vm-r1" {
			cpHandoffFailure = "expected prior IP 10.20.1.72 preserved during cherry-pick handoff"
			return
		}
		cpBridge.recordPriorPodDeleteDuringCherryPickHandoff(target)

		rivalReq := connect.NewRequest(&arkv1.CommitTransactionRequest{
			Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
			Comment: "Competing claim on 10.20.1.71 during cherry-pick handoff",
			Operations: []*arkv1.TransactionOperation{
				{
					OperationId: "op-cphd-rival",
					Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
					Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
					TenantId:    "prod-core",
					TargetName:  "vm-r2",
					Spec: makeStruct(t, map[string]any{
						"id": "vm-r2", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
						"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.71"}},
					}),
				},
			},
		})
		rivalReq.Header().Set("Authorization", "Bearer user:alice@ark.io")
		if _, rErr := txClient.CommitTransaction(ctx, rivalReq); rErr == nil || connect.CodeOf(rErr) != connect.CodeAlreadyExists {
			cpHandoffFailure = "expected competing CommitTransaction CodeAlreadyExists during cherry-pick handoff"
			return
		}
		cpBridge.recordCompetingIPClaimDuringCherryPickHandoff("vm-r2", "10.20.1.71")
	})

	execResp, err := tmClient.ExecuteCherryPickRestore(ctx, connect.NewRequest(&arkv1.ExecuteCherryPickRestoreRequest{
		TenantId:               "prod-core",
		SourceRevisionId:       rev1,
		ResourceKind:           "virtual-machine",
		TargetName:             "vm-r1",
		ExpectedHeadRevisionId: simResp.Msg.Impact.HeadRevisionId,
	}))
	if err != nil {
		t.Fatalf("ExecuteCherryPickRestore: %v", err)
	}
	if cpHandoffFailure != "" {
		t.Fatal(cpHandoffFailure)
	}

	syncer.HandleVMUpsert(makeVMCR("prod-core", "vm-r1", "Running", 2))
	syncer.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-cphd-restored", "Running", []string{"10.20.1.71"}))
	syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+execResp.Msg.Receipt.Revision.Id, "", true, false, "ReconciliationSucceeded"))

	if owner, taken := store.HasIP("10.20.1.71"); !taken || owner != "vm-r1" {
		t.Fatalf("expected 10.20.1.71 locked to vm-r1 after settle, got (%q, %v)", owner, taken)
	}
	if owner, stillTaken := store.HasIP("10.20.1.72"); stillTaken {
		t.Fatalf("expected prior IP 10.20.1.72 released after settle, still held by %q", owner)
	}

	_ = rec.Close()
	runServerEverystateConform(
		t,
		"../../../ark-planning/specs/tla/CherryPickRestore.cfg",
		"../../../ark-planning/specs/tla/CherryPickRestore.tla",
		tracePath,
	)
}

func TestRealRPCCherryPickConformPriorSettleWhileRestoreAborts(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	tracePath := filepath.Join(tmpDir, "rpc_cherrypick_deferred_release.ndjson")
	rec, err := trace.NewFileRecorder(tracePath)
	if err != nil {
		t.Fatalf("NewFileRecorder: %v", err)
	}
	t.Cleanup(func() { _ = rec.Close() })

	eng, err := gitengine.OpenBare(filepath.Join(tmpDir, "state.git"), gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("OpenBare: %v", err)
	}
	store := cache.NewStore(true)
	if err := store.Seed(ctx, eng); err != nil {
		t.Fatalf("Seed: %v", err)
	}
	seedHead, err := eng.HeadRevision()
	if err != nil {
		t.Fatalf("HeadRevision: %v", err)
	}

	cpBridge := newCPRPCTraceBridge(t, rec, store, seedHead)
	val := validator.NewValidator(store, validator.StandaloneDryRunner{})
	bw := watchdog.NewBatchWatchdog(store, eng, val, nil)
	syncer := k8s.NewClusterSyncer(nil, store, "")
	syncer.SetBatchObserver(bw)

	srv := NewServerWithOptions(store, eng, val, upgrade.NewManager(store, eng, nil), nil, ServerOptions{
		BatchWatchdog:      bw,
		CherryPickObserver: cpBridge,
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	txClient := arkv1connect.NewTransactionServiceClient(ts.Client(), ts.URL)
	actClient := arkv1connect.NewActivityServiceClient(ts.Client(), ts.URL)
	tmClient := arkv1connect.NewTimeMachineServiceClient(ts.Client(), ts.URL)

	c1, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "Create vm-r1 at 10.20.1.71",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-cpdr-c1",
				Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-r1",
				Spec: makeStruct(t, map[string]any{
					"id": "vm-r1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
					"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.71"}},
				}),
			},
		},
	}))
	if err != nil {
		t.Fatalf("c1 create vm-r1: %v", err)
	}
	rev1 := c1.Msg.Receipt.Revision.Id
	syncer.HandleVMUpsert(makeVMCR("prod-core", "vm-r1", "Running", 2))
	syncer.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-cpdr-1", "Running", []string{"10.20.1.71"}))
	syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+rev1, "", true, false, "ReconciliationSucceeded"))
	cpBridge.recordLiveCreate(rev1, "vm-r1", "10.20.1.71", 1)

	swapResp, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "Swap vm-r1 to 10.20.1.72",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-cpdr-swap",
				Action:      arkv1.OperationAction_OPERATION_ACTION_UPDATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-r1",
				Spec: makeStruct(t, map[string]any{
					"id": "vm-r1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
					"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.72"}},
				}),
			},
		},
	}))
	if err != nil {
		t.Fatalf("swap vm-r1: %v", err)
	}
	rev2 := swapResp.Msg.Receipt.Revision.Id
	cpBridge.recordLiveBeginIPSwap(rev2, "vm-r1", "10.20.1.72")
	cpBridge.recordRegisterPriorSwapWatchdog()

	if _, err := actClient.GetRevisionSnapshot(ctx, connect.NewRequest(&arkv1.GetRevisionSnapshotRequest{
		TenantId:   "prod-core",
		RevisionId: rev1,
	})); err != nil {
		t.Fatalf("GetRevisionSnapshot: %v", err)
	}
	simResp, err := tmClient.SimulateCherryPickRestore(ctx, connect.NewRequest(&arkv1.SimulateCherryPickRestoreRequest{
		TenantId:         "prod-core",
		SourceRevisionId: rev1,
		ResourceKind:     "virtual-machine",
		TargetName:       "vm-r1",
	}))
	if err != nil || !simResp.Msg.Impact.GetSafeDryRunPassed() {
		t.Fatalf("SimulateCherryPickRestore = (%+v, %v)", simResp, err)
	}

	var settleErr string
	cpBridge.setOnLeaseAcquired(func() {
		cpBridge.setOnLeaseAcquired(nil)
		syncer.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-cpdr-2", "Running", []string{"10.20.1.72"}))
		syncer.HandleVMIDelete(makeVMIUnstructured("prod-core", "vm-r1", "vmi-cpdr-1", "Succeeded", nil))
		syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+rev2, "", true, false, "ReconciliationSucceeded"))
		if o, taken := store.HasIP("10.20.1.71"); !taken || o != "vm-r1" {
			settleErr = "expected 10.20.1.71 protected while cherry-pick holds lease"
			return
		}
		cpBridge.recordSettleLiveIPSwap("vm-r1", "10.20.1.71", "10.20.1.72")
	})

	eng.InjectNextCommitError(errors.New("simulated git commit failure under lease"))
	_, execErr := tmClient.ExecuteCherryPickRestore(ctx, connect.NewRequest(&arkv1.ExecuteCherryPickRestoreRequest{
		TenantId:               "prod-core",
		SourceRevisionId:       rev1,
		ResourceKind:           "virtual-machine",
		TargetName:             "vm-r1",
		ExpectedHeadRevisionId: rev2,
	}))
	if execErr == nil || connect.CodeOf(execErr) != connect.CodeInternal {
		t.Fatalf("expected ExecuteCherryPickRestore CodeInternal after injected failure, got %v", execErr)
	}
	if settleErr != "" {
		t.Fatal(settleErr)
	}
	if owner, taken := store.HasIP("10.20.1.71"); taken {
		t.Fatalf("expected deferred retired IP 10.20.1.71 freed after cherry-pick abort, held by %q", owner)
	}
	if owner, taken := store.HasIP("10.20.1.72"); !taken || owner != "vm-r1" {
		t.Fatalf("expected active IP 10.20.1.72 preserved for vm-r1, got (%q, %v)", owner, taken)
	}
	cpBridge.recordAbortGitCommitFailure()

	_ = rec.Close()
	runServerEverystateConform(
		t,
		"../../../ark-planning/specs/tla/CherryPickRestore.cfg",
		"../../../ark-planning/specs/tla/CherryPickRestore.tla",
		tracePath,
	)

	reuseResp, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "Reuse freed 10.20.1.71 for vm-r2",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-cpdr-reuse",
				Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-r2",
				Spec: makeStruct(t, map[string]any{
					"id": "vm-r2", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
					"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.71"}},
				}),
			},
		},
	}))
	if err != nil {
		t.Fatalf("expected reuse of freed IP 10.20.1.71 after cherry-pick conform, got %v", err)
	}
	if reuseResp.Msg.GetReceipt().GetRevision().GetId() == "" {
		t.Fatal("expected revision receipt for vm-r2 reuse")
	}
}

func (b *stagedRPCTraceBridge) recordSeedRunningWorkload(revSHA, target, ip string, sp int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.nextRev++
	b.revMap[revSHA] = b.nextRev
	b.commitCount++
	r := tlaResourceID(target)
	tIP := tlaIPID(ip)
	b.clusterState[r] = "Running"
	b.liveIP[r] = tIP
	b.desiredIP[r] = tIP
	b.commSpec[r] = sp
	b.resLastRev[r] = b.nextRev
	b.record("SeedRunningWorkload", []any{r, tIP, sp}, map[string]any{
		"treeRev":         b.nextRev,
		"commitCount":     b.commitCount,
		"clusterState":    cloneStrMap(b.clusterState),
		"liveIP":          cloneStrMap(b.liveIP),
		"desiredIP":       cloneStrMap(b.desiredIP),
		"committedSpec":   cloneIntMap(b.commSpec),
		"resourceLastRev": cloneIntMap(b.resLastRev),
		"ipLock":          b.liveIPLocks(),
	})
}

func (b *stagedRPCTraceBridge) recordPostSettleRestartRecover(targetStore *cache.Store, clearedTxID, target string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.store = targetStore
	r := tlaResourceID(target)
	b.txPhase[clearedTxID] = "Done"
	if b.ghostDraft[clearedTxID] == "None" {
		b.txOrigin[clearedTxID] = "None"
		b.txMode[clearedTxID] = "NONE"
		b.txActor[clearedTxID] = "None"
		b.txTenant[clearedTxID] = "None"
		b.txReqSpec[clearedTxID] = b.zeroResIntMap()
	}
	b.record("PostSettleRestartRecover", nil, map[string]any{
		"crashUsed": true,
		"txPhase":   cloneStrMap(b.txPhase),
		"txClaimedIPs": map[string][]string{
			"tx1": {},
			"tx2": {},
		},
		"prevIP": map[string]map[string]string{
			"tx1": {r: "None"},
			"tx2": {r: "None"},
		},
		"clusterState": cloneStrMap(b.clusterState),
		"desiredIP":    cloneStrMap(b.desiredIP),
		"liveIP":       cloneStrMap(b.liveIP),
		"ipLock":       b.liveIPLocks(),
	})
}

func (b *stagedRPCTraceBridge) recordPostRollbackRestartRecover(targetStore *cache.Store, clearedTxID, revertedTxID, target, revertedPriorIP string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.store = targetStore
	r := tlaResourceID(target)
	b.txPhase[clearedTxID] = "Done"
	if b.ghostDraft[clearedTxID] == "None" {
		b.txOrigin[clearedTxID] = "None"
		b.txMode[clearedTxID] = "NONE"
		b.txActor[clearedTxID] = "None"
		b.txTenant[clearedTxID] = "None"
		b.txReqSpec[clearedTxID] = b.zeroResIntMap()
	}
	b.record("PostSettleRestartRecover", nil, map[string]any{
		"crashUsed": true,
		"txPhase":   cloneStrMap(b.txPhase),
		"txClaimedIPs": map[string][]string{
			"tx1": {},
			"tx2": {},
		},
		"prevIP": map[string]map[string]string{
			clearedTxID:  {r: "None"},
			revertedTxID: {r: revertedPriorIP},
		},
		"clusterState": cloneStrMap(b.clusterState),
		"desiredIP":    cloneStrMap(b.desiredIP),
		"liveIP":       cloneStrMap(b.liveIP),
		"ipLock":       b.liveIPLocks(),
	})
}

func TestRealRPCStagedConformOverlap3IPOutOfOrderSettle(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	tracePath := filepath.Join(tmpDir, "rpc_staged_overlap_3ip.ndjson")
	rec, err := trace.NewFileRecorder(tracePath)
	if err != nil {
		t.Fatalf("NewFileRecorder: %v", err)
	}
	t.Cleanup(func() { _ = rec.Close() })

	repoDir := filepath.Join(tmpDir, "state.git")
	eng, err := gitengine.OpenBare(repoDir, gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("OpenBare: %v", err)
	}
	store := cache.NewStore(true)
	if err := store.Seed(ctx, eng); err != nil {
		t.Fatalf("Seed: %v", err)
	}
	seedHead, err := eng.HeadRevision()
	if err != nil {
		t.Fatalf("HeadRevision: %v", err)
	}
	bridge := newStagedRPCTraceBridge3IP(t, rec, store, seedHead)

	val := validator.NewValidator(store, validator.StandaloneDryRunner{})
	bw := watchdog.NewBatchWatchdog(store, eng, val, nil)
	bw.SetRuntimeHooks(bridge.watchdogHooks())
	syncer := k8s.NewClusterSyncer(nil, store, "")
	syncer.SetBatchObserver(bw)
	srv := NewServerWithOptions(store, eng, val, upgrade.NewManager(store, eng, nil), nil, ServerOptions{
		BatchWatchdog:  bw,
		StagedObserver: bridge,
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	txClient := arkv1connect.NewTransactionServiceClient(ts.Client(), ts.URL)

	bridge.setSuppressEvents(true)
	seedReq := connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "Seed vm-r1 at 10.20.1.71",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-3ip-seed",
				Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-r1",
				Spec: makeStruct(t, map[string]any{
					"id": "vm-r1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
					"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.71"}},
				}),
			},
		},
	})
	seedReq.Header().Set("Authorization", "Bearer user:alice@ark.io")
	seedResp, err := txClient.CommitTransaction(ctx, seedReq)
	if err != nil {
		t.Fatalf("seed create vm-r1: %v", err)
	}
	rev1 := seedResp.Msg.Receipt.Revision.Id
	syncer.HandleVMUpsert(makeVMCR("prod-core", "vm-r1", "Running", 2))
	syncer.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-3ip-1", "Running", []string{"10.20.1.71"}))
	syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+rev1, "", true, false, "ReconciliationSucceeded"))
	bridge.setSuppressEvents(false)
	bridge.recordSeedRunningWorkload(rev1, "vm-r1", "10.20.1.71", 1)

	tx1Req := connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "Update vm-r1 to 10.20.1.72",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-3ip-tx1",
				Action:      arkv1.OperationAction_OPERATION_ACTION_UPDATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-r1",
				Spec: makeStruct(t, map[string]any{
					"id": "vm-r1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
					"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.72"}},
				}),
			},
		},
	})
	tx1Req.Header().Set("Authorization", "Bearer user:alice@ark.io")
	if _, err := txClient.CommitTransaction(ctx, tx1Req); err != nil {
		t.Fatalf("tx1 update vm-r1: %v", err)
	}
	bridge.mu.Lock()
	tx1BatchID := bridge.lastBatchID
	bridge.mu.Unlock()

	tx2Req := connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "Update vm-r1 to 10.20.1.73",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-3ip-tx2",
				Action:      arkv1.OperationAction_OPERATION_ACTION_UPDATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-r1",
				Spec: makeStruct(t, map[string]any{
					"id": "vm-r1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
					"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.73"}},
				}),
			},
		},
	})
	tx2Req.Header().Set("Authorization", "Bearer user:alice@ark.io")
	tx2Resp, err := txClient.CommitTransaction(ctx, tx2Req)
	if err != nil {
		t.Fatalf("tx2 update vm-r1: %v", err)
	}
	rev3 := tx2Resp.Msg.Receipt.Revision.Id
	bridge.mu.Lock()
	tx2BatchID := bridge.lastBatchID
	bridge.mu.Unlock()

	syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+rev3, "", true, false, "ReconciliationSucceeded"))
	syncer.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-3ip-3", "Running", []string{"10.20.1.73"}))
	syncer.HandleVMIDelete(makeVMIUnstructured("prod-core", "vm-r1", "vmi-3ip-1", "Succeeded", nil))

	if _, phase, ok := bw.ActiveBatch(tx2BatchID); !ok || phase != "Done" {
		t.Fatalf("expected tx2 settled to Done, got (%q, %v)", phase, ok)
	}
	if _, phase, ok := bw.ActiveBatch(tx1BatchID); !ok || phase == "Done" {
		t.Fatalf("expected tx1 still unsettled in Git before restart, got (%q, %v)", phase, ok)
	}
	unsettledBefore, err := eng.ListUnsettledPendingBatches()
	if err != nil || len(unsettledBefore) != 1 || unsettledBefore[0].BatchID != tx1BatchID {
		t.Fatalf("expected only %s unsettled before restart, got (%+v, %v)", tx1BatchID, unsettledBefore, err)
	}

	if owner, taken := store.HasIP("10.20.1.71"); taken {
		t.Fatalf("expected retired IP 10.20.1.71 released after tx2 settle, held by %q", owner)
	}
	if owner, taken := store.HasIP("10.20.1.72"); taken {
		t.Fatalf("expected superseded IP 10.20.1.72 released after tx2 settle, held by %q", owner)
	}
	if owner, taken := store.HasIP("10.20.1.73"); !taken || owner != "vm-r1" {
		t.Fatalf("expected active IP 10.20.1.73 preserved for vm-r1, got (%q, %v)", owner, taken)
	}

	eng2, err := gitengine.OpenBare(repoDir, gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("OpenBare restart: %v", err)
	}
	store2 := cache.NewStore(true)
	val2 := validator.NewValidator(store2, validator.StandaloneDryRunner{})
	bw2 := watchdog.NewBatchWatchdog(store2, eng2, val2, nil)
	recovered, err := bw2.RecoverPendingBatches(ctx)
	if err != nil || recovered != 0 {
		t.Fatalf("RecoverPendingBatches restart = (%d, %v), want (0, nil)", recovered, err)
	}
	if err := store2.Seed(ctx, eng2); err != nil {
		t.Fatalf("Seed restart: %v", err)
	}
	if files, fErr := eng2.CurrentTreeFiles(); fErr == nil && len(files) > 0 {
		store2.SyncFromGitTree(files, nil)
	}
	if unsettledAfter, err := eng2.ListUnsettledPendingBatches(); err != nil || len(unsettledAfter) != 0 {
		t.Fatalf("expected 0 unsettled batches after restart recovery, got (%+v, %v)", unsettledAfter, err)
	}
	if owner, taken := store2.HasIP("10.20.1.71"); taken {
		t.Fatalf("expected retired IP 10.20.1.71 still free after restart, held by %q", owner)
	}
	if owner, taken := store2.HasIP("10.20.1.72"); taken {
		t.Fatalf("expected retired IP 10.20.1.72 still free after restart, held by %q", owner)
	}
	if owner, taken := store2.HasIP("10.20.1.73"); !taken || owner != "vm-r1" {
		t.Fatalf("expected active IP 10.20.1.73 preserved after restart, got (%q, %v)", owner, taken)
	}
	bridge.recordPostSettleRestartRecover(store2, "tx1", "vm-r1")

	_ = rec.Close()
	runServerEverystateConform(
		t,
		"../../../ark-planning/specs/tla/StagedTransactionOverlap3IP.cfg",
		"../../../ark-planning/specs/tla/StagedTransaction.tla",
		tracePath,
	)

	srv2 := NewServerWithOptions(store2, eng2, val2, upgrade.NewManager(store2, eng2, nil), nil, ServerOptions{
		BatchWatchdog: bw2,
	})
	ts2 := httptest.NewServer(srv2.Handler())
	defer ts2.Close()
	txClient2 := arkv1connect.NewTransactionServiceClient(ts2.Client(), ts2.URL)

	bridge.setSuppressEvents(true)
	for i, ip := range []string{"10.20.1.71", "10.20.1.72"} {
		name := "vm-reuse-a"
		if i == 1 {
			name = "vm-reuse-b"
		}
		reuse := connect.NewRequest(&arkv1.CommitTransactionRequest{
			Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
			Comment: "Reuse freed " + ip,
			Operations: []*arkv1.TransactionOperation{
				{
					OperationId: "op-3ip-reuse-" + name,
					Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
					Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
					TenantId:    "prod-core",
					TargetName:  name,
					Spec: makeStruct(t, map[string]any{
						"id": name, "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
						"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": ip}},
					}),
				},
			},
		})
		reuse.Header().Set("Authorization", "Bearer user:alice@ark.io")
		if _, err := txClient2.CommitTransaction(ctx, reuse); err != nil {
			t.Fatalf("expected reuse of freed IP %s for %s after conform restart, got %v", ip, name, err)
		}
	}
}

func TestRealRPCStagedConformOverlap3IPRollbackThenRestart(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	tracePath := filepath.Join(tmpDir, "rpc_staged_overlap_3ip_rollback_restart.ndjson")
	rec, err := trace.NewFileRecorder(tracePath)
	if err != nil {
		t.Fatalf("NewFileRecorder: %v", err)
	}
	t.Cleanup(func() { _ = rec.Close() })

	repoDir := filepath.Join(tmpDir, "state.git")
	eng, err := gitengine.OpenBare(repoDir, gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("OpenBare: %v", err)
	}
	store := cache.NewStore(true)
	if err := store.Seed(ctx, eng); err != nil {
		t.Fatalf("Seed: %v", err)
	}
	seedHead, err := eng.HeadRevision()
	if err != nil {
		t.Fatalf("HeadRevision: %v", err)
	}
	bridge := newStagedRPCTraceBridge3IP(t, rec, store, seedHead)

	val := validator.NewValidator(store, validator.StandaloneDryRunner{})
	bw := watchdog.NewBatchWatchdog(store, eng, val, nil)
	bw.SetRuntimeHooks(bridge.watchdogHooks())
	syncer := k8s.NewClusterSyncer(nil, store, "")
	syncer.SetBatchObserver(bw)
	srv := NewServerWithOptions(store, eng, val, upgrade.NewManager(store, eng, nil), nil, ServerOptions{
		BatchWatchdog:  bw,
		StagedObserver: bridge,
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	txClient := arkv1connect.NewTransactionServiceClient(ts.Client(), ts.URL)

	bridge.setSuppressEvents(true)
	seedReq := connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "Seed vm-r1 at 10.20.1.71",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-3ip-rb-seed",
				Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-r1",
				Spec: makeStruct(t, map[string]any{
					"id": "vm-r1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
					"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.71"}},
				}),
			},
		},
	})
	seedReq.Header().Set("Authorization", "Bearer user:alice@ark.io")
	seedResp, err := txClient.CommitTransaction(ctx, seedReq)
	if err != nil {
		t.Fatalf("seed create vm-r1: %v", err)
	}
	rev1 := seedResp.Msg.Receipt.Revision.Id
	syncer.HandleVMUpsert(makeVMCR("prod-core", "vm-r1", "Running", 2))
	syncer.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-3ip-rb-1", "Running", []string{"10.20.1.71"}))
	syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+rev1, "", true, false, "ReconciliationSucceeded"))
	bridge.setSuppressEvents(false)
	bridge.recordSeedRunningWorkload(rev1, "vm-r1", "10.20.1.71", 1)

	tx1Req := connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "Update vm-r1 to 10.20.1.72",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-3ip-rb-tx1",
				Action:      arkv1.OperationAction_OPERATION_ACTION_UPDATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-r1",
				Spec: makeStruct(t, map[string]any{
					"id": "vm-r1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
					"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.72"}},
				}),
			},
		},
	})
	tx1Req.Header().Set("Authorization", "Bearer user:alice@ark.io")
	if _, err := txClient.CommitTransaction(ctx, tx1Req); err != nil {
		t.Fatalf("tx1 update vm-r1: %v", err)
	}
	bridge.mu.Lock()
	tx1BatchID := bridge.lastBatchID
	bridge.mu.Unlock()

	tx2Req := connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "Update vm-r1 to 10.20.1.73",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-3ip-rb-tx2",
				Action:      arkv1.OperationAction_OPERATION_ACTION_UPDATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-r1",
				Spec: makeStruct(t, map[string]any{
					"id": "vm-r1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
					"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.73"}},
				}),
			},
		},
	})
	tx2Req.Header().Set("Authorization", "Bearer user:alice@ark.io")
	tx2Resp, err := txClient.CommitTransaction(ctx, tx2Req)
	if err != nil {
		t.Fatalf("tx2 update vm-r1: %v", err)
	}
	rev3 := tx2Resp.Msg.Receipt.Revision.Id
	bridge.mu.Lock()
	tx2BatchID := bridge.lastBatchID
	bridge.mu.Unlock()

	syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("", "main@sha1:"+rev3, false, true, "ApplyFailed"))
	if _, phase, ok := bw.ActiveBatch(tx2BatchID); !ok || phase != "RollingBackRuntime" {
		t.Fatalf("expected tx2 RollingBackRuntime, got (%q, %v)", phase, ok)
	}

	syncer.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-3ip-rb-2", "Running", []string{"10.20.1.72"}))
	syncer.HandleVMIDelete(makeVMIUnstructured("prod-core", "vm-r1", "vmi-3ip-rb-1", "Succeeded", nil))

	if _, phase, ok := bw.ActiveBatch(tx2BatchID); !ok || phase != "Reverted" {
		t.Fatalf("expected tx2 Reverted, got (%q, %v)", phase, ok)
	}
	if _, phase, ok := bw.ActiveBatch(tx1BatchID); !ok || phase == "Done" {
		t.Fatalf("expected tx1 still unsettled in Git before restart, got (%q, %v)", phase, ok)
	}
	if owner, taken := store.HasIP("10.20.1.71"); taken {
		t.Fatalf("pre-restart: expected retired 10.20.1.71 released, held by %q", owner)
	}
	if owner, taken := store.HasIP("10.20.1.73"); taken {
		t.Fatalf("pre-restart: expected unused 10.20.1.73 released, held by %q", owner)
	}
	if owner, taken := store.HasIP("10.20.1.72"); !taken || owner != "vm-r1" {
		t.Fatalf("pre-restart: expected restored 10.20.1.72 held by vm-r1, got (%q, %v)", owner, taken)
	}

	eng2, err := gitengine.OpenBare(repoDir, gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("OpenBare restart: %v", err)
	}
	store2 := cache.NewStore(true)
	val2 := validator.NewValidator(store2, validator.StandaloneDryRunner{})
	bw2 := watchdog.NewBatchWatchdog(store2, eng2, val2, nil)
	recovered, err := bw2.RecoverPendingBatches(ctx)
	if err != nil || recovered != 0 {
		t.Fatalf("RecoverPendingBatches restart = (%d, %v), want (0, nil)", recovered, err)
	}
	if err := store2.Seed(ctx, eng2); err != nil {
		t.Fatalf("Seed restart: %v", err)
	}
	if files, fErr := eng2.CurrentTreeFiles(); fErr == nil && len(files) > 0 {
		store2.SyncFromGitTree(files, nil)
	}
	if owner, taken := store2.HasIP("10.20.1.71"); taken {
		t.Fatalf("post-restart: retired 10.20.1.71 re-reserved by %q", owner)
	}
	if owner, taken := store2.HasIP("10.20.1.73"); taken {
		t.Fatalf("post-restart: reverted 10.20.1.73 re-reserved by %q", owner)
	}
	if owner, taken := store2.HasIP("10.20.1.72"); !taken || owner != "vm-r1" {
		t.Fatalf("post-restart: expected restored 10.20.1.72 held by vm-r1, got (%q, %v)", owner, taken)
	}
	bridge.recordPostRollbackRestartRecover(store2, "tx1", "tx2", "vm-r1", "ip2")

	_ = rec.Close()
	runServerEverystateConform(
		t,
		"../../../ark-planning/specs/tla/StagedTransactionOverlap3IP.cfg",
		"../../../ark-planning/specs/tla/StagedTransaction.tla",
		tracePath,
	)

	srv2 := NewServerWithOptions(store2, eng2, val2, upgrade.NewManager(store2, eng2, nil), nil, ServerOptions{
		BatchWatchdog: bw2,
	})
	ts2 := httptest.NewServer(srv2.Handler())
	defer ts2.Close()
	txClient2 := arkv1connect.NewTransactionServiceClient(ts2.Client(), ts2.URL)

	bridge.setSuppressEvents(true)
	for i, ip := range []string{"10.20.1.71", "10.20.1.73"} {
		name := "vm-rb-reuse-a"
		if i == 1 {
			name = "vm-rb-reuse-c"
		}
		reuse := connect.NewRequest(&arkv1.CommitTransactionRequest{
			Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
			Comment: "Reuse freed " + ip,
			Operations: []*arkv1.TransactionOperation{
				{
					OperationId: "op-3ip-rb-reuse-" + name,
					Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
					Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
					TenantId:    "prod-core",
					TargetName:  name,
					Spec: makeStruct(t, map[string]any{
						"id": name, "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
						"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": ip}},
					}),
				},
			},
		})
		reuse.Header().Set("Authorization", "Bearer user:alice@ark.io")
		if _, err := txClient2.CommitTransaction(ctx, reuse); err != nil {
			t.Fatalf("expected reuse of freed IP %s for %s after conform rollback restart, got %v", ip, name, err)
		}
	}
}

func TestRealRPCCherryPickConformOverlapCommitWhilePriorSwapActive(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	tracePath := filepath.Join(tmpDir, "rpc_cherrypick_overlap_commit.ndjson")
	rec, err := trace.NewFileRecorder(tracePath)
	if err != nil {
		t.Fatalf("NewFileRecorder: %v", err)
	}
	t.Cleanup(func() { _ = rec.Close() })

	repoDir := filepath.Join(tmpDir, "state.git")
	eng, err := gitengine.OpenBare(repoDir, gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("OpenBare: %v", err)
	}
	store := cache.NewStore(true)
	if err := store.Seed(ctx, eng); err != nil {
		t.Fatalf("Seed: %v", err)
	}
	seedHead, err := eng.HeadRevision()
	if err != nil {
		t.Fatalf("HeadRevision: %v", err)
	}

	cpBridge := newCPRPCTraceBridge(t, rec, store, seedHead)
	val := validator.NewValidator(store, validator.StandaloneDryRunner{})
	bw := watchdog.NewBatchWatchdog(store, eng, val, nil)
	syncer := k8s.NewClusterSyncer(nil, store, "")
	syncer.SetBatchObserver(bw)

	srv := NewServerWithOptions(store, eng, val, upgrade.NewManager(store, eng, nil), nil, ServerOptions{
		BatchWatchdog:      bw,
		CherryPickObserver: cpBridge,
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	txClient := arkv1connect.NewTransactionServiceClient(ts.Client(), ts.URL)
	actClient := arkv1connect.NewActivityServiceClient(ts.Client(), ts.URL)
	tmClient := arkv1connect.NewTimeMachineServiceClient(ts.Client(), ts.URL)

	c1, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "Create vm-r1 at 10.20.1.71",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-cpovl-c1",
				Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-r1",
				Spec: makeStruct(t, map[string]any{
					"id": "vm-r1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
					"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.71"}},
				}),
			},
		},
	}))
	if err != nil {
		t.Fatalf("c1 create vm-r1: %v", err)
	}
	rev1 := c1.Msg.Receipt.Revision.Id
	syncer.HandleVMUpsert(makeVMCR("prod-core", "vm-r1", "Running", 2))
	syncer.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-cpovl-1", "Running", []string{"10.20.1.71"}))
	syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+rev1, "", true, false, "ReconciliationSucceeded"))
	cpBridge.recordLiveCreate(rev1, "vm-r1", "10.20.1.71", 1)

	swapResp, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "Swap vm-r1 to 10.20.1.72 (kept Monitoring)",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-cpovl-swap",
				Action:      arkv1.OperationAction_OPERATION_ACTION_UPDATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-r1",
				Spec: makeStruct(t, map[string]any{
					"id": "vm-r1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
					"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.72"}},
				}),
			},
		},
	}))
	if err != nil {
		t.Fatalf("swap vm-r1: %v", err)
	}
	rev2 := swapResp.Msg.Receipt.Revision.Id
	cpBridge.recordLiveBeginIPSwap(rev2, "vm-r1", "10.20.1.72")
	cpBridge.recordRegisterPriorSwapWatchdog()

	if _, err := actClient.GetRevisionSnapshot(ctx, connect.NewRequest(&arkv1.GetRevisionSnapshotRequest{
		TenantId:   "prod-core",
		RevisionId: rev1,
	})); err != nil {
		t.Fatalf("GetRevisionSnapshot: %v", err)
	}
	simResp, err := tmClient.SimulateCherryPickRestore(ctx, connect.NewRequest(&arkv1.SimulateCherryPickRestoreRequest{
		TenantId:         "prod-core",
		SourceRevisionId: rev1,
		ResourceKind:     "virtual-machine",
		TargetName:       "vm-r1",
	}))
	if err != nil || !simResp.Msg.Impact.GetSafeDryRunPassed() {
		t.Fatalf("SimulateCherryPickRestore = (%+v, %v)", simResp, err)
	}

	bw.SetRuntimeHooks(cpBridge.liveHooks(store))
	execResp, err := tmClient.ExecuteCherryPickRestore(ctx, connect.NewRequest(&arkv1.ExecuteCherryPickRestoreRequest{
		TenantId:               "prod-core",
		SourceRevisionId:       rev1,
		ResourceKind:           "virtual-machine",
		TargetName:             "vm-r1",
		ExpectedHeadRevisionId: rev2,
	}))
	if err != nil {
		t.Fatalf("ExecuteCherryPickRestore while prior swap Monitoring failed: %v", err)
	}

	syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+execResp.Msg.Receipt.Revision.Id, "", true, false, "ReconciliationSucceeded"))
	syncer.HandleVMUpsert(makeVMCR("prod-core", "vm-r1", "Running", 2))
	syncer.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-cpovl-1", "Running", []string{"10.20.1.71"}))

	if owner, taken := store.HasIP("10.20.1.71"); !taken || owner != "vm-r1" {
		t.Fatalf("expected restored IP 10.20.1.71 kept for vm-r1, got (%q, %v)", owner, taken)
	}
	if owner, taken := store.HasIP("10.20.1.72"); taken {
		t.Fatalf("expected overtaken swap IP 10.20.1.72 released on cutover, held by %q", owner)
	}

	eng2, err := gitengine.OpenBare(repoDir, gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("OpenBare restart 2-IP: %v", err)
	}
	store2 := cache.NewStore(true)
	val2 := validator.NewValidator(store2, validator.StandaloneDryRunner{})
	bw2 := watchdog.NewBatchWatchdog(store2, eng2, val2, nil)
	if recCnt, recErr := bw2.RecoverPendingBatches(ctx); recErr != nil || recCnt != 0 {
		t.Fatalf("RecoverPendingBatches restart 2-IP = (%d, %v), want (0, nil)", recCnt, recErr)
	}
	if err := store2.Seed(ctx, eng2); err != nil {
		t.Fatalf("Seed restart 2-IP: %v", err)
	}
	if files, fErr := eng2.CurrentTreeFiles(); fErr == nil && len(files) > 0 {
		store2.SyncFromGitTree(files, nil)
	}
	if unsettledAfter, err := eng2.ListUnsettledPendingBatches(); err != nil || len(unsettledAfter) != 0 {
		t.Fatalf("expected 0 unsettled batches after 2-IP restart recovery, got (%+v, %v)", unsettledAfter, err)
	}
	if owner, taken := store2.HasIP("10.20.1.72"); taken {
		t.Fatalf("expected overtaken swap IP 10.20.1.72 still free after restart, held by %q", owner)
	}
	if owner, taken := store2.HasIP("10.20.1.71"); !taken || owner != "vm-r1" {
		t.Fatalf("expected restored IP 10.20.1.71 retained after restart, got (%q, %v)", owner, taken)
	}
	cpBridge.recordPostSettleRestartRecover(store2)

	_ = rec.Close()
	runServerEverystateConform(
		t,
		"../../../ark-planning/specs/tla/CherryPickRestore.cfg",
		"../../../ark-planning/specs/tla/CherryPickRestore.tla",
		tracePath,
	)

	srv2 := NewServerWithOptions(store2, eng2, val2, upgrade.NewManager(store2, eng2, nil), nil, ServerOptions{
		BatchWatchdog: bw2,
	})
	ts2 := httptest.NewServer(srv2.Handler())
	defer ts2.Close()
	txClient2 := arkv1connect.NewTransactionServiceClient(ts2.Client(), ts2.URL)

	if _, err := txClient2.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "Reuse freed 10.20.1.72 after CherryPick restart cutover",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-cpovl-reuse",
				Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-r2",
				Spec: makeStruct(t, map[string]any{
					"id": "vm-r2", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
					"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.72"}},
				}),
			},
		},
	})); err != nil {
		t.Fatalf("expected reuse of freed IP 10.20.1.72 after CherryPick conform restart, got %v", err)
	}
}

func TestRealRPCCherryPickConformOverlap3IPOvertakeReleasesBothPriorIPs(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	tracePath := filepath.Join(tmpDir, "rpc_cherrypick_overlap_3ip.ndjson")
	rec, err := trace.NewFileRecorder(tracePath)
	if err != nil {
		t.Fatalf("NewFileRecorder: %v", err)
	}
	t.Cleanup(func() { _ = rec.Close() })

	repoDir3 := filepath.Join(tmpDir, "state.git")
	eng, err := gitengine.OpenBare(repoDir3, gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("OpenBare: %v", err)
	}
	store := cache.NewStore(true)
	if err := store.Seed(ctx, eng); err != nil {
		t.Fatalf("Seed: %v", err)
	}
	seedHead, err := eng.HeadRevision()
	if err != nil {
		t.Fatalf("HeadRevision: %v", err)
	}

	cpBridge := newCPRPCTraceBridge3IP(t, rec, store, seedHead)
	val := validator.NewValidator(store, validator.StandaloneDryRunner{})
	bw := watchdog.NewBatchWatchdog(store, eng, val, nil)
	syncer := k8s.NewClusterSyncer(nil, store, "")
	syncer.SetBatchObserver(bw)

	srv := NewServerWithOptions(store, eng, val, upgrade.NewManager(store, eng, nil), nil, ServerOptions{
		BatchWatchdog:      bw,
		CherryPickObserver: cpBridge,
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	txClient := arkv1connect.NewTransactionServiceClient(ts.Client(), ts.URL)
	actClient := arkv1connect.NewActivityServiceClient(ts.Client(), ts.URL)
	tmClient := arkv1connect.NewTimeMachineServiceClient(ts.Client(), ts.URL)

	c1, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "Create vm-r1 at 10.20.1.73",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-cp3-c1",
				Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-r1",
				Spec: makeStruct(t, map[string]any{
					"id": "vm-r1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
					"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.73"}},
				}),
			},
		},
	}))
	if err != nil {
		t.Fatalf("c1 create vm-r1: %v", err)
	}
	rev1 := c1.Msg.Receipt.Revision.Id
	syncer.HandleVMUpsert(makeVMCR("prod-core", "vm-r1", "Running", 2))
	syncer.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-cp3-1", "Running", []string{"10.20.1.73"}))
	syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+rev1, "", true, false, "ReconciliationSucceeded"))
	cpBridge.recordLiveCreate(rev1, "vm-r1", "10.20.1.73", 1)

	swap1Resp, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "Swap vm-r1 to 10.20.1.71 and settle",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-cp3-s1",
				Action:      arkv1.OperationAction_OPERATION_ACTION_UPDATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-r1",
				Spec: makeStruct(t, map[string]any{
					"id": "vm-r1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
					"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.71"}},
				}),
			},
		},
	}))
	if err != nil {
		t.Fatalf("swap1 vm-r1: %v", err)
	}
	rev2 := swap1Resp.Msg.Receipt.Revision.Id
	syncer.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-cp3-2", "Running", []string{"10.20.1.71"}))
	syncer.HandleVMIDelete(makeVMIUnstructured("prod-core", "vm-r1", "vmi-cp3-1", "Succeeded", nil))
	syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+rev2, "", true, false, "ReconciliationSucceeded"))
	cpBridge.recordLiveSwapSettledIP(rev2, "vm-r1", "10.20.1.71")

	swap2Resp, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "Begin swap vm-r1 to 10.20.1.72 (Monitoring)",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-cp3-s2",
				Action:      arkv1.OperationAction_OPERATION_ACTION_UPDATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-r1",
				Spec: makeStruct(t, map[string]any{
					"id": "vm-r1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
					"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.72"}},
				}),
			},
		},
	}))
	if err != nil {
		t.Fatalf("swap2 vm-r1: %v", err)
	}
	rev3 := swap2Resp.Msg.Receipt.Revision.Id
	cpBridge.recordLiveBeginIPSwap(rev3, "vm-r1", "10.20.1.72")
	cpBridge.recordRegisterPriorSwapWatchdog()

	if _, err := actClient.GetRevisionSnapshot(ctx, connect.NewRequest(&arkv1.GetRevisionSnapshotRequest{
		TenantId:   "prod-core",
		RevisionId: rev1,
	})); err != nil {
		t.Fatalf("GetRevisionSnapshot: %v", err)
	}
	simResp, err := tmClient.SimulateCherryPickRestore(ctx, connect.NewRequest(&arkv1.SimulateCherryPickRestoreRequest{
		TenantId:         "prod-core",
		SourceRevisionId: rev1,
		ResourceKind:     "virtual-machine",
		TargetName:       "vm-r1",
	}))
	if err != nil || !simResp.Msg.Impact.GetSafeDryRunPassed() {
		t.Fatalf("SimulateCherryPickRestore = (%+v, %v)", simResp, err)
	}

	bw.SetRuntimeHooks(cpBridge.liveHooks(store))
	execResp, err := tmClient.ExecuteCherryPickRestore(ctx, connect.NewRequest(&arkv1.ExecuteCherryPickRestoreRequest{
		TenantId:               "prod-core",
		SourceRevisionId:       rev1,
		ResourceKind:           "virtual-machine",
		TargetName:             "vm-r1",
		ExpectedHeadRevisionId: rev3,
	}))
	if err != nil {
		t.Fatalf("ExecuteCherryPickRestore(rev1/10.20.1.73): %v", err)
	}

	syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+execResp.Msg.Receipt.Revision.Id, "", true, false, "ReconciliationSucceeded"))
	syncer.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-cp3-3", "Running", []string{"10.20.1.73"}))
	syncer.HandleVMIDelete(makeVMIUnstructured("prod-core", "vm-r1", "vmi-cp3-2", "Succeeded", nil))

	if unsettledBefore, err := eng.ListUnsettledPendingBatches(); err != nil || len(unsettledBefore) != 1 {
		t.Fatalf("expected 1 unsettled prior swap batch in Git before restart, got (%+v, %v)", unsettledBefore, err)
	}
	if owner, taken := store.HasIP("10.20.1.71"); taken {
		t.Fatalf("expected prior swap old IP 10.20.1.71 released on overtake, held by %q", owner)
	}
	if owner, taken := store.HasIP("10.20.1.72"); taken {
		t.Fatalf("expected prior swap new IP 10.20.1.72 released on overtake, held by %q", owner)
	}
	if owner, taken := store.HasIP("10.20.1.73"); !taken || owner != "vm-r1" {
		t.Fatalf("expected restored IP 10.20.1.73 kept for vm-r1, got (%q, %v)", owner, taken)
	}

	eng2, err := gitengine.OpenBare(repoDir3, gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("OpenBare restart 3-IP: %v", err)
	}
	store2 := cache.NewStore(true)
	val2 := validator.NewValidator(store2, validator.StandaloneDryRunner{})
	bw2 := watchdog.NewBatchWatchdog(store2, eng2, val2, nil)
	if recCnt, recErr := bw2.RecoverPendingBatches(ctx); recErr != nil || recCnt != 0 {
		t.Fatalf("RecoverPendingBatches restart 3-IP = (%d, %v), want (0, nil)", recCnt, recErr)
	}
	if err := store2.Seed(ctx, eng2); err != nil {
		t.Fatalf("Seed restart 3-IP: %v", err)
	}
	if files, fErr := eng2.CurrentTreeFiles(); fErr == nil && len(files) > 0 {
		store2.SyncFromGitTree(files, nil)
	}
	if unsettledAfter, err := eng2.ListUnsettledPendingBatches(); err != nil || len(unsettledAfter) != 0 {
		t.Fatalf("expected 0 unsettled batches after 3-IP restart recovery, got (%+v, %v)", unsettledAfter, err)
	}
	if owner, taken := store2.HasIP("10.20.1.71"); taken {
		t.Fatalf("expected retired IP 10.20.1.71 still free after 3-IP restart, held by %q", owner)
	}
	if owner, taken := store2.HasIP("10.20.1.72"); taken {
		t.Fatalf("expected retired IP 10.20.1.72 still free after 3-IP restart, held by %q", owner)
	}
	if owner, taken := store2.HasIP("10.20.1.73"); !taken || owner != "vm-r1" {
		t.Fatalf("expected restored IP 10.20.1.73 retained after 3-IP restart, got (%q, %v)", owner, taken)
	}
	cpBridge.recordPostSettleRestartRecover(store2)

	_ = rec.Close()
	runServerEverystateConform(
		t,
		"../../../ark-planning/specs/tla/CherryPickRestoreOverlap3IP.cfg",
		"../../../ark-planning/specs/tla/CherryPickRestore.tla",
		tracePath,
	)

	srv2 := NewServerWithOptions(store2, eng2, val2, upgrade.NewManager(store2, eng2, nil), nil, ServerOptions{
		BatchWatchdog: bw2,
	})
	ts2 := httptest.NewServer(srv2.Handler())
	defer ts2.Close()
	txClient2 := arkv1connect.NewTransactionServiceClient(ts2.Client(), ts2.URL)

	for i, ip := range []string{"10.20.1.71", "10.20.1.72"} {
		name := "vm-cp3-reuse-a"
		if i == 1 {
			name = "vm-cp3-reuse-b"
		}
		if _, err := txClient2.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
			Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
			Comment: "Reuse freed " + ip,
			Operations: []*arkv1.TransactionOperation{
				{
					OperationId: "op-cp3-reuse-" + name,
					Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
					Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
					TenantId:    "prod-core",
					TargetName:  name,
					Spec: makeStruct(t, map[string]any{
						"id": name, "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
						"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": ip}},
					}),
				},
			},
		})); err != nil {
			t.Fatalf("expected reuse of freed IP %s for %s after 3-IP conform restart, got %v", ip, name, err)
		}
	}
}

func TestRealRPCCherryPickConformOverlap3IPRollbackThenRestart(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()
	tracePath := filepath.Join(tmpDir, "rpc_cherrypick_overlap_3ip_rollback_restart.ndjson")
	rec, err := trace.NewFileRecorder(tracePath)
	if err != nil {
		t.Fatalf("NewFileRecorder: %v", err)
	}
	t.Cleanup(func() { _ = rec.Close() })

	repoDir := filepath.Join(tmpDir, "state.git")
	eng, err := gitengine.OpenBare(repoDir, gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("OpenBare: %v", err)
	}
	store := cache.NewStore(true)
	if err := store.Seed(ctx, eng); err != nil {
		t.Fatalf("Seed: %v", err)
	}
	seedHead, err := eng.HeadRevision()
	if err != nil {
		t.Fatalf("HeadRevision: %v", err)
	}

	cpBridge := newCPRPCTraceBridge3IP(t, rec, store, seedHead)
	val := validator.NewValidator(store, validator.StandaloneDryRunner{})
	bw := watchdog.NewBatchWatchdog(store, eng, val, nil)
	syncer := k8s.NewClusterSyncer(nil, store, "")
	syncer.SetBatchObserver(bw)

	srv := NewServerWithOptions(store, eng, val, upgrade.NewManager(store, eng, nil), nil, ServerOptions{
		BatchWatchdog:      bw,
		CherryPickObserver: cpBridge,
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	txClient := arkv1connect.NewTransactionServiceClient(ts.Client(), ts.URL)
	actClient := arkv1connect.NewActivityServiceClient(ts.Client(), ts.URL)
	tmClient := arkv1connect.NewTimeMachineServiceClient(ts.Client(), ts.URL)

	c1, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "Create vm-r1 at 10.20.1.73",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-cp3-rb-c1",
				Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-r1",
				Spec: makeStruct(t, map[string]any{
					"id": "vm-r1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
					"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.73"}},
				}),
			},
		},
	}))
	if err != nil {
		t.Fatalf("c1: %v", err)
	}
	rev1 := c1.Msg.Receipt.Revision.Id
	syncer.HandleVMUpsert(makeVMCR("prod-core", "vm-r1", "Running", 2))
	syncer.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-cp3-rb-1", "Running", []string{"10.20.1.73"}))
	syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+rev1, "", true, false, "ReconciliationSucceeded"))
	cpBridge.recordLiveCreate(rev1, "vm-r1", "10.20.1.73", 1)

	swap1Resp, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "Swap vm-r1 to 10.20.1.71 and settle",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-cp3-rb-s1",
				Action:      arkv1.OperationAction_OPERATION_ACTION_UPDATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-r1",
				Spec: makeStruct(t, map[string]any{
					"id": "vm-r1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
					"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.71"}},
				}),
			},
		},
	}))
	if err != nil {
		t.Fatalf("swap1: %v", err)
	}
	rev2 := swap1Resp.Msg.Receipt.Revision.Id
	syncer.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-cp3-rb-2", "Running", []string{"10.20.1.71"}))
	syncer.HandleVMIDelete(makeVMIUnstructured("prod-core", "vm-r1", "vmi-cp3-rb-1", "Succeeded", nil))
	syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+rev2, "", true, false, "ReconciliationSucceeded"))
	cpBridge.recordLiveSwapSettledIP(rev2, "vm-r1", "10.20.1.71")

	swap2Resp, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "Begin swap vm-r1 to 10.20.1.72 (unsettled)",
		Operations: []*arkv1.TransactionOperation{
			{
				OperationId: "op-cp3-rb-s2",
				Action:      arkv1.OperationAction_OPERATION_ACTION_UPDATE,
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				TenantId:    "prod-core",
				TargetName:  "vm-r1",
				Spec: makeStruct(t, map[string]any{
					"id": "vm-r1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
					"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.72"}},
				}),
			},
		},
	}))
	if err != nil {
		t.Fatalf("swap2: %v", err)
	}
	rev3 := swap2Resp.Msg.Receipt.Revision.Id
	cpBridge.recordLiveBeginIPSwap(rev3, "vm-r1", "10.20.1.72")
	cpBridge.recordRegisterPriorSwapWatchdog()

	if _, err := actClient.GetRevisionSnapshot(ctx, connect.NewRequest(&arkv1.GetRevisionSnapshotRequest{
		TenantId:   "prod-core",
		RevisionId: rev1,
	})); err != nil {
		t.Fatalf("GetRevisionSnapshot: %v", err)
	}
	simResp, err := tmClient.SimulateCherryPickRestore(ctx, connect.NewRequest(&arkv1.SimulateCherryPickRestoreRequest{
		TenantId:         "prod-core",
		SourceRevisionId: rev1,
		ResourceKind:     "virtual-machine",
		TargetName:       "vm-r1",
	}))
	if err != nil || !simResp.Msg.Impact.GetSafeDryRunPassed() {
		t.Fatalf("SimulateCherryPickRestore = (%+v, %v)", simResp, err)
	}

	bw.SetRuntimeHooks(cpBridge.liveHooks(store))
	execResp, err := tmClient.ExecuteCherryPickRestore(ctx, connect.NewRequest(&arkv1.ExecuteCherryPickRestoreRequest{
		TenantId:               "prod-core",
		SourceRevisionId:       rev1,
		ResourceKind:           "virtual-machine",
		TargetName:             "vm-r1",
		ExpectedHeadRevisionId: rev3,
	}))
	if err != nil {
		t.Fatalf("ExecuteCherryPickRestore: %v", err)
	}
	cpRev := execResp.Msg.Receipt.Revision.Id

	syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("", "main@sha1:"+cpRev, false, true, "ApplyFailed"))
	syncer.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-cp3-rb-3", "Running", []string{"10.20.1.72"}))
	syncer.HandleVMIDelete(makeVMIUnstructured("prod-core", "vm-r1", "vmi-cp3-rb-2", "Succeeded", nil))

	if unsettledBefore, err := eng.ListUnsettledPendingBatches(); err != nil || len(unsettledBefore) != 1 {
		t.Fatalf("expected 1 unsettled prior swap batch in Git before restart, got (%+v, %v)", unsettledBefore, err)
	}
	if owner, taken := store.HasIP("10.20.1.71"); taken {
		t.Fatalf("pre-restart: expected prior swap old IP 10.20.1.71 released on rollback cutover, held by %q", owner)
	}
	if owner, taken := store.HasIP("10.20.1.73"); taken {
		t.Fatalf("pre-restart: expected reverted CP IP 10.20.1.73 released on rollback cutover, held by %q", owner)
	}
	if owner, taken := store.HasIP("10.20.1.72"); !taken || owner != "vm-r1" {
		t.Fatalf("pre-restart: expected restored prior swap IP 10.20.1.72 kept for vm-r1, got (%q, %v)", owner, taken)
	}

	eng2, err := gitengine.OpenBare(repoDir, gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("OpenBare restart: %v", err)
	}
	store2 := cache.NewStore(true)
	val2 := validator.NewValidator(store2, validator.StandaloneDryRunner{})
	bw2 := watchdog.NewBatchWatchdog(store2, eng2, val2, nil)
	if recCnt, recErr := bw2.RecoverPendingBatches(ctx); recErr != nil || recCnt != 0 {
		t.Fatalf("RecoverPendingBatches restart = (%d, %v), want (0, nil)", recCnt, recErr)
	}
	if err := store2.Seed(ctx, eng2); err != nil {
		t.Fatalf("Seed restart: %v", err)
	}
	if files, fErr := eng2.CurrentTreeFiles(); fErr == nil && len(files) > 0 {
		store2.SyncFromGitTree(files, nil)
	}
	if unsettledAfter, err := eng2.ListUnsettledPendingBatches(); err != nil || len(unsettledAfter) != 0 {
		t.Fatalf("expected 0 unsettled batches after restart recovery, got (%+v, %v)", unsettledAfter, err)
	}
	if owner, taken := store2.HasIP("10.20.1.71"); taken {
		t.Fatalf("post-restart: retired IP 10.20.1.71 still re-reserved by %q", owner)
	}
	if owner, taken := store2.HasIP("10.20.1.73"); taken {
		t.Fatalf("post-restart: retired IP 10.20.1.73 still re-reserved by %q", owner)
	}
	if owner, taken := store2.HasIP("10.20.1.72"); !taken || owner != "vm-r1" {
		t.Fatalf("post-restart: expected 10.20.1.72 retained, got (%q, %v)", owner, taken)
	}
	cpBridge.recordPostRollbackRestartRecover(store2)

	_ = rec.Close()
	runServerEverystateConform(
		t,
		"../../../ark-planning/specs/tla/CherryPickRestoreOverlap3IP.cfg",
		"../../../ark-planning/specs/tla/CherryPickRestore.tla",
		tracePath,
	)

	srv2 := NewServerWithOptions(store2, eng2, val2, upgrade.NewManager(store2, eng2, nil), nil, ServerOptions{
		BatchWatchdog: bw2,
	})
	ts2 := httptest.NewServer(srv2.Handler())
	defer ts2.Close()
	txClient2 := arkv1connect.NewTransactionServiceClient(ts2.Client(), ts2.URL)

	for i, ip := range []string{"10.20.1.71", "10.20.1.73"} {
		name := "vm-cp3-rb-reuse-a"
		if i == 1 {
			name = "vm-cp3-rb-reuse-c"
		}
		if _, err := txClient2.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
			Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
			Comment: "Reuse freed " + ip + " after CP rollback restart",
			Operations: []*arkv1.TransactionOperation{
				{
					OperationId: "op-cp3-rb-reuse-" + name,
					Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
					Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
					TenantId:    "prod-core",
					TargetName:  name,
					Spec: makeStruct(t, map[string]any{
						"id": name, "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
						"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": ip}},
					}),
				},
			},
		})); err != nil {
			t.Fatalf("post-restart reuse of %s failed: %v", ip, err)
		}
	}
}

func TestRealRPCStagedConformOverlap3IPRegistrationInversion(t *testing.T) {
	ctx := context.Background()

	for _, tc := range []struct {
		name                string
		settleBeforeLateReg bool
	}{
		{name: "prior_registers_before_tx2_settle", settleBeforeLateReg: false},
		{name: "prior_registers_after_tx2_settle", settleBeforeLateReg: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tmpDir := t.TempDir()
			tracePath := filepath.Join(tmpDir, "rpc_staged_overlap_3ip_reg_inversion.ndjson")
			rec, err := trace.NewFileRecorder(tracePath)
			if err != nil {
				t.Fatalf("NewFileRecorder: %v", err)
			}
			t.Cleanup(func() { _ = rec.Close() })

			repoDir := filepath.Join(tmpDir, "state.git")
			eng, err := gitengine.OpenBare(repoDir, gitengine.NewMutexLease())
			if err != nil {
				t.Fatalf("OpenBare: %v", err)
			}
			store := cache.NewStore(true)
			if err := store.Seed(ctx, eng); err != nil {
				t.Fatalf("Seed: %v", err)
			}
			seedHead, err := eng.HeadRevision()
			if err != nil {
				t.Fatalf("HeadRevision: %v", err)
			}
			bridge := newStagedRPCTraceBridge3IP(t, rec, store, seedHead)

			val := validator.NewValidator(store, validator.StandaloneDryRunner{})
			bw := watchdog.NewBatchWatchdog(store, eng, val, nil)
			bw.SetRuntimeHooks(bridge.watchdogHooks())
			syncer := k8s.NewClusterSyncer(nil, store, "")
			syncer.SetBatchObserver(bw)
			srv := NewServerWithOptions(store, eng, val, upgrade.NewManager(store, eng, nil), nil, ServerOptions{
				BatchWatchdog:  bw,
				StagedObserver: bridge,
			})
			ts := httptest.NewServer(srv.Handler())
			defer ts.Close()

			txClient := arkv1connect.NewTransactionServiceClient(ts.Client(), ts.URL)

			bridge.setSuppressEvents(true)
			seedReq := connect.NewRequest(&arkv1.CommitTransactionRequest{
				Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
				Comment: "Seed vm-r1 at 10.20.1.71",
				Operations: []*arkv1.TransactionOperation{
					{
						OperationId: "op-3ip-reginv-seed",
						Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
						Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
						TenantId:    "prod-core",
						TargetName:  "vm-r1",
						Spec: makeStruct(t, map[string]any{
							"id": "vm-r1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
							"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.71"}},
						}),
					},
				},
			})
			seedReq.Header().Set("Authorization", "Bearer user:alice@ark.io")
			seedResp, err := txClient.CommitTransaction(ctx, seedReq)
			if err != nil {
				t.Fatalf("seed create vm-r1: %v", err)
			}
			rev1 := seedResp.Msg.Receipt.Revision.Id
			syncer.HandleVMUpsert(makeVMCR("prod-core", "vm-r1", "Running", 2))
			syncer.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-reginv-1", "Running", []string{"10.20.1.71"}))
			syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+rev1, "", true, false, "ReconciliationSucceeded"))
			bridge.setSuppressEvents(false)
			bridge.recordSeedRunningWorkload(rev1, "vm-r1", "10.20.1.71", 1)

			tx1Committed := make(chan struct{})
			releaseTx1Reg := make(chan struct{})
			var tx1BatchID string
			bridge.setOnCommitHandoff(func(batchID string) {
				bridge.setOnCommitHandoff(nil)
				tx1BatchID = batchID
				close(tx1Committed)
				<-releaseTx1Reg
			})

			tx1ErrCh := make(chan error, 1)
			go func() {
				tx1Req := connect.NewRequest(&arkv1.CommitTransactionRequest{
					Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
					Comment: "Update vm-r1 to 10.20.1.72",
					Operations: []*arkv1.TransactionOperation{
						{
							OperationId: "op-3ip-reginv-tx1",
							Action:      arkv1.OperationAction_OPERATION_ACTION_UPDATE,
							Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
							TenantId:    "prod-core",
							TargetName:  "vm-r1",
							Spec: makeStruct(t, map[string]any{
								"id": "vm-r1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
								"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.72"}},
							}),
						},
					},
				})
				tx1Req.Header().Set("Authorization", "Bearer user:alice@ark.io")
				_, uErr := txClient.CommitTransaction(ctx, tx1Req)
				tx1ErrCh <- uErr
			}()
			<-tx1Committed

			tx2Req := connect.NewRequest(&arkv1.CommitTransactionRequest{
				Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
				Comment: "Update vm-r1 to 10.20.1.73",
				Operations: []*arkv1.TransactionOperation{
					{
						OperationId: "op-3ip-reginv-tx2",
						Action:      arkv1.OperationAction_OPERATION_ACTION_UPDATE,
						Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
						TenantId:    "prod-core",
						TargetName:  "vm-r1",
						Spec: makeStruct(t, map[string]any{
							"id": "vm-r1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
							"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.73"}},
						}),
					},
				},
			})
			tx2Req.Header().Set("Authorization", "Bearer user:alice@ark.io")
			tx2Resp, err := txClient.CommitTransaction(ctx, tx2Req)
			if err != nil {
				close(releaseTx1Reg)
				t.Fatalf("tx2 update vm-r1: %v", err)
			}
			rev3 := tx2Resp.Msg.Receipt.Revision.Id
			bridge.mu.Lock()
			tx2BatchID := bridge.lastBatchID
			bridge.mu.Unlock()
			if tx2BatchID == "" || tx2BatchID == tx1BatchID {
				close(releaseTx1Reg)
				t.Fatalf("expected tx2 to register before paused tx1=%q, got tx2=%q", tx1BatchID, tx2BatchID)
			}

			applyCutover := func() {
				syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+rev3, "", true, false, "ReconciliationSucceeded"))
				syncer.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-reginv-3", "Running", []string{"10.20.1.73"}))
				syncer.HandleVMIDelete(makeVMIUnstructured("prod-core", "vm-r1", "vmi-reginv-1", "Succeeded", nil))
			}

			if tc.settleBeforeLateReg {
				applyCutover()
				if _, phase, ok := bw.ActiveBatch(tx2BatchID); !ok || phase != "Done" {
					close(releaseTx1Reg)
					t.Fatalf("expected tx2 Done before late tx1 reg, got (%q, %v)", phase, ok)
				}
				close(releaseTx1Reg)
				if uErr := <-tx1ErrCh; uErr != nil {
					t.Fatalf("late tx1 resume: %v", uErr)
				}
			} else {
				close(releaseTx1Reg)
				if uErr := <-tx1ErrCh; uErr != nil {
					t.Fatalf("late tx1 resume: %v", uErr)
				}
				applyCutover()
			}

			if _, phase, ok := bw.ActiveBatch(tx2BatchID); !ok || phase != "Done" {
				t.Fatalf("expected tx2 settled Done, got (%q, %v)", phase, ok)
			}
			if tc.settleBeforeLateReg {
				if _, phase, ok := bw.ActiveBatch(tx1BatchID); !ok || phase != "Done" {
					t.Fatalf("expected late tx1 auto-settled Done, got (%q, %v)", phase, ok)
				}
				if unsettledBefore, err := eng.ListUnsettledPendingBatches(); err != nil || len(unsettledBefore) != 0 {
					t.Fatalf("expected 0 unsettled batches after auto-settled late tx1, got (%+v, %v)", unsettledBefore, err)
				}
			} else {
				if _, phase, ok := bw.ActiveBatch(tx1BatchID); !ok || phase == "Done" {
					t.Fatalf("expected tx1 still unsettled in Git before restart, got (%q, %v)", phase, ok)
				}
				if unsettledBefore, err := eng.ListUnsettledPendingBatches(); err != nil || len(unsettledBefore) != 1 || unsettledBefore[0].BatchID != tx1BatchID {
					t.Fatalf("expected only %s unsettled before restart, got (%+v, %v)", tx1BatchID, unsettledBefore, err)
				}
			}
			if owner, taken := store.HasIP("10.20.1.71"); taken {
				t.Fatalf("expected retired IP 10.20.1.71 released, held by %q", owner)
			}
			if owner, taken := store.HasIP("10.20.1.72"); taken {
				t.Fatalf("expected superseded IP 10.20.1.72 released, held by %q", owner)
			}
			if owner, taken := store.HasIP("10.20.1.73"); !taken || owner != "vm-r1" {
				t.Fatalf("expected active IP 10.20.1.73 preserved for vm-r1, got (%q, %v)", owner, taken)
			}

			eng2, err := gitengine.OpenBare(repoDir, gitengine.NewMutexLease())
			if err != nil {
				t.Fatalf("OpenBare restart: %v", err)
			}
			store2 := cache.NewStore(true)
			val2 := validator.NewValidator(store2, validator.StandaloneDryRunner{})
			bw2 := watchdog.NewBatchWatchdog(store2, eng2, val2, nil)
			recovered, err := bw2.RecoverPendingBatches(ctx)
			if err != nil || recovered != 0 {
				t.Fatalf("RecoverPendingBatches restart = (%d, %v), want (0, nil)", recovered, err)
			}
			if err := store2.Seed(ctx, eng2); err != nil {
				t.Fatalf("Seed restart: %v", err)
			}
			if files, fErr := eng2.CurrentTreeFiles(); fErr == nil && len(files) > 0 {
				store2.SyncFromGitTree(files, nil)
			}
			if unsettledAfter, err := eng2.ListUnsettledPendingBatches(); err != nil || len(unsettledAfter) != 0 {
				t.Fatalf("expected 0 unsettled batches after restart recovery, got (%+v, %v)", unsettledAfter, err)
			}
			if owner, taken := store2.HasIP("10.20.1.71"); taken {
				t.Fatalf("expected retired IP 10.20.1.71 still free after restart, held by %q", owner)
			}
			if owner, taken := store2.HasIP("10.20.1.72"); taken {
				t.Fatalf("expected retired IP 10.20.1.72 still free after restart, held by %q", owner)
			}
			if owner, taken := store2.HasIP("10.20.1.73"); !taken || owner != "vm-r1" {
				t.Fatalf("expected active IP 10.20.1.73 retained after restart, got (%q, %v)", owner, taken)
			}
			if !tc.settleBeforeLateReg {
				bridge.recordPostSettleRestartRecover(store2, "tx1", "vm-r1")
			}

			_ = rec.Close()
			runServerEverystateConform(
				t,
				"../../../ark-planning/specs/tla/StagedTransactionOverlap3IP.cfg",
				"../../../ark-planning/specs/tla/StagedTransaction.tla",
				tracePath,
			)

			srv2 := NewServerWithOptions(store2, eng2, val2, upgrade.NewManager(store2, eng2, nil), nil, ServerOptions{
				BatchWatchdog: bw2,
			})
			ts2 := httptest.NewServer(srv2.Handler())
			defer ts2.Close()
			txClient2 := arkv1connect.NewTransactionServiceClient(ts2.Client(), ts2.URL)

			bridge.setSuppressEvents(true)
			for i, ip := range []string{"10.20.1.71", "10.20.1.72"} {
				name := "vm-reginv-reuse-a"
				if i == 1 {
					name = "vm-reginv-reuse-b"
				}
				reuse := connect.NewRequest(&arkv1.CommitTransactionRequest{
					Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
					Comment: "Reuse freed " + ip,
					Operations: []*arkv1.TransactionOperation{
						{
							OperationId: "op-3ip-reginv-reuse-" + name,
							Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
							Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
							TenantId:    "prod-core",
							TargetName:  name,
							Spec: makeStruct(t, map[string]any{
								"id": name, "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
								"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": ip}},
							}),
						},
					},
				})
				reuse.Header().Set("Authorization", "Bearer user:alice@ark.io")
				if _, err := txClient2.CommitTransaction(ctx, reuse); err != nil {
					t.Fatalf("expected reuse of freed IP %s for %s after conform restart, got %v", ip, name, err)
				}
			}
		})
	}
}

func TestRealRPCCherryPickConformOverlap3IPRegistrationInversion(t *testing.T) {
	ctx := context.Background()

	for _, tc := range []struct {
		name                string
		settleBeforeLateReg bool
	}{
		{name: "prior_registers_before_cp_cutover", settleBeforeLateReg: false},
		{name: "prior_registers_after_cp_cutover", settleBeforeLateReg: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tmpDir := t.TempDir()
			tracePath := filepath.Join(tmpDir, "rpc_cherrypick_overlap_3ip_reg_inversion.ndjson")
			rec, err := trace.NewFileRecorder(tracePath)
			if err != nil {
				t.Fatalf("NewFileRecorder: %v", err)
			}
			t.Cleanup(func() { _ = rec.Close() })

			repoDir := filepath.Join(tmpDir, "state.git")
			eng, err := gitengine.OpenBare(repoDir, gitengine.NewMutexLease())
			if err != nil {
				t.Fatalf("OpenBare: %v", err)
			}
			store := cache.NewStore(true)
			if err := store.Seed(ctx, eng); err != nil {
				t.Fatalf("Seed: %v", err)
			}
			seedHead, err := eng.HeadRevision()
			if err != nil {
				t.Fatalf("HeadRevision: %v", err)
			}

			cpBridge := newCPRPCTraceBridge3IP(t, rec, store, seedHead)
			val := validator.NewValidator(store, validator.StandaloneDryRunner{})
			bw := watchdog.NewBatchWatchdog(store, eng, val, nil)
			syncer := k8s.NewClusterSyncer(nil, store, "")
			syncer.SetBatchObserver(bw)

			var pauseMu sync.Mutex
			var pausedSwapBatchID string
			var pausedSwapRevID string
			swap2Committed := make(chan struct{})
			releaseSwap2Reg := make(chan struct{})
			pauseArmed := false
			obs := &regPauseStagedObserver{
				onCommit: func(batchID, commitRevID string, _ []*arkv1.TransactionOperation) {
					pauseMu.Lock()
					armed := pauseArmed
					if armed {
						pauseArmed = false
						pausedSwapBatchID = batchID
						pausedSwapRevID = commitRevID
					}
					pauseMu.Unlock()
					if armed {
						close(swap2Committed)
						<-releaseSwap2Reg
					}
				},
			}

			srv := NewServerWithOptions(store, eng, val, upgrade.NewManager(store, eng, nil), nil, ServerOptions{
				BatchWatchdog:      bw,
				StagedObserver:     obs,
				CherryPickObserver: cpBridge,
			})
			ts := httptest.NewServer(srv.Handler())
			defer ts.Close()

			txClient := arkv1connect.NewTransactionServiceClient(ts.Client(), ts.URL)
			actClient := arkv1connect.NewActivityServiceClient(ts.Client(), ts.URL)
			tmClient := arkv1connect.NewTimeMachineServiceClient(ts.Client(), ts.URL)

			c1, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
				Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
				Comment: "Create vm-r1 at 10.20.1.73",
				Operations: []*arkv1.TransactionOperation{
					{
						OperationId: "op-cpreginv-c1",
						Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
						Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
						TenantId:    "prod-core",
						TargetName:  "vm-r1",
						Spec: makeStruct(t, map[string]any{
							"id": "vm-r1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
							"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.73"}},
						}),
					},
				},
			}))
			if err != nil {
				t.Fatalf("c1 create vm-r1: %v", err)
			}
			rev1 := c1.Msg.Receipt.Revision.Id
			syncer.HandleVMUpsert(makeVMCR("prod-core", "vm-r1", "Running", 2))
			syncer.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-cpreginv-1", "Running", []string{"10.20.1.73"}))
			syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+rev1, "", true, false, "ReconciliationSucceeded"))
			cpBridge.recordLiveCreate(rev1, "vm-r1", "10.20.1.73", 1)

			swap1Resp, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
				Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
				Comment: "Swap vm-r1 to 10.20.1.71 and settle",
				Operations: []*arkv1.TransactionOperation{
					{
						OperationId: "op-cpreginv-s1",
						Action:      arkv1.OperationAction_OPERATION_ACTION_UPDATE,
						Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
						TenantId:    "prod-core",
						TargetName:  "vm-r1",
						Spec: makeStruct(t, map[string]any{
							"id": "vm-r1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
							"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.71"}},
						}),
					},
				},
			}))
			if err != nil {
				t.Fatalf("swap1 vm-r1: %v", err)
			}
			rev2 := swap1Resp.Msg.Receipt.Revision.Id
			syncer.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-cpreginv-2", "Running", []string{"10.20.1.71"}))
			syncer.HandleVMIDelete(makeVMIUnstructured("prod-core", "vm-r1", "vmi-cpreginv-1", "Succeeded", nil))
			syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+rev2, "", true, false, "ReconciliationSucceeded"))
			cpBridge.recordLiveSwapSettledIP(rev2, "vm-r1", "10.20.1.71")

			pauseMu.Lock()
			pauseArmed = true
			pauseMu.Unlock()

			swap2ErrCh := make(chan error, 1)
			go func() {
				_, sErr := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
					Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
					Comment: "Begin swap vm-r1 to 10.20.1.72 (paused before register)",
					Operations: []*arkv1.TransactionOperation{
						{
							OperationId: "op-cpreginv-s2",
							Action:      arkv1.OperationAction_OPERATION_ACTION_UPDATE,
							Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
							TenantId:    "prod-core",
							TargetName:  "vm-r1",
							Spec: makeStruct(t, map[string]any{
								"id": "vm-r1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
								"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.72"}},
							}),
						},
					},
				}))
				swap2ErrCh <- sErr
			}()
			<-swap2Committed

			pauseMu.Lock()
			rev3 := pausedSwapRevID
			priorBatchID := pausedSwapBatchID
			pauseMu.Unlock()
			cpBridge.recordLiveBeginIPSwap(rev3, "vm-r1", "10.20.1.72")

			if _, err := actClient.GetRevisionSnapshot(ctx, connect.NewRequest(&arkv1.GetRevisionSnapshotRequest{
				TenantId:   "prod-core",
				RevisionId: rev1,
			})); err != nil {
				close(releaseSwap2Reg)
				t.Fatalf("GetRevisionSnapshot: %v", err)
			}
			simResp, err := tmClient.SimulateCherryPickRestore(ctx, connect.NewRequest(&arkv1.SimulateCherryPickRestoreRequest{
				TenantId:         "prod-core",
				SourceRevisionId: rev1,
				ResourceKind:     "virtual-machine",
				TargetName:       "vm-r1",
			}))
			if err != nil || !simResp.Msg.Impact.GetSafeDryRunPassed() {
				close(releaseSwap2Reg)
				t.Fatalf("SimulateCherryPickRestore = (%+v, %v)", simResp, err)
			}

			bw.SetRuntimeHooks(cpBridge.liveHooks(store))
			execResp, err := tmClient.ExecuteCherryPickRestore(ctx, connect.NewRequest(&arkv1.ExecuteCherryPickRestoreRequest{
				TenantId:               "prod-core",
				SourceRevisionId:       rev1,
				ResourceKind:           "virtual-machine",
				TargetName:             "vm-r1",
				ExpectedHeadRevisionId: rev3,
			}))
			if err != nil {
				close(releaseSwap2Reg)
				t.Fatalf("ExecuteCherryPickRestore(rev1/10.20.1.73): %v", err)
			}
			cpRev := execResp.Msg.Receipt.Revision.Id
			cpBridge.mu.Lock()
			cpBatchID := cpBridge.lastBatchID
			cpBridge.mu.Unlock()
			if cpBatchID == "" || cpBatchID == priorBatchID {
				close(releaseSwap2Reg)
				t.Fatalf("expected CP batch to register before paused prior=%q, got cp=%q", priorBatchID, cpBatchID)
			}

			applyCPCutover := func() {
				syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+cpRev, "", true, false, "ReconciliationSucceeded"))
				syncer.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-cpreginv-3", "Running", []string{"10.20.1.73"}))
				syncer.HandleVMIDelete(makeVMIUnstructured("prod-core", "vm-r1", "vmi-cpreginv-2", "Succeeded", nil))
			}

			if tc.settleBeforeLateReg {
				applyCPCutover()
				if _, ph, ok := bw.ActiveBatch(cpBatchID); !ok || ph != "Done" {
					close(releaseSwap2Reg)
					t.Fatalf("expected cpBatch %s Done before late prior reg, got (%q, %v)", cpBatchID, ph, ok)
				}
				close(releaseSwap2Reg)
				if sErr := <-swap2ErrCh; sErr != nil {
					t.Fatalf("late swap2 resume: %v", sErr)
				}
				if _, ph, ok := bw.ActiveBatch(priorBatchID); !ok || ph != "Done" {
					t.Fatalf("expected late prior batch %s auto-settled Done, got (%q, %v)", priorBatchID, ph, ok)
				}
				if unsettledBefore, err := eng.ListUnsettledPendingBatches(); err != nil || len(unsettledBefore) != 0 {
					t.Fatalf("expected 0 unsettled batches after auto-settled late prior swap, got (%+v, %v)", unsettledBefore, err)
				}
			} else {
				close(releaseSwap2Reg)
				if sErr := <-swap2ErrCh; sErr != nil {
					t.Fatalf("late swap2 resume: %v", sErr)
				}
				applyCPCutover()
				if unsettledBefore, err := eng.ListUnsettledPendingBatches(); err != nil || len(unsettledBefore) != 1 || unsettledBefore[0].BatchID != priorBatchID {
					t.Fatalf("expected 1 unsettled prior swap batch %s in Git before restart, got (%+v, %v)", priorBatchID, unsettledBefore, err)
				}
			}

			if owner, taken := store.HasIP("10.20.1.71"); taken {
				t.Fatalf("expected prior swap old IP 10.20.1.71 released, held by %q", owner)
			}
			if owner, taken := store.HasIP("10.20.1.72"); taken {
				t.Fatalf("expected prior swap new IP 10.20.1.72 released, held by %q", owner)
			}
			if owner, taken := store.HasIP("10.20.1.73"); !taken || owner != "vm-r1" {
				t.Fatalf("expected restored IP 10.20.1.73 kept for vm-r1, got (%q, %v)", owner, taken)
			}

			eng2, err := gitengine.OpenBare(repoDir, gitengine.NewMutexLease())
			if err != nil {
				t.Fatalf("OpenBare restart 3-IP reg inversion: %v", err)
			}
			store2 := cache.NewStore(true)
			val2 := validator.NewValidator(store2, validator.StandaloneDryRunner{})
			bw2 := watchdog.NewBatchWatchdog(store2, eng2, val2, nil)
			if recCnt, recErr := bw2.RecoverPendingBatches(ctx); recErr != nil || recCnt != 0 {
				t.Fatalf("RecoverPendingBatches restart 3-IP reg inversion = (%d, %v), want (0, nil)", recCnt, recErr)
			}
			if err := store2.Seed(ctx, eng2); err != nil {
				t.Fatalf("Seed restart 3-IP reg inversion: %v", err)
			}
			if files, fErr := eng2.CurrentTreeFiles(); fErr == nil && len(files) > 0 {
				store2.SyncFromGitTree(files, nil)
			}
			if unsettledAfter, err := eng2.ListUnsettledPendingBatches(); err != nil || len(unsettledAfter) != 0 {
				t.Fatalf("expected 0 unsettled batches after restart recovery, got (%+v, %v)", unsettledAfter, err)
			}
			if owner, taken := store2.HasIP("10.20.1.71"); taken {
				t.Fatalf("expected retired IP 10.20.1.71 still free after restart, held by %q", owner)
			}
			if owner, taken := store2.HasIP("10.20.1.72"); taken {
				t.Fatalf("expected retired IP 10.20.1.72 still free after restart, held by %q", owner)
			}
			if owner, taken := store2.HasIP("10.20.1.73"); !taken || owner != "vm-r1" {
				t.Fatalf("expected restored IP 10.20.1.73 retained after restart, got (%q, %v)", owner, taken)
			}
			if !tc.settleBeforeLateReg {
				cpBridge.recordPostSettleRestartRecover(store2)
			}

			_ = rec.Close()
			runServerEverystateConform(
				t,
				"../../../ark-planning/specs/tla/CherryPickRestoreOverlap3IP.cfg",
				"../../../ark-planning/specs/tla/CherryPickRestore.tla",
				tracePath,
			)

			srv2 := NewServerWithOptions(store2, eng2, val2, upgrade.NewManager(store2, eng2, nil), nil, ServerOptions{
				BatchWatchdog: bw2,
			})
			ts2 := httptest.NewServer(srv2.Handler())
			defer ts2.Close()
			txClient2 := arkv1connect.NewTransactionServiceClient(ts2.Client(), ts2.URL)

			for i, ip := range []string{"10.20.1.71", "10.20.1.72"} {
				name := "vm-cpreginv-reuse-a"
				if i == 1 {
					name = "vm-cpreginv-reuse-b"
				}
				if _, err := txClient2.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
					Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
					Comment: "Reuse freed " + ip,
					Operations: []*arkv1.TransactionOperation{
						{
							OperationId: "op-cpreginv-reuse-" + name,
							Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
							Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
							TenantId:    "prod-core",
							TargetName:  name,
							Spec: makeStruct(t, map[string]any{
								"id": name, "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
								"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": ip}},
							}),
						},
					},
				})); err != nil {
					t.Fatalf("expected reuse of freed IP %s for %s after reg inversion conform restart, got %v", ip, name, err)
				}
			}
		})
	}
}

func TestRealRPCStagedConformUpdateDeleteRegistrationInversion(t *testing.T) {
	ctx := context.Background()

	for _, tc := range []struct {
		name                string
		settleBeforeLateReg bool
	}{
		{name: "prior_registers_before_delete_settle", settleBeforeLateReg: false},
		{name: "prior_registers_after_delete_settle", settleBeforeLateReg: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tmpDir := t.TempDir()
			tracePath := filepath.Join(tmpDir, "rpc_staged_update_delete_reg_inversion.ndjson")
			rec, err := trace.NewFileRecorder(tracePath)
			if err != nil {
				t.Fatalf("NewFileRecorder: %v", err)
			}
			t.Cleanup(func() { _ = rec.Close() })

			repoDir := filepath.Join(tmpDir, "state.git")
			eng, err := gitengine.OpenBare(repoDir, gitengine.NewMutexLease())
			if err != nil {
				t.Fatalf("OpenBare: %v", err)
			}
			store := cache.NewStore(true)
			if err := store.Seed(ctx, eng); err != nil {
				t.Fatalf("Seed: %v", err)
			}
			seedHead, err := eng.HeadRevision()
			if err != nil {
				t.Fatalf("HeadRevision: %v", err)
			}
			bridge := newStagedRPCTraceBridge3IP(t, rec, store, seedHead)

			val := validator.NewValidator(store, validator.StandaloneDryRunner{})
			bw := watchdog.NewBatchWatchdog(store, eng, val, nil)
			bw.SetRuntimeHooks(bridge.watchdogHooks())
			syncer := k8s.NewClusterSyncer(nil, store, "")
			syncer.SetBatchObserver(bw)
			srv := NewServerWithOptions(store, eng, val, upgrade.NewManager(store, eng, nil), nil, ServerOptions{
				BatchWatchdog:  bw,
				StagedObserver: bridge,
			})
			ts := httptest.NewServer(srv.Handler())
			defer ts.Close()

			txClient := arkv1connect.NewTransactionServiceClient(ts.Client(), ts.URL)

			bridge.setSuppressEvents(true)
			seedReq := connect.NewRequest(&arkv1.CommitTransactionRequest{
				Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
				Comment: "Seed vm-r1 at 10.20.1.71",
				Operations: []*arkv1.TransactionOperation{
					{
						OperationId: "op-3ip-ud-seed",
						Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
						Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
						TenantId:    "prod-core",
						TargetName:  "vm-r1",
						Spec: makeStruct(t, map[string]any{
							"id": "vm-r1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
							"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.71"}},
						}),
					},
				},
			})
			seedReq.Header().Set("Authorization", "Bearer user:alice@ark.io")
			seedResp, err := txClient.CommitTransaction(ctx, seedReq)
			if err != nil {
				t.Fatalf("seed create vm-r1: %v", err)
			}
			rev1 := seedResp.Msg.Receipt.Revision.Id
			syncer.HandleVMUpsert(makeVMCR("prod-core", "vm-r1", "Running", 2))
			syncer.HandleVMIUpsert(makeVMIUnstructured("prod-core", "vm-r1", "vmi-ud-1", "Running", []string{"10.20.1.71"}))
			syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+rev1, "", true, false, "ReconciliationSucceeded"))
			bridge.setSuppressEvents(false)
			bridge.recordSeedRunningWorkload(rev1, "vm-r1", "10.20.1.71", 1)

			tx1Committed := make(chan struct{})
			releaseTx1Reg := make(chan struct{})
			var tx1BatchID string
			bridge.setOnCommitHandoff(func(batchID string) {
				bridge.setOnCommitHandoff(nil)
				tx1BatchID = batchID
				close(tx1Committed)
				<-releaseTx1Reg
			})

			tx1ErrCh := make(chan error, 1)
			go func() {
				tx1Req := connect.NewRequest(&arkv1.CommitTransactionRequest{
					Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
					Comment: "Update vm-r1 to 10.20.1.72",
					Operations: []*arkv1.TransactionOperation{
						{
							OperationId: "op-3ip-ud-tx1",
							Action:      arkv1.OperationAction_OPERATION_ACTION_UPDATE,
							Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
							TenantId:    "prod-core",
							TargetName:  "vm-r1",
							Spec: makeStruct(t, map[string]any{
								"id": "vm-r1", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
								"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.72"}},
							}),
						},
					},
				})
				tx1Req.Header().Set("Authorization", "Bearer user:alice@ark.io")
				_, uErr := txClient.CommitTransaction(ctx, tx1Req)
				tx1ErrCh <- uErr
			}()
			<-tx1Committed

			tx2Req := connect.NewRequest(&arkv1.CommitTransactionRequest{
				Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
				Comment: "Delete vm-r1 overtaking unwatched update",
				Operations: []*arkv1.TransactionOperation{
					{
						OperationId: "op-3ip-ud-tx2",
						Action:      arkv1.OperationAction_OPERATION_ACTION_DELETE,
						Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
						TenantId:    "prod-core",
						TargetName:  "vm-r1",
					},
				},
			})
			tx2Req.Header().Set("Authorization", "Bearer user:alice@ark.io")
			tx2Resp, err := txClient.CommitTransaction(ctx, tx2Req)
			if err != nil {
				close(releaseTx1Reg)
				t.Fatalf("tx2 delete vm-r1: %v", err)
			}
			rev3 := tx2Resp.Msg.Receipt.Revision.Id
			bridge.mu.Lock()
			tx2BatchID := bridge.lastBatchID
			bridge.mu.Unlock()
			if tx2BatchID == "" || tx2BatchID == tx1BatchID {
				close(releaseTx1Reg)
				t.Fatalf("expected tx2 to register before paused tx1=%q, got tx2=%q", tx1BatchID, tx2BatchID)
			}

			applyDeleteStop := func() {
				syncer.HandleFluxKustomizationUpsert(makeFluxKustomizationUnstructured("main@sha1:"+rev3, "", true, false, "ReconciliationSucceeded"))
				syncer.HandleVMDelete(makeVMCR("prod-core", "vm-r1", "Stopped", 2))
				syncer.HandleVMIDelete(makeVMIUnstructured("prod-core", "vm-r1", "vmi-ud-1", "Succeeded", nil))
			}

			if tc.settleBeforeLateReg {
				applyDeleteStop()
				if _, phase, ok := bw.ActiveBatch(tx2BatchID); !ok || phase != "Done" {
					close(releaseTx1Reg)
					t.Fatalf("expected tx2 Done before late tx1 reg, got (%q, %v)", phase, ok)
				}
				close(releaseTx1Reg)
				if uErr := <-tx1ErrCh; uErr != nil {
					t.Fatalf("late tx1 resume: %v", uErr)
				}
			} else {
				close(releaseTx1Reg)
				if uErr := <-tx1ErrCh; uErr != nil {
					t.Fatalf("late tx1 resume: %v", uErr)
				}
				applyDeleteStop()
			}

			if _, phase, ok := bw.ActiveBatch(tx2BatchID); !ok || phase != "Done" {
				t.Fatalf("expected tx2 settled Done, got (%q, %v)", phase, ok)
			}
			if _, ok := store.GetWorkload("prod-core", "vm-r1"); ok {
				t.Fatal("expected deleted vm-r1 absent from store")
			}
			if tc.settleBeforeLateReg {
				if _, phase, ok := bw.ActiveBatch(tx1BatchID); !ok || phase != "Done" {
					t.Fatalf("expected late tx1 auto-settled Done, got (%q, %v)", phase, ok)
				}
				if unsettledBefore, err := eng.ListUnsettledPendingBatches(); err != nil || len(unsettledBefore) != 0 {
					t.Fatalf("expected 0 unsettled batches after auto-settled late tx1, got (%+v, %v)", unsettledBefore, err)
				}
			} else {
				if _, phase, ok := bw.ActiveBatch(tx1BatchID); !ok || phase == "Done" {
					t.Fatalf("expected tx1 still unsettled in Git before restart, got (%q, %v)", phase, ok)
				}
				if unsettledBefore, err := eng.ListUnsettledPendingBatches(); err != nil || len(unsettledBefore) != 1 || unsettledBefore[0].BatchID != tx1BatchID {
					t.Fatalf("expected only %s unsettled before restart, got (%+v, %v)", tx1BatchID, unsettledBefore, err)
				}
			}
			if owner, taken := store.HasIP("10.20.1.71"); taken {
				t.Fatalf("expected retired IP 10.20.1.71 released, held by %q", owner)
			}
			if owner, taken := store.HasIP("10.20.1.72"); taken {
				t.Fatalf("expected superseded IP 10.20.1.72 released, held by %q", owner)
			}

			eng2, err := gitengine.OpenBare(repoDir, gitengine.NewMutexLease())
			if err != nil {
				t.Fatalf("OpenBare restart: %v", err)
			}
			store2 := cache.NewStore(true)
			val2 := validator.NewValidator(store2, validator.StandaloneDryRunner{})
			bw2 := watchdog.NewBatchWatchdog(store2, eng2, val2, nil)
			recovered, err := bw2.RecoverPendingBatches(ctx)
			if err != nil || recovered != 0 {
				t.Fatalf("RecoverPendingBatches restart = (%d, %v), want (0, nil)", recovered, err)
			}
			if err := store2.Seed(ctx, eng2); err != nil {
				t.Fatalf("Seed restart: %v", err)
			}
			if files, fErr := eng2.CurrentTreeFiles(); fErr == nil && len(files) > 0 {
				store2.SyncFromGitTree(files, nil)
			}
			if unsettledAfter, err := eng2.ListUnsettledPendingBatches(); err != nil || len(unsettledAfter) != 0 {
				t.Fatalf("expected 0 unsettled batches after restart recovery, got (%+v, %v)", unsettledAfter, err)
			}
			if owner, taken := store2.HasIP("10.20.1.71"); taken {
				t.Fatalf("expected retired IP 10.20.1.71 still free after restart, held by %q", owner)
			}
			if owner, taken := store2.HasIP("10.20.1.72"); taken {
				t.Fatalf("expected retired IP 10.20.1.72 still free after restart, held by %q", owner)
			}
			if !tc.settleBeforeLateReg {
				bridge.recordPostSettleRestartRecover(store2, "tx1", "vm-r1")
			}

			_ = rec.Close()
			runServerEverystateConform(
				t,
				"../../../ark-planning/specs/tla/StagedTransactionOverlap3IP.cfg",
				"../../../ark-planning/specs/tla/StagedTransaction.tla",
				tracePath,
			)

			srv2 := NewServerWithOptions(store2, eng2, val2, upgrade.NewManager(store2, eng2, nil), nil, ServerOptions{
				BatchWatchdog: bw2,
			})
			ts2 := httptest.NewServer(srv2.Handler())
			defer ts2.Close()
			txClient2 := arkv1connect.NewTransactionServiceClient(ts2.Client(), ts2.URL)

			bridge.setSuppressEvents(true)
			for i, ip := range []string{"10.20.1.71", "10.20.1.72"} {
				name := "vm-ud-reuse-a"
				if i == 1 {
					name = "vm-ud-reuse-b"
				}
				reuse := connect.NewRequest(&arkv1.CommitTransactionRequest{
					Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
					Comment: "Reuse freed " + ip,
					Operations: []*arkv1.TransactionOperation{
						{
							OperationId: "op-3ip-ud-reuse-" + name,
							Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
							Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
							TenantId:    "prod-core",
							TargetName:  name,
							Spec: makeStruct(t, map[string]any{
								"id": name, "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
								"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": ip}},
							}),
						},
					},
				})
				reuse.Header().Set("Authorization", "Bearer user:alice@ark.io")
				if _, err := txClient2.CommitTransaction(ctx, reuse); err != nil {
					t.Fatalf("expected reuse of freed IP %s for %s after conform restart, got %v", ip, name, err)
				}
			}
		})
	}
}
