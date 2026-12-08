package k8s

import (
	"sort"
	"strings"
	"time"

	"github.com/ark-cloud-os/ark-control-plane/pkg/trace"
)

type informerTraceAdapter struct {
	rec             *trace.Recorder
	tenant          string
	vmName          string
	baseTime        time.Time
	uidMap          map[string]string
	vmiMap          map[string]string
	ipMap           map[string]string
	vmMaxGen        int
	vmiPhase        map[string]string
	podPhase        map[string]string
	podLastMeta     map[string]launcherPodEntry
	emittedDegraded bool
	emittedFatalVM  bool
}

func isTraceVMISlot(s string) bool {
	return s == "v1" || s == "v2" || s == "v3"
}

func newInformerTraceAdapter(rec *trace.Recorder, tenant, vmName string, baseTime time.Time) *informerTraceAdapter {
	return &informerTraceAdapter{
		rec:         rec,
		tenant:      defaultTenantIfEmpty(tenant),
		vmName:      vmName,
		baseTime:    baseTime,
		uidMap:      make(map[string]string),
		vmiMap:      make(map[string]string),
		ipMap:       make(map[string]string),
		vmiPhase:    map[string]string{"v1": "Absent", "v2": "Absent", "v3": "Absent"},
		podPhase:    map[string]string{"v1": "Absent", "v2": "Absent", "v3": "Absent"},
		podLastMeta: make(map[string]launcherPodEntry),
	}
}

func (s *ClusterSyncer) SetInformerTraceRecorder(rec *trace.Recorder, tenant, vmName string, baseTime time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if rec == nil {
		s.traceAdapter = nil
		return
	}
	s.traceAdapter = newInformerTraceAdapter(rec, tenant, vmName, baseTime)
}

func (s *ClusterSyncer) RecordInitialInformerState() error {
	s.mu.Lock()
	a := s.traceAdapter
	if a == nil || a.rec == nil {
		s.mu.Unlock()
		return nil
	}
	rt := s.vmRuntime[a.tenant+"/"+a.vmName]
	state := a.buildStateLocked(rt)
	rec := a.rec
	s.mu.Unlock()
	return rec.Record(trace.Observation{State: state})
}

func (a *informerTraceAdapter) matchesVM(tenant, vmName string) bool {
	return defaultTenantIfEmpty(tenant) == a.tenant && vmName == a.vmName
}

func (a *informerTraceAdapter) canonUID(uid, emptyVal string) string {
	if uid == "" {
		return emptyVal
	}
	if mapped, ok := a.uidMap[uid]; ok {
		return mapped
	}
	switch len(a.uidMap) {
	case 0:
		a.uidMap[uid] = "u1"
	case 1:
		a.uidMap[uid] = "u2"
	default:
		a.uidMap[uid] = "u2"
	}
	return a.uidMap[uid]
}

func (a *informerTraceAdapter) lookupUID(uid, emptyVal string) string {
	if uid == "" {
		return emptyVal
	}
	if mapped, ok := a.uidMap[uid]; ok {
		return mapped
	}
	return emptyVal
}

func (a *informerTraceAdapter) canonVMI(vmiKey, vmiName string) string {
	key := vmiKey
	if key == "" {
		key = vmiName
	}
	if key == "" {
		return "none"
	}
	if mapped, ok := a.vmiMap[key]; ok {
		return mapped
	}
	switch len(a.vmiMap) {
	case 0:
		a.vmiMap[key] = "v1"
	case 1:
		a.vmiMap[key] = "v2"
	default:
		a.vmiMap[key] = "v3"
	}
	return a.vmiMap[key]
}

func (a *informerTraceAdapter) lookupVMI(vmiKey, vmiName string) string {
	key := vmiKey
	if key == "" {
		key = vmiName
	}
	if key == "" {
		return "none"
	}
	if mapped, ok := a.vmiMap[key]; ok {
		return mapped
	}
	return "none"
}

func (a *informerTraceAdapter) canonIP(ips []string) string {
	if len(ips) == 0 || ips[0] == "" {
		return "none"
	}
	ip := ips[0]
	if mapped, ok := a.ipMap[ip]; ok {
		return mapped
	}
	switch len(a.ipMap) {
	case 0:
		a.ipMap[ip] = "ip1"
	case 1:
		a.ipMap[ip] = "ip2"
	default:
		a.ipMap[ip] = "ip2"
	}
	return a.ipMap[ip]
}

func (a *informerTraceAdapter) lookupIP(ips []string) string {
	if len(ips) == 0 || ips[0] == "" {
		return "none"
	}
	if mapped, ok := a.ipMap[ips[0]]; ok {
		return mapped
	}
	return "none"
}

func (a *informerTraceAdapter) canonGen(gen int64) int {
	if gen <= 0 {
		return 0
	}
	if gen <= 2 {
		return int(gen)
	}
	return 3
}

func (a *informerTraceAdapter) canonTime(t time.Time, observed bool) int {
	if t.IsZero() {
		if !observed {
			return 0
		}
		return 1
	}
	if a.baseTime.IsZero() {
		a.baseTime = t
		return 1
	}
	if t.After(a.baseTime) {
		return 2
	}
	return 1
}

func normalizeTracePhase(phase string) string {
	switch strings.ToLower(strings.TrimSpace(phase)) {
	case "running":
		return "Running"
	case "failed":
		return "Failed"
	case "succeeded":
		return "Succeeded"
	case "pending":
		return "Pending"
	case "deleted":
		return "Deleted"
	default:
		if strings.TrimSpace(phase) == "" {
			return "Absent"
		}
		return phase
	}
}

func (a *informerTraceAdapter) recordVMUpsertLocked(
	rt *vmRuntimeState,
	sameUID bool,
	rawUID string,
	rawGen int64,
	rawDesiredIPs []string,
	rawActiveUID string,
	rawActiveName string,
	fatalStatus bool,
	degradedEmitted bool,
) (*trace.Recorder, trace.Observation) {
	inUID := a.canonUID(rawUID, "none")
	inGen := a.canonGen(rawGen)
	inDesiredIP := a.canonIP(rawDesiredIPs)
	inActiveVMI := a.canonVMI(rawActiveUID, rawActiveName)
	if !sameUID {
		a.vmMaxGen = inGen
	} else if inGen > a.vmMaxGen {
		a.vmMaxGen = inGen
	}
	if degradedEmitted {
		a.emittedDegraded = true
	}
	if fatalStatus {
		a.emittedFatalVM = true
	}
	return a.rec, trace.Observation{
		Action: "VMUpsert",
		Params: []any{inUID, inGen, inDesiredIP, inActiveVMI, fatalStatus},
		State:  a.buildStateLocked(rt),
	}
}

func (a *informerTraceAdapter) recordVMDeleteLocked(rt *vmRuntimeState) (*trace.Recorder, trace.Observation) {
	return a.rec, trace.Observation{
		Action: "VMDelete",
		Params: nil,
		State:  a.buildStateLocked(rt),
	}
}

func (a *informerTraceAdapter) recordVMIUpsertLocked(
	rt *vmRuntimeState,
	vmiKey string,
	vmiName string,
	inOwnerRaw string,
	inGenRaw int64,
	inIPsRaw []string,
	inTimeRaw time.Time,
	inPhaseRaw string,
	degradedEmitted bool,
) (*trace.Recorder, trace.Observation) {
	slot := a.canonVMI(vmiKey, vmiName)
	inOwner := a.canonUID(inOwnerRaw, "unknown")
	inGen := a.canonGen(inGenRaw)
	inIP := a.canonIP(inIPsRaw)
	inTime := a.canonTime(inTimeRaw, true)
	inPhase := normalizeTracePhase(inPhaseRaw)
	if isTraceVMISlot(slot) {
		a.vmiPhase[slot] = inPhase
	}
	if degradedEmitted {
		a.emittedDegraded = true
	}
	return a.rec, trace.Observation{
		Action: "VMIUpsert",
		Params: []any{slot, inOwner, inGen, inIP, inTime, inPhase},
		State:  a.buildStateLocked(rt),
	}
}

func (a *informerTraceAdapter) recordVMIDeleteLocked(rt *vmRuntimeState, vmiKey, vmiName string, degradedEmitted bool) (*trace.Recorder, trace.Observation) {
	slot := a.canonVMI(vmiKey, vmiName)
	if isTraceVMISlot(slot) {
		a.vmiPhase[slot] = "Deleted"
	}
	if degradedEmitted {
		a.emittedDegraded = true
	}
	return a.rec, trace.Observation{
		Action: "VMIDelete",
		Params: []any{slot},
		State:  a.buildStateLocked(rt),
	}
}

func (a *informerTraceAdapter) recordLauncherPodUpsertLocked(
	rt *vmRuntimeState,
	vmiKey string,
	vmiName string,
	inOwnerRaw string,
	inGenRaw int64,
	inIPsRaw []string,
	inTimeRaw time.Time,
	inPhaseRaw string,
	podSnapshot launcherPodEntry,
	degradedEmitted bool,
) (*trace.Recorder, trace.Observation) {
	slot := a.canonVMI(vmiKey, vmiName)
	inOwner := a.canonUID(inOwnerRaw, "unknown")
	inGen := a.canonGen(inGenRaw)
	inIP := a.canonIP(inIPsRaw)
	inTime := a.canonTime(inTimeRaw, true)
	inPhase := normalizeTracePhase(inPhaseRaw)
	if isTraceVMISlot(slot) {
		a.podPhase[slot] = inPhase
		a.podLastMeta[slot] = podSnapshot
	}
	if degradedEmitted {
		a.emittedDegraded = true
	}
	return a.rec, trace.Observation{
		Action: "LauncherPodUpsert",
		Params: []any{slot, inOwner, inGen, inIP, inTime, inPhase},
		State:  a.buildStateLocked(rt),
	}
}

func (a *informerTraceAdapter) recordLauncherPodDeleteLocked(
	rt *vmRuntimeState,
	vmiKey string,
	vmiName string,
	podSnapshot launcherPodEntry,
	hasSnapshot bool,
	degradedEmitted bool,
) (*trace.Recorder, trace.Observation) {
	slot := a.canonVMI(vmiKey, vmiName)
	if isTraceVMISlot(slot) {
		a.podPhase[slot] = "Deleted"
		if hasSnapshot {
			a.podLastMeta[slot] = podSnapshot
		}
	}
	if degradedEmitted {
		a.emittedDegraded = true
	}
	return a.rec, trace.Observation{
		Action: "LauncherPodDelete",
		Params: []any{slot},
		State:  a.buildStateLocked(rt),
	}
}

func (a *informerTraceAdapter) buildStateLocked(rt *vmRuntimeState) map[string]any {
	slots := []string{"v1", "v2", "v3"}

	vmPresent := false
	vmDeleted := false
	vmUID := "none"
	vmGen := 0
	vmDesiredIP := "none"
	activeVMI := "none"
	staleActiveVMIs := make([]string, 0)
	pendingFailures := make([]string, 0)
	nextSeq := 0

	vmiObserved := map[string]bool{"v1": false, "v2": false, "v3": false}
	vmiPhase := map[string]string{"v1": a.vmiPhase["v1"], "v2": a.vmiPhase["v2"], "v3": a.vmiPhase["v3"]}
	vmiOwner := map[string]string{"v1": "unknown", "v2": "unknown", "v3": "unknown"}
	vmiGen := map[string]int{"v1": 0, "v2": 0, "v3": 0}
	vmiIP := map[string]string{"v1": "none", "v2": "none", "v3": "none"}
	vmiTime := map[string]int{"v1": 0, "v2": 0, "v3": 0}
	vmiSeq := map[string]int{"v1": 0, "v2": 0, "v3": 0}
	everActiveVMI := map[string]bool{"v1": false, "v2": false, "v3": false}

	podPhase := map[string]string{"v1": a.podPhase["v1"], "v2": a.podPhase["v2"], "v3": a.podPhase["v3"]}
	podOwner := map[string]string{"v1": "unknown", "v2": "unknown", "v3": "unknown"}
	podGen := map[string]int{"v1": 0, "v2": 0, "v3": 0}
	podIP := map[string]string{"v1": "none", "v2": "none", "v3": "none"}
	podTime := map[string]int{"v1": 0, "v2": 0, "v3": 0}
	podSeq := map[string]int{"v1": 0, "v2": 0, "v3": 0}
	everActivePod := map[string]bool{"v1": false, "v2": false, "v3": false}

	if rt != nil {
		vmPresent = rt.vmPresent
		vmDeleted = rt.vmDeleted
		vmUID = a.lookupUID(rt.vmUID, "none")
		vmGen = a.canonGen(rt.vmGeneration)
		vmDesiredIP = a.lookupIP(rt.desiredIPs)
		activeVMI = a.lookupVMI(rt.activeVMIUID, rt.activeVMIName)
		nextSeq = int(rt.nextRuntimeSeq)

		staleSeen := make(map[string]bool)
		for uid := range rt.staleActiveVMIUIDs {
			s := a.lookupVMI(uid, "")
			if isTraceVMISlot(s) && !staleSeen[s] {
				staleSeen[s] = true
				staleActiveVMIs = append(staleActiveVMIs, s)
			}
		}
		for name := range rt.staleActiveVMINames {
			for key, meta := range rt.vmiMetaByKey {
				if meta.name != name || key != meta.name {
					continue
				}
				s := a.lookupVMI(key, meta.name)
				if isTraceVMISlot(s) && !staleSeen[s] {
					staleSeen[s] = true
					staleActiveVMIs = append(staleActiveVMIs, s)
				}
			}
		}
		sort.Strings(staleActiveVMIs)

		pendingSeen := make(map[string]bool)
		for _, pf := range rt.pendingFailures {
			s := a.lookupVMI(pf.vmiKey, pf.vmiName)
			if isTraceVMISlot(s) && !pendingSeen[s] {
				pendingSeen[s] = true
				pendingFailures = append(pendingFailures, s)
			}
		}
		sort.Strings(pendingFailures)

		for key, meta := range rt.vmiMetaByKey {
			slot := a.lookupVMI(key, meta.name)
			if !isTraceVMISlot(slot) {
				continue
			}
			vmiObserved[slot] = true
			vmiOwner[slot] = a.lookupUID(meta.ownerVMUID, "unknown")
			vmiGen[slot] = a.canonGen(meta.vmGen)
			vmiIP[slot] = a.lookupIP(meta.liveIPs)
			vmiTime[slot] = a.canonTime(meta.creationTime, true)
			vmiSeq[slot] = int(rt.vmiSeqByKey[key])
		}
		for key, active := range rt.everActiveVMI {
			if !active {
				continue
			}
			name := ""
			if meta, ok := rt.vmiMetaByKey[key]; ok {
				name = meta.name
			}
			slot := a.lookupVMI(key, name)
			if isTraceVMISlot(slot) {
				everActiveVMI[slot] = true
			}
		}
		for _, slot := range slots {
			for key, meta := range rt.vmiMetaByKey {
				if meta.name != "" && key == meta.name && a.lookupVMI(key, meta.name) == slot && rt.everActiveVMIName[meta.name] {
					everActiveVMI[slot] = true
				}
			}
			var found launcherPodEntry
			hasPod := false
			for _, pod := range rt.launcherPods {
				if a.lookupVMI(pod.vmiUID, pod.vmiName) == slot {
					found = pod
					hasPod = true
					break
				}
			}
			if !hasPod {
				if last, ok := a.podLastMeta[slot]; ok {
					found = last
					hasPod = true
				}
			}
			if hasPod {
				podOwner[slot] = a.lookupUID(found.ownerVMUID, "unknown")
				podGen[slot] = a.canonGen(found.vmGen)
				podIP[slot] = a.lookupIP(found.liveIPs)
				podTime[slot] = a.canonTime(found.creationTime, true)
				podSeq[slot] = int(found.seq)
				if found.vmiUID == "" && found.vmiName != "" && rt.everActiveVMIName[found.vmiName] {
					everActiveVMI[slot] = true
				}
				if found.uid != "" && rt.everActivePod[found.uid] {
					everActivePod[slot] = true
					everActiveVMI[slot] = true
				}
			}
		}
	}

	return map[string]any{
		"vmPresent":       vmPresent,
		"vmDeleted":       vmDeleted,
		"vmUID":           vmUID,
		"vmGen":           vmGen,
		"vmMaxGen":        a.vmMaxGen,
		"vmDesiredIP":     vmDesiredIP,
		"activeVMI":       activeVMI,
		"staleActiveVMIs": staleActiveVMIs,
		"vmiObserved":     vmiObserved,
		"vmiPhase":        vmiPhase,
		"vmiOwner":        vmiOwner,
		"vmiGen":          vmiGen,
		"vmiIP":           vmiIP,
		"vmiTime":         vmiTime,
		"vmiSeq":          vmiSeq,
		"everActiveVMI":   everActiveVMI,
		"podPhase":        podPhase,
		"podOwner":        podOwner,
		"podGen":          podGen,
		"podIP":           podIP,
		"podTime":         podTime,
		"podSeq":          podSeq,
		"everActivePod":   everActivePod,
		"nextSeq":         nextSeq,
		"pendingFailures": pendingFailures,
		"emittedDegraded": a.emittedDegraded,
		"emittedFatalVM":  a.emittedFatalVM,
	}
}
