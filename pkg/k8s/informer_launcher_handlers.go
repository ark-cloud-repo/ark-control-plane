package k8s

import (
	"strings"

	"github.com/ark-cloud-os/ark-control-plane/pkg/trace"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

func (s *ClusterSyncer) onLauncherPodUpsert(u *unstructured.Unstructured) {
	tenant, vmName, vmiUID := s.resolveLauncherPodOwner(u)
	if vmName == "" {
		return
	}
	podKey := runtimeObjKey(u)
	podTime := u.GetCreationTimestamp().Time
	failDeletion := u.GetDeletionTimestamp() != nil
	rawPodGen := extractRuntimeGeneration(u)
	rawOwnerVMUID := extractOwnerUIDByKind(u, "VirtualMachine")
	podGen := rawPodGen
	var ownerVMIName string
	for _, ref := range u.GetOwnerReferences() {
		if ref.Kind == "VirtualMachineInstance" {
			ownerVMIName = ref.Name
			break
		}
	}
	phase, _, _ := unstructured.NestedString(u.Object, "status", "phase")
	rawPodIPs := extractPodLiveIPs(u)
	podIPs := rawPodIPs
	isFailed := strings.EqualFold(phase, "Failed")
	isSucceeded := strings.EqualFold(phase, "Succeeded")
	isTerminal := isFailed || isSucceeded

	s.mu.Lock()
	rt := s.ensureVMRuntimeLocked(tenant, vmName)
	rt.everHadRuntime = true
	if rt.ownerID == "" {
		rt.ownerID = vmName
	}
	ownerID := rt.ownerID
	podSeq := ensureRuntimeSeqLocked(rt, &rt.podSeqByKey, podKey)
	if vmiUID != "" {
		if rt.podSeqByVMIKey[vmiUID] == 0 {
			rt.podSeqByVMIKey[vmiUID] = podSeq
		}
	} else if ownerVMIName != "" && rt.podSeqByVMIName[ownerVMIName] == 0 {
		rt.podSeqByVMIName[ownerVMIName] = podSeq
	}
	wasEverActive := rt.everActivePod[podKey]

	ownerMeta, hasOwnerMeta := rt.vmiMetaByKey[vmiUID]
	ownerActive, ownsActive := rt.vmis[vmiUID]
	ownerVMUID := rawOwnerVMUID
	ownerVCPU := uint32(0)
	if ownsActive {
		if ownerVMUID == "" {
			ownerVMUID = ownerActive.ownerVMUID
		}
		ownerVCPU = ownerActive.vcpu
		if podGen == 0 {
			podGen = ownerActive.vmGen
		}
	} else if hasOwnerMeta {
		if ownerVMUID == "" {
			ownerVMUID = ownerMeta.ownerVMUID
		}
		ownerVCPU = ownerMeta.vcpu
		if podGen == 0 {
			podGen = ownerMeta.vmGen
		}
	}
	podSnapshot := launcherPodEntry{
		uid:          podKey,
		name:         u.GetName(),
		vmiUID:       vmiUID,
		vmiName:      ownerVMIName,
		ownerVMUID:   ownerVMUID,
		vmGen:        podGen,
		creationTime: podTime,
		seq:          podSeq,
		phase:        phase,
		liveIPs:      podIPs,
	}
	if isTerminal {
		delete(rt.launcherPods, podKey)
	} else {
		rt.everActivePod[podKey] = true
		if vmiUID != "" {
			rt.everActiveVMI[vmiUID] = true
		} else if ownerVMIName != "" {
			rt.everActiveVMIName[ownerVMIName] = true
		}
		rt.launcherPods[podKey] = podSnapshot
	}
	failKey := vmiUID
	if failKey == "" {
		failKey = ownerVMIName
	}
	if failKey == "" {
		failKey = podKey
	}
	hasActiveVMI, aggStatus, aggDetail, hasActivePods, aggIPs := summarizeVMRuntimeLocked(rt)
	desiredIPs, desiredVCPU, staleVMCallback := s.desiredVMSpecLocked(tenant, vmName, rt)
	supersededFailure := false
	deferThis := false
	emitThis := false
	refTime := podTime
	refName := ownerVMIName
	refIPs := podIPs
	refEverActive := wasEverActive || rt.everActiveVMI[vmiUID] ||
		(vmiUID == "" && ownerVMIName != "" && rt.everActiveVMIName[ownerVMIName])
	if ownsActive {
		if !ownerActive.creationTime.IsZero() {
			refTime = ownerActive.creationTime
		}
		if ownerActive.name != "" {
			refName = ownerActive.name
		}
		if len(refIPs) == 0 {
			refIPs = ownerActive.liveIPs
		}
	} else if hasOwnerMeta {
		if !ownerMeta.creationTime.IsZero() {
			refTime = ownerMeta.creationTime
		}
		if ownerMeta.name != "" {
			refName = ownerMeta.name
		}
		if len(refIPs) == 0 {
			refIPs = ownerMeta.liveIPs
		}
	}
	seqLookupName := ""
	if vmiUID == "" {
		seqLookupName = refName
	}
	failSeq := firstActiveRuntimeSeq(rt, vmiUID, seqLookupName, podKey)
	if isFailed {
		if rt.vmUID != "" && ownerVMUID != "" && ownerVMUID != rt.vmUID {
			supersededFailure = true
		}
		if !supersededFailure && (hasActiveVMI || hasActivePods) {
			if hasActiveVMI {
				for _, entry := range rt.vmis {
					if entry.uid == vmiUID {
						continue
					}
					if isVMIFailureSupersededByEntry(
						rt, failDeletion, staleVMCallback, vmiUID, refName, ownerVMUID, refTime, podGen, ownerVCPU, refIPs, failSeq, refEverActive,
						desiredIPs, desiredVCPU, entry,
					) {
						supersededFailure = true
						break
					}
					if !ownsActive && !hasOwnerMeta && strings.EqualFold(entry.phase, "Running") &&
						!(rt.vmUID != "" && entry.ownerVMUID != "" && entry.ownerVMUID != rt.vmUID) &&
						!(entry.ownerVMUID != "" && ownerVMUID != "" && entry.ownerVMUID != ownerVMUID) &&
						!(rt.vmUID != "" && entry.ownerVMUID == "" && rt.vmGeneration > 0 && entry.vmGen > rt.vmGeneration) &&
						!(rt.vmUID != "" && entry.ownerVMUID == "" && ownerVMUID == rt.vmUID) &&
						!(rt.vmGeneration > 0 && podGen >= rt.vmGeneration && entry.vmGen < rt.vmGeneration) &&
						!(rt.vmGeneration > 0 && entry.vmGen > 0 && entry.vmGen < rt.vmGeneration) &&
						(entry.creationTime.IsZero() || refTime.IsZero() || !refTime.After(entry.creationTime)) &&
						!(entry.vmGen > 0 && podGen > 0 && podGen > entry.vmGen) {
						supersededFailure = true
						break
					}
				}
			}
			if !supersededFailure {
				for _, entry := range rt.launcherPods {
					if isLauncherPodFailureSupersededByPod(
						rt, failDeletion, staleVMCallback, vmiUID, refName, ownerVMUID,
						refTime, podGen, refIPs, failSeq, refEverActive, desiredIPs, desiredVCPU, entry,
					) {
						supersededFailure = true
						break
					}
				}
			}
		}
		if !supersededFailure && rt.vmGeneration > 0 && podGen > 0 && podGen < rt.vmGeneration &&
			!wasEverActive && !ownsActive && !rt.everActiveVMI[vmiUID] &&
			!(vmiUID == "" && ownerVMIName != "" && rt.everActiveVMIName[ownerVMIName]) &&
			!isCurrentActiveVMI(rt, vmiUID, ownerVMIName) {
			supersededFailure = true
		}
		if !supersededFailure {
			if !rt.vmDeleted && isFailureDeferrableByCandidatePod(
				rt, staleVMCallback, vmiUID, refName, ownerVMUID, refTime, podGen, refIPs, failSeq, refEverActive,
				desiredIPs, desiredVCPU,
			) {
				deferThis = true
			} else {
				emitThis = true
			}
		}
	}
	excludeKey := ""
	if isFailed {
		excludeKey = failKey
	}
	flushedPending := s.reevaluatePendingFailuresLocked(tenant, vmName, rt, excludeKey)
	if isFailed {
		if deferThis {
			rt.pendingFailures[failKey] = pendingRuntimeFailure{
				vmiKey:       vmiUID,
				vmiName:      refName,
				ownerVMUID:   ownerVMUID,
				vmGen:        podGen,
				vcpu:         ownerVCPU,
				liveIPs:      append([]string(nil), refIPs...),
				creationTime: refTime,
				seq:          failSeq,
				everActive:   refEverActive,
				failDeletion: failDeletion,
				fromVMI:      false,
			}
		} else {
			delete(rt.pendingFailures, failKey)
		}
	}
	emitDegraded := emitThis || flushedPending
	hasPending := len(rt.pendingFailures) > 0
	vmPresent := rt.vmPresent
	vmDeleted := rt.vmDeleted
	var traceRec *trace.Recorder
	var traceObs trace.Observation
	if s.traceAdapter != nil && s.traceAdapter.matchesVM(tenant, vmName) {
		traceRec, traceObs = s.traceAdapter.recordLauncherPodUpsertLocked(
			rt, vmiUID, ownerVMIName, rawOwnerVMUID, rawPodGen, rawPodIPs, podTime, phase,
			podSnapshot, emitDegraded && s.batchObserver != nil,
		)
	}
	if !hasActiveVMI && !hasActivePods && !hasPending && (vmDeleted || !vmPresent) {
		delete(s.vmRuntime, tenant+"/"+vmName)
	}
	s.mu.Unlock()

	if traceRec != nil {
		_ = traceRec.Record(traceObs)
	}

	s.emitVMRuntimeObservation(
		tenant, vmName, ownerID,
		emitDegraded, hasActiveVMI, hasActivePods, hasPending, vmDeleted, vmPresent,
		aggStatus, aggDetail, aggIPs,
	)
}

func (s *ClusterSyncer) onLauncherPodDelete(u *unstructured.Unstructured) {
	tenant, vmName, vmiUID := s.resolveLauncherPodOwner(u)
	if vmName == "" {
		return
	}
	podKey := runtimeObjKey(u)
	var ownerVMIName string
	for _, ref := range u.GetOwnerReferences() {
		if ref.Kind == "VirtualMachineInstance" {
			ownerVMIName = ref.Name
			break
		}
	}

	s.mu.Lock()
	rt := s.ensureVMRuntimeLocked(tenant, vmName)
	ownerID := rt.ownerID
	if ownerID == "" {
		ownerID = vmName
	}
	podSnapshot, hasPodSnapshot := rt.launcherPods[podKey]
	if hasPodSnapshot {
		if vmiUID == "" {
			vmiUID = podSnapshot.vmiUID
		}
		if ownerVMIName == "" {
			ownerVMIName = podSnapshot.vmiName
		}
	}
	delete(rt.launcherPods, podKey)
	flushedPending := s.reevaluatePendingFailuresLocked(tenant, vmName, rt, "")
	hasActiveVMI, aggStatus, aggDetail, hasActivePods, aggIPs := summarizeVMRuntimeLocked(rt)
	hasPending := len(rt.pendingFailures) > 0
	vmPresent := rt.vmPresent
	vmDeleted := rt.vmDeleted
	var traceRec *trace.Recorder
	var traceObs trace.Observation
	if s.traceAdapter != nil && s.traceAdapter.matchesVM(tenant, vmName) {
		traceRec, traceObs = s.traceAdapter.recordLauncherPodDeleteLocked(
			rt, vmiUID, ownerVMIName, podSnapshot, hasPodSnapshot, flushedPending && s.batchObserver != nil,
		)
	}
	if !hasActiveVMI && !hasActivePods && !hasPending && (vmDeleted || !vmPresent) {
		delete(s.vmRuntime, tenant+"/"+vmName)
	}
	s.mu.Unlock()

	if traceRec != nil {
		_ = traceRec.Record(traceObs)
	}

	s.emitVMRuntimeObservation(
		tenant, vmName, ownerID,
		flushedPending, hasActiveVMI, hasActivePods, hasPending, vmDeleted, vmPresent,
		aggStatus, aggDetail, aggIPs,
	)
}


func (s *ClusterSyncer) resolveLauncherPodOwner(u *unstructured.Unstructured) (string, string, string) {
	if u == nil {
		return "", "", ""
	}
	tenant := resourceTenant(u)
	var vmiUID, vmiName string
	for _, ref := range u.GetOwnerReferences() {
		if ref.Kind == "VirtualMachineInstance" {
			vmiUID = string(ref.UID)
			vmiName = ref.Name
			break
		}
	}
	if labels := u.GetLabels(); labels != nil {
		if vmName := labels["vm.kubevirt.io/name"]; vmName != "" {
			return tenant, vmName, vmiUID
		}
		if vmName := labels["kubevirt.io/domain"]; vmName != "" {
			return tenant, vmName, vmiUID
		}
	}
	if anns := u.GetAnnotations(); anns != nil {
		if vmName := anns["kubevirt.io/domain"]; vmName != "" {
			return tenant, vmName, vmiUID
		}
	}
	prefix := tenant + "/"
	s.mu.Lock()
	defer s.mu.Unlock()
	for key, rt := range s.vmRuntime {
		if !strings.HasPrefix(key, prefix) {
			continue
		}
		vmName := strings.TrimPrefix(key, prefix)
		for keyUID, entry := range rt.vmis {
			if (vmiUID != "" && keyUID == vmiUID) || (vmiName != "" && entry.name == vmiName) {
				return tenant, vmName, vmiUID
			}
		}
	}
	if vmiName != "" {
		return tenant, vmiName, vmiUID
	}
	podName := u.GetName()
	if strings.HasPrefix(podName, "virt-launcher-") {
		trimmed := strings.TrimPrefix(podName, "virt-launcher-")
		if idx := strings.LastIndex(trimmed, "-"); idx > 0 {
			return tenant, trimmed[:idx], vmiUID
		}
		return tenant, trimmed, vmiUID
	}
	return tenant, "", vmiUID
}
