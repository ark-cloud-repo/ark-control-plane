package k8s

import (
	"context"
	"fmt"
	"strings"

	"github.com/ark-cloud-os/ark-control-plane/pkg/trace"
	"github.com/ark-cloud-os/ark-control-plane/pkg/watchdog"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

func hasActiveLauncherForVMI(rt *vmRuntimeState, vmiKey, vmiName string) bool {
	if rt == nil {
		return false
	}
	for _, pod := range rt.launcherPods {
		if vmiKey != "" && pod.vmiUID == vmiKey {
			return true
		}
		if vmiName != "" && pod.vmiName == vmiName && (pod.vmiUID == "" || vmiKey == "" || pod.vmiUID == vmiKey) {
			return true
		}
	}
	return false
}

func (s *ClusterSyncer) emitVMRuntimeObservation(
	tenant, vmName, ownerID string,
	emitFailed, hasActiveVMI, hasActivePods, hasPending, vmDeleted, vmPresent bool,
	aggStatus arkv1.WorkloadStatus,
	aggDetail string,
	aggIPs []string,
) {
	obs := s.getBatchObserver()
	if emitFailed && obs != nil {
		obs.OnWorkloadObserved(context.Background(), watchdog.WorkloadObservation{
			TenantID:     tenant,
			Name:         vmName,
			OwnerID:      ownerID,
			Kind:         arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
			Status:       arkv1.WorkloadStatus_WORKLOAD_STATUS_DEGRADED,
			StatusDetail: "Failed",
			LiveIPs:      aggIPs,
		})
		if !hasActiveVMI && !hasActivePods && !hasPending {
			if vmDeleted {
				s.finishVMRuntimeDeletion(tenant, vmName, ownerID, obs)
			} else if !vmPresent {
				obs.OnRuntimeSyncComplete(context.Background())
			}
		}
		return
	}
	if !hasActiveVMI && !hasActivePods && !hasPending {
		if vmDeleted {
			s.finishVMRuntimeDeletion(tenant, vmName, ownerID, obs)
		} else if !vmPresent && obs != nil {
			obs.OnRuntimeSyncComplete(context.Background())
		}
		return
	}
	if hasActiveVMI && obs != nil {
		obs.OnWorkloadObserved(context.Background(), watchdog.WorkloadObservation{
			TenantID:     tenant,
			Name:         vmName,
			OwnerID:      ownerID,
			Kind:         arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
			Status:       aggStatus,
			StatusDetail: aggDetail,
			LiveIPs:      aggIPs,
		})
	}
}

func (s *ClusterSyncer) onVMIUpsert(u *unstructured.Unstructured) {
	tenant := resourceTenant(u)
	vmName := vmiOwnerVMName(u)
	vmiKey := runtimeObjKey(u)
	vmiTime := u.GetCreationTimestamp().Time
	failDeletion := u.GetDeletionTimestamp() != nil
	rawOwnerVMUID := extractOwnerUIDByKind(u, "VirtualMachine")
	rawVMIGen := extractRuntimeGeneration(u)
	rawVMIIPs := extractVMILiveIPs(u)
	ownerVMUID := rawOwnerVMUID
	vmiGen := rawVMIGen
	vmiVCPU := extractVMIVCPU(u)
	phase, _, _ := unstructured.NestedString(u.Object, "status", "phase")
	nodeName, _, _ := unstructured.NestedString(u.Object, "status", "nodeName")
	vmiIPs := rawVMIIPs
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
	hasVMIUID := u.GetUID() != ""
	ownVMISeq := ensureRuntimeSeqLocked(rt, &rt.vmiSeqByKey, vmiKey)
	prevMeta, hasMeta := rt.vmiMetaByKey[vmiKey]
	if ownerVMUID == "" && hasMeta {
		ownerVMUID = prevMeta.ownerVMUID
	}
	if vmiGen == 0 && hasMeta {
		vmiGen = prevMeta.vmGen
	}
	if vmiVCPU == 0 && hasMeta {
		vmiVCPU = prevMeta.vcpu
	}
	if len(vmiIPs) == 0 && hasMeta && len(prevMeta.liveIPs) > 0 {
		vmiIPs = prevMeta.liveIPs
	}
	if vmiTime.IsZero() && hasMeta {
		vmiTime = prevMeta.creationTime
	}
	rt.vmiMetaByKey[vmiKey] = vmiRuntimeMeta{
		uid:          vmiKey,
		name:         u.GetName(),
		ownerVMUID:   ownerVMUID,
		vmGen:        vmiGen,
		vcpu:         vmiVCPU,
		creationTime: vmiTime,
		liveIPs:      vmiIPs,
		terminal:     isTerminal,
	}
	for pk, pod := range rt.launcherPods {
		if pod.vmiUID == vmiKey || (pod.vmiUID == "" && u.GetName() != "" && pod.vmiName == u.GetName()) {
			changed := false
			if pod.vmiUID == "" && vmiKey != "" {
				pod.vmiUID = vmiKey
				changed = true
			}
			if pod.ownerVMUID == "" && ownerVMUID != "" {
				pod.ownerVMUID = ownerVMUID
				changed = true
			}
			if pod.vmGen == 0 && vmiGen > 0 {
				pod.vmGen = vmiGen
				changed = true
			}
			if pod.seq > 0 {
				if vmiKey != "" && rt.podSeqByVMIKey[vmiKey] == 0 {
					rt.podSeqByVMIKey[vmiKey] = pod.seq
				}
				if !hasVMIUID && u.GetName() != "" && rt.podSeqByVMIName[u.GetName()] == 0 {
					rt.podSeqByVMIName[u.GetName()] = pod.seq
				}
			}
			if rt.everActivePod[pk] && vmiKey != "" {
				rt.everActiveVMI[vmiKey] = true
			}
			if changed {
				rt.launcherPods[pk] = pod
			}
		}
	}
	wasEverActive := rt.everActiveVMI[vmiKey] ||
		(!hasVMIUID && u.GetName() != "" && rt.everActiveVMIName[u.GetName()]) ||
		hasActiveLauncherForVMI(rt, vmiKey, u.GetName())
	seqLookupName := ""
	if !hasVMIUID {
		seqLookupName = u.GetName()
	}
	failSeq := firstActiveRuntimeSeq(rt, vmiKey, seqLookupName, "")
	if isTerminal {
		delete(rt.vmis, vmiKey)
	} else {
		delete(rt.pendingFailures, vmiKey)
		rt.everActiveVMI[vmiKey] = true
		if !hasVMIUID && u.GetName() != "" {
			rt.everActiveVMIName[u.GetName()] = true
		}
		rt.vmis[vmiKey] = vmiLiveEntry{
			uid:          vmiKey,
			name:         u.GetName(),
			ownerVMUID:   ownerVMUID,
			vmGen:        vmiGen,
			vcpu:         vmiVCPU,
			creationTime: vmiTime,
			seq:          ownVMISeq,
			phase:        phase,
			liveIPs:      vmiIPs,
		}
	}
	hasActiveVMI, aggStatus, aggDetail, hasActivePods, aggIPs := summarizeVMRuntimeLocked(rt)
	desiredIPs, desiredVCPU, staleVMCallback := s.desiredVMSpecLocked(tenant, vmName, rt)
	allowSynthesizeNICs := !staleVMCallback && len(desiredIPs) == 0 && len(rt.desiredIPs) == 0
	supersededFailure := false
	deferThis := false
	emitThis := false
	if isFailed {
		if rt.vmUID != "" && ownerVMUID != "" && ownerVMUID != rt.vmUID {
			supersededFailure = true
		}
		if !supersededFailure && hasActiveVMI {
			for _, entry := range rt.vmis {
				if isVMIFailureSupersededByEntry(
					rt, failDeletion, staleVMCallback, vmiKey, u.GetName(), ownerVMUID, vmiTime, vmiGen, vmiVCPU, vmiIPs, failSeq, wasEverActive,
					desiredIPs, desiredVCPU, entry,
				) {
					supersededFailure = true
					break
				}
			}
		}
		if !supersededFailure && hasActivePods {
			for _, pod := range rt.launcherPods {
				if isVMIFailureSupersededByLauncherPod(
					rt, staleVMCallback, vmiKey, u.GetName(), ownerVMUID, vmiTime, vmiGen, vmiIPs, failSeq, wasEverActive,
					desiredIPs, desiredVCPU, pod,
				) {
					supersededFailure = true
					break
				}
			}
		}
		if !supersededFailure && rt.vmGeneration > 0 && vmiGen > 0 && vmiGen < rt.vmGeneration &&
			!wasEverActive &&
			(rt.activeVMIUID == "" || rt.activeVMIUID != vmiKey) &&
			(rt.activeVMIName == "" || rt.activeVMIName != u.GetName()) {
			supersededFailure = true
		}
		if !supersededFailure {
			if !rt.vmDeleted && isFailureDeferrableByCandidatePod(
				rt, staleVMCallback, vmiKey, u.GetName(), ownerVMUID, vmiTime, vmiGen, vmiIPs, failSeq, wasEverActive,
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
		excludeKey = vmiKey
	}
	flushedPending := s.reevaluatePendingFailuresLocked(tenant, vmName, rt, excludeKey)
	if isFailed {
		if deferThis {
			rt.pendingFailures[vmiKey] = pendingRuntimeFailure{
				vmiKey:       vmiKey,
				vmiName:      u.GetName(),
				ownerVMUID:   ownerVMUID,
				vmGen:        vmiGen,
				vcpu:         vmiVCPU,
				liveIPs:      append([]string(nil), vmiIPs...),
				creationTime: vmiTime,
				seq:          failSeq,
				everActive:   wasEverActive,
				failDeletion: failDeletion,
				fromVMI:      true,
			}
		} else {
			delete(rt.pendingFailures, vmiKey)
		}
	}
	emitDegraded := emitThis || flushedPending
	hasPending := len(rt.pendingFailures) > 0
	vmPresent := rt.vmPresent
	vmDeleted := rt.vmDeleted
	var traceRec *trace.Recorder
	var traceObs trace.Observation
	if s.traceAdapter != nil && s.traceAdapter.matchesVM(tenant, vmName) {
		traceRec, traceObs = s.traceAdapter.recordVMIUpsertLocked(
			rt, vmiKey, u.GetName(), rawOwnerVMUID, rawVMIGen, rawVMIIPs, vmiTime, phase,
			emitDegraded && s.batchObserver != nil,
		)
	}
	if !hasActiveVMI && !hasActivePods && !hasPending && (vmDeleted || !vmPresent) {
		delete(s.vmRuntime, tenant+"/"+vmName)
	}
	s.mu.Unlock()

	if traceRec != nil {
		_ = traceRec.Record(traceObs)
	}

	if !isTerminal && len(vmiIPs) > 0 {
		if synthesized := s.syncStoreVMFromVMI(tenant, vmName, nodeName, vmiIPs, allowSynthesizeNICs); synthesized {
			s.mu.Lock()
			if curRT := s.vmRuntime[tenant+"/"+vmName]; curRT != nil && len(curRT.desiredIPs) == 0 {
				curRT.synthesizedStoreNICs = true
				curRT.synthesizedStoreIPs = append([]string(nil), vmiIPs...)
			}
			s.mu.Unlock()
		}
	}

	s.emitVMRuntimeObservation(
		tenant, vmName, ownerID,
		emitDegraded, hasActiveVMI, hasActivePods, hasPending, vmDeleted, vmPresent,
		aggStatus, aggDetail, aggIPs,
	)
}

func (s *ClusterSyncer) onVMIDelete(u *unstructured.Unstructured) {
	tenant := resourceTenant(u)
	vmName := vmiOwnerVMName(u)
	vmiKey := runtimeObjKey(u)

	s.mu.Lock()
	rt := s.ensureVMRuntimeLocked(tenant, vmName)
	ownerID := rt.ownerID
	if ownerID == "" {
		ownerID = vmName
	}
	delete(rt.vmis, vmiKey)
	flushedPending := s.reevaluatePendingFailuresLocked(tenant, vmName, rt, "")
	hasActiveVMI, aggStatus, aggDetail, hasActivePods, aggIPs := summarizeVMRuntimeLocked(rt)
	hasPending := len(rt.pendingFailures) > 0
	vmPresent := rt.vmPresent
	vmDeleted := rt.vmDeleted
	var traceRec *trace.Recorder
	var traceObs trace.Observation
	if s.traceAdapter != nil && s.traceAdapter.matchesVM(tenant, vmName) {
		traceRec, traceObs = s.traceAdapter.recordVMIDeleteLocked(rt, vmiKey, u.GetName(), flushedPending && s.batchObserver != nil)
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

func (s *ClusterSyncer) syncStoreVMFromVMI(tenant, vmName, nodeName string, vmiIPs []string, allowSynthesizeNICs bool) bool {
	if s.store == nil {
		return false
	}
	cur, ok := s.store.GetWorkload(tenant, vmName)
	if !ok || cur == nil {
		return false
	}
	if nodeName != "" {
		cur.NodeName = nodeName
		if cur.Relations != nil {
			cur.Relations.NodeId = nodeName
		}
	}
	if cur.Spec == nil {
		cur.Spec = &arkv1.WorkloadSpec{}
	}
	hasCommittedRev := cur.Revision != nil && strings.TrimSpace(cur.Revision.Id) != ""
	synthesized := false
	if allowSynthesizeNICs && !hasCommittedRev && len(cur.Spec.Nics) == 0 {
		synthesized = true
		for idx, ip := range vmiIPs {
			nicName := fmt.Sprintf("eth%d", idx)
			cur.Spec.Nics = append(cur.Spec.Nics, &arkv1.NetworkAttachment{
				NicName:   nicName,
				IpAddress: ip,
			})
		}
	}
	s.store.UpsertWorkload(cur)
	return synthesized
}

func (s *ClusterSyncer) finishVMRuntimeDeletion(tenant, vmName, ownerID string, obs watchdog.RuntimeEventObserver) {
	if s.store != nil {
		if obs != nil {
			s.store.ReleaseUnprotectedWorkloadIPs(ownerID, vmName, obs.IsIPHeldByActiveBatch)
		} else {
			s.store.ReleaseObservedWorkloadIPs(ownerID, vmName)
		}
	}
	if obs != nil {
		obs.OnWorkloadDeleted(context.Background(), tenant, vmName, ownerID, arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE)
	}
}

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
			(rt.activeVMIUID == "" || rt.activeVMIUID != vmiUID) &&
			(rt.activeVMIName == "" || rt.activeVMIName != ownerVMIName) {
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

func (s *ClusterSyncer) HandleVMIUpsert(u *unstructured.Unstructured) {
	if u != nil {
		s.onVMIUpsert(u)
	}
}

func (s *ClusterSyncer) HandleVMIDelete(u *unstructured.Unstructured) {
	if u != nil {
		s.onVMIDelete(u)
	}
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
