package k8s

import (
	"strings"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

func (s *ClusterSyncer) onVMIUpsert(u *unstructured.Unstructured) {
	tenant := resourceTenant(u)
	vmName := vmiOwnerVMName(u)
	vmiKey := runtimeObjKey(u)
	vmiTime := u.GetCreationTimestamp().Time
	failDeletion := u.GetDeletionTimestamp() != nil
	rawOwnerVMUID := extractOwnerUIDByKind(u, "VirtualMachine")
	rawVMIGen := extractRuntimeGeneration(u)
	rawVMIIPs := extractVMILiveIPs(u)
	vmiIfaceIPs := extractVMILiveInterfaceIPs(u)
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
	if len(vmiIfaceIPs) == 0 && hasMeta && len(prevMeta.liveIfaceIPs) > 0 {
		vmiIfaceIPs = prevMeta.liveIfaceIPs
	}
	if vmiTime.IsZero() && hasMeta {
		vmiTime = prevMeta.creationTime
	}
	rt.vmiMetaByKey[vmiKey] = vmiRuntimeMeta{
		uid:          string(u.GetUID()),
		name:         u.GetName(),
		ownerVMUID:   ownerVMUID,
		vmGen:        vmiGen,
		vcpu:         vmiVCPU,
		creationTime: vmiTime,
		liveIPs:      vmiIPs,
		liveIfaceIPs: vmiIfaceIPs,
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
					rt, failDeletion, ownerVMUID, vmiTime, vmiGen, vmiVCPU, vmiIPs, failSeq, wasEverActive,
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
					rt, vmiKey, u.GetName(), ownerVMUID, vmiTime, vmiGen, vmiIPs, failSeq, wasEverActive,
					desiredIPs, pod,
				) {
					supersededFailure = true
					break
				}
			}
		}
		if !supersededFailure && !wasEverActive &&
			hasConfirmedCurrentGenVMI(rt, vmiKey, string(u.GetUID()), u.GetName(), vmiGen) {
			supersededFailure = true
		}
		if !supersededFailure {
			if !rt.vmDeleted && isFailureDeferrableByCandidatePod(
				rt, vmiKey, u.GetName(), ownerVMUID, vmiTime, vmiGen, vmiIPs, failSeq, wasEverActive,
				desiredIPs,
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
	vmiMatchesCurrentVM := rt.vmUID == "" || ownerVMUID == "" || ownerVMUID == rt.vmUID
	var traceAdapter *informerTraceAdapter
	if s.traceAdapter != nil && s.traceAdapter.matchesVM(tenant, vmName) {
		traceAdapter = s.traceAdapter
		s.traceAdapter.recordVMIUpsertLocked(
			rt, vmiKey, u.GetName(), rawOwnerVMUID, rawVMIGen, rawVMIIPs, vmiTime, phase,
			emitDegraded && s.batchObserver != nil,
		)
	}
	if !hasActiveVMI && !hasActivePods && !hasPending && (vmDeleted || !vmPresent) {
		delete(s.vmRuntime, tenant+"/"+vmName)
	}
	s.mu.Unlock()

	if traceAdapter != nil {
		_ = s.flushInformerTrace(traceAdapter)
	}

	if vmiMatchesCurrentVM {
		if !isTerminal && (len(vmiIfaceIPs) > 0 || len(vmiIPs) > 0 || nodeName != "") {
			if synthesized := s.syncStoreVMFromVMI(tenant, vmName, nodeName, vmiIPs, vmiIfaceIPs, allowSynthesizeNICs); synthesized {
				s.mu.Lock()
				if curRT := s.vmRuntime[tenant+"/"+vmName]; curRT != nil && len(curRT.desiredIPs) == 0 {
					curRT.synthesizedStoreNICs = true
					curRT.synthesizedStoreIPs = append([]string(nil), vmiIPs...)
				}
				s.mu.Unlock()
			}
		} else if isTerminal && !hasActiveVMI && s.store != nil {
			s.store.UpdateWorkloadRuntime(tenant, vmName, "", nil, true)
		}
	}

	s.emitVMRuntimeObservation(
		tenant, vmName, ownerID,
		emitDegraded, hasActiveVMI, hasActivePods, hasPending, vmDeleted, vmPresent,
		aggStatus, aggDetail, aggIPs,
	)
	s.recomputeLiveImageAndSecretRefs()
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
	var traceAdapter *informerTraceAdapter
	if s.traceAdapter != nil && s.traceAdapter.matchesVM(tenant, vmName) {
		traceAdapter = s.traceAdapter
		s.traceAdapter.recordVMIDeleteLocked(rt, vmiKey, u.GetName(), flushedPending && s.batchObserver != nil)
	}
	if !hasActiveVMI && !hasActivePods && !hasPending && (vmDeleted || !vmPresent) {
		delete(s.vmRuntime, tenant+"/"+vmName)
	}
	s.mu.Unlock()

	if traceAdapter != nil {
		_ = s.flushInformerTrace(traceAdapter)
	}

	if !hasActiveVMI && s.store != nil {
		s.store.UpdateWorkloadRuntime(tenant, vmName, "", nil, true)
	}
	s.emitVMRuntimeObservation(
		tenant, vmName, ownerID,
		flushedPending, hasActiveVMI, hasActivePods, hasPending, vmDeleted, vmPresent,
		aggStatus, aggDetail, aggIPs,
	)
	s.recomputeLiveImageAndSecretRefs()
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
