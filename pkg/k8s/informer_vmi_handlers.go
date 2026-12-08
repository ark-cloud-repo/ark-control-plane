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


func isCurrentActiveVMI(rt *vmRuntimeState, vmiUID, vmiName string) bool {
	if rt == nil {
		return false
	}
	if rt.activeVMIUID != "" && vmiUID != "" {
		return rt.activeVMIUID == vmiUID
	}
	if rt.activeVMIName != "" && vmiName != "" {
		return rt.activeVMIName == vmiName
	}
	return false
}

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
			!isCurrentActiveVMI(rt, string(u.GetUID()), u.GetName()) {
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

