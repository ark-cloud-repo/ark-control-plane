package k8s

import (
	"strings"
	"time"
)

func isLauncherPodFailureSupersededByPod(
	rt *vmRuntimeState,
	failDeletion bool,
	staleVMCallback bool,
	vmiUID string,
	ownerVMIName string,
	ownerVMUID string,
	podTime time.Time,
	podGen int64,
	podIPs []string,
	podSeq uint64,
	wasEverActive bool,
	desiredIPs []string,
	desiredVCPU uint32,
	entry launcherPodEntry,
) bool {
	if isParentVMITerminal(rt, entry.vmiUID, entry.vmiName) {
		return false
	}
	if entry.vmiUID == vmiUID && vmiUID != "" {
		return false
	}
	if rt != nil && rt.vmUID != "" {
		if entry.ownerVMUID != "" && entry.ownerVMUID != rt.vmUID {
			return false
		}
		if ownerVMUID != "" && ownerVMUID != rt.vmUID && entry.ownerVMUID == rt.vmUID {
			return true
		}
	}
	differentOwners := entry.ownerVMUID != "" && ownerVMUID != "" && entry.ownerVMUID != ownerVMUID
	failFromOtherVM := rt != nil && rt.vmUID != "" && ownerVMUID != "" && ownerVMUID != rt.vmUID
	confirmedSameOwner := entry.ownerVMUID != "" && ownerVMUID != "" && entry.ownerVMUID == ownerVMUID &&
		(rt == nil || rt.vmUID == "" || entry.ownerVMUID == rt.vmUID)
	entryOwnerUnverifiedAgainstRT := rt != nil && rt.vmUID != "" && entry.ownerVMUID == ""
	failOwnerMatchesRT := rt == nil || rt.vmUID == "" || ownerVMUID == "" || ownerVMUID == rt.vmUID

	if confirmedSameOwner {
		if entry.vmGen > 0 && podGen > 0 && entry.vmGen != podGen {
			return entry.vmGen > podGen
		}
		if rt != nil && rt.vmGeneration > 0 {
			if podGen >= rt.vmGeneration && entry.vmGen < rt.vmGeneration {
				return false
			}
			if entry.vmGen >= rt.vmGeneration && podGen > 0 && podGen < rt.vmGeneration {
				return true
			}
			if entry.vmGen > 0 && entry.vmGen < rt.vmGeneration && podGen == 0 {
				return false
			}
		}
	} else if !differentOwners && !failFromOtherVM {
		if failOwnerMatchesRT && rt != nil && rt.vmGeneration > 0 {
			if podGen >= rt.vmGeneration && entry.vmGen < rt.vmGeneration {
				return false
			}
			if entry.vmGen > 0 && entry.vmGen < rt.vmGeneration && podGen == 0 {
				return false
			}
		}
		if failOwnerMatchesRT && entry.vmGen > 0 && podGen > 0 && entry.vmGen < podGen &&
			(rt == nil || rt.vmGeneration == 0 || podGen <= rt.vmGeneration) {
			return false
		}
		if entryOwnerUnverifiedAgainstRT && rt != nil && rt.vmGeneration > 0 && entry.vmGen > rt.vmGeneration {
			return false
		}
		if entryOwnerUnverifiedAgainstRT && ownerVMUID == rt.vmUID {
			if !(isActiveVMIIdentityTrustworthy(rt, staleVMCallback, desiredIPs, desiredVCPU) &&
				((rt.activeVMIUID != "" && vmiUID != "" && entry.vmiUID == rt.activeVMIUID && vmiUID != rt.activeVMIUID) ||
					(rt.activeVMIUID == "" && rt.activeVMIName != "" && ownerVMIName != "" && entry.vmiName == rt.activeVMIName && ownerVMIName != rt.activeVMIName))) {
				return false
			}
		}
		if entry.ownerVMUID == "" && ownerVMUID == "" && entry.vmGen > 0 && podGen > 0 && entry.vmGen > podGen &&
			(rt == nil || rt.vmGeneration == 0 || (entry.vmGen <= rt.vmGeneration && podGen < rt.vmGeneration)) {
			return true
		}
	}
	if differentOwners {
		if !entry.creationTime.IsZero() && !podTime.IsZero() && !entry.creationTime.Equal(podTime) {
			return entry.creationTime.After(podTime)
		}
		return false
	}
	if !entry.creationTime.IsZero() && !podTime.IsZero() && !entry.creationTime.Equal(podTime) {
		return entry.creationTime.After(podTime)
	}
	if isActiveVMIIdentityTrustworthy(rt, staleVMCallback, desiredIPs, desiredVCPU) {
		if rt.activeVMIUID != "" && vmiUID != "" {
			if entry.vmiUID == rt.activeVMIUID && vmiUID != rt.activeVMIUID &&
				(len(desiredIPs) == 0 || hasAllIPs(entry.liveIPs, desiredIPs)) {
				return true
			}
			if vmiUID == rt.activeVMIUID && entry.vmiUID != rt.activeVMIUID {
				return false
			}
		} else if rt.activeVMIName != "" && ownerVMIName != "" {
			if entry.vmiName == rt.activeVMIName && ownerVMIName != rt.activeVMIName &&
				(len(desiredIPs) == 0 || hasAllIPs(entry.liveIPs, desiredIPs)) {
				return true
			}
			if ownerVMIName == rt.activeVMIName && entry.vmiName != rt.activeVMIName {
				return false
			}
		}
	}
	if len(desiredIPs) > 0 && strings.EqualFold(entry.phase, "Running") &&
		hasAllIPs(entry.liveIPs, desiredIPs) &&
		!(len(podIPs) > 0 && hasAllIPs(podIPs, desiredIPs)) &&
		!(rt != nil && rt.vmGeneration > 0 && entry.vmGen > 0 && entry.vmGen < rt.vmGeneration) {
		return true
	}
	if wasEverActive {
		return entry.seq > podSeq
	}
	if failDeletion && strings.EqualFold(entry.phase, "Running") &&
		(len(desiredIPs) == 0 || hasAllIPs(entry.liveIPs, desiredIPs)) &&
		!(rt != nil && rt.vmGeneration > 0 && entry.vmGen > 0 && entry.vmGen < rt.vmGeneration) {
		return true
	}
	return false
}

func isVMIFailureSupersededByLauncherPod(
	rt *vmRuntimeState,
	staleVMCallback bool,
	failVMIKey string,
	failVMIName string,
	failOwnerVMUID string,
	failTime time.Time,
	failGen int64,
	failIPs []string,
	failSeq uint64,
	failEverActive bool,
	desiredIPs []string,
	desiredVCPU uint32,
	pod launcherPodEntry,
) bool {
	if !strings.EqualFold(pod.phase, "Running") {
		return false
	}
	if isParentVMITerminal(rt, pod.vmiUID, pod.vmiName) {
		return false
	}
	if pod.vmiUID != "" && failVMIKey != "" && pod.vmiUID == failVMIKey {
		return false
	}
	if pod.vmiUID == "" && pod.vmiName != "" && failVMIName != "" && pod.vmiName == failVMIName {
		return false
	}
	if rt != nil && rt.vmUID != "" {
		if pod.ownerVMUID != "" && pod.ownerVMUID != rt.vmUID {
			return false
		}
		if failOwnerVMUID != "" && failOwnerVMUID != rt.vmUID && pod.ownerVMUID == rt.vmUID {
			return runtimeTargetMatches(rt, pod.ownerVMUID, pod.vmGen, pod.liveIPs, 0, desiredIPs, 0)
		}
	}
	differentOwners := pod.ownerVMUID != "" && failOwnerVMUID != "" && pod.ownerVMUID != failOwnerVMUID
	failFromOtherVM := rt != nil && rt.vmUID != "" && failOwnerVMUID != "" && failOwnerVMUID != rt.vmUID
	confirmedSameOwner := pod.ownerVMUID != "" && failOwnerVMUID != "" && pod.ownerVMUID == failOwnerVMUID &&
		(rt == nil || rt.vmUID == "" || pod.ownerVMUID == rt.vmUID)
	podOwnerUnverifiedAgainstRT := rt != nil && rt.vmUID != "" && pod.ownerVMUID == ""
	failOwnerMatchesRT := rt == nil || rt.vmUID == "" || failOwnerVMUID == "" || failOwnerVMUID == rt.vmUID

	if confirmedSameOwner {
		if pod.vmGen > 0 && failGen > 0 && pod.vmGen != failGen {
			return pod.vmGen > failGen && runtimeTargetMatches(rt, pod.ownerVMUID, pod.vmGen, pod.liveIPs, 0, desiredIPs, 0)
		}
		if rt != nil && rt.vmGeneration > 0 {
			if failGen >= rt.vmGeneration && pod.vmGen < rt.vmGeneration {
				return false
			}
			if pod.vmGen >= rt.vmGeneration && failGen > 0 && failGen < rt.vmGeneration {
				return runtimeTargetMatches(rt, pod.ownerVMUID, pod.vmGen, pod.liveIPs, 0, desiredIPs, 0)
			}
			if pod.vmGen > 0 && pod.vmGen < rt.vmGeneration && failGen == 0 {
				return false
			}
		}
	} else if !differentOwners && !failFromOtherVM {
		if failOwnerMatchesRT && rt != nil && rt.vmGeneration > 0 {
			if failGen >= rt.vmGeneration && pod.vmGen < rt.vmGeneration {
				return false
			}
			if pod.vmGen > 0 && pod.vmGen < rt.vmGeneration && failGen == 0 {
				return false
			}
		}
		if failOwnerMatchesRT && pod.vmGen > 0 && failGen > 0 && pod.vmGen < failGen &&
			(rt == nil || rt.vmGeneration == 0 || failGen <= rt.vmGeneration) {
			return false
		}
		if podOwnerUnverifiedAgainstRT && rt != nil && rt.vmGeneration > 0 && pod.vmGen > rt.vmGeneration {
			return false
		}
		if podOwnerUnverifiedAgainstRT && failOwnerVMUID == rt.vmUID {
			if !(isActiveVMIIdentityTrustworthy(rt, staleVMCallback, desiredIPs, desiredVCPU) &&
				((rt.activeVMIUID != "" && pod.vmiUID == rt.activeVMIUID && failVMIKey != rt.activeVMIUID) ||
					(rt.activeVMIUID == "" && rt.activeVMIName != "" && pod.vmiName == rt.activeVMIName && failVMIName != rt.activeVMIName))) {
				return false
			}
		}
		if pod.ownerVMUID == "" && failOwnerVMUID == "" && pod.vmGen > 0 && failGen > 0 && pod.vmGen > failGen &&
			(rt == nil || rt.vmGeneration == 0 || (pod.vmGen <= rt.vmGeneration && failGen < rt.vmGeneration)) {
			return runtimeTargetMatches(rt, pod.ownerVMUID, pod.vmGen, pod.liveIPs, 0, desiredIPs, 0)
		}
	}
	if differentOwners {
		if !pod.creationTime.IsZero() && !failTime.IsZero() && !pod.creationTime.Equal(failTime) {
			return pod.creationTime.After(failTime) && (len(desiredIPs) == 0 || hasAllIPs(pod.liveIPs, desiredIPs))
		}
		return false
	}
	if !runtimeTargetMatches(rt, pod.ownerVMUID, pod.vmGen, pod.liveIPs, 0, desiredIPs, 0) {
		return false
	}
	if !pod.creationTime.IsZero() && !failTime.IsZero() && !pod.creationTime.Equal(failTime) {
		return pod.creationTime.After(failTime)
	}
	if isActiveVMIIdentityTrustworthy(rt, staleVMCallback, desiredIPs, desiredVCPU) {
		if rt.activeVMIUID != "" {
			if pod.vmiUID == rt.activeVMIUID && failVMIKey != rt.activeVMIUID {
				return true
			}
			if failVMIKey == rt.activeVMIUID && pod.vmiUID != rt.activeVMIUID {
				return false
			}
		} else if rt.activeVMIName != "" {
			if pod.vmiName == rt.activeVMIName && failVMIName != rt.activeVMIName {
				return true
			}
			if failVMIName == rt.activeVMIName && pod.vmiName != rt.activeVMIName {
				return false
			}
		}
	}
	if len(desiredIPs) > 0 && !(len(failIPs) > 0 && hasAllIPs(failIPs, desiredIPs)) {
		return true
	}
	if failEverActive {
		return pod.seq > failSeq
	}
	return false
}

func isDeferredFailureSuperseded(
	rt *vmRuntimeState,
	staleVMCallback bool,
	desiredIPs []string,
	desiredVCPU uint32,
	pf pendingRuntimeFailure,
) bool {
	if rt != nil && rt.vmUID != "" && pf.ownerVMUID != "" && pf.ownerVMUID != rt.vmUID {
		return true
	}
	for _, entry := range rt.vmis {
		if pf.vmiKey != "" && entry.uid == pf.vmiKey {
			continue
		}
		if isVMIFailureSupersededByEntry(
			rt, pf.failDeletion, staleVMCallback,
			pf.vmiKey, pf.vmiName, pf.ownerVMUID, pf.creationTime, pf.vmGen, pf.vcpu, pf.liveIPs, pf.seq, pf.everActive,
			desiredIPs, desiredVCPU, entry,
		) {
			return true
		}
	}
	for _, pod := range rt.launcherPods {
		if isVMIFailureSupersededByLauncherPod(
			rt, staleVMCallback,
			pf.vmiKey, pf.vmiName, pf.ownerVMUID, pf.creationTime, pf.vmGen, pf.liveIPs, pf.seq, pf.everActive,
			desiredIPs, desiredVCPU, pod,
		) {
			return true
		}
	}
	return false
}

func isFailureDeferrableByCandidatePod(
	rt *vmRuntimeState,
	staleVMCallback bool,
	failVMIKey string,
	failVMIName string,
	failOwnerVMUID string,
	failTime time.Time,
	failGen int64,
	failIPs []string,
	failSeq uint64,
	failEverActive bool,
	desiredIPs []string,
	desiredVCPU uint32,
) bool {
	if rt == nil || rt.vmDeleted || rt.vmUID == "" || failOwnerVMUID != rt.vmUID {
		return false
	}
	for _, pod := range rt.launcherPods {
		if !strings.EqualFold(pod.phase, "Running") || pod.ownerVMUID != "" {
			continue
		}
		if pod.vmiUID == "" && pod.vmiName == "" {
			continue
		}
		if pod.vmiUID != "" && failVMIKey != "" && pod.vmiUID == failVMIKey {
			continue
		}
		if pod.vmiUID == "" && pod.vmiName != "" && failVMIName != "" && pod.vmiName == failVMIName {
			continue
		}
		if pod.vmiUID != "" {
			if rt.staleActiveVMIUIDs[pod.vmiUID] {
				continue
			}
		} else if pod.vmiName != "" && rt.staleActiveVMINames[pod.vmiName] {
			continue
		}
		if isParentVMIObserved(rt, pod.vmiUID, pod.vmiName) {
			continue
		}
		if rt.vmGeneration > 0 && pod.vmGen > rt.vmGeneration {
			continue
		}
		hyp := pod
		hyp.ownerVMUID = rt.vmUID
		if hyp.vmGen == 0 && rt.vmGeneration > 0 {
			hyp.vmGen = rt.vmGeneration
		}
		if isVMIFailureSupersededByLauncherPod(
			rt, staleVMCallback,
			failVMIKey, failVMIName, failOwnerVMUID, failTime, failGen, failIPs, failSeq, failEverActive,
			desiredIPs, desiredVCPU, hyp,
		) {
			return true
		}
	}
	return false
}
