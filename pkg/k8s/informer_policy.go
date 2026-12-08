package k8s

import (
	"strings"
	"time"
)

func runtimeTargetMatches(rt *vmRuntimeState, ownerVMUID string, vmGen int64, liveIPs []string, vcpu uint32, desiredIPs []string, desiredVCPU uint32) bool {
	if rt != nil && rt.vmUID != "" && ownerVMUID != "" && ownerVMUID != rt.vmUID {
		return false
	}
	if rt != nil && rt.vmUID != "" && ownerVMUID == "" && rt.vmGeneration > 0 && vmGen > rt.vmGeneration {
		return false
	}
	if rt != nil && rt.vmGeneration > 0 && vmGen > 0 && vmGen < rt.vmGeneration {
		return false
	}
	if len(desiredIPs) > 0 && !hasAllIPs(liveIPs, desiredIPs) {
		return false
	}
	if desiredVCPU > 0 && vcpu > 0 && vcpu != desiredVCPU {
		return false
	}
	return true
}

func entryMatchesDesiredTarget(rt *vmRuntimeState, entry vmiLiveEntry, desiredIPs []string, desiredVCPU uint32) bool {
	return runtimeTargetMatches(rt, entry.ownerVMUID, entry.vmGen, entry.liveIPs, entry.vcpu, desiredIPs, desiredVCPU)
}

func isParentVMITerminal(rt *vmRuntimeState, vmiUID, vmiName string) bool {
	if rt == nil {
		return false
	}
	if vmiUID != "" {
		if meta, ok := rt.vmiMetaByKey[vmiUID]; ok {
			return meta.terminal
		}
		return false
	}
	if vmiName != "" {
		for _, meta := range rt.vmiMetaByKey {
			if meta.name == vmiName && meta.terminal {
				return true
			}
		}
	}
	return false
}

func isParentVMIObserved(rt *vmRuntimeState, vmiUID, vmiName string) bool {
	if rt == nil {
		return false
	}
	if vmiUID != "" {
		if _, ok := rt.vmiMetaByKey[vmiUID]; ok {
			return true
		}
		if _, ok := rt.vmis[vmiUID]; ok {
			return true
		}
		return false
	}
	if vmiName != "" {
		for _, meta := range rt.vmiMetaByKey {
			if meta.name == vmiName {
				return true
			}
		}
		for _, entry := range rt.vmis {
			if entry.name == vmiName {
				return true
			}
		}
	}
	return false
}

func isActiveVMIIdentityTrustworthy(rt *vmRuntimeState, staleVMCallback bool, desiredIPs []string, desiredVCPU uint32) bool {
	if rt == nil || staleVMCallback {
		return false
	}
	if rt.activeVMIUID != "" {
		if rt.staleActiveVMIUIDs[rt.activeVMIUID] {
			return false
		}
		if entry, ok := rt.vmis[rt.activeVMIUID]; ok {
			return entryMatchesDesiredTarget(rt, entry, desiredIPs, desiredVCPU)
		}
		if meta, ok := rt.vmiMetaByKey[rt.activeVMIUID]; ok {
			return !meta.terminal && runtimeTargetMatches(rt, meta.ownerVMUID, meta.vmGen, meta.liveIPs, meta.vcpu, desiredIPs, desiredVCPU)
		}
		for _, pod := range rt.launcherPods {
			if pod.vmiUID == rt.activeVMIUID && !isParentVMITerminal(rt, pod.vmiUID, pod.vmiName) &&
				strings.EqualFold(pod.phase, "Running") &&
				runtimeTargetMatches(rt, pod.ownerVMUID, pod.vmGen, pod.liveIPs, 0, desiredIPs, 0) {
				return true
			}
		}
		return false
	}
	if rt.activeVMIName != "" {
		if rt.staleActiveVMINames[rt.activeVMIName] {
			return false
		}
		for _, entry := range rt.vmis {
			if entry.name == rt.activeVMIName && entryMatchesDesiredTarget(rt, entry, desiredIPs, desiredVCPU) {
				return true
			}
		}
		for _, meta := range rt.vmiMetaByKey {
			if meta.name == rt.activeVMIName && !meta.terminal && runtimeTargetMatches(rt, meta.ownerVMUID, meta.vmGen, meta.liveIPs, meta.vcpu, desiredIPs, desiredVCPU) {
				return true
			}
		}
		for _, pod := range rt.launcherPods {
			if pod.vmiName == rt.activeVMIName && !isParentVMITerminal(rt, pod.vmiUID, pod.vmiName) &&
				strings.EqualFold(pod.phase, "Running") &&
				runtimeTargetMatches(rt, pod.ownerVMUID, pod.vmGen, pod.liveIPs, 0, desiredIPs, 0) {
				return true
			}
		}
		return false
	}
	return false
}

func isVMIFailureSupersededByEntry(
	rt *vmRuntimeState,
	failDeletion bool,
	staleVMCallback bool,
	failKey string,
	failName string,
	failOwnerVMUID string,
	failTime time.Time,
	failGen int64,
	failVCPU uint32,
	failIPs []string,
	failSeq uint64,
	failEverActive bool,
	desiredIPs []string,
	desiredVCPU uint32,
	entry vmiLiveEntry,
) bool {
	if rt != nil && rt.vmUID != "" {
		if entry.ownerVMUID != "" && entry.ownerVMUID != rt.vmUID {
			return false
		}
		if failOwnerVMUID != "" && failOwnerVMUID != rt.vmUID && entry.ownerVMUID == rt.vmUID {
			return true
		}
	}
	differentOwners := entry.ownerVMUID != "" && failOwnerVMUID != "" && entry.ownerVMUID != failOwnerVMUID
	failFromOtherVM := rt != nil && rt.vmUID != "" && failOwnerVMUID != "" && failOwnerVMUID != rt.vmUID
	confirmedSameOwner := entry.ownerVMUID != "" && failOwnerVMUID != "" && entry.ownerVMUID == failOwnerVMUID &&
		(rt == nil || rt.vmUID == "" || entry.ownerVMUID == rt.vmUID)
	entryOwnerUnverifiedAgainstRT := rt != nil && rt.vmUID != "" && entry.ownerVMUID == ""
	failOwnerMatchesRT := rt == nil || rt.vmUID == "" || failOwnerVMUID == "" || failOwnerVMUID == rt.vmUID

	if confirmedSameOwner {
		if entry.vmGen > 0 && failGen > 0 && entry.vmGen != failGen {
			return entry.vmGen > failGen
		}
		if rt != nil && rt.vmGeneration > 0 {
			if failGen >= rt.vmGeneration && entry.vmGen < rt.vmGeneration {
				return false
			}
			if entry.vmGen >= rt.vmGeneration && failGen > 0 && failGen < rt.vmGeneration {
				return true
			}
			if entry.vmGen > 0 && entry.vmGen < rt.vmGeneration && failGen == 0 {
				return false
			}
		}
	} else if !differentOwners && !failFromOtherVM {
		if failOwnerMatchesRT && rt != nil && rt.vmGeneration > 0 {
			if failGen >= rt.vmGeneration && entry.vmGen < rt.vmGeneration {
				return false
			}
			if entry.vmGen > 0 && entry.vmGen < rt.vmGeneration && failGen == 0 {
				return false
			}
		}
		if failOwnerMatchesRT && entry.vmGen > 0 && failGen > 0 && entry.vmGen < failGen &&
			(rt == nil || rt.vmGeneration == 0 || failGen <= rt.vmGeneration) {
			return false
		}
		if entryOwnerUnverifiedAgainstRT && rt != nil && rt.vmGeneration > 0 && entry.vmGen > rt.vmGeneration {
			return false
		}
		if entryOwnerUnverifiedAgainstRT && failOwnerVMUID == rt.vmUID {
			if !(isActiveVMIIdentityTrustworthy(rt, staleVMCallback, desiredIPs, desiredVCPU) &&
				((rt.activeVMIUID != "" && entry.uid == rt.activeVMIUID && failKey != rt.activeVMIUID) ||
					(rt.activeVMIUID == "" && rt.activeVMIName != "" && entry.name == rt.activeVMIName && failName != rt.activeVMIName))) {
				return false
			}
		}
		if entry.ownerVMUID == "" && failOwnerVMUID == "" && entry.vmGen > 0 && failGen > 0 && entry.vmGen > failGen &&
			(rt == nil || rt.vmGeneration == 0 || (entry.vmGen <= rt.vmGeneration && failGen < rt.vmGeneration)) {
			return true
		}
	}
	if differentOwners {
		if !entry.creationTime.IsZero() && !failTime.IsZero() && !entry.creationTime.Equal(failTime) {
			return entry.creationTime.After(failTime)
		}
		return false
	}
	if !entry.creationTime.IsZero() && !failTime.IsZero() && !entry.creationTime.Equal(failTime) {
		return entry.creationTime.After(failTime)
	}
	if isActiveVMIIdentityTrustworthy(rt, staleVMCallback, desiredIPs, desiredVCPU) {
		if rt.activeVMIUID != "" {
			if entry.uid == rt.activeVMIUID && failKey != rt.activeVMIUID && entryMatchesDesiredTarget(rt, entry, desiredIPs, desiredVCPU) {
				return true
			}
			if failKey == rt.activeVMIUID && entry.uid != rt.activeVMIUID {
				return false
			}
		} else if rt.activeVMIName != "" {
			if entry.name == rt.activeVMIName && failName != rt.activeVMIName && entryMatchesDesiredTarget(rt, entry, desiredIPs, desiredVCPU) {
				return true
			}
			if failName == rt.activeVMIName && entry.name != rt.activeVMIName {
				return false
			}
		}
	}
	if len(desiredIPs) > 0 {
		entryHealthyDesired := strings.EqualFold(entry.phase, "Running") && entryMatchesDesiredTarget(rt, entry, desiredIPs, desiredVCPU)
		failMatchesDesired := len(failIPs) > 0 && hasAllIPs(failIPs, desiredIPs)
		if entryHealthyDesired && !failMatchesDesired {
			return true
		}
		if failMatchesDesired && !entryHealthyDesired && !failEverActive {
			return false
		}
	}
	if desiredVCPU > 0 && entry.vcpu > 0 && failVCPU > 0 && entry.vcpu != failVCPU {
		if strings.EqualFold(entry.phase, "Running") && entry.vcpu == desiredVCPU && !(rt != nil && rt.vmGeneration > 0 && entry.vmGen > 0 && entry.vmGen < rt.vmGeneration) {
			return true
		}
		if failVCPU == desiredVCPU && !failEverActive {
			return false
		}
	}
	if failEverActive {
		return entry.seq > failSeq
	}
	if failDeletion && strings.EqualFold(entry.phase, "Running") && entryMatchesDesiredTarget(rt, entry, desiredIPs, desiredVCPU) {
		return true
	}
	return false
}
