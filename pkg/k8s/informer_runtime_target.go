package k8s

import (
	"strings"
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
