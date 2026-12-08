package k8s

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

func hasConfirmedCurrentGenVMI(rt *vmRuntimeState, failKey, failVMIUID, failVMIName string, failGen int64) bool {
	if rt == nil || rt.vmGeneration <= 0 || failGen <= 0 || failGen >= rt.vmGeneration {
		return false
	}
	for k, meta := range rt.vmiMetaByKey {
		if failVMIUID != "" && meta.uid != "" {
			if meta.uid == failVMIUID {
				continue
			}
		} else if k == failKey || (failVMIName != "" && meta.name == failVMIName) {
			continue
		}
		everActive := rt.everActiveVMI[k] || (meta.uid == "" && meta.name != "" && rt.everActiveVMIName[meta.name])
		if !everActive {
			continue
		}
		if rt.vmUID != "" && meta.ownerVMUID != rt.vmUID {
			continue
		}
		if meta.vmGen >= rt.vmGeneration && meta.vmGen > failGen {
			return true
		}
	}
	return false
}
