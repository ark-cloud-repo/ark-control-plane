package k8s

import (
	"strings"
	"time"
)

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
