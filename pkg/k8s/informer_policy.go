package k8s

import (
	"strings"
	"time"

	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
)

type vmiLiveEntry struct {
	uid          string
	name         string
	ownerVMUID   string
	vmGen        int64
	vcpu         uint32
	creationTime time.Time
	seq          uint64
	phase        string
	liveIPs      []string
}

type vmiRuntimeMeta struct {
	uid          string
	name         string
	ownerVMUID   string
	vmGen        int64
	vcpu         uint32
	creationTime time.Time
	liveIPs      []string
}

type launcherPodEntry struct {
	uid          string
	name         string
	vmiUID       string
	vmiName      string
	ownerVMUID   string
	vmGen        int64
	creationTime time.Time
	seq          uint64
	phase        string
	liveIPs      []string
}

type vmRuntimeState struct {
	ownerID              string
	vmUID                string
	vmGeneration         int64
	activeVMIUID         string
	activeVMIName        string
	staleActiveVMIUIDs   map[string]bool
	staleActiveVMINames  map[string]bool
	desiredIPs           []string
	desiredVCPU          uint32
	desiredMemoryMib     uint64
	desiredImageRef      string
	synthesizedStoreNICs bool
	synthesizedStoreIPs  []string
	vmPresent            bool
	vmDeleted            bool
	everHadRuntime       bool
	nextRuntimeSeq       uint64
	vmiSeqByKey          map[string]uint64
	podSeqByKey          map[string]uint64
	everActiveVMI        map[string]bool
	everActivePod        map[string]bool
	vmiMetaByKey         map[string]vmiRuntimeMeta
	vmis                 map[string]vmiLiveEntry
	launcherPods         map[string]launcherPodEntry
}

func hasAllIPs(live []string, desired []string) bool {
	if len(desired) == 0 || len(live) < len(desired) {
		return false
	}
	liveSet := make(map[string]bool, len(live))
	for _, ip := range live {
		if ip != "" {
			liveSet[ip] = true
		}
	}
	for _, want := range desired {
		if !liveSet[want] {
			return false
		}
	}
	return true
}

func sameIPSet(a, b []string) bool {
	return len(a) > 0 && len(b) > 0 && hasAllIPs(a, b) && hasAllIPs(b, a)
}

func workloadSpecIPs(w *arkv1.Workload) []string {
	if w == nil || w.Spec == nil {
		return nil
	}
	var out []string
	seen := make(map[string]bool, len(w.Spec.Nics))
	for _, nic := range w.Spec.Nics {
		if nic != nil && nic.IpAddress != "" && !seen[nic.IpAddress] {
			seen[nic.IpAddress] = true
			out = append(out, nic.IpAddress)
		}
	}
	return out
}

func runtimeTargetMatches(rt *vmRuntimeState, ownerVMUID string, vmGen int64, liveIPs []string, vcpu uint32, desiredIPs []string, desiredVCPU uint32) bool {
	if rt != nil && rt.vmUID != "" && ownerVMUID != "" && ownerVMUID != rt.vmUID {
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
			return runtimeTargetMatches(rt, meta.ownerVMUID, meta.vmGen, meta.liveIPs, meta.vcpu, desiredIPs, desiredVCPU)
		}
		for _, pod := range rt.launcherPods {
			if pod.vmiUID == rt.activeVMIUID && strings.EqualFold(pod.phase, "Running") &&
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
			if meta.name == rt.activeVMIName && runtimeTargetMatches(rt, meta.ownerVMUID, meta.vmGen, meta.liveIPs, meta.vcpu, desiredIPs, desiredVCPU) {
				return true
			}
		}
		for _, pod := range rt.launcherPods {
			if pod.vmiName == rt.activeVMIName && strings.EqualFold(pod.phase, "Running") &&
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
	sameOwnerScope := !differentOwners && !failFromOtherVM
	if sameOwnerScope && entry.vmGen > 0 && failGen > 0 && entry.vmGen != failGen {
		return entry.vmGen > failGen
	}
	if sameOwnerScope && rt != nil && rt.vmGeneration > 0 {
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

func summarizeVMRuntimeLocked(rt *vmRuntimeState) (hasActiveVMI bool, aggStatus arkv1.WorkloadStatus, aggDetail string, hasActivePods bool, aggIPs []string) {
	aggStatus = arkv1.WorkloadStatus_WORKLOAD_STATUS_PROVISIONING
	aggDetail = "Provisioning"
	seen := make(map[string]bool)
	addIPs := func(ips []string) {
		for _, ip := range ips {
			if ip != "" && !seen[ip] {
				seen[ip] = true
				aggIPs = append(aggIPs, ip)
			}
		}
	}
	for _, entry := range rt.vmis {
		hasActiveVMI = true
		if strings.EqualFold(entry.phase, "Running") {
			aggStatus = arkv1.WorkloadStatus_WORKLOAD_STATUS_RUNNING
			aggDetail = "Healthy"
		}
		addIPs(entry.liveIPs)
	}
	for _, entry := range rt.launcherPods {
		hasActivePods = true
		addIPs(entry.liveIPs)
	}
	return
}

func preserveWorkloadFields(store *cache.Store, w *arkv1.Workload, preserveExistingSpec bool, prevSynthesizedNICs bool) {
	if store == nil || w == nil {
		return
	}
	prev, ok := store.GetWorkload(w.TenantId, w.Name)
	if !ok || prev == nil {
		return
	}
	if w.Revision == nil && prev.Revision != nil {
		w.Revision = prev.Revision
	}
	if w.Telemetry == nil && prev.Telemetry != nil {
		w.Telemetry = prev.Telemetry
	}
	if w.NodeName == "" && prev.NodeName != "" {
		w.NodeName = prev.NodeName
	}
	if (w.CreatedAt == nil || w.CreatedAt.AsTime().IsZero()) && prev.CreatedAt != nil {
		w.CreatedAt = prev.CreatedAt
	}
	hasCommittedRev := prev.Revision != nil && strings.TrimSpace(prev.Revision.Id) != ""
	keepCommittedSpec := hasCommittedRev || preserveExistingSpec
	if w.Relations == nil && prev.Relations != nil {
		w.Relations = &arkv1.ResourceRelations{}
	}
	if w.Relations != nil && prev.Relations != nil {
		if prev.Relations.VpcId != "" && (keepCommittedSpec || w.Relations.VpcId == "") {
			w.Relations.VpcId = prev.Relations.VpcId
		}
		if keepCommittedSpec && !prevSynthesizedNICs && prev.Spec != nil && len(prev.Spec.Nics) == 0 && prev.Relations.SubnetId == "" {
			w.Relations.SubnetId = ""
		} else if prev.Relations.SubnetId != "" && (keepCommittedSpec || w.Relations.SubnetId == "") {
			w.Relations.SubnetId = prev.Relations.SubnetId
		}
		if w.Relations.NodeId == "" && prev.Relations.NodeId != "" {
			w.Relations.NodeId = prev.Relations.NodeId
		}
	}
	if w.Spec == nil && prev.Spec != nil {
		w.Spec = &arkv1.WorkloadSpec{}
	}
	if w.Spec != nil && prev.Spec != nil {
		if keepCommittedSpec {
			if prev.Spec.Vcpu > 0 {
				w.Spec.Vcpu = prev.Spec.Vcpu
			}
			if prev.Spec.MemoryMib > 0 {
				w.Spec.MemoryMib = prev.Spec.MemoryMib
			}
			if prev.Spec.ImageRef != "" {
				w.Spec.ImageRef = prev.Spec.ImageRef
			}
			if prev.Spec.GpuProfile != "" {
				w.Spec.GpuProfile = prev.Spec.GpuProfile
			}
			if !prevSynthesizedNICs {
				w.Spec.Nics = prev.Spec.Nics
			}
			w.Spec.Volumes = prev.Spec.Volumes
			return
		}
		if w.Spec.Vcpu == 0 && prev.Spec.Vcpu > 0 {
			w.Spec.Vcpu = prev.Spec.Vcpu
		}
		if w.Spec.MemoryMib == 0 && prev.Spec.MemoryMib > 0 {
			w.Spec.MemoryMib = prev.Spec.MemoryMib
		}
		if w.Spec.ImageRef == "" && prev.Spec.ImageRef != "" {
			w.Spec.ImageRef = prev.Spec.ImageRef
		}
		if w.Spec.GpuProfile == "" {
			w.Spec.GpuProfile = prev.Spec.GpuProfile
		}
		if !prevSynthesizedNICs && len(w.Spec.Nics) == 0 && len(prev.Spec.Nics) > 0 {
			w.Spec.Nics = prev.Spec.Nics
		}
		if len(w.Spec.Volumes) == 0 && len(prev.Spec.Volumes) > 0 {
			w.Spec.Volumes = prev.Spec.Volumes
		}
	}
}
