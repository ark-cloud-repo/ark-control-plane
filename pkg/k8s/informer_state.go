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
	terminal     bool
}

type pendingRuntimeFailure struct {
	vmiKey       string
	vmiName      string
	ownerVMUID   string
	vmGen        int64
	vcpu         uint32
	liveIPs      []string
	creationTime time.Time
	seq          uint64
	everActive   bool
	failDeletion bool
	fromVMI      bool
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
	podSeqByVMIKey       map[string]uint64
	podSeqByVMIName      map[string]uint64
	everActiveVMI        map[string]bool
	everActiveVMIName    map[string]bool
	everActivePod        map[string]bool
	vmiMetaByKey         map[string]vmiRuntimeMeta
	vmis                 map[string]vmiLiveEntry
	launcherPods         map[string]launcherPodEntry
	pendingFailures      map[string]pendingRuntimeFailure
}

func firstActiveRuntimeSeq(rt *vmRuntimeState, vmiKey, vmiName, podKey string) uint64 {
	if rt == nil {
		return 0
	}
	var best uint64
	consider := func(seq uint64) {
		if seq > 0 && (best == 0 || seq < best) {
			best = seq
		}
	}
	if vmiKey != "" {
		consider(rt.vmiSeqByKey[vmiKey])
		consider(rt.podSeqByVMIKey[vmiKey])
	}
	if vmiName != "" && (vmiKey == "" || vmiKey == vmiName) {
		consider(rt.podSeqByVMIName[vmiName])
	}
	if podKey != "" {
		consider(rt.podSeqByKey[podKey])
	}
	return best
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
		} else if !prevSynthesizedNICs && len(w.Spec.Nics) > 0 && w.Spec.Nics[0].IpAddress == "" && len(prev.Spec.Nics) > 0 && prev.Spec.Nics[0].IpAddress != "" {
			w.Spec.Nics[0].IpAddress = prev.Spec.Nics[0].IpAddress
		}
		if len(w.Spec.Volumes) == 0 && len(prev.Spec.Volumes) > 0 {
			w.Spec.Volumes = prev.Spec.Volumes
		}
	}
}
