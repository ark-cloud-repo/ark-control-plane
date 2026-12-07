package k8s

import (
	"strconv"
	"strings"
	"time"

	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

func isTerminalUnstructuredPhase(u *unstructured.Unstructured) bool {
	if u == nil {
		return false
	}
	phase, _, _ := unstructured.NestedString(u.Object, "status", "phase")
	switch strings.ToLower(strings.TrimSpace(phase)) {
	case "failed", "succeeded":
		return true
	default:
		return false
	}
}

func defaultTenantIfEmpty(t string) string {
	trimmed := strings.TrimSpace(t)
	if trimmed == "" {
		return cache.DefaultTenant
	}
	return trimmed
}

func ensureRuntimeSeqLocked(rt *vmRuntimeState, seqMap *map[string]uint64, key string) uint64 {
	if *seqMap == nil {
		*seqMap = make(map[string]uint64)
	}
	if seq, ok := (*seqMap)[key]; ok && seq > 0 {
		return seq
	}
	rt.nextRuntimeSeq++
	(*seqMap)[key] = rt.nextRuntimeSeq
	return rt.nextRuntimeSeq
}

func isNewerRuntimeGeneration(candTime time.Time, candSeq uint64, refTime time.Time, refSeq uint64) bool {
	if !candTime.IsZero() && !refTime.IsZero() && !candTime.Equal(refTime) {
		return candTime.After(refTime)
	}
	return candSeq > refSeq
}

func parsePositiveInt64(raw string) int64 {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0
	}
	v, err := strconv.ParseInt(trimmed, 10, 64)
	if err != nil || v <= 0 {
		return 0
	}
	return v
}

func extractRuntimeGeneration(u *unstructured.Unstructured) int64 {
	if u == nil {
		return 0
	}
	keys := []string{
		"kubevirt.io/vm-generation",
		"vm.kubevirt.io/generation",
		"ark.cloud/vm-generation",
		"ark.cloud/generation",
	}
	if labels := u.GetLabels(); labels != nil {
		for _, k := range keys {
			if v := parsePositiveInt64(labels[k]); v > 0 {
				return v
			}
		}
	}
	if anns := u.GetAnnotations(); anns != nil {
		for _, k := range keys {
			if v := parsePositiveInt64(anns[k]); v > 0 {
				return v
			}
		}
	}
	return 0
}

func extractOwnerUIDByKind(u *unstructured.Unstructured, kind string) string {
	if u == nil {
		return ""
	}
	for _, ref := range u.GetOwnerReferences() {
		if ref.Kind == kind && ref.UID != "" {
			return string(ref.UID)
		}
	}
	return ""
}

func extractVMIVCPU(u *unstructured.Unstructured) uint32 {
	if u == nil {
		return 0
	}
	if c := nestedUint32(u.Object, "spec", "domain", "cpu", "cores"); c > 0 {
		return c
	}
	return nestedUint32(u.Object, "spec", "vcpu")
}

func extractVMActiveVMIIdentity(u *unstructured.Unstructured) (string, string) {
	if u == nil {
		return "", ""
	}
	uid, _, _ := unstructured.NestedString(u.Object, "status", "vmiUID")
	if uid == "" {
		uid, _, _ = unstructured.NestedString(u.Object, "status", "activeVmiUID")
	}
	name, _, _ := unstructured.NestedString(u.Object, "status", "vmiName")
	if name == "" {
		name, _, _ = unstructured.NestedString(u.Object, "status", "activeVmiName")
	}
	if anns := u.GetAnnotations(); anns != nil {
		if uid == "" {
			uid = strings.TrimSpace(anns["ark.cloud/active-vmi-uid"])
		}
		if name == "" {
			name = strings.TrimSpace(anns["ark.cloud/active-vmi-name"])
		}
	}
	return strings.TrimSpace(uid), strings.TrimSpace(name)
}

func appendCleanedIPs(dst []string, seen map[string]bool, raw string) []string {
	for _, part := range strings.Split(raw, ",") {
		cleaned := strings.TrimSpace(strings.SplitN(strings.TrimSpace(part), "/", 2)[0])
		if cleaned != "" && !seen[cleaned] {
			seen[cleaned] = true
			dst = append(dst, cleaned)
		}
	}
	return dst
}

func extractVMDesiredIPs(u *unstructured.Unstructured) []string {
	if u == nil {
		return nil
	}
	var ips []string
	seen := make(map[string]bool)
	for _, nic := range extractSpecNicsOnly(u) {
		if nic.IpAddress != "" {
			ips = appendCleanedIPs(ips, seen, nic.IpAddress)
		}
	}
	if tmplAnns, ok, _ := unstructured.NestedStringMap(u.Object, "spec", "template", "metadata", "annotations"); ok {
		if raw := tmplAnns["ovn.kubernetes.io/ip_address"]; raw != "" {
			ips = appendCleanedIPs(ips, seen, raw)
		}
		for k, v := range tmplAnns {
			if strings.HasSuffix(k, ".ovn.kubernetes.io/ip_address") && v != "" {
				ips = appendCleanedIPs(ips, seen, v)
			}
		}
	}
	if anns := u.GetAnnotations(); anns != nil {
		if raw := anns["ovn.kubernetes.io/ip_address"]; raw != "" {
			ips = appendCleanedIPs(ips, seen, raw)
		}
		for k, v := range anns {
			if strings.HasSuffix(k, ".ovn.kubernetes.io/ip_address") && v != "" {
				ips = appendCleanedIPs(ips, seen, v)
			}
		}
	}
	return ips
}

func runtimeObjKey(u *unstructured.Unstructured) string {
	if u == nil {
		return ""
	}
	if uid := string(u.GetUID()); uid != "" {
		return uid
	}
	return u.GetName()
}

func vmiOwnerVMName(u *unstructured.Unstructured) string {
	if u == nil {
		return ""
	}
	for _, ref := range u.GetOwnerReferences() {
		if ref.Kind == "VirtualMachine" && ref.Name != "" {
			return ref.Name
		}
	}
	if labels := u.GetLabels(); labels != nil {
		if name := labels["vm.kubevirt.io/name"]; name != "" {
			return name
		}
		if name := labels["kubevirt.io/domain"]; name != "" {
			return name
		}
	}
	return u.GetName()
}

func isFatalVMStatusString(detail string) bool {
	switch strings.TrimSpace(detail) {
	case "ErrorUnschedulable", "CrashLoopBackOff", "Failed":
		return true
	default:
		return false
	}
}

func isVirtLauncherPod(u *unstructured.Unstructured) bool {
	if u == nil {
		return false
	}
	labels := u.GetLabels()
	return labels != nil && labels["kubevirt.io"] == "virt-launcher"
}

func isFatalFluxReason(reason string) bool {
	switch strings.TrimSpace(reason) {
	case "ValidationFailed", "BuildFailed", "PruneFailed", "ApplyFailed", "FatalReconcileError":
		return true
	default:
		return false
	}
}

func extractVMILiveIPs(u *unstructured.Unstructured) []string {
	if u == nil {
		return nil
	}
	var ips []string
	seen := make(map[string]bool)
	addIP := func(raw string) {
		for _, part := range strings.Split(raw, ",") {
			cleaned := strings.TrimSpace(strings.SplitN(strings.TrimSpace(part), "/", 2)[0])
			if cleaned != "" && !seen[cleaned] {
				seen[cleaned] = true
				ips = append(ips, cleaned)
			}
		}
	}
	if ifaces, ok, _ := unstructured.NestedSlice(u.Object, "status", "interfaces"); ok {
		for _, item := range ifaces {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			addIP(asString(m["ipAddress"]))
			if rawList, ok := m["ipAddresses"].([]any); ok {
				for _, entry := range rawList {
					addIP(asString(entry))
				}
			}
		}
	}
	return ips
}

func extractPodLiveIPs(u *unstructured.Unstructured) []string {
	if u == nil {
		return nil
	}
	var ips []string
	seen := make(map[string]bool)
	addIP := func(raw string) {
		for _, part := range strings.Split(raw, ",") {
			cleaned := strings.TrimSpace(strings.SplitN(strings.TrimSpace(part), "/", 2)[0])
			if cleaned != "" && !seen[cleaned] {
				seen[cleaned] = true
				ips = append(ips, cleaned)
			}
		}
	}
	if podIP, ok, _ := unstructured.NestedString(u.Object, "status", "podIP"); ok {
		addIP(podIP)
	}
	if podIPs, ok, _ := unstructured.NestedSlice(u.Object, "status", "podIPs"); ok {
		for _, item := range podIPs {
			if m, ok := item.(map[string]any); ok {
				addIP(asString(m["ip"]))
			}
		}
	}
	if anns := u.GetAnnotations(); anns != nil {
		if raw := anns["ovn.kubernetes.io/ip_address"]; raw != "" {
			addIP(raw)
		}
		for k, v := range anns {
			if strings.HasSuffix(k, ".ovn.kubernetes.io/ip_address") && v != "" {
				addIP(v)
			}
		}
		if raw := anns["ark.cloud/observed-ips"]; raw != "" {
			addIP(raw)
		}
	}
	return ips
}

func extractSpecNicsOnly(u *unstructured.Unstructured) []*arkv1.NetworkAttachment {
	var nics []*arkv1.NetworkAttachment
	if rawNics, ok, _ := unstructured.NestedSlice(u.Object, "spec", "nics"); ok {
		for _, item := range rawNics {
			if m, ok := item.(map[string]any); ok {
				nics = append(nics, &arkv1.NetworkAttachment{
					NicName:    asString(m["nic_name"]),
					SubnetId:   asString(m["subnet_id"]),
					IpAddress:  asString(m["ip_address"]),
					MacAddress: asString(m["mac_address"]),
					FloatingIp: asString(m["floating_ip"]),
					VlanId:     asUint32(m["vlan_id"]),
				})
			}
		}
	}
	return nics
}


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
	sameOwnerScope := !differentOwners && !failFromOtherVM
	if sameOwnerScope && entry.vmGen > 0 && podGen > 0 && entry.vmGen != podGen {
		return entry.vmGen > podGen
	}
	if sameOwnerScope && rt != nil && rt.vmGeneration > 0 {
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
	desiredIPs []string,
	desiredVCPU uint32,
	pod launcherPodEntry,
) bool {
	if !strings.EqualFold(pod.phase, "Running") {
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
	sameOwnerScope := !differentOwners && !failFromOtherVM
	if sameOwnerScope && pod.vmGen > 0 && failGen > 0 && pod.vmGen != failGen {
		return pod.vmGen > failGen && runtimeTargetMatches(rt, pod.ownerVMUID, pod.vmGen, pod.liveIPs, 0, desiredIPs, 0)
	}
	if sameOwnerScope && rt != nil && rt.vmGeneration > 0 {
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
	if differentOwners {
		if !pod.creationTime.IsZero() && !failTime.IsZero() && !pod.creationTime.Equal(failTime) {
			return pod.creationTime.After(failTime) && (len(desiredIPs) == 0 || hasAllIPs(pod.liveIPs, desiredIPs))
		}
		return false
	}
	if !runtimeTargetMatches(rt, pod.ownerVMUID, pod.vmGen, pod.liveIPs, 0, desiredIPs, 0) {
		return false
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
	if !pod.creationTime.IsZero() && !failTime.IsZero() && !pod.creationTime.Equal(failTime) {
		return pod.creationTime.After(failTime)
	}
	if len(desiredIPs) > 0 && !(len(failIPs) > 0 && hasAllIPs(failIPs, desiredIPs)) {
		return true
	}
	return false
}
