package k8s

import (
	"strconv"
	"strings"
	"time"

	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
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
