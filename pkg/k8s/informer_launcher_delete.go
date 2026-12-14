package k8s

import (
	"strings"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

func (s *ClusterSyncer) onLauncherPodDelete(u *unstructured.Unstructured) {
	tenant, vmName, vmiUID := s.resolveLauncherPodOwner(u)
	if vmName == "" {
		return
	}
	podKey := runtimeObjKey(u)
	var ownerVMIName string
	for _, ref := range u.GetOwnerReferences() {
		if ref.Kind == "VirtualMachineInstance" {
			ownerVMIName = ref.Name
			break
		}
	}

	s.mu.Lock()
	rt := s.ensureVMRuntimeLocked(tenant, vmName)
	ownerID := rt.ownerID
	if ownerID == "" {
		ownerID = vmName
	}
	podSnapshot, hasPodSnapshot := rt.launcherPods[podKey]
	if hasPodSnapshot {
		if vmiUID == "" {
			vmiUID = podSnapshot.vmiUID
		}
		if ownerVMIName == "" {
			ownerVMIName = podSnapshot.vmiName
		}
	}
	delete(rt.launcherPods, podKey)
	flushedPending := s.reevaluatePendingFailuresLocked(tenant, vmName, rt, "")
	hasActiveVMI, aggStatus, aggDetail, hasActivePods, aggIPs := summarizeVMRuntimeLocked(rt)
	hasPending := len(rt.pendingFailures) > 0
	vmPresent := rt.vmPresent
	vmDeleted := rt.vmDeleted
	var traceAdapter *informerTraceAdapter
	if s.traceAdapter != nil && s.traceAdapter.matchesVM(tenant, vmName) {
		traceAdapter = s.traceAdapter
		s.traceAdapter.recordLauncherPodDeleteLocked(
			rt, vmiUID, ownerVMIName, podSnapshot, hasPodSnapshot, flushedPending && s.batchObserver != nil,
		)
	}
	if !hasActiveVMI && !hasActivePods && !hasPending && (vmDeleted || !vmPresent) {
		delete(s.vmRuntime, tenant+"/"+vmName)
	}
	s.mu.Unlock()

	if traceAdapter != nil {
		_ = s.flushInformerTrace(traceAdapter)
	}

	s.emitVMRuntimeObservation(
		tenant, vmName, ownerID,
		flushedPending, hasActiveVMI, hasActivePods, hasPending, vmDeleted, vmPresent,
		aggStatus, aggDetail, aggIPs,
	)
}

func (s *ClusterSyncer) resolveLauncherPodOwner(u *unstructured.Unstructured) (string, string, string) {
	if u == nil {
		return "", "", ""
	}
	tenant := resourceTenant(u)
	var vmiUID, vmiName string
	for _, ref := range u.GetOwnerReferences() {
		if ref.Kind == "VirtualMachineInstance" {
			vmiUID = string(ref.UID)
			vmiName = ref.Name
			break
		}
	}
	if labels := u.GetLabels(); labels != nil {
		if vmName := labels["vm.kubevirt.io/name"]; vmName != "" {
			return tenant, vmName, vmiUID
		}
		if vmName := labels["kubevirt.io/domain"]; vmName != "" {
			return tenant, vmName, vmiUID
		}
	}
	if anns := u.GetAnnotations(); anns != nil {
		if vmName := anns["kubevirt.io/domain"]; vmName != "" {
			return tenant, vmName, vmiUID
		}
	}
	prefix := tenant + "/"
	s.mu.Lock()
	defer s.mu.Unlock()
	for key, rt := range s.vmRuntime {
		if !strings.HasPrefix(key, prefix) {
			continue
		}
		vmName := strings.TrimPrefix(key, prefix)
		for keyUID, entry := range rt.vmis {
			if (vmiUID != "" && keyUID == vmiUID) || (vmiName != "" && entry.name == vmiName) {
				return tenant, vmName, vmiUID
			}
		}
	}
	if vmiName != "" {
		return tenant, vmiName, vmiUID
	}
	podName := u.GetName()
	if strings.HasPrefix(podName, "virt-launcher-") {
		trimmed := strings.TrimPrefix(podName, "virt-launcher-")
		if idx := strings.LastIndex(trimmed, "-"); idx > 0 {
			return tenant, trimmed[:idx], vmiUID
		}
		return tenant, trimmed, vmiUID
	}
	return tenant, "", vmiUID
}
