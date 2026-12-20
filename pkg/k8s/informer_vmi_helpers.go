package k8s

import (
	"context"
	"fmt"
	"strings"

	"github.com/ark-cloud-os/ark-control-plane/pkg/watchdog"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
)

func hasActiveLauncherForVMI(rt *vmRuntimeState, vmiKey, vmiName string) bool {
	if rt == nil {
		return false
	}
	for _, pod := range rt.launcherPods {
		if vmiKey != "" && pod.vmiUID == vmiKey {
			return true
		}
		if vmiName != "" && pod.vmiName == vmiName && (pod.vmiUID == "" || vmiKey == "" || pod.vmiUID == vmiKey) {
			return true
		}
	}
	return false
}

func (s *ClusterSyncer) emitVMRuntimeObservation(
	tenant, vmName, ownerID string,
	emitFailed, hasActiveVMI, hasActivePods, hasPending, vmDeleted, vmPresent bool,
	aggStatus arkv1.WorkloadStatus,
	aggDetail string,
	aggIPs []string,
) {
	obs := s.getBatchObserver()
	if emitFailed && obs != nil {
		obs.OnWorkloadObserved(context.Background(), watchdog.WorkloadObservation{
			TenantID:     tenant,
			Name:         vmName,
			OwnerID:      ownerID,
			Kind:         arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
			Status:       arkv1.WorkloadStatus_WORKLOAD_STATUS_DEGRADED,
			StatusDetail: "Failed",
			LiveIPs:      aggIPs,
		})
		if !hasActiveVMI && !hasActivePods && !hasPending {
			if vmDeleted {
				s.finishVMRuntimeDeletion(tenant, vmName, ownerID, obs)
			} else if !vmPresent {
				obs.OnRuntimeSyncComplete(context.Background())
			}
		}
		return
	}
	if !hasActiveVMI && !hasActivePods && !hasPending {
		if vmDeleted {
			s.finishVMRuntimeDeletion(tenant, vmName, ownerID, obs)
		} else if !vmPresent && obs != nil {
			obs.OnRuntimeSyncComplete(context.Background())
		}
		return
	}
	if hasActiveVMI && obs != nil {
		obs.OnWorkloadObserved(context.Background(), watchdog.WorkloadObservation{
			TenantID:     tenant,
			Name:         vmName,
			OwnerID:      ownerID,
			Kind:         arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
			Status:       aggStatus,
			StatusDetail: aggDetail,
			LiveIPs:      aggIPs,
		})
	}
}

func (s *ClusterSyncer) syncStoreVMFromVMI(tenant, vmName, nodeName string, vmiIPs []string, allowSynthesizeNICs bool) bool {
	if s.store == nil {
		return false
	}
	cur, ok := s.store.GetWorkload(tenant, vmName)
	if !ok || cur == nil {
		return false
	}
	if nodeName != "" {
		cur.NodeName = nodeName
		if cur.Relations != nil {
			cur.Relations.NodeId = nodeName
		}
	}
	if cur.Spec == nil {
		cur.Spec = &arkv1.WorkloadSpec{}
	}
	hasCommittedRev := cur.Revision != nil && strings.TrimSpace(cur.Revision.Id) != ""
	synthesized := false
	if allowSynthesizeNICs && !hasCommittedRev && len(cur.Spec.Nics) == 0 && len(vmiIPs) > 0 {
		synthesized = true
		for idx, ip := range vmiIPs {
			nicName := fmt.Sprintf("eth%d", idx)
			cur.Spec.Nics = append(cur.Spec.Nics, &arkv1.NetworkAttachment{
				NicName:   nicName,
				IpAddress: ip,
			})
		}
	} else if len(cur.Spec.Nics) > 0 && cur.Spec.Nics[0].IpAddress == "" && len(vmiIPs) > 0 {
		cur.Spec.Nics[0].IpAddress = vmiIPs[0]
	}
	s.store.UpsertWorkload(cur)
	return synthesized
}

func (s *ClusterSyncer) finishVMRuntimeDeletion(tenant, vmName, ownerID string, obs watchdog.RuntimeEventObserver) {
	if s.store != nil {
		if obs != nil {
			s.store.ReleaseUnprotectedWorkloadIPs(ownerID, vmName, obs.IsIPHeldByActiveBatch)
		} else {
			s.store.ReleaseObservedWorkloadIPs(ownerID, vmName)
		}
	}
	if obs != nil {
		obs.OnWorkloadDeleted(context.Background(), tenant, vmName, ownerID, arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE)
	}
}
