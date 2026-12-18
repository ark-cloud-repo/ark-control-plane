package k8s

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	"github.com/ark-cloud-os/ark-control-plane/pkg/trace"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

func launcherConformMakePod(name, uid, vmiName, vmiUID, vmName, genStr, phase, ip string, createdAt *time.Time) *unstructured.Unstructured {
	meta := map[string]any{
		"name":      name,
		"namespace": "prod-core",
		"labels": map[string]any{
			"kubevirt.io":         "virt-launcher",
			"vm.kubevirt.io/name": vmName,
		},
		"ownerReferences": []any{
			map[string]any{"kind": "VirtualMachineInstance", "name": vmiName, "uid": vmiUID},
		},
	}
	if genStr != "" {
		meta["annotations"] = map[string]any{"vm.kubevirt.io/generation": genStr}
	}
	if uid != "" {
		meta["uid"] = uid
	}
	if createdAt != nil {
		meta["creationTimestamp"] = createdAt.UTC().Format(time.RFC3339)
	}
	status := map[string]any{"phase": phase}
	if ip != "" {
		status["podIPs"] = []any{map[string]any{"ip": ip}}
	}
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata":   meta,
		"status":     status,
	}}
}

func TestInformerLauncherGen3SplitAndSameUIDGenBumpConform(t *testing.T) {
	t0 := time.Date(2026, 12, 8, 2, 0, 0, 0, time.UTC)
	t1 := t0.Add(time.Second)
	t2 := t0.Add(2 * time.Second)
	tPrev := t0.Add(-time.Second)

	for _, sc := range []struct {
		name           string
		vmName         string
		baseTime       time.Time
		wantDegraded   bool
		wantObs        int
		wantLastAction string
		runCallbacks   func(syncer *ClusterSyncer)
	}{
		{
			name:           "gen3_vmi_t0_launcher_t1_running",
			vmName:         "vm-lconf-17",
			wantDegraded:   false,
			wantObs:        4,
			wantLastAction: "LauncherPodUpsert",
			runCallbacks: func(syncer *ClusterSyncer) {
				syncer.HandleVMUpsert(vmConformMakeVM("vm-lconf-17", "uid-u1", 3, "10.20.9.81", "Running"))
				syncer.HandleVMIUpsert(vmiConformMakeVMI("vmi-1", "uid-vmi-1", "vm-lconf-17", "uid-u1", "3", "Running", "10.20.9.81", &t0))
				syncer.HandlePodUpsert(launcherConformMakePod("pod-1", "uid-pod-1", "vmi-1", "uid-vmi-1", "vm-lconf-17", "3", "Running", "10.20.9.81", &t1))
			},
		},
		{
			name:           "gen3_vmi_t0_launcher_t1_failed",
			vmName:         "vm-lconf-18",
			wantDegraded:   true,
			wantObs:        6,
			wantLastAction: "LauncherPodUpsert",
			runCallbacks: func(syncer *ClusterSyncer) {
				syncer.HandleVMUpsert(vmConformMakeVM("vm-lconf-18", "uid-u1", 3, "10.20.9.81", "Running"))
				syncer.HandleVMIUpsert(vmiConformMakeVMI("vmi-1", "uid-vmi-1", "vm-lconf-18", "uid-u1", "3", "Running", "10.20.9.81", &t0))
				syncer.HandlePodUpsert(launcherConformMakePod("pod-1", "uid-pod-1", "vmi-1", "uid-vmi-1", "vm-lconf-18", "3", "Running", "10.20.9.81", &t1))
				syncer.HandleVMIUpsert(vmiConformMakeVMI("vmi-1", "uid-vmi-1", "vm-lconf-18", "uid-u1", "3", "Failed", "10.20.9.81", &t0))
				syncer.HandlePodUpsert(launcherConformMakePod("pod-1", "uid-pod-1", "vmi-1", "uid-vmi-1", "vm-lconf-18", "3", "Failed", "10.20.9.81", &t1))
			},
		},
		{
			name:           "gen3_launcher_t1_before_vmi_t0",
			vmName:         "vm-lconf-19",
			wantDegraded:   false,
			wantObs:        5,
			wantLastAction: "VMIUpsert",
			runCallbacks: func(syncer *ClusterSyncer) {
				syncer.HandleVMUpsert(vmConformMakeVM("vm-lconf-19", "uid-u1", 3, "10.20.9.81", "Running"))
				syncer.HandlePodUpsert(launcherConformMakePod("pod-1", "uid-pod-1", "vmi-1", "uid-vmi-1", "vm-lconf-19", "3", "Running", "10.20.9.81", &t1))
				syncer.HandleVMIUpsert(vmiConformMakeVMI("vmi-1", "uid-vmi-1", "vm-lconf-19", "uid-u1", "3", "Pending", "", &t0))
				syncer.HandleVMIUpsert(vmiConformMakeVMI("vmi-1", "uid-vmi-1", "vm-lconf-19", "uid-u1", "3", "Running", "10.20.9.81", &t0))
			},
		},
		{
			name:           "same_uid_vmi_gen1_to_gen2_with_gen1_launcher_healthy",
			vmName:         "vm-lconf-20",
			wantDegraded:   false,
			wantObs:        6,
			wantLastAction: "VMIUpsert",
			runCallbacks: func(syncer *ClusterSyncer) {
				syncer.HandleVMUpsert(vmConformMakeVM("vm-lconf-20", "uid-u1", 1, "10.20.9.81", "Running"))
				syncer.HandleVMIUpsert(vmiConformMakeVMI("vmi-1", "uid-vmi-1", "vm-lconf-20", "uid-u1", "1", "Running", "10.20.9.81", &t0))
				syncer.HandlePodUpsert(launcherConformMakePod("pod-1", "uid-pod-1", "vmi-1", "uid-vmi-1", "vm-lconf-20", "1", "Running", "10.20.9.81", &t1))
				syncer.HandleVMUpsert(vmConformMakeVM("vm-lconf-20", "uid-u1", 2, "10.20.9.81", "Running"))
				syncer.HandleVMIUpsert(vmiConformMakeVMI("vmi-1", "uid-vmi-1", "vm-lconf-20", "uid-u1", "2", "Running", "10.20.9.81", &t0))
			},
		},
		{
			name:           "same_uid_vmi_gen1_to_gen2_launcher_then_vmi_failed",
			vmName:         "vm-lconf-21",
			wantDegraded:   true,
			wantObs:        8,
			wantLastAction: "VMIUpsert",
			runCallbacks: func(syncer *ClusterSyncer) {
				syncer.HandleVMUpsert(vmConformMakeVM("vm-lconf-21", "uid-u1", 1, "10.20.9.81", "Running"))
				syncer.HandleVMIUpsert(vmiConformMakeVMI("vmi-1", "uid-vmi-1", "vm-lconf-21", "uid-u1", "1", "Running", "10.20.9.81", &t0))
				syncer.HandlePodUpsert(launcherConformMakePod("pod-1", "uid-pod-1", "vmi-1", "uid-vmi-1", "vm-lconf-21", "1", "Running", "10.20.9.81", &t1))
				syncer.HandleVMUpsert(vmConformMakeVM("vm-lconf-21", "uid-u1", 2, "10.20.9.81", "Running"))
				syncer.HandleVMIUpsert(vmiConformMakeVMI("vmi-1", "uid-vmi-1", "vm-lconf-21", "uid-u1", "2", "Running", "10.20.9.81", &t0))
				syncer.HandlePodUpsert(launcherConformMakePod("pod-1", "uid-pod-1", "vmi-1", "uid-vmi-1", "vm-lconf-21", "1", "Failed", "10.20.9.81", &t1))
				syncer.HandleVMIUpsert(vmiConformMakeVMI("vmi-1", "uid-vmi-1", "vm-lconf-21", "uid-u1", "2", "Failed", "10.20.9.81", &t0))
			},
		},
		{
			name:           "same_uid_vmi_gen1_to_gen2_cold_gen1_launcher_vmi_then_pod_failed",
			vmName:         "vm-lconf-22",
			wantDegraded:   true,
			wantObs:        8,
			wantLastAction: "LauncherPodUpsert",
			runCallbacks: func(syncer *ClusterSyncer) {
				syncer.HandleVMUpsert(vmConformMakeVM("vm-lconf-22", "uid-u1", 1, "10.20.9.81", "Running"))
				syncer.HandleVMIUpsert(vmiConformMakeVMI("vmi-1", "uid-vmi-1", "vm-lconf-22", "uid-u1", "1", "Running", "10.20.9.81", &t0))
				syncer.HandleVMUpsert(vmConformMakeVM("vm-lconf-22", "uid-u1", 2, "10.20.9.81", "Running"))
				syncer.HandleVMIUpsert(vmiConformMakeVMI("vmi-1", "uid-vmi-1", "vm-lconf-22", "uid-u1", "2", "Running", "10.20.9.81", &t0))
				syncer.HandlePodUpsert(launcherConformMakePod("pod-1", "uid-pod-1", "vmi-1", "uid-vmi-1", "vm-lconf-22", "1", "Running", "10.20.9.81", &t1))
				syncer.HandleVMIUpsert(vmiConformMakeVMI("vmi-1", "uid-vmi-1", "vm-lconf-22", "uid-u1", "2", "Failed", "10.20.9.81", &t0))
				syncer.HandlePodUpsert(launcherConformMakePod("pod-1", "uid-pod-1", "vmi-1", "uid-vmi-1", "vm-lconf-22", "1", "Failed", "10.20.9.81", &t1))
			},
		},
		{
			name:           "same_uid_vmi_gen1_to_gen3_with_gen1_launcher",
			vmName:         "vm-lconf-23",
			wantDegraded:   false,
			wantObs:        8,
			wantLastAction: "VMIUpsert",
			runCallbacks: func(syncer *ClusterSyncer) {
				syncer.HandleVMUpsert(vmConformMakeVM("vm-lconf-23", "uid-u1", 1, "10.20.9.81", "Running"))
				syncer.HandleVMIUpsert(vmiConformMakeVMI("vmi-1", "uid-vmi-1", "vm-lconf-23", "uid-u1", "1", "Running", "10.20.9.81", &t0))
				syncer.HandlePodUpsert(launcherConformMakePod("pod-1", "uid-pod-1", "vmi-1", "uid-vmi-1", "vm-lconf-23", "1", "Running", "10.20.9.81", &t1))
				syncer.HandleVMUpsert(vmConformMakeVM("vm-lconf-23", "uid-u1", 2, "10.20.9.81", "Running"))
				syncer.HandleVMIUpsert(vmiConformMakeVMI("vmi-1", "uid-vmi-1", "vm-lconf-23", "uid-u1", "2", "Running", "10.20.9.81", &t0))
				syncer.HandleVMUpsert(vmConformMakeVM("vm-lconf-23", "uid-u1", 3, "10.20.9.81", "Running"))
				syncer.HandleVMIUpsert(vmiConformMakeVMI("vmi-1", "uid-vmi-1", "vm-lconf-23", "uid-u1", "3", "Running", "10.20.9.81", &t0))
			},
		},
		{
			name:           "first_vmi_bucket2_same_uid_running_gen_bump_healthy",
			vmName:         "vm-lconf-24",
			wantDegraded:   false,
			wantObs:        6,
			wantLastAction: "VMIUpsert",
			runCallbacks: func(syncer *ClusterSyncer) {
				syncer.HandleVMUpsert(vmConformMakeVM("vm-lconf-24", "uid-u1", 1, "10.20.9.81", "Running"))
				syncer.HandleVMIUpsert(vmiConformMakeVMI("vmi-1", "uid-vmi-1", "vm-lconf-24", "uid-u1", "1", "Running", "10.20.9.81", &t1))
				syncer.HandlePodUpsert(launcherConformMakePod("pod-1", "uid-pod-1", "vmi-1", "uid-vmi-1", "vm-lconf-24", "1", "Running", "10.20.9.81", &t1))
				syncer.HandleVMUpsert(vmConformMakeVM("vm-lconf-24", "uid-u1", 2, "10.20.9.81", "Running"))
				syncer.HandleVMIUpsert(vmiConformMakeVMI("vmi-1", "uid-vmi-1", "vm-lconf-24", "uid-u1", "2", "Running", "10.20.9.81", &t1))
			},
		},
		{
			name:           "replacement_v2_split_same_uid_running_gen_bump_healthy",
			vmName:         "vm-lconf-25",
			wantDegraded:   false,
			wantObs:        8,
			wantLastAction: "VMIUpsert",
			runCallbacks: func(syncer *ClusterSyncer) {
				syncer.HandleVMUpsert(vmConformMakeVM("vm-lconf-25", "uid-u1", 1, "10.20.9.81", "Running"))
				vmi1 := vmiConformMakeVMI("vmi-1", "uid-vmi-1", "vm-lconf-25", "uid-u1", "1", "Running", "10.20.9.81", &t0)
				syncer.HandleVMIUpsert(vmi1)
				syncer.HandleVMIDelete(vmi1)
				syncer.HandleVMIUpsert(vmiConformMakeVMI("vmi-2", "uid-vmi-2", "vm-lconf-25", "uid-u1", "1", "Running", "10.20.9.81", &t0))
				syncer.HandlePodUpsert(launcherConformMakePod("pod-2", "uid-pod-2", "vmi-2", "uid-vmi-2", "vm-lconf-25", "1", "Running", "10.20.9.81", &t1))
				syncer.HandleVMUpsert(vmConformMakeVM("vm-lconf-25", "uid-u1", 2, "10.20.9.81", "Running"))
				syncer.HandleVMIUpsert(vmiConformMakeVMI("vmi-2", "uid-vmi-2", "vm-lconf-25", "uid-u1", "2", "Running", "10.20.9.81", &t0))
			},
		},
		{
			name:           "replacement_v2_bucket2_same_uid_gen_bump_failed",
			vmName:         "vm-lconf-26",
			wantDegraded:   true,
			wantObs:        10,
			wantLastAction: "VMIUpsert",
			runCallbacks: func(syncer *ClusterSyncer) {
				syncer.HandleVMUpsert(vmConformMakeVM("vm-lconf-26", "uid-u1", 1, "10.20.9.81", "Running"))
				vmi1 := vmiConformMakeVMI("vmi-1", "uid-vmi-1", "vm-lconf-26", "uid-u1", "1", "Running", "10.20.9.81", &t0)
				syncer.HandleVMIUpsert(vmi1)
				syncer.HandleVMIDelete(vmi1)
				syncer.HandleVMIUpsert(vmiConformMakeVMI("vmi-2", "uid-vmi-2", "vm-lconf-26", "uid-u1", "1", "Running", "10.20.9.81", &t1))
				syncer.HandlePodUpsert(launcherConformMakePod("pod-2", "uid-pod-2", "vmi-2", "uid-vmi-2", "vm-lconf-26", "1", "Running", "10.20.9.81", &t2))
				syncer.HandleVMUpsert(vmConformMakeVM("vm-lconf-26", "uid-u1", 2, "10.20.9.81", "Running"))
				syncer.HandleVMIUpsert(vmiConformMakeVMI("vmi-2", "uid-vmi-2", "vm-lconf-26", "uid-u1", "2", "Running", "10.20.9.81", &t1))
				syncer.HandlePodUpsert(launcherConformMakePod("pod-2", "uid-pod-2", "vmi-2", "uid-vmi-2", "vm-lconf-26", "1", "Failed", "10.20.9.81", &t2))
				syncer.HandleVMIUpsert(vmiConformMakeVMI("vmi-2", "uid-vmi-2", "vm-lconf-26", "uid-u1", "2", "Failed", "10.20.9.81", &t1))
			},
		},
		{
			name:           "replacement_v2_running_before_launcher_gen3",
			vmName:         "vm-lconf-27",
			wantDegraded:   false,
			wantObs:        6,
			wantLastAction: "LauncherPodUpsert",
			runCallbacks: func(syncer *ClusterSyncer) {
				syncer.HandleVMUpsert(vmConformMakeVM("vm-lconf-27", "uid-u1", 3, "10.20.9.81", "Running"))
				vmi1 := vmiConformMakeVMI("vmi-1", "uid-vmi-1", "vm-lconf-27", "uid-u1", "3", "Running", "10.20.9.81", &t0)
				syncer.HandleVMIUpsert(vmi1)
				syncer.HandleVMIDelete(vmi1)
				syncer.HandleVMIUpsert(vmiConformMakeVMI("vmi-2", "uid-vmi-2", "vm-lconf-27", "uid-u1", "3", "Running", "10.20.9.81", &t0))
				syncer.HandlePodUpsert(launcherConformMakePod("pod-2", "uid-pod-2", "vmi-2", "uid-vmi-2", "vm-lconf-27", "3", "Running", "10.20.9.81", &t1))
			},
		},
		{
			name:           "replacement_v2_running_before_launcher_gen3_failed",
			vmName:         "vm-lconf-28",
			wantDegraded:   true,
			wantObs:        8,
			wantLastAction: "LauncherPodUpsert",
			runCallbacks: func(syncer *ClusterSyncer) {
				syncer.HandleVMUpsert(vmConformMakeVM("vm-lconf-28", "uid-u1", 3, "10.20.9.81", "Running"))
				vmi1 := vmiConformMakeVMI("vmi-1", "uid-vmi-1", "vm-lconf-28", "uid-u1", "3", "Running", "10.20.9.81", &t0)
				syncer.HandleVMIUpsert(vmi1)
				syncer.HandleVMIDelete(vmi1)
				syncer.HandleVMIUpsert(vmiConformMakeVMI("vmi-2", "uid-vmi-2", "vm-lconf-28", "uid-u1", "3", "Running", "10.20.9.81", &t0))
				syncer.HandlePodUpsert(launcherConformMakePod("pod-2", "uid-pod-2", "vmi-2", "uid-vmi-2", "vm-lconf-28", "3", "Running", "10.20.9.81", &t1))
				syncer.HandleVMIUpsert(vmiConformMakeVMI("vmi-2", "uid-vmi-2", "vm-lconf-28", "uid-u1", "3", "Failed", "10.20.9.81", &t0))
				syncer.HandlePodUpsert(launcherConformMakePod("pod-2", "uid-pod-2", "vmi-2", "uid-vmi-2", "vm-lconf-28", "3", "Failed", "10.20.9.81", &t1))
			},
		},
		{
			name:           "replacement_v2_launcher_before_vmi_gen3",
			vmName:         "vm-lconf-29",
			wantDegraded:   false,
			wantObs:        7,
			wantLastAction: "VMIUpsert",
			runCallbacks: func(syncer *ClusterSyncer) {
				syncer.HandleVMUpsert(vmConformMakeVM("vm-lconf-29", "uid-u1", 3, "10.20.9.81", "Running"))
				vmi1 := vmiConformMakeVMI("vmi-1", "uid-vmi-1", "vm-lconf-29", "uid-u1", "3", "Running", "10.20.9.81", &t0)
				syncer.HandleVMIUpsert(vmi1)
				syncer.HandleVMIDelete(vmi1)
				syncer.HandlePodUpsert(launcherConformMakePod("pod-2", "uid-pod-2", "vmi-2", "uid-vmi-2", "vm-lconf-29", "3", "Running", "10.20.9.81", &t1))
				syncer.HandleVMIUpsert(vmiConformMakeVMI("vmi-2", "uid-vmi-2", "vm-lconf-29", "uid-u1", "3", "Pending", "", &t0))
				syncer.HandleVMIUpsert(vmiConformMakeVMI("vmi-2", "uid-vmi-2", "vm-lconf-29", "uid-u1", "3", "Running", "10.20.9.81", &t0))
			},
		},
		{
			name:           "replacement_v2_after_v1_pod_deleted_bucket2_same_uid_gen_bump",
			vmName:         "vm-lconf-30",
			wantDegraded:   false,
			wantObs:        10,
			wantLastAction: "VMIUpsert",
			runCallbacks: func(syncer *ClusterSyncer) {
				syncer.HandleVMUpsert(vmConformMakeVM("vm-lconf-30", "uid-u1", 1, "10.20.9.81", "Running"))
				vmi1 := vmiConformMakeVMI("vmi-1", "uid-vmi-1", "vm-lconf-30", "uid-u1", "1", "Running", "10.20.9.81", &t0)
				pod1 := launcherConformMakePod("pod-1", "uid-pod-1", "vmi-1", "uid-vmi-1", "vm-lconf-30", "1", "Running", "10.20.9.81", &t1)
				syncer.HandleVMIUpsert(vmi1)
				syncer.HandlePodUpsert(pod1)
				syncer.HandleVMIDelete(vmi1)
				syncer.HandlePodDelete(pod1)
				syncer.HandleVMIUpsert(vmiConformMakeVMI("vmi-2", "uid-vmi-2", "vm-lconf-30", "uid-u1", "1", "Running", "10.20.9.81", &t1))
				syncer.HandlePodUpsert(launcherConformMakePod("pod-2", "uid-pod-2", "vmi-2", "uid-vmi-2", "vm-lconf-30", "1", "Running", "10.20.9.81", &t2))
				syncer.HandleVMUpsert(vmConformMakeVM("vm-lconf-30", "uid-u1", 2, "10.20.9.81", "Running"))
				syncer.HandleVMIUpsert(vmiConformMakeVMI("vmi-2", "uid-vmi-2", "vm-lconf-30", "uid-u1", "2", "Running", "10.20.9.81", &t1))
			},
		},
		{
			name:           "replacement_v2_after_v1_pod_deleted_gen3_split",
			vmName:         "vm-lconf-31",
			wantDegraded:   false,
			wantObs:        8,
			wantLastAction: "LauncherPodUpsert",
			runCallbacks: func(syncer *ClusterSyncer) {
				syncer.HandleVMUpsert(vmConformMakeVM("vm-lconf-31", "uid-u1", 3, "10.20.9.81", "Running"))
				vmi1 := vmiConformMakeVMI("vmi-1", "uid-vmi-1", "vm-lconf-31", "uid-u1", "3", "Running", "10.20.9.81", &t0)
				pod1 := launcherConformMakePod("pod-1", "uid-pod-1", "vmi-1", "uid-vmi-1", "vm-lconf-31", "3", "Running", "10.20.9.81", &t1)
				syncer.HandleVMIUpsert(vmi1)
				syncer.HandlePodUpsert(pod1)
				syncer.HandleVMIDelete(vmi1)
				syncer.HandlePodDelete(pod1)
				syncer.HandleVMIUpsert(vmiConformMakeVMI("vmi-2", "uid-vmi-2", "vm-lconf-31", "uid-u1", "3", "Running", "10.20.9.81", &t0))
				syncer.HandlePodUpsert(launcherConformMakePod("pod-2", "uid-pod-2", "vmi-2", "uid-vmi-2", "vm-lconf-31", "3", "Running", "10.20.9.81", &t1))
			},
		},
		{
			name:           "retired_v1_same_uid_gen_bump_restart_v2_gen3",
			vmName:         "vm-lconf-32",
			wantDegraded:   false,
			wantObs:        11,
			wantLastAction: "LauncherPodUpsert",
			runCallbacks: func(syncer *ClusterSyncer) {
				syncer.HandleVMUpsert(vmConformMakeVM("vm-lconf-32", "uid-u1", 1, "10.20.9.81", "Running"))
				vmi1 := vmiConformMakeVMI("vmi-1", "uid-vmi-1", "vm-lconf-32", "uid-u1", "1", "Running", "10.20.9.81", &t0)
				pod1 := launcherConformMakePod("pod-1", "uid-pod-1", "vmi-1", "uid-vmi-1", "vm-lconf-32", "1", "Running", "10.20.9.81", &t0)
				syncer.HandleVMIUpsert(vmi1)
				syncer.HandlePodUpsert(pod1)
				syncer.HandleVMUpsert(vmConformMakeVM("vm-lconf-32", "uid-u1", 2, "10.20.9.81", "Running"))
				syncer.HandleVMIUpsert(vmiConformMakeVMI("vmi-1", "uid-vmi-1", "vm-lconf-32", "uid-u1", "2", "Running", "10.20.9.81", &t0))
				syncer.HandlePodDelete(pod1)
				syncer.HandleVMIDelete(vmi1)
				syncer.HandleVMUpsert(vmConformMakeVM("vm-lconf-32", "uid-u1", 3, "10.20.9.81", "Running"))
				syncer.HandleVMIUpsert(vmiConformMakeVMI("vmi-2", "uid-vmi-2", "vm-lconf-32", "uid-u1", "3", "Running", "10.20.9.81", &t1))
				syncer.HandlePodUpsert(launcherConformMakePod("pod-2", "uid-pod-2", "vmi-2", "uid-vmi-2", "vm-lconf-32", "3", "Running", "10.20.9.81", &t1))
			},
		},
		{
			name:           "retired_v1_same_uid_gen_bump_vmi_first_delete_v2_gen3_failed",
			vmName:         "vm-lconf-33",
			wantDegraded:   true,
			wantObs:        13,
			wantLastAction: "LauncherPodUpsert",
			runCallbacks: func(syncer *ClusterSyncer) {
				syncer.HandleVMUpsert(vmConformMakeVM("vm-lconf-33", "uid-u1", 1, "10.20.9.81", "Running"))
				vmi1 := vmiConformMakeVMI("vmi-1", "uid-vmi-1", "vm-lconf-33", "uid-u1", "1", "Running", "10.20.9.81", &t0)
				pod1 := launcherConformMakePod("pod-1", "uid-pod-1", "vmi-1", "uid-vmi-1", "vm-lconf-33", "1", "Running", "10.20.9.81", &t1)
				syncer.HandleVMIUpsert(vmi1)
				syncer.HandlePodUpsert(pod1)
				syncer.HandleVMUpsert(vmConformMakeVM("vm-lconf-33", "uid-u1", 2, "10.20.9.81", "Running"))
				syncer.HandleVMIUpsert(vmiConformMakeVMI("vmi-1", "uid-vmi-1", "vm-lconf-33", "uid-u1", "2", "Running", "10.20.9.81", &t0))
				syncer.HandleVMIDelete(vmi1)
				syncer.HandlePodDelete(pod1)
				syncer.HandleVMUpsert(vmConformMakeVM("vm-lconf-33", "uid-u1", 3, "10.20.9.81", "Running"))
				syncer.HandleVMIUpsert(vmiConformMakeVMI("vmi-2", "uid-vmi-2", "vm-lconf-33", "uid-u1", "3", "Running", "10.20.9.81", &t1))
				syncer.HandlePodUpsert(launcherConformMakePod("pod-2", "uid-pod-2", "vmi-2", "uid-vmi-2", "vm-lconf-33", "3", "Running", "10.20.9.81", &t2))
				syncer.HandleVMIUpsert(vmiConformMakeVMI("vmi-2", "uid-vmi-2", "vm-lconf-33", "uid-u1", "3", "Failed", "10.20.9.81", &t1))
				syncer.HandlePodUpsert(launcherConformMakePod("pod-2", "uid-pod-2", "vmi-2", "uid-vmi-2", "vm-lconf-33", "3", "Failed", "10.20.9.81", &t2))
			},
		},
		{
			name:           "retired_v1_bucket2_same_uid_gen_bump_restart_v2_gen3",
			vmName:         "vm-lconf-34",
			baseTime:       tPrev,
			wantDegraded:   false,
			wantObs:        11,
			wantLastAction: "LauncherPodUpsert",
			runCallbacks: func(syncer *ClusterSyncer) {
				syncer.HandleVMUpsert(vmConformMakeVM("vm-lconf-34", "uid-u1", 1, "10.20.9.81", "Running"))
				vmi1 := vmiConformMakeVMI("vmi-1", "uid-vmi-1", "vm-lconf-34", "uid-u1", "1", "Running", "10.20.9.81", &t0)
				pod1 := launcherConformMakePod("pod-1", "uid-pod-1", "vmi-1", "uid-vmi-1", "vm-lconf-34", "1", "Running", "10.20.9.81", &t1)
				syncer.HandleVMIUpsert(vmi1)
				syncer.HandlePodUpsert(pod1)
				syncer.HandleVMUpsert(vmConformMakeVM("vm-lconf-34", "uid-u1", 2, "10.20.9.81", "Running"))
				syncer.HandleVMIUpsert(vmiConformMakeVMI("vmi-1", "uid-vmi-1", "vm-lconf-34", "uid-u1", "2", "Running", "10.20.9.81", &t0))
				syncer.HandlePodDelete(pod1)
				syncer.HandleVMIDelete(vmi1)
				syncer.HandleVMUpsert(vmConformMakeVM("vm-lconf-34", "uid-u1", 3, "10.20.9.81", "Running"))
				syncer.HandleVMIUpsert(vmiConformMakeVMI("vmi-2", "uid-vmi-2", "vm-lconf-34", "uid-u1", "3", "Running", "10.20.9.81", &t2))
				syncer.HandlePodUpsert(launcherConformMakePod("pod-2", "uid-pod-2", "vmi-2", "uid-vmi-2", "vm-lconf-34", "3", "Running", "10.20.9.81", &t2))
			},
		},
		{
			name:           "retired_v1_pod_first_bucket1_same_uid_gen_bump_restart_v2_gen3",
			vmName:         "vm-lconf-35",
			wantDegraded:   false,
			wantObs:        11,
			wantLastAction: "VMIUpsert",
			runCallbacks: func(syncer *ClusterSyncer) {
				syncer.HandleVMUpsert(vmConformMakeVM("vm-lconf-35", "uid-u1", 1, "10.20.9.81", "Running"))
				vmi1 := vmiConformMakeVMI("vmi-1", "uid-vmi-1", "vm-lconf-35", "uid-u1", "1", "Running", "10.20.9.81", &t0)
				pod1 := launcherConformMakePod("pod-1", "uid-pod-1", "vmi-1", "uid-vmi-1", "vm-lconf-35", "1", "Running", "10.20.9.81", &t0)
				syncer.HandlePodUpsert(pod1)
				syncer.HandleVMIUpsert(vmi1)
				syncer.HandleVMUpsert(vmConformMakeVM("vm-lconf-35", "uid-u1", 2, "10.20.9.81", "Running"))
				syncer.HandleVMIUpsert(vmiConformMakeVMI("vmi-1", "uid-vmi-1", "vm-lconf-35", "uid-u1", "2", "Running", "10.20.9.81", &t0))
				syncer.HandlePodDelete(pod1)
				syncer.HandleVMIDelete(vmi1)
				syncer.HandleVMUpsert(vmConformMakeVM("vm-lconf-35", "uid-u1", 3, "10.20.9.81", "Running"))
				syncer.HandlePodUpsert(launcherConformMakePod("pod-2", "uid-pod-2", "vmi-2", "uid-vmi-2", "vm-lconf-35", "3", "Running", "10.20.9.81", &t1))
				syncer.HandleVMIUpsert(vmiConformMakeVMI("vmi-2", "uid-vmi-2", "vm-lconf-35", "uid-u1", "3", "Running", "10.20.9.81", &t1))
			},
		},
		{
			name:           "retired_v1_pod_first_bucket2_same_uid_gen_bump_restart_v2_gen3_failed",
			vmName:         "vm-lconf-36",
			baseTime:       tPrev,
			wantDegraded:   true,
			wantObs:        13,
			wantLastAction: "LauncherPodUpsert",
			runCallbacks: func(syncer *ClusterSyncer) {
				syncer.HandleVMUpsert(vmConformMakeVM("vm-lconf-36", "uid-u1", 1, "10.20.9.81", "Running"))
				vmi1 := vmiConformMakeVMI("vmi-1", "uid-vmi-1", "vm-lconf-36", "uid-u1", "1", "Running", "10.20.9.81", &t0)
				pod1 := launcherConformMakePod("pod-1", "uid-pod-1", "vmi-1", "uid-vmi-1", "vm-lconf-36", "1", "Running", "10.20.9.81", &t1)
				syncer.HandlePodUpsert(pod1)
				syncer.HandleVMIUpsert(vmi1)
				syncer.HandleVMUpsert(vmConformMakeVM("vm-lconf-36", "uid-u1", 2, "10.20.9.81", "Running"))
				syncer.HandleVMIUpsert(vmiConformMakeVMI("vmi-1", "uid-vmi-1", "vm-lconf-36", "uid-u1", "2", "Running", "10.20.9.81", &t0))
				syncer.HandleVMIDelete(vmi1)
				syncer.HandlePodDelete(pod1)
				syncer.HandleVMUpsert(vmConformMakeVM("vm-lconf-36", "uid-u1", 3, "10.20.9.81", "Running"))
				syncer.HandleVMIUpsert(vmiConformMakeVMI("vmi-2", "uid-vmi-2", "vm-lconf-36", "uid-u1", "3", "Running", "10.20.9.81", &t2))
				syncer.HandlePodUpsert(launcherConformMakePod("pod-2", "uid-pod-2", "vmi-2", "uid-vmi-2", "vm-lconf-36", "3", "Running", "10.20.9.81", &t2))
				syncer.HandleVMIUpsert(vmiConformMakeVMI("vmi-2", "uid-vmi-2", "vm-lconf-36", "uid-u1", "3", "Failed", "10.20.9.81", &t2))
				syncer.HandlePodUpsert(launcherConformMakePod("pod-2", "uid-pod-2", "vmi-2", "uid-vmi-2", "vm-lconf-36", "3", "Failed", "10.20.9.81", &t2))
			},
		},
	} {
		t.Run(sc.name, func(t *testing.T) {
			tracePath := filepath.Join(t.TempDir(), sc.name+".ndjson")
			rec, err := trace.NewFileRecorder(tracePath)
			if err != nil {
				t.Fatalf("NewFileRecorder: %v", err)
			}
			t.Cleanup(func() { _ = rec.Close() })

			baseTime := sc.baseTime
			if baseTime.IsZero() {
				baseTime = t0
			}

			store := cache.NewStore(true)
			syncer := NewClusterSyncer(nil, store, "prod-core")
			obs := &vmConformObserver{}
			syncer.SetBatchObserver(obs)
			syncer.SetInformerTraceRecorder(rec, "prod-core", sc.vmName, baseTime)
			if err := syncer.RecordInitialInformerState(); err != nil {
				t.Fatalf("RecordInitialInformerState: %v", err)
			}

			sc.runCallbacks(syncer)
			if err := syncer.DetachInformerTraceRecorder(); err != nil {
				t.Fatalf("DetachInformerTraceRecorder: %v", err)
			}
			if err := rec.Close(); err != nil {
				t.Fatalf("rec.Close: %v", err)
			}

			entries := readTraceObservationsFile(t, tracePath)
			if len(entries) != sc.wantObs {
				t.Fatalf("observation count mismatch: got %d want %d", len(entries), sc.wantObs)
			}
			if gotLast := entries[len(entries)-1].Action; gotLast != sc.wantLastAction {
				t.Fatalf("last action mismatch: got %q want %q", gotLast, sc.wantLastAction)
			}

			observed, _ := obs.snapshot()
			gotDegraded := false
			for _, o := range observed {
				if o.Status == arkv1.WorkloadStatus_WORKLOAD_STATUS_DEGRADED && o.StatusDetail == "Failed" {
					gotDegraded = true
					break
				}
			}
			if gotDegraded != sc.wantDegraded {
				t.Fatalf("DEGRADED/Failed mismatch: got %v want %v (obs=%+v)", gotDegraded, sc.wantDegraded, observed)
			}

			vmConformRunEverystate(t, tracePath)
		})
	}
}

func TestInformerLauncherRetiredV1Gen3RestartMatrixConform(t *testing.T) {
	t0 := time.Date(2026, 12, 8, 2, 0, 0, 0, time.UTC)
	t1 := t0.Add(time.Second)
	t2 := t0.Add(2 * time.Second)
	tPrev := t0.Add(-time.Second)

	caseIdx := 0
	for _, v1Bucket := range []int{1, 2} {
		baseTime := t0
		if v1Bucket == 2 {
			baseTime = tPrev
		}
		for _, v1First := range []string{"vmi", "pod"} {
			for _, deleteOrder := range []string{"pod_first", "vmi_first"} {
				for _, v2First := range []string{"vmi", "pod"} {
					for _, v2Failed := range []bool{false, true} {
						caseIdx++
						name := fmt.Sprintf("b%d_%s1_%s_%s2_fail_%t", v1Bucket, v1First, deleteOrder, v2First, v2Failed)
						vmName := fmt.Sprintf("vm-lmat-%02d", caseIdx)
						wantObs := 11
						wantLastAction := "LauncherPodUpsert"
						if v2First == "pod" && !v2Failed {
							wantLastAction = "VMIUpsert"
						}
						if v2Failed {
							wantObs = 13
						}
						t.Run(name, func(t *testing.T) {
							tracePath := filepath.Join(t.TempDir(), name+".ndjson")
							rec, err := trace.NewFileRecorder(tracePath)
							if err != nil {
								t.Fatalf("NewFileRecorder: %v", err)
							}
							t.Cleanup(func() { _ = rec.Close() })

							store := cache.NewStore(true)
							syncer := NewClusterSyncer(nil, store, "prod-core")
							obs := &vmConformObserver{}
							syncer.SetBatchObserver(obs)
							syncer.SetInformerTraceRecorder(rec, "prod-core", vmName, baseTime)
							if err := syncer.RecordInitialInformerState(); err != nil {
								t.Fatalf("RecordInitialInformerState: %v", err)
							}

							syncer.HandleVMUpsert(vmConformMakeVM(vmName, "uid-u1", 1, "10.20.9.81", "Running"))
							vmi1 := vmiConformMakeVMI("vmi-1", "uid-vmi-1", vmName, "uid-u1", "1", "Running", "10.20.9.81", &t0)
							pod1 := launcherConformMakePod("pod-1", "uid-pod-1", "vmi-1", "uid-vmi-1", vmName, "1", "Running", "10.20.9.81", &t1)
							if v1First == "vmi" {
								syncer.HandleVMIUpsert(vmi1)
								syncer.HandlePodUpsert(pod1)
							} else {
								syncer.HandlePodUpsert(pod1)
								syncer.HandleVMIUpsert(vmi1)
							}
							syncer.HandleVMUpsert(vmConformMakeVM(vmName, "uid-u1", 2, "10.20.9.81", "Running"))
							syncer.HandleVMIUpsert(vmiConformMakeVMI("vmi-1", "uid-vmi-1", vmName, "uid-u1", "2", "Running", "10.20.9.81", &t0))
							if deleteOrder == "pod_first" {
								syncer.HandlePodDelete(pod1)
								syncer.HandleVMIDelete(vmi1)
							} else {
								syncer.HandleVMIDelete(vmi1)
								syncer.HandlePodDelete(pod1)
							}
							syncer.HandleVMUpsert(vmConformMakeVM(vmName, "uid-u1", 3, "10.20.9.81", "Running"))
							vmi2 := vmiConformMakeVMI("vmi-2", "uid-vmi-2", vmName, "uid-u1", "3", "Running", "10.20.9.81", &t1)
							pod2 := launcherConformMakePod("pod-2", "uid-pod-2", "vmi-2", "uid-vmi-2", vmName, "3", "Running", "10.20.9.81", &t2)
							if v2First == "vmi" {
								syncer.HandleVMIUpsert(vmi2)
								syncer.HandlePodUpsert(pod2)
							} else {
								syncer.HandlePodUpsert(pod2)
								syncer.HandleVMIUpsert(vmi2)
							}
							if v2Failed {
								syncer.HandleVMIUpsert(vmiConformMakeVMI("vmi-2", "uid-vmi-2", vmName, "uid-u1", "3", "Failed", "10.20.9.81", &t1))
								syncer.HandlePodUpsert(launcherConformMakePod("pod-2", "uid-pod-2", "vmi-2", "uid-vmi-2", vmName, "3", "Failed", "10.20.9.81", &t2))
							}

							if err := syncer.DetachInformerTraceRecorder(); err != nil {
								t.Fatalf("DetachInformerTraceRecorder: %v", err)
							}
							if err := rec.Close(); err != nil {
								t.Fatalf("rec.Close: %v", err)
							}

							entries := readTraceObservationsFile(t, tracePath)
							if len(entries) != wantObs {
								t.Fatalf("observation count mismatch: got %d want %d", len(entries), wantObs)
							}
							if gotLast := entries[len(entries)-1].Action; gotLast != wantLastAction {
								t.Fatalf("last action mismatch: got %q want %q", gotLast, wantLastAction)
							}

							observed, _ := obs.snapshot()
							gotDegraded := false
							for _, o := range observed {
								if o.Status == arkv1.WorkloadStatus_WORKLOAD_STATUS_DEGRADED && o.StatusDetail == "Failed" {
									gotDegraded = true
									break
								}
							}
							if gotDegraded != v2Failed {
								t.Fatalf("DEGRADED/Failed mismatch: got %v want %v", gotDegraded, v2Failed)
							}

							vmConformRunEverystate(t, tracePath)
						})
					}
				}
			}
		}
	}

	for _, v1Bucket := range []int{1, 2} {
		baseTime := t0
		if v1Bucket == 2 {
			baseTime = tPrev
		}
		name := fmt.Sprintf("b%d_v2_pending_to_running", v1Bucket)
		vmName := fmt.Sprintf("vm-lmat-pend-%d", v1Bucket)
		t.Run(name, func(t *testing.T) {
			tracePath := filepath.Join(t.TempDir(), name+".ndjson")
			rec, err := trace.NewFileRecorder(tracePath)
			if err != nil {
				t.Fatalf("NewFileRecorder: %v", err)
			}
			t.Cleanup(func() { _ = rec.Close() })

			store := cache.NewStore(true)
			syncer := NewClusterSyncer(nil, store, "prod-core")
			obs := &vmConformObserver{}
			syncer.SetBatchObserver(obs)
			syncer.SetInformerTraceRecorder(rec, "prod-core", vmName, baseTime)
			if err := syncer.RecordInitialInformerState(); err != nil {
				t.Fatalf("RecordInitialInformerState: %v", err)
			}

			syncer.HandleVMUpsert(vmConformMakeVM(vmName, "uid-u1", 1, "10.20.9.81", "Running"))
			vmi1 := vmiConformMakeVMI("vmi-1", "uid-vmi-1", vmName, "uid-u1", "1", "Running", "10.20.9.81", &t0)
			pod1 := launcherConformMakePod("pod-1", "uid-pod-1", "vmi-1", "uid-vmi-1", vmName, "1", "Running", "10.20.9.81", &t1)
			syncer.HandlePodUpsert(pod1)
			syncer.HandleVMIUpsert(vmi1)
			syncer.HandleVMUpsert(vmConformMakeVM(vmName, "uid-u1", 2, "10.20.9.81", "Running"))
			syncer.HandleVMIUpsert(vmiConformMakeVMI("vmi-1", "uid-vmi-1", vmName, "uid-u1", "2", "Running", "10.20.9.81", &t0))
			syncer.HandlePodDelete(pod1)
			syncer.HandleVMIDelete(vmi1)
			syncer.HandleVMUpsert(vmConformMakeVM(vmName, "uid-u1", 3, "10.20.9.81", "Running"))
			syncer.HandlePodUpsert(launcherConformMakePod("pod-2", "uid-pod-2", "vmi-2", "uid-vmi-2", vmName, "3", "Running", "10.20.9.81", &t2))
			syncer.HandleVMIUpsert(vmiConformMakeVMI("vmi-2", "uid-vmi-2", vmName, "uid-u1", "3", "Pending", "", &t1))
			syncer.HandleVMIUpsert(vmiConformMakeVMI("vmi-2", "uid-vmi-2", vmName, "uid-u1", "3", "Running", "10.20.9.81", &t1))

			if err := syncer.DetachInformerTraceRecorder(); err != nil {
				t.Fatalf("DetachInformerTraceRecorder: %v", err)
			}
			if err := rec.Close(); err != nil {
				t.Fatalf("rec.Close: %v", err)
			}

			entries := readTraceObservationsFile(t, tracePath)
			if len(entries) != 12 {
				t.Fatalf("observation count mismatch: got %d want 12", len(entries))
			}
			if gotLast := entries[len(entries)-1].Action; gotLast != "VMIUpsert" {
				t.Fatalf("last action mismatch: got %q want VMIUpsert", gotLast)
			}

			observed, _ := obs.snapshot()
			for _, o := range observed {
				if o.Status == arkv1.WorkloadStatus_WORKLOAD_STATUS_DEGRADED {
					t.Fatalf("unexpected DEGRADED observation: %+v", observed)
				}
			}

			vmConformRunEverystate(t, tracePath)
		})
	}
}

func TestInformerLauncherConcurrentVMVMIPodOrdering(t *testing.T) {
	t0 := time.Date(2026, 12, 8, 2, 0, 0, 0, time.UTC)
	baseDir := t.TempDir()
	conformedOrders := make(map[string]bool)

	for i := 0; i < 4000; i++ {
		vmName := fmt.Sprintf("vm-pod-conc-%04d", i)
		tracePath := filepath.Join(baseDir, vmName+".ndjson")
		rec, err := trace.NewFileRecorder(tracePath)
		if err != nil {
			t.Fatalf("NewFileRecorder: %v", err)
		}

		store := cache.NewStore(true)
		syncer := NewClusterSyncer(nil, store, "prod-core")
		syncer.SetBatchObserver(&vmConformObserver{})
		syncer.SetInformerTraceRecorder(rec, "prod-core", vmName, t0)
		if err := syncer.RecordInitialInformerState(); err != nil {
			t.Fatalf("RecordInitialInformerState: %v", err)
		}
		syncer.HandleVMUpsert(vmConformMakeVM(vmName, "uid-u1", 1, "10.20.9.81", "Running"))

		vm2 := vmConformMakeVM(vmName, "uid-u1", 2, "10.20.9.81", "Running")
		vmi1 := vmiConformMakeVMI("vmi-1", "uid-vmi-1", vmName, "uid-u1", "1", "Running", "10.20.9.81", &t0)
		pod1 := launcherConformMakePod("pod-1", "uid-pod-1", "vmi-1", "uid-vmi-1", vmName, "1", "Running", "10.20.9.81", &t0)

		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(3)
		go func() {
			defer wg.Done()
			<-start
			syncer.HandleVMUpsert(vm2)
		}()
		go func() {
			defer wg.Done()
			<-start
			syncer.HandleVMIUpsert(vmi1)
		}()
		go func() {
			defer wg.Done()
			<-start
			syncer.HandlePodUpsert(pod1)
		}()
		close(start)
		wg.Wait()
		if err := syncer.DetachInformerTraceRecorder(); err != nil {
			t.Fatalf("iter %d DetachInformerTraceRecorder: %v", i, err)
		}
		if err := rec.Close(); err != nil {
			t.Fatalf("iter %d rec.Close: %v", i, err)
		}

		entries := readTraceObservationsFile(t, tracePath)
		if len(entries) != 5 {
			t.Fatalf("iter %d: expected 5 observations, got %d", i, len(entries))
		}
		if entries[0].Action != "" || entries[1].Action != "VMUpsert" {
			t.Fatalf("iter %d: unexpected prefix actions: %q %q", i, entries[0].Action, entries[1].Action)
		}

		seenVM2 := false
		seenVMI := false
		seenPod := false
		for step := 2; step < len(entries); step++ {
			act := entries[step].Action
			switch act {
			case "VMUpsert":
				if seenVM2 {
					t.Fatalf("iter %d: duplicate VMUpsert at step %d", i, step)
				}
				seenVM2 = true
			case "VMIUpsert":
				if seenVMI {
					t.Fatalf("iter %d: duplicate VMIUpsert at step %d", i, step)
				}
				seenVMI = true
			case "LauncherPodUpsert":
				if seenPod {
					t.Fatalf("iter %d: duplicate LauncherPodUpsert at step %d", i, step)
				}
				seenPod = true
			default:
				t.Fatalf("iter %d: unexpected action %q at step %d", i, act, step)
			}

			gotVMGen2 := traceStateInt(t, entries[step].State, "vmGen") == 2
			gotVMI := traceStateMapSlotBool(t, entries[step].State, "vmiObserved", "v1")
			gotPod := traceStateMapSlotString(t, entries[step].State, "podPhase", "v1") == "Running"
			if gotVMGen2 != seenVM2 || gotVMI != seenVMI || gotPod != seenPod {
				t.Fatalf("iter %d step %d (%s): ordering inversion got=(vm2=%v,vmi=%v,pod=%v) want=(%v,%v,%v)",
					i, step, act, gotVMGen2, gotVMI, gotPod, seenVM2, seenVMI, seenPod)
			}
		}

		orderKey := fmt.Sprintf("%s->%s->%s", entries[2].Action, entries[3].Action, entries[4].Action)
		if !conformedOrders[orderKey] {
			conformedOrders[orderKey] = true
			vmConformRunEverystate(t, tracePath)
		}
		_ = os.Remove(tracePath)
	}
}
