package k8s

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	"github.com/ark-cloud-os/ark-control-plane/pkg/trace"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
)

func runInformerEverystateConform(t *testing.T, tracePath string) {
	t.Helper()
	cmd := exec.Command(
		"everystate",
		"conform",
		"-config",
		"../../../ark-planning/specs/tla/InformerRuntimeOwnership.cfg",
		"-trace",
		tracePath,
		"../../../ark-planning/specs/tla/InformerRuntimeOwnership.tla",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("everystate conform failed: %v\n%s", err, string(out))
	}
}

func TestInformerRuntimeOwnershipConform(t *testing.T) {
	t0 := time.Date(2026, 12, 8, 2, 0, 0, 0, time.UTC)
	t1 := t0.Add(time.Second)
	t2 := t0.Add(2 * time.Second)
	tPrev := t0.Add(-time.Second)

	for _, sc := range []struct {
		name           string
		vmName         string
		baseTime       time.Time
		wantDegraded   bool
		wantFatalVM    bool
		wantObs        int
		wantLastAction string
		runCallbacks   func(syncer *ClusterSyncer)
	}{
		{
			name:           "same_gen_replacement_launcher_first",
			vmName:         "vm-conform-01",
			wantDegraded:   false,
			wantObs:        6,
			wantLastAction: "VMIUpsert",
			runCallbacks: func(syncer *ClusterSyncer) {
				vm := makeGenerationTestVMManifest("vm-conform-01", "10.20.9.71")
				vm.SetUID(types.UID("uid-u1"))
				vm.SetGeneration(2)
				syncer.HandleVMUpsert(vm)

				syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-1", "uid-vmi-1", "vm-conform-01", "uid-u1", "2", "Running", "10.20.9.70", &t0))
				syncer.HandlePodUpsert(makeGenLabeledLauncherPod("pod-2", "uid-pod-2", "vmi-2", "uid-vmi-2", "vm-conform-01", "2", "Running", "10.20.9.71", &t1))
				syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-1", "uid-vmi-1", "vm-conform-01", "uid-u1", "2", "Failed", "10.20.9.70", &t0))
				syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-2", "uid-vmi-2", "vm-conform-01", "uid-u1", "2", "Running", "10.20.9.71", &t1))
			},
		},
		{
			name:           "deferred_disproved_foreign_owner",
			vmName:         "vm-conform-02",
			wantDegraded:   true,
			wantObs:        6,
			wantLastAction: "VMIUpsert",
			runCallbacks: func(syncer *ClusterSyncer) {
				vm := makeGenerationTestVMManifest("vm-conform-02", "10.20.9.72")
				vm.SetUID(types.UID("uid-u1"))
				vm.SetGeneration(2)
				syncer.HandleVMUpsert(vm)

				syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-1", "uid-vmi-1", "vm-conform-02", "uid-u1", "2", "Running", "10.20.9.72", &t0))
				syncer.HandlePodUpsert(makeGenLabeledLauncherPod("pod-2", "uid-pod-2", "vmi-2", "uid-vmi-2", "vm-conform-02", "2", "Running", "10.20.9.72", &t0))
				syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-1", "uid-vmi-1", "vm-conform-02", "uid-u1", "2", "Failed", "10.20.9.72", &t0))
				syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-2", "uid-vmi-2", "vm-conform-02", "uid-u2", "2", "Running", "10.20.9.72", &t0))
			},
		},
		{
			name:           "r3_recreate_unverified_high_gen",
			vmName:         "vm-conform-03",
			wantDegraded:   true,
			wantObs:        6,
			wantLastAction: "VMIUpsert",
			runCallbacks: func(syncer *ClusterSyncer) {
				vm1 := makeGenerationTestVMManifest("vm-conform-03", "10.20.9.73")
				vm1.SetUID(types.UID("uid-u1"))
				vm1.SetGeneration(12)
				syncer.HandleVMUpsert(vm1)

				syncer.HandlePodUpsert(makeGenLabeledLauncherPod("pod-1", "uid-pod-1", "vmi-1", "uid-vmi-1", "vm-conform-03", "12", "Running", "10.20.9.73", &t1))
				syncer.HandleVMDelete(vm1)

				vm2 := makeGenerationTestVMManifest("vm-conform-03", "10.20.9.73")
				vm2.SetUID(types.UID("uid-u2"))
				vm2.SetGeneration(2)
				syncer.HandleVMUpsert(vm2)

				syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-2", "uid-vmi-2", "vm-conform-03", "uid-u2", "2", "Failed", "10.20.9.73", &t0))
			},
		},
		{
			name:           "r3_launcher_before_vmi_cold_historical",
			vmName:         "vm-conform-04",
			wantDegraded:   true,
			wantObs:        6,
			wantLastAction: "VMIUpsert",
			runCallbacks: func(syncer *ClusterSyncer) {
				vm1 := makeGenerationTestVMManifest("vm-conform-04", "10.20.9.74")
				vm1.SetUID(types.UID("uid-u1"))
				vm1.SetGeneration(1)
				syncer.HandleVMUpsert(vm1)

				pod1 := makeGenLabeledLauncherPod("pod-1", "uid-pod-1", "vmi-1", "uid-vmi-1", "vm-conform-04", "1", "Running", "10.20.9.74", &t0)
				syncer.HandlePodUpsert(pod1)
				syncer.HandlePodDelete(pod1)

				vm1Gen2 := makeGenerationTestVMManifest("vm-conform-04", "10.20.9.74")
				vm1Gen2.SetUID(types.UID("uid-u1"))
				vm1Gen2.SetGeneration(2)
				syncer.HandleVMUpsert(vm1Gen2)

				syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-1", "uid-vmi-1", "vm-conform-04", "uid-u1", "1", "Failed", "10.20.9.74", &t0))
			},
		},
		{
			name:           "vm_callback_stale_and_fatal",
			vmName:         "vm-conform-05",
			wantFatalVM:    true,
			wantObs:        4,
			wantLastAction: "VMUpsert",
			runCallbacks: func(syncer *ClusterSyncer) {
				vm := makeGenerationTestVMManifest("vm-conform-05", "10.20.9.75")
				vm.SetUID(types.UID("uid-u1"))
				vm.SetGeneration(2)
				syncer.HandleVMUpsert(vm)

				vmStale := makeGenerationTestVMManifest("vm-conform-05", "10.20.9.76")
				vmStale.SetUID(types.UID("uid-u1"))
				vmStale.SetGeneration(1)
				syncer.HandleVMUpsert(vmStale)

				vmFatal := makeGenerationTestVMManifest("vm-conform-05", "10.20.9.75")
				vmFatal.SetUID(types.UID("uid-u1"))
				vmFatal.SetGeneration(2)
				_ = unstructured.SetNestedField(vmFatal.Object, "CrashLoopBackOff", "status", "printableStatus")
				syncer.HandleVMUpsert(vmFatal)
			},
		},
		{
			name:           "pending_vmi_confirms_ownership_empty_ip",
			vmName:         "vm-conform-06a",
			wantDegraded:   false,
			wantObs:        7,
			wantLastAction: "VMIUpsert",
			runCallbacks: func(syncer *ClusterSyncer) {
				vm := makeGenerationTestVMManifest("vm-conform-06a", "10.20.9.71")
				vm.SetUID(types.UID("uid-u1"))
				vm.SetGeneration(2)
				syncer.HandleVMUpsert(vm)

				syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-1", "uid-vmi-1", "vm-conform-06a", "uid-u1", "2", "Running", "10.20.9.71", &t0))
				syncer.HandlePodUpsert(makeGenLabeledLauncherPod("pod-2", "uid-pod-2", "vmi-2", "uid-vmi-2", "vm-conform-06a", "2", "Running", "10.20.9.71", &t0))
				syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-1", "uid-vmi-1", "vm-conform-06a", "uid-u1", "2", "Failed", "10.20.9.71", &t0))
				syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-2", "uid-vmi-2", "vm-conform-06a", "uid-u1", "2", "Pending", "", &t0))
				syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-2", "uid-vmi-2", "vm-conform-06a", "uid-u1", "2", "Running", "10.20.9.71", &t0))
			},
		},
		{
			name:           "pending_vmi_confirms_ownership_with_ip",
			vmName:         "vm-conform-06b",
			wantDegraded:   false,
			wantObs:        7,
			wantLastAction: "VMIUpsert",
			runCallbacks: func(syncer *ClusterSyncer) {
				vm := makeGenerationTestVMManifest("vm-conform-06b", "10.20.9.71")
				vm.SetUID(types.UID("uid-u1"))
				vm.SetGeneration(2)
				syncer.HandleVMUpsert(vm)

				syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-1", "uid-vmi-1", "vm-conform-06b", "uid-u1", "2", "Running", "10.20.9.71", &t0))
				syncer.HandlePodUpsert(makeGenLabeledLauncherPod("pod-2", "uid-pod-2", "vmi-2", "uid-vmi-2", "vm-conform-06b", "2", "Running", "10.20.9.71", &t0))
				syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-1", "uid-vmi-1", "vm-conform-06b", "uid-u1", "2", "Failed", "10.20.9.71", &t0))
				syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-2", "uid-vmi-2", "vm-conform-06b", "uid-u1", "2", "Pending", "10.20.9.71", &t0))
				syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-2", "uid-vmi-2", "vm-conform-06b", "uid-u1", "2", "Running", "10.20.9.71", &t0))
			},
		},
		{
			name:           "pending_vmi_foreign_owner_flushes",
			vmName:         "vm-conform-06c",
			wantDegraded:   true,
			wantObs:        6,
			wantLastAction: "VMIUpsert",
			runCallbacks: func(syncer *ClusterSyncer) {
				vm := makeGenerationTestVMManifest("vm-conform-06c", "10.20.9.71")
				vm.SetUID(types.UID("uid-u1"))
				vm.SetGeneration(2)
				syncer.HandleVMUpsert(vm)

				syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-1", "uid-vmi-1", "vm-conform-06c", "uid-u1", "2", "Running", "10.20.9.71", &t0))
				syncer.HandlePodUpsert(makeGenLabeledLauncherPod("pod-2", "uid-pod-2", "vmi-2", "uid-vmi-2", "vm-conform-06c", "2", "Running", "10.20.9.71", &t0))
				syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-1", "uid-vmi-1", "vm-conform-06c", "uid-u1", "2", "Failed", "10.20.9.71", &t0))
				syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-2", "uid-vmi-2", "vm-conform-06c", "uid-u2", "2", "Pending", "", &t0))
			},
		},
		{
			name:           "name_reuse_distinct_uid_no_false_deferral",
			vmName:         "vm-conform-07",
			wantDegraded:   true,
			wantObs:        7,
			wantLastAction: "VMIUpsert",
			runCallbacks: func(syncer *ClusterSyncer) {
				vm := makeGenerationTestVMManifest("vm-conform-07", "10.20.9.77")
				vm.SetUID(types.UID("uid-u1"))
				vm.SetGeneration(2)
				syncer.HandleVMUpsert(vm)

				pod1 := makeGenLabeledLauncherPod("pod-1", "uid-pod-1", "vmi-shared", "uid-vmi-1", "vm-conform-07", "2", "Running", "10.20.9.77", &t0)
				syncer.HandlePodUpsert(pod1)
				syncer.HandlePodDelete(pod1)

				syncer.HandlePodUpsert(makeGenLabeledLauncherPod("pod-2", "uid-pod-2", "vmi-other", "uid-vmi-2", "vm-conform-07", "2", "Running", "10.20.9.77", &t0))
				syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-shared", "uid-vmi-3", "vm-conform-07", "uid-u1", "2", "Running", "10.20.9.77", &t0))
				syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-shared", "uid-vmi-3", "vm-conform-07", "uid-u1", "2", "Failed", "10.20.9.77", &t0))
			},
		},
		{
			name:           "pending_vmi_earlier_than_launcher_empty_ip",
			vmName:         "vm-conform-08",
			wantDegraded:   false,
			wantObs:        7,
			wantLastAction: "VMIUpsert",
			runCallbacks: func(syncer *ClusterSyncer) {
				vm := makeGenerationTestVMManifest("vm-conform-08", "10.20.9.71")
				vm.SetUID(types.UID("uid-u1"))
				vm.SetGeneration(2)
				syncer.HandleVMUpsert(vm)

				syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-1", "uid-vmi-1", "vm-conform-08", "uid-u1", "2", "Running", "10.20.9.71", &t0))
				syncer.HandlePodUpsert(makeGenLabeledLauncherPod("pod-2", "uid-pod-2", "vmi-2", "uid-vmi-2", "vm-conform-08", "2", "Running", "10.20.9.71", &t1))
				syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-1", "uid-vmi-1", "vm-conform-08", "uid-u1", "2", "Failed", "10.20.9.71", &t0))
				syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-2", "uid-vmi-2", "vm-conform-08", "uid-u1", "2", "Pending", "", &t0))
				syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-2", "uid-vmi-2", "vm-conform-08", "uid-u1", "2", "Running", "10.20.9.71", &t0))
			},
		},
		{
			name:           "pending_vmi_earlier_than_launcher_with_ip",
			vmName:         "vm-conform-09",
			wantDegraded:   false,
			wantObs:        7,
			wantLastAction: "VMIUpsert",
			runCallbacks: func(syncer *ClusterSyncer) {
				vm := makeGenerationTestVMManifest("vm-conform-09", "10.20.9.71")
				vm.SetUID(types.UID("uid-u1"))
				vm.SetGeneration(2)
				syncer.HandleVMUpsert(vm)

				syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-1", "uid-vmi-1", "vm-conform-09", "uid-u1", "2", "Running", "10.20.9.71", &t0))
				syncer.HandlePodUpsert(makeGenLabeledLauncherPod("pod-2", "uid-pod-2", "vmi-2", "uid-vmi-2", "vm-conform-09", "2", "Running", "10.20.9.71", &t1))
				syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-1", "uid-vmi-1", "vm-conform-09", "uid-u1", "2", "Failed", "10.20.9.71", &t0))
				syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-2", "uid-vmi-2", "vm-conform-09", "uid-u1", "2", "Pending", "10.20.9.71", &t0))
				syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-2", "uid-vmi-2", "vm-conform-09", "uid-u1", "2", "Running", "10.20.9.71", &t0))
			},
		},
		{
			name:           "pending_vmi_earlier_than_launcher_foreign_owner",
			vmName:         "vm-conform-10",
			wantDegraded:   true,
			wantObs:        6,
			wantLastAction: "VMIUpsert",
			runCallbacks: func(syncer *ClusterSyncer) {
				vm := makeGenerationTestVMManifest("vm-conform-10", "10.20.9.71")
				vm.SetUID(types.UID("uid-u1"))
				vm.SetGeneration(2)
				syncer.HandleVMUpsert(vm)

				syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-1", "uid-vmi-1", "vm-conform-10", "uid-u1", "2", "Running", "10.20.9.71", &t0))
				syncer.HandlePodUpsert(makeGenLabeledLauncherPod("pod-2", "uid-pod-2", "vmi-2", "uid-vmi-2", "vm-conform-10", "2", "Running", "10.20.9.71", &t1))
				syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-1", "uid-vmi-1", "vm-conform-10", "uid-u1", "2", "Failed", "10.20.9.71", &t0))
				syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-2", "uid-vmi-2", "vm-conform-10", "uid-u2", "2", "Pending", "", &t0))
			},
		},
		{
			name:           "confirmed_vmi_reused_name_cold_historical_vmi_suppressed",
			vmName:         "vm-conform-11",
			wantDegraded:   false,
			wantObs:        6,
			wantLastAction: "VMIUpsert",
			runCallbacks: func(syncer *ClusterSyncer) {
				vm := makeGenerationTestVMManifest("vm-conform-11", "10.20.9.78")
				vm.SetUID(types.UID("uid-u1"))
				vm.SetGeneration(2)
				syncer.HandleVMUpsert(vm)

				vmiNew := makeOwnedGenerationVMI("vmi-shared", "uid-vmi-new", "vm-conform-11", "uid-u1", "2", "Running", "10.20.9.78", &t0)
				syncer.HandleVMIUpsert(vmiNew)
				syncer.HandleVMIDelete(vmiNew)

				syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-other", "uid-vmi-old-other", "vm-conform-11", "uid-u1", "1", "Failed", "10.20.9.78", &t0))
				syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-shared", "uid-vmi-old-same", "vm-conform-11", "uid-u1", "1", "Failed", "10.20.9.78", &t0))
			},
		},
		{
			name:           "confirmed_vmi_reused_name_cold_historical_pod_suppressed",
			vmName:         "vm-conform-12",
			wantDegraded:   false,
			wantObs:        6,
			wantLastAction: "LauncherPodUpsert",
			runCallbacks: func(syncer *ClusterSyncer) {
				vm := makeGenerationTestVMManifest("vm-conform-12", "10.20.9.78")
				vm.SetUID(types.UID("uid-u1"))
				vm.SetGeneration(2)
				syncer.HandleVMUpsert(vm)

				vmiNew := makeOwnedGenerationVMI("vmi-shared", "uid-vmi-new", "vm-conform-12", "uid-u1", "2", "Running", "10.20.9.78", &t0)
				syncer.HandleVMIUpsert(vmiNew)
				syncer.HandleVMIDelete(vmiNew)

				syncer.HandlePodUpsert(makeGenLabeledLauncherPod("pod-2", "uid-pod-2", "vmi-other", "uid-vmi-old-other", "vm-conform-12", "1", "Failed", "10.20.9.78", &t0))
				syncer.HandlePodUpsert(makeGenLabeledLauncherPod("pod-3", "uid-pod-3", "vmi-shared", "uid-vmi-old-same", "vm-conform-12", "1", "Failed", "10.20.9.78", &t0))
			},
		},
		{
			name:           "unknown_active_uid_cold_vmi_emits_degraded",
			vmName:         "vm-conform-13",
			wantDegraded:   true,
			wantObs:        3,
			wantLastAction: "VMIUpsert",
			runCallbacks: func(syncer *ClusterSyncer) {
				vm := makeGenerationTestVMManifest("vm-conform-13", "10.20.9.78")
				vm.SetUID(types.UID("uid-u1"))
				vm.SetGeneration(2)
				syncer.HandleVMUpsert(vm)

				syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-shared", "uid-vmi-1", "vm-conform-13", "uid-u1", "1", "Failed", "10.20.9.78", &t0))
			},
		},
		{
			name:           "unknown_active_uid_cold_pod_emits_degraded",
			vmName:         "vm-conform-14",
			wantDegraded:   true,
			wantObs:        3,
			wantLastAction: "LauncherPodUpsert",
			runCallbacks: func(syncer *ClusterSyncer) {
				vm := makeGenerationTestVMManifest("vm-conform-14", "10.20.9.78")
				vm.SetUID(types.UID("uid-u1"))
				vm.SetGeneration(2)
				syncer.HandleVMUpsert(vm)

				syncer.HandlePodUpsert(makeGenLabeledLauncherPod("pod-1", "uid-pod-1", "vmi-shared", "uid-vmi-1", "vm-conform-14", "1", "Failed", "10.20.9.78", &t0))
			},
		},
		{
			name:           "first_vmi_running_before_launcher_gen2",
			vmName:         "vm-conform-15",
			wantDegraded:   false,
			wantObs:        4,
			wantLastAction: "LauncherPodUpsert",
			runCallbacks: func(syncer *ClusterSyncer) {
				vm := makeGenerationTestVMManifest("vm-conform-15", "10.20.9.79")
				vm.SetUID(types.UID("uid-u1"))
				vm.SetGeneration(2)
				syncer.HandleVMUpsert(vm)

				syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-1", "uid-vmi-1", "vm-conform-15", "uid-u1", "2", "Running", "10.20.9.79", &t0))
				syncer.HandlePodUpsert(makeGenLabeledLauncherPod("pod-1", "uid-pod-1", "vmi-1", "uid-vmi-1", "vm-conform-15", "2", "Running", "10.20.9.79", &t1))
			},
		},
		{
			name:           "first_vmi_running_before_launcher_gen1_failed",
			vmName:         "vm-conform-16",
			wantDegraded:   true,
			wantObs:        6,
			wantLastAction: "LauncherPodUpsert",
			runCallbacks: func(syncer *ClusterSyncer) {
				vm := makeGenerationTestVMManifest("vm-conform-16", "10.20.9.79")
				vm.SetUID(types.UID("uid-u1"))
				vm.SetGeneration(1)
				syncer.HandleVMUpsert(vm)

				syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-1", "uid-vmi-1", "vm-conform-16", "uid-u1", "1", "Running", "10.20.9.79", &t0))
				syncer.HandlePodUpsert(makeGenLabeledLauncherPod("pod-1", "uid-pod-1", "vmi-1", "uid-vmi-1", "vm-conform-16", "1", "Running", "10.20.9.79", &t1))
				syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-1", "uid-vmi-1", "vm-conform-16", "uid-u1", "1", "Failed", "10.20.9.79", &t0))
				syncer.HandlePodUpsert(makeGenLabeledLauncherPod("pod-1", "uid-pod-1", "vmi-1", "uid-vmi-1", "vm-conform-16", "1", "Failed", "10.20.9.79", &t1))
			},
		},
		{
			name:           "first_vmi_running_before_launcher_gen3",
			vmName:         "vm-conform-17",
			wantDegraded:   false,
			wantObs:        4,
			wantLastAction: "LauncherPodUpsert",
			runCallbacks: func(syncer *ClusterSyncer) {
				vm := makeGenerationTestVMManifest("vm-conform-17", "10.20.9.79")
				vm.SetUID(types.UID("uid-u1"))
				vm.SetGeneration(3)
				syncer.HandleVMUpsert(vm)

				syncer.HandleVMIUpsert(makeAnnotatedGenerationVMI("vmi-1", "uid-vmi-1", "vm-conform-17", "uid-u1", "3", "Running", "10.20.9.79", &t0))
				syncer.HandlePodUpsert(makeAnnotatedGenerationLauncherPod("pod-1", "uid-pod-1", "vmi-1", "uid-vmi-1", "vm-conform-17", "3", "Running", "10.20.9.79", &t1))
			},
		},
		{
			name:           "first_vmi_running_before_launcher_gen3_failed",
			vmName:         "vm-conform-18",
			wantDegraded:   true,
			wantObs:        6,
			wantLastAction: "LauncherPodUpsert",
			runCallbacks: func(syncer *ClusterSyncer) {
				vm := makeGenerationTestVMManifest("vm-conform-18", "10.20.9.79")
				vm.SetUID(types.UID("uid-u1"))
				vm.SetGeneration(3)
				syncer.HandleVMUpsert(vm)

				syncer.HandleVMIUpsert(makeAnnotatedGenerationVMI("vmi-1", "uid-vmi-1", "vm-conform-18", "uid-u1", "3", "Running", "10.20.9.79", &t0))
				syncer.HandlePodUpsert(makeAnnotatedGenerationLauncherPod("pod-1", "uid-pod-1", "vmi-1", "uid-vmi-1", "vm-conform-18", "3", "Running", "10.20.9.79", &t1))
				syncer.HandleVMIUpsert(makeAnnotatedGenerationVMI("vmi-1", "uid-vmi-1", "vm-conform-18", "uid-u1", "3", "Failed", "10.20.9.79", &t0))
				syncer.HandlePodUpsert(makeAnnotatedGenerationLauncherPod("pod-1", "uid-pod-1", "vmi-1", "uid-vmi-1", "vm-conform-18", "3", "Failed", "10.20.9.79", &t1))
			},
		},
		{
			name:           "first_launcher_before_vmi_gen3",
			vmName:         "vm-conform-19",
			wantDegraded:   false,
			wantObs:        5,
			wantLastAction: "VMIUpsert",
			runCallbacks: func(syncer *ClusterSyncer) {
				vm := makeGenerationTestVMManifest("vm-conform-19", "10.20.9.79")
				vm.SetUID(types.UID("uid-u1"))
				vm.SetGeneration(3)
				syncer.HandleVMUpsert(vm)

				syncer.HandlePodUpsert(makeAnnotatedGenerationLauncherPod("pod-1", "uid-pod-1", "vmi-1", "uid-vmi-1", "vm-conform-19", "3", "Running", "10.20.9.79", &t1))
				syncer.HandleVMIUpsert(makeAnnotatedGenerationVMI("vmi-1", "uid-vmi-1", "vm-conform-19", "uid-u1", "3", "Pending", "", &t0))
				syncer.HandleVMIUpsert(makeAnnotatedGenerationVMI("vmi-1", "uid-vmi-1", "vm-conform-19", "uid-u1", "3", "Running", "10.20.9.79", &t0))
			},
		},
		{
			name:           "same_uid_running_vmi_gen_bump_healthy",
			vmName:         "vm-conform-20",
			wantDegraded:   false,
			wantObs:        6,
			wantLastAction: "VMIUpsert",
			runCallbacks: func(syncer *ClusterSyncer) {
				vm1 := makeGenerationTestVMManifest("vm-conform-20", "10.20.9.79")
				vm1.SetUID(types.UID("uid-u1"))
				vm1.SetGeneration(1)
				syncer.HandleVMUpsert(vm1)

				syncer.HandleVMIUpsert(makeAnnotatedGenerationVMI("vmi-1", "uid-vmi-1", "vm-conform-20", "uid-u1", "1", "Running", "10.20.9.79", &t0))
				syncer.HandlePodUpsert(makeAnnotatedGenerationLauncherPod("pod-1", "uid-pod-1", "vmi-1", "uid-vmi-1", "vm-conform-20", "1", "Running", "10.20.9.79", &t1))

				vm2 := makeGenerationTestVMManifest("vm-conform-20", "10.20.9.79")
				vm2.SetUID(types.UID("uid-u1"))
				vm2.SetGeneration(2)
				syncer.HandleVMUpsert(vm2)

				syncer.HandleVMIUpsert(makeAnnotatedGenerationVMI("vmi-1", "uid-vmi-1", "vm-conform-20", "uid-u1", "2", "Running", "10.20.9.79", &t0))
			},
		},
		{
			name:           "same_uid_running_vmi_gen_bump_launcher_then_vmi_failed",
			vmName:         "vm-conform-21",
			wantDegraded:   true,
			wantObs:        8,
			wantLastAction: "VMIUpsert",
			runCallbacks: func(syncer *ClusterSyncer) {
				vm1 := makeGenerationTestVMManifest("vm-conform-21", "10.20.9.79")
				vm1.SetUID(types.UID("uid-u1"))
				vm1.SetGeneration(1)
				syncer.HandleVMUpsert(vm1)

				syncer.HandleVMIUpsert(makeAnnotatedGenerationVMI("vmi-1", "uid-vmi-1", "vm-conform-21", "uid-u1", "1", "Running", "10.20.9.79", &t0))
				syncer.HandlePodUpsert(makeAnnotatedGenerationLauncherPod("pod-1", "uid-pod-1", "vmi-1", "uid-vmi-1", "vm-conform-21", "1", "Running", "10.20.9.79", &t1))

				vm2 := makeGenerationTestVMManifest("vm-conform-21", "10.20.9.79")
				vm2.SetUID(types.UID("uid-u1"))
				vm2.SetGeneration(2)
				syncer.HandleVMUpsert(vm2)

				syncer.HandleVMIUpsert(makeAnnotatedGenerationVMI("vmi-1", "uid-vmi-1", "vm-conform-21", "uid-u1", "2", "Running", "10.20.9.79", &t0))
				syncer.HandlePodUpsert(makeAnnotatedGenerationLauncherPod("pod-1", "uid-pod-1", "vmi-1", "uid-vmi-1", "vm-conform-21", "1", "Failed", "10.20.9.79", &t1))
				syncer.HandleVMIUpsert(makeAnnotatedGenerationVMI("vmi-1", "uid-vmi-1", "vm-conform-21", "uid-u1", "2", "Failed", "10.20.9.79", &t0))
			},
		},
		{
			name:           "same_uid_running_vmi_gen_bump_cold_pod_and_vmi_then_pod_failed",
			vmName:         "vm-conform-22",
			wantDegraded:   true,
			wantObs:        8,
			wantLastAction: "LauncherPodUpsert",
			runCallbacks: func(syncer *ClusterSyncer) {
				vm1 := makeGenerationTestVMManifest("vm-conform-22", "10.20.9.79")
				vm1.SetUID(types.UID("uid-u1"))
				vm1.SetGeneration(1)
				syncer.HandleVMUpsert(vm1)

				syncer.HandleVMIUpsert(makeAnnotatedGenerationVMI("vmi-1", "uid-vmi-1", "vm-conform-22", "uid-u1", "1", "Running", "10.20.9.79", &t0))

				vm2 := makeGenerationTestVMManifest("vm-conform-22", "10.20.9.79")
				vm2.SetUID(types.UID("uid-u1"))
				vm2.SetGeneration(2)
				syncer.HandleVMUpsert(vm2)

				syncer.HandleVMIUpsert(makeAnnotatedGenerationVMI("vmi-1", "uid-vmi-1", "vm-conform-22", "uid-u1", "2", "Running", "10.20.9.79", &t0))
				syncer.HandlePodUpsert(makeAnnotatedGenerationLauncherPod("pod-1", "uid-pod-1", "vmi-1", "uid-vmi-1", "vm-conform-22", "1", "Running", "10.20.9.79", &t1))
				syncer.HandleVMIUpsert(makeAnnotatedGenerationVMI("vmi-1", "uid-vmi-1", "vm-conform-22", "uid-u1", "2", "Failed", "10.20.9.79", &t0))
				syncer.HandlePodUpsert(makeAnnotatedGenerationLauncherPod("pod-1", "uid-pod-1", "vmi-1", "uid-vmi-1", "vm-conform-22", "1", "Failed", "10.20.9.79", &t1))
			},
		},
		{
			name:           "same_uid_running_vmi_gen_bump_to_gen3",
			vmName:         "vm-conform-23",
			wantDegraded:   false,
			wantObs:        8,
			wantLastAction: "VMIUpsert",
			runCallbacks: func(syncer *ClusterSyncer) {
				vm1 := makeGenerationTestVMManifest("vm-conform-23", "10.20.9.79")
				vm1.SetUID(types.UID("uid-u1"))
				vm1.SetGeneration(1)
				syncer.HandleVMUpsert(vm1)

				syncer.HandleVMIUpsert(makeAnnotatedGenerationVMI("vmi-1", "uid-vmi-1", "vm-conform-23", "uid-u1", "1", "Running", "10.20.9.79", &t0))
				syncer.HandlePodUpsert(makeAnnotatedGenerationLauncherPod("pod-1", "uid-pod-1", "vmi-1", "uid-vmi-1", "vm-conform-23", "1", "Running", "10.20.9.79", &t1))

				vm2 := makeGenerationTestVMManifest("vm-conform-23", "10.20.9.79")
				vm2.SetUID(types.UID("uid-u1"))
				vm2.SetGeneration(2)
				syncer.HandleVMUpsert(vm2)

				syncer.HandleVMIUpsert(makeAnnotatedGenerationVMI("vmi-1", "uid-vmi-1", "vm-conform-23", "uid-u1", "2", "Running", "10.20.9.79", &t0))

				vm3 := makeGenerationTestVMManifest("vm-conform-23", "10.20.9.79")
				vm3.SetUID(types.UID("uid-u1"))
				vm3.SetGeneration(3)
				syncer.HandleVMUpsert(vm3)

				syncer.HandleVMIUpsert(makeAnnotatedGenerationVMI("vmi-1", "uid-vmi-1", "vm-conform-23", "uid-u1", "3", "Running", "10.20.9.79", &t0))
			},
		},
		{
			name:           "first_vmi_bucket2_same_uid_running_gen_bump_healthy",
			vmName:         "vm-conform-24",
			wantDegraded:   false,
			wantObs:        6,
			wantLastAction: "VMIUpsert",
			runCallbacks: func(syncer *ClusterSyncer) {
				vm1 := makeGenerationTestVMManifest("vm-conform-24", "10.20.9.79")
				vm1.SetUID(types.UID("uid-u1"))
				vm1.SetGeneration(1)
				syncer.HandleVMUpsert(vm1)

				syncer.HandleVMIUpsert(makeAnnotatedGenerationVMI("vmi-1", "uid-vmi-1", "vm-conform-24", "uid-u1", "1", "Running", "10.20.9.79", &t1))
				syncer.HandlePodUpsert(makeAnnotatedGenerationLauncherPod("pod-1", "uid-pod-1", "vmi-1", "uid-vmi-1", "vm-conform-24", "1", "Running", "10.20.9.79", &t1))

				vm2 := makeGenerationTestVMManifest("vm-conform-24", "10.20.9.79")
				vm2.SetUID(types.UID("uid-u1"))
				vm2.SetGeneration(2)
				syncer.HandleVMUpsert(vm2)

				syncer.HandleVMIUpsert(makeAnnotatedGenerationVMI("vmi-1", "uid-vmi-1", "vm-conform-24", "uid-u1", "2", "Running", "10.20.9.79", &t1))
			},
		},
		{
			name:           "replacement_v2_split_same_uid_running_gen_bump_healthy",
			vmName:         "vm-conform-25",
			wantDegraded:   false,
			wantObs:        8,
			wantLastAction: "VMIUpsert",
			runCallbacks: func(syncer *ClusterSyncer) {
				vm1 := makeGenerationTestVMManifest("vm-conform-25", "10.20.9.79")
				vm1.SetUID(types.UID("uid-u1"))
				vm1.SetGeneration(1)
				syncer.HandleVMUpsert(vm1)

				vmi1 := makeAnnotatedGenerationVMI("vmi-1", "uid-vmi-1", "vm-conform-25", "uid-u1", "1", "Running", "10.20.9.79", &t0)
				syncer.HandleVMIUpsert(vmi1)
				syncer.HandleVMIDelete(vmi1)

				syncer.HandleVMIUpsert(makeAnnotatedGenerationVMI("vmi-2", "uid-vmi-2", "vm-conform-25", "uid-u1", "1", "Running", "10.20.9.79", &t0))
				syncer.HandlePodUpsert(makeAnnotatedGenerationLauncherPod("pod-2", "uid-pod-2", "vmi-2", "uid-vmi-2", "vm-conform-25", "1", "Running", "10.20.9.79", &t1))

				vm2 := makeGenerationTestVMManifest("vm-conform-25", "10.20.9.79")
				vm2.SetUID(types.UID("uid-u1"))
				vm2.SetGeneration(2)
				syncer.HandleVMUpsert(vm2)

				syncer.HandleVMIUpsert(makeAnnotatedGenerationVMI("vmi-2", "uid-vmi-2", "vm-conform-25", "uid-u1", "2", "Running", "10.20.9.79", &t0))
			},
		},
		{
			name:           "replacement_v2_bucket2_same_uid_gen_bump_failed",
			vmName:         "vm-conform-26",
			wantDegraded:   true,
			wantObs:        10,
			wantLastAction: "VMIUpsert",
			runCallbacks: func(syncer *ClusterSyncer) {
				vm1 := makeGenerationTestVMManifest("vm-conform-26", "10.20.9.79")
				vm1.SetUID(types.UID("uid-u1"))
				vm1.SetGeneration(1)
				syncer.HandleVMUpsert(vm1)

				vmi1 := makeAnnotatedGenerationVMI("vmi-1", "uid-vmi-1", "vm-conform-26", "uid-u1", "1", "Running", "10.20.9.79", &t0)
				syncer.HandleVMIUpsert(vmi1)
				syncer.HandleVMIDelete(vmi1)

				syncer.HandleVMIUpsert(makeAnnotatedGenerationVMI("vmi-2", "uid-vmi-2", "vm-conform-26", "uid-u1", "1", "Running", "10.20.9.79", &t1))
				syncer.HandlePodUpsert(makeAnnotatedGenerationLauncherPod("pod-2", "uid-pod-2", "vmi-2", "uid-vmi-2", "vm-conform-26", "1", "Running", "10.20.9.79", &t2))

				vm2 := makeGenerationTestVMManifest("vm-conform-26", "10.20.9.79")
				vm2.SetUID(types.UID("uid-u1"))
				vm2.SetGeneration(2)
				syncer.HandleVMUpsert(vm2)

				syncer.HandleVMIUpsert(makeAnnotatedGenerationVMI("vmi-2", "uid-vmi-2", "vm-conform-26", "uid-u1", "2", "Running", "10.20.9.79", &t1))
				syncer.HandlePodUpsert(makeAnnotatedGenerationLauncherPod("pod-2", "uid-pod-2", "vmi-2", "uid-vmi-2", "vm-conform-26", "1", "Failed", "10.20.9.79", &t2))
				syncer.HandleVMIUpsert(makeAnnotatedGenerationVMI("vmi-2", "uid-vmi-2", "vm-conform-26", "uid-u1", "2", "Failed", "10.20.9.79", &t1))
			},
		},
		{
			name:           "replacement_v2_running_before_launcher_gen3",
			vmName:         "vm-conform-27",
			wantDegraded:   false,
			wantObs:        6,
			wantLastAction: "LauncherPodUpsert",
			runCallbacks: func(syncer *ClusterSyncer) {
				vm := makeGenerationTestVMManifest("vm-conform-27", "10.20.9.79")
				vm.SetUID(types.UID("uid-u1"))
				vm.SetGeneration(3)
				syncer.HandleVMUpsert(vm)

				vmi1 := makeAnnotatedGenerationVMI("vmi-1", "uid-vmi-1", "vm-conform-27", "uid-u1", "3", "Running", "10.20.9.79", &t0)
				syncer.HandleVMIUpsert(vmi1)
				syncer.HandleVMIDelete(vmi1)

				syncer.HandleVMIUpsert(makeAnnotatedGenerationVMI("vmi-2", "uid-vmi-2", "vm-conform-27", "uid-u1", "3", "Running", "10.20.9.79", &t0))
				syncer.HandlePodUpsert(makeAnnotatedGenerationLauncherPod("pod-2", "uid-pod-2", "vmi-2", "uid-vmi-2", "vm-conform-27", "3", "Running", "10.20.9.79", &t1))
			},
		},
		{
			name:           "replacement_v2_running_before_launcher_gen3_failed",
			vmName:         "vm-conform-28",
			wantDegraded:   true,
			wantObs:        8,
			wantLastAction: "LauncherPodUpsert",
			runCallbacks: func(syncer *ClusterSyncer) {
				vm := makeGenerationTestVMManifest("vm-conform-28", "10.20.9.79")
				vm.SetUID(types.UID("uid-u1"))
				vm.SetGeneration(3)
				syncer.HandleVMUpsert(vm)

				vmi1 := makeAnnotatedGenerationVMI("vmi-1", "uid-vmi-1", "vm-conform-28", "uid-u1", "3", "Running", "10.20.9.79", &t0)
				syncer.HandleVMIUpsert(vmi1)
				syncer.HandleVMIDelete(vmi1)

				syncer.HandleVMIUpsert(makeAnnotatedGenerationVMI("vmi-2", "uid-vmi-2", "vm-conform-28", "uid-u1", "3", "Running", "10.20.9.79", &t0))
				syncer.HandlePodUpsert(makeAnnotatedGenerationLauncherPod("pod-2", "uid-pod-2", "vmi-2", "uid-vmi-2", "vm-conform-28", "3", "Running", "10.20.9.79", &t1))
				syncer.HandleVMIUpsert(makeAnnotatedGenerationVMI("vmi-2", "uid-vmi-2", "vm-conform-28", "uid-u1", "3", "Failed", "10.20.9.79", &t0))
				syncer.HandlePodUpsert(makeAnnotatedGenerationLauncherPod("pod-2", "uid-pod-2", "vmi-2", "uid-vmi-2", "vm-conform-28", "3", "Failed", "10.20.9.79", &t1))
			},
		},
		{
			name:           "replacement_v2_launcher_before_vmi_gen3",
			vmName:         "vm-conform-29",
			wantDegraded:   false,
			wantObs:        7,
			wantLastAction: "VMIUpsert",
			runCallbacks: func(syncer *ClusterSyncer) {
				vm := makeGenerationTestVMManifest("vm-conform-29", "10.20.9.79")
				vm.SetUID(types.UID("uid-u1"))
				vm.SetGeneration(3)
				syncer.HandleVMUpsert(vm)

				vmi1 := makeAnnotatedGenerationVMI("vmi-1", "uid-vmi-1", "vm-conform-29", "uid-u1", "3", "Running", "10.20.9.79", &t0)
				syncer.HandleVMIUpsert(vmi1)
				syncer.HandleVMIDelete(vmi1)

				syncer.HandlePodUpsert(makeAnnotatedGenerationLauncherPod("pod-2", "uid-pod-2", "vmi-2", "uid-vmi-2", "vm-conform-29", "3", "Running", "10.20.9.79", &t1))
				syncer.HandleVMIUpsert(makeAnnotatedGenerationVMI("vmi-2", "uid-vmi-2", "vm-conform-29", "uid-u1", "3", "Pending", "", &t0))
				syncer.HandleVMIUpsert(makeAnnotatedGenerationVMI("vmi-2", "uid-vmi-2", "vm-conform-29", "uid-u1", "3", "Running", "10.20.9.79", &t0))
			},
		},
		{
			name:           "replacement_v2_after_v1_pod_deleted_bucket2_same_uid_gen_bump",
			vmName:         "vm-conform-30",
			wantDegraded:   false,
			wantObs:        10,
			wantLastAction: "VMIUpsert",
			runCallbacks: func(syncer *ClusterSyncer) {
				vm1 := makeGenerationTestVMManifest("vm-conform-30", "10.20.9.79")
				vm1.SetUID(types.UID("uid-u1"))
				vm1.SetGeneration(1)
				syncer.HandleVMUpsert(vm1)

				vmi1 := makeAnnotatedGenerationVMI("vmi-1", "uid-vmi-1", "vm-conform-30", "uid-u1", "1", "Running", "10.20.9.79", &t0)
				pod1 := makeAnnotatedGenerationLauncherPod("pod-1", "uid-pod-1", "vmi-1", "uid-vmi-1", "vm-conform-30", "1", "Running", "10.20.9.79", &t1)
				syncer.HandleVMIUpsert(vmi1)
				syncer.HandlePodUpsert(pod1)
				syncer.HandleVMIDelete(vmi1)
				syncer.HandlePodDelete(pod1)

				syncer.HandleVMIUpsert(makeAnnotatedGenerationVMI("vmi-2", "uid-vmi-2", "vm-conform-30", "uid-u1", "1", "Running", "10.20.9.79", &t1))
				syncer.HandlePodUpsert(makeAnnotatedGenerationLauncherPod("pod-2", "uid-pod-2", "vmi-2", "uid-vmi-2", "vm-conform-30", "1", "Running", "10.20.9.79", &t2))

				vm2 := makeGenerationTestVMManifest("vm-conform-30", "10.20.9.79")
				vm2.SetUID(types.UID("uid-u1"))
				vm2.SetGeneration(2)
				syncer.HandleVMUpsert(vm2)

				syncer.HandleVMIUpsert(makeAnnotatedGenerationVMI("vmi-2", "uid-vmi-2", "vm-conform-30", "uid-u1", "2", "Running", "10.20.9.79", &t1))
			},
		},
		{
			name:           "replacement_v2_after_v1_pod_deleted_gen3_split",
			vmName:         "vm-conform-31",
			wantDegraded:   false,
			wantObs:        8,
			wantLastAction: "LauncherPodUpsert",
			runCallbacks: func(syncer *ClusterSyncer) {
				vm := makeGenerationTestVMManifest("vm-conform-31", "10.20.9.79")
				vm.SetUID(types.UID("uid-u1"))
				vm.SetGeneration(3)
				syncer.HandleVMUpsert(vm)

				vmi1 := makeAnnotatedGenerationVMI("vmi-1", "uid-vmi-1", "vm-conform-31", "uid-u1", "3", "Running", "10.20.9.79", &t0)
				pod1 := makeAnnotatedGenerationLauncherPod("pod-1", "uid-pod-1", "vmi-1", "uid-vmi-1", "vm-conform-31", "3", "Running", "10.20.9.79", &t1)
				syncer.HandleVMIUpsert(vmi1)
				syncer.HandlePodUpsert(pod1)
				syncer.HandleVMIDelete(vmi1)
				syncer.HandlePodDelete(pod1)

				syncer.HandleVMIUpsert(makeAnnotatedGenerationVMI("vmi-2", "uid-vmi-2", "vm-conform-31", "uid-u1", "3", "Running", "10.20.9.79", &t0))
				syncer.HandlePodUpsert(makeAnnotatedGenerationLauncherPod("pod-2", "uid-pod-2", "vmi-2", "uid-vmi-2", "vm-conform-31", "3", "Running", "10.20.9.79", &t1))
			},
		},
		{
			name:           "retired_v1_same_uid_gen_bump_restart_v2_gen3",
			vmName:         "vm-conform-32",
			wantDegraded:   false,
			wantObs:        11,
			wantLastAction: "LauncherPodUpsert",
			runCallbacks: func(syncer *ClusterSyncer) {
				vm1 := makeGenerationTestVMManifest("vm-conform-32", "10.20.9.79")
				vm1.SetUID(types.UID("uid-u1"))
				vm1.SetGeneration(1)
				syncer.HandleVMUpsert(vm1)

				vmi1 := makeAnnotatedGenerationVMI("vmi-1", "uid-vmi-1", "vm-conform-32", "uid-u1", "1", "Running", "10.20.9.79", &t0)
				pod1 := makeAnnotatedGenerationLauncherPod("pod-1", "uid-pod-1", "vmi-1", "uid-vmi-1", "vm-conform-32", "1", "Running", "10.20.9.79", &t0)
				syncer.HandleVMIUpsert(vmi1)
				syncer.HandlePodUpsert(pod1)

				vm2 := makeGenerationTestVMManifest("vm-conform-32", "10.20.9.79")
				vm2.SetUID(types.UID("uid-u1"))
				vm2.SetGeneration(2)
				syncer.HandleVMUpsert(vm2)
				syncer.HandleVMIUpsert(makeAnnotatedGenerationVMI("vmi-1", "uid-vmi-1", "vm-conform-32", "uid-u1", "2", "Running", "10.20.9.79", &t0))

				syncer.HandlePodDelete(pod1)
				syncer.HandleVMIDelete(vmi1)

				vm3 := makeGenerationTestVMManifest("vm-conform-32", "10.20.9.79")
				vm3.SetUID(types.UID("uid-u1"))
				vm3.SetGeneration(3)
				syncer.HandleVMUpsert(vm3)

				syncer.HandleVMIUpsert(makeAnnotatedGenerationVMI("vmi-2", "uid-vmi-2", "vm-conform-32", "uid-u1", "3", "Running", "10.20.9.79", &t1))
				syncer.HandlePodUpsert(makeAnnotatedGenerationLauncherPod("pod-2", "uid-pod-2", "vmi-2", "uid-vmi-2", "vm-conform-32", "3", "Running", "10.20.9.79", &t1))
			},
		},
		{
			name:           "retired_v1_same_uid_gen_bump_vmi_first_delete_v2_gen3_failed",
			vmName:         "vm-conform-33",
			wantDegraded:   true,
			wantObs:        13,
			wantLastAction: "LauncherPodUpsert",
			runCallbacks: func(syncer *ClusterSyncer) {
				vm1 := makeGenerationTestVMManifest("vm-conform-33", "10.20.9.79")
				vm1.SetUID(types.UID("uid-u1"))
				vm1.SetGeneration(1)
				syncer.HandleVMUpsert(vm1)

				vmi1 := makeAnnotatedGenerationVMI("vmi-1", "uid-vmi-1", "vm-conform-33", "uid-u1", "1", "Running", "10.20.9.79", &t0)
				pod1 := makeAnnotatedGenerationLauncherPod("pod-1", "uid-pod-1", "vmi-1", "uid-vmi-1", "vm-conform-33", "1", "Running", "10.20.9.79", &t1)
				syncer.HandleVMIUpsert(vmi1)
				syncer.HandlePodUpsert(pod1)

				vm2 := makeGenerationTestVMManifest("vm-conform-33", "10.20.9.79")
				vm2.SetUID(types.UID("uid-u1"))
				vm2.SetGeneration(2)
				syncer.HandleVMUpsert(vm2)
				syncer.HandleVMIUpsert(makeAnnotatedGenerationVMI("vmi-1", "uid-vmi-1", "vm-conform-33", "uid-u1", "2", "Running", "10.20.9.79", &t0))

				syncer.HandleVMIDelete(vmi1)
				syncer.HandlePodDelete(pod1)

				vm3 := makeGenerationTestVMManifest("vm-conform-33", "10.20.9.79")
				vm3.SetUID(types.UID("uid-u1"))
				vm3.SetGeneration(3)
				syncer.HandleVMUpsert(vm3)

				syncer.HandleVMIUpsert(makeAnnotatedGenerationVMI("vmi-2", "uid-vmi-2", "vm-conform-33", "uid-u1", "3", "Running", "10.20.9.79", &t1))
				syncer.HandlePodUpsert(makeAnnotatedGenerationLauncherPod("pod-2", "uid-pod-2", "vmi-2", "uid-vmi-2", "vm-conform-33", "3", "Running", "10.20.9.79", &t2))
				syncer.HandleVMIUpsert(makeAnnotatedGenerationVMI("vmi-2", "uid-vmi-2", "vm-conform-33", "uid-u1", "3", "Failed", "10.20.9.79", &t1))
				syncer.HandlePodUpsert(makeAnnotatedGenerationLauncherPod("pod-2", "uid-pod-2", "vmi-2", "uid-vmi-2", "vm-conform-33", "3", "Failed", "10.20.9.79", &t2))
			},
		},
		{
			name:           "retired_v1_bucket2_same_uid_gen_bump_restart_v2_gen3",
			vmName:         "vm-conform-34",
			baseTime:       tPrev,
			wantDegraded:   false,
			wantObs:        11,
			wantLastAction: "LauncherPodUpsert",
			runCallbacks: func(syncer *ClusterSyncer) {
				vm1 := makeGenerationTestVMManifest("vm-conform-34", "10.20.9.79")
				vm1.SetUID(types.UID("uid-u1"))
				vm1.SetGeneration(1)
				syncer.HandleVMUpsert(vm1)

				vmi1 := makeAnnotatedGenerationVMI("vmi-1", "uid-vmi-1", "vm-conform-34", "uid-u1", "1", "Running", "10.20.9.79", &t0)
				pod1 := makeAnnotatedGenerationLauncherPod("pod-1", "uid-pod-1", "vmi-1", "uid-vmi-1", "vm-conform-34", "1", "Running", "10.20.9.79", &t1)
				syncer.HandleVMIUpsert(vmi1)
				syncer.HandlePodUpsert(pod1)

				vm2 := makeGenerationTestVMManifest("vm-conform-34", "10.20.9.79")
				vm2.SetUID(types.UID("uid-u1"))
				vm2.SetGeneration(2)
				syncer.HandleVMUpsert(vm2)
				syncer.HandleVMIUpsert(makeAnnotatedGenerationVMI("vmi-1", "uid-vmi-1", "vm-conform-34", "uid-u1", "2", "Running", "10.20.9.79", &t0))

				syncer.HandlePodDelete(pod1)
				syncer.HandleVMIDelete(vmi1)

				vm3 := makeGenerationTestVMManifest("vm-conform-34", "10.20.9.79")
				vm3.SetUID(types.UID("uid-u1"))
				vm3.SetGeneration(3)
				syncer.HandleVMUpsert(vm3)

				syncer.HandleVMIUpsert(makeAnnotatedGenerationVMI("vmi-2", "uid-vmi-2", "vm-conform-34", "uid-u1", "3", "Running", "10.20.9.79", &t2))
				syncer.HandlePodUpsert(makeAnnotatedGenerationLauncherPod("pod-2", "uid-pod-2", "vmi-2", "uid-vmi-2", "vm-conform-34", "3", "Running", "10.20.9.79", &t2))
			},
		},
		{
			name:           "retired_v1_pod_first_bucket1_same_uid_gen_bump_restart_v2_gen3",
			vmName:         "vm-conform-35",
			wantDegraded:   false,
			wantObs:        11,
			wantLastAction: "VMIUpsert",
			runCallbacks: func(syncer *ClusterSyncer) {
				vm1 := makeGenerationTestVMManifest("vm-conform-35", "10.20.9.79")
				vm1.SetUID(types.UID("uid-u1"))
				vm1.SetGeneration(1)
				syncer.HandleVMUpsert(vm1)

				vmi1 := makeAnnotatedGenerationVMI("vmi-1", "uid-vmi-1", "vm-conform-35", "uid-u1", "1", "Running", "10.20.9.79", &t0)
				pod1 := makeAnnotatedGenerationLauncherPod("pod-1", "uid-pod-1", "vmi-1", "uid-vmi-1", "vm-conform-35", "1", "Running", "10.20.9.79", &t0)
				syncer.HandlePodUpsert(pod1)
				syncer.HandleVMIUpsert(vmi1)

				vm2 := makeGenerationTestVMManifest("vm-conform-35", "10.20.9.79")
				vm2.SetUID(types.UID("uid-u1"))
				vm2.SetGeneration(2)
				syncer.HandleVMUpsert(vm2)
				syncer.HandleVMIUpsert(makeAnnotatedGenerationVMI("vmi-1", "uid-vmi-1", "vm-conform-35", "uid-u1", "2", "Running", "10.20.9.79", &t0))

				syncer.HandlePodDelete(pod1)
				syncer.HandleVMIDelete(vmi1)

				vm3 := makeGenerationTestVMManifest("vm-conform-35", "10.20.9.79")
				vm3.SetUID(types.UID("uid-u1"))
				vm3.SetGeneration(3)
				syncer.HandleVMUpsert(vm3)

				syncer.HandlePodUpsert(makeAnnotatedGenerationLauncherPod("pod-2", "uid-pod-2", "vmi-2", "uid-vmi-2", "vm-conform-35", "3", "Running", "10.20.9.79", &t1))
				syncer.HandleVMIUpsert(makeAnnotatedGenerationVMI("vmi-2", "uid-vmi-2", "vm-conform-35", "uid-u1", "3", "Running", "10.20.9.79", &t1))
			},
		},
		{
			name:           "retired_v1_pod_first_bucket2_same_uid_gen_bump_restart_v2_gen3_failed",
			vmName:         "vm-conform-36",
			baseTime:       tPrev,
			wantDegraded:   true,
			wantObs:        13,
			wantLastAction: "LauncherPodUpsert",
			runCallbacks: func(syncer *ClusterSyncer) {
				vm1 := makeGenerationTestVMManifest("vm-conform-36", "10.20.9.79")
				vm1.SetUID(types.UID("uid-u1"))
				vm1.SetGeneration(1)
				syncer.HandleVMUpsert(vm1)

				vmi1 := makeAnnotatedGenerationVMI("vmi-1", "uid-vmi-1", "vm-conform-36", "uid-u1", "1", "Running", "10.20.9.79", &t0)
				pod1 := makeAnnotatedGenerationLauncherPod("pod-1", "uid-pod-1", "vmi-1", "uid-vmi-1", "vm-conform-36", "1", "Running", "10.20.9.79", &t1)
				syncer.HandlePodUpsert(pod1)
				syncer.HandleVMIUpsert(vmi1)

				vm2 := makeGenerationTestVMManifest("vm-conform-36", "10.20.9.79")
				vm2.SetUID(types.UID("uid-u1"))
				vm2.SetGeneration(2)
				syncer.HandleVMUpsert(vm2)
				syncer.HandleVMIUpsert(makeAnnotatedGenerationVMI("vmi-1", "uid-vmi-1", "vm-conform-36", "uid-u1", "2", "Running", "10.20.9.79", &t0))

				syncer.HandleVMIDelete(vmi1)
				syncer.HandlePodDelete(pod1)

				vm3 := makeGenerationTestVMManifest("vm-conform-36", "10.20.9.79")
				vm3.SetUID(types.UID("uid-u1"))
				vm3.SetGeneration(3)
				syncer.HandleVMUpsert(vm3)

				syncer.HandleVMIUpsert(makeAnnotatedGenerationVMI("vmi-2", "uid-vmi-2", "vm-conform-36", "uid-u1", "3", "Running", "10.20.9.79", &t2))
				syncer.HandlePodUpsert(makeAnnotatedGenerationLauncherPod("pod-2", "uid-pod-2", "vmi-2", "uid-vmi-2", "vm-conform-36", "3", "Running", "10.20.9.79", &t2))
				syncer.HandleVMIUpsert(makeAnnotatedGenerationVMI("vmi-2", "uid-vmi-2", "vm-conform-36", "uid-u1", "3", "Failed", "10.20.9.79", &t2))
				syncer.HandlePodUpsert(makeAnnotatedGenerationLauncherPod("pod-2", "uid-pod-2", "vmi-2", "uid-vmi-2", "vm-conform-36", "3", "Failed", "10.20.9.79", &t2))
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
			obs := &recordedInformerObs{}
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

			if got := hasDegradedFailedObs(obs.snapshot()); got != sc.wantDegraded {
				t.Fatalf("DEGRADED/Failed mismatch: got %v want %v (obs=%+v)", got, sc.wantDegraded, obs.snapshot())
			}
			if sc.wantFatalVM {
				foundFatal := false
				for _, o := range obs.snapshot() {
					if o.Status == arkv1.WorkloadStatus_WORKLOAD_STATUS_DEGRADED && o.StatusDetail == "CrashLoopBackOff" {
						foundFatal = true
						break
					}
				}
				if !foundFatal {
					t.Fatalf("expected DEGRADED/CrashLoopBackOff fatal VM observation, got %+v", obs.snapshot())
				}
			}

			runInformerEverystateConform(t, tracePath)
		})
	}
}

func TestInformerRuntimeOwnershipRetiredV1Gen3RestartMatrixConform(t *testing.T) {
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
						vmName := fmt.Sprintf("vm-mat-%02d", caseIdx)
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
							obs := &recordedInformerObs{}
							syncer.SetBatchObserver(obs)
							syncer.SetInformerTraceRecorder(rec, "prod-core", vmName, baseTime)
							if err := syncer.RecordInitialInformerState(); err != nil {
								t.Fatalf("RecordInitialInformerState: %v", err)
							}

							vm1 := makeGenerationTestVMManifest(vmName, "10.20.9.79")
							vm1.SetUID(types.UID("uid-u1"))
							vm1.SetGeneration(1)
							syncer.HandleVMUpsert(vm1)

							vmi1 := makeAnnotatedGenerationVMI("vmi-1", "uid-vmi-1", vmName, "uid-u1", "1", "Running", "10.20.9.79", &t0)
							pod1 := makeAnnotatedGenerationLauncherPod("pod-1", "uid-pod-1", "vmi-1", "uid-vmi-1", vmName, "1", "Running", "10.20.9.79", &t1)
							if v1First == "vmi" {
								syncer.HandleVMIUpsert(vmi1)
								syncer.HandlePodUpsert(pod1)
							} else {
								syncer.HandlePodUpsert(pod1)
								syncer.HandleVMIUpsert(vmi1)
							}

							vm2 := makeGenerationTestVMManifest(vmName, "10.20.9.79")
							vm2.SetUID(types.UID("uid-u1"))
							vm2.SetGeneration(2)
							syncer.HandleVMUpsert(vm2)
							syncer.HandleVMIUpsert(makeAnnotatedGenerationVMI("vmi-1", "uid-vmi-1", vmName, "uid-u1", "2", "Running", "10.20.9.79", &t0))

							if deleteOrder == "pod_first" {
								syncer.HandlePodDelete(pod1)
								syncer.HandleVMIDelete(vmi1)
							} else {
								syncer.HandleVMIDelete(vmi1)
								syncer.HandlePodDelete(pod1)
							}

							vm3 := makeGenerationTestVMManifest(vmName, "10.20.9.79")
							vm3.SetUID(types.UID("uid-u1"))
							vm3.SetGeneration(3)
							syncer.HandleVMUpsert(vm3)

							vmi2 := makeAnnotatedGenerationVMI("vmi-2", "uid-vmi-2", vmName, "uid-u1", "3", "Running", "10.20.9.79", &t1)
							pod2 := makeAnnotatedGenerationLauncherPod("pod-2", "uid-pod-2", "vmi-2", "uid-vmi-2", vmName, "3", "Running", "10.20.9.79", &t2)
							if v2First == "vmi" {
								syncer.HandleVMIUpsert(vmi2)
								syncer.HandlePodUpsert(pod2)
							} else {
								syncer.HandlePodUpsert(pod2)
								syncer.HandleVMIUpsert(vmi2)
							}

							if v2Failed {
								syncer.HandleVMIUpsert(makeAnnotatedGenerationVMI("vmi-2", "uid-vmi-2", vmName, "uid-u1", "3", "Failed", "10.20.9.79", &t1))
								syncer.HandlePodUpsert(makeAnnotatedGenerationLauncherPod("pod-2", "uid-pod-2", "vmi-2", "uid-vmi-2", vmName, "3", "Failed", "10.20.9.79", &t2))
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

							if got := hasDegradedFailedObs(obs.snapshot()); got != v2Failed {
								t.Fatalf("DEGRADED/Failed mismatch: got %v want %v", got, v2Failed)
							}

							runInformerEverystateConform(t, tracePath)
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
		vmName := fmt.Sprintf("vm-mat-pend-%d", v1Bucket)
		t.Run(name, func(t *testing.T) {
			tracePath := filepath.Join(t.TempDir(), name+".ndjson")
			rec, err := trace.NewFileRecorder(tracePath)
			if err != nil {
				t.Fatalf("NewFileRecorder: %v", err)
			}
			t.Cleanup(func() { _ = rec.Close() })

			store := cache.NewStore(true)
			syncer := NewClusterSyncer(nil, store, "prod-core")
			obs := &recordedInformerObs{}
			syncer.SetBatchObserver(obs)
			syncer.SetInformerTraceRecorder(rec, "prod-core", vmName, baseTime)
			if err := syncer.RecordInitialInformerState(); err != nil {
				t.Fatalf("RecordInitialInformerState: %v", err)
			}

			vm1 := makeGenerationTestVMManifest(vmName, "10.20.9.79")
			vm1.SetUID(types.UID("uid-u1"))
			vm1.SetGeneration(1)
			syncer.HandleVMUpsert(vm1)

			vmi1 := makeAnnotatedGenerationVMI("vmi-1", "uid-vmi-1", vmName, "uid-u1", "1", "Running", "10.20.9.79", &t0)
			pod1 := makeAnnotatedGenerationLauncherPod("pod-1", "uid-pod-1", "vmi-1", "uid-vmi-1", vmName, "1", "Running", "10.20.9.79", &t1)
			syncer.HandlePodUpsert(pod1)
			syncer.HandleVMIUpsert(vmi1)

			vm2 := makeGenerationTestVMManifest(vmName, "10.20.9.79")
			vm2.SetUID(types.UID("uid-u1"))
			vm2.SetGeneration(2)
			syncer.HandleVMUpsert(vm2)
			syncer.HandleVMIUpsert(makeAnnotatedGenerationVMI("vmi-1", "uid-vmi-1", vmName, "uid-u1", "2", "Running", "10.20.9.79", &t0))

			syncer.HandlePodDelete(pod1)
			syncer.HandleVMIDelete(vmi1)

			vm3 := makeGenerationTestVMManifest(vmName, "10.20.9.79")
			vm3.SetUID(types.UID("uid-u1"))
			vm3.SetGeneration(3)
			syncer.HandleVMUpsert(vm3)

			syncer.HandlePodUpsert(makeAnnotatedGenerationLauncherPod("pod-2", "uid-pod-2", "vmi-2", "uid-vmi-2", vmName, "3", "Running", "10.20.9.79", &t2))
			syncer.HandleVMIUpsert(makeAnnotatedGenerationVMI("vmi-2", "uid-vmi-2", vmName, "uid-u1", "3", "Pending", "", &t1))
			syncer.HandleVMIUpsert(makeAnnotatedGenerationVMI("vmi-2", "uid-vmi-2", vmName, "uid-u1", "3", "Running", "10.20.9.79", &t1))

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

			if hasDegradedFailedObs(obs.snapshot()) {
				t.Fatalf("unexpected DEGRADED/Failed observation: %+v", obs.snapshot())
			}

			runInformerEverystateConform(t, tracePath)
		})
	}
}

func TestInformerRuntimeOwnershipConcurrentCallbackConform(t *testing.T) {
	t0 := time.Date(2026, 12, 8, 5, 0, 0, 0, time.UTC)

	t.Run("two_way_vm_vmi_4000_iters", func(t *testing.T) {
		baseDir := t.TempDir()
		conformed := make(map[string]bool)
		for i := 0; i < 4000; i++ {
			vmName := fmt.Sprintf("vm-conc2-%04d", i)
			tracePath := filepath.Join(baseDir, vmName+".ndjson")
			rec, err := trace.NewFileRecorder(tracePath)
			if err != nil {
				t.Fatalf("NewFileRecorder: %v", err)
			}

			store := cache.NewStore(true)
			syncer := NewClusterSyncer(nil, store, "prod-core")
			syncer.SetBatchObserver(&recordedInformerObs{})
			syncer.SetInformerTraceRecorder(rec, "prod-core", vmName, t0)
			if err := syncer.RecordInitialInformerState(); err != nil {
				t.Fatalf("RecordInitialInformerState: %v", err)
			}

			vm := makeGenerationTestVMManifest(vmName, "10.20.9.90")
			vm.SetUID(types.UID("uid-u1"))
			vm.SetGeneration(1)
			vmi := makeAnnotatedGenerationVMI("vmi-1", "uid-vmi-1", vmName, "uid-u1", "1", "Running", "10.20.9.90", &t0)

			start := make(chan struct{})
			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer wg.Done()
				<-start
				syncer.HandleVMUpsert(vm)
			}()
			go func() {
				defer wg.Done()
				<-start
				syncer.HandleVMIUpsert(vmi)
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
			if len(entries) != 3 {
				t.Fatalf("iter %d: expected 3 observations, got %d", i, len(entries))
			}
			a1, a2 := entries[1].Action, entries[2].Action
			seenVM := false
			seenVMI := false
			for step := 1; step < len(entries); step++ {
				switch entries[step].Action {
				case "VMUpsert":
					seenVM = true
				case "VMIUpsert":
					seenVMI = true
				default:
					t.Fatalf("iter %d step %d: unexpected action %q", i, step, entries[step].Action)
				}
				if traceStateBool(t, entries[step].State, "vmPresent") != seenVM ||
					traceStateMapSlotBool(t, entries[step].State, "vmiObserved", "v1") != seenVMI {
					t.Fatalf("iter %d step %d (%s): ordering inversion state=%v", i, step, entries[step].Action, entries[step].State)
				}
			}

			orderKey := a1 + "->" + a2
			if !conformed[orderKey] {
				conformed[orderKey] = true
				runInformerEverystateConform(t, tracePath)
			}
			_ = os.Remove(tracePath)
		}
	})

	t.Run("three_way_vm_vmi_pod_4000_iters", func(t *testing.T) {
		baseDir := t.TempDir()
		conformed := make(map[string]bool)
		for i := 0; i < 4000; i++ {
			vmName := fmt.Sprintf("vm-conc3-%04d", i)
			tracePath := filepath.Join(baseDir, vmName+".ndjson")
			rec, err := trace.NewFileRecorder(tracePath)
			if err != nil {
				t.Fatalf("NewFileRecorder: %v", err)
			}

			store := cache.NewStore(true)
			syncer := NewClusterSyncer(nil, store, "prod-core")
			syncer.SetBatchObserver(&recordedInformerObs{})
			syncer.SetInformerTraceRecorder(rec, "prod-core", vmName, t0)
			if err := syncer.RecordInitialInformerState(); err != nil {
				t.Fatalf("RecordInitialInformerState: %v", err)
			}

			vm1 := makeGenerationTestVMManifest(vmName, "10.20.9.91")
			vm1.SetUID(types.UID("uid-u1"))
			vm1.SetGeneration(1)
			syncer.HandleVMUpsert(vm1)

			vm2 := makeGenerationTestVMManifest(vmName, "10.20.9.91")
			vm2.SetUID(types.UID("uid-u1"))
			vm2.SetGeneration(2)
			vmi1 := makeAnnotatedGenerationVMI("vmi-1", "uid-vmi-1", vmName, "uid-u1", "1", "Running", "10.20.9.91", &t0)
			pod1 := makeAnnotatedGenerationLauncherPod("pod-1", "uid-pod-1", "vmi-1", "uid-vmi-1", vmName, "1", "Running", "10.20.9.91", &t0)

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
			seenVM2 := false
			seenVMI := false
			seenPod := false
			for step := 2; step < len(entries); step++ {
				switch entries[step].Action {
				case "VMUpsert":
					seenVM2 = true
				case "VMIUpsert":
					seenVMI = true
				case "LauncherPodUpsert":
					seenPod = true
				default:
					t.Fatalf("iter %d step %d: unexpected action %q", i, step, entries[step].Action)
				}
				gotVM2 := traceStateInt(t, entries[step].State, "vmGen") == 2
				gotVMI := traceStateMapSlotBool(t, entries[step].State, "vmiObserved", "v1")
				gotPod := traceStateMapSlotString(t, entries[step].State, "podPhase", "v1") == "Running"
				if gotVM2 != seenVM2 || gotVMI != seenVMI || gotPod != seenPod {
					t.Fatalf("iter %d step %d (%s): ordering inversion state=%v", i, step, entries[step].Action, entries[step].State)
				}
			}

			orderKey := fmt.Sprintf("%s->%s->%s", entries[2].Action, entries[3].Action, entries[4].Action)
			if !conformed[orderKey] {
				conformed[orderKey] = true
				runInformerEverystateConform(t, tracePath)
			}
			_ = os.Remove(tracePath)
		}
	})
}
