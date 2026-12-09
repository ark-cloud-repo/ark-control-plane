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

func makeOwnedGenerationVMI(name, uid, vmName, vmUID, genStr, phase, ip string, createdAt *time.Time) *unstructured.Unstructured {
	vmi := makeGenerationTestVMI(name, uid, vmName, phase, ip, createdAt)
	labels := map[string]any{"vm.kubevirt.io/name": vmName}
	if genStr != "" {
		labels["kubevirt.io/vm-generation"] = genStr
	}
	_ = unstructured.SetNestedField(vmi.Object, labels, "metadata", "labels")
	if vmUID != "" {
		_ = unstructured.SetNestedSlice(vmi.Object, []any{
			map[string]any{"kind": "VirtualMachine", "name": vmName, "uid": vmUID},
		}, "metadata", "ownerReferences")
	} else {
		_ = unstructured.SetNestedSlice(vmi.Object, []any{
			map[string]any{"kind": "VirtualMachine", "name": vmName},
		}, "metadata", "ownerReferences")
	}
	return vmi
}

func makeGenLabeledLauncherPod(name, uid, vmiName, vmiUID, vmName, genStr, phase, ip string, createdAt *time.Time) *unstructured.Unstructured {
	pod := makeGenerationTestLauncherPod(name, uid, vmiName, vmiUID, vmName, phase, ip, createdAt)
	labels := map[string]any{"kubevirt.io": "virt-launcher", "vm.kubevirt.io/name": vmName}
	if genStr != "" {
		labels["kubevirt.io/vm-generation"] = genStr
	}
	_ = unstructured.SetNestedField(pod.Object, labels, "metadata", "labels")
	return pod
}

func makeAnnotatedGenerationVMI(name, uid, vmName, vmUID, genStr, phase, ip string, createdAt *time.Time) *unstructured.Unstructured {
	vmi := makeGenerationTestVMI(name, uid, vmName, phase, ip, createdAt)
	if genStr != "" {
		_ = unstructured.SetNestedField(vmi.Object, map[string]any{"vm.kubevirt.io/generation": genStr}, "metadata", "annotations")
	}
	if vmUID != "" {
		_ = unstructured.SetNestedSlice(vmi.Object, []any{
			map[string]any{"kind": "VirtualMachine", "name": vmName, "uid": vmUID},
		}, "metadata", "ownerReferences")
	} else {
		_ = unstructured.SetNestedSlice(vmi.Object, []any{
			map[string]any{"kind": "VirtualMachine", "name": vmName},
		}, "metadata", "ownerReferences")
	}
	return vmi
}

func makeAnnotatedGenerationLauncherPod(name, uid, vmiName, vmiUID, vmName, genStr, phase, ip string, createdAt *time.Time) *unstructured.Unstructured {
	pod := makeGenerationTestLauncherPod(name, uid, vmiName, vmiUID, vmName, phase, ip, createdAt)
	if genStr != "" {
		_ = unstructured.SetNestedField(pod.Object, map[string]any{"vm.kubevirt.io/generation": genStr}, "metadata", "annotations")
	}
	return pod
}

func TestInformerSameGenReplacementLauncherFirstDeferredReeval(t *testing.T) {
	t0 := time.Date(2026, 12, 8, 1, 0, 0, 0, time.UTC)
	tLater := t0.Add(time.Minute)

	for _, tc := range []struct {
		name   string
		oldIP  string
		newIP  string
		podGen string
		newTS  time.Time
	}{
		{name: "diff-ip-later-ts", oldIP: "10.20.9.66", newIP: "10.20.9.67", podGen: "2", newTS: tLater},
		{name: "same-ip-same-second", oldIP: "10.20.9.67", newIP: "10.20.9.67", podGen: "2", newTS: t0},
		{name: "same-ip-missing-pod-gen", oldIP: "10.20.9.67", newIP: "10.20.9.67", podGen: "", newTS: t0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := cache.NewStore(true)
			syncer := NewClusterSyncer(nil, store, "prod-core")
			obs := &recordedInformerObs{}
			syncer.SetBatchObserver(obs)

			vm := makeGenerationTestVMManifest("vm-samegen-lfirst", tc.newIP)
			vm.SetUID(types.UID("current-owner"))
			vm.SetGeneration(2)
			syncer.HandleVMUpsert(vm)

			vmiOld := makeOwnedGenerationVMI("vmi-old", "uid-vmi-old", "vm-samegen-lfirst", "current-owner", "2", "Running", tc.oldIP, &t0)
			syncer.HandleVMIUpsert(vmiOld)

			podNew := makeGenLabeledLauncherPod("virt-launcher-new", "uid-pod-new", "vmi-new", "uid-vmi-new", "vm-samegen-lfirst", tc.podGen, "Running", tc.newIP, &tc.newTS)
			syncer.HandlePodUpsert(podNew)

			vmiOldFail := makeOwnedGenerationVMI("vmi-old", "uid-vmi-old", "vm-samegen-lfirst", "current-owner", "2", "Failed", tc.oldIP, &t0)
			syncer.HandleVMIUpsert(vmiOldFail)

			if hasDegradedFailedObs(obs.snapshot()) {
				t.Fatalf("unexpected DEGRADED/Failed while same-gen replacement launcher is unverified pending parent VMI: %+v", obs.snapshot())
			}

			vmiNew := makeOwnedGenerationVMI("vmi-new", "uid-vmi-new", "vm-samegen-lfirst", "current-owner", "2", "Running", tc.newIP, &tc.newTS)
			syncer.HandleVMIUpsert(vmiNew)

			if hasDegradedFailedObs(obs.snapshot()) {
				t.Fatalf("unexpected DEGRADED/Failed after confirmed same-gen replacement VMI arrived: %+v", obs.snapshot())
			}

			syncer.mu.Lock()
			rt := syncer.vmRuntime["prod-core/vm-samegen-lfirst"]
			pendingLen := 0
			if rt != nil {
				pendingLen = len(rt.pendingFailures)
			}
			syncer.mu.Unlock()
			if pendingLen != 0 {
				t.Fatalf("expected pendingFailures cleared after confirmation, got %d", pendingLen)
			}
		})
	}

	for _, tc := range []struct {
		name     string
		disprove func(syncer *ClusterSyncer)
	}{
		{
			name: "foreign-owner-vmi",
			disprove: func(syncer *ClusterSyncer) {
				vmiForeign := makeOwnedGenerationVMI("vmi-new", "uid-vmi-new", "vm-disprove", "foreign-owner", "2", "Running", "10.20.9.68", &t0)
				syncer.HandleVMIUpsert(vmiForeign)
			},
		},
		{
			name: "empty-owner-vmi",
			disprove: func(syncer *ClusterSyncer) {
				vmiUnk := makeOwnedGenerationVMI("vmi-new", "uid-vmi-new", "vm-disprove", "", "2", "Running", "10.20.9.68", &t0)
				syncer.HandleVMIUpsert(vmiUnk)
			},
		},
		{
			name: "candidate-pod-failed",
			disprove: func(syncer *ClusterSyncer) {
				podNewFail := makeGenLabeledLauncherPod("virt-launcher-new", "uid-pod-new", "vmi-new", "uid-vmi-new", "vm-disprove", "2", "Failed", "10.20.9.68", &t0)
				syncer.HandlePodUpsert(podNewFail)
			},
		},
		{
			name: "candidate-pod-deleted",
			disprove: func(syncer *ClusterSyncer) {
				podNewDel := makeGenLabeledLauncherPod("virt-launcher-new", "uid-pod-new", "vmi-new", "uid-vmi-new", "vm-disprove", "2", "Running", "10.20.9.68", &t0)
				syncer.HandlePodDelete(podNewDel)
			},
		},
	} {
		t.Run("disprove-"+tc.name, func(t *testing.T) {
			store := cache.NewStore(true)
			syncer := NewClusterSyncer(nil, store, "prod-core")
			obs := &recordedInformerObs{}
			syncer.SetBatchObserver(obs)

			vm := makeGenerationTestVMManifest("vm-disprove", "10.20.9.68")
			vm.SetUID(types.UID("current-owner"))
			vm.SetGeneration(2)
			syncer.HandleVMUpsert(vm)

			vmiOld := makeOwnedGenerationVMI("vmi-old", "uid-vmi-old", "vm-disprove", "current-owner", "2", "Running", "10.20.9.68", &t0)
			syncer.HandleVMIUpsert(vmiOld)

			podNew := makeGenLabeledLauncherPod("virt-launcher-new", "uid-pod-new", "vmi-new", "uid-vmi-new", "vm-disprove", "2", "Running", "10.20.9.68", &t0)
			syncer.HandlePodUpsert(podNew)

			vmiOldFail := makeOwnedGenerationVMI("vmi-old", "uid-vmi-old", "vm-disprove", "current-owner", "2", "Failed", "10.20.9.68", &t0)
			syncer.HandleVMIUpsert(vmiOldFail)

			if hasDegradedFailedObs(obs.snapshot()) {
				t.Fatalf("expected initial deferral before disproving event, got %+v", obs.snapshot())
			}

			tc.disprove(syncer)
			if !hasDegradedFailedObs(obs.snapshot()) {
				t.Fatalf("expected DEGRADED/Failed flushed once candidate pod was disproved (%s), got %+v", tc.name, obs.snapshot())
			}
		})
	}

	t.Run("r3-unverified-high-gen-does-not-defer", func(t *testing.T) {
		store := cache.NewStore(true)
		syncer := NewClusterSyncer(nil, store, "prod-core")
		obs := &recordedInformerObs{}
		syncer.SetBatchObserver(obs)

		vm := makeGenerationTestVMManifest("vm-r3-highgen", "10.20.9.69")
		vm.SetUID(types.UID("current-owner"))
		vm.SetGeneration(2)
		syncer.HandleVMUpsert(vm)

		vmiOld := makeOwnedGenerationVMI("vmi-old", "uid-vmi-old", "vm-r3-highgen", "current-owner", "2", "Running", "10.20.9.69", &t0)
		syncer.HandleVMIUpsert(vmiOld)

		podStaleHigh := makeGenLabeledLauncherPod("virt-launcher-stale", "uid-pod-stale", "vmi-stale", "uid-vmi-stale", "vm-r3-highgen", "12", "Running", "10.20.9.69", &tLater)
		syncer.HandlePodUpsert(podStaleHigh)

		vmiOldFail := makeOwnedGenerationVMI("vmi-old", "uid-vmi-old", "vm-r3-highgen", "current-owner", "2", "Failed", "10.20.9.69", &t0)
		syncer.HandleVMIUpsert(vmiOldFail)

		if !hasDegradedFailedObs(obs.snapshot()) {
			t.Fatalf("expected immediate DEGRADED/Failed without deferral when candidate launcher has unverified higher gen 12 > vmGen 2, got %+v", obs.snapshot())
		}
	})
}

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

	for _, sc := range []struct {
		name         string
		vmName       string
		wantDegraded bool
		wantFatalVM  bool
		runCallbacks func(syncer *ClusterSyncer)
	}{
		{
			name:         "same_gen_replacement_launcher_first",
			vmName:       "vm-conform-01",
			wantDegraded: false,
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
			name:         "deferred_disproved_foreign_owner",
			vmName:       "vm-conform-02",
			wantDegraded: true,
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
			name:         "r3_recreate_unverified_high_gen",
			vmName:       "vm-conform-03",
			wantDegraded: true,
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
			name:         "r3_launcher_before_vmi_cold_historical",
			vmName:       "vm-conform-04",
			wantDegraded: true,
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
			name:        "vm_callback_stale_and_fatal",
			vmName:      "vm-conform-05",
			wantFatalVM: true,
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
			name:         "pending_vmi_confirms_ownership_empty_ip",
			vmName:       "vm-conform-06a",
			wantDegraded: false,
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
			name:         "pending_vmi_confirms_ownership_with_ip",
			vmName:       "vm-conform-06b",
			wantDegraded: false,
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
			name:         "pending_vmi_foreign_owner_flushes",
			vmName:       "vm-conform-06c",
			wantDegraded: true,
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
			name:         "name_reuse_distinct_uid_no_false_deferral",
			vmName:       "vm-conform-07",
			wantDegraded: true,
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
			name:         "pending_vmi_earlier_than_launcher_empty_ip",
			vmName:       "vm-conform-08",
			wantDegraded: false,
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
			name:         "pending_vmi_earlier_than_launcher_with_ip",
			vmName:       "vm-conform-09",
			wantDegraded: false,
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
			name:         "pending_vmi_earlier_than_launcher_foreign_owner",
			vmName:       "vm-conform-10",
			wantDegraded: true,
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
			name:         "confirmed_vmi_reused_name_cold_historical_vmi_suppressed",
			vmName:       "vm-conform-11",
			wantDegraded: false,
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
			name:         "confirmed_vmi_reused_name_cold_historical_pod_suppressed",
			vmName:       "vm-conform-12",
			wantDegraded: false,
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
			name:         "unknown_active_uid_cold_vmi_emits_degraded",
			vmName:       "vm-conform-13",
			wantDegraded: true,
			runCallbacks: func(syncer *ClusterSyncer) {
				vm := makeGenerationTestVMManifest("vm-conform-13", "10.20.9.78")
				vm.SetUID(types.UID("uid-u1"))
				vm.SetGeneration(2)
				syncer.HandleVMUpsert(vm)

				syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-shared", "uid-vmi-1", "vm-conform-13", "uid-u1", "1", "Failed", "10.20.9.78", &t0))
			},
		},
		{
			name:         "unknown_active_uid_cold_pod_emits_degraded",
			vmName:       "vm-conform-14",
			wantDegraded: true,
			runCallbacks: func(syncer *ClusterSyncer) {
				vm := makeGenerationTestVMManifest("vm-conform-14", "10.20.9.78")
				vm.SetUID(types.UID("uid-u1"))
				vm.SetGeneration(2)
				syncer.HandleVMUpsert(vm)

				syncer.HandlePodUpsert(makeGenLabeledLauncherPod("pod-1", "uid-pod-1", "vmi-shared", "uid-vmi-1", "vm-conform-14", "1", "Failed", "10.20.9.78", &t0))
			},
		},
		{
			name:         "first_vmi_running_before_launcher_gen2",
			vmName:       "vm-conform-15",
			wantDegraded: false,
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
			name:         "first_vmi_running_before_launcher_gen1_failed",
			vmName:       "vm-conform-16",
			wantDegraded: true,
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
			name:         "first_vmi_running_before_launcher_gen3",
			vmName:       "vm-conform-17",
			wantDegraded: false,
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
			name:         "first_vmi_running_before_launcher_gen3_failed",
			vmName:       "vm-conform-18",
			wantDegraded: true,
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
			name:         "first_launcher_before_vmi_gen3",
			vmName:       "vm-conform-19",
			wantDegraded: false,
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
			name:         "same_uid_running_vmi_gen_bump_healthy",
			vmName:       "vm-conform-20",
			wantDegraded: false,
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
			name:         "same_uid_running_vmi_gen_bump_launcher_then_vmi_failed",
			vmName:       "vm-conform-21",
			wantDegraded: true,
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
			name:         "same_uid_running_vmi_gen_bump_cold_pod_and_vmi_then_pod_failed",
			vmName:       "vm-conform-22",
			wantDegraded: true,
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
			name:         "same_uid_running_vmi_gen_bump_to_gen3",
			vmName:       "vm-conform-23",
			wantDegraded: false,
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
			name:         "first_vmi_bucket2_same_uid_running_gen_bump_healthy",
			vmName:       "vm-conform-24",
			wantDegraded: false,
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
			name:         "replacement_v2_split_same_uid_running_gen_bump_healthy",
			vmName:       "vm-conform-25",
			wantDegraded: false,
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
			name:         "replacement_v2_bucket2_same_uid_gen_bump_failed",
			vmName:       "vm-conform-26",
			wantDegraded: true,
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
			name:         "replacement_v2_running_before_launcher_gen3",
			vmName:       "vm-conform-27",
			wantDegraded: false,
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
			name:         "replacement_v2_running_before_launcher_gen3_failed",
			vmName:       "vm-conform-28",
			wantDegraded: true,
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
			name:         "replacement_v2_launcher_before_vmi_gen3",
			vmName:       "vm-conform-29",
			wantDegraded: false,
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
			name:         "replacement_v2_after_v1_pod_deleted_bucket2_same_uid_gen_bump",
			vmName:       "vm-conform-30",
			wantDegraded: false,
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
			name:         "replacement_v2_after_v1_pod_deleted_gen3_split",
			vmName:       "vm-conform-31",
			wantDegraded: false,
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
	} {
		t.Run(sc.name, func(t *testing.T) {
			tracePath := filepath.Join(t.TempDir(), sc.name+".ndjson")
			rec, err := trace.NewFileRecorder(tracePath)
			if err != nil {
				t.Fatalf("NewFileRecorder: %v", err)
			}
			t.Cleanup(func() { _ = rec.Close() })

			store := cache.NewStore(true)
			syncer := NewClusterSyncer(nil, store, "prod-core")
			obs := &recordedInformerObs{}
			syncer.SetBatchObserver(obs)
			syncer.SetInformerTraceRecorder(rec, "prod-core", sc.vmName, t0)
			if err := syncer.RecordInitialInformerState(); err != nil {
				t.Fatalf("RecordInitialInformerState: %v", err)
			}

			sc.runCallbacks(syncer)
			syncer.SetInformerTraceRecorder(nil, "", "", time.Time{})
			_ = rec.Close()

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

func TestInformerRuntimeNameReuseUIDIsolation(t *testing.T) {
	t0 := time.Date(2026, 12, 8, 3, 0, 0, 0, time.UTC)
	t1 := t0.Add(time.Second)

	rtSeq := &vmRuntimeState{
		vmiSeqByKey:     map[string]uint64{"uid-vmi-new": 5},
		podSeqByVMIName: map[string]uint64{"vmi-shared": 2},
	}
	if got := firstActiveRuntimeSeq(rtSeq, "uid-vmi-new", "vmi-shared", ""); got != 5 {
		t.Fatalf("expected UID-isolated seq 5, got %d", got)
	}
	if got := firstActiveRuntimeSeq(rtSeq, "", "vmi-shared", ""); got != 2 {
		t.Fatalf("expected fallback name seq 2 when vmiKey is empty, got %d", got)
	}

	for _, tc := range []struct {
		name    string
		curName string
	}{
		{name: "same-name-reused", curName: "vmi-shared"},
		{name: "distinct-name-control", curName: "vmi-distinct"},
	} {
		t.Run("vmi-failure/"+tc.name, func(t *testing.T) {
			store := cache.NewStore(true)
			syncer := NewClusterSyncer(nil, store, "prod-core")
			obs := &recordedInformerObs{}
			syncer.SetBatchObserver(obs)

			vm := makeGenerationTestVMManifest("vm-reuse", "10.20.9.77")
			vm.SetUID(types.UID("uid-u1"))
			vm.SetGeneration(2)
			syncer.HandleVMUpsert(vm)

			pod1 := makeGenLabeledLauncherPod("pod-1", "uid-pod-1", "vmi-shared", "uid-vmi-1", "vm-reuse", "2", "Running", "10.20.9.77", &t0)
			syncer.HandlePodUpsert(pod1)
			syncer.HandlePodDelete(pod1)

			pod2 := makeGenLabeledLauncherPod("pod-2", "uid-pod-2", "vmi-other", "uid-vmi-2", "vm-reuse", "2", "Running", "10.20.9.77", &t0)
			syncer.HandlePodUpsert(pod2)

			syncer.HandleVMIUpsert(makeOwnedGenerationVMI(tc.curName, "uid-vmi-3", "vm-reuse", "uid-u1", "2", "Running", "10.20.9.77", &t0))
			syncer.HandleVMIUpsert(makeOwnedGenerationVMI(tc.curName, "uid-vmi-3", "vm-reuse", "uid-u1", "2", "Failed", "10.20.9.77", &t0))

			if !hasDegradedFailedObs(obs.snapshot()) {
				t.Fatalf("%s: expected immediate DEGRADED/Failed without false deferral, got %+v", tc.name, obs.snapshot())
			}
			syncer.mu.Lock()
			pendingCount := 0
			if curRT := syncer.vmRuntime["prod-core/vm-reuse"]; curRT != nil {
				pendingCount = len(curRT.pendingFailures)
			}
			syncer.mu.Unlock()
			if pendingCount != 0 {
				t.Fatalf("%s: expected 0 pendingFailures, got %d", tc.name, pendingCount)
			}
		})
	}

	t.Run("pod-failure/same-name-reused", func(t *testing.T) {
		store := cache.NewStore(true)
		syncer := NewClusterSyncer(nil, store, "prod-core")
		obs := &recordedInformerObs{}
		syncer.SetBatchObserver(obs)

		vm := makeGenerationTestVMManifest("vm-pod-reuse", "10.20.9.78")
		vm.SetUID(types.UID("uid-u1"))
		vm.SetGeneration(2)
		syncer.HandleVMUpsert(vm)

		pod1 := makeGenLabeledLauncherPod("pod-1", "uid-pod-1", "vmi-shared", "uid-vmi-1", "vm-pod-reuse", "2", "Running", "10.20.9.78", &t0)
		syncer.HandlePodUpsert(pod1)
		syncer.HandlePodDelete(pod1)

		pod2 := makeGenLabeledLauncherPod("pod-2", "uid-pod-2", "vmi-other", "uid-vmi-2", "vm-pod-reuse", "2", "Running", "10.20.9.78", &t0)
		syncer.HandlePodUpsert(pod2)

		setOwnedRefs := func(p *unstructured.Unstructured) {
			_ = unstructured.SetNestedSlice(p.Object, []any{
				map[string]any{"kind": "VirtualMachineInstance", "name": "vmi-shared", "uid": "uid-vmi-3"},
				map[string]any{"kind": "VirtualMachine", "name": "vm-pod-reuse", "uid": "uid-u1"},
			}, "metadata", "ownerReferences")
		}
		pod3Run := makeGenLabeledLauncherPod("pod-3", "uid-pod-3", "vmi-shared", "uid-vmi-3", "vm-pod-reuse", "2", "Running", "10.20.9.78", &t0)
		setOwnedRefs(pod3Run)
		syncer.HandlePodUpsert(pod3Run)

		pod3Fail := makeGenLabeledLauncherPod("pod-3", "uid-pod-3", "vmi-shared", "uid-vmi-3", "vm-pod-reuse", "2", "Failed", "10.20.9.78", &t0)
		setOwnedRefs(pod3Fail)
		syncer.HandlePodUpsert(pod3Fail)

		if !hasDegradedFailedObs(obs.snapshot()) {
			t.Fatalf("expected immediate DEGRADED/Failed for reused-name launcher pod, got %+v", obs.snapshot())
		}
		syncer.mu.Lock()
		pendingCount := 0
		if curRT := syncer.vmRuntime["prod-core/vm-pod-reuse"]; curRT != nil {
			pendingCount = len(curRT.pendingFailures)
		}
		syncer.mu.Unlock()
		if pendingCount != 0 {
			t.Fatalf("expected 0 pendingFailures, got %d", pendingCount)
		}
	})

	for _, tc := range []struct {
		name         string
		owner        string
		pendingIP    string
		podTime      time.Time
		wantDegraded bool
	}{
		{name: "confirm-empty-ip", owner: "uid-u1", pendingIP: "", podTime: t0, wantDegraded: false},
		{name: "confirm-pod-ip", owner: "uid-u1", pendingIP: "10.20.9.78", podTime: t0, wantDegraded: false},
		{name: "foreign-owner-flushes", owner: "foreign-owner", pendingIP: "", podTime: t0, wantDegraded: true},
		{name: "split-ts-confirm-empty-ip", owner: "uid-u1", pendingIP: "", podTime: t1, wantDegraded: false},
		{name: "split-ts-confirm-pod-ip", owner: "uid-u1", pendingIP: "10.20.9.78", podTime: t1, wantDegraded: false},
		{name: "split-ts-foreign-owner-flushes", owner: "foreign-owner", pendingIP: "", podTime: t1, wantDegraded: true},
	} {
		t.Run("pending-vmi/"+tc.name, func(t *testing.T) {
			store := cache.NewStore(true)
			syncer := NewClusterSyncer(nil, store, "prod-core")
			obs := &recordedInformerObs{}
			syncer.SetBatchObserver(obs)

			vm := makeGenerationTestVMManifest("vm-pending-own", "10.20.9.78")
			vm.SetUID(types.UID("uid-u1"))
			vm.SetGeneration(2)
			syncer.HandleVMUpsert(vm)

			syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-1", "uid-vmi-1", "vm-pending-own", "uid-u1", "2", "Running", "10.20.9.78", &t0))
			syncer.HandlePodUpsert(makeGenLabeledLauncherPod("pod-2", "uid-pod-2", "vmi-2", "uid-vmi-2", "vm-pending-own", "2", "Running", "10.20.9.78", &tc.podTime))
			syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-1", "uid-vmi-1", "vm-pending-own", "uid-u1", "2", "Failed", "10.20.9.78", &t0))

			if hasDegradedFailedObs(obs.snapshot()) {
				t.Fatalf("expected initial deferral before Pending parent VMI arrived, got %+v", obs.snapshot())
			}

			syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vmi-2", "uid-vmi-2", "vm-pending-own", tc.owner, "2", "Pending", tc.pendingIP, &t0))
			if got := hasDegradedFailedObs(obs.snapshot()); got != tc.wantDegraded {
				t.Fatalf("%s: DEGRADED/Failed mismatch: got %v want %v (obs=%+v)", tc.name, got, tc.wantDegraded, obs.snapshot())
			}

			syncer.mu.Lock()
			pendingCount := 0
			if curRT := syncer.vmRuntime["prod-core/vm-pending-own"]; curRT != nil {
				pendingCount = len(curRT.pendingFailures)
			}
			syncer.mu.Unlock()
			if pendingCount != 0 {
				t.Fatalf("%s: expected pendingFailures cleared after Pending VMI, got %d", tc.name, pendingCount)
			}
		})
	}

	t.Run("same-name-replacement-isolated-by-uid", func(t *testing.T) {
		store := cache.NewStore(true)
		syncer := NewClusterSyncer(nil, store, "prod-core")
		obs := &recordedInformerObs{}
		syncer.SetBatchObserver(obs)

		vm1 := makeGenerationTestVMManifest("vm-stale-same", "10.20.9.79")
		vm1.SetUID(types.UID("uid-u1"))
		vm1.SetGeneration(1)
		syncer.HandleVMUpsert(vm1)

		syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vm-same", "uid-vmi-1", "vm-stale-same", "uid-u1", "1", "Running", "10.20.9.79", &t0))

		vm2 := makeGenerationTestVMManifest("vm-stale-same", "10.20.9.79")
		vm2.SetUID(types.UID("uid-u1"))
		vm2.SetGeneration(2)
		syncer.HandleVMUpsert(vm2)

		syncer.HandlePodUpsert(makeGenLabeledLauncherPod("pod-2", "uid-pod-2", "vm-same", "uid-vmi-2", "vm-stale-same", "2", "Running", "10.20.9.79", &t0))
		syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vm-same", "uid-vmi-1", "vm-stale-same", "uid-u1", "1", "Failed", "10.20.9.79", &t0))

		if hasDegradedFailedObs(obs.snapshot()) {
			t.Fatalf("expected same-name new-UID candidate launcher pod to defer failure despite same name, got %+v", obs.snapshot())
		}
		syncer.mu.Lock()
		pendingCount := 0
		if curRT := syncer.vmRuntime["prod-core/vm-stale-same"]; curRT != nil {
			pendingCount = len(curRT.pendingFailures)
		}
		syncer.mu.Unlock()
		if pendingCount != 1 {
			t.Fatalf("expected 1 deferred failure while same-name replacement VMI pending, got %d", pendingCount)
		}

		syncer.HandleVMIUpsert(makeOwnedGenerationVMI("vm-same", "uid-vmi-2", "vm-stale-same", "uid-u1", "2", "Running", "10.20.9.79", &t0))
		if hasDegradedFailedObs(obs.snapshot()) {
			t.Fatalf("expected no DEGRADED/Failed once same-name new-UID replacement VMI confirmed, got %+v", obs.snapshot())
		}
		syncer.mu.Lock()
		pendingCount = 0
		if curRT := syncer.vmRuntime["prod-core/vm-stale-same"]; curRT != nil {
			pendingCount = len(curRT.pendingFailures)
		}
		syncer.mu.Unlock()
		if pendingCount != 0 {
			t.Fatalf("expected pendingFailures cleared after confirmation, got %d", pendingCount)
		}
	})
}

func TestInformerColdHistoricalObservedReplacementIsolation(t *testing.T) {
	t0 := time.Date(2026, 12, 8, 4, 0, 0, 0, time.UTC)

	for _, eventKind := range []string{"vmi", "pod"} {
		for _, tc := range []struct {
			name         string
			setupWitness func(syncer *ClusterSyncer)
			failUID      string
			failName     string
			failGen      string
			wantDegraded bool
		}{
			{
				name: "confirmed-deleted-gen2-suppresses-same-name-older-uid",
				setupWitness: func(syncer *ClusterSyncer) {
					w := makeOwnedGenerationVMI("vmi-shared", "uid-vmi-3", "vm-cold-uid", "uid-u1", "2", "Running", "10.20.9.80", &t0)
					syncer.HandleVMIUpsert(w)
					syncer.HandleVMIDelete(w)
				},
				failUID:      "uid-vmi-1",
				failName:     "vmi-shared",
				failGen:      "1",
				wantDegraded: false,
			},
			{
				name: "confirmed-deleted-gen2-suppresses-distinct-name-older-uid",
				setupWitness: func(syncer *ClusterSyncer) {
					w := makeOwnedGenerationVMI("vmi-shared", "uid-vmi-3", "vm-cold-uid", "uid-u1", "2", "Running", "10.20.9.80", &t0)
					syncer.HandleVMIUpsert(w)
					syncer.HandleVMIDelete(w)
				},
				failUID:      "uid-vmi-2",
				failName:     "vmi-other",
				failGen:      "1",
				wantDegraded: false,
			},
			{
				name:         "unknown-active-uid-emits-degraded",
				setupWitness: nil,
				failUID:      "uid-vmi-1",
				failName:     "vmi-shared",
				failGen:      "1",
				wantDegraded: true,
			},
			{
				name: "foreign-owner-gen2-vmi-does-not-suppress",
				setupWitness: func(syncer *ClusterSyncer) {
					w := makeOwnedGenerationVMI("vmi-foreign", "uid-vmi-foreign", "vm-cold-uid", "uid-u2", "2", "Running", "10.20.9.80", &t0)
					syncer.HandleVMIUpsert(w)
					syncer.HandleVMIDelete(w)
				},
				failUID:      "uid-vmi-1",
				failName:     "vmi-shared",
				failGen:      "1",
				wantDegraded: true,
			},
			{
				name: "unverified-owner-gen2-vmi-does-not-suppress",
				setupWitness: func(syncer *ClusterSyncer) {
					w := makeOwnedGenerationVMI("vmi-unverified", "uid-vmi-unv", "vm-cold-uid", "", "2", "Running", "10.20.9.80", &t0)
					syncer.HandleVMIUpsert(w)
					syncer.HandleVMIDelete(w)
				},
				failUID:      "uid-vmi-1",
				failName:     "vmi-shared",
				failGen:      "1",
				wantDegraded: true,
			},
			{
				name: "failed-only-gen2-vmi-does-not-suppress",
				setupWitness: func(syncer *ClusterSyncer) {
					w := makeOwnedGenerationVMI("vmi-dead", "uid-vmi-dead", "vm-cold-uid", "uid-u1", "2", "Failed", "10.20.9.80", &t0)
					syncer.HandleVMIUpsert(w)
				},
				failUID:      "uid-vmi-1",
				failName:     "vmi-shared",
				failGen:      "1",
				wantDegraded: true,
			},
			{
				name: "unobserved-pod-only-gen2-does-not-suppress",
				setupWitness: func(syncer *ClusterSyncer) {
					p := makeGenLabeledLauncherPod("pod-unobs", "uid-pod-unobs", "vmi-unobs", "uid-vmi-unobs", "vm-cold-uid", "2", "Running", "10.20.9.80", &t0)
					syncer.HandlePodUpsert(p)
					syncer.HandlePodDelete(p)
				},
				failUID:      "uid-vmi-1",
				failName:     "vmi-shared",
				failGen:      "1",
				wantDegraded: true,
			},
			{
				name: "current-gen2-vmi-failing-itself-emits-degraded",
				setupWitness: func(syncer *ClusterSyncer) {
					w := makeOwnedGenerationVMI("vmi-shared", "uid-vmi-3", "vm-cold-uid", "uid-u1", "2", "Running", "10.20.9.80", &t0)
					syncer.HandleVMIUpsert(w)
					syncer.HandleVMIDelete(w)
				},
				failUID:      "uid-vmi-4",
				failName:     "vmi-shared",
				failGen:      "2",
				wantDegraded: true,
			},
			{
				name:         "uidless-name-fallback-emits-degraded",
				setupWitness: nil,
				failUID:      "",
				failName:     "vmi-shared",
				failGen:      "1",
				wantDegraded: true,
			},
		} {
			t.Run(eventKind+"/"+tc.name, func(t *testing.T) {
				store := cache.NewStore(true)
				syncer := NewClusterSyncer(nil, store, "prod-core")
				obs := &recordedInformerObs{}
				syncer.SetBatchObserver(obs)

				vm := makeGenerationTestVMManifest("vm-cold-uid", "10.20.9.80")
				vm.SetUID(types.UID("uid-u1"))
				vm.SetGeneration(2)
				syncer.HandleVMUpsert(vm)

				if tc.setupWitness != nil {
					tc.setupWitness(syncer)
				}
				obsBefore := len(obs.snapshot())

				if eventKind == "vmi" {
					syncer.HandleVMIUpsert(makeOwnedGenerationVMI(tc.failName, tc.failUID, "vm-cold-uid", "uid-u1", tc.failGen, "Failed", "10.20.9.80", &t0))
				} else {
					syncer.HandlePodUpsert(makeGenLabeledLauncherPod("pod-cold", "uid-pod-cold", tc.failName, tc.failUID, "vm-cold-uid", tc.failGen, "Failed", "10.20.9.80", &t0))
				}

				after := obs.snapshot()[obsBefore:]
				if got := hasDegradedFailedObs(after); got != tc.wantDegraded {
					t.Fatalf("%s/%s: DEGRADED/Failed mismatch after cold event: got %v want %v (after=%+v all=%+v)", eventKind, tc.name, got, tc.wantDegraded, after, obs.snapshot())
				}
			})
		}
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
			syncer.SetInformerTraceRecorder(nil, "", "", time.Time{})
			_ = rec.Close()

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
			syncer.SetInformerTraceRecorder(nil, "", "", time.Time{})
			_ = rec.Close()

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
