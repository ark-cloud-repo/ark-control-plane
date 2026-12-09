package k8s

import (
	"testing"
	"time"

	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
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
