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

func vmiConformMakeVMI(name, uid, vmName, vmUID, genStr, phase, ip string, createdAt *time.Time) *unstructured.Unstructured {
	meta := map[string]any{
		"name":      name,
		"namespace": "prod-core",
		"labels":    map[string]any{"vm.kubevirt.io/name": vmName},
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
	ownerRef := map[string]any{"kind": "VirtualMachine", "name": vmName}
	if vmUID != "" {
		ownerRef["uid"] = vmUID
	}
	meta["ownerReferences"] = []any{ownerRef}
	status := map[string]any{"phase": phase}
	if ip != "" {
		status["interfaces"] = []any{map[string]any{"name": "default", "ipAddress": ip}}
	}
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "kubevirt.io/v1",
		"kind":       "VirtualMachineInstance",
		"metadata":   meta,
		"status":     status,
	}}
}

func TestInformerVMISameUIDGenBumpConform(t *testing.T) {
	t0 := time.Date(2026, 12, 8, 2, 0, 0, 0, time.UTC)
	t1 := t0.Add(time.Second)

	t.Run("same_uid_vmi_gen_1_to_2", func(t *testing.T) {
		tracePath := filepath.Join(t.TempDir(), "vmi_bump_1_2.ndjson")
		rec, err := trace.NewFileRecorder(tracePath)
		if err != nil {
			t.Fatalf("NewFileRecorder: %v", err)
		}
		t.Cleanup(func() { _ = rec.Close() })

		store := cache.NewStore(true)
		syncer := NewClusterSyncer(nil, store, "prod-core")
		obs := &vmConformObserver{}
		syncer.SetBatchObserver(obs)
		syncer.SetInformerTraceRecorder(rec, "prod-core", "vm-vmi-bump-1", t0)
		if err := syncer.RecordInitialInformerState(); err != nil {
			t.Fatalf("RecordInitialInformerState: %v", err)
		}

		syncer.HandleVMUpsert(vmConformMakeVM("vm-vmi-bump-1", "uid-u1", 1, "10.20.9.81", "Running"))
		syncer.HandleVMIUpsert(vmiConformMakeVMI("vmi-1", "uid-vmi-1", "vm-vmi-bump-1", "uid-u1", "1", "Running", "10.20.9.81", &t0))
		syncer.HandleVMUpsert(vmConformMakeVM("vm-vmi-bump-1", "uid-u1", 2, "10.20.9.81", "Running"))
		syncer.HandleVMIUpsert(vmiConformMakeVMI("vmi-1", "uid-vmi-1", "vm-vmi-bump-1", "uid-u1", "2", "Running", "10.20.9.81", &t0))
		syncer.SetInformerTraceRecorder(nil, "", "", time.Time{})
		_ = rec.Close()

		vmConformRunEverystate(t, tracePath)
	})

	t.Run("same_uid_vmi_gen_1_to_3", func(t *testing.T) {
		tracePath := filepath.Join(t.TempDir(), "vmi_bump_1_3.ndjson")
		rec, err := trace.NewFileRecorder(tracePath)
		if err != nil {
			t.Fatalf("NewFileRecorder: %v", err)
		}
		t.Cleanup(func() { _ = rec.Close() })

		store := cache.NewStore(true)
		syncer := NewClusterSyncer(nil, store, "prod-core")
		obs := &vmConformObserver{}
		syncer.SetBatchObserver(obs)
		syncer.SetInformerTraceRecorder(rec, "prod-core", "vm-vmi-bump-3", t0)
		if err := syncer.RecordInitialInformerState(); err != nil {
			t.Fatalf("RecordInitialInformerState: %v", err)
		}

		syncer.HandleVMUpsert(vmConformMakeVM("vm-vmi-bump-3", "uid-u1", 1, "10.20.9.81", "Running"))
		syncer.HandleVMIUpsert(vmiConformMakeVMI("vmi-1", "uid-vmi-1", "vm-vmi-bump-3", "uid-u1", "1", "Running", "10.20.9.81", &t0))
		syncer.HandleVMUpsert(vmConformMakeVM("vm-vmi-bump-3", "uid-u1", 2, "10.20.9.81", "Running"))
		syncer.HandleVMIUpsert(vmiConformMakeVMI("vmi-1", "uid-vmi-1", "vm-vmi-bump-3", "uid-u1", "2", "Running", "10.20.9.81", &t0))
		syncer.HandleVMUpsert(vmConformMakeVM("vm-vmi-bump-3", "uid-u1", 3, "10.20.9.81", "Running"))
		syncer.HandleVMIUpsert(vmiConformMakeVMI("vmi-1", "uid-vmi-1", "vm-vmi-bump-3", "uid-u1", "3", "Running", "10.20.9.81", &t0))
		syncer.SetInformerTraceRecorder(nil, "", "", time.Time{})
		_ = rec.Close()

		vmConformRunEverystate(t, tracePath)
	})

	t.Run("same_uid_first_vmi_bucket2_gen_1_to_2", func(t *testing.T) {
		tracePath := filepath.Join(t.TempDir(), "vmi_bucket2_bump_1_2.ndjson")
		rec, err := trace.NewFileRecorder(tracePath)
		if err != nil {
			t.Fatalf("NewFileRecorder: %v", err)
		}
		t.Cleanup(func() { _ = rec.Close() })

		store := cache.NewStore(true)
		syncer := NewClusterSyncer(nil, store, "prod-core")
		obs := &vmConformObserver{}
		syncer.SetBatchObserver(obs)
		syncer.SetInformerTraceRecorder(rec, "prod-core", "vm-vmi-bump-b2", t0)
		if err := syncer.RecordInitialInformerState(); err != nil {
			t.Fatalf("RecordInitialInformerState: %v", err)
		}

		syncer.HandleVMUpsert(vmConformMakeVM("vm-vmi-bump-b2", "uid-u1", 1, "10.20.9.81", "Running"))
		syncer.HandleVMIUpsert(vmiConformMakeVMI("vmi-1", "uid-vmi-1", "vm-vmi-bump-b2", "uid-u1", "1", "Running", "10.20.9.81", &t1))
		syncer.HandleVMUpsert(vmConformMakeVM("vm-vmi-bump-b2", "uid-u1", 2, "10.20.9.81", "Running"))
		syncer.HandleVMIUpsert(vmiConformMakeVMI("vmi-1", "uid-vmi-1", "vm-vmi-bump-b2", "uid-u1", "2", "Running", "10.20.9.81", &t1))
		syncer.SetInformerTraceRecorder(nil, "", "", time.Time{})
		_ = rec.Close()

		vmConformRunEverystate(t, tracePath)
	})

	t.Run("same_uid_replacement_v2_split_gen_1_to_2", func(t *testing.T) {
		tracePath := filepath.Join(t.TempDir(), "vmi_v2_split_bump_1_2.ndjson")
		rec, err := trace.NewFileRecorder(tracePath)
		if err != nil {
			t.Fatalf("NewFileRecorder: %v", err)
		}
		t.Cleanup(func() { _ = rec.Close() })

		store := cache.NewStore(true)
		syncer := NewClusterSyncer(nil, store, "prod-core")
		obs := &vmConformObserver{}
		syncer.SetBatchObserver(obs)
		syncer.SetInformerTraceRecorder(rec, "prod-core", "vm-vmi-v2-bump", t0)
		if err := syncer.RecordInitialInformerState(); err != nil {
			t.Fatalf("RecordInitialInformerState: %v", err)
		}

		syncer.HandleVMUpsert(vmConformMakeVM("vm-vmi-v2-bump", "uid-u1", 1, "10.20.9.81", "Running"))
		vmi1 := vmiConformMakeVMI("vmi-1", "uid-vmi-1", "vm-vmi-v2-bump", "uid-u1", "1", "Running", "10.20.9.81", &t0)
		syncer.HandleVMIUpsert(vmi1)
		syncer.HandleVMIDelete(vmi1)
		syncer.HandleVMIUpsert(vmiConformMakeVMI("vmi-2", "uid-vmi-2", "vm-vmi-v2-bump", "uid-u1", "1", "Running", "10.20.9.81", &t0))
		syncer.HandleVMUpsert(vmConformMakeVM("vm-vmi-v2-bump", "uid-u1", 2, "10.20.9.81", "Running"))
		syncer.HandleVMIUpsert(vmiConformMakeVMI("vmi-2", "uid-vmi-2", "vm-vmi-v2-bump", "uid-u1", "2", "Running", "10.20.9.81", &t0))
		syncer.SetInformerTraceRecorder(nil, "", "", time.Time{})
		_ = rec.Close()

		vmConformRunEverystate(t, tracePath)
	})

	t.Run("same_uid_replacement_v2_bucket2_gen_1_to_2_failed", func(t *testing.T) {
		tracePath := filepath.Join(t.TempDir(), "vmi_v2_b2_bump_failed.ndjson")
		rec, err := trace.NewFileRecorder(tracePath)
		if err != nil {
			t.Fatalf("NewFileRecorder: %v", err)
		}
		t.Cleanup(func() { _ = rec.Close() })

		store := cache.NewStore(true)
		syncer := NewClusterSyncer(nil, store, "prod-core")
		obs := &vmConformObserver{}
		syncer.SetBatchObserver(obs)
		syncer.SetInformerTraceRecorder(rec, "prod-core", "vm-vmi-v2-fail", t0)
		if err := syncer.RecordInitialInformerState(); err != nil {
			t.Fatalf("RecordInitialInformerState: %v", err)
		}

		syncer.HandleVMUpsert(vmConformMakeVM("vm-vmi-v2-fail", "uid-u1", 1, "10.20.9.81", "Running"))
		vmi1 := vmiConformMakeVMI("vmi-1", "uid-vmi-1", "vm-vmi-v2-fail", "uid-u1", "1", "Running", "10.20.9.81", &t0)
		syncer.HandleVMIUpsert(vmi1)
		syncer.HandleVMIDelete(vmi1)
		syncer.HandleVMIUpsert(vmiConformMakeVMI("vmi-2", "uid-vmi-2", "vm-vmi-v2-fail", "uid-u1", "1", "Running", "10.20.9.81", &t1))
		syncer.HandleVMUpsert(vmConformMakeVM("vm-vmi-v2-fail", "uid-u1", 2, "10.20.9.81", "Running"))
		syncer.HandleVMIUpsert(vmiConformMakeVMI("vmi-2", "uid-vmi-2", "vm-vmi-v2-fail", "uid-u1", "2", "Running", "10.20.9.81", &t1))
		syncer.HandleVMIUpsert(vmiConformMakeVMI("vmi-2", "uid-vmi-2", "vm-vmi-v2-fail", "uid-u1", "2", "Failed", "10.20.9.81", &t1))
		syncer.SetInformerTraceRecorder(nil, "", "", time.Time{})
		_ = rec.Close()

		observed, _ := obs.snapshot()
		gotDegraded := false
		for _, o := range observed {
			if o.Status == arkv1.WorkloadStatus_WORKLOAD_STATUS_DEGRADED && o.StatusDetail == "Failed" {
				gotDegraded = true
				break
			}
		}
		if !gotDegraded {
			t.Fatalf("expected DEGRADED/Failed observation, got %+v", observed)
		}

		vmConformRunEverystate(t, tracePath)
	})
}

func TestInformerVMConcurrentVMVMICallbackOrdering(t *testing.T) {
	t0 := time.Date(2026, 12, 8, 2, 0, 0, 0, time.UTC)
	baseDir := t.TempDir()
	conformedOrders := make(map[string]bool)

	for i := 0; i < 4000; i++ {
		vmName := fmt.Sprintf("vm-vmi-conc-%04d", i)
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

		vm := vmConformMakeVM(vmName, "uid-u1", 1, "10.20.9.81", "Running")
		vmi := vmiConformMakeVMI("vmi-1", "uid-vmi-1", vmName, "uid-u1", "1", "Running", "10.20.9.81", &t0)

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
		if entries[0].Action != "" {
			t.Fatalf("iter %d: expected empty initial action, got %q", i, entries[0].Action)
		}
		a1, a2 := entries[1].Action, entries[2].Action
		switch {
		case a1 == "VMUpsert" && a2 == "VMIUpsert":
			if !traceStateBool(t, entries[1].State, "vmPresent") || traceStateString(t, entries[1].State, "vmUID") != "u1" {
				t.Fatalf("iter %d: missing VM state after VMUpsert: %v", i, entries[1].State)
			}
			if traceStateMapSlotBool(t, entries[1].State, "vmiObserved", "v1") || traceStateMapSlotString(t, entries[1].State, "vmiPhase", "v1") != "Absent" {
				t.Fatalf("iter %d: ordering inversion on obs1 (VMUpsert saw VMI state): %v", i, entries[1].State)
			}
			if !traceStateBool(t, entries[2].State, "vmPresent") || !traceStateMapSlotBool(t, entries[2].State, "vmiObserved", "v1") || traceStateMapSlotString(t, entries[2].State, "vmiPhase", "v1") != "Running" {
				t.Fatalf("iter %d: unexpected obs2 state after [VMUpsert, VMIUpsert]: %v", i, entries[2].State)
			}
		case a1 == "VMIUpsert" && a2 == "VMUpsert":
			if traceStateBool(t, entries[1].State, "vmPresent") || traceStateString(t, entries[1].State, "vmUID") != "none" {
				t.Fatalf("iter %d: ordering inversion on obs1 (VMIUpsert saw VM state): %v", i, entries[1].State)
			}
			if !traceStateMapSlotBool(t, entries[1].State, "vmiObserved", "v1") || traceStateMapSlotString(t, entries[1].State, "vmiPhase", "v1") != "Running" {
				t.Fatalf("iter %d: missing VMI state after VMIUpsert: %v", i, entries[1].State)
			}
			if !traceStateBool(t, entries[2].State, "vmPresent") || traceStateString(t, entries[2].State, "vmUID") != "u1" || !traceStateMapSlotBool(t, entries[2].State, "vmiObserved", "v1") {
				t.Fatalf("iter %d: unexpected obs2 state after [VMIUpsert, VMUpsert]: %v", i, entries[2].State)
			}
		default:
			t.Fatalf("iter %d: unexpected action pair (%q, %q)", i, a1, a2)
		}

		orderKey := a1 + "->" + a2
		if !conformedOrders[orderKey] {
			conformedOrders[orderKey] = true
			vmConformRunEverystate(t, tracePath)
		}
		_ = os.Remove(tracePath)
	}
}
