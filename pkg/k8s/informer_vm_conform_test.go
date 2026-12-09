package k8s

import (
	"context"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"

	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	"github.com/ark-cloud-os/ark-control-plane/pkg/trace"
	"github.com/ark-cloud-os/ark-control-plane/pkg/watchdog"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
)

type vmConformObserver struct {
	mu       sync.Mutex
	observed []watchdog.WorkloadObservation
	deleted  []string
}

func (o *vmConformObserver) IsIPHeldByActiveBatch(string) bool { return false }

func (o *vmConformObserver) OnWorkloadObserved(_ context.Context, obs watchdog.WorkloadObservation) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.observed = append(o.observed, obs)
}

func (o *vmConformObserver) OnWorkloadDeleted(_ context.Context, tenantID, name, _ string, _ arkv1.ResourceKind) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.deleted = append(o.deleted, tenantID+"/"+name)
}

func (o *vmConformObserver) OnFluxKustomizationObserved(context.Context, watchdog.FluxReconcileObservation) {
}

func (o *vmConformObserver) OnRuntimeSyncComplete(context.Context) {}

func (o *vmConformObserver) snapshot() ([]watchdog.WorkloadObservation, []string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	obsOut := make([]watchdog.WorkloadObservation, len(o.observed))
	copy(obsOut, o.observed)
	delOut := make([]string, len(o.deleted))
	copy(delOut, o.deleted)
	return obsOut, delOut
}

func vmConformMakeVM(name, uid string, gen int64, ip, statusDetail string) *unstructured.Unstructured {
	vm := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "kubevirt.io/v1",
		"kind":       "VirtualMachine",
		"metadata": map[string]any{
			"name":      name,
			"namespace": "prod-core",
		},
		"spec": map[string]any{
			"vcpu":       int64(2),
			"memory_mib": int64(2048),
			"image_ref":  "ubuntu:24.04",
			"nics":       []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": ip}},
		},
		"status": map[string]any{"printableStatus": statusDetail},
	}}
	if uid != "" {
		vm.SetUID(types.UID(uid))
	}
	if gen > 0 {
		vm.SetGeneration(gen)
	}
	return vm
}

func vmConformCanonUID(uidMap map[string]string, uid string) string {
	if uid == "" {
		return "none"
	}
	if mapped, ok := uidMap[uid]; ok {
		return mapped
	}
	if len(uidMap) == 0 {
		uidMap[uid] = "u1"
	} else {
		uidMap[uid] = "u2"
	}
	return uidMap[uid]
}

func vmConformCanonIP(ipMap map[string]string, ip string) string {
	if ip == "" {
		return "none"
	}
	if mapped, ok := ipMap[ip]; ok {
		return mapped
	}
	if len(ipMap) == 0 {
		ipMap[ip] = "ip1"
	} else {
		ipMap[ip] = "ip2"
	}
	return ipMap[ip]
}

func vmConformCanonGen(g int64) int {
	if g <= 0 {
		return 0
	}
	if g <= 2 {
		return int(g)
	}
	return 3
}

func vmConformStateSnapshot(
	syncer *ClusterSyncer,
	tenant, vmName string,
	uidMap, ipMap map[string]string,
	vmMaxGen int,
	emittedDegraded, emittedFatalVM bool,
) map[string]any {
	syncer.mu.Lock()
	rt := syncer.vmRuntime[tenant+"/"+vmName]
	vmPresent := false
	vmDeleted := false
	vmUID := "none"
	vmGen := 0
	vmDesiredIP := "none"
	nextSeq := 0
	if rt != nil {
		vmPresent = rt.vmPresent
		vmDeleted = rt.vmDeleted
		if mapped, ok := uidMap[rt.vmUID]; ok {
			vmUID = mapped
		}
		vmGen = vmConformCanonGen(rt.vmGeneration)
		if len(rt.desiredIPs) > 0 {
			if mapped, ok := ipMap[rt.desiredIPs[0]]; ok {
				vmDesiredIP = mapped
			}
		}
		nextSeq = int(rt.nextRuntimeSeq)
	}
	syncer.mu.Unlock()

	return map[string]any{
		"vmPresent":       vmPresent,
		"vmDeleted":       vmDeleted,
		"vmUID":           vmUID,
		"vmGen":           vmGen,
		"vmMaxGen":        vmMaxGen,
		"vmDesiredIP":     vmDesiredIP,
		"vmiObserved":     map[string]bool{"v1": false, "v2": false, "v3": false},
		"vmiPhase":        map[string]string{"v1": "Absent", "v2": "Absent", "v3": "Absent"},
		"vmiOwner":        map[string]string{"v1": "unknown", "v2": "unknown", "v3": "unknown"},
		"vmiGen":          map[string]int{"v1": 0, "v2": 0, "v3": 0},
		"vmiIP":           map[string]string{"v1": "none", "v2": "none", "v3": "none"},
		"vmiTime":         map[string]int{"v1": 0, "v2": 0, "v3": 0},
		"vmiSeq":          map[string]int{"v1": 0, "v2": 0, "v3": 0},
		"everActiveVMI":   map[string]bool{"v1": false, "v2": false, "v3": false},
		"podPhase":        map[string]string{"v1": "Absent", "v2": "Absent", "v3": "Absent"},
		"podOwner":        map[string]string{"v1": "unknown", "v2": "unknown", "v3": "unknown"},
		"podGen":          map[string]int{"v1": 0, "v2": 0, "v3": 0},
		"podIP":           map[string]string{"v1": "none", "v2": "none", "v3": "none"},
		"podTime":         map[string]int{"v1": 0, "v2": 0, "v3": 0},
		"podSeq":          map[string]int{"v1": 0, "v2": 0, "v3": 0},
		"everActivePod":   map[string]bool{"v1": false, "v2": false, "v3": false},
		"nextSeq":         nextSeq,
		"pendingFailures": []string{},
		"emittedDegraded": emittedDegraded,
		"emittedFatalVM":  emittedFatalVM,
	}
}

func vmConformRunEverystate(t *testing.T, tracePath string) {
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

func TestInformerVMCallbackConform(t *testing.T) {
	t.Run("stale_and_fatal_vm_callbacks", func(t *testing.T) {
		tracePath := filepath.Join(t.TempDir(), "vm_stale_fatal.ndjson")
		rec, err := trace.NewFileRecorder(tracePath)
		if err != nil {
			t.Fatalf("NewFileRecorder: %v", err)
		}
		t.Cleanup(func() { _ = rec.Close() })

		store := cache.NewStore(true)
		syncer := NewClusterSyncer(nil, store, "prod-core")
		obs := &vmConformObserver{}
		syncer.SetBatchObserver(obs)

		uidMap := make(map[string]string)
		ipMap := make(map[string]string)
		vmMaxGen := 0
		emittedFatal := false

		if err := rec.Record(trace.Observation{
			State: vmConformStateSnapshot(syncer, "prod-core", "vm-vmconform-01", uidMap, ipMap, vmMaxGen, false, emittedFatal),
		}); err != nil {
			t.Fatalf("record init: %v", err)
		}

		steps := []struct {
			uid          string
			gen          int64
			ip           string
			statusDetail string
		}{
			{uid: "uid-u1", gen: 1, ip: "10.20.9.91", statusDetail: "Running"},
			{uid: "uid-u1", gen: 2, ip: "10.20.9.91", statusDetail: "Running"},
			{uid: "uid-u1", gen: 1, ip: "10.20.9.92", statusDetail: "Running"},
			{uid: "uid-u1", gen: 2, ip: "10.20.9.91", statusDetail: "CrashLoopBackOff"},
		}
		for _, st := range steps {
			vm := vmConformMakeVM("vm-vmconform-01", st.uid, st.gen, st.ip, st.statusDetail)
			syncer.HandleVMUpsert(vm)
			inUID := vmConformCanonUID(uidMap, st.uid)
			inGen := vmConformCanonGen(st.gen)
			inIP := vmConformCanonIP(ipMap, st.ip)
			fatal := isFatalVMStatusString(st.statusDetail)
			if inGen > vmMaxGen {
				vmMaxGen = inGen
			}
			if fatal {
				emittedFatal = true
			}
			if err := rec.Record(trace.Observation{
				Action: "VMUpsert",
				Params: []any{inUID, inGen, inIP, fatal},
				State:  vmConformStateSnapshot(syncer, "prod-core", "vm-vmconform-01", uidMap, ipMap, vmMaxGen, false, emittedFatal),
			}); err != nil {
				t.Fatalf("record step: %v", err)
			}
		}
		_ = rec.Close()

		syncer.mu.Lock()
		rt := syncer.vmRuntime["prod-core/vm-vmconform-01"]
		gotGen := int64(0)
		gotIP := ""
		if rt != nil {
			gotGen = rt.vmGeneration
			if len(rt.desiredIPs) > 0 {
				gotIP = rt.desiredIPs[0]
			}
		}
		syncer.mu.Unlock()
		if gotGen != 2 || gotIP != "10.20.9.91" {
			t.Fatalf("expected stale lower-gen callback ignored: got gen=%d ip=%q", gotGen, gotIP)
		}

		observed, _ := obs.snapshot()
		foundFatal := false
		for _, o := range observed {
			if o.Status == arkv1.WorkloadStatus_WORKLOAD_STATUS_DEGRADED && o.StatusDetail == "CrashLoopBackOff" {
				foundFatal = true
				break
			}
		}
		if !foundFatal {
			t.Fatalf("expected CrashLoopBackOff fatal observation, got %+v", observed)
		}

		vmConformRunEverystate(t, tracePath)
	})

	t.Run("vm_delete_clears_runtime_and_notifies_observer", func(t *testing.T) {
		store := cache.NewStore(true)
		syncer := NewClusterSyncer(nil, store, "prod-core")
		obs := &vmConformObserver{}
		syncer.SetBatchObserver(obs)

		vm1 := vmConformMakeVM("vm-vmconform-del", "uid-del-1", 1, "10.20.9.93", "Running")
		syncer.HandleVMUpsert(vm1)
		if _, ok := store.GetWorkload("prod-core", "vm-vmconform-del"); !ok {
			t.Fatal("expected VM stored after upsert")
		}

		syncer.HandleVMDelete(vm1)
		if _, ok := store.GetWorkload("prod-core", "vm-vmconform-del"); ok {
			t.Fatal("expected VM removed from store after delete")
		}
		syncer.mu.Lock()
		_, exists := syncer.vmRuntime["prod-core/vm-vmconform-del"]
		syncer.mu.Unlock()
		if exists {
			t.Fatal("expected vmRuntime entry cleaned up after delete without active runtime")
		}

		_, deleted := obs.snapshot()
		if len(deleted) != 1 || deleted[0] != "prod-core/vm-vmconform-del" {
			t.Fatalf("expected delete notification for prod-core/vm-vmconform-del, got %v", deleted)
		}
	})
}
