package k8s

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	"github.com/ark-cloud-os/ark-control-plane/pkg/trace"
)

func readTraceObservationsFile(t *testing.T, path string) []trace.Observation {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open trace %s: %v", path, err)
	}
	defer func() { _ = f.Close() }()

	var out []trace.Observation
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		var obs trace.Observation
		if err := json.Unmarshal(line, &obs); err != nil {
			t.Fatalf("unmarshal observation %s: %v", path, err)
		}
		out = append(out, obs)
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("scan trace %s: %v", path, err)
	}
	return out
}

func traceStateInt(t *testing.T, state map[string]any, key string) int {
	t.Helper()
	v, ok := state[key]
	if !ok {
		t.Fatalf("missing state key %q", key)
	}
	f, ok := v.(float64)
	if !ok {
		t.Fatalf("state key %q has non-numeric value %T (%v)", key, v, v)
	}
	return int(f)
}

func traceStateBool(t *testing.T, state map[string]any, key string) bool {
	t.Helper()
	v, ok := state[key]
	if !ok {
		t.Fatalf("missing state key %q", key)
	}
	b, ok := v.(bool)
	if !ok {
		t.Fatalf("state key %q has non-bool value %T (%v)", key, v, v)
	}
	return b
}

func traceStateString(t *testing.T, state map[string]any, key string) string {
	t.Helper()
	v, ok := state[key]
	if !ok {
		t.Fatalf("missing state key %q", key)
	}
	s, ok := v.(string)
	if !ok {
		t.Fatalf("state key %q has non-string value %T (%v)", key, v, v)
	}
	return s
}

func traceStateMapSlotBool(t *testing.T, state map[string]any, field, slot string) bool {
	t.Helper()
	raw, ok := state[field]
	if !ok {
		t.Fatalf("missing state map %q", field)
	}
	m, ok := raw.(map[string]any)
	if !ok {
		t.Fatalf("state field %q has type %T", field, raw)
	}
	b, ok := m[slot].(bool)
	if !ok {
		t.Fatalf("state field %q[%q] has type %T", field, slot, m[slot])
	}
	return b
}

func traceStateMapSlotString(t *testing.T, state map[string]any, field, slot string) string {
	t.Helper()
	raw, ok := state[field]
	if !ok {
		t.Fatalf("missing state map %q", field)
	}
	m, ok := raw.(map[string]any)
	if !ok {
		t.Fatalf("state field %q has type %T", field, raw)
	}
	s, ok := m[slot].(string)
	if !ok {
		t.Fatalf("state field %q[%q] has type %T", field, slot, m[slot])
	}
	return s
}

func traceStateMapSlotInt(t *testing.T, state map[string]any, field, slot string) int {
	t.Helper()
	raw, ok := state[field]
	if !ok {
		t.Fatalf("missing state map %q", field)
	}
	m, ok := raw.(map[string]any)
	if !ok {
		t.Fatalf("state field %q has type %T", field, raw)
	}
	f, ok := m[slot].(float64)
	if !ok {
		t.Fatalf("state field %q[%q] has type %T", field, slot, m[slot])
	}
	return int(f)
}

func TestInformerTraceAdapterVMConform(t *testing.T) {
	t0 := time.Date(2026, 12, 8, 2, 0, 0, 0, time.UTC)
	tracePath := filepath.Join(t.TempDir(), "adapter_vm_lifecycle.ndjson")
	rec, err := trace.NewFileRecorder(tracePath)
	if err != nil {
		t.Fatalf("NewFileRecorder: %v", err)
	}
	t.Cleanup(func() { _ = rec.Close() })

	store := cache.NewStore(true)
	syncer := NewClusterSyncer(nil, store, "prod-core")
	obs := &vmConformObserver{}
	syncer.SetBatchObserver(obs)
	syncer.SetInformerTraceRecorder(rec, "prod-core", "vm-trace-01", t0)
	if err := syncer.RecordInitialInformerState(); err != nil {
		t.Fatalf("RecordInitialInformerState: %v", err)
	}

	syncer.HandleVMUpsert(vmConformMakeVM("vm-trace-01", "uid-u1", 1, "10.20.9.81", "Running"))
	syncer.HandleVMUpsert(vmConformMakeVM("vm-trace-01", "uid-u1", 2, "10.20.9.81", "Running"))
	syncer.HandleVMUpsert(vmConformMakeVM("vm-trace-01", "uid-u1", 1, "10.20.9.82", "Running"))
	vmFatal := vmConformMakeVM("vm-trace-01", "uid-u1", 2, "10.20.9.81", "CrashLoopBackOff")
	syncer.HandleVMUpsert(vmFatal)
	syncer.HandleVMDelete(vmFatal)
	syncer.HandleVMUpsert(vmConformMakeVM("vm-trace-01", "uid-u2", 2, "10.20.9.81", "Running"))
	if err := syncer.DetachInformerTraceRecorder(); err != nil {
		t.Fatalf("DetachInformerTraceRecorder: %v", err)
	}
	if err := rec.Close(); err != nil {
		t.Fatalf("rec.Close: %v", err)
	}

	entries := readTraceObservationsFile(t, tracePath)
	if len(entries) != 7 {
		t.Fatalf("expected 7 observations, got %d", len(entries))
	}
	if gotLast := entries[len(entries)-1].Action; gotLast != "VMUpsert" {
		t.Fatalf("expected last action VMUpsert, got %q", gotLast)
	}

	vmConformRunEverystate(t, tracePath)
}

var errTraceWriteBoom = errors.New("trace write boom")

type failingTraceWriter struct{}

func (failingTraceWriter) Write([]byte) (int, error) {
	return 0, errTraceWriteBoom
}

func TestInformerTraceAdapterPropagatesWriteError(t *testing.T) {
	t0 := time.Date(2026, 12, 8, 2, 0, 0, 0, time.UTC)
	rec := trace.NewRecorder(failingTraceWriter{})

	store := cache.NewStore(true)
	syncer := NewClusterSyncer(nil, store, "prod-core")
	syncer.SetBatchObserver(&vmConformObserver{})
	syncer.SetInformerTraceRecorder(rec, "prod-core", "vm-trace-err", t0)
	syncer.HandleVMUpsert(vmConformMakeVM("vm-trace-err", "uid-u1", 1, "10.20.9.81", "Running"))

	err := syncer.DetachInformerTraceRecorder()
	if !errors.Is(err, errTraceWriteBoom) {
		t.Fatalf("expected error %v on DetachInformerTraceRecorder, got %v", errTraceWriteBoom, err)
	}
}

func TestInformerTraceAdapterConcurrentVMOrdering(t *testing.T) {
	t0 := time.Date(2026, 12, 8, 2, 0, 0, 0, time.UTC)
	baseDir := t.TempDir()
	conformedOrders := make(map[string]bool)

	for i := 0; i < 2000; i++ {
		vmName := fmt.Sprintf("vm-conc-%04d", i)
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

		vm1 := vmConformMakeVM(vmName, "uid-u1", 1, "10.20.9.81", "Running")
		vm2 := vmConformMakeVM(vmName, "uid-u1", 2, "10.20.9.81", "Running")

		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			syncer.HandleVMUpsert(vm1)
		}()
		go func() {
			defer wg.Done()
			<-start
			syncer.HandleVMUpsert(vm2)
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
		if entries[0].Action != "" {
			t.Fatalf("iter %d: expected empty initial action, got %q", i, entries[0].Action)
		}
		params1, ok1 := entries[1].Params.([]any)
		params2, ok2 := entries[2].Params.([]any)
		if entries[1].Action != "VMUpsert" || entries[2].Action != "VMUpsert" || !ok1 || !ok2 || len(params1) != 4 || len(params2) != 4 {
			t.Fatalf("iter %d: unexpected actions/params: %+v %+v", i, entries[1], entries[2])
		}
		g1 := int(params1[1].(float64))
		g2 := int(params2[1].(float64))
		switch {
		case g1 == 1 && g2 == 2:
			if traceStateInt(t, entries[1].State, "vmGen") != 1 || traceStateInt(t, entries[1].State, "vmMaxGen") != 1 {
				t.Fatalf("iter %d: ordering inversion on obs1 for [1,2]: state=%v", i, entries[1].State)
			}
			if traceStateInt(t, entries[2].State, "vmGen") != 2 || traceStateInt(t, entries[2].State, "vmMaxGen") != 2 {
				t.Fatalf("iter %d: unexpected obs2 state for [1,2]: state=%v", i, entries[2].State)
			}
		case g1 == 2 && g2 == 1:
			if traceStateInt(t, entries[1].State, "vmGen") != 2 || traceStateInt(t, entries[1].State, "vmMaxGen") != 2 {
				t.Fatalf("iter %d: ordering inversion on obs1 for [2,1]: state=%v", i, entries[1].State)
			}
			if traceStateInt(t, entries[2].State, "vmGen") != 2 || traceStateInt(t, entries[2].State, "vmMaxGen") != 2 {
				t.Fatalf("iter %d: stale obs2 downgraded generation for [2,1]: state=%v", i, entries[2].State)
			}
		default:
			t.Fatalf("iter %d: unexpected gen sequence (%d, %d)", i, g1, g2)
		}

		orderKey := fmt.Sprintf("%d-%d", g1, g2)
		if !conformedOrders[orderKey] {
			conformedOrders[orderKey] = true
			vmConformRunEverystate(t, tracePath)
		}
		_ = os.Remove(tracePath)
	}
}
