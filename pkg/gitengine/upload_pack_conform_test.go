package gitengine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ark-cloud-os/ark-control-plane/pkg/trace"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/filemode"
	"github.com/go-git/go-git/v5/plumbing/format/pktline"
	"github.com/go-git/go-git/v5/plumbing/object"
)

const (
	uploadPackBudgetSpecPath = "../../../ark-planning/specs/tla/UploadPackBudget.tla"
	uploadPackBudgetCfgPath  = "../../../ark-planning/specs/tla/UploadPackBudget.cfg"
	uploadPackTraceUnitBytes = 1000
	uploadPackTraceBudgetCap = 3000
)

func uploadPackTraceOutDir(t *testing.T) string {
	t.Helper()
	if d := strings.TrimSpace(os.Getenv("ARK_EXPORT_UPLOADPACK_TRACES_DIR")); d != "" {
		return d
	}
	return t.TempDir()
}

func waitChanTimeout(t *testing.T, ch <-chan struct{}, label string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", label)
	}
}

func createFixedCommitOnBranch(t *testing.T, eng *Engine, branch string, files []struct {
	name string
	data []byte
}) string {
	t.Helper()
	eng.mu.Lock()
	defer eng.mu.Unlock()

	entries := make([]object.TreeEntry, 0, len(files))
	for _, f := range files {
		blob := eng.repo.Storer.NewEncodedObject()
		blob.SetType(plumbing.BlobObject)
		wc, err := blob.Writer()
		if err != nil {
			t.Fatalf("blob writer: %v", err)
		}
		_, _ = wc.Write(f.data)
		_ = wc.Close()
		h, err := eng.repo.Storer.SetEncodedObject(blob)
		if err != nil {
			t.Fatalf("store blob: %v", err)
		}
		entries = append(entries, object.TreeEntry{
			Name: f.name,
			Mode: filemode.Regular,
			Hash: h,
		})
	}
	tree := &object.Tree{Entries: entries}
	treeObj := eng.repo.Storer.NewEncodedObject()
	if err := tree.Encode(treeObj); err != nil {
		t.Fatalf("encode tree: %v", err)
	}
	treeHash, err := eng.repo.Storer.SetEncodedObject(treeObj)
	if err != nil {
		t.Fatalf("store tree: %v", err)
	}
	when := time.Unix(1700000000, 0).UTC()
	commit := &object.Commit{
		Author:    object.Signature{Name: "ark", Email: "ark@cloudos.io", When: when},
		Committer: object.Signature{Name: "ark", Email: "ark@cloudos.io", When: when},
		Message:   "conform-" + branch,
		TreeHash:  treeHash,
	}
	commitObj := eng.repo.Storer.NewEncodedObject()
	if err := commit.Encode(commitObj); err != nil {
		t.Fatalf("encode commit: %v", err)
	}
	commitHash, err := eng.repo.Storer.SetEncodedObject(commitObj)
	if err != nil {
		t.Fatalf("store commit: %v", err)
	}
	if err := eng.repo.Storer.SetReference(plumbing.NewHashReference(plumbing.NewBranchReferenceName(branch), commitHash)); err != nil {
		t.Fatalf("set ref %s: %v", branch, err)
	}
	return commitHash.String()
}

func measureHeaderSizeForFiles(t *testing.T, branch string, files []struct {
	name string
	data []byte
}) int {
	t.Helper()
	probe, err := NewMemory(NewMutexLease())
	if err != nil {
		t.Fatalf("probe NewMemory: %v", err)
	}
	rev := createFixedCommitOnBranch(t, probe, branch, files)
	cHash := plumbing.NewHash(rev)
	cObj, err := probe.repo.Storer.EncodedObject(plumbing.AnyObject, cHash)
	if err != nil {
		t.Fatalf("probe commit obj: %v", err)
	}
	commit, err := object.GetCommit(probe.repo.Storer, cHash)
	if err != nil {
		t.Fatalf("probe GetCommit: %v", err)
	}
	tObj, err := probe.repo.Storer.EncodedObject(plumbing.AnyObject, commit.TreeHash)
	if err != nil {
		t.Fatalf("probe tree obj: %v", err)
	}
	return int(cObj.Size() + tObj.Size())
}

func seedConformUploadPackEngine(t *testing.T) (*Engine, string, string) {
	t.Helper()
	eng, err := NewMemory(NewMutexLease())
	if err != nil {
		t.Fatalf("NewMemory: %v", err)
	}

	oneUnitHdr := measureHeaderSizeForFiles(t, "unit1", []struct {
		name string
		data []byte
	}{
		{name: "a-part1.bin", data: bytes.Repeat([]byte("a"), 500)},
	})
	oneRev := createFixedCommitOnBranch(t, eng, "unit1", []struct {
		name string
		data []byte
	}{
		{name: "a-part1.bin", data: bytes.Repeat([]byte("a"), uploadPackTraceUnitBytes-oneUnitHdr)},
	})

	twoUnitHdr := measureHeaderSizeForFiles(t, "main", []struct {
		name string
		data []byte
	}{
		{name: "a-part1.bin", data: bytes.Repeat([]byte("a"), 500)},
		{name: "b-part2.bin", data: bytes.Repeat([]byte("b"), uploadPackTraceUnitBytes)},
	})
	twoRev := createFixedCommitOnBranch(t, eng, "main", []struct {
		name string
		data []byte
	}{
		{name: "a-part1.bin", data: bytes.Repeat([]byte("a"), uploadPackTraceUnitBytes-twoUnitHdr)},
		{name: "b-part2.bin", data: bytes.Repeat([]byte("b"), uploadPackTraceUnitBytes)},
	})

	eng.uploadPackMemBudget = uploadPackTraceBudgetCap

	assertLayout := func(rev string, wantFirst, wantTotal int64) {
		eng.mu.RLock()
		defer eng.mu.RUnlock()
		objs, err := collectFullObjectsLocked(context.Background(), eng.repo.Storer, []plumbing.Hash{plumbing.NewHash(rev)}, nil, nil, nil)
		if err != nil {
			t.Fatalf("collectFullObjectsLocked: %v", err)
		}
		var total int64
		var prefix int64
		for i, h := range objs {
			obj, oErr := eng.repo.Storer.EncodedObject(plumbing.AnyObject, h)
			if oErr != nil {
				t.Fatalf("EncodedObject: %v", oErr)
			}
			total += obj.Size()
			if i < len(objs)-1 {
				prefix += obj.Size()
			}
		}
		if wantFirst > 0 && prefix != wantFirst {
			t.Fatalf("rev %s prefix=%d, want %d", rev, prefix, wantFirst)
		}
		if total != wantTotal {
			t.Fatalf("rev %s total=%d, want %d", rev, total, wantTotal)
		}
	}
	assertLayout(oneRev, 0, uploadPackTraceUnitBytes)
	assertLayout(twoRev, uploadPackTraceUnitBytes, 2*uploadPackTraceUnitBytes)
	return eng, oneRev, twoRev
}

func buildWantDoneBody(rev string) []byte {
	var body bytes.Buffer
	pe := pktline.NewEncoder(&body)
	_ = pe.EncodeString("want " + rev + " multi_ack_detailed no-done side-band-64k ofs-delta no-progress\n")
	_ = pe.Flush()
	_ = pe.EncodeString("done\n")
	return body.Bytes()
}

func doTraceUploadPackReq(ctx context.Context, baseURL, reqID, rev string) (int, http.Header, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/git-upload-pack", bytes.NewReader(buildWantDoneBody(rev)))
	if err != nil {
		return 0, nil, nil, err
	}
	req.Header.Set("Content-Type", "application/x-git-upload-pack-request")
	req.Header.Set("X-Ark-Trace-Req", reqID)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	raw, readErr := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if readErr != nil {
		return resp.StatusCode, resp.Header, raw, readErr
	}
	return resp.StatusCode, resp.Header, raw, nil
}

func runUploadPackBudgetConform(t *testing.T, eng *Engine, tracePath, wantLastAction string) {
	t.Helper()
	raw, err := os.ReadFile(tracePath)
	if err != nil {
		t.Fatalf("read trace: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) < 2 {
		t.Fatalf("expected >= 2 trace observations, got %d", len(lines))
	}
	var last trace.Observation
	for _, line := range lines {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var obs trace.Observation
		if err := json.Unmarshal([]byte(line), &obs); err != nil {
			t.Fatalf("unmarshal observation: %v", err)
		}
		last = obs
	}
	if last.Action != wantLastAction {
		t.Fatalf("last action = %q, want %q\ntrace:\n%s", last.Action, wantLastAction, string(raw))
	}
	if gotSlots, _ := last.State["slotsUsed"].(float64); gotSlots != 0 {
		t.Fatalf("final slotsUsed = %v, want 0", gotSlots)
	}
	if gotBudget, _ := last.State["budgetUsed"].(float64); gotBudget != 0 {
		t.Fatalf("final budgetUsed = %v, want 0", gotBudget)
	}
	if len(eng.uploadPackSem) != 0 {
		t.Fatalf("leaked semaphore slots: %d", len(eng.uploadPackSem))
	}
	eng.uploadPackMemMu.Lock()
	used := eng.uploadPackSnapshotUsed
	eng.uploadPackMemMu.Unlock()
	if used != 0 {
		t.Fatalf("leaked snapshot memory: %d", used)
	}

	cmd := exec.Command(
		"everystate", "conform",
		"-config", uploadPackBudgetCfgPath,
		"-trace", tracePath,
		uploadPackBudgetSpecPath,
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("everystate conform failed: %v\n%s\ntrace:\n%s", err, string(out), string(raw))
	}
}

type traceActionReq struct {
	action string
	reqID  string
}

type traceScenarioStep struct {
	action string
	reqID  string
	check  func(prev, cur map[string]any) bool
}

func traceStateMapStr(st map[string]any, field, reqID string) string {
	m, _ := st[field].(map[string]any)
	v, _ := m[reqID].(string)
	return v
}

func traceStateMapInt(st map[string]any, field, reqID string) int {
	m, _ := st[field].(map[string]any)
	v, _ := m[reqID].(float64)
	return int(v)
}

func traceStateMapBool(st map[string]any, field, reqID string) bool {
	m, _ := st[field].(map[string]any)
	v, _ := m[reqID].(bool)
	return v
}

func traceStateInt(st map[string]any, field string) int {
	v, _ := st[field].(float64)
	return int(v)
}

func traceObsReqID(obs trace.Observation) string {
	params, ok := obs.Params.([]any)
	if !ok || len(params) == 0 {
		return ""
	}
	s, _ := params[0].(string)
	return s
}

func assertUploadPackTraceScenario(t *testing.T, tracePath string, steps []traceScenarioStep, forbidden []traceActionReq, wantFinal map[string]string) {
	t.Helper()
	raw, err := os.ReadFile(tracePath)
	if err != nil {
		t.Fatalf("read trace: %v", err)
	}
	var prevState, lastState map[string]any
	stepIdx := 0
	for lineNo, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var obs trace.Observation
		if err := json.Unmarshal([]byte(line), &obs); err != nil {
			t.Fatalf("line %d unmarshal: %v", lineNo+1, err)
		}
		if obs.Action != "" {
			reqID := traceObsReqID(obs)
			for _, f := range forbidden {
				if obs.Action == f.action && reqID == f.reqID {
					t.Fatalf("forbidden action %s(%s) at line %d\ntrace:\n%s", f.action, f.reqID, lineNo+1, string(raw))
				}
			}
			if stepIdx < len(steps) {
				st := steps[stepIdx]
				if obs.Action == st.action && reqID == st.reqID && (st.check == nil || st.check(prevState, obs.State)) {
					stepIdx++
				}
			}
		}
		prevState = obs.State
		lastState = obs.State
	}
	if stepIdx != len(steps) {
		t.Fatalf("missing required step #%d %s(%s)\ntrace:\n%s", stepIdx, steps[stepIdx].action, steps[stepIdx].reqID, string(raw))
	}
	for reqID, wantPhase := range wantFinal {
		if got := traceStateMapStr(lastState, "phase", reqID); got != wantPhase {
			t.Fatalf("final phase[%s] = %q, want %q\ntrace:\n%s", reqID, got, wantPhase, string(raw))
		}
	}
}

func newUploadPackConformServer(t *testing.T, tracePath string) (*Engine, string, string, *trace.Recorder) {
	t.Helper()
	eng, oneRev, twoRev := seedConformUploadPackEngine(t)
	rec, err := trace.NewFileRecorder(tracePath)
	if err != nil {
		t.Fatalf("NewFileRecorder: %v", err)
	}
	t.Cleanup(func() { _ = rec.Close() })
	eng.uploadPackTracer = newUploadPackTraceSession(rec, uploadPackTraceUnitBytes)
	eng.uploadPackWaitTimeout = 40 * time.Millisecond
	return eng, oneRev, twoRev, rec
}

func TestUploadPackBudgetConformSlotBusyAndRetry(t *testing.T) {
	tracePath := filepath.Join(uploadPackTraceOutDir(t), "uploadpack_01_slot_busy_and_retry.ndjson")
	eng, oneRev, _, rec := newUploadPackConformServer(t, tracePath)

	r1Entered := make(chan struct{})
	r2Entered := make(chan struct{})
	releaseHolders := make(chan struct{})
	eng.uploadPackBeforeStream = func(reqID string) {
		switch reqID {
		case "r1":
			close(r1Entered)
			<-releaseHolders
		case "r2":
			close(r2Entered)
			<-releaseHolders
		}
	}

	ts := httptest.NewServer(eng.HTTPHandler())
	defer ts.Close()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		st, _, _, err := doTraceUploadPackReq(context.Background(), ts.URL, "r1", oneRev)
		if err != nil || st != http.StatusOK {
			t.Errorf("r1 status=%d err=%v", st, err)
		}
	}()
	go func() {
		defer wg.Done()
		st, _, _, err := doTraceUploadPackReq(context.Background(), ts.URL, "r2", oneRev)
		if err != nil || st != http.StatusOK {
			t.Errorf("r2 status=%d err=%v", st, err)
		}
	}()

	waitChanTimeout(t, r1Entered, "r1Entered")
	waitChanTimeout(t, r2Entered, "r2Entered")

	countingBody := &trackingReadCloser{data: buildWantDoneBody(oneRev)}
	reqBusy, _ := http.NewRequest(http.MethodPost, "/internal/git/state.git/git-upload-pack", countingBody)
	reqBusy.Header.Set("X-Ark-Trace-Req", "r3")
	recBusy := &statusRecorder{header: make(http.Header)}
	eng.handleUploadPack(recBusy, reqBusy)
	if recBusy.status != http.StatusServiceUnavailable {
		t.Fatalf("r3 busy status = %d, want 503", recBusy.status)
	}
	if recBusy.header.Get("Retry-After") != "1" {
		t.Fatalf("r3 Retry-After = %q, want 1", recBusy.header.Get("Retry-After"))
	}
	if countingBody.reads != 0 {
		t.Fatalf("expected 0 body reads on busy 503, got %d", countingBody.reads)
	}

	close(releaseHolders)
	wg.Wait()

	st3, _, body3, err := doTraceUploadPackReq(context.Background(), ts.URL, "r3", oneRev)
	if err != nil || st3 != http.StatusOK || !bytes.Contains(body3, []byte("PACK")) {
		t.Fatalf("r3 retry status=%d err=%v len=%d", st3, err, len(body3))
	}

	if err := rec.Close(); err != nil {
		t.Fatalf("close trace: %v", err)
	}
	runUploadPackBudgetConform(t, eng, tracePath, "ReleaseSlot")
	assertUploadPackTraceScenario(t, tracePath, []traceScenarioStep{
		{action: "AcquireSlot", reqID: "r1"},
		{action: "ReserveUnit", reqID: "r1"},
		{action: "StartStreaming", reqID: "r1"},
		{action: "BeginCloseDone", reqID: "r1"},
		{action: "ReleaseBudget", reqID: "r1"},
		{action: "ReleaseSlot", reqID: "r1"},
	}, nil, map[string]string{"r1": "Done", "r2": "Done", "r3": "Done"})
	assertUploadPackTraceScenario(t, tracePath, []traceScenarioStep{
		{action: "AcquireSlot", reqID: "r2"},
		{action: "ReserveUnit", reqID: "r2"},
		{action: "StartStreaming", reqID: "r2"},
		{action: "BeginCloseDone", reqID: "r2"},
		{action: "ReleaseBudget", reqID: "r2"},
		{action: "ReleaseSlot", reqID: "r2"},
	}, nil, nil)
	assertUploadPackTraceScenario(t, tracePath, []traceScenarioStep{
		{action: "RejectSlotBusy", reqID: "r3", check: func(_, cur map[string]any) bool {
			return traceStateInt(cur, "slotsUsed") == 2 && traceStateMapBool(cur, "hasSlot", "r1") && traceStateMapBool(cur, "hasSlot", "r2") && traceStateMapInt(cur, "held", "r3") == 0 && traceStateMapStr(cur, "phase", "r3") == "RejectedBusy"
		}},
		{action: "Retry", reqID: "r3"},
		{action: "AcquireSlot", reqID: "r3"},
		{action: "ReserveUnit", reqID: "r3", check: func(_, cur map[string]any) bool {
			return traceStateMapInt(cur, "held", "r3") == 1
		}},
		{action: "StartStreaming", reqID: "r3"},
		{action: "BeginCloseDone", reqID: "r3"},
		{action: "ReleaseBudget", reqID: "r3"},
		{action: "ReleaseSlot", reqID: "r3", check: func(_, cur map[string]any) bool {
			return traceStateMapStr(cur, "phase", "r3") == "Done"
		}},
	}, nil, map[string]string{"r1": "Done", "r2": "Done", "r3": "Done"})
}

func TestUploadPackBudgetConformConcurrentRejectAndRetry(t *testing.T) {
	tracePath := filepath.Join(uploadPackTraceOutDir(t), "uploadpack_02_concurrent_budget_reject_and_retry.ndjson")
	eng, _, twoRev, rec := newUploadPackConformServer(t, tracePath)

	r1Streaming := make(chan struct{})
	releaseR1 := make(chan struct{})
	eng.uploadPackBeforeStream = func(reqID string) {
		if reqID == "r1" {
			close(r1Streaming)
			<-releaseR1
		}
	}

	ts := httptest.NewServer(eng.HTTPHandler())
	defer ts.Close()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		st, _, _, err := doTraceUploadPackReq(context.Background(), ts.URL, "r1", twoRev)
		if err != nil || st != http.StatusOK {
			t.Errorf("r1 status=%d err=%v", st, err)
		}
	}()
	waitChanTimeout(t, r1Streaming, "r1Streaming")

	st2, hdr2, _, err := doTraceUploadPackReq(context.Background(), ts.URL, "r2", twoRev)
	if err != nil || st2 != http.StatusServiceUnavailable || hdr2.Get("Retry-After") != "1" {
		t.Fatalf("r2 budget reject status=%d retry=%q err=%v", st2, hdr2.Get("Retry-After"), err)
	}

	close(releaseR1)
	wg.Wait()

	st2Retry, _, body2, err := doTraceUploadPackReq(context.Background(), ts.URL, "r2", twoRev)
	if err != nil || st2Retry != http.StatusOK || !bytes.Contains(body2, []byte("PACK")) {
		t.Fatalf("r2 retry status=%d err=%v", st2Retry, err)
	}

	if err := rec.Close(); err != nil {
		t.Fatalf("close trace: %v", err)
	}
	runUploadPackBudgetConform(t, eng, tracePath, "ReleaseSlot")
	assertUploadPackTraceScenario(t, tracePath, []traceScenarioStep{
		{action: "ReserveUnit", reqID: "r1", check: func(_, cur map[string]any) bool {
			return traceStateMapInt(cur, "held", "r1") == 2
		}},
		{action: "ReserveUnit", reqID: "r2", check: func(_, cur map[string]any) bool {
			return traceStateMapInt(cur, "held", "r2") == 1 && traceStateInt(cur, "budgetUsed") == 3
		}},
		{action: "BudgetRejected", reqID: "r2", check: func(_, cur map[string]any) bool {
			return traceStateMapInt(cur, "held", "r2") == 1 && traceStateMapStr(cur, "phase", "r2") == "Closing" && traceStateMapStr(cur, "outcome", "r2") == "RejectedBudget"
		}},
		{action: "ReleaseBudget", reqID: "r2", check: func(_, cur map[string]any) bool {
			return traceStateMapInt(cur, "held", "r2") == 0
		}},
		{action: "ReleaseSlot", reqID: "r2", check: func(_, cur map[string]any) bool {
			return traceStateMapStr(cur, "phase", "r2") == "RejectedBudget"
		}},
		{action: "Retry", reqID: "r2"},
		{action: "AcquireSlot", reqID: "r2"},
		{action: "ReserveUnit", reqID: "r2", check: func(_, cur map[string]any) bool {
			return traceStateMapInt(cur, "held", "r2") == 2
		}},
		{action: "BeginCloseDone", reqID: "r2"},
		{action: "ReleaseBudget", reqID: "r2"},
		{action: "ReleaseSlot", reqID: "r2", check: func(_, cur map[string]any) bool {
			return traceStateMapStr(cur, "phase", "r2") == "Done"
		}},
	}, nil, map[string]string{"r1": "Done", "r2": "Done", "r3": "Idle"})
}

func TestUploadPackBudgetConformCancelInflightFreesSlotAndBudget(t *testing.T) {
	tracePath := filepath.Join(uploadPackTraceOutDir(t), "uploadpack_03_concurrent_cancel_inflight_frees_slot_and_budget.ndjson")
	eng, oneRev, twoRev, rec := newUploadPackConformServer(t, tracePath)

	r1Streaming := make(chan struct{})
	releaseR1 := make(chan struct{})
	eng.uploadPackBeforeStream = func(reqID string) {
		if reqID == "r1" {
			close(r1Streaming)
			<-releaseR1
		}
	}

	r2Reserved := make(chan struct{})
	r2ServerCanceled := make(chan struct{})
	r2AbortWait := make(chan struct{})
	defer close(r2AbortWait)
	eng.uploadPackAfterReserve = func(ctx context.Context, reqID string, heldUnits int) {
		if reqID == "r2" && heldUnits == 1 {
			close(r2Reserved)
			select {
			case <-ctx.Done():
				close(r2ServerCanceled)
			case <-r2AbortWait:
			}
		}
	}

	ts := httptest.NewServer(eng.HTTPHandler())
	defer ts.Close()

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		st, _, _, err := doTraceUploadPackReq(context.Background(), ts.URL, "r1", twoRev)
		if err != nil || st != http.StatusOK {
			t.Errorf("r1 status=%d err=%v", st, err)
		}
	}()
	waitChanTimeout(t, r1Streaming, "r1Streaming")

	ctxR2, cancelR2 := context.WithCancel(context.Background())
	r2Done := make(chan struct{})
	go func() {
		defer close(r2Done)
		_, _, _, _ = doTraceUploadPackReq(ctxR2, ts.URL, "r2", twoRev)
	}()
	waitChanTimeout(t, r2Reserved, "r2Reserved")
	cancelR2()
	waitChanTimeout(t, r2ServerCanceled, "r2ServerCanceled")
	waitChanTimeout(t, r2Done, "r2Done")

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		eng.uploadPackMemMu.Lock()
		used := eng.uploadPackSnapshotUsed
		eng.uploadPackMemMu.Unlock()
		if len(eng.uploadPackSem) == 1 && used == 2*uploadPackTraceUnitBytes {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	eng.uploadPackMemMu.Lock()
	usedAfterR2 := eng.uploadPackSnapshotUsed
	eng.uploadPackMemMu.Unlock()
	if len(eng.uploadPackSem) != 1 || usedAfterR2 != 2*uploadPackTraceUnitBytes {
		t.Fatalf("r2 cancel did not release slot/budget before r3: sem=%d used=%d", len(eng.uploadPackSem), usedAfterR2)
	}

	st3, _, body3, err := doTraceUploadPackReq(context.Background(), ts.URL, "r3", oneRev)
	if err != nil || st3 != http.StatusOK || !bytes.Contains(body3, []byte("PACK")) {
		t.Fatalf("r3 status=%d err=%v", st3, err)
	}

	close(releaseR1)
	wg.Wait()

	if err := rec.Close(); err != nil {
		t.Fatalf("close trace: %v", err)
	}
	runUploadPackBudgetConform(t, eng, tracePath, "ReleaseSlot")
	assertUploadPackTraceScenario(t, tracePath, []traceScenarioStep{
		{action: "ReserveUnit", reqID: "r1", check: func(_, cur map[string]any) bool {
			return traceStateMapInt(cur, "held", "r1") == 2
		}},
		{action: "StartStreaming", reqID: "r1"},
		{action: "AcquireSlot", reqID: "r2"},
		{action: "ReserveUnit", reqID: "r2", check: func(_, cur map[string]any) bool {
			return traceStateMapInt(cur, "held", "r2") == 1 && traceStateInt(cur, "budgetUsed") == 3 && traceStateMapStr(cur, "phase", "r2") == "Reserving"
		}},
		{action: "BeginCloseCancel", reqID: "r2", check: func(prev, cur map[string]any) bool {
			return traceStateMapStr(prev, "phase", "r2") == "Reserving" && traceStateMapInt(cur, "held", "r2") == 1 && traceStateMapStr(cur, "phase", "r2") == "Closing" && traceStateMapStr(cur, "outcome", "r2") == "Canceled"
		}},
		{action: "ReleaseBudget", reqID: "r2", check: func(_, cur map[string]any) bool {
			return traceStateMapInt(cur, "held", "r2") == 0 && traceStateInt(cur, "budgetUsed") == 2 && traceStateMapInt(cur, "budgetRelCount", "r2") == 1
		}},
		{action: "ReleaseSlot", reqID: "r2", check: func(_, cur map[string]any) bool {
			return traceStateMapStr(cur, "phase", "r2") == "Canceled" && traceStateMapInt(cur, "slotRelCount", "r2") == 1 && traceStateInt(cur, "slotsUsed") == 1
		}},
		{action: "AcquireSlot", reqID: "r3"},
		{action: "ReserveUnit", reqID: "r3", check: func(_, cur map[string]any) bool {
			return traceStateMapInt(cur, "held", "r3") == 1
		}},
		{action: "BeginCloseDone", reqID: "r3"},
		{action: "ReleaseBudget", reqID: "r3"},
		{action: "ReleaseSlot", reqID: "r3", check: func(_, cur map[string]any) bool {
			return traceStateMapStr(cur, "phase", "r3") == "Done"
		}},
		{action: "BeginCloseDone", reqID: "r1"},
		{action: "ReleaseBudget", reqID: "r1"},
		{action: "ReleaseSlot", reqID: "r1", check: func(_, cur map[string]any) bool {
			return traceStateMapStr(cur, "phase", "r1") == "Done"
		}},
	}, []traceActionReq{{action: "BudgetRejected", reqID: "r2"}}, map[string]string{"r1": "Done", "r2": "Canceled", "r3": "Done"})
}

type writeFailAfterBodyListener struct {
	net.Listener
	mu       sync.Mutex
	failNext bool
}

func (l *writeFailAfterBodyListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	l.mu.Lock()
	shouldFail := l.failNext
	l.failNext = false
	l.mu.Unlock()
	if !shouldFail {
		return c, nil
	}
	return &writeFailConn{Conn: c}, nil
}

type writeFailConn struct {
	net.Conn
}

func (c *writeFailConn) Write(p []byte) (int, error) {
	return 0, errors.New("injected write failure")
}

func TestUploadPackBudgetConformWriteFailureReleasesAndRetries(t *testing.T) {
	tracePath := filepath.Join(uploadPackTraceOutDir(t), "uploadpack_04_write_failure_releases_budget_and_slot_then_retry.ndjson")
	eng, _, twoRev, rec := newUploadPackConformServer(t, tracePath)

	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	ln := &writeFailAfterBodyListener{Listener: rawLn, failNext: true}
	srv := &http.Server{Handler: eng.HTTPHandler()}
	go func() { _ = srv.Serve(ln) }()
	defer func() { _ = srv.Close() }()

	baseURL := "http://" + ln.Addr().String()
	_, _, _, _ = doTraceUploadPackReq(context.Background(), baseURL, "r1", twoRev)

	stRetry, _, bodyRetry, err := doTraceUploadPackReq(context.Background(), baseURL, "r1", twoRev)
	if err != nil || stRetry != http.StatusOK || !bytes.Contains(bodyRetry, []byte("PACK")) {
		t.Fatalf("r1 retry status=%d err=%v", stRetry, err)
	}

	if err := rec.Close(); err != nil {
		t.Fatalf("close trace: %v", err)
	}
	runUploadPackBudgetConform(t, eng, tracePath, "ReleaseSlot")
	assertUploadPackTraceScenario(t, tracePath, []traceScenarioStep{
		{action: "ReserveUnit", reqID: "r1", check: func(_, cur map[string]any) bool {
			return traceStateMapInt(cur, "held", "r1") == 2
		}},
		{action: "StartStreaming", reqID: "r1"},
		{action: "BeginCloseWriteFail", reqID: "r1", check: func(_, cur map[string]any) bool {
			return traceStateMapInt(cur, "held", "r1") == 2
		}},
		{action: "ReleaseBudget", reqID: "r1", check: func(_, cur map[string]any) bool {
			return traceStateMapInt(cur, "held", "r1") == 0
		}},
		{action: "ReleaseSlot", reqID: "r1", check: func(_, cur map[string]any) bool {
			return traceStateMapStr(cur, "phase", "r1") == "FailedWrite"
		}},
		{action: "Retry", reqID: "r1"},
		{action: "AcquireSlot", reqID: "r1"},
		{action: "ReserveUnit", reqID: "r1", check: func(_, cur map[string]any) bool {
			return traceStateMapInt(cur, "held", "r1") == 2
		}},
		{action: "BeginCloseDone", reqID: "r1"},
		{action: "ReleaseBudget", reqID: "r1"},
		{action: "ReleaseSlot", reqID: "r1", check: func(_, cur map[string]any) bool {
			return traceStateMapStr(cur, "phase", "r1") == "Done"
		}},
	}, nil, map[string]string{"r1": "Done", "r2": "Idle", "r3": "Idle"})
}

type deadlineControlListener struct {
	net.Listener
	mu             sync.Mutex
	blockWriteNext bool
	onWriteBlocked chan struct{}
	unblockWrites  chan struct{}
}

func (l *deadlineControlListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	l.mu.Lock()
	block := l.blockWriteNext
	l.blockWriteNext = false
	l.mu.Unlock()
	if !block {
		return c, nil
	}
	return &deadlineBlockingConn{
		Conn:           c,
		onWriteBlocked: l.onWriteBlocked,
		unblockWrites:  l.unblockWrites,
	}, nil
}

type deadlineBlockingConn struct {
	net.Conn
	mu             sync.Mutex
	writeDeadline  time.Time
	onWriteBlocked chan struct{}
	unblockWrites  chan struct{}
	signalOnce     sync.Once
}

func (c *deadlineBlockingConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.writeDeadline = t
	c.mu.Unlock()
	return c.Conn.SetWriteDeadline(t)
}

func (c *deadlineBlockingConn) Write(p []byte) (int, error) {
	if c.onWriteBlocked != nil {
		c.signalOnce.Do(func() { close(c.onWriteBlocked) })
	}
	c.mu.Lock()
	dl := c.writeDeadline
	c.mu.Unlock()
	if dl.IsZero() {
		<-c.unblockWrites
		return 0, os.ErrDeadlineExceeded
	}
	wait := time.Until(dl)
	if wait <= 0 {
		return 0, os.ErrDeadlineExceeded
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-timer.C:
		return 0, os.ErrDeadlineExceeded
	case <-c.unblockWrites:
		return c.Conn.Write(p)
	}
}

func TestUploadPackBudgetConformStalledIODeadlinesRecover(t *testing.T) {
	tracePath := filepath.Join(uploadPackTraceOutDir(t), "uploadpack_05_stalled_io_deadline_releases_and_recovers.ndjson")
	eng, oneRev, twoRev, rec := newUploadPackConformServer(t, tracePath)
	eng.uploadPackReadTimeout = 80 * time.Millisecond
	eng.uploadPackWriteTimeout = 80 * time.Millisecond

	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	writeBlocked := make(chan struct{})
	unblock := make(chan struct{})
	defer close(unblock)
	ln := &deadlineControlListener{
		Listener:       rawLn,
		onWriteBlocked: writeBlocked,
		unblockWrites:  unblock,
	}
	srv := &http.Server{Handler: eng.HTTPHandler(), ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	defer func() { _ = srv.Close() }()

	stalledConn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial stalled read conn: %v", err)
	}
	defer func() { _ = stalledConn.Close() }()
	_, _ = fmt.Fprintf(stalledConn, "POST /git-upload-pack HTTP/1.1\r\nHost: localhost\r\nX-Ark-Trace-Req: r1\r\nContent-Length: 128\r\n\r\n")
	respReadTimeout := make([]byte, 512)
	_ = stalledConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _ := stalledConn.Read(respReadTimeout)
	if !strings.Contains(string(respReadTimeout[:n]), "408") {
		t.Fatalf("expected 408 on stalled read, got %q", string(respReadTimeout[:n]))
	}
	deadline := time.Now().Add(2 * time.Second)
	for len(eng.uploadPackSem) != 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}

	ln.mu.Lock()
	ln.blockWriteNext = true
	ln.mu.Unlock()
	r2Done := make(chan struct{})
	go func() {
		defer close(r2Done)
		_, _, _, _ = doTraceUploadPackReq(context.Background(), "http://"+ln.Addr().String(), "r2", twoRev)
	}()
	waitChanTimeout(t, writeBlocked, "writeBlocked")
	waitChanTimeout(t, r2Done, "r2Done")

	deadline = time.Now().Add(2 * time.Second)
	for len(eng.uploadPackSem) != 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}

	st3, _, body3, err := doTraceUploadPackReq(context.Background(), "http://"+ln.Addr().String(), "r3", oneRev)
	if err != nil || st3 != http.StatusOK || !bytes.Contains(body3, []byte("PACK")) {
		t.Fatalf("r3 after stalled I/O recovery status=%d err=%v", st3, err)
	}

	if err := rec.Close(); err != nil {
		t.Fatalf("close trace: %v", err)
	}
	runUploadPackBudgetConform(t, eng, tracePath, "ReleaseSlot")
	assertUploadPackTraceScenario(t, tracePath, []traceScenarioStep{
		{action: "AcquireSlot", reqID: "r1"},
		{action: "BeginCloseCancel", reqID: "r1", check: func(prev, cur map[string]any) bool {
			return traceStateMapStr(prev, "phase", "r1") == "HoldingSlot" && traceStateMapInt(cur, "held", "r1") == 0
		}},
		{action: "ReleaseSlot", reqID: "r1", check: func(_, cur map[string]any) bool {
			return traceStateMapStr(cur, "phase", "r1") == "Canceled"
		}},
		{action: "AcquireSlot", reqID: "r2"},
		{action: "ReserveUnit", reqID: "r2", check: func(_, cur map[string]any) bool {
			return traceStateMapInt(cur, "held", "r2") == 2
		}},
		{action: "StartStreaming", reqID: "r2"},
		{action: "BeginCloseWriteFail", reqID: "r2", check: func(_, cur map[string]any) bool {
			return traceStateMapInt(cur, "held", "r2") == 2
		}},
		{action: "ReleaseBudget", reqID: "r2", check: func(_, cur map[string]any) bool {
			return traceStateMapInt(cur, "held", "r2") == 0
		}},
		{action: "ReleaseSlot", reqID: "r2", check: func(_, cur map[string]any) bool {
			return traceStateMapStr(cur, "phase", "r2") == "FailedWrite"
		}},
		{action: "AcquireSlot", reqID: "r3"},
		{action: "ReserveUnit", reqID: "r3", check: func(_, cur map[string]any) bool {
			return traceStateMapInt(cur, "held", "r3") == 1
		}},
		{action: "StartStreaming", reqID: "r3"},
		{action: "BeginCloseDone", reqID: "r3"},
		{action: "ReleaseBudget", reqID: "r3"},
		{action: "ReleaseSlot", reqID: "r3", check: func(_, cur map[string]any) bool {
			return traceStateMapStr(cur, "phase", "r3") == "Done"
		}},
	}, nil, map[string]string{"r1": "Canceled", "r2": "FailedWrite", "r3": "Done"})
}

func TestUploadPackBudgetConformNegativeViolationRejected(t *testing.T) {
	tmp := t.TempDir()
	tracePath := filepath.Join(tmp, "uploadpack_invalid.ndjson")
	rec, err := trace.NewFileRecorder(tracePath)
	if err != nil {
		t.Fatalf("NewFileRecorder: %v", err)
	}
	initObs := trace.Observation{
		State: map[string]any{
			"phase":          map[string]string{"r1": "Idle", "r2": "Idle", "r3": "Idle"},
			"outcome":        map[string]string{"r1": "None", "r2": "None", "r3": "None"},
			"hasSlot":        map[string]bool{"r1": false, "r2": false, "r3": false},
			"held":           map[string]int{"r1": 0, "r2": 0, "r3": 0},
			"slotsUsed":      0,
			"budgetUsed":     0,
			"slotRelCount":   map[string]int{"r1": 0, "r2": 0, "r3": 0},
			"budgetRelCount": map[string]int{"r1": 0, "r2": 0, "r3": 0},
		},
	}
	if err := rec.Record(initObs); err != nil {
		t.Fatalf("record init: %v", err)
	}
	badObs := trace.Observation{
		Action: "AcquireSlot",
		Params: []any{"r1"},
		State: map[string]any{
			"phase":          map[string]string{"r1": "Done", "r2": "Idle", "r3": "Idle"},
			"outcome":        map[string]string{"r1": "Done", "r2": "None", "r3": "None"},
			"hasSlot":        map[string]bool{"r1": false, "r2": false, "r3": false},
			"held":           map[string]int{"r1": 1, "r2": 0, "r3": 0},
			"slotsUsed":      0,
			"budgetUsed":     1,
			"slotRelCount":   map[string]int{"r1": 1, "r2": 0, "r3": 0},
			"budgetRelCount": map[string]int{"r1": 0, "r2": 0, "r3": 0},
		},
	}
	if err := rec.Record(badObs); err != nil {
		t.Fatalf("record bad obs: %v", err)
	}
	if err := rec.Close(); err != nil {
		t.Fatalf("close trace: %v", err)
	}

	cmd := exec.Command(
		"everystate", "conform",
		"-config", uploadPackBudgetCfgPath,
		"-trace", tracePath,
		uploadPackBudgetSpecPath,
	)
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("expected everystate conform to fail with exit 20, got nil:\n%s", string(out))
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("expected *exec.ExitError, got %v\n%s", err, string(out))
	}
	if exitErr.ExitCode() != 20 {
		t.Fatalf("expected exit code 20, got %d\n%s", exitErr.ExitCode(), string(out))
	}
}
