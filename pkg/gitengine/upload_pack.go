package gitengine

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/filemode"
	"github.com/go-git/go-git/v5/plumbing/format/packfile"
	"github.com/go-git/go-git/v5/plumbing/format/pktline"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/go-git/go-git/v5/plumbing/protocol/packp"
	"github.com/go-git/go-git/v5/plumbing/protocol/packp/capability"
	"github.com/go-git/go-git/v5/plumbing/storer"
	"github.com/go-git/go-git/v5/storage/memory"
)

const (
	maxConcurrentUploadPack         = 2
	maxUploadPackBodyBytes          = 4 * 1024 * 1024
	maxUploadPackObjects            = 50000
	maxUploadPackUnpackedBytes      = 8 * 1024 * 1024
	maxUploadPackTotalSnapshotBytes = 12 * 1024 * 1024
	maxUploadPackPktLineLen         = 65520
)

var (
	errUploadPackTooLarge  = errors.New("upload-pack body exceeds limit")
	errUploadPackBusy      = errors.New("upload-pack concurrency limit reached")
	errUploadPackCanceled  = errors.New("upload-pack request canceled")
	errUploadPackMemBudget = errors.New("upload-pack memory budget exceeded")
)

type uploadPackParsedReq struct {
	Wants          []plumbing.Hash
	Haves          []plumbing.Hash
	ClientShallows []plumbing.Hash
	Caps           map[string]bool
	Depth          int
	HasDepth       bool
	HasDone        bool
}

func (e *Engine) acquireUploadPackSlot(ctx context.Context) (func(), error) {
	if e.uploadPackSem == nil {
		return func() {}, nil
	}
	wait := e.uploadPackWaitTimeout
	if wait <= 0 {
		wait = 5 * time.Second
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case e.uploadPackSem <- struct{}{}:
		return func() { <-e.uploadPackSem }, nil
	case <-ctx.Done():
		return nil, errUploadPackCanceled
	case <-timer.C:
		return nil, errUploadPackBusy
	}
}

func (e *Engine) uploadPackSnapshotLimit() int64 {
	if e != nil && e.uploadPackMemBudget > 0 {
		return e.uploadPackMemBudget
	}
	return maxUploadPackTotalSnapshotBytes
}

func (e *Engine) reserveUploadPackSnapshotBytes(delta int64) error {
	if e == nil || delta <= 0 {
		return nil
	}
	limit := e.uploadPackSnapshotLimit()
	e.uploadPackMemMu.Lock()
	defer e.uploadPackMemMu.Unlock()
	if e.uploadPackSnapshotUsed+delta > limit {
		return fmt.Errorf("%w: %d/%d bytes", errUploadPackMemBudget, e.uploadPackSnapshotUsed+delta, limit)
	}
	e.uploadPackSnapshotUsed += delta
	return nil
}

func (e *Engine) releaseUploadPackSnapshotBytes(delta int64) {
	if e == nil || delta <= 0 {
		return
	}
	e.uploadPackMemMu.Lock()
	e.uploadPackSnapshotUsed -= delta
	if e.uploadPackSnapshotUsed < 0 {
		e.uploadPackSnapshotUsed = 0
	}
	e.uploadPackMemMu.Unlock()
}

func (e *Engine) handleUploadPackInfoRefs(w http.ResponseWriter) {
	e.mu.RLock()
	adv, err := buildAdvRefsLocked(e.repo.Storer)
	var out bytes.Buffer
	if err == nil {
		err = adv.Encode(&out)
	}
	e.mu.RUnlock()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/x-git-upload-pack-advertisement")
	w.Header().Set("Cache-Control", "no-cache")
	_, _ = w.Write(out.Bytes())
}

func buildAdvRefsLocked(sto storer.EncodedObjectStorer) (*packp.AdvRefs, error) {
	refSto, ok := sto.(storer.ReferenceStorer)
	if !ok {
		return nil, fmt.Errorf("repository storer does not expose references")
	}
	adv := packp.NewAdvRefs()
	adv.Prefix = [][]byte{[]byte("# service=git-upload-pack"), pktline.Flush}
	for _, capName := range []capability.Capability{
		capability.OFSDelta,
		capability.Shallow,
		capability.NoProgress,
		capability.Sideband64k,
		capability.Sideband,
		capability.IncludeTag,
		capability.MultiACKDetailed,
		capability.MultiACK,
		capability.NoDone,
	} {
		if err := adv.Capabilities.Set(capName); err != nil {
			return nil, err
		}
	}
	if err := adv.Capabilities.Set(capability.Agent, "ark-control-plane"); err != nil {
		return nil, err
	}

	if headRef, err := refSto.Reference(plumbing.HEAD); err == nil {
		if headRef.Type() == plumbing.SymbolicReference {
			_ = adv.Capabilities.Set(capability.SymRef, "HEAD:"+headRef.Target().String())
			if resolved, rErr := storer.ResolveReference(refSto, headRef.Target()); rErr == nil && resolved.Type() == plumbing.HashReference {
				h := resolved.Hash()
				adv.Head = &h
			}
		} else if headRef.Type() == plumbing.HashReference {
			h := headRef.Hash()
			adv.Head = &h
		}
	}

	iter, err := refSto.IterReferences()
	if err != nil {
		return nil, err
	}
	err = iter.ForEach(func(ref *plumbing.Reference) error {
		if ref.Type() == plumbing.HashReference {
			adv.References[ref.Name().String()] = ref.Hash()
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return adv, nil
}

func (e *Engine) handleUploadPack(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	release, err := e.acquireUploadPackSlot(ctx)
	if err != nil {
		if errors.Is(err, errUploadPackCanceled) {
			return
		}
		w.Header().Set("Retry-After", "1")
		http.Error(w, err.Error(), http.StatusServiceUnavailable)
		return
	}
	defer release()

	body, err := readUploadPackBody(r)
	if err != nil {
		if errors.Is(err, errUploadPackTooLarge) {
			http.Error(w, err.Error(), http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	req, err := parseUploadPackRequest(body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	e.mu.RLock()
	locked := true
	unlock := func() {
		if locked {
			locked = false
			e.mu.RUnlock()
		}
	}
	defer unlock()

	if ctxErr := ctx.Err(); ctxErr != nil {
		return
	}

	wantCommits := make([]plumbing.Hash, 0, len(req.Wants))
	wantTags := make([]plumbing.Hash, 0)
	seenWantCommit := make(map[plumbing.Hash]bool, len(req.Wants))
	for _, wantHash := range req.Wants {
		commitHash, tagHash, wErr := resolveWantTargetLocked(e.repo.Storer, wantHash)
		if wErr != nil {
			unlock()
			http.Error(w, fmt.Sprintf("unknown want object %s", wantHash.String()), http.StatusBadRequest)
			return
		}
		if !seenWantCommit[commitHash] {
			seenWantCommit[commitHash] = true
			wantCommits = append(wantCommits, commitHash)
		}
		if tagHash != nil {
			wantTags = append(wantTags, *tagHash)
		}
	}

	common := make([]plumbing.Hash, 0, len(req.Haves))
	seenHave := make(map[plumbing.Hash]bool, len(req.Haves))
	for _, h := range req.Haves {
		if seenHave[h] {
			continue
		}
		seenHave[h] = true
		if _, err := object.GetCommit(e.repo.Storer, h); err == nil {
			common = append(common, h)
		}
	}

	var shallows, unshallows []plumbing.Hash
	var included map[plumbing.Hash]bool
	if req.HasDepth {
		var depthErr error
		included, shallows, unshallows, depthErr = computeShallowBoundaryLocked(ctx, e.repo.Storer, wantCommits, req.ClientShallows, req.Depth)
		if depthErr != nil {
			unlock()
			if errors.Is(depthErr, context.Canceled) || errors.Is(depthErr, context.DeadlineExceeded) {
				return
			}
			http.Error(w, depthErr.Error(), http.StatusInternalServerError)
			return
		}
	}

	sendPack := req.HasDone || (len(common) > 0 && req.Caps["multi_ack_detailed"] && req.Caps["no-done"])
	var objs []plumbing.Hash
	var snap *memory.Storage
	var releaseSnap func()
	if sendPack {
		haveCommits, haveObjs, haveErr := collectClientHaveObjectsLocked(ctx, e.repo.Storer, common, req.ClientShallows)
		if haveErr != nil {
			unlock()
			if errors.Is(haveErr, context.Canceled) || errors.Is(haveErr, context.DeadlineExceeded) {
				return
			}
			http.Error(w, haveErr.Error(), http.StatusInternalServerError)
			return
		}
		var objErr error
		if req.HasDepth {
			objs, objErr = collectShallowObjectsLocked(ctx, e.repo.Storer, included, wantTags, haveCommits, haveObjs)
		} else {
			objs, objErr = collectFullObjectsLocked(ctx, e.repo.Storer, wantCommits, wantTags, haveCommits, haveObjs)
		}
		if objErr != nil {
			unlock()
			if errors.Is(objErr, context.Canceled) || errors.Is(objErr, context.DeadlineExceeded) {
				return
			}
			http.Error(w, objErr.Error(), http.StatusInternalServerError)
			return
		}
		var snapErr error
		snap, releaseSnap, snapErr = e.snapshotObjectsLocked(ctx, e.repo.Storer, objs)
		if snapErr != nil {
			unlock()
			if errors.Is(snapErr, context.Canceled) || errors.Is(snapErr, context.DeadlineExceeded) {
				return
			}
			if errors.Is(snapErr, errUploadPackMemBudget) {
				w.Header().Set("Retry-After", "1")
				http.Error(w, snapErr.Error(), http.StatusServiceUnavailable)
				return
			}
			http.Error(w, snapErr.Error(), http.StatusInternalServerError)
			return
		}
		defer releaseSnap()
	}
	unlock()

	if ctxErr := ctx.Err(); ctxErr != nil {
		return
	}

	var hdrBuf bytes.Buffer
	pe := pktline.NewEncoder(&hdrBuf)
	if req.HasDepth {
		if err := encodeShallowUpdate(pe, shallows, unshallows); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	}

	if !sendPack {
		if !req.HasDepth || len(req.Haves) > 0 {
			switch {
			case len(common) > 0 && req.Caps["multi_ack_detailed"]:
				for _, h := range common {
					_ = pe.Encodef("ACK %s common\n", h.String())
				}
				_ = pe.Encodef("ACK %s ready\n", common[len(common)-1].String())
				_ = pe.EncodeString("NAK\n")
			case len(common) > 0 && req.Caps["multi_ack"]:
				for _, h := range common {
					_ = pe.Encodef("ACK %s continue\n", h.String())
				}
				_ = pe.EncodeString("NAK\n")
			default:
				_ = pe.EncodeString("NAK\n")
			}
		}
		w.Header().Set("Content-Type", "application/x-git-upload-pack-result")
		w.Header().Set("Cache-Control", "no-cache")
		_, _ = w.Write(hdrBuf.Bytes())
		return
	}

	if len(common) > 0 {
		if req.Caps["multi_ack_detailed"] {
			for _, h := range common {
				_ = pe.Encodef("ACK %s common\n", h.String())
			}
			if !req.HasDone && req.Caps["no-done"] {
				_ = pe.Encodef("ACK %s ready\n", common[len(common)-1].String())
			}
		}
		_ = pe.Encodef("ACK %s\n", common[len(common)-1].String())
	} else {
		_ = pe.EncodeString("NAK\n")
	}

	w.Header().Set("Content-Type", "application/x-git-upload-pack-result")
	w.Header().Set("Cache-Control", "no-cache")
	if _, err := w.Write(hdrBuf.Bytes()); err != nil {
		return
	}

	sw := newSidebandStreamWriter(ctx, w, req.Caps)
	enc := packfile.NewEncoder(sw, snap, false)
	if _, err := enc.Encode(objs, 10); err != nil {
		return
	}
	_ = sw.Close()
}

func readUploadPackBody(r *http.Request) ([]byte, error) {
	ce := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Encoding")))
	if ce != "" && ce != "gzip" {
		return nil, fmt.Errorf("unsupported Content-Encoding %q", ce)
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxUploadPackBodyBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read upload-pack body: %w", err)
	}
	if len(raw) > maxUploadPackBodyBytes {
		return nil, errUploadPackTooLarge
	}
	if ce == "gzip" {
		gz, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil, fmt.Errorf("invalid gzip upload-pack body: %w", err)
		}
		defer func() { _ = gz.Close() }()
		dec, err := io.ReadAll(io.LimitReader(gz, maxUploadPackBodyBytes+1))
		if err != nil {
			return nil, fmt.Errorf("corrupt gzip upload-pack body: %w", err)
		}
		if len(dec) > maxUploadPackBodyBytes {
			return nil, errUploadPackTooLarge
		}
		return dec, nil
	}
	return raw, nil
}

func parsePktHex4(b []byte) (int, bool) {
	if len(b) < 4 {
		return 0, false
	}
	v := 0
	for i := 0; i < 4; i++ {
		c := b[i]
		v <<= 4
		switch {
		case c >= '0' && c <= '9':
			v |= int(c - '0')
		case c >= 'a' && c <= 'f':
			v |= int(c-'a') + 10
		case c >= 'A' && c <= 'F':
			v |= int(c-'A') + 10
		default:
			return 0, false
		}
	}
	return v, true
}

func parseUploadPackRequest(body []byte) (*uploadPackParsedReq, error) {
	req := &uploadPackParsedReq{
		Caps: make(map[string]bool),
	}
	wantSeen := make(map[plumbing.Hash]bool)
	shallowSeen := make(map[plumbing.Hash]bool)
	phase := 0
	sawPhase1Flush := false
	offset := 0

	for offset < len(body) {
		if offset+4 > len(body) {
			return nil, fmt.Errorf("truncated pkt-line header")
		}
		pktLen, ok := parsePktHex4(body[offset : offset+4])
		if !ok {
			return nil, fmt.Errorf("invalid pkt-line header")
		}
		offset += 4
		if pktLen == 0 {
			if phase == 0 {
				if len(req.Wants) == 0 {
					return nil, fmt.Errorf("want cannot be empty")
				}
				phase = 1
			} else {
				sawPhase1Flush = true
			}
			continue
		}
		if pktLen < 4 || pktLen > maxUploadPackPktLineLen {
			return nil, fmt.Errorf("invalid pkt-line length %d", pktLen)
		}
		payloadLen := pktLen - 4
		if offset+payloadLen > len(body) {
			return nil, fmt.Errorf("truncated pkt-line payload")
		}
		rawLine := string(body[offset : offset+payloadLen])
		offset += payloadLen
		line := strings.TrimRight(rawLine, "\r\n")
		if line == "" {
			return nil, fmt.Errorf("empty pkt-line command")
		}
		if req.HasDone {
			return nil, fmt.Errorf("unexpected command after done")
		}

		switch phase {
		case 0:
			switch {
			case strings.HasPrefix(line, "want "):
				fields := strings.Fields(strings.TrimPrefix(line, "want "))
				if len(fields) == 0 {
					return nil, fmt.Errorf("missing want hash")
				}
				h, err := parseStrictHexHash(fields[0])
				if err != nil {
					return nil, fmt.Errorf("invalid want hash %q: %w", fields[0], err)
				}
				if !wantSeen[h] {
					wantSeen[h] = true
					req.Wants = append(req.Wants, h)
				}
				for _, c := range fields[1:] {
					key, _, _ := strings.Cut(c, "=")
					req.Caps[key] = true
					req.Caps[c] = true
				}
			case strings.HasPrefix(line, "shallow "):
				raw := strings.TrimSpace(strings.TrimPrefix(line, "shallow "))
				h, err := parseStrictHexHash(raw)
				if err != nil {
					return nil, fmt.Errorf("invalid shallow hash %q: %w", raw, err)
				}
				if !shallowSeen[h] {
					shallowSeen[h] = true
					req.ClientShallows = append(req.ClientShallows, h)
				}
			case strings.HasPrefix(line, "deepen "):
				if req.HasDepth {
					return nil, fmt.Errorf("duplicate deepen command")
				}
				nStr := strings.TrimSpace(strings.TrimPrefix(line, "deepen "))
				n, err := strconv.Atoi(nStr)
				if err != nil || n <= 0 {
					return nil, fmt.Errorf("invalid deepen value %q", nStr)
				}
				req.Depth = n
				req.HasDepth = true
			default:
				return nil, fmt.Errorf("unexpected command %q in want section", line)
			}
		case 1:
			switch {
			case strings.HasPrefix(line, "have "):
				raw := strings.TrimSpace(strings.TrimPrefix(line, "have "))
				h, err := parseStrictHexHash(raw)
				if err != nil {
					return nil, fmt.Errorf("invalid have hash %q: %w", raw, err)
				}
				req.Haves = append(req.Haves, h)
			case line == "done":
				req.HasDone = true
			default:
				return nil, fmt.Errorf("unexpected command %q in negotiation section", line)
			}
		}
	}

	if len(req.Wants) == 0 {
		return nil, fmt.Errorf("want cannot be empty")
	}
	if phase == 0 {
		return nil, fmt.Errorf("missing flush packet after want section")
	}
	if len(req.Haves) > 0 && !req.HasDone && !sawPhase1Flush {
		return nil, fmt.Errorf("missing flush or done after have section")
	}
	return req, nil
}

func parseStrictHexHash(raw string) (plumbing.Hash, error) {
	if len(raw) != 40 {
		return plumbing.ZeroHash, fmt.Errorf("expected 40 hex chars, got %d", len(raw))
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
		if !isHex {
			return plumbing.ZeroHash, fmt.Errorf("non-hex char %q", c)
		}
	}
	return plumbing.NewHash(strings.ToLower(raw)), nil
}

func resolveWantTargetLocked(sto storer.EncodedObjectStorer, h plumbing.Hash) (plumbing.Hash, *plumbing.Hash, error) {
	cur := h
	var firstTag *plumbing.Hash
	for hop := 0; hop < 8; hop++ {
		obj, err := sto.EncodedObject(plumbing.AnyObject, cur)
		if err != nil {
			return plumbing.ZeroHash, nil, err
		}
		switch obj.Type() {
		case plumbing.CommitObject:
			return cur, firstTag, nil
		case plumbing.TagObject:
			tag, err := object.GetTag(sto, cur)
			if err != nil {
				return plumbing.ZeroHash, nil, err
			}
			if firstTag == nil {
				cp := cur
				firstTag = &cp
			}
			cur = tag.Target
		default:
			return plumbing.ZeroHash, nil, fmt.Errorf("want %s is %s, not commit or tag", cur.String(), obj.Type().String())
		}
	}
	return plumbing.ZeroHash, nil, fmt.Errorf("tag peel depth exceeded for %s", h.String())
}

func computeShallowBoundaryLocked(
	ctx context.Context,
	sto storer.EncodedObjectStorer,
	wants, clientShallows []plumbing.Hash,
	depth int,
) (included map[plumbing.Hash]bool, shallows []plumbing.Hash, unshallows []plumbing.Hash, err error) {
	included = make(map[plumbing.Hash]bool)
	shallowSet := make(map[plumbing.Hash]bool)

	type queueItem struct {
		hash  plumbing.Hash
		level int
	}
	bestLevel := make(map[plumbing.Hash]int)
	var queue []queueItem
	for _, w := range wants {
		if _, seen := bestLevel[w]; !seen {
			bestLevel[w] = 1
			queue = append(queue, queueItem{hash: w, level: 1})
		}
	}

	for len(queue) > 0 {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, nil, nil, ctxErr
		}
		cur := queue[0]
		queue = queue[1:]
		if cur.level > depth {
			continue
		}
		if prev, seen := bestLevel[cur.hash]; seen && cur.level > prev {
			continue
		}
		commit, cErr := object.GetCommit(sto, cur.hash)
		if cErr != nil {
			return nil, nil, nil, fmt.Errorf("read commit %s: %w", cur.hash.String(), cErr)
		}
		included[cur.hash] = true
		if len(included) > maxUploadPackObjects {
			return nil, nil, nil, fmt.Errorf("shallow commit graph exceeds %d objects", maxUploadPackObjects)
		}
		if cur.level == depth {
			shallowSet[cur.hash] = true
			continue
		}
		delete(shallowSet, cur.hash)
		for _, p := range commit.ParentHashes {
			nextLevel := cur.level + 1
			if prev, seen := bestLevel[p]; !seen || nextLevel < prev {
				bestLevel[p] = nextLevel
				queue = append(queue, queueItem{hash: p, level: nextLevel})
			}
		}
	}

	for h := range shallowSet {
		shallows = append(shallows, h)
	}
	sortHashes(shallows)

	unshallowSeen := make(map[plumbing.Hash]bool)
	for _, cs := range clientShallows {
		if included[cs] && !shallowSet[cs] && !unshallowSeen[cs] {
			unshallowSeen[cs] = true
			unshallows = append(unshallows, cs)
		}
	}
	sortHashes(unshallows)
	return included, shallows, unshallows, nil
}

func collectClientHaveObjectsLocked(
	ctx context.Context,
	sto storer.EncodedObjectStorer,
	common, clientShallows []plumbing.Hash,
) (map[plumbing.Hash]bool, map[plumbing.Hash]bool, error) {
	haveCommits := make(map[plumbing.Hash]bool)
	haveObjs := make(map[plumbing.Hash]bool)
	if len(common) == 0 {
		return haveCommits, haveObjs, nil
	}

	shallowSet := make(map[plumbing.Hash]bool, len(clientShallows))
	for _, h := range clientShallows {
		shallowSet[h] = true
	}

	queue := append([]plumbing.Hash(nil), common...)
	var unusedOut []plumbing.Hash
	for len(queue) > 0 {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, nil, ctxErr
		}
		ch := queue[0]
		queue = queue[1:]
		if haveCommits[ch] {
			continue
		}
		commit, err := object.GetCommit(sto, ch)
		if err != nil {
			return nil, nil, fmt.Errorf("read have commit %s: %w", ch.String(), err)
		}
		haveCommits[ch] = true
		haveObjs[ch] = true
		if len(haveObjs) > maxUploadPackObjects {
			return nil, nil, fmt.Errorf("have object graph exceeds %d objects", maxUploadPackObjects)
		}
		if err := collectTreeObjectsLocked(ctx, sto, commit.TreeHash, nil, haveObjs, &unusedOut); err != nil {
			return nil, nil, err
		}
		if shallowSet[ch] {
			continue
		}
		for _, p := range commit.ParentHashes {
			if !haveCommits[p] {
				queue = append(queue, p)
			}
		}
	}
	return haveCommits, haveObjs, nil
}

func collectFullObjectsLocked(
	ctx context.Context,
	sto storer.EncodedObjectStorer,
	wantCommits, wantTags []plumbing.Hash,
	haveCommits, haveObjs map[plumbing.Hash]bool,
) ([]plumbing.Hash, error) {
	seen := make(map[plumbing.Hash]bool)
	visitedCommits := make(map[plumbing.Hash]bool)
	var out []plumbing.Hash
	addObj := func(h plumbing.Hash) error {
		if (haveObjs != nil && haveObjs[h]) || seen[h] {
			return nil
		}
		if len(out)+1 > maxUploadPackObjects {
			return fmt.Errorf("upload-pack object count exceeds %d", maxUploadPackObjects)
		}
		seen[h] = true
		out = append(out, h)
		return nil
	}

	for _, th := range wantTags {
		if err := addObj(th); err != nil {
			return nil, err
		}
	}

	queue := append([]plumbing.Hash(nil), wantCommits...)
	for len(queue) > 0 {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		ch := queue[0]
		queue = queue[1:]
		if visitedCommits[ch] || haveCommits[ch] {
			continue
		}
		visitedCommits[ch] = true
		commit, err := object.GetCommit(sto, ch)
		if err != nil {
			return nil, fmt.Errorf("read want commit %s: %w", ch.String(), err)
		}
		if err := addObj(commit.Hash); err != nil {
			return nil, err
		}
		if err := collectTreeObjectsLocked(ctx, sto, commit.TreeHash, haveObjs, seen, &out); err != nil {
			return nil, err
		}
		for _, p := range commit.ParentHashes {
			if !visitedCommits[p] && !haveCommits[p] {
				queue = append(queue, p)
			}
		}
	}
	return out, nil
}

func collectShallowObjectsLocked(
	ctx context.Context,
	sto storer.EncodedObjectStorer,
	included map[plumbing.Hash]bool,
	wantTags []plumbing.Hash,
	haveCommits, haveObjs map[plumbing.Hash]bool,
) ([]plumbing.Hash, error) {
	seen := make(map[plumbing.Hash]bool)
	var out []plumbing.Hash
	addObj := func(h plumbing.Hash) error {
		if (haveObjs != nil && haveObjs[h]) || seen[h] {
			return nil
		}
		if len(out)+1 > maxUploadPackObjects {
			return fmt.Errorf("upload-pack object count exceeds %d", maxUploadPackObjects)
		}
		seen[h] = true
		out = append(out, h)
		return nil
	}

	for _, th := range wantTags {
		if err := addObj(th); err != nil {
			return nil, err
		}
	}

	commitList := make([]plumbing.Hash, 0, len(included))
	for commitHash := range included {
		commitList = append(commitList, commitHash)
	}
	sortHashes(commitList)

	for _, commitHash := range commitList {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		if haveCommits[commitHash] {
			continue
		}
		commit, err := object.GetCommit(sto, commitHash)
		if err != nil {
			return nil, fmt.Errorf("read shallow commit %s: %w", commitHash.String(), err)
		}
		if err := addObj(commit.Hash); err != nil {
			return nil, err
		}
		if err := collectTreeObjectsLocked(ctx, sto, commit.TreeHash, haveObjs, seen, &out); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func collectTreeObjectsLocked(
	ctx context.Context,
	sto storer.EncodedObjectStorer,
	treeHash plumbing.Hash,
	skipSet, seen map[plumbing.Hash]bool,
	out *[]plumbing.Hash,
) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	if (skipSet != nil && skipSet[treeHash]) || seen[treeHash] {
		return nil
	}
	tree, err := object.GetTree(sto, treeHash)
	if err != nil {
		return fmt.Errorf("read tree %s: %w", treeHash.String(), err)
	}
	if len(seen)+1 > maxUploadPackObjects {
		return fmt.Errorf("upload-pack object count exceeds %d", maxUploadPackObjects)
	}
	seen[tree.Hash] = true
	if out != nil {
		*out = append(*out, tree.Hash)
	}
	for _, entry := range tree.Entries {
		if entry.Mode == filemode.Dir {
			if err := collectTreeObjectsLocked(ctx, sto, entry.Hash, skipSet, seen, out); err != nil {
				return err
			}
			continue
		}
		if entry.Mode == filemode.Submodule {
			continue
		}
		if (skipSet != nil && skipSet[entry.Hash]) || seen[entry.Hash] {
			continue
		}
		if len(seen)+1 > maxUploadPackObjects {
			return fmt.Errorf("upload-pack object count exceeds %d", maxUploadPackObjects)
		}
		seen[entry.Hash] = true
		if out != nil {
			*out = append(*out, entry.Hash)
		}
	}
	return nil
}

func (e *Engine) snapshotObjectsLocked(ctx context.Context, src storer.EncodedObjectStorer, objs []plumbing.Hash) (*memory.Storage, func(), error) {
	snap := memory.NewStorage()
	var totalBytes int64
	var reserved int64
	release := func() {
		if reserved > 0 {
			e.releaseUploadPackSnapshotBytes(reserved)
			reserved = 0
		}
	}
	for _, h := range objs {
		if ctxErr := ctx.Err(); ctxErr != nil {
			release()
			return nil, nil, ctxErr
		}
		obj, err := src.EncodedObject(plumbing.AnyObject, h)
		if err != nil {
			release()
			return nil, nil, err
		}
		sz := obj.Size()
		if sz < 0 {
			sz = 0
		}
		totalBytes += sz
		if totalBytes > maxUploadPackUnpackedBytes {
			release()
			return nil, nil, fmt.Errorf("upload-pack unpacked object size exceeds %d bytes", maxUploadPackUnpackedBytes)
		}
		if err := e.reserveUploadPackSnapshotBytes(sz); err != nil {
			release()
			return nil, nil, err
		}
		reserved += sz
		dstObj := snap.NewEncodedObject()
		dstObj.SetType(obj.Type())
		dstObj.SetSize(obj.Size())
		rc, err := obj.Reader()
		if err != nil {
			release()
			return nil, nil, err
		}
		wc, err := dstObj.Writer()
		if err != nil {
			_ = rc.Close()
			release()
			return nil, nil, err
		}
		_, cpErr := io.Copy(wc, rc)
		closeW := wc.Close()
		closeR := rc.Close()
		if cpErr != nil {
			release()
			return nil, nil, cpErr
		}
		if closeW != nil {
			release()
			return nil, nil, closeW
		}
		if closeR != nil {
			release()
			return nil, nil, closeR
		}
		if _, err := snap.SetEncodedObject(dstObj); err != nil {
			release()
			return nil, nil, err
		}
	}
	return snap, release, nil
}

func encodeShallowUpdate(pe *pktline.Encoder, shallows, unshallows []plumbing.Hash) error {
	for _, h := range shallows {
		if err := pe.Encodef("shallow %s\n", h.String()); err != nil {
			return err
		}
	}
	for _, h := range unshallows {
		if err := pe.Encodef("unshallow %s\n", h.String()); err != nil {
			return err
		}
	}
	return pe.Flush()
}

type sidebandStreamWriter struct {
	ctx context.Context
	w   io.Writer
	pe  *pktline.Encoder
	buf []byte
	n   int
	raw bool
}

func newSidebandStreamWriter(ctx context.Context, w io.Writer, caps map[string]bool) *sidebandStreamWriter {
	chunkMax := 0
	switch {
	case caps["side-band-64k"]:
		chunkMax = 65515
	case caps["side-band"]:
		chunkMax = 995
	default:
		return &sidebandStreamWriter{ctx: ctx, w: w, raw: true}
	}
	buf := make([]byte, 1+chunkMax)
	buf[0] = 1
	return &sidebandStreamWriter{
		ctx: ctx,
		w:   w,
		pe:  pktline.NewEncoder(w),
		buf: buf,
		n:   1,
	}
}

func (s *sidebandStreamWriter) Write(p []byte) (int, error) {
	if err := s.ctx.Err(); err != nil {
		return 0, err
	}
	if s.raw {
		return s.w.Write(p)
	}
	written := 0
	for len(p) > 0 {
		if err := s.ctx.Err(); err != nil {
			return written, err
		}
		k := copy(s.buf[s.n:], p)
		s.n += k
		written += k
		p = p[k:]
		if s.n == len(s.buf) {
			if err := s.pe.Encode(s.buf[:s.n]); err != nil {
				return written, err
			}
			s.n = 1
		}
	}
	return written, nil
}

func (s *sidebandStreamWriter) Close() error {
	if s.raw {
		return nil
	}
	if err := s.ctx.Err(); err != nil {
		return err
	}
	if s.n > 1 {
		if err := s.pe.Encode(s.buf[:s.n]); err != nil {
			return err
		}
		s.n = 1
	}
	return s.pe.Flush()
}

func sortHashes(hashes []plumbing.Hash) {
	sort.Slice(hashes, func(i, j int) bool {
		return hashes[i].String() < hashes[j].String()
	})
}
