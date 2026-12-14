package gitengine

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/filemode"
	"github.com/go-git/go-git/v5/plumbing/format/packfile"
	"github.com/go-git/go-git/v5/plumbing/format/pktline"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/go-git/go-git/v5/plumbing/protocol/packp"
	"github.com/go-git/go-git/v5/plumbing/protocol/packp/capability"
	"github.com/go-git/go-git/v5/plumbing/revlist"
	"github.com/go-git/go-git/v5/plumbing/storer"
)

const maxUploadPackBodyBytes = 16 * 1024 * 1024

type uploadPackParsedReq struct {
	Wants          []plumbing.Hash
	Haves          []plumbing.Hash
	ClientShallows []plumbing.Hash
	Caps           map[string]bool
	Depth          int
	HasDepth       bool
	HasDone        bool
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
	body, err := readUploadPackBody(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	req, err := parseUploadPackRequest(body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	e.mu.RLock()
	for _, wantHash := range req.Wants {
		if _, objErr := e.repo.Storer.EncodedObject(plumbing.AnyObject, wantHash); objErr != nil {
			e.mu.RUnlock()
			http.Error(w, fmt.Sprintf("unknown want object %s", wantHash.String()), http.StatusBadRequest)
			return
		}
	}

	common := make([]plumbing.Hash, 0, len(req.Haves))
	seenHave := make(map[plumbing.Hash]bool, len(req.Haves))
	for _, h := range req.Haves {
		if seenHave[h] {
			continue
		}
		seenHave[h] = true
		if err := e.repo.Storer.HasEncodedObject(h); err == nil {
			common = append(common, h)
		}
	}

	var shallows, unshallows []plumbing.Hash
	var included map[plumbing.Hash]bool
	if req.HasDepth {
		var depthErr error
		included, shallows, unshallows, depthErr = computeShallowBoundaryLocked(e.repo.Storer, req.Wants, req.ClientShallows, req.Depth)
		if depthErr != nil {
			e.mu.RUnlock()
			http.Error(w, depthErr.Error(), http.StatusInternalServerError)
			return
		}
	}

	sendPack := req.HasDone || (len(common) > 0 && req.Caps["multi_ack_detailed"] && req.Caps["no-done"])
	var packBuf bytes.Buffer
	if sendPack {
		var objs []plumbing.Hash
		var objErr error
		if req.HasDepth {
			objs, objErr = collectShallowObjectsLocked(e.repo.Storer, included, req.Wants, common)
		} else {
			objs, objErr = collectFullObjectsLocked(e.repo.Storer, req.Wants, common)
		}
		if objErr != nil {
			e.mu.RUnlock()
			http.Error(w, objErr.Error(), http.StatusInternalServerError)
			return
		}
		enc := packfile.NewEncoder(&packBuf, e.repo.Storer, false)
		if _, encErr := enc.Encode(objs, 10); encErr != nil {
			e.mu.RUnlock()
			http.Error(w, encErr.Error(), http.StatusInternalServerError)
			return
		}
	}
	e.mu.RUnlock()

	var respBuf bytes.Buffer
	pe := pktline.NewEncoder(&respBuf)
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
		_, _ = w.Write(respBuf.Bytes())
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

	if err := writePackPayload(&respBuf, pe, packBuf.Bytes(), req.Caps); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/x-git-upload-pack-result")
	w.Header().Set("Cache-Control", "no-cache")
	_, _ = w.Write(respBuf.Bytes())
}

func readUploadPackBody(r *http.Request) ([]byte, error) {
	var reader io.Reader = io.LimitReader(r.Body, maxUploadPackBodyBytes+1)
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("Content-Encoding")), "gzip") {
		gz, err := gzip.NewReader(io.LimitReader(r.Body, maxUploadPackBodyBytes))
		if err != nil {
			return nil, fmt.Errorf("invalid gzip upload-pack body: %w", err)
		}
		defer gz.Close()
		reader = io.LimitReader(gz, maxUploadPackBodyBytes+1)
	}
	body, err := io.ReadAll(reader)
	if err != nil {
		return nil, err
	}
	if len(body) > maxUploadPackBodyBytes {
		return nil, fmt.Errorf("upload-pack body exceeds %d bytes", maxUploadPackBodyBytes)
	}
	return body, nil
}

func parseUploadPackRequest(body []byte) (*uploadPackParsedReq, error) {
	req := &uploadPackParsedReq{
		Caps: make(map[string]bool),
	}
	scanner := pktline.NewScanner(bytes.NewReader(body))
	wantSeen := make(map[plumbing.Hash]bool)
	for scanner.Scan() {
		line := strings.TrimRight(string(scanner.Bytes()), "\r\n")
		if line == "" {
			continue
		}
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
			req.ClientShallows = append(req.ClientShallows, h)
		case strings.HasPrefix(line, "deepen "):
			nStr := strings.TrimSpace(strings.TrimPrefix(line, "deepen "))
			n, err := strconv.Atoi(nStr)
			if err != nil || n < 0 {
				return nil, fmt.Errorf("invalid deepen value %q", nStr)
			}
			if n > 0 {
				req.Depth = n
				req.HasDepth = true
			}
		case strings.HasPrefix(line, "have "):
			raw := strings.TrimSpace(strings.TrimPrefix(line, "have "))
			h, err := parseStrictHexHash(raw)
			if err != nil {
				return nil, fmt.Errorf("invalid have hash %q: %w", raw, err)
			}
			req.Haves = append(req.Haves, h)
		case line == "done":
			req.HasDone = true
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if len(req.Wants) == 0 {
		return nil, fmt.Errorf("want cannot be empty")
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

func computeShallowBoundaryLocked(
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
		bestLevel[w] = 1
		queue = append(queue, queueItem{hash: w, level: 1})
	}

	for len(queue) > 0 {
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
			if cErr == plumbing.ErrObjectNotFound {
				continue
			}
			return nil, nil, nil, cErr
		}
		included[cur.hash] = true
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

func collectFullObjectsLocked(sto storer.EncodedObjectStorer, wants, common []plumbing.Hash) ([]plumbing.Hash, error) {
	var haveObjs []plumbing.Hash
	if len(common) > 0 {
		var err error
		haveObjs, err = revlist.Objects(sto, common, nil)
		if err != nil {
			return nil, err
		}
	}
	return revlist.Objects(sto, wants, haveObjs)
}

func collectShallowObjectsLocked(
	sto storer.EncodedObjectStorer,
	included map[plumbing.Hash]bool,
	wants, common []plumbing.Hash,
) ([]plumbing.Hash, error) {
	commonSet := make(map[plumbing.Hash]bool, len(common))
	for _, h := range common {
		commonSet[h] = true
	}
	allWantsKnown := len(wants) > 0
	for _, w := range wants {
		if !commonSet[w] {
			allWantsKnown = false
			break
		}
	}
	if allWantsKnown {
		return nil, nil
	}

	seen := make(map[plumbing.Hash]bool)
	var out []plumbing.Hash
	addObj := func(h plumbing.Hash) {
		if !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}

	for commitHash := range included {
		if commonSet[commitHash] {
			continue
		}
		commit, err := object.GetCommit(sto, commitHash)
		if err != nil {
			continue
		}
		addObj(commit.Hash)
		if err := collectTreeObjectsLocked(sto, commit.TreeHash, addObj); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func collectTreeObjectsLocked(sto storer.EncodedObjectStorer, treeHash plumbing.Hash, addObj func(plumbing.Hash)) error {
	tree, err := object.GetTree(sto, treeHash)
	if err != nil {
		return err
	}
	addObj(tree.Hash)
	for _, entry := range tree.Entries {
		if entry.Mode.IsFile() {
			addObj(entry.Hash)
			continue
		}
		if entry.Mode == filemode.Dir {
			if err := collectTreeObjectsLocked(sto, entry.Hash, addObj); err != nil {
				return err
			}
		}
	}
	return nil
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

func writePackPayload(rawBuf *bytes.Buffer, pe *pktline.Encoder, packData []byte, caps map[string]bool) error {
	chunkMax := 0
	switch {
	case caps["side-band-64k"]:
		chunkMax = 65515
	case caps["side-band"]:
		chunkMax = 995
	default:
		_, err := rawBuf.Write(packData)
		return err
	}

	if len(packData) == 0 {
		return pe.Flush()
	}
	for offset := 0; offset < len(packData); offset += chunkMax {
		end := offset + chunkMax
		if end > len(packData) {
			end = len(packData)
		}
		pkt := make([]byte, 1+end-offset)
		pkt[0] = 1
		copy(pkt[1:], packData[offset:end])
		if err := pe.Encode(pkt); err != nil {
			return err
		}
	}
	return pe.Flush()
}

func sortHashes(hashes []plumbing.Hash) {
	sort.Slice(hashes, func(i, j int) bool {
		return hashes[i].String() < hashes[j].String()
	})
}
