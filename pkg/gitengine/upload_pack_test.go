package gitengine

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ark-cloud-os/ark-control-plane/pkg/adapters"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"github.com/go-git/go-billy/v5/memfs"
	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/filemode"
	"github.com/go-git/go-git/v5/plumbing/format/pktline"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/go-git/go-git/v5/storage/memory"
)

func seedUploadPackEngine(t *testing.T) (*Engine, string, string) {
	t.Helper()
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "state.git")
	eng, err := OpenBare(dir, NewMutexLease())
	if err != nil {
		t.Fatalf("OpenBare: %v", err)
	}
	_, rev1, err := eng.CommitBundle(
		ctx, "system@ark", "127.0.0.1", "ark-system",
		"Initialize blank cluster repository",
		arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "",
		nil, nil,
		[]BundleOp{
			{Path: "tenants/.gitkeep", Content: []byte("")},
			{Path: "core/system-release.yaml", Content: []byte("apiVersion: ark.cloudos.io/v1\nkind: SystemRelease\nmetadata:\n  name: ark-cluster-release\n  namespace: ark-system\nspec:\n  version: v0.3.1\n")},
		},
	)
	if err != nil {
		t.Fatalf("seed commit 1: %v", err)
	}
	return eng, rev1.GetId(), "core/system-release.yaml"
}

func commitNamedVPC(t *testing.T, eng *Engine, name string) (string, string) {
	t.Helper()
	vpcPath, _ := adapters.ManifestPath("tenant-a", arkv1.ResourceKind_RESOURCE_KIND_VPC, name)
	vpcYAML, _ := adapters.BuildVpcYAML("tenant-a", name, map[string]any{
		"id": name, "cidr_block": "10.30.0.0/16", "router_name": "router-" + name, "vni": 1002, "mtu": 1450,
	})
	_, rev, err := eng.CommitBundle(
		context.Background(), "admin@ark", "127.0.0.1", "tenant-a",
		"Create "+name,
		arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "",
		nil, nil,
		[]BundleOp{{Path: vpcPath, Content: vpcYAML}},
	)
	if err != nil {
		t.Fatalf("commit %s: %v", name, err)
	}
	return rev.GetId(), vpcPath
}

func TestUploadPackGoGitShallowCloneAndFetch(t *testing.T) {
	eng, rev1, releasePath := seedUploadPackEngine(t)
	ts := httptest.NewServer(eng.HTTPHandler())
	defer ts.Close()

	wt := memfs.New()
	repo, err := git.CloneContext(context.Background(), memory.NewStorage(), wt, &git.CloneOptions{
		URL:           ts.URL,
		ReferenceName: plumbing.NewBranchReferenceName("main"),
		SingleBranch:  true,
		Depth:         1,
	})
	if err != nil {
		t.Fatalf("go-git shallow clone: %v", err)
	}
	head, err := repo.Head()
	if err != nil || head.Hash().String() != rev1 {
		t.Fatalf("head = %v (%v), want %s", head, err, rev1)
	}
	f, err := wt.Open(releasePath)
	if err != nil {
		t.Fatalf("open %s: %v", releasePath, err)
	}
	raw, _ := io.ReadAll(f)
	_ = f.Close()
	if !strings.Contains(string(raw), "v0.3.1") {
		t.Fatalf("unexpected release file: %s", string(raw))
	}

	rev2, vpcPath := commitNamedVPC(t, eng, "vpc-a")
	if err := repo.FetchContext(context.Background(), &git.FetchOptions{
		Depth: 1,
		Force: true,
	}); err != nil {
		t.Fatalf("go-git shallow fetch: %v", err)
	}
	remoteRef, err := repo.Reference(plumbing.NewRemoteReferenceName("origin", "main"), true)
	if err != nil || remoteRef.Hash().String() != rev2 {
		t.Fatalf("remote origin/main = %v (%v), want %s", remoteRef, err, rev2)
	}
	wtree, err := repo.Worktree()
	if err != nil {
		t.Fatalf("Worktree: %v", err)
	}
	if err := wtree.Reset(&git.ResetOptions{
		Commit: remoteRef.Hash(),
		Mode:   git.HardReset,
	}); err != nil {
		t.Fatalf("go-git shallow reset: %v", err)
	}
	head2, err := repo.Head()
	if err != nil || head2.Hash().String() != rev2 {
		t.Fatalf("head after fetch/reset = %v (%v), want %s", head2, err, rev2)
	}
	if _, err := wt.Open(vpcPath); err != nil {
		t.Fatalf("expected %s in shallow worktree: %v", vpcPath, err)
	}
}

func TestUploadPackRealGitCLICloneAndFetch(t *testing.T) {
	gitBin, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git binary unavailable")
	}

	eng, rev1, _ := seedUploadPackEngine(t)
	ts := httptest.NewServer(eng.HTTPHandler())
	defer ts.Close()

	shallowDir := filepath.Join(t.TempDir(), "shallow")
	out, err := exec.Command(gitBin, "clone", "--depth=1", "--branch", "main", ts.URL, shallowDir).CombinedOutput()
	if err != nil {
		t.Fatalf("git clone --depth=1 failed: %v\n%s", err, string(out))
	}
	gotRev1, err := exec.Command(gitBin, "-C", shallowDir, "rev-parse", "HEAD").CombinedOutput()
	if err != nil {
		t.Fatalf("git rev-parse HEAD failed: %v\n%s", err, string(gotRev1))
	}
	if strings.TrimSpace(string(gotRev1)) != rev1 {
		t.Fatalf("shallow HEAD = %s, want %s", strings.TrimSpace(string(gotRev1)), rev1)
	}

	fullDir := filepath.Join(t.TempDir(), "full")
	out, err = exec.Command(gitBin, "clone", ts.URL, fullDir).CombinedOutput()
	if err != nil {
		t.Fatalf("git clone failed: %v\n%s", err, string(out))
	}
	gotFullRev1, _ := exec.Command(gitBin, "-C", fullDir, "rev-parse", "HEAD").CombinedOutput()
	if strings.TrimSpace(string(gotFullRev1)) != rev1 {
		t.Fatalf("full HEAD = %s, want %s", strings.TrimSpace(string(gotFullRev1)), rev1)
	}

	rev2, vpc2Path := commitNamedVPC(t, eng, "vpc-a")
	out, err = exec.Command(gitBin, "-C", shallowDir, "fetch", "--depth=1", "origin", "main").CombinedOutput()
	if err != nil {
		t.Fatalf("git fetch --depth=1 failed: %v\n%s", err, string(out))
	}
	gotFetchRev, _ := exec.Command(gitBin, "-C", shallowDir, "rev-parse", "FETCH_HEAD").CombinedOutput()
	if strings.TrimSpace(string(gotFetchRev)) != rev2 {
		t.Fatalf("FETCH_HEAD = %s, want %s", strings.TrimSpace(string(gotFetchRev)), rev2)
	}
	out, err = exec.Command(gitBin, "-C", shallowDir, "checkout", "FETCH_HEAD").CombinedOutput()
	if err != nil {
		t.Fatalf("git checkout FETCH_HEAD failed: %v\n%s", err, string(out))
	}
	if _, err := os.Stat(filepath.Join(shallowDir, filepath.FromSlash(vpc2Path))); err != nil {
		t.Fatalf("expected %s after shallow fetch: %v", vpc2Path, err)
	}

	out, err = exec.Command(gitBin, "-C", fullDir, "fetch", "origin", "main").CombinedOutput()
	if err != nil {
		t.Fatalf("git full fetch failed: %v\n%s", err, string(out))
	}
	gotFullFetch, _ := exec.Command(gitBin, "-C", fullDir, "rev-parse", "FETCH_HEAD").CombinedOutput()
	if strings.TrimSpace(string(gotFullFetch)) != rev2 {
		t.Fatalf("full FETCH_HEAD = %s, want %s", strings.TrimSpace(string(gotFullFetch)), rev2)
	}

	rev3, vpc3Path := commitNamedVPC(t, eng, "vpc-b")
	out, err = exec.Command(gitBin, "-C", shallowDir, "fetch", "--depth=1", "origin", "main").CombinedOutput()
	if err != nil {
		t.Fatalf("git 2nd shallow fetch --depth=1 failed: %v\n%s", err, string(out))
	}
	gotFetchRev3, _ := exec.Command(gitBin, "-C", shallowDir, "rev-parse", "FETCH_HEAD").CombinedOutput()
	if strings.TrimSpace(string(gotFetchRev3)) != rev3 {
		t.Fatalf("2nd FETCH_HEAD = %s, want %s", strings.TrimSpace(string(gotFetchRev3)), rev3)
	}
	out, err = exec.Command(gitBin, "-C", shallowDir, "checkout", "FETCH_HEAD").CombinedOutput()
	if err != nil {
		t.Fatalf("git checkout FETCH_HEAD rev3 failed: %v\n%s", err, string(out))
	}
	if _, err := os.Stat(filepath.Join(shallowDir, filepath.FromSlash(vpc3Path))); err != nil {
		t.Fatalf("expected %s after 2nd shallow fetch: %v", vpc3Path, err)
	}
}

func TestUploadPackFluxCapabilitiesRawWire(t *testing.T) {
	eng, rev1, _ := seedUploadPackEngine(t)
	rev2, _ := commitNamedVPC(t, eng, "vpc-a")
	ts := httptest.NewServer(eng.HTTPHandler())
	defer ts.Close()

	respRefs, err := http.Get(ts.URL + "/info/refs?service=git-upload-pack")
	if err != nil {
		t.Fatalf("GET info/refs: %v", err)
	}
	refsRaw, _ := io.ReadAll(respRefs.Body)
	_ = respRefs.Body.Close()
	if respRefs.StatusCode != http.StatusOK {
		t.Fatalf("info/refs status = %d", respRefs.StatusCode)
	}
	for _, capStr := range []string{"multi_ack_detailed", "no-progress", "shallow", "side-band-64k", "ofs-delta", "symref=HEAD:refs/heads/main"} {
		if !strings.Contains(string(refsRaw), capStr) {
			t.Fatalf("info/refs missing advertised capability %q", capStr)
		}
	}

	cases := []struct {
		name  string
		lines []string
		gzip  bool
	}{
		{
			name: "flux shallow multi_ack_detailed no-progress",
			lines: []string{
				"want " + rev2 + " multi_ack_detailed no-done side-band-64k ofs-delta shallow no-progress agent=git/2.47\n",
				"deepen 1\n",
			},
		},
		{
			name: "deepen 1 without explicit shallow capability",
			lines: []string{
				"want " + rev2 + " no-progress ofs-delta\n",
				"deepen 1\n",
			},
		},
		{
			name: "gzip encoded upload-pack with have and done",
			lines: []string{
				"want " + rev2 + " multi_ack_detailed side-band-64k ofs-delta shallow no-progress\n",
				"deepen 1\n",
				"FLUSH",
				"have " + rev1 + "\n",
			},
			gzip: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var body bytes.Buffer
			pe := pktline.NewEncoder(&body)
			for _, l := range tc.lines {
				if l == "FLUSH" {
					_ = pe.Flush()
					continue
				}
				_ = pe.EncodeString(l)
			}
			if tc.lines[len(tc.lines)-1] != "FLUSH" {
				_ = pe.Flush()
			}
			_ = pe.EncodeString("done\n")

			var reqReader io.Reader = &body
			if tc.gzip {
				var gzBuf bytes.Buffer
				gz := gzip.NewWriter(&gzBuf)
				_, _ = gz.Write(body.Bytes())
				_ = gz.Close()
				reqReader = &gzBuf
			}

			req, _ := http.NewRequest(http.MethodPost, ts.URL+"/git-upload-pack", reqReader)
			req.Header.Set("Content-Type", "application/x-git-upload-pack-request")
			if tc.gzip {
				req.Header.Set("Content-Encoding", "gzip")
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatalf("POST /git-upload-pack: %v", err)
			}
			respBytes, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d, body=%s", resp.StatusCode, string(respBytes))
			}
			if !bytes.Contains(respBytes, []byte("PACK")) {
				t.Fatalf("expected PACK payload in upload-pack response, got %q", string(respBytes))
			}
		})
	}
}

func TestUploadPackRealGitCLISameHeadDeepenAndUnshallow(t *testing.T) {
	gitBin, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git binary unavailable")
	}

	eng, rev1, _ := seedUploadPackEngine(t)
	rev2, _ := commitNamedVPC(t, eng, "vpc-a")
	rev3, _ := commitNamedVPC(t, eng, "vpc-b")
	ts := httptest.NewServer(eng.HTTPHandler())
	defer ts.Close()

	deep2Dir := filepath.Join(t.TempDir(), "deep2")
	if out, err := exec.Command(gitBin, "clone", "--depth=1", "--branch", "main", ts.URL, deep2Dir).CombinedOutput(); err != nil {
		t.Fatalf("git clone --depth=1 failed: %v\n%s", err, string(out))
	}
	if out, err := exec.Command(gitBin, "-C", deep2Dir, "fetch", "--depth=2", "origin", "main").CombinedOutput(); err != nil {
		t.Fatalf("git fetch --depth=2 same HEAD failed: %v\n%s", err, string(out))
	}
	cnt2Out, err := exec.Command(gitBin, "-C", deep2Dir, "rev-list", "--count", "HEAD").CombinedOutput()
	if err != nil || strings.TrimSpace(string(cnt2Out)) != "2" {
		t.Fatalf("rev-list --count after --depth=2 = %q (%v), want 2", strings.TrimSpace(string(cnt2Out)), err)
	}
	if out, err := exec.Command(gitBin, "-C", deep2Dir, "fsck", "--full", "--strict").CombinedOutput(); err != nil {
		t.Fatalf("git fsck after --depth=2 failed: %v\n%s", err, string(out))
	}

	unshDir := filepath.Join(t.TempDir(), "unshallow")
	if out, err := exec.Command(gitBin, "clone", "--depth=1", "--branch", "main", ts.URL, unshDir).CombinedOutput(); err != nil {
		t.Fatalf("git clone --depth=1 failed: %v\n%s", err, string(out))
	}
	if out, err := exec.Command(gitBin, "-C", unshDir, "fetch", "--unshallow", "origin", "main").CombinedOutput(); err != nil {
		t.Fatalf("git fetch --unshallow same HEAD failed: %v\n%s", err, string(out))
	}
	cnt3Out, err := exec.Command(gitBin, "-C", unshDir, "rev-list", "--count", "HEAD").CombinedOutput()
	if err != nil || strings.TrimSpace(string(cnt3Out)) != "3" {
		t.Fatalf("rev-list --count after --unshallow = %q (%v), want 3", strings.TrimSpace(string(cnt3Out)), err)
	}
	if _, err := os.Stat(filepath.Join(unshDir, ".git", "shallow")); !os.IsNotExist(err) {
		t.Fatalf("expected .git/shallow removed after --unshallow, stat err=%v", err)
	}
	if out, err := exec.Command(gitBin, "-C", unshDir, "fsck", "--full", "--strict").CombinedOutput(); err != nil {
		t.Fatalf("git fsck after --unshallow failed: %v\n%s", err, string(out))
	}

	plainShallowDir := filepath.Join(t.TempDir(), "plain-shallow")
	if out, err := exec.Command(gitBin, "clone", "--depth=1", "--branch", "main", ts.URL, plainShallowDir).CombinedOutput(); err != nil {
		t.Fatalf("git clone --depth=1 failed: %v\n%s", err, string(out))
	}
	rev4, _ := commitNamedVPC(t, eng, "vpc-c")
	if out, err := exec.Command(gitBin, "-C", plainShallowDir, "fetch", "origin", "main").CombinedOutput(); err != nil {
		t.Fatalf("plain git fetch on shallow clone failed: %v\n%s", err, string(out))
	}
	gotFetchRev, _ := exec.Command(gitBin, "-C", plainShallowDir, "rev-parse", "FETCH_HEAD").CombinedOutput()
	if strings.TrimSpace(string(gotFetchRev)) != rev4 {
		t.Fatalf("plain shallow FETCH_HEAD = %s, want %s", strings.TrimSpace(string(gotFetchRev)), rev4)
	}
	cntPlainOut, err := exec.Command(gitBin, "-C", plainShallowDir, "rev-list", "--count", "FETCH_HEAD").CombinedOutput()
	if err != nil || strings.TrimSpace(string(cntPlainOut)) != "2" {
		t.Fatalf("plain shallow FETCH_HEAD rev-list count = %q (%v), want 2", strings.TrimSpace(string(cntPlainOut)), err)
	}
	if out, err := exec.Command(gitBin, "-C", plainShallowDir, "fsck", "--full", "--strict").CombinedOutput(); err != nil {
		t.Fatalf("git fsck after plain shallow fetch failed: %v\n%s", err, string(out))
	}

	_ = rev2
	_ = rev3

	otherBlob := eng.repo.Storer.NewEncodedObject()
	otherBlob.SetType(plumbing.BlobObject)
	wc, _ := otherBlob.Writer()
	_, _ = wc.Write([]byte("divergent-branch\n"))
	_ = wc.Close()
	blobHash, err := eng.repo.Storer.SetEncodedObject(otherBlob)
	if err != nil {
		t.Fatalf("set blob: %v", err)
	}
	tree := &object.Tree{Entries: []object.TreeEntry{{Name: "branch.txt", Mode: filemode.Regular, Hash: blobHash}}}
	treeObj := eng.repo.Storer.NewEncodedObject()
	_ = tree.Encode(treeObj)
	treeHash, err := eng.repo.Storer.SetEncodedObject(treeObj)
	if err != nil {
		t.Fatalf("set tree: %v", err)
	}
	divCommit := &object.Commit{
		Author:       object.Signature{Name: "test", Email: "t@t", When: time.Now().UTC()},
		Committer:    object.Signature{Name: "test", Email: "t@t", When: time.Now().UTC()},
		Message:      "divergent",
		TreeHash:     treeHash,
		ParentHashes: []plumbing.Hash{plumbing.NewHash(rev1)},
	}
	divObj := eng.repo.Storer.NewEncodedObject()
	_ = divCommit.Encode(divObj)
	divHash, err := eng.repo.Storer.SetEncodedObject(divObj)
	if err != nil {
		t.Fatalf("set divergent commit: %v", err)
	}
	if err := eng.repo.Storer.SetReference(plumbing.NewHashReference(plumbing.NewBranchReferenceName("other"), divHash)); err != nil {
		t.Fatalf("set other branch: %v", err)
	}
	if out, err := exec.Command(gitBin, "-C", plainShallowDir, "fetch", "origin", "other").CombinedOutput(); err != nil {
		t.Fatalf("plain fetch divergent branch from shallow clone failed: %v\n%s", err, string(out))
	}
	divCntOut, err := exec.Command(gitBin, "-C", plainShallowDir, "rev-list", "--count", "FETCH_HEAD").CombinedOutput()
	if err != nil || strings.TrimSpace(string(divCntOut)) != "2" {
		t.Fatalf("divergent branch FETCH_HEAD count = %q (%v), want 2", strings.TrimSpace(string(divCntOut)), err)
	}
	if out, err := exec.Command(gitBin, "-C", plainShallowDir, "fsck", "--full", "--strict").CombinedOutput(); err != nil {
		t.Fatalf("git fsck after divergent shallow fetch failed: %v\n%s", err, string(out))
	}
}

func makePkt(lines ...string) []byte {
	var buf bytes.Buffer
	pe := pktline.NewEncoder(&buf)
	for _, l := range lines {
		if l == "FLUSH" {
			_ = pe.Flush()
		} else {
			_ = pe.EncodeString(l)
		}
	}
	return buf.Bytes()
}

func TestUploadPackProtocolValidation(t *testing.T) {
	eng, rev1, _ := seedUploadPackEngine(t)
	rev2, _ := commitNamedVPC(t, eng, "vpc-a")
	ts := httptest.NewServer(eng.HTTPHandler())
	defer ts.Close()

	cases := []struct {
		name            string
		body            []byte
		contentEncoding string
		wantStatus      int
	}{
		{
			name:       "truncated pkt-line",
			body:       []byte("0020want " + rev1),
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "invalid pkt-line length 0002",
			body:       []byte("0002"),
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "unknown command in want phase",
			body:       makePkt("want "+rev2+"\n", "bogus cmd\n", "FLUSH", "done\n"),
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "unknown command in have phase",
			body:       makePkt("want "+rev2+"\n", "FLUSH", "bogus cmd\n", "done\n"),
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "deepen 0 rejected",
			body:       makePkt("want "+rev2+"\n", "deepen 0\n", "FLUSH", "done\n"),
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "missing flush after want rejected",
			body:       makePkt("want "+rev2+"\n", "done\n"),
			wantStatus: http.StatusBadRequest,
		},
		{
			name:            "corrupt gzip rejected",
			body:            []byte("not-gzip"),
			contentEncoding: "gzip",
			wantStatus:      http.StatusBadRequest,
		},
		{
			name:            "unsupported content-encoding rejected",
			body:            makePkt("want "+rev2+"\n", "FLUSH", "done\n"),
			contentEncoding: "br",
			wantStatus:      http.StatusBadRequest,
		},
		{
			name:       "oversized plain body rejected 413",
			body:       bytes.Repeat([]byte("a"), maxUploadPackBodyBytes+1),
			wantStatus: http.StatusRequestEntityTooLarge,
		},
		{
			name: "oversized gzip decompressed body rejected 413",
			body: func() []byte {
				var gzBuf bytes.Buffer
				gz := gzip.NewWriter(&gzBuf)
				_, _ = gz.Write(bytes.Repeat([]byte("a"), maxUploadPackBodyBytes+64))
				_ = gz.Close()
				return gzBuf.Bytes()
			}(),
			contentEncoding: "gzip",
			wantStatus:      http.StatusRequestEntityTooLarge,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req, _ := http.NewRequest(http.MethodPost, ts.URL+"/git-upload-pack", bytes.NewReader(tc.body))
			if tc.contentEncoding != "" {
				req.Header.Set("Content-Encoding", tc.contentEncoding)
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatalf("POST: %v", err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != tc.wantStatus {
				t.Fatalf("status = %d, want %d", resp.StatusCode, tc.wantStatus)
			}
		})
	}

	t.Run("negotiation without done returns ACK common/ready/NAK and no PACK", func(t *testing.T) {
		body := makePkt(
			"want "+rev2+" multi_ack_detailed side-band-64k\n",
			"FLUSH",
			"have "+rev1+"\n",
			"FLUSH",
		)
		resp, err := http.Post(ts.URL+"/git-upload-pack", "application/x-git-upload-pack-request", bytes.NewReader(body))
		if err != nil {
			t.Fatalf("POST: %v", err)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200", resp.StatusCode)
		}
		if !bytes.Contains(raw, []byte("ACK "+rev1+" common")) ||
			!bytes.Contains(raw, []byte("ACK "+rev1+" ready")) ||
			!bytes.Contains(raw, []byte("NAK")) {
			t.Fatalf("unexpected negotiation response: %q", string(raw))
		}
		if bytes.Contains(raw, []byte("PACK")) {
			t.Fatalf("expected no PACK when done is absent")
		}
	})

	t.Run("missing parent commit returns 500 instead of incomplete pack", func(t *testing.T) {
		memEng, err := NewMemory(NewMutexLease())
		if err != nil {
			t.Fatalf("NewMemory: %v", err)
		}
		_, r1, err := memEng.CommitBundle(
			context.Background(), "system@ark", "127.0.0.1", "ark-system",
			"c1", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil,
			[]BundleOp{{Path: "tenants/.gitkeep", Content: []byte("")}},
		)
		if err != nil {
			t.Fatalf("c1: %v", err)
		}
		r2, _ := commitNamedVPC(t, memEng, "vpc-m")
		memSto := memEng.repo.Storer.(*memory.Storage)
		delete(memSto.Objects, plumbing.NewHash(r1.GetId()))

		memTS := httptest.NewServer(memEng.HTTPHandler())
		defer memTS.Close()
		body := makePkt("want "+r2+"\n", "deepen 2\n", "FLUSH", "done\n")
		resp, err := http.Post(memTS.URL+"/git-upload-pack", "application/x-git-upload-pack-request", bytes.NewReader(body))
		if err != nil {
			t.Fatalf("POST: %v", err)
		}
		respBytes, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusInternalServerError {
			t.Fatalf("status = %d, want 500, body=%s", resp.StatusCode, fmt.Sprintf("%q", string(respBytes)))
		}
	})

	t.Run("concurrency gate rejects before reading request body", func(t *testing.T) {
		limEng, err := NewMemory(NewMutexLease())
		if err != nil {
			t.Fatalf("NewMemory: %v", err)
		}
		limEng.uploadPackWaitTimeout = 20 * time.Millisecond
		for i := 0; i < cap(limEng.uploadPackSem); i++ {
			limEng.uploadPackSem <- struct{}{}
		}
		t.Cleanup(func() {
			for i := 0; i < cap(limEng.uploadPackSem); i++ {
				select {
				case <-limEng.uploadPackSem:
				default:
				}
			}
		})

		limTS := httptest.NewServer(limEng.HTTPHandler())
		defer limTS.Close()

		req, _ := http.NewRequest(http.MethodPost, limTS.URL+"/git-upload-pack", bytes.NewReader(makePkt("want "+rev2+"\n", "FLUSH", "done\n")))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("POST: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("status = %d, want 503", resp.StatusCode)
		}
		if got := resp.Header.Get("Retry-After"); got != "1" {
			t.Fatalf("Retry-After = %q, want 1", got)
		}

		countingBody := &trackingReadCloser{data: makePkt("want "+rev2+"\n", "FLUSH", "done\n")}
		recResp := httptestRecorderResponse(limEng, countingBody)
		if recResp != http.StatusServiceUnavailable {
			t.Fatalf("direct handler status = %d, want 503", recResp)
		}
		if countingBody.reads != 0 {
			t.Fatalf("expected 0 body reads when concurrency slot full, got %d", countingBody.reads)
		}
	})

	t.Run("global snapshot memory budget rejects 503 and releases on completion", func(t *testing.T) {
		memEng, err := NewMemory(NewMutexLease())
		if err != nil {
			t.Fatalf("NewMemory: %v", err)
		}
		_, _, err = memEng.CommitBundle(
			context.Background(), "system@ark", "127.0.0.1", "ark-system",
			"seed", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil,
			[]BundleOp{{Path: "tenants/big.txt", Content: bytes.Repeat([]byte("x"), 4096)}},
		)
		if err != nil {
			t.Fatalf("CommitBundle: %v", err)
		}
		head, _ := memEng.HeadRevision()
		memEng.uploadPackMemBudget = 1024

		memTS := httptest.NewServer(memEng.HTTPHandler())
		defer memTS.Close()

		resp, err := http.Post(memTS.URL+"/git-upload-pack", "application/x-git-upload-pack-request", bytes.NewReader(makePkt("want "+head+"\n", "FLUSH", "done\n")))
		if err != nil {
			t.Fatalf("POST: %v", err)
		}
		_, read503Err := io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if read503Err != nil {
			t.Fatalf("read 503 body: %v", read503Err)
		}
		if resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("status = %d, want 503 when snapshot exceeds budget", resp.StatusCode)
		}
		memEng.uploadPackMemMu.Lock()
		usedAfter503 := memEng.uploadPackSnapshotUsed
		memEng.uploadPackMemMu.Unlock()
		if usedAfter503 != 0 {
			t.Fatalf("leaked snapshot memory usage: %d", usedAfter503)
		}
		if len(memEng.uploadPackSem) != 0 {
			t.Fatalf("leaked upload-pack slot after 503: %d", len(memEng.uploadPackSem))
		}

		memEng.uploadPackMemBudget = maxUploadPackTotalSnapshotBytes
		respOK, err := http.Post(memTS.URL+"/git-upload-pack", "application/x-git-upload-pack-request", bytes.NewReader(makePkt("want "+head+"\n", "FLUSH", "done\n")))
		if err != nil {
			t.Fatalf("POST retry: %v", err)
		}
		okBody, readOKErr := io.ReadAll(respOK.Body)
		_ = respOK.Body.Close()
		if readOKErr != nil {
			t.Fatalf("read retry body: %v", readOKErr)
		}
		if respOK.StatusCode != http.StatusOK || !bytes.Contains(okBody, []byte("PACK")) {
			t.Fatalf("retry status = %d body=%q, want 200 with PACK", respOK.StatusCode, string(okBody))
		}
		memEng.uploadPackMemMu.Lock()
		usedAfter200 := memEng.uploadPackSnapshotUsed
		memEng.uploadPackMemMu.Unlock()
		if usedAfter200 != 0 {
			t.Fatalf("leaked snapshot memory after 200: %d", usedAfter200)
		}
		if len(memEng.uploadPackSem) != 0 {
			t.Fatalf("leaked upload-pack slot after 200: %d", len(memEng.uploadPackSem))
		}
	})
}

type trackingReadCloser struct {
	data  []byte
	off   int
	reads int
}

func (r *trackingReadCloser) Read(p []byte) (int, error) {
	r.reads++
	if r.off >= len(r.data) {
		return 0, io.EOF
	}
	n := copy(p, r.data[r.off:])
	r.off += n
	return n, nil
}

func (r *trackingReadCloser) Close() error { return nil }

func httptestRecorderResponse(eng *Engine, body io.ReadCloser) int {
	req, _ := http.NewRequest(http.MethodPost, "/internal/git/state.git/git-upload-pack", body)
	rec := &statusRecorder{header: make(http.Header)}
	eng.handleUploadPack(rec, req)
	return rec.status
}

type statusRecorder struct {
	header http.Header
	status int
}

func (s *statusRecorder) Header() http.Header         { return s.header }
func (s *statusRecorder) Write(p []byte) (int, error) { return len(p), nil }
func (s *statusRecorder) WriteHeader(code int)        { s.status = code }

func TestUploadPackStalledBodyReadReleasesSlots(t *testing.T) {
	eng, rev, _ := seedUploadPackEngine(t)
	eng.uploadPackWaitTimeout = 40 * time.Millisecond
	eng.uploadPackReadTimeout = 100 * time.Millisecond
	eng.uploadPackWriteTimeout = 100 * time.Millisecond

	ts := httptest.NewServer(eng.HTTPHandler())
	defer ts.Close()
	addr := strings.TrimPrefix(ts.URL, "http://")

	stalled := make([]net.Conn, 2)
	for i := range stalled {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatalf("dial %d: %v", i, err)
		}
		stalled[i] = c
		defer func(conn net.Conn) { _ = conn.Close() }(c)
		if _, err := fmt.Fprintf(c, "POST /git-upload-pack HTTP/1.1\r\nHost: localhost\r\nContent-Length: 128\r\n\r\n"); err != nil {
			t.Fatalf("write headers %d: %v", i, err)
		}
	}

	deadline := time.Now().Add(2 * time.Second)
	for len(eng.uploadPackSem) < maxConcurrentUploadPack && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if len(eng.uploadPackSem) != maxConcurrentUploadPack {
		t.Fatalf("slots in use = %d, want %d", len(eng.uploadPackSem), maxConcurrentUploadPack)
	}

	respBusy, err := http.Post(ts.URL+"/git-upload-pack", "application/x-git-upload-pack-request", bytes.NewReader(makePkt("want "+rev+"\n", "FLUSH", "done\n")))
	if err != nil {
		t.Fatalf("busy POST: %v", err)
	}
	_ = respBusy.Body.Close()
	if respBusy.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 while 2 reads stalled, got %d", respBusy.StatusCode)
	}

	for i, c := range stalled {
		buf := make([]byte, 512)
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, _ := c.Read(buf)
		if !strings.Contains(string(buf[:n]), "408") {
			t.Fatalf("stalled conn %d expected 408 response, got %q", i, string(buf[:n]))
		}
	}

	deadline = time.Now().Add(2 * time.Second)
	for len(eng.uploadPackSem) != 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if len(eng.uploadPackSem) != 0 {
		t.Fatalf("leaked upload-pack slots after read timeout: %d", len(eng.uploadPackSem))
	}

	respOK, err := http.Post(ts.URL+"/git-upload-pack", "application/x-git-upload-pack-request", bytes.NewReader(makePkt("want "+rev+"\n", "FLUSH", "done\n")))
	if err != nil {
		t.Fatalf("recovery POST: %v", err)
	}
	okBody, _ := io.ReadAll(respOK.Body)
	_ = respOK.Body.Close()
	if respOK.StatusCode != http.StatusOK || !bytes.Contains(okBody, []byte("PACK")) {
		t.Fatalf("recovery status=%d body=%q", respOK.StatusCode, string(okBody))
	}
}

func TestUploadPackStalledWriteReleasesBudgetAndSlots(t *testing.T) {
	eng, rev, _ := seedUploadPackEngine(t)
	eng.uploadPackWaitTimeout = 40 * time.Millisecond
	eng.uploadPackReadTimeout = 100 * time.Millisecond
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
		blockWriteNext: true,
		onWriteBlocked: writeBlocked,
		unblockWrites:  unblock,
	}
	srv := &http.Server{Handler: eng.HTTPHandler(), ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	defer func() { _ = srv.Close() }()

	baseURL := "http://" + ln.Addr().String()
	done := make(chan struct{})
	go func() {
		defer close(done)
		resp, err := http.Post(baseURL+"/git-upload-pack", "application/x-git-upload-pack-request", bytes.NewReader(makePkt("want "+rev+"\n", "FLUSH", "done\n")))
		if err == nil {
			_, _ = io.ReadAll(resp.Body)
			_ = resp.Body.Close()
		}
	}()
	<-writeBlocked
	<-done

	if len(eng.uploadPackSem) != 0 {
		t.Fatalf("leaked slot after write deadline: %d", len(eng.uploadPackSem))
	}
	eng.uploadPackMemMu.Lock()
	used := eng.uploadPackSnapshotUsed
	eng.uploadPackMemMu.Unlock()
	if used != 0 {
		t.Fatalf("leaked snapshot bytes after write deadline: %d", used)
	}

	respOK, err := http.Post(baseURL+"/git-upload-pack", "application/x-git-upload-pack-request", bytes.NewReader(makePkt("want "+rev+"\n", "FLUSH", "done\n")))
	if err != nil {
		t.Fatalf("recovery POST: %v", err)
	}
	okBody, _ := io.ReadAll(respOK.Body)
	_ = respOK.Body.Close()
	if respOK.StatusCode != http.StatusOK || !bytes.Contains(okBody, []byte("PACK")) {
		t.Fatalf("recovery status=%d", respOK.StatusCode)
	}
}

func TestUploadPackNonGitLongLivedStreamUnaffected(t *testing.T) {
	eng, _, _ := seedUploadPackEngine(t)
	eng.uploadPackReadTimeout = 40 * time.Millisecond
	eng.uploadPackWriteTimeout = 40 * time.Millisecond

	mux := http.NewServeMux()
	mux.Handle("/internal/git/state.git/", http.StripPrefix("/internal/git/state.git", eng.HTTPHandler()))
	mux.HandleFunc("/stream", func(w http.ResponseWriter, r *http.Request) {
		fl, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "no flusher", http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte("chunk1\n"))
		fl.Flush()
		time.Sleep(150 * time.Millisecond)
		_, _ = w.Write([]byte("chunk2\n"))
		fl.Flush()
	})

	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	go func() { _ = srv.Serve(ln) }()
	defer func() { _ = srv.Close() }()

	resp, err := http.Get("http://" + ln.Addr().String() + "/stream")
	if err != nil {
		t.Fatalf("GET /stream: %v", err)
	}
	raw, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("read /stream: %v", err)
	}
	if string(raw) != "chunk1\nchunk2\n" {
		t.Fatalf("stream body = %q, want chunk1\\nchunk2\\n", string(raw))
	}
}

func TestUploadPackNoIncludeTagAndNestedAnnotatedTags(t *testing.T) {
	eng, rev1, _ := seedUploadPackEngine(t)
	commitHash := plumbing.NewHash(rev1)

	eng.mu.Lock()
	innerTagObj := &object.Tag{
		Name:       "v0.3.1-inner",
		Tagger:     object.Signature{Name: "ark", Email: "ark@cloudos.io", When: time.Unix(1700000000, 0)},
		Message:    "inner tag",
		TargetType: plumbing.CommitObject,
		Target:     commitHash,
	}
	innerEnc := eng.repo.Storer.NewEncodedObject()
	if err := innerTagObj.Encode(innerEnc); err != nil {
		eng.mu.Unlock()
		t.Fatalf("encode inner tag: %v", err)
	}
	innerHash, err := eng.repo.Storer.SetEncodedObject(innerEnc)
	if err != nil {
		eng.mu.Unlock()
		t.Fatalf("store inner tag: %v", err)
	}

	outerTagObj := &object.Tag{
		Name:       "v0.3.1-outer",
		Tagger:     object.Signature{Name: "ark", Email: "ark@cloudos.io", When: time.Unix(1700000001, 0)},
		Message:    "outer tag",
		TargetType: plumbing.TagObject,
		Target:     innerHash,
	}
	outerEnc := eng.repo.Storer.NewEncodedObject()
	if err := outerTagObj.Encode(outerEnc); err != nil {
		eng.mu.Unlock()
		t.Fatalf("encode outer tag: %v", err)
	}
	outerHash, err := eng.repo.Storer.SetEncodedObject(outerEnc)
	if err != nil {
		eng.mu.Unlock()
		t.Fatalf("store outer tag: %v", err)
	}
	if err := eng.repo.Storer.SetReference(plumbing.NewHashReference(plumbing.NewTagReferenceName("v0.3.1-outer"), outerHash)); err != nil {
		eng.mu.Unlock()
		t.Fatalf("set tag ref: %v", err)
	}
	eng.mu.Unlock()

	ts := httptest.NewServer(eng.HTTPHandler())
	defer ts.Close()

	respRefs, err := http.Get(ts.URL + "/info/refs?service=git-upload-pack")
	if err != nil {
		t.Fatalf("GET info/refs: %v", err)
	}
	refsRaw, _ := io.ReadAll(respRefs.Body)
	_ = respRefs.Body.Close()
	if strings.Contains(string(refsRaw), "include-tag") {
		t.Fatalf("info/refs unexpectedly advertised include-tag: %q", string(refsRaw))
	}

	eng.mu.RLock()
	gotCommit, gotTags, err := resolveWantTargetLocked(eng.repo.Storer, outerHash)
	if err != nil {
		eng.mu.RUnlock()
		t.Fatalf("resolveWantTargetLocked: %v", err)
	}
	if gotCommit != commitHash {
		eng.mu.RUnlock()
		t.Fatalf("peeled commit = %s, want %s", gotCommit, commitHash)
	}
	objs, err := collectFullObjectsLocked(context.Background(), eng.repo.Storer, []plumbing.Hash{gotCommit}, gotTags, nil, nil)
	eng.mu.RUnlock()
	if err != nil {
		t.Fatalf("collectFullObjectsLocked: %v", err)
	}
	objSet := make(map[plumbing.Hash]bool, len(objs))
	for _, h := range objs {
		objSet[h] = true
	}
	for _, want := range []plumbing.Hash{outerHash, innerHash, commitHash} {
		if !objSet[want] {
			t.Fatalf("expected %s in pack object list %v", want, objs)
		}
	}

	respPack, err := http.Post(ts.URL+"/git-upload-pack", "application/x-git-upload-pack-request", bytes.NewReader(makePkt("want "+outerHash.String()+" side-band-64k ofs-delta no-progress\n", "FLUSH", "done\n")))
	if err != nil {
		t.Fatalf("POST upload-pack nested tag: %v", err)
	}
	packBody, _ := io.ReadAll(respPack.Body)
	_ = respPack.Body.Close()
	if respPack.StatusCode != http.StatusOK || !bytes.Contains(packBody, []byte("PACK")) {
		t.Fatalf("nested tag upload-pack status=%d body=%q", respPack.StatusCode, string(packBody))
	}
}
