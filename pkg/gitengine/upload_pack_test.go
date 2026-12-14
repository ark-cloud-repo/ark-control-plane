package gitengine

import (
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ark-cloud-os/ark-control-plane/pkg/adapters"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/format/pktline"
	"github.com/go-git/go-git/v5/storage/memory"
	"github.com/go-git/go-billy/v5/memfs"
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
