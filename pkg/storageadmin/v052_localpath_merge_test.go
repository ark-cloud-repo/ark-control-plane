package storageadmin

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	"github.com/ark-cloud-os/ark-control-plane/pkg/gitengine"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"gopkg.in/yaml.v3"
)

func TestCreateLocalPathPoolPreservesExistingNodePathMap(t *testing.T) {
	ctx := context.Background()
	store := cache.NewStore(true)
	eng, err := gitengine.NewMemory(gitengine.NewMutexLease())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Seed(ctx, eng); err != nil {
		t.Fatal(err)
	}
	fc := newFakeFenceClient()
	fc.autoCreateLiveSCOnList = true
	fc.autoConvergeEng = eng
	mgr := NewManager(ManagerOptions{
		Store:           store,
		Engine:          eng,
		FenceClient:     fc,
		PollTimeout:     300 * time.Millisecond,
		LiveSCWaitLimit: 200 * time.Millisecond,
		SingleNode:      true,
	})
	if err := mgr.EnsureStorageInfraSeed(ctx); err != nil {
		t.Fatalf("EnsureStorageInfraSeed: %v", err)
	}

	baselineEntries := []*arkv1.LocalPathNodeEntry{
		{
			Node:  "DEFAULT_PATH_FOR_NON_LISTED_NODES",
			Paths: []string{"/var/lib/local-path-provisioner/base-a", "/var/lib/local-path-provisioner/base-b"},
		},
	}
	baselineYAML, err := RenderLocalPathConfigYAML(baselineEntries)
	if err != nil {
		t.Fatalf("RenderLocalPathConfigYAML: %v", err)
	}
	if _, _, err := eng.CommitBundle(
		ctx, "admin", "10.0.0.1", "system", "seed baseline local-path",
		arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil,
		[]gitengine.BundleOp{{Path: LocalPathConfigGitPath, Content: baselineYAML}},
	); err != nil {
		t.Fatalf("CommitBundle baseline: %v", err)
	}

	if _, err := mgr.CreateStoragePool(ctx, "admin", "10.0.0.1", &arkv1.CreateStoragePoolRequest{
		Name:        "lp-extra",
		BackendKind: arkv1.StorageBackendKind_STORAGE_BACKEND_KIND_LOCAL_PATH,
		LocalPath: &arkv1.LocalPathPoolConfig{
			NodePathMap: []*arkv1.LocalPathNodeEntry{
				{
					Node:  "DEFAULT_PATH_FOR_NON_LISTED_NODES",
					Paths: []string{"/var/lib/local-path-provisioner/base-b", "/var/lib/local-path-provisioner/lp-extra"},
				},
				{
					Node:  "ark-lab-01",
					Paths: []string{"/var/lib/local-path-provisioner/node-pool"},
				},
			},
		},
	}); err != nil {
		t.Fatalf("CreateStoragePool lp-extra: %v", err)
	}

	files, err := eng.CurrentTreeFiles()
	if err != nil {
		t.Fatalf("CurrentTreeFiles: %v", err)
	}
	got := parseLocalPathMapFromFiles(files)
	if len(got) != 2 {
		t.Fatalf("expected 2 node entries, got %+v", got)
	}
	wantDefault := []string{
		"/var/lib/local-path-provisioner/base-a",
		"/var/lib/local-path-provisioner/base-b",
		"/var/lib/local-path-provisioner/lp-extra",
	}
	if got[0].Node != "DEFAULT_PATH_FOR_NON_LISTED_NODES" || strings.Join(got[0].Paths, ",") != strings.Join(wantDefault, ",") {
		t.Fatalf("unexpected default entry: %+v", got[0])
	}
	if got[1].Node != "ark-lab-01" || strings.Join(got[1].Paths, ",") != "/var/lib/local-path-provisioner/node-pool" {
		t.Fatalf("unexpected node entry: %+v", got[1])
	}

	var doc map[string]any
	if err := yaml.Unmarshal(files[LocalPathConfigGitPath], &doc); err != nil {
		t.Fatalf("unmarshal local-path-config: %v", err)
	}
	data, _ := doc["data"].(map[string]any)
	for _, key := range []string{"setup", "teardown", "helperPod.yaml"} {
		if v, _ := data[key].(string); strings.TrimSpace(v) == "" {
			t.Fatalf("expected preserved key %q in local-path-config", key)
		}
	}

	beforeInvalid := string(files[LocalPathConfigGitPath])
	if _, err := mgr.CreateStoragePool(ctx, "admin", "10.0.0.1", &arkv1.CreateStoragePoolRequest{
		Name:        "lp-bad",
		BackendKind: arkv1.StorageBackendKind_STORAGE_BACKEND_KIND_LOCAL_PATH,
		LocalPath: &arkv1.LocalPathPoolConfig{
			NodePathMap: []*arkv1.LocalPathNodeEntry{
				{Node: "ark-lab-01", Paths: []string{"/var/lib/etcd/bad"}},
			},
		},
	}); err == nil {
		t.Fatal("expected invalid protected local path to fail")
	}
	filesAfter, _ := eng.CurrentTreeFiles()
	if string(filesAfter[LocalPathConfigGitPath]) != beforeInvalid {
		t.Fatal("invalid CreateStoragePool modified local-path-config.yaml")
	}
}
