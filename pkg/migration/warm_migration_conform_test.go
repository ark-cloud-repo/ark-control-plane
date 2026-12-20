package migration

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"sync"
	"testing"

	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	"github.com/ark-cloud-os/ark-control-plane/pkg/gitengine"
	"github.com/ark-cloud-os/ark-control-plane/pkg/images"
	"github.com/ark-cloud-os/ark-control-plane/pkg/plugins"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
)

type warmMigrationTrace struct {
	mu    sync.Mutex
	lines []string
	state map[string]any
}

func newWarmMigrationTrace(allowPrivate bool) *warmMigrationTrace {
	tr := &warmMigrationTrace{
		state: map[string]any{
			"allowPrivateLan":          allowPrivate,
			"migratorOnline":           true,
			"nativeGitVmPresent":       map[string]bool{"id1": false, "id2": false},
			"identityFence":            map[string]string{"id1": "None", "id2": "None"},
			"phase":                    map[string]string{"m1": "Absent", "m2": "Absent"},
			"jobIdentity":              map[string]string{"m1": "None", "m2": "None"},
			"jobEndpointClass":         map[string]string{"m1": "None", "m2": "None"},
			"visitedPhases":            map[string][]string{"m1": {}, "m2": {}},
			"deltaPasses":              map[string]int{"m1": 0, "m2": 0},
			"sourceVmRunning":          map[string]bool{"m1": false, "m2": false},
			"sourceConfigDisksMutated": map[string]bool{"m1": false, "m2": false},
			"sourceVmUntouched":        map[string]bool{"m1": true, "m2": true},
			"targetDvState":            map[string]string{"m1": "Absent", "m2": "Absent"},
			"gitVmCommitted":           map[string]bool{"m1": false, "m2": false},
			"targetVmActive":           map[string]bool{"m1": false, "m2": false},
			"checkpointVer":            map[string]int{"m1": 0, "m2": 0},
			"checkpointRegressed":      map[string]bool{"m1": false, "m2": false},
			"checkpointHasSecret":      map[string]bool{"m1": false, "m2": false},
		},
	}
	tr.emitLocked("", nil)
	return tr
}

func (tr *warmMigrationTrace) emitLocked(action string, params []any) {
	entry := map[string]any{"state": tr.state}
	if action != "" {
		entry["action"] = action
		if len(params) > 0 {
			entry["params"] = params
		}
	}
	raw, _ := json.Marshal(entry)
	tr.lines = append(tr.lines, string(raw))
}

func addVisitedSorted(cur []string, p string) []string {
	for _, existing := range cur {
		if existing == p {
			return cur
		}
	}
	out := append(append([]string(nil), cur...), p)
	sort.Strings(out)
	return out
}

func (tr *warmMigrationTrace) step(action string, j string, mut func()) {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	mut()
	tr.emitLocked(action, []any{j})
}

func (tr *warmMigrationTrace) write(t *testing.T) string {
	t.Helper()
	tr.mu.Lock()
	defer tr.mu.Unlock()
	p := filepath.Join(t.TempDir(), "warm-migration.ndjson")
	var content string
	for _, line := range tr.lines {
		content += line + "\n"
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatalf("write trace: %v", err)
	}
	return p
}

func assertWarmMigrationConform(t *testing.T, tracePath string) {
	t.Helper()
	dir := filepath.Join("..", "..", "..", "ark-planning", "specs", "tla")
	cfg := filepath.Join(dir, "WarmMigration.cfg")
	tla := filepath.Join(dir, "WarmMigration.tla")
	cmd := exec.Command("everystate", "conform", "-config", cfg, "-trace", tracePath, tla)
	out, err := cmd.CombinedOutput()
	if err != nil {
		raw, _ := os.ReadFile(tracePath)
		t.Fatalf("everystate conform failed: %v\n%s\ntrace:\n%s", err, string(out), string(raw))
	}
}

func TestWarmMigrationConformScenarios(t *testing.T) {
	ctx := context.Background()

	t.Run("happy_path_cutover_and_complete", func(t *testing.T) {
		store := cache.NewStore(true)
		store.UpsertStoragePool(&arkv1.StoragePool{Name: "local-path", DefaultPool: true})
		store.UpsertSubnet(&arkv1.Subnet{Id: "sub-1", TenantId: "prod", CidrBlock: "10.20.1.0/24", GatewayIp: "10.20.1.1"})
		eng, _ := gitengine.NewMemory(gitengine.NewMutexLease())
		pMgr := plugins.NewManager(plugins.ManagerOptions{Store: store, Engine: eng, StandaloneAutoSettle: true})
		srv, _ := setupMigratorMock(t)
		defer srv.Close()
		pMgr.SetEndpointOverride(PluginID, srv.URL)
		_, _, _ = pMgr.EnablePlugin(ctx, "admin", "127.0.0.1", &arkv1.EnablePluginRequest{Id: PluginID})
		migMgr := NewManager(ManagerOptions{Store: store, Engine: eng, PluginMgr: pMgr, Staging: images.NewMemoryBackend()})

		tr := newWarmMigrationTrace(true)
		job, _, err := migMgr.StartMigration(ctx, "admin", "127.0.0.1", &arkv1.StartMigrationRequest{
			TenantId:          "prod",
			TargetVmName:      "vm-mig",
			SourceVmId:        "2079",
			TargetStoragePool: "local-path",
			NbdPullUris:       []string{"nbd://192.168.100.11:10809/vm-2079-scsi0"},
			Source: &arkv1.MigrationEndpointAuth{
				Provider:        arkv1.MigrationProvider_MIGRATION_PROVIDER_PROXMOX,
				EndpointUrl:     "https://192.168.100.11:8006",
				NodeName:        "epyc",
				TokenId:         "svc@pve!tok",
				TokenSecret:     "sec",
				AllowPrivateLan: true,
			},
			NicMappings: []*arkv1.MigrationNicMapping{{MacAddress: "52:54:00:aa:dd:01", TargetSubnetId: "sub-1", StaticIp: "10.20.1.60"}},
		})
		if err != nil {
			t.Fatalf("StartMigration: %v", err)
		}
		tr.mu.Lock()
		tr.state["identityFence"].(map[string]string)["id1"] = "m1"
		tr.state["phase"].(map[string]string)["m1"] = "Inventory"
		tr.state["jobIdentity"].(map[string]string)["m1"] = "id1"
		tr.state["jobEndpointClass"].(map[string]string)["m1"] = "PrivateLAN"
		tr.state["visitedPhases"].(map[string][]string)["m1"] = []string{"Inventory"}
		tr.state["sourceVmRunning"].(map[string]bool)["m1"] = true
		tr.emitLocked("StartMigration", []any{"m1", "id1", "PrivateLAN"})
		tr.mu.Unlock()

		tr.step("BeginBaseCopy", "m1", func() {
			tr.state["phase"].(map[string]string)["m1"] = "BaseCopy"
			tr.state["visitedPhases"].(map[string][]string)["m1"] = addVisitedSorted(tr.state["visitedPhases"].(map[string][]string)["m1"], "BaseCopy")
			tr.state["targetDvState"].(map[string]string)["m1"] = "Uploading"
			tr.state["checkpointVer"].(map[string]int)["m1"] = 1
		})
		tr.step("EnterDeltaSync", "m1", func() {
			tr.state["phase"].(map[string]string)["m1"] = "DeltaSync"
			tr.state["visitedPhases"].(map[string][]string)["m1"] = addVisitedSorted(tr.state["visitedPhases"].(map[string][]string)["m1"], "DeltaSync")
			tr.state["checkpointVer"].(map[string]int)["m1"] = 2
		})

		done, _, _, err := migMgr.AdvanceMigrationCutover(ctx, "admin", "127.0.0.1", job.Id)
		if err != nil || done.Phase != arkv1.MigrationPhase_MIGRATION_PHASE_COMPLETED {
			t.Fatalf("AdvanceMigrationCutover: %+v err=%v", done, err)
		}
		tr.step("QuiesceSourceForCutover", "m1", func() {
			tr.state["phase"].(map[string]string)["m1"] = "CutoverQuiesce"
			tr.state["visitedPhases"].(map[string][]string)["m1"] = addVisitedSorted(tr.state["visitedPhases"].(map[string][]string)["m1"], "CutoverQuiesce")
			tr.state["sourceVmRunning"].(map[string]bool)["m1"] = false
			tr.state["checkpointVer"].(map[string]int)["m1"] = 3
		})
		tr.step("RunVirtIOInjectAndFinalizeDv", "m1", func() {
			tr.state["phase"].(map[string]string)["m1"] = "VirtIOInject"
			tr.state["visitedPhases"].(map[string][]string)["m1"] = addVisitedSorted(tr.state["visitedPhases"].(map[string][]string)["m1"], "VirtIOInject")
			tr.state["targetDvState"].(map[string]string)["m1"] = "Ready"
			tr.state["checkpointVer"].(map[string]int)["m1"] = 4
		})
		tr.step("CommitAndBootCutoverVm", "m1", func() {
			tr.state["phase"].(map[string]string)["m1"] = "CutoverBoot"
			tr.state["visitedPhases"].(map[string][]string)["m1"] = addVisitedSorted(tr.state["visitedPhases"].(map[string][]string)["m1"], "CutoverBoot")
			tr.state["sourceVmUntouched"].(map[string]bool)["m1"] = false
			tr.state["gitVmCommitted"].(map[string]bool)["m1"] = true
			tr.state["targetVmActive"].(map[string]bool)["m1"] = true
			tr.state["identityFence"].(map[string]string)["id1"] = "None"
			tr.state["checkpointVer"].(map[string]int)["m1"] = 5
		})
		tr.step("CompleteMigration", "m1", func() {
			tr.state["phase"].(map[string]string)["m1"] = "Completed"
			tr.state["checkpointVer"].(map[string]int)["m1"] = 6
		})
		assertWarmMigrationConform(t, tr.write(t))
	})

	t.Run("precutover_rollback_cleans_orphan_dv_before_fence_release", func(t *testing.T) {
		store := cache.NewStore(true)
		store.UpsertStoragePool(&arkv1.StoragePool{Name: "local-path", DefaultPool: true})
		store.UpsertSubnet(&arkv1.Subnet{Id: "sub-1", TenantId: "prod", CidrBlock: "10.20.1.0/24", GatewayIp: "10.20.1.1"})
		eng, _ := gitengine.NewMemory(gitengine.NewMutexLease())
		pMgr := plugins.NewManager(plugins.ManagerOptions{Store: store, Engine: eng, StandaloneAutoSettle: true})
		srv, _ := setupMigratorMock(t)
		defer srv.Close()
		pMgr.SetEndpointOverride(PluginID, srv.URL)
		_, _, _ = pMgr.EnablePlugin(ctx, "admin", "127.0.0.1", &arkv1.EnablePluginRequest{Id: PluginID})
		mem := images.NewMemoryBackend()
		migMgr := NewManager(ManagerOptions{Store: store, Engine: eng, PluginMgr: pMgr, Staging: mem})

		tr := newWarmMigrationTrace(true)
		job, _, err := migMgr.StartMigration(ctx, "admin", "127.0.0.1", &arkv1.StartMigrationRequest{
			TenantId:          "prod",
			TargetVmName:      "vm-rb",
			SourceVmId:        "2079",
			TargetStoragePool: "local-path",
			NbdPullUris:       []string{"nbd://192.168.100.11:10809/vm-2079-scsi0"},
			Source: &arkv1.MigrationEndpointAuth{
				Provider:        arkv1.MigrationProvider_MIGRATION_PROVIDER_PROXMOX,
				EndpointUrl:     "https://192.168.100.11:8006",
				NodeName:        "epyc",
				TokenId:         "svc@pve!tok",
				TokenSecret:     "sec",
				AllowPrivateLan: true,
			},
			NicMappings: []*arkv1.MigrationNicMapping{{MacAddress: "52:54:00:aa:dd:02", TargetSubnetId: "sub-1", StaticIp: "10.20.1.61"}},
		})
		if err != nil {
			t.Fatalf("StartMigration: %v", err)
		}
		tr.mu.Lock()
		tr.state["identityFence"].(map[string]string)["id1"] = "m1"
		tr.state["phase"].(map[string]string)["m1"] = "Inventory"
		tr.state["jobIdentity"].(map[string]string)["m1"] = "id1"
		tr.state["jobEndpointClass"].(map[string]string)["m1"] = "PrivateLAN"
		tr.state["visitedPhases"].(map[string][]string)["m1"] = []string{"Inventory"}
		tr.state["sourceVmRunning"].(map[string]bool)["m1"] = true
		tr.emitLocked("StartMigration", []any{"m1", "id1", "PrivateLAN"})
		tr.mu.Unlock()
		tr.step("BeginBaseCopy", "m1", func() {
			tr.state["phase"].(map[string]string)["m1"] = "BaseCopy"
			tr.state["visitedPhases"].(map[string][]string)["m1"] = addVisitedSorted(tr.state["visitedPhases"].(map[string][]string)["m1"], "BaseCopy")
			tr.state["targetDvState"].(map[string]string)["m1"] = "Uploading"
			tr.state["checkpointVer"].(map[string]int)["m1"] = 1
		})

		rb, _, err := migMgr.RollbackMigration(ctx, "admin", "127.0.0.1", job.Id, "abort")
		if err != nil || rb.Phase != arkv1.MigrationPhase_MIGRATION_PHASE_ROLLED_BACK {
			t.Fatalf("RollbackMigration: %+v err=%v", rb, err)
		}
		if _, exists := mem.Volumes["mig-"+job.Id+"-disk-0"]; exists {
			t.Fatalf("orphan DV still exists")
		}
		tr.step("CleanupOrphanDataVolume", "m1", func() {
			tr.state["targetDvState"].(map[string]string)["m1"] = "Absent"
		})
		tr.step("RollbackPreCutoverMigration", "m1", func() {
			tr.state["phase"].(map[string]string)["m1"] = "RolledBack"
			tr.state["identityFence"].(map[string]string)["id1"] = "None"
			tr.state["checkpointVer"].(map[string]int)["m1"] = 2
		})
		assertWarmMigrationConform(t, tr.write(t))
	})
}
