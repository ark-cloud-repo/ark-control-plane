package plugins

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"

	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	"github.com/ark-cloud-os/ark-control-plane/pkg/gitengine"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
)

type pluginLifecycleTrace struct {
	mu    sync.Mutex
	lines []string
	state map[string]any
}

func revTag(rev int) string {
	switch rev {
	case 0:
		return "r0"
	case 1:
		return "r1"
	case 2:
		return "r2"
	case 3:
		return "r3"
	default:
		return "r4"
	}
}

func cloneBoolMap(in map[string]bool) map[string]bool {
	out := make(map[string]bool, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func newPluginLifecycleTrace() *pluginLifecycleTrace {
	tree := map[string]map[string]bool{}
	for i := 0; i <= 4; i++ {
		tree[revTag(i)] = map[string]bool{"ext-dns-dhcp": false, "ai-jev-mcp": false}
	}
	tr := &pluginLifecycleTrace{
		state: map[string]any{
			"cpOnline":                  true,
			"leaseHolder":               "None",
			"leaseOp":                   "None",
			"leasePlugin":               "None",
			"preCommitLiveMutated":      false,
			"gitHeadRev":                0,
			"gitTreeAtRev":              tree,
			"gitLastEnableRev":          map[string]int{"ext-dns-dhcp": 0, "ai-jev-mcp": 0},
			"gitLastDeleteRev":          map[string]int{"ext-dns-dhcp": 0, "ai-jev-mcp": 0},
			"gitSecretNonce":            map[string]int{"ext-dns-dhcp": 0, "ai-jev-mcp": 0},
			"gitHasPlaintextSecret":     map[string]bool{"ext-dns-dhcp": false, "ai-jev-mcp": false},
			"rpcExposedSecretValue":     false,
			"k8sSecretGen":              map[string]int{"ext-dns-dhcp": 0, "ai-jev-mcp": 0},
			"fluxGitRev":                0,
			"ksAppliedRev":              0,
			"ksReconciling":             false,
			"liveHelmState":             map[string]string{"ext-dns-dhcp": "Absent", "ai-jev-mcp": "Absent"},
			"orphanCleanedWhileInvalid": false,
			"pluginCacheStatus":         map[string]string{"ext-dns-dhcp": "Available", "ai-jev-mcp": "Available"},
			"legacyJevReady":            true,
			"everHarnessJevActive":      false,
			"jevActiveRoute":            "Legacy",
		},
	}
	tr.emitLocked("", nil)
	return tr
}

func (tr *pluginLifecycleTrace) emitLocked(action string, params []any) {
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

func (tr *pluginLifecycleTrace) computeStatusLocked(p string) string {
	head := tr.state["gitHeadRev"].(int)
	tree := tr.state["gitTreeAtRev"].(map[string]map[string]bool)
	helm := tr.state["liveHelmState"].(map[string]string)[p]
	delRev := tr.state["gitLastDeleteRev"].(map[string]int)[p]
	if tree[revTag(head)][p] {
		switch helm {
		case "Ready":
			return "Active"
		case "Degraded":
			return "Degraded"
		default:
			return "Reconciling"
		}
	}
	if helm == "Absent" {
		if delRev > 0 {
			return "Disabled"
		}
		return "Available"
	}
	return "Reconciling"
}

func (tr *pluginLifecycleTrace) computeJevRouteLocked() string {
	head := tr.state["gitHeadRev"].(int)
	desired := tr.state["gitTreeAtRev"].(map[string]map[string]bool)[revTag(head)]["ai-jev-mcp"]
	helm := tr.state["liveHelmState"].(map[string]string)["ai-jev-mcp"]
	secGen := tr.state["k8sSecretGen"].(map[string]int)["ai-jev-mcp"]
	leg := tr.state["legacyJevReady"].(bool)
	if desired && helm == "Ready" && secGen >= 1 {
		return "Harness"
	}
	if leg {
		return "Legacy"
	}
	return "Deterministic"
}

func (tr *pluginLifecycleTrace) OnUpsertSecret(pluginID string) {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	tr.state["k8sSecretGen"].(map[string]int)[pluginID]++
	tr.emitLocked("UpsertPluginSecret", []any{pluginID})
}

func (tr *pluginLifecycleTrace) OnAcquireEnableLease(actor, pluginID string) {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	tr.state["leaseHolder"] = actor
	tr.state["leaseOp"] = "Enable"
	tr.state["leasePlugin"] = pluginID
	tr.emitLocked("AcquireEnableLease", []any{actor, pluginID})
}

func (tr *pluginLifecycleTrace) OnCommitEnableOrConfigure(actor, pluginID string) {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	nextRev := tr.state["gitHeadRev"].(int) + 1
	tree := tr.state["gitTreeAtRev"].(map[string]map[string]bool)
	nextTree := cloneBoolMap(tree[revTag(nextRev-1)])
	nextTree[pluginID] = true
	tree[revTag(nextRev)] = nextTree
	tr.state["gitHeadRev"] = nextRev
	tr.state["gitLastEnableRev"].(map[string]int)[pluginID] = nextRev
	tr.state["gitSecretNonce"].(map[string]int)[pluginID] = tr.state["k8sSecretGen"].(map[string]int)[pluginID]
	tr.state["leaseHolder"] = "None"
	tr.state["leaseOp"] = "None"
	tr.state["leasePlugin"] = "None"
	tr.state["pluginCacheStatus"].(map[string]string)[pluginID] = tr.computeStatusLocked(pluginID)
	route := tr.computeJevRouteLocked()
	tr.state["jevActiveRoute"] = route
	if route == "Harness" {
		tr.state["everHarnessJevActive"] = true
	}
	tr.emitLocked("CommitEnableOrConfigure", []any{actor, pluginID})
}

func (tr *pluginLifecycleTrace) OnAcquireDisableLease(actor, pluginID string) {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	tr.state["leaseHolder"] = actor
	tr.state["leaseOp"] = "Disable"
	tr.state["leasePlugin"] = pluginID
	tr.emitLocked("AcquireDisableLease", []any{actor, pluginID})
}

func (tr *pluginLifecycleTrace) OnCommitDisablePlugin(actor, pluginID string) {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	nextRev := tr.state["gitHeadRev"].(int) + 1
	tree := tr.state["gitTreeAtRev"].(map[string]map[string]bool)
	nextTree := cloneBoolMap(tree[revTag(nextRev-1)])
	nextTree[pluginID] = false
	tree[revTag(nextRev)] = nextTree
	tr.state["gitHeadRev"] = nextRev
	tr.state["gitLastDeleteRev"].(map[string]int)[pluginID] = nextRev
	tr.state["leaseHolder"] = "None"
	tr.state["leaseOp"] = "None"
	tr.state["leasePlugin"] = "None"
	tr.state["pluginCacheStatus"].(map[string]string)[pluginID] = tr.computeStatusLocked(pluginID)
	tr.state["jevActiveRoute"] = tr.computeJevRouteLocked()
	tr.emitLocked("CommitDisablePlugin", []any{actor, pluginID})
}

func (tr *pluginLifecycleTrace) OnAbortLease(actor string) {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	tr.state["leaseHolder"] = "None"
	tr.state["leaseOp"] = "None"
	tr.state["leasePlugin"] = "None"
	tr.emitLocked("AbortLease", []any{actor})
}

func (tr *pluginLifecycleTrace) OnCleanupOrphanHelm(pluginID string) {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	tr.state["liveHelmState"].(map[string]string)[pluginID] = "Uninstalling"
	tr.emitLocked("CleanupOrphanedHelmRelease", []any{pluginID})
}

func (tr *pluginLifecycleTrace) fluxConverge(targetRev int, orphanOnPrune bool) {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	tr.state["fluxGitRev"] = targetRev
	tr.emitLocked("FluxFetchGit", []any{targetRev})
	tr.state["ksReconciling"] = true
	tr.emitLocked("FluxBeginReconcile", nil)
	tree := tr.state["gitTreeAtRev"].(map[string]map[string]bool)[revTag(targetRev)]
	helm := tr.state["liveHelmState"].(map[string]string)
	for _, p := range []string{"ext-dns-dhcp", "ai-jev-mcp"} {
		if tree[p] {
			if helm[p] != "Ready" {
				helm[p] = "Installing"
			}
		} else if helm[p] != "Absent" {
			if orphanOnPrune {
				helm[p] = "SuspendedOrphan"
			} else {
				helm[p] = "Uninstalling"
			}
		}
	}
	tr.state["ksAppliedRev"] = targetRev
	tr.state["ksReconciling"] = false
	for _, p := range []string{"ext-dns-dhcp", "ai-jev-mcp"} {
		tr.state["pluginCacheStatus"].(map[string]string)[p] = tr.computeStatusLocked(p)
	}
	route := tr.computeJevRouteLocked()
	tr.state["jevActiveRoute"] = route
	if route == "Harness" {
		tr.state["everHarnessJevActive"] = true
	}
	tr.emitLocked("FluxFinishReconcile", []any{orphanOnPrune})
}

func (tr *pluginLifecycleTrace) helmReady(p string) {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	tr.state["liveHelmState"].(map[string]string)[p] = "Ready"
	tr.state["pluginCacheStatus"].(map[string]string)[p] = tr.computeStatusLocked(p)
	route := tr.computeJevRouteLocked()
	tr.state["jevActiveRoute"] = route
	if route == "Harness" {
		tr.state["everHarnessJevActive"] = true
	}
	tr.emitLocked("HelmInstallReady", []any{p})
}

func (tr *pluginLifecycleTrace) helmRemoved(p string) {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	tr.state["liveHelmState"].(map[string]string)[p] = "Absent"
	tr.state["pluginCacheStatus"].(map[string]string)[p] = tr.computeStatusLocked(p)
	tr.emitLocked("HelmFinishUninstall", []any{p})
}

func (tr *pluginLifecycleTrace) retireLegacyJev() {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	tr.state["legacyJevReady"] = false
	tr.state["jevActiveRoute"] = tr.computeJevRouteLocked()
	tr.emitLocked("RetireLegacyJev", nil)
}

func (tr *pluginLifecycleTrace) write(t *testing.T) string {
	t.Helper()
	tr.mu.Lock()
	defer tr.mu.Unlock()
	p := filepath.Join(t.TempDir(), "plugin-lifecycle.ndjson")
	var content string
	for _, line := range tr.lines {
		content += line + "\n"
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatalf("write trace: %v", err)
	}
	return p
}

func pluginLifecycleTLAPaths(t *testing.T) (string, string) {
	t.Helper()
	candidates := []string{
		filepath.Join("..", "..", "..", "ark-planning", "specs", "tla"),
		filepath.Join("..", "..", "specs", "tla"),
	}
	for _, dir := range candidates {
		cfg := filepath.Join(dir, "PluginLifecycle.cfg")
		tla := filepath.Join(dir, "PluginLifecycle.tla")
		if _, err := os.Stat(tla); err == nil {
			if _, cErr := os.Stat(cfg); cErr == nil {
				return cfg, tla
			}
		}
	}
	t.Fatalf("PluginLifecycle.tla not found in %v", candidates)
	return "", ""
}

func assertPluginConform(t *testing.T, tracePath string) {
	t.Helper()
	cfg, tla := pluginLifecycleTLAPaths(t)
	cmd := exec.Command("everystate", "conform", "-config", cfg, "-trace", tracePath, tla)
	out, err := cmd.CombinedOutput()
	if err != nil {
		raw, _ := os.ReadFile(tracePath)
		t.Fatalf("everystate conform failed: %v\n%s\ntrace:\n%s", err, string(out), string(raw))
	}
}

func TestPluginLifecycleConformScenarios(t *testing.T) {
	ctx := context.Background()

	t.Run("enable_configure_disable_orphan_cleanup", func(t *testing.T) {
		tr := newPluginLifecycleTrace()
		store := cache.NewStore(true)
		eng, _ := gitengine.NewMemory(gitengine.NewMutexLease())
		fc := &fakePluginClusterClient{helmPresent: map[string]bool{}}
		mgr := NewManager(ManagerOptions{Store: store, Engine: eng, ClusterClient: fc, Observer: tr})

		if _, _, err := mgr.EnablePlugin(ctx, "op1", "127.0.0.1", &arkv1.EnablePluginRequest{Id: "ext-dns-dhcp"}); err != nil {
			t.Fatalf("enable: %v", err)
		}
		tr.fluxConverge(1, false)
		mgr.UpdateHelmReleaseRuntimeVersioned("ext-dns-dhcp", 1, HelmStateReady, true, "Ready")
		tr.helmReady("ext-dns-dhcp")

		if _, _, err := mgr.DisablePlugin(ctx, "op1", "127.0.0.1", &arkv1.DisablePluginRequest{Id: "ext-dns-dhcp"}); err != nil {
			t.Fatalf("disable: %v", err)
		}
		delRev, _ := eng.HeadRevision()
		tr.fluxConverge(2, true)
		mgr.UpdateHelmReleaseRuntimeVersioned("ext-dns-dhcp", 2, HelmStateSuspendedOrphan, false, "Orphan")
		fc.conv = FluxPluginConvergence{Ready: true, GitRevisionSHA: delRev, AppliedRevisionSHA: delRev}
		if err := mgr.ReconcileDisabledPluginHelmReleases(ctx); err != nil {
			t.Fatalf("reconcile: %v", err)
		}
		mgr.UpdateHelmReleaseRuntimeVersioned("ext-dns-dhcp", 3, HelmStateAbsent, false, "Removed")
		tr.helmRemoved("ext-dns-dhcp")

		assertPluginConform(t, tr.write(t))
	})

	t.Run("rapid_disable_reenable_race_and_jev_retire", func(t *testing.T) {
		tr := newPluginLifecycleTrace()
		store := cache.NewStore(true)
		eng, _ := gitengine.NewMemory(gitengine.NewMutexLease())
		fc := &fakePluginClusterClient{helmPresent: map[string]bool{}}
		mgr := NewManager(ManagerOptions{Store: store, Engine: eng, ClusterClient: fc, Observer: tr})

		if _, _, err := mgr.EnablePlugin(ctx, "op1", "127.0.0.1", &arkv1.EnablePluginRequest{Id: "ai-jev-mcp"}); err != nil {
			t.Fatalf("enable jev: %v", err)
		}
		tr.fluxConverge(1, false)
		mgr.UpdateHelmReleaseRuntimeVersioned("ai-jev-mcp", 1, HelmStateReady, true, "Ready")
		mgr.UpdatePodRuntimeVersioned("ai-jev-mcp", 1, 1, 1)
		tr.helmReady("ai-jev-mcp")
		tr.retireLegacyJev()

		if _, _, err := mgr.DisablePlugin(ctx, "op1", "127.0.0.1", &arkv1.DisablePluginRequest{Id: "ai-jev-mcp"}); err != nil {
			t.Fatalf("disable jev: %v", err)
		}
		delRev, _ := eng.HeadRevision()
		if _, _, err := mgr.EnablePlugin(ctx, "op2", "127.0.0.1", &arkv1.EnablePluginRequest{Id: "ai-jev-mcp"}); err != nil {
			t.Fatalf("reenable jev: %v", err)
		}
		fc.conv = FluxPluginConvergence{Ready: true, GitRevisionSHA: delRev, AppliedRevisionSHA: delRev}
		if err := mgr.ReconcileDisabledPluginHelmReleases(ctx); err != nil {
			t.Fatalf("reconcile: %v", err)
		}
		if len(fc.cleanupCalls) != 0 {
			t.Fatalf("expected 0 orphan cleanups after re-enable, got %v", fc.cleanupCalls)
		}
		assertPluginConform(t, tr.write(t))
	})
}
