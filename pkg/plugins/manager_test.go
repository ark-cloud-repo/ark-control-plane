package plugins

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	"github.com/ark-cloud-os/ark-control-plane/pkg/gitengine"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
)

type fakePluginClusterClient struct {
	preflightErr   error
	preflightCalls int
	conv           FluxPluginConvergence
	cleanupCalls   []string
	failCleanupErr error
	helmPresent    map[string]bool
}

func (f *fakePluginClusterClient) PreflightPluginUninstall(_ context.Context, _ *CatalogEntry) error {
	f.preflightCalls++
	return f.preflightErr
}

func (f *fakePluginClusterClient) ReadFluxPluginConvergence(_ context.Context) (FluxPluginConvergence, error) {
	return f.conv, nil
}

func (f *fakePluginClusterClient) CleanupOrphanedDisabledPluginHelmRelease(_ context.Context, entry *CatalogEntry) error {
	if f.failCleanupErr != nil {
		return f.failCleanupErr
	}
	f.cleanupCalls = append(f.cleanupCalls, entry.Manifest.Id)
	if f.helmPresent != nil {
		delete(f.helmPresent, entry.Manifest.Id)
	}
	return nil
}

func TestLoadEmbeddedCatalogHasFourOfficialPlugins(t *testing.T) {
	store := cache.NewStore(true)
	entries, err := LoadEmbeddedCatalog(store)
	if err != nil {
		t.Fatalf("LoadEmbeddedCatalog: %v", err)
	}
	if len(entries) != 4 {
		t.Fatalf("expected 4 embedded plugins, got %d", len(entries))
	}
	want := []string{"ai-jev-mcp", "ext-dns-dhcp", "faas-kata", "warm-migrator"}
	for _, id := range want {
		got, ok := store.GetPlugin(id)
		if !ok {
			t.Fatalf("missing embedded plugin %q", id)
		}
		if got.Status != arkv1.PluginStatus_PLUGIN_STATUS_AVAILABLE {
			t.Fatalf("expected plugin %q AVAILABLE, got %v", id, got.Status)
		}
		if len(got.SecretKeys) == 0 {
			t.Fatalf("expected plugin %q to declare secret_keys", id)
		}
	}
}

func TestValidateConfigRejectsPlaintextSecrets(t *testing.T) {
	entries, err := LoadEmbeddedEntries()
	if err != nil {
		t.Fatalf("LoadEmbeddedEntries: %v", err)
	}
	var jevEntry *CatalogEntry
	for _, e := range entries {
		if e.Manifest.Id == "ai-jev-mcp" {
			jevEntry = e
		}
	}
	if jevEntry == nil {
		t.Fatal("ai-jev-mcp entry missing")
	}
	for _, bad := range []string{
		`{"GEMINI_API_KEY":"secret-val"}`,
		`{"geminiApiKey":"secret-val"}`,
		`{"nested":{"jev_mcp_auth_token":"tok"}}`,
	} {
		if _, err := ValidateConfigJSON(jevEntry, bad); !errors.Is(err, ErrSecretInPlaintextConfig) {
			t.Fatalf("expected SECRET_IN_PLAINTEXT_CONFIG_FORBIDDEN for %s, got %v", bad, err)
		}
	}
	okMap, err := ValidateConfigJSON(jevEntry, `{"defaultTenant":"prod","dryRunOnly":true}`)
	if err != nil || okMap["defaultTenant"] != "prod" {
		t.Fatalf("expected valid config map, got %v err=%v", okMap, err)
	}
}

func TestEnableConfigureDisableAndFluxConvergedOrphanCleanup(t *testing.T) {
	ctx := context.Background()
	store := cache.NewStore(true)
	eng, err := gitengine.NewMemory(gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("NewMemory: %v", err)
	}
	fc := &fakePluginClusterClient{helmPresent: map[string]bool{}}
	secStore := NewMemorySecretStore()
	mgr := NewManager(ManagerOptions{
		Store:                store,
		Engine:               eng,
		SecretStore:          secStore,
		ClusterClient:        fc,
		StandaloneAutoSettle: false,
	})
	if err := mgr.EnsurePluginsGitSeed(ctx); err != nil {
		t.Fatalf("EnsurePluginsGitSeed: %v", err)
	}
	files, _ := eng.CurrentTreeFiles()
	if _, ok := files[PluginsGitKeepPath]; !ok {
		t.Fatalf("expected %s seeded", PluginsGitKeepPath)
	}

	secretVal := "super-secret-gemini-key-12345"
	p, _, err := mgr.EnablePlugin(ctx, "admin", "127.0.0.1", &arkv1.EnablePluginRequest{
		Id:           "ai-jev-mcp",
		ConfigJson:   `{"defaultTenant":"prod","dryRunOnly":true}`,
		SecretValues: map[string]string{"GEMINI_API_KEY": secretVal},
	})
	if err != nil {
		t.Fatalf("EnablePlugin: %v", err)
	}
	if p.Status != arkv1.PluginStatus_PLUGIN_STATUS_RECONCILING {
		t.Fatalf("expected RECONCILING in K8s mode until HelmRelease Ready, got %v", p.Status)
	}
	files, _ = eng.CurrentTreeFiles()
	rawHR := string(files[PluginGitPath("ai-jev-mcp")])
	if strings.Contains(rawHR, secretVal) {
		t.Fatalf("plaintext secret leaked into HelmRelease YAML")
	}
	sum := sha256.Sum256([]byte(secretVal))
	if strings.Contains(rawHR, hex.EncodeToString(sum[:])) {
		t.Fatalf("unsalted secret SHA-256 hash leaked into HelmRelease YAML")
	}
	if !strings.Contains(rawHR, AnnotationSecretRevision+": rev-") {
		t.Fatalf("expected opaque secret-revision nonce in HelmRelease YAML, got:\n%s", rawHR)
	}
	tok, hasTok, _ := secStore.ReadInternalSecretValue(ctx, "ai-jev-mcp", "JEV_MCP_AUTH_TOKEN")
	if !hasTok || len(tok) != 64 {
		t.Fatalf("expected auto-generated 32-byte hex bearer token, got len=%d has=%v", len(tok), hasTok)
	}

	mgr.UpdateHelmReleaseRuntimeVersioned("ai-jev-mcp", 1, HelmStateReady, true, "Ready")
	mgr.UpdatePodRuntimeVersioned("ai-jev-mcp", 1, 1, 1)
	if !mgr.IsPluginActive("ai-jev-mcp") {
		t.Fatalf("expected ai-jev-mcp ACTIVE after HelmRelease Ready")
	}

	_, _, err = mgr.UpdatePluginConfig(ctx, "admin", "127.0.0.1", &arkv1.UpdatePluginConfigRequest{
		Id:         "ai-jev-mcp",
		ConfigJson: `{"defaultTenant":"staging"}`,
	})
	if err != nil {
		t.Fatalf("UpdatePluginConfig: %v", err)
	}
	preserved, ok, _ := secStore.ReadInternalSecretValue(ctx, "ai-jev-mcp", "GEMINI_API_KEY")
	if !ok || preserved != secretVal {
		t.Fatalf("expected GEMINI_API_KEY preserved across config update")
	}

	fc.helmPresent["ai-jev-mcp"] = true
	p, _, err = mgr.DisablePlugin(ctx, "admin", "127.0.0.1", &arkv1.DisablePluginRequest{
		Id:           "ai-jev-mcp",
		PurgeSecrets: false,
	})
	if err != nil {
		t.Fatalf("DisablePlugin: %v", err)
	}
	if fc.preflightCalls != 1 {
		t.Fatalf("expected read-only preflight call, got %d", fc.preflightCalls)
	}
	if p.Status != arkv1.PluginStatus_PLUGIN_STATUS_RECONCILING {
		t.Fatalf("expected RECONCILING while HelmRelease still present, got %v", p.Status)
	}

	oldRev, _ := eng.HeadRevision()
	fc.conv = FluxPluginConvergence{Ready: false}
	if err := mgr.ReconcileDisabledPluginHelmReleases(ctx); err != nil {
		t.Fatalf("ReconcileDisabledPluginHelmReleases unconverged: %v", err)
	}
	if len(fc.cleanupCalls) != 0 {
		t.Fatalf("orphan cleanup must NOT run before Flux convergence")
	}

	fc.conv = FluxPluginConvergence{
		Ready:              true,
		GitRevisionSHA:     oldRev,
		AppliedRevisionSHA: oldRev,
	}
	if err := mgr.ReconcileDisabledPluginHelmReleases(ctx); err != nil {
		t.Fatalf("ReconcileDisabledPluginHelmReleases converged: %v", err)
	}
	if len(fc.cleanupCalls) != 1 || fc.cleanupCalls[0] != "ai-jev-mcp" {
		t.Fatalf("expected orphan cleanup for ai-jev-mcp, got %v", fc.cleanupCalls)
	}

	mgr.UpdateHelmReleaseRuntimeVersioned("ai-jev-mcp", 2, HelmStateAbsent, false, "Removed")
	got, _ := store.GetPlugin("ai-jev-mcp")
	if got.Status != arkv1.PluginStatus_PLUGIN_STATUS_DISABLED {
		t.Fatalf("expected DISABLED after HelmRelease removed, got %v", got.Status)
	}
}

func TestRapidDisableReenableRaceBlocksOrphanCleanup(t *testing.T) {
	ctx := context.Background()
	store := cache.NewStore(true)
	eng, _ := gitengine.NewMemory(gitengine.NewMutexLease())
	fc := &fakePluginClusterClient{helmPresent: map[string]bool{}}
	mgr := NewManager(ManagerOptions{
		Store:         store,
		Engine:        eng,
		ClusterClient: fc,
	})
	_, _, err := mgr.EnablePlugin(ctx, "admin", "127.0.0.1", &arkv1.EnablePluginRequest{Id: "ext-dns-dhcp"})
	if err != nil {
		t.Fatalf("Enable 1: %v", err)
	}
	mgr.UpdateHelmReleaseRuntimeVersioned("ext-dns-dhcp", 1, HelmStateReady, true, "Ready")
	_, _, err = mgr.DisablePlugin(ctx, "admin", "127.0.0.1", &arkv1.DisablePluginRequest{Id: "ext-dns-dhcp"})
	if err != nil {
		t.Fatalf("Disable: %v", err)
	}
	delRev, _ := eng.HeadRevision()
	_, _, err = mgr.EnablePlugin(ctx, "admin", "127.0.0.1", &arkv1.EnablePluginRequest{Id: "ext-dns-dhcp"})
	if err != nil {
		t.Fatalf("Enable 2: %v", err)
	}

	fc.conv = FluxPluginConvergence{
		Ready:              true,
		GitRevisionSHA:     delRev,
		AppliedRevisionSHA: delRev,
	}
	if err := mgr.ReconcileDisabledPluginHelmReleases(ctx); err != nil {
		t.Fatalf("ReconcileDisabledPluginHelmReleases: %v", err)
	}
	if len(fc.cleanupCalls) != 0 {
		t.Fatalf("stale deletion convergence must NEVER delete re-enabled plugin, got %v", fc.cleanupCalls)
	}
}

func TestConfigURLSecretRejectionAndConditionalPurge(t *testing.T) {
	ctx := context.Background()
	entries, err := LoadEmbeddedEntries()
	if err != nil {
		t.Fatalf("LoadEmbeddedEntries: %v", err)
	}
	var dnsEntry *CatalogEntry
	for _, e := range entries {
		if e.Manifest.Id == "ext-dns-dhcp" {
			dnsEntry = e
		}
	}
	if dnsEntry == nil {
		t.Fatal("ext-dns-dhcp entry missing")
	}
	for _, bad := range []string{
		`{"keaEndpoint":"https://user:pass@192.168.100.10:8000"}`,
		`{"powerdnsApiUrl":"https://192.168.100.10:8081/?apikey=secret"}`,
		`{"technitiumApiUrl":"https://192.168.100.10:5380/?token=secret"}`,
	} {
		if _, err := ValidateConfigJSON(dnsEntry, bad); !errors.Is(err, ErrSecretInPlaintextConfig) {
			t.Fatalf("expected ErrSecretInPlaintextConfig for %s, got %v", bad, err)
		}
	}

	store := cache.NewStore(true)
	eng, _ := gitengine.NewMemory(gitengine.NewMutexLease())
	secStore := NewMemorySecretStore()
	mgr := NewManager(ManagerOptions{Store: store, Engine: eng, SecretStore: secStore})
	if _, _, err := mgr.EnablePlugin(ctx, "op1", "127.0.0.1", &arkv1.EnablePluginRequest{
		Id:           "ai-jev-mcp",
		SecretValues: map[string]string{"GEMINI_API_KEY": "key-v1"},
	}); err != nil {
		t.Fatalf("EnablePlugin: %v", err)
	}
	metaV1, ok, err := secStore.GetSecretMeta(ctx, "ai-jev-mcp")
	if err != nil || !ok {
		t.Fatalf("GetSecretMeta: ok=%v err=%v", ok, err)
	}
	if _, _, err := secStore.UpsertSecret(ctx, "ai-jev-mcp", nil, map[string]string{"GEMINI_API_KEY": "key-v2"}, nil); err != nil {
		t.Fatalf("UpsertSecret rotate: %v", err)
	}
	if err := secStore.DeleteSecretConditional(ctx, "ai-jev-mcp", metaV1); !errors.Is(err, ErrSecretModifiedConcurrently) {
		t.Fatalf("expected ErrSecretModifiedConcurrently on stale purge, got %v", err)
	}
	got, has, _ := secStore.ReadInternalSecretValue(ctx, "ai-jev-mcp", "GEMINI_API_KEY")
	if !has || got != "key-v2" {
		t.Fatalf("expected rotated secret key-v2 preserved, got %q (has=%v)", got, has)
	}
}
