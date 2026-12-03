package plugins

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
)

const validPluginYAML = `apiVersion: ark.cloudos.io/v1
kind: PluginManifest
metadata:
  id: bgp-evpn-sync
  displayName: BGP EVPN Synchronizer
  version: 1.2.0
  description: Synchronizes EVPN routes with Kube-OVN subnets.
spec:
  helmChart:
    repository: oci://ghcr.io/ark-cloud-os/charts
    name: bgp-evpn-sync
    version: 1.2.0
    namespace: ark-plugins
  requiredCapabilities:
    - kubeovn-read
    - node-network-gw
  uiHooks:
    sidebarMenu:
      - id: bgp-peers
        label: BGP Peers
        icon: network
        routePath: /extensions/bgp-evpn-sync
        order: 50
    inspectorTabs:
      - id: subnet-evpn
        targetDomain: subnet
        label: EVPN Routes
        schemaRef: ark.plugins.bgp.routes.v1
    settingsSchema:
      type: object
      properties:
        asn:
          type: integer
`

func TestScanAndRegisterValidPlugin(t *testing.T) {
	dir := t.TempDir()
	pluginDir := filepath.Join(dir, "bgp-evpn-sync")
	if err := os.MkdirAll(pluginDir, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := os.WriteFile(filepath.Join(pluginDir, "plugin.yaml"), []byte(validPluginYAML), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "empty-dir"), 0o755); err != nil {
		t.Fatalf("MkdirAll empty-dir: %v", err)
	}

	store := cache.NewStore(true)
	count, err := ScanAndRegister(dir, store)
	if err != nil {
		t.Fatalf("ScanAndRegister: %v", err)
	}
	if count != 1 {
		t.Fatalf("expected 1 plugin, got %d", count)
	}

	got, ok := store.GetPlugin("bgp-evpn-sync")
	if !ok {
		t.Fatalf("expected plugin bgp-evpn-sync in store")
	}
	if got.DisplayName != "BGP EVPN Synchronizer" || got.Version != "1.2.0" {
		t.Fatalf("unexpected metadata: %+v", got)
	}
	if got.ChartRef != "oci://ghcr.io/ark-cloud-os/charts/bgp-evpn-sync:1.2.0" {
		t.Fatalf("unexpected chart_ref: %q", got.ChartRef)
	}
	if got.Status != arkv1.PluginStatus_PLUGIN_STATUS_AVAILABLE {
		t.Fatalf("expected AVAILABLE status, got %v", got.Status)
	}
	if got.UiHooks == nil || len(got.UiHooks.SidebarMenu) != 1 || len(got.UiHooks.InspectorTabs) != 1 {
		t.Fatalf("unexpected ui_hooks: %+v", got.UiHooks)
	}
	if got.UiHooks.SidebarMenu[0].RoutePath != "/extensions/bgp-evpn-sync" || got.UiHooks.SidebarMenu[0].Order != 50 {
		t.Fatalf("unexpected sidebar hook: %+v", got.UiHooks.SidebarMenu[0])
	}
	if !strings.Contains(got.UiHooks.SettingsSchemaJson, `"asn"`) {
		t.Fatalf("expected settings schema JSON, got %q", got.UiHooks.SettingsSchemaJson)
	}
}

func TestParsePluginYAMLValidationErrors(t *testing.T) {
	cases := []struct {
		name string
		yaml string
	}{
		{
			name: "wrong apiVersion",
			yaml: strings.Replace(validPluginYAML, "ark.cloudos.io/v1", "ark.cloudos.io/v2", 1),
		},
		{
			name: "wrong kind",
			yaml: strings.Replace(validPluginYAML, "PluginManifest", "Plugin", 1),
		},
		{
			name: "invalid id",
			yaml: strings.Replace(validPluginYAML, "id: bgp-evpn-sync", "id: Invalid_ID", 1),
		},
		{
			name: "invalid semver",
			yaml: strings.Replace(validPluginYAML, "version: 1.2.0", "version: v1.2", 1),
		},
		{
			name: "invalid capability",
			yaml: strings.Replace(validPluginYAML, "- kubeovn-read", "- root-exec", 1),
		},
		{
			name: "duplicate capability",
			yaml: strings.Replace(validPluginYAML, "- node-network-gw", "- kubeovn-read", 1),
		},
		{
			name: "invalid routePath",
			yaml: strings.Replace(validPluginYAML, "/extensions/bgp-evpn-sync", "/plugins/bgp-evpn-sync", 1),
		},
		{
			name: "invalid targetDomain",
			yaml: strings.Replace(validPluginYAML, "targetDomain: subnet", "targetDomain: cluster", 1),
		},
		{
			name: "negative order",
			yaml: strings.Replace(validPluginYAML, "order: 50", "order: -1", 1),
		},
		{
			name: "unknown root property",
			yaml: validPluginYAML + "\nextraField: forbidden\n",
		},
		{
			name: "unknown metadata property",
			yaml: strings.Replace(validPluginYAML, "  version: 1.2.0", "  version: 1.2.0\n  author: rogue", 1),
		},
		{
			name: "missing uiHooks",
			yaml: `apiVersion: ark.cloudos.io/v1
kind: PluginManifest
metadata:
  id: valid-plugin
  displayName: Valid Plugin
  version: 1.0.0
spec:
  helmChart:
    repository: oci://ghcr.io/ark-cloud-os/charts
    name: valid-plugin
    version: 1.0.0
`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParsePluginYAML([]byte(tc.yaml)); err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
		})
	}
}
