package plugins

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"gopkg.in/yaml.v3"
)

var (
	pluginIDRegex     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,48}[a-z0-9]$`)
	semverRegex       = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(-[a-zA-Z0-9.-]+)?$`)
	routePathRegex    = regexp.MustCompile(`^/extensions/`)
	validCapabilities = map[string]bool{
		"kubeovn-read":    true,
		"kubeovn-write":   true,
		"kubevirt-read":   true,
		"kubevirt-write":  true,
		"csi-read":        true,
		"node-network-gw": true,
		"dns-dhcp-sync":   true,
	}
	validTargetDomains = map[string]bool{
		"workload": true,
		"subnet":   true,
		"vpc":      true,
		"volume":   true,
		"node":     true,
	}
)

type rawPluginManifest struct {
	APIVersion string        `yaml:"apiVersion"`
	Kind       string        `yaml:"kind"`
	Metadata   *rawMetadata  `yaml:"metadata"`
	Spec       *rawSpec      `yaml:"spec"`
}

type rawMetadata struct {
	ID          string `yaml:"id"`
	DisplayName string `yaml:"displayName"`
	Version     string `yaml:"version"`
	Description string `yaml:"description"`
}

type rawSpec struct {
	HelmChart            *rawHelmChart `yaml:"helmChart"`
	RequiredCapabilities []string      `yaml:"requiredCapabilities"`
	UIHooks              *rawUIHooks   `yaml:"uiHooks"`
}

type rawHelmChart struct {
	Repository string `yaml:"repository"`
	Name       string `yaml:"name"`
	Version    string `yaml:"version"`
	Namespace  string `yaml:"namespace"`
}

type rawUIHooks struct {
	SidebarMenu    []rawSidebarMenu  `yaml:"sidebarMenu"`
	InspectorTabs  []rawInspectorTab `yaml:"inspectorTabs"`
	SettingsSchema map[string]any    `yaml:"settingsSchema"`
}

type rawSidebarMenu struct {
	ID        string `yaml:"id"`
	Label     string `yaml:"label"`
	Icon      string `yaml:"icon"`
	RoutePath string `yaml:"routePath"`
	Order     *int   `yaml:"order"`
}

type rawInspectorTab struct {
	ID           string `yaml:"id"`
	TargetDomain string `yaml:"targetDomain"`
	Label        string `yaml:"label"`
	SchemaRef    string `yaml:"schemaRef"`
}

func ParsePluginYAML(data []byte) (*arkv1.PluginManifest, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)

	var doc rawPluginManifest
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("decode plugin manifest: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("unexpected extra YAML document in plugin manifest")
	}

	if doc.APIVersion != "ark.cloudos.io/v1" {
		return nil, fmt.Errorf("invalid apiVersion %q: expected ark.cloudos.io/v1", doc.APIVersion)
	}
	if doc.Kind != "PluginManifest" {
		return nil, fmt.Errorf("invalid kind %q: expected PluginManifest", doc.Kind)
	}
	if doc.Metadata == nil {
		return nil, fmt.Errorf("metadata is required")
	}
	if !pluginIDRegex.MatchString(doc.Metadata.ID) {
		return nil, fmt.Errorf("metadata.id %q does not match required pattern", doc.Metadata.ID)
	}
	nameLen := utf8.RuneCountInString(doc.Metadata.DisplayName)
	if nameLen < 2 || nameLen > 64 {
		return nil, fmt.Errorf("metadata.displayName length must be between 2 and 64")
	}
	if !semverRegex.MatchString(doc.Metadata.Version) {
		return nil, fmt.Errorf("metadata.version %q is not valid semver", doc.Metadata.Version)
	}
	if utf8.RuneCountInString(doc.Metadata.Description) > 256 {
		return nil, fmt.Errorf("metadata.description exceeds 256 characters")
	}

	if doc.Spec == nil {
		return nil, fmt.Errorf("spec is required")
	}
	if doc.Spec.HelmChart == nil {
		return nil, fmt.Errorf("spec.helmChart is required")
	}
	if doc.Spec.HelmChart.Repository == "" || doc.Spec.HelmChart.Name == "" || doc.Spec.HelmChart.Version == "" {
		return nil, fmt.Errorf("spec.helmChart repository, name, and version are required")
	}
	if doc.Spec.UIHooks == nil {
		return nil, fmt.Errorf("spec.uiHooks is required")
	}

	seenCaps := make(map[string]bool, len(doc.Spec.RequiredCapabilities))
	for _, capName := range doc.Spec.RequiredCapabilities {
		if !validCapabilities[capName] {
			return nil, fmt.Errorf("unsupported capability %q", capName)
		}
		if seenCaps[capName] {
			return nil, fmt.Errorf("duplicate capability %q", capName)
		}
		seenCaps[capName] = true
	}

	sidebarHooks := make([]*arkv1.SidebarMenuHook, 0, len(doc.Spec.UIHooks.SidebarMenu))
	for _, item := range doc.Spec.UIHooks.SidebarMenu {
		if item.ID == "" || item.Label == "" || item.RoutePath == "" {
			return nil, fmt.Errorf("sidebarMenu item requires id, label, and routePath")
		}
		if !routePathRegex.MatchString(item.RoutePath) {
			return nil, fmt.Errorf("sidebarMenu routePath %q must start with /extensions/", item.RoutePath)
		}
		var order uint32
		if item.Order != nil {
			if *item.Order < 0 {
				return nil, fmt.Errorf("sidebarMenu order must be non-negative")
			}
			order = uint32(*item.Order)
		}
		sidebarHooks = append(sidebarHooks, &arkv1.SidebarMenuHook{
			Id:        item.ID,
			Label:     item.Label,
			Icon:      item.Icon,
			RoutePath: item.RoutePath,
			Order:     order,
		})
	}

	inspectorHooks := make([]*arkv1.InspectorTabHook, 0, len(doc.Spec.UIHooks.InspectorTabs))
	for _, tab := range doc.Spec.UIHooks.InspectorTabs {
		if tab.ID == "" || tab.Label == "" || tab.SchemaRef == "" || tab.TargetDomain == "" {
			return nil, fmt.Errorf("inspectorTabs item requires id, targetDomain, label, and schemaRef")
		}
		if !validTargetDomains[tab.TargetDomain] {
			return nil, fmt.Errorf("invalid inspectorTabs targetDomain %q", tab.TargetDomain)
		}
		inspectorHooks = append(inspectorHooks, &arkv1.InspectorTabHook{
			Id:           tab.ID,
			TargetDomain: tab.TargetDomain,
			Label:        tab.Label,
			SchemaRef:    tab.SchemaRef,
		})
	}

	var settingsJSON string
	if doc.Spec.UIHooks.SettingsSchema != nil {
		raw, err := json.Marshal(doc.Spec.UIHooks.SettingsSchema)
		if err != nil {
			return nil, fmt.Errorf("marshal settingsSchema: %w", err)
		}
		settingsJSON = string(raw)
	}

	chartRef := strings.TrimRight(doc.Spec.HelmChart.Repository, "/") + "/" + doc.Spec.HelmChart.Name + ":" + doc.Spec.HelmChart.Version

	return &arkv1.PluginManifest{
		Id:                   doc.Metadata.ID,
		DisplayName:          doc.Metadata.DisplayName,
		Version:              doc.Metadata.Version,
		Description:          doc.Metadata.Description,
		ChartRef:             chartRef,
		Status:               arkv1.PluginStatus_PLUGIN_STATUS_AVAILABLE,
		RequiredCapabilities: append([]string(nil), doc.Spec.RequiredCapabilities...),
		UiHooks: &arkv1.PluginUiHooks{
			SidebarMenu:        sidebarHooks,
			InspectorTabs:      inspectorHooks,
			SettingsSchemaJson: settingsJSON,
		},
		ConfigJson: "{}",
	}, nil
}

func ScanDir(dir string) ([]*arkv1.PluginManifest, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })

	var manifests []*arkv1.PluginManifest
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		yamlPath := filepath.Join(dir, entry.Name(), "plugin.yaml")
		data, readErr := os.ReadFile(yamlPath)
		if errors.Is(readErr, os.ErrNotExist) {
			continue
		}
		if readErr != nil {
			return nil, fmt.Errorf("read %s: %w", yamlPath, readErr)
		}
		m, parseErr := ParsePluginYAML(data)
		if parseErr != nil {
			return nil, fmt.Errorf("validate %s: %w", yamlPath, parseErr)
		}
		manifests = append(manifests, m)
	}
	return manifests, nil
}

func ScanAndRegister(dir string, store *cache.Store) (int, error) {
	manifests, err := ScanDir(dir)
	if err != nil {
		return 0, err
	}
	for _, m := range manifests {
		if existing, ok := store.GetPlugin(m.Id); ok && existing.Status != arkv1.PluginStatus_PLUGIN_STATUS_UNSPECIFIED {
			m.Status = existing.Status
			if existing.ConfigJson != "" {
				m.ConfigJson = existing.ConfigJson
			}
		}
		store.UpsertPlugin(m)
	}
	return len(manifests), nil
}
