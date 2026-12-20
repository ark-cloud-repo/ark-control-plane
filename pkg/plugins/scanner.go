package plugins

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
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
	ErrSecretInPlaintextConfig = errors.New("SECRET_IN_PLAINTEXT_CONFIG_FORBIDDEN")

	pluginIDRegex     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,48}[a-z0-9]$`)
	semverRegex       = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(-[a-zA-Z0-9.-]+)?$`)
	routePathRegex    = regexp.MustCompile(`^/extensions/`)
	secretKeyRegex    = regexp.MustCompile(`^[A-Z][A-Z0-9_]{1,63}$`)
	validCapabilities = map[string]bool{
		"kubeovn-read":    true,
		"kubeovn-write":   true,
		"kubevirt-read":   true,
		"kubevirt-write":  true,
		"csi-read":        true,
		"node-network-gw": true,
		"dns-dhcp-sync":   true,
		"warm-migration":  true,
		"cdi-upload":      true,
	}
	validTargetDomains = map[string]bool{
		"workload": true,
		"subnet":   true,
		"vpc":      true,
		"volume":   true,
		"node":     true,
	}
)

type HelmChartSpec struct {
	Repository string
	Name       string
	Version    string
	Namespace  string
}

type SecretSpec struct {
	Key          string
	Required     bool
	AutoGenerate bool
	Description  string
}

type CatalogEntry struct {
	Manifest       *arkv1.PluginManifest
	HelmChart      HelmChartSpec
	Secrets        []SecretSpec
	SettingsSchema map[string]any
}

type rawPluginManifest struct {
	APIVersion string       `yaml:"apiVersion"`
	Kind       string       `yaml:"kind"`
	Metadata   *rawMetadata `yaml:"metadata"`
	Spec       *rawSpec     `yaml:"spec"`
}

type rawMetadata struct {
	ID          string `yaml:"id"`
	DisplayName string `yaml:"displayName"`
	Version     string `yaml:"version"`
	Description string `yaml:"description"`
}

type rawSpec struct {
	HelmChart            *rawHelmChart   `yaml:"helmChart"`
	RequiredCapabilities []string        `yaml:"requiredCapabilities"`
	Secrets              []rawSecretSpec `yaml:"secrets"`
	UIHooks              *rawUIHooks     `yaml:"uiHooks"`
}

type rawHelmChart struct {
	Repository string `yaml:"repository"`
	Name       string `yaml:"name"`
	Version    string `yaml:"version"`
	Namespace  string `yaml:"namespace"`
}

type rawSecretSpec struct {
	Key          string `yaml:"key"`
	Required     bool   `yaml:"required"`
	AutoGenerate bool   `yaml:"autoGenerate"`
	Description  string `yaml:"description"`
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

func ParseCatalogEntryYAML(data []byte) (*CatalogEntry, error) {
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

	seenSecrets := make(map[string]bool, len(doc.Spec.Secrets))
	secrets := make([]SecretSpec, 0, len(doc.Spec.Secrets))
	secretStatuses := make([]*arkv1.PluginSecretKeyStatus, 0, len(doc.Spec.Secrets))
	for _, sec := range doc.Spec.Secrets {
		if !secretKeyRegex.MatchString(sec.Key) {
			return nil, fmt.Errorf("invalid secret key %q", sec.Key)
		}
		if seenSecrets[sec.Key] {
			return nil, fmt.Errorf("duplicate secret key %q", sec.Key)
		}
		seenSecrets[sec.Key] = true
		secrets = append(secrets, SecretSpec{
			Key:          sec.Key,
			Required:     sec.Required,
			AutoGenerate: sec.AutoGenerate,
			Description:  sec.Description,
		})
		secretStatuses = append(secretStatuses, &arkv1.PluginSecretKeyStatus{
			Key:         sec.Key,
			Configured:  false,
			Required:    sec.Required,
			Description: sec.Description,
		})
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

	chartNS := strings.TrimSpace(doc.Spec.HelmChart.Namespace)
	if chartNS == "" {
		chartNS = PluginsNamespace
	}
	chartRef := strings.TrimRight(doc.Spec.HelmChart.Repository, "/") + "/" + doc.Spec.HelmChart.Name + ":" + doc.Spec.HelmChart.Version

	manifest := &arkv1.PluginManifest{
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
		SecretKeys: secretStatuses,
	}

	return &CatalogEntry{
		Manifest: manifest,
		HelmChart: HelmChartSpec{
			Repository: doc.Spec.HelmChart.Repository,
			Name:       doc.Spec.HelmChart.Name,
			Version:    doc.Spec.HelmChart.Version,
			Namespace:  chartNS,
		},
		Secrets:        secrets,
		SettingsSchema: doc.Spec.UIHooks.SettingsSchema,
	}, nil
}

func ParsePluginYAML(data []byte) (*arkv1.PluginManifest, error) {
	entry, err := ParseCatalogEntryYAML(data)
	if err != nil {
		return nil, err
	}
	return entry.Manifest, nil
}

func ScanCatalogDir(dir string) ([]*CatalogEntry, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })

	var out []*CatalogEntry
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
		parsed, parseErr := ParseCatalogEntryYAML(data)
		if parseErr != nil {
			return nil, fmt.Errorf("validate %s: %w", yamlPath, parseErr)
		}
		out = append(out, parsed)
	}
	return out, nil
}

func ScanDir(dir string) ([]*arkv1.PluginManifest, error) {
	entries, err := ScanCatalogDir(dir)
	if err != nil {
		return nil, err
	}
	manifests := make([]*arkv1.PluginManifest, 0, len(entries))
	for _, entry := range entries {
		manifests = append(manifests, entry.Manifest)
	}
	return manifests, nil
}

func ScanAndRegister(dir string, store *cache.Store) (int, error) {
	entries, err := ScanCatalogDir(dir)
	if err != nil {
		return 0, err
	}
	registerCatalogEntries(entries, store)
	return len(entries), nil
}

func registerCatalogEntries(entries []*CatalogEntry, store *cache.Store) {
	if store == nil {
		return
	}
	for _, entry := range entries {
		m := entry.Manifest
		if existing, ok := store.GetPlugin(m.Id); ok && existing.Status != arkv1.PluginStatus_PLUGIN_STATUS_UNSPECIFIED {
			m.Status = existing.Status
			if existing.ConfigJson != "" {
				m.ConfigJson = existing.ConfigJson
			}
			m.StatusDetail = existing.StatusDetail
			m.ReadyPods = existing.ReadyPods
			m.DesiredPods = existing.DesiredPods
			m.ActiveEndpoint = existing.ActiveEndpoint
			m.HelmReleaseReady = existing.HelmReleaseReady
			m.LastReconciledAt = existing.LastReconciledAt
			if len(existing.SecretKeys) > 0 {
				m.SecretKeys = existing.SecretKeys
			}
		}
		store.UpsertPlugin(m)
	}
}

func normalizeSecretKeyName(raw string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(raw)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func ValidateConfigJSON(entry *CatalogEntry, configJSON string) (map[string]any, error) {
	trimmed := strings.TrimSpace(configJSON)
	if trimmed == "" || trimmed == "{}" {
		return map[string]any{}, nil
	}
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	var raw map[string]any
	if err := dec.Decode(&raw); err != nil {
		return nil, fmt.Errorf("invalid config_json: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("invalid config_json: unexpected trailing data")
	}
	if raw == nil {
		return nil, fmt.Errorf("invalid config_json: expected JSON object")
	}

	secretNorms := make(map[string]string)
	if entry != nil {
		for _, sec := range entry.Secrets {
			secretNorms[normalizeSecretKeyName(sec.Key)] = sec.Key
		}
	}
	if err := rejectPlaintextSecretsRecursive(raw, secretNorms); err != nil {
		return nil, err
	}

	out := make(map[string]any, len(raw))
	var props map[string]any
	if entry != nil && entry.SettingsSchema != nil {
		if rawProps, ok := entry.SettingsSchema["properties"].(map[string]any); ok {
			props = rawProps
		}
	}

	for key, val := range raw {
		if props != nil {
			propRaw, known := props[key]
			if !known {
				return nil, fmt.Errorf("unknown config key %q", key)
			}
			propSchema, ok := propRaw.(map[string]any)
			if ok {
				coerced, err := validateSchemaProperty(key, val, propSchema)
				if err != nil {
					return nil, err
				}
				out[key] = coerced
				continue
			}
		}
		out[key] = normalizeJSONNumber(val)
	}
	return out, nil
}

func isURLConfigKey(key string) bool {
	lower := strings.ToLower(strings.TrimSpace(key))
	return strings.HasSuffix(lower, "url") || strings.HasSuffix(lower, "endpoint")
}

func validateSafeConfigURL(key, raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return fmt.Errorf("%w: invalid url in config key %q", ErrSecretInPlaintextConfig, key)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("%w: config key %q must use http or https scheme", ErrSecretInPlaintextConfig, key)
	}
	if strings.TrimSpace(u.Host) == "" {
		return fmt.Errorf("%w: config key %q missing host", ErrSecretInPlaintextConfig, key)
	}
	if u.User != nil {
		return fmt.Errorf("%w: embedded credentials forbidden in config key %q", ErrSecretInPlaintextConfig, key)
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("%w: query or fragment forbidden in config key %q", ErrSecretInPlaintextConfig, key)
	}
	return nil
}

func rejectPlaintextSecretsRecursive(obj map[string]any, secretNorms map[string]string) error {
	for k, v := range obj {
		norm := normalizeSecretKeyName(k)
		if secKey, hit := secretNorms[norm]; hit {
			return fmt.Errorf("%w: key %q matches write-only secret %q", ErrSecretInPlaintextConfig, k, secKey)
		}
		switch typed := v.(type) {
		case string:
			if isURLConfigKey(k) {
				if err := validateSafeConfigURL(k, typed); err != nil {
					return err
				}
			} else if strings.Contains(typed, "://") {
				if u, err := url.Parse(strings.TrimSpace(typed)); err == nil {
					if u.User != nil || u.Fragment != "" {
						return fmt.Errorf("%w: embedded credentials or fragment forbidden in config key %q", ErrSecretInPlaintextConfig, k)
					}
					if u.RawQuery != "" {
						lq := strings.ToLower(u.RawQuery)
						for _, sk := range []string{"token=", "secret=", "password=", "apikey=", "api_key=", "key="} {
							if strings.Contains(lq, sk) {
								return fmt.Errorf("%w: sensitive query parameter forbidden in config key %q", ErrSecretInPlaintextConfig, k)
							}
						}
					}
				}
			}
		case map[string]any:
			if err := rejectPlaintextSecretsRecursive(typed, secretNorms); err != nil {
				return err
			}
		case []any:
			for _, elem := range typed {
				if sub, ok := elem.(map[string]any); ok {
					if err := rejectPlaintextSecretsRecursive(sub, secretNorms); err != nil {
						return err
					}
				}
			}
		}
	}
	return nil
}

func validateSchemaProperty(key string, val any, schema map[string]any) (any, error) {
	wantType, _ := schema["type"].(string)
	var normalized any
	switch wantType {
	case "string":
		s, ok := val.(string)
		if !ok {
			return nil, fmt.Errorf("config key %q must be a string", key)
		}
		normalized = s
	case "boolean":
		b, ok := val.(bool)
		if !ok {
			return nil, fmt.Errorf("config key %q must be a boolean", key)
		}
		normalized = b
	case "integer":
		switch num := val.(type) {
		case json.Number:
			i, err := num.Int64()
			if err != nil {
				return nil, fmt.Errorf("config key %q must be an integer", key)
			}
			normalized = i
		case float64:
			if num != float64(int64(num)) {
				return nil, fmt.Errorf("config key %q must be an integer", key)
			}
			normalized = int64(num)
		case int64:
			normalized = num
		case int:
			normalized = int64(num)
		default:
			return nil, fmt.Errorf("config key %q must be an integer", key)
		}
	default:
		normalized = normalizeJSONNumber(val)
	}
	if enumRaw, hasEnum := schema["enum"]; hasEnum {
		if enumSlice, ok := enumRaw.([]any); ok && len(enumSlice) > 0 {
			matched := false
			for _, candidate := range enumSlice {
				if fmt.Sprint(candidate) == fmt.Sprint(normalized) {
					matched = true
					break
				}
			}
			if !matched {
				return nil, fmt.Errorf("config key %q value %v is not in allowed enum", key, normalized)
			}
		}
	}
	return normalized, nil
}

func normalizeJSONNumber(v any) any {
	if num, ok := v.(json.Number); ok {
		if i, err := num.Int64(); err == nil {
			return i
		}
		if f, err := num.Float64(); err == nil {
			return f
		}
		return num.String()
	}
	return v
}
