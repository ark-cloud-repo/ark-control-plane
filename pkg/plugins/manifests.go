package plugins

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	PluginsNamespace            = "ark-plugins"
	PluginsGitKeepPath          = "plugins/.gitkeep"
	PluginsFluxKustomization    = "ark-plugins"
	FluxSystemNamespace         = "flux-system"
	HelmRepoName                = "ark-official-plugins"
	HelmRepoNamespace           = "flux-system"
	LabelManagedByArk           = "ark.cloudos.io/managed"
	LabelPluginID               = "ark.cloud/plugin-id"
	AnnotationFluxPrune         = "kustomize.toolkit.fluxcd.io/prune"
	AnnotationSecretRevision    = "ark.cloud/secret-revision"
	AnnotationPluginConfigJSON  = "ark.cloud/plugin-config-json"
	DefaultExtDnsDhcpEndpoint   = "http://ext-dns-dhcp.ark-plugins.svc.cluster.local:8091"
	DefaultFaasKataEndpoint     = "http://faas-kata.ark-plugins.svc.cluster.local:8092"
	DefaultAiJevMcpEndpoint     = "http://ai-jev-mcp.ark-plugins.svc.cluster.local:8093/mcp"
	DefaultWarmMigratorEndpoint = "http://warm-migrator.ark-plugins.svc.cluster.local:8090"
)

func PluginGitPath(id string) string {
	return "plugins/" + strings.TrimSpace(id) + "/helmrelease.yaml"
}

func PluginSecretName(id string) string {
	return "ark-plugin-" + strings.TrimSpace(id) + "-secrets"
}

type BuildHelmReleaseOptions struct {
	ClusterNodeIPs []string
}

func BuildPluginHelmReleaseYAML(entry *CatalogEntry, configMap map[string]any, secretRevision string) ([]byte, error) {
	return BuildPluginHelmReleaseYAMLWithOptions(entry, configMap, secretRevision, BuildHelmReleaseOptions{})
}

func BuildPluginHelmReleaseYAMLWithOptions(entry *CatalogEntry, configMap map[string]any, secretRevision string, opts BuildHelmReleaseOptions) ([]byte, error) {
	if entry == nil || entry.Manifest == nil {
		return nil, fmt.Errorf("plugin catalog entry is required")
	}
	id := strings.TrimSpace(entry.Manifest.Id)
	if !pluginIDRegex.MatchString(id) {
		return nil, fmt.Errorf("invalid plugin id %q", id)
	}
	rev := strings.TrimSpace(secretRevision)
	if rev == "" {
		return nil, fmt.Errorf("secret revision nonce is required for plugin %s", id)
	}
	if configMap == nil {
		configMap = map[string]any{}
	}
	secretName := PluginSecretName(id)
	values, err := buildChartValues(id, configMap, secretName, rev, opts)
	if err != nil {
		return nil, err
	}

	doc := map[string]any{
		"apiVersion": "helm.toolkit.fluxcd.io/v2",
		"kind":       "HelmRelease",
		"metadata": map[string]any{
			"name":      id,
			"namespace": PluginsNamespace,
			"labels": map[string]any{
				LabelManagedByArk: "true",
				LabelPluginID:     id,
			},
		},
		"spec": map[string]any{
			"interval": "24h",
			"timeout":  "5m",
			"suspend":  false,
			"chart": map[string]any{
				"spec": map[string]any{
					"chart":   entry.HelmChart.Name,
					"version": entry.HelmChart.Version,
					"sourceRef": map[string]any{
						"kind":      "HelmRepository",
						"name":      HelmRepoName,
						"namespace": HelmRepoNamespace,
					},
				},
			},
			"install": map[string]any{
				"crds": "CreateReplace",
				"remediation": map[string]any{
					"retries": 3,
				},
			},
			"upgrade": map[string]any{
				"crds": "CreateReplace",
				"remediation": map[string]any{
					"retries": 3,
				},
			},
			"values": values,
		},
	}

	raw, err := yaml.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("marshal HelmRelease for %s: %w", id, err)
	}
	return raw, nil
}

func buildChartValues(id string, cfg map[string]any, secretName, secretRevision string, opts BuildHelmReleaseOptions) (map[string]any, error) {
	values := map[string]any{
		"podAnnotations": map[string]any{
			AnnotationSecretRevision: secretRevision,
		},
		"auth": map[string]any{
			"existingSecret": secretName,
		},
	}
	switch id {
	case "ext-dns-dhcp":
		c := map[string]any{}
		if v, ok := stringValue(cfg, "domain"); ok && v != "" {
			c["domain"] = v
		} else if v, ok := stringValue(cfg, "corednsZone"); ok && v != "" {
			c["domain"] = v
		}
		if v, ok := int64Value(cfg, "leaseSeconds"); ok && v > 0 {
			c["leaseSeconds"] = v
		}
		if v, ok := stringValue(cfg, "keaEndpoint"); ok {
			if err := validateSafeConfigURL("keaEndpoint", v); err != nil {
				return nil, err
			}
			c["keaUrl"] = v
		}
		if v, ok := stringValue(cfg, "powerdnsApiUrl"); ok {
			if err := validateSafeConfigURL("powerdnsApiUrl", v); err != nil {
				return nil, err
			}
			c["powerdnsUrl"] = v
		}
		if v, ok := stringValue(cfg, "technitiumApiUrl"); ok {
			if err := validateSafeConfigURL("technitiumApiUrl", v); err != nil {
				return nil, err
			}
			c["technitiumUrl"] = v
		}
		if len(c) > 0 {
			values["config"] = c
		}
	case "ai-jev-mcp":
		c := map[string]any{}
		if v, ok := stringValue(cfg, "defaultTenant"); ok && v != "" {
			c["defaultTenant"] = v
		}
		if v, ok := boolValue(cfg, "dryRunOnly"); ok {
			c["dryRunOnly"] = v
		}
		if len(c) > 0 {
			values["config"] = c
		}
		values["gemini"] = map[string]any{
			"existingSecret": secretName,
		}
	case "faas-kata":
		if v, ok := stringValue(cfg, "runtimeClass"); ok && v != "" {
			values["runtimeClasses"] = map[string]any{
				"defaultRuntimeClassName": v,
			}
		}
		act := map[string]any{}
		if v, ok := int64Value(cfg, "idleTimeoutSec"); ok && v > 0 {
			act["defaultIdleTtlSeconds"] = v
		}
		if v, ok := int64Value(cfg, "maxConcurrency"); ok && v > 0 {
			act["defaultMaxConcurrency"] = v
		}
		if len(act) > 0 {
			values["activator"] = act
		}
	case "warm-migrator":
		c := map[string]any{}
		if v, ok := boolValue(cfg, "allowPrivateLan"); ok {
			c["allowPrivateLan"] = v
		}
		if v, ok := stringValue(cfg, "allowedCidrs"); ok {
			c["allowedCidrs"] = v
		}
		if len(opts.ClusterNodeIPs) > 0 {
			c["clusterNodeIps"] = strings.Join(opts.ClusterNodeIPs, ",")
		}
		if len(c) > 0 {
			values["config"] = c
		}
		p := map[string]any{}
		if v, ok := stringValue(cfg, "scratchStorageClass"); ok {
			p["storageClassName"] = v
		}
		if v, ok := int64Value(cfg, "scratchSizeGi"); ok && v > 0 {
			p["size"] = strconv.FormatInt(v, 10) + "Gi"
		}
		if len(p) > 0 {
			values["persistence"] = p
		}
	}
	return values, nil
}

func ExtractPluginConfigFromHelmReleaseYAML(id string, raw []byte) (configJSON string, secretRevision string, ok bool) {
	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return "{}", "", false
	}
	spec, _ := doc["spec"].(map[string]any)
	values, _ := spec["values"].(map[string]any)
	if values == nil {
		return "{}", "", true
	}
	if podAnns, _ := values["podAnnotations"].(map[string]any); podAnns != nil {
		if rev, isStr := podAnns[AnnotationSecretRevision].(string); isStr {
			secretRevision = strings.TrimSpace(rev)
		}
	}
	cfg := map[string]any{}
	switch strings.TrimSpace(id) {
	case "ext-dns-dhcp":
		if c, _ := values["config"].(map[string]any); c != nil {
			copyString(cfg, "domain", c, "domain")
			copyInt(cfg, "leaseSeconds", c, "leaseSeconds")
			copyString(cfg, "keaEndpoint", c, "keaUrl")
			copyString(cfg, "powerdnsApiUrl", c, "powerdnsUrl")
			copyString(cfg, "technitiumApiUrl", c, "technitiumUrl")
		}
	case "ai-jev-mcp":
		if c, _ := values["config"].(map[string]any); c != nil {
			copyString(cfg, "defaultTenant", c, "defaultTenant")
			copyBool(cfg, "dryRunOnly", c, "dryRunOnly")
		}
	case "faas-kata":
		if rc, _ := values["runtimeClasses"].(map[string]any); rc != nil {
			copyString(cfg, "runtimeClass", rc, "defaultRuntimeClassName")
		}
		if act, _ := values["activator"].(map[string]any); act != nil {
			copyInt(cfg, "idleTimeoutSec", act, "defaultIdleTtlSeconds")
			copyInt(cfg, "maxConcurrency", act, "defaultMaxConcurrency")
		}
	case "warm-migrator":
		if c, _ := values["config"].(map[string]any); c != nil {
			copyBool(cfg, "allowPrivateLan", c, "allowPrivateLan")
			copyString(cfg, "allowedCidrs", c, "allowedCidrs")
		}
		if p, _ := values["persistence"].(map[string]any); p != nil {
			copyString(cfg, "scratchStorageClass", p, "storageClassName")
			if sz, isStr := p["size"].(string); isStr && strings.HasSuffix(sz, "Gi") {
				if parsed, err := strconv.ParseInt(strings.TrimSuffix(sz, "Gi"), 10, 64); err == nil && parsed > 0 {
					cfg["scratchSizeGi"] = parsed
				}
			}
		}
	}
	if len(cfg) == 0 {
		return "{}", secretRevision, true
	}
	encoded, err := json.Marshal(cfg)
	if err != nil {
		return "{}", secretRevision, true
	}
	return string(encoded), secretRevision, true
}

func stringValue(m map[string]any, key string) (string, bool) {
	v, ok := m[key]
	if !ok {
		return "", false
	}
	s, isStr := v.(string)
	return strings.TrimSpace(s), isStr
}

func boolValue(m map[string]any, key string) (bool, bool) {
	v, ok := m[key]
	if !ok {
		return false, false
	}
	b, isBool := v.(bool)
	return b, isBool
}

func int64Value(m map[string]any, key string) (int64, bool) {
	v, ok := m[key]
	if !ok {
		return 0, false
	}
	switch n := v.(type) {
	case int64:
		return n, true
	case int:
		return int64(n), true
	case uint32:
		return int64(n), true
	case float64:
		if n == float64(int64(n)) {
			return int64(n), true
		}
	}
	return 0, false
}

func copyString(dst map[string]any, dstKey string, src map[string]any, srcKey string) {
	if s, ok := src[srcKey].(string); ok && strings.TrimSpace(s) != "" {
		dst[dstKey] = s
	}
}

func copyBool(dst map[string]any, dstKey string, src map[string]any, srcKey string) {
	if b, ok := src[srcKey].(bool); ok {
		dst[dstKey] = b
	}
}

func copyInt(dst map[string]any, dstKey string, src map[string]any, srcKey string) {
	switch n := src[srcKey].(type) {
	case int:
		dst[dstKey] = n
	case int64:
		dst[dstKey] = n
	case uint64:
		dst[dstKey] = n
	case float64:
		dst[dstKey] = int64(n)
	}
}
