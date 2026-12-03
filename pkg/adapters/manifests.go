package adapters

import (
	"fmt"
	"path"
	"sort"
	"strings"

	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"gopkg.in/yaml.v3"
)

type ManifestMetadata struct {
	Name        string            `yaml:"name"`
	Namespace   string            `yaml:"namespace"`
	Labels      map[string]string `yaml:"labels,omitempty"`
	Annotations map[string]string `yaml:"annotations,omitempty"`
}

type ManifestDocument struct {
	APIVersion string           `yaml:"apiVersion"`
	Kind       string           `yaml:"kind"`
	Metadata   ManifestMetadata `yaml:"metadata"`
	Spec       map[string]any   `yaml:"spec"`
}

func KindDir(kind arkv1.ResourceKind) (string, error) {
	switch kind {
	case arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE:
		return "virtual-machine", nil
	case arkv1.ResourceKind_RESOURCE_KIND_POD:
		return "pod", nil
	case arkv1.ResourceKind_RESOURCE_KIND_VPC:
		return "vpc", nil
	case arkv1.ResourceKind_RESOURCE_KIND_SUBNET:
		return "subnet", nil
	case arkv1.ResourceKind_RESOURCE_KIND_FLOATING_IP:
		return "floating-ip", nil
	case arkv1.ResourceKind_RESOURCE_KIND_VOLUME:
		return "volume", nil
	case arkv1.ResourceKind_RESOURCE_KIND_NODE_ROLES:
		return "node-roles", nil
	case arkv1.ResourceKind_RESOURCE_KIND_PLUGIN:
		return "plugin", nil
	default:
		return "", fmt.Errorf("unsupported resource kind: %v", kind)
	}
}

func KindDisplayName(kind arkv1.ResourceKind) string {
	switch kind {
	case arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE:
		return "VirtualMachine"
	case arkv1.ResourceKind_RESOURCE_KIND_POD:
		return "Pod"
	case arkv1.ResourceKind_RESOURCE_KIND_VPC:
		return "Vpc"
	case arkv1.ResourceKind_RESOURCE_KIND_SUBNET:
		return "Subnet"
	case arkv1.ResourceKind_RESOURCE_KIND_FLOATING_IP:
		return "FloatingIP"
	case arkv1.ResourceKind_RESOURCE_KIND_VOLUME:
		return "Volume"
	case arkv1.ResourceKind_RESOURCE_KIND_NODE_ROLES:
		return "NodeRoles"
	case arkv1.ResourceKind_RESOURCE_KIND_PLUGIN:
		return "Plugin"
	default:
		return "Unknown"
	}
}

func KindFromDir(dir string) arkv1.ResourceKind {
	switch dir {
	case "virtual-machine":
		return arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE
	case "pod":
		return arkv1.ResourceKind_RESOURCE_KIND_POD
	case "vpc":
		return arkv1.ResourceKind_RESOURCE_KIND_VPC
	case "subnet":
		return arkv1.ResourceKind_RESOURCE_KIND_SUBNET
	case "floating-ip":
		return arkv1.ResourceKind_RESOURCE_KIND_FLOATING_IP
	case "volume":
		return arkv1.ResourceKind_RESOURCE_KIND_VOLUME
	case "node-roles":
		return arkv1.ResourceKind_RESOURCE_KIND_NODE_ROLES
	case "plugin":
		return arkv1.ResourceKind_RESOURCE_KIND_PLUGIN
	default:
		return arkv1.ResourceKind_RESOURCE_KIND_UNSPECIFIED
	}
}

func NormalizeTenant(tenant string) string {
	t := strings.TrimSpace(tenant)
	if t == "" {
		return "system"
	}
	return t
}

func ResourceDirectory(tenant string, kind arkv1.ResourceKind, name string) (string, error) {
	kdir, err := KindDir(kind)
	if err != nil {
		return "", err
	}
	cleanName := strings.TrimSpace(name)
	if cleanName == "" || strings.Contains(cleanName, "/") || strings.Contains(cleanName, "..") {
		return "", fmt.Errorf("invalid resource name: %q", name)
	}
	return path.Join("tenants", NormalizeTenant(tenant), kdir, cleanName), nil
}

func ManifestPath(tenant string, kind arkv1.ResourceKind, name string) (string, error) {
	dir, err := ResourceDirectory(tenant, kind, name)
	if err != nil {
		return "", err
	}
	return path.Join(dir, "manifest.yaml"), nil
}

func BuildManifest(kind arkv1.ResourceKind, tenant, name string, spec map[string]any) ([]byte, error) {
	switch kind {
	case arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE:
		return BuildVirtualMachineYAML(tenant, name, spec)
	case arkv1.ResourceKind_RESOURCE_KIND_POD:
		return BuildPodYAML(tenant, name, spec)
	case arkv1.ResourceKind_RESOURCE_KIND_VPC:
		return BuildVpcYAML(tenant, name, spec)
	case arkv1.ResourceKind_RESOURCE_KIND_SUBNET:
		return BuildSubnetYAML(tenant, name, spec)
	case arkv1.ResourceKind_RESOURCE_KIND_FLOATING_IP:
		return BuildFloatingIPYAML(tenant, name, spec)
	case arkv1.ResourceKind_RESOURCE_KIND_VOLUME:
		return BuildVolumeYAML(tenant, name, spec)
	case arkv1.ResourceKind_RESOURCE_KIND_NODE_ROLES:
		return BuildNodeRolesYAML(tenant, name, spec)
	case arkv1.ResourceKind_RESOURCE_KIND_PLUGIN:
		return BuildPluginYAML(tenant, name, spec)
	default:
		return nil, fmt.Errorf("unsupported resource kind: %v", kind)
	}
}

func BuildVirtualMachineYAML(tenant, name string, spec map[string]any) ([]byte, error) {
	return marshalDoc("kubevirt.io/v1", "VirtualMachine", tenant, name, spec)
}

func BuildPodYAML(tenant, name string, spec map[string]any) ([]byte, error) {
	return marshalDoc("v1", "Pod", tenant, name, spec)
}

func BuildVpcYAML(tenant, name string, spec map[string]any) ([]byte, error) {
	return marshalDoc("kubeovn.io/v1", "Vpc", tenant, name, spec)
}

func BuildSubnetYAML(tenant, name string, spec map[string]any) ([]byte, error) {
	return marshalDoc("kubeovn.io/v1", "Subnet", tenant, name, spec)
}

func BuildFloatingIPYAML(tenant, name string, spec map[string]any) ([]byte, error) {
	return marshalDoc("kubeovn.io/v1", "FloatingIP", tenant, name, spec)
}

func BuildVolumeYAML(tenant, name string, spec map[string]any) ([]byte, error) {
	return marshalDoc("v1", "Volume", tenant, name, spec)
}

func BuildNodeRolesYAML(tenant, name string, spec map[string]any) ([]byte, error) {
	return marshalDoc("ark.cloud/v1", "NodeRoles", tenant, name, spec)
}

func BuildPluginYAML(tenant, name string, spec map[string]any) ([]byte, error) {
	return marshalDoc("ark.cloud/v1", "Plugin", tenant, name, spec)
}

func marshalDoc(apiVersion, kind, tenant, name string, spec map[string]any) ([]byte, error) {
	if strings.TrimSpace(name) == "" {
		return nil, fmt.Errorf("resource name is required")
	}
	ns := NormalizeTenant(tenant)
	annotations := map[string]string{
		"ark.cloud/tenant": ns,
	}
	if id := stringVal(spec, "id"); id != "" {
		annotations["ark.cloud/resource-id"] = id
	} else {
		annotations["ark.cloud/resource-id"] = name
	}
	normalizedSpec := normalizeMap(spec)
	doc := ManifestDocument{
		APIVersion: apiVersion,
		Kind:       kind,
		Metadata: ManifestMetadata{
			Name:        name,
			Namespace:   ns,
			Annotations: annotations,
		},
		Spec: normalizedSpec,
	}
	return yaml.Marshal(doc)
}

func ParseManifest(data []byte) (*ManifestDocument, error) {
	var doc ManifestDocument
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	if doc.APIVersion == "" || doc.Kind == "" || doc.Metadata.Name == "" {
		return nil, fmt.Errorf("manifest missing required apiVersion, kind, or metadata.name")
	}
	return &doc, nil
}

func ExtractRelations(doc *ManifestDocument) *arkv1.ResourceRelations {
	if doc == nil || doc.Spec == nil {
		return &arkv1.ResourceRelations{}
	}
	rel := &arkv1.ResourceRelations{
		VpcId:    stringVal(doc.Spec, "vpc_id"),
		SubnetId: stringVal(doc.Spec, "subnet_id"),
		NodeId:   stringVal(doc.Spec, "node_id"),
	}
	if rel.NodeId == "" {
		rel.NodeId = stringVal(doc.Spec, "node_name")
	}
	if vols, ok := doc.Spec["volume_ids"]; ok {
		rel.VolumeIds = stringSlice(vols)
	} else if vols, ok := doc.Spec["volumes"]; ok {
		if items, ok := vols.([]any); ok {
			for _, item := range items {
				if m, ok := item.(map[string]any); ok {
					if vid := stringVal(m, "volume_id"); vid != "" {
						rel.VolumeIds = append(rel.VolumeIds, vid)
					}
				}
			}
		}
	}
	if rel.SubnetId == "" {
		if nics, ok := doc.Spec["nics"].([]any); ok && len(nics) > 0 {
			if nic, ok := nics[0].(map[string]any); ok {
				rel.SubnetId = stringVal(nic, "subnet_id")
			}
		}
	}
	sort.Strings(rel.VolumeIds)
	return rel
}

func SummarizeDocument(doc *ManifestDocument) string {
	if doc == nil {
		return ""
	}
	switch doc.Kind {
	case "VirtualMachine", "Pod":
		vcpu := doc.Spec["vcpu"]
		mem := doc.Spec["memory_mib"]
		img := stringVal(doc.Spec, "image_ref")
		return fmt.Sprintf("%s %s (%v vCPU, %v MiB, %s)", doc.Kind, doc.Metadata.Name, vcpu, mem, img)
	case "Vpc":
		return fmt.Sprintf("VPC %s (%s)", doc.Metadata.Name, stringVal(doc.Spec, "cidr_block"))
	case "Subnet":
		return fmt.Sprintf("Subnet %s (%s, VLAN %v)", doc.Metadata.Name, stringVal(doc.Spec, "cidr_block"), doc.Spec["vlan_id"])
	case "FloatingIP":
		return fmt.Sprintf("FloatingIP %s -> %s", stringVal(doc.Spec, "floating_ip"), stringVal(doc.Spec, "workload_id"))
	case "Volume":
		return fmt.Sprintf("Volume %s (%v GiB, %s)", doc.Metadata.Name, doc.Spec["size_gib"], stringVal(doc.Spec, "pool_name"))
	case "NodeRoles":
		return fmt.Sprintf("NodeRoles %s", doc.Metadata.Name)
	case "Plugin":
		return fmt.Sprintf("Plugin %s (%s)", doc.Metadata.Name, stringVal(doc.Spec, "status"))
	default:
		return fmt.Sprintf("%s %s", doc.Kind, doc.Metadata.Name)
	}
}

func normalizeMap(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	keys := make([]string, 0, len(in))
	for k := range in {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		out[k] = normalizeValue(in[k])
	}
	return out
}

func normalizeValue(v any) any {
	switch typed := v.(type) {
	case map[string]any:
		return normalizeMap(typed)
	case []any:
		out := make([]any, len(typed))
		for i, item := range typed {
			out[i] = normalizeValue(item)
		}
		return out
	default:
		return v
	}
}

func stringVal(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	s, ok := v.(string)
	if ok {
		return s
	}
	return fmt.Sprint(v)
}

func stringSlice(v any) []string {
	switch typed := v.(type) {
	case []string:
		out := make([]string, len(typed))
		copy(out, typed)
		return out
	case []any:
		out := make([]string, 0, len(typed))
		for _, item := range typed {
			if s, ok := item.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}
