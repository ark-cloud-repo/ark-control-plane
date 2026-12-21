package adapters

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"sort"
	"strconv"
	"strings"

	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"gopkg.in/yaml.v3"
)

type NormalizedWorkloadResources struct {
	VCPU        int
	MilliCPU    int64
	MemoryMiB   uint64
	RunStrategy string
	Stopped     bool
}

func parseRunStrategyValue(raw any) (string, bool, bool, error) {
	if raw == nil {
		return "", false, false, nil
	}
	s, ok := raw.(string)
	if !ok {
		return "", false, false, fmt.Errorf("run_strategy must be a string")
	}
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return "", false, false, nil
	}
	if strings.EqualFold(trimmed, "Always") {
		return "Always", false, true, nil
	}
	if strings.EqualFold(trimmed, "Halted") || strings.EqualFold(trimmed, "Stopped") {
		return "Halted", true, true, nil
	}
	return "", false, false, fmt.Errorf("unsupported run_strategy %q", trimmed)
}

func NormalizeWorkloadSpec(kind arkv1.ResourceKind, spec map[string]any) (NormalizedWorkloadResources, error) {
	switch kind {
	case arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE:
		var strategy string
		var stopped bool
		var hasStrategy bool
		if spec != nil {
			rsLower, stoppedLower, hasLower, err := parseRunStrategyValue(spec["run_strategy"])
			if err != nil {
				return NormalizedWorkloadResources{}, err
			}
			rsCamel, stoppedCamel, hasCamel, err := parseRunStrategyValue(spec["runStrategy"])
			if err != nil {
				return NormalizedWorkloadResources{}, err
			}
			if hasLower && hasCamel && rsLower != rsCamel {
				return NormalizedWorkloadResources{}, fmt.Errorf("conflicting VM power fields: run_strategy and runStrategy disagree")
			}
			if hasLower {
				strategy, stopped, hasStrategy = rsLower, stoppedLower, true
			} else if hasCamel {
				strategy, stopped, hasStrategy = rsCamel, stoppedCamel, true
			}
			if rawRunning, hasRunning := spec["running"]; hasRunning && rawRunning != nil {
				b, ok := rawRunning.(bool)
				if !ok {
					return NormalizedWorkloadResources{}, fmt.Errorf("running must be a boolean")
				}
				runningStopped := !b
				if hasStrategy && stopped != runningStopped {
					return NormalizedWorkloadResources{}, fmt.Errorf("conflicting VM power fields: run_strategy=%s conflicts with running=%t", strategy, b)
				}
				if !hasStrategy {
					if b {
						strategy = "Always"
					} else {
						strategy = "Halted"
					}
					stopped = runningStopped
				}
			}
		}
		if strategy == "" {
			strategy = "Always"
			stopped = false
		}
		vcpu := intValAny(spec["vcpu"])
		if vcpu <= 0 {
			vcpu = 1
		}
		memMiB := intValAny(spec["memory_mib"])
		if memMiB <= 0 {
			memMiB = 512
		}
		return NormalizedWorkloadResources{
			VCPU:        vcpu,
			MilliCPU:    int64(vcpu) * 1000,
			MemoryMiB:   uint64(memMiB),
			RunStrategy: strategy,
			Stopped:     stopped,
		}, nil
	case arkv1.ResourceKind_RESOURCE_KIND_POD:
		vcpu := intValAny(spec["vcpu"])
		if vcpu <= 0 {
			vcpu = 1
		}
		memMiB := intValAny(spec["memory_mib"])
		if memMiB <= 0 {
			memMiB = 256
		}
		return NormalizedWorkloadResources{
			VCPU:      vcpu,
			MilliCPU:  int64(vcpu) * 1000,
			MemoryMiB: uint64(memMiB),
		}, nil
	default:
		return NormalizedWorkloadResources{}, fmt.Errorf("unsupported workload resource kind: %v", kind)
	}
}

const DefaultVMContainerDiskImage = "quay.io/kubevirt/cirros-container-disk-demo:latest"

type ManifestMetadata struct {
	Name        string            `yaml:"name"`
	Namespace   string            `yaml:"namespace,omitempty"`
	Labels      map[string]string `yaml:"labels,omitempty"`
	Annotations map[string]string `yaml:"annotations,omitempty"`
}

type ManifestDocument struct {
	APIVersion string            `yaml:"apiVersion"`
	Kind       string            `yaml:"kind"`
	Metadata   ManifestMetadata  `yaml:"metadata"`
	Spec       map[string]any    `yaml:"spec,omitempty"`
	Data       map[string]string `yaml:"data,omitempty"`
	RoleRef    map[string]any    `yaml:"roleRef,omitempty"`
	Subjects   []map[string]any  `yaml:"subjects,omitempty"`
	RawSpec    map[string]any    `yaml:"-"`
}

func (d *ManifestDocument) ExplicitTenant() string {
	if d == nil {
		return ""
	}
	if d.Metadata.Annotations != nil {
		if t := strings.TrimSpace(d.Metadata.Annotations["ark.cloud/tenant"]); t != "" {
			return NormalizeTenant(t)
		}
	}
	if strings.TrimSpace(d.Metadata.Namespace) != "" {
		return NormalizeTenant(d.Metadata.Namespace)
	}
	return ""
}

func (d *ManifestDocument) EffectiveTenant() string {
	if explicit := d.ExplicitTenant(); explicit != "" {
		return explicit
	}
	return NormalizeTenant("")
}

func (d *ManifestDocument) isRealPluginConfigMap() bool {
	if d == nil || d.Kind != "ConfigMap" || d.Metadata.Annotations == nil {
		return false
	}
	return strings.TrimSpace(d.Metadata.Annotations["ark.cloud/kind"]) == "Plugin"
}

func (d *ManifestDocument) ValidateKindAnnotation() error {
	if d == nil || d.Metadata.Annotations == nil {
		return nil
	}
	rawAnn := strings.TrimSpace(d.Metadata.Annotations["ark.cloud/kind"])
	if rawAnn == "" {
		return nil
	}
	var annKind arkv1.ResourceKind
	switch rawAnn {
	case "VirtualMachine":
		annKind = arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE
	case "Pod":
		annKind = arkv1.ResourceKind_RESOURCE_KIND_POD
	case "Vpc":
		annKind = arkv1.ResourceKind_RESOURCE_KIND_VPC
	case "Subnet":
		annKind = arkv1.ResourceKind_RESOURCE_KIND_SUBNET
	case "FloatingIP":
		annKind = arkv1.ResourceKind_RESOURCE_KIND_FLOATING_IP
	case "Volume":
		annKind = arkv1.ResourceKind_RESOURCE_KIND_VOLUME
	case "NodeRoles":
		annKind = arkv1.ResourceKind_RESOURCE_KIND_NODE_ROLES
	case "Plugin":
		annKind = arkv1.ResourceKind_RESOURCE_KIND_PLUGIN
	default:
		return fmt.Errorf("manifest has unsupported ark.cloud/kind annotation %q", rawAnn)
	}
	actualKind := d.CanonicalArkKind()
	if actualKind != annKind {
		return fmt.Errorf("manifest kind %q (%s) conflicts with ark.cloud/kind annotation %q", d.Kind, KindDisplayName(actualKind), rawAnn)
	}
	return nil
}

func (d *ManifestDocument) ResolveOwnedTenant(expectedTenant string) (string, error) {
	return d.ResolveOwnedTenantForKind(expectedTenant, arkv1.ResourceKind_RESOURCE_KIND_UNSPECIFIED)
}

func (d *ManifestDocument) ResolveOwnedTenantForKind(expectedTenant string, expectedKind arkv1.ResourceKind) (string, error) {
	if d == nil {
		return "", fmt.Errorf("manifest document is nil")
	}
	if err := d.ValidateKindAnnotation(); err != nil {
		return "", err
	}
	if expectedKind != arkv1.ResourceKind_RESOURCE_KIND_UNSPECIFIED {
		actualKind := d.CanonicalArkKind()
		if actualKind != expectedKind {
			return "", fmt.Errorf("manifest kind %q (%s) does not match expected kind %s", d.Kind, KindDisplayName(actualKind), KindDisplayName(expectedKind))
		}
	}
	var annTenant, nsTenant string
	if d.Metadata.Annotations != nil {
		if t := strings.TrimSpace(d.Metadata.Annotations["ark.cloud/tenant"]); t != "" {
			annTenant = NormalizeTenant(t)
		}
	}
	if d.Kind == "Namespace" {
		if strings.TrimSpace(d.Metadata.Namespace) != "" {
			return "", fmt.Errorf("namespace manifest must not specify metadata.namespace %q", d.Metadata.Namespace)
		}
		nameTenant := NormalizeTenant(d.Metadata.Name)
		if annTenant != "" && annTenant != nameTenant {
			return "", fmt.Errorf("manifest tenant conflict between annotation %q and namespace name %q", annTenant, nameTenant)
		}
		nsTenant = nameTenant
	} else if ns := strings.TrimSpace(d.Metadata.Namespace); ns != "" {
		pluginSysException := expectedKind == arkv1.ResourceKind_RESOURCE_KIND_PLUGIN &&
			d.isRealPluginConfigMap() &&
			NormalizeTenant(ns) == "ark-system" &&
			annTenant != ""
		if !pluginSysException {
			nsTenant = NormalizeTenant(ns)
		}
	}
	if annTenant != "" && nsTenant != "" && annTenant != nsTenant {
		return "", fmt.Errorf("manifest tenant conflict between annotation %q and namespace %q", annTenant, nsTenant)
	}
	trimmedExpected := strings.TrimSpace(expectedTenant)
	if trimmedExpected == "" {
		if annTenant != "" {
			return annTenant, nil
		}
		if nsTenant != "" {
			return nsTenant, nil
		}
		return NormalizeTenant(""), nil
	}
	expected := NormalizeTenant(trimmedExpected)
	if annTenant != "" && annTenant != expected {
		return "", fmt.Errorf("manifest tenant mismatch: expected %q, got annotation %q", expected, annTenant)
	}
	if nsTenant != "" && nsTenant != expected {
		return "", fmt.Errorf("manifest tenant mismatch: expected %q, got namespace %q", expected, nsTenant)
	}
	return expected, nil
}

func TenantFromManifestPath(p string) (string, bool) {
	clean := path.Clean(strings.TrimPrefix(strings.TrimSpace(p), "/"))
	parts := strings.Split(clean, "/")
	if len(parts) >= 2 && parts[0] == "tenants" && strings.TrimSpace(parts[1]) != "" {
		return NormalizeTenant(parts[1]), true
	}
	return "", false
}

func ParseManagedManifestPath(p string) (string, arkv1.ResourceKind, bool, bool) {
	clean := path.Clean(strings.TrimPrefix(strings.TrimSpace(p), "/"))
	parts := strings.Split(clean, "/")
	if len(parts) == 3 && parts[0] == "tenants" && strings.TrimSpace(parts[1]) != "" && parts[2] == "namespace.yaml" {
		return NormalizeTenant(parts[1]), arkv1.ResourceKind_RESOURCE_KIND_UNSPECIFIED, true, true
	}
	if len(parts) == 5 && parts[0] == "tenants" && strings.TrimSpace(parts[1]) != "" && strings.TrimSpace(parts[3]) != "" && parts[4] == "manifest.yaml" {
		kind := KindFromDir(parts[2])
		if kind != arkv1.ResourceKind_RESOURCE_KIND_UNSPECIFIED {
			return NormalizeTenant(parts[1]), kind, false, true
		}
	}
	return "", arkv1.ResourceKind_RESOURCE_KIND_UNSPECIFIED, false, false
}

func IsManagedTenantManifestPath(p string) bool {
	return strings.HasSuffix(p, "/manifest.yaml") ||
		strings.HasSuffix(p, "/namespace.yaml") ||
		strings.HasSuffix(p, "/cloudinit-rbac.yaml") ||
		strings.HasSuffix(p, "/cdi-importer-deny-egress.yaml") ||
		strings.HasSuffix(p, "/cdi-clone-rbac.yaml")
}

func parseSpecialTenantFile(p string) (string, string, bool) {
	clean := path.Clean(strings.TrimPrefix(strings.TrimSpace(p), "/"))
	parts := strings.Split(clean, "/")
	if len(parts) == 3 && parts[0] == "tenants" && strings.TrimSpace(parts[1]) != "" {
		switch parts[2] {
		case "cloudinit-rbac.yaml", "cdi-importer-deny-egress.yaml", "cdi-clone-rbac.yaml":
			return NormalizeTenant(parts[1]), parts[2], true
		}
	}
	return "", "", false
}

func ParseOwnedManifest(p string, raw []byte) (*ManifestDocument, string, error) {
	doc, err := ParseManifest(raw)
	if err != nil {
		return nil, "", fmt.Errorf("%s: %w", p, err)
	}
	if specialTenant, specialFile, isSpecial := parseSpecialTenantFile(p); isSpecial {
		if specialFile == "cdi-clone-rbac.yaml" {
			if IsAutoManagedNamespaceExcluded(specialTenant) {
				return nil, "", fmt.Errorf("%s: cdi-clone-rbac forbidden for excluded tenant %q", p, specialTenant)
			}
			if kErr := doc.ValidateKindAnnotation(); kErr != nil {
				return nil, "", fmt.Errorf("%s: %w", p, kErr)
			}
			wantName := "ark-cdi-clone-" + specialTenant
			if strings.TrimSpace(doc.APIVersion) != "rbac.authorization.k8s.io/v1" ||
				doc.Kind != "RoleBinding" ||
				doc.Metadata.Name != wantName ||
				NormalizeTenant(doc.Metadata.Namespace) != "ark-images" {
				return nil, "", fmt.Errorf("%s: invalid cdi-clone-rbac RoleBinding metadata", p)
			}
			if doc.Metadata.Annotations == nil ||
				NormalizeTenant(doc.Metadata.Annotations["ark.cloud/tenant"]) != specialTenant ||
				strings.TrimSpace(doc.Metadata.Annotations["kustomize.toolkit.fluxcd.io/prune"]) != "disabled" ||
				doc.Metadata.Labels == nil ||
				NormalizeTenant(doc.Metadata.Labels["ark.cloud/tenant"]) != specialTenant {
				return nil, "", fmt.Errorf("%s: cdi-clone-rbac tenant labels/annotations and prune: disabled must match %q", p, specialTenant)
			}
			if stringVal(doc.RoleRef, "apiGroup") != "rbac.authorization.k8s.io" ||
				stringVal(doc.RoleRef, "kind") != "ClusterRole" ||
				stringVal(doc.RoleRef, "name") != "ark-cdi-image-cloner" {
				return nil, "", fmt.Errorf("%s: cdi-clone-rbac must reference ClusterRole/ark-cdi-image-cloner", p)
			}
			if len(doc.Subjects) != 1 ||
				stringVal(doc.Subjects[0], "kind") != "ServiceAccount" ||
				stringVal(doc.Subjects[0], "name") != "default" ||
				NormalizeTenant(stringVal(doc.Subjects[0], "namespace")) != specialTenant ||
				stringVal(doc.Subjects[0], "apiGroup") != "" {
				return nil, "", fmt.Errorf("%s: cdi-clone-rbac must bind only ServiceAccount %s/default", p, specialTenant)
			}
			return doc, specialTenant, nil
		}
		switch specialFile {
		case "cloudinit-rbac.yaml":
			if doc.Kind != "RoleBinding" || doc.Metadata.Name != "ark-cloudinit-secret-manager" || NormalizeTenant(doc.Metadata.Namespace) != specialTenant {
				return nil, "", fmt.Errorf("%s: invalid cloudinit-rbac RoleBinding metadata", p)
			}
			if stringVal(doc.RoleRef, "kind") != "ClusterRole" || stringVal(doc.RoleRef, "name") != "ark-cloudinit-secret-manager" {
				return nil, "", fmt.Errorf("%s: cloudinit-rbac must reference ClusterRole/ark-cloudinit-secret-manager", p)
			}
			if len(doc.Subjects) != 1 || stringVal(doc.Subjects[0], "kind") != "ServiceAccount" || stringVal(doc.Subjects[0], "name") != "ark-control-plane" || stringVal(doc.Subjects[0], "namespace") != "ark-system" {
				return nil, "", fmt.Errorf("%s: cloudinit-rbac must bind only ServiceAccount ark-system/ark-control-plane", p)
			}
		case "cdi-importer-deny-egress.yaml":
			if doc.Kind != "NetworkPolicy" || doc.Metadata.Name != "ark-cdi-importer-deny-egress" || NormalizeTenant(doc.Metadata.Namespace) != specialTenant {
				return nil, "", fmt.Errorf("%s: invalid cdi-importer-deny-egress NetworkPolicy metadata", p)
			}
		}
		tenant, rErr := doc.ResolveOwnedTenant(specialTenant)
		if rErr != nil {
			return nil, "", fmt.Errorf("%s: %w", p, rErr)
		}
		return doc, tenant, nil
	}
	pathTenant, pathKind, isNamespace, ok := ParseManagedManifestPath(p)
	if !ok {
		return nil, "", fmt.Errorf("%s: invalid managed manifest path", p)
	}
	if isNamespace {
		if doc.Kind != "Namespace" || NormalizeTenant(doc.Metadata.Name) != pathTenant {
			return nil, "", fmt.Errorf("%s: namespace manifest kind %q / name %q must match tenant %q", p, doc.Kind, doc.Metadata.Name, pathTenant)
		}
		tenant, err := doc.ResolveOwnedTenantForKind(pathTenant, arkv1.ResourceKind_RESOURCE_KIND_UNSPECIFIED)
		if err != nil {
			return nil, "", fmt.Errorf("%s: %w", p, err)
		}
		return doc, tenant, nil
	}
	tenant, err := doc.ResolveOwnedTenantForKind(pathTenant, pathKind)
	if err != nil {
		return nil, "", fmt.Errorf("%s: %w", p, err)
	}
	return doc, tenant, nil
}

type ValidatedTreeManifest struct {
	Path       string
	Doc        *ManifestDocument
	Tenant     string
	ResourceID string
}

func (d *ManifestDocument) ResourceID() string {
	if d == nil {
		return ""
	}
	if id := strings.TrimSpace(d.Metadata.Annotations["ark.cloud/resource-id"]); id != "" {
		return id
	}
	return strings.TrimSpace(d.Metadata.Name)
}

func ParseValidatedTreeManifests(files map[string][]byte) ([]ValidatedTreeManifest, error) {
	paths := make([]string, 0, len(files))
	for p := range files {
		if IsManagedTenantManifestPath(p) {
			paths = append(paths, p)
		}
	}
	sort.Strings(paths)

	seenWorkloads := make(map[string]string)
	seenVpcs := make(map[string]string)
	seenSubnets := make(map[string]string)
	seenVolumes := make(map[string]string)
	out := make([]ValidatedTreeManifest, 0, len(paths))

	for _, p := range paths {
		doc, tenant, err := ParseOwnedManifest(p, files[p])
		if err != nil {
			return nil, err
		}
		if !strings.HasSuffix(p, "/manifest.yaml") {
			continue
		}
		id := doc.ResourceID()
		switch doc.CanonicalArkKind() {
		case arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, arkv1.ResourceKind_RESOURCE_KIND_POD:
			if prev, dup := seenWorkloads[id]; dup {
				return nil, fmt.Errorf("%s: duplicate workload id %q (already defined in %s)", p, id, prev)
			}
			seenWorkloads[id] = p
		case arkv1.ResourceKind_RESOURCE_KIND_VPC:
			if prev, dup := seenVpcs[id]; dup {
				return nil, fmt.Errorf("%s: duplicate vpc id %q (already defined in %s)", p, id, prev)
			}
			seenVpcs[id] = p
		case arkv1.ResourceKind_RESOURCE_KIND_SUBNET:
			if prev, dup := seenSubnets[id]; dup {
				return nil, fmt.Errorf("%s: duplicate subnet id %q (already defined in %s)", p, id, prev)
			}
			seenSubnets[id] = p
		case arkv1.ResourceKind_RESOURCE_KIND_VOLUME:
			if prev, dup := seenVolumes[id]; dup {
				return nil, fmt.Errorf("%s: duplicate volume id %q (already defined in %s)", p, id, prev)
			}
			seenVolumes[id] = p
		}
		out = append(out, ValidatedTreeManifest{
			Path:       p,
			Doc:        doc,
			Tenant:     NormalizeTenant(tenant),
			ResourceID: id,
		})
	}
	return out, nil
}

func ValidateTreeTenantOwnership(files map[string][]byte) error {
	_, err := ParseValidatedTreeManifests(files)
	return err
}

func ParseVolumeAccessMode(raw string) arkv1.VolumeAccessMode {
	norm, _ := normalizeAccessMode(raw)
	if norm == "RWX" {
		return arkv1.VolumeAccessMode_VOLUME_ACCESS_MODE_RWX
	}
	return arkv1.VolumeAccessMode_VOLUME_ACCESS_MODE_RWO
}

func (d *ManifestDocument) CanonicalArkKind() arkv1.ResourceKind {
	if d == nil {
		return arkv1.ResourceKind_RESOURCE_KIND_UNSPECIFIED
	}
	switch d.Kind {
	case "VirtualMachine":
		return arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE
	case "Pod":
		return arkv1.ResourceKind_RESOURCE_KIND_POD
	case "Vpc":
		return arkv1.ResourceKind_RESOURCE_KIND_VPC
	case "Subnet":
		return arkv1.ResourceKind_RESOURCE_KIND_SUBNET
	case "FloatingIP", "IP":
		return arkv1.ResourceKind_RESOURCE_KIND_FLOATING_IP
	case "Volume", "PersistentVolumeClaim":
		return arkv1.ResourceKind_RESOURCE_KIND_VOLUME
	case "NodeRoles", "Node":
		return arkv1.ResourceKind_RESOURCE_KIND_NODE_ROLES
	case "Plugin":
		return arkv1.ResourceKind_RESOURCE_KIND_PLUGIN
	case "ConfigMap":
		if d.isRealPluginConfigMap() {
			return arkv1.ResourceKind_RESOURCE_KIND_PLUGIN
		}
		return arkv1.ResourceKind_RESOURCE_KIND_UNSPECIFIED
	default:
		return arkv1.ResourceKind_RESOURCE_KIND_UNSPECIFIED
	}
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

func IsSystemNamespace(ns string) bool {
	switch strings.TrimSpace(ns) {
	case "kube-system", "kube-public", "kube-node-lease", "flux-system", "ark-system", "ark-images", "kubevirt", "cdi", "local-path-storage", "system":
		return true
	default:
		return false
	}
}

func IsAutoManagedNamespaceExcluded(ns string) bool {
	trimmed := strings.TrimSpace(ns)
	return trimmed == "default" || IsSystemNamespace(trimmed)
}

func IsBuiltInVpcName(name string) bool {
	return strings.TrimSpace(name) == "ovn-cluster"
}

func IsBuiltInSubnetName(name string) bool {
	trimmed := strings.TrimSpace(name)
	return trimmed == "ovn-default" || trimmed == "join"
}

func IsSharedVpcName(name string) bool {
	return strings.TrimSpace(name) == "ovn-cluster"
}

func IsSharedSubnetName(name string) bool {
	return strings.TrimSpace(name) == "ovn-default"
}

func IsNamespacedResourceKind(kind arkv1.ResourceKind) bool {
	switch kind {
	case arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
		arkv1.ResourceKind_RESOURCE_KIND_POD,
		arkv1.ResourceKind_RESOURCE_KIND_VOLUME:
		return true
	default:
		return false
	}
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

func NamespaceManifestPath(tenant string) string {
	return path.Join("tenants", NormalizeTenant(tenant), "namespace.yaml")
}

func TenantCloudInitRBACPath(tenant string) string {
	return path.Join("tenants", NormalizeTenant(tenant), "cloudinit-rbac.yaml")
}

func TenantCDIImporterDenyEgressPath(tenant string) string {
	return path.Join("tenants", NormalizeTenant(tenant), "cdi-importer-deny-egress.yaml")
}

func TenantCDICloneRBACPath(tenant string) string {
	return path.Join("tenants", NormalizeTenant(tenant), "cdi-clone-rbac.yaml")
}

func BuildTenantCDICloneRoleBindingYAML(tenant string) ([]byte, error) {
	ns := NormalizeTenant(tenant)
	if IsAutoManagedNamespaceExcluded(ns) {
		return nil, fmt.Errorf("cdi-clone-rbac forbidden for excluded tenant %q", ns)
	}
	doc := ManifestDocument{
		APIVersion: "rbac.authorization.k8s.io/v1",
		Kind:       "RoleBinding",
		Metadata: ManifestMetadata{
			Name:      "ark-cdi-clone-" + ns,
			Namespace: "ark-images",
			Labels: map[string]string{
				"app.kubernetes.io/managed-by": "ark-control-plane",
				"ark.cloud/tenant":             ns,
			},
			Annotations: map[string]string{
				"ark.cloud/tenant":                  ns,
				"kustomize.toolkit.fluxcd.io/prune": "disabled",
			},
		},
		RoleRef: map[string]any{
			"apiGroup": "rbac.authorization.k8s.io",
			"kind":     "ClusterRole",
			"name":     "ark-cdi-image-cloner",
		},
		Subjects: []map[string]any{
			{
				"kind":      "ServiceAccount",
				"name":      "default",
				"namespace": ns,
			},
		},
	}
	return yaml.Marshal(doc)
}

func BuildTenantCloudInitRoleBindingYAML(tenant string) ([]byte, error) {
	ns := NormalizeTenant(tenant)
	doc := ManifestDocument{
		APIVersion: "rbac.authorization.k8s.io/v1",
		Kind:       "RoleBinding",
		Metadata: ManifestMetadata{
			Name:      "ark-cloudinit-secret-manager",
			Namespace: ns,
			Labels: map[string]string{
				"app.kubernetes.io/managed-by": "ark-control-plane",
				"ark.cloud/tenant":             ns,
			},
			Annotations: map[string]string{
				"ark.cloud/tenant":                  ns,
				"kustomize.toolkit.fluxcd.io/prune": "disabled",
			},
		},
		RoleRef: map[string]any{
			"apiGroup": "rbac.authorization.k8s.io",
			"kind":     "ClusterRole",
			"name":     "ark-cloudinit-secret-manager",
		},
		Subjects: []map[string]any{
			{
				"kind":      "ServiceAccount",
				"name":      "ark-control-plane",
				"namespace": "ark-system",
			},
		},
	}
	return yaml.Marshal(doc)
}

func BuildTenantCDIImporterDenyEgressYAML(tenant string) ([]byte, error) {
	ns := NormalizeTenant(tenant)
	doc := ManifestDocument{
		APIVersion: "networking.k8s.io/v1",
		Kind:       "NetworkPolicy",
		Metadata: ManifestMetadata{
			Name:      "ark-cdi-importer-deny-egress",
			Namespace: ns,
			Labels: map[string]string{
				"app.kubernetes.io/managed-by": "ark-control-plane",
				"ark.cloud/tenant":             ns,
			},
			Annotations: map[string]string{
				"ark.cloud/tenant":                  ns,
				"kustomize.toolkit.fluxcd.io/prune": "disabled",
			},
		},
		Spec: map[string]any{
			"podSelector": map[string]any{
				"matchLabels": map[string]any{
					"cdi.kubevirt.io": "importer",
				},
			},
			"policyTypes": []string{"Egress"},
			"egress":      []any{},
		},
	}
	return yaml.Marshal(doc)
}

func BuildNamespaceYAML(tenant string) ([]byte, error) {
	ns := NormalizeTenant(tenant)
	doc := ManifestDocument{
		APIVersion: "v1",
		Kind:       "Namespace",
		Metadata: ManifestMetadata{
			Name: ns,
			Labels: map[string]string{
				"app.kubernetes.io/managed-by":       "ark-control-plane",
				"ark.cloud/tenant":                   ns,
				"pod-security.kubernetes.io/audit":   "privileged",
				"pod-security.kubernetes.io/enforce": "privileged",
				"pod-security.kubernetes.io/warn":    "privileged",
			},
			Annotations: map[string]string{
				"ark.cloud/tenant":                  ns,
				"kustomize.toolkit.fluxcd.io/prune": "disabled",
			},
		},
	}
	return yaml.Marshal(doc)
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

func HasPlaintextSecretInSpec(spec map[string]any) bool {
	if len(spec) == 0 {
		return false
	}
	if strings.TrimSpace(stringVal(spec, "password")) != "" {
		return true
	}
	if rawInput, ok := spec["cloud_init_input"].(map[string]any); ok {
		if len(rawInput) > 0 {
			return true
		}
	}
	if rawCI, ok := spec["cloud_init"].(map[string]any); ok {
		if strings.TrimSpace(stringVal(rawCI, "password")) != "" {
			return true
		}
	}
	return false
}

func ExtractVMCloudInitSecretName(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	doc, err := ParseManifest(raw)
	if err != nil || doc == nil || doc.Kind != "VirtualMachine" {
		return ""
	}
	rawSpec := doc.RawSpec
	if rawSpec == nil {
		rawSpec = doc.Spec
	}
	for _, item := range nestedAnySlice(rawSpec, "template", "spec", "volumes") {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if cin, ok := m["cloudInitNoCloud"].(map[string]any); ok {
			if sr, ok := cin["secretRef"].(map[string]any); ok {
				if name := strings.TrimSpace(stringVal(sr, "name")); name != "" {
					return name
				}
			}
		}
	}
	if doc.Metadata.Annotations != nil {
		if name := strings.TrimSpace(doc.Metadata.Annotations["ark.cloud/cloud-init-secret"]); name != "" {
			return name
		}
	}
	if ci, ok := rawSpec["cloud_init"].(map[string]any); ok {
		return strings.TrimSpace(stringVal(ci, "secret_name"))
	}
	return ""
}

func ExtractGitCloudInitSecretsByTenant(files map[string][]byte) map[string]map[string]struct{} {
	out := make(map[string]map[string]struct{})
	for p, raw := range files {
		if !strings.HasPrefix(p, "tenants/") || !strings.HasSuffix(p, "/manifest.yaml") {
			continue
		}
		doc, err := ParseManifest(raw)
		if err != nil || doc == nil || doc.Kind != "VirtualMachine" {
			continue
		}
		tenant := doc.EffectiveTenant()
		addRef := func(name string) {
			trimmed := strings.TrimSpace(name)
			if trimmed == "" {
				return
			}
			if out[tenant] == nil {
				out[tenant] = make(map[string]struct{})
			}
			out[tenant][trimmed] = struct{}{}
		}
		if doc.Metadata.Annotations != nil {
			addRef(doc.Metadata.Annotations["ark.cloud/cloud-init-secret"])
		}
		rawSpec := doc.RawSpec
		if rawSpec == nil {
			rawSpec = doc.Spec
		}
		if ci, ok := rawSpec["cloud_init"].(map[string]any); ok {
			addRef(stringVal(ci, "secret_name"))
		}
		for _, item := range nestedAnySlice(rawSpec, "template", "spec", "volumes") {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if cin, ok := m["cloudInitNoCloud"].(map[string]any); ok {
				if sr, ok := cin["secretRef"].(map[string]any); ok {
					addRef(stringVal(sr, "name"))
				}
			}
		}
	}
	return out
}

func BuildVirtualMachineYAML(tenant, name string, spec map[string]any) ([]byte, error) {
	if strings.TrimSpace(name) == "" {
		return nil, fmt.Errorf("resource name is required")
	}
	if HasPlaintextSecretInSpec(spec) {
		return nil, fmt.Errorf("PLAINTEXT_SECRET_FORBIDDEN: plaintext cloud-init password must never be committed to Git")
	}
	norm, err := NormalizeWorkloadSpec(arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, spec)
	if err != nil {
		return nil, err
	}
	ns := NormalizeTenant(tenant)
	id := firstNonEmpty(stringVal(spec, "id"), name)
	vcpu := norm.VCPU
	memMiB := int(norm.MemoryMiB)
	imgRef := strings.TrimSpace(stringVal(spec, "image_ref"))
	imageID := strings.TrimSpace(stringVal(spec, "image_id"))
	imageFormat := strings.TrimSpace(stringVal(spec, "image_format"))
	imageSourceType := strings.TrimSpace(stringVal(spec, "image_source_type"))
	bootDiskGiB := intValAny(spec["boot_disk_gib"])
	imageMinDiskGiB := intValAny(spec["image_min_disk_gib"])
	bootStoragePool := strings.TrimSpace(stringVal(spec, "boot_storage_pool"))
	var cloudInitSecret, cloudInitUser string
	var cloudInitPasswordConfigured bool
	var cloudInitSSHKeys []string
	if rawCI, ok := spec["cloud_init"].(map[string]any); ok {
		cloudInitSecret = strings.TrimSpace(stringVal(rawCI, "secret_name"))
		cloudInitUser = strings.TrimSpace(stringVal(rawCI, "username"))
		cloudInitPasswordConfigured = boolValAny(rawCI["password_configured"])
		cloudInitSSHKeys = stringSlice(rawCI["ssh_authorized_keys"])
	}
	runStrategy := norm.RunStrategy
	gpuProfile := strings.TrimSpace(stringVal(spec, "gpu_profile"))
	nodeName := strings.TrimSpace(stringVal(spec, "node_name"))
	vpcID := strings.TrimSpace(stringVal(spec, "vpc_id"))
	subnetID := strings.TrimSpace(stringVal(spec, "subnet_id"))
	nics := normalizeSpecMapSlice(spec["nics"])
	if subnetID == "" && len(nics) > 0 {
		subnetID = strings.TrimSpace(stringVal(nics[0], "subnet_id"))
	}
	vols := normalizeSpecMapSlice(spec["volumes"])

	annotations := map[string]string{
		"ark.cloud/memory-mib":   strconv.Itoa(memMiB),
		"ark.cloud/resource-id":  id,
		"ark.cloud/run-strategy": runStrategy,
		"ark.cloud/tenant":       ns,
		"ark.cloud/vcpu":         strconv.Itoa(vcpu),
	}
	if imgRef != "" {
		annotations["ark.cloud/image-ref"] = imgRef
	}
	if imageID != "" {
		annotations["ark.cloud/image-id"] = imageID
	}
	if imageFormat != "" {
		annotations["ark.cloud/image-format"] = imageFormat
	}
	if imageSourceType != "" {
		annotations["ark.cloud/image-source-type"] = imageSourceType
	}
	if bootDiskGiB > 0 {
		annotations["ark.cloud/boot-disk-gib"] = strconv.Itoa(bootDiskGiB)
	}
	if bootStoragePool != "" {
		annotations["ark.cloud/boot-storage-pool"] = bootStoragePool
	}
	if cloudInitSecret != "" {
		annotations["ark.cloud/cloud-init-secret"] = cloudInitSecret
		if cloudInitUser != "" {
			annotations["ark.cloud/cloud-init-user"] = cloudInitUser
		}
		if cloudInitPasswordConfigured {
			annotations["ark.cloud/cloud-init-password-configured"] = "true"
		}
		if len(cloudInitSSHKeys) > 0 {
			if encoded, err := marshalCompactJSON(cloudInitSSHKeys); err == nil {
				annotations["ark.cloud/cloud-init-ssh-keys"] = encoded
			}
		}
	}
	if gpuProfile != "" {
		annotations["ark.cloud/gpu-profile"] = gpuProfile
	}
	if nodeName != "" {
		annotations["ark.cloud/node-name"] = nodeName
	}
	if vpcID != "" {
		annotations["ark.cloud/vpc-id"] = vpcID
	}
	if subnetID != "" {
		annotations["ark.cloud/subnet-id"] = subnetID
	}
	if len(nics) > 0 {
		if encoded, err := marshalCompactJSON(nics); err == nil {
			annotations["ark.cloud/nics"] = encoded
		}
	}
	if len(vols) > 0 {
		if encoded, err := marshalCompactJSON(vols); err == nil {
			annotations["ark.cloud/volumes"] = encoded
		}
	}

	templateAnns := map[string]string{
		"kubevirt.io/allow-pod-bridge-network-live-migration": "true",
	}
	if len(nics) > 0 {
		if ls := strings.TrimSpace(stringVal(nics[0], "subnet_id")); ls != "" {
			templateAnns["ovn.kubernetes.io/logical_switch"] = ls
		}
		if ip := strings.TrimSpace(stringVal(nics[0], "ip_address")); ip != "" {
			templateAnns["ovn.kubernetes.io/ip_address"] = ip
		}
		if mac := strings.TrimSpace(stringVal(nics[0], "mac_address")); mac != "" {
			templateAnns["ovn.kubernetes.io/mac_address"] = mac
		}
	} else if subnetID != "" {
		templateAnns["ovn.kubernetes.io/logical_switch"] = subnetID
	}

	iface := map[string]any{
		"bridge": map[string]any{},
		"name":   "default",
	}
	if len(nics) > 0 {
		if mac := strings.TrimSpace(stringVal(nics[0], "mac_address")); mac != "" {
			iface["macAddress"] = mac
		}
	}
	interfaces := []any{iface}
	networks := []any{
		map[string]any{
			"name": "default",
			"pod":  map[string]any{},
		},
	}
	seenNetNames := map[string]bool{"default": true}
	if len(nics) > 0 {
		if pName := clampDNS1123Label(sanitizeDNS1123Label(strings.TrimSpace(stringVal(nics[0], "nic_name"))), 63); pName != "" {
			seenNetNames[pName] = true
		}
	}
	seenProviders := map[string]bool{}
	for i := 1; i < len(nics); i++ {
		sub := strings.TrimSpace(stringVal(nics[i], "subnet_id"))
		netName := clampDNS1123Label(sanitizeDNS1123Label(firstNonEmpty(stringVal(nics[i], "nic_name"), fmt.Sprintf("net%d", i))), 63)
		if netName == "" || netName == "default" {
			netName = fmt.Sprintf("net%d", i)
		}
		if seenNetNames[netName] {
			return nil, fmt.Errorf("duplicate secondary NIC name %q after normalization", netName)
		}
		seenNetNames[netName] = true
		secIface := map[string]any{
			"bridge": map[string]any{},
			"name":   netName,
		}
		if mac := strings.TrimSpace(stringVal(nics[i], "mac_address")); mac != "" {
			secIface["macAddress"] = mac
		}
		interfaces = append(interfaces, secIface)
		multusNet := firstNonEmpty(sub, netName)
		provider := fmt.Sprintf("%s.%s.ovn.kubernetes.io", multusNet, ns)
		providerKey := strings.ToLower(provider)
		if seenProviders[providerKey] {
			return nil, fmt.Errorf("duplicate secondary NIC network provider %q for subnet/network %q", provider, multusNet)
		}
		seenProviders[providerKey] = true
		networks = append(networks, map[string]any{
			"name": netName,
			"multus": map[string]any{
				"networkName": ns + "/" + multusNet,
			},
		})
		if sub != "" {
			templateAnns[provider+"/logical_switch"] = sub
		}
		if ip := strings.TrimSpace(stringVal(nics[i], "ip_address")); ip != "" {
			templateAnns[provider+"/ip_address"] = ip
		}
		if mac := strings.TrimSpace(stringVal(nics[i], "mac_address")); mac != "" {
			templateAnns[provider+"/mac_address"] = mac
		}
	}

	var disks []any
	var vmVolumes []any
	var dvTemplates []any
	bootableCount := 0
	for _, v := range vols {
		if strings.TrimSpace(stringVal(v, "volume_id")) != "" {
			if boolValAny(v["bootable"]) {
				bootableCount++
			}
		}
	}
	if bootableCount > 1 {
		return nil, fmt.Errorf("at most one bootable volume is allowed, got %d", bootableCount)
	}

	isGoldenCatalogBoot := imageID != "" && !strings.EqualFold(imageSourceType, "IMAGE_SOURCE_TYPE_OCI") && !strings.EqualFold(imageFormat, "IMAGE_FORMAT_OCI")
	hasContainerDisk := !isGoldenCatalogBoot && (imgRef != "" || bootableCount == 0)
	nextBootOrder := 1
	if isGoldenCatalogBoot {
		if bootableCount > 0 {
			return nil, fmt.Errorf("cannot attach a bootable PVC volume when booting from catalog image %s", imageID)
		}
		if bootDiskGiB <= 0 {
			bootDiskGiB = 10
			if imageMinDiskGiB > bootDiskGiB {
				bootDiskGiB = imageMinDiskGiB
			}
		}
		if bootStoragePool == "" {
			return nil, fmt.Errorf("boot_storage_pool is required for golden catalog image %s", imageID)
		}
		if strings.EqualFold(imageFormat, "IMAGE_FORMAT_ISO") {
			isoGiB := imageMinDiskGiB
			if isoGiB <= 0 {
				isoGiB = bootDiskGiB
			}
			if isoGiB <= 0 {
				isoGiB = 1
			}
			isoDVName := suffixedDNS1123Label(name, "-iso", 63)
			rootDVName := suffixedDNS1123Label(name, "-root", 63)
			dvTemplates = append(dvTemplates,
				map[string]any{
					"metadata": map[string]any{"name": isoDVName},
					"spec": map[string]any{
						"sourceRef": map[string]any{
							"kind":      "DataSource",
							"name":      imageID,
							"namespace": "ark-images",
						},
						"storage": map[string]any{
							"accessModes":      []any{"ReadWriteOnce"},
							"storageClassName": bootStoragePool,
							"resources": map[string]any{
								"requests": map[string]any{"storage": fmt.Sprintf("%dGi", isoGiB)},
							},
						},
					},
				},
				map[string]any{
					"metadata": map[string]any{"name": rootDVName},
					"spec": map[string]any{
						"source": map[string]any{"blank": map[string]any{}},
						"storage": map[string]any{
							"accessModes":      []any{"ReadWriteOnce"},
							"storageClassName": bootStoragePool,
							"resources": map[string]any{
								"requests": map[string]any{"storage": fmt.Sprintf("%dGi", bootDiskGiB)},
							},
						},
					},
				},
			)
			disks = append(disks,
				map[string]any{
					"bootOrder": 1,
					"cdrom":     map[string]any{"bus": "sata"},
					"name":      "installmedia",
				},
				map[string]any{
					"bootOrder": 2,
					"disk":      map[string]any{"bus": "virtio"},
					"name":      "rootdisk",
				},
			)
			vmVolumes = append(vmVolumes,
				map[string]any{
					"name":       "installmedia",
					"dataVolume": map[string]any{"name": isoDVName},
				},
				map[string]any{
					"name":       "rootdisk",
					"dataVolume": map[string]any{"name": rootDVName},
				},
			)
			nextBootOrder = 3
		} else {
			bootDVName := suffixedDNS1123Label(name, "-boot", 63)
			dvTemplates = append(dvTemplates, map[string]any{
				"metadata": map[string]any{"name": bootDVName},
				"spec": map[string]any{
					"sourceRef": map[string]any{
						"kind":      "DataSource",
						"name":      imageID,
						"namespace": "ark-images",
					},
					"storage": map[string]any{
						"accessModes":      []any{"ReadWriteOnce"},
						"storageClassName": bootStoragePool,
						"resources": map[string]any{
							"requests": map[string]any{"storage": fmt.Sprintf("%dGi", bootDiskGiB)},
						},
					},
				},
			})
			disks = append(disks, map[string]any{
				"bootOrder": 1,
				"disk":      map[string]any{"bus": "virtio"},
				"name":      "bootdisk",
			})
			vmVolumes = append(vmVolumes, map[string]any{
				"name":       "bootdisk",
				"dataVolume": map[string]any{"name": bootDVName},
			})
			nextBootOrder = 2
		}
	} else {
		if hasContainerDisk && bootableCount > 0 {
			nextBootOrder = 3
		} else if hasContainerDisk || bootableCount > 0 {
			nextBootOrder = 2
		}
		if hasContainerDisk {
			diskImage := imgRef
			if diskImage == "" {
				diskImage = DefaultVMContainerDiskImage
			}
			containerBootOrder := 1
			if bootableCount > 0 {
				containerBootOrder = 2
			}
			disks = append(disks, map[string]any{
				"bootOrder": containerBootOrder,
				"disk":      map[string]any{"bus": "virtio"},
				"name":      "containerdisk",
			})
			vmVolumes = append(vmVolumes, map[string]any{
				"containerDisk": map[string]any{"image": diskImage},
				"name":          "containerdisk",
			})
		}
	}
	pvcIndex := 0
	for _, v := range vols {
		volID := strings.TrimSpace(stringVal(v, "volume_id"))
		if volID == "" {
			continue
		}
		diskName := clampDNS1123Label(fmt.Sprintf("vol-%d-%s", pvcIndex, sanitizeDNS1123Label(volID)), 63)
		pvcIndex++
		diskEntry := map[string]any{
			"disk": map[string]any{"bus": "virtio"},
			"name": diskName,
		}
		if boolValAny(v["bootable"]) {
			diskEntry["bootOrder"] = 1
		} else {
			diskEntry["bootOrder"] = nextBootOrder
			nextBootOrder++
		}
		disks = append(disks, diskEntry)
		vmVolumes = append(vmVolumes, map[string]any{
			"name": diskName,
			"persistentVolumeClaim": map[string]any{
				"claimName": volID,
			},
		})
	}
	if cloudInitSecret != "" {
		disks = append(disks, map[string]any{
			"disk": map[string]any{"bus": "virtio"},
			"name": "cloudinitdisk",
		})
		vmVolumes = append(vmVolumes, map[string]any{
			"name": "cloudinitdisk",
			"cloudInitNoCloud": map[string]any{
				"secretRef": map[string]any{"name": cloudInitSecret},
			},
		})
	}

	memStr := fmt.Sprintf("%dMi", memMiB)
	templateSpec := map[string]any{
		"domain": map[string]any{
			"cpu": map[string]any{
				"cores": vcpu,
			},
			"devices": map[string]any{
				"disks":      disks,
				"interfaces": interfaces,
			},
			"memory": map[string]any{
				"guest": memStr,
			},
			"resources": map[string]any{
				"requests": map[string]any{
					"memory": memStr,
				},
			},
		},
		"networks": networks,
		"volumes":  vmVolumes,
	}
	if nodeName != "" {
		templateSpec["nodeSelector"] = map[string]any{
			"kubernetes.io/hostname": nodeName,
		}
	}

	vmSpecBody := map[string]any{
		"runStrategy": runStrategy,
		"template": map[string]any{
			"metadata": map[string]any{
				"annotations": templateAnns,
				"labels": map[string]any{
					"ark.cloud/tenant":    ns,
					"kubevirt.io/domain":  name,
					"vm.kubevirt.io/name": name,
				},
			},
			"spec": templateSpec,
		},
	}
	if len(dvTemplates) > 0 {
		vmSpecBody["dataVolumeTemplates"] = dvTemplates
	}

	doc := ManifestDocument{
		APIVersion: "kubevirt.io/v1",
		Kind:       "VirtualMachine",
		Metadata: ManifestMetadata{
			Name:      name,
			Namespace: ns,
			Labels: map[string]string{
				"app.kubernetes.io/managed-by": "ark-control-plane",
				"ark.cloud/tenant":             ns,
			},
			Annotations: annotations,
		},
		Spec: normalizeMap(vmSpecBody),
	}
	return yaml.Marshal(doc)
}

func BuildPodYAML(tenant, name string, spec map[string]any) ([]byte, error) {
	if strings.TrimSpace(name) == "" {
		return nil, fmt.Errorf("resource name is required")
	}
	norm, err := NormalizeWorkloadSpec(arkv1.ResourceKind_RESOURCE_KIND_POD, spec)
	if err != nil {
		return nil, err
	}
	ns := NormalizeTenant(tenant)
	id := firstNonEmpty(stringVal(spec, "id"), name)
	vcpu := norm.VCPU
	memMiB := int(norm.MemoryMiB)
	imgRef := strings.TrimSpace(stringVal(spec, "image_ref"))
	containerImg := imgRef
	if containerImg == "" {
		containerImg = "nginx:1.27-alpine"
	}
	gpuProfile := strings.TrimSpace(stringVal(spec, "gpu_profile"))
	nodeName := strings.TrimSpace(stringVal(spec, "node_name"))
	vpcID := strings.TrimSpace(stringVal(spec, "vpc_id"))
	subnetID := strings.TrimSpace(stringVal(spec, "subnet_id"))
	nics := normalizeSpecMapSlice(spec["nics"])
	if subnetID == "" && len(nics) > 0 {
		subnetID = strings.TrimSpace(stringVal(nics[0], "subnet_id"))
	}
	vols := normalizeSpecMapSlice(spec["volumes"])

	annotations := map[string]string{
		"ark.cloud/memory-mib":  strconv.Itoa(memMiB),
		"ark.cloud/resource-id": id,
		"ark.cloud/tenant":      ns,
		"ark.cloud/vcpu":        strconv.Itoa(vcpu),
	}
	if imgRef != "" {
		annotations["ark.cloud/image-ref"] = imgRef
	}
	if gpuProfile != "" {
		annotations["ark.cloud/gpu-profile"] = gpuProfile
	}
	if nodeName != "" {
		annotations["ark.cloud/node-name"] = nodeName
	}
	if vpcID != "" {
		annotations["ark.cloud/vpc-id"] = vpcID
	}
	if subnetID != "" {
		annotations["ark.cloud/subnet-id"] = subnetID
	}
	if len(nics) > 0 {
		if encoded, err := marshalCompactJSON(nics); err == nil {
			annotations["ark.cloud/nics"] = encoded
		}
		if ls := strings.TrimSpace(stringVal(nics[0], "subnet_id")); ls != "" {
			annotations["ovn.kubernetes.io/logical_switch"] = ls
		}
		if ip := strings.TrimSpace(stringVal(nics[0], "ip_address")); ip != "" {
			annotations["ovn.kubernetes.io/ip_address"] = ip
		}
		if mac := strings.TrimSpace(stringVal(nics[0], "mac_address")); mac != "" {
			annotations["ovn.kubernetes.io/mac_address"] = mac
		}
		if len(nics) > 1 {
			seenNetNames := map[string]bool{"default": true}
			if pName := clampDNS1123Label(sanitizeDNS1123Label(strings.TrimSpace(stringVal(nics[0], "nic_name"))), 63); pName != "" {
				seenNetNames[pName] = true
			}
			seenProviders := map[string]bool{}
			var multusRefs []string
			for i := 1; i < len(nics); i++ {
				sub := strings.TrimSpace(stringVal(nics[i], "subnet_id"))
				netName := clampDNS1123Label(sanitizeDNS1123Label(firstNonEmpty(stringVal(nics[i], "nic_name"), fmt.Sprintf("net%d", i))), 63)
				if netName == "" || netName == "default" {
					netName = fmt.Sprintf("net%d", i)
				}
				if seenNetNames[netName] {
					return nil, fmt.Errorf("duplicate secondary NIC name %q after normalization", netName)
				}
				seenNetNames[netName] = true
				multusNet := firstNonEmpty(sub, netName)
				provider := fmt.Sprintf("%s.%s.ovn.kubernetes.io", multusNet, ns)
				providerKey := strings.ToLower(provider)
				if seenProviders[providerKey] {
					return nil, fmt.Errorf("duplicate secondary NIC network provider %q for subnet/network %q", provider, multusNet)
				}
				seenProviders[providerKey] = true
				multusRefs = append(multusRefs, ns+"/"+multusNet)
				if sub != "" {
					annotations[provider+"/logical_switch"] = sub
				}
				if ip := strings.TrimSpace(stringVal(nics[i], "ip_address")); ip != "" {
					annotations[provider+"/ip_address"] = ip
				}
				if mac := strings.TrimSpace(stringVal(nics[i], "mac_address")); mac != "" {
					annotations[provider+"/mac_address"] = mac
				}
			}
			if len(multusRefs) > 0 {
				annotations["k8s.v1.cni.cncf.io/networks"] = strings.Join(multusRefs, ",")
			}
		}
	} else if subnetID != "" {
		annotations["ovn.kubernetes.io/logical_switch"] = subnetID
	}
	if len(vols) > 0 {
		if encoded, err := marshalCompactJSON(vols); err == nil {
			annotations["ark.cloud/volumes"] = encoded
		}
	}

	memStr := fmt.Sprintf("%dMi", memMiB)
	cpuStr := strconv.Itoa(vcpu)
	resMap := map[string]any{
		"limits": map[string]any{
			"cpu":    cpuStr,
			"memory": memStr,
		},
		"requests": map[string]any{
			"cpu":    cpuStr,
			"memory": memStr,
		},
	}
	container := map[string]any{
		"image":     containerImg,
		"name":      "app",
		"resources": resMap,
	}
	var podVolumes []any
	var volumeMounts []any
	for i, v := range vols {
		volID := strings.TrimSpace(stringVal(v, "volume_id"))
		if volID == "" {
			continue
		}
		volName := clampDNS1123Label(fmt.Sprintf("vol-%d-%s", i, sanitizeDNS1123Label(volID)), 63)
		mountPath := strings.TrimSpace(stringVal(v, "mount_path"))
		if mountPath == "" {
			mountPath = "/mnt/" + volID
		}
		podVolumes = append(podVolumes, map[string]any{
			"name": volName,
			"persistentVolumeClaim": map[string]any{
				"claimName": volID,
			},
		})
		volumeMounts = append(volumeMounts, map[string]any{
			"mountPath": mountPath,
			"name":      volName,
		})
	}
	if len(volumeMounts) > 0 {
		container["volumeMounts"] = volumeMounts
	}

	podSpec := map[string]any{
		"containers":    []any{container},
		"restartPolicy": "Always",
	}
	if len(podVolumes) > 0 {
		podSpec["volumes"] = podVolumes
	}
	if nodeName != "" {
		podSpec["nodeSelector"] = map[string]any{
			"kubernetes.io/hostname": nodeName,
		}
	}

	doc := ManifestDocument{
		APIVersion: "v1",
		Kind:       "Pod",
		Metadata: ManifestMetadata{
			Name:      name,
			Namespace: ns,
			Labels: map[string]string{
				"app.kubernetes.io/managed-by": "ark-control-plane",
				"ark.cloud/tenant":             ns,
			},
			Annotations: annotations,
		},
		Spec: normalizeMap(podSpec),
	}
	return yaml.Marshal(doc)
}

func BuildVpcYAML(tenant, name string, spec map[string]any) ([]byte, error) {
	if strings.TrimSpace(name) == "" {
		return nil, fmt.Errorf("resource name is required")
	}
	ns := NormalizeTenant(tenant)
	id := firstNonEmpty(stringVal(spec, "id"), name)
	annotations := map[string]string{
		"ark.cloud/resource-id": id,
		"ark.cloud/tenant":      ns,
	}
	if cidr := strings.TrimSpace(stringVal(spec, "cidr_block")); cidr != "" {
		annotations["ark.cloud/cidr-block"] = cidr
	}
	if router := strings.TrimSpace(stringVal(spec, "router_name")); router != "" {
		annotations["ark.cloud/router-name"] = router
	}
	if vni := intValAny(spec["vni"]); vni > 0 {
		annotations["ark.cloud/vni"] = strconv.Itoa(vni)
	}
	if mtu := intValAny(spec["mtu"]); mtu > 0 {
		annotations["ark.cloud/mtu"] = strconv.Itoa(mtu)
	}
	doc := ManifestDocument{
		APIVersion: "kubeovn.io/v1",
		Kind:       "Vpc",
		Metadata: ManifestMetadata{
			Name: name,
			Labels: map[string]string{
				"app.kubernetes.io/managed-by": "ark-control-plane",
				"ark.cloud/tenant":             ns,
			},
			Annotations: annotations,
		},
	}
	return yaml.Marshal(doc)
}

func BuildSubnetYAML(tenant, name string, spec map[string]any) ([]byte, error) {
	if strings.TrimSpace(name) == "" {
		return nil, fmt.Errorf("resource name is required")
	}
	ns := NormalizeTenant(tenant)
	id := firstNonEmpty(stringVal(spec, "id"), name)
	vpcID := strings.TrimSpace(stringVal(spec, "vpc_id"))
	cidr := strings.TrimSpace(stringVal(spec, "cidr_block"))
	gw := strings.TrimSpace(stringVal(spec, "gateway_ip"))
	vlanID := intValAny(spec["vlan_id"])
	mtu := intValAny(spec["mtu"])
	natOutgoing := boolValAny(spec["nat_outgoing"])

	annotations := map[string]string{
		"ark.cloud/nat-outgoing": strconv.FormatBool(natOutgoing),
		"ark.cloud/resource-id":  id,
		"ark.cloud/tenant":       ns,
	}
	if vpcID != "" {
		annotations["ark.cloud/vpc-id"] = vpcID
	}
	if cidr != "" {
		annotations["ark.cloud/cidr-block"] = cidr
	}
	if gw != "" {
		annotations["ark.cloud/gateway-ip"] = gw
	}
	if vlanID > 0 {
		annotations["ark.cloud/vlan-id"] = strconv.Itoa(vlanID)
	}
	if mtu > 0 {
		annotations["ark.cloud/mtu"] = strconv.Itoa(mtu)
	}
	if updateSeq := uint64ValAny(spec["update_seq"]); updateSeq > 0 {
		annotations["ark.cloud/update-seq"] = strconv.FormatUint(updateSeq, 10)
	}

	k8sVPC := vpcID
	if k8sVPC == "" {
		k8sVPC = "ovn-cluster"
	}
	k8sSpec := map[string]any{
		"cidrBlock":   cidr,
		"natOutgoing": natOutgoing,
		"protocol":    subnetProtocol(cidr),
		"vpc":         k8sVPC,
	}
	if gw != "" {
		k8sSpec["gateway"] = gw
	}

	doc := ManifestDocument{
		APIVersion: "kubeovn.io/v1",
		Kind:       "Subnet",
		Metadata: ManifestMetadata{
			Name: name,
			Labels: map[string]string{
				"app.kubernetes.io/managed-by": "ark-control-plane",
				"ark.cloud/tenant":             ns,
			},
			Annotations: annotations,
		},
		Spec: normalizeMap(k8sSpec),
	}
	return yaml.Marshal(doc)
}

func BuildFloatingIPYAML(tenant, name string, spec map[string]any) ([]byte, error) {
	if strings.TrimSpace(name) == "" {
		return nil, fmt.Errorf("resource name is required")
	}
	ns := NormalizeTenant(tenant)
	id := firstNonEmpty(stringVal(spec, "id"), name)
	fip := strings.TrimSpace(stringVal(spec, "floating_ip"))
	if fip == "" {
		fip = strings.TrimSpace(name)
	}
	workloadID := strings.TrimSpace(stringVal(spec, "workload_id"))
	nicName := strings.TrimSpace(stringVal(spec, "nic_name"))
	subnetID := strings.TrimSpace(stringVal(spec, "subnet_id"))

	annotations := map[string]string{
		"ark.cloud/floating-ip": fip,
		"ark.cloud/resource-id": id,
		"ark.cloud/tenant":      ns,
	}
	if workloadID != "" {
		annotations["ark.cloud/workload-id"] = workloadID
	}
	if nicName != "" {
		annotations["ark.cloud/nic-name"] = nicName
	}
	if subnetID != "" {
		annotations["ark.cloud/subnet-id"] = subnetID
	}

	k8sSpec := map[string]any{
		"ipAddress": fip,
		"namespace": ns,
	}
	if strings.Contains(fip, ":") {
		k8sSpec["v6IpAddress"] = fip
	} else {
		k8sSpec["v4IpAddress"] = fip
	}
	if workloadID != "" {
		k8sSpec["podName"] = workloadID
	}
	if subnetID != "" {
		k8sSpec["subnet"] = subnetID
	}

	k8sName := sanitizeDNS1123Subdomain(name)
	doc := ManifestDocument{
		APIVersion: "kubeovn.io/v1",
		Kind:       "IP",
		Metadata: ManifestMetadata{
			Name: k8sName,
			Labels: map[string]string{
				"app.kubernetes.io/managed-by": "ark-control-plane",
				"ark.cloud/tenant":             ns,
			},
			Annotations: annotations,
		},
		Spec: normalizeMap(k8sSpec),
	}
	return yaml.Marshal(doc)
}

func BuildVolumeYAML(tenant, name string, spec map[string]any) ([]byte, error) {
	if strings.TrimSpace(name) == "" {
		return nil, fmt.Errorf("resource name is required")
	}
	ns := NormalizeTenant(tenant)
	id := firstNonEmpty(stringVal(spec, "id"), name)
	poolName := strings.TrimSpace(stringVal(spec, "pool_name"))
	sizeGiB := intValAny(spec["size_gib"])
	if sizeGiB <= 0 {
		sizeGiB = 10
	}
	accessNorm, k8sMode := normalizeAccessMode(stringVal(spec, "access_mode"))
	srcImg := strings.TrimSpace(stringVal(spec, "source_image_url"))

	annotations := map[string]string{
		"ark.cloud/access-mode": accessNorm,
		"ark.cloud/resource-id": id,
		"ark.cloud/size-gib":    strconv.Itoa(sizeGiB),
		"ark.cloud/tenant":      ns,
	}
	if poolName != "" {
		annotations["ark.cloud/pool-name"] = poolName
	}
	if srcImg != "" {
		annotations["ark.cloud/source-image-url"] = srcImg
	}

	k8sSpec := map[string]any{
		"accessModes": []any{k8sMode},
		"resources": map[string]any{
			"requests": map[string]any{
				"storage": fmt.Sprintf("%dGi", sizeGiB),
			},
		},
	}
	if poolName != "" {
		k8sSpec["storageClassName"] = poolName
	}

	doc := ManifestDocument{
		APIVersion: "v1",
		Kind:       "PersistentVolumeClaim",
		Metadata: ManifestMetadata{
			Name:      name,
			Namespace: ns,
			Labels: map[string]string{
				"app.kubernetes.io/managed-by": "ark-control-plane",
				"ark.cloud/tenant":             ns,
			},
			Annotations: annotations,
		},
		Spec: normalizeMap(k8sSpec),
	}
	return yaml.Marshal(doc)
}

func BuildNodeRolesYAML(tenant, name string, spec map[string]any) ([]byte, error) {
	if strings.TrimSpace(name) == "" {
		return nil, fmt.Errorf("resource name is required")
	}
	ns := NormalizeTenant(tenant)
	id := firstNonEmpty(stringVal(spec, "id"), name)
	roles := stringSlice(spec["roles"])

	labels := map[string]string{
		"app.kubernetes.io/managed-by": "ark-control-plane",
		"ark.cloud/tenant":             ns,
	}
	for _, r := range roles {
		switch strings.ToUpper(strings.TrimSpace(r)) {
		case "CONTROLLER", "NODE_ROLE_CONTROLLER", "CONTROL-PLANE":
			labels["node-role.cloudos.io/controller"] = "true"
		case "NETWORK_GW", "NODE_ROLE_NETWORK_GW", "NETWORK-GW":
			labels["node-role.cloudos.io/network-gw"] = "true"
		case "STORAGE", "NODE_ROLE_STORAGE":
			labels["node-role.cloudos.io/storage"] = "true"
		case "COMPUTE", "NODE_ROLE_COMPUTE", "WORKER":
			labels["node-role.cloudos.io/compute"] = "true"
		}
	}

	annotations := map[string]string{
		"ark.cloud/kind":                    "NodeRoles",
		"ark.cloud/resource-id":             id,
		"ark.cloud/tenant":                  ns,
		"kustomize.toolkit.fluxcd.io/prune": "disabled",
	}
	if roles == nil {
		roles = []string{}
	}
	if encoded, err := marshalCompactJSON(roles); err == nil {
		annotations["ark.cloud/roles"] = encoded
	}
	if rawSeq := strings.TrimSpace(stringVal(spec, "update_seq")); rawSeq != "" && rawSeq != "0" {
		annotations["ark.cloud/update-seq"] = rawSeq
	} else if seq := uint64ValAny(spec["update_seq"]); seq > 0 {
		annotations["ark.cloud/update-seq"] = strconv.FormatUint(seq, 10)
	}

	doc := ManifestDocument{
		APIVersion: "v1",
		Kind:       "Node",
		Metadata: ManifestMetadata{
			Name:        name,
			Labels:      labels,
			Annotations: annotations,
		},
	}
	return yaml.Marshal(doc)
}

func BuildPluginYAML(tenant, name string, spec map[string]any) ([]byte, error) {
	if strings.TrimSpace(name) == "" {
		return nil, fmt.Errorf("resource name is required")
	}
	ns := NormalizeTenant(tenant)
	id := firstNonEmpty(stringVal(spec, "id"), name)
	status := strings.TrimSpace(stringVal(spec, "status"))
	configJSON := stringVal(spec, "config_json")

	data := make(map[string]string)
	if status != "" {
		data["status"] = status
	}
	if configJSON != "" {
		data["config_json"] = configJSON
	}

	doc := ManifestDocument{
		APIVersion: "v1",
		Kind:       "ConfigMap",
		Metadata: ManifestMetadata{
			Name:      sanitizeDNS1123Subdomain(name),
			Namespace: "ark-system",
			Labels: map[string]string{
				"app.kubernetes.io/managed-by": "ark-control-plane",
				"ark.cloud/tenant":             ns,
			},
			Annotations: map[string]string{
				"ark.cloud/kind":        "Plugin",
				"ark.cloud/resource-id": id,
				"ark.cloud/tenant":      ns,
			},
		},
		Data: data,
	}
	return yaml.Marshal(doc)
}

func ParseManifest(data []byte) (*ManifestDocument, error) {
	root, err := decodeSingleYAMLDocument(data)
	if err != nil {
		return nil, err
	}
	var doc ManifestDocument
	if err := root.Decode(&doc); err != nil {
		return nil, err
	}
	if doc.APIVersion == "" || doc.Kind == "" || doc.Metadata.Name == "" {
		return nil, fmt.Errorf("manifest missing required apiVersion, kind, or metadata.name")
	}
	if doc.Spec != nil {
		rawCopy := make(map[string]any, len(doc.Spec))
		for k, v := range doc.Spec {
			rawCopy[k] = v
		}
		doc.RawSpec = rawCopy
	} else {
		doc.RawSpec = nil
	}
	doc.Spec = normalizeMap(ExtractArkSpec(&doc))
	return &doc, nil
}

func ExtractArkSpec(doc *ManifestDocument) map[string]any {
	if doc == nil {
		return map[string]any{}
	}
	raw := doc.RawSpec
	if raw == nil {
		raw = doc.Spec
	}
	if raw == nil {
		raw = map[string]any{}
	}
	anns := doc.Metadata.Annotations
	out := make(map[string]any)

	id := firstNonEmpty(annVal(anns, "ark.cloud/resource-id"), stringVal(raw, "id"), doc.Metadata.Name)

	switch doc.CanonicalArkKind() {
	case arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE:
		for k, v := range raw {
			if k == "template" || k == "runStrategy" || k == "running" {
				continue
			}
			out[k] = v
		}
		out["id"] = id
		if vcpu := firstPositiveInt(intValAny(raw["vcpu"]), annIntVal(anns, "ark.cloud/vcpu"), nestedInt(raw, "template", "spec", "domain", "cpu", "cores")); vcpu > 0 {
			out["vcpu"] = vcpu
		}
		if mem := firstPositiveInt(intValAny(raw["memory_mib"]), annIntVal(anns, "ark.cloud/memory-mib"), nestedMemoryMiB(raw, "template", "spec", "domain", "memory", "guest"), nestedMemoryMiB(raw, "template", "spec", "domain", "resources", "requests", "memory")); mem > 0 {
			out["memory_mib"] = mem
		}
		if img := firstNonEmpty(stringVal(raw, "image_ref"), annVal(anns, "ark.cloud/image-ref"), extractContainerDiskImage(raw)); img != "" {
			out["image_ref"] = img
		}
		if imgID := firstNonEmpty(stringVal(raw, "image_id"), annVal(anns, "ark.cloud/image-id")); imgID != "" {
			out["image_id"] = imgID
		}
		if imgFmt := firstNonEmpty(stringVal(raw, "image_format"), annVal(anns, "ark.cloud/image-format")); imgFmt != "" {
			out["image_format"] = imgFmt
		}
		if imgSrc := firstNonEmpty(stringVal(raw, "image_source_type"), annVal(anns, "ark.cloud/image-source-type")); imgSrc != "" {
			out["image_source_type"] = imgSrc
		}
		if bootGiB := firstPositiveInt(intValAny(raw["boot_disk_gib"]), annIntVal(anns, "ark.cloud/boot-disk-gib")); bootGiB > 0 {
			out["boot_disk_gib"] = bootGiB
		}
		if bootPool := firstNonEmpty(stringVal(raw, "boot_storage_pool"), annVal(anns, "ark.cloud/boot-storage-pool")); bootPool != "" {
			out["boot_storage_pool"] = bootPool
		}
		if ciSecret := annVal(anns, "ark.cloud/cloud-init-secret"); ciSecret != "" {
			ciMap := map[string]any{
				"secret_name":         ciSecret,
				"username":            annVal(anns, "ark.cloud/cloud-init-user"),
				"password_configured": annVal(anns, "ark.cloud/cloud-init-password-configured") == "true",
			}
			if rawKeys := annVal(anns, "ark.cloud/cloud-init-ssh-keys"); rawKeys != "" {
				var keys []string
				if json.Unmarshal([]byte(rawKeys), &keys) == nil && len(keys) > 0 {
					ciMap["ssh_authorized_keys"] = stringSliceToAny(keys)
				}
			}
			out["cloud_init"] = ciMap
		}
		out["run_strategy"] = extractRunStrategy(raw, anns)
		if gpu := firstNonEmpty(stringVal(raw, "gpu_profile"), annVal(anns, "ark.cloud/gpu-profile")); gpu != "" {
			out["gpu_profile"] = gpu
		}
		if nn := firstNonEmpty(stringVal(raw, "node_name"), annVal(anns, "ark.cloud/node-name"), nestedStr(raw, "template", "spec", "nodeSelector", "kubernetes.io/hostname")); nn != "" {
			out["node_name"] = nn
		}
		if vpcID := firstNonEmpty(stringVal(raw, "vpc_id"), annVal(anns, "ark.cloud/vpc-id")); vpcID != "" {
			out["vpc_id"] = vpcID
		}
		if paused, ok := extractPausedFlag(raw, anns); ok && paused {
			out["paused"] = true
		}
		if rst := firstNonEmpty(stringVal(raw, "restart_requested_at"), nestedStr(raw, "template", "metadata", "annotations", "ark.cloud/restart-requested-at"), annVal(anns, "ark.cloud/restart-requested-at")); rst != "" {
			out["restart_requested_at"] = rst
		}
		nics := extractNICListFromSpecOrAnns(raw["nics"], annVal(anns, "ark.cloud/nics"), nestedMapString(raw, "template", "metadata", "annotations"))
		if len(nics) > 0 {
			out["nics"] = nics
		}
		subID := firstNonEmpty(stringVal(raw, "subnet_id"), annVal(anns, "ark.cloud/subnet-id"), nestedStr(raw, "template", "metadata", "annotations", "ovn.kubernetes.io/logical_switch"))
		if subID == "" && len(nics) > 0 {
			if m, ok := nics[0].(map[string]any); ok {
				subID = stringVal(m, "subnet_id")
			}
		}
		if subID != "" {
			out["subnet_id"] = subID
		}
		vols := extractVolumeListFromSpecOrAnns(raw["volumes"], annVal(anns, "ark.cloud/volumes"), nestedAnySlice(raw, "template", "spec", "volumes"))
		if len(vols) > 0 {
			out["volumes"] = vols
		}

	case arkv1.ResourceKind_RESOURCE_KIND_POD:
		for k, v := range raw {
			if k == "containers" || k == "restartPolicy" || k == "nodeSelector" || k == "volumes" {
				continue
			}
			out[k] = v
		}
		out["id"] = id
		if vcpu := firstPositiveInt(intValAny(raw["vcpu"]), annIntVal(anns, "ark.cloud/vcpu"), extractPodContainerCPU(raw)); vcpu > 0 {
			out["vcpu"] = vcpu
		}
		if mem := firstPositiveInt(intValAny(raw["memory_mib"]), annIntVal(anns, "ark.cloud/memory-mib"), extractPodContainerMem(raw)); mem > 0 {
			out["memory_mib"] = mem
		}
		if img := firstNonEmpty(stringVal(raw, "image_ref"), annVal(anns, "ark.cloud/image-ref"), extractPodContainerImage(raw)); img != "" {
			out["image_ref"] = img
		}
		out["run_strategy"] = extractRunStrategy(raw, anns)
		if gpu := firstNonEmpty(stringVal(raw, "gpu_profile"), annVal(anns, "ark.cloud/gpu-profile")); gpu != "" {
			out["gpu_profile"] = gpu
		}
		if nn := firstNonEmpty(stringVal(raw, "node_name"), annVal(anns, "ark.cloud/node-name"), nestedStr(raw, "nodeSelector", "kubernetes.io/hostname")); nn != "" {
			out["node_name"] = nn
		}
		if vpcID := firstNonEmpty(stringVal(raw, "vpc_id"), annVal(anns, "ark.cloud/vpc-id")); vpcID != "" {
			out["vpc_id"] = vpcID
		}
		if paused, ok := extractPausedFlag(raw, anns); ok && paused {
			out["paused"] = true
		}
		if rst := firstNonEmpty(stringVal(raw, "restart_requested_at"), annVal(anns, "ark.cloud/restart-requested-at")); rst != "" {
			out["restart_requested_at"] = rst
		}
		nics := extractNICListFromSpecOrAnns(raw["nics"], annVal(anns, "ark.cloud/nics"), anns)
		if len(nics) > 0 {
			out["nics"] = nics
		}
		subID := firstNonEmpty(stringVal(raw, "subnet_id"), annVal(anns, "ark.cloud/subnet-id"), annVal(anns, "ovn.kubernetes.io/logical_switch"))
		if subID == "" && len(nics) > 0 {
			if m, ok := nics[0].(map[string]any); ok {
				subID = stringVal(m, "subnet_id")
			}
		}
		if subID != "" {
			out["subnet_id"] = subID
		}
		vols := extractVolumeListFromSpecOrAnns(raw["volumes"], annVal(anns, "ark.cloud/volumes"), nestedAnySlice(raw, "volumes"))
		if len(vols) > 0 {
			out["volumes"] = vols
		}

	case arkv1.ResourceKind_RESOURCE_KIND_VPC:
		for k, v := range raw {
			out[k] = v
		}
		out["id"] = id
		if cidr := firstNonEmpty(stringVal(raw, "cidr_block"), annVal(anns, "ark.cloud/cidr-block"), stringVal(raw, "cidrBlock")); cidr != "" {
			out["cidr_block"] = cidr
		}
		if router := firstNonEmpty(stringVal(raw, "router_name"), annVal(anns, "ark.cloud/router-name")); router != "" {
			out["router_name"] = router
		}
		if vni := firstPositiveInt(intValAny(raw["vni"]), annIntVal(anns, "ark.cloud/vni")); vni > 0 {
			out["vni"] = vni
		}
		if mtu := firstPositiveInt(intValAny(raw["mtu"]), annIntVal(anns, "ark.cloud/mtu")); mtu > 0 {
			out["mtu"] = mtu
		}

	case arkv1.ResourceKind_RESOURCE_KIND_SUBNET:
		for k, v := range raw {
			if k == "cidrBlock" || k == "natOutgoing" || k == "protocol" || k == "vpc" || k == "gateway" {
				continue
			}
			out[k] = v
		}
		out["id"] = id
		if vpcID := firstNonEmpty(stringVal(raw, "vpc_id"), annVal(anns, "ark.cloud/vpc-id"), stringVal(raw, "vpc")); vpcID != "" {
			out["vpc_id"] = vpcID
		}
		if cidr := firstNonEmpty(stringVal(raw, "cidr_block"), annVal(anns, "ark.cloud/cidr-block"), stringVal(raw, "cidrBlock")); cidr != "" {
			out["cidr_block"] = cidr
		}
		if gw := firstNonEmpty(stringVal(raw, "gateway_ip"), annVal(anns, "ark.cloud/gateway-ip"), stringVal(raw, "gateway")); gw != "" {
			out["gateway_ip"] = gw
		}
		if vlan := firstPositiveInt(intValAny(raw["vlan_id"]), annIntVal(anns, "ark.cloud/vlan-id")); vlan > 0 {
			out["vlan_id"] = vlan
		}
		if mtu := firstPositiveInt(intValAny(raw["mtu"]), annIntVal(anns, "ark.cloud/mtu")); mtu > 0 {
			out["mtu"] = mtu
		}
		if v, ok := raw["nat_outgoing"].(bool); ok {
			out["nat_outgoing"] = v
		} else if annNat := annVal(anns, "ark.cloud/nat-outgoing"); annNat != "" {
			out["nat_outgoing"] = annNat == "true"
		} else if v, ok := raw["natOutgoing"].(bool); ok {
			out["nat_outgoing"] = v
		}

	case arkv1.ResourceKind_RESOURCE_KIND_VOLUME:
		for k, v := range raw {
			if k == "accessModes" || k == "resources" || k == "storageClassName" {
				continue
			}
			out[k] = v
		}
		out["id"] = id
		if pool := firstNonEmpty(stringVal(raw, "pool_name"), annVal(anns, "ark.cloud/pool-name"), stringVal(raw, "storageClassName")); pool != "" {
			out["pool_name"] = pool
		}
		if sz := firstPositiveInt(intValAny(raw["size_gib"]), annIntVal(anns, "ark.cloud/size-gib"), parseStorageGiBStr(nestedStr(raw, "resources", "requests", "storage"))); sz > 0 {
			out["size_gib"] = sz
		}
		if am := firstNonEmpty(stringVal(raw, "access_mode"), annVal(anns, "ark.cloud/access-mode"), extractPVCAccessMode(raw)); am != "" {
			normAM, _ := normalizeAccessMode(am)
			out["access_mode"] = normAM
		}
		if src := firstNonEmpty(stringVal(raw, "source_image_url"), annVal(anns, "ark.cloud/source-image-url")); src != "" {
			out["source_image_url"] = src
		}

	case arkv1.ResourceKind_RESOURCE_KIND_FLOATING_IP:
		for k, v := range raw {
			if k == "ipAddress" || k == "v4IpAddress" || k == "v6IpAddress" || k == "namespace" || k == "podName" || k == "subnet" {
				continue
			}
			out[k] = v
		}
		out["id"] = id
		if fip := firstNonEmpty(stringVal(raw, "floating_ip"), annVal(anns, "ark.cloud/floating-ip"), stringVal(raw, "ipAddress"), stringVal(raw, "v4IpAddress"), stringVal(raw, "v6IpAddress"), doc.Metadata.Name); fip != "" {
			out["floating_ip"] = fip
		}
		if wlID := firstNonEmpty(stringVal(raw, "workload_id"), annVal(anns, "ark.cloud/workload-id"), stringVal(raw, "podName")); wlID != "" {
			out["workload_id"] = wlID
		}
		if nic := firstNonEmpty(stringVal(raw, "nic_name"), annVal(anns, "ark.cloud/nic-name")); nic != "" {
			out["nic_name"] = nic
		}
		if sub := firstNonEmpty(stringVal(raw, "subnet_id"), annVal(anns, "ark.cloud/subnet-id"), stringVal(raw, "subnet")); sub != "" {
			out["subnet_id"] = sub
		}

	case arkv1.ResourceKind_RESOURCE_KIND_NODE_ROLES:
		for k, v := range raw {
			out[k] = v
		}
		out["id"] = id
		if rawRoles, exists := raw["roles"]; exists {
			if r := stringSlice(rawRoles); len(r) > 0 {
				out["roles"] = stringSliceToAny(r)
			}
		} else if rolesJSON := annVal(anns, "ark.cloud/roles"); rolesJSON != "" {
			var parsed []string
			if json.Unmarshal([]byte(rolesJSON), &parsed) == nil {
				out["roles"] = stringSliceToAny(parsed)
			}
		} else if labelRoles := rolesFromNodeLabels(doc.Metadata.Labels); len(labelRoles) > 0 {
			out["roles"] = stringSliceToAny(labelRoles)
		}

	case arkv1.ResourceKind_RESOURCE_KIND_PLUGIN:
		for k, v := range raw {
			out[k] = v
		}
		out["id"] = id
		if st := firstNonEmpty(stringVal(raw, "status"), doc.Data["status"]); st != "" {
			out["status"] = st
		}
		if cfg := firstNonEmpty(stringVal(raw, "config_json"), doc.Data["config_json"]); cfg != "" {
			out["config_json"] = cfg
		}

	default:
		for k, v := range raw {
			out[k] = v
		}
	}

	return out
}

func ExtractRelations(doc *ManifestDocument) *arkv1.ResourceRelations {
	if doc == nil {
		return &arkv1.ResourceRelations{}
	}
	spec := doc.Spec
	if spec == nil {
		spec = map[string]any{}
	}
	rel := &arkv1.ResourceRelations{
		VpcId:    stringVal(spec, "vpc_id"),
		SubnetId: stringVal(spec, "subnet_id"),
		NodeId:   stringVal(spec, "node_id"),
	}
	if rel.NodeId == "" {
		rel.NodeId = stringVal(spec, "node_name")
	}
	if vols, ok := spec["volume_ids"]; ok {
		rel.VolumeIds = stringSlice(vols)
	} else if vols, ok := spec["volumes"]; ok {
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
		if nics, ok := spec["nics"].([]any); ok && len(nics) > 0 {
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
	switch doc.CanonicalArkKind() {
	case arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, arkv1.ResourceKind_RESOURCE_KIND_POD:
		vcpu := doc.Spec["vcpu"]
		mem := doc.Spec["memory_mib"]
		img := stringVal(doc.Spec, "image_ref")
		return fmt.Sprintf("%s %s (%v vCPU, %v MiB, %s)", KindDisplayName(doc.CanonicalArkKind()), doc.Metadata.Name, vcpu, mem, img)
	case arkv1.ResourceKind_RESOURCE_KIND_VPC:
		return fmt.Sprintf("VPC %s (%s)", doc.Metadata.Name, stringVal(doc.Spec, "cidr_block"))
	case arkv1.ResourceKind_RESOURCE_KIND_SUBNET:
		return fmt.Sprintf("Subnet %s (%s, VLAN %v)", doc.Metadata.Name, stringVal(doc.Spec, "cidr_block"), doc.Spec["vlan_id"])
	case arkv1.ResourceKind_RESOURCE_KIND_FLOATING_IP:
		return fmt.Sprintf("FloatingIP %s -> %s", stringVal(doc.Spec, "floating_ip"), stringVal(doc.Spec, "workload_id"))
	case arkv1.ResourceKind_RESOURCE_KIND_VOLUME:
		return fmt.Sprintf("Volume %s (%v GiB, %s)", doc.Metadata.Name, doc.Spec["size_gib"], stringVal(doc.Spec, "pool_name"))
	case arkv1.ResourceKind_RESOURCE_KIND_NODE_ROLES:
		return fmt.Sprintf("NodeRoles %s", doc.Metadata.Name)
	case arkv1.ResourceKind_RESOURCE_KIND_PLUGIN:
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

func stringSliceToAny(vals []string) []any {
	out := make([]any, 0, len(vals))
	for _, v := range vals {
		out = append(out, v)
	}
	return out
}

func annVal(anns map[string]string, key string) string {
	if anns == nil {
		return ""
	}
	return strings.TrimSpace(anns[key])
}

func annIntVal(anns map[string]string, key string) int {
	raw := annVal(anns, key)
	if raw == "" {
		return 0
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		return 0
	}
	return v
}

func intValAny(v any) int {
	switch n := v.(type) {
	case int:
		return n
	case int32:
		return int(n)
	case int64:
		return int(n)
	case uint32:
		return int(n)
	case uint64:
		return int(n)
	case float64:
		return int(n)
	case string:
		parsed, err := strconv.Atoi(strings.TrimSpace(n))
		if err == nil {
			return parsed
		}
	}
	return 0
}

func uint64ValAny(v any) uint64 {
	switch n := v.(type) {
	case uint64:
		return n
	case uint32:
		return uint64(n)
	case int:
		if n > 0 {
			return uint64(n)
		}
	case int64:
		if n > 0 {
			return uint64(n)
		}
	case float64:
		if n > 0 {
			return uint64(n)
		}
	case string:
		parsed, err := strconv.ParseUint(strings.TrimSpace(n), 10, 64)
		if err == nil {
			return parsed
		}
	}
	return 0
}

func boolValAny(v any) bool {
	switch b := v.(type) {
	case bool:
		return b
	case string:
		return strings.EqualFold(strings.TrimSpace(b), "true")
	default:
		return false
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func firstPositiveInt(vals ...int) int {
	for _, v := range vals {
		if v > 0 {
			return v
		}
	}
	return 0
}

func extractRunStrategy(raw map[string]any, anns map[string]string) string {
	if rs := firstNonEmpty(stringVal(raw, "run_strategy"), stringVal(raw, "runStrategy"), annVal(anns, "ark.cloud/run-strategy")); rs != "" {
		if strings.EqualFold(rs, "Halted") || strings.EqualFold(rs, "Stopped") {
			return "Halted"
		}
		return "Always"
	}
	if running, exists := raw["running"]; exists {
		if b, ok := running.(bool); ok && !b {
			return "Halted"
		}
	}
	return "Always"
}

func extractPausedFlag(raw map[string]any, anns map[string]string) (bool, bool) {
	if v, exists := raw["paused"]; exists {
		return boolValAny(v), true
	}
	if p := annVal(anns, "ark.cloud/paused"); p != "" {
		return strings.EqualFold(p, "true"), true
	}
	return false, false
}

func normalizeSpecMapSlice(v any) []map[string]any {
	var out []map[string]any
	switch typed := v.(type) {
	case []map[string]any:
		for _, m := range typed {
			if m != nil {
				out = append(out, normalizeMap(m))
			}
		}
	case []any:
		for _, item := range typed {
			if m, ok := item.(map[string]any); ok {
				out = append(out, normalizeMap(m))
			}
		}
	}
	return out
}

func marshalCompactJSON(v any) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func decodeJSONToMapSlice(raw string) []any {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var items []map[string]any
	if err := json.Unmarshal([]byte(raw), &items); err != nil || len(items) == 0 {
		return nil
	}
	out := make([]any, 0, len(items))
	for _, m := range items {
		norm := normalizeMap(m)
		for k, val := range norm {
			if f, ok := val.(float64); ok && f == float64(int(f)) {
				norm[k] = int(f)
			}
		}
		out = append(out, norm)
	}
	return out
}

func extractNICListFromSpecOrAnns(rawNics any, nicsJSON string, anns map[string]string) []any {
	if rawSlice := normalizeSpecMapSlice(rawNics); len(rawSlice) > 0 {
		out := make([]any, 0, len(rawSlice))
		for _, m := range rawSlice {
			out = append(out, m)
		}
		return out
	}
	if parsed := decodeJSONToMapSlice(nicsJSON); len(parsed) > 0 {
		return parsed
	}
	if anns != nil {
		ls := strings.TrimSpace(anns["ovn.kubernetes.io/logical_switch"])
		ip := strings.TrimSpace(anns["ovn.kubernetes.io/ip_address"])
		mac := strings.TrimSpace(anns["ovn.kubernetes.io/mac_address"])
		if ls != "" || ip != "" || mac != "" {
			nic := map[string]any{
				"nic_name": "eth0",
			}
			if ls != "" {
				nic["subnet_id"] = ls
			}
			if ip != "" {
				nic["ip_address"] = strings.TrimSpace(strings.SplitN(ip, "/", 2)[0])
			}
			if mac != "" {
				nic["mac_address"] = mac
			}
			return []any{nic}
		}
	}
	return nil
}

func extractVolumeListFromSpecOrAnns(rawVols any, volsJSON string, k8sVols []any) []any {
	if rawSlice := normalizeSpecMapSlice(rawVols); len(rawSlice) > 0 {
		hasArkKeys := false
		for _, m := range rawSlice {
			if stringVal(m, "volume_id") != "" {
				hasArkKeys = true
				break
			}
		}
		if hasArkKeys {
			out := make([]any, 0, len(rawSlice))
			for _, m := range rawSlice {
				out = append(out, m)
			}
			return out
		}
	}
	if parsed := decodeJSONToMapSlice(volsJSON); len(parsed) > 0 {
		return parsed
	}
	if len(k8sVols) > 0 {
		var out []any
		for _, item := range k8sVols {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if pvc, ok := m["persistentVolumeClaim"].(map[string]any); ok {
				if claim := stringVal(pvc, "claimName"); claim != "" {
					out = append(out, map[string]any{"volume_id": claim})
				}
			}
		}
		return out
	}
	return nil
}

func subnetProtocol(cidr string) string {
	hasComma := strings.Contains(cidr, ",")
	hasColon := strings.Contains(cidr, ":")
	if hasColon && hasComma {
		return "Dual"
	}
	if hasColon {
		return "IPv6"
	}
	return "IPv4"
}

func normalizeAccessMode(raw string) (string, string) {
	upper := strings.ToUpper(strings.TrimSpace(raw))
	if strings.Contains(upper, "RWX") || strings.Contains(upper, "READWRITEMANY") {
		return "RWX", "ReadWriteMany"
	}
	return "RWO", "ReadWriteOnce"
}

func extractPVCAccessMode(raw map[string]any) string {
	modes := stringSlice(raw["accessModes"])
	for _, m := range modes {
		if strings.EqualFold(m, "ReadWriteMany") || strings.EqualFold(m, "RWX") {
			return "RWX"
		}
	}
	if len(modes) > 0 {
		return "RWO"
	}
	return ""
}

func sanitizeDNS1123Subdomain(raw string) string {
	low := strings.ToLower(strings.TrimSpace(raw))
	var b strings.Builder
	prevDash := false
	for _, r := range low {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.' || r == '-' {
			b.WriteRune(r)
			prevDash = (r == '-')
		} else if !prevDash {
			b.WriteByte('-')
			prevDash = true
		}
	}
	res := strings.Trim(b.String(), "-.")
	if res == "" {
		return "res"
	}
	if len(res) > 253 {
		res = strings.Trim(res[:253], "-.")
		if res == "" {
			return "res"
		}
	}
	return res
}

func sanitizeDNS1123Label(raw string) string {
	low := strings.ToLower(strings.TrimSpace(raw))
	var b strings.Builder
	prevDash := false
	for _, r := range low {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			prevDash = false
		} else if !prevDash {
			b.WriteByte('-')
			prevDash = true
		}
	}
	res := strings.Trim(b.String(), "-")
	if res == "" {
		return "disk"
	}
	return res
}

func clampDNS1123Label(raw string, maxLen int) string {
	if len(raw) <= maxLen {
		return strings.Trim(raw, "-")
	}
	trimmed := strings.Trim(raw[:maxLen], "-")
	if trimmed == "" {
		return "disk"
	}
	return trimmed
}

func suffixedDNS1123Label(rawBase, roleSuffix string, maxLen int) string {
	cleanBase := sanitizeDNS1123Label(rawBase)
	cleanSuffix := strings.TrimLeft(sanitizeDNS1123Label(roleSuffix), "-")
	if cleanSuffix == "" {
		return clampDNS1123Label(cleanBase, maxLen)
	}
	tail := "-" + cleanSuffix
	if len(cleanBase)+len(tail) <= maxLen {
		return cleanBase + tail
	}
	sum := sha256.Sum256([]byte(rawBase))
	hash := hex.EncodeToString(sum[:])[:8]
	hashTail := "-" + hash + tail
	if len(hashTail) >= maxLen {
		trimmed := strings.TrimLeft(hashTail[len(hashTail)-maxLen:], "-")
		if trimmed == "" {
			return clampDNS1123Label(hash+tail, maxLen)
		}
		return trimmed
	}
	prefixMax := maxLen - len(hashTail)
	prefix := cleanBase
	if len(prefix) > prefixMax {
		prefix = prefix[:prefixMax]
	}
	prefix = strings.TrimRight(prefix, "-")
	if prefix == "" {
		return strings.TrimLeft(hashTail, "-")
	}
	return prefix + hashTail
}

func nestedAny(m map[string]any, keys ...string) (any, bool) {
	cur := any(m)
	for _, k := range keys {
		mm, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		v, exists := mm[k]
		if !exists {
			return nil, false
		}
		cur = v
	}
	return cur, true
}

func nestedStr(m map[string]any, keys ...string) string {
	v, ok := nestedAny(m, keys...)
	if !ok {
		return ""
	}
	if s, ok := v.(string); ok {
		return strings.TrimSpace(s)
	}
	return ""
}

func nestedInt(m map[string]any, keys ...string) int {
	v, ok := nestedAny(m, keys...)
	if !ok {
		return 0
	}
	return intValAny(v)
}

func nestedAnySlice(m map[string]any, keys ...string) []any {
	v, ok := nestedAny(m, keys...)
	if !ok {
		return nil
	}
	if s, ok := v.([]any); ok {
		return s
	}
	return nil
}

func nestedMapString(m map[string]any, keys ...string) map[string]string {
	v, ok := nestedAny(m, keys...)
	if !ok {
		return nil
	}
	switch typed := v.(type) {
	case map[string]string:
		return typed
	case map[string]any:
		out := make(map[string]string, len(typed))
		for k, val := range typed {
			if s, ok := val.(string); ok {
				out[k] = s
			}
		}
		return out
	default:
		return nil
	}
}

func nestedMemoryMiB(m map[string]any, keys ...string) int {
	raw := nestedStr(m, keys...)
	return parseMemoryMiBStr(raw)
}

func parseMemoryMiBStr(raw string) int {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0
	}
	switch {
	case strings.HasSuffix(trimmed, "Gi"):
		if v, err := strconv.Atoi(strings.TrimSuffix(trimmed, "Gi")); err == nil && v > 0 {
			return v * 1024
		}
	case strings.HasSuffix(trimmed, "Mi"):
		if v, err := strconv.Atoi(strings.TrimSuffix(trimmed, "Mi")); err == nil && v > 0 {
			return v
		}
	case strings.HasSuffix(trimmed, "G"):
		if v, err := strconv.Atoi(strings.TrimSuffix(trimmed, "G")); err == nil && v > 0 {
			return v * 1024
		}
	case strings.HasSuffix(trimmed, "M"):
		if v, err := strconv.Atoi(strings.TrimSuffix(trimmed, "M")); err == nil && v > 0 {
			return v
		}
	default:
		if v, err := strconv.Atoi(trimmed); err == nil && v > 0 {
			return v
		}
	}
	return 0
}

func parseStorageGiBStr(raw string) int {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0
	}
	switch {
	case strings.HasSuffix(trimmed, "Ti"):
		if v, err := strconv.Atoi(strings.TrimSuffix(trimmed, "Ti")); err == nil && v > 0 {
			return v * 1024
		}
	case strings.HasSuffix(trimmed, "Gi"):
		if v, err := strconv.Atoi(strings.TrimSuffix(trimmed, "Gi")); err == nil && v > 0 {
			return v
		}
	case strings.HasSuffix(trimmed, "G"):
		if v, err := strconv.Atoi(strings.TrimSuffix(trimmed, "G")); err == nil && v > 0 {
			return v
		}
	default:
		if v, err := strconv.Atoi(trimmed); err == nil && v > 0 {
			return v
		}
	}
	return 0
}

func extractContainerDiskImage(raw map[string]any) string {
	for _, item := range nestedAnySlice(raw, "template", "spec", "volumes") {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if cd, ok := m["containerDisk"].(map[string]any); ok {
			if img := stringVal(cd, "image"); img != "" {
				return img
			}
		}
	}
	return ""
}

func extractPodContainerCPU(raw map[string]any) int {
	containers := nestedAnySlice(raw, "containers")
	if len(containers) == 0 {
		return 0
	}
	c0, ok := containers[0].(map[string]any)
	if !ok {
		return 0
	}
	cpuStr := nestedStr(c0, "resources", "requests", "cpu")
	if cpuStr == "" {
		return 0
	}
	if strings.HasSuffix(cpuStr, "m") {
		if m, err := strconv.Atoi(strings.TrimSuffix(cpuStr, "m")); err == nil && m > 0 {
			return m / 1000
		}
		return 0
	}
	if c, err := strconv.Atoi(cpuStr); err == nil && c > 0 {
		return c
	}
	return 0
}

func extractPodContainerMem(raw map[string]any) int {
	containers := nestedAnySlice(raw, "containers")
	if len(containers) == 0 {
		return 0
	}
	c0, ok := containers[0].(map[string]any)
	if !ok {
		return 0
	}
	return parseMemoryMiBStr(nestedStr(c0, "resources", "requests", "memory"))
}

func extractPodContainerImage(raw map[string]any) string {
	containers := nestedAnySlice(raw, "containers")
	if len(containers) == 0 {
		return ""
	}
	c0, ok := containers[0].(map[string]any)
	if !ok {
		return ""
	}
	return stringVal(c0, "image")
}

func rolesFromNodeLabels(labels map[string]string) []string {
	if len(labels) == 0 {
		return nil
	}
	labelActive := func(k string) bool {
		v := strings.TrimSpace(strings.ToLower(labels[k]))
		return v != "" && v != "false" && v != "0"
	}
	var roles []string
	if labelActive("node-role.cloudos.io/controller") || labelActive("node-role.kubernetes.io/control-plane") {
		roles = append(roles, "CONTROLLER")
	}
	if labelActive("node-role.cloudos.io/network-gw") {
		roles = append(roles, "NETWORK_GW")
	}
	if labelActive("node-role.cloudos.io/storage") {
		roles = append(roles, "STORAGE")
	}
	if labelActive("node-role.cloudos.io/compute") || labelActive("node-role.kubernetes.io/worker") {
		roles = append(roles, "COMPUTE")
	}
	return roles
}

func decodeSingleYAMLDocument(raw []byte) (*yaml.Node, error) {
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	var root yaml.Node
	if err := dec.Decode(&root); err != nil {
		return nil, fmt.Errorf("parse YAML manifest: %w", err)
	}
	if root.Kind != yaml.DocumentNode || len(root.Content) != 1 || root.Content[0].Kind != yaml.MappingNode {
		return nil, fmt.Errorf("manifest root must be a YAML mapping")
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return nil, fmt.Errorf("manifest must contain a single YAML document")
		}
		return nil, fmt.Errorf("trailing YAML content after first document: %w", err)
	}
	return &root, nil
}

func UpdateVirtualMachinePowerYAML(raw []byte, expectedTenant, expectedName, targetRunStrategy string) ([]byte, string, error) {
	root, err := decodeSingleYAMLDocument(raw)
	if err != nil {
		return nil, "", err
	}
	doc, err := ParseManifest(raw)
	if err != nil || doc == nil {
		return nil, "", fmt.Errorf("invalid virtual machine manifest: %w", err)
	}
	if doc.Kind != "VirtualMachine" || doc.CanonicalArkKind() != arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE {
		return nil, "", fmt.Errorf("manifest kind %q is not VirtualMachine", doc.Kind)
	}
	trimmedName := strings.TrimSpace(expectedName)
	if strings.TrimSpace(doc.Metadata.Name) != trimmedName {
		return nil, "", fmt.Errorf("manifest metadata.name %q does not match %q", doc.Metadata.Name, trimmedName)
	}
	normTenant := NormalizeTenant(expectedTenant)
	rawNS := strings.TrimSpace(doc.Metadata.Namespace)
	if rawNS == "" || NormalizeTenant(rawNS) != normTenant {
		return nil, "", fmt.Errorf("manifest metadata.namespace %q does not match tenant %q", rawNS, normTenant)
	}
	if doc.Metadata.Annotations != nil {
		if annTenant := strings.TrimSpace(doc.Metadata.Annotations["ark.cloud/tenant"]); annTenant != "" && NormalizeTenant(annTenant) != normTenant {
			return nil, "", fmt.Errorf("manifest annotation ark.cloud/tenant %q does not match tenant %q", annTenant, normTenant)
		}
	}
	if doc.Metadata.Labels != nil {
		if lblTenant := strings.TrimSpace(doc.Metadata.Labels["ark.cloud/tenant"]); lblTenant != "" && NormalizeTenant(lblTenant) != normTenant {
			return nil, "", fmt.Errorf("manifest label ark.cloud/tenant %q does not match tenant %q", lblTenant, normTenant)
		}
	}
	if len(doc.RawSpec) == 0 {
		return nil, "", fmt.Errorf("virtual machine manifest spec is required")
	}
	if tmplLblTenant := nestedStr(doc.RawSpec, "template", "metadata", "labels", "ark.cloud/tenant"); tmplLblTenant != "" && NormalizeTenant(tmplLblTenant) != normTenant {
		return nil, "", fmt.Errorf("manifest template label ark.cloud/tenant %q does not match tenant %q", tmplLblTenant, normTenant)
	}

	beforeStrategy := extractRunStrategy(doc.RawSpec, doc.Metadata.Annotations)
	if beforeStrategy == "" {
		beforeStrategy = "Always"
	}

	if tmpl, ok := doc.RawSpec["template"].(map[string]any); ok {
		tmplSpec, okSpec := tmpl["spec"].(map[string]any)
		if !okSpec {
			return nil, "", fmt.Errorf("virtual machine template.spec is required")
		}
		domain, okDomain := tmplSpec["domain"].(map[string]any)
		if !okDomain || len(domain) == 0 {
			return nil, "", fmt.Errorf("virtual machine template.spec.domain is required")
		}
		rootMap := root.Content[0]
		specNode := yamlMapLookup(rootMap, "spec")
		if specNode == nil || specNode.Kind != yaml.MappingNode {
			return nil, "", fmt.Errorf("virtual machine spec node must be a mapping")
		}
		yamlMapSetString(specNode, "runStrategy", targetRunStrategy)
		yamlMapDelete(specNode, "running")

		if metaNode := yamlMapLookup(rootMap, "metadata"); metaNode != nil && metaNode.Kind == yaml.MappingNode {
			if annsNode := yamlMapLookup(metaNode, "annotations"); annsNode != nil && annsNode.Kind == yaml.MappingNode {
				if yamlMapLookup(annsNode, "ark.cloud/run-strategy") != nil {
					yamlMapSetString(annsNode, "ark.cloud/run-strategy", targetRunStrategy)
				}
				yamlMapDelete(annsNode, "ark.cloud/paused")
				yamlMapDelete(annsNode, "ark.cloud/restart-requested-at")
			}
		}
		if tmplNode := yamlMapLookup(specNode, "template"); tmplNode != nil && tmplNode.Kind == yaml.MappingNode {
			if tmplMetaNode := yamlMapLookup(tmplNode, "metadata"); tmplMetaNode != nil && tmplMetaNode.Kind == yaml.MappingNode {
				if tmplAnnsNode := yamlMapLookup(tmplMetaNode, "annotations"); tmplAnnsNode != nil && tmplAnnsNode.Kind == yaml.MappingNode {
					yamlMapDelete(tmplAnnsNode, "ark.cloud/restart-requested-at")
				}
			}
		}
		updated, err := yaml.Marshal(root)
		if err != nil {
			return nil, "", fmt.Errorf("marshal updated virtual machine YAML: %w", err)
		}
		return updated, beforeStrategy, nil
	}

	if intValAny(doc.RawSpec["vcpu"]) <= 0 || intValAny(doc.RawSpec["memory_mib"]) <= 0 {
		return nil, "", fmt.Errorf("legacy virtual machine manifest requires positive vcpu and memory_mib")
	}
	specMap := make(map[string]any, len(doc.Spec))
	for k, v := range doc.Spec {
		specMap[k] = v
	}
	specMap["run_strategy"] = targetRunStrategy
	delete(specMap, "paused")
	delete(specMap, "restart_requested_at")
	delete(specMap, "running")
	updated, err := BuildVirtualMachineYAML(normTenant, trimmedName, specMap)
	if err != nil {
		return nil, "", err
	}
	return updated, beforeStrategy, nil
}

func yamlMapLookup(m *yaml.Node, key string) *yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

func yamlMapSetString(m *yaml.Node, key, val string) {
	if m == nil || m.Kind != yaml.MappingNode {
		return
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			m.Content[i+1].Kind = yaml.ScalarNode
			m.Content[i+1].Tag = "!!str"
			m.Content[i+1].Value = val
			m.Content[i+1].Style = 0
			return
		}
	}
	m.Content = append(m.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key},
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: val},
	)
}

func yamlMapDelete(m *yaml.Node, key string) {
	if m == nil || m.Kind != yaml.MappingNode {
		return
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			m.Content = append(m.Content[:i], m.Content[i+2:]...)
			return
		}
	}
}
