package storageadmin

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"path"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/ark-cloud-os/ark-control-plane/pkg/diskprobe"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"gopkg.in/yaml.v3"
)

const talosUserVolumeGPTHeadroomBytes uint64 = 16 << 20

const (
	StorageInfraPrefix      = "storage/infra/"
	StorageDrainingPrefix   = "storage/draining/"
	StorageClustersPrefix   = "storage/clusters/"
	LocalPathConfigGitPath  = "storage/infra/backends/local-path-config.yaml"
	LocalPathPoolGitPath    = "storage/infra/pools/local-path.yaml"
	ClustersGitKeepPath     = "storage/clusters/.gitkeep"
	RookCephClusterGitPath  = "storage/clusters/rook-ceph-cluster.yaml"
	LocalPathSetupScript    = "#!/bin/sh\nset -eu\nmkdir -m 0777 -p \"$VOL_DIR\"\n"
	LocalPathTeardownScript = "#!/bin/sh\nset -eu\nrm -rf \"$VOL_DIR\"\n"
	LocalPathHelperPodYAML  = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: helper-pod\nspec:\n  priorityClassName: system-node-critical\n  tolerations:\n    - key: node.kubernetes.io/disk-pressure\n      operator: Exists\n      effect: NoSchedule\n  containers:\n    - name: helper-pod\n      image: busybox:1.36\n      imagePullPolicy: IfNotPresent\n"
)

var (
	ErrInvalidLocalPath   = errors.New("INVALID_LOCAL_PATH")
	ErrInvalidNFSEndpoint = errors.New("INVALID_NFS_ENDPOINT")
	ErrInvalidNFSOptions  = errors.New("INVALID_NFS_MOUNT_OPTIONS")
	ErrInvalidISCSIConfig = errors.New("INVALID_ISCSI_CONFIG")

	blockedNFSPrefixes = []netip.Prefix{
		netip.MustParsePrefix("169.254.0.0/16"),
		netip.MustParsePrefix("fe80::/10"),
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("::1/128"),
		netip.MustParsePrefix("0.0.0.0/8"),
		netip.MustParsePrefix("224.0.0.0/4"),
		netip.MustParsePrefix("ff00::/8"),
		netip.MustParsePrefix("10.244.0.0/16"),
		netip.MustParsePrefix("10.96.0.0/12"),
		netip.MustParsePrefix("100.64.0.0/16"),
		netip.MustParsePrefix("::/128"),
	}

	protectedLocalPathPrefixes = []string{
		"/var/lib/etcd",
		"/var/lib/kubelet",
		"/var/lib/containerd",
		"/var/lib/cni",
		"/var/lib/openvswitch",
		"/var/lib/ovs-config",
		"/var/lib/rook",
	}

	allowedNFSScalarOptions = map[string]bool{
		"hard":       true,
		"soft":       true,
		"noatime":    true,
		"nodiratime": true,
		"nolock":     true,
		"tcp":        true,
	}
	allowedNFSVersions = map[string]bool{
		"3":   true,
		"4":   true,
		"4.1": true,
		"4.2": true,
	}
)

type BackendSpec struct {
	ID          string
	DisplayName string
	Kind        arkv1.StorageBackendKind
	CSIDriver   string
	Namespace   string
	SupportsRWX bool
	ChartName   string
	ChartVer    string
	RepoName    string
	DefaultPool string
	Values      map[string]any
}

var BuiltinBackends = []BackendSpec{
	{
		ID:          "local-path",
		DisplayName: "Local Path",
		Kind:        arkv1.StorageBackendKind_STORAGE_BACKEND_KIND_LOCAL_PATH,
		CSIDriver:   "rancher.io/local-path",
		Namespace:   "local-path-storage",
		SupportsRWX: false,
		DefaultPool: "local-path",
	},
	{
		ID:          "csi-driver-nfs",
		DisplayName: "NFS",
		Kind:        arkv1.StorageBackendKind_STORAGE_BACKEND_KIND_NFS,
		CSIDriver:   "nfs.csi.k8s.io",
		Namespace:   "csi-nfs",
		SupportsRWX: true,
		ChartName:   "csi-driver-nfs",
		ChartVer:    "4.13.x",
		RepoName:    "csi-driver-nfs",
		DefaultPool: "nfs-nas",
	},
	{
		ID:          "democratic-csi",
		DisplayName: "iSCSI / SAN",
		Kind:        arkv1.StorageBackendKind_STORAGE_BACKEND_KIND_ISCSI,
		CSIDriver:   "org.democratic-csi.iscsi",
		Namespace:   "democratic-csi",
		SupportsRWX: false,
		ChartName:   "democratic-csi",
		ChartVer:    "0.15.x",
		RepoName:    "democratic-csi",
		DefaultPool: "iscsi-san",
		Values: map[string]any{
			"csiDriver": map[string]any{"name": "org.democratic-csi.iscsi"},
		},
	},
	{
		ID:          "longhorn",
		DisplayName: "Longhorn",
		Kind:        arkv1.StorageBackendKind_STORAGE_BACKEND_KIND_LONGHORN,
		CSIDriver:   "driver.longhorn.io",
		Namespace:   "longhorn-system",
		SupportsRWX: true,
		ChartName:   "longhorn",
		ChartVer:    "1.8.x",
		RepoName:    "longhorn",
		DefaultPool: "longhorn-rwx",
		Values: map[string]any{
			"longhornUI": map[string]any{"replicas": 0},
			"defaultSettings": map[string]any{
				"defaultDataPath":               "/var/lib/longhorn",
				"createDefaultDiskLabeledNodes": true,
				"guaranteedInstanceManagerCPU":  5,
			},
			"persistence": map[string]any{
				"defaultClass":             false,
				"defaultClassReplicaCount": 1,
			},
		},
	},
	{
		ID:          "rook-ceph",
		DisplayName: "Rook-Ceph",
		Kind:        arkv1.StorageBackendKind_STORAGE_BACKEND_KIND_ROOK_CEPH,
		CSIDriver:   "rook-ceph.rbd.csi.ceph.com",
		Namespace:   "rook-ceph",
		SupportsRWX: false,
		ChartName:   "rook-ceph",
		ChartVer:    "1.16.x",
		RepoName:    "rook-release",
		DefaultPool: "ceph-nvme-block",
		Values: map[string]any{
			"csi": map[string]any{
				"enableRbdDriver":    true,
				"enableCephfsDriver": true,
			},
			"nodeSelector": map[string]any{
				"node-role.cloudos.io/storage": "true",
			},
		},
	},
}

func BackendSpecByID(id string) (BackendSpec, bool) {
	for _, b := range BuiltinBackends {
		if b.ID == id {
			return b, true
		}
	}
	return BackendSpec{}, false
}

func BackendSpecByKind(kind arkv1.StorageBackendKind) (BackendSpec, bool) {
	for _, b := range BuiltinBackends {
		if b.Kind == kind {
			return b, true
		}
	}
	return BackendSpec{}, false
}

func BackendGitPath(id string) string {
	return "storage/infra/backends/" + id + ".yaml"
}

func PoolGitPath(name string) string {
	return "storage/infra/pools/" + name + ".yaml"
}

func DrainingPoolGitPath(name string) string {
	return StorageDrainingPrefix + name + ".yaml"
}

func TombstoneGitPath(name string) string {
	return "storage/infra/tombstones/" + name + ".yaml"
}

func ClaimGitPath(nodeName, stableID string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(stableID)))
	return fmt.Sprintf("storage/infra/claims/%s--%s.yaml", nodeName, hex.EncodeToString(sum[:])[:12])
}

func LonghornNodeGitPath(nodeName string) string {
	return "storage/clusters/longhorn-node-" + strings.TrimSpace(nodeName) + ".yaml"
}

func ValidateAndNormalizeLocalPathEntries(entries []*arkv1.LocalPathNodeEntry) ([]*arkv1.LocalPathNodeEntry, error) {
	if len(entries) == 0 {
		return nil, fmt.Errorf("%w: at least one node_path_map entry is required", ErrInvalidLocalPath)
	}
	normalized := make([]*arkv1.LocalPathNodeEntry, 0, len(entries))
	for _, entry := range entries {
		if entry == nil || strings.TrimSpace(entry.Node) == "" {
			return nil, fmt.Errorf("%w: node name is required in local-path map", ErrInvalidLocalPath)
		}
		if len(entry.Paths) == 0 {
			return nil, fmt.Errorf("%w: node %s requires at least one host path", ErrInvalidLocalPath, entry.Node)
		}
		paths := make([]string, 0, len(entry.Paths))
		for _, raw := range entry.Paths {
			clean, err := validateSingleLocalHostPath(raw)
			if err != nil {
				return nil, err
			}
			paths = append(paths, clean)
		}
		normalized = append(normalized, &arkv1.LocalPathNodeEntry{
			Node:  strings.TrimSpace(entry.Node),
			Paths: paths,
		})
	}
	return normalized, nil
}

func validateSingleLocalHostPath(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || !strings.HasPrefix(trimmed, "/") || strings.ContainsAny(trimmed, " \t\r\n") {
		return "", fmt.Errorf("%w: path %q must be an absolute path without whitespace", ErrInvalidLocalPath, raw)
	}
	for _, seg := range strings.Split(trimmed, "/") {
		if seg == "." || seg == ".." {
			return "", fmt.Errorf("%w: path %q must not contain dot segments", ErrInvalidLocalPath, raw)
		}
	}
	clean := path.Clean(trimmed)
	if !strings.HasPrefix(clean, "/var/lib/") && !strings.HasPrefix(clean, "/var/mnt/") {
		return "", fmt.Errorf("%w: path %q must live strictly under /var/lib/ or /var/mnt/", ErrInvalidLocalPath, raw)
	}
	for _, protected := range protectedLocalPathPrefixes {
		if clean == protected || strings.HasPrefix(clean, protected+"/") {
			return "", fmt.Errorf("%w: path %q overlaps protected system directory %s", ErrInvalidLocalPath, raw, protected)
		}
	}
	return clean, nil
}

func ValidateAndNormalizeNFSConfig(
	ctx context.Context,
	cfg *arkv1.NfsPoolConfig,
	clusterNodeIPs []net.IP,
	lookupIP func(context.Context, string) ([]net.IPAddr, error),
) (*arkv1.NfsPoolConfig, error) {
	if cfg == nil {
		return nil, fmt.Errorf("%w: nfs configuration is required", ErrInvalidNFSEndpoint)
	}
	server := strings.TrimSpace(cfg.Server)
	if server == "" || strings.ContainsAny(server, " \t\r\n/\\") {
		return nil, fmt.Errorf("%w: invalid NFS server %q", ErrInvalidNFSEndpoint, cfg.Server)
	}
	if err := validateNFSServerHost(ctx, server, clusterNodeIPs, lookupIP); err != nil {
		return nil, err
	}
	shareRaw := strings.TrimSpace(cfg.Share)
	if shareRaw == "" || !strings.HasPrefix(shareRaw, "/") || strings.ContainsAny(shareRaw, " \t\r\n\x00") {
		return nil, fmt.Errorf("%w: invalid NFS share path %q", ErrInvalidNFSEndpoint, cfg.Share)
	}
	for _, seg := range strings.Split(shareRaw, "/") {
		if seg == ".." {
			return nil, fmt.Errorf("%w: NFS share path %q must not contain '..'", ErrInvalidNFSEndpoint, cfg.Share)
		}
	}
	share := path.Clean(shareRaw)
	opts := make([]string, 0, len(cfg.MountOptions))
	for _, rawOpt := range cfg.MountOptions {
		opt := strings.TrimSpace(rawOpt)
		if opt == "" {
			continue
		}
		if !isAllowedNFSMountOption(opt) {
			return nil, fmt.Errorf("%w: disallowed NFS mount option %q", ErrInvalidNFSOptions, rawOpt)
		}
		opts = append(opts, opt)
	}
	return &arkv1.NfsPoolConfig{
		Server:       server,
		Share:        share,
		MountOptions: opts,
	}, nil
}

func validateNFSServerHost(
	ctx context.Context,
	server string,
	clusterNodeIPs []net.IP,
	lookupIP func(context.Context, string) ([]net.IPAddr, error),
) error {
	if strings.EqualFold(server, "localhost") {
		return fmt.Errorf("%w: localhost NFS endpoint forbidden", ErrInvalidNFSEndpoint)
	}
	if addr, err := netip.ParseAddr(strings.Trim(server, "[]")); err == nil {
		return validateNFSAddr(addr, clusterNodeIPs)
	}
	if lookupIP == nil {
		lookupIP = net.DefaultResolver.LookupIPAddr
	}
	ips, err := lookupIP(ctx, server)
	if err != nil {
		return fmt.Errorf("%w: DNS lookup failed for %q: %v", ErrInvalidNFSEndpoint, server, err)
	}
	if len(ips) == 0 {
		return fmt.Errorf("%w: DNS lookup returned zero IP addresses for %q", ErrInvalidNFSEndpoint, server)
	}
	checked := 0
	for _, item := range ips {
		if addr, ok := netip.AddrFromSlice(item.IP); ok {
			checked++
			if err := validateNFSAddr(addr.Unmap(), clusterNodeIPs); err != nil {
				return err
			}
		}
	}
	if checked == 0 {
		return fmt.Errorf("%w: DNS lookup yielded no valid IP addresses for %q", ErrInvalidNFSEndpoint, server)
	}
	return nil
}

func validateNFSAddr(addr netip.Addr, clusterNodeIPs []net.IP) error {
	unmapped := addr.Unmap()
	for _, p := range blockedNFSPrefixes {
		if p.Contains(unmapped) {
			return fmt.Errorf("%w: NFS target IP %s falls inside blocked cluster/metadata/loopback CIDR %s", ErrInvalidNFSEndpoint, unmapped.String(), p.String())
		}
	}
	for _, nip := range clusterNodeIPs {
		if nodeAddr, ok := netip.AddrFromSlice(nip); ok && nodeAddr.Unmap() == unmapped {
			return fmt.Errorf("%w: NFS target IP %s matches cluster Node InternalIP", ErrInvalidNFSEndpoint, unmapped.String())
		}
	}
	return nil
}

func isAllowedNFSMountOption(opt string) bool {
	if allowedNFSScalarOptions[opt] {
		return true
	}
	k, v, ok := strings.Cut(opt, "=")
	if !ok {
		return false
	}
	switch k {
	case "nfsvers":
		return allowedNFSVersions[v]
	case "rsize", "wsize", "timeo", "retrans":
		n, err := strconv.ParseUint(v, 10, 64)
		return err == nil && n > 0
	default:
		return false
	}
}

func ValidateISCSIConfig(
	ctx context.Context,
	cfg *arkv1.IscsiPoolConfig,
	clusterNodeIPs []net.IP,
	lookupIP func(context.Context, string) ([]net.IPAddr, error),
) error {
	if cfg == nil {
		return fmt.Errorf("%w: iscsi configuration is required", ErrInvalidISCSIConfig)
	}
	portal := strings.TrimSpace(cfg.Portal)
	iqn := strings.TrimSpace(cfg.Iqn)
	if portal == "" || iqn == "" {
		return fmt.Errorf("%w: portal and iqn are required", ErrInvalidISCSIConfig)
	}
	if !strings.HasPrefix(iqn, "iqn.") && !strings.HasPrefix(iqn, "eui.") {
		return fmt.Errorf("%w: iqn %q must start with iqn. or eui.", ErrInvalidISCSIConfig, cfg.Iqn)
	}
	host := portal
	if h, _, err := net.SplitHostPort(portal); err == nil {
		host = h
	}
	if err := validateNFSServerHost(ctx, host, clusterNodeIPs, lookupIP); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidISCSIConfig, err)
	}
	fsType := strings.TrimSpace(cfg.FsType)
	if fsType != "" && fsType != "ext4" && fsType != "xfs" {
		return fmt.Errorf("%w: fs_type must be ext4 or xfs, got %q", ErrInvalidISCSIConfig, fsType)
	}
	return nil
}

func parseLocalPathMapFromYAML(raw []byte) []*arkv1.LocalPathNodeEntry {
	if len(raw) == 0 {
		return nil
	}
	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil
	}
	data, _ := doc["data"].(map[string]any)
	cfgJSON, _ := data["config.json"].(string)
	if strings.TrimSpace(cfgJSON) == "" {
		return nil
	}
	var parsed struct {
		NodePathMap []struct {
			Node  string   `json:"node"`
			Paths []string `json:"paths"`
		} `json:"nodePathMap"`
	}
	if err := json.Unmarshal([]byte(cfgJSON), &parsed); err != nil {
		return nil
	}
	out := make([]*arkv1.LocalPathNodeEntry, 0, len(parsed.NodePathMap))
	for _, entry := range parsed.NodePathMap {
		out = append(out, &arkv1.LocalPathNodeEntry{Node: entry.Node, Paths: entry.Paths})
	}
	return out
}

func MergeLocalPathEntries(existing, incoming []*arkv1.LocalPathNodeEntry) ([]*arkv1.LocalPathNodeEntry, error) {
	normIncoming, err := ValidateAndNormalizeLocalPathEntries(incoming)
	if err != nil {
		return nil, err
	}
	merged := make([]*arkv1.LocalPathNodeEntry, 0, len(existing)+len(normIncoming))
	idxByNode := make(map[string]int, len(existing)+len(normIncoming))
	seenByNode := make(map[string]map[string]struct{}, len(existing)+len(normIncoming))

	addEntry := func(node string, paths []string) {
		trimmedNode := strings.TrimSpace(node)
		if trimmedNode == "" {
			return
		}
		idx, exists := idxByNode[trimmedNode]
		if !exists {
			idx = len(merged)
			idxByNode[trimmedNode] = idx
			merged = append(merged, &arkv1.LocalPathNodeEntry{Node: trimmedNode})
			seenByNode[trimmedNode] = make(map[string]struct{}, len(paths))
		}
		seen := seenByNode[trimmedNode]
		for _, p := range paths {
			clean := strings.TrimSpace(p)
			if clean == "" {
				continue
			}
			if _, dup := seen[clean]; dup {
				continue
			}
			seen[clean] = struct{}{}
			merged[idx].Paths = append(merged[idx].Paths, clean)
		}
	}

	for _, e := range existing {
		if e != nil {
			addEntry(e.Node, e.Paths)
		}
	}
	for _, e := range normIncoming {
		addEntry(e.Node, e.Paths)
	}
	return merged, nil
}

func RenderLocalPathConfigYAML(entries []*arkv1.LocalPathNodeEntry) ([]byte, error) {
	return RenderLocalPathConfigYAMLPreserving(entries, nil)
}

func RenderLocalPathConfigYAMLPreserving(entries []*arkv1.LocalPathNodeEntry, existingYAML []byte) ([]byte, error) {
	norm, err := ValidateAndNormalizeLocalPathEntries(entries)
	if err != nil {
		return nil, err
	}
	var jsonBuf strings.Builder
	jsonBuf.WriteString("{\n  \"nodePathMap\": [\n")
	for i, e := range norm {
		jsonBuf.WriteString("    {\"node\": ")
		jsonBuf.WriteString(strconv.Quote(e.Node))
		jsonBuf.WriteString(", \"paths\": [")
		for j, p := range e.Paths {
			if j > 0 {
				jsonBuf.WriteString(", ")
			}
			jsonBuf.WriteString(strconv.Quote(p))
		}
		jsonBuf.WriteString("]}")
		if i+1 < len(norm) {
			jsonBuf.WriteByte(',')
		}
		jsonBuf.WriteByte('\n')
	}
	jsonBuf.WriteString("  ]\n}")

	setup := LocalPathSetupScript
	teardown := LocalPathTeardownScript
	helperPod := LocalPathHelperPodYAML
	if len(existingYAML) > 0 {
		var prev map[string]any
		if yaml.Unmarshal(existingYAML, &prev) == nil {
			if data, ok := prev["data"].(map[string]any); ok {
				if v, _ := data["setup"].(string); strings.TrimSpace(v) != "" {
					setup = v
				}
				if v, _ := data["teardown"].(string); strings.TrimSpace(v) != "" {
					teardown = v
				}
				if v, _ := data["helperPod.yaml"].(string); strings.TrimSpace(v) != "" {
					helperPod = v
				}
			}
		}
	}

	doc := map[string]any{
		"apiVersion": "v1",
		"kind":       "ConfigMap",
		"metadata": map[string]any{
			"name":        "local-path-config",
			"namespace":   "local-path-storage",
			"annotations": map[string]any{AnnotationFluxPrune: "disabled"},
		},
		"data": map[string]any{
			"config.json":    jsonBuf.String(),
			"setup":          setup,
			"teardown":       teardown,
			"helperPod.yaml": helperPod,
		},
	}
	return yaml.Marshal(doc)
}

func RenderHelmReleaseYAML(spec BackendSpec, enabled bool) ([]byte, error) {
	doc := map[string]any{
		"apiVersion": "helm.toolkit.fluxcd.io/v2",
		"kind":       "HelmRelease",
		"metadata": map[string]any{
			"name":      spec.ID,
			"namespace": spec.Namespace,
			"labels":    map[string]any{LabelManagedByArk: "true"},
		},
		"spec": map[string]any{
			"interval": "24h",
			"suspend":  !enabled,
			"chart": map[string]any{
				"spec": map[string]any{
					"chart":   spec.ChartName,
					"version": spec.ChartVer,
					"sourceRef": map[string]any{
						"kind":      "HelmRepository",
						"name":      spec.RepoName,
						"namespace": "flux-system",
					},
				},
			},
		},
	}
	if len(spec.Values) > 0 {
		doc["spec"].(map[string]any)["values"] = spec.Values
	}
	return yaml.Marshal(doc)
}

func RenderStorageClassYAML(
	name, provisioner, backendID, reclaimPolicy, bindingMode string,
	isDefault, draining bool,
	params map[string]string,
	mountOptions []string,
) ([]byte, error) {
	if reclaimPolicy == "" {
		reclaimPolicy = "Delete"
	}
	if bindingMode == "" {
		bindingMode = "WaitForFirstConsumer"
	}
	annotations := map[string]any{
		AnnotationFluxPrune:                           "disabled",
		AnnotationStorageBackend:                      backendID,
		"storageclass.kubernetes.io/is-default-class": strconv.FormatBool(isDefault),
	}
	if draining {
		annotations[AnnotationStorageDraining] = "true"
		annotations[AnnotationFluxSSA] = "Ignore"
	} else {
		annotations[AnnotationStorageDraining] = "false"
		annotations[AnnotationFluxSSA] = "Override"
	}
	doc := map[string]any{
		"apiVersion": "storage.k8s.io/v1",
		"kind":       "StorageClass",
		"metadata": map[string]any{
			"name":        name,
			"labels":      map[string]any{LabelManagedByArk: "true"},
			"annotations": annotations,
		},
		"provisioner":          provisioner,
		"reclaimPolicy":        reclaimPolicy,
		"volumeBindingMode":    bindingMode,
		"allowVolumeExpansion": true,
	}
	if len(params) > 0 {
		doc["parameters"] = params
	}
	if len(mountOptions) > 0 {
		doc["mountOptions"] = mountOptions
	}
	return yaml.Marshal(doc)
}

func marshalK8sObjectYAML(obj any) ([]byte, error) {
	rawJSON, err := json.Marshal(obj)
	if err != nil {
		return nil, err
	}
	var doc map[string]any
	if err := json.Unmarshal(rawJSON, &doc); err != nil {
		return nil, err
	}
	if meta, ok := doc["metadata"].(map[string]any); ok {
		if meta["creationTimestamp"] == nil {
			delete(meta, "creationTimestamp")
		}
	}
	if st, ok := doc["status"].(map[string]any); ok && len(st) == 0 {
		delete(doc, "status")
	}
	return yaml.Marshal(doc)
}

func RenderTombstoneYAML(poolName string) ([]byte, error) {
	vap, binding := BuildPoolFenceObjects(poolName, true, "")
	b1, err := marshalK8sObjectYAML(vap)
	if err != nil {
		return nil, err
	}
	b2, err := marshalK8sObjectYAML(binding)
	if err != nil {
		return nil, err
	}
	return append(append(b1, []byte("---\n")...), b2...), nil
}

func renderLegacyMalformedTombstoneYAML(poolName string) ([]byte, error) {
	vap, binding := BuildPoolFenceObjects(poolName, true, "")
	b1, err := yaml.Marshal(vap)
	if err != nil {
		return nil, err
	}
	b2, err := yaml.Marshal(binding)
	if err != nil {
		return nil, err
	}
	return append(append(b1, []byte("---\n")...), b2...), nil
}

func decodeExactYAMLDocsNoComments(raw []byte, expectedCount int) ([]map[string]any, bool) {
	if expectedCount <= 0 || len(bytes.TrimSpace(raw)) == 0 || bytes.IndexByte(raw, '#') >= 0 {
		return nil, false
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	var docs []map[string]any
	docCount := 0
	for {
		var node yaml.Node
		err := dec.Decode(&node)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, false
		}
		docCount++
		var doc map[string]any
		if err := node.Decode(&doc); err != nil || doc == nil {
			return nil, false
		}
		docs = append(docs, doc)
	}
	if docCount != expectedCount {
		return nil, false
	}
	return docs, true
}

func renderLegacySuspendedHelmReleaseYAML(spec BackendSpec) ([]byte, error) {
	if spec.ID == "" || spec.ID == "local-path" || spec.ChartName == "" {
		return nil, fmt.Errorf("invalid legacy backend spec %q", spec.ID)
	}
	doc := map[string]any{
		"apiVersion": "helm.toolkit.fluxcd.io/v2",
		"kind":       "HelmRelease",
		"metadata": map[string]any{
			"name":        spec.ID,
			"namespace":   spec.Namespace,
			"labels":      map[string]any{LabelManagedByArk: "true"},
			"annotations": map[string]any{AnnotationFluxPrune: "disabled"},
		},
		"spec": map[string]any{
			"interval": "24h",
			"suspend":  true,
			"chart": map[string]any{
				"spec": map[string]any{
					"chart":   spec.ChartName,
					"version": spec.ChartVer,
					"sourceRef": map[string]any{
						"kind":      "HelmRepository",
						"name":      spec.RepoName,
						"namespace": "flux-system",
					},
				},
			},
		},
	}
	if len(spec.Values) > 0 {
		doc["spec"].(map[string]any)["values"] = spec.Values
	}
	return yaml.Marshal(doc)
}

func IsLegacySuspendedBackendYAML(spec BackendSpec, raw []byte) bool {
	if spec.ID == "" || spec.ID == "local-path" || spec.ChartName == "" {
		return false
	}
	gotDocs, ok := decodeExactYAMLDocsNoComments(raw, 1)
	if !ok {
		return false
	}
	expectedRaw, err := renderLegacySuspendedHelmReleaseYAML(spec)
	if err != nil {
		return false
	}
	wantDocs, ok := decodeExactYAMLDocsNoComments(expectedRaw, 1)
	if !ok {
		return false
	}
	return reflect.DeepEqual(gotDocs[0], wantDocs[0])
}

func IsLegacyMalformedTombstoneYAML(poolName string, raw []byte) bool {
	if ValidatePoolName(poolName) != nil {
		return false
	}
	gotDocs, ok := decodeExactYAMLDocsNoComments(raw, 2)
	if !ok {
		return false
	}
	expectedRaw, err := renderLegacyMalformedTombstoneYAML(poolName)
	if err != nil {
		return false
	}
	wantDocs, ok := decodeExactYAMLDocsNoComments(expectedRaw, 2)
	if !ok {
		return false
	}
	return reflect.DeepEqual(gotDocs, wantDocs)
}

func isLegacyDrainingPoolYAML(poolName string, raw []byte) bool {
	if ValidatePoolName(poolName) != nil {
		return false
	}
	docs, ok := decodeExactYAMLDocsNoComments(raw, 1)
	if !ok {
		return false
	}
	doc := docs[0]
	apiVer, _ := doc["apiVersion"].(string)
	kind, _ := doc["kind"].(string)
	if apiVer != "storage.k8s.io/v1" || kind != "StorageClass" {
		return false
	}
	meta, _ := doc["metadata"].(map[string]any)
	name, _ := meta["name"].(string)
	if name != poolName {
		return false
	}
	labels, _ := meta["labels"].(map[string]any)
	if fmt.Sprint(labels[LabelManagedByArk]) != "true" {
		return false
	}
	anns, _ := meta["annotations"].(map[string]any)
	if fmt.Sprint(anns[AnnotationStorageDraining]) != "true" {
		return false
	}
	if fmt.Sprint(anns["storageclass.kubernetes.io/is-default-class"]) == "true" ||
		fmt.Sprint(anns["storageclass.beta.kubernetes.io/is-default-class"]) == "true" {
		return false
	}
	return true
}

func equalLegacyDrainingPoolYAML(poolName string, legacyRaw, drainingRaw []byte) bool {
	if !isLegacyDrainingPoolYAML(poolName, legacyRaw) || !isLegacyDrainingPoolYAML(poolName, drainingRaw) {
		return false
	}
	legacyDocs, ok := decodeExactYAMLDocsNoComments(legacyRaw, 1)
	if !ok {
		return false
	}
	drainingDocs, ok := decodeExactYAMLDocsNoComments(drainingRaw, 1)
	if !ok {
		return false
	}
	return reflect.DeepEqual(legacyDocs[0], drainingDocs[0])
}

func RenderISCSISecretData(poolName string, cfg *arkv1.IscsiPoolConfig) (string, map[string][]byte, error) {
	secretName := poolName + "-driver-config"
	if strings.TrimSpace(cfg.DriverConfigYaml) != "" {
		return secretName, map[string][]byte{
			"driver-config-file.yaml": []byte(cfg.DriverConfigYaml),
		}, nil
	}
	fsType := strings.TrimSpace(cfg.FsType)
	if fsType == "" {
		fsType = "ext4"
	}
	driver := strings.TrimSpace(cfg.DriverType)
	if driver == "" {
		driver = "iscsi-generic"
	}
	payload := map[string]any{
		"driver": driver,
		"iscsi": map[string]any{
			"targetPortal": strings.TrimSpace(cfg.Portal),
			"iqn":          strings.TrimSpace(cfg.Iqn),
			"fsType":       fsType,
		},
	}
	if strings.TrimSpace(cfg.ChapUsername) != "" {
		payload["iscsi"].(map[string]any)["chapUsername"] = strings.TrimSpace(cfg.ChapUsername)
		payload["iscsi"].(map[string]any)["chapPassword"] = cfg.ChapPassword
	}
	raw, err := yaml.Marshal(payload)
	if err != nil {
		return "", nil, err
	}
	return secretName, map[string][]byte{"driver-config-file.yaml": raw}, nil
}

func RenderDiskClaimYAML(
	nodeName, stableID, wwn, serial string,
	sizeBytes uint64,
	target arkv1.HciProvisionTarget,
	poolName, mountPath string,
	phase arkv1.DiskClaimPhase,
) ([]byte, error) {
	if err := diskprobe.ValidateHardwareStableID(stableID); err != nil {
		return nil, err
	}
	sum := sha256.Sum256([]byte(strings.TrimSpace(stableID)))
	cmName := fmt.Sprintf("ark-disk-%s-%s", nodeName, hex.EncodeToString(sum[:])[:12])
	doc := map[string]any{
		"apiVersion": "v1",
		"kind":       "ConfigMap",
		"metadata": map[string]any{
			"name":      cmName,
			"namespace": "ark-system",
			"labels": map[string]any{
				LabelManagedByArk:        "true",
				"ark.cloud/disk-claim":   "true",
				"ark.cloud/claim-node":   nodeName,
				"ark.cloud/claim-target": target.String(),
			},
			"annotations": map[string]any{AnnotationFluxPrune: "disabled"},
		},
		"data": map[string]any{
			"node_name":           nodeName,
			"stable_id":           strings.TrimSpace(stableID),
			"selector_kind":       "HwById",
			"wwn":                 strings.TrimSpace(wwn),
			"serial":              strings.TrimSpace(serial),
			"expected_size_bytes": strconv.FormatUint(sizeBytes, 10),
			"target":              target.String(),
			"pool_name":           poolName,
			"mount_path":          mountPath,
			"claim_phase":         phase.String(),
		},
	}
	return yaml.Marshal(doc)
}

func ValidateTalosSelectorUniqueness(target *arkv1.NodeDisk, liveList []*arkv1.NodeDisk) error {
	if target == nil {
		return fmt.Errorf("%w: target disk is required", diskprobe.ErrDiskStableIDUnavailable)
	}
	wwn := strings.TrimSpace(target.Wwn)
	if diskprobe.IsValidHardwareWWN(wwn) {
		matches := 0
		for _, d := range liveList {
			if d != nil && strings.EqualFold(strings.TrimSpace(d.Wwn), wwn) {
				matches++
			}
		}
		if matches != 1 {
			return fmt.Errorf("%w: WWN selector %q matched %d live disks (must be 1)", diskprobe.ErrDiskStableIDUnavailable, wwn, matches)
		}
		return nil
	}
	serial := strings.TrimSpace(target.Serial)
	if diskprobe.IsValidHardwareSerial(serial) {
		matches := 0
		for _, d := range liveList {
			if d != nil && strings.EqualFold(strings.TrimSpace(d.Serial), serial) {
				matches++
			}
		}
		if matches != 1 {
			return fmt.Errorf("%w: serial selector %q matched %d live disks (must be 1)", diskprobe.ErrDiskStableIDUnavailable, serial, matches)
		}
		return nil
	}
	return fmt.Errorf("%w: disk lacks verified WWN or unique hardware serial", diskprobe.ErrDiskStableIDUnavailable)
}

var reTalosSemver = regexp.MustCompile(`v?(\d+)\.(\d+)(?:\.\d+)?`)

func IsTalosUserVolumeSupported(talosVersion string) bool {
	trimmed := strings.TrimSpace(talosVersion)
	if trimmed == "" {
		return true
	}
	m := reTalosSemver.FindStringSubmatch(trimmed)
	if len(m) < 3 {
		return true
	}
	major, err1 := strconv.Atoi(m[1])
	minor, err2 := strconv.Atoi(m[2])
	if err1 != nil || err2 != nil {
		return true
	}
	return major > 1 || (major == 1 && minor >= 10)
}

func RenderTalosUserVolumePatch(nodeName, stableID string, sizeBytes uint64, wwn, serial string) (yamlText string, talosctlCmd string, mountPath string, err error) {
	if err := diskprobe.ValidateHardwareStableID(stableID); err != nil {
		return "", "", "", err
	}
	if sizeBytes < diskprobe.MinHCIDiskBytes {
		return "", "", "", fmt.Errorf("%w: disk size %d < 1 GiB", diskprobe.ErrDiskStableIDUnavailable, sizeBytes)
	}
	if sizeBytes <= talosUserVolumeGPTHeadroomBytes {
		return "", "", "", fmt.Errorf("%w: disk size %d insufficient for GPT headroom", diskprobe.ErrDiskStableIDUnavailable, sizeBytes)
	}
	minSizeMiB := (sizeBytes - talosUserVolumeGPTHeadroomBytes) / (1 << 20)
	if minSizeMiB == 0 {
		return "", "", "", fmt.Errorf("%w: disk size %d yields zero provisioning minSize", diskprobe.ErrDiskStableIDUnavailable, sizeBytes)
	}
	var hwClause string
	switch {
	case diskprobe.IsValidHardwareWWN(wwn):
		hwClause = fmt.Sprintf(`disk.wwid == %s`, strconv.Quote(strings.TrimSpace(wwn)))
	case diskprobe.IsValidHardwareSerial(serial):
		hwClause = fmt.Sprintf(`disk.serial == %s`, strconv.Quote(strings.TrimSpace(serial)))
	default:
		return "", "", "", fmt.Errorf("%w: disk lacks verified WWN or unique hardware serial", diskprobe.ErrDiskStableIDUnavailable)
	}

	mountPath = diskprobe.DeterministicMountPath(stableID)
	volName := path.Base(mountPath)
	celMatch := fmt.Sprintf("!system_disk && !disk.readonly && %s && disk.size == %du", hwClause, sizeBytes)

	mcPatch := map[string]any{
		"machine": map[string]any{
			"kernel": map[string]any{
				"modules": []map[string]any{
					{"name": "iscsi_tcp"},
					{"name": "configfs"},
				},
			},
			"kubelet": map[string]any{
				"extraMounts": []map[string]any{
					{
						"destination": mountPath,
						"type":        "bind",
						"source":      mountPath,
						"options":     []string{"bind", "rshared", "rw"},
					},
				},
			},
		},
	}
	uvPatch := map[string]any{
		"apiVersion": "v1alpha1",
		"kind":       "UserVolumeConfig",
		"name":       volName,
		"provisioning": map[string]any{
			"diskSelector": map[string]any{
				"match": celMatch,
			},
			"minSize": fmt.Sprintf("%dMiB", minSizeMiB),
		},
		"filesystem": map[string]any{
			"type": "xfs",
		},
	}
	b1, err := yaml.Marshal(mcPatch)
	if err != nil {
		return "", "", "", err
	}
	b2, err := yaml.Marshal(uvPatch)
	if err != nil {
		return "", "", "", err
	}
	yamlText = string(b1) + "---\n" + string(b2)
	talosctlCmd = fmt.Sprintf("talosctl -n %s patch mc --patch-file %s-%s.yaml", nodeName, nodeName, volName)
	return yamlText, talosctlCmd, mountPath, nil
}

func RenderTalosV19MachineDiskPatch(nodeName, stableID string, sizeBytes uint64) (yamlText string, talosctlCmd string, mountPath string, err error) {
	if err := diskprobe.ValidateHardwareStableID(stableID); err != nil {
		return "", "", "", err
	}
	if sizeBytes < diskprobe.MinHCIDiskBytes {
		return "", "", "", fmt.Errorf("%w: disk size %d < 1 GiB", diskprobe.ErrDiskStableIDUnavailable, sizeBytes)
	}
	mountPath = diskprobe.DeterministicMountPath(stableID)
	volName := path.Base(mountPath)
	mcPatch := map[string]any{
		"machine": map[string]any{
			"kernel": map[string]any{
				"modules": []map[string]any{
					{"name": "iscsi_tcp"},
					{"name": "configfs"},
				},
			},
			"disks": []map[string]any{
				{
					"device": strings.TrimSpace(stableID),
					"partitions": []map[string]any{
						{
							"mountpoint": mountPath,
						},
					},
				},
			},
			"kubelet": map[string]any{
				"extraMounts": []map[string]any{
					{
						"destination": mountPath,
						"type":        "bind",
						"source":      mountPath,
						"options":     []string{"bind", "rshared", "rw"},
					},
				},
			},
		},
	}
	b, err := yaml.Marshal(mcPatch)
	if err != nil {
		return "", "", "", err
	}
	talosctlCmd = fmt.Sprintf("talosctl -n %s patch mc --mode=staged --patch-file %s-%s.yaml", nodeName, nodeName, volName)
	return string(b), talosctlCmd, mountPath, nil
}

func RenderRookCephClusterYAML(devicesByNode map[string][]string, singleNode bool) ([]byte, error) {
	nodeNames := make([]string, 0, len(devicesByNode))
	for nodeName := range devicesByNode {
		nodeNames = append(nodeNames, nodeName)
	}
	sort.Strings(nodeNames)

	nodesList := make([]map[string]any, 0, len(nodeNames))
	for _, n := range nodeNames {
		devs := append([]string(nil), devicesByNode[n]...)
		sort.Strings(devs)
		devEntries := make([]map[string]any, 0, len(devs))
		for _, devPath := range devs {
			if err := diskprobe.ValidateHardwareStableID(devPath); err != nil {
				return nil, err
			}
			devEntries = append(devEntries, map[string]any{"name": devPath})
		}
		if len(devEntries) > 0 {
			nodesList = append(nodesList, map[string]any{
				"name":    n,
				"devices": devEntries,
			})
		}
	}

	monCount := 3
	mgrCount := 2
	if singleNode || len(nodesList) < 3 {
		monCount = 1
		mgrCount = 1
	}

	doc := map[string]any{
		"apiVersion": "ceph.rook.io/v1",
		"kind":       "CephCluster",
		"metadata": map[string]any{
			"name":      "rook-ceph",
			"namespace": "rook-ceph",
			"labels":    map[string]any{LabelManagedByArk: "true"},
		},
		"spec": map[string]any{
			"mon": map[string]any{"count": monCount, "allowMultiplePerNode": singleNode},
			"mgr": map[string]any{"count": mgrCount, "allowMultiplePerNode": singleNode},
			"storage": map[string]any{
				"useAllNodes":   false,
				"useAllDevices": false,
				"nodes":         nodesList,
			},
		},
	}
	return yaml.Marshal(doc)
}

func RenderRookCephBlockPoolYAML(poolName string, singleNode bool) ([]byte, error) {
	repSize := 3
	failureDomain := "host"
	if singleNode {
		repSize = 1
		failureDomain = "osd"
	}
	doc := map[string]any{
		"apiVersion": "ceph.rook.io/v1",
		"kind":       "CephBlockPool",
		"metadata": map[string]any{
			"name":      poolName,
			"namespace": "rook-ceph",
			"labels":    map[string]any{LabelManagedByArk: "true"},
		},
		"spec": map[string]any{
			"failureDomain": failureDomain,
			"replicated": map[string]any{
				"size": repSize,
			},
		},
	}
	return yaml.Marshal(doc)
}

func RenderLonghornNodeYAML(nodeName string, mountPaths []string) ([]byte, error) {
	trimmedNode := strings.TrimSpace(nodeName)
	if trimmedNode == "" {
		return nil, fmt.Errorf("%w: node name is required for Longhorn Node", ErrInvalidLocalPath)
	}
	sorted := append([]string(nil), mountPaths...)
	sort.Strings(sorted)
	disksMap := make(map[string]any, len(sorted))
	for _, mp := range sorted {
		clean := path.Clean(strings.TrimSpace(mp))
		if !diskprobe.IsExactArkMountPath(clean) {
			return nil, fmt.Errorf("%w: Longhorn disk path %q must be a verified /var/mnt/ark-<id8> mount", ErrInvalidLocalPath, mp)
		}
		diskKey := path.Base(clean)
		disksMap[diskKey] = map[string]any{
			"allowScheduling":   true,
			"diskType":          "filesystem",
			"evictionRequested": false,
			"path":              clean,
			"storageReserved":   0,
			"tags":              []string{},
		}
	}
	doc := map[string]any{
		"apiVersion": "longhorn.io/v1beta2",
		"kind":       "Node",
		"metadata": map[string]any{
			"name":        trimmedNode,
			"namespace":   "longhorn-system",
			"labels":      map[string]any{LabelManagedByArk: "true"},
			"annotations": map[string]any{AnnotationFluxPrune: "disabled"},
		},
		"spec": map[string]any{
			"name":                      trimmedNode,
			"allowScheduling":           true,
			"evictionRequested":         false,
			"instanceManagerCPURequest": 0,
			"tags":                      []string{},
			"disks":                     disksMap,
		},
	}
	return yaml.Marshal(doc)
}
