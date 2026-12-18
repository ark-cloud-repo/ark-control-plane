package storageadmin

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"path"
	"sort"
	"strconv"
	"strings"

	"github.com/ark-cloud-os/ark-control-plane/pkg/diskprobe"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"gopkg.in/yaml.v3"
)

const (
	StorageInfraPrefix       = "storage/infra/"
	StorageClustersPrefix    = "storage/clusters/"
	LocalPathConfigGitPath   = "storage/infra/backends/local-path-config.yaml"
	LocalPathPoolGitPath     = "storage/infra/pools/local-path.yaml"
	ClustersGitKeepPath      = "storage/clusters/.gitkeep"
	RookCephClusterGitPath   = "storage/clusters/rook-ceph-cluster.yaml"
	LonghornNodeDisksGitPath = "storage/clusters/longhorn-disks.yaml"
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

func TombstoneGitPath(name string) string {
	return "storage/infra/tombstones/" + name + ".yaml"
}

func ClaimGitPath(nodeName, stableID string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(stableID)))
	return fmt.Sprintf("storage/infra/claims/%s--%s.yaml", nodeName, hex.EncodeToString(sum[:])[:12])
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
		return nil
	}
	for _, item := range ips {
		if addr, ok := netip.AddrFromSlice(item.IP); ok {
			if err := validateNFSAddr(addr.Unmap(), clusterNodeIPs); err != nil {
				return err
			}
		}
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

func ValidateISCSIConfig(cfg *arkv1.IscsiPoolConfig, clusterNodeIPs []net.IP) error {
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
	if strings.EqualFold(host, "localhost") {
		return fmt.Errorf("%w: localhost iSCSI portal forbidden", ErrInvalidISCSIConfig)
	}
	if addr, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		if err := validateNFSAddr(addr, clusterNodeIPs); err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidISCSIConfig, err)
		}
	}
	fsType := strings.TrimSpace(cfg.FsType)
	if fsType != "" && fsType != "ext4" && fsType != "xfs" {
		return fmt.Errorf("%w: fs_type must be ext4 or xfs, got %q", ErrInvalidISCSIConfig, fsType)
	}
	return nil
}

func RenderLocalPathConfigYAML(entries []*arkv1.LocalPathNodeEntry) ([]byte, error) {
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

	doc := map[string]any{
		"apiVersion": "v1",
		"kind":       "ConfigMap",
		"metadata": map[string]any{
			"name":        "local-path-config",
			"namespace":   "local-path-storage",
			"annotations": map[string]any{AnnotationFluxPrune: "disabled"},
		},
		"data": map[string]any{
			"config.json": jsonBuf.String(),
		},
	}
	return yaml.Marshal(doc)
}

func RenderHelmReleaseYAML(spec BackendSpec, enabled bool) ([]byte, error) {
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

func RenderTombstoneYAML(poolName string) ([]byte, error) {
	vap, binding := BuildPoolFenceObjects(poolName, true)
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

func RenderTalosUserVolumePatch(nodeName, stableID string, sizeBytes uint64, wwn, serial string) (yamlText string, talosctlCmd string, mountPath string, err error) {
	if err := diskprobe.ValidateHardwareStableID(stableID); err != nil {
		return "", "", "", err
	}
	if sizeBytes < diskprobe.MinHCIDiskBytes {
		return "", "", "", fmt.Errorf("%w: disk size %d < 1 GiB", diskprobe.ErrDiskStableIDUnavailable, sizeBytes)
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
			"filesystem": map[string]any{
				"type": "xfs",
			},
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

func RenderLonghornDisksConfigMapYAML(disksByNode map[string][]string) ([]byte, error) {
	doc := map[string]any{
		"apiVersion": "v1",
		"kind":       "ConfigMap",
		"metadata": map[string]any{
			"name":      "ark-longhorn-node-disks",
			"namespace": "longhorn-system",
			"labels":    map[string]any{LabelManagedByArk: "true"},
		},
		"data": encodeNodeDisksMap(disksByNode),
	}
	return yaml.Marshal(doc)
}

func encodeNodeDisksMap(m map[string][]string) map[string]string {
	out := make(map[string]string, len(m))
	for nodeName, paths := range m {
		sorted := append([]string(nil), paths...)
		sort.Strings(sorted)
		out[nodeName] = strings.Join(sorted, ",")
	}
	return out
}
