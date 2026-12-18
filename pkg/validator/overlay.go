package validator

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/ark-cloud-os/ark-control-plane/pkg/adapters"
	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
)

type stagedSubnetInfo struct {
	prefix    netip.Prefix
	gatewayIP string
	vlanID    uint32
	vpcID     string
}

type stagedVpcInfo struct {
	tenant string
	prefix netip.Prefix
}

type stagedClusterSubnetInfo struct {
	tenant string
}

type stagedWorkloadUsage struct {
	milliCPU int64
	memMib   uint64
}

type gitVpcEntry struct {
	dirTenant string
	docTenant string
	prefix    netip.Prefix
	valid     bool
}

type gitSubnetEntry struct {
	dirTenant string
	docTenant string
	vpcID     string
	prefix    netip.Prefix
	gatewayIP string
	valid     bool
}

type stagedOverlay struct {
	vpcs                  map[string]netip.Prefix
	subnets               map[string]stagedSubnetInfo
	clusterVpcs           map[string]stagedVpcInfo
	clusterSubnets        map[string]stagedClusterSubnetInfo
	deletedClusterVpcs    map[string]bool
	deletedClusterSubnets map[string]bool
	gitVpcs               map[string][]gitVpcEntry
	gitSubnets            map[string][]gitSubnetEntry
	hasGitFiles           bool
	gitPaths              map[string]bool
	pathWasInGit          func(string) bool
	volumes               map[string]bool
	workloads             map[string]bool
	workloadUsage         map[string]stagedWorkloadUsage
	deleted               map[string]bool
	releasedIPs           map[string]bool
	releasedVLANs         map[uint32]bool
	stagedIPs             map[string]string
	stagedVLANs           map[uint32]string
}

func newStagedOverlay() *stagedOverlay {
	return &stagedOverlay{
		vpcs:                  make(map[string]netip.Prefix),
		subnets:               make(map[string]stagedSubnetInfo),
		clusterVpcs:           make(map[string]stagedVpcInfo),
		clusterSubnets:        make(map[string]stagedClusterSubnetInfo),
		deletedClusterVpcs:    make(map[string]bool),
		deletedClusterSubnets: make(map[string]bool),
		gitVpcs:               make(map[string][]gitVpcEntry),
		gitSubnets:            make(map[string][]gitSubnetEntry),
		gitPaths:              make(map[string]bool),
		volumes:               make(map[string]bool),
		workloads:             make(map[string]bool),
		workloadUsage:         make(map[string]stagedWorkloadUsage),
		deleted:               make(map[string]bool),
		releasedIPs:           make(map[string]bool),
		releasedVLANs:         make(map[uint32]bool),
		stagedIPs:             make(map[string]string),
		stagedVLANs:           make(map[uint32]string),
	}
}

func (o *stagedOverlay) indexGitNetworks(gitFiles map[string][]byte, pathWasInGit func(string) bool) {
	o.hasGitFiles = gitFiles != nil
	o.pathWasInGit = pathWasInGit
	if len(gitFiles) == 0 {
		return
	}
	vpcDir, _ := adapters.KindDir(arkv1.ResourceKind_RESOURCE_KIND_VPC)
	subnetDir, _ := adapters.KindDir(arkv1.ResourceKind_RESOURCE_KIND_SUBNET)
	paths := make([]string, 0, len(gitFiles))
	for p := range gitFiles {
		o.gitPaths[p] = true
		if strings.HasPrefix(p, "tenants/") && strings.HasSuffix(p, "/manifest.yaml") {
			paths = append(paths, p)
		}
	}
	sort.Strings(paths)
	for _, p := range paths {
		trimmed := strings.TrimPrefix(p, "tenants/")
		parts := strings.Split(trimmed, "/")
		if len(parts) != 4 || parts[3] != "manifest.yaml" {
			continue
		}
		dirTenant := adapters.NormalizeTenant(parts[0])
		kdir := parts[1]
		dirName := strings.TrimSpace(parts[2])
		if dirName == "" || (kdir != vpcDir && kdir != subnetDir) {
			continue
		}
		expectedKind := arkv1.ResourceKind_RESOURCE_KIND_VPC
		if kdir == subnetDir {
			expectedKind = arkv1.ResourceKind_RESOURCE_KIND_SUBNET
		}
		doc, parseErr := adapters.ParseManifest(gitFiles[p])
		docTenant := ""
		valid := false
		names := []string{dirName}
		if parseErr == nil && doc != nil {
			docTenant = doc.EffectiveTenant()
			docName := strings.TrimSpace(doc.Metadata.Name)
			if docName != "" && docName != dirName {
				names = append(names, docName)
			}
			if docName == dirName {
				if _, ownErr := doc.ResolveOwnedTenantForKind(dirTenant, expectedKind); ownErr == nil {
					valid = true
				}
			}
		}
		if kdir == vpcDir {
			var prefix netip.Prefix
			if valid && doc.Spec != nil {
				if cidr := strings.TrimSpace(strVal(doc.Spec["cidr_block"])); cidr != "" {
					if parsed, err := netip.ParsePrefix(cidr); err == nil {
						prefix = parsed
					}
				}
			}
			entry := gitVpcEntry{dirTenant: dirTenant, docTenant: docTenant, prefix: prefix, valid: valid}
			for _, name := range names {
				o.gitVpcs[name] = append(o.gitVpcs[name], entry)
			}
			continue
		}
		var vpcID string
		var gatewayIP string
		var prefix netip.Prefix
		if valid && doc.Spec != nil {
			vpcID = strings.TrimSpace(strVal(doc.Spec["vpc_id"]))
			gatewayIP = strings.TrimSpace(strVal(doc.Spec["gateway_ip"]))
			if cidr := strings.TrimSpace(strVal(doc.Spec["cidr_block"])); cidr != "" {
				if parsed, err := netip.ParsePrefix(cidr); err == nil {
					prefix = parsed
				}
			}
		}
		entry := gitSubnetEntry{
			dirTenant: dirTenant,
			docTenant: docTenant,
			vpcID:     vpcID,
			prefix:    prefix,
			gatewayIP: gatewayIP,
			valid:     valid,
		}
		for _, name := range names {
			o.gitSubnets[name] = append(o.gitSubnets[name], entry)
		}
	}
}

func (o *stagedOverlay) isStaleStoreNetwork(
	kind arkv1.ResourceKind,
	obsTenant, refName, existingID, existingName string,
	store *cache.Store,
) bool {
	if o == nil || !o.hasGitFiles {
		return false
	}
	seen := make(map[string]bool, 3)
	for _, cand := range []string{refName, existingName, existingID} {
		trimmed := strings.TrimSpace(cand)
		if trimmed == "" || seen[trimmed] {
			continue
		}
		seen[trimmed] = true
		if obsPath, err := adapters.ManifestPath(obsTenant, kind, trimmed); err == nil {
			if o.gitPaths[obsPath] {
				return true
			}
			if o.pathWasInGit != nil && o.pathWasInGit(obsPath) {
				return true
			}
		}
	}
	if store != nil {
		if kind == arkv1.ResourceKind_RESOURCE_KIND_VPC && store.IsArkManagedVpc(existingID) {
			return true
		}
		if kind == arkv1.ResourceKind_RESOURCE_KIND_SUBNET && store.IsArkManagedSubnet(existingID) {
			return true
		}
	}
	return false
}

func TopologicalSortOps(ops []*arkv1.TransactionOperation) []*arkv1.TransactionOperation {
	ordered := make([]*arkv1.TransactionOperation, len(ops))
	copy(ordered, ops)
	sort.SliceStable(ordered, func(i, j int) bool {
		return opPriority(ordered[i]) < opPriority(ordered[j])
	})
	return ordered
}

func opPriority(op *arkv1.TransactionOperation) int {
	if op == nil {
		return 99
	}
	if op.Action == arkv1.OperationAction_OPERATION_ACTION_DELETE {
		switch op.Kind {
		case arkv1.ResourceKind_RESOURCE_KIND_FLOATING_IP:
			return 1
		case arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, arkv1.ResourceKind_RESOURCE_KIND_POD:
			return 2
		case arkv1.ResourceKind_RESOURCE_KIND_VOLUME:
			return 3
		case arkv1.ResourceKind_RESOURCE_KIND_SUBNET:
			return 4
		case arkv1.ResourceKind_RESOURCE_KIND_VPC:
			return 5
		default:
			return 5
		}
	}
	switch op.Kind {
	case arkv1.ResourceKind_RESOURCE_KIND_VPC:
		return 6
	case arkv1.ResourceKind_RESOURCE_KIND_SUBNET:
		return 7
	case arkv1.ResourceKind_RESOURCE_KIND_VOLUME:
		return 8
	case arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, arkv1.ResourceKind_RESOURCE_KIND_POD:
		return 9
	case arkv1.ResourceKind_RESOURCE_KIND_FLOATING_IP:
		return 10
	default:
		return 11
	}
}

func overlayKey(tenant string, kind arkv1.ResourceKind, name string) string {
	return fmt.Sprintf("%s/%d/%s", adapters.NormalizeTenant(tenant), kind, name)
}

func (o *stagedOverlay) recordDelete(tenant string, kind arkv1.ResourceKind, name string) {
	o.deleted[overlayKey(tenant, kind, name)] = true
}

func (o *stagedOverlay) isDeleted(tenant string, kind arkv1.ResourceKind, name string) bool {
	return o.deleted[overlayKey(tenant, kind, name)]
}
