package validator

import (
	"fmt"
	"net/netip"
	"sort"

	"github.com/ark-cloud-os/ark-control-plane/pkg/adapters"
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

type stagedOverlay struct {
	vpcs                  map[string]netip.Prefix
	subnets               map[string]stagedSubnetInfo
	clusterVpcs           map[string]stagedVpcInfo
	clusterSubnets        map[string]stagedClusterSubnetInfo
	deletedClusterVpcs    map[string]bool
	deletedClusterSubnets map[string]bool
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
