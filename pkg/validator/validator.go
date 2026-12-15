package validator

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/ark-cloud-os/ark-control-plane/pkg/adapters"
	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
)

type DryRunner interface {
	DryRun(ctx context.Context, kind arkv1.ResourceKind, manifest []byte) error
}

type StandaloneDryRunner struct{}

func (StandaloneDryRunner) DryRun(_ context.Context, kind arkv1.ResourceKind, manifest []byte) error {
	doc, err := adapters.ParseManifest(manifest)
	if err != nil {
		return err
	}
	if doc.Spec == nil {
		return fmt.Errorf("manifest spec is required")
	}
	switch kind {
	case arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, arkv1.ResourceKind_RESOURCE_KIND_POD:
		if intVal(doc.Spec["vcpu"]) <= 0 {
			return fmt.Errorf("spec.vcpu must be positive")
		}
		if intVal(doc.Spec["memory_mib"]) <= 0 {
			return fmt.Errorf("spec.memory_mib must be positive")
		}
	case arkv1.ResourceKind_RESOURCE_KIND_VPC:
		if strVal(doc.Spec["cidr_block"]) == "" {
			return fmt.Errorf("spec.cidr_block is required")
		}
	case arkv1.ResourceKind_RESOURCE_KIND_SUBNET:
		if strVal(doc.Spec["cidr_block"]) == "" || strVal(doc.Spec["vpc_id"]) == "" {
			return fmt.Errorf("spec.vpc_id and spec.cidr_block are required")
		}
	case arkv1.ResourceKind_RESOURCE_KIND_VOLUME:
		if intVal(doc.Spec["size_gib"]) <= 0 {
			return fmt.Errorf("spec.size_gib must be positive")
		}
	}
	return nil
}

type Validator struct {
	store     *cache.Store
	dryRunner DryRunner
}

func NewValidator(store *cache.Store, dryRunner DryRunner) *Validator {
	if dryRunner == nil {
		dryRunner = StandaloneDryRunner{}
	}
	return &Validator{store: store, dryRunner: dryRunner}
}

func (v *Validator) ValidateOperations(
	ctx context.Context,
	ops []*arkv1.TransactionOperation,
) (bool, *arkv1.ValidationTiming, []*arkv1.OperationValidationResult) {
	valid, timing, results, _ := v.ValidateOperationsOrdered(ctx, ops)
	return valid, timing, results
}

func (v *Validator) ValidateOperationsOrdered(
	ctx context.Context,
	ops []*arkv1.TransactionOperation,
) (bool, *arkv1.ValidationTiming, []*arkv1.OperationValidationResult, []string) {
	preStart := time.Now()
	ordered := TopologicalSortOps(ops)
	results := make([]*arkv1.OperationValidationResult, len(ordered))
	orderIDs := make([]string, len(ordered))
	ov := newStagedOverlay()

	usedVCPU, usedMemMib, capVCPU, capMemMib := v.clusterCapacity()

	allPrePassed := true
	for i, op := range ordered {
		if op != nil {
			orderIDs[i] = op.OperationId
		}
		res := v.preflightOp(op, ov, &usedVCPU, &usedMemMib, capVCPU, capMemMib)
		results[i] = res
		if !res.Passed {
			allPrePassed = false
		}
	}
	preflightUs := uint32(time.Since(preStart).Microseconds())
	if preflightUs == 0 {
		preflightUs = 1
	}

	if !allPrePassed {
		return false, &arkv1.ValidationTiming{PreflightUs: preflightUs, DryRunMs: 0}, results, orderIDs
	}

	stagedVPCs := make(map[string]bool)
	for _, op := range ordered {
		if op != nil && op.Kind == arkv1.ResourceKind_RESOURCE_KIND_VPC && op.Action == arkv1.OperationAction_OPERATION_ACTION_CREATE {
			if name := strings.TrimSpace(op.TargetName); name != "" {
				stagedVPCs[name] = true
			}
		}
	}
	dryCtx := WithStagedVPCs(ctx, stagedVPCs)

	dryStart := time.Now()
	allDryPassed := true
	for i, op := range ordered {
		if op == nil || op.Action == arkv1.OperationAction_OPERATION_ACTION_DELETE {
			continue
		}
		specMap := map[string]any{}
		if op.Spec != nil {
			specMap = op.Spec.AsMap()
		}
		manifest, err := adapters.BuildManifest(op.Kind, op.TenantId, op.TargetName, specMap)
		if err != nil {
			results[i] = failResult(op.OperationId, "dry_run", "spec", "MANIFEST_BUILD_FAILED", err.Error())
			allDryPassed = false
			continue
		}
		if err := v.dryRunner.DryRun(dryCtx, op.Kind, manifest); err != nil {
			results[i] = failResult(op.OperationId, "dry_run", "spec", "DRY_RUN_REJECTED", err.Error())
			allDryPassed = false
		}
	}
	dryRunMs := uint32(time.Since(dryStart).Milliseconds())
	if dryRunMs == 0 {
		dryRunMs = 1
	}

	return allDryPassed, &arkv1.ValidationTiming{PreflightUs: preflightUs, DryRunMs: dryRunMs}, results, orderIDs
}

func (v *Validator) preflightOp(
	op *arkv1.TransactionOperation,
	ov *stagedOverlay,
	usedVCPU *uint32,
	usedMemMib *uint64,
	capVCPU uint32,
	capMemMib uint64,
) *arkv1.OperationValidationResult {
	if op == nil {
		return failResult("", "preflight", "operation", "INVALID_OPERATION", "operation is nil")
	}
	tenant := adapters.NormalizeTenant(op.TenantId)
	if strings.TrimSpace(op.TargetName) == "" {
		return failResult(op.OperationId, "preflight", "target_name", "MISSING_NAME", "target_name is required")
	}
	spec := map[string]any{}
	if op.Spec != nil {
		spec = op.Spec.AsMap()
	}

	switch op.Kind {
	case arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, arkv1.ResourceKind_RESOURCE_KIND_POD:
		return v.preflightWorkload(op, tenant, spec, ov, usedVCPU, usedMemMib, capVCPU, capMemMib)
	case arkv1.ResourceKind_RESOURCE_KIND_VPC:
		return v.preflightVpc(op, tenant, spec, ov)
	case arkv1.ResourceKind_RESOURCE_KIND_SUBNET:
		return v.preflightSubnet(op, tenant, spec, ov)
	case arkv1.ResourceKind_RESOURCE_KIND_FLOATING_IP:
		return v.preflightFloatingIP(op, spec, ov)
	case arkv1.ResourceKind_RESOURCE_KIND_VOLUME:
		return v.preflightVolume(op, tenant, spec, ov)
	case arkv1.ResourceKind_RESOURCE_KIND_NODE_ROLES, arkv1.ResourceKind_RESOURCE_KIND_PLUGIN:
		return passResult(op.OperationId)
	default:
		return failResult(op.OperationId, "preflight", "kind", "UNSUPPORTED_KIND", "unsupported resource kind")
	}
}

func (v *Validator) preflightWorkload(
	op *arkv1.TransactionOperation,
	tenant string,
	spec map[string]any,
	ov *stagedOverlay,
	usedVCPU *uint32,
	usedMemMib *uint64,
	capVCPU uint32,
	capMemMib uint64,
) *arkv1.OperationValidationResult {
	nameKey := fmt.Sprintf("%s/%d/%s", tenant, op.Kind, op.TargetName)
	existing, exists := v.store.GetWorkload(tenant, op.TargetName)
	if exists && ov.isDeleted(tenant, op.Kind, op.TargetName) {
		exists = false
		existing = nil
	}

	if op.Action == arkv1.OperationAction_OPERATION_ACTION_DELETE {
		if !exists {
			return failResult(op.OperationId, "preflight", "target_name", "NOT_FOUND", fmt.Sprintf("workload %s not found", op.TargetName))
		}
		ov.recordDelete(tenant, op.Kind, op.TargetName)
		if existing.Spec != nil {
			*usedVCPU -= minU32(*usedVCPU, existing.Spec.Vcpu)
			*usedMemMib -= minU64(*usedMemMib, existing.Spec.MemoryMib)
			for _, nic := range existing.Spec.Nics {
				if nic.IpAddress != "" {
					ov.releasedIPs[nic.IpAddress] = true
				}
				if nic.FloatingIp != "" {
					ov.releasedIPs[nic.FloatingIp] = true
				}
			}
		}
		return passResult(op.OperationId)
	}

	if op.Action == arkv1.OperationAction_OPERATION_ACTION_CREATE {
		if exists || ov.workloads[nameKey] {
			return failResult(op.OperationId, "preflight", "target_name", "DUPLICATE_NAME", fmt.Sprintf("workload %s already exists", op.TargetName))
		}
		ov.workloads[nameKey] = true
	} else if op.Action == arkv1.OperationAction_OPERATION_ACTION_UPDATE && !exists && !ov.workloads[nameKey] {
		return failResult(op.OperationId, "preflight", "target_name", "NOT_FOUND", fmt.Sprintf("workload %s not found", op.TargetName))
	}
	if expRev := strings.TrimSpace(op.ExpectedResourceRevisionId); expRev != "" && existing != nil {
		if curRev := existing.GetRevision().GetId(); curRev != expRev {
			return failResult(op.OperationId, "preflight", "expected_resource_revision_id", "RESOURCE_STALE", fmt.Sprintf("workload %s modified concurrently (expected rev %s, current %s)", op.TargetName, expRev, curRev))
		}
	}

	reqVCPU := uint32(intVal(spec["vcpu"]))
	reqMem := uint64(intVal(spec["memory_mib"]))
	deltaVCPU := reqVCPU
	deltaMem := reqMem
	if op.Action == arkv1.OperationAction_OPERATION_ACTION_UPDATE && existing != nil && existing.Spec != nil {
		if reqVCPU > existing.Spec.Vcpu {
			deltaVCPU = reqVCPU - existing.Spec.Vcpu
		} else {
			deltaVCPU = 0
		}
		if reqMem > existing.Spec.MemoryMib {
			deltaMem = reqMem - existing.Spec.MemoryMib
		} else {
			deltaMem = 0
		}
	}
	var availVCPU uint32
	if capVCPU > *usedVCPU {
		availVCPU = capVCPU - *usedVCPU
	}
	if capVCPU > 0 && deltaVCPU > 0 && deltaVCPU > availVCPU {
		return failResult(op.OperationId, "preflight", "spec.vcpu", "CAPACITY_EXCEEDED", fmt.Sprintf("insufficient CPU capacity: requested %d vCPU, available %d vCPU", deltaVCPU, availVCPU))
	}
	var availMem uint64
	if capMemMib > *usedMemMib {
		availMem = capMemMib - *usedMemMib
	}
	if capMemMib > 0 && deltaMem > 0 && deltaMem > availMem {
		return failResult(op.OperationId, "preflight", "spec.memory_mib", "CAPACITY_EXCEEDED", fmt.Sprintf("insufficient memory capacity: requested %d MiB, available %d MiB", deltaMem, availMem))
	}
	*usedVCPU += deltaVCPU
	*usedMemMib += deltaMem

	ownerID := op.TargetName
	if existing != nil {
		ownerID = existing.Id
	}

	if rawNics, ok := spec["nics"].([]any); ok {
		for _, item := range rawNics {
			nicMap, ok := item.(map[string]any)
			if !ok {
				continue
			}
			subnetID := strVal(nicMap["subnet_id"])
			ipStr := strVal(nicMap["ip_address"])
			if ipStr != "" {
				if err := v.validateIPInSubnetWithOverlay(tenant, subnetID, ipStr, ov); err != nil {
					return failResult(op.OperationId, "preflight", "spec.nics.ip_address", "IP_OUT_OF_CIDR", err.Error())
				}
				if lockedBy, taken := v.store.HasIP(ipStr); taken && lockedBy != ownerID && lockedBy != op.TargetName {
					return failResult(op.OperationId, "preflight", "spec.nics.ip_address", "IP_CONFLICT", fmt.Sprintf("IP %s is already allocated to %s", ipStr, lockedBy))
				}
				if stagedBy, taken := ov.stagedIPs[ipStr]; taken && stagedBy != ownerID {
					return failResult(op.OperationId, "preflight", "spec.nics.ip_address", "IP_CONFLICT", fmt.Sprintf("IP %s is duplicated in transaction", ipStr))
				}
				ov.stagedIPs[ipStr] = ownerID
			}
			if fip := strVal(nicMap["floating_ip"]); fip != "" {
				if lockedBy, taken := v.store.HasIP(fip); taken && lockedBy != ownerID && lockedBy != op.TargetName {
					return failResult(op.OperationId, "preflight", "spec.nics.floating_ip", "IP_CONFLICT", fmt.Sprintf("floating IP %s is already allocated to %s", fip, lockedBy))
				}
				if stagedBy, taken := ov.stagedIPs[fip]; taken && stagedBy != ownerID {
					return failResult(op.OperationId, "preflight", "spec.nics.floating_ip", "IP_CONFLICT", fmt.Sprintf("floating IP %s is duplicated in transaction", fip))
				}
				ov.stagedIPs[fip] = ownerID
			}
		}
	}
	return passResult(op.OperationId)
}

func (v *Validator) preflightVpc(
	op *arkv1.TransactionOperation,
	tenant string,
	spec map[string]any,
	ov *stagedOverlay,
) *arkv1.OperationValidationResult {
	vpcKey := tenant + "/" + op.TargetName
	_, exists := v.store.GetVpc(tenant, op.TargetName)
	if exists && ov.isDeleted(tenant, op.Kind, op.TargetName) {
		exists = false
	}
	if op.Action == arkv1.OperationAction_OPERATION_ACTION_DELETE {
		if !exists {
			return failResult(op.OperationId, "preflight", "target_name", "NOT_FOUND", fmt.Sprintf("vpc %s not found", op.TargetName))
		}
		ov.recordDelete(tenant, op.Kind, op.TargetName)
		return passResult(op.OperationId)
	}
	if op.Action == arkv1.OperationAction_OPERATION_ACTION_CREATE {
		if _, stagedExists := ov.vpcs[vpcKey]; exists || stagedExists {
			return failResult(op.OperationId, "preflight", "target_name", "DUPLICATE_NAME", fmt.Sprintf("vpc %s already exists", op.TargetName))
		}
	} else if op.Action == arkv1.OperationAction_OPERATION_ACTION_UPDATE {
		if _, stagedExists := ov.vpcs[vpcKey]; !exists && !stagedExists {
			return failResult(op.OperationId, "preflight", "target_name", "NOT_FOUND", fmt.Sprintf("vpc %s not found", op.TargetName))
		}
	}
	if cidr := strVal(spec["cidr_block"]); cidr != "" {
		prefix, err := netip.ParsePrefix(cidr)
		if err != nil {
			return failResult(op.OperationId, "preflight", "spec.cidr_block", "INVALID_CIDR", err.Error())
		}
		ov.vpcs[vpcKey] = prefix
	} else {
		ov.vpcs[vpcKey] = netip.Prefix{}
	}
	return passResult(op.OperationId)
}

func (v *Validator) preflightSubnet(
	op *arkv1.TransactionOperation,
	tenant string,
	spec map[string]any,
	ov *stagedOverlay,
) *arkv1.OperationValidationResult {
	subKey := tenant + "/" + op.TargetName
	existing, exists := v.store.GetSubnet(tenant, op.TargetName)
	if exists && ov.isDeleted(tenant, op.Kind, op.TargetName) {
		exists = false
		existing = nil
	}
	if op.Action == arkv1.OperationAction_OPERATION_ACTION_DELETE {
		if !exists {
			return failResult(op.OperationId, "preflight", "target_name", "NOT_FOUND", fmt.Sprintf("subnet %s not found", op.TargetName))
		}
		ov.recordDelete(tenant, op.Kind, op.TargetName)
		if existing.VlanId > 0 {
			ov.releasedVLANs[existing.VlanId] = true
		}
		return passResult(op.OperationId)
	}
	if op.Action == arkv1.OperationAction_OPERATION_ACTION_CREATE {
		if trimmed := strings.TrimSpace(op.TargetName); trimmed != "" && trimmed[0] >= '0' && trimmed[0] <= '9' {
			return failResult(op.OperationId, "preflight", "target_name", "INVALID_NAME", fmt.Sprintf("subnet %s must start with a lowercase letter (Kube-OVN requirement)", op.TargetName))
		}
		if _, stagedExists := ov.subnets[subKey]; exists || stagedExists {
			return failResult(op.OperationId, "preflight", "target_name", "DUPLICATE_NAME", fmt.Sprintf("subnet %s already exists", op.TargetName))
		}
	} else if op.Action == arkv1.OperationAction_OPERATION_ACTION_UPDATE {
		if trimmed := strings.TrimSpace(op.TargetName); trimmed != "" && trimmed[0] >= '0' && trimmed[0] <= '9' {
			return failResult(op.OperationId, "preflight", "target_name", "INVALID_NAME", fmt.Sprintf("subnet %s must start with a lowercase letter (Kube-OVN requirement)", op.TargetName))
		}
		if _, stagedExists := ov.subnets[subKey]; !exists && !stagedExists {
			return failResult(op.OperationId, "preflight", "target_name", "NOT_FOUND", fmt.Sprintf("subnet %s not found", op.TargetName))
		}
	}

	var prefix netip.Prefix
	vpcID := strVal(spec["vpc_id"])
	if cidr := strVal(spec["cidr_block"]); cidr != "" {
		parsed, err := netip.ParsePrefix(cidr)
		if err != nil {
			return failResult(op.OperationId, "preflight", "spec.cidr_block", "INVALID_CIDR", err.Error())
		}
		prefix = parsed
		if vpcID != "" {
			if vpcPrefix, ok := v.resolveVPCPrefixWithOverlay(tenant, vpcID, ov); ok && vpcPrefix.IsValid() {
				if !vpcPrefix.Contains(prefix.Addr()) {
					return failResult(op.OperationId, "preflight", "spec.cidr_block", "CIDR_OUTSIDE_VPC", fmt.Sprintf("subnet CIDR %s is outside VPC CIDR %s", cidr, vpcPrefix.String()))
				}
			}
		}
		if gw := strVal(spec["gateway_ip"]); gw != "" {
			gwAddr, err := netip.ParseAddr(gw)
			if err != nil || !prefix.Contains(gwAddr) {
				return failResult(op.OperationId, "preflight", "spec.gateway_ip", "INVALID_GATEWAY", fmt.Sprintf("gateway IP %s is not inside %s", gw, cidr))
			}
		}
	}

	vlanID := uint32(intVal(spec["vlan_id"]))
	if vlanID > 0 {
		for _, sub := range v.store.ListSubnets(tenant, "") {
			if ov.isDeleted(tenant, arkv1.ResourceKind_RESOURCE_KIND_SUBNET, sub.Name) {
				continue
			}
			if existing != nil && sub.Id == existing.Id {
				continue
			}
			if sub.VlanId == vlanID && !ov.releasedVLANs[vlanID] {
				return failResult(op.OperationId, "preflight", "spec.vlan_id", "VLAN_COLLISION", fmt.Sprintf("VLAN %d is already used by subnet %s", vlanID, sub.Name))
			}
		}
		if owner, taken := ov.stagedVLANs[vlanID]; taken && owner != op.TargetName {
			return failResult(op.OperationId, "preflight", "spec.vlan_id", "VLAN_COLLISION", fmt.Sprintf("VLAN %d is duplicated in transaction", vlanID))
		}
		ov.stagedVLANs[vlanID] = op.TargetName
	}

	ov.subnets[subKey] = stagedSubnetInfo{
		prefix:    prefix,
		gatewayIP: strVal(spec["gateway_ip"]),
		vlanID:    vlanID,
		vpcID:     vpcID,
	}
	return passResult(op.OperationId)
}

func (v *Validator) preflightFloatingIP(
	op *arkv1.TransactionOperation,
	spec map[string]any,
	ov *stagedOverlay,
) *arkv1.OperationValidationResult {
	fip := strVal(spec["floating_ip"])
	if fip == "" {
		return failResult(op.OperationId, "preflight", "spec.floating_ip", "INVALID_IP", "floating_ip is required")
	}
	if _, err := netip.ParseAddr(fip); err != nil {
		return failResult(op.OperationId, "preflight", "spec.floating_ip", "INVALID_IP", err.Error())
	}
	if op.Action == arkv1.OperationAction_OPERATION_ACTION_DELETE {
		ov.releasedIPs[fip] = true
		return passResult(op.OperationId)
	}
	workloadID := strVal(spec["workload_id"])
	if lockedBy, taken := v.store.HasIP(fip); taken && lockedBy != workloadID {
		return failResult(op.OperationId, "preflight", "spec.floating_ip", "IP_CONFLICT", fmt.Sprintf("floating IP %s already allocated to %s", fip, lockedBy))
	}
	if stagedBy, taken := ov.stagedIPs[fip]; taken && stagedBy != workloadID {
		return failResult(op.OperationId, "preflight", "spec.floating_ip", "IP_CONFLICT", fmt.Sprintf("floating IP %s duplicated in transaction", fip))
	}
	ov.stagedIPs[fip] = workloadID
	return passResult(op.OperationId)
}

func (v *Validator) preflightVolume(
	op *arkv1.TransactionOperation,
	tenant string,
	spec map[string]any,
	ov *stagedOverlay,
) *arkv1.OperationValidationResult {
	nameKey := fmt.Sprintf("%s/%d/%s", tenant, op.Kind, op.TargetName)
	_, exists := v.store.GetVolume(tenant, op.TargetName)
	if exists && ov.isDeleted(tenant, op.Kind, op.TargetName) {
		exists = false
	}
	if op.Action == arkv1.OperationAction_OPERATION_ACTION_DELETE {
		if !exists {
			return failResult(op.OperationId, "preflight", "target_name", "NOT_FOUND", fmt.Sprintf("volume %s not found", op.TargetName))
		}
		ov.recordDelete(tenant, op.Kind, op.TargetName)
		return passResult(op.OperationId)
	}
	if op.Action == arkv1.OperationAction_OPERATION_ACTION_CREATE && (exists || ov.volumes[nameKey]) {
		return failResult(op.OperationId, "preflight", "target_name", "DUPLICATE_NAME", fmt.Sprintf("volume %s already exists", op.TargetName))
	}
	ov.volumes[nameKey] = true
	if poolName := strVal(spec["pool_name"]); poolName != "" {
		if _, ok := v.store.GetStoragePool(poolName); !ok {
			return failResult(op.OperationId, "preflight", "spec.pool_name", "UNKNOWN_POOL", fmt.Sprintf("storage pool %s not found", poolName))
		}
	}
	return passResult(op.OperationId)
}

func (v *Validator) resolveVPCPrefixWithOverlay(tenant, vpcID string, ov *stagedOverlay) (netip.Prefix, bool) {
	if prefix, ok := ov.vpcs[tenant+"/"+vpcID]; ok {
		return prefix, true
	}
	if vpc, ok := v.store.GetVpc(tenant, vpcID); ok && !ov.isDeleted(tenant, arkv1.ResourceKind_RESOURCE_KIND_VPC, vpc.Name) {
		if prefix, err := netip.ParsePrefix(vpc.CidrBlock); err == nil {
			return prefix, true
		}
	}
	return netip.Prefix{}, false
}

func (v *Validator) validateIPInSubnetWithOverlay(tenant, subnetID, ipStr string, ov *stagedOverlay) error {
	addr, err := netip.ParseAddr(ipStr)
	if err != nil {
		return fmt.Errorf("invalid IP address %q: %w", ipStr, err)
	}
	if subnetID == "" {
		return nil
	}
	var prefix netip.Prefix
	var gw string
	if staged, ok := ov.subnets[tenant+"/"+subnetID]; ok {
		prefix = staged.prefix
		gw = staged.gatewayIP
	} else {
		if ov.isDeleted(tenant, arkv1.ResourceKind_RESOURCE_KIND_SUBNET, subnetID) {
			return fmt.Errorf("subnet %s is deleted in this transaction", subnetID)
		}
		sub, ok := v.store.GetSubnet(tenant, subnetID)
		if !ok {
			return fmt.Errorf("subnet %s not found", subnetID)
		}
		parsed, err := netip.ParsePrefix(sub.CidrBlock)
		if err != nil {
			return err
		}
		prefix = parsed
		gw = sub.GatewayIp
	}
	if !prefix.IsValid() {
		return nil
	}
	if !prefix.Contains(addr) {
		return fmt.Errorf("IP %s is outside subnet %s CIDR %s", ipStr, subnetID, prefix.String())
	}
	if addr == prefix.Masked().Addr() {
		return fmt.Errorf("IP %s is the network address of %s", ipStr, prefix.String())
	}
	if gw != "" && ipStr == gw {
		return fmt.Errorf("IP %s is reserved for subnet gateway", ipStr)
	}
	return nil
}

func (v *Validator) clusterCapacity() (usedVCPU uint32, usedMem uint64, capVCPU uint32, capMem uint64) {
	for _, n := range v.store.ListNodes() {
		capVCPU += n.CpuCores
		capMem += n.MemoryTotalMib
	}
	for _, w := range v.store.ListWorkloads("", arkv1.WorkloadKind_WORKLOAD_KIND_UNSPECIFIED, "") {
		if w.Status == arkv1.WorkloadStatus_WORKLOAD_STATUS_STOPPED || w.Spec == nil || adapters.IsSystemNamespace(w.TenantId) {
			continue
		}
		usedVCPU += w.Spec.Vcpu
		usedMem += w.Spec.MemoryMib
	}
	return usedVCPU, usedMem, capVCPU, capMem
}

func passResult(opID string) *arkv1.OperationValidationResult {
	return &arkv1.OperationValidationResult{
		OperationId: opID,
		Passed:      true,
		Stage:       "preflight",
	}
}

func failResult(opID, stage, field, code, msg string) *arkv1.OperationValidationResult {
	return &arkv1.OperationValidationResult{
		OperationId:  opID,
		Passed:       false,
		Stage:        stage,
		Field:        field,
		ErrorCode:    code,
		ErrorMessage: msg,
	}
}

func strVal(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprint(v)
}

func intVal(v any) int64 {
	switch n := v.(type) {
	case int:
		return int64(n)
	case int64:
		return n
	case uint32:
		return int64(n)
	case uint64:
		return int64(n)
	case float64:
		return int64(n)
	default:
		return 0
	}
}

func minU32(a, b uint32) uint32 {
	if a < b {
		return a
	}
	return b
}

func minU64(a, b uint64) uint64 {
	if a < b {
		return a
	}
	return b
}
