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

type NamespaceDryRunner interface {
	ValidateTenantNamespace(ctx context.Context, tenant string, manifest []byte) (bool, error)
}

type StandaloneDryRunner struct{}

func (StandaloneDryRunner) ValidateTenantNamespace(_ context.Context, _ string, manifest []byte) (bool, error) {
	doc, err := adapters.ParseManifest(manifest)
	if err != nil {
		return false, err
	}
	if doc.Kind != "Namespace" || doc.Metadata.Labels["app.kubernetes.io/managed-by"] != "ark-control-plane" {
		return false, fmt.Errorf("invalid managed namespace manifest")
	}
	return true, nil
}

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

type restoreSecretValidationKey struct{}

func WithRestoreSecretValidation(ctx context.Context) context.Context {
	return context.WithValue(ctx, restoreSecretValidationKey{}, true)
}

func isRestoreSecretValidation(ctx context.Context) bool {
	v, _ := ctx.Value(restoreSecretValidationKey{}).(bool)
	return v
}

type CloudInitSecretValidatorFunc func(ctx context.Context, tenant, vmName, secretName string) error

type Validator struct {
	store                 *cache.Store
	dryRunner             DryRunner
	imageLookup           func(string) (*arkv1.CatalogImage, bool)
	cloudInitValidator    CloudInitSecretValidatorFunc
	migrationFenceChecker func(mac, ip string) (string, bool)
}

func NewValidator(store *cache.Store, dryRunner DryRunner) *Validator {
	if dryRunner == nil {
		dryRunner = StandaloneDryRunner{}
	}
	return &Validator{store: store, dryRunner: dryRunner}
}

func (v *Validator) SetImageLookup(fn func(string) (*arkv1.CatalogImage, bool)) {
	v.imageLookup = fn
}

func (v *Validator) SetCloudInitSecretValidator(fn CloudInitSecretValidatorFunc) {
	v.cloudInitValidator = fn
}

func (v *Validator) SetMigrationFenceChecker(fn func(mac, ip string) (string, bool)) {
	v.migrationFenceChecker = fn
}

func (v *Validator) defaultStoragePoolName() string {
	if v.store == nil {
		return ""
	}
	pools := v.store.ListStoragePools()
	for _, p := range pools {
		if p != nil && p.DefaultPool {
			return p.Name
		}
	}
	if len(pools) > 0 && pools[0] != nil {
		return pools[0].Name
	}
	return ""
}

func (v *Validator) ValidateOperations(
	ctx context.Context,
	ops []*arkv1.TransactionOperation,
) (bool, *arkv1.ValidationTiming, []*arkv1.OperationValidationResult) {
	valid, timing, results, _ := v.ValidateOperationsOrdered(ctx, ops)
	return valid, timing, results
}

func (v *Validator) ValidateTenantNamespaces(
	ctx context.Context,
	ops []*arkv1.TransactionOperation,
	gitFiles map[string][]byte,
) (map[string]bool, *arkv1.OperationValidationResult) {
	approved := make(map[string]bool)
	for _, op := range ops {
		if op == nil || op.Action == arkv1.OperationAction_OPERATION_ACTION_DELETE || !adapters.IsNamespacedResourceKind(op.Kind) {
			continue
		}
		ns := adapters.NormalizeTenant(op.TenantId)
		if _, seen := approved[ns]; seen {
			continue
		}
		if adapters.IsAutoManagedNamespaceExcluded(ns) {
			approved[ns] = false
			continue
		}
		if gitFiles != nil {
			if _, exists := gitFiles[adapters.NamespaceManifestPath(ns)]; exists {
				approved[ns] = false
				continue
			}
		}
		if v.store != nil && v.store.IsExternalNamespace(ns) {
			approved[ns] = false
			continue
		}
		nsManifest, err := adapters.BuildNamespaceYAML(ns)
		if err != nil {
			return nil, failResult(op.OperationId, "dry_run", "namespace", "NAMESPACE_DRY_RUN_REJECTED", err.Error())
		}
		if nsRunner, ok := v.dryRunner.(NamespaceDryRunner); ok {
			emit, runErr := nsRunner.ValidateTenantNamespace(ctx, ns, nsManifest)
			if runErr != nil {
				return nil, failResult(op.OperationId, "dry_run", "namespace", "NAMESPACE_DRY_RUN_REJECTED", runErr.Error())
			}
			approved[ns] = emit
			continue
		}
		approved[ns] = true
	}
	return approved, nil
}

func (v *Validator) ValidateOperationsOrdered(
	ctx context.Context,
	ops []*arkv1.TransactionOperation,
) (bool, *arkv1.ValidationTiming, []*arkv1.OperationValidationResult, []string) {
	return v.ValidateOperationsOrderedWithFiles(ctx, ops, nil)
}

func (v *Validator) ValidateOperationsOrderedWithFiles(
	ctx context.Context,
	ops []*arkv1.TransactionOperation,
	gitFiles map[string][]byte,
) (bool, *arkv1.ValidationTiming, []*arkv1.OperationValidationResult, []string) {
	return v.ValidateOperationsOrderedWithGit(ctx, ops, gitFiles, nil)
}

func (v *Validator) ValidateOperationsOrderedWithGit(
	ctx context.Context,
	ops []*arkv1.TransactionOperation,
	gitFiles map[string][]byte,
	pathWasInGit func(string) bool,
) (bool, *arkv1.ValidationTiming, []*arkv1.OperationValidationResult, []string) {
	preStart := time.Now()
	ordered := TopologicalSortOps(ops)
	results := make([]*arkv1.OperationValidationResult, len(ordered))
	orderIDs := make([]string, len(ordered))
	ov := newStagedOverlay()
	ov.indexGitNetworks(gitFiles, pathWasInGit)

	usedMilliCPU, usedMemMib, capMilliCPU, capMemMib := v.clusterCapacity()

	allPrePassed := true
	restoreMode := isRestoreSecretValidation(ctx)
	for i, op := range ordered {
		if op != nil {
			orderIDs[i] = op.OperationId
		}
		res := v.preflightOp(op, ov, &usedMilliCPU, &usedMemMib, capMilliCPU, capMemMib)
		if res.Passed && op != nil && op.Kind == arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE && op.Action != arkv1.OperationAction_OPERATION_ACTION_DELETE {
			res = v.validateWorkloadCloudInitSecret(ctx, op, gitFiles, restoreMode)
		}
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

	stagedVPCs := make(map[string]string)
	for name, entries := range ov.gitVpcs {
		if ov.deletedClusterVpcs[name] || len(entries) == 0 {
			continue
		}
		owner := entries[0].dirTenant
		consistent := owner != ""
		hasValid := false
		for _, e := range entries {
			if e.dirTenant != owner || (e.docTenant != "" && e.docTenant != owner) {
				consistent = false
				break
			}
			if e.valid {
				hasValid = true
			}
		}
		if consistent && hasValid {
			stagedVPCs[name] = owner
		}
	}
	for _, op := range ordered {
		if op != nil && op.Kind == arkv1.ResourceKind_RESOURCE_KIND_VPC && op.Action == arkv1.OperationAction_OPERATION_ACTION_CREATE {
			if name := strings.TrimSpace(op.TargetName); name != "" {
				stagedVPCs[name] = adapters.NormalizeTenant(op.TenantId)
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

func (v *Validator) validateWorkloadCloudInitSecret(
	ctx context.Context,
	op *arkv1.TransactionOperation,
	gitFiles map[string][]byte,
	restoreMode bool,
) *arkv1.OperationValidationResult {
	if op == nil || op.Spec == nil {
		return passResult(op.OperationId)
	}
	spec := op.Spec.AsMap()
	rawCI, ok := spec["cloud_init"].(map[string]any)
	if !ok || len(rawCI) == 0 {
		return passResult(op.OperationId)
	}
	secretName := strings.TrimSpace(strVal(rawCI["secret_name"]))
	if secretName == "" {
		return passResult(op.OperationId)
	}
	tenant := adapters.NormalizeTenant(op.TenantId)
	if op.Action == arkv1.OperationAction_OPERATION_ACTION_CREATE && !restoreMode {
		return failResult(op.OperationId, "preflight", "spec.cloud_init.secret_name", "CLOUD_INIT_SECRET_UNAPPROVED", "caller-supplied cloud_init.secret_name is forbidden on VM creation")
	}
	if op.Action == arkv1.OperationAction_OPERATION_ACTION_UPDATE && !restoreMode {
		mPath, err := adapters.ManifestPath(tenant, op.Kind, op.TargetName)
		if err != nil {
			return failResult(op.OperationId, "preflight", "spec.cloud_init.secret_name", "CLOUD_INIT_SECRET_UNAPPROVED", err.Error())
		}
		priorSecret := ""
		if gitFiles != nil {
			priorSecret = adapters.ExtractVMCloudInitSecretName(gitFiles[mPath])
		}
		if priorSecret == "" || priorSecret != secretName {
			return failResult(op.OperationId, "preflight", "spec.cloud_init.secret_name", "CLOUD_INIT_SECRET_UNAPPROVED", fmt.Sprintf("cloud_init.secret_name %q does not match VM %s/%s current secret", secretName, tenant, op.TargetName))
		}
	}
	if restoreMode && v.cloudInitValidator == nil {
		return failResult(op.OperationId, "preflight", "spec.cloud_init.secret_name", "CLOUD_INIT_SECRET_UNAPPROVED", "cloud-init secret validator is required for restore")
	}
	if v.cloudInitValidator != nil {
		if err := v.cloudInitValidator(ctx, tenant, op.TargetName, secretName); err != nil {
			code := "CLOUD_INIT_SECRET_UNAPPROVED"
			if strings.Contains(err.Error(), "CLOUD_INIT_SECRET_NOT_FOUND") {
				code = "CLOUD_INIT_SECRET_NOT_FOUND"
			}
			return failResult(op.OperationId, "preflight", "spec.cloud_init.secret_name", code, err.Error())
		}
	}
	return passResult(op.OperationId)
}

func (v *Validator) preflightOp(
	op *arkv1.TransactionOperation,
	ov *stagedOverlay,
	usedMilliCPU *int64,
	usedMemMib *uint64,
	capMilliCPU int64,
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
		return v.preflightWorkload(op, tenant, spec, ov, usedMilliCPU, usedMemMib, capMilliCPU, capMemMib)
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
	usedMilliCPU *int64,
	usedMemMib *uint64,
	capMilliCPU int64,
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
		var delMilli int64
		var delMem uint64
		if staged, ok := ov.workloadUsage[nameKey]; ok {
			delMilli = staged.milliCPU
			delMem = staged.memMib
			delete(ov.workloadUsage, nameKey)
		} else {
			delMilli, delMem = v.accountedWorkloadUsage(existing)
		}
		*usedMilliCPU -= minI64(*usedMilliCPU, delMilli)
		*usedMemMib -= minU64(*usedMemMib, delMem)
		if existing.Spec != nil {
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

	reqMilliCPU, reqMem, usageErr := desiredWorkloadUsage(op.Kind, tenant, spec)
	if usageErr != nil {
		return failResult(op.OperationId, "preflight", "spec.run_strategy", "INVALID_SPEC", usageErr.Error())
	}
	if adapters.HasPlaintextSecretInSpec(spec) {
		return failResult(op.OperationId, "preflight", "spec.cloud_init", "PLAINTEXT_SECRET_FORBIDDEN", "plaintext cloud-init password is forbidden in TransactionOperation.spec")
	}
	rawImgRef := strings.TrimSpace(strVal(spec["image_ref"]))
	if strings.HasPrefix(strings.ToLower(rawImgRef), "http://") || strings.HasPrefix(strings.ToLower(rawImgRef), "https://") {
		return failResult(op.OperationId, "preflight", "spec.image_ref", "URL_IMAGE_MUST_IMPORT_FIRST", "raw HTTP(S) image_ref is forbidden; import into image catalog first")
	}
	if op.Kind == arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE {
		if rawBoot, hasBoot := spec["boot_disk_gib"]; hasBoot {
			if intVal(rawBoot) < 0 {
				return failResult(op.OperationId, "preflight", "spec.boot_disk_gib", "BOOT_DISK_TOO_SMALL", "boot_disk_gib must be positive")
			}
		}
		if imgID := strings.TrimSpace(strVal(spec["image_id"])); imgID != "" {
			if v.imageLookup == nil {
				return failResult(op.OperationId, "preflight", "spec.image_id", "IMAGE_NOT_READY", fmt.Sprintf("image catalog unavailable for %s", imgID))
			}
			img, ok := v.imageLookup(imgID)
			if !ok || img == nil || img.Status != arkv1.ImageStatus_IMAGE_STATUS_READY {
				return failResult(op.OperationId, "preflight", "spec.image_id", "IMAGE_NOT_READY", fmt.Sprintf("catalog image %s is not ready", imgID))
			}
			if img.SourceType != arkv1.ImageSourceType_IMAGE_SOURCE_TYPE_OCI && img.Format != arkv1.ImageFormat_IMAGE_FORMAT_OCI {
				reqMin := img.MinDiskGib
				if img.VirtualDiskGib > reqMin {
					reqMin = img.VirtualDiskGib
				}
				if reqMin == 0 {
					reqMin = 1
				}
				if bootGiB := intVal(spec["boot_disk_gib"]); bootGiB > 0 && uint64(bootGiB) < reqMin {
					return failResult(op.OperationId, "preflight", "spec.boot_disk_gib", "BOOT_DISK_TOO_SMALL", fmt.Sprintf("boot_disk_gib %d is smaller than image minimum %d GiB", bootGiB, reqMin))
				}
				bootPool := strings.TrimSpace(strVal(spec["boot_storage_pool"]))
				if bootPool == "" {
					bootPool = v.defaultStoragePoolName()
				}
				if bootPool == "" {
					return failResult(op.OperationId, "preflight", "spec.boot_storage_pool", "STORAGE_POOL_NOT_FOUND", "no boot_storage_pool specified and no default pool configured")
				}
				if v.store != nil {
					if _, poolOK := v.store.GetStoragePool(bootPool); !poolOK {
						return failResult(op.OperationId, "preflight", "spec.boot_storage_pool", "STORAGE_POOL_NOT_FOUND", fmt.Sprintf("boot storage pool %s not found", bootPool))
					}
				}
			}
		}
	}
	var curMilli int64
	var curMem uint64
	if op.Action == arkv1.OperationAction_OPERATION_ACTION_UPDATE {
		if staged, ok := ov.workloadUsage[nameKey]; ok {
			curMilli = staged.milliCPU
			curMem = staged.memMib
		} else if existing != nil {
			curMilli, curMem = v.accountedWorkloadUsage(existing)
		}
	}
	var deltaMilliCPU int64
	if reqMilliCPU > curMilli {
		deltaMilliCPU = reqMilliCPU - curMilli
	}
	var deltaMem uint64
	if reqMem > curMem {
		deltaMem = reqMem - curMem
	}
	var availMilliCPU int64
	if capMilliCPU > *usedMilliCPU {
		availMilliCPU = capMilliCPU - *usedMilliCPU
	}
	if capMilliCPU > 0 && deltaMilliCPU > 0 && deltaMilliCPU > availMilliCPU {
		return failResult(op.OperationId, "preflight", "spec.vcpu", "CAPACITY_EXCEEDED", fmt.Sprintf("insufficient CPU capacity: requested %d vCPU (%dm), available %d vCPU (%dm)", (deltaMilliCPU+999)/1000, deltaMilliCPU, availMilliCPU/1000, availMilliCPU))
	}
	var availMem uint64
	if capMemMib > *usedMemMib {
		availMem = capMemMib - *usedMemMib
	}
	if capMemMib > 0 && deltaMem > 0 && deltaMem > availMem {
		return failResult(op.OperationId, "preflight", "spec.memory_mib", "CAPACITY_EXCEEDED", fmt.Sprintf("insufficient memory capacity: requested %d MiB, available %d MiB", deltaMem, availMem))
	}
	if reqMilliCPU >= curMilli {
		*usedMilliCPU += reqMilliCPU - curMilli
	} else {
		*usedMilliCPU -= minI64(*usedMilliCPU, curMilli-reqMilliCPU)
	}
	if reqMem >= curMem {
		*usedMemMib += reqMem - curMem
	} else {
		*usedMemMib -= minU64(*usedMemMib, curMem-reqMem)
	}
	ov.workloadUsage[nameKey] = stagedWorkloadUsage{milliCPU: reqMilliCPU, memMib: reqMem}

	if vpcID := strings.TrimSpace(strVal(spec["vpc_id"])); vpcID != "" {
		if ok, code, msg := v.vpcExistsForTenant(tenant, vpcID, ov); !ok {
			return failResult(op.OperationId, "preflight", "spec.vpc_id", code, msg)
		}
	}
	if subID := strings.TrimSpace(strVal(spec["subnet_id"])); subID != "" {
		if ok, code, msg := v.subnetExistsForTenant(tenant, subID, ov); !ok {
			return failResult(op.OperationId, "preflight", "spec.subnet_id", code, msg)
		}
	}

	ownerID := op.TargetName
	if existing != nil {
		ownerID = existing.Id
	}

	for _, nicMap := range extractNICMaps(spec["nics"]) {
		subnetID := strings.TrimSpace(strVal(nicMap["subnet_id"]))
		if subnetID != "" {
			if ok, code, msg := v.subnetExistsForTenant(tenant, subnetID, ov); !ok {
				return failResult(op.OperationId, "preflight", "spec.nics.subnet_id", code, msg)
			}
		}
		ipStr := strVal(nicMap["ip_address"])
		macStr := strVal(nicMap["mac_address"])
		if v.migrationFenceChecker != nil && (ipStr != "" || macStr != "") {
			if jobID, fenced := v.migrationFenceChecker(macStr, ipStr); fenced {
				return failResult(op.OperationId, "preflight", "spec.nics", "MIGRATION_IDENTITY_FENCED", fmt.Sprintf("MAC %q / IP %q is reserved by active migration %s", macStr, ipStr, jobID))
			}
		}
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
	return passResult(op.OperationId)
}

func (v *Validator) preflightVpc(
	op *arkv1.TransactionOperation,
	tenant string,
	spec map[string]any,
	ov *stagedOverlay,
) *arkv1.OperationValidationResult {
	if adapters.IsBuiltInVpcName(op.TargetName) {
		return failResult(op.OperationId, "preflight", "target_name", "RESERVED_NAME", fmt.Sprintf("vpc %s is a built-in cluster network", op.TargetName))
	}
	vpcKey := tenant + "/" + op.TargetName
	existingAny, existsAny := v.store.GetVpc("", op.TargetName)
	if existsAny && ov.deletedClusterVpcs[op.TargetName] {
		existsAny = false
		existingAny = nil
	}
	if op.Action == arkv1.OperationAction_OPERATION_ACTION_DELETE {
		if !existsAny {
			return failResult(op.OperationId, "preflight", "target_name", "NOT_FOUND", fmt.Sprintf("vpc %s not found", op.TargetName))
		}
		if adapters.NormalizeTenant(existingAny.TenantId) != tenant {
			return failResult(op.OperationId, "preflight", "target_name", "OWNER_CONFLICT", fmt.Sprintf("vpc %s is owned by tenant %s", op.TargetName, existingAny.TenantId))
		}
		ov.recordDelete(tenant, op.Kind, op.TargetName)
		ov.deletedClusterVpcs[op.TargetName] = true
		delete(ov.clusterVpcs, op.TargetName)
		return passResult(op.OperationId)
	}
	if op.Action == arkv1.OperationAction_OPERATION_ACTION_CREATE {
		if existsAny {
			if adapters.NormalizeTenant(existingAny.TenantId) != tenant {
				return failResult(op.OperationId, "preflight", "target_name", "OWNER_CONFLICT", fmt.Sprintf("vpc %s is already owned by tenant %s", op.TargetName, existingAny.TenantId))
			}
			return failResult(op.OperationId, "preflight", "target_name", "DUPLICATE_NAME", fmt.Sprintf("vpc %s already exists", op.TargetName))
		}
		if staged, stagedExists := ov.clusterVpcs[op.TargetName]; stagedExists {
			if staged.tenant != tenant {
				return failResult(op.OperationId, "preflight", "target_name", "OWNER_CONFLICT", fmt.Sprintf("vpc %s is staged by tenant %s", op.TargetName, staged.tenant))
			}
			return failResult(op.OperationId, "preflight", "target_name", "DUPLICATE_NAME", fmt.Sprintf("vpc %s already exists", op.TargetName))
		}
	} else if op.Action == arkv1.OperationAction_OPERATION_ACTION_UPDATE {
		if staged, stagedExists := ov.clusterVpcs[op.TargetName]; stagedExists {
			if staged.tenant != tenant {
				return failResult(op.OperationId, "preflight", "target_name", "OWNER_CONFLICT", fmt.Sprintf("vpc %s is owned by tenant %s", op.TargetName, staged.tenant))
			}
		} else if !existsAny {
			return failResult(op.OperationId, "preflight", "target_name", "NOT_FOUND", fmt.Sprintf("vpc %s not found", op.TargetName))
		} else if adapters.NormalizeTenant(existingAny.TenantId) != tenant {
			return failResult(op.OperationId, "preflight", "target_name", "OWNER_CONFLICT", fmt.Sprintf("vpc %s is owned by tenant %s", op.TargetName, existingAny.TenantId))
		}
	}
	var prefix netip.Prefix
	if cidr := strVal(spec["cidr_block"]); cidr != "" {
		parsed, err := netip.ParsePrefix(cidr)
		if err != nil {
			return failResult(op.OperationId, "preflight", "spec.cidr_block", "INVALID_CIDR", err.Error())
		}
		prefix = parsed
	}
	ov.vpcs[vpcKey] = prefix
	ov.clusterVpcs[op.TargetName] = stagedVpcInfo{tenant: tenant, prefix: prefix}
	return passResult(op.OperationId)
}

func (v *Validator) preflightSubnet(
	op *arkv1.TransactionOperation,
	tenant string,
	spec map[string]any,
	ov *stagedOverlay,
) *arkv1.OperationValidationResult {
	if adapters.IsBuiltInSubnetName(op.TargetName) {
		return failResult(op.OperationId, "preflight", "target_name", "RESERVED_NAME", fmt.Sprintf("subnet %s is a built-in cluster network", op.TargetName))
	}
	subKey := tenant + "/" + op.TargetName
	existingAny, existsAny := v.store.GetSubnet("", op.TargetName)
	if existsAny && ov.deletedClusterSubnets[op.TargetName] {
		existsAny = false
		existingAny = nil
	}
	if op.Action == arkv1.OperationAction_OPERATION_ACTION_DELETE {
		if !existsAny {
			return failResult(op.OperationId, "preflight", "target_name", "NOT_FOUND", fmt.Sprintf("subnet %s not found", op.TargetName))
		}
		if adapters.NormalizeTenant(existingAny.TenantId) != tenant {
			return failResult(op.OperationId, "preflight", "target_name", "OWNER_CONFLICT", fmt.Sprintf("subnet %s is owned by tenant %s", op.TargetName, existingAny.TenantId))
		}
		ov.recordDelete(tenant, op.Kind, op.TargetName)
		ov.deletedClusterSubnets[op.TargetName] = true
		delete(ov.clusterSubnets, op.TargetName)
		if existingAny.VlanId > 0 {
			ov.releasedVLANs[existingAny.VlanId] = true
		}
		return passResult(op.OperationId)
	}
	if op.Action == arkv1.OperationAction_OPERATION_ACTION_CREATE {
		if trimmed := strings.TrimSpace(op.TargetName); trimmed != "" && trimmed[0] >= '0' && trimmed[0] <= '9' {
			return failResult(op.OperationId, "preflight", "target_name", "INVALID_NAME", fmt.Sprintf("subnet %s must start with a lowercase letter (Kube-OVN requirement)", op.TargetName))
		}
		if existsAny {
			if adapters.NormalizeTenant(existingAny.TenantId) != tenant {
				return failResult(op.OperationId, "preflight", "target_name", "OWNER_CONFLICT", fmt.Sprintf("subnet %s is already owned by tenant %s", op.TargetName, existingAny.TenantId))
			}
			return failResult(op.OperationId, "preflight", "target_name", "DUPLICATE_NAME", fmt.Sprintf("subnet %s already exists", op.TargetName))
		}
		if staged, stagedExists := ov.clusterSubnets[op.TargetName]; stagedExists {
			if staged.tenant != tenant {
				return failResult(op.OperationId, "preflight", "target_name", "OWNER_CONFLICT", fmt.Sprintf("subnet %s is staged by tenant %s", op.TargetName, staged.tenant))
			}
			return failResult(op.OperationId, "preflight", "target_name", "DUPLICATE_NAME", fmt.Sprintf("subnet %s already exists", op.TargetName))
		}
	} else if op.Action == arkv1.OperationAction_OPERATION_ACTION_UPDATE {
		if trimmed := strings.TrimSpace(op.TargetName); trimmed != "" && trimmed[0] >= '0' && trimmed[0] <= '9' {
			return failResult(op.OperationId, "preflight", "target_name", "INVALID_NAME", fmt.Sprintf("subnet %s must start with a lowercase letter (Kube-OVN requirement)", op.TargetName))
		}
		if staged, stagedExists := ov.clusterSubnets[op.TargetName]; stagedExists {
			if staged.tenant != tenant {
				return failResult(op.OperationId, "preflight", "target_name", "OWNER_CONFLICT", fmt.Sprintf("subnet %s is owned by tenant %s", op.TargetName, staged.tenant))
			}
		} else if !existsAny {
			return failResult(op.OperationId, "preflight", "target_name", "NOT_FOUND", fmt.Sprintf("subnet %s not found", op.TargetName))
		} else if adapters.NormalizeTenant(existingAny.TenantId) != tenant {
			return failResult(op.OperationId, "preflight", "target_name", "OWNER_CONFLICT", fmt.Sprintf("subnet %s is owned by tenant %s", op.TargetName, existingAny.TenantId))
		}
	}

	var prefix netip.Prefix
	vpcID := strings.TrimSpace(strVal(spec["vpc_id"]))
	if ok, code, msg := v.vpcExistsForTenant(tenant, vpcID, ov); !ok {
		return failResult(op.OperationId, "preflight", "spec.vpc_id", code, msg)
	}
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
			if existingAny != nil && sub.Id == existingAny.Id {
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
	ov.clusterSubnets[op.TargetName] = stagedClusterSubnetInfo{tenant: tenant}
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
	tenant := adapters.NormalizeTenant(op.TenantId)
	if vpcID := strings.TrimSpace(strVal(spec["vpc_id"])); vpcID != "" {
		if ok, code, msg := v.vpcExistsForTenant(tenant, vpcID, ov); !ok {
			return failResult(op.OperationId, "preflight", "spec.vpc_id", code, msg)
		}
	}
	if subID := strings.TrimSpace(strVal(spec["subnet_id"])); subID != "" {
		if ok, code, msg := v.subnetExistsForTenant(tenant, subID, ov); !ok {
			return failResult(op.OperationId, "preflight", "spec.subnet_id", code, msg)
		}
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
	normTenant := adapters.NormalizeTenant(tenant)
	if staged, ok := ov.clusterVpcs[vpcID]; ok && staged.tenant == normTenant {
		return staged.prefix, true
	}
	if prefix, ok := ov.vpcs[normTenant+"/"+vpcID]; ok {
		return prefix, true
	}
	if !ov.deletedClusterVpcs[vpcID] {
		for _, e := range ov.gitVpcs[vpcID] {
			if e.valid && e.dirTenant == normTenant && (e.docTenant == "" || e.docTenant == normTenant) && e.prefix.IsValid() {
				return e.prefix, true
			}
		}
	}
	if vpc, ok := v.store.GetVpc("", vpcID); ok && !ov.deletedClusterVpcs[vpcID] &&
		adapters.NormalizeTenant(vpc.TenantId) == normTenant && !ov.isDeleted(normTenant, arkv1.ResourceKind_RESOURCE_KIND_VPC, vpc.Name) &&
		!ov.isStaleStoreNetwork(arkv1.ResourceKind_RESOURCE_KIND_VPC, normTenant, vpcID, vpc.Id, vpc.Name, v.store) {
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
	normTenant := adapters.NormalizeTenant(tenant)
	var prefix netip.Prefix
	var gw string
	if staged, ok := ov.subnets[normTenant+"/"+subnetID]; ok {
		prefix = staged.prefix
		gw = staged.gatewayIP
	} else {
		if ov.deletedClusterSubnets[subnetID] || ov.isDeleted(normTenant, arkv1.ResourceKind_RESOURCE_KIND_SUBNET, subnetID) {
			return fmt.Errorf("subnet %s is deleted in this transaction", subnetID)
		}
		var sub *arkv1.Subnet
		var ok bool
		if v.store != nil {
			sub, ok = v.store.GetSubnet(normTenant, subnetID)
			if !ok && adapters.IsSharedSubnetName(subnetID) {
				sub, ok = v.store.GetSubnet("", subnetID)
			}
		}
		if ok && !ov.isStaleStoreNetwork(arkv1.ResourceKind_RESOURCE_KIND_SUBNET, adapters.NormalizeTenant(sub.TenantId), subnetID, sub.Id, sub.Name, v.store) {
			parsed, err := netip.ParsePrefix(sub.CidrBlock)
			if err != nil {
				return err
			}
			prefix = parsed
			gw = sub.GatewayIp
		} else {
			gitMatched := false
			for _, e := range ov.gitSubnets[subnetID] {
				if e.valid && e.dirTenant == normTenant && (e.docTenant == "" || e.docTenant == normTenant) {
					prefix = e.prefix
					gw = e.gatewayIP
					gitMatched = true
					break
				}
			}
			if !gitMatched {
				return fmt.Errorf("subnet %s not found", subnetID)
			}
		}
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

func (v *Validator) clusterCapacity() (usedMilliCPU int64, usedMem uint64, capMilliCPU int64, capMem uint64) {
	for _, n := range v.store.ListNodes() {
		capMilliCPU += v.store.NodeCPUMilli(n)
		capMem += n.MemoryTotalMib
	}
	for _, w := range v.store.ListWorkloads("", arkv1.WorkloadKind_WORKLOAD_KIND_UNSPECIFIED, "") {
		milli, mem := v.accountedWorkloadUsage(w)
		usedMilliCPU += milli
		usedMem += mem
	}
	return usedMilliCPU, usedMem, capMilliCPU, capMem
}

func (v *Validator) accountedWorkloadUsage(w *arkv1.Workload) (int64, uint64) {
	if w == nil || w.Spec == nil || w.Status == arkv1.WorkloadStatus_WORKLOAD_STATUS_STOPPED || adapters.IsSystemNamespace(w.TenantId) {
		return 0, 0
	}
	return v.store.WorkloadCPUMilli(w), w.Spec.MemoryMib
}

func desiredWorkloadUsage(kind arkv1.ResourceKind, tenant string, spec map[string]any) (int64, uint64, error) {
	norm, err := adapters.NormalizeWorkloadSpec(kind, spec)
	if err != nil {
		return 0, 0, err
	}
	if adapters.IsSystemNamespace(tenant) || norm.Stopped {
		return 0, 0, nil
	}
	return norm.MilliCPU, norm.MemoryMiB, nil
}

func extractNICMaps(raw any) []map[string]any {
	switch typed := raw.(type) {
	case []any:
		out := make([]map[string]any, 0, len(typed))
		for _, item := range typed {
			if m, ok := item.(map[string]any); ok {
				out = append(out, m)
			}
		}
		return out
	case []map[string]any:
		return typed
	default:
		return nil
	}
}

func (v *Validator) vpcExistsForTenant(tenant, vpcID string, ov *stagedOverlay) (bool, string, string) {
	trimmed := strings.TrimSpace(vpcID)
	if trimmed == "" || adapters.IsSharedVpcName(trimmed) {
		return true, "", ""
	}
	normTenant := adapters.NormalizeTenant(tenant)
	if ov != nil {
		if staged, ok := ov.clusterVpcs[trimmed]; ok {
			if staged.tenant != normTenant {
				return false, "OWNER_CONFLICT", fmt.Sprintf("vpc %s is owned by tenant %s", trimmed, staged.tenant)
			}
			return true, "", ""
		}
		if ov.deletedClusterVpcs[trimmed] {
			return false, "VPC_NOT_FOUND", fmt.Sprintf("vpc %s not found", trimmed)
		}
		if entries := ov.gitVpcs[trimmed]; len(entries) > 0 {
			hasValid := false
			for _, e := range entries {
				if e.dirTenant != normTenant {
					return false, "OWNER_CONFLICT", fmt.Sprintf("vpc %s is owned by tenant %s", trimmed, e.dirTenant)
				}
				if e.docTenant != "" && e.docTenant != normTenant {
					return false, "OWNER_CONFLICT", fmt.Sprintf("vpc %s is owned by tenant %s", trimmed, e.docTenant)
				}
				if e.valid {
					hasValid = true
				}
			}
			if hasValid {
				return true, "", ""
			}
			return false, "VPC_NOT_FOUND", fmt.Sprintf("vpc %s not found", trimmed)
		}
	}
	if v.store != nil {
		if existing, ok := v.store.GetVpc("", trimmed); ok {
			obsTenant := adapters.NormalizeTenant(existing.TenantId)
			if ov == nil || !ov.isStaleStoreNetwork(arkv1.ResourceKind_RESOURCE_KIND_VPC, obsTenant, trimmed, existing.Id, existing.Name, v.store) {
				if obsTenant != normTenant {
					return false, "OWNER_CONFLICT", fmt.Sprintf("vpc %s is owned by tenant %s", trimmed, existing.TenantId)
				}
				return true, "", ""
			}
		}
	}
	return false, "VPC_NOT_FOUND", fmt.Sprintf("vpc %s not found", trimmed)
}

func (v *Validator) subnetExistsForTenant(tenant, subnetID string, ov *stagedOverlay) (bool, string, string) {
	trimmed := strings.TrimSpace(subnetID)
	if trimmed == "" || adapters.IsSharedSubnetName(trimmed) {
		return true, "", ""
	}
	normTenant := adapters.NormalizeTenant(tenant)
	if ov != nil {
		if staged, ok := ov.clusterSubnets[trimmed]; ok {
			if staged.tenant != normTenant {
				return false, "OWNER_CONFLICT", fmt.Sprintf("subnet %s is owned by tenant %s", trimmed, staged.tenant)
			}
			if info, okInfo := ov.subnets[normTenant+"/"+trimmed]; okInfo && info.vpcID != "" {
				if okVpc, code, msg := v.vpcExistsForTenant(tenant, info.vpcID, ov); !okVpc {
					if code == "VPC_NOT_FOUND" {
						return false, "SUBNET_PARENT_VPC_NOT_FOUND", fmt.Sprintf("subnet %s references missing parent vpc %s", trimmed, info.vpcID)
					}
					return false, code, msg
				}
			}
			return true, "", ""
		}
		if ov.deletedClusterSubnets[trimmed] {
			return false, "SUBNET_NOT_FOUND", fmt.Sprintf("subnet %s not found", trimmed)
		}
		if entries := ov.gitSubnets[trimmed]; len(entries) > 0 {
			var validEntry *gitSubnetEntry
			for i := range entries {
				e := &entries[i]
				if e.dirTenant != normTenant {
					return false, "OWNER_CONFLICT", fmt.Sprintf("subnet %s is owned by tenant %s", trimmed, e.dirTenant)
				}
				if e.docTenant != "" && e.docTenant != normTenant {
					return false, "OWNER_CONFLICT", fmt.Sprintf("subnet %s is owned by tenant %s", trimmed, e.docTenant)
				}
				if e.valid && validEntry == nil {
					validEntry = e
				}
			}
			if validEntry == nil {
				return false, "SUBNET_NOT_FOUND", fmt.Sprintf("subnet %s not found", trimmed)
			}
			if okVpc, code, msg := v.vpcExistsForTenant(tenant, validEntry.vpcID, ov); !okVpc {
				if code == "VPC_NOT_FOUND" {
					return false, "SUBNET_PARENT_VPC_NOT_FOUND", fmt.Sprintf("subnet %s references missing parent vpc %s", trimmed, validEntry.vpcID)
				}
				return false, code, msg
			}
			return true, "", ""
		}
	}
	if v.store != nil {
		if existing, ok := v.store.GetSubnet("", trimmed); ok {
			obsTenant := adapters.NormalizeTenant(existing.TenantId)
			if ov == nil || !ov.isStaleStoreNetwork(arkv1.ResourceKind_RESOURCE_KIND_SUBNET, obsTenant, trimmed, existing.Id, existing.Name, v.store) {
				if obsTenant != normTenant {
					return false, "OWNER_CONFLICT", fmt.Sprintf("subnet %s is owned by tenant %s", trimmed, existing.TenantId)
				}
				if okVpc, code, msg := v.vpcExistsForTenant(tenant, existing.VpcId, ov); !okVpc {
					if code == "VPC_NOT_FOUND" {
						return false, "SUBNET_PARENT_VPC_NOT_FOUND", fmt.Sprintf("subnet %s references missing parent vpc %s", trimmed, existing.VpcId)
					}
					return false, code, msg
				}
				return true, "", ""
			}
		}
	}
	return false, "SUBNET_NOT_FOUND", fmt.Sprintf("subnet %s not found", trimmed)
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

func minI64(a, b int64) int64 {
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
