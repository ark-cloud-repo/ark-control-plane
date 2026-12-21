package k8s

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/ark-cloud-os/ark-control-plane/pkg/adapters"
	"github.com/ark-cloud-os/ark-control-plane/pkg/auth"
	"github.com/ark-cloud-os/ark-control-plane/pkg/validator"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	k8stypes "k8s.io/apimachinery/pkg/types"
	utilyaml "k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"
	"k8s.io/utils/ptr"
)

type DynamicClientFactory func(cfg *rest.Config) (dynamic.Interface, error)

type gvrTarget struct {
	gvr        schema.GroupVersionResource
	apiVersion string
	kind       string
	namespaced bool
}

type ServerSideDryRunner struct {
	baseConfig *rest.Config
	newClient  DynamicClientFactory
}

func NewServerSideDryRunner(cfg *rest.Config) *ServerSideDryRunner {
	return NewServerSideDryRunnerWithFactory(cfg, nil)
}

func NewServerSideDryRunnerWithFactory(cfg *rest.Config, factory DynamicClientFactory) *ServerSideDryRunner {
	if factory == nil {
		factory = func(c *rest.Config) (dynamic.Interface, error) {
			return dynamic.NewForConfig(c)
		}
	}
	return &ServerSideDryRunner{
		baseConfig: cfg,
		newClient:  factory,
	}
}

func GVRForKind(kind arkv1.ResourceKind) (schema.GroupVersionResource, bool, bool) {
	t, ok := targetForKind(kind)
	if !ok {
		return schema.GroupVersionResource{}, false, false
	}
	return t.gvr, t.namespaced, true
}

func targetForKind(kind arkv1.ResourceKind) (gvrTarget, bool) {
	switch kind {
	case arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE:
		return gvrTarget{
			gvr:        schema.GroupVersionResource{Group: "kubevirt.io", Version: "v1", Resource: "virtualmachines"},
			apiVersion: "kubevirt.io/v1",
			kind:       "VirtualMachine",
			namespaced: true,
		}, true
	case arkv1.ResourceKind_RESOURCE_KIND_POD:
		return gvrTarget{
			gvr:        schema.GroupVersionResource{Group: "", Version: "v1", Resource: "pods"},
			apiVersion: "v1",
			kind:       "Pod",
			namespaced: true,
		}, true
	case arkv1.ResourceKind_RESOURCE_KIND_VPC:
		return gvrTarget{
			gvr:        schema.GroupVersionResource{Group: "kubeovn.io", Version: "v1", Resource: "vpcs"},
			apiVersion: "kubeovn.io/v1",
			kind:       "Vpc",
			namespaced: false,
		}, true
	case arkv1.ResourceKind_RESOURCE_KIND_SUBNET:
		return gvrTarget{
			gvr:        schema.GroupVersionResource{Group: "kubeovn.io", Version: "v1", Resource: "subnets"},
			apiVersion: "kubeovn.io/v1",
			kind:       "Subnet",
			namespaced: false,
		}, true
	case arkv1.ResourceKind_RESOURCE_KIND_FLOATING_IP:
		return gvrTarget{
			gvr:        schema.GroupVersionResource{Group: "kubeovn.io", Version: "v1", Resource: "ips"},
			apiVersion: "kubeovn.io/v1",
			kind:       "IP",
			namespaced: false,
		}, true
	case arkv1.ResourceKind_RESOURCE_KIND_VOLUME:
		return gvrTarget{
			gvr:        schema.GroupVersionResource{Group: "", Version: "v1", Resource: "persistentvolumeclaims"},
			apiVersion: "v1",
			kind:       "PersistentVolumeClaim",
			namespaced: true,
		}, true
	case arkv1.ResourceKind_RESOURCE_KIND_NODE_ROLES:
		return gvrTarget{
			gvr:        schema.GroupVersionResource{Group: "", Version: "v1", Resource: "nodes"},
			apiVersion: "v1",
			kind:       "Node",
			namespaced: false,
		}, true
	default:
		return gvrTarget{}, false
	}
}

func (r *ServerSideDryRunner) impersonatedClient(ctx context.Context) (dynamic.Interface, error) {
	if r.baseConfig == nil {
		return nil, fmt.Errorf("kubernetes rest config is required")
	}
	id := auth.FromContext(ctx)
	cfgCopy := rest.CopyConfig(r.baseConfig)
	cfgCopy.Impersonate = rest.ImpersonationConfig{
		UserName: id.Actor,
		Groups:   append([]string(nil), id.Groups...),
	}
	dynClient, err := r.newClient(cfgCopy)
	if err != nil {
		return nil, fmt.Errorf("create dynamic client: %w", err)
	}
	return dynClient, nil
}

func (r *ServerSideDryRunner) ValidateTenantNamespace(ctx context.Context, tenant string, manifest []byte) (bool, error) {
	ns := adapters.NormalizeTenant(tenant)
	if adapters.IsAutoManagedNamespaceExcluded(ns) {
		return false, nil
	}
	dynClient, err := r.impersonatedClient(ctx)
	if err != nil {
		return false, err
	}
	opts := metav1.PatchOptions{
		FieldManager: "ark-control-plane",
		Force:        ptr.To(true),
		DryRun:       []string{metav1.DryRunAll},
	}
	existing, getErr := dynClient.Resource(gvrNamespace).Get(ctx, ns, metav1.GetOptions{})
	if getErr == nil {
		labels := existing.GetLabels()
		if labels["app.kubernetes.io/managed-by"] != "ark-control-plane" || labels["ark.cloud/tenant"] != ns {
			return false, nil
		}
		nsJSON, convErr := utilyaml.ToJSON(manifest)
		if convErr != nil {
			return false, fmt.Errorf("convert namespace dry-run manifest: %w", convErr)
		}
		if _, patchErr := dynClient.Resource(gvrNamespace).Patch(ctx, ns, k8stypes.ApplyPatchType, nsJSON, opts); patchErr != nil {
			return false, patchErr
		}
		return true, nil
	}
	if !apierrors.IsNotFound(getErr) {
		return false, getErr
	}
	nsJSON, convErr := utilyaml.ToJSON(manifest)
	if convErr != nil {
		return false, fmt.Errorf("convert namespace dry-run manifest: %w", convErr)
	}
	if _, patchErr := dynClient.Resource(gvrNamespace).Patch(ctx, ns, k8stypes.ApplyPatchType, nsJSON, opts); patchErr != nil {
		return false, patchErr
	}
	return true, nil
}

func (r *ServerSideDryRunner) DryRun(ctx context.Context, kind arkv1.ResourceKind, manifest []byte) error {
	if kind == arkv1.ResourceKind_RESOURCE_KIND_PLUGIN {
		return nil
	}
	target, ok := targetForKind(kind)
	if !ok {
		return fmt.Errorf("unsupported resource kind for dry-run: %v", kind)
	}

	var rawMap map[string]any
	dec := utilyaml.NewYAMLOrJSONDecoder(bytes.NewReader(manifest), 4096)
	if err := dec.Decode(&rawMap); err != nil {
		return fmt.Errorf("decode manifest: %w", err)
	}
	obj := &unstructured.Unstructured{Object: rawMap}
	name := strings.TrimSpace(obj.GetName())
	if name == "" {
		return fmt.Errorf("manifest metadata.name is required")
	}

	obj.SetAPIVersion(target.apiVersion)
	obj.SetKind(target.kind)
	if !target.namespaced {
		if meta, ok := obj.Object["metadata"].(map[string]any); ok {
			delete(meta, "namespace")
		}
	}

	payload, err := json.Marshal(obj.Object)
	if err != nil {
		return fmt.Errorf("marshal dry-run payload: %w", err)
	}

	dynClient, err := r.impersonatedClient(ctx)
	if err != nil {
		return err
	}

	var ns string
	var resClient dynamic.ResourceInterface
	if target.namespaced {
		ns = strings.TrimSpace(obj.GetNamespace())
		if ns == "" {
			ns = "default"
		}
		resClient = dynClient.Resource(target.gvr).Namespace(ns)
	} else {
		resClient = dynClient.Resource(target.gvr)
	}

	opts := metav1.PatchOptions{
		FieldManager: "ark-control-plane",
		Force:        ptr.To(true),
		DryRun:       []string{metav1.DryRunAll},
	}
	_, err = resClient.Patch(ctx, name, k8stypes.ApplyPatchType, payload, opts)
	if err != nil && target.namespaced && !adapters.IsAutoManagedNamespaceExcluded(ns) && isMissingNamespaceError(err, ns) {
		nsManifest, nsBuildErr := adapters.BuildNamespaceYAML(ns)
		if nsBuildErr != nil {
			return nsBuildErr
		}
		nsJSON, nsConvErr := utilyaml.ToJSON(nsManifest)
		if nsConvErr != nil {
			return fmt.Errorf("convert namespace dry-run manifest: %w", nsConvErr)
		}
		if _, nsErr := dynClient.Resource(gvrNamespace).Patch(ctx, ns, k8stypes.ApplyPatchType, nsJSON, opts); nsErr != nil {
			return nsErr
		}
		copyObj := obj.DeepCopy()
		copyObj.SetNamespace("default")
		fallbackPayload, mErr := json.Marshal(copyObj.Object)
		if mErr != nil {
			return fmt.Errorf("marshal fallback dry-run payload: %w", mErr)
		}
		_, err = dynClient.Resource(target.gvr).Namespace("default").Patch(ctx, name, k8stypes.ApplyPatchType, fallbackPayload, opts)
		return err
	}
	if err != nil && kind == arkv1.ResourceKind_RESOURCE_KIND_SUBNET {
		vpcName, _, _ := unstructured.NestedString(obj.Object, "spec", "vpc")
		subnetTenant := adapters.NormalizeTenant(obj.GetAnnotations()["ark.cloud/tenant"])
		stagedOwner, stagedOK := validator.StagedVPCsFromContext(ctx)[vpcName]
		if vpcName != "" && !adapters.IsBuiltInVpcName(vpcName) && stagedOK && stagedOwner != "" &&
			adapters.NormalizeTenant(stagedOwner) == subnetTenant && isMissingSubnetVPCError(err, vpcName) {
			copyObj := obj.DeepCopy()
			if setErr := unstructured.SetNestedField(copyObj.Object, "ovn-cluster", "spec", "vpc"); setErr == nil {
				if fallbackPayload, mErr := json.Marshal(copyObj.Object); mErr == nil {
					_, err = resClient.Patch(ctx, name, k8stypes.ApplyPatchType, fallbackPayload, opts)
				}
			}
		}
	}
	return err
}

func isMissingNamespaceError(err error, ns string) bool {
	if err == nil || ns == "" || !apierrors.IsNotFound(err) {
		return false
	}
	if strings.Contains(err.Error(), fmt.Sprintf("namespaces %q not found", ns)) {
		return true
	}
	var statusErr *apierrors.StatusError
	if errors.As(err, &statusErr) && statusErr.ErrStatus.Details != nil {
		d := statusErr.ErrStatus.Details
		if (d.Kind == "namespaces" || d.Kind == "Namespace") && d.Name == ns {
			return true
		}
	}
	return false
}

var (
	reQuotedVPCNotFoundName   = regexp.MustCompile("(?i)\\bvpcs?(?:\\.kubeovn\\.io)?(?:[\\s/]+|:\\s*)[\"']([^\"'\\s]+)[\"']\\s+(?:(?:is|was)\\s+)?(?:not\\s+found|does\\s+not\\s+exist|not\\s+exist)\\b")
	reUnquotedVPCNotFoundName = regexp.MustCompile("(?i)\\bvpcs?(?:\\.kubeovn\\.io)?(?:[\\s/]+|:\\s*)([a-z0-9](?:[a-z0-9._-]*[a-z0-9])?)\\s+(?:(?:is|was)\\s+)?(?:not\\s+found|does\\s+not\\s+exist|not\\s+exist)\\b")
)

func WithStagedVPCs(ctx context.Context, vpcs map[string]string) context.Context {
	return validator.WithStagedVPCs(ctx, vpcs)
}

func StagedVPCsFromContext(ctx context.Context) map[string]string {
	return validator.StagedVPCsFromContext(ctx)
}

func hasMissingSubnetVPCPhrase(low string) bool {
	return strings.Contains(low, "not found") || strings.Contains(low, "does not exist") || strings.Contains(low, "not exist")
}

func isMissingSubnetVPCError(err error, vpcName string) bool {
	trimmedVPC := strings.TrimSpace(vpcName)
	if err == nil || trimmedVPC == "" {
		return false
	}
	if apierrors.IsForbidden(err) || apierrors.IsUnauthorized(err) ||
		apierrors.IsTimeout(err) || apierrors.IsServerTimeout(err) ||
		apierrors.IsServiceUnavailable(err) || apierrors.IsTooManyRequests(err) {
		return false
	}
	msg := err.Error()
	low := strings.ToLower(msg)
	var statusErr *apierrors.StatusError
	if errors.As(err, &statusErr) && statusErr.ErrStatus.Details != nil {
		d := statusErr.ErrStatus.Details
		kindLow := strings.ToLower(strings.TrimSpace(d.Kind))
		if kindLow == "vpc" || kindLow == "vpcs" {
			if d.Group != "" && !strings.EqualFold(d.Group, "kubeovn.io") {
				return false
			}
			return d.Name == trimmedVPC && (apierrors.IsNotFound(err) || hasMissingSubnetVPCPhrase(low))
		}
		if apierrors.IsNotFound(err) && kindLow != "" {
			return false
		}
	}
	if !hasMissingSubnetVPCPhrase(low) {
		return false
	}
	var names []string
	for _, m := range reQuotedVPCNotFoundName.FindAllStringSubmatch(msg, -1) {
		if len(m) >= 2 && strings.TrimSpace(m[1]) != "" {
			names = append(names, strings.TrimSpace(m[1]))
		}
	}
	for _, m := range reUnquotedVPCNotFoundName.FindAllStringSubmatch(msg, -1) {
		if len(m) >= 2 && strings.TrimSpace(m[1]) != "" {
			names = append(names, strings.TrimSpace(m[1]))
		}
	}
	if len(names) == 0 {
		return false
	}
	for _, n := range names {
		if n != trimmedVPC {
			return false
		}
	}
	return true
}
