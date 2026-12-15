package k8s

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/ark-cloud-os/ark-control-plane/pkg/adapters"
	"github.com/ark-cloud-os/ark-control-plane/pkg/auth"
	"github.com/ark-cloud-os/ark-control-plane/pkg/validator"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	utilyaml "k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"
)

type DynamicClientFactory func(cfg *rest.Config) (dynamic.Interface, error)

var gvrNamespace = schema.GroupVersionResource{Group: "", Version: "v1", Resource: "namespaces"}

func WithStagedVPCs(ctx context.Context, vpcs map[string]bool) context.Context {
	return validator.WithStagedVPCs(ctx, vpcs)
}

func StagedVPCsFromContext(ctx context.Context) map[string]bool {
	return validator.StagedVPCsFromContext(ctx)
}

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

func (r *ServerSideDryRunner) DryRun(ctx context.Context, kind arkv1.ResourceKind, manifest []byte) error {
	if kind == arkv1.ResourceKind_RESOURCE_KIND_PLUGIN {
		return nil
	}
	target, ok := targetForKind(kind)
	if !ok {
		return fmt.Errorf("unsupported resource kind for dry-run: %v", kind)
	}
	if r.baseConfig == nil {
		return fmt.Errorf("kubernetes rest config is required")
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

	id := auth.FromContext(ctx)
	cfgCopy := rest.CopyConfig(r.baseConfig)
	cfgCopy.Impersonate = rest.ImpersonationConfig{
		UserName: id.Actor,
		Groups:   append([]string(nil), id.Groups...),
	}

	dynClient, err := r.newClient(cfgCopy)
	if err != nil {
		return fmt.Errorf("create dynamic client: %w", err)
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
		DryRun:       []string{metav1.DryRunAll},
	}
	_, err = resClient.Patch(ctx, name, types.ApplyPatchType, payload, opts)
	if err != nil && target.namespaced && ns != "default" && isMissingNamespaceError(err, ns) {
		nsManifest, nsBuildErr := adapters.BuildNamespaceYAML(ns)
		if nsBuildErr != nil {
			return nsBuildErr
		}
		nsJSON, nsConvErr := utilyaml.ToJSON(nsManifest)
		if nsConvErr != nil {
			return fmt.Errorf("convert namespace dry-run manifest: %w", nsConvErr)
		}
		if _, nsErr := dynClient.Resource(gvrNamespace).Patch(ctx, ns, types.ApplyPatchType, nsJSON, opts); nsErr != nil {
			return nsErr
		}
		copyObj := obj.DeepCopy()
		copyObj.SetNamespace("default")
		fallbackPayload, mErr := json.Marshal(copyObj.Object)
		if mErr != nil {
			return fmt.Errorf("marshal fallback dry-run payload: %w", mErr)
		}
		_, err = dynClient.Resource(target.gvr).Namespace("default").Patch(ctx, name, types.ApplyPatchType, fallbackPayload, opts)
		return err
	}
	if err != nil && kind == arkv1.ResourceKind_RESOURCE_KIND_SUBNET {
		vpcName, _, _ := unstructured.NestedString(obj.Object, "spec", "vpc")
		if vpcName != "" && vpcName != "ovn-cluster" && validator.StagedVPCsFromContext(ctx)[vpcName] && isMissingSubnetVPCError(err) {
			copyObj := obj.DeepCopy()
			if setErr := unstructured.SetNestedField(copyObj.Object, "ovn-cluster", "spec", "vpc"); setErr == nil {
				if fallbackPayload, mErr := json.Marshal(copyObj.Object); mErr == nil {
					_, err = resClient.Patch(ctx, name, types.ApplyPatchType, fallbackPayload, opts)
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

func isMissingSubnetVPCError(err error) bool {
	if err == nil {
		return false
	}
	low := strings.ToLower(err.Error())
	return strings.Contains(low, "vpc") && (strings.Contains(low, "not found") || strings.Contains(low, "not exist") || strings.Contains(low, "failed to get vpc"))
}
