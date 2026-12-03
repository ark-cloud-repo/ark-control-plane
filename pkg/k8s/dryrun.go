package k8s

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/ark-cloud-os/ark-control-plane/pkg/auth"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	utilyaml "k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"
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

	var resClient dynamic.ResourceInterface
	if target.namespaced {
		ns := strings.TrimSpace(obj.GetNamespace())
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
	return err
}
