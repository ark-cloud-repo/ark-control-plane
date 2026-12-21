package k8s

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ark-cloud-os/ark-control-plane/pkg/adapters"
	"github.com/ark-cloud-os/ark-control-plane/pkg/auth"
	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	"github.com/ark-cloud-os/ark-control-plane/pkg/consoleproxy"
	"github.com/ark-cloud-os/ark-control-plane/pkg/gitengine"
	"github.com/ark-cloud-os/ark-control-plane/pkg/validator"
	"github.com/ark-cloud-os/ark-control-plane/pkg/watchdog"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/gorilla/websocket"
	yaml "gopkg.in/yaml.v3"
	coordinationv1 "k8s.io/api/coordination/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/watch"
	fakediscovery "k8s.io/client-go/discovery/fake"
	"k8s.io/client-go/dynamic"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	k8sfake "k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"
	k8stesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"
)

func TestLoadConfig(t *testing.T) {
	if _, err := LoadConfig(filepath.Join(t.TempDir(), "missing-kubeconfig")); err == nil {
		t.Fatalf("expected error for missing kubeconfig file")
	}
}

func TestServerSideDryRunnerHTTPAndFake(t *testing.T) {
	type capturedReq struct {
		method string
		path   string
		dryRun string
		fm     string
		force  string
		user   string
		groups []string
	}
	var mu sync.Mutex
	var captured []capturedReq

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		captured = append(captured, capturedReq{
			method: r.Method,
			path:   r.URL.Path,
			dryRun: r.URL.Query().Get("dryRun"),
			fm:     r.URL.Query().Get("fieldManager"),
			force:  r.URL.Query().Get("force"),
			user:   r.Header.Get("Impersonate-User"),
			groups: r.Header.Values("Impersonate-Group"),
		})
		mu.Unlock()
		if strings.Contains(r.URL.Path, "reject-me") {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnprocessableEntity)
			_, _ = w.Write([]byte(`{"kind":"Status","apiVersion":"v1","status":"Failure","message":"invalid spec","code":422}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"apiVersion":"v1","kind":"List","metadata":{"name":"ok"}}`))
	}))
	defer ts.Close()

	runner := NewServerSideDryRunner(&rest.Config{Host: ts.URL})
	ctx := auth.WithIdentity(context.Background(), auth.Identity{
		Actor:         "alice@ark.io",
		Groups:        []string{"ark:tenant-admin", "ark:ops"},
		Authenticated: true,
	})

	cases := []struct {
		kind     arkv1.ResourceKind
		name     string
		spec     map[string]any
		wantPath string
	}{
		{arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "vm-1", map[string]any{"vcpu": 2, "memory_mib": 1024}, "/apis/kubevirt.io/v1/namespaces/prod-core/virtualmachines/vm-1"},
		{arkv1.ResourceKind_RESOURCE_KIND_POD, "pod-1", map[string]any{"vcpu": 1, "memory_mib": 512}, "/api/v1/namespaces/prod-core/pods/pod-1"},
		{arkv1.ResourceKind_RESOURCE_KIND_VPC, "vpc-1", map[string]any{"cidr_block": "10.30.0.0/16"}, "/apis/kubeovn.io/v1/vpcs/vpc-1"},
		{arkv1.ResourceKind_RESOURCE_KIND_SUBNET, "sub-1", map[string]any{"vpc_id": "vpc-1", "cidr_block": "10.30.1.0/24"}, "/apis/kubeovn.io/v1/subnets/sub-1"},
		{arkv1.ResourceKind_RESOURCE_KIND_FLOATING_IP, "fip-1", map[string]any{"floating_ip": "203.0.113.5"}, "/apis/kubeovn.io/v1/ips/fip-1"},
		{arkv1.ResourceKind_RESOURCE_KIND_VOLUME, "vol-1", map[string]any{"size_gib": 20}, "/api/v1/namespaces/prod-core/persistentvolumeclaims/vol-1"},
		{arkv1.ResourceKind_RESOURCE_KIND_NODE_ROLES, "node-1", map[string]any{"roles": []string{"COMPUTE"}}, "/api/v1/nodes/node-1"},
	}

	for _, tc := range cases {
		manifest, err := adapters.BuildManifest(tc.kind, "prod-core", tc.name, tc.spec)
		if err != nil {
			t.Fatalf("BuildManifest(%v): %v", tc.kind, err)
		}
		if err := runner.DryRun(ctx, tc.kind, manifest); err != nil {
			t.Fatalf("DryRun(%v): %v", tc.kind, err)
		}
	}

	mu.Lock()
	if len(captured) != len(cases) {
		t.Fatalf("expected %d requests, got %d", len(cases), len(captured))
	}
	for i, tc := range cases {
		req := captured[i]
		if req.method != http.MethodPatch {
			t.Errorf("case %d: expected PATCH, got %s", i, req.method)
		}
		if req.path != tc.wantPath {
			t.Errorf("case %d: expected path %s, got %s", i, tc.wantPath, req.path)
		}
		if req.dryRun != "All" || req.fm != "ark-control-plane" || req.force != "true" {
			t.Errorf("case %d: unexpected query dryRun=%q fieldManager=%q force=%q", i, req.dryRun, req.fm, req.force)
		}
		if req.user != "alice@ark.io" || len(req.groups) != 2 {
			t.Errorf("case %d: unexpected impersonation user=%q groups=%v", i, req.user, req.groups)
		}
	}
	mu.Unlock()

	rejectManifest, _ := adapters.BuildManifest(arkv1.ResourceKind_RESOURCE_KIND_POD, "prod-core", "reject-me", map[string]any{"vcpu": 1})
	if err := runner.DryRun(ctx, arkv1.ResourceKind_RESOURCE_KIND_POD, rejectManifest); err == nil {
		t.Fatalf("expected error when apiserver rejects dry-run")
	}

	var fakeImpersonate rest.ImpersonationConfig
	var fakePatchAction k8stesting.PatchAction
	scheme := runtime.NewScheme()
	fakeDyn := dynamicfake.NewSimpleDynamicClient(scheme)
	fakeDyn.PrependReactor("patch", "virtualmachines", func(action k8stesting.Action) (bool, runtime.Object, error) {
		fakePatchAction = action.(k8stesting.PatchAction)
		return true, &unstructured.Unstructured{}, nil
	})

	fakeRunner := NewServerSideDryRunnerWithFactory(&rest.Config{Host: "https://fake.local"}, func(cfg *rest.Config) (dynamic.Interface, error) {
		fakeImpersonate = cfg.Impersonate
		return fakeDyn, nil
	})
	vmManifest, _ := adapters.BuildManifest(arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "prod-core", "vm-fake", map[string]any{"vcpu": 2, "memory_mib": 2048})
	if err := fakeRunner.DryRun(ctx, arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, vmManifest); err != nil {
		t.Fatalf("fake DryRun: %v", err)
	}
	if fakeImpersonate.UserName != "alice@ark.io" || len(fakeImpersonate.Groups) != 2 {
		t.Fatalf("unexpected fake impersonate config: %+v", fakeImpersonate)
	}
	if fakePatchAction == nil || fakePatchAction.GetName() != "vm-fake" || fakePatchAction.GetNamespace() != "prod-core" {
		t.Fatalf("unexpected fake patch action: %+v", fakePatchAction)
	}
}

func TestReconcilePluginRuntimeReplaysSecretsPodsAndHelmReleases(t *testing.T) {
	scheme := runtime.NewScheme()
	gvrToListKind := map[schema.GroupVersionResource]string{
		gvrVM:                "VirtualMachineList",
		gvrVMI:               "VirtualMachineInstanceList",
		gvrPod:               "PodList",
		gvrVpc:               "VpcList",
		gvrSubnet:            "SubnetList",
		gvrPVC:               "PersistentVolumeClaimList",
		gvrNode:              "NodeList",
		gvrStorageClass:      "StorageClassList",
		gvrFluxKustomization: "KustomizationList",
		gvrNamespace:         "NamespaceList",
		gvrConfigMap:         "ConfigMapList",
		gvrDataVolume:        "DataVolumeList",
		gvrDataSource:        "DataSourceList",
		gvrHelmRelease:       "HelmReleaseList",
		gvrSecret:            "SecretList",
	}
	dynClient := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(scheme, gvrToListKind)
	fakeDisc := &fakediscovery.FakeDiscovery{Fake: &k8stesting.Fake{}}
	fakeDisc.Resources = []*metav1.APIResourceList{
		{GroupVersion: "v1", APIResources: []metav1.APIResource{{Name: "configmaps"}, {Name: "secrets"}}},
		{GroupVersion: "helm.toolkit.fluxcd.io/v2", APIResources: []metav1.APIResource{{Name: "helmreleases"}}},
	}

	ctx := context.Background()
	_, _ = dynClient.Resource(gvrSecret).Namespace("ark-plugins").Create(ctx, &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "v1",
			"kind":       "Secret",
			"metadata": map[string]any{
				"name":        "ark-plugin-ai-jev-mcp-secrets",
				"namespace":   "ark-plugins",
				"labels":      map[string]any{"ark.cloud/plugin-id": "ai-jev-mcp"},
				"annotations": map[string]any{"ark.cloud/secret-revision": "rev-9"},
			},
			"data": map[string]any{"GEMINI_API_KEY": "a2V5"},
		},
	}, metav1.CreateOptions{})
	_, _ = dynClient.Resource(gvrPod).Namespace("ark-plugins").Create(ctx, &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "v1",
			"kind":       "Pod",
			"metadata": map[string]any{
				"name":      "ai-jev-mcp-0",
				"namespace": "ark-plugins",
				"labels":    map[string]any{"ark.cloud/plugin-id": "ai-jev-mcp"},
			},
			"status": map[string]any{
				"phase":      "Running",
				"conditions": []any{map[string]any{"type": "Ready", "status": "True"}},
			},
		},
	}, metav1.CreateOptions{})
	_, _ = dynClient.Resource(gvrPod).Namespace("ark-plugins").Create(ctx, &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "v1",
			"kind":       "Pod",
			"metadata": map[string]any{
				"name":              "ai-jev-mcp-terminating",
				"namespace":         "ark-plugins",
				"deletionTimestamp": "2026-12-20T00:00:00Z",
				"labels":            map[string]any{"ark.cloud/plugin-id": "ai-jev-mcp"},
			},
			"status": map[string]any{
				"phase":      "Running",
				"conditions": []any{map[string]any{"type": "Ready", "status": "True"}},
			},
		},
	}, metav1.CreateOptions{})
	_, _ = dynClient.Resource(gvrHelmRelease).Namespace("ark-plugins").Create(ctx, &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "helm.toolkit.fluxcd.io/v2",
			"kind":       "HelmRelease",
			"metadata": map[string]any{
				"name":       "ai-jev-mcp",
				"namespace":  "ark-plugins",
				"generation": int64(3),
				"labels":     map[string]any{"ark.cloud/plugin-id": "ai-jev-mcp"},
			},
			"status": map[string]any{
				"observedGeneration": int64(3),
				"conditions":         []any{map[string]any{"type": "Ready", "status": "True", "observedGeneration": int64(3)}},
			},
		},
	}, metav1.CreateOptions{})
	_, _ = dynClient.Resource(gvrHelmRelease).Namespace("csi-nfs").Create(ctx, &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "helm.toolkit.fluxcd.io/v2",
			"kind":       "HelmRelease",
			"metadata":   map[string]any{"name": "csi-driver-nfs", "namespace": "csi-nfs"},
		},
	}, metav1.CreateOptions{})

	syncer := NewClusterSyncerWithDiscovery(dynClient, fakeDisc, cache.NewStore(true), metav1.NamespaceAll)
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	if err := syncer.Start(runCtx); err != nil {
		t.Fatalf("syncer Start: %v", err)
	}

	pObs := &spyPluginObserver{}
	syncer.SetPluginRuntimeObserver(pObs)
	syncer.ReconcilePluginRuntime()

	if pObs.helmID != "ai-jev-mcp" || pObs.helmState != "Ready" || !pObs.helmReady {
		t.Fatalf("expected ai-jev-mcp HelmRelease replayed, got %+v", pObs)
	}
	if pObs.podID != "ai-jev-mcp" || pObs.podReady != 1 || pObs.podDes != 1 {
		t.Fatalf("expected 1/1 non-terminating plugin pod, got %+v", pObs)
	}
	if strings.Join(pObs.secKeys, ",") != "GEMINI_API_KEY" || pObs.secNonce != "rev-9" {
		t.Fatalf("expected secret keys replayed, got %+v", pObs)
	}
}

func TestOnSubnetUpsertIgnoresTerminatingSubnet(t *testing.T) {
	store := cache.NewStore(true)
	syncer := NewClusterSyncer(nil, store, "")
	syncer.onSubnetUpsert(&unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "kubeovn.io/v1",
			"kind":       "Subnet",
			"metadata": map[string]any{
				"name":              "sub-deleting",
				"deletionTimestamp": "2026-12-20T00:00:00Z",
				"annotations":       map[string]any{"ark.cloud/tenant": "prod-core"},
			},
			"spec": map[string]any{"vpc": "ovn-cluster", "cidrBlock": "10.20.99.0/24"},
		},
	})
	if _, exists := store.GetSubnet("prod-core", "sub-deleting"); exists {
		t.Fatal("expected terminating subnet to be ignored by onSubnetUpsert")
	}
}

func TestK8sLeaseAcquireReleaseAndExpiredTakeover(t *testing.T) {
	client := k8sfake.NewSimpleClientset()
	leaseA := NewK8sLease(client, "ark-system", "ark-lock", "holder-a", 10*time.Second)
	leaseA.retryInterval = 10 * time.Millisecond
	leaseB := NewK8sLease(client, "ark-system", "ark-lock", "holder-b", 10*time.Second)
	leaseB.retryInterval = 10 * time.Millisecond

	ctx := context.Background()
	if err := leaseA.Acquire(ctx); err != nil {
		t.Fatalf("leaseA Acquire: %v", err)
	}

	shortCtx, cancel := context.WithTimeout(ctx, 40*time.Millisecond)
	defer cancel()
	if err := leaseB.Acquire(shortCtx); err == nil {
		t.Fatalf("expected leaseB Acquire to block while leaseA holds active lease")
	}

	if err := leaseA.Release(ctx); err != nil {
		t.Fatalf("leaseA Release: %v", err)
	}
	if err := leaseB.Acquire(ctx); err != nil {
		t.Fatalf("leaseB Acquire after release: %v", err)
	}
	if err := leaseB.Release(ctx); err != nil {
		t.Fatalf("leaseB Release: %v", err)
	}

	expiredTime := metav1.NewMicroTime(time.Now().UTC().Add(-30 * time.Second))
	existing, err := client.CoordinationV1().Leases("ark-system").Get(ctx, "ark-lock", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get lease: %v", err)
	}
	existing.Spec = coordinationv1.LeaseSpec{
		HolderIdentity:       ptr.To("crashed-pod"),
		LeaseDurationSeconds: ptr.To(int32(5)),
		AcquireTime:          &expiredTime,
		RenewTime:            &expiredTime,
	}
	if _, err := client.CoordinationV1().Leases("ark-system").Update(ctx, existing, metav1.UpdateOptions{}); err != nil {
		t.Fatalf("seed expired lease: %v", err)
	}

	if err := leaseA.Acquire(ctx); err != nil {
		t.Fatalf("expected leaseA to take over expired lease: %v", err)
	}
	got, _ := client.CoordinationV1().Leases("ark-system").Get(ctx, "ark-lock", metav1.GetOptions{})
	if got.Spec.HolderIdentity == nil || *got.Spec.HolderIdentity != "holder-a" {
		t.Fatalf("expected holder-a after takeover, got %+v", got.Spec.HolderIdentity)
	}
}

func TestClusterSyncerAndSingleNodeToggle(t *testing.T) {
	scheme := runtime.NewScheme()
	gvrToListKind := map[schema.GroupVersionResource]string{
		gvrVM:                "VirtualMachineList",
		gvrVMI:               "VirtualMachineInstanceList",
		gvrPod:               "PodList",
		gvrVpc:               "VpcList",
		gvrSubnet:            "SubnetList",
		gvrPVC:               "PersistentVolumeClaimList",
		gvrNode:              "NodeList",
		gvrStorageClass:      "StorageClassList",
		gvrFluxKustomization: "KustomizationList",
		gvrNamespace:         "NamespaceList",
	}
	dynClient := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(scheme, gvrToListKind)
	store := cache.NewStore(true)
	syncer := NewClusterSyncer(dynClient, store, metav1.NamespaceAll)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := syncer.Start(ctx); err != nil {
		t.Fatalf("syncer Start: %v", err)
	}

	node1 := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "v1",
		"kind":       "Node",
		"metadata":   map[string]any{"name": "node-01", "labels": map[string]any{"node-role.kubernetes.io/control-plane": ""}},
		"status": map[string]any{
			"addresses":  []any{map[string]any{"type": "InternalIP", "address": "10.0.0.11"}},
			"conditions": []any{map[string]any{"type": "Ready", "status": "True"}},
			"capacity":   map[string]any{"cpu": "16", "memory": "32Gi"},
			"nodeInfo":   map[string]any{"kubeletVersion": "v1.32.3", "osImage": "Talos (v1.9.2)"},
		},
	}}
	if _, err := dynClient.Resource(gvrNode).Create(ctx, node1, metav1.CreateOptions{}); err != nil {
		t.Fatalf("create node-01: %v", err)
	}

	waitUntil(t, func() bool {
		_, ok := store.GetNode("node-01")
		return ok && store.SingleNodeCluster()
	})

	node2 := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "v1",
		"kind":       "Node",
		"metadata":   map[string]any{"name": "node-02"},
		"status": map[string]any{
			"addresses":  []any{map[string]any{"type": "InternalIP", "address": "10.0.0.12"}},
			"conditions": []any{map[string]any{"type": "Ready", "status": "True"}},
			"capacity":   map[string]any{"cpu": "8", "memory": "16Gi"},
		},
	}}
	if _, err := dynClient.Resource(gvrNode).Create(ctx, node2, metav1.CreateOptions{}); err != nil {
		t.Fatalf("create node-02: %v", err)
	}

	waitUntil(t, func() bool {
		return len(store.ListNodes()) == 2 && !store.SingleNodeCluster()
	})

	if err := dynClient.Resource(gvrNode).Delete(ctx, "node-02", metav1.DeleteOptions{}); err != nil {
		t.Fatalf("delete node-02: %v", err)
	}
	waitUntil(t, func() bool {
		return len(store.ListNodes()) == 1 && store.SingleNodeCluster()
	})

	vpc := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "kubeovn.io/v1",
		"kind":       "Vpc",
		"metadata":   map[string]any{"name": "tenant-vpc", "annotations": map[string]any{"ark.cloud/tenant": "prod-core"}},
		"spec":       map[string]any{"cidr_block": "10.40.0.0/16"},
	}}
	_, _ = dynClient.Resource(gvrVpc).Create(ctx, vpc, metav1.CreateOptions{})

	subnet := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "kubeovn.io/v1",
		"kind":       "Subnet",
		"metadata":   map[string]any{"name": "tenant-sub", "annotations": map[string]any{"ark.cloud/tenant": "prod-core"}},
		"spec":       map[string]any{"vpc_id": "tenant-vpc", "cidr_block": "10.40.1.0/24", "gateway_ip": "10.40.1.1"},
	}}
	_, _ = dynClient.Resource(gvrSubnet).Create(ctx, subnet, metav1.CreateOptions{})

	pvc := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "v1",
		"kind":       "PersistentVolumeClaim",
		"metadata":   map[string]any{"name": "boot-vol", "namespace": "prod-core"},
		"spec": map[string]any{
			"storageClassName": "ceph-nvme-block",
			"accessModes":      []any{"ReadWriteMany"},
			"resources":        map[string]any{"requests": map[string]any{"storage": "50Gi"}},
		},
		"status": map[string]any{"phase": "Bound"},
	}}
	_, _ = dynClient.Resource(gvrPVC).Namespace("prod-core").Create(ctx, pvc, metav1.CreateOptions{})

	vm := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "kubevirt.io/v1",
		"kind":       "VirtualMachine",
		"metadata":   map[string]any{"name": "vm-sync", "namespace": "prod-core"},
		"spec":       map[string]any{"vcpu": int64(4), "memory_mib": int64(4096)},
		"status":     map[string]any{"printableStatus": "Running", "nodeName": "node-01"},
	}}
	_, _ = dynClient.Resource(gvrVM).Namespace("prod-core").Create(ctx, vm, metav1.CreateOptions{})

	pod := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata":   map[string]any{"name": "pod-sync", "namespace": "prod-core"},
		"spec": map[string]any{
			"nodeName":   "node-01",
			"containers": []any{map[string]any{"name": "app", "image": "nginx:1.27"}},
		},
		"status": map[string]any{"phase": "Running"},
	}}
	_, _ = dynClient.Resource(gvrPod).Namespace("prod-core").Create(ctx, pod, metav1.CreateOptions{})

	virtLauncher := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata":   map[string]any{"name": "virt-launcher-vm-sync", "namespace": "prod-core", "labels": map[string]any{"kubevirt.io": "virt-launcher"}},
		"status":     map[string]any{"phase": "Running"},
	}}
	_, _ = dynClient.Resource(gvrPod).Namespace("prod-core").Create(ctx, virtLauncher, metav1.CreateOptions{})

	waitUntil(t, func() bool {
		_, okV := store.GetVpc("prod-core", "tenant-vpc")
		_, okS := store.GetSubnet("prod-core", "tenant-sub")
		vol, okVol := store.GetVolume("prod-core", "boot-vol")
		_, okVM := store.GetWorkload("prod-core", "vm-sync")
		_, okPod := store.GetWorkload("prod-core", "pod-sync")
		return okV && okS && okVol && vol.SizeGib == 50 && vol.AccessMode == arkv1.VolumeAccessMode_VOLUME_ACCESS_MODE_RWX && okVM && okPod
	})

	if _, ok := store.GetWorkload("prod-core", "virt-launcher-vm-sync"); ok {
		t.Fatalf("expected virt-launcher pod to be filtered out")
	}

	scFixtures := []*unstructured.Unstructured{
		{Object: map[string]any{
			"apiVersion":  "storage.k8s.io/v1",
			"kind":        "StorageClass",
			"metadata":    map[string]any{"name": "local-path", "annotations": map[string]any{"storageclass.kubernetes.io/is-default-class": "true"}},
			"provisioner": "rancher.io/local-path",
		}},
		{Object: map[string]any{
			"apiVersion":  "storage.k8s.io/v1",
			"kind":        "StorageClass",
			"metadata":    map[string]any{"name": "nfs-nas"},
			"provisioner": "nfs.csi.k8s.io",
		}},
		{Object: map[string]any{
			"apiVersion":  "storage.k8s.io/v1",
			"kind":        "StorageClass",
			"metadata":    map[string]any{"name": "iscsi-san"},
			"provisioner": "org.democratic-csi.iscsi",
		}},
		{Object: map[string]any{
			"apiVersion":  "storage.k8s.io/v1",
			"kind":        "StorageClass",
			"metadata":    map[string]any{"name": "ceph-rbd"},
			"provisioner": "rook-ceph.rbd.csi.ceph.com",
		}},
	}
	for _, sc := range scFixtures {
		if _, err := dynClient.Resource(gvrStorageClass).Create(ctx, sc, metav1.CreateOptions{}); err != nil {
			t.Fatalf("create storageclass: %v", err)
		}
	}

	waitUntil(t, func() bool {
		lp, okLP := store.GetStoragePool("local-path")
		nfs, okNFS := store.GetStoragePool("nfs-nas")
		san, okSAN := store.GetStoragePool("iscsi-san")
		ceph, okCeph := store.GetStoragePool("ceph-rbd")
		return okLP && lp.DefaultPool && !lp.SupportsRwx && lp.CsiDriver == "rancher.io/local-path" &&
			okNFS && nfs.SupportsRwx && nfs.CsiDriver == "nfs.csi.k8s.io" &&
			okSAN && !san.SupportsRwx && san.CsiDriver == "org.democratic-csi.iscsi" &&
			okCeph && !ceph.SupportsRwx && ceph.CsiDriver == "rook-ceph.rbd.csi.ceph.com"
	})

	if err := dynClient.Resource(gvrStorageClass).Delete(ctx, "nfs-nas", metav1.DeleteOptions{}); err != nil {
		t.Fatalf("delete nfs-nas storageclass: %v", err)
	}
	waitUntil(t, func() bool {
		_, ok := store.GetStoragePool("nfs-nas")
		return !ok
	})
}

func TestInformerPodReplacementDeleteProtectsPendingBatchIPs(t *testing.T) {
	scheme := runtime.NewScheme()
	gvrToListKind := map[schema.GroupVersionResource]string{
		gvrVM:                "VirtualMachineList",
		gvrVMI:               "VirtualMachineInstanceList",
		gvrPod:               "PodList",
		gvrVpc:               "VpcList",
		gvrSubnet:            "SubnetList",
		gvrPVC:               "PersistentVolumeClaimList",
		gvrNode:              "NodeList",
		gvrStorageClass:      "StorageClassList",
		gvrFluxKustomization: "KustomizationList",
		gvrNamespace:         "NamespaceList",
	}
	dynClient := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(scheme, gvrToListKind)
	store := cache.NewStore(true)
	eng, err := gitengine.NewMemory(gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("NewMemory: %v", err)
	}
	ctx := context.Background()
	if err := store.Seed(ctx, eng); err != nil {
		t.Fatalf("Seed: %v", err)
	}
	val := validator.NewValidator(store, validator.StandaloneDryRunner{})
	bw := watchdog.NewBatchWatchdog(store, eng, val, nil)
	syncer := NewClusterSyncer(dynClient, store, metav1.NamespaceAll)
	syncer.SetBatchObserver(bw)

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	if err := syncer.Start(runCtx); err != nil {
		t.Fatalf("syncer Start: %v", err)
	}

	oldPod := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata":   map[string]any{"name": "pod-r1", "namespace": "prod-core"},
		"spec":       map[string]any{"nodeName": "node-01", "containers": []any{map[string]any{"name": "app", "image": "nginx:1.27"}}},
		"status":     map[string]any{"phase": "Running", "podIP": "10.20.1.71"},
	}}
	if _, err := dynClient.Resource(gvrPod).Namespace("prod-core").Create(runCtx, oldPod, metav1.CreateOptions{}); err != nil {
		t.Fatalf("create pod-r1: %v", err)
	}
	waitUntil(t, func() bool {
		_, ok := store.GetWorkload("prod-core", "pod-r1")
		return ok
	})
	if err := store.ReserveIP("10.20.1.71", "pod-r1"); err != nil {
		t.Fatalf("ReserveIP prior pod-r1: %v", err)
	}

	priorYAML, err := adapters.BuildManifest(arkv1.ResourceKind_RESOURCE_KIND_POD, "prod-core", "pod-r1", map[string]any{
		"id": "pod-r1", "vcpu": 1, "memory_mib": 512, "image_ref": "nginx:1.27",
		"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.71"}},
	})
	if err != nil {
		t.Fatalf("BuildManifest prior: %v", err)
	}
	newYAML, err := adapters.BuildManifest(arkv1.ResourceKind_RESOURCE_KIND_POD, "prod-core", "pod-r1", map[string]any{
		"id": "pod-r1", "vcpu": 1, "memory_mib": 512, "image_ref": "nginx:1.27",
		"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.72"}},
	})
	if err != nil {
		t.Fatalf("BuildManifest new: %v", err)
	}
	pPath, _ := adapters.ManifestPath("prod-core", arkv1.ResourceKind_RESOURCE_KIND_POD, "pod-r1")
	_, rev, err := eng.CommitBundle(ctx, "alice@ark.io", "127.0.0.1", "prod-core", "Update pod-r1 IP", arkv1.ActivityStatus_ACTIVITY_STATUS_RECONCILING, "", nil, nil, []gitengine.BundleOp{{Path: pPath, Content: newYAML}})
	if err != nil {
		t.Fatalf("CommitBundle: %v", err)
	}
	batchRes, err := store.ReserveBatchIPs(
		[]cache.IPClaim{{IP: "10.20.1.72", OwnerID: "pod-r1"}},
		[]cache.IPClaim{{IP: "10.20.1.71", OwnerID: "pod-r1"}},
	)
	if err != nil {
		t.Fatalf("ReserveBatchIPs: %v", err)
	}
	if err := bw.RegisterCommittedBatch(watchdog.PendingBatchRecord{
		BatchID:     "batch-pod-replace",
		TenantID:    "prod-core",
		CommitRevID: rev.Id,
		Members: []watchdog.BatchMember{
			{
				OperationID: "op-pod-upd",
				TenantID:    "prod-core",
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_POD,
				Name:        "pod-r1",
				OwnerID:     "pod-r1",
				Action:      arkv1.OperationAction_OPERATION_ACTION_UPDATE,
				IP:          "10.20.1.72",
				PriorIP:     "10.20.1.71",
				PriorYAML:   priorYAML,
			},
		},
	}, batchRes); err != nil {
		t.Fatalf("RegisterCommittedBatch: %v", err)
	}

	if err := dynClient.Resource(gvrPod).Namespace("prod-core").Delete(runCtx, "pod-r1", metav1.DeleteOptions{}); err != nil {
		t.Fatalf("delete pod-r1 during replacement: %v", err)
	}
	waitUntil(t, func() bool {
		_, ok := store.GetWorkload("prod-core", "pod-r1")
		return !ok
	})
	if owner, ok := store.HasIP("10.20.1.71"); !ok || owner != "pod-r1" {
		t.Fatalf("expected prior IP 10.20.1.71 protected during pod replacement delete, got (%q, %v)", owner, ok)
	}
	if owner, ok := store.HasIP("10.20.1.72"); !ok || owner != "pod-r1" {
		t.Fatalf("expected new IP 10.20.1.72 protected during pod replacement delete, got (%q, %v)", owner, ok)
	}

	newPod := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata":   map[string]any{"name": "pod-r1", "namespace": "prod-core"},
		"spec":       map[string]any{"nodeName": "node-01", "containers": []any{map[string]any{"name": "app", "image": "nginx:1.27"}}},
		"status":     map[string]any{"phase": "Running", "podIP": "10.20.1.72"},
	}}
	if _, err := dynClient.Resource(gvrPod).Namespace("prod-core").Create(runCtx, newPod, metav1.CreateOptions{}); err != nil {
		t.Fatalf("create replacement pod-r1: %v", err)
	}
	ks := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "kustomize.toolkit.fluxcd.io/v1",
		"kind":       "Kustomization",
		"metadata":   map[string]any{"name": "ark-tenants", "namespace": "flux-system", "generation": int64(1)},
		"spec": map[string]any{
			"path": "./tenants",
			"sourceRef": map[string]any{
				"kind": "GitRepository",
				"name": "ark-state-git",
			},
		},
		"status": map[string]any{
			"observedGeneration":  int64(1),
			"lastAppliedRevision": "main@sha1:" + rev.Id,
			"conditions": []any{
				map[string]any{"type": "Ready", "status": "True", "reason": "ReconciliationSucceeded", "observedGeneration": int64(1)},
			},
		},
	}}
	if _, err := dynClient.Resource(gvrFluxKustomization).Namespace("flux-system").Create(runCtx, ks, metav1.CreateOptions{}); err != nil {
		t.Fatalf("create flux kustomization: %v", err)
	}
	waitUntil(t, func() bool {
		_, _, active := bw.ActiveBatch("batch-pod-replace")
		rec, phase, ok := bw.ActiveBatch("batch-pod-replace")
		return active && ok && rec.BatchID == "batch-pod-replace" && phase == "Done"
	})
	if owner, stillTaken := store.HasIP("10.20.1.71"); stillTaken {
		t.Fatalf("expected retired prior IP 10.20.1.71 freed after settle, held by %s", owner)
	}
	if owner, ok := store.HasIP("10.20.1.72"); !ok || owner != "pod-r1" {
		t.Fatalf("expected new IP 10.20.1.72 retained by pod-r1, got (%q, %v)", owner, ok)
	}
}

func TestInformerFluxDegradedToFatalRollbackAndDelayedDelete(t *testing.T) {
	scheme := runtime.NewScheme()
	gvrToListKind := map[schema.GroupVersionResource]string{
		gvrVM:                "VirtualMachineList",
		gvrVMI:               "VirtualMachineInstanceList",
		gvrPod:               "PodList",
		gvrVpc:               "VpcList",
		gvrSubnet:            "SubnetList",
		gvrPVC:               "PersistentVolumeClaimList",
		gvrNode:              "NodeList",
		gvrStorageClass:      "StorageClassList",
		gvrFluxKustomization: "KustomizationList",
		gvrNamespace:         "NamespaceList",
	}
	dynClient := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(scheme, gvrToListKind)
	store := cache.NewStore(true)
	eng, err := gitengine.NewMemory(gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("NewMemory: %v", err)
	}
	ctx := context.Background()
	if err := store.Seed(ctx, eng); err != nil {
		t.Fatalf("Seed: %v", err)
	}
	val := validator.NewValidator(store, validator.StandaloneDryRunner{})
	bw := watchdog.NewBatchWatchdog(store, eng, val, nil)
	syncer := NewClusterSyncer(dynClient, store, metav1.NamespaceAll)
	syncer.SetBatchObserver(bw)

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	if err := syncer.Start(runCtx); err != nil {
		t.Fatalf("syncer Start: %v", err)
	}

	vmYAML, err := adapters.BuildManifest(arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "prod-core", "vm-r2", map[string]any{
		"id": "vm-r2", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
		"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.72"}},
	})
	if err != nil {
		t.Fatalf("BuildManifest vm-r2: %v", err)
	}
	vmPath, _ := adapters.ManifestPath("prod-core", arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "vm-r2")
	_, rev, err := eng.CommitBundle(ctx, "alice@ark.io", "127.0.0.1", "prod-core", "Create vm-r2", arkv1.ActivityStatus_ACTIVITY_STATUS_RECONCILING, "", nil, nil, []gitengine.BundleOp{{Path: vmPath, Content: vmYAML}})
	if err != nil {
		t.Fatalf("CommitBundle: %v", err)
	}
	batchRes, err := store.ReserveBatchIPs([]cache.IPClaim{{IP: "10.20.1.72", OwnerID: "vm-r2"}}, nil)
	if err != nil {
		t.Fatalf("ReserveBatchIPs: %v", err)
	}
	if err := bw.RegisterCommittedBatch(watchdog.PendingBatchRecord{
		BatchID:     "batch-vm-rollback",
		TenantID:    "prod-core",
		CommitRevID: rev.Id,
		Members: []watchdog.BatchMember{
			{
				OperationID: "op-vm-create",
				TenantID:    "prod-core",
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				Name:        "vm-r2",
				OwnerID:     "vm-r2",
				Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
				IP:          "10.20.1.72",
			},
		},
	}, batchRes); err != nil {
		t.Fatalf("RegisterCommittedBatch: %v", err)
	}

	vmObj := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "kubevirt.io/v1",
		"kind":       "VirtualMachine",
		"metadata":   map[string]any{"name": "vm-r2", "namespace": "prod-core"},
		"spec":       map[string]any{"vcpu": int64(2), "memory_mib": int64(2048)},
		"status":     map[string]any{"printableStatus": "Starting"},
	}}
	if _, err := dynClient.Resource(gvrVM).Namespace("prod-core").Create(runCtx, vmObj, metav1.CreateOptions{}); err != nil {
		t.Fatalf("create vm-r2: %v", err)
	}

	ks := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "kustomize.toolkit.fluxcd.io/v1",
		"kind":       "Kustomization",
		"metadata":   map[string]any{"name": "ark-tenants", "namespace": "flux-system", "generation": int64(1)},
		"spec": map[string]any{
			"path": "./tenants",
			"sourceRef": map[string]any{
				"kind": "GitRepository",
				"name": "ark-state-git",
			},
		},
		"status": map[string]any{
			"observedGeneration":    int64(1),
			"lastAttemptedRevision": "main@sha1:" + rev.Id,
			"conditions": []any{
				map[string]any{"type": "Ready", "status": "False", "reason": "ReconciliationFailed", "message": "transient error", "observedGeneration": int64(1)},
			},
		},
	}}
	if _, err := dynClient.Resource(gvrFluxKustomization).Namespace("flux-system").Create(runCtx, ks, metav1.CreateOptions{}); err != nil {
		t.Fatalf("create flux ks degraded: %v", err)
	}
	waitUntil(t, func() bool {
		_, phase, ok := bw.ActiveBatch("batch-vm-rollback")
		return ok && phase == "Degraded"
	})

	ksFatal := ks.DeepCopy()
	ksFatal.Object["status"] = map[string]any{
		"observedGeneration":    int64(1),
		"lastAttemptedRevision": "main@sha1:" + rev.Id,
		"conditions": []any{
			map[string]any{"type": "Ready", "status": "False", "reason": "ApplyFailed", "observedGeneration": int64(1)},
			map[string]any{"type": "Stalled", "status": "True", "reason": "ApplyFailed", "observedGeneration": int64(1)},
		},
	}
	if _, err := dynClient.Resource(gvrFluxKustomization).Namespace("flux-system").Update(runCtx, ksFatal, metav1.UpdateOptions{}); err != nil {
		t.Fatalf("update flux ks fatal: %v", err)
	}
	waitUntil(t, func() bool {
		_, phase, ok := bw.ActiveBatch("batch-vm-rollback")
		return ok && phase == "RollingBackRuntime"
	})
	if owner, ok := store.HasIP("10.20.1.72"); !ok || owner != "vm-r2" {
		t.Fatalf("expected 10.20.1.72 locked in RollingBackRuntime until vm-r2 delete observed, got (%q, %v)", owner, ok)
	}

	if err := dynClient.Resource(gvrVM).Namespace("prod-core").Delete(runCtx, "vm-r2", metav1.DeleteOptions{}); err != nil {
		t.Fatalf("delete vm-r2: %v", err)
	}
	waitUntil(t, func() bool {
		_, phase, ok := bw.ActiveBatch("batch-vm-rollback")
		return ok && phase == "Reverted"
	})
	if owner, stillTaken := store.HasIP("10.20.1.72"); stillTaken {
		t.Fatalf("expected 10.20.1.72 freed after vm-r2 deletion observed in Reverted, held by %s", owner)
	}
}

func TestSubresourceDialer(t *testing.T) {
	upgrader := websocket.Upgrader{
		Subprotocols: []string{"v4.channel.k8s.io", "plain.kubevirt.io"},
	}

	var mu sync.Mutex
	var lastPath string
	var lastAuth string
	var lastUser string
	var lastGroups []string

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		lastPath = r.URL.Path + "?" + r.URL.RawQuery
		lastAuth = r.Header.Get("Authorization")
		lastUser = r.Header.Get("Impersonate-User")
		lastGroups = r.Header.Values("Impersonate-Group")
		mu.Unlock()

		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		for {
			mt, data, err := conn.ReadMessage()
			if err != nil {
				return
			}
			if conn.Subprotocol() == "v4.channel.k8s.io" && len(data) > 0 {
				out := append([]byte{1}, data[1:]...)
				_ = conn.WriteMessage(mt, out)
			} else {
				_ = conn.WriteMessage(mt, data)
			}
		}
	}))
	defer ts.Close()

	dialer := NewSubresourceDialer(&rest.Config{
		Host:        ts.URL,
		BearerToken: "k8s-sa-token",
	})

	stream, err := dialer.Dial(context.Background(), &consoleproxy.TicketClaims{
		TenantID:      "prod-core",
		WorkloadID:    "api-pod",
		Kind:          arkv1.ConsoleKind_CONSOLE_KIND_POD_EXEC,
		ContainerName: "envoy",
		Actor:         "bob@ark.io",
		Groups:        []string{"ark:operator"},
	})
	if err != nil {
		t.Fatalf("Dial POD_EXEC: %v", err)
	}
	defer stream.Close()

	if _, err := stream.Write([]byte("id\n")); err != nil {
		t.Fatalf("stream Write: %v", err)
	}
	buf := make([]byte, 32)
	n, err := stream.Read(buf)
	if err != nil || string(buf[:n]) != "id\n" {
		t.Fatalf("unexpected echo: n=%d err=%v got=%q", n, err, string(buf[:n]))
	}

	mu.Lock()
	if !strings.HasPrefix(lastPath, "/api/v1/namespaces/prod-core/pods/api-pod/exec?") || !strings.Contains(lastPath, "container=envoy") {
		t.Errorf("unexpected exec path: %s", lastPath)
	}
	if lastAuth != "Bearer k8s-sa-token" || lastUser != "bob@ark.io" || len(lastGroups) != 1 || lastGroups[0] != "ark:operator" {
		t.Errorf("unexpected auth/impersonation headers: auth=%q user=%q groups=%v", lastAuth, lastUser, lastGroups)
	}
	mu.Unlock()

	vncPath, _, err := SubresourcePath(&consoleproxy.TicketClaims{
		TenantID:   "prod-core",
		WorkloadID: "vm-01",
		Kind:       arkv1.ConsoleKind_CONSOLE_KIND_VNC,
	})
	if err != nil || vncPath != "/apis/subresources.kubevirt.io/v1/namespaces/prod-core/virtualmachineinstances/vm-01/vnc" {
		t.Fatalf("unexpected VNC path: %q err=%v", vncPath, err)
	}
	serialPath, _, err := SubresourcePath(&consoleproxy.TicketClaims{
		TenantID:   "prod-core",
		WorkloadID: "vm-01",
		Kind:       arkv1.ConsoleKind_CONSOLE_KIND_SERIAL,
	})
	if err != nil || serialPath != "/apis/subresources.kubevirt.io/v1/namespaces/prod-core/virtualmachineinstances/vm-01/console" {
		t.Fatalf("unexpected Serial path: %q err=%v", serialPath, err)
	}
}

func TestFluxNotifierAndGitMirror(t *testing.T) {
	const secret = "flux-hmac-secret"
	var gotSig string
	var gotPayload FluxWebhookPayload

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		gotSig = r.Header.Get("X-Hub-Signature-256")
		_ = json.Unmarshal(body, &gotPayload)

		mac := hmac.New(sha256.New, []byte(secret))
		_, _ = mac.Write(body)
		wantSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
		if !hmac.Equal([]byte(gotSig), []byte(wantSig)) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer ts.Close()

	notifier := NewFluxNotifier(ts.URL, secret)
	if err := notifier.Notify(context.Background(), "rev-1234", "prod-core", []string{"tenants/prod-core/vpc/v1/manifest.yaml"}); err != nil {
		t.Fatalf("FluxNotifier.Notify: %v", err)
	}
	if gotPayload.Revision != "rev-1234" || gotPayload.TenantID != "prod-core" || len(gotPayload.Paths) != 1 {
		t.Fatalf("unexpected webhook payload: %+v", gotPayload)
	}
	if !strings.HasPrefix(gotSig, "sha256=") {
		t.Fatalf("expected sha256 signature header, got %q", gotSig)
	}

	srcDir := filepath.Join(t.TempDir(), "src.git")
	dstDir := filepath.Join(t.TempDir(), "dst.git")
	eng, err := gitengine.OpenBare(srcDir, gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("OpenBare src: %v", err)
	}
	_, rev, err := eng.CommitBundle(
		context.Background(),
		"admin@ark",
		"127.0.0.1",
		"prod-core",
		"Initial mirror commit",
		arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED,
		"",
		&arkv1.ValidationTiming{},
		nil,
		[]gitengine.BundleOp{{Path: "tenants/prod-core/vpc/v1/manifest.yaml", Content: []byte("kind: Vpc\n")}},
	)
	if err != nil {
		t.Fatalf("CommitBundle: %v", err)
	}
	if _, err := git.PlainInit(dstDir, true); err != nil {
		t.Fatalf("PlainInit dst: %v", err)
	}

	mirror := NewGitMirrorRunner(srcDir, dstDir, "")
	if err := mirror.Mirror(context.Background(), rev.Id); err != nil {
		t.Fatalf("Mirror: %v", err)
	}
	dstRepo, err := git.PlainOpen(dstDir)
	if err != nil {
		t.Fatalf("PlainOpen dst: %v", err)
	}
	dstHead, err := dstRepo.Reference(plumbing.NewBranchReferenceName("main"), true)
	if err != nil {
		t.Fatalf("dst main ref: %v", err)
	}
	if dstHead.Hash().String() != rev.Id {
		t.Fatalf("expected mirrored main %s, got %s", rev.Id, dstHead.Hash().String())
	}

	if _, err := NewFluxNotifierWithCA("https://flux.local/hook", secret, []byte("invalid-pem")); err == nil {
		t.Fatalf("expected error for invalid CA PEM")
	}
	tlsTS := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer tlsTS.Close()

	caNotifier, err := NewFluxNotifierWithCA(tlsTS.URL, secret, nil)
	if err != nil {
		t.Fatalf("NewFluxNotifierWithCA empty CA: %v", err)
	}
	if caNotifier == nil {
		t.Fatalf("expected non-nil notifier")
	}
}

func waitUntil(t *testing.T, fn func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if fn() {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !bytes.Equal([]byte("ok"), []byte("ok")) || !fn() {
		t.Fatalf("condition not satisfied before timeout")
	}
}

func testGVRListKinds() map[schema.GroupVersionResource]string {
	return map[schema.GroupVersionResource]string{
		gvrVM:                "VirtualMachineList",
		gvrVMI:               "VirtualMachineInstanceList",
		gvrPod:               "PodList",
		gvrVpc:               "VpcList",
		gvrSubnet:            "SubnetList",
		gvrPVC:               "PersistentVolumeClaimList",
		gvrNode:              "NodeList",
		gvrStorageClass:      "StorageClassList",
		gvrFluxKustomization: "KustomizationList",
		gvrNamespace:         "NamespaceList",
	}
}

func testFluxKustomization(appliedRev, attemptedRev, sourceKind, sourceName, specPath string, gen, obsGen int64, ready, stalled bool, reason string) *unstructured.Unstructured {
	readyStatus := "False"
	if ready {
		readyStatus = "True"
	}
	conds := []any{
		map[string]any{
			"type":               "Ready",
			"status":             readyStatus,
			"reason":             reason,
			"observedGeneration": obsGen,
		},
	}
	if stalled {
		conds = append(conds, map[string]any{
			"type":               "Stalled",
			"status":             "True",
			"reason":             reason,
			"observedGeneration": obsGen,
		})
	}
	statusObj := map[string]any{
		"observedGeneration": obsGen,
		"conditions":         conds,
	}
	if appliedRev != "" {
		statusObj["lastAppliedRevision"] = appliedRev
	}
	if attemptedRev != "" {
		statusObj["lastAttemptedRevision"] = attemptedRev
	}
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "kustomize.toolkit.fluxcd.io/v1",
		"kind":       "Kustomization",
		"metadata": map[string]any{
			"name":       "ark-tenants",
			"namespace":  "flux-system",
			"generation": gen,
		},
		"spec": map[string]any{
			"path": specPath,
			"sourceRef": map[string]any{
				"kind": sourceKind,
				"name": sourceName,
			},
		},
		"status": statusObj,
	}}
}

type rbacRuleYAML struct {
	APIGroups []string `yaml:"apiGroups"`
	Resources []string `yaml:"resources"`
	Verbs     []string `yaml:"verbs"`
}

type rbacRoleRefYAML struct {
	APIGroup string `yaml:"apiGroup"`
	Kind     string `yaml:"kind"`
	Name     string `yaml:"name"`
}

type rbacSubjectYAML struct {
	Kind      string `yaml:"kind"`
	Name      string `yaml:"name"`
	Namespace string `yaml:"namespace"`
}

type rbacBindingYAML struct {
	Namespace string
	RoleRef   rbacRoleRefYAML
	Subjects  []rbacSubjectYAML
}

type rbacPolicyDoc struct {
	Kind     string `yaml:"kind"`
	Metadata struct {
		Name      string `yaml:"name"`
		Namespace string `yaml:"namespace"`
	} `yaml:"metadata"`
	Rules    []rbacRuleYAML    `yaml:"rules"`
	RoleRef  rbacRoleRefYAML   `yaml:"roleRef"`
	Subjects []rbacSubjectYAML `yaml:"subjects"`
}

func rbacRuleAllows(rules []rbacRuleYAML, group, resource, verb string) bool {
	for _, rule := range rules {
		groupMatch := false
		for _, g := range rule.APIGroups {
			if g == "*" || g == group {
				groupMatch = true
				break
			}
		}
		if !groupMatch {
			continue
		}
		resMatch := false
		for _, r := range rule.Resources {
			if r == "*" || r == resource {
				resMatch = true
				break
			}
		}
		if !resMatch {
			continue
		}
		for _, v := range rule.Verbs {
			if v == "*" || v == verb {
				return true
			}
		}
	}
	return false
}

func TestClusterSyncerStartEnforcesDeployRBAC(t *testing.T) {
	rawRBAC, err := os.ReadFile("../../deploy/k8s/rbac.yaml")
	if err != nil {
		t.Fatalf("read deploy/k8s/rbac.yaml: %v", err)
	}
	clusterRoles := make(map[string][]rbacRuleYAML)
	roles := make(map[string][]rbacRuleYAML)
	var clusterBindings []rbacBindingYAML
	var roleBindings []rbacBindingYAML

	dec := yaml.NewDecoder(bytes.NewReader(rawRBAC))
	for {
		var doc rbacPolicyDoc
		dErr := dec.Decode(&doc)
		if dErr == io.EOF {
			break
		}
		if dErr != nil {
			t.Fatalf("decode rbac doc: %v", dErr)
		}
		switch doc.Kind {
		case "ClusterRole":
			clusterRoles[doc.Metadata.Name] = doc.Rules
		case "Role":
			roles[doc.Metadata.Namespace+"/"+doc.Metadata.Name] = doc.Rules
		case "ClusterRoleBinding":
			clusterBindings = append(clusterBindings, rbacBindingYAML{
				RoleRef:  doc.RoleRef,
				Subjects: doc.Subjects,
			})
		case "RoleBinding":
			roleBindings = append(roleBindings, rbacBindingYAML{
				Namespace: doc.Metadata.Namespace,
				RoleRef:   doc.RoleRef,
				Subjects:  doc.Subjects,
			})
		}
	}

	isAuthorized := func(group, resource, namespace, verb string) bool {
		for _, b := range clusterBindings {
			for _, sub := range b.Subjects {
				if sub.Kind == "ServiceAccount" && sub.Name == "ark-control-plane" && sub.Namespace == "ark-system" {
					if rbacRuleAllows(clusterRoles[b.RoleRef.Name], group, resource, verb) {
						return true
					}
				}
			}
		}
		if namespace != "" {
			for _, b := range roleBindings {
				if b.Namespace != namespace {
					continue
				}
				for _, sub := range b.Subjects {
					if sub.Kind == "ServiceAccount" && sub.Name == "ark-control-plane" && sub.Namespace == "ark-system" {
						if rbacRuleAllows(roles[b.Namespace+"/"+b.RoleRef.Name], group, resource, verb) {
							return true
						}
					}
				}
			}
		}
		return false
	}

	type observedReq struct {
		group     string
		resource  string
		namespace string
		verb      string
	}
	var reqMu sync.Mutex
	var observed []observedReq
	var denied []observedReq

	scheme := runtime.NewScheme()
	dynClient := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(scheme, testGVRListKinds())
	dynClient.Fake.Resources = []*metav1.APIResourceList{
		{
			GroupVersion: "kubevirt.io/v1",
			APIResources: []metav1.APIResource{
				{Name: "virtualmachines", Namespaced: true, Kind: "VirtualMachine"},
				{Name: "virtualmachineinstances", Namespaced: true, Kind: "VirtualMachineInstance"},
			},
		},
		{
			GroupVersion: "kubeovn.io/v1",
			APIResources: []metav1.APIResource{
				{Name: "vpcs", Namespaced: false, Kind: "Vpc"},
				{Name: "subnets", Namespaced: false, Kind: "Subnet"},
			},
		},
		{
			GroupVersion: "kustomize.toolkit.fluxcd.io/v1",
			APIResources: []metav1.APIResource{
				{Name: "kustomizations", Namespaced: true, Kind: "Kustomization"},
			},
		},
	}

	checkAction := func(action k8stesting.Action) (bool, error) {
		verb := action.GetVerb()
		if verb != "list" && verb != "watch" {
			return false, nil
		}
		gvr := action.GetResource()
		ns := action.GetNamespace()
		req := observedReq{group: gvr.Group, resource: gvr.Resource, namespace: ns, verb: verb}
		reqMu.Lock()
		observed = append(observed, req)
		allowed := isAuthorized(gvr.Group, gvr.Resource, ns, verb)
		if !allowed {
			denied = append(denied, req)
		}
		reqMu.Unlock()
		if !allowed {
			return true, apierrors.NewForbidden(schema.GroupResource{Group: gvr.Group, Resource: gvr.Resource}, "", nil)
		}
		return false, nil
	}
	dynClient.PrependReactor("*", "*", func(action k8stesting.Action) (bool, runtime.Object, error) {
		handled, err := checkAction(action)
		if handled {
			return true, nil, err
		}
		return false, nil, nil
	})
	dynClient.PrependWatchReactor("*", func(action k8stesting.Action) (bool, watch.Interface, error) {
		handled, err := checkAction(action)
		if handled {
			return true, nil, err
		}
		return false, nil, nil
	})

	fakeDisc := &fakediscovery.FakeDiscovery{Fake: &dynClient.Fake}
	store := cache.NewStore(true)
	syncer := NewClusterSyncerWithDiscovery(dynClient, fakeDisc, store, metav1.NamespaceAll)

	runCtx, runCancel := context.WithCancel(context.Background())
	defer runCancel()
	syncCtx, syncCancel := context.WithTimeout(runCtx, 2*time.Second)
	defer syncCancel()
	if err := syncer.StartWithSyncTimeout(runCtx, syncCtx); err != nil {
		t.Fatalf("StartWithSyncTimeout under deploy RBAC failed: %v", err)
	}

	reqMu.Lock()
	if len(denied) > 0 {
		t.Fatalf("unexpected RBAC denials during ClusterSyncer.Start: %+v", denied)
	}
	sawFluxList := false
	for _, r := range observed {
		if r.group == "kustomize.toolkit.fluxcd.io" && r.resource == "kustomizations" {
			if r.namespace != DefaultFluxNamespace {
				t.Fatalf("expected Flux %s scoped strictly to %q, got namespace %q", r.verb, DefaultFluxNamespace, r.namespace)
			}
			if r.verb == "list" {
				sawFluxList = true
			}
		}
	}
	reqMu.Unlock()
	if !sawFluxList {
		t.Fatal("expected Flux kustomizations list under discovery")
	}

	if _, err := dynClient.Resource(gvrFluxKustomization).List(context.Background(), metav1.ListOptions{}); !apierrors.IsForbidden(err) {
		t.Fatalf("expected cluster-wide Flux kustomizations list to be Forbidden under deploy RBAC, got %v", err)
	}
	if _, err := dynClient.Resource(gvrFluxKustomization).Namespace("prod-core").List(context.Background(), metav1.ListOptions{}); !apierrors.IsForbidden(err) {
		t.Fatalf("expected cross-namespace Flux kustomizations list in prod-core to be Forbidden, got %v", err)
	}

	badSyncer := NewClusterSyncerWithFluxNamespace(dynClient, fakeDisc, store, metav1.NamespaceAll, "prod-core")
	badRunCtx, badRunCancel := context.WithCancel(context.Background())
	defer badRunCancel()
	badSyncCtx, badSyncCancel := context.WithTimeout(badRunCtx, 300*time.Millisecond)
	defer badSyncCancel()
	if err := badSyncer.StartWithSyncTimeout(badRunCtx, badSyncCtx); err == nil {
		t.Fatal("expected sync failure when Flux informer watches unauthorized namespace")
	}
}

func TestVMDeleteWaitsForVMIAndLauncherPodTerminationBeforeReleasingIP(t *testing.T) {
	scheme := runtime.NewScheme()
	dynClient := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(scheme, testGVRListKinds())
	store := cache.NewStore(true)
	eng, err := gitengine.NewMemory(gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("NewMemory: %v", err)
	}
	ctx := context.Background()
	if err := store.Seed(ctx, eng); err != nil {
		t.Fatalf("Seed: %v", err)
	}
	val := validator.NewValidator(store, validator.StandaloneDryRunner{})
	bw := watchdog.NewBatchWatchdog(store, eng, val, nil)
	syncer := NewClusterSyncer(dynClient, store, metav1.NamespaceAll)
	syncer.SetBatchObserver(bw)

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	if err := syncer.Start(runCtx); err != nil {
		t.Fatalf("syncer Start: %v", err)
	}

	vmObj := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "kubevirt.io/v1",
		"kind":       "VirtualMachine",
		"metadata":   map[string]any{"name": "vm-del", "namespace": "prod-core"},
		"spec":       map[string]any{"vcpu": int64(2), "memory_mib": int64(2048)},
		"status":     map[string]any{"printableStatus": "Running", "nodeName": "node-01"},
	}}
	vmiObj := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "kubevirt.io/v1",
		"kind":       "VirtualMachineInstance",
		"metadata": map[string]any{
			"name":      "vm-del",
			"namespace": "prod-core",
			"uid":       "uid-vmi-del",
			"ownerReferences": []any{
				map[string]any{"apiVersion": "kubevirt.io/v1", "kind": "VirtualMachine", "name": "vm-del", "uid": "uid-vm-del"},
			},
		},
		"status": map[string]any{
			"phase":      "Running",
			"nodeName":   "node-01",
			"interfaces": []any{map[string]any{"ipAddress": "10.20.1.75"}},
		},
	}}
	launcherPod := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata": map[string]any{
			"name":      "virt-launcher-vm-del-abcde",
			"namespace": "prod-core",
			"uid":       "uid-launcher-del",
			"labels": map[string]any{
				"kubevirt.io":         "virt-launcher",
				"vm.kubevirt.io/name": "vm-del",
			},
			"ownerReferences": []any{
				map[string]any{"apiVersion": "kubevirt.io/v1", "kind": "VirtualMachineInstance", "name": "vm-del", "uid": "uid-vmi-del"},
			},
		},
		"status": map[string]any{"phase": "Running", "podIP": "10.20.1.75"},
	}}
	if _, err := dynClient.Resource(gvrVM).Namespace("prod-core").Create(runCtx, vmObj, metav1.CreateOptions{}); err != nil {
		t.Fatalf("create vm-del: %v", err)
	}
	waitUntil(t, func() bool {
		_, ok := store.GetWorkload("prod-core", "vm-del")
		return ok
	})
	if _, err := dynClient.Resource(gvrVMI).Namespace("prod-core").Create(runCtx, vmiObj, metav1.CreateOptions{}); err != nil {
		t.Fatalf("create vmi vm-del: %v", err)
	}
	if _, err := dynClient.Resource(gvrPod).Namespace("prod-core").Create(runCtx, launcherPod, metav1.CreateOptions{}); err != nil {
		t.Fatalf("create launcher pod: %v", err)
	}
	waitUntil(t, func() bool {
		w, ok := store.GetWorkload("prod-core", "vm-del")
		if !ok || w.Spec == nil || len(w.Spec.Nics) != 1 || w.Spec.Nics[0].IpAddress != "10.20.1.75" {
			return false
		}
		syncer.mu.Lock()
		defer syncer.mu.Unlock()
		rt := syncer.vmRuntime["prod-core/vm-del"]
		return rt != nil && len(rt.vmis) == 1 && len(rt.launcherPods) == 1
	})
	if err := store.ReserveIP("10.20.1.75", "vm-del"); err != nil {
		t.Fatalf("ReserveIP 10.20.1.75: %v", err)
	}

	vmDir, _ := adapters.ResourceDirectory("prod-core", arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "vm-del")
	_, delRev, err := eng.CommitBundle(ctx, "alice@ark.io", "127.0.0.1", "prod-core", "Delete vm-del", arkv1.ActivityStatus_ACTIVITY_STATUS_RECONCILING, "", nil, nil, []gitengine.BundleOp{{DeleteDir: vmDir}})
	if err != nil {
		t.Fatalf("CommitBundle delete vm-del: %v", err)
	}
	batchRes, err := store.ReserveBatchIPs(nil, []cache.IPClaim{{IP: "10.20.1.75", OwnerID: "vm-del"}})
	if err != nil {
		t.Fatalf("ReserveBatchIPs: %v", err)
	}
	if err := bw.RegisterCommittedBatch(watchdog.PendingBatchRecord{
		BatchID:     "batch-vm-delete-runtime",
		TenantID:    "prod-core",
		CommitRevID: delRev.Id,
		Members: []watchdog.BatchMember{
			{
				OperationID: "op-vm-del",
				TenantID:    "prod-core",
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				Name:        "vm-del",
				OwnerID:     "vm-del",
				Action:      arkv1.OperationAction_OPERATION_ACTION_DELETE,
				PriorIP:     "10.20.1.75",
			},
		},
	}, batchRes); err != nil {
		t.Fatalf("RegisterCommittedBatch: %v", err)
	}

	ks := testFluxKustomization("main@sha1:"+delRev.Id, "", "GitRepository", "ark-state-git", "./tenants", 1, 1, true, false, "ReconciliationSucceeded")
	if _, err := dynClient.Resource(gvrFluxKustomization).Namespace("flux-system").Create(runCtx, ks, metav1.CreateOptions{}); err != nil {
		t.Fatalf("create flux ks: %v", err)
	}
	waitUntil(t, func() bool {
		_, phase, ok := bw.ActiveBatch("batch-vm-delete-runtime")
		return ok && phase == "Monitoring"
	})

	if err := dynClient.Resource(gvrVM).Namespace("prod-core").Delete(runCtx, "vm-del", metav1.DeleteOptions{}); err != nil {
		t.Fatalf("delete VM CR: %v", err)
	}
	waitUntil(t, func() bool {
		_, ok := store.GetWorkload("prod-core", "vm-del")
		return !ok
	})
	if _, phase, ok := bw.ActiveBatch("batch-vm-delete-runtime"); !ok || phase != "Monitoring" {
		t.Fatalf("expected batch Monitoring while VMI and launcher pod live, got (%q, %v)", phase, ok)
	}
	if owner, taken := store.HasIP("10.20.1.75"); !taken || owner != "vm-del" {
		t.Fatalf("expected 10.20.1.75 still held while VMI/launcher exist, got (%q, %v)", owner, taken)
	}

	if err := dynClient.Resource(gvrVMI).Namespace("prod-core").Delete(runCtx, "vm-del", metav1.DeleteOptions{}); err != nil {
		t.Fatalf("delete VMI: %v", err)
	}
	waitUntil(t, func() bool {
		syncer.mu.Lock()
		defer syncer.mu.Unlock()
		rt := syncer.vmRuntime["prod-core/vm-del"]
		return rt != nil && len(rt.vmis) == 0 && len(rt.launcherPods) == 1
	})
	if _, phase, ok := bw.ActiveBatch("batch-vm-delete-runtime"); !ok || phase != "Monitoring" {
		t.Fatalf("expected batch still Monitoring while virt-launcher pod live, got (%q, %v)", phase, ok)
	}
	if owner, taken := store.HasIP("10.20.1.75"); !taken || owner != "vm-del" {
		t.Fatalf("expected 10.20.1.75 still held while virt-launcher pod live, got (%q, %v)", owner, taken)
	}

	if err := dynClient.Resource(gvrPod).Namespace("prod-core").Delete(runCtx, "virt-launcher-vm-del-abcde", metav1.DeleteOptions{}); err != nil {
		t.Fatalf("delete launcher pod: %v", err)
	}
	waitUntil(t, func() bool {
		_, phase, ok := bw.ActiveBatch("batch-vm-delete-runtime")
		return ok && phase == "Done"
	})
	if owner, stillTaken := store.HasIP("10.20.1.75"); stillTaken {
		t.Fatalf("expected 10.20.1.75 freed after VMI and launcher pod deleted, held by %s", owner)
	}
}

func TestVMIReplacementDualUIDOverlapHoldsPriorIPUntilOldVMIGone(t *testing.T) {
	scheme := runtime.NewScheme()
	dynClient := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(scheme, testGVRListKinds())
	store := cache.NewStore(true)
	eng, err := gitengine.NewMemory(gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("NewMemory: %v", err)
	}
	ctx := context.Background()
	if err := store.Seed(ctx, eng); err != nil {
		t.Fatalf("Seed: %v", err)
	}
	val := validator.NewValidator(store, validator.StandaloneDryRunner{})
	bw := watchdog.NewBatchWatchdog(store, eng, val, nil)
	syncer := NewClusterSyncer(dynClient, store, metav1.NamespaceAll)
	syncer.SetBatchObserver(bw)

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	if err := syncer.Start(runCtx); err != nil {
		t.Fatalf("syncer Start: %v", err)
	}

	vmObj := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "kubevirt.io/v1",
		"kind":       "VirtualMachine",
		"metadata":   map[string]any{"name": "vm-upd", "namespace": "prod-core"},
		"spec":       map[string]any{"vcpu": int64(2), "memory_mib": int64(2048)},
		"status":     map[string]any{"printableStatus": "Running", "nodeName": "node-01"},
	}}
	vmi1 := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "kubevirt.io/v1",
		"kind":       "VirtualMachineInstance",
		"metadata": map[string]any{
			"name":      "vm-upd",
			"namespace": "prod-core",
			"uid":       "vmi-uid-1",
			"ownerReferences": []any{
				map[string]any{"apiVersion": "kubevirt.io/v1", "kind": "VirtualMachine", "name": "vm-upd"},
			},
		},
		"status": map[string]any{
			"phase":      "Running",
			"nodeName":   "node-01",
			"interfaces": []any{map[string]any{"ipAddress": "10.20.1.76"}},
		},
	}}
	if _, err := dynClient.Resource(gvrVM).Namespace("prod-core").Create(runCtx, vmObj, metav1.CreateOptions{}); err != nil {
		t.Fatalf("create vm-upd: %v", err)
	}
	if _, err := dynClient.Resource(gvrVMI).Namespace("prod-core").Create(runCtx, vmi1, metav1.CreateOptions{}); err != nil {
		t.Fatalf("create vmi1: %v", err)
	}
	waitUntil(t, func() bool {
		_, ok := store.GetWorkload("prod-core", "vm-upd")
		return ok
	})
	if err := store.ReserveIP("10.20.1.76", "vm-upd"); err != nil {
		t.Fatalf("ReserveIP 10.20.1.76: %v", err)
	}

	priorYAML, _ := adapters.BuildManifest(arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "prod-core", "vm-upd", map[string]any{
		"id": "vm-upd", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
		"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.76"}},
	})
	newYAML, _ := adapters.BuildManifest(arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "prod-core", "vm-upd", map[string]any{
		"id": "vm-upd", "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
		"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.77"}},
	})
	vmPath, _ := adapters.ManifestPath("prod-core", arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "vm-upd")
	_, updRev, err := eng.CommitBundle(ctx, "alice@ark.io", "127.0.0.1", "prod-core", "Update vm-upd IP", arkv1.ActivityStatus_ACTIVITY_STATUS_RECONCILING, "", nil, nil, []gitengine.BundleOp{{Path: vmPath, Content: newYAML}})
	if err != nil {
		t.Fatalf("CommitBundle update vm-upd: %v", err)
	}
	batchRes, err := store.ReserveBatchIPs(
		[]cache.IPClaim{{IP: "10.20.1.77", OwnerID: "vm-upd"}},
		[]cache.IPClaim{{IP: "10.20.1.76", OwnerID: "vm-upd"}},
	)
	if err != nil {
		t.Fatalf("ReserveBatchIPs: %v", err)
	}
	if err := bw.RegisterCommittedBatch(watchdog.PendingBatchRecord{
		BatchID:     "batch-vmi-uid-overlap",
		TenantID:    "prod-core",
		CommitRevID: updRev.Id,
		Members: []watchdog.BatchMember{
			{
				OperationID: "op-vm-upd",
				TenantID:    "prod-core",
				Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
				Name:        "vm-upd",
				OwnerID:     "vm-upd",
				Action:      arkv1.OperationAction_OPERATION_ACTION_UPDATE,
				IP:          "10.20.1.77",
				PriorIP:     "10.20.1.76",
				PriorYAML:   priorYAML,
			},
		},
	}, batchRes); err != nil {
		t.Fatalf("RegisterCommittedBatch: %v", err)
	}

	vmi2 := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "kubevirt.io/v1",
		"kind":       "VirtualMachineInstance",
		"metadata": map[string]any{
			"name":      "vm-upd-new",
			"namespace": "prod-core",
			"uid":       "vmi-uid-2",
			"labels":    map[string]any{"vm.kubevirt.io/name": "vm-upd"},
		},
		"status": map[string]any{
			"phase":      "Running",
			"nodeName":   "node-01",
			"interfaces": []any{map[string]any{"ipAddress": "10.20.1.77"}},
		},
	}}
	if _, err := dynClient.Resource(gvrVMI).Namespace("prod-core").Create(runCtx, vmi2, metav1.CreateOptions{}); err != nil {
		t.Fatalf("create vmi2: %v", err)
	}
	waitUntil(t, func() bool {
		syncer.mu.Lock()
		defer syncer.mu.Unlock()
		rt := syncer.vmRuntime["prod-core/vm-upd"]
		return rt != nil && len(rt.vmis) == 2
	})
	ks := testFluxKustomization("main@sha1:"+updRev.Id, "", "GitRepository", "ark-state-git", "./tenants", 1, 1, true, false, "ReconciliationSucceeded")
	if _, err := dynClient.Resource(gvrFluxKustomization).Namespace("flux-system").Create(runCtx, ks, metav1.CreateOptions{}); err != nil {
		t.Fatalf("create flux ks: %v", err)
	}
	time.Sleep(120 * time.Millisecond)

	if _, phase, ok := bw.ActiveBatch("batch-vmi-uid-overlap"); !ok || phase != "Monitoring" {
		t.Fatalf("expected Monitoring while vmi-uid-1 with prior IP still overlaps vmi-uid-2, got (%q, %v)", phase, ok)
	}
	if owner, ok := store.HasIP("10.20.1.76"); !ok || owner != "vm-upd" {
		t.Fatalf("expected prior IP 10.20.1.76 dual-locked during overlap, got (%q, %v)", owner, ok)
	}
	if owner, ok := store.HasIP("10.20.1.77"); !ok || owner != "vm-upd" {
		t.Fatalf("expected new IP 10.20.1.77 locked during overlap, got (%q, %v)", owner, ok)
	}

	if err := dynClient.Resource(gvrVMI).Namespace("prod-core").Delete(runCtx, "vm-upd", metav1.DeleteOptions{}); err != nil {
		t.Fatalf("delete old vmi1: %v", err)
	}
	waitUntil(t, func() bool {
		_, phase, ok := bw.ActiveBatch("batch-vmi-uid-overlap")
		return ok && phase == "Done"
	})
	if owner, stillTaken := store.HasIP("10.20.1.76"); stillTaken {
		t.Fatalf("expected prior IP 10.20.1.76 freed once vmi-uid-1 deleted, held by %s", owner)
	}
	if owner, ok := store.HasIP("10.20.1.77"); !ok || owner != "vm-upd" {
		t.Fatalf("expected new IP 10.20.1.77 retained by vm-upd, got (%q, %v)", owner, ok)
	}
}

func TestFluxLatestHeadAncestorAndAttemptedFailureIsolation(t *testing.T) {
	store := cache.NewStore(true)
	eng, err := gitengine.NewMemory(gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("NewMemory: %v", err)
	}
	ctx := context.Background()
	if err := store.Seed(ctx, eng); err != nil {
		t.Fatalf("Seed: %v", err)
	}
	val := validator.NewValidator(store, validator.StandaloneDryRunner{})
	bw := watchdog.NewBatchWatchdog(store, eng, val, nil)
	syncer := NewClusterSyncer(nil, store, metav1.NamespaceAll)
	syncer.SetBatchObserver(bw)

	commitVM := func(name, ip, batchID string) string {
		t.Helper()
		manifest, mErr := adapters.BuildManifest(arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, "prod-core", name, map[string]any{
			"id": name, "vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
			"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": ip}},
		})
		if mErr != nil {
			t.Fatalf("BuildManifest %s: %v", name, mErr)
		}
		p, _ := adapters.ManifestPath("prod-core", arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE, name)
		_, rev, cErr := eng.CommitBundle(ctx, "alice@ark.io", "127.0.0.1", "prod-core", "Create "+name, arkv1.ActivityStatus_ACTIVITY_STATUS_RECONCILING, "", nil, nil, []gitengine.BundleOp{{Path: p, Content: manifest}})
		if cErr != nil {
			t.Fatalf("CommitBundle %s: %v", name, cErr)
		}
		res, rErr := store.ReserveBatchIPs([]cache.IPClaim{{IP: ip, OwnerID: name}}, nil)
		if rErr != nil {
			t.Fatalf("ReserveBatchIPs %s: %v", name, rErr)
		}
		if err := bw.RegisterCommittedBatch(watchdog.PendingBatchRecord{
			BatchID:     batchID,
			TenantID:    "prod-core",
			CommitRevID: rev.Id,
			Members: []watchdog.BatchMember{
				{
					OperationID: "op-" + name,
					TenantID:    "prod-core",
					Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
					Name:        name,
					OwnerID:     name,
					Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
					IP:          ip,
				},
			},
		}, res); err != nil {
			t.Fatalf("RegisterCommittedBatch %s: %v", batchID, err)
		}
		return rev.Id
	}

	observeRunningVMI := func(name, uid, ip string) {
		syncer.HandleVMIUpsert(&unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "kubevirt.io/v1",
			"kind":       "VirtualMachineInstance",
			"metadata": map[string]any{
				"name":      name,
				"namespace": "prod-core",
				"uid":       uid,
				"ownerReferences": []any{
					map[string]any{"apiVersion": "kubevirt.io/v1", "kind": "VirtualMachine", "name": name},
				},
			},
			"status": map[string]any{
				"phase":      "Running",
				"interfaces": []any{map[string]any{"ipAddress": ip}},
			},
		}})
	}

	_ = commitVM("vm-b1", "10.20.1.81", "batch-b1")
	rev2 := commitVM("vm-b2", "10.20.1.82", "batch-b2")
	observeRunningVMI("vm-b1", "uid-b1", "10.20.1.81")
	observeRunningVMI("vm-b2", "uid-b2", "10.20.1.82")

	wrongName := testFluxKustomization("main@sha1:"+rev2, "", "GitRepository", "ark-state-git", "./tenants", 2, 2, true, false, "ReconciliationSucceeded")
	wrongName.SetName("ark-platform")
	syncer.HandleFluxKustomizationUpsert(wrongName)

	wrongSource := testFluxKustomization("main@sha1:"+rev2, "", "GitRepository", "wrong-repo", "./tenants", 2, 2, true, false, "ReconciliationSucceeded")
	syncer.HandleFluxKustomizationUpsert(wrongSource)

	wrongPath := testFluxKustomization("main@sha1:"+rev2, "", "GitRepository", "ark-state-git", "./platform", 2, 2, true, false, "ReconciliationSucceeded")
	syncer.HandleFluxKustomizationUpsert(wrongPath)

	staleGen := testFluxKustomization("main@sha1:"+rev2, "", "GitRepository", "ark-state-git", "./tenants", 2, 1, true, false, "ReconciliationSucceeded")
	syncer.HandleFluxKustomizationUpsert(staleGen)

	for _, bid := range []string{"batch-b1", "batch-b2"} {
		if _, phase, ok := bw.ActiveBatch(bid); !ok || phase != "Monitoring" {
			t.Fatalf("expected %s to stay Monitoring on out-of-scope/stale Flux events, got (%q, %v)", bid, phase, ok)
		}
	}

	validHead := testFluxKustomization("main@sha1:"+rev2, "", "GitRepository", "ark-state-git", "./tenants", 2, 2, true, false, "ReconciliationSucceeded")
	syncer.HandleFluxKustomizationUpsert(validHead)
	for _, bid := range []string{"batch-b1", "batch-b2"} {
		if _, phase, ok := bw.ActiveBatch(bid); !ok || phase != "Done" {
			t.Fatalf("expected %s Done after latest HEAD rev2 apply, got (%q, %v)", bid, phase, ok)
		}
	}

	rev3 := commitVM("vm-b3", "10.20.1.83", "batch-b3")
	rev4 := commitVM("vm-b4", "10.20.1.84", "batch-b4")
	observeRunningVMI("vm-b3", "uid-b3", "10.20.1.83")

	fatalAttemptRev4 := testFluxKustomization("main@sha1:"+rev3, "main@sha1:"+rev4, "GitRepository", "ark-state-git", "./tenants", 3, 3, false, true, "ApplyFailed")
	syncer.HandleFluxKustomizationUpsert(fatalAttemptRev4)

	if _, phase, ok := bw.ActiveBatch("batch-b3"); !ok || phase != "Done" {
		t.Fatalf("expected prior applied batch-b3 to settle Done when rev4 fails, got (%q, %v)", phase, ok)
	}
	if owner, ok := store.HasIP("10.20.1.83"); !ok || owner != "vm-b3" {
		t.Fatalf("expected 10.20.1.83 retained by vm-b3, got (%q, %v)", owner, ok)
	}
	if _, phase, ok := bw.ActiveBatch("batch-b4"); !ok || phase != "RollingBackRuntime" {
		t.Fatalf("expected failed batch-b4 in RollingBackRuntime, got (%q, %v)", phase, ok)
	}

	syncer.HandleVMDelete(&unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "kubevirt.io/v1",
		"kind":       "VirtualMachine",
		"metadata":   map[string]any{"name": "vm-b4", "namespace": "prod-core"},
	}})
	if _, phase, ok := bw.ActiveBatch("batch-b4"); !ok || phase != "Reverted" {
		t.Fatalf("expected batch-b4 Reverted after vm-b4 delete observed, got (%q, %v)", phase, ok)
	}
	if owner, taken := store.HasIP("10.20.1.84"); taken {
		t.Fatalf("expected 10.20.1.84 released after batch-b4 revert, held by %s", owner)
	}
}
