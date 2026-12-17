package k8s

import (
	"bytes"
	"strings"
	"testing"

	"github.com/ark-cloud-os/ark-control-plane/pkg/adapters"
	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	utilyaml "k8s.io/apimachinery/pkg/util/yaml"
)

func TestParseCPUCoresMillicoresAndWholeCores(t *testing.T) {
	cases := []struct {
		raw  string
		want uint32
	}{
		{"", 0},
		{"10m", 0},
		{"100m", 0},
		{"999m", 0},
		{"1000m", 1},
		{"2500m", 2},
		{"2", 2},
		{"4", 4},
	}
	for _, tc := range cases {
		if got := parseCPUCores(tc.raw); got != tc.want {
			t.Fatalf("parseCPUCores(%q) = %d, want %d", tc.raw, got, tc.want)
		}
	}
}

func TestExtractVMDesiredIPsIncludesSecondaryMultiNICAnnotations(t *testing.T) {
	vmYAML, err := adapters.BuildVirtualMachineYAML("prod-core", "vm-multi-nic", map[string]any{
		"vcpu":       2,
		"memory_mib": 2048,
		"nics": []any{
			map[string]any{"nic_name": "eth0", "subnet_id": "app-sub", "ip_address": "10.40.1.10"},
			map[string]any{"nic_name": "eth1", "subnet_id": "db-sub", "ip_address": "10.40.2.10"},
		},
	})
	if err != nil {
		t.Fatalf("BuildVirtualMachineYAML: %v", err)
	}
	var rawMap map[string]any
	if err := utilyaml.NewYAMLOrJSONDecoder(bytes.NewReader(vmYAML), 4096).Decode(&rawMap); err != nil {
		t.Fatalf("decode VM YAML: %v", err)
	}
	ips := extractVMDesiredIPs(&unstructured.Unstructured{Object: rawMap})
	joined := strings.Join(ips, ",")
	if !strings.Contains(joined, "10.40.1.10") || !strings.Contains(joined, "10.40.2.10") {
		t.Fatalf("expected both NIC IPs in extractVMDesiredIPs, got %v", ips)
	}
}

func TestHandlePodUpsertAggregatesContainerRequestsOverArkAnnotations(t *testing.T) {
	podYAML, err := adapters.BuildPodYAML("prod-core", "pod-sidecar", map[string]any{
		"vcpu":       1,
		"memory_mib": 256,
		"image_ref":  "app:1.0",
	})
	if err != nil {
		t.Fatalf("BuildPodYAML: %v", err)
	}
	decodePodWithSidecar := func(keepArkAnns bool) *unstructured.Unstructured {
		var raw map[string]any
		if err := utilyaml.NewYAMLOrJSONDecoder(bytes.NewReader(podYAML), 4096).Decode(&raw); err != nil {
			t.Fatalf("decode Pod YAML: %v", err)
		}
		if !keepArkAnns {
			meta := raw["metadata"].(map[string]any)
			meta["annotations"] = map[string]any{}
		}
		spec := raw["spec"].(map[string]any)
		containers := spec["containers"].([]any)
		containers = append(containers, map[string]any{
			"name":  "sidecar",
			"image": "envoy:1.30",
			"resources": map[string]any{
				"requests": map[string]any{
					"cpu":    "500m",
					"memory": "128Mi",
				},
			},
		})
		spec["containers"] = containers
		return &unstructured.Unstructured{Object: raw}
	}

	for _, tc := range []struct {
		name        string
		keepArkAnns bool
	}{
		{name: "with ark annotations", keepArkAnns: true},
		{name: "without ark annotations", keepArkAnns: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := cache.NewStore(false)
			syncer := NewClusterSyncer(nil, store, "")
			syncer.HandlePodUpsert(decodePodWithSidecar(tc.keepArkAnns))
			w, ok := store.GetWorkload("prod-core", "pod-sidecar")
			if !ok || w.Spec == nil {
				t.Fatalf("expected pod-sidecar in store, got ok=%v w=%+v", ok, w)
			}
			if gotMilli := store.WorkloadCPUMilli(w); gotMilli != 1500 {
				t.Fatalf("%s: WorkloadCPUMilli = %d, want 1500", tc.name, gotMilli)
			}
			if w.Spec.MemoryMib != 384 {
				t.Fatalf("%s: MemoryMib = %d, want 384", tc.name, w.Spec.MemoryMib)
			}
		})
	}

	storeFallback := cache.NewStore(false)
	syncerFallback := NewClusterSyncer(nil, storeFallback, "")
	syncerFallback.HandlePodUpsert(&unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata": map[string]any{
			"name":      "pod-ann-fallback",
			"namespace": "prod-core",
			"annotations": map[string]any{
				"ark.cloud/vcpu":       "2",
				"ark.cloud/memory-mib": "512",
			},
		},
		"spec": map[string]any{
			"containers": []any{
				map[string]any{"name": "app", "image": "nginx:1.27"},
			},
		},
	}})
	wFB, ok := storeFallback.GetWorkload("prod-core", "pod-ann-fallback")
	if !ok || wFB.Spec == nil || storeFallback.WorkloadCPUMilli(wFB) != 2000 || wFB.Spec.MemoryMib != 512 {
		t.Fatalf("expected annotation fallback 2000m/512MiB, got ok=%v milli=%d w=%+v", ok, storeFallback.WorkloadCPUMilli(wFB), wFB)
	}

	storeCommitted := cache.NewStore(false)
	storeCommitted.UpsertWorkloadWithMilliCPU(&arkv1.Workload{
		Id:       "pod-sidecar",
		TenantId: "prod-core",
		Name:     "pod-sidecar",
		Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_POD,
		Spec:     &arkv1.WorkloadSpec{Vcpu: 1, MemoryMib: 256, ImageRef: "app:1.0"},
		Revision: &arkv1.RevisionRef{Id: "rev-1"},
	}, 1000)
	syncerCommitted := NewClusterSyncer(nil, storeCommitted, "")
	syncerCommitted.HandlePodUpsert(decodePodWithSidecar(true))
	wCommitted, ok := storeCommitted.GetWorkload("prod-core", "pod-sidecar")
	if !ok || wCommitted.Spec == nil {
		t.Fatalf("expected committed pod-sidecar in store, got ok=%v", ok)
	}
	if gotMilli := storeCommitted.WorkloadCPUMilli(wCommitted); gotMilli != 1500 {
		t.Fatalf("committed pod sidecar WorkloadCPUMilli = %d, want 1500", gotMilli)
	}
	if wCommitted.Spec.MemoryMib != 384 {
		t.Fatalf("committed pod sidecar MemoryMib = %d, want 384", wCommitted.Spec.MemoryMib)
	}

	storeNativeSidecar := cache.NewStore(false)
	syncerNative := NewClusterSyncer(nil, storeNativeSidecar, "")
	syncerNative.HandlePodUpsert(&unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata": map[string]any{
			"name":      "pod-native-sidecar",
			"namespace": "prod-core",
		},
		"spec": map[string]any{
			"initContainers": []any{
				map[string]any{
					"name":  "init-once",
					"image": "busybox:1.36",
					"resources": map[string]any{
						"requests": map[string]any{"cpu": "100m", "memory": "32Mi"},
					},
				},
				map[string]any{
					"name":          "envoy-sidecar",
					"image":         "envoy:1.30",
					"restartPolicy": "Always",
					"resources": map[string]any{
						"requests": map[string]any{"cpu": "250m", "memory": "64Mi"},
					},
				},
			},
			"containers": []any{
				map[string]any{
					"name":  "app",
					"image": "nginx:1.27",
					"resources": map[string]any{
						"requests": map[string]any{"cpu": "1000m", "memory": "256Mi"},
					},
				},
			},
		},
	}})
	wNative, ok := storeNativeSidecar.GetWorkload("prod-core", "pod-native-sidecar")
	if !ok || wNative.Spec == nil {
		t.Fatalf("expected pod-native-sidecar in store, got ok=%v", ok)
	}
	if gotMilli := storeNativeSidecar.WorkloadCPUMilli(wNative); gotMilli != 1250 {
		t.Fatalf("native sidecar WorkloadCPUMilli = %d, want 1250", gotMilli)
	}
	if wNative.Spec.MemoryMib != 320 {
		t.Fatalf("native sidecar MemoryMib = %d, want 320", wNative.Spec.MemoryMib)
	}

	buildOrderedSidecarPod := func(name string, sidecarFirst bool) *unstructured.Unstructured {
		sidecarInit := map[string]any{
			"name":          "envoy-sidecar",
			"image":         "envoy:1.30",
			"restartPolicy": "Always",
			"resources": map[string]any{
				"requests": map[string]any{"cpu": "250m", "memory": "64Mi"},
			},
		}
		bigInit := map[string]any{
			"name":  "init-big",
			"image": "busybox:1.36",
			"resources": map[string]any{
				"requests": map[string]any{"cpu": "2000m", "memory": "512Mi"},
			},
		}
		inits := []any{bigInit, sidecarInit}
		if sidecarFirst {
			inits = []any{sidecarInit, bigInit}
		}
		return &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "v1",
			"kind":       "Pod",
			"metadata": map[string]any{
				"name":      name,
				"namespace": "prod-core",
			},
			"spec": map[string]any{
				"initContainers": inits,
				"containers": []any{
					map[string]any{
						"name":  "app",
						"image": "nginx:1.27",
						"resources": map[string]any{
							"requests": map[string]any{"cpu": "1000m", "memory": "256Mi"},
						},
					},
				},
			},
		}}
	}

	storeSidecarBeforeInit := cache.NewStore(false)
	syncerSidecarBeforeInit := NewClusterSyncer(nil, storeSidecarBeforeInit, "")
	syncerSidecarBeforeInit.HandlePodUpsert(buildOrderedSidecarPod("pod-sidecar-before-init", true))
	wBefore, ok := storeSidecarBeforeInit.GetWorkload("prod-core", "pod-sidecar-before-init")
	if !ok || wBefore.Spec == nil {
		t.Fatalf("expected pod-sidecar-before-init in store, got ok=%v", ok)
	}
	if gotMilli := storeSidecarBeforeInit.WorkloadCPUMilli(wBefore); gotMilli != 2250 {
		t.Fatalf("sidecar before regular init WorkloadCPUMilli = %d, want 2250", gotMilli)
	}
	if wBefore.Spec.MemoryMib != 576 {
		t.Fatalf("sidecar before regular init MemoryMib = %d, want 576", wBefore.Spec.MemoryMib)
	}

	storeInitBeforeSidecar := cache.NewStore(false)
	syncerInitBeforeSidecar := NewClusterSyncer(nil, storeInitBeforeSidecar, "")
	syncerInitBeforeSidecar.HandlePodUpsert(buildOrderedSidecarPod("pod-init-before-sidecar", false))
	wAfter, ok := storeInitBeforeSidecar.GetWorkload("prod-core", "pod-init-before-sidecar")
	if !ok || wAfter.Spec == nil {
		t.Fatalf("expected pod-init-before-sidecar in store, got ok=%v", ok)
	}
	if gotMilli := storeInitBeforeSidecar.WorkloadCPUMilli(wAfter); gotMilli != 2000 {
		t.Fatalf("regular init before sidecar WorkloadCPUMilli = %d, want 2000", gotMilli)
	}
	if wAfter.Spec.MemoryMib != 512 {
		t.Fatalf("regular init before sidecar MemoryMib = %d, want 512", wAfter.Spec.MemoryMib)
	}

	storeFractional := cache.NewStore(false)
	syncerFractional := NewClusterSyncer(nil, storeFractional, "")
	syncerFractional.HandlePodUpsert(&unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata": map[string]any{
			"name":      "pod-fractional-mib-sum",
			"namespace": "prod-core",
		},
		"spec": map[string]any{
			"initContainers": []any{
				map[string]any{
					"name":          "envoy-sidecar",
					"image":         "envoy:1.30",
					"restartPolicy": "Always",
					"resources": map[string]any{
						"requests": map[string]any{"cpu": "250m", "memory": "66048Ki"},
					},
				},
				map[string]any{
					"name":  "init-big",
					"image": "busybox:1.36",
					"resources": map[string]any{
						"requests": map[string]any{"cpu": "2000m", "memory": "524800Ki"},
					},
				},
			},
			"containers": []any{
				map[string]any{
					"name":  "app",
					"image": "nginx:1.27",
					"resources": map[string]any{
						"requests": map[string]any{"cpu": "1000m", "memory": "256Mi"},
					},
				},
			},
		},
	}})
	wFrac, ok := storeFractional.GetWorkload("prod-core", "pod-fractional-mib-sum")
	if !ok || wFrac.Spec == nil {
		t.Fatalf("expected pod-fractional-mib-sum in store, got ok=%v", ok)
	}
	if gotMilli := storeFractional.WorkloadCPUMilli(wFrac); gotMilli != 2250 {
		t.Fatalf("fractional MiB pod WorkloadCPUMilli = %d, want 2250", gotMilli)
	}
	if wFrac.Spec.MemoryMib != 577 {
		t.Fatalf("fractional MiB pod MemoryMib = %d, want 577", wFrac.Spec.MemoryMib)
	}

	storeFractionalContainers := cache.NewStore(false)
	syncerFractionalContainers := NewClusterSyncer(nil, storeFractionalContainers, "")
	syncerFractionalContainers.HandlePodUpsert(&unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata": map[string]any{
			"name":      "pod-fractional-containers",
			"namespace": "prod-core",
		},
		"spec": map[string]any{
			"containers": []any{
				map[string]any{
					"name":  "app",
					"image": "nginx:1.27",
					"resources": map[string]any{
						"requests": map[string]any{"cpu": "500m", "memory": "1536Ki"},
					},
				},
				map[string]any{
					"name":  "sidecar",
					"image": "envoy:1.30",
					"resources": map[string]any{
						"requests": map[string]any{"cpu": "500m", "memory": "1536Ki"},
					},
				},
			},
		},
	}})
	wFracContainers, ok := storeFractionalContainers.GetWorkload("prod-core", "pod-fractional-containers")
	if !ok || wFracContainers.Spec == nil {
		t.Fatalf("expected pod-fractional-containers in store, got ok=%v", ok)
	}
	if wFracContainers.Spec.MemoryMib != 3 {
		t.Fatalf("fractional containers MemoryMib = %d, want 3", wFracContainers.Spec.MemoryMib)
	}
}
