package k8s

import (
	"bytes"
	"strings"
	"testing"

	"github.com/ark-cloud-os/ark-control-plane/pkg/adapters"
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
