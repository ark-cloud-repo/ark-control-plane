package clusterjoin

import (
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"gopkg.in/yaml.v3"
)

func TestCreateAndSingleUseExchange(t *testing.T) {
	mgr := NewManager("https://10.10.0.10:6443", "https://10.10.0.10:8443", "sha256:deadbeef")
	tokResp, err := mgr.CreateToken(arkv1.NodeJoinRole_NODE_JOIN_ROLE_ALL_IN_ONE, "ark-node-01", 0)
	if err != nil {
		t.Fatalf("CreateToken: %v", err)
	}
	if tokResp.Token == "" || !strings.HasPrefix(tokResp.JoinUrl, "https://10.10.0.10:8443/api/v1/cluster/join?token=") {
		t.Fatalf("unexpected token response: %+v", tokResp)
	}
	if tokResp.CaFingerprint != "sha256:deadbeef" {
		t.Fatalf("unexpected fingerprint: %q", tokResp.CaFingerprint)
	}

	var wg sync.WaitGroup
	var successCount int
	var mu sync.Mutex
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, exErr := mgr.ExchangeToken(JoinExchangeRequest{
				Token:    tokResp.Token,
				Hostname: "ark-node-01",
				IpCidr:   "10.10.0.11/24",
				Gateway:  "10.10.0.1",
				Dns:      StringList{"1.1.1.1", "8.8.8.8"},
			})
			if exErr == nil && resp != nil {
				mu.Lock()
				successCount++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if successCount != 1 {
		t.Fatalf("expected exactly 1 atomic exchange success, got %d", successCount)
	}

	if _, err := mgr.ExchangeToken(JoinExchangeRequest{Token: tokResp.Token, Hostname: "ark-node-01"}); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("expected ErrInvalidToken on second attempt, got %v", err)
	}
}

func TestTokenTTLPruningAndRoleProfiles(t *testing.T) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	mgr := NewManager("https://cp.ark.local:6443", "https://cp.ark.local:8443", "sha256:abc")
	mgr.nowFn = func() time.Time { return now }

	expTok, err := mgr.CreateToken(arkv1.NodeJoinRole_NODE_JOIN_ROLE_WORKER_ONLY, "", 5*time.Minute)
	if err != nil {
		t.Fatalf("CreateToken expired case: %v", err)
	}
	now = now.Add(6 * time.Minute)
	if _, err := mgr.ExchangeToken(JoinExchangeRequest{Token: expTok.Token, Hostname: "w1"}); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("expected pruned expired token error, got %v", err)
	}

	cases := []struct {
		role            arkv1.NodeJoinRole
		wantType        string
		wantAllowSched  *bool
		wantLabelKeys   []string
		disk            string
		expectDiskField string
	}{
		{
			role:           arkv1.NodeJoinRole_NODE_JOIN_ROLE_ALL_IN_ONE,
			wantType:       "controlplane",
			wantAllowSched: ptrBool(true),
			wantLabelKeys:  []string{"ark.cloud/role-controller", "ark.cloud/role-network-gw", "ark.cloud/role-compute", "ark.cloud/role-storage", "kube-ovn/role"},
		},
		{
			role:            arkv1.NodeJoinRole_NODE_JOIN_ROLE_MASTER_ONLY,
			wantType:        "controlplane",
			wantAllowSched:  ptrBool(false),
			wantLabelKeys:   []string{"ark.cloud/role-controller", "ark.cloud/role-network-gw", "kube-ovn/role"},
			disk:            "/dev/nvme0n1",
			expectDiskField: "/dev/nvme0n1",
		},
		{
			role:          arkv1.NodeJoinRole_NODE_JOIN_ROLE_WORKER_ONLY,
			wantType:      "worker",
			wantLabelKeys: []string{"ark.cloud/role-compute", "ark.cloud/role-storage"},
		},
	}

	for _, tc := range cases {
		tok, err := mgr.CreateToken(tc.role, "", 2*time.Hour)
		if err != nil {
			t.Fatalf("CreateToken(%v): %v", tc.role, err)
		}
		resp, err := mgr.ExchangeToken(JoinExchangeRequest{
			Token:    tok.Token,
			Hostname: "node-test",
			Disk:     tc.disk,
		})
		if err != nil {
			t.Fatalf("ExchangeToken(%v): %v", tc.role, err)
		}
		var parsed talosMachineConfig
		if err := yaml.Unmarshal([]byte(resp.MachineConfigYAML), &parsed); err != nil {
			t.Fatalf("unmarshal YAML: %v", err)
		}
		if parsed.Machine.Type != tc.wantType {
			t.Fatalf("%v: got machine.type=%q, want %q", tc.role, parsed.Machine.Type, tc.wantType)
		}
		if parsed.Machine.Install.Image != TalosInstallerImage {
			t.Fatalf("unexpected installer image: %q", parsed.Machine.Install.Image)
		}
		if parsed.Cluster.Network.CNI.Name != "none" {
			t.Fatalf("expected cni none, got %q", parsed.Cluster.Network.CNI.Name)
		}
		if len(parsed.Machine.Kubelet.ExtraMounts) != 8 {
			t.Fatalf("expected 8 kube-ovn extraMounts, got %d", len(parsed.Machine.Kubelet.ExtraMounts))
		}
		for _, m := range parsed.Machine.Kubelet.ExtraMounts {
			if m.Source != "/etc/cni/net.d" && (len(m.Source) < 5 || m.Source[:5] != "/var/") {
				t.Fatalf("mount source %q is not writable under Talos immutable rootfs", m.Source)
			}
		}
		if tc.wantAllowSched != nil {
			if parsed.Cluster.AllowSchedulingOnControlPlanes == nil || *parsed.Cluster.AllowSchedulingOnControlPlanes != *tc.wantAllowSched {
				t.Fatalf("%v: unexpected allowSchedulingOnControlPlanes: %v", tc.role, parsed.Cluster.AllowSchedulingOnControlPlanes)
			}
		}
		for _, k := range tc.wantLabelKeys {
			if _, ok := parsed.Machine.NodeLabels[k]; !ok {
				t.Fatalf("%v: missing label %s", tc.role, k)
			}
		}
		if tc.expectDiskField != "" {
			if parsed.Machine.Install.Disk != tc.expectDiskField {
				t.Fatalf("expected install.disk %q, got %q", tc.expectDiskField, parsed.Machine.Install.Disk)
			}
		} else if parsed.Machine.Install.DiskSelector == nil || parsed.Machine.Install.DiskSelector.Size == "" {
			t.Fatalf("expected default diskSelector")
		}
	}
}

func TestValidationAndRoleMismatch(t *testing.T) {
	mgr := NewManager("https://cp.ark.local:6443", "", "")
	tok, err := mgr.CreateToken(arkv1.NodeJoinRole_NODE_JOIN_ROLE_WORKER_ONLY, "", 0)
	if err != nil {
		t.Fatalf("CreateToken: %v", err)
	}

	if _, err := mgr.ExchangeToken(JoinExchangeRequest{Token: tok.Token, Hostname: "bad\nhost"}); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("expected ErrInvalidRequest for invalid hostname, got %v", err)
	}
	if _, err := mgr.ExchangeToken(JoinExchangeRequest{Token: tok.Token, Hostname: "node-1", Role: "MASTER_ONLY"}); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("expected ErrInvalidRequest for role escalation mismatch, got %v", err)
	}

	var req JoinExchangeRequest
	if err := json.Unmarshal([]byte(`{"token":"t","hostname":"n1","dns":"1.1.1.1, 8.8.8.8"}`), &req); err != nil {
		t.Fatalf("unmarshal csv dns: %v", err)
	}
	if len(req.Dns) != 2 || req.Dns[0] != "1.1.1.1" || req.Dns[1] != "8.8.8.8" {
		t.Fatalf("unexpected dns list: %+v", req.Dns)
	}
}

func ptrBool(v bool) *bool {
	return &v
}
