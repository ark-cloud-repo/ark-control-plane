package main

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	"github.com/ark-cloud-os/ark-control-plane/pkg/images"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
)

func TestBuildProductionImageSSRFPolicyBlocksAllNodeIPsAndUnsynced(t *testing.T) {
	ctx := context.Background()
	store := cache.NewStore(true)
	store.UpsertNode(&arkv1.Node{
		Name:           "ark-lab-01",
		InternalIp:     "192.168.200.72",
		CpuCores:       8,
		MemoryTotalMib: 16384,
		Ready:          true,
	})
	store.SetNodeInternalIPs("ark-lab-01", []string{"192.168.200.72", "10.96.0.72"})

	synced := false
	policy, err := buildProductionImageSSRFPolicy(
		true,
		false,
		"192.168.200.0/24,10.0.0.0/8",
		true,
		func() bool { return synced },
		store,
	)
	if err != nil {
		t.Fatalf("buildProductionImageSSRFPolicy: %v", err)
	}

	if _, _, _, err := images.ResolveAndSelectPinnedIP(ctx, "https://192.168.200.55/ok.qcow2", policy); !errors.Is(err, images.ErrSSRFBlockedTarget) {
		t.Fatalf("expected ErrSSRFBlockedTarget while node list unsynced, got %v", err)
	}

	synced = true
	for _, nodeIP := range []string{"192.168.200.72", "10.96.0.72"} {
		if _, _, _, err := images.ResolveAndSelectPinnedIP(ctx, "https://"+nodeIP+":30443/api.qcow2", policy); !errors.Is(err, images.ErrSSRFBlockedTarget) {
			t.Fatalf("expected node IP %s blocked even when allowLAN=true, got %v", nodeIP, err)
		}
	}

	if _, _, cls, err := images.ResolveAndSelectPinnedIP(ctx, "https://192.168.200.55/ok.qcow2", policy); err != nil || cls != images.IPClassPrivateLAN {
		t.Fatalf("expected non-node LAN IP allowed once synced, cls=%v err=%v", cls, err)
	}

	if _, parseErr := buildProductionImageSSRFPolicy(false, false, "not-a-cidr", true, func() bool { return true }, store); parseErr == nil || !strings.Contains(parseErr.Error(), "parse CIDR") {
		t.Fatalf("expected CIDR parse failure, got %v", parseErr)
	}
}
