package dnsbridge

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	"github.com/ark-cloud-os/ark-control-plane/pkg/gitengine"
	"github.com/ark-cloud-os/ark-control-plane/pkg/plugins"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
)

func TestBuildTenantLeaseSnapshotAndBridgeCalls(t *testing.T) {
	ctx := context.Background()
	store := cache.NewStore(true)
	store.UpsertSubnet(&arkv1.Subnet{
		Id:        "sub-app",
		TenantId:  "prod",
		VpcId:     "vpc-prod",
		CidrBlock: "10.10.1.0/24",
		GatewayIp: "10.10.1.1",
		VlanId:    110,
	})
	store.UpsertWorkload(&arkv1.Workload{
		Id:       "vm-web-1",
		Name:     "web-1",
		TenantId: "prod",
		Kind:     arkv1.WorkloadKind_WORKLOAD_KIND_VM,
		Spec: &arkv1.WorkloadSpec{
			Nics: []*arkv1.NetworkAttachment{
				{NicName: "net0", SubnetId: "sub-app", IpAddress: "10.10.1.10", MacAddress: "52:54:00:aa:bb:01"},
			},
		},
	})

	zone, protoLeases, wireLeases := BuildTenantLeaseSnapshot(store, "prod", "", "", "prod.ark.internal", 3600)
	if zone != "prod.ark.internal" || len(protoLeases) != 1 || len(wireLeases) != 1 {
		t.Fatalf("unexpected snapshot: zone=%s proto=%d wire=%d", zone, len(protoLeases), len(wireLeases))
	}
	if wireLeases[0].SubnetID != 110 || wireLeases[0].Hostname != "web-1" || wireLeases[0].IP != "10.10.1.10" {
		t.Fatalf("unexpected lease: %+v", wireLeases[0])
	}

	var gotAuth string
	var syncHits int
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		switch r.URL.Path {
		case "/status":
			now := time.Now().UTC()
			_ = json.NewEncoder(w).Encode(WireSyncStatus{
				Zone:         "prod.ark.internal",
				LeaseCount:   1,
				LastSerial:   2026122001,
				LastSyncedAt: &now,
				Targets:      []WireTargetStatus{{Target: "coredns", Configured: true, Synced: true}},
			})
		case "/preview":
			_ = json.NewEncoder(w).Encode(WireSyncReport{
				Zone:         "prod.ark.internal",
				Serial:       2026122002,
				LeaseCount:   1,
				KeaConfig:    json.RawMessage(`{"Dhcp4":{}}`),
				CoreDNSZone:  "$ORIGIN prod.ark.internal.",
				PowerDNSBody: json.RawMessage(`{"rrsets":[]}`),
			})
		case "/sync":
			syncHits++
			_ = json.NewEncoder(w).Encode(WireSyncReport{
				Zone:       "prod.ark.internal",
				Serial:     2026122002,
				LeaseCount: 1,
				Targets:    []WireTargetStatus{{Target: "coredns", Configured: true, Synced: true}},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ts.Close()

	eng, _ := gitengine.NewMemory(gitengine.NewMutexLease())
	pMgr := plugins.NewManager(plugins.ManagerOptions{
		Store:                store,
		Engine:               eng,
		StandaloneAutoSettle: true,
	})
	pMgr.SetEndpointOverride(PluginID, ts.URL)
	if _, _, err := pMgr.EnablePlugin(ctx, "admin", "127.0.0.1", &arkv1.EnablePluginRequest{Id: PluginID}); err != nil {
		t.Fatalf("EnablePlugin: %v", err)
	}
	br := NewBridge(BridgeOptions{Store: store, PluginMgr: pMgr, Debounce: 20 * time.Millisecond})

	st, err := br.GetStatus(ctx)
	if err != nil || st.LastSerial != 2026122001 {
		t.Fatalf("GetStatus: %+v err=%v", st, err)
	}
	if gotAuth == "" || gotAuth[:7] != "Bearer " {
		t.Fatalf("expected Bearer auth header, got %q", gotAuth)
	}
	prev, err := br.Preview(ctx, &arkv1.PreviewDnsDhcpSyncRequest{TenantId: "prod"})
	if err != nil || len(prev.Leases) != 1 || prev.CorednsZone == "" {
		t.Fatalf("Preview: %+v err=%v", prev, err)
	}
	syncResp, err := br.Sync(ctx, &arkv1.TriggerDnsDhcpSyncRequest{TenantId: "prod"})
	if err != nil || syncResp.LeaseCount != 1 {
		t.Fatalf("Sync: %+v err=%v", syncResp, err)
	}

	br.TriggerAutoSyncDebounced("prod")
	time.Sleep(80 * time.Millisecond)
	if syncHits < 2 {
		t.Fatalf("expected debounced auto-sync to fire, hits=%d", syncHits)
	}
}
