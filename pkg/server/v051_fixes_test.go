package server

import (
	"context"
	"math"
	"path/filepath"
	"strconv"
	"sync"
	"testing"

	"connectrpc.com/connect"
	"github.com/ark-cloud-os/ark-control-plane/pkg/adapters"
	"github.com/ark-cloud-os/ark-control-plane/pkg/auth"
	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	"github.com/ark-cloud-os/ark-control-plane/pkg/gitengine"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
)

func TestUpdateSubnetSerializesSeqUnderGitLeaseAndRejectsOverflow(t *testing.T) {
	ctx := context.Background()
	eng, err := gitengine.OpenBare(filepath.Join(t.TempDir(), "state.git"), gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("OpenBare: %v", err)
	}
	st := cache.NewStore(true)
	subYAML, err := adapters.BuildSubnetYAML(cache.DefaultTenant, "sub-seq", map[string]any{
		"id":           "sub-seq",
		"vpc_id":       "vpc-1",
		"cidr_block":   "10.20.10.0/24",
		"gateway_ip":   "10.20.10.1",
		"nat_outgoing": false,
	})
	if err != nil {
		t.Fatalf("BuildSubnetYAML: %v", err)
	}
	p, _ := adapters.ManifestPath(cache.DefaultTenant, arkv1.ResourceKind_RESOURCE_KIND_SUBNET, "sub-seq")
	if _, _, cErr := eng.CommitBundle(ctx, "admin@ark", "127.0.0.1", cache.DefaultTenant, "seed", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil, []gitengine.BundleOp{{Path: p, Content: subYAML}}); cErr != nil {
		t.Fatalf("CommitBundle seed: %v", cErr)
	}
	st.UpsertSubnetWithManaged(&arkv1.Subnet{
		Id:          "sub-seq",
		TenantId:    cache.DefaultTenant,
		VpcId:       "vpc-1",
		Name:        "sub-seq",
		CidrBlock:   "10.20.10.0/24",
		GatewayIp:   "10.20.10.1",
		NatOutgoing: false,
	}, true)

	svc := &services{store: st, engine: eng}
	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for _, nat := range []bool{true, false} {
		wg.Add(1)
		go func(v bool) {
			defer wg.Done()
			_, uErr := svc.UpdateSubnet(ctx, connect.NewRequest(&arkv1.UpdateSubnetRequest{
				TenantId:    cache.DefaultTenant,
				Id:          "sub-seq",
				NatOutgoing: v,
			}))
			errs <- uErr
		}(nat)
	}
	wg.Wait()
	close(errs)
	for uErr := range errs {
		if uErr != nil {
			t.Fatalf("concurrent UpdateSubnet error: %v", uErr)
		}
	}

	files, err := eng.CurrentTreeFiles()
	if err != nil {
		t.Fatalf("CurrentTreeFiles: %v", err)
	}
	doc, err := adapters.ParseManifest(files[p])
	if err != nil {
		t.Fatalf("ParseManifest: %v", err)
	}
	seq, err := strconv.ParseUint(doc.Metadata.Annotations["ark.cloud/update-seq"], 10, 64)
	if err != nil || seq != 2 {
		t.Fatalf("expected serialized update-seq 2 after two updates, got %q (err=%v)", doc.Metadata.Annotations["ark.cloud/update-seq"], err)
	}

	maxYAML, err := adapters.BuildSubnetYAML(cache.DefaultTenant, "sub-seq", map[string]any{
		"id":           "sub-seq",
		"vpc_id":       "vpc-1",
		"cidr_block":   "10.20.10.0/24",
		"gateway_ip":   "10.20.10.1",
		"nat_outgoing": true,
		"update_seq":   uint64(math.MaxUint64),
	})
	if err != nil {
		t.Fatalf("BuildSubnetYAML max: %v", err)
	}
	if _, _, cErr := eng.CommitBundle(ctx, "admin@ark", "127.0.0.1", cache.DefaultTenant, "set-max", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, nil, []gitengine.BundleOp{{Path: p, Content: maxYAML}}); cErr != nil {
		t.Fatalf("CommitBundle max: %v", cErr)
	}
	_, err = svc.UpdateSubnet(ctx, connect.NewRequest(&arkv1.UpdateSubnetRequest{
		TenantId:    cache.DefaultTenant,
		Id:          "sub-seq",
		NatOutgoing: false,
	}))
	if connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("expected CodeFailedPrecondition on uint64 overflow, got %v", err)
	}
}

func TestListActivitiesScopesPluginEventsAndChecksRole(t *testing.T) {
	ctx := context.Background()
	eng, err := gitengine.OpenBare(filepath.Join(t.TempDir(), "state.git"), gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("OpenBare: %v", err)
	}
	st := cache.NewStore(true)
	svc := &services{store: st, engine: eng, requireAuth: true}

	if _, _, err := eng.CommitBundle(ctx, "admin@ark", "127.0.0.1", "system", "Enable ai-jev-mcp", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, []*arkv1.ActionItem{{
		ActionType: arkv1.ActionType_ACTION_TYPE_ENABLE_PLUGIN,
		TargetKind: "Plugin",
		TargetName: "ai-jev-mcp",
		StateLabel: "Synced",
	}}, []gitengine.BundleOp{{Path: "plugins/.gitkeep", Content: nil}}); err != nil {
		t.Fatalf("CommitBundle plugin: %v", err)
	}
	for i := 0; i < 35; i++ {
		if _, _, err := eng.CommitBundle(ctx, "admin@ark", "127.0.0.1", "other-tenant", "Create vm", arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED, "", nil, []*arkv1.ActionItem{{
			ActionType: arkv1.ActionType_ACTION_TYPE_CREATE_VM,
			TargetKind: "VirtualMachine",
			TargetName: "vm-" + strconv.Itoa(i),
			StateLabel: "Synced",
		}}, []gitengine.BundleOp{{Path: "tenants/other-tenant/.gitkeep", Content: nil}}); err != nil {
			t.Fatalf("CommitBundle vm %d: %v", i, err)
		}
	}

	viewerCtx := auth.WithIdentity(ctx, auth.Identity{Actor: "viewer@ark", Groups: []string{"ark:viewer"}, Authenticated: true})
	if _, err := svc.ListActivities(viewerCtx, connect.NewRequest(&arkv1.ListActivitiesRequest{TenantId: "system", Query: "plugin", Limit: 30})); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("expected CodePermissionDenied for viewer on system activities, got %v", err)
	}

	adminCtx := auth.WithIdentity(ctx, auth.Identity{Actor: "admin@ark", Groups: []string{"system:masters"}, Authenticated: true})
	resp, err := svc.ListActivities(adminCtx, connect.NewRequest(&arkv1.ListActivitiesRequest{
		TenantId: "system",
		Query:    "plugin",
		Limit:    30,
	}))
	if err != nil {
		t.Fatalf("ListActivities plugin admin: %v", err)
	}
	if len(resp.Msg.Events) != 1 || resp.Msg.Events[0].Title != "Enable ai-jev-mcp" {
		t.Fatalf("expected only plugin activity surviving 35 other-tenant commits, got %+v", resp.Msg.Events)
	}
}
