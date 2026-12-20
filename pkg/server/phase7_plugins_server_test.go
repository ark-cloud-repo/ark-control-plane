package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	"github.com/ark-cloud-os/ark-control-plane/pkg/gitengine"
	"github.com/ark-cloud-os/ark-control-plane/pkg/validator"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"github.com/ark-cloud-os/ark-proto/gen/go/ark/v1/arkv1connect"
)

func TestPhase7PluginAndSiblingServicesConnectRPC(t *testing.T) {
	ctx := context.Background()
	store := cache.NewStore(true)
	eng, err := gitengine.NewMemory(gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("NewMemory: %v", err)
	}
	val := validator.NewValidator(store, validator.StandaloneDryRunner{})
	srv := NewServer(store, eng, val, nil, nil)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	pluginClient := arkv1connect.NewPluginServiceClient(http.DefaultClient, ts.URL)
	cfgClient := arkv1connect.NewPluginConfigServiceClient(http.DefaultClient, ts.URL)
	dnsClient := arkv1connect.NewDnsDhcpServiceClient(http.DefaultClient, ts.URL)
	faasClient := arkv1connect.NewFaasServiceClient(http.DefaultClient, ts.URL)
	migClient := arkv1connect.NewMigrationServiceClient(http.DefaultClient, ts.URL)

	listResp, err := pluginClient.ListPlugins(ctx, connect.NewRequest(&arkv1.ListPluginsRequest{}))
	if err != nil {
		t.Fatalf("ListPlugins: %v", err)
	}
	if len(listResp.Msg.Plugins) != 4 {
		t.Fatalf("expected 4 embedded plugins, got %d", len(listResp.Msg.Plugins))
	}

	enResp, err := pluginClient.EnablePlugin(ctx, connect.NewRequest(&arkv1.EnablePluginRequest{
		Id:         "ai-jev-mcp",
		ConfigJson: `{"defaultTenant":"prod","dryRunOnly":true}`,
		SecretValues: map[string]string{
			"GEMINI_API_KEY": "top-secret-key",
		},
	}))
	if err != nil {
		t.Fatalf("EnablePlugin: %v", err)
	}
	if enResp.Msg.Plugin.Status != arkv1.PluginStatus_PLUGIN_STATUS_ACTIVE {
		t.Fatalf("expected ACTIVE in standalone mode, got %v", enResp.Msg.Plugin.Status)
	}

	_, err = cfgClient.UpdatePluginConfig(ctx, connect.NewRequest(&arkv1.UpdatePluginConfigRequest{
		Id:         "ai-jev-mcp",
		ConfigJson: `{"GEMINI_API_KEY":"leak"}`,
	}))
	if err == nil || connect.CodeOf(err) != connect.CodeInvalidArgument || !strings.Contains(err.Error(), "SECRET_IN_PLAINTEXT_CONFIG_FORBIDDEN") {
		t.Fatalf("expected SECRET_IN_PLAINTEXT_CONFIG_FORBIDDEN, got %v", err)
	}

	disResp, err := pluginClient.DisablePlugin(ctx, connect.NewRequest(&arkv1.DisablePluginRequest{Id: "ai-jev-mcp"}))
	if err != nil || disResp.Msg.Plugin.Status != arkv1.PluginStatus_PLUGIN_STATUS_DISABLED {
		t.Fatalf("DisablePlugin: resp=%+v err=%v", disResp, err)
	}

	if _, err := dnsClient.GetDnsDhcpStatus(ctx, connect.NewRequest(&arkv1.GetDnsDhcpStatusRequest{})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("expected FailedPrecondition for inactive ext-dns-dhcp, got %v", err)
	}
	if _, err := faasClient.ListFaasFunctions(ctx, connect.NewRequest(&arkv1.ListFaasFunctionsRequest{})); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("expected FailedPrecondition for inactive faas-kata, got %v", err)
	}
	migList, err := migClient.ListMigrations(ctx, connect.NewRequest(&arkv1.ListMigrationsRequest{}))
	if err != nil || len(migList.Msg.Jobs) != 0 {
		t.Fatalf("expected empty migration list, got %+v err=%v", migList, err)
	}
}
