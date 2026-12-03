package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	"github.com/ark-cloud-os/ark-control-plane/pkg/consoleproxy"
	"github.com/ark-cloud-os/ark-control-plane/pkg/gitengine"
	"github.com/ark-cloud-os/ark-control-plane/pkg/upgrade"
	"github.com/ark-cloud-os/ark-control-plane/pkg/validator"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"github.com/ark-cloud-os/ark-proto/gen/go/ark/v1/arkv1connect"
	"github.com/gorilla/websocket"
	"google.golang.org/protobuf/types/known/structpb"
)

func newTestHarness(t *testing.T) (*httptest.Server, *cache.Store, *upgrade.Manager) {
	t.Helper()
	ctx := context.Background()
	eng, err := gitengine.OpenBare(filepath.Join(t.TempDir(), "state.git"), gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("OpenBare: %v", err)
	}
	store := cache.NewStore(true)
	if err := store.Seed(ctx, eng); err != nil {
		t.Fatalf("Seed: %v", err)
	}
	val := validator.NewValidator(store, validator.StandaloneDryRunner{})
	upg := upgrade.NewManager(store, eng, nil)
	upg.SetStepDelay(2 * time.Millisecond)
	proxy := consoleproxy.NewProxy([]byte("test-secret-key-for-ark-console"), store, nil)
	srv := NewServer(store, eng, val, upg, proxy)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, store, upg
}

func TestServerTransactionsAndRollback(t *testing.T) {
	ts, store, _ := newTestHarness(t)
	ctx := context.Background()

	txClient := arkv1connect.NewTransactionServiceClient(ts.Client(), ts.URL)
	wlClient := arkv1connect.NewWorkloadServiceClient(ts.Client(), ts.URL)
	actClient := arkv1connect.NewActivityServiceClient(ts.Client(), ts.URL)

	conflictSpec, _ := structpb.NewStruct(map[string]any{
		"vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
		"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.10"}},
	})
	valConflict, err := txClient.ValidateTransaction(ctx, connect.NewRequest(&arkv1.ValidateTransactionRequest{
		Mode: arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Operations: []*arkv1.TransactionOperation{{
			OperationId: "op-1",
			Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
			Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
			TenantId:    "prod-core",
			TargetName:  "conflict-vm",
			Spec:        conflictSpec,
		}},
	}))
	if err != nil {
		t.Fatalf("ValidateTransaction conflict: %v", err)
	}
	if valConflict.Msg.Valid || len(valConflict.Msg.Results) != 1 || valConflict.Msg.Results[0].ErrorCode != "IP_CONFLICT" {
		t.Fatalf("expected IP_CONFLICT, got valid=%v results=%+v", valConflict.Msg.Valid, valConflict.Msg.Results)
	}

	validSpec, _ := structpb.NewStruct(map[string]any{
		"vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
		"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.88"}},
	})
	valOK, err := txClient.ValidateTransaction(ctx, connect.NewRequest(&arkv1.ValidateTransactionRequest{
		Mode: arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Operations: []*arkv1.TransactionOperation{{
			OperationId: "op-2",
			Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
			Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
			TenantId:    "prod-core",
			TargetName:  "edge-worker-01",
			Spec:        validSpec,
		}},
	}))
	if err != nil {
		t.Fatalf("ValidateTransaction valid: %v", err)
	}
	if !valOK.Msg.Valid {
		t.Fatalf("expected valid transaction, got %+v", valOK.Msg.Results)
	}

	commitResp, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode:    arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Comment: "Deploy edge-worker-01",
		Operations: []*arkv1.TransactionOperation{{
			OperationId: "op-2",
			Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
			Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
			TenantId:    "prod-core",
			TargetName:  "edge-worker-01",
			Spec:        validSpec,
		}},
	}))
	if err != nil {
		t.Fatalf("CommitTransaction: %v", err)
	}
	actID := commitResp.Msg.Activity.GetId()
	if actID == "" {
		t.Fatalf("expected activity ID from CommitTransaction")
	}

	gotVM, err := wlClient.GetWorkload(ctx, connect.NewRequest(&arkv1.GetWorkloadRequest{
		TenantId: "prod-core",
		Id:       "edge-worker-01",
	}))
	if err != nil {
		t.Fatalf("GetWorkload: %v", err)
	}
	if gotVM.Msg.Workload.Name != "edge-worker-01" {
		t.Fatalf("unexpected workload: %+v", gotVM.Msg.Workload)
	}
	if _, locked := store.HasIP("10.20.1.88"); !locked {
		t.Fatalf("expected 10.20.1.88 reserved after commit")
	}

	simResp, err := actClient.SimulateRollback(ctx, connect.NewRequest(&arkv1.SimulateRollbackRequest{
		TenantId:   "prod-core",
		ActivityId: actID,
	}))
	if err != nil {
		t.Fatalf("SimulateRollback: %v", err)
	}
	if !simResp.Msg.Impact.SafeDryRunPassed || len(simResp.Msg.Impact.TeardownEffects) == 0 {
		t.Fatalf("unexpected SimulateRollback impact: %+v", simResp.Msg.Impact)
	}

	rbResp, err := actClient.ExecuteRollback(ctx, connect.NewRequest(&arkv1.ExecuteRollbackRequest{
		TenantId:   "prod-core",
		ActivityId: actID,
	}))
	if err != nil {
		t.Fatalf("ExecuteRollback: %v", err)
	}
	if rbResp.Msg.RollbackEvent.Status != arkv1.ActivityStatus_ACTIVITY_STATUS_ROLLED_BACK {
		t.Fatalf("unexpected rollback status: %v", rbResp.Msg.RollbackEvent.Status)
	}

	_, err = wlClient.GetWorkload(ctx, connect.NewRequest(&arkv1.GetWorkloadRequest{
		TenantId: "prod-core",
		Id:       "edge-worker-01",
	}))
	if err == nil {
		t.Fatalf("expected edge-worker-01 to be removed after rollback")
	}
	if _, locked := store.HasIP("10.20.1.88"); locked {
		t.Fatalf("expected 10.20.1.88 released after rollback")
	}
}

func TestServerNodeUpgradeGate(t *testing.T) {
	ts, _, upg := newTestHarness(t)
	ctx := context.Background()
	nodeClient := arkv1connect.NewNodeServiceClient(ts.Client(), ts.URL)

	planResp, err := nodeClient.PlanNodeUpgrade(ctx, connect.NewRequest(&arkv1.PlanNodeUpgradeRequest{
		Name:               "ark-node-01",
		TargetTalosVersion: "v1.9.2",
	}))
	if err != nil {
		t.Fatalf("PlanNodeUpgrade: %v", err)
	}
	plan := planResp.Msg.Plan
	if !plan.RequiresShutdownConfirmation || plan.PlanDigest == "" {
		t.Fatalf("expected confirmation requirement and digest, got %+v", plan)
	}

	_, err = nodeClient.StartNodeUpgrade(ctx, connect.NewRequest(&arkv1.StartNodeUpgradeRequest{
		Name:               "ark-node-01",
		TargetTalosVersion: "v1.9.2",
		PlanDigest:         plan.PlanDigest,
		ConfirmVmShutdown:  false,
	}))
	var connectErr *connect.Error
	if !errors.As(err, &connectErr) || connectErr.Code() != connect.CodeFailedPrecondition {
		t.Fatalf("expected FailedPrecondition when unconfirmed, got %v", err)
	}

	startResp, err := nodeClient.StartNodeUpgrade(ctx, connect.NewRequest(&arkv1.StartNodeUpgradeRequest{
		Name:               "ark-node-01",
		TargetTalosVersion: "v1.9.2",
		PlanDigest:         plan.PlanDigest,
		ConfirmVmShutdown:  true,
	}))
	if err != nil {
		t.Fatalf("StartNodeUpgrade: %v", err)
	}
	upg.Wait(startResp.Msg.UpgradeId)

	nodeResp, err := nodeClient.GetNode(ctx, connect.NewRequest(&arkv1.GetNodeRequest{Name: "ark-node-01"}))
	if err != nil {
		t.Fatalf("GetNode: %v", err)
	}
	if nodeResp.Msg.Node.TalosVersion != "v1.9.2" || nodeResp.Msg.Node.ActiveSlot != "B" {
		t.Fatalf("expected upgraded node v1.9.2 slot B, got %+v", nodeResp.Msg.Node)
	}
}

func TestServerConsoleTicketAndWebSocket(t *testing.T) {
	ts, _, _ := newTestHarness(t)
	ctx := context.Background()
	wlClient := arkv1connect.NewWorkloadServiceClient(ts.Client(), ts.URL)

	ticketResp, err := wlClient.OpenConsoleTicket(ctx, connect.NewRequest(&arkv1.OpenConsoleTicketRequest{
		TenantId:   "prod-core",
		WorkloadId: "api-gateway-01",
		Kind:       arkv1.ConsoleKind_CONSOLE_KIND_SERIAL,
	}))
	if err != nil {
		t.Fatalf("OpenConsoleTicket: %v", err)
	}
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + ticketResp.Msg.WsPath

	conn, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("WebSocket dial: %v", err)
	}
	_, banner, err := conn.ReadMessage()
	if err != nil {
		t.Fatalf("read banner: %v", err)
	}
	if !strings.Contains(string(banner), "api-gateway-01") {
		t.Fatalf("unexpected console banner: %q", string(banner))
	}

	if err := conn.WriteMessage(websocket.TextMessage, []byte("uname -a\n")); err != nil {
		t.Fatalf("write command: %v", err)
	}
	_, output, err := conn.ReadMessage()
	if err != nil {
		t.Fatalf("read uname output: %v", err)
	}
	if !strings.Contains(string(output), "Linux api-gateway-01") {
		t.Fatalf("unexpected uname output: %q", string(output))
	}

	_ = conn.WriteMessage(websocket.TextMessage, []byte("exit\n"))
	_ = conn.Close()

	_, resp, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err == nil || (resp != nil && resp.StatusCode != http.StatusUnauthorized) {
		t.Fatalf("expected single-use ticket rejection on replay, got err=%v resp=%v", err, resp)
	}
}

func TestServerHealthAndCORS(t *testing.T) {
	ts, _, _ := newTestHarness(t)

	healthResp, err := http.Get(ts.URL + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz: %v", err)
	}
	_ = healthResp.Body.Close()
	if healthResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /healthz status = %d", healthResp.StatusCode)
	}

	req, _ := http.NewRequest(http.MethodOptions, ts.URL+"/ark.v1.WorkloadService/ListWorkloads", nil)
	req.Header.Set("Origin", "http://localhost:5173")
	req.Header.Set("Access-Control-Request-Method", "POST")
	corsResp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatalf("OPTIONS CORS: %v", err)
	}
	_ = corsResp.Body.Close()
	if corsResp.StatusCode != http.StatusNoContent {
		t.Fatalf("CORS preflight status = %d", corsResp.StatusCode)
	}
	if corsResp.Header.Get("Access-Control-Allow-Origin") != "http://localhost:5173" {
		t.Fatalf("missing Access-Control-Allow-Origin header: %v", corsResp.Header)
	}
}
