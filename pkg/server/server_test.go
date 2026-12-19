package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/ark-cloud-os/ark-control-plane/pkg/adapters"
	"github.com/ark-cloud-os/ark-control-plane/pkg/auth"
	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	"github.com/ark-cloud-os/ark-control-plane/pkg/clusterjoin"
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

type capturingDialer struct {
	mu     sync.Mutex
	claims *consoleproxy.TicketClaims
	called chan struct{}
	once   sync.Once
}

func (d *capturingDialer) Dial(_ context.Context, claims *consoleproxy.TicketClaims) (io.ReadWriteCloser, error) {
	d.mu.Lock()
	d.claims = claims
	d.mu.Unlock()
	if d.called != nil {
		d.once.Do(func() { close(d.called) })
	}
	return nil, errors.New("dial stopped")
}

func TestServerOptionsAuthGitHookAndConsoleIdentity(t *testing.T) {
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
	dialer := &capturingDialer{called: make(chan struct{})}
	proxy := consoleproxy.NewProxyWithOrigins([]byte("test-secret-key-for-ark-console"), store, dialer, []string{"https://console.ark.local"})

	var hookMu sync.Mutex
	var hookRev string
	var hookTenant string
	var hookPaths []string

	srv := NewServerWithOptions(store, eng, val, upg, proxy, ServerOptions{
		AllowedOrigins: []string{"https://console.ark.local"},
		GitAuthToken:   "secret-git-token",
		PostCommitHook: func(_ context.Context, revisionID, tenantID string, paths []string) {
			hookMu.Lock()
			hookRev = revisionID
			hookTenant = tenantID
			hookPaths = append([]string(nil), paths...)
			hookMu.Unlock()
		},
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	unauthResp, err := http.Get(ts.URL + "/internal/git/state.git/HEAD")
	if err != nil {
		t.Fatalf("GET git HEAD unauth: %v", err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated git request, got %d", unauthResp.StatusCode)
	}

	authReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/internal/git/state.git/HEAD", nil)
	authReq.Header.Set("Authorization", "Bearer secret-git-token")
	authResp, err := ts.Client().Do(authReq)
	if err != nil {
		t.Fatalf("GET git HEAD auth: %v", err)
	}
	_ = authResp.Body.Close()
	if authResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for authenticated git request, got %d", authResp.StatusCode)
	}

	corsReq, _ := http.NewRequest(http.MethodOptions, ts.URL+"/ark.v1.WorkloadService/ListWorkloads", nil)
	corsReq.Header.Set("Origin", "https://console.ark.local")
	corsResp, err := ts.Client().Do(corsReq)
	if err != nil {
		t.Fatalf("OPTIONS custom origin: %v", err)
	}
	_ = corsResp.Body.Close()
	if corsResp.Header.Get("Access-Control-Allow-Origin") != "https://console.ark.local" {
		t.Fatalf("expected custom origin header, got %q", corsResp.Header.Get("Access-Control-Allow-Origin"))
	}

	txClient := arkv1connect.NewTransactionServiceClient(ts.Client(), ts.URL)
	spec, _ := structpb.NewStruct(map[string]any{
		"vcpu": 2, "memory_mib": 2048, "image_ref": "ubuntu:24.04",
		"nics": []any{map[string]any{"nic_name": "eth0", "subnet_id": "subnet-app", "ip_address": "10.20.1.91"}},
	})
	commitResp, err := txClient.CommitTransaction(ctx, connect.NewRequest(&arkv1.CommitTransactionRequest{
		Mode: arkv1.TransactionMode_TRANSACTION_MODE_IMMEDIATE,
		Operations: []*arkv1.TransactionOperation{{
			OperationId: "op-hook",
			Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
			Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
			TenantId:    "prod-core",
			TargetName:  "hook-vm-01",
			Spec:        spec,
		}},
	}))
	if err != nil {
		t.Fatalf("CommitTransaction: %v", err)
	}

	hookMu.Lock()
	gotRev, gotTenant, gotPaths := hookRev, hookTenant, hookPaths
	hookMu.Unlock()
	if gotRev != commitResp.Msg.Receipt.Revision.Id || gotTenant != "prod-core" || len(gotPaths) != 5 ||
		gotPaths[0] != "tenants/prod-core/namespace.yaml" ||
		gotPaths[1] != "tenants/prod-core/virtual-machine/hook-vm-01/manifest.yaml" ||
		gotPaths[2] != "tenants/prod-core/cloudinit-rbac.yaml" ||
		gotPaths[3] != "tenants/prod-core/cdi-importer-deny-egress.yaml" ||
		gotPaths[4] != "tenants/prod-core/cdi-clone-rbac.yaml" {
		t.Fatalf("unexpected post-commit hook args: rev=%q tenant=%q paths=%v", gotRev, gotTenant, gotPaths)
	}

	wlClient := arkv1connect.NewWorkloadServiceClient(ts.Client(), ts.URL)
	ticketReq := connect.NewRequest(&arkv1.OpenConsoleTicketRequest{
		TenantId:   "prod-core",
		WorkloadId: "api-gateway-01",
		Kind:       arkv1.ConsoleKind_CONSOLE_KIND_SERIAL,
	})
	ticketReq.Header().Set("Authorization", "Bearer user:alice@ark.io")
	ticketResp, err := wlClient.OpenConsoleTicket(ctx, ticketReq)
	if err != nil {
		t.Fatalf("OpenConsoleTicket: %v", err)
	}
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + ticketResp.Msg.WsPath
	wsHeader := http.Header{"Origin": []string{"https://console.ark.local"}}
	conn, _, err := websocket.DefaultDialer.Dial(wsURL, wsHeader)
	if err != nil {
		t.Fatalf("WebSocket dial with custom origin: %v", err)
	}
	select {
	case <-dialer.called:
	case <-time.After(5 * time.Second):
		_ = conn.Close()
		t.Fatalf("timed out waiting for console dialer to record ticket claims")
	}
	_ = conn.Close()

	dialer.mu.Lock()
	claims := dialer.claims
	dialer.mu.Unlock()
	if claims == nil || claims.Actor != "alice@ark.io" || len(claims.Groups) == 0 || claims.Groups[0] != "ark:operator" {
		t.Fatalf("expected ticket claims with actor alice@ark.io, got %+v", claims)
	}
}

func TestServerProductionAuthAndClusterJoin(t *testing.T) {
	eng, err := gitengine.OpenBare(filepath.Join(t.TempDir(), "state.git"), gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("OpenBare: %v", err)
	}
	store := cache.NewStore(true)
	val := validator.NewValidator(store, validator.StandaloneDryRunner{})
	upg := upgrade.NewManager(store, eng, nil)
	proxy := consoleproxy.NewProxy([]byte("test-secret-key-for-ark-console"), store, nil)

	tm, err := auth.EnsureTokenManager(t.TempDir(), "")
	if err != nil {
		t.Fatalf("EnsureTokenManager: %v", err)
	}
	pwHash, err := auth.HashPasswordPBKDF2("hunter2-production-pw")
	if err != nil {
		t.Fatalf("HashPasswordPBKDF2: %v", err)
	}
	jm := clusterjoin.NewManager("https://10.0.0.10:6443", "https://10.0.0.10:8443", "sha256:0123456789abcdef")

	srv := NewServerWithOptions(store, eng, val, upg, proxy, ServerOptions{
		GitAuthToken:      "git-secret-tok",
		JoinManager:       jm,
		TokenManager:      tm,
		AdminUser:         "admin",
		AdminPasswordHash: pwHash,
		RequireAuth:       true,
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	nodeClient := arkv1connect.NewNodeServiceClient(ts.Client(), ts.URL)
	if _, err := nodeClient.ListNodes(context.Background(), connect.NewRequest(&arkv1.ListNodesRequest{})); err == nil {
		t.Fatalf("expected unauthenticated RPC to fail")
	}

	wsResp, err := http.Get(ts.URL + "/ws/console?ticket=bad")
	if err != nil {
		t.Fatalf("GET /ws/console: %v", err)
	}
	_ = wsResp.Body.Close()
	if wsResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauthenticated /ws/console, got %d", wsResp.StatusCode)
	}

	meResp, err := http.Get(ts.URL + "/api/v1/auth/me")
	if err != nil {
		t.Fatalf("GET /api/v1/auth/me: %v", err)
	}
	_ = meResp.Body.Close()
	if meResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauthenticated /api/v1/auth/me, got %d", meResp.StatusCode)
	}

	badLogin, err := http.Post(ts.URL+"/api/v1/auth/login", "application/json", strings.NewReader(`{"username":"admin","password":"wrong"}`))
	if err != nil {
		t.Fatalf("POST bad login: %v", err)
	}
	_ = badLogin.Body.Close()
	if badLogin.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on wrong password, got %d", badLogin.StatusCode)
	}

	loginResp, err := http.Post(ts.URL+"/api/v1/auth/login", "application/json", strings.NewReader(`{"username":"admin","password":"hunter2-production-pw"}`))
	if err != nil {
		t.Fatalf("POST login: %v", err)
	}
	defer loginResp.Body.Close()
	if loginResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on valid login, got %d", loginResp.StatusCode)
	}
	var loginData struct {
		Token            string   `json:"token"`
		Actor            string   `json:"actor"`
		Groups           []string `json:"groups"`
		ExpiresAtRFC3339 string   `json:"expires_at_rfc3339"`
	}
	if err := json.NewDecoder(loginResp.Body).Decode(&loginData); err != nil {
		t.Fatalf("decode login response: %v", err)
	}
	if loginData.Token == "" || loginData.Actor != "admin" || loginData.ExpiresAtRFC3339 == "" {
		t.Fatalf("unexpected login response: %+v", loginData)
	}

	meAuthReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/auth/me", nil)
	meAuthReq.Header.Set("Authorization", "Bearer "+loginData.Token)
	meAuthResp, err := ts.Client().Do(meAuthReq)
	if err != nil {
		t.Fatalf("GET /api/v1/auth/me authenticated: %v", err)
	}
	_ = meAuthResp.Body.Close()
	if meAuthResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on authenticated /api/v1/auth/me, got %d", meAuthResp.StatusCode)
	}

	joinTokReq := connect.NewRequest(&arkv1.CreateJoinTokenRequest{
		Role:         arkv1.NodeJoinRole_NODE_JOIN_ROLE_ALL_IN_ONE,
		NodeNameHint: "ark-baremetal-01",
	})
	joinTokReq.Header().Set("Authorization", "Bearer "+loginData.Token)
	joinTokResp, err := nodeClient.CreateJoinToken(context.Background(), joinTokReq)
	if err != nil {
		t.Fatalf("CreateJoinToken: %v", err)
	}
	if joinTokResp.Msg.Token == "" || joinTokResp.Msg.CaFingerprint != "sha256:0123456789abcdef" {
		t.Fatalf("unexpected CreateJoinToken response: %+v", joinTokResp.Msg)
	}

	badJoinBody, _ := json.Marshal(map[string]any{
		"token":    joinTokResp.Msg.Token,
		"hostname": "bad\nhost",
	})
	badJoinResp, err := http.Post(ts.URL+"/api/v1/cluster/join", "application/json", bytes.NewReader(badJoinBody))
	if err != nil {
		t.Fatalf("POST /api/v1/cluster/join bad host: %v", err)
	}
	_ = badJoinResp.Body.Close()
	if badJoinResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for bad join request, got %d", badJoinResp.StatusCode)
	}

	joinBody, _ := json.Marshal(map[string]any{
		"token":    joinTokResp.Msg.Token,
		"hostname": "ark-baremetal-01",
		"ip_cidr":  "10.0.0.11/24",
		"gateway":  "10.0.0.1",
		"dns":      []string{"1.1.1.1"},
	})
	joinResp, err := http.Post(ts.URL+"/api/v1/cluster/join", "application/json", bytes.NewReader(joinBody))
	if err != nil {
		t.Fatalf("POST /api/v1/cluster/join: %v", err)
	}
	defer joinResp.Body.Close()
	if joinResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on join exchange, got %d", joinResp.StatusCode)
	}
	var joinData clusterjoin.JoinExchangeResponse
	if err := json.NewDecoder(joinResp.Body).Decode(&joinData); err != nil {
		t.Fatalf("decode join response: %v", err)
	}
	if !strings.Contains(joinData.MachineConfigYAML, "allowSchedulingOnControlPlanes: true") {
		t.Fatalf("expected controlplane all-in-one yaml, got:\n%s", joinData.MachineConfigYAML)
	}

	replayResp, err := http.Post(ts.URL+"/api/v1/cluster/join", "application/json", bytes.NewReader(joinBody))
	if err != nil {
		t.Fatalf("POST /api/v1/cluster/join replay: %v", err)
	}
	_ = replayResp.Body.Close()
	if replayResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on replayed join token, got %d", replayResp.StatusCode)
	}
}

func TestGitHTTPBasicAndBearerAuth(t *testing.T) {
	eng, err := gitengine.OpenBare(filepath.Join(t.TempDir(), "state.git"), gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("OpenBare: %v", err)
	}
	store := cache.NewStore(true)
	srv := NewServerWithOptions(store, eng, validator.NewValidator(store, validator.StandaloneDryRunner{}), upgrade.NewManager(store, eng, nil), nil, ServerOptions{
		GitAuthToken: "git-secret-tok",
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	gitURL := ts.URL + "/internal/git/state.git/info/refs?service=git-upload-pack"
	unauthResp, err := ts.Client().Get(gitURL)
	if err != nil {
		t.Fatalf("GET unauth git: %v", err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated git request, got %d", unauthResp.StatusCode)
	}

	wrongReq, _ := http.NewRequest(http.MethodGet, gitURL, nil)
	wrongReq.SetBasicAuth("ark", "wrong-secret")
	wrongResp, err := ts.Client().Do(wrongReq)
	if err != nil {
		t.Fatalf("GET wrong basic auth: %v", err)
	}
	_ = wrongResp.Body.Close()
	if wrongResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for wrong basic auth, got %d", wrongResp.StatusCode)
	}

	basicReq, _ := http.NewRequest(http.MethodGet, gitURL, nil)
	basicReq.SetBasicAuth("ark", "git-secret-tok")
	basicResp, err := ts.Client().Do(basicReq)
	if err != nil {
		t.Fatalf("GET basic auth git: %v", err)
	}
	_ = basicResp.Body.Close()
	if basicResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for HTTP Basic Auth git request, got %d", basicResp.StatusCode)
	}

	bearerReq, _ := http.NewRequest(http.MethodGet, gitURL, nil)
	bearerReq.Header.Set("Authorization", "Bearer git-secret-tok")
	bearerResp, err := ts.Client().Do(bearerReq)
	if err != nil {
		t.Fatalf("GET bearer auth git: %v", err)
	}
	_ = bearerResp.Body.Close()
	if bearerResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for Bearer auth git request, got %d", bearerResp.StatusCode)
	}
}

func TestConsoleWebSocketTicketOnlyAuthUnderRequireAuth(t *testing.T) {
	eng, err := gitengine.OpenBare(filepath.Join(t.TempDir(), "state.git"), gitengine.NewMutexLease())
	if err != nil {
		t.Fatalf("OpenBare: %v", err)
	}
	store := cache.NewStore(true)
	if err := store.Seed(context.Background(), eng); err != nil {
		t.Fatalf("Seed: %v", err)
	}
	val := validator.NewValidator(store, validator.StandaloneDryRunner{})
	upg := upgrade.NewManager(store, eng, nil)
	proxy := consoleproxy.NewProxy([]byte("test-secret-key-for-ark-console"), store, nil)

	tm, err := auth.EnsureTokenManager(t.TempDir(), "")
	if err != nil {
		t.Fatalf("EnsureTokenManager: %v", err)
	}
	validJWT, _, err := tm.Sign("admin", auth.DefaultGroups, auth.DefaultTokenTTL)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	srv := NewServerWithOptions(store, eng, val, upg, proxy, ServerOptions{
		TokenManager: tm,
		RequireAuth:  true,
	})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	wlClient := arkv1connect.NewWorkloadServiceClient(ts.Client(), ts.URL)
	unauthRes, unauthErr := wlClient.OpenConsoleTicket(context.Background(), connect.NewRequest(&arkv1.OpenConsoleTicketRequest{
		TenantId:   "prod-core",
		WorkloadId: "api-gateway-01",
		Kind:       arkv1.ConsoleKind_CONSOLE_KIND_SERIAL,
	}))
	if unauthErr == nil || connect.CodeOf(unauthErr) != connect.CodeUnauthenticated {
		t.Fatalf("expected CodeUnauthenticated for OpenConsoleTicket, got res=%+v err=%v", unauthRes, unauthErr)
	}

	for _, path := range []string{"/ws/console", "/ws/console?ticket=bad", "/ws/console?token=" + validJWT} {
		resp, getErr := http.Get(ts.URL + path)
		if getErr != nil {
			t.Fatalf("GET %s: %v", path, getErr)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected 401 on %s, got %d", path, resp.StatusCode)
		}
	}

	authReq := connect.NewRequest(&arkv1.OpenConsoleTicketRequest{
		TenantId:   "prod-core",
		WorkloadId: "api-gateway-01",
		Kind:       arkv1.ConsoleKind_CONSOLE_KIND_SERIAL,
	})
	authReq.Header().Set("Authorization", "Bearer "+validJWT)
	ticketResp, err := wlClient.OpenConsoleTicket(context.Background(), authReq)
	if err != nil {
		t.Fatalf("authenticated OpenConsoleTicket: %v", err)
	}
	if ticketResp.Msg.Ticket == "" || ticketResp.Msg.WsPath != "/ws/console?ticket="+ticketResp.Msg.Ticket {
		t.Fatalf("unexpected OpenConsoleTicket response: %+v", ticketResp.Msg)
	}
	if strings.Contains(ticketResp.Msg.WsPath, "token=") {
		t.Fatalf("WsPath must not contain bearer token query param: %s", ticketResp.Msg.WsPath)
	}

	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + ticketResp.Msg.WsPath
	conn, upgradeResp, err := websocket.DefaultDialer.Dial(wsURL, nil)
	if err != nil {
		status := 0
		if upgradeResp != nil {
			status = upgradeResp.StatusCode
		}
		t.Fatalf("WebSocket dial with single-use ticket only: %v (status=%d)", err, status)
	}
	_, banner, readErr := conn.ReadMessage()
	_ = conn.Close()
	if readErr != nil {
		t.Fatalf("ReadMessage banner: %v", readErr)
	}
	if !strings.Contains(string(banner), "Connected to Ark Serial console") {
		t.Fatalf("unexpected console banner: %q", string(banner))
	}

	_, replayResp, replayErr := websocket.DefaultDialer.Dial(wsURL, nil)
	if replayErr == nil || replayResp == nil || replayResp.StatusCode != http.StatusUnauthorized {
		status := 0
		if replayResp != nil {
			status = replayResp.StatusCode
		}
		t.Fatalf("expected 401 on ticket replay, got err=%v status=%d", replayErr, status)
	}
}

func TestExecuteRollbackRejectsTenantOwnershipMismatchBeforeGitCommit(t *testing.T) {
	ctx := context.Background()
	vpcPath := "tenants/prod-core/vpc/priv/manifest.yaml"
	podPath := "tenants/prod-core/pod/priv/manifest.yaml"
	pluginPath := "tenants/prod-core/plugin/ext-dns-dhcp/manifest.yaml"
	goodOwnerYAML := []byte("apiVersion: kubeovn.io/v1\nkind: Vpc\nmetadata:\n  name: priv\n  annotations:\n    ark.cloud/tenant: prod-core\nspec:\n  cidr_block: 10.90.0.0/16\n")
	goodPodYAML, err := adapters.BuildPodYAML("prod-core", "priv", map[string]any{"vcpu": 1, "memory_mib": 512, "image_ref": "nginx:1.25"})
	if err != nil {
		t.Fatalf("BuildPodYAML: %v", err)
	}
	goodVMYAML, err := adapters.BuildVirtualMachineYAML("prod-core", "priv", map[string]any{"vcpu": 1, "memory_mib": 512, "image_ref": "ubuntu:24.04"})
	if err != nil {
		t.Fatalf("BuildVirtualMachineYAML: %v", err)
	}
	goodPluginPriorYAML, err := adapters.BuildPluginYAML("prod-core", "ext-dns-dhcp", map[string]any{"status": "ACTIVE"})
	if err != nil {
		t.Fatalf("BuildPluginYAML prior: %v", err)
	}
	goodPluginCurYAML, err := adapters.BuildPluginYAML("prod-core", "ext-dns-dhcp", map[string]any{"status": "DISABLED"})
	if err != nil {
		t.Fatalf("BuildPluginYAML cur: %v", err)
	}
	badSingleDoc := []byte("apiVersion: kubeovn.io/v1\nkind: Vpc\nmetadata:\n  name: priv\n  annotations:\n    ark.cloud/tenant: tenant-b\nspec:\n  cidr_block: 10.90.0.0/16\n")
	badMultiDoc := append(append([]byte{}, goodOwnerYAML...), []byte("---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: rogue\n  namespace: tenant-b\n")...)
	badTrailingDoc := append(append([]byte{}, goodOwnerYAML...), []byte("---\n: [broken\n")...)
	badNamespaceYAML := []byte("apiVersion: v1\nkind: Namespace\nmetadata:\n  name: tenant-b\n")
	badPluginPodYAML := []byte("apiVersion: v1\nkind: Pod\nmetadata:\n  name: priv\n  namespace: ark-system\n  annotations:\n    ark.cloud/kind: Plugin\n")
	dupVpcProdYAML := []byte("apiVersion: kubeovn.io/v1\nkind: Vpc\nmetadata:\n  name: priv\n  namespace: prod-core\nspec:\n  cidr_block: 10.90.0.0/16\n")
	dupVpcTenantBYAML := []byte("apiVersion: kubeovn.io/v1\nkind: Vpc\nmetadata:\n  name: priv\n  namespace: tenant-b\nspec:\n  cidr_block: 10.91.0.0/16\n")
	dupPodTenantBYAML := []byte("apiVersion: v1\nkind: Pod\nmetadata:\n  name: priv\n  namespace: tenant-b\nspec:\n  vcpu: 1\n  memory_mib: 512\n  image_ref: nginx:1.25\n")
	vmPath := "tenants/prod-core/virtual-machine/priv/manifest.yaml"
	vpcTenantBPath := "tenants/tenant-b/vpc/priv/manifest.yaml"
	podTenantBPath := "tenants/tenant-b/pod/priv/manifest.yaml"

	for _, tc := range []struct {
		name         string
		manifestPath string
		goodYAML     []byte
		priorYAML    []byte
		priorOps     []gitengine.BundleOp
		deletePath   string
		isPod        bool
	}{
		{name: "single-doc tenant mismatch", manifestPath: vpcPath, goodYAML: goodOwnerYAML, priorYAML: badSingleDoc},
		{name: "second-doc tenant-b configmap", manifestPath: vpcPath, goodYAML: goodOwnerYAML, priorYAML: badMultiDoc},
		{name: "malformed trailing document", manifestPath: vpcPath, goodYAML: goodOwnerYAML, priorYAML: badTrailingDoc},
		{name: "namespace kind contradicting vpc path", manifestPath: vpcPath, goodYAML: goodOwnerYAML, priorYAML: badNamespaceYAML},
		{name: "pod with plugin annotation at vpc path", manifestPath: vpcPath, goodYAML: goodOwnerYAML, priorYAML: badPluginPodYAML},
		{name: "pod with plugin annotation at pod path", manifestPath: podPath, goodYAML: goodPodYAML, priorYAML: badPluginPodYAML, isPod: true},
		{
			name:       "duplicate vpc id via name fallback across tenants",
			priorOps:   []gitengine.BundleOp{{Path: vpcPath, Content: dupVpcProdYAML}, {Path: vpcTenantBPath, Content: dupVpcTenantBYAML}},
			deletePath: vpcTenantBPath,
		},
		{
			name:       "duplicate workload id vm and pod across tenants",
			priorOps:   []gitengine.BundleOp{{Path: vmPath, Content: goodVMYAML}, {Path: podTenantBPath, Content: dupPodTenantBYAML}},
			deletePath: podTenantBPath,
			isPod:      true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			eng, err := gitengine.OpenBare(filepath.Join(t.TempDir(), "state.git"), gitengine.NewMutexLease())
			if err != nil {
				t.Fatalf("OpenBare: %v", err)
			}
			store := cache.NewStore(false)
			val := validator.NewValidator(store, validator.StandaloneDryRunner{})
			upg := upgrade.NewManager(store, eng, nil)
			proxy := consoleproxy.NewProxy([]byte("test-secret-key-for-ark-console"), store, nil)
			srv := NewServer(store, eng, val, upg, proxy)
			ts := httptest.NewServer(srv.Handler())
			t.Cleanup(ts.Close)

			commit1Ops := tc.priorOps
			if len(commit1Ops) == 0 {
				commit1Ops = []gitengine.BundleOp{{Path: tc.manifestPath, Content: tc.priorYAML}}
			}
			ev1, rev1, err := eng.CommitBundle(
				ctx,
				"admin@ark",
				"127.0.0.1",
				"prod-core",
				"Create priv prior state",
				arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED,
				"",
				&arkv1.ValidationTiming{PreflightUs: 10, DryRunMs: 1, ReconcileMs: 1},
				nil,
				commit1Ops,
			)
			if err != nil {
				t.Fatalf("CommitBundle 1: %v", err)
			}
			store.RecordActivity(ev1)

			ev2, rev2, _, err := eng.CommitWithLeaseCheck(
				ctx,
				"admin@ark",
				"127.0.0.1",
				"prod-core",
				rev1.Id,
				"Fix priv tenant ownership",
				arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED,
				"",
				&arkv1.ValidationTiming{PreflightUs: 10, DryRunMs: 1, ReconcileMs: 1},
				nil,
				func(_ string, _ map[string][]byte, _ func(string) string) (*gitengine.LeaseCommitResult, error) {
					ops := []gitengine.BundleOp{{Path: tc.manifestPath, Content: tc.goodYAML}}
					if tc.deletePath != "" {
						ops = []gitengine.BundleOp{{Path: tc.deletePath, Delete: true}}
					}
					return &gitengine.LeaseCommitResult{
						Ops:            ops,
						PendingBatchID: "batch-pending-1",
						PendingBatch:   json.RawMessage(`{"batch_id":"batch-pending-1"}`),
					}, nil
				},
			)
			if err != nil {
				t.Fatalf("CommitWithLeaseCheck 2: %v", err)
			}
			treeBefore, err := eng.CurrentTreeFiles()
			if err != nil {
				t.Fatalf("CurrentTreeFiles before: %v", err)
			}
			if err := store.SyncFromGitTree(treeBefore, rev2); err != nil {
				t.Fatalf("SyncFromGitTree: %v", err)
			}
			store.RecordActivity(ev2)

			headBefore, err := eng.HeadRevision()
			if err != nil {
				t.Fatalf("HeadRevision before: %v", err)
			}
			pendingBefore, err := eng.ListUnsettledPendingBatches()
			if err != nil || len(pendingBefore) != 1 {
				t.Fatalf("ListUnsettledPendingBatches before = %+v, err=%v", pendingBefore, err)
			}
			actsBefore := store.ListActivities("", "", 0, 100)

			actClient := arkv1connect.NewActivityServiceClient(ts.Client(), ts.URL)
			_, rbErr := actClient.ExecuteRollback(ctx, connect.NewRequest(&arkv1.ExecuteRollbackRequest{
				TenantId:   "prod-core",
				ActivityId: ev2.Id,
			}))
			if rbErr == nil || connect.CodeOf(rbErr) != connect.CodeInternal {
				t.Fatalf("expected CodeInternal on rejected rollback, got %v", rbErr)
			}

			headAfter, err := eng.HeadRevision()
			if err != nil {
				t.Fatalf("HeadRevision after: %v", err)
			}
			if headAfter != headBefore {
				t.Fatalf("ExecuteRollback moved Git HEAD on rejected rollback: before=%s after=%s", headBefore, headAfter)
			}
			treeAfter, err := eng.CurrentTreeFiles()
			if err != nil {
				t.Fatalf("CurrentTreeFiles after: %v", err)
			}
			if len(treeAfter) != len(treeBefore) {
				t.Fatalf("ExecuteRollback mutated Git tree file count: before=%d after=%d", len(treeBefore), len(treeAfter))
			}
			for k, v := range treeBefore {
				if afterV, ok := treeAfter[k]; !ok || !bytes.Equal(v, afterV) {
					t.Fatalf("ExecuteRollback mutated Git tree entry %q", k)
				}
			}
			pendingAfter, err := eng.ListUnsettledPendingBatches()
			if err != nil || len(pendingAfter) != 1 || pendingAfter[0].BatchID != "batch-pending-1" {
				t.Fatalf("ExecuteRollback altered pending batches on rejected rollback: %+v, err=%v", pendingAfter, err)
			}
			if tc.isPod {
				if wl, ok := store.GetWorkload("prod-core", "priv"); !ok || wl.TenantId != "prod-core" {
					t.Fatalf("expected prod-core priv workload preserved in cache, got ok=%v wl=%+v", ok, wl)
				}
				if _, leaked := store.GetWorkload("tenant-b", "priv"); leaked {
					t.Fatal("rejected rollback leaked tenant-b workload into cache")
				}
			} else {
				if vpc, ok := store.GetVpc("prod-core", "priv"); !ok || vpc.TenantId != "prod-core" {
					t.Fatalf("expected prod-core priv VPC preserved in cache, got ok=%v vpc=%+v", ok, vpc)
				}
				if _, leaked := store.GetVpc("tenant-b", "priv"); leaked {
					t.Fatal("rejected rollback leaked tenant-b VPC into cache")
				}
			}
			if actsAfter := store.ListActivities("", "", 0, 100); len(actsAfter) != len(actsBefore) {
				t.Fatalf("ExecuteRollback recorded activity on rejected rollback: before=%d after=%d", len(actsBefore), len(actsAfter))
			}
		})
	}

	t.Run("single-doc with explicit end marker allowed", func(t *testing.T) {
		eng, err := gitengine.OpenBare(filepath.Join(t.TempDir(), "state.git"), gitengine.NewMutexLease())
		if err != nil {
			t.Fatalf("OpenBare: %v", err)
		}
		store := cache.NewStore(false)
		val := validator.NewValidator(store, validator.StandaloneDryRunner{})
		upg := upgrade.NewManager(store, eng, nil)
		proxy := consoleproxy.NewProxy([]byte("test-secret-key-for-ark-console"), store, nil)
		srv := NewServer(store, eng, val, upg, proxy)
		ts := httptest.NewServer(srv.Handler())
		t.Cleanup(ts.Close)

		priorWithEndMarker := append(append([]byte{}, goodOwnerYAML...), []byte("...\n")...)
		ev1, _, err := eng.CommitBundle(
			ctx,
			"admin@ark",
			"127.0.0.1",
			"prod-core",
			"Create priv with end marker",
			arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED,
			"",
			&arkv1.ValidationTiming{PreflightUs: 10, DryRunMs: 1, ReconcileMs: 1},
			nil,
			[]gitengine.BundleOp{{Path: vpcPath, Content: priorWithEndMarker}},
		)
		if err != nil {
			t.Fatalf("CommitBundle 1: %v", err)
		}
		store.RecordActivity(ev1)

		ev2, rev2, err := eng.CommitBundle(
			ctx,
			"admin@ark",
			"127.0.0.1",
			"prod-core",
			"Update priv",
			arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED,
			"",
			&arkv1.ValidationTiming{PreflightUs: 10, DryRunMs: 1, ReconcileMs: 1},
			nil,
			[]gitengine.BundleOp{{Path: vpcPath, Content: goodOwnerYAML}},
		)
		if err != nil {
			t.Fatalf("CommitBundle 2: %v", err)
		}
		treeBefore, _ := eng.CurrentTreeFiles()
		if err := store.SyncFromGitTree(treeBefore, rev2); err != nil {
			t.Fatalf("SyncFromGitTree: %v", err)
		}
		store.RecordActivity(ev2)

		actClient := arkv1connect.NewActivityServiceClient(ts.Client(), ts.URL)
		rbResp, rbErr := actClient.ExecuteRollback(ctx, connect.NewRequest(&arkv1.ExecuteRollbackRequest{
			TenantId:   "prod-core",
			ActivityId: ev2.Id,
		}))
		if rbErr != nil || rbResp == nil || rbResp.Msg.Revision == nil || rbResp.Msg.Revision.Id == "" || rbResp.Msg.Revision.Id == rev2.Id {
			t.Fatalf("expected single-doc with end marker rollback to succeed with new revision, got resp=%+v err=%v", rbResp, rbErr)
		}
		if vpc, ok := store.GetVpc("prod-core", "priv"); !ok || vpc.TenantId != "prod-core" {
			t.Fatalf("expected prod-core priv VPC after end marker rollback, got ok=%v vpc=%+v", ok, vpc)
		}
		treeAfter, _ := eng.CurrentTreeFiles()
		if !bytes.Equal(treeAfter[vpcPath], priorWithEndMarker) {
			t.Fatalf("expected rollback tree to restore priorWithEndMarker")
		}
	})

	t.Run("valid plugin configmap control allowed", func(t *testing.T) {
		eng, err := gitengine.OpenBare(filepath.Join(t.TempDir(), "state.git"), gitengine.NewMutexLease())
		if err != nil {
			t.Fatalf("OpenBare: %v", err)
		}
		store := cache.NewStore(false)
		val := validator.NewValidator(store, validator.StandaloneDryRunner{})
		upg := upgrade.NewManager(store, eng, nil)
		proxy := consoleproxy.NewProxy([]byte("test-secret-key-for-ark-console"), store, nil)
		srv := NewServer(store, eng, val, upg, proxy)
		ts := httptest.NewServer(srv.Handler())
		t.Cleanup(ts.Close)

		ev1, _, err := eng.CommitBundle(
			ctx,
			"admin@ark",
			"127.0.0.1",
			"prod-core",
			"Create plugin",
			arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED,
			"",
			&arkv1.ValidationTiming{PreflightUs: 10, DryRunMs: 1, ReconcileMs: 1},
			nil,
			[]gitengine.BundleOp{{Path: pluginPath, Content: goodPluginPriorYAML}},
		)
		if err != nil {
			t.Fatalf("CommitBundle 1: %v", err)
		}
		store.RecordActivity(ev1)

		ev2, rev2, err := eng.CommitBundle(
			ctx,
			"admin@ark",
			"127.0.0.1",
			"prod-core",
			"Disable plugin",
			arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED,
			"",
			&arkv1.ValidationTiming{PreflightUs: 10, DryRunMs: 1, ReconcileMs: 1},
			nil,
			[]gitengine.BundleOp{{Path: pluginPath, Content: goodPluginCurYAML}},
		)
		if err != nil {
			t.Fatalf("CommitBundle 2: %v", err)
		}
		treeBefore, _ := eng.CurrentTreeFiles()
		if err := store.SyncFromGitTree(treeBefore, rev2); err != nil {
			t.Fatalf("SyncFromGitTree: %v", err)
		}
		store.RecordActivity(ev2)

		actClient := arkv1connect.NewActivityServiceClient(ts.Client(), ts.URL)
		rbResp, rbErr := actClient.ExecuteRollback(ctx, connect.NewRequest(&arkv1.ExecuteRollbackRequest{
			TenantId:   "prod-core",
			ActivityId: ev2.Id,
		}))
		if rbErr != nil || rbResp == nil || rbResp.Msg.Revision == nil || rbResp.Msg.Revision.Id == "" {
			t.Fatalf("expected BuildPluginYAML rollback control to succeed, got resp=%+v err=%v", rbResp, rbErr)
		}
		treeAfter, _ := eng.CurrentTreeFiles()
		if !bytes.Equal(treeAfter[pluginPath], goodPluginPriorYAML) {
			t.Fatalf("expected rollback tree to restore goodPluginPriorYAML")
		}
	})
}
