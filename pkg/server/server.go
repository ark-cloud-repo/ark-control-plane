package server

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"connectrpc.com/connect"
	"github.com/ark-cloud-os/ark-control-plane/pkg/adapters"
	"github.com/ark-cloud-os/ark-control-plane/pkg/auth"
	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	"github.com/ark-cloud-os/ark-control-plane/pkg/clusterjoin"
	"github.com/ark-cloud-os/ark-control-plane/pkg/consoleproxy"
	"github.com/ark-cloud-os/ark-control-plane/pkg/gitengine"
	"github.com/ark-cloud-os/ark-control-plane/pkg/images"
	"github.com/ark-cloud-os/ark-control-plane/pkg/jevbridge"
	"github.com/ark-cloud-os/ark-control-plane/pkg/migration"
	"github.com/ark-cloud-os/ark-control-plane/pkg/nettrace"
	"github.com/ark-cloud-os/ark-control-plane/pkg/plugins"
	"github.com/ark-cloud-os/ark-control-plane/pkg/plugins/dnsbridge"
	"github.com/ark-cloud-os/ark-control-plane/pkg/plugins/faasbridge"
	"github.com/ark-cloud-os/ark-control-plane/pkg/storageadmin"
	"github.com/ark-cloud-os/ark-control-plane/pkg/upgrade"
	"github.com/ark-cloud-os/ark-control-plane/pkg/validator"
	"github.com/ark-cloud-os/ark-control-plane/pkg/watchdog"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"github.com/ark-cloud-os/ark-proto/gen/go/ark/v1/arkv1connect"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"
)

type sourceIPKey struct{}

func withSourceIP(ctx context.Context, ip string) context.Context {
	return context.WithValue(ctx, sourceIPKey{}, ip)
}

func sourceIPFromContext(ctx context.Context) string {
	if ip, ok := ctx.Value(sourceIPKey{}).(string); ok && ip != "" {
		return ip
	}
	return "127.0.0.1"
}

type PostCommitHook func(ctx context.Context, revisionID, tenantID string, paths []string)

type ServerOptions struct {
	AllowedOrigins              []string
	GitAuthToken                string
	PostCommitHook              PostCommitHook
	JoinManager                 *clusterjoin.Manager
	TokenManager                *auth.TokenManager
	AdminUser                   string
	AdminPasswordHash           string
	RequireAuth                 bool
	PacketTracer                nettrace.PacketTracer
	JevBridge                   *jevbridge.Client
	JevCompiler                 jevbridge.Compiler
	PluginManager               *plugins.Manager
	DnsBridge                   *dnsbridge.Bridge
	FaasBridge                  *faasbridge.Bridge
	MigrationManager            *migration.Manager
	BatchWatchdog               *watchdog.BatchWatchdog
	DisableBatchWatchdog        bool
	StagedObserver              StagedTraceObserver
	CherryPickObserver          CherryPickTraceObserver
	SimulateCrashBeforeWatchdog bool
	ImageRegistry               *images.Registry
	CloudInitManager            *images.CloudInitManager
	StorageAdmin                *storageadmin.Manager
}

type Server struct {
	store                       *cache.Store
	engine                      *gitengine.Engine
	validator                   *validator.Validator
	upgrade                     *upgrade.Manager
	proxy                       *consoleproxy.Proxy
	batchWatchdog               *watchdog.BatchWatchdog
	ghostDrafts                 *GhostDraftStore
	imageReg                    *images.Registry
	cloudInitMgr                *images.CloudInitManager
	storageAdmin                *storageadmin.Manager
	storageHub                  *storageAdminBroadcaster
	pluginMgr                   *plugins.Manager
	dnsBridge                   *dnsbridge.Bridge
	faasBridge                  *faasbridge.Bridge
	migrationMgr                *migration.Manager
	jevCompiler                 jevbridge.Compiler
	simulateCrashBeforeWatchdog *atomic.Bool
	opts                        ServerOptions
	handler                     http.Handler
}

func NewServer(
	store *cache.Store,
	engine *gitengine.Engine,
	val *validator.Validator,
	upg *upgrade.Manager,
	proxy *consoleproxy.Proxy,
) *Server {
	return NewServerWithOptions(store, engine, val, upg, proxy, ServerOptions{})
}

func NewServerWithOptions(
	store *cache.Store,
	engine *gitengine.Engine,
	val *validator.Validator,
	upg *upgrade.Manager,
	proxy *consoleproxy.Proxy,
	opts ServerOptions,
) *Server {
	bw := opts.BatchWatchdog
	if bw == nil && !opts.DisableBatchWatchdog {
		bw = watchdog.NewBatchWatchdog(store, engine, val, nil)
	}
	storageMgr := opts.StorageAdmin
	if storageMgr == nil {
		var postCommit storageadmin.PostCommitNotifyFunc
		if opts.PostCommitHook != nil {
			postCommit = func(ctx context.Context, revID string, paths []string) {
				opts.PostCommitHook(ctx, revID, "system", paths)
			}
		}
		storageMgr = storageadmin.NewManager(storageadmin.ManagerOptions{
			Store:      store,
			Engine:     engine,
			SingleNode: store != nil && store.SingleNodeCluster(),
			PostCommit: postCommit,
		})
	}
	storageHub := newStorageAdminBroadcaster()
	storageMgr.SetBackendObserver(storageHub.PublishBackend)
	storageMgr.SetDiskObserver(storageHub.PublishDisk)

	imgReg := opts.ImageRegistry
	if imgReg == nil {
		imgReg = images.NewRegistry(images.RegistryOptions{
			PoolExists: func(name string) bool {
				_, err := storageMgr.ResolveExplicitStoragePool(name)
				return err == nil
			},
			DefaultPool: func() string {
				if def := storageMgr.GitDefaultPool(); def != "" {
					return def
				}
				return defaultStoragePoolFromStore(store)
			},
			SSRFPolicy: images.SSRFPolicy{
				ClusterNodeIPs: func() []net.IP {
					if store == nil {
						return nil
					}
					return store.ListAllNodeInternalIPs()
				},
			},
		})
		if engine != nil {
			_ = imgReg.SyncGitReferencesFromEngine(engine)
		}
	}
	ciMgr := opts.CloudInitManager
	if ciMgr == nil {
		ciMgr = images.NewCloudInitManager(images.NewMemoryCloudInitSecretStore())
	}
	if engine != nil && imgReg != nil {
		engine.SetTreeObserver(func(_ string, files map[string][]byte) {
			imgReg.SyncGitReferences(files)
		})
	}
	pluginMgr := opts.PluginManager
	if pluginMgr == nil {
		var postCommit plugins.PostCommitNotifyFunc
		if opts.PostCommitHook != nil {
			postCommit = func(ctx context.Context, revID string, paths []string) {
				opts.PostCommitHook(ctx, revID, "system", paths)
			}
		}
		pluginMgr = plugins.NewManager(plugins.ManagerOptions{
			Store:                store,
			Engine:               engine,
			StandaloneAutoSettle: true,
			PostCommit:           postCommit,
		})
	}
	dnsBr := opts.DnsBridge
	if dnsBr == nil {
		dnsBr = dnsbridge.NewBridge(dnsbridge.BridgeOptions{
			Store:     store,
			PluginMgr: pluginMgr,
		})
	}
	faasBr := opts.FaasBridge
	if faasBr == nil {
		faasBr = faasbridge.NewBridge(pluginMgr)
	}
	migMgr := opts.MigrationManager
	if migMgr == nil {
		var postCommit migration.PostCommitNotifyFunc
		if opts.PostCommitHook != nil {
			postCommit = migration.PostCommitNotifyFunc(opts.PostCommitHook)
		}
		migMgr = migration.NewManager(migration.ManagerOptions{
			Store:     store,
			Engine:    engine,
			PluginMgr: pluginMgr,
			PoolResolver: func(name string) (string, error) {
				return storageMgr.ResolveExplicitStoragePool(name)
			},
			PostCommit: postCommit,
		})
	}
	jevComp := opts.JevCompiler
	if jevComp == nil && opts.JevBridge == nil {
		router := jevbridge.NewRouter(nil, func(ctx context.Context) (string, string, bool) {
			return pluginMgr.ActivePluginEndpoint(ctx, "ai-jev-mcp", plugins.DefaultAiJevMcpEndpoint, "JEV_MCP_AUTH_TOKEN")
		})
		jevComp = router
		pluginMgr.SetJevRouteResolver(func() string {
			return router.ActiveEndpoint(context.Background())
		})
	}
	if val != nil {
		val.SetImageLookup(imgReg.GetImage)
		val.SetCloudInitSecretValidator(ciMgr.VerifyExistingSecret)
		val.SetMigrationFenceChecker(migMgr.IsIdentityFenced)
	}
	crashFlag := &atomic.Bool{}
	crashFlag.Store(opts.SimulateCrashBeforeWatchdog)
	s := &Server{
		store:                       store,
		engine:                      engine,
		validator:                   val,
		upgrade:                     upg,
		proxy:                       proxy,
		batchWatchdog:               bw,
		ghostDrafts:                 newGhostDraftStore(),
		imageReg:                    imgReg,
		cloudInitMgr:                ciMgr,
		storageAdmin:                storageMgr,
		storageHub:                  storageHub,
		pluginMgr:                   pluginMgr,
		dnsBridge:                   dnsBr,
		faasBridge:                  faasBr,
		migrationMgr:                migMgr,
		jevCompiler:                 jevComp,
		simulateCrashBeforeWatchdog: crashFlag,
		opts:                        opts,
	}
	s.handler = s.buildHandler()
	return s
}

func (s *Server) BootstrapManagedTenantPolicies(ctx context.Context) (int, error) {
	if s == nil || s.engine == nil || s.validator == nil {
		return 0, nil
	}
	files, err := s.engine.CurrentTreeFiles()
	if err != nil {
		return 0, err
	}
	tenantSet := make(map[string]struct{})
	for p := range files {
		if !strings.HasPrefix(p, "tenants/") {
			continue
		}
		rest := strings.TrimPrefix(p, "tenants/")
		slash := strings.IndexByte(rest, '/')
		if slash <= 0 {
			continue
		}
		t := adapters.NormalizeTenant(rest[:slash])
		if t == "" || adapters.IsAutoManagedNamespaceExcluded(t) {
			continue
		}
		if s.store != nil && s.store.IsExternalNamespace(t) {
			continue
		}
		tenantSet[t] = struct{}{}
	}
	if len(tenantSet) == 0 {
		return 0, nil
	}
	tenants := make([]string, 0, len(tenantSet))
	for t := range tenantSet {
		tenants = append(tenants, t)
	}
	sort.Strings(tenants)

	var ops []*arkv1.TransactionOperation
	for i, t := range tenants {
		ops = append(ops, &arkv1.TransactionOperation{
			OperationId: fmt.Sprintf("op-bootstrap-tenant-%d", i),
			Action:      arkv1.OperationAction_OPERATION_ACTION_CREATE,
			Kind:        arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE,
			TenantId:    t,
			TargetName:  "bootstrap-probe",
		})
	}
	approvedNS, nsFail := s.validator.ValidateTenantNamespaces(ctx, ops, files)
	if nsFail != nil {
		return 0, fmt.Errorf("%s: %s", nsFail.ErrorCode, nsFail.ErrorMessage)
	}
	svc := &services{
		store:          s.store,
		engine:         s.engine,
		postCommitHook: s.opts.PostCommitHook,
	}
	_, _, committedPaths, cErr := svc.commitMissingTenantPolicies(ctx, tenants, approvedNS, "system@ark", "127.0.0.1", "")
	if cErr != nil {
		return 0, cErr
	}
	return len(committedPaths), nil
}

func (s *Server) ImageRegistry() *images.Registry {
	return s.imageReg
}

func (s *Server) CloudInitManager() *images.CloudInitManager {
	return s.cloudInitMgr
}

func (s *Server) StorageAdmin() *storageadmin.Manager {
	return s.storageAdmin
}

func (s *Server) PublishBackendRuntimeUpdate(ctx context.Context, backendID string) {
	if s == nil || s.storageAdmin == nil || s.storageHub == nil {
		return
	}
	b, ok := s.storageAdmin.GetBackendSnapshot(ctx, backendID)
	if !ok || b == nil {
		return
	}
	s.storageHub.PublishBackend(arkv1.WatchEventType_WATCH_EVENT_TYPE_UPSERT, b, nil, "")
}

func (s *Server) SetSimulateCrashBeforeWatchdog(enabled bool) {
	s.simulateCrashBeforeWatchdog.Store(enabled)
}

func (s *Server) BatchWatchdog() *watchdog.BatchWatchdog {
	return s.batchWatchdog
}

func (s *Server) GhostDraftStore() *GhostDraftStore {
	return s.ghostDrafts
}

func (s *Server) Handler() http.Handler {
	return s.handler
}

func (s *Server) buildHandler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("/api/v1/auth/login", s.handleLogin)
	mux.HandleFunc("/api/v1/auth/me", s.handleMe)
	mux.HandleFunc("/api/v1/cluster/join", s.handleClusterJoin)

	if s.proxy != nil {
		mux.HandleFunc("/ws/console", s.proxy.HandleWebSocket)
	}
	if s.engine != nil {
		gitHandler := http.StripPrefix("/internal/git/state.git", s.engine.HTTPHandler())
		if s.opts.GitAuthToken != "" {
			gitHandler = gitAuthMiddleware(s.opts.GitAuthToken, gitHandler)
		}
		mux.Handle("/internal/git/state.git/", gitHandler)
		mux.Handle("/internal/git/state.git", gitHandler)
	}

	tracer := s.opts.PacketTracer
	if tracer == nil {
		tracer = nettrace.NewStandaloneSimulator(s.store)
	}
	jev := s.opts.JevBridge
	if jev == nil {
		jev = jevbridge.NewClient("")
	}

	svc := &services{
		store:                       s.store,
		engine:                      s.engine,
		validator:                   s.validator,
		upgrade:                     s.upgrade,
		proxy:                       s.proxy,
		joinManager:                 s.opts.JoinManager,
		postCommitHook:              s.opts.PostCommitHook,
		tracer:                      tracer,
		jevBridge:                   jev,
		jevCompiler:                 s.jevCompiler,
		pluginMgr:                   s.pluginMgr,
		dnsBridge:                   s.dnsBridge,
		faasBridge:                  s.faasBridge,
		migrationMgr:                s.migrationMgr,
		ghostDrafts:                 s.ghostDrafts,
		batchWatchdog:               s.batchWatchdog,
		imageReg:                    s.imageReg,
		cloudInitMgr:                s.cloudInitMgr,
		storageAdmin:                s.storageAdmin,
		storageHub:                  s.storageHub,
		requireAuth:                 s.opts.RequireAuth,
		stagedObserver:              s.opts.StagedObserver,
		cpObserver:                  s.opts.CherryPickObserver,
		simulateCrashBeforeWatchdog: s.simulateCrashBeforeWatchdog,
	}

	p1, h1 := arkv1connect.NewWorkloadServiceHandler(svc)
	mux.Handle(p1, h1)
	p2, h2 := arkv1connect.NewNetworkServiceHandler(svc)
	mux.Handle(p2, h2)
	p3, h3 := arkv1connect.NewStorageServiceHandler(svc)
	mux.Handle(p3, h3)
	p4, h4 := arkv1connect.NewNodeServiceHandler(svc)
	mux.Handle(p4, h4)
	p5, h5 := arkv1connect.NewActivityServiceHandler(svc)
	mux.Handle(p5, h5)
	p6, h6 := arkv1connect.NewPluginServiceHandler(svc)
	mux.Handle(p6, h6)
	p7, h7 := arkv1connect.NewTransactionServiceHandler(svc)
	mux.Handle(p7, h7)
	p8, h8 := arkv1connect.NewNetworkDiagnosticsServiceHandler(svc)
	mux.Handle(p8, h8)
	p9, h9 := arkv1connect.NewPatchBayServiceHandler(svc)
	mux.Handle(p9, h9)
	p10, h10 := arkv1connect.NewTimeMachineServiceHandler(svc)
	mux.Handle(p10, h10)
	p11, h11 := arkv1connect.NewIntentServiceHandler(svc)
	mux.Handle(p11, h11)
	p12, h12 := arkv1connect.NewImageServiceHandler(svc, connect.WithReadMaxBytes(8*1024*1024))
	mux.Handle(p12, h12)
	p13, h13 := arkv1connect.NewStorageAdminServiceHandler(svc)
	mux.Handle(p13, h13)
	p14, h14 := arkv1connect.NewNodeDiskProbeServiceHandler(svc)
	mux.Handle(p14, h14)
	p15, h15 := arkv1connect.NewPluginConfigServiceHandler(svc)
	mux.Handle(p15, h15)
	p16, h16 := arkv1connect.NewDnsDhcpServiceHandler(svc)
	mux.Handle(p16, h16)
	p17, h17 := arkv1connect.NewFaasServiceHandler(svc)
	mux.Handle(p17, h17)
	p18, h18 := arkv1connect.NewMigrationServiceHandler(svc)
	mux.Handle(p18, h18)

	authProtected := auth.RequireAuthMiddleware(s.opts.RequireAuth)(sourceIPMiddleware(mux))
	wrapped := corsMiddleware(s.opts.AllowedOrigins, auth.MiddlewareWithVerifier(s.opts.TokenManager, authProtected))
	return h2c.NewHandler(wrapped, &http2.Server{})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	if s.opts.TokenManager == nil || s.opts.AdminPasswordHash == "" {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "authentication not configured"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid login payload"})
		return
	}
	expectedUser := strings.TrimSpace(s.opts.AdminUser)
	if expectedUser == "" {
		expectedUser = "admin"
	}
	userMatch := subtle.ConstantTimeCompare([]byte(req.Username), []byte(expectedUser)) == 1
	passMatch := auth.VerifyPasswordPBKDF2(s.opts.AdminPasswordHash, req.Password)
	if !userMatch || !passMatch {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid credentials"})
		return
	}
	groups := append([]string(nil), auth.DefaultGroups...)
	tok, exp, err := s.opts.TokenManager.Sign(expectedUser, groups, auth.DefaultTokenTTL)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to issue token"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"token":              tok,
		"actor":              expectedUser,
		"groups":             groups,
		"expires_at_rfc3339": exp.Format(time.RFC3339),
	})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	id := auth.FromContext(r.Context())
	if !id.Authenticated && s.opts.RequireAuth {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"actor":         id.Actor,
		"groups":        id.Groups,
		"authenticated": id.Authenticated,
	})
}

func (s *Server) handleClusterJoin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	if s.opts.JoinManager == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "cluster join unavailable"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64*1024)
	var req clusterjoin.JoinExchangeRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid join payload"})
		return
	}
	resp, err := s.opts.JoinManager.ExchangeToken(req)
	if err != nil {
		switch {
		case errors.Is(err, clusterjoin.ErrInvalidToken), errors.Is(err, clusterjoin.ErrTokenExpired):
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": err.Error()})
		case errors.Is(err, clusterjoin.ErrInvalidRequest):
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		default:
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "join exchange failed"})
		}
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func gitAuthMiddleware(token string, next http.Handler) http.Handler {
	expectedBearer := "Bearer " + token
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got := r.Header.Get("Authorization")
		if len(got) == len(expectedBearer) && subtle.ConstantTimeCompare([]byte(got), []byte(expectedBearer)) == 1 {
			next.ServeHTTP(w, r)
			return
		}
		if _, pass, ok := r.BasicAuth(); ok && len(pass) == len(token) && subtle.ConstantTimeCompare([]byte(pass), []byte(token)) == 1 {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Set("WWW-Authenticate", `Basic realm="ark-state-git"`)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	})
}

func sourceIPMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := withSourceIP(r.Context(), auth.SourceIP(r))
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func corsMiddleware(origins []string, next http.Handler) http.Handler {
	allowedOrigins := map[string]bool{
		"http://localhost:5173": true,
		"http://127.0.0.1:5173": true,
	}
	if len(origins) > 0 {
		allowedOrigins = make(map[string]bool, len(origins))
		for _, o := range origins {
			if trimmed := strings.TrimSpace(o); trimmed != "" {
				allowedOrigins[trimmed] = true
			}
		}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if allowedOrigins["*"] {
			w.Header().Set("Access-Control-Allow-Origin", "*")
		} else if origin != "" && allowedOrigins[origin] {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Vary", "Origin")
		}
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", strings.Join([]string{
			"Connect-Protocol-Version",
			"Connect-Timeout-Ms",
			"Content-Type",
			"Authorization",
			"X-Grpc-Web",
			"Grpc-Timeout",
		}, ", "))
		w.Header().Set("Access-Control-Expose-Headers", strings.Join([]string{
			"Connect-Protocol-Version",
			"Connect-Timeout-Ms",
			"Grpc-Status",
			"Grpc-Message",
			"Grpc-Status-Details-Bin",
		}, ", "))
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}
