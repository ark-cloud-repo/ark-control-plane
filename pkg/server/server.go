package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/ark-cloud-os/ark-control-plane/pkg/auth"
	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	"github.com/ark-cloud-os/ark-control-plane/pkg/consoleproxy"
	"github.com/ark-cloud-os/ark-control-plane/pkg/gitengine"
	"github.com/ark-cloud-os/ark-control-plane/pkg/upgrade"
	"github.com/ark-cloud-os/ark-control-plane/pkg/validator"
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

type Server struct {
	store     *cache.Store
	engine    *gitengine.Engine
	validator *validator.Validator
	upgrade   *upgrade.Manager
	proxy     *consoleproxy.Proxy
	handler   http.Handler
}

func NewServer(
	store *cache.Store,
	engine *gitengine.Engine,
	val *validator.Validator,
	upg *upgrade.Manager,
	proxy *consoleproxy.Proxy,
) *Server {
	s := &Server{
		store:     store,
		engine:    engine,
		validator: val,
		upgrade:   upg,
		proxy:     proxy,
	}
	s.handler = s.buildHandler()
	return s
}

func (s *Server) Handler() http.Handler {
	return s.handler
}

func (s *Server) buildHandler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
	})

	if s.proxy != nil {
		mux.HandleFunc("/ws/console", s.proxy.HandleWebSocket)
	}
	if s.engine != nil {
		gitHandler := http.StripPrefix("/internal/git/state.git", s.engine.HTTPHandler())
		mux.Handle("/internal/git/state.git/", gitHandler)
		mux.Handle("/internal/git/state.git", gitHandler)
	}

	svc := &services{
		store:     s.store,
		engine:    s.engine,
		validator: s.validator,
		upgrade:   s.upgrade,
		proxy:     s.proxy,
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

	wrapped := corsMiddleware(auth.Middleware(sourceIPMiddleware(mux)))
	return h2c.NewHandler(wrapped, &http2.Server{})
}

func sourceIPMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := withSourceIP(r.Context(), auth.SourceIP(r))
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func corsMiddleware(next http.Handler) http.Handler {
	allowedOrigins := map[string]bool{
		"http://localhost:5173": true,
		"http://127.0.0.1:5173": true,
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if allowedOrigins[origin] {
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
