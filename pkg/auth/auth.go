package auth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"strings"
)

const DefaultActor = "admin@ark"

var DefaultGroups = []string{"system:masters"}

type Identity struct {
	Actor         string
	Groups        []string
	Authenticated bool
}

type contextKey struct{}

func WithIdentity(ctx context.Context, id Identity) context.Context {
	return context.WithValue(ctx, contextKey{}, id)
}

func FromContext(ctx context.Context) Identity {
	if id, ok := ctx.Value(contextKey{}).(Identity); ok && id.Actor != "" {
		return id
	}
	return Identity{
		Actor:         DefaultActor,
		Groups:        append([]string(nil), DefaultGroups...),
		Authenticated: false,
	}
}

func ExtractIdentity(r *http.Request) Identity {
	if r == nil {
		return Identity{
			Actor:         DefaultActor,
			Groups:        append([]string(nil), DefaultGroups...),
			Authenticated: false,
		}
	}
	header := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(header) < 8 || !strings.EqualFold(header[:7], "Bearer ") {
		return Identity{
			Actor:         DefaultActor,
			Groups:        append([]string(nil), DefaultGroups...),
			Authenticated: false,
		}
	}
	token := strings.TrimSpace(header[7:])
	if token == "" {
		return Identity{
			Actor:         DefaultActor,
			Groups:        append([]string(nil), DefaultGroups...),
			Authenticated: false,
		}
	}
	if id, ok := parseJWTClaims(token); ok {
		return id
	}
	if strings.HasPrefix(token, "user:") {
		actor := strings.TrimSpace(strings.TrimPrefix(token, "user:"))
		if actor != "" {
			return Identity{
				Actor:         actor,
				Groups:        []string{"ark:operator"},
				Authenticated: true,
			}
		}
	}
	return Identity{
		Actor:         DefaultActor,
		Groups:        append([]string(nil), DefaultGroups...),
		Authenticated: false,
	}
}

func parseJWTClaims(token string) (Identity, bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return Identity{}, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return Identity{}, false
	}
	var claims struct {
		Email             string   `json:"email"`
		PreferredUsername string   `json:"preferred_username"`
		Sub               string   `json:"sub"`
		Groups            []string `json:"groups"`
	}
	if err := json.Unmarshal(raw, &claims); err != nil {
		return Identity{}, false
	}
	actor := claims.Email
	if actor == "" {
		actor = claims.PreferredUsername
	}
	if actor == "" {
		actor = claims.Sub
	}
	if actor == "" {
		return Identity{}, false
	}
	groups := claims.Groups
	if len(groups) == 0 {
		groups = []string{"ark:operator"}
	}
	return Identity{
		Actor:         actor,
		Groups:        groups,
		Authenticated: true,
	}, true
}

func ImpersonationHeaders(actor string, groups []string) http.Header {
	h := make(http.Header)
	if actor == "" {
		actor = DefaultActor
	}
	h.Set("Impersonate-User", actor)
	for _, g := range groups {
		if g != "" {
			h.Add("Impersonate-Group", g)
		}
	}
	return h
}

func SourceIP(r *http.Request) string {
	if r == nil {
		return "127.0.0.1"
	}
	if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
		parts := strings.Split(xff, ",")
		if ip := strings.TrimSpace(parts[0]); ip != "" {
			return ip
		}
	}
	if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
		return xri
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil && host != "" {
		return host
	}
	if r.RemoteAddr != "" {
		return r.RemoteAddr
	}
	return "127.0.0.1"
}

func Middleware(next http.Handler) http.Handler {
	return MiddlewareWithVerifier(nil, next)
}

func ExtractIdentityWithVerifier(r *http.Request, tm *TokenManager) Identity {
	if tm == nil {
		return ExtractIdentity(r)
	}
	unauth := Identity{
		Actor:         DefaultActor,
		Groups:        append([]string(nil), DefaultGroups...),
		Authenticated: false,
	}
	if r == nil {
		return unauth
	}
	token := ""
	header := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(header) >= 8 && strings.EqualFold(header[:7], "Bearer ") {
		token = strings.TrimSpace(header[7:])
	} else if r.URL != nil && r.URL.Path == "/ws/console" {
		token = strings.TrimSpace(r.URL.Query().Get("token"))
	}
	if token == "" {
		return unauth
	}
	claims, err := tm.Verify(token)
	if err != nil {
		return unauth
	}
	actor := claims.Email
	if actor == "" {
		actor = claims.Sub
	}
	groups := claims.Groups
	if len(groups) == 0 {
		groups = []string{"ark:operator"}
	}
	return Identity{
		Actor:         actor,
		Groups:        groups,
		Authenticated: true,
	}
}

func MiddlewareWithVerifier(tm *TokenManager, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := ExtractIdentityWithVerifier(r, tm)
		ctx := WithIdentity(r.Context(), id)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func RequireAuthMiddleware(required bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		if !required {
			return next
		}
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodOptions {
				next.ServeHTTP(w, r)
				return
			}
			p := r.URL.Path
			if isPublicOrSeparateAuthPath(p) {
				next.ServeHTTP(w, r)
				return
			}
			if !FromContext(r.Context()).Authenticated {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusUnauthorized)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "authentication required"})
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func isPublicOrSeparateAuthPath(p string) bool {
	switch {
	case p == "/healthz":
		return true
	case p == "/api/v1/auth/login":
		return true
	case p == "/api/v1/cluster/join":
		return true
	case p == "/internal/git/state.git", strings.HasPrefix(p, "/internal/git/state.git/"):
		return true
	default:
		return false
	}
}
