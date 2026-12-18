package auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestTokenManagerSignVerifyAndPersistence(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "data")
	tm1, err := EnsureTokenManager(dataDir, "")
	if err != nil {
		t.Fatalf("EnsureTokenManager create: %v", err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(filepath.Join(dataDir, "jwt.key"))
		if err != nil {
			t.Fatalf("stat jwt.key: %v", err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("expected 0600 for jwt.key, got %o", info.Mode().Perm())
		}
	}

	tok, exp, err := tm1.Sign("admin@ark", []string{"system:masters"}, 0)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if time.Until(exp) < 11*time.Hour {
		t.Fatalf("expected ~12h TTL, got %v", time.Until(exp))
	}

	tm2, err := EnsureTokenManager(dataDir, "")
	if err != nil {
		t.Fatalf("EnsureTokenManager reload: %v", err)
	}
	claims, err := tm2.Verify(tok)
	if err != nil {
		t.Fatalf("Verify reloaded key: %v", err)
	}
	if claims.Sub != "admin@ark" || len(claims.Groups) != 1 || claims.Groups[0] != "system:masters" {
		t.Fatalf("unexpected claims: %+v", claims)
	}

	other, _ := NewTokenManager([]byte("different-secret-key-for-negative-test"))
	if _, err := other.Verify(tok); err == nil {
		t.Fatalf("expected forged/wrong-key token rejection")
	}

	parts := strings.Split(tok, ".")
	noneHeader := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	if _, err := tm2.Verify(noneHeader + "." + parts[1] + "." + parts[2]); err == nil {
		t.Fatalf("expected alg=none rejection")
	}

	expiredPayload := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"admin","iat":100,"exp":101}`))
	mac := hmac.New(sha256.New, tm2.secret)
	_, _ = mac.Write([]byte(parts[0] + "." + expiredPayload))
	expiredSig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if _, err := tm2.Verify(parts[0] + "." + expiredPayload + "." + expiredSig); err == nil {
		t.Fatalf("expected expired jwt rejection")
	}
}

func TestPBKDF2HashAndVerify(t *testing.T) {
	hash, err := HashPasswordPBKDF2("s3cure-ark-pass!")
	if err != nil {
		t.Fatalf("HashPasswordPBKDF2: %v", err)
	}
	if !strings.HasPrefix(hash, "pbkdf2_sha256$120000$") {
		t.Fatalf("unexpected hash prefix: %q", hash)
	}
	if !VerifyPasswordPBKDF2(hash, "s3cure-ark-pass!") {
		t.Fatalf("expected valid password verification")
	}
	if VerifyPasswordPBKDF2(hash, "wrong-password") {
		t.Fatalf("expected wrong password rejection")
	}

	salt := []byte("1234567890abcdef")
	dk := pbkdf2SHA256([]byte("passlib-test"), salt, 100000, 32)
	passlibEnc := "$pbkdf2-sha256$100000$" +
		strings.ReplaceAll(base64.RawStdEncoding.EncodeToString(salt), "+", ".") + "$" +
		strings.ReplaceAll(base64.RawStdEncoding.EncodeToString(dk), "+", ".")
	if !VerifyPasswordPBKDF2(passlibEnc, "passlib-test") {
		t.Fatalf("expected passlib pbkdf2-sha256 verification")
	}

	weakSalt := base64.RawStdEncoding.EncodeToString(salt)
	weakHash := base64.RawStdEncoding.EncodeToString(dk)
	if VerifyPasswordPBKDF2("pbkdf2_sha256$1000$"+weakSalt+"$"+weakHash, "passlib-test") {
		t.Fatalf("expected rejection for iterations below 100000")
	}
}

func TestRequireAuthMiddlewareAndVerifier(t *testing.T) {
	tm, err := NewTokenManager([]byte("unit-test-jwt-secret-key-32bytes!"))
	if err != nil {
		t.Fatalf("NewTokenManager: %v", err)
	}
	validTok, _, err := tm.Sign("ops@ark", []string{"ark:operator"}, time.Hour)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := FromContext(r.Context())
		_ = json.NewEncoder(w).Encode(map[string]any{"actor": id.Actor, "auth": id.Authenticated})
	})
	handler := MiddlewareWithVerifier(tm, RequireAuthMiddleware(true)(inner))

	for _, allowed := range []string{"/healthz", "/api/v1/auth/login", "/api/v1/cluster/join", "/internal/git/state.git/HEAD", "/ws/console"} {
		req := httptest.NewRequest(http.MethodGet, allowed, nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 on allowed path %s, got %d", allowed, rec.Code)
		}
	}

	if id := ExtractIdentityWithVerifier(httptest.NewRequest(http.MethodGet, "/ws/console?token="+validTok, nil), tm); id.Authenticated {
		t.Fatalf("expected /ws/console query token to be ignored, got %+v", id)
	}

	for _, blocked := range []string{"/ark.v1.WorkloadService/ListWorkloads"} {
		req := httptest.NewRequest(http.MethodPost, blocked, nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 on unauthenticated %s, got %d", blocked, rec.Code)
		}

		forgedReq := httptest.NewRequest(http.MethodPost, blocked, nil)
		forgedReq.Header.Set("Authorization", "Bearer user:admin@ark")
		forgedRec := httptest.NewRecorder()
		handler.ServeHTTP(forgedRec, forgedReq)
		if forgedRec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 on static user token for %s, got %d", blocked, forgedRec.Code)
		}

		unsignedPayload := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"admin@ark","exp":9999999999}`))
		unsignedHeader := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
		forgedJWT := httptest.NewRequest(http.MethodPost, blocked, nil)
		forgedJWT.Header.Set("Authorization", "Bearer "+unsignedHeader+"."+unsignedPayload+".bad_sig")
		forgedJWTRec := httptest.NewRecorder()
		handler.ServeHTTP(forgedJWTRec, forgedJWT)
		if forgedJWTRec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 on forged JWT for %s, got %d", blocked, forgedJWTRec.Code)
		}

		okReq := httptest.NewRequest(http.MethodPost, blocked, nil)
		okReq.Header.Set("Authorization", "Bearer "+validTok)
		okRec := httptest.NewRecorder()
		handler.ServeHTTP(okRec, okReq)
		if okRec.Code != http.StatusOK {
			t.Fatalf("expected 200 with valid JWT for %s, got %d", blocked, okRec.Code)
		}
	}
}

func TestReportNodeDisksBypassesAdminJWTMiddlewareOnly(t *testing.T) {
	tm, err := NewTokenManager([]byte("unit-test-jwt-secret-key-32bytes!"))
	if err != nil {
		t.Fatalf("NewTokenManager: %v", err)
	}
	validTok, _, err := tm.Sign("ops@ark", []string{"ark:operator"}, time.Hour)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	var gotHeader string
	inner := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		gotHeader = r.Header.Get("Authorization")
	})
	handler := MiddlewareWithVerifier(tm, RequireAuthMiddleware(true)(inner))

	reportReq := httptest.NewRequest(http.MethodPost, "/ark.v1.NodeDiskProbeService/ReportNodeDisks", nil)
	reportReq.Header.Set("Authorization", "Bearer k8s-projected-probe-token")
	reportRec := httptest.NewRecorder()
	handler.ServeHTTP(reportRec, reportReq)
	if reportRec.Code != http.StatusOK {
		t.Fatalf("expected ReportNodeDisks to bypass admin JWT gate, got %d", reportRec.Code)
	}
	if gotHeader != "Bearer k8s-projected-probe-token" {
		t.Fatalf("expected Authorization header preserved for TokenReview, got %q", gotHeader)
	}

	for _, protected := range []string{
		"/ark.v1.NodeDiskProbeService/ProbeNodeDisks",
		"/ark.v1.StorageAdminService/ListStorageBackends",
		"/ark.v1.StorageAdminService/ProvisionNodeDisk",
	} {
		unauthReq := httptest.NewRequest(http.MethodPost, protected, nil)
		unauthReq.Header.Set("Authorization", "Bearer k8s-projected-probe-token")
		unauthRec := httptest.NewRecorder()
		handler.ServeHTTP(unauthRec, unauthReq)
		if unauthRec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 for non-JWT token on %s, got %d", protected, unauthRec.Code)
		}

		jwtReq := httptest.NewRequest(http.MethodPost, protected, nil)
		jwtReq.Header.Set("Authorization", "Bearer "+validTok)
		jwtRec := httptest.NewRecorder()
		handler.ServeHTTP(jwtRec, jwtReq)
		if jwtRec.Code != http.StatusOK {
			t.Fatalf("expected 200 with valid JWT on %s, got %d", protected, jwtRec.Code)
		}
	}
}
