package tlsutil

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestEnsureOrLoadTLSPersistenceAndSANs(t *testing.T) {
	tlsDir := filepath.Join(t.TempDir(), "tls")

	b1, err := EnsureOrLoadTLS(tlsDir, "", "", []string{"10.99.0.10", "ark.example.internal"})
	if err != nil {
		t.Fatalf("EnsureOrLoadTLS create: %v", err)
	}
	if b1.CACert == nil || b1.Leaf == nil {
		t.Fatalf("expected CA and leaf certs")
	}
	if !strings.HasPrefix(b1.CAFingerprint, "sha256:") || len(b1.CAFingerprint) != len("sha256:")+64 {
		t.Fatalf("unexpected fingerprint format: %q", b1.CAFingerprint)
	}

	if runtime.GOOS != "windows" {
		for _, keyName := range []string{"ca.key", "tls.key"} {
			info, err := os.Stat(filepath.Join(tlsDir, keyName))
			if err != nil {
				t.Fatalf("stat %s: %v", keyName, err)
			}
			if info.Mode().Perm() != 0o600 {
				t.Fatalf("expected 0600 for %s, got %o", keyName, info.Mode().Perm())
			}
		}
	}

	b2, err := EnsureOrLoadTLS(tlsDir, "", "", []string{"10.99.0.10", "ark.example.internal"})
	if err != nil {
		t.Fatalf("EnsureOrLoadTLS reload: %v", err)
	}
	if b2.CAFingerprint != b1.CAFingerprint {
		t.Fatalf("expected persisted CA fingerprint %s, got %s", b1.CAFingerprint, b2.CAFingerprint)
	}
	if b2.Leaf.SerialNumber.Cmp(b1.Leaf.SerialNumber) != 0 {
		t.Fatalf("expected persisted leaf cert serial %v, got %v", b1.Leaf.SerialNumber, b2.Leaf.SerialNumber)
	}

	b3, err := EnsureOrLoadTLS(tlsDir, "", "", []string{"10.99.0.10", "ark.example.internal", "extra.ark.local"})
	if err != nil {
		t.Fatalf("EnsureOrLoadTLS extra SAN: %v", err)
	}
	if b3.CAFingerprint != b1.CAFingerprint {
		t.Fatalf("expected same CA when expanding SANs")
	}
	if b3.Leaf.SerialNumber.Cmp(b1.Leaf.SerialNumber) == 0 {
		t.Fatalf("expected leaf regeneration when new SAN added")
	}

	roots := x509.NewCertPool()
	roots.AddCert(b3.CACert)
	for _, host := range []string{"localhost", "127.0.0.1", "ark-control-plane.ark-system.svc.cluster.local", "10.99.0.10", "extra.ark.local"} {
		if _, err := b3.Leaf.Verify(x509.VerifyOptions{DNSName: host, Roots: roots}); err != nil {
			t.Fatalf("verify SAN %s: %v", host, err)
		}
	}
}

func TestExplicitCertAndServerTLSConfig(t *testing.T) {
	tlsDir := filepath.Join(t.TempDir(), "tls")
	created, err := EnsureOrLoadTLS(tlsDir, "", "", nil)
	if err != nil {
		t.Fatalf("EnsureOrLoadTLS: %v", err)
	}

	loaded, err := EnsureOrLoadTLS("", filepath.Join(tlsDir, "tls.crt"), filepath.Join(tlsDir, "tls.key"), nil)
	if err != nil {
		t.Fatalf("EnsureOrLoadTLS explicit: %v", err)
	}
	if loaded.CAFingerprint != created.CAFingerprint {
		t.Fatalf("expected CA fingerprint %s, got %s", created.CAFingerprint, loaded.CAFingerprint)
	}

	if _, err := EnsureOrLoadTLS("", filepath.Join(tlsDir, "missing.crt"), filepath.Join(tlsDir, "tls.key"), nil); err == nil {
		t.Fatalf("expected error for missing explicit cert")
	}

	cfg := ServerTLSConfig(loaded.Certificate)
	if cfg.MinVersion != tls.VersionTLS12 {
		t.Fatalf("expected MinVersion TLS12, got %v", cfg.MinVersion)
	}
	if len(cfg.NextProtos) != 2 || cfg.NextProtos[0] != "h2" || cfg.NextProtos[1] != "http/1.1" {
		t.Fatalf("unexpected NextProtos: %v", cfg.NextProtos)
	}

	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	ts.TLS = cfg
	ts.StartTLS()
	defer ts.Close()

	roots := x509.NewCertPool()
	roots.AddCert(created.CACert)
	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: roots},
		},
	}
	resp, err := client.Get(ts.URL)
	if err != nil {
		t.Fatalf("HTTPS GET: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("unexpected status %d", resp.StatusCode)
	}
}
