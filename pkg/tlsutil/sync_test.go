package tlsutil

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

func makeTestChain(t *testing.T, caTTL, leafTTL time.Duration) (caPEM, caKeyPEM, chainPEM, keyPEM []byte) {
	t.Helper()
	now := time.Now().UTC()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen ca key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "ark-test-ca", Organization: []string{"ark"}},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(caTTL),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create ca cert: %v", err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	caPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	caKeyDER, _ := x509.MarshalECPrivateKey(caKey)
	caKeyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: caKeyDER})

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen leaf key: %v", err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "ark-control-plane", Organization: []string{"ark"}},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(leafTTL),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost", "ark-control-plane.ark-system.svc.cluster.local"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create leaf cert: %v", err)
	}
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	chainPEM = append(leafPEM, caPEM...)
	leafKeyDER, _ := x509.MarshalECPrivateKey(leafKey)
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: leafKeyDER})
	return caPEM, caKeyPEM, chainPEM, keyPEM
}

func TestSyncTLSAndFluxCA(t *testing.T) {
	ctx := context.Background()

	t.Run("fresh install seeds PVC and out dir without ca.key and patches Flux CA idempotently", func(t *testing.T) {
		tmp := t.TempDir()
		secDir := filepath.Join(tmp, "sec")
		pvcDir := filepath.Join(tmp, "pvc")
		outDir := filepath.Join(tmp, "out")
		_ = os.MkdirAll(secDir, 0o755)

		caPEM, caKeyPEM, chainPEM, keyPEM := makeTestChain(t, 365*24*time.Hour, 90*24*time.Hour)
		_ = os.WriteFile(filepath.Join(secDir, "ca.crt"), caPEM, 0o644)
		_ = os.WriteFile(filepath.Join(secDir, "ca.key"), caKeyPEM, 0o600)
		_ = os.WriteFile(filepath.Join(secDir, "tls.crt"), chainPEM, 0o644)
		_ = os.WriteFile(filepath.Join(secDir, "tls.key"), keyPEM, 0o600)

		client := fake.NewSimpleClientset(&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "ark-git-internal-token", Namespace: "flux-system"},
			Data:       map[string][]byte{"username": []byte("ark-git"), "password": []byte("tok")},
		})
		patches := 0
		client.PrependReactor("patch", "secrets", func(action k8stesting.Action) (bool, runtime.Object, error) {
			patches++
			return false, nil, nil
		})

		cfg := SyncConfig{
			SecretDir:  secDir,
			PVCDir:     pvcDir,
			OutDir:     outDir,
			NodeIP:     "192.168.200.72",
			KubeClient: client,
		}
		if err := SyncTLSAndFluxCA(ctx, cfg); err != nil {
			t.Fatalf("first SyncTLSAndFluxCA: %v", err)
		}
		if patches != 1 {
			t.Fatalf("patches = %d, want 1", patches)
		}
		if _, err := os.Stat(filepath.Join(outDir, "ca.key")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("ca.key must not be written to outDir, err=%v", err)
		}
		pvcInfo, _ := os.Stat(pvcDir)
		if pvcInfo.Mode().Perm() != 0o700 {
			t.Fatalf("pvcDir mode = %o, want 0700", pvcInfo.Mode().Perm())
		}
		keyInfo, _ := os.Stat(filepath.Join(outDir, "tls.key"))
		if keyInfo.Mode().Perm() != 0o600 {
			t.Fatalf("out tls.key mode = %o, want 0600", keyInfo.Mode().Perm())
		}

		sec, err := client.CoreV1().Secrets("flux-system").Get(ctx, "ark-git-internal-token", metav1.GetOptions{})
		if err != nil {
			t.Fatalf("get secret: %v", err)
		}
		if !bytes.Equal(sec.Data["ca.crt"], caPEM) {
			t.Fatalf("patched ca.crt mismatch")
		}

		if err := SyncTLSAndFluxCA(ctx, cfg); err != nil {
			t.Fatalf("second SyncTLSAndFluxCA: %v", err)
		}
		if patches != 1 {
			t.Fatalf("expected idempotent 2nd run with 1 total patch, got %d", patches)
		}
	})

	t.Run("v0.2.1 upgrade missing secret reuses PVC certs and patches Flux CA", func(t *testing.T) {
		tmp := t.TempDir()
		secDir := filepath.Join(tmp, "missing-sec")
		pvcDir := filepath.Join(tmp, "pvc")
		outDir := filepath.Join(tmp, "out")
		_ = os.MkdirAll(pvcDir, 0o700)

		caPEM, caKeyPEM, chainPEM, keyPEM := makeTestChain(t, 365*24*time.Hour, 90*24*time.Hour)
		_ = os.WriteFile(filepath.Join(pvcDir, "ca.crt"), caPEM, 0o644)
		_ = os.WriteFile(filepath.Join(pvcDir, "ca.key"), caKeyPEM, 0o600)
		_ = os.WriteFile(filepath.Join(pvcDir, "tls.crt"), chainPEM, 0o644)
		_ = os.WriteFile(filepath.Join(pvcDir, "tls.key"), keyPEM, 0o600)

		client := fake.NewSimpleClientset(&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "ark-git-internal-token", Namespace: "flux-system"},
			Data:       map[string][]byte{"username": []byte("ark-git"), "password": []byte("tok")},
		})

		if err := SyncTLSAndFluxCA(ctx, SyncConfig{
			SecretDir:  secDir,
			PVCDir:     pvcDir,
			OutDir:     outDir,
			KubeClient: client,
		}); err != nil {
			t.Fatalf("SyncTLSAndFluxCA upgrade: %v", err)
		}
		gotOutTLS, _ := os.ReadFile(filepath.Join(outDir, "tls.crt"))
		if !bytes.Equal(gotOutTLS, chainPEM) {
			t.Fatalf("expected PVC leaf reused on v0.2.1 upgrade")
		}
		sec, _ := client.CoreV1().Secrets("flux-system").Get(ctx, "ark-git-internal-token", metav1.GetOptions{})
		if !bytes.Equal(sec.Data["ca.crt"], caPEM) {
			t.Fatalf("expected Flux CA patched on upgrade")
		}
	})

	t.Run("expiring leaf renews keeping CA and persists across restarts", func(t *testing.T) {
		tmp := t.TempDir()
		secDir := filepath.Join(tmp, "sec")
		pvcDir := filepath.Join(tmp, "pvc")
		outDir := filepath.Join(tmp, "out")
		_ = os.MkdirAll(secDir, 0o755)
		_ = os.MkdirAll(pvcDir, 0o700)

		caPEM, caKeyPEM, expChain, expKey := makeTestChain(t, 365*24*time.Hour, 5*24*time.Hour)
		_ = os.WriteFile(filepath.Join(secDir, "ca.crt"), caPEM, 0o644)
		_ = os.WriteFile(filepath.Join(secDir, "ca.key"), caKeyPEM, 0o600)
		_ = os.WriteFile(filepath.Join(secDir, "tls.crt"), expChain, 0o644)
		_ = os.WriteFile(filepath.Join(secDir, "tls.key"), expKey, 0o600)

		_ = os.WriteFile(filepath.Join(pvcDir, "ca.crt"), caPEM, 0o644)
		_ = os.WriteFile(filepath.Join(pvcDir, "ca.key"), caKeyPEM, 0o600)
		_ = os.WriteFile(filepath.Join(pvcDir, "tls.crt"), expChain, 0o644)
		_ = os.WriteFile(filepath.Join(pvcDir, "tls.key"), expKey, 0o600)

		cfg := SyncConfig{SecretDir: secDir, PVCDir: pvcDir, OutDir: outDir, NodeIP: "192.168.200.72"}
		if err := SyncTLSAndFluxCA(ctx, cfg); err != nil {
			t.Fatalf("first sync renew: %v", err)
		}
		firstCerts, _, err := readCertChainPEM(filepath.Join(outDir, "tls.crt"))
		if err != nil {
			t.Fatalf("read renewed leaf: %v", err)
		}
		if firstCerts[0].SerialNumber.Cmp(big.NewInt(2)) == 0 {
			t.Fatalf("expected renewed leaf serial != 2")
		}
		if err := SyncTLSAndFluxCA(ctx, cfg); err != nil {
			t.Fatalf("second sync: %v", err)
		}
		secondCerts, _, err := readCertChainPEM(filepath.Join(outDir, "tls.crt"))
		if err != nil {
			t.Fatalf("read 2nd leaf: %v", err)
		}
		if secondCerts[0].SerialNumber.Cmp(firstCerts[0].SerialNumber) != 0 {
			t.Fatalf("expected renewed PVC leaf preserved instead of overwritten from stale Secret")
		}
	})

	t.Run("blank PVC and missing secret generates CA and leaf with NodeIP SAN", func(t *testing.T) {
		tmp := t.TempDir()
		outDir := filepath.Join(tmp, "out")
		client := fake.NewSimpleClientset(&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "ark-git-internal-token", Namespace: "flux-system"},
			Data:       map[string][]byte{"username": []byte("ark-git"), "password": []byte("tok")},
		})

		if err := SyncTLSAndFluxCA(ctx, SyncConfig{
			SecretDir:  filepath.Join(tmp, "no-sec"),
			PVCDir:     filepath.Join(tmp, "empty-pvc"),
			OutDir:     outDir,
			NodeIP:     "192.168.200.72",
			KubeClient: client,
		}); err != nil {
			t.Fatalf("SyncTLSAndFluxCA blank: %v", err)
		}

		cert, err := tls.LoadX509KeyPair(filepath.Join(outDir, "tls.crt"), filepath.Join(outDir, "tls.key"))
		if err != nil {
			t.Fatalf("LoadX509KeyPair: %v", err)
		}
		leaf, _ := x509.ParseCertificate(cert.Certificate[0])
		caCerts, _, _ := readCertChainPEM(filepath.Join(outDir, "ca.crt"))
		roots := x509.NewCertPool()
		roots.AddCert(caCerts[0])
		for _, host := range []string{"ark-control-plane.ark-system.svc.cluster.local", "192.168.200.72"} {
			if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: host}); err != nil {
				t.Fatalf("verify %s: %v", host, err)
			}
		}
		sec, _ := client.CoreV1().Secrets("flux-system").Get(ctx, "ark-git-internal-token", metav1.GetOptions{})
		if len(sec.Data["ca.crt"]) == 0 {
			t.Fatalf("expected ca.crt patched")
		}
	})

	t.Run("NotFound secret succeeds while Forbidden fails loudly", func(t *testing.T) {
		tmp := t.TempDir()
		notFoundClient := fake.NewSimpleClientset()
		if err := SyncTLSAndFluxCA(ctx, SyncConfig{
			SecretDir:  filepath.Join(tmp, "no-sec"),
			PVCDir:     filepath.Join(tmp, "pvc1"),
			OutDir:     filepath.Join(tmp, "out1"),
			KubeClient: notFoundClient,
		}); err != nil {
			t.Fatalf("expected NotFound to succeed, got %v", err)
		}

		forbiddenClient := fake.NewSimpleClientset()
		forbiddenClient.PrependReactor("get", "secrets", func(action k8stesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "secrets"}, "ark-git-internal-token", errors.New("forbidden"))
		})
		if err := SyncTLSAndFluxCA(ctx, SyncConfig{
			SecretDir:  filepath.Join(tmp, "no-sec"),
			PVCDir:     filepath.Join(tmp, "pvc2"),
			OutDir:     filepath.Join(tmp, "out2"),
			KubeClient: forbiddenClient,
		}); err == nil {
			t.Fatalf("expected Forbidden error to fail loudly")
		}
	})

	t.Run("non-owned group-writable OutDir and PVCDir skip chmod without EPERM", func(t *testing.T) {
		tmp := t.TempDir()
		secDir := filepath.Join(tmp, "sec")
		pvcDir := filepath.Join(tmp, "pvc")
		outDir := filepath.Join(tmp, "out")
		_ = os.MkdirAll(secDir, 0o755)
		_ = os.MkdirAll(pvcDir, 0o775)
		_ = os.MkdirAll(outDir, 0o775)
		_ = os.Chmod(pvcDir, 0o775)
		_ = os.Chmod(outDir, 0o775)

		caPEM, caKeyPEM, chainPEM, keyPEM := makeTestChain(t, 365*24*time.Hour, 90*24*time.Hour)
		_ = os.WriteFile(filepath.Join(secDir, "ca.crt"), caPEM, 0o644)
		_ = os.WriteFile(filepath.Join(secDir, "ca.key"), caKeyPEM, 0o600)
		_ = os.WriteFile(filepath.Join(secDir, "tls.crt"), chainPEM, 0o644)
		_ = os.WriteFile(filepath.Join(secDir, "tls.key"), keyPEM, 0o600)

		origOwned := dirOwnedByCurrentUser
		dirOwnedByCurrentUser = func(_ *unix.Stat_t, _ string) bool { return false }
		t.Cleanup(func() { dirOwnedByCurrentUser = origOwned })

		cfg := SyncConfig{SecretDir: secDir, PVCDir: pvcDir, OutDir: outDir}
		if err := SyncTLSAndFluxCA(ctx, cfg); err != nil {
			t.Fatalf("first sync on non-owned dirs: %v", err)
		}
		if err := SyncTLSAndFluxCA(ctx, cfg); err != nil {
			t.Fatalf("restart sync on non-owned dirs: %v", err)
		}
		pvcInfo, _ := os.Stat(pvcDir)
		outInfo, _ := os.Stat(outDir)
		if pvcInfo.Mode().Perm() != 0o775 || outInfo.Mode().Perm() != 0o775 {
			t.Fatalf("expected non-owned dir modes preserved (0775), got pvc=%o out=%o", pvcInfo.Mode().Perm(), outInfo.Mode().Perm())
		}
		keyInfo, _ := os.Stat(filepath.Join(outDir, "tls.key"))
		crtInfo, _ := os.Stat(filepath.Join(outDir, "tls.crt"))
		if keyInfo.Mode().Perm() != 0o600 || crtInfo.Mode().Perm() != 0o644 {
			t.Fatalf("unexpected out file perms key=%o crt=%o", keyInfo.Mode().Perm(), crtInfo.Mode().Perm())
		}
	})

	t.Run("permission error on PVC fails loudly instead of regenerating CA", func(t *testing.T) {
		tmp := t.TempDir()
		pvcDir := filepath.Join(tmp, "pvc")
		outDir := filepath.Join(tmp, "out")
		_ = os.MkdirAll(pvcDir, 0o700)

		caPEM, caKeyPEM, expChain, expKey := makeTestChain(t, 365*24*time.Hour, 5*24*time.Hour)
		_ = os.WriteFile(filepath.Join(pvcDir, "ca.crt"), caPEM, 0o644)
		caKeyPath := filepath.Join(pvcDir, "ca.key")
		_ = os.WriteFile(caKeyPath, caKeyPEM, 0o000)
		_ = os.WriteFile(filepath.Join(pvcDir, "tls.crt"), expChain, 0o644)
		_ = os.WriteFile(filepath.Join(pvcDir, "tls.key"), expKey, 0o600)
		t.Cleanup(func() {
			_ = os.Chmod(pvcDir, 0o700)
			_ = os.Chmod(caKeyPath, 0o600)
		})

		if os.Geteuid() != 0 {
			err := SyncTLSAndFluxCA(ctx, SyncConfig{SecretDir: filepath.Join(tmp, "no-sec"), PVCDir: pvcDir, OutDir: outDir})
			if !errors.Is(err, os.ErrPermission) {
				t.Fatalf("expected os.ErrPermission on unreadable ca.key, got %v", err)
			}
			_ = os.Chmod(pvcDir, 0o000)
			origOwned := dirOwnedByCurrentUser
			dirOwnedByCurrentUser = func(_ *unix.Stat_t, _ string) bool { return false }
			t.Cleanup(func() { dirOwnedByCurrentUser = origOwned })
			err = SyncTLSAndFluxCA(ctx, SyncConfig{SecretDir: filepath.Join(tmp, "no-sec"), PVCDir: pvcDir, OutDir: outDir})
			if !errors.Is(err, os.ErrPermission) {
				t.Fatalf("expected os.ErrPermission on unreadable PVCDir, got %v", err)
			}
		}
	})

	t.Run("MigrateLegacyTLS moves legacy PVC files preserving CA and deletes legacy keys", func(t *testing.T) {
		tmp := t.TempDir()
		legacyDir := filepath.Join(tmp, "state", "tls")
		caPVCDir := filepath.Join(tmp, "ca-pvc", "tls")
		outDir := filepath.Join(tmp, "out-vol", "serving")
		_ = os.MkdirAll(legacyDir, 0o700)

		caPEM, caKeyPEM, chainPEM, keyPEM := makeTestChain(t, 365*24*time.Hour, 90*24*time.Hour)
		_ = os.WriteFile(filepath.Join(legacyDir, "ca.crt"), caPEM, 0o644)
		_ = os.WriteFile(filepath.Join(legacyDir, "ca.key"), caKeyPEM, 0o600)
		_ = os.WriteFile(filepath.Join(legacyDir, "tls.crt"), chainPEM, 0o644)
		_ = os.WriteFile(filepath.Join(legacyDir, "tls.key"), keyPEM, 0o600)
		caCertsBefore, _, _ := readCertChainPEM(filepath.Join(legacyDir, "ca.crt"))
		wantFP := CertFingerprintSHA256(caCertsBefore[0])

		migCfg := LegacyMigrateConfig{
			LegacyDir: legacyDir,
			PVCDir:    caPVCDir,
			TargetUID: os.Geteuid(),
			TargetGID: os.Getegid(),
		}
		if err := MigrateLegacyTLS(migCfg); err != nil {
			t.Fatalf("first MigrateLegacyTLS: %v", err)
		}
		if _, err := os.Stat(filepath.Join(legacyDir, "ca.key")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("legacy ca.key must be removed after migration, err=%v", err)
		}
		if err := MigrateLegacyTLS(migCfg); err != nil {
			t.Fatalf("second MigrateLegacyTLS (idempotent): %v", err)
		}
		if err := SyncTLSAndFluxCA(ctx, SyncConfig{
			SecretDir: filepath.Join(tmp, "missing-sec"),
			PVCDir:    caPVCDir,
			OutDir:    outDir,
		}); err != nil {
			t.Fatalf("SyncTLSAndFluxCA after migration: %v", err)
		}
		caCertsAfter, _, err := readCertChainPEM(filepath.Join(outDir, "ca.crt"))
		if err != nil {
			t.Fatalf("read out ca.crt: %v", err)
		}
		if gotFP := CertFingerprintSHA256(caCertsAfter[0]); gotFP != wantFP {
			t.Fatalf("CA fingerprint changed across migration: got %s, want %s", gotFP, wantFP)
		}
		if _, err := os.Stat(filepath.Join(outDir, "ca.key")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("out dir must not contain ca.key, err=%v", err)
		}
	})

	t.Run("renewal preserves existing valid PVC CA even when Secret has different CA", func(t *testing.T) {
		tmp := t.TempDir()
		secDir := filepath.Join(tmp, "sec")
		pvcDir := filepath.Join(tmp, "pvc")
		outDir := filepath.Join(tmp, "out")
		_ = os.MkdirAll(secDir, 0o755)
		_ = os.MkdirAll(pvcDir, 0o700)

		ca1PEM, ca1KeyPEM, exp1Chain, exp1Key := makeTestChain(t, 365*24*time.Hour, 5*24*time.Hour)
		_ = os.WriteFile(filepath.Join(pvcDir, "ca.crt"), ca1PEM, 0o644)
		_ = os.WriteFile(filepath.Join(pvcDir, "ca.key"), ca1KeyPEM, 0o600)
		_ = os.WriteFile(filepath.Join(pvcDir, "tls.crt"), exp1Chain, 0o644)
		_ = os.WriteFile(filepath.Join(pvcDir, "tls.key"), exp1Key, 0o600)
		ca1Certs, _, _ := readCertChainPEM(filepath.Join(pvcDir, "ca.crt"))
		wantFP := CertFingerprintSHA256(ca1Certs[0])

		ca2PEM, ca2KeyPEM, sec2Chain, sec2Key := makeTestChain(t, 365*24*time.Hour, 90*24*time.Hour)
		_ = os.WriteFile(filepath.Join(secDir, "ca.crt"), ca2PEM, 0o644)
		_ = os.WriteFile(filepath.Join(secDir, "ca.key"), ca2KeyPEM, 0o600)
		_ = os.WriteFile(filepath.Join(secDir, "tls.crt"), sec2Chain, 0o644)
		_ = os.WriteFile(filepath.Join(secDir, "tls.key"), sec2Key, 0o600)

		cfg := SyncConfig{SecretDir: secDir, PVCDir: pvcDir, OutDir: outDir, NodeIP: "192.168.200.72"}
		if err := SyncTLSAndFluxCA(ctx, cfg); err != nil {
			t.Fatalf("SyncTLSAndFluxCA renew priority: %v", err)
		}
		outCACerts, _, err := readCertChainPEM(filepath.Join(outDir, "ca.crt"))
		if err != nil {
			t.Fatalf("read out ca.crt: %v", err)
		}
		if gotFP := CertFingerprintSHA256(outCACerts[0]); gotFP != wantFP {
			t.Fatalf("CA overwritten by Secret during leaf renewal: got %s, want %s", gotFP, wantFP)
		}
		outLeafCerts, _, err := readCertChainPEM(filepath.Join(outDir, "tls.crt"))
		if err != nil {
			t.Fatalf("read out tls.crt: %v", err)
		}
		roots := x509.NewCertPool()
		roots.AddCert(ca1Certs[0])
		if _, err := outLeafCerts[0].Verify(x509.VerifyOptions{Roots: roots, DNSName: "ark-control-plane.ark-system.svc.cluster.local"}); err != nil {
			t.Fatalf("renewed leaf not signed by PVC CA1: %v", err)
		}
	})

	t.Run("MigrateLegacyTLS aborts on target CA conflict without deleting legacy CA A or modifying target CA B", func(t *testing.T) {
		tmp := t.TempDir()
		legacyDir := filepath.Join(tmp, "state", "tls")
		caPVCDir := filepath.Join(tmp, "ca-pvc", "tls")
		outDir := filepath.Join(tmp, "out-vol", "serving")
		_ = os.MkdirAll(legacyDir, 0o700)
		_ = os.MkdirAll(caPVCDir, 0o700)

		caAPEM, caAKeyPEM, chainAPEM, keyAPEM := makeTestChain(t, 365*24*time.Hour, 90*24*time.Hour)
		_ = os.WriteFile(filepath.Join(legacyDir, "ca.crt"), caAPEM, 0o644)
		_ = os.WriteFile(filepath.Join(legacyDir, "ca.key"), caAKeyPEM, 0o600)
		_ = os.WriteFile(filepath.Join(legacyDir, "tls.crt"), chainAPEM, 0o644)
		_ = os.WriteFile(filepath.Join(legacyDir, "tls.key"), keyAPEM, 0o600)

		_, caBKeyPEM, _, _ := makeTestChain(t, 365*24*time.Hour, 90*24*time.Hour)
		_ = os.WriteFile(filepath.Join(caPVCDir, "ca.key"), caBKeyPEM, 0o600)

		err := MigrateLegacyTLS(LegacyMigrateConfig{
			LegacyDir: legacyDir,
			PVCDir:    caPVCDir,
			TargetUID: os.Geteuid(),
			TargetGID: os.Getegid(),
		})
		if !errors.Is(err, ErrTLSMigrationConflict) {
			t.Fatalf("expected ErrTLSMigrationConflict, got %v", err)
		}

		for name, want := range map[string][]byte{
			"ca.crt":  caAPEM,
			"ca.key":  caAKeyPEM,
			"tls.crt": chainAPEM,
			"tls.key": keyAPEM,
		} {
			got, readErr := os.ReadFile(filepath.Join(legacyDir, name))
			if readErr != nil || !bytes.Equal(got, want) {
				t.Fatalf("legacy %s altered or deleted on conflict: err=%v eq=%v", name, readErr, bytes.Equal(got, want))
			}
		}
		gotBKey, err := os.ReadFile(filepath.Join(caPVCDir, "ca.key"))
		if err != nil || !bytes.Equal(gotBKey, caBKeyPEM) {
			t.Fatalf("target ca.key altered on conflict: err=%v eq=%v", err, bytes.Equal(gotBKey, caBKeyPEM))
		}
		if _, err := os.Stat(filepath.Join(caPVCDir, "ca.crt")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("unexpected target ca.crt created during conflict: %v", err)
		}

		caCertsA, _, _ := readCertChainPEM(filepath.Join(legacyDir, "ca.crt"))
		wantFP := CertFingerprintSHA256(caCertsA[0])
		if err := SyncTLSAndFluxCA(ctx, SyncConfig{
			SecretDir: filepath.Join(tmp, "missing-sec"),
			PVCDir:    legacyDir,
			OutDir:    outDir,
			Now:       func() time.Time { return time.Now().UTC().Add(70 * 24 * time.Hour) },
		}); err != nil {
			t.Fatalf("SyncTLSAndFluxCA after conflict: %v", err)
		}
		outCACerts, _, _ := readCertChainPEM(filepath.Join(outDir, "ca.crt"))
		if gotFP := CertFingerprintSHA256(outCACerts[0]); gotFP != wantFP {
			t.Fatalf("CA A lost during post-conflict renewal: got %s, want %s", gotFP, wantFP)
		}
	})

	t.Run("MigrateLegacyTLS resumes interrupted copy and interrupted cleanup preserving CA", func(t *testing.T) {
		tmp := t.TempDir()
		legacyDir := filepath.Join(tmp, "state", "tls")
		caPVCDir := filepath.Join(tmp, "ca-pvc", "tls")
		_ = os.MkdirAll(legacyDir, 0o700)

		caPEM, caKeyPEM, chainPEM, keyPEM := makeTestChain(t, 365*24*time.Hour, 90*24*time.Hour)
		_ = os.WriteFile(filepath.Join(legacyDir, "ca.crt"), caPEM, 0o644)
		_ = os.WriteFile(filepath.Join(legacyDir, "ca.key"), caKeyPEM, 0o600)
		_ = os.WriteFile(filepath.Join(legacyDir, "tls.crt"), chainPEM, 0o644)
		_ = os.WriteFile(filepath.Join(legacyDir, "tls.key"), keyPEM, 0o600)
		caCerts, _, _ := readCertChainPEM(filepath.Join(legacyDir, "ca.crt"))
		wantFP := CertFingerprintSHA256(caCerts[0])

		copyCrashErr := errors.New("simulated copy crash")
		err := MigrateLegacyTLS(LegacyMigrateConfig{
			LegacyDir: legacyDir,
			PVCDir:    caPVCDir,
			TargetUID: os.Geteuid(),
			TargetGID: os.Getegid(),
			afterCopyFile: func(name string) error {
				if name == "ca.key" {
					return copyCrashErr
				}
				return nil
			},
		})
		if !errors.Is(err, copyCrashErr) {
			t.Fatalf("expected copyCrashErr, got %v", err)
		}
		if _, err := os.Stat(filepath.Join(legacyDir, "ca.key")); err != nil {
			t.Fatalf("legacy ca.key must remain after copy crash: %v", err)
		}

		cleanCrashErr := errors.New("simulated cleanup crash")
		err = MigrateLegacyTLS(LegacyMigrateConfig{
			LegacyDir: legacyDir,
			PVCDir:    caPVCDir,
			TargetUID: os.Geteuid(),
			TargetGID: os.Getegid(),
			afterRemoveLegacyFile: func(name string) error {
				if name == "ca.key" {
					return cleanCrashErr
				}
				return nil
			},
		})
		if !errors.Is(err, cleanCrashErr) {
			t.Fatalf("expected cleanCrashErr, got %v", err)
		}

		if err := MigrateLegacyTLS(LegacyMigrateConfig{
			LegacyDir: legacyDir,
			PVCDir:    caPVCDir,
			TargetUID: os.Geteuid(),
			TargetGID: os.Getegid(),
		}); err != nil {
			t.Fatalf("resume MigrateLegacyTLS: %v", err)
		}
		gotCA, _, _ := readCertChainPEM(filepath.Join(caPVCDir, "ca.crt"))
		if gotFP := CertFingerprintSHA256(gotCA[0]); gotFP != wantFP {
			t.Fatalf("CA fingerprint changed after crash recovery: got %s, want %s", gotFP, wantFP)
		}
		if _, err := os.Stat(legacyDir); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected legacy dir removed after completed recovery, err=%v", err)
		}
	})

	t.Run("MigrateLegacyTLS root transition normalizes wide target permissions and chowns to target UID/GID", func(t *testing.T) {
		tmp := t.TempDir()
		legacyDir := filepath.Join(tmp, "legacy", "tls")
		caPVCDir := filepath.Join(tmp, "ca-pvc", "tls")
		_ = os.MkdirAll(caPVCDir, 0o755)
		_ = os.Chmod(caPVCDir, 0o755)

		caPEM, caKeyPEM, chainPEM, keyPEM := makeTestChain(t, 365*24*time.Hour, 90*24*time.Hour)
		_ = os.WriteFile(filepath.Join(caPVCDir, "ca.crt"), caPEM, 0o666)
		_ = os.WriteFile(filepath.Join(caPVCDir, "ca.key"), caKeyPEM, 0o644)
		_ = os.WriteFile(filepath.Join(caPVCDir, "tls.crt"), chainPEM, 0o666)
		_ = os.WriteFile(filepath.Join(caPVCDir, "tls.key"), keyPEM, 0o644)
		_ = os.Chmod(filepath.Join(caPVCDir, "ca.key"), 0o644)
		_ = os.Chmod(filepath.Join(caPVCDir, "tls.key"), 0o644)

		owners := make(map[string][2]int)
		origEUID := currentEUID
		origFchown := fchownFD
		origStatOwner := statOwnerUIDGID
		currentEUID = func() int { return 0 }
		fchownFD = func(_ int, path string, uid, gid int) error {
			owners[filepath.Clean(path)] = [2]int{uid, gid}
			return nil
		}
		statOwnerUIDGID = func(_ *unix.Stat_t, path string) (int, int, bool) {
			if v, ok := owners[filepath.Clean(path)]; ok {
				return v[0], v[1], true
			}
			return 0, 0, true
		}
		t.Cleanup(func() {
			currentEUID = origEUID
			fchownFD = origFchown
			statOwnerUIDGID = origStatOwner
		})

		if err := MigrateLegacyTLS(LegacyMigrateConfig{
			LegacyDir: legacyDir,
			PVCDir:    caPVCDir,
			TargetUID: 65532,
			TargetGID: 65532,
		}); err != nil {
			t.Fatalf("MigrateLegacyTLS root perm normalization: %v", err)
		}

		dirInfo, _ := os.Stat(caPVCDir)
		if dirInfo.Mode().Perm() != 0o700 {
			t.Fatalf("caPVCDir mode = %o, want 0700", dirInfo.Mode().Perm())
		}
		for _, tc := range []struct {
			name string
			mode os.FileMode
		}{
			{"ca.crt", 0o644},
			{"ca.key", 0o600},
			{"tls.crt", 0o644},
			{"tls.key", 0o600},
		} {
			p := filepath.Join(caPVCDir, tc.name)
			info, err := os.Stat(p)
			if err != nil {
				t.Fatalf("stat %s: %v", tc.name, err)
			}
			if info.Mode().Perm() != tc.mode {
				t.Fatalf("%s mode = %o, want %o", tc.name, info.Mode().Perm(), tc.mode)
			}
			if got, ok := owners[filepath.Clean(p)]; !ok || got != [2]int{65532, 65532} {
				t.Fatalf("%s owner = %v (ok=%v), want 65532:65532", tc.name, got, ok)
			}
		}
		if got, ok := owners[filepath.Clean(caPVCDir)]; !ok || got != [2]int{65532, 65532} {
			t.Fatalf("caPVCDir owner = %v (ok=%v), want 65532:65532", got, ok)
		}
	})

	t.Run("MigrateLegacyTLS preserves expired leaf upgrade and allows SyncTLSAndFluxCA renewal under migrated CA", func(t *testing.T) {
		tmp := t.TempDir()
		legacyDir := filepath.Join(tmp, "state", "tls")
		caPVCDir := filepath.Join(tmp, "ca-pvc", "tls")
		outDir := filepath.Join(tmp, "out", "serving")
		_ = os.MkdirAll(legacyDir, 0o700)

		caPEM, caKeyPEM, expChain, expKey := makeTestChain(t, 365*24*time.Hour, 5*24*time.Hour)
		_ = os.WriteFile(filepath.Join(legacyDir, "ca.crt"), caPEM, 0o644)
		_ = os.WriteFile(filepath.Join(legacyDir, "ca.key"), caKeyPEM, 0o600)
		_ = os.WriteFile(filepath.Join(legacyDir, "tls.crt"), expChain, 0o644)
		_ = os.WriteFile(filepath.Join(legacyDir, "tls.key"), expKey, 0o600)
		caCerts, _, _ := readCertChainPEM(filepath.Join(legacyDir, "ca.crt"))
		wantFP := CertFingerprintSHA256(caCerts[0])

		if err := MigrateLegacyTLS(LegacyMigrateConfig{
			LegacyDir: legacyDir,
			PVCDir:    caPVCDir,
			TargetUID: os.Geteuid(),
			TargetGID: os.Getegid(),
		}); err != nil {
			t.Fatalf("MigrateLegacyTLS expired leaf: %v", err)
		}
		if err := SyncTLSAndFluxCA(ctx, SyncConfig{
			SecretDir: filepath.Join(tmp, "missing-sec"),
			PVCDir:    caPVCDir,
			OutDir:    outDir,
			Now:       func() time.Time { return time.Now().UTC().Add(10 * 24 * time.Hour) },
		}); err != nil {
			t.Fatalf("SyncTLSAndFluxCA post-migration renewal: %v", err)
		}
		outCA, _, _ := readCertChainPEM(filepath.Join(outDir, "ca.crt"))
		if gotFP := CertFingerprintSHA256(outCA[0]); gotFP != wantFP {
			t.Fatalf("CA fingerprint changed on post-migration expired-leaf renewal: got %s, want %s", gotFP, wantFP)
		}
	})

	t.Run("MigrateLegacyTLS rejects identical LegacyDir and PVCDir preserving all 4 files and modes", func(t *testing.T) {
		tmp := t.TempDir()
		dir := filepath.Join(tmp, "tls")
		_ = os.MkdirAll(dir, 0o700)

		caPEM, caKeyPEM, chainPEM, keyPEM := makeTestChain(t, 365*24*time.Hour, 90*24*time.Hour)
		expected := map[string]struct {
			data []byte
			mode os.FileMode
		}{
			"ca.crt":  {data: caPEM, mode: 0o644},
			"ca.key":  {data: caKeyPEM, mode: 0o600},
			"tls.crt": {data: chainPEM, mode: 0o644},
			"tls.key": {data: keyPEM, mode: 0o600},
		}
		for name, f := range expected {
			p := filepath.Join(dir, name)
			if err := os.WriteFile(p, f.data, f.mode); err != nil {
				t.Fatalf("write %s: %v", name, err)
			}
			if err := os.Chmod(p, f.mode); err != nil {
				t.Fatalf("chmod %s: %v", name, err)
			}
		}

		err := MigrateLegacyTLS(LegacyMigrateConfig{
			LegacyDir: dir,
			PVCDir:    dir,
			TargetUID: os.Geteuid(),
			TargetGID: os.Getegid(),
		})
		if !errors.Is(err, ErrTLSMigrationConflict) {
			t.Fatalf("expected ErrTLSMigrationConflict on same dir, got %v", err)
		}
		for name, f := range expected {
			p := filepath.Join(dir, name)
			info, statErr := os.Stat(p)
			if statErr != nil {
				t.Fatalf("missing %s after same-dir rejection: %v", name, statErr)
			}
			if info.Mode().Perm() != f.mode {
				t.Fatalf("%s mode = %o, want %o", name, info.Mode().Perm(), f.mode)
			}
			raw, readErr := os.ReadFile(p)
			if readErr != nil || !bytes.Equal(raw, f.data) {
				t.Fatalf("%s content altered after same-dir rejection: err=%v eq=%v", name, readErr, bytes.Equal(raw, f.data))
			}
		}
	})

	t.Run("MigrateLegacyTLS rejects symlinked directories in both directions preserving all 4 files and modes", func(t *testing.T) {
		tmp := t.TempDir()
		realDir := filepath.Join(tmp, "real-tls")
		linkToReal := filepath.Join(tmp, "link-tls")
		_ = os.MkdirAll(realDir, 0o700)
		if err := os.Symlink(realDir, linkToReal); err != nil {
			t.Fatalf("symlink dir: %v", err)
		}

		caPEM, caKeyPEM, chainPEM, keyPEM := makeTestChain(t, 365*24*time.Hour, 90*24*time.Hour)
		expected := map[string]struct {
			data []byte
			mode os.FileMode
		}{
			"ca.crt":  {data: caPEM, mode: 0o644},
			"ca.key":  {data: caKeyPEM, mode: 0o600},
			"tls.crt": {data: chainPEM, mode: 0o644},
			"tls.key": {data: keyPEM, mode: 0o600},
		}
		for name, f := range expected {
			p := filepath.Join(realDir, name)
			if err := os.WriteFile(p, f.data, f.mode); err != nil {
				t.Fatalf("write %s: %v", name, err)
			}
			if err := os.Chmod(p, f.mode); err != nil {
				t.Fatalf("chmod %s: %v", name, err)
			}
		}

		for _, tc := range []struct {
			name   string
			legacy string
			pvc    string
		}{
			{name: "PVCDir symlink -> LegacyDir", legacy: realDir, pvc: linkToReal},
			{name: "LegacyDir symlink -> PVCDir", legacy: linkToReal, pvc: realDir},
		} {
			err := MigrateLegacyTLS(LegacyMigrateConfig{
				LegacyDir: tc.legacy,
				PVCDir:    tc.pvc,
				TargetUID: os.Geteuid(),
				TargetGID: os.Getegid(),
			})
			if !errors.Is(err, ErrTLSMigrationConflict) {
				t.Fatalf("%s: expected ErrTLSMigrationConflict, got %v", tc.name, err)
			}
			for name, f := range expected {
				p := filepath.Join(realDir, name)
				info, statErr := os.Stat(p)
				if statErr != nil {
					t.Fatalf("%s: missing %s: %v", tc.name, name, statErr)
				}
				if info.Mode().Perm() != f.mode {
					t.Fatalf("%s: %s mode = %o, want %o", tc.name, name, info.Mode().Perm(), f.mode)
				}
				raw, _ := os.ReadFile(p)
				if !bytes.Equal(raw, f.data) {
					t.Fatalf("%s: %s content altered", tc.name, name)
				}
			}
		}
	})

	t.Run("MigrateLegacyTLS rejects symlinked managed file preserving all legacy files", func(t *testing.T) {
		tmp := t.TempDir()
		legacyDir := filepath.Join(tmp, "legacy")
		caPVCDir := filepath.Join(tmp, "ca-pvc")
		_ = os.MkdirAll(legacyDir, 0o700)
		_ = os.MkdirAll(caPVCDir, 0o700)

		caPEM, caKeyPEM, chainPEM, keyPEM := makeTestChain(t, 365*24*time.Hour, 90*24*time.Hour)
		expected := map[string]struct {
			data []byte
			mode os.FileMode
		}{
			"ca.crt":  {data: caPEM, mode: 0o644},
			"ca.key":  {data: caKeyPEM, mode: 0o600},
			"tls.crt": {data: chainPEM, mode: 0o644},
			"tls.key": {data: keyPEM, mode: 0o600},
		}
		for name, f := range expected {
			p := filepath.Join(legacyDir, name)
			if err := os.WriteFile(p, f.data, f.mode); err != nil {
				t.Fatalf("write %s: %v", name, err)
			}
			if err := os.Chmod(p, f.mode); err != nil {
				t.Fatalf("chmod %s: %v", name, err)
			}
		}
		if err := os.Symlink(filepath.Join(legacyDir, "ca.key"), filepath.Join(caPVCDir, "ca.key")); err != nil {
			t.Fatalf("symlink ca.key: %v", err)
		}

		err := MigrateLegacyTLS(LegacyMigrateConfig{
			LegacyDir: legacyDir,
			PVCDir:    caPVCDir,
			TargetUID: os.Geteuid(),
			TargetGID: os.Getegid(),
		})
		if !errors.Is(err, ErrTLSMigrationConflict) {
			t.Fatalf("expected ErrTLSMigrationConflict on symlinked managed file, got %v", err)
		}
		for name, f := range expected {
			p := filepath.Join(legacyDir, name)
			info, statErr := os.Stat(p)
			if statErr != nil || info.Mode().Perm() != f.mode {
				t.Fatalf("legacy %s altered: err=%v mode=%v", name, statErr, info)
			}
			raw, _ := os.ReadFile(p)
			if !bytes.Equal(raw, f.data) {
				t.Fatalf("legacy %s bytes altered", name)
			}
		}
	})

	t.Run("MigrateLegacyTLS rejects hardlinked managed file preserving all legacy files", func(t *testing.T) {
		tmp := t.TempDir()
		legacyDir := filepath.Join(tmp, "legacy")
		caPVCDir := filepath.Join(tmp, "ca-pvc")
		_ = os.MkdirAll(legacyDir, 0o700)
		_ = os.MkdirAll(caPVCDir, 0o700)

		caPEM, caKeyPEM, chainPEM, keyPEM := makeTestChain(t, 365*24*time.Hour, 90*24*time.Hour)
		expected := map[string]struct {
			data []byte
			mode os.FileMode
		}{
			"ca.crt":  {data: caPEM, mode: 0o644},
			"ca.key":  {data: caKeyPEM, mode: 0o600},
			"tls.crt": {data: chainPEM, mode: 0o644},
			"tls.key": {data: keyPEM, mode: 0o600},
		}
		for name, f := range expected {
			p := filepath.Join(legacyDir, name)
			if err := os.WriteFile(p, f.data, f.mode); err != nil {
				t.Fatalf("write %s: %v", name, err)
			}
			if err := os.Chmod(p, f.mode); err != nil {
				t.Fatalf("chmod %s: %v", name, err)
			}
		}
		if err := os.Link(filepath.Join(legacyDir, "ca.key"), filepath.Join(caPVCDir, "ca.key")); err != nil {
			t.Fatalf("hardlink ca.key: %v", err)
		}

		err := MigrateLegacyTLS(LegacyMigrateConfig{
			LegacyDir: legacyDir,
			PVCDir:    caPVCDir,
			TargetUID: os.Geteuid(),
			TargetGID: os.Getegid(),
		})
		if !errors.Is(err, ErrTLSMigrationConflict) {
			t.Fatalf("expected ErrTLSMigrationConflict on hardlinked managed file, got %v", err)
		}
		for name, f := range expected {
			p := filepath.Join(legacyDir, name)
			info, statErr := os.Stat(p)
			if statErr != nil || info.Mode().Perm() != f.mode {
				t.Fatalf("legacy %s altered: err=%v mode=%v", name, statErr, info)
			}
			raw, _ := os.ReadFile(p)
			if !bytes.Equal(raw, f.data) {
				t.Fatalf("legacy %s bytes altered", name)
			}
		}
	})

	t.Run("SyncTLSAndFluxCA rejects identical or symlinked PVCDir and OutDir preserving ca.key", func(t *testing.T) {
		tmp := t.TempDir()
		pvcDir := filepath.Join(tmp, "pvc")
		linkOutDir := filepath.Join(tmp, "out-link")
		_ = os.MkdirAll(pvcDir, 0o700)
		if err := os.Symlink(pvcDir, linkOutDir); err != nil {
			t.Fatalf("symlink outDir: %v", err)
		}

		caPEM, caKeyPEM, chainPEM, keyPEM := makeTestChain(t, 365*24*time.Hour, 90*24*time.Hour)
		_ = os.WriteFile(filepath.Join(pvcDir, "ca.crt"), caPEM, 0o644)
		_ = os.WriteFile(filepath.Join(pvcDir, "ca.key"), caKeyPEM, 0o600)
		_ = os.WriteFile(filepath.Join(pvcDir, "tls.crt"), chainPEM, 0o644)
		_ = os.WriteFile(filepath.Join(pvcDir, "tls.key"), keyPEM, 0o600)

		for _, outDir := range []string{pvcDir, linkOutDir} {
			err := SyncTLSAndFluxCA(ctx, SyncConfig{
				SecretDir: filepath.Join(tmp, "missing-sec"),
				PVCDir:    pvcDir,
				OutDir:    outDir,
			})
			if !errors.Is(err, ErrTLSMigrationConflict) {
				t.Fatalf("expected ErrTLSMigrationConflict for outDir=%s, got %v", outDir, err)
			}
		}
		gotCAKey, err := os.ReadFile(filepath.Join(pvcDir, "ca.key"))
		if err != nil || !bytes.Equal(gotCAKey, caKeyPEM) {
			t.Fatalf("ca.key must remain intact when SyncTLSAndFluxCA rejects aliased OutDir: err=%v eq=%v", err, bytes.Equal(gotCAKey, caKeyPEM))
		}
	})

	t.Run("MigrateLegacyTLS migrates keyless 3-file bundle, survives tls.key cleanup crash, and serves TLS", func(t *testing.T) {
		tmp := t.TempDir()
		legacyDir := filepath.Join(tmp, "legacy", "tls")
		caPVCDir := filepath.Join(tmp, "ca-pvc", "tls")
		outDir := filepath.Join(tmp, "out", "serving")
		_ = os.MkdirAll(legacyDir, 0o700)

		caPEM, _, chainPEM, keyPEM := makeTestChain(t, 365*24*time.Hour, 90*24*time.Hour)
		_ = os.WriteFile(filepath.Join(legacyDir, "ca.crt"), caPEM, 0o644)
		_ = os.WriteFile(filepath.Join(legacyDir, "tls.crt"), chainPEM, 0o644)
		_ = os.WriteFile(filepath.Join(legacyDir, "tls.key"), keyPEM, 0o600)

		crashErr := errors.New("crash right after removing tls.key")
		err := MigrateLegacyTLS(LegacyMigrateConfig{
			LegacyDir: legacyDir,
			PVCDir:    caPVCDir,
			TargetUID: os.Geteuid(),
			TargetGID: os.Getegid(),
			afterRemoveLegacyFile: func(name string) error {
				if name == "tls.key" {
					return crashErr
				}
				return nil
			},
		})
		if !errors.Is(err, crashErr) {
			t.Fatalf("expected crashErr, got %v", err)
		}

		cfg := LegacyMigrateConfig{
			LegacyDir: legacyDir,
			PVCDir:    caPVCDir,
			TargetUID: os.Geteuid(),
			TargetGID: os.Getegid(),
		}
		if err := MigrateLegacyTLS(cfg); err != nil {
			t.Fatalf("retry keyless migration after cleanup crash: %v", err)
		}
		if err := MigrateLegacyTLS(cfg); err != nil {
			t.Fatalf("idempotent keyless restart: %v", err)
		}
		if _, err := os.Stat(filepath.Join(caPVCDir, "ca.key")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("unexpected ca.key in keyless target: err=%v", err)
		}
		if err := SyncTLSAndFluxCA(ctx, SyncConfig{
			SecretDir: filepath.Join(tmp, "missing-sec"),
			PVCDir:    caPVCDir,
			OutDir:    outDir,
		}); err != nil {
			t.Fatalf("SyncTLSAndFluxCA after keyless migration: %v", err)
		}
		gotLeaf, _ := os.ReadFile(filepath.Join(outDir, "tls.crt"))
		if !bytes.Equal(gotLeaf, chainPEM) {
			t.Fatalf("serving tls.crt mismatch after keyless migration")
		}
	})

	t.Run("MigrateLegacyTLS rejects keyless legacy against conflicting target ca.key preserving both", func(t *testing.T) {
		tmp := t.TempDir()
		legacyDir := filepath.Join(tmp, "legacy", "tls")
		caPVCDir := filepath.Join(tmp, "ca-pvc", "tls")
		_ = os.MkdirAll(legacyDir, 0o700)
		_ = os.MkdirAll(caPVCDir, 0o700)

		caAPEM, _, chainAPEM, keyAPEM := makeTestChain(t, 365*24*time.Hour, 90*24*time.Hour)
		_ = os.WriteFile(filepath.Join(legacyDir, "ca.crt"), caAPEM, 0o644)
		_ = os.WriteFile(filepath.Join(legacyDir, "tls.crt"), chainAPEM, 0o644)
		_ = os.WriteFile(filepath.Join(legacyDir, "tls.key"), keyAPEM, 0o600)

		_, caBKeyPEM, _, _ := makeTestChain(t, 365*24*time.Hour, 90*24*time.Hour)
		_ = os.WriteFile(filepath.Join(caPVCDir, "ca.key"), caBKeyPEM, 0o600)

		err := MigrateLegacyTLS(LegacyMigrateConfig{
			LegacyDir: legacyDir,
			PVCDir:    caPVCDir,
			TargetUID: os.Geteuid(),
			TargetGID: os.Getegid(),
		})
		if !errors.Is(err, ErrTLSMigrationConflict) {
			t.Fatalf("expected ErrTLSMigrationConflict, got %v", err)
		}
		for name, want := range map[string][]byte{"ca.crt": caAPEM, "tls.crt": chainAPEM, "tls.key": keyAPEM} {
			got, readErr := os.ReadFile(filepath.Join(legacyDir, name))
			if readErr != nil || !bytes.Equal(got, want) {
				t.Fatalf("legacy %s altered: err=%v eq=%v", name, readErr, bytes.Equal(got, want))
			}
		}
		gotB, readErr := os.ReadFile(filepath.Join(caPVCDir, "ca.key"))
		if readErr != nil || !bytes.Equal(gotB, caBKeyPEM) {
			t.Fatalf("target ca.key altered: err=%v eq=%v", readErr, bytes.Equal(gotB, caBKeyPEM))
		}
	})

	t.Run("MigrateLegacyTLS classifies invalid or incomplete combined bundles as ErrTLSMigrationConflict", func(t *testing.T) {
		caAPEM, caAKeyPEM, chainAPEM, _ := makeTestChain(t, 365*24*time.Hour, 90*24*time.Hour)
		_, _, chainBPEM, keyBPEM := makeTestChain(t, 365*24*time.Hour, 90*24*time.Hour)

		cases := []struct {
			name  string
			files map[string][]byte
		}{
			{name: "ca.crt only", files: map[string][]byte{"ca.crt": caAPEM}},
			{name: "ca.crt and ca.key without leaf", files: map[string][]byte{"ca.crt": caAPEM, "ca.key": caAKeyPEM}},
			{name: "mismatched leaf signer", files: map[string][]byte{"ca.crt": caAPEM, "ca.key": caAKeyPEM, "tls.crt": chainAPEM, "tls.key": keyBPEM}},
			{name: "leaf not signed by ca", files: map[string][]byte{"ca.crt": caAPEM, "ca.key": caAKeyPEM, "tls.crt": chainBPEM, "tls.key": keyBPEM}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				tmp := t.TempDir()
				legacyDir := filepath.Join(tmp, "legacy")
				caPVCDir := filepath.Join(tmp, "ca-pvc")
				_ = os.MkdirAll(legacyDir, 0o700)
				for name, raw := range tc.files {
					mode := os.FileMode(0o644)
					if strings.HasSuffix(name, ".key") {
						mode = 0o600
					}
					_ = os.WriteFile(filepath.Join(legacyDir, name), raw, mode)
				}
				err := MigrateLegacyTLS(LegacyMigrateConfig{
					LegacyDir: legacyDir,
					PVCDir:    caPVCDir,
					TargetUID: os.Geteuid(),
					TargetGID: os.Getegid(),
				})
				if !errors.Is(err, ErrTLSMigrationConflict) {
					t.Fatalf("expected ErrTLSMigrationConflict, got %v", err)
				}
				for name, want := range tc.files {
					got, readErr := os.ReadFile(filepath.Join(legacyDir, name))
					if readErr != nil || !bytes.Equal(got, want) {
						t.Fatalf("legacy %s altered: err=%v", name, readErr)
					}
				}
				if entries, _ := os.ReadDir(caPVCDir); len(entries) > 0 {
					t.Fatalf("target dir should remain empty on preflight conflict, got %d entries", len(entries))
				}
			})
		}
	})

	t.Run("MigrateLegacyTLS aborts before cleanup when syncDir fails with EINVAL", func(t *testing.T) {
		tmp := t.TempDir()
		legacyDir := filepath.Join(tmp, "legacy", "tls")
		caPVCDir := filepath.Join(tmp, "ca-pvc", "tls")
		_ = os.MkdirAll(legacyDir, 0o700)

		caPEM, caKeyPEM, chainPEM, keyPEM := makeTestChain(t, 365*24*time.Hour, 90*24*time.Hour)
		expected := map[string][]byte{
			"ca.crt":  caPEM,
			"ca.key":  caKeyPEM,
			"tls.crt": chainPEM,
			"tls.key": keyPEM,
		}
		for name, raw := range expected {
			mode := os.FileMode(0o644)
			if strings.HasSuffix(name, ".key") {
				mode = 0o600
			}
			_ = os.WriteFile(filepath.Join(legacyDir, name), raw, mode)
		}

		origSyncDir := syncDirFD
		syncDirFD = func(fd int, dir string) error {
			if filepath.Clean(dir) == filepath.Clean(caPVCDir) {
				return syscall.EINVAL
			}
			return origSyncDir(fd, dir)
		}
		t.Cleanup(func() { syncDirFD = origSyncDir })

		err := MigrateLegacyTLS(LegacyMigrateConfig{
			LegacyDir: legacyDir,
			PVCDir:    caPVCDir,
			TargetUID: os.Geteuid(),
			TargetGID: os.Getegid(),
		})
		if !errors.Is(err, syscall.EINVAL) {
			t.Fatalf("expected syscall.EINVAL, got %v", err)
		}
		for name, want := range expected {
			got, readErr := os.ReadFile(filepath.Join(legacyDir, name))
			if readErr != nil || !bytes.Equal(got, want) {
				t.Fatalf("legacy %s altered when syncDir failed with EINVAL: err=%v eq=%v", name, readErr, bytes.Equal(got, want))
			}
		}
	})

	t.Run("MigrateLegacyTLS rejects symlinked LegacyDir or PVCDir pointing to unrelated dirs in both directions", func(t *testing.T) {
		writeBundle := func(t *testing.T, dir string) map[string]struct {
			data []byte
			mode os.FileMode
		} {
			t.Helper()
			if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatalf("mkdir %s: %v", dir, err)
			}
			caPEM, caKeyPEM, chainPEM, keyPEM := makeTestChain(t, 365*24*time.Hour, 90*24*time.Hour)
			files := map[string]struct {
				data []byte
				mode os.FileMode
			}{
				"ca.crt":  {data: caPEM, mode: 0o644},
				"ca.key":  {data: caKeyPEM, mode: 0o600},
				"tls.crt": {data: chainPEM, mode: 0o644},
				"tls.key": {data: keyPEM, mode: 0o600},
			}
			for name, f := range files {
				p := filepath.Join(dir, name)
				if err := os.WriteFile(p, f.data, f.mode); err != nil {
					t.Fatalf("write %s: %v", name, err)
				}
				if err := os.Chmod(p, f.mode); err != nil {
					t.Fatalf("chmod %s: %v", name, err)
				}
			}
			return files
		}
		assertPreserved := func(t *testing.T, dir string, files map[string]struct {
			data []byte
			mode os.FileMode
		}) {
			t.Helper()
			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatalf("readdir %s: %v", dir, err)
			}
			if len(entries) != len(files) {
				t.Fatalf("%s entry count = %d, want %d", dir, len(entries), len(files))
			}
			for name, f := range files {
				p := filepath.Join(dir, name)
				info, sErr := os.Stat(p)
				if sErr != nil || info.Mode().Perm() != f.mode {
					t.Fatalf("%s/%s stat/mode err=%v", dir, name, sErr)
				}
				got, rErr := os.ReadFile(p)
				if rErr != nil || !bytes.Equal(got, f.data) {
					t.Fatalf("%s/%s altered", dir, name)
				}
			}
		}

		t.Run("LegacyDir symlink to unrelated folder with separate fresh PVCDir", func(t *testing.T) {
			tmp := t.TempDir()
			unrelated := filepath.Join(tmp, "unrelated-certs")
			unrelatedFiles := writeBundle(t, unrelated)
			legacyLink := filepath.Join(tmp, "legacy-link")
			if err := os.Symlink(unrelated, legacyLink); err != nil {
				t.Fatalf("symlink legacy: %v", err)
			}
			freshTarget := filepath.Join(tmp, "fresh-pvc")
			err := MigrateLegacyTLS(LegacyMigrateConfig{
				LegacyDir: legacyLink,
				PVCDir:    freshTarget,
				TargetUID: os.Geteuid(),
				TargetGID: os.Getegid(),
			})
			if !errors.Is(err, ErrTLSMigrationConflict) {
				t.Fatalf("expected ErrTLSMigrationConflict, got %v", err)
			}
			assertPreserved(t, unrelated, unrelatedFiles)
			if _, statErr := os.Stat(freshTarget); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("freshTarget must remain absent, got err=%v", statErr)
			}
		})

		t.Run("PVCDir symlink to unrelated folder with separate LegacyDir", func(t *testing.T) {
			tmp := t.TempDir()
			legacyReal := filepath.Join(tmp, "legacy-real")
			legacyFiles := writeBundle(t, legacyReal)
			unrelated := filepath.Join(tmp, "unrelated-dest")
			if err := os.MkdirAll(unrelated, 0o700); err != nil {
				t.Fatalf("mkdir unrelated: %v", err)
			}
			targetLink := filepath.Join(tmp, "pvc-link")
			if err := os.Symlink(unrelated, targetLink); err != nil {
				t.Fatalf("symlink pvc: %v", err)
			}
			err := MigrateLegacyTLS(LegacyMigrateConfig{
				LegacyDir: legacyReal,
				PVCDir:    targetLink,
				TargetUID: os.Geteuid(),
				TargetGID: os.Getegid(),
			})
			if !errors.Is(err, ErrTLSMigrationConflict) {
				t.Fatalf("expected ErrTLSMigrationConflict, got %v", err)
			}
			assertPreserved(t, legacyReal, legacyFiles)
			if entries, _ := os.ReadDir(unrelated); len(entries) != 0 {
				t.Fatalf("unrelated destination must remain empty, got %d entries", len(entries))
			}
		})

		t.Run("ancestor symlink component in LegacyDir or PVCDir", func(t *testing.T) {
			tmp := t.TempDir()
			realParent := filepath.Join(tmp, "real-parent")
			realLegacy := filepath.Join(realParent, "tls")
			realLegacyFiles := writeBundle(t, realLegacy)
			linkParent := filepath.Join(tmp, "link-parent")
			if err := os.Symlink(realParent, linkParent); err != nil {
				t.Fatalf("symlink parent: %v", err)
			}
			targetDir := filepath.Join(tmp, "pvc-real")
			err := MigrateLegacyTLS(LegacyMigrateConfig{
				LegacyDir: filepath.Join(linkParent, "tls"),
				PVCDir:    targetDir,
				TargetUID: os.Geteuid(),
				TargetGID: os.Getegid(),
			})
			if !errors.Is(err, ErrTLSMigrationConflict) {
				t.Fatalf("expected ErrTLSMigrationConflict on legacy ancestor symlink, got %v", err)
			}
			assertPreserved(t, realLegacy, realLegacyFiles)

			otherRealParent := filepath.Join(tmp, "other-real-parent")
			if err := os.MkdirAll(otherRealParent, 0o700); err != nil {
				t.Fatalf("mkdir otherRealParent: %v", err)
			}
			otherLinkParent := filepath.Join(tmp, "other-link-parent")
			if err := os.Symlink(otherRealParent, otherLinkParent); err != nil {
				t.Fatalf("symlink other parent: %v", err)
			}
			err = MigrateLegacyTLS(LegacyMigrateConfig{
				LegacyDir: realLegacy,
				PVCDir:    filepath.Join(otherLinkParent, "tls"),
				TargetUID: os.Geteuid(),
				TargetGID: os.Getegid(),
			})
			if !errors.Is(err, ErrTLSMigrationConflict) {
				t.Fatalf("expected ErrTLSMigrationConflict on target ancestor symlink, got %v", err)
			}
			assertPreserved(t, realLegacy, realLegacyFiles)
		})

		t.Run("dangling symlink on LegacyDir or PVCDir", func(t *testing.T) {
			tmp := t.TempDir()
			legacyReal := filepath.Join(tmp, "legacy-real")
			legacyFiles := writeBundle(t, legacyReal)
			dangling := filepath.Join(tmp, "dangling")
			if err := os.Symlink(filepath.Join(tmp, "does-not-exist"), dangling); err != nil {
				t.Fatalf("symlink dangling: %v", err)
			}
			if err := MigrateLegacyTLS(LegacyMigrateConfig{
				LegacyDir: dangling,
				PVCDir:    filepath.Join(tmp, "target"),
				TargetUID: os.Geteuid(),
				TargetGID: os.Getegid(),
			}); !errors.Is(err, ErrTLSMigrationConflict) {
				t.Fatalf("expected ErrTLSMigrationConflict on dangling legacy symlink, got %v", err)
			}
			if err := MigrateLegacyTLS(LegacyMigrateConfig{
				LegacyDir: legacyReal,
				PVCDir:    dangling,
				TargetUID: os.Geteuid(),
				TargetGID: os.Getegid(),
			}); !errors.Is(err, ErrTLSMigrationConflict) {
				t.Fatalf("expected ErrTLSMigrationConflict on dangling target symlink, got %v", err)
			}
			assertPreserved(t, legacyReal, legacyFiles)
		})
	})

	t.Run("SyncTLSAndFluxCA rejects symlinked PVCDir or OutDir pointing to unrelated folders", func(t *testing.T) {
		tmp := t.TempDir()
		unrelated := filepath.Join(tmp, "unrelated")
		pvcDir := filepath.Join(tmp, "pvc")
		outDir := filepath.Join(tmp, "out")
		_ = os.MkdirAll(unrelated, 0o700)
		_ = os.MkdirAll(pvcDir, 0o700)
		_ = os.MkdirAll(outDir, 0o755)
		_, caKeyPEM, _, _ := makeTestChain(t, 365*24*time.Hour, 90*24*time.Hour)
		_ = os.WriteFile(filepath.Join(unrelated, "ca.key"), caKeyPEM, 0o600)

		linkOut := filepath.Join(tmp, "out-link")
		if err := os.Symlink(unrelated, linkOut); err != nil {
			t.Fatalf("symlink out: %v", err)
		}
		err := SyncTLSAndFluxCA(ctx, SyncConfig{
			SecretDir: filepath.Join(tmp, "missing-sec"),
			PVCDir:    pvcDir,
			OutDir:    linkOut,
		})
		if !errors.Is(err, ErrTLSMigrationConflict) {
			t.Fatalf("expected ErrTLSMigrationConflict on symlinked OutDir, got %v", err)
		}
		gotKey, rErr := os.ReadFile(filepath.Join(unrelated, "ca.key"))
		if rErr != nil || !bytes.Equal(gotKey, caKeyPEM) {
			t.Fatalf("unrelated ca.key altered when OutDir symlink rejected")
		}

		linkPVC := filepath.Join(tmp, "pvc-link")
		if err := os.Symlink(unrelated, linkPVC); err != nil {
			t.Fatalf("symlink pvc: %v", err)
		}
		err = SyncTLSAndFluxCA(ctx, SyncConfig{
			SecretDir: filepath.Join(tmp, "missing-sec"),
			PVCDir:    linkPVC,
			OutDir:    outDir,
		})
		if !errors.Is(err, ErrTLSMigrationConflict) {
			t.Fatalf("expected ErrTLSMigrationConflict on symlinked PVCDir, got %v", err)
		}
	})

	t.Run("MigrateLegacyTLS rejects extra hardlink outside managed set on legacy and target", func(t *testing.T) {
		t.Run("extra hardlink on legacy ca.key aborts before creating target", func(t *testing.T) {
			tmp := t.TempDir()
			legacyDir := filepath.Join(tmp, "legacy", "tls")
			caPVCDir := filepath.Join(tmp, "ca-pvc", "tls")
			_ = os.MkdirAll(legacyDir, 0o700)

			caPEM, caKeyPEM, chainPEM, keyPEM := makeTestChain(t, 365*24*time.Hour, 90*24*time.Hour)
			_ = os.WriteFile(filepath.Join(legacyDir, "ca.crt"), caPEM, 0o644)
			_ = os.WriteFile(filepath.Join(legacyDir, "ca.key"), caKeyPEM, 0o600)
			_ = os.WriteFile(filepath.Join(legacyDir, "tls.crt"), chainPEM, 0o644)
			_ = os.WriteFile(filepath.Join(legacyDir, "tls.key"), keyPEM, 0o600)

			extraLink := filepath.Join(tmp, "legacy", "ca.key.extra")
			if err := os.Link(filepath.Join(legacyDir, "ca.key"), extraLink); err != nil {
				t.Fatalf("hardlink extra ca.key: %v", err)
			}

			err := MigrateLegacyTLS(LegacyMigrateConfig{
				LegacyDir: legacyDir,
				PVCDir:    caPVCDir,
				TargetUID: os.Geteuid(),
				TargetGID: os.Getegid(),
			})
			if !errors.Is(err, ErrTLSMigrationConflict) {
				t.Fatalf("expected ErrTLSMigrationConflict on extra legacy hardlink, got %v", err)
			}
			if _, statErr := os.Stat(caPVCDir); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("caPVCDir must not be created on legacy hardlink conflict, got %v", statErr)
			}
			if got, rErr := os.ReadFile(filepath.Join(legacyDir, "ca.key")); rErr != nil || !bytes.Equal(got, caKeyPEM) {
				t.Fatalf("legacy ca.key altered on hardlink conflict")
			}
			if got, rErr := os.ReadFile(extraLink); rErr != nil || !bytes.Equal(got, caKeyPEM) {
				t.Fatalf("extra hardlink altered on conflict")
			}
		})

		t.Run("extra hardlink on target ca.key aborts before normalizing permissions", func(t *testing.T) {
			tmp := t.TempDir()
			legacyDir := filepath.Join(tmp, "legacy", "tls")
			caPVCDir := filepath.Join(tmp, "ca-pvc", "tls")
			_ = os.MkdirAll(caPVCDir, 0o700)

			caPEM, caKeyPEM, chainPEM, keyPEM := makeTestChain(t, 365*24*time.Hour, 90*24*time.Hour)
			_ = os.WriteFile(filepath.Join(caPVCDir, "ca.crt"), caPEM, 0o644)
			_ = os.WriteFile(filepath.Join(caPVCDir, "ca.key"), caKeyPEM, 0o644)
			_ = os.Chmod(filepath.Join(caPVCDir, "ca.key"), 0o644)
			_ = os.WriteFile(filepath.Join(caPVCDir, "tls.crt"), chainPEM, 0o644)
			_ = os.WriteFile(filepath.Join(caPVCDir, "tls.key"), keyPEM, 0o600)

			extraLink := filepath.Join(tmp, "ca-pvc", "ca.key.extra")
			if err := os.Link(filepath.Join(caPVCDir, "ca.key"), extraLink); err != nil {
				t.Fatalf("hardlink extra target ca.key: %v", err)
			}

			err := MigrateLegacyTLS(LegacyMigrateConfig{
				LegacyDir: legacyDir,
				PVCDir:    caPVCDir,
				TargetUID: os.Geteuid(),
				TargetGID: os.Getegid(),
			})
			if !errors.Is(err, ErrTLSMigrationConflict) {
				t.Fatalf("expected ErrTLSMigrationConflict on extra target hardlink, got %v", err)
			}
			info, sErr := os.Stat(filepath.Join(caPVCDir, "ca.key"))
			if sErr != nil || info.Mode().Perm() != 0o644 {
				t.Fatalf("target ca.key permissions mutated despite hardlink conflict: err=%v perm=%o", sErr, info.Mode().Perm())
			}
		})

		t.Run("extra hardlink added before cleanup aborts before deleting legacy files", func(t *testing.T) {
			tmp := t.TempDir()
			legacyDir := filepath.Join(tmp, "legacy", "tls")
			caPVCDir := filepath.Join(tmp, "ca-pvc", "tls")
			_ = os.MkdirAll(legacyDir, 0o700)

			caPEM, caKeyPEM, chainPEM, keyPEM := makeTestChain(t, 365*24*time.Hour, 90*24*time.Hour)
			_ = os.WriteFile(filepath.Join(legacyDir, "ca.crt"), caPEM, 0o644)
			_ = os.WriteFile(filepath.Join(legacyDir, "ca.key"), caKeyPEM, 0o600)
			_ = os.WriteFile(filepath.Join(legacyDir, "tls.crt"), chainPEM, 0o644)
			_ = os.WriteFile(filepath.Join(legacyDir, "tls.key"), keyPEM, 0o600)

			extraLink := filepath.Join(tmp, "legacy", "ca.key.midflight")
			err := MigrateLegacyTLS(LegacyMigrateConfig{
				LegacyDir: legacyDir,
				PVCDir:    caPVCDir,
				TargetUID: os.Geteuid(),
				TargetGID: os.Getegid(),
				afterCopyFile: func(name string) error {
					if name == "tls.key" {
						return os.Link(filepath.Join(legacyDir, "ca.key"), extraLink)
					}
					return nil
				},
			})
			if !errors.Is(err, ErrTLSMigrationConflict) {
				t.Fatalf("expected ErrTLSMigrationConflict before cleanup, got %v", err)
			}
			for _, name := range []string{"ca.crt", "ca.key", "tls.crt", "tls.key"} {
				if _, sErr := os.Stat(filepath.Join(legacyDir, name)); sErr != nil {
					t.Fatalf("legacy %s removed despite pre-cleanup hardlink check: %v", name, sErr)
				}
			}
		})
	})

	t.Run("SyncTLSAndFluxCA rejects mixed PEM blocks, key reuse, and canonically re-encodes outputs and Flux CA", func(t *testing.T) {
		_, rogueKeyPEM, _, _ := makeTestChain(t, 365*24*time.Hour, 90*24*time.Hour)

		t.Run("rejects mixed PRIVATE KEY block inside PVC ca.crt without publishing or patching Flux", func(t *testing.T) {
			tmp := t.TempDir()
			pvcDir := filepath.Join(tmp, "pvc")
			outDir := filepath.Join(tmp, "out")
			_ = os.MkdirAll(pvcDir, 0o700)

			caPEM, caKeyPEM, chainPEM, keyPEM := makeTestChain(t, 365*24*time.Hour, 90*24*time.Hour)
			mixedCA := append(append([]byte(nil), caPEM...), rogueKeyPEM...)
			_ = os.WriteFile(filepath.Join(pvcDir, "ca.crt"), mixedCA, 0o644)
			_ = os.WriteFile(filepath.Join(pvcDir, "ca.key"), caKeyPEM, 0o600)
			_ = os.WriteFile(filepath.Join(pvcDir, "tls.crt"), chainPEM, 0o644)
			_ = os.WriteFile(filepath.Join(pvcDir, "tls.key"), keyPEM, 0o600)

			client := fake.NewSimpleClientset(&corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{Name: "ark-git-internal-token", Namespace: "flux-system"},
				Data:       map[string][]byte{"username": []byte("ark-git"), "password": []byte("tok")},
			})
			patches := 0
			client.PrependReactor("patch", "secrets", func(action k8stesting.Action) (bool, runtime.Object, error) {
				patches++
				return false, nil, nil
			})

			err := SyncTLSAndFluxCA(ctx, SyncConfig{
				SecretDir:  filepath.Join(tmp, "missing-sec"),
				PVCDir:     pvcDir,
				OutDir:     outDir,
				KubeClient: client,
			})
			if err == nil {
				t.Fatalf("expected mixed PEM ca.crt to fail")
			}
			if _, sErr := os.Stat(filepath.Join(outDir, "ca.crt")); !errors.Is(sErr, os.ErrNotExist) {
				t.Fatalf("out ca.crt must not be written on mixed PEM failure, err=%v", sErr)
			}
			if patches != 0 {
				t.Fatalf("Flux secret must not be patched on mixed PEM failure, got %d patches", patches)
			}
		})

		t.Run("rejects mixed PRIVATE KEY block inside Secret ca.crt and tls.crt", func(t *testing.T) {
			for _, badFile := range []string{"ca.crt", "tls.crt"} {
				tmp := t.TempDir()
				secDir := filepath.Join(tmp, "sec")
				pvcDir := filepath.Join(tmp, "pvc")
				outDir := filepath.Join(tmp, "out")
				_ = os.MkdirAll(secDir, 0o755)

				caPEM, caKeyPEM, chainPEM, keyPEM := makeTestChain(t, 365*24*time.Hour, 90*24*time.Hour)
				files := map[string][]byte{
					"ca.crt":  caPEM,
					"ca.key":  caKeyPEM,
					"tls.crt": chainPEM,
					"tls.key": keyPEM,
				}
				files[badFile] = append(append([]byte(nil), files[badFile]...), rogueKeyPEM...)
				for name, raw := range files {
					_ = os.WriteFile(filepath.Join(secDir, name), raw, 0o600)
				}

				if err := SyncTLSAndFluxCA(ctx, SyncConfig{
					SecretDir: secDir,
					PVCDir:    pvcDir,
					OutDir:    outDir,
				}); err == nil {
					t.Fatalf("expected mixed PEM in Secret %s to fail", badFile)
				}
				if _, sErr := os.Stat(filepath.Join(outDir, badFile)); !errors.Is(sErr, os.ErrNotExist) {
					t.Fatalf("out %s must not be written on mixed PEM failure", badFile)
				}
			}
		})

		t.Run("rejects multi-block or trailing-data tls.key and tls.key matching ca.key", func(t *testing.T) {
			tmp := t.TempDir()
			pvcDir := filepath.Join(tmp, "pvc")
			outDir := filepath.Join(tmp, "out")
			_ = os.MkdirAll(pvcDir, 0o700)

			caPEM, caKeyPEM, chainPEM, keyPEM := makeTestChain(t, 365*24*time.Hour, 90*24*time.Hour)
			_ = os.WriteFile(filepath.Join(pvcDir, "ca.crt"), caPEM, 0o644)
			_ = os.WriteFile(filepath.Join(pvcDir, "ca.key"), caKeyPEM, 0o600)
			_ = os.WriteFile(filepath.Join(pvcDir, "tls.crt"), chainPEM, 0o644)
			_ = os.WriteFile(filepath.Join(pvcDir, "tls.key"), append(append([]byte(nil), keyPEM...), rogueKeyPEM...), 0o600)

			if err := SyncTLSAndFluxCA(ctx, SyncConfig{
				SecretDir: filepath.Join(tmp, "missing"),
				PVCDir:    pvcDir,
				OutDir:    outDir,
			}); err == nil {
				t.Fatalf("expected multi-block tls.key to fail")
			}

			tmp2 := t.TempDir()
			pvc2 := filepath.Join(tmp2, "pvc")
			out2 := filepath.Join(tmp2, "out")
			_ = os.MkdirAll(pvc2, 0o700)
			caPEM2, caKeyPEM2, _, _ := makeTestChain(t, 365*24*time.Hour, 90*24*time.Hour)
			caCerts2, _, _ := parseStrictCertChainPEMBytes(caPEM2)
			caSigner2, _, _ := parseStrictPrivateKeySignerBytes(caKeyPEM2)
			reuseLeafDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
				SerialNumber:          big.NewInt(99),
				Subject:               pkix.Name{CommonName: "ark-control-plane"},
				NotBefore:             time.Now().UTC().Add(-5 * time.Minute),
				NotAfter:              time.Now().UTC().Add(90 * 24 * time.Hour),
				KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
				ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
				BasicConstraintsValid: true,
				DNSNames:              []string{"ark-control-plane.ark-system.svc.cluster.local"},
			}, caCerts2[0], caSigner2.Public(), caSigner2)
			if err != nil {
				t.Fatalf("create reuse leaf: %v", err)
			}
			reuseChain := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: reuseLeafDER}), caPEM2...)
			_ = os.WriteFile(filepath.Join(pvc2, "ca.crt"), caPEM2, 0o644)
			_ = os.WriteFile(filepath.Join(pvc2, "tls.crt"), reuseChain, 0o644)
			_ = os.WriteFile(filepath.Join(pvc2, "tls.key"), caKeyPEM2, 0o600)

			if err := SyncTLSAndFluxCA(ctx, SyncConfig{
				SecretDir: filepath.Join(tmp2, "missing"),
				PVCDir:    pvc2,
				OutDir:    out2,
			}); err == nil {
				t.Fatalf("expected tls.key matching ca.crt public key to fail")
			}
			if _, sErr := os.Stat(filepath.Join(out2, "tls.key")); !errors.Is(sErr, os.ErrNotExist) {
				t.Fatalf("out tls.key must not be written when tls.key matches ca key")
			}
		})

		t.Run("MigrateLegacyTLS rejects mixed PEM in legacy material preserving both sides", func(t *testing.T) {
			tmp := t.TempDir()
			legacyDir := filepath.Join(tmp, "legacy")
			caPVCDir := filepath.Join(tmp, "ca-pvc")
			_ = os.MkdirAll(legacyDir, 0o700)

			caPEM, caKeyPEM, chainPEM, keyPEM := makeTestChain(t, 365*24*time.Hour, 90*24*time.Hour)
			mixedCA := append(append([]byte(nil), caPEM...), rogueKeyPEM...)
			_ = os.WriteFile(filepath.Join(legacyDir, "ca.crt"), mixedCA, 0o644)
			_ = os.WriteFile(filepath.Join(legacyDir, "ca.key"), caKeyPEM, 0o600)
			_ = os.WriteFile(filepath.Join(legacyDir, "tls.crt"), chainPEM, 0o644)
			_ = os.WriteFile(filepath.Join(legacyDir, "tls.key"), keyPEM, 0o600)

			err := MigrateLegacyTLS(LegacyMigrateConfig{
				LegacyDir: legacyDir,
				PVCDir:    caPVCDir,
				TargetUID: os.Geteuid(),
				TargetGID: os.Getegid(),
			})
			if !errors.Is(err, ErrTLSMigrationConflict) {
				t.Fatalf("expected ErrTLSMigrationConflict on mixed PEM legacy bundle, got %v", err)
			}
			if _, sErr := os.Stat(caPVCDir); !errors.Is(sErr, os.ErrNotExist) {
				t.Fatalf("caPVCDir must remain absent, got %v", sErr)
			}
		})

		t.Run("canonically re-encodes whitespace-padded certificates to OutDir and Flux Secret", func(t *testing.T) {
			tmp := t.TempDir()
			pvcDir := filepath.Join(tmp, "pvc")
			outDir := filepath.Join(tmp, "out")
			_ = os.MkdirAll(pvcDir, 0o700)

			caPEM, caKeyPEM, chainPEM, keyPEM := makeTestChain(t, 365*24*time.Hour, 90*24*time.Hour)
			paddedCA := append([]byte("\n  \n"), caPEM...)
			paddedCA = append(paddedCA, []byte("\n\n")...)
			_ = os.WriteFile(filepath.Join(pvcDir, "ca.crt"), paddedCA, 0o644)
			_ = os.WriteFile(filepath.Join(pvcDir, "ca.key"), caKeyPEM, 0o600)
			_ = os.WriteFile(filepath.Join(pvcDir, "tls.crt"), chainPEM, 0o644)
			_ = os.WriteFile(filepath.Join(pvcDir, "tls.key"), keyPEM, 0o600)

			client := fake.NewSimpleClientset(&corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{Name: "ark-git-internal-token", Namespace: "flux-system"},
				Data:       map[string][]byte{"username": []byte("ark-git"), "password": []byte("tok")},
			})
			if err := SyncTLSAndFluxCA(ctx, SyncConfig{
				SecretDir:  filepath.Join(tmp, "missing"),
				PVCDir:     pvcDir,
				OutDir:     outDir,
				KubeClient: client,
			}); err != nil {
				t.Fatalf("SyncTLSAndFluxCA padded valid PEM: %v", err)
			}
			outCA, _ := os.ReadFile(filepath.Join(outDir, "ca.crt"))
			if !bytes.Equal(outCA, caPEM) {
				t.Fatalf("out ca.crt was not canonically re-encoded")
			}
			sec, _ := client.CoreV1().Secrets("flux-system").Get(ctx, "ark-git-internal-token", metav1.GetOptions{})
			if !bytes.Equal(sec.Data["ca.crt"], caPEM) {
				t.Fatalf("Flux ca.crt was not canonically re-encoded")
			}
		})
	})

	t.Run("SyncTLSAndFluxCA checks NodeIP SAN on reuse and respects keyless CA policy", func(t *testing.T) {
		t.Run("reissues leaf keeping CA when NodeIP changes and ca.key is available", func(t *testing.T) {
			tmp := t.TempDir()
			pvcDir := filepath.Join(tmp, "pvc")
			outDir := filepath.Join(tmp, "out")
			client := fake.NewSimpleClientset(&corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{Name: "ark-git-internal-token", Namespace: "flux-system"},
				Data:       map[string][]byte{"username": []byte("ark-git"), "password": []byte("tok")},
			})
			patches := 0
			client.PrependReactor("patch", "secrets", func(action k8stesting.Action) (bool, runtime.Object, error) {
				patches++
				return false, nil, nil
			})

			if err := SyncTLSAndFluxCA(ctx, SyncConfig{
				SecretDir:  filepath.Join(tmp, "no-sec"),
				PVCDir:     pvcDir,
				OutDir:     outDir,
				NodeIP:     "192.0.2.1",
				KubeClient: client,
			}); err != nil {
				t.Fatalf("first sync NodeIP 192.0.2.1: %v", err)
			}
			ca1, _, _ := readCertChainPEM(filepath.Join(outDir, "ca.crt"))
			leaf1, _, _ := readCertChainPEM(filepath.Join(outDir, "tls.crt"))
			wantCAFP := CertFingerprintSHA256(ca1[0])
			if patches != 1 {
				t.Fatalf("patches after 1st run = %d, want 1", patches)
			}

			roots := x509.NewCertPool()
			roots.AddCert(ca1[0])
			if _, err := leaf1[0].Verify(x509.VerifyOptions{Roots: roots, DNSName: "192.0.2.1"}); err != nil {
				t.Fatalf("leaf1 should verify 192.0.2.1: %v", err)
			}
			if _, err := leaf1[0].Verify(x509.VerifyOptions{Roots: roots, DNSName: "192.0.2.2"}); err == nil {
				t.Fatalf("leaf1 should not verify 192.0.2.2")
			}

			if err := SyncTLSAndFluxCA(ctx, SyncConfig{
				SecretDir:  filepath.Join(tmp, "no-sec"),
				PVCDir:     pvcDir,
				OutDir:     outDir,
				NodeIP:     "192.0.2.2",
				KubeClient: client,
			}); err != nil {
				t.Fatalf("second sync NodeIP 192.0.2.2: %v", err)
			}
			ca2, _, _ := readCertChainPEM(filepath.Join(outDir, "ca.crt"))
			leaf2, _, _ := readCertChainPEM(filepath.Join(outDir, "tls.crt"))
			if gotFP := CertFingerprintSHA256(ca2[0]); gotFP != wantCAFP {
				t.Fatalf("CA fingerprint changed on NodeIP rotation: got %s, want %s", gotFP, wantCAFP)
			}
			if leaf2[0].SerialNumber.Cmp(leaf1[0].SerialNumber) == 0 {
				t.Fatalf("expected new leaf serial when NodeIP changed")
			}
			if _, err := leaf2[0].Verify(x509.VerifyOptions{Roots: roots, DNSName: "ark-control-plane.ark-system.svc.cluster.local"}); err != nil {
				t.Fatalf("leaf2 should verify cluster DNS: %v", err)
			}
			if _, err := leaf2[0].Verify(x509.VerifyOptions{Roots: roots, DNSName: "192.0.2.2"}); err != nil {
				t.Fatalf("leaf2 should verify new NodeIP 192.0.2.2: %v", err)
			}
			if patches != 1 {
				t.Fatalf("Flux CA must not be re-patched when CA stayed identical, patches = %d", patches)
			}

			if err := SyncTLSAndFluxCA(ctx, SyncConfig{
				SecretDir:  filepath.Join(tmp, "no-sec"),
				PVCDir:     pvcDir,
				OutDir:     outDir,
				NodeIP:     "192.0.2.2",
				KubeClient: client,
			}); err != nil {
				t.Fatalf("third sync same NodeIP 192.0.2.2: %v", err)
			}
			leaf3, _, _ := readCertChainPEM(filepath.Join(outDir, "tls.crt"))
			if leaf3[0].SerialNumber.Cmp(leaf2[0].SerialNumber) != 0 {
				t.Fatalf("expected idempotent reuse when NodeIP already matches")
			}
		})

		t.Run("fails loudly preserving external CA when NodeIP changes without ca.key and accepts updated Secret", func(t *testing.T) {
			makeWithIP := func(t *testing.T, caKey *ecdsa.PrivateKey, caCert *x509.Certificate, caPEM []byte, ipStr string) (chain, key []byte) {
				t.Helper()
				now := time.Now().UTC()
				if caKey == nil {
					var err error
					caKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
					if err != nil {
						t.Fatalf("gen ca key: %v", err)
					}
					caDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
						SerialNumber:          big.NewInt(1),
						Subject:               pkix.Name{CommonName: "external-ca"},
						NotBefore:             now.Add(-5 * time.Minute),
						NotAfter:              now.Add(365 * 24 * time.Hour),
						KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
						BasicConstraintsValid: true,
						IsCA:                  true,
					}, &x509.Certificate{
						SerialNumber:          big.NewInt(1),
						Subject:               pkix.Name{CommonName: "external-ca"},
						NotBefore:             now.Add(-5 * time.Minute),
						NotAfter:              now.Add(365 * 24 * time.Hour),
						KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
						BasicConstraintsValid: true,
						IsCA:                  true,
					}, &caKey.PublicKey, caKey)
					if err != nil {
						t.Fatalf("create ca: %v", err)
					}
					caCert, _ = x509.ParseCertificate(caDER)
					caPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
				}
				leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				leafDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
					SerialNumber:          big.NewInt(time.Now().UnixNano()),
					Subject:               pkix.Name{CommonName: "ark-control-plane"},
					NotBefore:             now.Add(-5 * time.Minute),
					NotAfter:              now.Add(90 * 24 * time.Hour),
					KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
					ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
					BasicConstraintsValid: true,
					DNSNames:              []string{"ark-control-plane.ark-system.svc.cluster.local"},
					IPAddresses:           []net.IP{net.ParseIP(ipStr)},
				}, caCert, &leafKey.PublicKey, caKey)
				if err != nil {
					t.Fatalf("create leaf: %v", err)
				}
				keyDER, _ := x509.MarshalECPrivateKey(leafKey)
				chain = append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}), caPEM...)
				key = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
				return chain, key
			}

			tmp := t.TempDir()
			pvcDir := filepath.Join(tmp, "pvc")
			outDir := filepath.Join(tmp, "out")
			secDir := filepath.Join(tmp, "sec")
			_ = os.MkdirAll(pvcDir, 0o700)
			_ = os.MkdirAll(secDir, 0o755)

			caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			now := time.Now().UTC()
			caTmpl := &x509.Certificate{
				SerialNumber:          big.NewInt(1),
				Subject:               pkix.Name{CommonName: "external-ca"},
				NotBefore:             now.Add(-5 * time.Minute),
				NotAfter:              now.Add(365 * 24 * time.Hour),
				KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
				BasicConstraintsValid: true,
				IsCA:                  true,
			}
			caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
			caCert, _ := x509.ParseCertificate(caDER)
			caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

			chain1, key1 := makeWithIP(t, caKey, caCert, caPEM, "192.0.2.1")
			_ = os.WriteFile(filepath.Join(pvcDir, "ca.crt"), caPEM, 0o644)
			_ = os.WriteFile(filepath.Join(pvcDir, "tls.crt"), chain1, 0o644)
			_ = os.WriteFile(filepath.Join(pvcDir, "tls.key"), key1, 0o600)

			err := SyncTLSAndFluxCA(ctx, SyncConfig{
				SecretDir: filepath.Join(tmp, "missing-sec"),
				PVCDir:    pvcDir,
				OutDir:    outDir,
				NodeIP:    "192.0.2.2",
			})
			if !errors.Is(err, ErrCAKeyRequiredForReissue) {
				t.Fatalf("expected ErrCAKeyRequiredForReissue, got %v", err)
			}
			gotPVCKey, _ := os.ReadFile(filepath.Join(pvcDir, "tls.crt"))
			if !bytes.Equal(gotPVCKey, chain1) {
				t.Fatalf("PVC external keyless cert overwritten despite ErrCAKeyRequiredForReissue")
			}
			if _, sErr := os.Stat(filepath.Join(outDir, "tls.crt")); !errors.Is(sErr, os.ErrNotExist) {
				t.Fatalf("out tls.crt must not be written on ErrCAKeyRequiredForReissue")
			}

			chain2, key2 := makeWithIP(t, caKey, caCert, caPEM, "192.0.2.2")
			_ = os.WriteFile(filepath.Join(secDir, "ca.crt"), caPEM, 0o644)
			_ = os.WriteFile(filepath.Join(secDir, "tls.crt"), chain2, 0o644)
			_ = os.WriteFile(filepath.Join(secDir, "tls.key"), key2, 0o600)
			if err := SyncTLSAndFluxCA(ctx, SyncConfig{
				SecretDir: secDir,
				PVCDir:    pvcDir,
				OutDir:    outDir,
				NodeIP:    "192.0.2.2",
			}); err != nil {
				t.Fatalf("expected updated keyless Secret with NodeIP 192.0.2.2 to succeed: %v", err)
			}
			outLeaf, _, _ := readCertChainPEM(filepath.Join(outDir, "tls.crt"))
			roots := x509.NewCertPool()
			roots.AddCert(caCert)
			if _, err := outLeaf[0].Verify(x509.VerifyOptions{Roots: roots, DNSName: "192.0.2.2"}); err != nil {
				t.Fatalf("updated keyless leaf failed 192.0.2.2 verify: %v", err)
			}
			if sha256.Sum256(chain1) == sha256.Sum256(chain2) {
				t.Fatalf("expected distinct chains")
			}
		})

		t.Run("preserves keyless external CA when leaf is within renewal window or expired across NodeIP keep and change", func(t *testing.T) {
			makeKeylessWithWindowAndIP := func(
				t *testing.T,
				caKey *ecdsa.PrivateKey,
				caCert *x509.Certificate,
				caPEM []byte,
				notBefore, notAfter time.Time,
				ipStr string,
			) ([]byte, []byte) {
				t.Helper()
				leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				if err != nil {
					t.Fatalf("gen leaf key: %v", err)
				}
				leafDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
					SerialNumber:          big.NewInt(time.Now().UnixNano()),
					Subject:               pkix.Name{CommonName: "ark-control-plane"},
					NotBefore:             notBefore,
					NotAfter:              notAfter,
					KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
					ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
					BasicConstraintsValid: true,
					DNSNames:              []string{"ark-control-plane.ark-system.svc.cluster.local"},
					IPAddresses:           []net.IP{net.ParseIP(ipStr)},
				}, caCert, &leafKey.PublicKey, caKey)
				if err != nil {
					t.Fatalf("create leaf: %v", err)
				}
				keyDER, err := x509.MarshalECPrivateKey(leafKey)
				if err != nil {
					t.Fatalf("marshal leaf key: %v", err)
				}
				chain := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}), caPEM...)
				key := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
				return chain, key
			}

			cases := []struct {
				name       string
				leafTTL    time.Duration
				syncOffset time.Duration
				targetIP   string
			}{
				{name: "20d remaining, NodeIP kept", leafTTL: 20 * 24 * time.Hour, syncOffset: 0, targetIP: "192.0.2.1"},
				{name: "20d remaining, NodeIP changed", leafTTL: 20 * 24 * time.Hour, syncOffset: 0, targetIP: "192.0.2.2"},
				{name: "expired -5d, NodeIP kept", leafTTL: 5 * 24 * time.Hour, syncOffset: 10 * 24 * time.Hour, targetIP: "192.0.2.1"},
				{name: "expired -5d, NodeIP changed", leafTTL: 5 * 24 * time.Hour, syncOffset: 10 * 24 * time.Hour, targetIP: "192.0.2.2"},
			}

			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					tmp := t.TempDir()
					legacyDir := filepath.Join(tmp, "legacy")
					pvcDir := filepath.Join(tmp, "pvc")
					outDir := filepath.Join(tmp, "out")
					staleSecDir := filepath.Join(tmp, "stale-sec")
					validSecDir := filepath.Join(tmp, "valid-sec")
					_ = os.MkdirAll(legacyDir, 0o700)
					_ = os.MkdirAll(staleSecDir, 0o755)
					_ = os.MkdirAll(validSecDir, 0o755)

					caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
					if err != nil {
						t.Fatalf("gen ca key: %v", err)
					}
					baseNow := time.Now().UTC()
					syncNow := baseNow.Add(tc.syncOffset)
					caTmpl := &x509.Certificate{
						SerialNumber:          big.NewInt(1),
						Subject:               pkix.Name{CommonName: "external-keyless-ca"},
						NotBefore:             baseNow.Add(-48 * time.Hour),
						NotAfter:              baseNow.Add(365 * 24 * time.Hour),
						KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
						BasicConstraintsValid: true,
						IsCA:                  true,
					}
					caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
					if err != nil {
						t.Fatalf("create ca: %v", err)
					}
					caCert, _ := x509.ParseCertificate(caDER)
					caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
					wantCAFP := CertFingerprintSHA256(caCert)

					origChain, origKey := makeKeylessWithWindowAndIP(
						t, caKey, caCert, caPEM,
						baseNow.Add(-48*time.Hour), baseNow.Add(tc.leafTTL), "192.0.2.1",
					)
					_ = os.WriteFile(filepath.Join(legacyDir, "ca.crt"), caPEM, 0o644)
					_ = os.WriteFile(filepath.Join(legacyDir, "tls.crt"), origChain, 0o644)
					_ = os.WriteFile(filepath.Join(legacyDir, "tls.key"), origKey, 0o600)

					if err := MigrateLegacyTLS(LegacyMigrateConfig{
						LegacyDir: legacyDir,
						PVCDir:    pvcDir,
						TargetUID: os.Geteuid(),
						TargetGID: os.Getegid(),
					}); err != nil {
						t.Fatalf("MigrateLegacyTLS keyless bundle: %v", err)
					}
					if _, sErr := os.Stat(filepath.Join(pvcDir, "ca.key")); !errors.Is(sErr, os.ErrNotExist) {
						t.Fatalf("expected no ca.key after keyless migration, err=%v", sErr)
					}

					client := fake.NewSimpleClientset(&corev1.Secret{
						ObjectMeta: metav1.ObjectMeta{Name: "ark-git-internal-token", Namespace: "flux-system"},
						Data:       map[string][]byte{"username": []byte("ark-git"), "password": []byte("tok")},
					})
					patches := 0
					client.PrependReactor("patch", "secrets", func(action k8stesting.Action) (bool, runtime.Object, error) {
						patches++
						return false, nil, nil
					})

					assertPVCAndOutUntouched := func(t *testing.T) {
						t.Helper()
						for name, want := range map[string][]byte{
							"ca.crt":  caPEM,
							"tls.crt": origChain,
							"tls.key": origKey,
						} {
							got, rErr := os.ReadFile(filepath.Join(pvcDir, name))
							if rErr != nil || !bytes.Equal(got, want) {
								t.Fatalf("pvc %s altered: err=%v eq=%v", name, rErr, bytes.Equal(got, want))
							}
						}
						if _, sErr := os.Stat(filepath.Join(pvcDir, "ca.key")); !errors.Is(sErr, os.ErrNotExist) {
							t.Fatalf("unexpected pvc ca.key created: err=%v", sErr)
						}
						for _, name := range []string{"ca.crt", "ca.key", "tls.crt", "tls.key"} {
							if _, sErr := os.Stat(filepath.Join(outDir, name)); !errors.Is(sErr, os.ErrNotExist) {
								t.Fatalf("unexpected out %s written on error: err=%v", name, sErr)
							}
						}
						if patches != 0 {
							t.Fatalf("Flux secret patched %d times on error, want 0", patches)
						}
					}

					err = SyncTLSAndFluxCA(ctx, SyncConfig{
						SecretDir:  filepath.Join(tmp, "missing-sec"),
						PVCDir:     pvcDir,
						OutDir:     outDir,
						NodeIP:     tc.targetIP,
						KubeClient: client,
						Now:        func() time.Time { return syncNow },
					})
					if !errors.Is(err, ErrCAKeyRequiredForReissue) {
						t.Fatalf("missing secret: expected ErrCAKeyRequiredForReissue, got %v", err)
					}
					assertPVCAndOutUntouched(t)

					staleTTL := 20 * 24 * time.Hour
					staleIP := tc.targetIP
					if tc.targetIP != "192.0.2.1" {
						staleTTL = 90 * 24 * time.Hour
						staleIP = "192.0.2.1"
					}
					staleChain, staleKey := makeKeylessWithWindowAndIP(
						t, caKey, caCert, caPEM,
						syncNow.Add(-48*time.Hour), syncNow.Add(staleTTL), staleIP,
					)
					_ = os.WriteFile(filepath.Join(staleSecDir, "ca.crt"), caPEM, 0o644)
					_ = os.WriteFile(filepath.Join(staleSecDir, "tls.crt"), staleChain, 0o644)
					_ = os.WriteFile(filepath.Join(staleSecDir, "tls.key"), staleKey, 0o600)

					err = SyncTLSAndFluxCA(ctx, SyncConfig{
						SecretDir:  staleSecDir,
						PVCDir:     pvcDir,
						OutDir:     outDir,
						NodeIP:     tc.targetIP,
						KubeClient: client,
						Now:        func() time.Time { return syncNow },
					})
					if !errors.Is(err, ErrCAKeyRequiredForReissue) {
						t.Fatalf("stale secret: expected ErrCAKeyRequiredForReissue, got %v", err)
					}
					assertPVCAndOutUntouched(t)

					validChain, validKey := makeKeylessWithWindowAndIP(
						t, caKey, caCert, caPEM,
						syncNow.Add(-48*time.Hour), syncNow.Add(90*24*time.Hour), tc.targetIP,
					)
					_ = os.WriteFile(filepath.Join(validSecDir, "ca.crt"), caPEM, 0o644)
					_ = os.WriteFile(filepath.Join(validSecDir, "tls.crt"), validChain, 0o644)
					_ = os.WriteFile(filepath.Join(validSecDir, "tls.key"), validKey, 0o600)

					if err := SyncTLSAndFluxCA(ctx, SyncConfig{
						SecretDir:  validSecDir,
						PVCDir:     pvcDir,
						OutDir:     outDir,
						NodeIP:     tc.targetIP,
						KubeClient: client,
						Now:        func() time.Time { return syncNow },
					}); err != nil {
						t.Fatalf("valid updated keyless secret failed: %v", err)
					}
					if _, sErr := os.Stat(filepath.Join(pvcDir, "ca.key")); !errors.Is(sErr, os.ErrNotExist) {
						t.Fatalf("unexpected pvc ca.key after valid secret sync, err=%v", sErr)
					}
					if _, sErr := os.Stat(filepath.Join(outDir, "ca.key")); !errors.Is(sErr, os.ErrNotExist) {
						t.Fatalf("unexpected out ca.key after valid secret sync, err=%v", sErr)
					}
					outCA, _, err := readCertChainPEM(filepath.Join(outDir, "ca.crt"))
					if err != nil {
						t.Fatalf("read out ca.crt: %v", err)
					}
					if gotFP := CertFingerprintSHA256(outCA[0]); gotFP != wantCAFP {
						t.Fatalf("external CA fingerprint changed: got %s, want %s", gotFP, wantCAFP)
					}
					outLeaf, _, err := readCertChainPEM(filepath.Join(outDir, "tls.crt"))
					if err != nil {
						t.Fatalf("read out tls.crt: %v", err)
					}
					roots := x509.NewCertPool()
					roots.AddCert(caCert)
					for _, host := range []string{"ark-control-plane.ark-system.svc.cluster.local", tc.targetIP} {
						if _, vErr := outLeaf[0].Verify(x509.VerifyOptions{
							Roots:       roots,
							DNSName:     host,
							CurrentTime: syncNow,
						}); vErr != nil {
							t.Fatalf("updated keyless leaf failed verify for %s: %v", host, vErr)
						}
					}
					secObj, gErr := client.CoreV1().Secrets("flux-system").Get(ctx, "ark-git-internal-token", metav1.GetOptions{})
					if gErr != nil || !bytes.Equal(secObj.Data["ca.crt"], caPEM) {
						t.Fatalf("Flux secret ca.crt mismatch: err=%v eq=%v", gErr, bytes.Equal(secObj.Data["ca.crt"], caPEM))
					}
					if patches != 1 {
						t.Fatalf("Flux patches = %d, want 1", patches)
					}

					if err := SyncTLSAndFluxCA(ctx, SyncConfig{
						SecretDir:  validSecDir,
						PVCDir:     pvcDir,
						OutDir:     outDir,
						NodeIP:     tc.targetIP,
						KubeClient: client,
						Now:        func() time.Time { return syncNow },
					}); err != nil {
						t.Fatalf("idempotent second sync failed: %v", err)
					}
					if patches != 1 {
						t.Fatalf("expected idempotent Flux patches = 1, got %d", patches)
					}
				})
			}
		})
	})

	t.Run("SyncTLSAndFluxCA rejects extra hardlink on PVCDir ca.key or OutDir files", func(t *testing.T) {
		tmp := t.TempDir()
		pvcDir := filepath.Join(tmp, "pvc")
		outDir := filepath.Join(tmp, "out")
		_ = os.MkdirAll(pvcDir, 0o700)
		caPEM, caKeyPEM, chainPEM, keyPEM := makeTestChain(t, 365*24*time.Hour, 90*24*time.Hour)
		_ = os.WriteFile(filepath.Join(pvcDir, "ca.crt"), caPEM, 0o644)
		_ = os.WriteFile(filepath.Join(pvcDir, "ca.key"), caKeyPEM, 0o600)
		_ = os.WriteFile(filepath.Join(pvcDir, "tls.crt"), chainPEM, 0o644)
		_ = os.WriteFile(filepath.Join(pvcDir, "tls.key"), keyPEM, 0o600)
		extraLink := filepath.Join(tmp, "pvc-cakey-extra")
		if err := os.Link(filepath.Join(pvcDir, "ca.key"), extraLink); err != nil {
			t.Fatalf("link pvc ca.key: %v", err)
		}
		err := SyncTLSAndFluxCA(ctx, SyncConfig{
			SecretDir: filepath.Join(tmp, "missing-sec"),
			PVCDir:    pvcDir,
			OutDir:    outDir,
		})
		if !errors.Is(err, ErrTLSMigrationConflict) {
			t.Fatalf("expected ErrTLSMigrationConflict on extra PVC hardlink, got %v", err)
		}
		if _, sErr := os.Stat(filepath.Join(outDir, "ca.crt")); !errors.Is(sErr, os.ErrNotExist) {
			t.Fatalf("out ca.crt must not be written when PVC hardlink rejected")
		}
	})
}
