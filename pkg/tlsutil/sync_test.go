package tlsutil

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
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

	t.Run("MigrateLegacyTLS followed by SyncTLSAndFluxCA preserves full, keyless, expired, and conflict CA", func(t *testing.T) {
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
			t.Fatalf("MigrateLegacyTLS: %v", err)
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
			t.Fatalf("CA fingerprint changed across migration+sync: got %s, want %s", gotFP, wantFP)
		}
		if _, err := os.Stat(filepath.Join(outDir, "ca.key")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("out dir must not contain ca.key, err=%v", err)
		}

		tmpExp := t.TempDir()
		expLegacy := filepath.Join(tmpExp, "legacy")
		expPVC := filepath.Join(tmpExp, "pvc")
		expOut := filepath.Join(tmpExp, "out")
		_ = os.MkdirAll(expLegacy, 0o700)
		ca2PEM, ca2KeyPEM, exp2Chain, exp2Key := makeTestChain(t, 365*24*time.Hour, 5*24*time.Hour)
		_ = os.WriteFile(filepath.Join(expLegacy, "ca.crt"), ca2PEM, 0o644)
		_ = os.WriteFile(filepath.Join(expLegacy, "ca.key"), ca2KeyPEM, 0o600)
		_ = os.WriteFile(filepath.Join(expLegacy, "tls.crt"), exp2Chain, 0o644)
		_ = os.WriteFile(filepath.Join(expLegacy, "tls.key"), exp2Key, 0o600)
		ca2Certs, _, _ := readCertChainPEM(filepath.Join(expLegacy, "ca.crt"))
		wantFP2 := CertFingerprintSHA256(ca2Certs[0])

		if err := MigrateLegacyTLS(LegacyMigrateConfig{
			LegacyDir: expLegacy,
			PVCDir:    expPVC,
			TargetUID: os.Geteuid(),
			TargetGID: os.Getegid(),
		}); err != nil {
			t.Fatalf("MigrateLegacyTLS expired leaf: %v", err)
		}
		if err := SyncTLSAndFluxCA(ctx, SyncConfig{
			SecretDir: filepath.Join(tmpExp, "missing-sec"),
			PVCDir:    expPVC,
			OutDir:    expOut,
			Now:       func() time.Time { return time.Now().UTC().Add(10 * 24 * time.Hour) },
		}); err != nil {
			t.Fatalf("SyncTLSAndFluxCA post-migration renewal: %v", err)
		}
		outCA2, _, _ := readCertChainPEM(filepath.Join(expOut, "ca.crt"))
		if gotFP := CertFingerprintSHA256(outCA2[0]); gotFP != wantFP2 {
			t.Fatalf("CA fingerprint changed on post-migration renewal: got %s, want %s", gotFP, wantFP2)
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
			tmp := t.TempDir()
			pvcDir := filepath.Join(tmp, "pvc")
			outDir := filepath.Join(tmp, "out")
			secDir := filepath.Join(tmp, "sec")
			_ = os.MkdirAll(pvcDir, 0o700)
			_ = os.MkdirAll(secDir, 0o755)

			now := time.Now().UTC()
			caKey, caCert, caPEM, _ := makeCustomCA(t, "external-ca", now, nil)
			chain1, key1 := makeLeafWithWindowAndIP(t, caKey, caCert, caPEM, now.Add(-5*time.Minute), now.Add(90*24*time.Hour), "192.0.2.1")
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

			chain2, key2 := makeLeafWithWindowAndIP(t, caKey, caCert, caPEM, now.Add(-5*time.Minute), now.Add(90*24*time.Hour), "192.0.2.2")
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
		})

		t.Run("preserves keyless external CA when leaf is within renewal window or expired across NodeIP keep and change", func(t *testing.T) {
			_, ipNet10, _ := net.ParseCIDR("10.0.0.0/8")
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

					baseNow := time.Now().UTC()
					syncNow := baseNow.Add(tc.syncOffset)
					caKey, caCert, caPEM, _ := makeCustomCA(t, "external-keyless-ca-A", baseNow, nil)
					wantCAFP := CertFingerprintSHA256(caCert)

					origChain, origKey := makeLeafWithWindowAndIP(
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

					err := SyncTLSAndFluxCA(ctx, SyncConfig{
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
					staleChain, staleKey := makeLeafWithWindowAndIP(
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

					unusableCAs := []struct {
						label     string
						configure func(*x509.Certificate)
					}{
						{
							label: "dns-name-constrained-example-org",
							configure: func(c *x509.Certificate) {
								c.PermittedDNSDomainsCritical = true
								c.PermittedDNSDomains = []string{".example.org"}
							},
						},
						{
							label: "digital-signature-only-without-cert-sign",
							configure: func(c *x509.Certificate) {
								c.KeyUsage = x509.KeyUsageDigitalSignature
							},
						},
						{
							label: "ip-range-constrained-10-8",
							configure: func(c *x509.Certificate) {
								c.PermittedDNSDomainsCritical = true
								c.PermittedIPRanges = []*net.IPNet{ipNet10}
							},
						},
					}
					for _, badCA := range unusableCAs {
						badSecDir := filepath.Join(tmp, "bad-ca-"+badCA.label)
						_ = os.MkdirAll(badSecDir, 0o755)
						_, _, badCAPEM, badCAKeyPEM := makeCustomCA(t, "bad-ca-"+badCA.label, syncNow, badCA.configure)
						_ = os.WriteFile(filepath.Join(badSecDir, "ca.crt"), badCAPEM, 0o644)
						_ = os.WriteFile(filepath.Join(badSecDir, "ca.key"), badCAKeyPEM, 0o600)

						err = SyncTLSAndFluxCA(ctx, SyncConfig{
							SecretDir:  badSecDir,
							PVCDir:     pvcDir,
							OutDir:     outDir,
							NodeIP:     tc.targetIP,
							KubeClient: client,
							Now:        func() time.Time { return syncNow },
						})
						if !errors.Is(err, ErrCAKeyRequiredForReissue) {
							t.Fatalf("unusable CA %s: expected ErrCAKeyRequiredForReissue, got %v", badCA.label, err)
						}
						assertPVCAndOutUntouched(t)
					}

					validChain, validKey := makeLeafWithWindowAndIP(
						t, caKey, caCert, caPEM,
						syncNow.Add(-48*time.Hour), syncNow.Add(100*24*time.Hour), tc.targetIP,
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
						t.Fatalf("valid updated keyless secret retry failed: %v", err)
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

		t.Run("preserves pre-existing OutDir and Flux CA across failed replacement CA candidates before valid Secret retry", func(t *testing.T) {
			tmp := t.TempDir()
			pvcDir := filepath.Join(tmp, "pvc")
			outDir := filepath.Join(tmp, "out")
			badDNSSec := filepath.Join(tmp, "bad-dns-sec")
			badKUSec := filepath.Join(tmp, "bad-ku-sec")
			validSec := filepath.Join(tmp, "valid-sec")
			_ = os.MkdirAll(pvcDir, 0o700)
			_ = os.MkdirAll(badDNSSec, 0o755)
			_ = os.MkdirAll(badKUSec, 0o755)
			_ = os.MkdirAll(validSec, 0o755)

			t0 := time.Now().UTC()
			caAKey, caACert, caAPEM, _ := makeCustomCA(t, "external-ca-A", t0, nil)
			chain0, key0 := makeLeafWithWindowAndIP(t, caAKey, caACert, caAPEM, t0.Add(-48*time.Hour), t0.Add(90*24*time.Hour), "192.0.2.1")
			_ = os.WriteFile(filepath.Join(pvcDir, "ca.crt"), caAPEM, 0o644)
			_ = os.WriteFile(filepath.Join(pvcDir, "tls.crt"), chain0, 0o644)
			_ = os.WriteFile(filepath.Join(pvcDir, "tls.key"), key0, 0o600)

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
				Now:        func() time.Time { return t0 },
			}); err != nil {
				t.Fatalf("initial t0 sync failed: %v", err)
			}
			if patches != 1 {
				t.Fatalf("initial Flux patches = %d, want 1", patches)
			}

			t1 := t0.Add(70 * 24 * time.Hour)

			_, _, badDNSPEM, badDNSKeyPEM := makeCustomCA(t, "bad-dns-ca-B", t1, func(c *x509.Certificate) {
				c.PermittedDNSDomainsCritical = true
				c.PermittedDNSDomains = []string{".example.org"}
			})
			_ = os.WriteFile(filepath.Join(badDNSSec, "ca.crt"), badDNSPEM, 0o644)
			_ = os.WriteFile(filepath.Join(badDNSSec, "ca.key"), badDNSKeyPEM, 0o600)

			_, _, badKUPEM, badKUKeyPEM := makeCustomCA(t, "bad-ku-ca-B", t1, func(c *x509.Certificate) {
				c.KeyUsage = x509.KeyUsageDigitalSignature
			})
			_ = os.WriteFile(filepath.Join(badKUSec, "ca.crt"), badKUPEM, 0o644)
			_ = os.WriteFile(filepath.Join(badKUSec, "ca.key"), badKUKeyPEM, 0o600)

			for _, secPath := range []string{badDNSSec, badKUSec} {
				err := SyncTLSAndFluxCA(ctx, SyncConfig{
					SecretDir:  secPath,
					PVCDir:     pvcDir,
					OutDir:     outDir,
					NodeIP:     "192.0.2.2",
					KubeClient: client,
					Now:        func() time.Time { return t1 },
				})
				if !errors.Is(err, ErrCAKeyRequiredForReissue) {
					t.Fatalf("%s: expected ErrCAKeyRequiredForReissue, got %v", secPath, err)
				}
				for _, dir := range []string{pvcDir, outDir} {
					for name, want := range map[string][]byte{
						"ca.crt":  caAPEM,
						"tls.crt": chain0,
						"tls.key": key0,
					} {
						got, rErr := os.ReadFile(filepath.Join(dir, name))
						if rErr != nil || !bytes.Equal(got, want) {
							t.Fatalf("%s/%s altered on error: err=%v eq=%v", dir, name, rErr, bytes.Equal(got, want))
						}
					}
					if _, sErr := os.Stat(filepath.Join(dir, "ca.key")); !errors.Is(sErr, os.ErrNotExist) {
						t.Fatalf("unexpected %s/ca.key created", dir)
					}
				}
				if patches != 1 {
					t.Fatalf("Flux patch count changed on error: got %d, want 1", patches)
				}
			}

			chain1, key1 := makeLeafWithWindowAndIP(t, caAKey, caACert, caAPEM, t1.Add(-48*time.Hour), t1.Add(100*24*time.Hour), "192.0.2.2")
			_ = os.WriteFile(filepath.Join(validSec, "ca.crt"), caAPEM, 0o644)
			_ = os.WriteFile(filepath.Join(validSec, "tls.crt"), chain1, 0o644)
			_ = os.WriteFile(filepath.Join(validSec, "tls.key"), key1, 0o600)

			if err := SyncTLSAndFluxCA(ctx, SyncConfig{
				SecretDir:  validSec,
				PVCDir:     pvcDir,
				OutDir:     outDir,
				NodeIP:     "192.0.2.2",
				KubeClient: client,
				Now:        func() time.Time { return t1 },
			}); err != nil {
				t.Fatalf("valid retry failed: %v", err)
			}
			gotOutLeaf, _, err := readCertChainPEM(filepath.Join(outDir, "tls.crt"))
			if err != nil {
				t.Fatalf("read out tls.crt: %v", err)
			}
			roots := x509.NewCertPool()
			roots.AddCert(caACert)
			if _, vErr := gotOutLeaf[0].Verify(x509.VerifyOptions{
				Roots:       roots,
				DNSName:     "192.0.2.2",
				CurrentTime: t1,
			}); vErr != nil {
				t.Fatalf("updated OutDir leaf verify failed: %v", vErr)
			}
		})

		t.Run("replaces external keyless CA when replacement Secret provides unconstrained valid CA and ca.key", func(t *testing.T) {
			tmp := t.TempDir()
			pvcDir := filepath.Join(tmp, "pvc")
			outDir := filepath.Join(tmp, "out")
			secDir := filepath.Join(tmp, "sec")
			_ = os.MkdirAll(pvcDir, 0o700)
			_ = os.MkdirAll(secDir, 0o755)

			now := time.Now().UTC()
			caAKey, caACert, caAPEM, _ := makeCustomCA(t, "external-ca-A", now, nil)
			chainA, keyA := makeLeafWithWindowAndIP(t, caAKey, caACert, caAPEM, now.Add(-48*time.Hour), now.Add(20*24*time.Hour), "192.0.2.1")
			_ = os.WriteFile(filepath.Join(pvcDir, "ca.crt"), caAPEM, 0o644)
			_ = os.WriteFile(filepath.Join(pvcDir, "tls.crt"), chainA, 0o644)
			_ = os.WriteFile(filepath.Join(pvcDir, "tls.key"), keyA, 0o600)

			_, caBCert, caBPEM, caBKeyPEM := makeCustomCA(t, "replacement-ca-B", now, nil)
			_ = os.WriteFile(filepath.Join(secDir, "ca.crt"), caBPEM, 0o644)
			_ = os.WriteFile(filepath.Join(secDir, "ca.key"), caBKeyPEM, 0o600)

			client := fake.NewSimpleClientset(&corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{Name: "ark-git-internal-token", Namespace: "flux-system"},
				Data:       map[string][]byte{"username": []byte("ark-git"), "password": []byte("tok")},
			})
			if err := SyncTLSAndFluxCA(ctx, SyncConfig{
				SecretDir:  secDir,
				PVCDir:     pvcDir,
				OutDir:     outDir,
				NodeIP:     "192.0.2.2",
				KubeClient: client,
				Now:        func() time.Time { return now },
			}); err != nil {
				t.Fatalf("unconstrained replacement CA B failed: %v", err)
			}

			outCA, _, err := readCertChainPEM(filepath.Join(outDir, "ca.crt"))
			if err != nil {
				t.Fatalf("read out ca.crt: %v", err)
			}
			if got, want := CertFingerprintSHA256(outCA[0]), CertFingerprintSHA256(caBCert); got != want {
				t.Fatalf("expected OutDir CA replaced with B: got %s, want %s", got, want)
			}
			if _, sErr := os.Stat(filepath.Join(outDir, "ca.key")); !errors.Is(sErr, os.ErrNotExist) {
				t.Fatalf("out dir must not contain ca.key")
			}
			if gotKey, rErr := os.ReadFile(filepath.Join(pvcDir, "ca.key")); rErr != nil || !bytes.Equal(gotKey, caBKeyPEM) {
				t.Fatalf("pvc ca.key mismatch: err=%v", rErr)
			}
			outLeaf, _, err := readCertChainPEM(filepath.Join(outDir, "tls.crt"))
			if err != nil {
				t.Fatalf("read out tls.crt: %v", err)
			}
			roots := x509.NewCertPool()
			roots.AddCert(caBCert)
			for _, host := range []string{"ark-control-plane.ark-system.svc.cluster.local", "192.0.2.2"} {
				if _, vErr := outLeaf[0].Verify(x509.VerifyOptions{
					Roots:       roots,
					DNSName:     host,
					CurrentTime: now,
				}); vErr != nil {
					t.Fatalf("replacement CA B leaf verify %s failed: %v", host, vErr)
				}
			}
			secObj, _ := client.CoreV1().Secrets("flux-system").Get(ctx, "ark-git-internal-token", metav1.GetOptions{})
			if !bytes.Equal(secObj.Data["ca.crt"], caBPEM) {
				t.Fatalf("Flux secret ca.crt not updated to CA B")
			}
		})

		t.Run("recovers when PVC was pre-seeded with unusable CA and ca.key via valid keyless replacement Secret", func(t *testing.T) {
			tmp := t.TempDir()
			pvcDir := filepath.Join(tmp, "pvc")
			outDir := filepath.Join(tmp, "out")
			secDir := filepath.Join(tmp, "sec")
			_ = os.MkdirAll(pvcDir, 0o700)
			_ = os.MkdirAll(secDir, 0o755)

			now := time.Now().UTC()
			caXKey, caXCert, caXPEM, caXKeyPEM := makeCustomCA(t, "unusable-pvc-ca-X", now, func(c *x509.Certificate) {
				c.KeyUsage = x509.KeyUsageDigitalSignature
			})
			expLeafX, expKeyX := makeLeafWithWindowAndIP(t, caXKey, caXCert, caXPEM, now.Add(-48*time.Hour), now.Add(-1*time.Hour), "192.0.2.1")
			_ = os.WriteFile(filepath.Join(pvcDir, "ca.crt"), caXPEM, 0o644)
			_ = os.WriteFile(filepath.Join(pvcDir, "ca.key"), caXKeyPEM, 0o600)
			_ = os.WriteFile(filepath.Join(pvcDir, "tls.crt"), expLeafX, 0o644)
			_ = os.WriteFile(filepath.Join(pvcDir, "tls.key"), expKeyX, 0o600)

			caAKey, caACert, caAPEM, _ := makeCustomCA(t, "valid-keyless-ca-A", now, nil)
			validChainA, validKeyA := makeLeafWithWindowAndIP(t, caAKey, caACert, caAPEM, now.Add(-48*time.Hour), now.Add(100*24*time.Hour), "192.0.2.2")
			_ = os.WriteFile(filepath.Join(secDir, "ca.crt"), caAPEM, 0o644)
			_ = os.WriteFile(filepath.Join(secDir, "tls.crt"), validChainA, 0o644)
			_ = os.WriteFile(filepath.Join(secDir, "tls.key"), validKeyA, 0o600)

			client := fake.NewSimpleClientset(&corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{Name: "ark-git-internal-token", Namespace: "flux-system"},
				Data:       map[string][]byte{"username": []byte("ark-git"), "password": []byte("tok")},
			})
			if err := SyncTLSAndFluxCA(ctx, SyncConfig{
				SecretDir:  secDir,
				PVCDir:     pvcDir,
				OutDir:     outDir,
				NodeIP:     "192.0.2.2",
				KubeClient: client,
				Now:        func() time.Time { return now },
			}); err != nil {
				t.Fatalf("recovery from unusable PVC CA X failed: %v", err)
			}

			if _, sErr := os.Stat(filepath.Join(pvcDir, "ca.key")); !errors.Is(sErr, os.ErrNotExist) {
				t.Fatalf("stale pvc ca.key X must be removed after keyless CA A recovery, err=%v", sErr)
			}
			outCA, _, err := readCertChainPEM(filepath.Join(outDir, "ca.crt"))
			if err != nil {
				t.Fatalf("read out ca.crt: %v", err)
			}
			if got, want := CertFingerprintSHA256(outCA[0]), CertFingerprintSHA256(caACert); got != want {
				t.Fatalf("OutDir CA mismatch: got %s, want %s", got, want)
			}
			secObj, _ := client.CoreV1().Secrets("flux-system").Get(ctx, "ark-git-internal-token", metav1.GetOptions{})
			if !bytes.Equal(secObj.Data["ca.crt"], caAPEM) {
				t.Fatalf("Flux secret ca.crt not patched to CA A")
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

	t.Run("rejects unclosed leading private key block in SecretDir ca.crt without modifying PVC OutDir or Flux", func(t *testing.T) {
		tmp := t.TempDir()
		pvcDir := filepath.Join(tmp, "pvc")
		outDir := filepath.Join(tmp, "out")
		secDir := filepath.Join(tmp, "sec")
		_ = os.MkdirAll(pvcDir, 0o700)
		_ = os.MkdirAll(secDir, 0o755)

		caPEM, _, chainPEM, keyPEM := makeTestChain(t, 365*24*time.Hour, 90*24*time.Hour)
		_ = os.WriteFile(filepath.Join(pvcDir, "ca.crt"), caPEM, 0o644)
		_ = os.WriteFile(filepath.Join(pvcDir, "tls.crt"), chainPEM, 0o644)
		_ = os.WriteFile(filepath.Join(pvcDir, "tls.key"), keyPEM, 0o600)

		malformedCA := append([]byte("-----BEGIN EC PRIVATE KEY-----\nZmFrZS1rZXk=\n"), caPEM...)
		_ = os.WriteFile(filepath.Join(secDir, "ca.crt"), malformedCA, 0o644)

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
			SecretDir:  secDir,
			PVCDir:     pvcDir,
			OutDir:     outDir,
			KubeClient: client,
		})
		if err == nil {
			t.Fatalf("expected error on unclosed leading private key block in SecretDir ca.crt")
		}
		if patches != 0 {
			t.Fatalf("expected 0 Flux patches on malformed secret, got %d", patches)
		}
		if gotCA, rErr := os.ReadFile(filepath.Join(pvcDir, "ca.crt")); rErr != nil || !bytes.Equal(gotCA, caPEM) {
			t.Fatalf("pvc ca.crt modified on error: err=%v", rErr)
		}
		if gotCrt, rErr := os.ReadFile(filepath.Join(pvcDir, "tls.crt")); rErr != nil || !bytes.Equal(gotCrt, chainPEM) {
			t.Fatalf("pvc tls.crt modified on error: err=%v", rErr)
		}
		if gotKey, rErr := os.ReadFile(filepath.Join(pvcDir, "tls.key")); rErr != nil || !bytes.Equal(gotKey, keyPEM) {
			t.Fatalf("pvc tls.key modified on error: err=%v", rErr)
		}
		if _, sErr := os.Stat(filepath.Join(pvcDir, "ca.key")); !errors.Is(sErr, os.ErrNotExist) {
			t.Fatalf("pvc ca.key must not exist, err=%v", sErr)
		}
		for _, name := range []string{"ca.crt", "tls.crt", "tls.key", "ca.key"} {
			if _, sErr := os.Stat(filepath.Join(outDir, name)); !errors.Is(sErr, os.ErrNotExist) {
				t.Fatalf("out %s must not be written on error, err=%v", name, sErr)
			}
		}
	})

	t.Run("self-bootstrap crash after each PVC write recovers across retries and NodeIP change without losing CA", func(t *testing.T) {
		for _, failAfter := range []string{"ca.key", "ca.crt", "tls.crt", "tls.key"} {
			t.Run("crash-after-"+failAfter, func(t *testing.T) {
				tmp := t.TempDir()
				pvcDir := filepath.Join(tmp, "pvc")
				outDir := filepath.Join(tmp, "out")
				secDir := filepath.Join(tmp, "missing-sec")

				client := fake.NewSimpleClientset(&corev1.Secret{
					ObjectMeta: metav1.ObjectMeta{Name: "ark-git-internal-token", Namespace: "flux-system"},
					Data:       map[string][]byte{"username": []byte("ark-git"), "password": []byte("tok")},
				})
				patches := 0
				client.PrependReactor("patch", "secrets", func(action k8stesting.Action) (bool, runtime.Object, error) {
					patches++
					return false, nil, nil
				})

				crashErr := errors.New("simulated crash after " + failAfter)
				err := SyncTLSAndFluxCA(ctx, SyncConfig{
					SecretDir:  secDir,
					PVCDir:     pvcDir,
					OutDir:     outDir,
					NodeIP:     "192.0.2.1",
					KubeClient: client,
					afterPVCWrite: func(name string) error {
						if name == failAfter {
							return crashErr
						}
						return nil
					},
				})
				if !errors.Is(err, crashErr) {
					t.Fatalf("expected crashErr after %s, got %v", failAfter, err)
				}
				if patches != 0 {
					t.Fatalf("Flux patches before publish = %d, want 0", patches)
				}
				for _, fname := range []string{"ca.crt", "ca.key", "tls.crt", "tls.key"} {
					if _, sErr := os.Stat(filepath.Join(outDir, fname)); !errors.Is(sErr, os.ErrNotExist) {
						t.Fatalf("out %s must not exist after crash on %s, err=%v", fname, failAfter, sErr)
					}
				}

				keyRaw, rErr := os.ReadFile(filepath.Join(pvcDir, "ca.key"))
				if rErr != nil || len(keyRaw) == 0 {
					t.Fatalf("expected pvc ca.key persisted before crash on %s: err=%v", failAfter, rErr)
				}
				origKeySigner, _, kErr := parseStrictPrivateKeySignerBytes(keyRaw)
				if kErr != nil {
					t.Fatalf("parse persisted ca.key: %v", kErr)
				}

				var origCAFP string
				if failAfter != "ca.key" {
					caCerts, _, cErr := readCertChainPEM(filepath.Join(pvcDir, "ca.crt"))
					if cErr != nil {
						t.Fatalf("expected pvc ca.crt persisted before crash on %s: %v", failAfter, cErr)
					}
					origCAFP = CertFingerprintSHA256(caCerts[0])
				}

				cfg := SyncConfig{
					SecretDir:  secDir,
					PVCDir:     pvcDir,
					OutDir:     outDir,
					NodeIP:     "192.0.2.1",
					KubeClient: client,
				}
				if err := SyncTLSAndFluxCA(ctx, cfg); err != nil {
					t.Fatalf("retry 1 after crash on %s failed: %v", failAfter, err)
				}
				if err := SyncTLSAndFluxCA(ctx, cfg); err != nil {
					t.Fatalf("retry 2 after crash on %s failed: %v", failAfter, err)
				}

				recoveredKeyRaw, rErr := os.ReadFile(filepath.Join(pvcDir, "ca.key"))
				if rErr != nil || !bytes.Equal(recoveredKeyRaw, keyRaw) {
					t.Fatalf("pvc ca.key changed across recovery for %s: err=%v", failAfter, rErr)
				}
				outCACerts, _, cErr := readCertChainPEM(filepath.Join(outDir, "ca.crt"))
				if cErr != nil || !certMatchesSigner(outCACerts[0], origKeySigner) {
					t.Fatalf("recovered out ca.crt does not match persisted ca.key: err=%v", cErr)
				}
				recoveredCAFP := CertFingerprintSHA256(outCACerts[0])
				if origCAFP != "" && recoveredCAFP != origCAFP {
					t.Fatalf("recovered ca.crt fingerprint = %s, want %s", recoveredCAFP, origCAFP)
				}

				cfg.NodeIP = "192.0.2.2"
				if err := SyncTLSAndFluxCA(ctx, cfg); err != nil {
					t.Fatalf("NodeIP rotation after recovery on %s failed: %v", failAfter, err)
				}
				rotatedCA, _, cErr := readCertChainPEM(filepath.Join(outDir, "ca.crt"))
				if cErr != nil || CertFingerprintSHA256(rotatedCA[0]) != recoveredCAFP {
					t.Fatalf("CA fingerprint changed on NodeIP rotation after %s: err=%v", failAfter, cErr)
				}
				rotatedLeaf, _, lErr := readCertChainPEM(filepath.Join(outDir, "tls.crt"))
				if lErr != nil {
					t.Fatalf("read rotated leaf: %v", lErr)
				}
				roots := x509.NewCertPool()
				roots.AddCert(rotatedCA[0])
				if _, vErr := rotatedLeaf[0].Verify(x509.VerifyOptions{Roots: roots, DNSName: "192.0.2.2"}); vErr != nil {
					t.Fatalf("rotated leaf missing new NodeIP SAN: %v", vErr)
				}
			})
		}

		t.Run("partial self-bootstrap prefixes recover while external keyless partials remain rejected", func(t *testing.T) {
			tmp := t.TempDir()
			srcPVC := filepath.Join(tmp, "src-pvc")
			srcOut := filepath.Join(tmp, "src-out")
			if err := SyncTLSAndFluxCA(ctx, SyncConfig{
				SecretDir: filepath.Join(tmp, "missing-sec"),
				PVCDir:    srcPVC,
				OutDir:    srcOut,
				NodeIP:    "192.0.2.1",
			}); err != nil {
				t.Fatalf("seed self bundle: %v", err)
			}
			caKeyRaw, _ := os.ReadFile(filepath.Join(srcPVC, "ca.key"))
			caCrtRaw, _ := os.ReadFile(filepath.Join(srcPVC, "ca.crt"))
			tlsCrtRaw, _ := os.ReadFile(filepath.Join(srcPVC, "tls.crt"))
			tlsKeyRaw, _ := os.ReadFile(filepath.Join(srcPVC, "tls.key"))

			prefixes := []struct {
				name  string
				files []string
			}{
				{name: "ca-key-only", files: []string{"ca.key"}},
				{name: "ca-key-and-crt", files: []string{"ca.key", "ca.crt"}},
				{name: "ca-key-crt-and-tlscrt", files: []string{"ca.key", "ca.crt", "tls.crt"}},
				{name: "all-four-files", files: []string{"ca.key", "ca.crt", "tls.crt", "tls.key"}},
			}
			for _, p := range prefixes {
				t.Run(p.name, func(t *testing.T) {
					sub := t.TempDir()
					pvcDir := filepath.Join(sub, "pvc")
					outDir := filepath.Join(sub, "out")
					_ = os.MkdirAll(pvcDir, 0o700)
					data := map[string][]byte{
						"ca.key":  caKeyRaw,
						"ca.crt":  caCrtRaw,
						"tls.crt": tlsCrtRaw,
						"tls.key": tlsKeyRaw,
					}
					for _, fname := range p.files {
						mode := os.FileMode(0o644)
						if fname == "ca.key" || fname == "tls.key" {
							mode = 0o600
						}
						_ = os.WriteFile(filepath.Join(pvcDir, fname), data[fname], mode)
					}
					cfg := SyncConfig{
						SecretDir: filepath.Join(sub, "missing-sec"),
						PVCDir:    pvcDir,
						OutDir:    outDir,
						NodeIP:    "192.0.2.1",
					}
					if err := SyncTLSAndFluxCA(ctx, cfg); err != nil {
						t.Fatalf("retry 1 for %s failed: %v", p.name, err)
					}
					if err := SyncTLSAndFluxCA(ctx, cfg); err != nil {
						t.Fatalf("retry 2 for %s failed: %v", p.name, err)
					}
					cfg.NodeIP = "192.0.2.2"
					if err := SyncTLSAndFluxCA(ctx, cfg); err != nil {
						t.Fatalf("IP rotation for %s failed: %v", p.name, err)
					}
					gotKey, _ := os.ReadFile(filepath.Join(pvcDir, "ca.key"))
					if !bytes.Equal(gotKey, caKeyRaw) {
						t.Fatalf("ca.key changed for prefix %s", p.name)
					}
				})
			}

			extCA, _, extCAPEM, _ := makeCustomCA(t, "ext-partial-ca", time.Now().UTC(), nil)
			_ = extCA
			extKeylessPartials := []struct {
				name  string
				files map[string][]byte
			}{
				{name: "ext-ca-crt-only", files: map[string][]byte{"ca.crt": extCAPEM}},
				{name: "ext-ca-and-tls-crt", files: map[string][]byte{"ca.crt": extCAPEM, "tls.crt": tlsCrtRaw}},
			}
			for _, tc := range extKeylessPartials {
				t.Run(tc.name, func(t *testing.T) {
					sub := t.TempDir()
					pvcDir := filepath.Join(sub, "pvc")
					outDir := filepath.Join(sub, "out")
					_ = os.MkdirAll(pvcDir, 0o700)
					for fname, raw := range tc.files {
						_ = os.WriteFile(filepath.Join(pvcDir, fname), raw, 0o644)
					}
					err := SyncTLSAndFluxCA(ctx, SyncConfig{
						SecretDir: filepath.Join(sub, "missing-sec"),
						PVCDir:    pvcDir,
						OutDir:    outDir,
						NodeIP:    "192.0.2.1",
					})
					if !errors.Is(err, ErrCAKeyRequiredForReissue) {
						t.Fatalf("%s expected ErrCAKeyRequiredForReissue, got %v", tc.name, err)
					}
					for fname, want := range tc.files {
						got, rErr := os.ReadFile(filepath.Join(pvcDir, fname))
						if rErr != nil || !bytes.Equal(got, want) {
							t.Fatalf("%s altered %s: err=%v", tc.name, fname, rErr)
						}
					}
				})
			}
		})
	})

	t.Run("retries after PVC or parent dir sync failure still fail and skip publish until sync succeeds", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			preseedPVC  bool
			failTarget  string
			nestedDepth int
		}{
			{name: "pvc-dir-sync-after-initial-write", preseedPVC: false, failTarget: "pvc", nestedDepth: 1},
			{name: "parent-dir-sync-with-preexisting-parent", preseedPVC: false, failTarget: "parent", nestedDepth: 1},
			{name: "grandparent-dir-sync-with-nested-pvc", preseedPVC: false, failTarget: "grandparent", nestedDepth: 2},
			{name: "existing-valid-pvc-with-no-writes", preseedPVC: true, failTarget: "pvc", nestedDepth: 1},
		} {
			t.Run(tc.name, func(t *testing.T) {
				tmp := t.TempDir()
				grandDir := filepath.Join(tmp, "root")
				parentDir := filepath.Join(grandDir, "ca-pvc")
				pvcDir := filepath.Join(parentDir, "tls")
				if tc.nestedDepth == 1 {
					_ = os.MkdirAll(parentDir, 0o700)
				}
				outDir := filepath.Join(tmp, "out")
				secDir := filepath.Join(tmp, "missing-sec")

				if tc.preseedPVC {
					_ = os.MkdirAll(pvcDir, 0o700)
					caPEM, caKeyPEM, chainPEM, keyPEM := makeTestChain(t, 365*24*time.Hour, 90*24*time.Hour)
					_ = os.WriteFile(filepath.Join(pvcDir, "ca.crt"), caPEM, 0o644)
					_ = os.WriteFile(filepath.Join(pvcDir, "ca.key"), caKeyPEM, 0o600)
					_ = os.WriteFile(filepath.Join(pvcDir, "tls.crt"), chainPEM, 0o644)
					_ = os.WriteFile(filepath.Join(pvcDir, "tls.key"), keyPEM, 0o600)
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

				failPath := pvcDir
				if tc.failTarget == "parent" {
					failPath = parentDir
				} else if tc.failTarget == "grandparent" {
					failPath = grandDir
				}
				if tc.nestedDepth == 2 {
					_ = os.MkdirAll(grandDir, 0o700)
				}

				injectErr := true
				origSyncDir := syncDirFD
				syncDirFD = func(fd int, dir string) error {
					if injectErr && filepath.Clean(dir) == filepath.Clean(failPath) {
						return syscall.EINVAL
					}
					return origSyncDir(fd, dir)
				}
				t.Cleanup(func() { syncDirFD = origSyncDir })

				cfg := SyncConfig{
					SecretDir:  secDir,
					PVCDir:     pvcDir,
					OutDir:     outDir,
					NodeIP:     "192.0.2.1",
					KubeClient: client,
				}
				if err := SyncTLSAndFluxCA(ctx, cfg); !errors.Is(err, syscall.EINVAL) {
					t.Fatalf("run 1 expected syscall.EINVAL, got %v", err)
				}
				if patches != 0 {
					t.Fatalf("run 1 patches = %d, want 0", patches)
				}
				for _, fname := range []string{"ca.crt", "ca.key", "tls.crt", "tls.key"} {
					if _, sErr := os.Stat(filepath.Join(outDir, fname)); !errors.Is(sErr, os.ErrNotExist) {
						t.Fatalf("run 1 must not write out/%s, err=%v", fname, sErr)
					}
				}

				if err := SyncTLSAndFluxCA(ctx, cfg); !errors.Is(err, syscall.EINVAL) {
					t.Fatalf("run 2 retry expected syscall.EINVAL, got %v", err)
				}
				if patches != 0 {
					t.Fatalf("run 2 patches = %d, want 0", patches)
				}
				for _, fname := range []string{"ca.crt", "ca.key", "tls.crt", "tls.key"} {
					if _, sErr := os.Stat(filepath.Join(outDir, fname)); !errors.Is(sErr, os.ErrNotExist) {
						t.Fatalf("run 2 must not write out/%s, err=%v", fname, sErr)
					}
				}

				injectErr = false
				if err := SyncTLSAndFluxCA(ctx, cfg); err != nil {
					t.Fatalf("run 3 after clearing sync error failed: %v", err)
				}
				if patches != 1 {
					t.Fatalf("run 3 patches = %d, want 1", patches)
				}
				for _, fname := range []string{"ca.crt", "tls.crt", "tls.key"} {
					if _, sErr := os.Stat(filepath.Join(outDir, fname)); sErr != nil {
						t.Fatalf("run 3 missing out/%s: %v", fname, sErr)
					}
				}
			})
		}
	})

	t.Run("OutDir managed file conflicts abort before mutating PVC or leaving mismatched cert and key", func(t *testing.T) {
		for _, targetName := range []string{"tls.key", "tls.crt", "ca.crt", "ca.key"} {
			for _, kind := range []string{"hardlink", "symlink"} {
				t.Run(kind+"-"+targetName, func(t *testing.T) {
					tmp := t.TempDir()
					pvcDir := filepath.Join(tmp, "pvc")
					outDir := filepath.Join(tmp, "out")
					secDir := filepath.Join(tmp, "missing-sec")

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
						SecretDir:  secDir,
						PVCDir:     pvcDir,
						OutDir:     outDir,
						NodeIP:     "192.0.2.1",
						KubeClient: client,
					}); err != nil {
						t.Fatalf("initial sync: %v", err)
					}

					pvcOrig := make(map[string][]byte, 4)
					for _, fname := range []string{"ca.crt", "ca.key", "tls.crt", "tls.key"} {
						raw, rErr := os.ReadFile(filepath.Join(pvcDir, fname))
						if rErr != nil {
							t.Fatalf("read pvc %s: %v", fname, rErr)
						}
						pvcOrig[fname] = raw
					}
					outOrig := make(map[string][]byte, 3)
					for _, fname := range []string{"ca.crt", "tls.crt", "tls.key"} {
						raw, rErr := os.ReadFile(filepath.Join(outDir, fname))
						if rErr != nil {
							t.Fatalf("read out %s: %v", fname, rErr)
						}
						outOrig[fname] = raw
					}

					targetPath := filepath.Join(outDir, targetName)
					if targetName == "ca.key" {
						dummy := filepath.Join(tmp, "dummy-cakey")
						_ = os.WriteFile(dummy, []byte("dummy"), 0o600)
						if kind == "hardlink" {
							if err := os.Link(dummy, targetPath); err != nil {
								t.Fatalf("link dummy ca.key: %v", err)
							}
						} else {
							if err := os.Symlink(dummy, targetPath); err != nil {
								t.Fatalf("symlink dummy ca.key: %v", err)
							}
						}
					} else if kind == "hardlink" {
						extra := filepath.Join(tmp, "extra-out-"+targetName)
						if err := os.Link(targetPath, extra); err != nil {
							t.Fatalf("link out %s: %v", targetName, err)
						}
					} else {
						if err := os.Remove(targetPath); err != nil {
							t.Fatalf("remove out %s: %v", targetName, err)
						}
						dummy := filepath.Join(tmp, "symlink-target-"+targetName)
						_ = os.WriteFile(dummy, outOrig[targetName], 0o600)
						if err := os.Symlink(dummy, targetPath); err != nil {
							t.Fatalf("symlink out %s: %v", targetName, err)
						}
					}

					err := SyncTLSAndFluxCA(ctx, SyncConfig{
						SecretDir:  secDir,
						PVCDir:     pvcDir,
						OutDir:     outDir,
						NodeIP:     "192.0.2.2",
						KubeClient: client,
					})
					if !errors.Is(err, ErrTLSMigrationConflict) {
						t.Fatalf("expected ErrTLSMigrationConflict on %s %s, got %v", kind, targetName, err)
					}
					if patches != 1 {
						t.Fatalf("Flux patches changed on conflict: got %d, want 1", patches)
					}
					for fname, want := range pvcOrig {
						got, rErr := os.ReadFile(filepath.Join(pvcDir, fname))
						if rErr != nil || !bytes.Equal(got, want) {
							t.Fatalf("pvc %s mutated despite OutDir %s %s conflict: err=%v", fname, kind, targetName, rErr)
						}
					}
					if kind == "hardlink" {
						for fname, want := range outOrig {
							got, rErr := os.ReadFile(filepath.Join(outDir, fname))
							if rErr != nil || !bytes.Equal(got, want) {
								t.Fatalf("out %s mutated despite %s %s conflict: err=%v", fname, kind, targetName, rErr)
							}
						}
						if _, pairErr := tls.LoadX509KeyPair(filepath.Join(outDir, "tls.crt"), filepath.Join(outDir, "tls.key")); pairErr != nil {
							t.Fatalf("OutDir tls.crt and tls.key became mismatched: %v", pairErr)
						}
					}
				})
			}
		}
	})

	t.Run("normalizes wide permissions on reused PVC private keys and rejects unowned unsafe modes", func(t *testing.T) {
		t.Run("owned wide ca.key and tls.key normalized to 0600", func(t *testing.T) {
			tmp := t.TempDir()
			pvcDir := filepath.Join(tmp, "pvc")
			outDir := filepath.Join(tmp, "out")
			secDir := filepath.Join(tmp, "missing-sec")
			_ = os.MkdirAll(pvcDir, 0o700)

			caPEM, caKeyPEM, chainPEM, keyPEM := makeTestChain(t, 365*24*time.Hour, 90*24*time.Hour)
			_ = os.WriteFile(filepath.Join(pvcDir, "ca.crt"), caPEM, 0o644)
			_ = os.WriteFile(filepath.Join(pvcDir, "ca.key"), caKeyPEM, 0o644)
			_ = os.WriteFile(filepath.Join(pvcDir, "tls.crt"), chainPEM, 0o644)
			_ = os.WriteFile(filepath.Join(pvcDir, "tls.key"), keyPEM, 0o640)
			_ = os.Chmod(filepath.Join(pvcDir, "ca.key"), 0o644)
			_ = os.Chmod(filepath.Join(pvcDir, "tls.key"), 0o640)

			if err := SyncTLSAndFluxCA(ctx, SyncConfig{
				SecretDir: secDir,
				PVCDir:    pvcDir,
				OutDir:    outDir,
			}); err != nil {
				t.Fatalf("SyncTLSAndFluxCA failed normalizing owned key modes: %v", err)
			}
			for _, fname := range []string{"ca.key", "tls.key"} {
				st, sErr := os.Stat(filepath.Join(pvcDir, fname))
				if sErr != nil {
					t.Fatalf("stat %s: %v", fname, sErr)
				}
				if st.Mode().Perm() != 0o600 {
					t.Fatalf("pvc %s mode = %04o, want 0600", fname, st.Mode().Perm())
				}
			}
		})

		t.Run("unowned wide ca.key or tls.key fails before publish or Flux patch", func(t *testing.T) {
			for _, keyName := range []string{"ca.key", "tls.key"} {
				t.Run(keyName, func(t *testing.T) {
					tmp := t.TempDir()
					pvcDir := filepath.Join(tmp, "pvc")
					outDir := filepath.Join(tmp, "out")
					secDir := filepath.Join(tmp, "missing-sec")
					_ = os.MkdirAll(pvcDir, 0o700)

					caPEM, caKeyPEM, chainPEM, keyPEM := makeTestChain(t, 365*24*time.Hour, 90*24*time.Hour)
					_ = os.WriteFile(filepath.Join(pvcDir, "ca.crt"), caPEM, 0o644)
					_ = os.WriteFile(filepath.Join(pvcDir, "ca.key"), caKeyPEM, 0o600)
					_ = os.WriteFile(filepath.Join(pvcDir, "tls.crt"), chainPEM, 0o644)
					_ = os.WriteFile(filepath.Join(pvcDir, "tls.key"), keyPEM, 0o600)
					_ = os.Chmod(filepath.Join(pvcDir, keyName), 0o644)

					origOwned := dirOwnedByCurrentUser
					origEUID := currentEUID
					dirOwnedByCurrentUser = func(_ *unix.Stat_t, _ string) bool { return false }
					currentEUID = func() int { return 65532 }
					t.Cleanup(func() {
						dirOwnedByCurrentUser = origOwned
						currentEUID = origEUID
					})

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
						SecretDir:  secDir,
						PVCDir:     pvcDir,
						OutDir:     outDir,
						KubeClient: client,
					})
					if err == nil {
						t.Fatalf("expected error on unowned wide %s", keyName)
					}
					if patches != 0 {
						t.Fatalf("Flux patches = %d, want 0", patches)
					}
					for _, fname := range []string{"ca.crt", "tls.crt", "tls.key"} {
						if _, sErr := os.Stat(filepath.Join(outDir, fname)); !errors.Is(sErr, os.ErrNotExist) {
							t.Fatalf("out %s must not be published on unsafe key mode, err=%v", fname, sErr)
						}
					}
				})
			}
		})
	})
}

func makeLeafWithWindowAndIP(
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

func makeCustomCA(t *testing.T, cn string, now time.Time, configure func(*x509.Certificate)) (*ecdsa.PrivateKey, *x509.Certificate, []byte, []byte) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen ca key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             now.Add(-48 * time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	if configure != nil {
		configure(tmpl)
	}
	caDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create ca %s: %v", cn, err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	keyDER, err := x509.MarshalECPrivateKey(caKey)
	if err != nil {
		t.Fatalf("marshal ca key: %v", err)
	}
	caKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return caKey, caCert, caPEM, caKeyPEM
}

func TestSyncTLSAndProbeCAConfigMap(t *testing.T) {
	ctx := context.Background()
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

	client := fake.NewSimpleClientset(
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "ark-git-internal-token", Namespace: "flux-system"},
			Data:       map[string][]byte{"username": []byte("ark-git"), "password": []byte("tok")},
		},
		&corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Name: "ark-probe-ca", Namespace: "ark-system"},
			Data:       map[string]string{},
		},
	)
	cmPatches := 0
	client.PrependReactor("patch", "configmaps", func(_ k8stesting.Action) (bool, runtime.Object, error) {
		cmPatches++
		return false, nil, nil
	})
	client.PrependReactor("create", "configmaps", func(_ k8stesting.Action) (bool, runtime.Object, error) {
		t.Fatalf("SyncTLSAndFluxCA must never create ConfigMap ark-probe-ca")
		return true, nil, nil
	})

	cfg := SyncConfig{
		SecretDir:            secDir,
		PVCDir:               pvcDir,
		OutDir:               outDir,
		NodeIP:               "192.168.200.72",
		ProbeCANamespace:     "ark-system",
		ProbeCAConfigMapName: "ark-probe-ca",
		KubeClient:           client,
	}
	if err := SyncTLSAndFluxCA(ctx, cfg); err != nil {
		t.Fatalf("SyncTLSAndFluxCA initial: %v", err)
	}
	if cmPatches != 1 {
		t.Fatalf("expected 1 ConfigMap patch, got %d", cmPatches)
	}
	cm, err := client.CoreV1().ConfigMaps("ark-system").Get(ctx, "ark-probe-ca", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Get ark-probe-ca: %v", err)
	}
	if cm.Data["ca.crt"] != string(caPEM) {
		t.Fatalf("ark-probe-ca ca.crt mismatch")
	}

	if err := SyncTLSAndFluxCA(ctx, cfg); err != nil {
		t.Fatalf("SyncTLSAndFluxCA idempotent: %v", err)
	}
	if cmPatches != 1 {
		t.Fatalf("expected idempotent no-op without extra patch, got %d", cmPatches)
	}

	missingClient := fake.NewSimpleClientset(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "ark-git-internal-token", Namespace: "flux-system"},
		Data:       map[string][]byte{"username": []byte("ark-git"), "password": []byte("tok")},
	})
	missingClient.PrependReactor("create", "configmaps", func(_ k8stesting.Action) (bool, runtime.Object, error) {
		t.Fatalf("must not create missing ConfigMap ark-probe-ca")
		return true, nil, nil
	})
	cfgMissing := cfg
	cfgMissing.KubeClient = missingClient
	if err := SyncTLSAndFluxCA(ctx, cfgMissing); err != nil {
		t.Fatalf("expected NotFound ConfigMap tolerated cleanly, got %v", err)
	}

	errClient := fake.NewSimpleClientset(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "ark-git-internal-token", Namespace: "flux-system"},
		Data:       map[string][]byte{"username": []byte("ark-git"), "password": []byte("tok")},
	})
	errClient.PrependReactor("get", "configmaps", func(_ k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "configmaps"}, "ark-probe-ca", errors.New("forbidden"))
	})
	cfgErr := cfg
	cfgErr.KubeClient = errClient
	if err := SyncTLSAndFluxCA(ctx, cfgErr); err == nil {
		t.Fatalf("expected non-NotFound ConfigMap get error to fail closed")
	}
}
