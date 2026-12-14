package tlsutil

import (
	"bytes"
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
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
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

func TestMigrateLegacyTLS(t *testing.T) {
	t.Run("moves legacy PVC files preserving CA and deletes legacy keys", func(t *testing.T) {
		tmp := t.TempDir()
		legacyDir := filepath.Join(tmp, "state", "tls")
		caPVCDir := filepath.Join(tmp, "ca-pvc", "tls")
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
		if _, err := os.Stat(legacyDir); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("legacy dir must be removed after migration, err=%v", err)
		}
		if err := MigrateLegacyTLS(migCfg); err != nil {
			t.Fatalf("second MigrateLegacyTLS (idempotent): %v", err)
		}
		caCertsAfter, _, err := readCertChainPEM(filepath.Join(caPVCDir, "ca.crt"))
		if err != nil {
			t.Fatalf("read target ca.crt: %v", err)
		}
		if gotFP := CertFingerprintSHA256(caCertsAfter[0]); gotFP != wantFP {
			t.Fatalf("CA fingerprint changed across migration: got %s, want %s", gotFP, wantFP)
		}
		for _, tc := range []struct {
			name string
			want []byte
			mode os.FileMode
		}{
			{"ca.crt", caPEM, 0o644},
			{"ca.key", caKeyPEM, 0o600},
			{"tls.crt", chainPEM, 0o644},
			{"tls.key", keyPEM, 0o600},
		} {
			p := filepath.Join(caPVCDir, tc.name)
			info, sErr := os.Stat(p)
			if sErr != nil || info.Mode().Perm() != tc.mode {
				t.Fatalf("target %s stat/mode err=%v", tc.name, sErr)
			}
			got, rErr := os.ReadFile(p)
			if rErr != nil || !bytes.Equal(got, tc.want) {
				t.Fatalf("target %s content mismatch: err=%v eq=%v", tc.name, rErr, bytes.Equal(got, tc.want))
			}
		}
		if _, err := tls.LoadX509KeyPair(filepath.Join(caPVCDir, "tls.crt"), filepath.Join(caPVCDir, "tls.key")); err != nil {
			t.Fatalf("migrated keypair failed LoadX509KeyPair: %v", err)
		}
	})

	t.Run("aborts on target CA conflict without deleting legacy CA A or modifying target CA B", func(t *testing.T) {
		tmp := t.TempDir()
		legacyDir := filepath.Join(tmp, "state", "tls")
		caPVCDir := filepath.Join(tmp, "ca-pvc", "tls")
		_ = os.MkdirAll(legacyDir, 0o700)
		_ = os.MkdirAll(caPVCDir, 0o700)

		caAPEM, caAKeyPEM, chainAPEM, keyAPEM := makeTestChain(t, 365*24*time.Hour, 90*24*time.Hour)
		_ = os.WriteFile(filepath.Join(legacyDir, "ca.crt"), caAPEM, 0o644)
		_ = os.WriteFile(filepath.Join(legacyDir, "ca.key"), caAKeyPEM, 0o600)
		_ = os.WriteFile(filepath.Join(legacyDir, "tls.crt"), chainAPEM, 0o644)
		_ = os.WriteFile(filepath.Join(legacyDir, "tls.key"), keyAPEM, 0o600)
		caCertsA, _, _ := readCertChainPEM(filepath.Join(legacyDir, "ca.crt"))
		wantFP := CertFingerprintSHA256(caCertsA[0])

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
		legacyCA, _, err := readCertChainPEM(filepath.Join(legacyDir, "ca.crt"))
		if err != nil || CertFingerprintSHA256(legacyCA[0]) != wantFP {
			t.Fatalf("legacy CA fingerprint altered on conflict: err=%v", err)
		}
	})

	t.Run("resumes interrupted copy and interrupted cleanup preserving CA", func(t *testing.T) {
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

	t.Run("root transition normalizes wide target permissions and chowns to target UID/GID", func(t *testing.T) {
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

	t.Run("preserves expired leaf upgrade on disk in target PVC", func(t *testing.T) {
		tmp := t.TempDir()
		legacyDir := filepath.Join(tmp, "state", "tls")
		caPVCDir := filepath.Join(tmp, "ca-pvc", "tls")
		_ = os.MkdirAll(legacyDir, 0o700)

		now := time.Now().UTC()
		caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("gen ca key: %v", err)
		}
		caTmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(1),
			Subject:               pkix.Name{CommonName: "ark-expired-test-ca", Organization: []string{"ark"}},
			NotBefore:             now.Add(-72 * time.Hour),
			NotAfter:              now.Add(365 * 24 * time.Hour),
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
		caKeyDER, _ := x509.MarshalECPrivateKey(caKey)
		caKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: caKeyDER})

		leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("gen leaf key: %v", err)
		}
		leafTmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(2),
			Subject:               pkix.Name{CommonName: "ark-control-plane", Organization: []string{"ark"}},
			NotBefore:             now.Add(-48 * time.Hour),
			NotAfter:              now.Add(-1 * time.Hour),
			KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
			ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			BasicConstraintsValid: true,
			DNSNames:              []string{"localhost", "ark-control-plane.ark-system.svc.cluster.local"},
			IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		}
		leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
		if err != nil {
			t.Fatalf("create expired leaf: %v", err)
		}
		expChain := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}), caPEM...)
		expKeyDER, _ := x509.MarshalECPrivateKey(leafKey)
		expKey := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: expKeyDER})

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
		tgtCA, _, err := readCertChainPEM(filepath.Join(caPVCDir, "ca.crt"))
		if err != nil {
			t.Fatalf("read target ca.crt: %v", err)
		}
		if gotFP := CertFingerprintSHA256(tgtCA[0]); gotFP != wantFP {
			t.Fatalf("CA fingerprint changed during expired-leaf migration: got %s, want %s", gotFP, wantFP)
		}
		if gotChain, err := os.ReadFile(filepath.Join(caPVCDir, "tls.crt")); err != nil || !bytes.Equal(gotChain, expChain) {
			t.Fatalf("target expired tls.crt mismatch: err=%v", err)
		}
		if gotCAKey, err := os.ReadFile(filepath.Join(caPVCDir, "ca.key")); err != nil || !bytes.Equal(gotCAKey, caKeyPEM) {
			t.Fatalf("target ca.key mismatch: err=%v", err)
		}
		if _, err := os.Stat(legacyDir); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected legacy dir removed, err=%v", err)
		}
	})

	t.Run("rejects identical LegacyDir and PVCDir preserving all 4 files and modes", func(t *testing.T) {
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

	t.Run("rejects symlinked directories in both directions preserving all 4 files and modes", func(t *testing.T) {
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

	t.Run("rejects symlinked managed file preserving all legacy files", func(t *testing.T) {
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

	t.Run("rejects hardlinked managed file preserving all legacy files", func(t *testing.T) {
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

	t.Run("migrates keyless 3-file bundle and survives tls.key cleanup crash", func(t *testing.T) {
		tmp := t.TempDir()
		legacyDir := filepath.Join(tmp, "legacy", "tls")
		caPVCDir := filepath.Join(tmp, "ca-pvc", "tls")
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
		for name, want := range map[string][]byte{
			"ca.crt":  caPEM,
			"tls.crt": chainPEM,
			"tls.key": keyPEM,
		} {
			got, rErr := os.ReadFile(filepath.Join(caPVCDir, name))
			if rErr != nil || !bytes.Equal(got, want) {
				t.Fatalf("target %s mismatch after keyless migration: err=%v eq=%v", name, rErr, bytes.Equal(got, want))
			}
		}
		if _, err := tls.LoadX509KeyPair(filepath.Join(caPVCDir, "tls.crt"), filepath.Join(caPVCDir, "tls.key")); err != nil {
			t.Fatalf("migrated keyless keypair failed LoadX509KeyPair: %v", err)
		}
	})

	t.Run("rejects keyless legacy against conflicting target ca.key preserving both", func(t *testing.T) {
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

	t.Run("classifies invalid or incomplete combined bundles as ErrTLSMigrationConflict", func(t *testing.T) {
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

	t.Run("aborts before cleanup when syncDir fails with EINVAL", func(t *testing.T) {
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

	t.Run("rejects symlinked LegacyDir or PVCDir pointing to unrelated dirs in both directions", func(t *testing.T) {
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

	t.Run("rejects extra hardlink outside managed set on legacy and target", func(t *testing.T) {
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

	t.Run("rejects mixed PEM in legacy material preserving both sides", func(t *testing.T) {
		tmp := t.TempDir()
		legacyDir := filepath.Join(tmp, "legacy")
		caPVCDir := filepath.Join(tmp, "ca-pvc")
		_ = os.MkdirAll(legacyDir, 0o700)

		caPEM, caKeyPEM, chainPEM, keyPEM := makeTestChain(t, 365*24*time.Hour, 90*24*time.Hour)
		_, rogueKeyPEM, _, _ := makeTestChain(t, 365*24*time.Hour, 90*24*time.Hour)
		mixedCA := append(append([]byte(nil), caPEM...), rogueKeyPEM...)
		expected := map[string][]byte{
			"ca.crt":  mixedCA,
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
		for name, want := range expected {
			got, rErr := os.ReadFile(filepath.Join(legacyDir, name))
			if rErr != nil || !bytes.Equal(got, want) {
				t.Fatalf("legacy %s altered on mixed PEM rejection: err=%v", name, rErr)
			}
		}
	})
}
