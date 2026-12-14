package tlsutil

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
)

var dirOwnedByCurrentUser = defaultDirOwnedByCurrentUser

type SyncConfig struct {
	SecretDir      string
	PVCDir         string
	OutDir         string
	NodeIP         string
	RenewBefore    time.Duration
	VerifyHostname string
	FluxNamespace  string
	FluxSecretName string
	KubeClient     kubernetes.Interface
	Now            func() time.Time
}

type LegacyMigrateConfig struct {
	LegacyDir string
	PVCDir    string
	TargetUID int
	TargetGID int
}

func (c SyncConfig) withDefaults() SyncConfig {
	if strings.TrimSpace(c.SecretDir) == "" {
		c.SecretDir = "/etc/ark/tls-secret"
	}
	if strings.TrimSpace(c.PVCDir) == "" {
		c.PVCDir = "/var/lib/ark/tls"
	}
	if strings.TrimSpace(c.OutDir) == "" {
		c.OutDir = "/etc/ark/tls-vol/serving"
	}
	if c.RenewBefore <= 0 {
		c.RenewBefore = 30 * 24 * time.Hour
	}
	if strings.TrimSpace(c.VerifyHostname) == "" {
		c.VerifyHostname = "ark-control-plane.ark-system.svc.cluster.local"
	}
	if strings.TrimSpace(c.FluxNamespace) == "" {
		c.FluxNamespace = "flux-system"
	}
	if strings.TrimSpace(c.FluxSecretName) == "" {
		c.FluxSecretName = "ark-git-internal-token"
	}
	if c.Now == nil {
		c.Now = func() time.Time { return time.Now().UTC() }
	}
	return c
}

func (c LegacyMigrateConfig) withDefaults() LegacyMigrateConfig {
	if strings.TrimSpace(c.PVCDir) == "" {
		c.PVCDir = "/var/lib/ark-tls-ca/tls"
	}
	return c
}

func MigrateLegacyTLS(cfg LegacyMigrateConfig) error {
	cfg = cfg.withDefaults()
	files := []struct {
		name string
		mode os.FileMode
	}{
		{name: "ca.crt", mode: 0o644},
		{name: "ca.key", mode: 0o600},
		{name: "tls.crt", mode: 0o644},
		{name: "tls.key", mode: 0o600},
	}

	pvcInfo, pvcErr := os.Stat(cfg.PVCDir)
	if pvcErr != nil && !errors.Is(pvcErr, os.ErrNotExist) {
		return fmt.Errorf("stat target pvc tls dir: %w", pvcErr)
	}
	if pvcErr == nil {
		if !pvcInfo.IsDir() {
			return fmt.Errorf("%s is not a directory", cfg.PVCDir)
		}
		if err := normalizeDirOwnerAndMode(cfg.PVCDir, 0o700, cfg.TargetUID, cfg.TargetGID); err != nil {
			return err
		}
		for _, f := range files {
			dst := filepath.Join(cfg.PVCDir, f.name)
			ok, err := statNonEmpty(dst)
			if err != nil {
				return err
			}
			if ok {
				if err := normalizeFileOwnerAndMode(dst, f.mode, cfg.TargetUID, cfg.TargetGID); err != nil {
					return err
				}
			}
		}
	}

	legacyDir := strings.TrimSpace(cfg.LegacyDir)
	if legacyDir == "" {
		return nil
	}
	legacyInfo, legErr := os.Stat(legacyDir)
	if errors.Is(legErr, os.ErrNotExist) {
		return nil
	}
	if legErr != nil {
		return fmt.Errorf("stat legacy tls dir: %w", legErr)
	}
	if !legacyInfo.IsDir() {
		return fmt.Errorf("legacy tls path %s is not a directory", legacyDir)
	}

	if err := ensureDirOwnedMode(cfg.PVCDir, 0o700); err != nil {
		return fmt.Errorf("create target pvc tls dir: %w", err)
	}
	if err := normalizeDirOwnerAndMode(cfg.PVCDir, 0o700, cfg.TargetUID, cfg.TargetGID); err != nil {
		return err
	}

	for _, f := range files {
		src := filepath.Join(legacyDir, f.name)
		dst := filepath.Join(cfg.PVCDir, f.name)
		srcOK, err := statNonEmpty(src)
		if err != nil {
			return err
		}
		if !srcOK {
			continue
		}
		dstOK, err := statNonEmpty(dst)
		if err != nil {
			return err
		}
		if !dstOK {
			raw, err := os.ReadFile(src)
			if err != nil {
				return fmt.Errorf("read legacy %s: %w", f.name, err)
			}
			if err := writeFileAtomicMode(dst, raw, f.mode); err != nil {
				return fmt.Errorf("write migrated %s: %w", f.name, err)
			}
			written, err := os.ReadFile(dst)
			if err != nil || !bytes.Equal(raw, written) {
				return fmt.Errorf("verify migrated %s failed: %w", f.name, err)
			}
		}
		if err := normalizeFileOwnerAndMode(dst, f.mode, cfg.TargetUID, cfg.TargetGID); err != nil {
			return err
		}
	}

	for _, name := range []string{"ca.key", "tls.key", "tls.crt", "ca.crt"} {
		src := filepath.Join(legacyDir, name)
		if err := os.Remove(src); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove legacy %s: %w", name, err)
		}
	}
	_ = os.Remove(legacyDir)
	return nil
}

func SyncTLSAndFluxCA(ctx context.Context, cfg SyncConfig) error {
	cfg = cfg.withDefaults()
	now := cfg.Now().UTC()

	if err := ensureDirOwnedMode(cfg.PVCDir, 0o700); err != nil {
		return fmt.Errorf("prepare pvc tls dir: %w", err)
	}
	if err := ensureDirOwnedMode(cfg.OutDir, 0o755); err != nil {
		return fmt.Errorf("prepare out tls dir: %w", err)
	}

	pvcTLS := filepath.Join(cfg.PVCDir, "tls.crt")
	pvcKey := filepath.Join(cfg.PVCDir, "tls.key")
	pvcCA := filepath.Join(cfg.PVCDir, "ca.crt")
	pvcCAKey := filepath.Join(cfg.PVCDir, "ca.key")

	secTLS := filepath.Join(cfg.SecretDir, "tls.crt")
	secKey := filepath.Join(cfg.SecretDir, "tls.key")
	secCA := filepath.Join(cfg.SecretDir, "ca.crt")
	secCAKey := filepath.Join(cfg.SecretDir, "ca.key")

	pvcValidLeaf, err := leafValidAt(pvcTLS, pvcKey, pvcCA, now, cfg.RenewBefore, cfg.VerifyHostname)
	if err != nil {
		return err
	}
	caCert, caSigner, caPEM, pvcHasValidCA, err := loadValidCAForRenew(pvcCA, pvcCAKey, now, cfg.RenewBefore)
	if err != nil {
		return err
	}

	hasSecTLS, err := statNonEmpty(secTLS)
	if err != nil {
		return err
	}
	hasSecKey, err := statNonEmpty(secKey)
	if err != nil {
		return err
	}
	hasSecCA, err := statNonEmpty(secCA)
	if err != nil {
		return err
	}
	hasSecCAKey, err := statNonEmpty(secCAKey)
	if err != nil {
		return err
	}
	hasPVCCA, err := statNonEmpty(pvcCA)
	if err != nil {
		return err
	}
	hasPVCCAKey, err := statNonEmpty(pvcCAKey)
	if err != nil {
		return err
	}

	if !pvcValidLeaf && !pvcHasValidCA && hasSecTLS && hasSecKey {
		if err := copyFileMode(secTLS, pvcTLS, 0o644); err != nil {
			return fmt.Errorf("copy secret tls.crt: %w", err)
		}
		if err := copyFileMode(secKey, pvcKey, 0o600); err != nil {
			return fmt.Errorf("copy secret tls.key: %w", err)
		}
		if hasSecCA {
			if err := copyFileMode(secCA, pvcCA, 0o644); err != nil {
				return fmt.Errorf("copy secret ca.crt: %w", err)
			}
			hasPVCCA = true
		} else if !hasPVCCA {
			if err := copyFileMode(secTLS, pvcCA, 0o644); err != nil {
				return fmt.Errorf("seed ca.crt from secret tls.crt: %w", err)
			}
			hasPVCCA = true
		}
	}

	if !pvcHasValidCA && hasSecCAKey && !hasPVCCAKey && hasPVCCA {
		caCerts, _, readErr := readCertChainPEM(pvcCA)
		if readErr != nil && os.IsPermission(readErr) {
			return fmt.Errorf("read pvc ca.crt: %w", readErr)
		}
		if readErr == nil && len(caCerts) > 0 && caCerts[0].IsCA {
			secSigner, _, kErr := readPrivateKeySigner(secCAKey)
			if kErr != nil && os.IsPermission(kErr) {
				return fmt.Errorf("read secret ca.key: %w", kErr)
			}
			if kErr == nil && certMatchesSigner(caCerts[0], secSigner) {
				if err := copyFileMode(secCAKey, pvcCAKey, 0o600); err != nil {
					return fmt.Errorf("copy secret ca.key: %w", err)
				}
				caCert, caSigner, caPEM, pvcHasValidCA, err = loadValidCAForRenew(pvcCA, pvcCAKey, now, cfg.RenewBefore)
				if err != nil {
					return err
				}
			}
		}
	}

	pvcValidLeaf, err = leafValidAt(pvcTLS, pvcKey, pvcCA, now, cfg.RenewBefore, cfg.VerifyHostname)
	if err != nil {
		return err
	}
	if !pvcValidLeaf {
		var extraSANs []string
		if ip := strings.TrimSpace(cfg.NodeIP); ip != "" {
			extraSANs = append(extraSANs, ip)
		}
		dnsSANs, ipSANs := collectSANs(extraSANs)

		if !pvcHasValidCA {
			caCert, caSigner, caPEM, err = createSyncCA(pvcCA, pvcCAKey, now)
			if err != nil {
				return err
			}
		}
		if err := createSignedLeafFiles(pvcTLS, pvcKey, caCert, caSigner, caPEM, dnsSANs, ipSANs, now); err != nil {
			return err
		}
	}

	outTLS := filepath.Join(cfg.OutDir, "tls.crt")
	outKey := filepath.Join(cfg.OutDir, "tls.key")
	outCA := filepath.Join(cfg.OutDir, "ca.crt")
	if err := copyFileMode(pvcTLS, outTLS, 0o644); err != nil {
		return fmt.Errorf("publish tls.crt: %w", err)
	}
	if err := copyFileMode(pvcKey, outKey, 0o600); err != nil {
		return fmt.Errorf("publish tls.key: %w", err)
	}
	if err := copyFileMode(pvcCA, outCA, 0o644); err != nil {
		return fmt.Errorf("publish ca.crt: %w", err)
	}
	if err := os.Remove(filepath.Join(cfg.OutDir, "ca.key")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove unexpected out ca.key: %w", err)
	}

	if cfg.KubeClient == nil {
		return nil
	}
	caBytes, err := os.ReadFile(outCA)
	if err != nil {
		return fmt.Errorf("read out ca.crt: %w", err)
	}
	sec, err := cfg.KubeClient.CoreV1().Secrets(cfg.FluxNamespace).Get(ctx, cfg.FluxSecretName, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			return nil
		}
		return fmt.Errorf("get %s/%s: %w", cfg.FluxNamespace, cfg.FluxSecretName, err)
	}
	if bytes.Equal(sec.Data["ca.crt"], caBytes) {
		return nil
	}
	patchPayload, err := json.Marshal(map[string]any{
		"data": map[string]string{
			"ca.crt": base64.StdEncoding.EncodeToString(caBytes),
		},
	})
	if err != nil {
		return err
	}
	if _, err := cfg.KubeClient.CoreV1().Secrets(cfg.FluxNamespace).Patch(
		ctx, cfg.FluxSecretName, types.MergePatchType, patchPayload, metav1.PatchOptions{},
	); err != nil {
		return fmt.Errorf("patch %s/%s: %w", cfg.FluxNamespace, cfg.FluxSecretName, err)
	}
	return nil
}

func defaultDirOwnedByCurrentUser(info os.FileInfo) bool {
	if info == nil {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return true
	}
	return int(st.Uid) == os.Geteuid()
}

func ensureDirOwnedMode(path string, mode os.FileMode) error {
	info, err := os.Stat(path)
	if err == nil {
		if !info.IsDir() {
			return fmt.Errorf("%s is not a directory", path)
		}
		if dirOwnedByCurrentUser(info) && info.Mode().Perm() != mode {
			if chErr := os.Chmod(path, mode); chErr != nil {
				return fmt.Errorf("chmod %s: %w", path, chErr)
			}
		}
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat %s: %w", path, err)
	}
	if mkErr := os.MkdirAll(path, mode); mkErr != nil {
		return fmt.Errorf("mkdir %s: %w", path, mkErr)
	}
	if chErr := os.Chmod(path, mode); chErr != nil {
		return fmt.Errorf("chmod %s: %w", path, chErr)
	}
	return nil
}

func normalizeDirOwnerAndMode(path string, mode os.FileMode, uid, gid int) error {
	if os.Geteuid() == 0 && uid >= 0 && gid >= 0 {
		if err := os.Chown(path, uid, gid); err != nil {
			return fmt.Errorf("chown %s: %w", path, err)
		}
	}
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("stat %s: %w", path, err)
	}
	if dirOwnedByCurrentUser(info) && info.Mode().Perm() != mode {
		if err := os.Chmod(path, mode); err != nil {
			return fmt.Errorf("chmod %s: %w", path, err)
		}
	}
	return nil
}

func normalizeFileOwnerAndMode(path string, mode os.FileMode, uid, gid int) error {
	if os.Geteuid() == 0 && uid >= 0 && gid >= 0 {
		if err := os.Chown(path, uid, gid); err != nil {
			return fmt.Errorf("chown %s: %w", path, err)
		}
	}
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("stat %s: %w", path, err)
	}
	if dirOwnedByCurrentUser(info) && info.Mode().Perm() != mode {
		if err := os.Chmod(path, mode); err != nil {
			return fmt.Errorf("chmod %s: %w", path, err)
		}
	}
	return nil
}

func statNonEmpty(path string) (bool, error) {
	info, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("stat %s: %w", path, err)
	}
	if info.IsDir() {
		return false, fmt.Errorf("%s is a directory", path)
	}
	return info.Size() > 0, nil
}

func writeFileAtomicMode(dst string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(dst)
	f, err := os.CreateTemp(dir, ".tmp-tls-*")
	if err != nil {
		return err
	}
	tmpPath := f.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := f.Chmod(mode); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func copyFileMode(src, dst string, mode os.FileMode) error {
	raw, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return writeFileAtomicMode(dst, raw, mode)
}

func readCertChainPEM(path string) ([]*x509.Certificate, []byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	var certs []*x509.Certificate
	rest := raw
	for len(rest) > 0 {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, nil, err
		}
		certs = append(certs, cert)
	}
	if len(certs) == 0 {
		return nil, nil, errors.New("no certificates found in pem")
	}
	return certs, raw, nil
}

func readPrivateKeySigner(path string) (crypto.Signer, []byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	blk, _ := pem.Decode(raw)
	if blk == nil {
		return nil, nil, errors.New("invalid private key pem")
	}
	if k, err := x509.ParseECPrivateKey(blk.Bytes); err == nil {
		return k, raw, nil
	}
	if k, err := x509.ParsePKCS8PrivateKey(blk.Bytes); err == nil {
		if signer, ok := k.(crypto.Signer); ok {
			return signer, raw, nil
		}
		return nil, nil, errors.New("pkcs8 private key does not implement crypto.Signer")
	}
	if k, err := x509.ParsePKCS1PrivateKey(blk.Bytes); err == nil {
		return k, raw, nil
	}
	return nil, nil, errors.New("unsupported private key format")
}

func certMatchesSigner(cert *x509.Certificate, signer crypto.Signer) bool {
	if cert == nil || signer == nil {
		return false
	}
	type equalKey interface {
		Equal(crypto.PublicKey) bool
	}
	eq, ok := cert.PublicKey.(equalKey)
	if !ok {
		return false
	}
	return eq.Equal(signer.Public())
}

func loadValidCAForRenew(caPath, caKeyPath string, now time.Time, renewBefore time.Duration) (*x509.Certificate, crypto.Signer, []byte, bool, error) {
	hasCA, err := statNonEmpty(caPath)
	if err != nil {
		return nil, nil, nil, false, err
	}
	hasKey, err := statNonEmpty(caKeyPath)
	if err != nil {
		return nil, nil, nil, false, err
	}
	if !hasCA || !hasKey {
		return nil, nil, nil, false, nil
	}
	certs, rawPEM, err := readCertChainPEM(caPath)
	if err != nil {
		if os.IsPermission(err) {
			return nil, nil, nil, false, fmt.Errorf("read pvc ca.crt: %w", err)
		}
		return nil, nil, nil, false, nil
	}
	if len(certs) == 0 {
		return nil, nil, nil, false, nil
	}
	ca := certs[0]
	if !ca.IsCA || !now.Add(renewBefore).Before(ca.NotAfter) || now.Before(ca.NotBefore) {
		return nil, nil, nil, false, nil
	}
	signer, _, err := readPrivateKeySigner(caKeyPath)
	if err != nil {
		if os.IsPermission(err) {
			return nil, nil, nil, false, fmt.Errorf("read pvc ca.key: %w", err)
		}
		return nil, nil, nil, false, nil
	}
	if !certMatchesSigner(ca, signer) {
		return nil, nil, nil, false, nil
	}
	return ca, signer, rawPEM, true, nil
}

func leafValidAt(tlsPath, keyPath, caPath string, now time.Time, renewBefore time.Duration, verifyHostname string) (bool, error) {
	hasTLS, err := statNonEmpty(tlsPath)
	if err != nil {
		return false, err
	}
	hasKey, err := statNonEmpty(keyPath)
	if err != nil {
		return false, err
	}
	hasCA, err := statNonEmpty(caPath)
	if err != nil {
		return false, err
	}
	if !hasTLS || !hasKey || !hasCA {
		return false, nil
	}
	caCerts, _, err := readCertChainPEM(caPath)
	if err != nil {
		if os.IsPermission(err) {
			return false, fmt.Errorf("read pvc ca.crt: %w", err)
		}
		return false, nil
	}
	if len(caCerts) == 0 {
		return false, nil
	}
	ca := caCerts[0]
	if !now.Add(renewBefore).Before(ca.NotAfter) || now.Before(ca.NotBefore) {
		return false, nil
	}
	leafCerts, _, err := readCertChainPEM(tlsPath)
	if err != nil {
		if os.IsPermission(err) {
			return false, fmt.Errorf("read pvc tls.crt: %w", err)
		}
		return false, nil
	}
	if len(leafCerts) == 0 {
		return false, nil
	}
	leaf := leafCerts[0]
	if !now.Add(renewBefore).Before(leaf.NotAfter) || now.Before(leaf.NotBefore) {
		return false, nil
	}
	signer, _, err := readPrivateKeySigner(keyPath)
	if err != nil {
		if os.IsPermission(err) {
			return false, fmt.Errorf("read pvc tls.key: %w", err)
		}
		return false, nil
	}
	if !certMatchesSigner(leaf, signer) {
		return false, nil
	}
	roots := x509.NewCertPool()
	for _, c := range caCerts {
		roots.AddCert(c)
	}
	inters := x509.NewCertPool()
	for _, c := range leafCerts[1:] {
		inters.AddCert(c)
	}
	opts := x509.VerifyOptions{
		Roots:         roots,
		Intermediates: inters,
		DNSName:       verifyHostname,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	_, err = leaf.Verify(opts)
	return err == nil, nil
}

func createSyncCA(caPath, caKeyPath string, now time.Time) (*x509.Certificate, crypto.Signer, []byte, error) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("generate ca key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "ark-cluster-ca",
			Organization: []string{"ark-cloud-os"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(3650 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("create ca cert: %w", err)
	}
	caCert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("parse ca cert: %w", err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := writeFileAtomicMode(caPath, caPEM, 0o644); err != nil {
		return nil, nil, nil, fmt.Errorf("write ca.crt: %w", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(caKey)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("marshal ca key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := writeFileAtomicMode(caKeyPath, keyPEM, 0o600); err != nil {
		return nil, nil, nil, fmt.Errorf("write ca.key: %w", err)
	}
	return caCert, caKey, caPEM, nil
}

func createSignedLeafFiles(
	tlsPath, keyPath string,
	caCert *x509.Certificate,
	caSigner crypto.Signer,
	caPEM []byte,
	dnsSANs []string,
	ipSANs []net.IP,
	now time.Time,
) error {
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("generate leaf key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "ark-control-plane",
			Organization: []string{"ark-cloud-os"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(825 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              dnsSANs,
		IPAddresses:           ipSANs,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &leafKey.PublicKey, caSigner)
	if err != nil {
		return fmt.Errorf("create leaf cert: %w", err)
	}
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	chainPEM := append([]byte(nil), leafPEM...)
	chainPEM = append(chainPEM, caPEM...)
	if err := writeFileAtomicMode(tlsPath, chainPEM, 0o644); err != nil {
		return fmt.Errorf("write tls.crt: %w", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		return fmt.Errorf("marshal leaf key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := writeFileAtomicMode(keyPath, keyPEM, 0o600); err != nil {
		return fmt.Errorf("write tls.key: %w", err)
	}
	return nil
}
