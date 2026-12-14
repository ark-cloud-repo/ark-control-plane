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
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
)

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

func (c SyncConfig) withDefaults() SyncConfig {
	if strings.TrimSpace(c.SecretDir) == "" {
		c.SecretDir = "/etc/ark/tls-secret"
	}
	if strings.TrimSpace(c.PVCDir) == "" {
		c.PVCDir = "/var/lib/ark/tls"
	}
	if strings.TrimSpace(c.OutDir) == "" {
		c.OutDir = "/etc/ark/tls"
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

func SyncTLSAndFluxCA(ctx context.Context, cfg SyncConfig) error {
	cfg = cfg.withDefaults()
	now := cfg.Now().UTC()

	if err := os.MkdirAll(cfg.PVCDir, 0o700); err != nil {
		return fmt.Errorf("create pvc tls dir: %w", err)
	}
	if err := os.Chmod(cfg.PVCDir, 0o700); err != nil {
		return fmt.Errorf("chmod pvc tls dir: %w", err)
	}
	if err := os.MkdirAll(cfg.OutDir, 0o755); err != nil {
		return fmt.Errorf("create out tls dir: %w", err)
	}
	if err := os.Chmod(cfg.OutDir, 0o755); err != nil {
		return fmt.Errorf("chmod out tls dir: %w", err)
	}

	pvcTLS := filepath.Join(cfg.PVCDir, "tls.crt")
	pvcKey := filepath.Join(cfg.PVCDir, "tls.key")
	pvcCA := filepath.Join(cfg.PVCDir, "ca.crt")
	pvcCAKey := filepath.Join(cfg.PVCDir, "ca.key")

	secTLS := filepath.Join(cfg.SecretDir, "tls.crt")
	secKey := filepath.Join(cfg.SecretDir, "tls.key")
	secCA := filepath.Join(cfg.SecretDir, "ca.crt")
	secCAKey := filepath.Join(cfg.SecretDir, "ca.key")

	if !leafValidAt(pvcTLS, pvcKey, pvcCA, now, cfg.RenewBefore, cfg.VerifyHostname) &&
		fileNonEmpty(secTLS) && fileNonEmpty(secKey) {
		if err := copyFileMode(secTLS, pvcTLS, 0o644); err != nil {
			return fmt.Errorf("copy secret tls.crt: %w", err)
		}
		if err := copyFileMode(secKey, pvcKey, 0o600); err != nil {
			return fmt.Errorf("copy secret tls.key: %w", err)
		}
		if fileNonEmpty(secCA) {
			if err := copyFileMode(secCA, pvcCA, 0o644); err != nil {
				return fmt.Errorf("copy secret ca.crt: %w", err)
			}
		} else if !fileNonEmpty(pvcCA) {
			if err := copyFileMode(secTLS, pvcCA, 0o644); err != nil {
				return fmt.Errorf("seed ca.crt from secret tls.crt: %w", err)
			}
		}
	}

	if fileNonEmpty(secCAKey) && !fileNonEmpty(pvcCAKey) && fileNonEmpty(pvcCA) {
		caCheckPath := pvcCA
		if fileNonEmpty(secCA) {
			caCheckPath = secCA
		}
		if caCerts, _, err := readCertChainPEM(caCheckPath); err == nil && len(caCerts) > 0 {
			if caSigner, _, kErr := readPrivateKeySigner(secCAKey); kErr == nil {
				if certMatchesSigner(caCerts[0], caSigner) {
					if err := copyFileMode(secCAKey, pvcCAKey, 0o600); err != nil {
						return fmt.Errorf("copy secret ca.key: %w", err)
					}
				}
			}
		}
	}

	if !leafValidAt(pvcTLS, pvcKey, pvcCA, now, cfg.RenewBefore, cfg.VerifyHostname) {
		var extraSANs []string
		if ip := strings.TrimSpace(cfg.NodeIP); ip != "" {
			extraSANs = append(extraSANs, ip)
		}
		dnsSANs, ipSANs := collectSANs(extraSANs)

		caCert, caSigner, caPEM, ok := loadValidCAForRenew(pvcCA, pvcCAKey, now, cfg.RenewBefore)
		if !ok {
			var err error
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

func fileNonEmpty(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir() && info.Size() > 0
}

func copyFileMode(src, dst string, mode os.FileMode) error {
	raw, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	if err := os.WriteFile(dst, raw, mode); err != nil {
		return err
	}
	return os.Chmod(dst, mode)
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

func loadValidCAForRenew(caPath, caKeyPath string, now time.Time, renewBefore time.Duration) (*x509.Certificate, crypto.Signer, []byte, bool) {
	certs, rawPEM, err := readCertChainPEM(caPath)
	if err != nil || len(certs) == 0 {
		return nil, nil, nil, false
	}
	ca := certs[0]
	if !ca.IsCA || !now.Add(renewBefore).Before(ca.NotAfter) || now.Before(ca.NotBefore) {
		return nil, nil, nil, false
	}
	signer, _, err := readPrivateKeySigner(caKeyPath)
	if err != nil || !certMatchesSigner(ca, signer) {
		return nil, nil, nil, false
	}
	return ca, signer, rawPEM, true
}

func leafValidAt(tlsPath, keyPath, caPath string, now time.Time, renewBefore time.Duration, verifyHostname string) bool {
	caCerts, _, err := readCertChainPEM(caPath)
	if err != nil || len(caCerts) == 0 {
		return false
	}
	ca := caCerts[0]
	if !now.Add(renewBefore).Before(ca.NotAfter) || now.Before(ca.NotBefore) {
		return false
	}
	leafCerts, _, err := readCertChainPEM(tlsPath)
	if err != nil || len(leafCerts) == 0 {
		return false
	}
	leaf := leafCerts[0]
	if !now.Add(renewBefore).Before(leaf.NotAfter) || now.Before(leaf.NotBefore) {
		return false
	}
	signer, _, err := readPrivateKeySigner(keyPath)
	if err != nil || !certMatchesSigner(leaf, signer) {
		return false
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
	return err == nil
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
	if err := os.WriteFile(caPath, caPEM, 0o644); err != nil {
		return nil, nil, nil, fmt.Errorf("write ca.crt: %w", err)
	}
	if err := os.Chmod(caPath, 0o644); err != nil {
		return nil, nil, nil, fmt.Errorf("chmod ca.crt: %w", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(caKey)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("marshal ca key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(caKeyPath, keyPEM, 0o600); err != nil {
		return nil, nil, nil, fmt.Errorf("write ca.key: %w", err)
	}
	if err := os.Chmod(caKeyPath, 0o600); err != nil {
		return nil, nil, nil, fmt.Errorf("chmod ca.key: %w", err)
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
	if err := os.WriteFile(tlsPath, chainPEM, 0o644); err != nil {
		return fmt.Errorf("write tls.crt: %w", err)
	}
	if err := os.Chmod(tlsPath, 0o644); err != nil {
		return fmt.Errorf("chmod tls.crt: %w", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		return fmt.Errorf("marshal leaf key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		return fmt.Errorf("write tls.key: %w", err)
	}
	if err := os.Chmod(keyPath, 0o600); err != nil {
		return fmt.Errorf("chmod tls.key: %w", err)
	}
	return nil
}
