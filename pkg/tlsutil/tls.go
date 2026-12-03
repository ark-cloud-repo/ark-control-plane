package tlsutil

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type Bundle struct {
	Certificate   tls.Certificate
	Leaf          *x509.Certificate
	CACert        *x509.Certificate
	CAFingerprint string
}

var defaultDNSSANs = []string{
	"localhost",
	"ark-control-plane",
	"ark-control-plane.ark-system.svc",
	"ark-control-plane.ark-system.svc.cluster.local",
}

var defaultIPSANs = []net.IP{
	net.ParseIP("127.0.0.1"),
	net.ParseIP("::1"),
}

func EnsureOrLoadTLS(tlsDir, certFile, keyFile string, extraSANs []string) (*Bundle, error) {
	if certFile != "" && keyFile != "" {
		return loadExplicitTLS(tlsDir, certFile, keyFile)
	}
	if strings.TrimSpace(tlsDir) == "" {
		return nil, errors.New("tls directory is required when cert and key files are unset")
	}
	if err := os.MkdirAll(tlsDir, 0o700); err != nil {
		return nil, fmt.Errorf("create tls directory: %w", err)
	}

	caCertPath := filepath.Join(tlsDir, "ca.crt")
	caKeyPath := filepath.Join(tlsDir, "ca.key")
	srvCertPath := filepath.Join(tlsDir, "tls.crt")
	srvKeyPath := filepath.Join(tlsDir, "tls.key")

	caCert, caKey, caPEM, err := loadOrCreateCA(caCertPath, caKeyPath)
	if err != nil {
		return nil, err
	}

	dnsSANs, ipSANs := collectSANs(extraSANs)
	if cert, leaf, ok := tryLoadMatchingLeaf(srvCertPath, srvKeyPath, caCert, dnsSANs, ipSANs); ok {
		return &Bundle{
			Certificate:   cert,
			Leaf:          leaf,
			CACert:        caCert,
			CAFingerprint: CertFingerprintSHA256(caCert),
		}, nil
	}

	leafCert, leafKey, leafPEM, err := createLeafCert(caCert, caKey, dnsSANs, ipSANs)
	if err != nil {
		return nil, err
	}

	chainPEM := append([]byte(nil), leafPEM...)
	chainPEM = append(chainPEM, caPEM...)
	if err := os.WriteFile(srvCertPath, chainPEM, 0o644); err != nil {
		return nil, fmt.Errorf("write server cert: %w", err)
	}

	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		return nil, fmt.Errorf("marshal server key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(srvKeyPath, keyPEM, 0o600); err != nil {
		return nil, fmt.Errorf("write server key: %w", err)
	}

	tlsCert, err := tls.X509KeyPair(chainPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("load generated key pair: %w", err)
	}
	tlsCert.Leaf = leafCert

	return &Bundle{
		Certificate:   tlsCert,
		Leaf:          leafCert,
		CACert:        caCert,
		CAFingerprint: CertFingerprintSHA256(caCert),
	}, nil
}

func CertFingerprintSHA256(cert *x509.Certificate) string {
	if cert == nil || len(cert.Raw) == 0 {
		return ""
	}
	sum := sha256.Sum256(cert.Raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func ServerTLSConfig(cert tls.Certificate) *tls.Config {
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
		},
		NextProtos: []string{"h2", "http/1.1"},
	}
}

func loadExplicitTLS(tlsDir, certFile, keyFile string) (*Bundle, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("load explicit tls keypair: %w", err)
	}
	var leaf *x509.Certificate
	if len(cert.Certificate) > 0 {
		leaf, err = x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			return nil, fmt.Errorf("parse leaf certificate: %w", err)
		}
		cert.Leaf = leaf
	}
	var caCert *x509.Certificate
	caCandidates := []string{filepath.Join(filepath.Dir(certFile), "ca.crt")}
	if strings.TrimSpace(tlsDir) != "" {
		caCandidates = append(caCandidates, filepath.Join(tlsDir, "ca.crt"))
	}
	for _, p := range caCandidates {
		if parsed, _, readErr := readCertPEM(p); readErr == nil {
			caCert = parsed
			break
		}
	}
	if caCert == nil && len(cert.Certificate) > 1 {
		if parsed, parseErr := x509.ParseCertificate(cert.Certificate[len(cert.Certificate)-1]); parseErr == nil {
			caCert = parsed
		}
	}
	fp := CertFingerprintSHA256(caCert)
	if fp == "" {
		fp = CertFingerprintSHA256(leaf)
	}
	return &Bundle{
		Certificate:   cert,
		Leaf:          leaf,
		CACert:        caCert,
		CAFingerprint: fp,
	}, nil
}

func loadOrCreateCA(caCertPath, caKeyPath string) (*x509.Certificate, *ecdsa.PrivateKey, []byte, error) {
	if cert, rawPEM, err := readCertPEM(caCertPath); err == nil {
		if key, keyErr := readECKeyPEM(caKeyPath); keyErr == nil {
			if time.Now().UTC().Before(cert.NotAfter) {
				return cert, key, rawPEM, nil
			}
		}
	}

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("generate ca key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, nil, err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "Ark Cluster Root CA",
			Organization: []string{"Ark Cloud OS"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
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
	if err := os.WriteFile(caCertPath, caPEM, 0o644); err != nil {
		return nil, nil, nil, fmt.Errorf("write ca cert: %w", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(caKey)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("marshal ca key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(caKeyPath, keyPEM, 0o600); err != nil {
		return nil, nil, nil, fmt.Errorf("write ca key: %w", err)
	}
	return caCert, caKey, caPEM, nil
}

func tryLoadMatchingLeaf(
	srvCertPath, srvKeyPath string,
	caCert *x509.Certificate,
	dnsSANs []string,
	ipSANs []net.IP,
) (tls.Certificate, *x509.Certificate, bool) {
	cert, err := tls.LoadX509KeyPair(srvCertPath, srvKeyPath)
	if err != nil || len(cert.Certificate) == 0 {
		return tls.Certificate{}, nil, false
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return tls.Certificate{}, nil, false
	}
	cert.Leaf = leaf
	if time.Now().UTC().After(leaf.NotAfter.Add(-24 * time.Hour)) {
		return tls.Certificate{}, nil, false
	}
	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
		return tls.Certificate{}, nil, false
	}
	if !containsAllSANs(leaf, dnsSANs, ipSANs) {
		return tls.Certificate{}, nil, false
	}
	return cert, leaf, true
}

func createLeafCert(
	caCert *x509.Certificate,
	caKey *ecdsa.PrivateKey,
	dnsSANs []string,
	ipSANs []net.IP,
) (*x509.Certificate, *ecdsa.PrivateKey, []byte, error) {
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("generate server key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, nil, err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "ark-control-plane",
			Organization: []string{"Ark Cloud OS"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(825 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              dnsSANs,
		IPAddresses:           ipSANs,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("create server cert: %w", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("parse server cert: %w", err)
	}
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return leaf, leafKey, leafPEM, nil
}

func collectSANs(extra []string) ([]string, []net.IP) {
	dnsSeen := make(map[string]bool)
	var dns []string
	ipSeen := make(map[string]bool)
	var ips []net.IP

	addDNS := func(name string) {
		name = strings.TrimSpace(name)
		if name == "" || dnsSeen[name] {
			return
		}
		dnsSeen[name] = true
		dns = append(dns, name)
	}
	addIP := func(ip net.IP) {
		if ip == nil {
			return
		}
		key := ip.String()
		if ipSeen[key] {
			return
		}
		ipSeen[key] = true
		ips = append(ips, ip)
	}

	for _, d := range defaultDNSSANs {
		addDNS(d)
	}
	for _, ip := range defaultIPSANs {
		addIP(ip)
	}
	for _, raw := range extra {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if ip := net.ParseIP(s); ip != nil {
			addIP(ip)
		} else {
			addDNS(s)
		}
	}
	return dns, ips
}

func containsAllSANs(leaf *x509.Certificate, wantDNS []string, wantIPs []net.IP) bool {
	haveDNS := make(map[string]bool, len(leaf.DNSNames))
	for _, d := range leaf.DNSNames {
		haveDNS[d] = true
	}
	for _, d := range wantDNS {
		if !haveDNS[d] {
			return false
		}
	}
	haveIP := make(map[string]bool, len(leaf.IPAddresses))
	for _, ip := range leaf.IPAddresses {
		haveIP[ip.String()] = true
	}
	for _, ip := range wantIPs {
		if !haveIP[ip.String()] {
			return false
		}
	}
	return true
}

func readCertPEM(path string) (*x509.Certificate, []byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, nil, errors.New("invalid certificate pem")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, nil, err
	}
	return cert, raw, nil
}

func readECKeyPEM(path string) (*ecdsa.PrivateKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, errors.New("invalid key pem")
	}
	if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	pkcs8, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	ecKey, ok := pkcs8.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("private key is not ECDSA")
	}
	return ecKey, nil
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	n, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, fmt.Errorf("generate serial: %w", err)
	}
	if n.Sign() == 0 {
		return big.NewInt(1), nil
	}
	return n, nil
}
