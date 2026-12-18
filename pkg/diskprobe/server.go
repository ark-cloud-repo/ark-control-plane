package diskprobe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"reflect"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"github.com/ark-cloud-os/ark-proto/gen/go/ark/v1/arkv1connect"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
	DefaultAllowedControlPlaneDNS = "ark-control-plane.ark-system.svc.cluster.local"
	HeaderProbeCertSHA256         = "X-Ark-Probe-Cert-SHA256"
	HeaderProbePort               = "X-Ark-Probe-Port"
)

func WaitForCAPEM(ctx context.Context, caPath string, pollInterval time.Duration) ([]byte, error) {
	if b, ok := readValidCAPEM(caPath); ok {
		return b, nil
	}
	if pollInterval <= 0 {
		pollInterval = time.Second
	}
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-ticker.C:
			if b, ok := readValidCAPEM(caPath); ok {
				return b, nil
			}
		}
	}
}

func readValidCAPEM(caPath string) ([]byte, bool) {
	b, err := os.ReadFile(caPath)
	if err != nil || len(strings.TrimSpace(string(b))) == 0 {
		return nil, false
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(b) {
		return nil, false
	}
	return b, true
}

type DiskScanner interface {
	Scan(ctx context.Context) ([]*arkv1.NodeDisk, uint64, time.Time, error)
}

type ProbeServer struct {
	scanner              DiskScanner
	nodeName             string
	cert                 tls.Certificate
	certSHA256           string
	caPool               *x509.CertPool
	allowedClientDNSName string
	handler              http.Handler
}

func NewProbeServer(scanner DiskScanner, nodeName string, caPEM []byte, allowedClientDNSName string) (*ProbeServer, error) {
	if scanner == nil {
		return nil, errors.New("scanner is required")
	}
	if len(caPEM) == 0 {
		return nil, errors.New("cluster CA PEM is required for probe mTLS")
	}
	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("invalid cluster CA PEM")
	}
	if strings.TrimSpace(allowedClientDNSName) == "" {
		allowedClientDNSName = DefaultAllowedControlPlaneDNS
	}
	cert, shaHex, err := generateEphemeralProbeCert(nodeName)
	if err != nil {
		return nil, err
	}
	ps := &ProbeServer{
		scanner:              scanner,
		nodeName:             nodeName,
		cert:                 cert,
		certSHA256:           shaHex,
		caPool:               caPool,
		allowedClientDNSName: allowedClientDNSName,
	}
	mux := http.NewServeMux()
	path, h := arkv1connect.NewNodeDiskProbeServiceHandler(&probeHandler{srv: ps})
	mux.Handle(path, h)
	ps.handler = mux
	return ps, nil
}

func (s *ProbeServer) CertSHA256() string {
	return s.certSHA256
}

func (s *ProbeServer) Handler() http.Handler {
	return s.handler
}

func (s *ProbeServer) TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{s.cert},
		ClientAuth:   tls.RequireAnyClientCert,
		NextProtos:   []string{"h2", "http/1.1"},
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			return s.verifyClientCert(rawCerts)
		},
	}
}

func (s *ProbeServer) verifyClientCert(rawCerts [][]byte) error {
	if len(rawCerts) == 0 {
		return errors.New("client certificate required")
	}
	leaf, err := x509.ParseCertificate(rawCerts[0])
	if err != nil {
		return fmt.Errorf("parse client certificate: %w", err)
	}
	if leaf.IsCA {
		return errors.New("CA certificate cannot authenticate as probe client")
	}
	inter := x509.NewCertPool()
	for _, raw := range rawCerts[1:] {
		if c, pErr := x509.ParseCertificate(raw); pErr == nil {
			inter.AddCert(c)
		}
	}
	// WHY: Control-plane serving leaf certs in v0.3.2 carry ServerAuth; ExtKeyUsageAny lets both v0.3.2 and v0.4.0 pods verify under the cluster CA.
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:         s.caPool,
		Intermediates: inter,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		return fmt.Errorf("verify client certificate chain: %w", err)
	}
	if err := leaf.VerifyHostname(s.allowedClientDNSName); err != nil {
		return fmt.Errorf("verify client certificate SAN %q: %w", s.allowedClientDNSName, err)
	}
	return nil
}

type probeHandler struct {
	srv *ProbeServer
}

func (h *probeHandler) ReportNodeDisks(_ context.Context, _ *connect.Request[arkv1.ReportNodeDisksRequest]) (*connect.Response[arkv1.ReportNodeDisksResponse], error) {
	return nil, connect.NewError(connect.CodeUnimplemented, errors.New("ReportNodeDisks is implemented by control-plane"))
}

func (h *probeHandler) ProbeNodeDisks(ctx context.Context, _ *connect.Request[arkv1.ProbeNodeDisksRequest]) (*connect.Response[arkv1.ProbeNodeDisksResponse], error) {
	disks, gen, obsAt, err := h.srv.scanner.Scan(ctx)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	return connect.NewResponse(&arkv1.ProbeNodeDisksResponse{
		NodeName:         h.srv.nodeName,
		ReportGeneration: gen,
		ObservedAt:       timestamppb.New(obsAt),
		Disks:            disks,
	}), nil
}

func generateEphemeralProbeCert(nodeName string) (tls.Certificate, string, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		return tls.Certificate{}, "", err
	}
	now := time.Now().UTC()
	cn := strings.TrimSpace(nodeName)
	if cn == "" {
		cn = "ark-disk-probe"
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{cn, "localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	sum := sha256.Sum256(der)
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
		Leaf:        leaf,
	}, hex.EncodeToString(sum[:]), nil
}

type Reporter struct {
	client     arkv1connect.NodeDiskProbeServiceClient
	nodeName   string
	tokenFile  string
	certSHA256 string
	probePort  int
	lastDigest string
}

func NewReporter(controlPlaneURL string, caPEM []byte, nodeName, tokenFile, certSHA256 string, probePort int) (*Reporter, error) {
	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("invalid cluster CA PEM")
	}
	httpClient := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS12,
				RootCAs:    caPool,
			},
		},
	}
	client := arkv1connect.NewNodeDiskProbeServiceClient(httpClient, strings.TrimRight(controlPlaneURL, "/"))
	return &Reporter{
		client:     client,
		nodeName:   nodeName,
		tokenFile:  tokenFile,
		certSHA256: certSHA256,
		probePort:  probePort,
	}, nil
}

func (r *Reporter) PushOnce(ctx context.Context, scanner DiskScanner) (bool, error) {
	disks, gen, obsAt, err := scanner.Scan(ctx)
	if err != nil {
		return false, err
	}
	tokBytes, err := os.ReadFile(r.tokenFile)
	if err != nil {
		return false, fmt.Errorf("read probe token: %w", err)
	}
	token := strings.TrimSpace(string(tokBytes))
	if token == "" {
		return false, errors.New("probe token file is empty")
	}
	req := connect.NewRequest(&arkv1.ReportNodeDisksRequest{
		NodeName:         r.nodeName,
		ReportGeneration: gen,
		ObservedAt:       timestamppb.New(obsAt),
		Disks:            disks,
	})
	req.Header().Set("Authorization", "Bearer "+token)
	req.Header().Set(HeaderProbeCertSHA256, r.certSHA256)
	req.Header().Set(HeaderProbePort, strconv.Itoa(r.probePort))

	resp, err := r.client.ReportNodeDisks(ctx, req)
	if err != nil {
		return false, err
	}
	r.lastDigest = diskInventorySignature(disks)
	return resp.Msg.Accepted, nil
}

func (r *Reporter) RunLoop(ctx context.Context, scanner DiskScanner, interval time.Duration, onWarn func(error)) error {
	if interval <= 0 {
		interval = 15 * time.Second
	}
	if _, err := r.PushOnce(ctx, scanner); err != nil && onWarn != nil {
		onWarn(err)
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			if _, err := r.PushOnce(ctx, scanner); err != nil && onWarn != nil {
				onWarn(err)
			}
		}
	}
}

func diskInventorySignature(disks []*arkv1.NodeDisk) string {
	var b strings.Builder
	for _, d := range disks {
		b.WriteString(d.DevPath)
		b.WriteByte('|')
		b.WriteString(d.StableId)
		b.WriteByte('|')
		b.WriteString(d.Wwn)
		b.WriteByte('|')
		b.WriteString(d.Serial)
		b.WriteByte('|')
		b.WriteString(strconv.FormatUint(d.SizeBytes, 10))
		b.WriteByte('|')
		b.WriteString(d.Classification.String())
		b.WriteByte('|')
		b.WriteString(d.Mountpoint)
		b.WriteByte('\n')
	}
	return b.String()
}

func SameDiskInventory(a, b []*arkv1.NodeDisk) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !reflect.DeepEqual(a[i].DevPath, b[i].DevPath) ||
			a[i].StableId != b[i].StableId ||
			a[i].Wwn != b[i].Wwn ||
			a[i].Serial != b[i].Serial ||
			a[i].SizeBytes != b[i].SizeBytes ||
			a[i].Classification != b[i].Classification {
			return false
		}
	}
	return true
}
