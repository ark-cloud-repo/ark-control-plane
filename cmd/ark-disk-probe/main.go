package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/ark-cloud-os/ark-control-plane/pkg/diskprobe"
)

type probeConfig struct {
	nodeName        string
	controlPlaneURL string
	tokenFile       string
	caFile          string
	listenAddr      string
	hostRoot        string
	mountinfoPath   string
	interval        time.Duration
}

func parseProbeConfig(args []string, envNodeName string) (probeConfig, error) {
	fs := flag.NewFlagSet("ark-disk-probe", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	nodeName := fs.String("node-name", strings.TrimSpace(envNodeName), "Kubernetes node name")
	controlPlaneURL := fs.String("control-plane-url", "https://ark-control-plane.ark-system.svc.cluster.local:8443", "control-plane base URL")
	tokenFile := fs.String("token-file", "/var/run/secrets/ark-disk-probe/token", "projected ServiceAccount token path")
	caFile := fs.String("ca-file", "/etc/ark/ca/ca.crt", "cluster CA PEM path")
	listenAddr := fs.String("listen-addr", ":8444", "probe HTTPS listen address")
	hostRoot := fs.String("host-root", "/host", "read-only host root mount prefix")
	mountinfoPath := fs.String("mountinfo-path", "/proc/self/mountinfo", "read-only host mountinfo file path")
	interval := fs.Duration("interval", 15*time.Second, "disk report push interval")
	if err := fs.Parse(args); err != nil {
		return probeConfig{}, err
	}
	if fs.NArg() > 0 {
		return probeConfig{}, fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}
	cfg := probeConfig{
		nodeName:        strings.TrimSpace(*nodeName),
		controlPlaneURL: strings.TrimSpace(*controlPlaneURL),
		tokenFile:       strings.TrimSpace(*tokenFile),
		caFile:          strings.TrimSpace(*caFile),
		listenAddr:      strings.TrimSpace(*listenAddr),
		hostRoot:        strings.TrimSpace(*hostRoot),
		mountinfoPath:   strings.TrimSpace(*mountinfoPath),
		interval:        *interval,
	}
	if cfg.nodeName == "" {
		return probeConfig{}, errors.New("--node-name or ARK_NODE_NAME is required")
	}
	if cfg.controlPlaneURL == "" || cfg.tokenFile == "" || cfg.caFile == "" ||
		cfg.listenAddr == "" || cfg.hostRoot == "" || cfg.mountinfoPath == "" {
		return probeConfig{}, errors.New("probe configuration path and address flags must be non-empty")
	}
	if cfg.interval <= 0 {
		return probeConfig{}, errors.New("--interval must be positive")
	}
	return cfg, nil
}

func buildHostScanner(cfg probeConfig) *diskprobe.HostScanner {
	return &diskprobe.HostScanner{
		HostRoot:      strings.TrimSpace(cfg.hostRoot),
		MountinfoPath: strings.TrimSpace(cfg.mountinfoPath),
		NodeName:      strings.TrimSpace(cfg.nodeName),
	}
}

func main() {
	cfg, err := parseProbeConfig(os.Args[1:], os.Getenv("ARK_NODE_NAME"))
	if err != nil {
		log.Fatalf("ark-disk-probe: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	caPEM, err := diskprobe.WaitForCAPEM(ctx, cfg.caFile, time.Second)
	if err != nil {
		log.Fatalf("ark-disk-probe: wait ca-file %s: %v", cfg.caFile, err)
	}

	scanner := buildHostScanner(cfg)
	srv, err := diskprobe.NewProbeServer(scanner, cfg.nodeName, caPEM, diskprobe.DefaultAllowedControlPlaneDNS)
	if err != nil {
		log.Fatalf("ark-disk-probe: init server: %v", err)
	}

	ln, err := net.Listen("tcp", cfg.listenAddr)
	if err != nil {
		log.Fatalf("ark-disk-probe: listen %s: %v", cfg.listenAddr, err)
	}
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	portNum, _ := strconv.Atoi(portStr)
	if portNum <= 0 {
		portNum = 8444
	}

	reporter, err := diskprobe.NewReporter(cfg.controlPlaneURL, caPEM, cfg.nodeName, cfg.tokenFile, srv.CertSHA256(), portNum)
	if err != nil {
		log.Fatalf("ark-disk-probe: init reporter: %v", err)
	}

	httpSrv := &http.Server{
		Handler:           srv.Handler(),
		TLSConfig:         srv.TLSConfig(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		tlsLn := tls.NewListener(ln, srv.TLSConfig())
		if sErr := httpSrv.Serve(tlsLn); sErr != nil && !errors.Is(sErr, http.ErrServerClosed) {
			log.Printf("ark-disk-probe serve error: %v", sErr)
			stop()
		}
	}()

	go func() {
		_ = reporter.RunLoop(ctx, scanner, cfg.interval, func(wErr error) {
			log.Printf("ark-disk-probe report warning: %v", wErr)
		})
	}()

	<-ctx.Done()
	shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutCtx)
}
