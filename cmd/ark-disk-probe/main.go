package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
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

func main() {
	nodeName := flag.String("node-name", strings.TrimSpace(os.Getenv("ARK_NODE_NAME")), "Kubernetes node name")
	controlPlaneURL := flag.String("control-plane-url", "https://ark-control-plane.ark-system.svc.cluster.local:8443", "control-plane base URL")
	tokenFile := flag.String("token-file", "/var/run/secrets/ark-disk-probe/token", "projected ServiceAccount token path")
	caFile := flag.String("ca-file", "/etc/ark/ca/ca.crt", "cluster CA PEM path")
	listenAddr := flag.String("listen-addr", ":8444", "probe HTTPS listen address")
	hostRoot := flag.String("host-root", "/host", "read-only host root mount prefix")
	interval := flag.Duration("interval", 15*time.Second, "disk report push interval")
	flag.Parse()

	if strings.TrimSpace(*nodeName) == "" {
		log.Fatal("ark-disk-probe: --node-name or ARK_NODE_NAME is required")
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	caPEM, err := diskprobe.WaitForCAPEM(ctx, *caFile, time.Second)
	if err != nil {
		log.Fatalf("ark-disk-probe: wait ca-file %s: %v", *caFile, err)
	}

	scanner := &diskprobe.HostScanner{
		HostRoot: *hostRoot,
		NodeName: strings.TrimSpace(*nodeName),
	}
	srv, err := diskprobe.NewProbeServer(scanner, strings.TrimSpace(*nodeName), caPEM, diskprobe.DefaultAllowedControlPlaneDNS)
	if err != nil {
		log.Fatalf("ark-disk-probe: init server: %v", err)
	}

	ln, err := net.Listen("tcp", *listenAddr)
	if err != nil {
		log.Fatalf("ark-disk-probe: listen %s: %v", *listenAddr, err)
	}
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	portNum, _ := strconv.Atoi(portStr)
	if portNum <= 0 {
		portNum = 8444
	}

	reporter, err := diskprobe.NewReporter(*controlPlaneURL, caPEM, strings.TrimSpace(*nodeName), *tokenFile, srv.CertSHA256(), portNum)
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
		_ = reporter.RunLoop(ctx, scanner, *interval, func(wErr error) {
			log.Printf("ark-disk-probe report warning: %v", wErr)
		})
	}()

	<-ctx.Done()
	shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutCtx)
}
