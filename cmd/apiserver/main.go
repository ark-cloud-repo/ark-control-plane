package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	"github.com/ark-cloud-os/ark-control-plane/pkg/consoleproxy"
	"github.com/ark-cloud-os/ark-control-plane/pkg/gitengine"
	"github.com/ark-cloud-os/ark-control-plane/pkg/server"
	"github.com/ark-cloud-os/ark-control-plane/pkg/upgrade"
	"github.com/ark-cloud-os/ark-control-plane/pkg/validator"
)

func main() {
	addr := flag.String("addr", ":8080", "listen address")
	dataDir := flag.String("data-dir", "./.ark-data", "data directory for state.git and runtime files")
	singleNode := flag.Bool("single-node", true, "run in single-node cluster mode")
	flag.Parse()

	if err := os.MkdirAll(*dataDir, 0o755); err != nil {
		log.Fatalf("mkdir data-dir: %v", err)
	}

	gitDir := filepath.Join(*dataDir, "state.git")
	engine, err := gitengine.OpenBare(gitDir, gitengine.NewMutexLease())
	if err != nil {
		log.Fatalf("open state.git: %v", err)
	}

	store := cache.NewStore(*singleNode)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	if err := store.Seed(ctx, engine); err != nil {
		cancel()
		log.Fatalf("seed store: %v", err)
	}
	cancel()

	val := validator.NewValidator(store, validator.StandaloneDryRunner{})
	upg := upgrade.NewManager(store, engine, nil)
	proxy := consoleproxy.NewProxy(nil, store, nil)
	srv := server.NewServer(store, engine, val, upg, proxy)

	httpServer := &http.Server{
		Addr:    *addr,
		Handler: srv.Handler(),
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	go func() {
		log.Printf("ark-control-plane listening on %s (single-node=%v, state=%s)", *addr, *singleNode, gitDir)
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("listen: %v", err)
		}
	}()

	<-sigCh
	shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutCancel()
	_ = httpServer.Shutdown(shutCtx)
}
