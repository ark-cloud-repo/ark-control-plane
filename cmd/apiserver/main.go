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
	"strings"
	"syscall"
	"time"

	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	"github.com/ark-cloud-os/ark-control-plane/pkg/consoleproxy"
	"github.com/ark-cloud-os/ark-control-plane/pkg/gitengine"
	"github.com/ark-cloud-os/ark-control-plane/pkg/k8s"
	"github.com/ark-cloud-os/ark-control-plane/pkg/plugins"
	"github.com/ark-cloud-os/ark-control-plane/pkg/server"
	"github.com/ark-cloud-os/ark-control-plane/pkg/upgrade"
	"github.com/ark-cloud-os/ark-control-plane/pkg/validator"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

func main() {
	mode := flag.String("mode", "standalone", "runtime mode: standalone or kubernetes")
	addr := flag.String("addr", ":8080", "listen address")
	dataDir := flag.String("data-dir", "./.ark-data", "data directory for state.git and runtime files")
	singleNode := flag.Bool("single-node", true, "run in single-node cluster mode")
	kubeconfig := flag.String("kubeconfig", "", "path to kubeconfig file")
	namespace := flag.String("namespace", "ark-system", "kubernetes namespace")
	leaseName := flag.String("lease-name", "ark-gitengine-lock", "kubernetes lease name")
	corsOrigins := flag.String("cors-origins", "", "comma-separated CORS origins")
	fluxWebhookURL := flag.String("flux-webhook-url", "", "Flux webhook receiver URL")
	fluxWebhookSecret := flag.String("flux-webhook-secret", "", "Flux webhook HMAC-SHA256 secret")
	mirrorRemoteURL := flag.String("mirror-remote-url", "", "remote git URL for mirroring state.git")
	pluginsDir := flag.String("plugins-dir", "", "directory containing */plugin.yaml manifests")
	gitAuthToken := flag.String("git-auth-token", "", "bearer token for /internal/git/state.git")
	flag.Parse()

	if *mode != "standalone" && *mode != "kubernetes" {
		log.Fatalf("unsupported --mode %q: must be standalone or kubernetes", *mode)
	}

	if err := os.MkdirAll(*dataDir, 0o755); err != nil {
		log.Fatalf("mkdir data-dir: %v", err)
	}

	rootCtx, rootCancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer rootCancel()

	var (
		lease     gitengine.Lease = gitengine.NewMutexLease()
		dryRunner validator.DryRunner = validator.StandaloneDryRunner{}
		dialer    consoleproxy.K8sStreamDialer
		k8sCfg    *rest.Config
		dynClient dynamic.Interface
	)

	if *mode == "kubernetes" {
		var err error
		k8sCfg, err = k8s.LoadConfig(*kubeconfig)
		if err != nil {
			log.Fatalf("load kubernetes config: %v", err)
		}
		kubeClient, err := kubernetes.NewForConfig(k8sCfg)
		if err != nil {
			log.Fatalf("create kubernetes client: %v", err)
		}
		dynClient, err = dynamic.NewForConfig(k8sCfg)
		if err != nil {
			log.Fatalf("create dynamic client: %v", err)
		}
		hostname, _ := os.Hostname()
		lease = k8s.NewK8sLease(kubeClient, *namespace, *leaseName, hostname, 15*time.Second)
		dryRunner = k8s.NewServerSideDryRunner(k8sCfg)
		dialer = k8s.NewSubresourceDialer(k8sCfg)
	}

	gitDir := filepath.Join(*dataDir, "state.git")
	engine, err := gitengine.OpenBare(gitDir, lease)
	if err != nil {
		log.Fatalf("open state.git: %v", err)
	}
	if *mirrorRemoteURL != "" {
		mirror := k8s.NewGitMirrorRunner(gitDir, *mirrorRemoteURL, *gitAuthToken)
		engine.SetMirrorFunc(mirror.Mirror)
	}

	store := cache.NewStore(*singleNode)
	if *mode == "standalone" {
		seedCtx, cancel := context.WithTimeout(rootCtx, 15*time.Second)
		if err := store.Seed(seedCtx, engine); err != nil {
			cancel()
			log.Fatalf("seed store: %v", err)
		}
		cancel()
	} else {
		if headRev, err := engine.HeadRevision(); err == nil && headRev != "" {
			if acts, err := engine.ListActivities("", "", arkv1.ActionType_ACTION_TYPE_UNSPECIFIED, 100); err == nil {
				for i := len(acts) - 1; i >= 0; i-- {
					store.RecordActivity(acts[i])
				}
			}
		}
		syncer := k8s.NewClusterSyncer(dynClient, store, metav1.NamespaceAll)
		syncCtx, syncCancel := context.WithTimeout(rootCtx, 30*time.Second)
		if err := syncer.Start(syncCtx); err != nil {
			syncCancel()
			log.Fatalf("start cluster syncer: %v", err)
		}
		syncCancel()
	}

	if *pluginsDir != "" {
		count, err := plugins.ScanAndRegister(*pluginsDir, store)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			log.Fatalf("scan plugins: %v", err)
		}
		if err == nil {
			log.Printf("registered %d plugin(s) from %s", count, *pluginsDir)
		}
	}

	origins := splitCSV(*corsOrigins)
	val := validator.NewValidator(store, dryRunner)
	upg := upgrade.NewManager(store, engine, nil)
	proxy := consoleproxy.NewProxyWithOrigins(nil, store, dialer, origins)

	opts := server.ServerOptions{
		AllowedOrigins: origins,
		GitAuthToken:   *gitAuthToken,
	}
	if *fluxWebhookURL != "" {
		notifier := k8s.NewFluxNotifier(*fluxWebhookURL, *fluxWebhookSecret)
		opts.PostCommitHook = func(_ context.Context, revID, tenantID string, paths []string) {
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				if err := notifier.Notify(ctx, revID, tenantID, paths); err != nil {
					log.Printf("flux webhook notify failed: %v", err)
				}
			}()
		}
	}

	srv := server.NewServerWithOptions(store, engine, val, upg, proxy, opts)
	httpServer := &http.Server{
		Addr:    *addr,
		Handler: srv.Handler(),
	}

	go func() {
		log.Printf("ark-control-plane listening on %s (mode=%s, single-node=%v, state=%s)", *addr, *mode, store.SingleNodeCluster(), gitDir)
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("listen: %v", err)
		}
	}()

	<-rootCtx.Done()
	shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutCancel()
	_ = httpServer.Shutdown(shutCtx)
}

func splitCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if s := strings.TrimSpace(p); s != "" {
			out = append(out, s)
		}
	}
	return out
}
