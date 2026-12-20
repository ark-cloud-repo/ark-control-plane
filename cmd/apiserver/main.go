package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/ark-cloud-os/ark-control-plane/pkg/adapters"
	"github.com/ark-cloud-os/ark-control-plane/pkg/auth"
	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	"github.com/ark-cloud-os/ark-control-plane/pkg/clusterjoin"
	"github.com/ark-cloud-os/ark-control-plane/pkg/consoleproxy"
	"github.com/ark-cloud-os/ark-control-plane/pkg/gitengine"
	"github.com/ark-cloud-os/ark-control-plane/pkg/images"
	"github.com/ark-cloud-os/ark-control-plane/pkg/jevbridge"
	"github.com/ark-cloud-os/ark-control-plane/pkg/k8s"
	"github.com/ark-cloud-os/ark-control-plane/pkg/migration"
	"github.com/ark-cloud-os/ark-control-plane/pkg/nettrace"
	"github.com/ark-cloud-os/ark-control-plane/pkg/plugins"
	"github.com/ark-cloud-os/ark-control-plane/pkg/plugins/dnsbridge"
	"github.com/ark-cloud-os/ark-control-plane/pkg/plugins/faasbridge"
	"github.com/ark-cloud-os/ark-control-plane/pkg/server"
	"github.com/ark-cloud-os/ark-control-plane/pkg/storageadmin"
	"github.com/ark-cloud-os/ark-control-plane/pkg/tlsutil"
	"github.com/ark-cloud-os/ark-control-plane/pkg/upgrade"
	"github.com/ark-cloud-os/ark-control-plane/pkg/validator"
	"github.com/ark-cloud-os/ark-control-plane/pkg/watchdog"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

type persistedSecrets struct {
	GitAuthToken      string `json:"git_auth_token,omitempty"`
	ConsoleSecretB64  string `json:"console_secret_b64,omitempty"`
	AdminPasswordHash string `json:"admin_password_hash,omitempty"`
}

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
	fluxWebhookBaseURL := flag.String("flux-webhook-base-url", k8s.DefaultFluxWebhookBaseURL, "Flux webhook receiver service base URL")
	fluxReceiverName := flag.String("flux-receiver-name", k8s.DefaultFluxReceiverName, "Flux notification Receiver name")
	fluxWebhookSecret := flag.String("flux-webhook-secret", "", "Flux webhook HMAC-SHA256 secret")
	mirrorRemoteURL := flag.String("mirror-remote-url", "", "remote git URL for mirroring state.git")
	pluginsDir := flag.String("plugins-dir", "", "directory containing */plugin.yaml manifests")
	gitAuthToken := flag.String("git-auth-token", "", "bearer token for /internal/git/state.git")

	seedDemo := flag.Bool("seed-demo", true, "seed demo resources (default: true in standalone, false in kubernetes)")
	tlsEnabled := flag.Bool("tls-enabled", false, "enable TLS (default: false in standalone, true in kubernetes)")
	tlsCert := flag.String("tls-cert", "", "path to TLS certificate PEM file")
	tlsKey := flag.String("tls-key", "", "path to TLS private key PEM file")
	tlsSANS := flag.String("tls-sans", "", "comma-separated extra TLS SANs")
	requireAuth := flag.Bool("require-auth", false, "require JWT authentication (default: false in standalone, true in kubernetes)")
	adminUser := flag.String("admin-user", "admin", "administrator username")
	adminPasswordHash := flag.String("admin-password-hash", "", "PBKDF2-SHA256 password hash for administrator")
	jwtSecret := flag.String("jwt-secret", "", "HMAC-SHA256 JWT signing secret")
	clusterEndpoint := flag.String("cluster-endpoint", "", "Kubernetes/Talos API endpoint for node join")
	publicJoinURL := flag.String("public-join-url", "", "public URL of ark-control-plane for node join")
	clusterSecretsFile := flag.String("cluster-secrets-file", "", "path to persisted cluster secrets file")
	jevMCPURL := flag.String("jev-mcp-url", "", "URL of ai-jev-mcp JSON-RPC server")
	jevMCPToken := flag.String("jev-mcp-token", "", "bearer token for ai-jev-mcp")
	fluxNamespace := flag.String("flux-namespace", k8s.DefaultFluxNamespace, "namespace of Flux Kustomization observed for tenant batches")
	fluxKustomizationName := flag.String("flux-kustomization-name", "ark-tenants", "name of Flux Kustomization observed for tenant batches")
	fluxSourceName := flag.String("flux-source-name", "ark-state-git", "name of Flux GitRepository source for tenant batches")
	tlsMigrateLegacy := flag.Bool("tls-migrate-legacy", false, "migrate legacy PVC TLS files into dedicated CA PVC and exit")
	tlsLegacyDir := flag.String("tls-legacy-dir", "/var/lib/ark/tls", "legacy PVC directory for one-time TLS migration")
	tlsPVCDir := flag.String("tls-pvc-dir", "/var/lib/ark-tls-ca/tls", "persistent PVC directory for TLS state")
	tlsTargetUID := flag.Int("tls-target-uid", 65532, "target UID for migrated TLS files")
	tlsTargetGID := flag.Int("tls-target-gid", 65532, "target GID for migrated TLS files")
	tlsSyncOnly := flag.Bool("tls-sync-only", false, "run TLS and Flux CA sync and exit")
	tlsSecretDir := flag.String("tls-secret-dir", "/etc/ark/tls-secret", "source directory for pre-seeded TLS secret")
	tlsOutDir := flag.String("tls-out-dir", "/etc/ark/tls-vol/serving", "output directory for effective serving TLS files")
	tlsNodeIP := flag.String("tls-node-ip", "", "node IP SAN for generated leaf certificate")
	tlsRenewBeforeSecs := flag.Int64("tls-renew-before-secs", 2592000, "renew certificate window in seconds")
	fluxGitSecretName := flag.String("flux-git-secret-name", "ark-git-internal-token", "Flux Git repository secret name for CA sync")
	probeCAConfigMap := flag.String("probe-ca-configmap", "ark-probe-ca", "ConfigMap name for ark-disk-probe cluster CA sync")
	talosConfig := flag.String("talos-config", "", "path to in-cluster Talos client config (talosconfig)")
	imageImportAllowPrivateLAN := flag.Bool("image-import-allow-private-lan", false, "allow private LAN CIDRs for image URL imports")
	imageImportAllowHTTP := flag.Bool("image-import-allow-http", false, "allow plaintext HTTP URLs for image imports")
	imageImportAllowedCIDRs := flag.String("image-import-allowed-cidrs", "", "comma-separated CIDR allowlist for image URL imports")
	cdiUploadProxyURL := flag.String("cdi-uploadproxy-url", images.DefaultCDIUploadProxyURL, "CDI uploadproxy URL")
	flag.Parse()

	if *mode != "standalone" && *mode != "kubernetes" {
		log.Fatalf("unsupported --mode %q: must be standalone or kubernetes", *mode)
	}

	explicit := make(map[string]bool)
	flag.Visit(func(f *flag.Flag) {
		explicit[f.Name] = true
	})
	if !explicit["seed-demo"] {
		*seedDemo = (*mode == "standalone")
	}
	if !explicit["tls-enabled"] {
		*tlsEnabled = (*mode == "kubernetes")
	}
	if !explicit["require-auth"] {
		*requireAuth = (*mode == "kubernetes")
	}

	applyEnvFallbackIfUnset(explicit, "admin-user", adminUser, "ARK_ADMIN_USERNAME")
	applyEnvFallback(gitAuthToken, "ARK_GIT_AUTH_TOKEN")
	applyEnvFallback(gitAuthToken, "ARK_GIT_TOKEN")
	applyEnvFallback(fluxWebhookSecret, "ARK_FLUX_WEBHOOK_SECRET")
	applyEnvFallback(fluxWebhookSecret, "ARK_WEBHOOK_TOKEN")
	applyEnvFallbackIfUnset(explicit, "flux-webhook-base-url", fluxWebhookBaseURL, "ARK_FLUX_WEBHOOK_BASE_URL")
	applyEnvFallbackIfUnset(explicit, "flux-receiver-name", fluxReceiverName, "ARK_FLUX_RECEIVER_NAME")
	applyEnvFallback(tlsSANS, "ARK_TLS_SANS")
	applyEnvFallback(adminPasswordHash, "ARK_ADMIN_PASSWORD_HASH")
	applyEnvFallback(jwtSecret, "ARK_JWT_SECRET")
	applyEnvFallback(clusterEndpoint, "ARK_CLUSTER_ENDPOINT")
	applyEnvFallback(publicJoinURL, "ARK_PUBLIC_JOIN_URL")
	applyEnvFallback(jevMCPURL, "ARK_JEV_MCP_URL")
	applyEnvFallback(jevMCPToken, "ARK_JEV_MCP_TOKEN")
	applyEnvFallbackIfUnset(explicit, "flux-namespace", fluxNamespace, "ARK_FLUX_NAMESPACE")
	applyEnvFallbackIfUnset(explicit, "flux-kustomization-name", fluxKustomizationName, "ARK_FLUX_KUSTOMIZATION_NAME")
	applyEnvFallbackIfUnset(explicit, "flux-source-name", fluxSourceName, "ARK_FLUX_SOURCE_NAME")
	applyEnvFallbackIfUnset(explicit, "flux-git-secret-name", fluxGitSecretName, "ARK_FLUX_GIT_SECRET_NAME")
	applyEnvFallbackIfUnset(explicit, "probe-ca-configmap", probeCAConfigMap, "ARK_PROBE_CA_CONFIGMAP")
	applyEnvFallback(talosConfig, "ARK_TALOS_CONFIG")
	applyEnvFallback(talosConfig, "TALOSCONFIG")
	applyEnvFallbackIfUnset(explicit, "tls-legacy-dir", tlsLegacyDir, "ARK_LEGACY_TLS_DIR")
	applyEnvFallbackIfUnset(explicit, "tls-secret-dir", tlsSecretDir, "ARK_TLS_SECRET_DIR")
	applyEnvFallbackIfUnset(explicit, "tls-pvc-dir", tlsPVCDir, "ARK_PVC_TLS_DIR")
	applyEnvFallbackIfUnset(explicit, "tls-out-dir", tlsOutDir, "ARK_OUT_TLS_DIR")
	applyEnvFallbackIfUnset(explicit, "tls-node-ip", tlsNodeIP, "ARK_NODE_IP")
	if v := strings.TrimSpace(os.Getenv("ARK_TLS_RENEW_BEFORE_SECS")); v != "" && !explicit["tls-renew-before-secs"] {
		if parsed, pErr := strconv.ParseInt(v, 10, 64); pErr == nil && parsed > 0 {
			*tlsRenewBeforeSecs = parsed
		}
	}

	if *tlsMigrateLegacy {
		if migErr := tlsutil.MigrateLegacyTLS(tlsutil.LegacyMigrateConfig{
			LegacyDir: *tlsLegacyDir,
			PVCDir:    *tlsPVCDir,
			TargetUID: *tlsTargetUID,
			TargetGID: *tlsTargetGID,
		}); migErr != nil {
			log.Fatalf("tls-migrate-legacy: %v", migErr)
		}
		log.Printf("tls-migrate-legacy completed (legacy=%s, pvc=%s)", *tlsLegacyDir, *tlsPVCDir)
		return
	}

	if *tlsSyncOnly {
		var syncKube kubernetes.Interface
		if *mode == "kubernetes" {
			cfg, cfgErr := k8s.LoadConfig(*kubeconfig)
			if cfgErr != nil {
				log.Fatalf("load kubernetes config for tls-sync: %v", cfgErr)
			}
			var kErr error
			syncKube, kErr = kubernetes.NewForConfig(cfg)
			if kErr != nil {
				log.Fatalf("create kubernetes client for tls-sync: %v", kErr)
			}
		}
		syncCtx, syncCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer syncCancel()
		if syncErr := tlsutil.SyncTLSAndFluxCA(syncCtx, tlsutil.SyncConfig{
			SecretDir:            *tlsSecretDir,
			PVCDir:               *tlsPVCDir,
			OutDir:               *tlsOutDir,
			NodeIP:               *tlsNodeIP,
			RenewBefore:          time.Duration(*tlsRenewBeforeSecs) * time.Second,
			FluxNamespace:        *fluxNamespace,
			FluxSecretName:       *fluxGitSecretName,
			ProbeCANamespace:     *namespace,
			ProbeCAConfigMapName: *probeCAConfigMap,
			KubeClient:           syncKube,
		}); syncErr != nil {
			log.Fatalf("tls-sync: %v", syncErr)
		}
		log.Printf("tls-sync completed (pvc=%s, out=%s)", *tlsPVCDir, *tlsOutDir)
		return
	}

	if err := os.MkdirAll(*dataDir, 0o755); err != nil {
		log.Fatalf("mkdir data-dir: %v", err)
	}

	secretsPath := strings.TrimSpace(*clusterSecretsFile)
	if secretsPath == "" {
		secretsPath = filepath.Join(*dataDir, "cluster-secrets.json")
	}
	secrets, secretsChanged, err := loadOrInitSecrets(secretsPath, *mode, *requireAuth, *gitAuthToken, *adminPasswordHash, *dataDir)
	if err != nil {
		log.Fatalf("initialize cluster secrets: %v", err)
	}
	if secretsChanged {
		if err := saveSecrets(secretsPath, secrets); err != nil {
			log.Fatalf("persist cluster secrets: %v", err)
		}
	}
	if *gitAuthToken == "" && secrets.GitAuthToken != "" {
		*gitAuthToken = secrets.GitAuthToken
	}
	if *adminPasswordHash == "" && secrets.AdminPasswordHash != "" {
		*adminPasswordHash = secrets.AdminPasswordHash
	}
	consoleSecret, _ := base64.RawStdEncoding.DecodeString(secrets.ConsoleSecretB64)

	rootCtx, rootCancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer rootCancel()

	var (
		lease      gitengine.Lease     = gitengine.NewMutexLease()
		dryRunner  validator.DryRunner = validator.StandaloneDryRunner{}
		dialer     consoleproxy.K8sStreamDialer
		k8sCfg     *rest.Config
		kubeClient kubernetes.Interface
		dynClient  dynamic.Interface
	)

	if *mode == "kubernetes" {
		k8sCfg, err = k8s.LoadConfig(*kubeconfig)
		if err != nil {
			log.Fatalf("load kubernetes config: %v", err)
		}
		kubeClient, err = kubernetes.NewForConfig(k8sCfg)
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
	if *seedDemo {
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
		} else {
			initCtx, cancel := context.WithTimeout(rootCtx, 15*time.Second)
			_, _, initErr := engine.CommitBundle(
				initCtx,
				"system@ark",
				"127.0.0.1",
				"ark-system",
				"Initialize blank cluster repository",
				arkv1.ActivityStatus_ACTIVITY_STATUS_APPLIED,
				"",
				nil,
				nil,
				[]gitengine.BundleOp{
					{Path: "tenants/.gitkeep", Content: []byte("")},
					{
						Path:    "core/system-release.yaml",
						Content: []byte("apiVersion: ark.cloudos.io/v1\nkind: SystemRelease\nmetadata:\n  name: ark-cluster-release\n  namespace: ark-system\nspec:\n  version: v0.3.1\n"),
					},
				},
			)
			cancel()
			if initErr != nil {
				log.Fatalf("initialize blank state.git: %v", initErr)
			}
		}
	}

	val := validator.NewValidator(store, dryRunner)
	bw := watchdog.NewBatchWatchdog(store, engine, val, nil)
	bw.SetFluxTarget(*fluxNamespace, *fluxKustomizationName, "GitRepository", *fluxSourceName, "tenants")
	bw.SetStandaloneAutoSettle(*mode != "kubernetes")
	if recovered, recErr := bw.RecoverPendingBatches(rootCtx); recErr != nil {
		log.Printf("recover pending batches: %v", recErr)
	} else if recovered > 0 {
		log.Printf("recovered %d pending batch reconciliation(s)", recovered)
	}
	if unsettled, uErr := engine.ListUnsettledPendingBatches(); uErr == nil {
		unsettledRevIDs := make(map[string]bool, len(unsettled))
		for _, entry := range unsettled {
			var rec watchdog.PendingBatchRecord
			if len(entry.Payload) > 0 && json.Unmarshal(entry.Payload, &rec) == nil && strings.TrimSpace(rec.CommitRevID) != "" {
				unsettledRevIDs[strings.TrimSpace(rec.CommitRevID)] = true
			}
		}
		store.ReconcileSettledActivityStatuses(unsettledRevIDs)
	}

	var syncer *k8s.ClusterSyncer
	var nodesSyncedFn func() bool
	if *mode == "kubernetes" {
		syncer = k8s.NewClusterSyncerWithFluxNamespace(dynClient, kubeClient.Discovery(), store, metav1.NamespaceAll, *fluxNamespace)
		nodesSyncedFn = syncer.HasNodesSynced
	}

	ssrfPolicy, cidrErr := buildProductionImageSSRFPolicy(*imageImportAllowPrivateLAN, *imageImportAllowHTTP, *imageImportAllowedCIDRs, *mode == "kubernetes", nodesSyncedFn, store)
	if cidrErr != nil {
		log.Fatalf("invalid --image-import-allowed-cidrs: %v", cidrErr)
	}
	var imgBackend images.Backend
	var ciStore images.CloudInitSecretStore
	if *mode == "kubernetes" {
		imgBackend = images.NewK8sBackend(kubeClient, dynClient, *cdiUploadProxyURL)
		ciStore = images.NewK8sCloudInitSecretStore(kubeClient)
	} else {
		imgBackend = images.NewMemoryBackend()
		ciStore = images.NewMemoryCloudInitSecretStore()
	}
	var storageMgr *storageadmin.Manager
	imgReg := images.NewRegistry(images.RegistryOptions{
		Backend:         imgBackend,
		StartRecovering: *mode == "kubernetes",
		SSRFPolicy:      ssrfPolicy,
		PoolExists: func(name string) bool {
			if storageMgr != nil {
				_, err := storageMgr.ResolveExplicitStoragePool(name)
				return err == nil
			}
			_, ok := store.GetStoragePool(name)
			return ok
		},
		DefaultPool: func() string {
			if storageMgr != nil {
				if def := storageMgr.GitDefaultPool(); def != "" {
					return def
				}
			}
			pools := store.ListStoragePools()
			for _, p := range pools {
				if p != nil && p.DefaultPool {
					return p.Name
				}
			}
			if len(pools) > 0 && pools[0] != nil {
				return pools[0].Name
			}
			return ""
		},
	})
	ciMgr := images.NewCloudInitManager(ciStore)
	ciMgr.SetLiveSynced(*mode != "kubernetes")
	val.SetImageLookup(imgReg.GetImage)
	val.SetCloudInitSecretValidator(ciMgr.VerifyExistingSecret)
	engine.SetTreeObserver(func(_ string, files map[string][]byte) {
		imgReg.SyncGitReferences(files)
	})

	tryCompleteImageRecovery := func() {
		if *mode != "kubernetes" || syncer == nil {
			return
		}
		if !syncer.HasImageAndWorkloadInformersSynced() {
			return
		}
		syncer.ReconcileObservedCatalogImages()
		if err := imgReg.SyncGitReferencesFromEngine(engine); err != nil {
			log.Printf("sync git image references: %v", err)
			return
		}
		imgReg.SetLiveSynced(true)
		ciMgr.SetLiveSynced(true)
		if imgReg.IsRecovering() {
			imgReg.CompleteRestartRecovery()
			if imgReg.HasPendingCleanups() {
				go func() {
					sweepCtx, cancel := context.WithTimeout(rootCtx, 30*time.Second)
					defer cancel()
					imgReg.SweepExpiredUploads(sweepCtx)
				}()
			}
		}
	}

	nodeIP := ""
	if *mode == "kubernetes" {
		syncer.SetBatchObserver(bw)
		syncer.SetImageObserver(&clusterImageObserver{reg: imgReg, ciMgr: ciMgr})
		syncer.SetRequiredInformersSyncedCallback(tryCompleteImageRecovery)
		syncCtx, syncCancel := context.WithTimeout(rootCtx, 30*time.Second)
		if err := syncer.StartWithSyncTimeout(rootCtx, syncCtx); err != nil {
			syncCancel()
			log.Fatalf("start cluster syncer: %v", err)
		}
		syncCancel()
		tryCompleteImageRecovery()
		nodeIP = firstControllerIP(store.ListNodes())
	} else {
		if err := imgReg.SyncGitReferencesFromEngine(engine); err != nil {
			log.Printf("sync git image references: %v", err)
		}
	}

	catalogEntries, catErr := plugins.LoadCatalog(store, *pluginsDir)
	if catErr != nil && !errors.Is(catErr, os.ErrNotExist) {
		log.Fatalf("load plugin catalog: %v", catErr)
	}
	if catErr == nil {
		log.Printf("loaded %d official/overlay plugin(s)", len(catalogEntries))
	}

	var tlsCfg *tls.Config
	var caFingerprint string
	var probeClient storageadmin.ProbeLiveClient
	if *tlsEnabled {
		sans := splitCSV(*tlsSANS)
		if nodeIP != "" {
			sans = append(sans, nodeIP)
		}
		if u, parseErr := url.Parse(*publicJoinURL); parseErr == nil && u.Hostname() != "" {
			sans = append(sans, u.Hostname())
		}
		bundle, tlsErr := tlsutil.EnsureOrLoadTLS(filepath.Join(*dataDir, "tls"), *tlsCert, *tlsKey, sans)
		if tlsErr != nil {
			log.Fatalf("initialize tls: %v", tlsErr)
		}
		tlsCfg = tlsutil.ServerTLSConfig(bundle.Certificate)
		caFingerprint = bundle.CAFingerprint
		if caPEM := extractProbeCAPEM(bundle, *tlsCert); len(caPEM) > 0 {
			pc, pcErr := storageadmin.NewHTTPMTLSProbeClient(caPEM, bundle.Certificate)
			if pcErr != nil {
				log.Printf("init probe mTLS client warning: %v", pcErr)
			} else {
				probeClient = pc
			}
		}
		log.Printf("tls enabled (ca_fingerprint=%s)", caFingerprint)
	}

	var tokenMgr *auth.TokenManager
	if *requireAuth || *jwtSecret != "" || *adminPasswordHash != "" || *mode == "kubernetes" {
		tokenMgr, err = auth.EnsureTokenManager(*dataDir, *jwtSecret)
		if err != nil {
			log.Fatalf("initialize jwt token manager: %v", err)
		}
	}

	resolvedEP := strings.TrimSpace(*clusterEndpoint)
	resolvedJoinURL := strings.TrimSpace(*publicJoinURL)
	if nodeIP != "" {
		if resolvedEP == "" {
			resolvedEP = fmt.Sprintf("https://%s:6443", nodeIP)
		}
		if resolvedJoinURL == "" {
			resolvedJoinURL = fmt.Sprintf("https://%s:30443", nodeIP)
		}
	}
	joinMgr := clusterjoin.NewManager(resolvedEP, resolvedJoinURL, caFingerprint)

	origins := splitCSV(*corsOrigins)
	upg := upgrade.NewManager(store, engine, nil)
	proxy := consoleproxy.NewProxyWithOrigins(consoleSecret, store, dialer, origins)
	var packetTracer nettrace.PacketTracer = nettrace.NewStandaloneSimulator(store)
	if kubeClient != nil && k8sCfg != nil {
		packetTracer = nettrace.NewKubeOVNTracer(store, nettrace.NewK8sPodExecutor(kubeClient, k8sCfg))
	}
	jevClient := jevbridge.NewClientWithToken(*jevMCPURL, *jevMCPToken)

	var postCommitHook server.PostCommitHook
	if *fluxWebhookURL != "" || (*mode == "kubernetes" && dynClient != nil) {
		notifier := k8s.NewFluxNotifier(*fluxWebhookURL, *fluxWebhookSecret)
		if *mode == "kubernetes" && dynClient != nil {
			notifier.WithKubernetesClient(dynClient, *fluxNamespace, *fluxWebhookBaseURL, *fluxReceiverName).
				WithFluxTargets(*fluxSourceName, *fluxKustomizationName)
		}
		postCommitHook = func(_ context.Context, revID, tenantID string, paths []string) {
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				if err := notifier.Notify(ctx, revID, tenantID, paths); err != nil {
					log.Printf("flux webhook notify failed: %v", err)
				}
			}()
		}
		wireWatchdogRollbackNotify(bw, postCommitHook)
	}

	storageOpts := configureStorageAdminOptions(
		*mode,
		store,
		engine,
		kubeClient,
		dynClient,
		k8sCfg,
		probeClient,
		*talosConfig,
		postCommitHook,
	)
	storageMgr = storageadmin.NewManager(storageOpts)
	if fc, ok := storageOpts.FenceClient.(*storageadmin.KubeFenceClusterClient); ok {
		fc.WithFluxConvergenceTarget(*fluxNamespace, *fluxSourceName, k8s.DefaultFluxStorageInfraKustomizationName)
	}

	var pluginSecStore plugins.SecretStore = plugins.NewMemorySecretStore()
	var pluginClusterClient plugins.PluginClusterClient
	if *mode == "kubernetes" && kubeClient != nil {
		pluginSecStore = plugins.NewK8sSecretStore(kubeClient)
		pluginClusterClient = plugins.NewKubePluginClusterClient(dynClient, *fluxNamespace, *fluxSourceName, k8s.DefaultFluxPluginsKustomizationName)
	}
	var pluginPostCommit plugins.PostCommitNotifyFunc
	if postCommitHook != nil {
		pluginPostCommit = func(ctx context.Context, revID string, paths []string) {
			postCommitHook(ctx, revID, "system", paths)
		}
	}
	pluginMgr := plugins.NewManager(plugins.ManagerOptions{
		Store:                store,
		Engine:               engine,
		SecretStore:          pluginSecStore,
		ClusterClient:        pluginClusterClient,
		CatalogEntries:       catalogEntries,
		StandaloneAutoSettle: *mode != "kubernetes",
		PostCommit:           pluginPostCommit,
		NodeIPsFunc: func() []string {
			var ips []string
			for _, ip := range store.ListAllNodeInternalIPs() {
				ips = append(ips, ip.String())
			}
			return ips
		},
	})
	dnsBr := dnsbridge.NewBridge(dnsbridge.BridgeOptions{
		Store:     store,
		PluginMgr: pluginMgr,
		Context:   rootCtx,
	})
	faasBr := faasbridge.NewBridge(pluginMgr)
	var migStaging migration.StagingStorage
	if st, ok := imgBackend.(migration.StagingStorage); ok {
		migStaging = st
	}
	migMgr := migration.NewManager(migration.ManagerOptions{
		Store:     store,
		Engine:    engine,
		PluginMgr: pluginMgr,
		Staging:   migStaging,
		PoolResolver: func(name string) (string, error) {
			return storageMgr.ResolveExplicitStoragePool(name)
		},
		PostCommit:        migration.PostCommitNotifyFunc(postCommitHook),
		Context:           rootCtx,
		StatePath:         filepath.Join(*dataDir, "migrations-state.json"),
		WaitForTargetBoot: *mode == "kubernetes",
	})
	jevRouter := jevbridge.NewRouter(jevClient, func(ctx context.Context) (string, string, bool) {
		return pluginMgr.ActivePluginEndpoint(ctx, "ai-jev-mcp", plugins.DefaultAiJevMcpEndpoint, "JEV_MCP_AUTH_TOKEN")
	})
	pluginMgr.SetJevRouteResolver(func() string {
		return jevRouter.ActiveEndpoint(context.Background())
	})

	opts := server.ServerOptions{
		AllowedOrigins:    origins,
		GitAuthToken:      *gitAuthToken,
		PostCommitHook:    postCommitHook,
		JoinManager:       joinMgr,
		TokenManager:      tokenMgr,
		AdminUser:         *adminUser,
		AdminPasswordHash: *adminPasswordHash,
		RequireAuth:       *requireAuth,
		PacketTracer:      packetTracer,
		JevBridge:         jevClient,
		JevCompiler:       jevRouter,
		PluginManager:     pluginMgr,
		DnsBridge:         dnsBr,
		FaasBridge:        faasBr,
		MigrationManager:  migMgr,
		BatchWatchdog:     bw,
		ImageRegistry:     imgReg,
		CloudInitManager:  ciMgr,
		StorageAdmin:      storageMgr,
	}

	srv := server.NewServerWithOptions(store, engine, val, upg, proxy, opts)
	if *mode == "kubernetes" && syncer != nil {
		syncer.SetStorageRuntimeObserver(&clusterStorageObserver{ctx: rootCtx, mgr: storageMgr, srv: srv})
		syncer.SetPluginRuntimeObserver(&clusterPluginObserver{ctx: rootCtx, mgr: pluginMgr})
		syncer.SetFaasRuntimeObserver(faasBr)
		syncer.ReconcileStorageRuntime()
	}
	bootCtx, bootCancel := context.WithTimeout(rootCtx, 15*time.Second)
	if bootCount, bootErr := srv.BootstrapManagedTenantPolicies(bootCtx); bootErr != nil {
		log.Printf("bootstrap managed tenant policies: %v", bootErr)
	} else if bootCount > 0 {
		log.Printf("bootstrapped %d tenant policy manifest(s)", bootCount)
	}
	if seedErr := storageMgr.EnsureStorageInfraSeed(bootCtx); seedErr != nil {
		log.Printf("ensure storage infra seed: %v", seedErr)
	}
	if seedErr := pluginMgr.EnsurePluginsGitSeed(bootCtx); seedErr != nil {
		log.Printf("ensure plugins git seed: %v", seedErr)
	}
	if rehErr := pluginMgr.RehydrateFromGitAndCluster(bootCtx); rehErr != nil {
		log.Printf("rehydrate plugins: %v", rehErr)
	}
	if recErr := pluginMgr.ReconcileDisabledPluginHelmReleases(bootCtx); recErr != nil {
		log.Printf("reconcile disabled plugin helm releases: %v", recErr)
	}
	if migErr := migMgr.RehydrateFromDiskAndGit(bootCtx); migErr != nil {
		log.Printf("rehydrate migrations: %v", migErr)
	}
	bootCancel()
	go runImageHousekeeping(rootCtx, imgReg, ciMgr, storageMgr, pluginMgr, engine, store, tryCompleteImageRecovery)
	httpServer := &http.Server{
		Addr:              *addr,
		Handler:           srv.Handler(),
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		log.Printf("ark-control-plane listening on %s (mode=%s, tls=%v, auth=%v, seed-demo=%v, single-node=%v, state=%s)",
			*addr, *mode, *tlsEnabled, *requireAuth, *seedDemo, store.SingleNodeCluster(), gitDir)
		var listenErr error
		if *tlsEnabled {
			listenErr = httpServer.ListenAndServeTLS("", "")
		} else {
			listenErr = httpServer.ListenAndServe()
		}
		if listenErr != nil && !errors.Is(listenErr, http.ErrServerClosed) {
			log.Fatalf("listen: %v", listenErr)
		}
	}()

	<-rootCtx.Done()
	shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutCancel()
	_ = httpServer.Shutdown(shutCtx)
}

func applyEnvFallback(target *string, envKey string) {
	if strings.TrimSpace(*target) == "" {
		if val := strings.TrimSpace(os.Getenv(envKey)); val != "" {
			*target = val
		}
	}
}

func wireWatchdogRollbackNotify(bw *watchdog.BatchWatchdog, hook server.PostCommitHook) {
	if bw == nil || hook == nil {
		return
	}
	bw.SetRuntimeHooks(watchdog.RuntimeBatchHooks{
		OnRollbackComplete: func(rec watchdog.PendingBatchRecord, rollbackRev string, _ string) {
			rev := strings.TrimSpace(rollbackRev)
			if rev == "" {
				return
			}
			seen := make(map[string]struct{}, len(rec.Members))
			paths := make([]string, 0, len(rec.Members))
			for _, m := range rec.Members {
				p, err := adapters.ManifestPath(m.TenantID, m.Kind, m.Name)
				if err != nil || p == "" {
					continue
				}
				if _, dup := seen[p]; dup {
					continue
				}
				seen[p] = struct{}{}
				paths = append(paths, p)
			}
			hook(context.Background(), rev, rec.TenantID, paths)
		},
	})
}

func applyEnvFallbackIfUnset(explicit map[string]bool, flagName string, target *string, envKey string) {
	if explicit[flagName] {
		return
	}
	if val := strings.TrimSpace(os.Getenv(envKey)); val != "" {
		*target = val
	}
}

func loadOrInitSecrets(path, mode string, requireAuth bool, explicitGitToken, explicitAdminHash, dataDir string) (persistedSecrets, bool, error) {
	var s persistedSecrets
	changed := false
	if raw, err := os.ReadFile(path); err == nil {
		if jsonErr := json.Unmarshal(raw, &s); jsonErr != nil {
			return s, false, fmt.Errorf("parse secrets file %s: %w", path, jsonErr)
		}
	}
	if s.ConsoleSecretB64 == "" {
		buf := make([]byte, 32)
		if _, err := rand.Read(buf); err != nil {
			return s, false, err
		}
		s.ConsoleSecretB64 = base64.RawStdEncoding.EncodeToString(buf)
		changed = true
	}
	if mode == "kubernetes" && explicitGitToken == "" && s.GitAuthToken == "" {
		tok, err := randomURLToken(32)
		if err != nil {
			return s, false, err
		}
		s.GitAuthToken = tok
		changed = true
	}
	if requireAuth && explicitAdminHash == "" && s.AdminPasswordHash == "" {
		pw, err := randomURLToken(24)
		if err != nil {
			return s, false, err
		}
		hash, err := auth.HashPasswordPBKDF2(pw)
		if err != nil {
			return s, false, err
		}
		s.AdminPasswordHash = hash
		changed = true
		pwPath := filepath.Join(dataDir, "initial-admin-password")
		if err := os.WriteFile(pwPath, []byte(pw+"\n"), 0o600); err != nil {
			return s, false, fmt.Errorf("write initial admin password: %w", err)
		}
		log.Printf("generated initial admin password file at %s", pwPath)
	}
	return s, changed, nil
}

func saveSecrets(path string, s persistedSecrets) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, raw, 0o600)
}

func randomURLToken(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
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

func firstControllerIP(nodes []*arkv1.Node) string {
	for _, n := range nodes {
		if n.InternalIp == "" {
			continue
		}
		for _, r := range n.Roles {
			if r == arkv1.NodeRole_NODE_ROLE_CONTROLLER {
				return n.InternalIp
			}
		}
	}
	for _, n := range nodes {
		if n.InternalIp != "" {
			return n.InternalIp
		}
	}
	return ""
}

type clusterImageObserver struct {
	reg   *images.Registry
	ciMgr *images.CloudInitManager
}

func (o *clusterImageObserver) UpsertObservedImage(img *arkv1.CatalogImage, meta images.ObservedImageMeta) {
	if o.reg != nil {
		o.reg.UpsertObservedImageWithMeta(img, meta)
	}
}

func (o *clusterImageObserver) RemoveObservedImage(id string) {
	if o.reg != nil {
		o.reg.RemoveObservedImage(id)
	}
}

func (o *clusterImageObserver) SyncLiveReferences(refs map[string]map[string]struct{}) {
	if o.reg != nil {
		o.reg.SyncLiveReferences(refs)
	}
}

func (o *clusterImageObserver) SyncLiveSecretRefs(tenantRefs map[string]map[string]struct{}) {
	if o.ciMgr != nil {
		o.ciMgr.SyncLiveSecretRefs(tenantRefs)
	}
}

func buildProductionImageSSRFPolicy(
	allowLAN, allowHTTP bool,
	rawCIDRs string,
	requireClusterNodeIPs bool,
	nodesSynced func() bool,
	store *cache.Store,
) (images.SSRFPolicy, error) {
	policy, err := parseImageSSRFPolicy(allowLAN, allowHTTP, rawCIDRs)
	if err != nil {
		return images.SSRFPolicy{}, err
	}
	policy.RequireClusterNodeIPs = requireClusterNodeIPs
	policy.ClusterNodeIPsSynced = nodesSynced
	policy.ClusterNodeIPs = func() []net.IP {
		if store == nil {
			return nil
		}
		return store.ListAllNodeInternalIPs()
	}
	return policy, nil
}

func parseImageSSRFPolicy(allowLAN, allowHTTP bool, rawCIDRs string) (images.SSRFPolicy, error) {
	policy := images.SSRFPolicy{
		AllowPrivateLAN: allowLAN,
		AllowHTTP:       allowHTTP,
	}
	for _, raw := range splitCSV(rawCIDRs) {
		_, ipNet, err := net.ParseCIDR(raw)
		if err != nil {
			return images.SSRFPolicy{}, fmt.Errorf("parse CIDR %q: %w", raw, err)
		}
		policy.AllowedCIDRs = append(policy.AllowedCIDRs, ipNet)
	}
	return policy, nil
}

type clusterStorageObserver struct {
	ctx context.Context
	mgr *storageadmin.Manager
	srv *server.Server
}

func buildKubernetesTalosClient(configPath string, store *cache.Store) storageadmin.TalosApplyClient {
	return storageadmin.NewInClusterTalosClient(storageadmin.InClusterTalosClientOptions{
		ConfigPath: configPath,
		NodeAddress: func(nodeName string) string {
			if store == nil {
				return nodeName
			}
			for _, n := range store.ListNodes() {
				if n != nil && n.Name == nodeName && strings.TrimSpace(n.InternalIp) != "" {
					return strings.TrimSpace(n.InternalIp)
				}
			}
			return nodeName
		},
	})
}

func configureStorageAdminOptions(
	mode string,
	store *cache.Store,
	engine *gitengine.Engine,
	kubeClient kubernetes.Interface,
	dynClient dynamic.Interface,
	k8sCfg *rest.Config,
	probeClient storageadmin.ProbeLiveClient,
	talosConfigPath string,
	postCommitHook server.PostCommitHook,
) storageadmin.ManagerOptions {
	storageOpts := storageadmin.ManagerOptions{
		Store:      store,
		Engine:     engine,
		SingleNode: store.SingleNodeCluster(),
	}
	if postCommitHook != nil {
		storageOpts.PostCommit = func(ctx context.Context, revID string, paths []string) {
			postCommitHook(ctx, revID, "system", paths)
		}
	}
	if mode == "kubernetes" && kubeClient != nil {
		fenceClient := storageadmin.NewKubeFenceClusterClientWithDynamic(kubeClient, dynClient, k8sCfg)
		storageOpts.FenceClient = fenceClient
		storageOpts.ProbeClient = probeClient
		storageOpts.TalosClient = buildKubernetesTalosClient(talosConfigPath, store)
		storageOpts.LegacyStamper = fenceClient.StampLegacyStoragePruneDisabled
	}
	return storageOpts
}

func (o *clusterStorageObserver) UpdateBackendRuntimeState(backendID string, seq uint64, status arkv1.StorageBackendStatus, driverReady bool, detail string, readyPods, desiredPods uint32) {
	if o == nil || o.mgr == nil {
		return
	}
	if o.mgr.UpdateBackendRuntimeStateVersioned(backendID, seq, status, driverReady, detail, readyPods, desiredPods) && o.srv != nil {
		ctx := o.ctx
		if ctx == nil {
			ctx = context.Background()
		}
		o.srv.PublishBackendRuntimeUpdate(ctx, backendID)
	}
}

func extractProbeCAPEM(bundle *tlsutil.Bundle, tlsCertPath string) []byte {
	if trimmed := strings.TrimSpace(tlsCertPath); trimmed != "" {
		if raw, err := os.ReadFile(filepath.Join(filepath.Dir(trimmed), "ca.crt")); err == nil && len(raw) > 0 {
			return raw
		}
	}
	if bundle != nil && bundle.CACert != nil && len(bundle.CACert.Raw) > 0 {
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: bundle.CACert.Raw})
	}
	return nil
}

type clusterPluginObserver struct {
	ctx context.Context
	mgr *plugins.Manager
}

func (o *clusterPluginObserver) OnPluginHelmReleaseUpdate(pluginID string, seq uint64, state string, ready bool, detail string) {
	if o == nil || o.mgr == nil {
		return
	}
	o.mgr.UpdateHelmReleaseRuntimeVersioned(pluginID, seq, plugins.HelmRuntimeState(state), ready, detail)
	if state == string(plugins.HelmStateSuspendedOrphan) || state == string(plugins.HelmStateReady) || state == string(plugins.HelmStateDegraded) {
		ctx, cancel := context.WithTimeout(o.ctx, 15*time.Second)
		go func() {
			defer cancel()
			if err := o.mgr.ReconcileDisabledPluginHelmReleases(ctx); err != nil {
				log.Printf("reconcile disabled plugin helmrelease (%s): %v", pluginID, err)
			}
		}()
	}
}

func (o *clusterPluginObserver) OnPluginPodUpdate(pluginID string, seq uint64, readyPods, desiredPods uint32) {
	if o == nil || o.mgr == nil {
		return
	}
	o.mgr.UpdatePodRuntimeVersioned(pluginID, seq, readyPods, desiredPods)
}

func (o *clusterPluginObserver) OnPluginSecretKeysUpdate(pluginID string, seq uint64, presentKeys []string, nonce string) {
	if o == nil || o.mgr == nil {
		return
	}
	o.mgr.UpdateSecretKeysRuntimeVersioned(pluginID, seq, presentKeys, nonce)
}

func (o *clusterPluginObserver) OnFluxPluginsKustomizationReady() {
	if o == nil || o.mgr == nil {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(o.ctx, 30*time.Second)
		defer cancel()
		if err := o.mgr.ReconcileDisabledPluginHelmReleases(ctx); err != nil {
			log.Printf("flux converged plugin cleanup failed: %v", err)
		}
	}()
}

func runImageHousekeeping(
	ctx context.Context,
	imgReg *images.Registry,
	ciMgr *images.CloudInitManager,
	storageMgr *storageadmin.Manager,
	pluginMgr *plugins.Manager,
	engine *gitengine.Engine,
	store *cache.Store,
	onTickRecovery func(),
) {
	ticker := time.NewTicker(1 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if onTickRecovery != nil && imgReg != nil && imgReg.IsRecovering() {
				onTickRecovery()
			}
			if imgReg != nil {
				imgReg.SweepExpiredUploads(ctx)
			}
			if storageMgr != nil {
				sweepCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
				if err := storageMgr.EnsureStorageInfraSeed(sweepCtx); err != nil {
					log.Printf("housekeeping ensure storage infra seed: %v", err)
				}
				cancel()
			}
			if pluginMgr != nil {
				pCtx, pCancel := context.WithTimeout(ctx, 30*time.Second)
				if err := pluginMgr.EnsurePluginsGitSeed(pCtx); err != nil {
					log.Printf("housekeeping ensure plugins git seed: %v", err)
				}
				if err := pluginMgr.ReconcileDisabledPluginHelmReleases(pCtx); err != nil {
					log.Printf("housekeeping reconcile disabled plugin helm releases: %v", err)
				}
				pCancel()
			}
			if ciMgr != nil && engine != nil && ciMgr.IsLiveSynced() {
				files, err := engine.CurrentTreeFiles()
				if err != nil {
					continue
				}
				tenants := map[string]struct{}{"default": {}}
				for t := range adapters.ExtractGitCloudInitSecretsByTenant(files) {
					tenants[t] = struct{}{}
				}
				for p := range files {
					if !strings.HasPrefix(p, "tenants/") {
						continue
					}
					rest := strings.TrimPrefix(p, "tenants/")
					if slash := strings.IndexByte(rest, '/'); slash > 0 {
						t := adapters.NormalizeTenant(rest[:slash])
						if !images.IsForbiddenCloudInitTenant(t) {
							tenants[t] = struct{}{}
						}
					}
				}
				if store != nil {
					for _, w := range store.ListWorkloads("", 0, "") {
						if w != nil && strings.TrimSpace(w.TenantId) != "" {
							t := adapters.NormalizeTenant(w.TenantId)
							if !images.IsForbiddenCloudInitTenant(t) {
								tenants[t] = struct{}{}
							}
						}
					}
				}
				for t := range tenants {
					_, _ = ciMgr.GcUnreferencedSecretsWithEngine(ctx, t, engine)
				}
			}
		}
	}
}
