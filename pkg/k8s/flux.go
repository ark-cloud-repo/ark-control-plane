package k8s

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/config"
	githttp "github.com/go-git/go-git/v5/plumbing/transport/http"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
)

const (
	DefaultFluxWebhookBaseURL                   = "http://webhook-receiver.flux-system.svc.cluster.local"
	DefaultFluxReceiverName                     = "ark-tenant-webhook"
	DefaultFluxSourceName                       = "ark-state-git"
	DefaultFluxKustomizationName                = "ark-tenants"
	DefaultFluxStorageInfraKustomizationName    = "ark-storage-infra"
	DefaultFluxStorageClustersKustomizationName = "ark-storage-clusters"
	DefaultFluxPluginsKustomizationName         = "ark-plugins"
	DefaultFluxPrimaryPatchTimeout              = 4 * time.Second
)

var (
	gvrFluxGitRepository = schema.GroupVersionResource{Group: "source.toolkit.fluxcd.io", Version: "v1", Resource: "gitrepositories"}
	gvrFluxReceiver      = schema.GroupVersionResource{Group: "notification.toolkit.fluxcd.io", Version: "v1", Resource: "receivers"}

	ErrFluxWebhookPayloadMarshal = errors.New("flux webhook payload marshal failed")
	ErrFluxWebhookRequestBuild   = errors.New("flux webhook request build failed")
	ErrFluxWebhookTimeout        = errors.New("flux webhook request timed out")
	ErrFluxWebhookCanceled       = errors.New("flux webhook request canceled")
	ErrFluxWebhookTLS            = errors.New("flux webhook tls handshake failed")
	ErrFluxWebhookDNS            = errors.New("flux webhook dns lookup failed")
	ErrFluxWebhookTransport      = errors.New("flux webhook transport failed")
)

type FluxWebhookStatusError struct {
	StatusCode int
}

func (e *FluxWebhookStatusError) Error() string {
	return fmt.Sprintf("flux webhook returned status %d", e.StatusCode)
}

type FluxWebhookPayload struct {
	Revision string   `json:"revision"`
	TenantID string   `json:"tenant_id"`
	Paths    []string `json:"paths,omitempty"`
}

type FluxNotifier struct {
	webhookURL        string
	secret            []byte
	client            *http.Client
	dynClient         dynamic.Interface
	fluxNamespace     string
	webhookBaseURL    string
	receiverName      string
	sourceName        string
	kustomizationName string
	primaryTimeout    time.Duration
	warnf             func(format string, args ...any)
	mu                sync.Mutex
	cachedWebhookPath string
	cacheGen          uint64
	traceSess         *fluxTraceSession
}

func newFluxHTTPClient(transport http.RoundTripper) *http.Client {
	return &http.Client{
		Timeout:   10 * time.Second,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func NewFluxNotifier(webhookURL, secret string) *FluxNotifier {
	return &FluxNotifier{
		webhookURL:        strings.TrimSpace(webhookURL),
		secret:            []byte(secret),
		client:            newFluxHTTPClient(nil),
		fluxNamespace:     DefaultFluxNamespace,
		sourceName:        DefaultFluxSourceName,
		kustomizationName: DefaultFluxKustomizationName,
		primaryTimeout:    DefaultFluxPrimaryPatchTimeout,
		warnf:             log.Printf,
	}
}

func NewFluxNotifierWithCA(webhookURL, secret string, caPEM []byte) (*FluxNotifier, error) {
	var transport http.RoundTripper
	if len(bytes.TrimSpace(caPEM)) > 0 {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, errors.New("invalid flux webhook CA PEM")
		}
		transport = &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS12,
				RootCAs:    pool,
			},
		}
	}
	return &FluxNotifier{
		webhookURL:        strings.TrimSpace(webhookURL),
		secret:            []byte(secret),
		client:            newFluxHTTPClient(transport),
		fluxNamespace:     DefaultFluxNamespace,
		sourceName:        DefaultFluxSourceName,
		kustomizationName: DefaultFluxKustomizationName,
		primaryTimeout:    DefaultFluxPrimaryPatchTimeout,
		warnf:             log.Printf,
	}, nil
}

func (n *FluxNotifier) WithKubernetesClient(dynClient dynamic.Interface, fluxNamespace, webhookBaseURL, receiverName string) *FluxNotifier {
	if n == nil {
		return nil
	}
	n.dynClient = dynClient
	if trimmed := strings.TrimSpace(fluxNamespace); trimmed != "" {
		n.fluxNamespace = trimmed
	} else if n.fluxNamespace == "" {
		n.fluxNamespace = DefaultFluxNamespace
	}
	n.webhookBaseURL = strings.TrimSpace(webhookBaseURL)
	n.receiverName = strings.TrimSpace(receiverName)
	if n.sourceName == "" {
		n.sourceName = DefaultFluxSourceName
	}
	if n.kustomizationName == "" {
		n.kustomizationName = DefaultFluxKustomizationName
	}
	return n
}

func (n *FluxNotifier) WithFluxTargets(sourceName, kustomizationName string) *FluxNotifier {
	if n == nil {
		return nil
	}
	if trimmed := strings.TrimSpace(sourceName); trimmed != "" {
		n.sourceName = trimmed
	}
	if trimmed := strings.TrimSpace(kustomizationName); trimmed != "" {
		n.kustomizationName = trimmed
	}
	return n
}

func (n *FluxNotifier) WithPrimaryTimeout(d time.Duration) *FluxNotifier {
	if n == nil {
		return nil
	}
	if d > 0 {
		n.primaryTimeout = d
	}
	return n
}

func (n *FluxNotifier) WithWarnLogger(fn func(format string, args ...any)) *FluxNotifier {
	if n == nil {
		return nil
	}
	if fn != nil {
		n.warnf = fn
	}
	return n
}

func (n *FluxNotifier) CachedWebhookPath() (string, uint64) {
	if n == nil {
		return "", 0
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.cachedWebhookPath, n.cacheGen
}

func isCoreOnlyCommit(paths []string) bool {
	if len(paths) == 0 {
		return false
	}
	sawAny := false
	for _, p := range paths {
		raw := strings.TrimSpace(p)
		if raw == "" {
			continue
		}
		sawAny = true
		cleaned := strings.TrimPrefix(path.Clean(raw), "/")
		if !strings.HasPrefix(cleaned, "core/") {
			return false
		}
	}
	return sawAny
}

func kustomizationTargetsForPaths(defaultTarget string, paths []string) []string {
	def := strings.TrimSpace(defaultTarget)
	if def == "" {
		def = DefaultFluxKustomizationName
	}
	if len(paths) == 0 {
		return []string{def}
	}
	wantDefault := false
	wantInfra := false
	wantClusters := false
	wantPlugins := false
	for _, raw := range paths {
		cleaned := strings.TrimPrefix(path.Clean(strings.TrimSpace(raw)), "/")
		if cleaned == "" || cleaned == "." {
			continue
		}
		if cleaned == "core" || strings.HasPrefix(cleaned, "core/") {
			continue
		}
		switch {
		case cleaned == "storage/infra" || strings.HasPrefix(cleaned, "storage/infra/"):
			wantInfra = true
		case cleaned == "storage/clusters" || strings.HasPrefix(cleaned, "storage/clusters/"):
			wantClusters = true
		case cleaned == "storage" || strings.HasPrefix(cleaned, "storage/"):
			wantInfra = true
			wantClusters = true
		case cleaned == "plugins" || strings.HasPrefix(cleaned, "plugins/"):
			wantPlugins = true
		default:
			wantDefault = true
		}
	}
	var out []string
	if wantDefault {
		out = append(out, def)
	}
	if wantInfra && DefaultFluxStorageInfraKustomizationName != def {
		out = append(out, DefaultFluxStorageInfraKustomizationName)
	} else if wantInfra && !wantDefault {
		out = append(out, DefaultFluxStorageInfraKustomizationName)
	}
	if wantClusters && DefaultFluxStorageClustersKustomizationName != def && DefaultFluxStorageClustersKustomizationName != DefaultFluxStorageInfraKustomizationName {
		out = append(out, DefaultFluxStorageClustersKustomizationName)
	}
	if wantPlugins && DefaultFluxPluginsKustomizationName != def {
		out = append(out, DefaultFluxPluginsKustomizationName)
	} else if wantPlugins && !wantDefault {
		out = append(out, DefaultFluxPluginsKustomizationName)
	}
	if len(out) == 0 {
		return []string{def}
	}
	return out
}

func (n *FluxNotifier) derivePrimaryContext(ctx context.Context) (context.Context, context.CancelFunc) {
	budget := n.primaryTimeout
	if budget <= 0 {
		budget = DefaultFluxPrimaryPatchTimeout
	}
	if dl, ok := ctx.Deadline(); ok {
		rem := time.Until(dl)
		if rem > 0 && rem/2 < budget {
			budget = rem / 2
		}
	}
	return context.WithTimeout(ctx, budget)
}

func sanitizeK8sClientError(err error) error {
	if err == nil {
		return nil
	}
	var uErr *url.Error
	if errors.As(err, &uErr) {
		if uErr.Err != nil {
			return uErr.Err
		}
		return errors.New("kubernetes client transport failed")
	}
	return err
}

func classifyWebhookTransportError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return ErrFluxWebhookTimeout
	}
	if errors.Is(err, context.Canceled) {
		return ErrFluxWebhookCanceled
	}
	inner := err
	var uErr *url.Error
	if errors.As(err, &uErr) && uErr.Err != nil {
		inner = uErr.Err
	}
	if errors.Is(inner, context.DeadlineExceeded) {
		return ErrFluxWebhookTimeout
	}
	if errors.Is(inner, context.Canceled) {
		return ErrFluxWebhookCanceled
	}
	var certVerifyErr *tls.CertificateVerificationError
	var unknownAuthErr x509.UnknownAuthorityError
	var certInvalidErr x509.CertificateInvalidError
	var hostErr x509.HostnameError
	var sysRootsErr x509.SystemRootsError
	var alertErr tls.AlertError
	var recHdrErr tls.RecordHeaderError
	if errors.As(inner, &certVerifyErr) ||
		errors.As(inner, &unknownAuthErr) ||
		errors.As(inner, &certInvalidErr) ||
		errors.As(inner, &hostErr) ||
		errors.As(inner, &sysRootsErr) ||
		errors.As(inner, &alertErr) ||
		errors.As(inner, &recHdrErr) {
		return ErrFluxWebhookTLS
	}
	var dnsErr *net.DNSError
	if errors.As(inner, &dnsErr) {
		return ErrFluxWebhookDNS
	}
	var netErr net.Error
	if errors.As(inner, &netErr) && netErr.Timeout() {
		return ErrFluxWebhookTimeout
	}
	return ErrFluxWebhookTransport
}

func joinWebhookURL(baseURL, webhookPath string) string {
	return strings.TrimRight(baseURL, "/") + "/" + strings.TrimLeft(webhookPath, "/")
}

func (n *FluxNotifier) emitWarning(msg string) {
	if n.warnf != nil {
		n.warnf("%s", msg)
		return
	}
	log.Printf("%s", msg)
}

func (n *FluxNotifier) Notify(ctx context.Context, revision, tenantID string, paths []string) error {
	if n == nil {
		return nil
	}
	callerID := fluxTraceCallerFromContext(ctx)
	if isCoreOnlyCommit(paths) {
		n.traceCoreOnlySkip(callerID)
		return nil
	}

	hasPrimary := n.dynClient != nil
	hasStatic := n.webhookURL != ""
	hasDynamic := !hasStatic && n.dynClient != nil && n.webhookBaseURL != "" && n.receiverName != ""
	if !hasPrimary && !hasStatic && !hasDynamic {
		return nil
	}

	n.traceStartTenantNotify(callerID, hasPrimary)

	var primaryErr error
	if hasPrimary {
		parentExpiredBefore := ctx.Err() != nil
		primaryCtx, cancelPrimary := n.derivePrimaryContext(ctx)
		patches, pErr := n.patchFluxReconcileAnnotations(primaryCtx, paths)
		cancelPrimary()
		parentExpiredAfter := ctx.Err() != nil
		if pErr == nil {
			n.tracePrimaryOK(callerID)
		} else if !parentExpiredBefore && !parentExpiredAfter && errors.Is(pErr, context.DeadlineExceeded) {
			primaryErr = pErr
			n.tracePrimarySubTimeout(callerID, patches, pErr)
		} else {
			primaryErr = pErr
			n.tracePrimaryFail(callerID, patches, pErr)
		}
	}

	secondaryAttempted := hasStatic || hasDynamic
	var secondaryErr error
	if hasStatic {
		n.traceBeginStaticPost(callerID)
		statusCode, sErr := n.postWebhook(ctx, n.webhookURL, revision, tenantID, paths)
		secondaryErr = sErr
		if sErr == nil {
			n.traceWebhookPostOK(callerID)
		} else if statusCode == http.StatusNotFound {
			n.traceWebhookPost404Terminal(callerID, sErr)
		} else {
			n.traceWebhookPostErr(callerID, sErr)
		}
	} else if hasDynamic {
		secondaryErr = n.postDynamicReceiverWebhook(ctx, callerID, revision, tenantID, paths)
	}

	if hasPrimary && primaryErr == nil {
		var warnLine string
		if secondaryErr != nil {
			warnLine = fmt.Sprintf("flux receiver webhook notify warning: %v", secondaryErr)
			n.emitWarning(warnLine)
		}
		n.traceFinishNotify(callerID, nil, warnLine)
		return nil
	}
	if !hasPrimary {
		n.traceFinishNotify(callerID, secondaryErr, "")
		return secondaryErr
	}
	if secondaryAttempted && secondaryErr == nil {
		warnLine := fmt.Sprintf("flux reconcile annotation patch warning: %v", primaryErr)
		n.emitWarning(warnLine)
		n.traceFinishNotify(callerID, nil, warnLine)
		return nil
	}
	if secondaryErr != nil {
		joined := errors.Join(primaryErr, secondaryErr)
		n.traceFinishNotify(callerID, joined, "")
		return joined
	}
	n.traceFinishNotify(callerID, primaryErr, "")
	return primaryErr
}

func (n *FluxNotifier) patchFluxReconcileAnnotations(ctx context.Context, paths []string) (int, error) {
	fluxNS := strings.TrimSpace(n.fluxNamespace)
	if fluxNS == "" {
		fluxNS = DefaultFluxNamespace
	}
	sourceName := strings.TrimSpace(n.sourceName)
	if sourceName == "" {
		sourceName = DefaultFluxSourceName
	}
	ksName := strings.TrimSpace(n.kustomizationName)
	if ksName == "" {
		ksName = DefaultFluxKustomizationName
	}
	targets := kustomizationTargetsForPaths(ksName, paths)

	patchPayload, err := json.Marshal(map[string]any{
		"metadata": map[string]any{
			"annotations": map[string]string{
				"reconcile.fluxcd.io/requestedAt": time.Now().UTC().Format(time.RFC3339Nano),
			},
		},
	})
	if err != nil {
		return 1, err
	}

	if _, err := n.dynClient.Resource(gvrFluxGitRepository).Namespace(fluxNS).Patch(
		ctx, sourceName, types.MergePatchType, patchPayload, metav1.PatchOptions{},
	); err != nil {
		return 1, fmt.Errorf("patch GitRepository/%s: %w", sourceName, sanitizeK8sClientError(err))
	}
	for i, targetKS := range targets {
		if _, err := n.dynClient.Resource(gvrFluxKustomization).Namespace(fluxNS).Patch(
			ctx, targetKS, types.MergePatchType, patchPayload, metav1.PatchOptions{},
		); err != nil {
			return 2 + i, fmt.Errorf("patch Kustomization/%s: %w", targetKS, sanitizeK8sClientError(err))
		}
	}
	return 1 + len(targets), nil
}

func (n *FluxNotifier) postDynamicReceiverWebhook(ctx context.Context, callerID, revision, tenantID string, paths []string) error {
	webhookPath, usedGen, err := n.resolveInitialWebhookPath(ctx, callerID)
	if err != nil {
		return err
	}
	targetURL := joinWebhookURL(n.webhookBaseURL, webhookPath)
	statusCode, postErr := n.postWebhook(ctx, targetURL, revision, tenantID, paths)
	if postErr == nil {
		n.traceWebhookPostOK(callerID)
		return nil
	}
	if statusCode != http.StatusNotFound {
		n.traceWebhookPostErr(callerID, postErr)
		return postErr
	}
	n.traceWebhookPost404First(callerID, postErr)

	refreshedPath, _, err := n.resolveRefreshWebhookPath(ctx, callerID, webhookPath, usedGen)
	if err != nil {
		return err
	}
	retryURL := joinWebhookURL(n.webhookBaseURL, refreshedPath)
	retryStatus, retryErr := n.postWebhook(ctx, retryURL, revision, tenantID, paths)
	if retryErr == nil {
		n.traceWebhookPostOK(callerID)
		return nil
	}
	if retryStatus == http.StatusNotFound {
		n.traceWebhookPost404Terminal(callerID, retryErr)
		return retryErr
	}
	n.traceWebhookPostErr(callerID, retryErr)
	return retryErr
}

func (n *FluxNotifier) resolveInitialWebhookPath(ctx context.Context, callerID string) (string, uint64, error) {
	n.mu.Lock()
	if n.cachedWebhookPath != "" {
		cached := n.cachedWebhookPath
		gen := n.cacheGen
		n.traceResolveCacheHitLocked(callerID, cached, gen)
		n.mu.Unlock()
		return cached, gen, nil
	}
	obsGen := n.cacheGen
	n.traceBeginGetLocked(callerID, obsGen)
	n.mu.Unlock()

	return n.fetchAndCompleteWebhookPath(ctx, callerID, obsGen)
}

func (n *FluxNotifier) resolveRefreshWebhookPath(ctx context.Context, callerID, stalePath string, staleGen uint64) (string, uint64, error) {
	n.mu.Lock()
	if n.cacheGen > staleGen && n.cachedWebhookPath != "" && n.cachedWebhookPath != stalePath {
		cached := n.cachedWebhookPath
		gen := n.cacheGen
		n.traceRefreshReuseCacheLocked(callerID, cached, gen)
		n.mu.Unlock()
		return cached, gen, nil
	}
	var obsGen uint64
	if n.cachedWebhookPath != "" && (n.cacheGen == staleGen || n.cachedWebhookPath == stalePath) {
		n.cachedWebhookPath = ""
		n.cacheGen++
		obsGen = n.cacheGen
		n.traceBeginRefreshInvalidateGetLocked(callerID, obsGen)
	} else {
		obsGen = n.cacheGen
		n.traceBeginRefreshJoinEmptyGetLocked(callerID, obsGen)
	}
	n.mu.Unlock()

	return n.fetchAndCompleteWebhookPath(ctx, callerID, obsGen)
}

func (n *FluxNotifier) fetchAndCompleteWebhookPath(ctx context.Context, callerID string, obsGen uint64) (string, uint64, error) {
	fluxNS := strings.TrimSpace(n.fluxNamespace)
	if fluxNS == "" {
		fluxNS = DefaultFluxNamespace
	}
	obj, err := n.dynClient.Resource(gvrFluxReceiver).Namespace(fluxNS).Get(ctx, n.receiverName, metav1.GetOptions{})
	if err != nil {
		wrapped := fmt.Errorf("get Receiver/%s: %w", n.receiverName, sanitizeK8sClientError(err))
		n.mu.Lock()
		n.traceFailGetLocked(callerID, wrapped)
		n.mu.Unlock()
		return "", 0, wrapped
	}
	webhookPath, _, _ := unstructured.NestedString(obj.Object, "status", "webhookPath")
	webhookPath = strings.TrimSpace(webhookPath)
	if webhookPath == "" {
		emptyErr := fmt.Errorf("receiver %s has empty status.webhookPath", n.receiverName)
		n.mu.Lock()
		n.traceFailGetLocked(callerID, emptyErr)
		n.mu.Unlock()
		return "", 0, emptyErr
	}

	n.mu.Lock()
	defer n.mu.Unlock()
	if n.cacheGen == obsGen {
		n.cachedWebhookPath = webhookPath
		n.cacheGen++
		gen := n.cacheGen
		n.traceCompleteGetStoreLocked(callerID, webhookPath, gen)
		return webhookPath, gen, nil
	}
	n.traceCompleteGetStaleLocked(callerID, webhookPath, obsGen)
	return webhookPath, obsGen, nil
}

func (n *FluxNotifier) postWebhook(ctx context.Context, targetURL, revision, tenantID string, paths []string) (int, error) {
	payload := FluxWebhookPayload{
		Revision: revision,
		TenantID: tenantID,
		Paths:    paths,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return 0, ErrFluxWebhookPayloadMarshal
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(body))
	if err != nil {
		return 0, ErrFluxWebhookRequestBuild
	}
	req.Header.Set("Content-Type", "application/json")
	if len(n.secret) > 0 {
		mac := hmac.New(sha256.New, n.secret)
		_, _ = mac.Write(body)
		sig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
		req.Header.Set("X-Hub-Signature-256", sig)
		req.Header.Set("X-Ark-Signature", sig)
	}
	resp, err := n.client.Do(req)
	if err != nil {
		return 0, classifyWebhookTransportError(err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return resp.StatusCode, &FluxWebhookStatusError{StatusCode: resp.StatusCode}
	}
	return resp.StatusCode, nil
}

type GitMirrorRunner struct {
	repoDir   string
	remoteURL string
	authToken string
}

func NewGitMirrorRunner(repoDir, remoteURL, authToken string) *GitMirrorRunner {
	return &GitMirrorRunner{
		repoDir:   strings.TrimSpace(repoDir),
		remoteURL: strings.TrimSpace(remoteURL),
		authToken: strings.TrimSpace(authToken),
	}
}

func (r *GitMirrorRunner) Mirror(ctx context.Context, _ string) error {
	if r == nil || r.remoteURL == "" || r.repoDir == "" {
		return nil
	}
	repo, err := git.PlainOpen(r.repoDir)
	if err != nil {
		return err
	}
	const remoteName = "mirror"
	_ = repo.DeleteRemote(remoteName)
	remote, err := repo.CreateRemote(&config.RemoteConfig{
		Name: remoteName,
		URLs: []string{r.remoteURL},
	})
	if err != nil {
		return err
	}
	opts := &git.PushOptions{
		RemoteName: remoteName,
		RefSpecs: []config.RefSpec{
			"+refs/heads/*:refs/heads/*",
			"+refs/tags/*:refs/tags/*",
		},
		Force: true,
	}
	if r.authToken != "" && (strings.HasPrefix(r.remoteURL, "http://") || strings.HasPrefix(r.remoteURL, "https://")) {
		opts.Auth = &githttp.TokenAuth{Token: r.authToken}
	}
	err = remote.PushContext(ctx, opts)
	if errors.Is(err, git.NoErrAlreadyUpToDate) {
		return nil
	}
	return err
}
