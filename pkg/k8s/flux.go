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
	"net/http"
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
	DefaultFluxWebhookBaseURL    = "http://webhook-receiver.flux-system.svc.cluster.local"
	DefaultFluxReceiverName      = "ark-tenant-webhook"
	DefaultFluxSourceName        = "ark-state-git"
	DefaultFluxKustomizationName = "ark-tenants"
)

var (
	gvrFluxGitRepository = schema.GroupVersionResource{Group: "source.toolkit.fluxcd.io", Version: "v1", Resource: "gitrepositories"}
	gvrFluxReceiver      = schema.GroupVersionResource{Group: "notification.toolkit.fluxcd.io", Version: "v1", Resource: "receivers"}
)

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
	mu                sync.Mutex
	cachedWebhookPath string
}

func NewFluxNotifier(webhookURL, secret string) *FluxNotifier {
	return &FluxNotifier{
		webhookURL:        strings.TrimSpace(webhookURL),
		secret:            []byte(secret),
		client:            &http.Client{Timeout: 10 * time.Second},
		fluxNamespace:     DefaultFluxNamespace,
		sourceName:        DefaultFluxSourceName,
		kustomizationName: DefaultFluxKustomizationName,
	}
}

func NewFluxNotifierWithCA(webhookURL, secret string, caPEM []byte) (*FluxNotifier, error) {
	client := &http.Client{Timeout: 10 * time.Second}
	if len(bytes.TrimSpace(caPEM)) > 0 {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, errors.New("invalid flux webhook CA PEM")
		}
		client.Transport = &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS12,
				RootCAs:    pool,
			},
		}
	}
	return &FluxNotifier{
		webhookURL:        strings.TrimSpace(webhookURL),
		secret:            []byte(secret),
		client:            client,
		fluxNamespace:     DefaultFluxNamespace,
		sourceName:        DefaultFluxSourceName,
		kustomizationName: DefaultFluxKustomizationName,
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

func isCoreOnlyCommit(paths []string) bool {
	if len(paths) == 0 {
		return false
	}
	sawAny := false
	for _, p := range paths {
		clean := strings.TrimSpace(p)
		if clean == "" {
			continue
		}
		sawAny = true
		if !strings.HasPrefix(clean, "core/") {
			return false
		}
	}
	return sawAny
}

func (n *FluxNotifier) Notify(ctx context.Context, revision, tenantID string, paths []string) error {
	if n == nil {
		return nil
	}
	if isCoreOnlyCommit(paths) {
		return nil
	}

	var primaryAttempted bool
	var primaryErr error
	if n.dynClient != nil {
		primaryAttempted = true
		primaryErr = n.patchFluxReconcileAnnotations(ctx)
	}

	var secondaryAttempted bool
	var secondaryErr error
	if n.webhookURL != "" {
		secondaryAttempted = true
		_, secondaryErr = n.postWebhook(ctx, n.webhookURL, revision, tenantID, paths)
	} else if n.dynClient != nil && n.webhookBaseURL != "" && n.receiverName != "" {
		secondaryAttempted = true
		secondaryErr = n.postDynamicReceiverWebhook(ctx, revision, tenantID, paths)
	}

	if !primaryAttempted && !secondaryAttempted {
		return nil
	}
	if primaryAttempted && primaryErr == nil {
		if secondaryErr != nil {
			log.Printf("flux receiver webhook notify warning: %v", secondaryErr)
		}
		return nil
	}
	if !primaryAttempted {
		return secondaryErr
	}
	if secondaryAttempted && secondaryErr == nil {
		log.Printf("flux reconcile annotation patch warning: %v", primaryErr)
		return nil
	}
	if secondaryErr != nil {
		return errors.Join(primaryErr, secondaryErr)
	}
	return primaryErr
}

func (n *FluxNotifier) patchFluxReconcileAnnotations(ctx context.Context) error {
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

	patchPayload, err := json.Marshal(map[string]any{
		"metadata": map[string]any{
			"annotations": map[string]string{
				"reconcile.fluxcd.io/requestedAt": time.Now().UTC().Format(time.RFC3339Nano),
			},
		},
	})
	if err != nil {
		return err
	}

	if _, err := n.dynClient.Resource(gvrFluxGitRepository).Namespace(fluxNS).Patch(
		ctx, sourceName, types.MergePatchType, patchPayload, metav1.PatchOptions{},
	); err != nil {
		return fmt.Errorf("patch GitRepository/%s: %w", sourceName, err)
	}
	if _, err := n.dynClient.Resource(gvrFluxKustomization).Namespace(fluxNS).Patch(
		ctx, ksName, types.MergePatchType, patchPayload, metav1.PatchOptions{},
	); err != nil {
		return fmt.Errorf("patch Kustomization/%s: %w", ksName, err)
	}
	return nil
}

func (n *FluxNotifier) postDynamicReceiverWebhook(ctx context.Context, revision, tenantID string, paths []string) error {
	webhookPath, err := n.resolveWebhookPath(ctx, false)
	if err != nil {
		return err
	}
	targetURL := strings.TrimRight(n.webhookBaseURL, "/") + "/" + strings.TrimLeft(webhookPath, "/")
	statusCode, postErr := n.postWebhook(ctx, targetURL, revision, tenantID, paths)
	if statusCode == http.StatusNotFound {
		webhookPath, err = n.resolveWebhookPath(ctx, true)
		if err != nil {
			return err
		}
		targetURL = strings.TrimRight(n.webhookBaseURL, "/") + "/" + strings.TrimLeft(webhookPath, "/")
		_, postErr = n.postWebhook(ctx, targetURL, revision, tenantID, paths)
	}
	return postErr
}

func (n *FluxNotifier) resolveWebhookPath(ctx context.Context, refresh bool) (string, error) {
	n.mu.Lock()
	cached := n.cachedWebhookPath
	if refresh {
		n.cachedWebhookPath = ""
		cached = ""
	}
	n.mu.Unlock()
	if cached != "" {
		return cached, nil
	}

	fluxNS := strings.TrimSpace(n.fluxNamespace)
	if fluxNS == "" {
		fluxNS = DefaultFluxNamespace
	}
	obj, err := n.dynClient.Resource(gvrFluxReceiver).Namespace(fluxNS).Get(ctx, n.receiverName, metav1.GetOptions{})
	if err != nil {
		return "", fmt.Errorf("get Receiver/%s: %w", n.receiverName, err)
	}
	webhookPath, _, _ := unstructured.NestedString(obj.Object, "status", "webhookPath")
	webhookPath = strings.TrimSpace(webhookPath)
	if webhookPath == "" {
		return "", fmt.Errorf("receiver %s has empty status.webhookPath", n.receiverName)
	}
	n.mu.Lock()
	n.cachedWebhookPath = webhookPath
	n.mu.Unlock()
	return webhookPath, nil
}

func (n *FluxNotifier) postWebhook(ctx context.Context, targetURL, revision, tenantID string, paths []string) (int, error) {
	payload := FluxWebhookPayload{
		Revision: revision,
		TenantID: tenantID,
		Paths:    paths,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(body))
	if err != nil {
		return 0, err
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
		return 0, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode >= http.StatusBadRequest {
		return resp.StatusCode, fmt.Errorf("flux webhook returned status %d", resp.StatusCode)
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
