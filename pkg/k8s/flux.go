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
	"net/http"
	"strings"
	"time"

	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/config"
	githttp "github.com/go-git/go-git/v5/plumbing/transport/http"
)

type FluxWebhookPayload struct {
	Revision string   `json:"revision"`
	TenantID string   `json:"tenant_id"`
	Paths    []string `json:"paths,omitempty"`
}

type FluxNotifier struct {
	webhookURL string
	secret     []byte
	client     *http.Client
}

func NewFluxNotifier(webhookURL, secret string) *FluxNotifier {
	return &FluxNotifier{
		webhookURL: strings.TrimSpace(webhookURL),
		secret:     []byte(secret),
		client:     &http.Client{Timeout: 10 * time.Second},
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
		webhookURL: strings.TrimSpace(webhookURL),
		secret:     []byte(secret),
		client:     client,
	}, nil
}

func (n *FluxNotifier) Notify(ctx context.Context, revision, tenantID string, paths []string) error {
	if n == nil || n.webhookURL == "" {
		return nil
	}
	payload := FluxWebhookPayload{
		Revision: revision,
		TenantID: tenantID,
		Paths:    paths,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, n.webhookURL, bytes.NewReader(body))
	if err != nil {
		return err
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
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode >= http.StatusBadRequest {
		return fmt.Errorf("flux webhook returned status %d", resp.StatusCode)
	}
	return nil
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
