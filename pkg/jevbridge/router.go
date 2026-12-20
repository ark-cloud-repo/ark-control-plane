package jevbridge

import (
	"context"
	"errors"
	"strings"

	"github.com/ark-cloud-os/ark-control-plane/pkg/adapters"
	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
)

const (
	ActiveRouteLegacy        = "legacy-fallback"
	ActiveRouteDeterministic = "deterministic-local"
)

type Compiler interface {
	Compile(ctx context.Context, store *cache.Store, tenant, prompt string) (*CompileResult, error)
}

type HarnessEndpointResolver func(ctx context.Context) (endpoint string, authToken string, active bool)

type Router struct {
	harnessResolver HarnessEndpointResolver
	legacyClient    *Client
}

func NewRouter(legacy *Client, resolver HarnessEndpointResolver) *Router {
	return &Router{
		harnessResolver: resolver,
		legacyClient:    legacy,
	}
}

func (r *Router) ActiveEndpoint(ctx context.Context) string {
	if r == nil {
		return ActiveRouteDeterministic
	}
	if r.harnessResolver != nil {
		if ep, tok, ok := r.harnessResolver(ctx); ok && strings.TrimSpace(ep) != "" && strings.TrimSpace(tok) != "" {
			return strings.TrimSpace(ep)
		}
	}
	if r.legacyClient != nil && strings.TrimSpace(r.legacyClient.endpoint) != "" {
		return ActiveRouteLegacy
	}
	return ActiveRouteDeterministic
}

func (r *Router) Compile(ctx context.Context, store *cache.Store, tenant, prompt string) (*CompileResult, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	trimmed := strings.TrimSpace(prompt)
	if trimmed == "" {
		return nil, ErrEmptyPrompt
	}
	normTenant := adapters.NormalizeTenant(tenant)
	tctx := BuildTenantContext(store, normTenant)

	fallbackReason := "ai-jev-mcp endpoint not configured"

	if r != nil && r.harnessResolver != nil {
		if ep, tok, ok := r.harnessResolver(ctx); ok && strings.TrimSpace(ep) != "" && strings.TrimSpace(tok) != "" {
			harnessClient := NewClientWithToken(ep, tok)
			res, err := harnessClient.callMCP(ctx, store, normTenant, trimmed, tctx)
			if err == nil {
				return res, nil
			}
			if !errors.Is(err, errMCPFallback) || (ctx != nil && ctx.Err() != nil) {
				return nil, err
			}
			fallbackReason = err.Error()
		}
	}

	if r != nil && r.legacyClient != nil && strings.TrimSpace(r.legacyClient.endpoint) != "" {
		res, err := r.legacyClient.callMCP(ctx, store, normTenant, trimmed, tctx)
		if err == nil {
			return res, nil
		}
		if !errors.Is(err, errMCPFallback) || (ctx != nil && ctx.Err() != nil) {
			return nil, err
		}
		fallbackReason = err.Error()
	}

	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	return compileDeterministic(store, normTenant, trimmed, tctx, fallbackReason)
}
