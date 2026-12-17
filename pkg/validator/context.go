package validator

import (
	"context"
	"strings"
)

type stagedVPCsKey struct{}

func WithStagedVPCs(ctx context.Context, vpcs map[string]string) context.Context {
	if len(vpcs) == 0 {
		return ctx
	}
	cp := make(map[string]string, len(vpcs))
	for k, owner := range vpcs {
		if strings.TrimSpace(k) != "" && strings.TrimSpace(owner) != "" {
			cp[strings.TrimSpace(k)] = strings.TrimSpace(owner)
		}
	}
	if len(cp) == 0 {
		return ctx
	}
	return context.WithValue(ctx, stagedVPCsKey{}, cp)
}

func StagedVPCsFromContext(ctx context.Context) map[string]string {
	if ctx == nil {
		return nil
	}
	vpcs, _ := ctx.Value(stagedVPCsKey{}).(map[string]string)
	return vpcs
}
