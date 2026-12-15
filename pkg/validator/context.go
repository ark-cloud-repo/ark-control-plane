package validator

import "context"

type stagedVPCsKey struct{}

func WithStagedVPCs(ctx context.Context, vpcs map[string]bool) context.Context {
	if len(vpcs) == 0 {
		return ctx
	}
	cp := make(map[string]bool, len(vpcs))
	for k, v := range vpcs {
		if v {
			cp[k] = true
		}
	}
	return context.WithValue(ctx, stagedVPCsKey{}, cp)
}

func StagedVPCsFromContext(ctx context.Context) map[string]bool {
	if ctx == nil {
		return nil
	}
	vpcs, _ := ctx.Value(stagedVPCsKey{}).(map[string]bool)
	return vpcs
}
