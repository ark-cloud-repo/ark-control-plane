package server

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"connectrpc.com/connect"
	"github.com/ark-cloud-os/ark-control-plane/pkg/adapters"
	"github.com/ark-cloud-os/ark-control-plane/pkg/jevbridge"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
)

func (s *services) CompileIntent(
	ctx context.Context,
	req *connect.Request[arkv1.CompileIntentRequest],
) (*connect.Response[arkv1.CompileIntentResponse], error) {
	prompt := strings.TrimSpace(req.Msg.Prompt)
	if prompt == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, jevbridge.ErrEmptyPrompt)
	}
	tenant := adapters.NormalizeTenant(req.Msg.TenantId)

	bridge := s.jevBridge
	if bridge == nil {
		bridge = jevbridge.NewClient("")
	}

	compiled, err := bridge.Compile(ctx, s.store, tenant, prompt)
	if err != nil {
		if errors.Is(err, jevbridge.ErrEmptyPrompt) ||
			errors.Is(err, jevbridge.ErrBlockedResource) ||
			errors.Is(err, jevbridge.ErrTooManyOperations) ||
			errors.Is(err, jevbridge.ErrInvalidIntent) {
			return nil, connect.NewError(connect.CodeInvalidArgument, err)
		}
		return nil, connect.NewError(connect.CodeInternal, err)
	}

	if err := enforceIntentSafetyLock(tenant, compiled.Operations); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}

	valid, timing, results, orderIDs := s.validator.ValidateOperationsOrdered(ctx, compiled.Operations)
	var headRev string
	if s.engine != nil {
		headRev, _ = s.engine.HeadRevision()
	}
	valResp := &arkv1.ValidateTransactionResponse{
		Valid:             valid,
		Timing:            timing,
		Results:           results,
		ExecutionOrderIds: orderIDs,
		HeadRevisionId:    headRev,
	}

	preview := compiled.GhostPreview
	if preview == nil {
		preview = &arkv1.GhostBlueprintPreview{}
	}
	preview.StagedOnly = true
	preview.AutoCommit = false
	preview.RequiresConfirmation = true
	preview.HeadRevisionId = headRev
	if s.ghostDrafts != nil {
		if draftID, digest, regErr := s.ghostDrafts.Register(tenant, headRev, compiled.Operations, valid); regErr == nil {
			preview.GhostDraftId = draftID
			preview.OperationsDigest = digest
		}
	}

	return connect.NewResponse(&arkv1.CompileIntentResponse{
		Mode:           arkv1.TransactionMode_TRANSACTION_MODE_STAGED,
		Comment:        compiled.Comment,
		Operations:     compiled.Operations,
		GhostPreview:   preview,
		Validation:     valResp,
		EngineSource:   compiled.EngineSource,
		ModelId:        compiled.ModelID,
		FallbackReason: compiled.FallbackReason,
	}), nil
}

func enforceIntentSafetyLock(tenant string, ops []*arkv1.TransactionOperation) error {
	if len(ops) == 0 {
		return fmt.Errorf("intent produced no operations")
	}
	for i, op := range ops {
		if op == nil {
			return fmt.Errorf("operation[%d] is nil", i)
		}
		switch op.Kind {
		case arkv1.ResourceKind_RESOURCE_KIND_NODE_ROLES,
			arkv1.ResourceKind_RESOURCE_KIND_PLUGIN,
			arkv1.ResourceKind_RESOURCE_KIND_UNSPECIFIED:
			return fmt.Errorf("%w: operation[%d] kind %s", jevbridge.ErrBlockedResource, i, op.Kind.String())
		}
		op.TenantId = tenant
	}
	return nil
}
