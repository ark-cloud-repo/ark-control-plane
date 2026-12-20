package server

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"connectrpc.com/connect"
	"github.com/ark-cloud-os/ark-control-plane/pkg/adapters"
	"github.com/ark-cloud-os/ark-control-plane/pkg/auth"
	"github.com/ark-cloud-os/ark-control-plane/pkg/jevbridge"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
)

func contextConnectError(err error) error {
	if errors.Is(err, context.DeadlineExceeded) {
		return connect.NewError(connect.CodeDeadlineExceeded, err)
	}
	return connect.NewError(connect.CodeCanceled, err)
}

func (s *services) CompileIntent(
	ctx context.Context,
	req *connect.Request[arkv1.CompileIntentRequest],
) (*connect.Response[arkv1.CompileIntentResponse], error) {
	if err := ctx.Err(); err != nil {
		return nil, contextConnectError(err)
	}
	prompt := strings.TrimSpace(req.Msg.Prompt)
	if prompt == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, jevbridge.ErrEmptyPrompt)
	}
	tenant := adapters.NormalizeTenant(req.Msg.TenantId)

	var headBeforeRead string
	if s.engine != nil {
		var hErr error
		headBeforeRead, hErr = s.engine.HeadRevision()
		if hErr != nil {
			return nil, connect.NewError(connect.CodeInternal, hErr)
		}
	}

	var bridge jevbridge.Compiler = s.jevCompiler
	if bridge == nil && s.jevBridge != nil {
		bridge = s.jevBridge
	}
	if bridge == nil {
		bridge = jevbridge.NewClient("")
	}

	compiled, err := bridge.Compile(ctx, s.store, tenant, prompt)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return nil, connect.NewError(connect.CodeCanceled, err)
		}
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, connect.NewError(connect.CodeDeadlineExceeded, err)
		}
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

	for _, op := range compiled.Operations {
		if op.Action == arkv1.OperationAction_OPERATION_ACTION_UPDATE && strings.TrimSpace(op.ExpectedResourceRevisionId) == "" {
			if s.engine != nil {
				if p, pErr := adapters.ManifestPath(tenant, op.Kind, op.TargetName); pErr == nil {
					if rev, _ := s.engine.LastCommitForPath(p); rev != "" {
						op.ExpectedResourceRevisionId = rev
					}
				}
			}
			if strings.TrimSpace(op.ExpectedResourceRevisionId) == "" {
				op.ExpectedResourceRevisionId = headBeforeRead
			}
		}
	}

	valid, timing, results, orderIDs := s.validator.ValidateOperationsOrdered(ctx, compiled.Operations)
	if s.engine != nil {
		headAfterRead, hErr := s.engine.HeadRevision()
		if hErr != nil {
			return nil, connect.NewError(connect.CodeInternal, hErr)
		}
		if headAfterRead != headBeforeRead {
			return nil, connect.NewError(connect.CodeAborted, fmt.Errorf("STALE_HEAD_REVISION: expected %s, got %s", headBeforeRead, headAfterRead))
		}
	}

	valResp := &arkv1.ValidateTransactionResponse{
		Valid:             valid,
		Timing:            timing,
		Results:           results,
		ExecutionOrderIds: orderIDs,
		HeadRevisionId:    headBeforeRead,
	}

	preview := compiled.GhostPreview
	if preview == nil {
		preview = &arkv1.GhostBlueprintPreview{}
	}
	preview.StagedOnly = true
	preview.AutoCommit = false
	preview.RequiresConfirmation = true
	preview.HeadRevisionId = headBeforeRead

	if err := ctx.Err(); err != nil {
		return nil, contextConnectError(err)
	}

	id := auth.FromContext(ctx)
	if s.ghostDrafts != nil {
		draftID, digest, regErr := s.ghostDrafts.Register(id.Actor, tenant, headBeforeRead, compiled.Operations, valid)
		if regErr != nil {
			return nil, connect.NewError(connect.CodeInternal, regErr)
		}
		for _, op := range compiled.Operations {
			op.SourceGhostDraftId = draftID
		}
		preview.GhostDraftId = draftID
		preview.OperationsDigest = digest
		valResp.GhostDraftId = draftID
		valResp.OperationsDigest = digest
	}

	if s.stagedObserver != nil && preview.GhostDraftId != "" {
		s.stagedObserver.OnCompileGhostIntent(preview.GhostDraftId, id.Actor, tenant, headBeforeRead, compiled.Operations)
		if valid {
			s.stagedObserver.OnValidateGhostBlueprint(preview.GhostDraftId, headBeforeRead, compiled.Operations)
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
