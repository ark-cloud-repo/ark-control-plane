package server

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/ark-cloud-os/ark-control-plane/pkg/adapters"
	"github.com/ark-cloud-os/ark-control-plane/pkg/auth"
	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	"github.com/ark-cloud-os/ark-control-plane/pkg/gitengine"
	"github.com/ark-cloud-os/ark-control-plane/pkg/jevbridge"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
	"google.golang.org/protobuf/types/known/structpb"
)

func (s *services) SimulateCherryPickRestore(
	ctx context.Context,
	req *connect.Request[arkv1.SimulateCherryPickRestoreRequest],
) (*connect.Response[arkv1.SimulateCherryPickRestoreResponse], error) {
	impact, _, _, _, err := s.evaluateCherryPick(
		ctx,
		req.Msg.TenantId,
		req.Msg.SourceRevisionId,
		req.Msg.ResourceKind,
		req.Msg.TargetName,
	)
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(&arkv1.SimulateCherryPickRestoreResponse{Impact: impact}), nil
}

func (s *services) ExecuteCherryPickRestore(
	ctx context.Context,
	req *connect.Request[arkv1.ExecuteCherryPickRestoreRequest],
) (*connect.Response[arkv1.ExecuteCherryPickRestoreResponse], error) {
	if strings.TrimSpace(req.Msg.ExpectedHeadRevisionId) == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("expected_head_revision_id is required"))
	}
	impact, resKind, op, rawBytes, err := s.evaluateCherryPick(
		ctx,
		req.Msg.TenantId,
		req.Msg.SourceRevisionId,
		req.Msg.ResourceKind,
		req.Msg.TargetName,
	)
	if err != nil {
		return nil, err
	}
	if !impact.SafeDryRunPassed {
		code := connect.CodeFailedPrecondition
		if impact.ConflictCode == "IP_CONFLICT" {
			code = connect.CodeAlreadyExists
		}
		return nil, connect.NewError(code, fmt.Errorf("%s: %s", impact.ConflictCode, impact.BlockerReason))
	}

	tenant := adapters.NormalizeTenant(req.Msg.TenantId)
	newClaims, oldRetained := s.collectBatchIPClaims([]*arkv1.TransactionOperation{op})
	batchRes, err := s.store.ReserveBatchIPs(newClaims, oldRetained)
	if err != nil {
		return nil, connect.NewError(connect.CodeAlreadyExists, fmt.Errorf("IP_CONFLICT: %w", err))
	}
	committed := false
	defer func() {
		if !committed {
			s.store.AbortBatchReservation(batchRes)
		}
	}()

	kindLabel := adapters.KindDisplayName(resKind)
	title := fmt.Sprintf("Cherry-pick restore %s %s from rev %s", kindLabel, req.Msg.TargetName, shortRev(impact.SourceRevisionId))
	actionItems := []*arkv1.ActionItem{{
		ActionType: arkv1.ActionType_ACTION_TYPE_CHERRY_PICK_RESTORE,
		BadgeLabel: "CHERRY-PICK",
		TargetKind: kindLabel,
		TargetName: req.Msg.TargetName,
		Summary:    title,
		Deltas:     impact.Deltas,
		StateLabel: "Restored",
	}}

	id := auth.FromContext(ctx)
	reconcileStart := time.Now()
	ev, rev, err := s.engine.CommitSingleResourceForward(
		ctx,
		id.Actor,
		sourceIPFromContext(ctx),
		tenant,
		req.Msg.ExpectedHeadRevisionId,
		resKind,
		req.Msg.TargetName,
		rawBytes,
		title,
		impact.Timing,
		actionItems,
	)
	if err != nil {
		if errors.Is(err, gitengine.ErrStaleHeadRevision) {
			return nil, connect.NewError(connect.CodeAborted, err)
		}
		if errors.Is(err, gitengine.ErrNoDiffWithHead) {
			return nil, connect.NewError(connect.CodeFailedPrecondition, err)
		}
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	if impact.Timing != nil {
		impact.Timing.ReconcileMs = uint32(time.Since(reconcileStart).Milliseconds())
		if impact.Timing.ReconcileMs == 0 {
			impact.Timing.ReconcileMs = 1
		}
	}

	s.applyOpToStore(op, rev)
	committed = true
	s.store.FinalizeBatchReservation(batchRes)
	if isTopologyKind(op.Kind) {
		s.store.PublishTopology(tenant, "")
	}
	s.store.RecordActivity(ev)
	if p, pErr := adapters.ManifestPath(tenant, resKind, req.Msg.TargetName); pErr == nil {
		s.notifyPostCommit(ctx, rev.Id, tenant, []string{p})
	}

	return connect.NewResponse(&arkv1.ExecuteCherryPickRestoreResponse{
		RestoreEvent: ev,
		Receipt: &arkv1.MutationReceipt{
			Revision:   rev,
			Timing:     ev.Timing,
			ActivityId: ev.Id,
		},
	}), nil
}

func (s *services) evaluateCherryPick(
	ctx context.Context,
	tenantRaw, sourceRevID, kindRaw, targetName string,
) (*arkv1.CherryPickImpact, arkv1.ResourceKind, *arkv1.TransactionOperation, []byte, error) {
	tenant := adapters.NormalizeTenant(tenantRaw)
	resKind, err := gitengine.ParseResourceKind(kindRaw)
	if err != nil {
		return nil, arkv1.ResourceKind_RESOURCE_KIND_UNSPECIFIED, nil, nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	snapRaw, snapDoc, resolvedRev, err := s.engine.ExtractResourceAtRevision(tenant, sourceRevID, resKind, targetName)
	if errors.Is(err, gitengine.ErrRevisionNotFound) || errors.Is(err, gitengine.ErrResourceNotFound) {
		return nil, resKind, nil, nil, connect.NewError(connect.CodeNotFound, err)
	}
	if err != nil {
		return nil, resKind, nil, nil, connect.NewError(connect.CodeInternal, err)
	}

	headRev, err := s.engine.HeadRevision()
	if err != nil {
		return nil, resKind, nil, nil, connect.NewError(connect.CodeInternal, err)
	}

	_, headDoc, _, headErr := s.engine.ExtractResourceAtRevision(tenant, headRev, resKind, targetName)
	restoreAction := arkv1.CherryPickRestoreAction_CHERRY_PICK_RESTORE_ACTION_CREATE
	opAction := arkv1.OperationAction_OPERATION_ACTION_CREATE
	var deltas []*arkv1.FieldDelta
	var effects []string

	if headErr == nil && headDoc != nil {
		restoreAction = arkv1.CherryPickRestoreAction_CHERRY_PICK_RESTORE_ACTION_UPDATE
		opAction = arkv1.OperationAction_OPERATION_ACTION_UPDATE
		deltas = gitengine.ComputeSpecDeltas(headDoc.Spec, snapDoc.Spec)
		if len(deltas) == 0 {
			impact := &arkv1.CherryPickImpact{
				SourceRevisionId: resolvedRev,
				HeadRevisionId:   headRev,
				ResourceKind:     kindRaw,
				TargetName:       targetName,
				RestoreAction:    restoreAction,
				SafeDryRunPassed: false,
				ConflictCode:     "NO_DIFF_WITH_HEAD",
				BlockerReason:    "Target resource already matches current HEAD revision",
			}
			return impact, resKind, nil, snapRaw, nil
		}
		effects = append(effects, fmt.Sprintf("Update %s %s to revision %s spec while keeping unrelated resources untouched", snapDoc.Kind, targetName, shortRev(resolvedRev)))
	} else {
		deltas = gitengine.ComputeSpecDeltas(nil, snapDoc.Spec)
		effects = append(effects, fmt.Sprintf("Restore deleted %s %s from revision %s onto current HEAD", snapDoc.Kind, targetName, shortRev(resolvedRev)))
	}

	specStruct, err := structpb.NewStruct(jevbridge.NormalizeStructMap(snapDoc.Spec))
	if err != nil {
		return nil, resKind, nil, nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	op := &arkv1.TransactionOperation{
		OperationId: "op-cherry-pick-" + targetName,
		Action:      opAction,
		Kind:        resKind,
		TenantId:    tenant,
		TargetName:  targetName,
		Spec:        specStruct,
	}

	valid, timing, results, _ := s.validator.ValidateOperationsOrdered(ctx, []*arkv1.TransactionOperation{op})
	impact := &arkv1.CherryPickImpact{
		SourceRevisionId: resolvedRev,
		HeadRevisionId:   headRev,
		ResourceKind:     kindRaw,
		TargetName:       targetName,
		RestoreAction:    restoreAction,
		Deltas:           deltas,
		Effects:          effects,
		SafeDryRunPassed: valid,
		Timing:           timing,
	}
	if !valid {
		for _, r := range results {
			if !r.Passed {
				impact.ConflictCode = r.ErrorCode
				impact.BlockerReason = r.ErrorMessage
				break
			}
		}
	}
	return impact, resKind, op, snapRaw, nil
}

func shortRev(rev string) string {
	if len(rev) > 7 {
		return rev[:7]
	}
	return rev
}

var _ = cache.IPClaim{}
