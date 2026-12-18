package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/ark-cloud-os/ark-control-plane/pkg/adapters"
	"github.com/ark-cloud-os/ark-control-plane/pkg/auth"
	"github.com/ark-cloud-os/ark-control-plane/pkg/gitengine"
	"github.com/ark-cloud-os/ark-control-plane/pkg/images"
	"github.com/ark-cloud-os/ark-control-plane/pkg/jevbridge"
	"github.com/ark-cloud-os/ark-control-plane/pkg/validator"
	"github.com/ark-cloud-os/ark-control-plane/pkg/watchdog"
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
	if s.cpObserver != nil {
		s.cpObserver.OnSimulateCherryPick(impact.SourceRevisionId, impact.HeadRevisionId, req.Msg.TargetName, impact.SafeDryRunPassed, impact.ConflictCode)
	}
	return connect.NewResponse(&arkv1.SimulateCherryPickRestoreResponse{Impact: impact}), nil
}

func (s *services) ExecuteCherryPickRestore(
	ctx context.Context,
	req *connect.Request[arkv1.ExecuteCherryPickRestoreRequest],
) (*connect.Response[arkv1.ExecuteCherryPickRestoreResponse], error) {
	expectedHead := strings.TrimSpace(req.Msg.ExpectedHeadRevisionId)
	if expectedHead == "" {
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
	if impact.HeadRevisionId != "" && impact.HeadRevisionId != expectedHead {
		if s.stagedObserver != nil {
			s.stagedObserver.OnStaleHead("cp-" + req.Msg.TargetName)
		}
		return nil, connect.NewError(connect.CodeAborted, gitengine.ErrStaleHeadRevision)
	}
	if !impact.SafeDryRunPassed {
		code := connect.CodeFailedPrecondition
		switch impact.ConflictCode {
		case "IP_CONFLICT":
			code = connect.CodeAlreadyExists
		case "OWNER_CONFLICT":
			code = connect.CodePermissionDenied
		case "RESERVED_NAME", "VPC_NOT_FOUND", "SUBNET_NOT_FOUND", "SUBNET_PARENT_VPC_NOT_FOUND":
			code = connect.CodeInvalidArgument
		}
		return nil, connect.NewError(code, fmt.Errorf("%s: %s", impact.ConflictCode, impact.BlockerReason))
	}

	tenant := adapters.NormalizeTenant(req.Msg.TenantId)
	manifestPath, err := adapters.ManifestPath(tenant, resKind, req.Msg.TargetName)
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	var preGitFiles map[string][]byte
	if s.engine != nil {
		var fErr error
		preGitFiles, fErr = s.engine.CurrentTreeFiles()
		if fErr != nil {
			return nil, connect.NewError(connect.CodeInternal, fErr)
		}
	}
	approvedNS, nsFail := s.validator.ValidateTenantNamespaces(ctx, []*arkv1.TransactionOperation{op}, preGitFiles)
	if nsFail != nil {
		return nil, connect.NewError(connect.CodePermissionDenied, fmt.Errorf("%s: %s", nsFail.ErrorCode, nsFail.ErrorMessage))
	}
	if _, uErr := s.findUnsettledTargetConflict([]*arkv1.TransactionOperation{op}); uErr != nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, uErr)
	}
	newClaims, oldRetained := s.collectBatchIPClaims([]*arkv1.TransactionOperation{op})
	var cloneHandles []func(bool)
	var cloneReservations []images.CloneReservation
	var releaseRestoredSecret func()
	if resKind == arkv1.ResourceKind_RESOURCE_KIND_VIRTUAL_MACHINE && op.Action != arkv1.OperationAction_OPERATION_ACTION_DELETE {
		if ciSecretName := adapters.ExtractVMCloudInitSecretName(rawBytes); ciSecretName != "" && s.cloudInitMgr != nil {
			relSec, sErr := s.cloudInitMgr.VerifyAndReserveExistingSecret(ctx, tenant, req.Msg.TargetName, ciSecretName)
			if sErr != nil {
				return nil, connect.NewError(connect.CodeFailedPrecondition, sErr)
			}
			releaseRestoredSecret = relSec
		}
		if doc, parseErr := adapters.ParseManifest(rawBytes); parseErr == nil {
			var cErr error
			cloneHandles, cloneReservations, cErr = s.reserveCloneImagesForVMDoc(tenant, req.Msg.TargetName, doc)
			if cErr != nil {
				if releaseRestoredSecret != nil {
					releaseRestoredSecret()
				}
				return nil, cErr
			}
		}
	}
	batchRes, err := s.store.ReserveBatchIPs(newClaims, oldRetained)
	if err != nil {
		if releaseRestoredSecret != nil {
			releaseRestoredSecret()
		}
		for _, fn := range cloneHandles {
			fn(false)
		}
		return nil, connect.NewError(connect.CodeAlreadyExists, fmt.Errorf("IP_CONFLICT: %w", err))
	}
	committed := false
	defer func() {
		if !committed {
			if releaseRestoredSecret != nil {
				releaseRestoredSecret()
			}
			for _, fn := range cloneHandles {
				fn(false)
			}
			s.store.AbortBatchReservation(batchRes)
		}
	}()

	desiredIPs := extractClaimIPList(newClaims)
	priorIPs := extractClaimIPList(oldRetained)
	ownerID := req.Msg.TargetName
	if w, ok := s.store.GetWorkload(tenant, req.Msg.TargetName); ok {
		ownerID = w.Id
	}

	kindLabel := adapters.KindDisplayName(resKind)
	title := fmt.Sprintf("Cherry-pick restore %s %s from rev %s", kindLabel, req.Msg.TargetName, shortRev(impact.SourceRevisionId))
	actionItems := []*arkv1.ActionItem{{
		ActionType: arkv1.ActionType_ACTION_TYPE_CHERRY_PICK_RESTORE,
		BadgeLabel: "CHERRY-PICK",
		TargetKind: kindLabel,
		TargetName: req.Msg.TargetName,
		Summary:    title,
		Deltas:     impact.Deltas,
		StateLabel: "Reconciling",
	}}

	id := auth.FromContext(ctx)
	sourceIP := sourceIPFromContext(ctx)
	batchID := newRuntimeBatchID("cp-" + req.Msg.TargetName)
	var pendingRec watchdog.PendingBatchRecord
	reconcileStart := time.Now()

	var committedPaths []string
	var leaseUnsettledErr error
	onLeaseAcquired := func() {
		if _, uErr := s.findUnsettledTargetConflict([]*arkv1.TransactionOperation{op}); uErr != nil {
			leaseUnsettledErr = uErr
			return
		}
		if s.cpObserver != nil {
			s.cpObserver.OnAcquireCherryPickLease(req.Msg.TargetName, firstStringOrNone(desiredIPs), firstStringOrNone(priorIPs))
		}
	}

	ev, rev, preHead, err := s.engine.CommitWithLeaseCheck(
		ctx,
		id.Actor,
		sourceIP,
		tenant,
		expectedHead,
		title,
		arkv1.ActivityStatus_ACTIVITY_STATUS_RECONCILING,
		"",
		impact.Timing,
		onLeaseAcquired,
		func(curHead string, currentFiles map[string][]byte, lastCommitForPath func(string) string) (*gitengine.LeaseCommitResult, error) {
			if leaseUnsettledErr != nil {
				return nil, leaseUnsettledErr
			}
			if curRaw, ok := currentFiles[manifestPath]; ok && bytes.Equal(curRaw, rawBytes) {
				return nil, gitengine.ErrNoDiffWithHead
			}
			var priorYAML []byte
			if curRaw, ok := currentFiles[manifestPath]; ok {
				priorYAML = append([]byte(nil), curRaw...)
				if len(priorIPs) == 0 {
					priorIPs = extractManifestIPs(priorYAML)
				}
			}
			var specMap map[string]any
			if op.Spec != nil {
				specMap = op.Spec.AsMap()
			}
			leasePathWasInGit := func(p string) bool {
				return lastCommitForPath != nil && lastCommitForPath(p) != ""
			}
			if netErr := s.validateOpClusterNetworks(op, specMap, currentFiles, nil, nil, nil, leasePathWasInGit); netErr != nil {
				return nil, netErr
			}
			pendingRec = watchdog.PendingBatchRecord{
				BatchID:       batchID,
				Origin:        "CherryPick",
				Mode:          "CHERRY_PICK",
				TenantID:      tenant,
				Actor:         id.Actor,
				SourceIP:      sourceIP,
				PreBatchRevID: curHead,
				IsCherryPick:  true,
				Members: []watchdog.BatchMember{
					{
						OperationID: op.OperationId,
						TenantID:    tenant,
						Kind:        resKind,
						Name:        req.Msg.TargetName,
						OwnerID:     ownerID,
						Action:      op.Action,
						IP:          firstStringOrEmpty(desiredIPs),
						IPs:         desiredIPs,
						PriorIP:     firstStringOrEmpty(priorIPs),
						PriorIPs:    priorIPs,
						PriorYAML:   priorYAML,
						Actor:       id.Actor,
						SourceIP:    sourceIP,
						Spec:        specMap,
					},
				},
			}
			rawPending, mErr := json.Marshal(pendingRec)
			if mErr != nil {
				return nil, mErr
			}
			bundleOps := []gitengine.BundleOp{{Path: manifestPath, Content: rawBytes}}
			committedPaths = []string{manifestPath}
			if op.Action != arkv1.OperationAction_OPERATION_ACTION_DELETE && adapters.IsNamespacedResourceKind(resKind) {
				emittedNS := make(map[string]bool)
				if nsErr := maybePrependNamespaceOp(tenant, currentFiles, approvedNS, s.store, emittedNS, &bundleOps, &committedPaths); nsErr != nil {
					return nil, nsErr
				}
			}
			return &gitengine.LeaseCommitResult{
				Ops:            bundleOps,
				Actions:        actionItems,
				PendingBatchID: batchID,
				PendingBatch:   rawPending,
				OnCommitted: func(_ string, postFiles map[string][]byte) {
					if s.imageReg != nil {
						s.imageReg.SyncGitReferencesAndRelease(postFiles, cloneReservations)
					} else {
						for _, fn := range cloneHandles {
							fn(true)
						}
					}
					cloneHandles = nil
					if releaseRestoredSecret != nil {
						releaseRestoredSecret()
						releaseRestoredSecret = nil
					}
				},
			}, nil
		},
	)
	if err != nil {
		if errors.Is(err, gitengine.ErrStaleHeadRevision) {
			return nil, connect.NewError(connect.CodeAborted, err)
		}
		if errors.Is(err, ErrClusterNetworkOwnerConflict) {
			return nil, connect.NewError(connect.CodePermissionDenied, err)
		}
		if isClusterNetworkInvalidArgErr(err) {
			return nil, connect.NewError(connect.CodeInvalidArgument, err)
		}
		if errors.Is(err, ErrClusterNetworkConflict) {
			return nil, connect.NewError(connect.CodeAlreadyExists, err)
		}
		if errors.Is(err, gitengine.ErrNoDiffWithHead) || errors.Is(err, ErrUnsettledDeletePending) || errors.Is(err, ErrUnsettledTransactionPending) {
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

	pendingRec.PreBatchRevID = preHead
	pendingRec.CommitRevID = rev.Id
	if s.batchWatchdog != nil {
		s.store.MarkBatchReservationCommitted(batchRes)
	} else {
		s.store.CommitBatchReservation(batchRes)
	}
	s.applyOpToStore(op, rev)
	s.gcCloudInitForTenants(ctx, map[string]struct{}{tenant: {}})
	committed = true

	if s.cpObserver != nil {
		s.cpObserver.OnCommitCherryPickUnderLease(req.Msg.TargetName, rev.Id)
	}
	if s.simulateCrashBeforeWatchdog != nil && s.simulateCrashBeforeWatchdog.Load() {
		if s.cpObserver != nil {
			s.cpObserver.OnPostCommitCrashBeforeWatchdog(pendingRec.BatchID)
		}
	} else if s.batchWatchdog != nil {
		_ = s.batchWatchdog.RegisterCommittedBatch(pendingRec, batchRes)
	}

	s.publishTopologyForExtraOps([]*arkv1.TransactionOperation{op})
	s.store.RecordActivity(ev)
	if len(committedPaths) == 0 {
		committedPaths = []string{manifestPath}
	}
	s.notifyPostCommit(ctx, rev.Id, tenant, committedPaths)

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

	headRev, err := s.engine.HeadRevision()
	if err != nil {
		return nil, resKind, nil, nil, connect.NewError(connect.CodeInternal, err)
	}

	snapRaw, snapDoc, resolvedRev, err := s.engine.ExtractResourceAtRevision(tenant, sourceRevID, resKind, targetName)
	if errors.Is(err, gitengine.ErrRevisionNotFound) || errors.Is(err, gitengine.ErrResourceNotFound) {
		return nil, resKind, nil, nil, connect.NewError(connect.CodeNotFound, err)
	}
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

	var gitFiles map[string][]byte
	if s.engine != nil {
		var fErr error
		gitFiles, fErr = s.engine.CurrentTreeFiles()
		if fErr != nil {
			return nil, resKind, nil, nil, connect.NewError(connect.CodeInternal, fErr)
		}
	}
	valid, timing, results, _ := s.validator.ValidateOperationsOrderedWithGit(validator.WithRestoreSecretValidation(ctx), []*arkv1.TransactionOperation{op}, gitFiles, s.pathWasInGit)
	var netConflictCode string
	var netConflictMsg string
	if gitFiles != nil {
		if netErr := s.validateOpClusterNetworks(op, snapDoc.Spec, gitFiles, nil, nil, nil, s.pathWasInGit); netErr != nil {
			valid = false
			netConflictCode = clusterNetworkErrorCode(netErr)
			netConflictMsg = netErr.Error()
		}
	}
	headAfter, hErr := s.engine.HeadRevision()
	if hErr != nil {
		return nil, resKind, nil, nil, connect.NewError(connect.CodeInternal, hErr)
	}
	if headAfter != headRev {
		return nil, resKind, nil, nil, connect.NewError(connect.CodeAborted, fmt.Errorf("STALE_HEAD_REVISION: expected %s, got %s", headRev, headAfter))
	}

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
	if _, uErr := s.findUnsettledTargetConflict([]*arkv1.TransactionOperation{op}); uErr != nil {
		impact.SafeDryRunPassed = false
		if errors.Is(uErr, ErrUnsettledDeletePending) {
			impact.ConflictCode = "RESOURCE_UNSETTLED_DELETE"
		} else {
			impact.ConflictCode = "RESOURCE_UNSETTLED_TX"
		}
		impact.BlockerReason = uErr.Error()
	} else if netConflictCode != "" {
		impact.SafeDryRunPassed = false
		impact.ConflictCode = netConflictCode
		impact.BlockerReason = netConflictMsg
	} else if !valid {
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
