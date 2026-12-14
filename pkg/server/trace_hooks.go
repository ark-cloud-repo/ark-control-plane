package server

import (
	"github.com/ark-cloud-os/ark-control-plane/pkg/cache"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
)

type StagedTraceObserver interface {
	OnCompileGhostIntent(draftID, actor, tenant, headRev string, ops []*arkv1.TransactionOperation)
	OnValidateGhostBlueprint(draftID, headRev string, ops []*arkv1.TransactionOperation)
	OnRevalidateGhostDraft(draftID, headRev string, ops []*arkv1.TransactionOperation)
	OnRejectGhostWithoutID(actor string, ops []*arkv1.TransactionOperation)
	OnConfirmGhostBeginCommit(draftID string)
	OnStartImmediateOp(batchID string, ops []*arkv1.TransactionOperation, headRev string)
	OnSubmitStagedCart(batchID string, ops []*arkv1.TransactionOperation, headRev string)
	OnAcquireOpLock(batchID, target string, res *cache.BatchReservation, ops []*arkv1.TransactionOperation)
	OnAbortLockConflict(batchID, target string)
	OnAcquireGitLease(batchID string)
	OnStaleHead(batchID string)
	OnAbortGitCommitFailure(batchID string)
	OnCommitBatchUnderLease(batchID, commitRevID string, ops []*arkv1.TransactionOperation)
	OnPostCommitCrashBeforeWatchdog(batchID string)
}

type CherryPickTraceObserver interface {
	OnScrubRevisionSnapshot(sourceRevID, headRevID string)
	OnSimulateCherryPick(sourceRevID, headRevID, target string, ok bool, conflict string)
	OnAcquireCherryPickLease(target, desiredIP, prevIP string)
	OnCommitCherryPickUnderLease(target, commitRevID string)
	OnPostCommitCrashBeforeWatchdog(batchID string)
}
