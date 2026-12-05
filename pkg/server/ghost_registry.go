package server

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect"
	"github.com/ark-cloud-os/ark-control-plane/pkg/adapters"
	"github.com/ark-cloud-os/ark-control-plane/pkg/jevbridge"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
)

const (
	ghostDraftTTL        = 15 * time.Minute
	ghostReplayRetention = 15 * time.Minute
)

type GhostDraftStatus string

const (
	GhostDraftIssued   GhostDraftStatus = "Issued"
	GhostDraftInFlight GhostDraftStatus = "InFlight"
	GhostDraftConsumed GhostDraftStatus = "Consumed"
	GhostDraftExpired  GhostDraftStatus = "Expired"
)

var (
	ErrGhostUnknown        = errors.New("unknown ghost_draft_id")
	ErrGhostExpired        = errors.New("ghost_draft_id expired; recompile intent")
	ErrGhostWrongActor     = errors.New("ghost_draft_id issued for a different actor")
	ErrGhostWrongTenant    = errors.New("ghost_draft_id bound to a different tenant")
	ErrGhostWrongMode      = errors.New("ghost blueprint must commit in TRANSACTION_MODE_STAGED")
	ErrGhostUnconfirmed    = errors.New("ghost blueprint requires explicit confirmation (ghost_confirmed=true)")
	ErrGhostInFlight       = errors.New("ghost_draft_id commit is already in flight")
	ErrGhostConsumed       = errors.New("ghost_draft_id has already been committed")
	ErrGhostDryRunFailed   = errors.New("ghost_draft_id failed dry-run validation")
	ErrGhostDigestMismatch = errors.New("ghost_draft_id operations modified after compile; re-run dry-run")
	ErrGhostHeadMismatch   = errors.New("ghost_draft_id expected_head_revision_id mismatch")
	ErrGhostMissingHead    = errors.New("expected_head_revision_id is required when committing a ghost blueprint")
	ErrGhostBypass         = errors.New("ghost blueprint operations must be committed via validated ghost_draft_id")
)

type ghostDraftRecord struct {
	DraftID          string
	TenantID         string
	Actor            string
	OperationsDigest string
	HeadRevisionID   string
	DryRunPassed     bool
	ExpiresAt        time.Time
	ConsumedAt       time.Time
	Status           GhostDraftStatus
	DigestKeys       map[string]struct{}
}

type GhostDraftStore struct {
	mu            sync.Mutex
	drafts        map[string]*ghostDraftRecord
	activeDigests map[string]string
	nowFn         func() time.Time
}

func newGhostDraftStore() *GhostDraftStore {
	return &GhostDraftStore{
		drafts:        make(map[string]*ghostDraftRecord),
		activeDigests: make(map[string]string),
		nowFn:         func() time.Time { return time.Now().UTC() },
	}
}

func (g *GhostDraftStore) SetNowFunc(fn func() time.Time) {
	if fn == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.nowFn = fn
}

func GhostConnectCode(err error) connect.Code {
	if errors.Is(err, ErrGhostWrongActor) || errors.Is(err, ErrGhostWrongTenant) {
		return connect.CodePermissionDenied
	}
	return connect.CodeFailedPrecondition
}

type canonicalOp struct {
	OperationID                string         `json:"operation_id"`
	Action                     int32          `json:"action"`
	Kind                       int32          `json:"kind"`
	TenantID                   string         `json:"tenant_id"`
	TargetName                 string         `json:"target_name"`
	Spec                       map[string]any `json:"spec"`
	ExpectedResourceRevisionID string         `json:"expected_resource_revision_id,omitempty"`
	PartialNicRewire           bool           `json:"partial_nic_rewire,omitempty"`
	PatchUpdate                bool           `json:"patch_update,omitempty"`
}

func CanonicalOperationsDigest(ops []*arkv1.TransactionOperation) (string, error) {
	items := make([]canonicalOp, 0, len(ops))
	for _, op := range ops {
		if op == nil {
			continue
		}
		var spec map[string]any
		if op.Spec != nil {
			spec = jevbridge.NormalizeStructMap(op.Spec.AsMap())
		}
		items = append(items, canonicalOp{
			OperationID:                op.OperationId,
			Action:                     int32(op.Action),
			Kind:                       int32(op.Kind),
			TenantID:                   adapters.NormalizeTenant(op.TenantId),
			TargetName:                 op.TargetName,
			Spec:                       spec,
			ExpectedResourceRevisionID: op.ExpectedResourceRevisionId,
			PartialNicRewire:           op.PartialNicRewire,
			PatchUpdate:                op.PatchUpdate,
		})
	}
	raw, err := json.Marshal(items)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

func (g *GhostDraftStore) pruneLocked(now time.Time) {
	for k, rec := range g.drafts {
		if rec.Status == GhostDraftIssued && now.After(rec.ExpiresAt) {
			rec.Status = GhostDraftExpired
		}
		expiredPastRetention := rec.Status == GhostDraftExpired && !rec.ExpiresAt.IsZero() && now.After(rec.ExpiresAt.Add(ghostReplayRetention))
		consumedPastRetention := rec.Status == GhostDraftConsumed && !rec.ConsumedAt.IsZero() && now.After(rec.ConsumedAt.Add(ghostReplayRetention))
		if expiredPastRetention || consumedPastRetention {
			g.deleteDigestKeysLocked(rec)
			delete(g.drafts, k)
		}
	}
}

func (g *GhostDraftStore) deleteDigestKeysLocked(rec *ghostDraftRecord) {
	for dk := range rec.DigestKeys {
		if g.activeDigests[dk] == rec.DraftID {
			delete(g.activeDigests, dk)
		}
	}
	rec.DigestKeys = nil
	for dk, did := range g.activeDigests {
		if did == rec.DraftID {
			delete(g.activeDigests, dk)
		}
	}
}

func (g *GhostDraftStore) Stats() (int, int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.pruneLocked(g.nowFn())
	return len(g.drafts), len(g.activeDigests)
}

func (g *GhostDraftStore) Register(
	actor, tenant, headRev string,
	ops []*arkv1.TransactionOperation,
	dryRunPassed bool,
) (string, string, error) {
	digest, err := CanonicalOperationsDigest(ops)
	if err != nil {
		return "", "", err
	}
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", "", err
	}
	id := "ghost-" + hex.EncodeToString(buf)
	normTenant := adapters.NormalizeTenant(tenant)
	normActor := normalizeGhostActor(actor)

	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.nowFn()
	g.pruneLocked(now)
	dk := ghostDigestKey(normTenant, digest)
	g.drafts[id] = &ghostDraftRecord{
		DraftID:          id,
		TenantID:         normTenant,
		Actor:            normActor,
		OperationsDigest: digest,
		HeadRevisionID:   headRev,
		DryRunPassed:     dryRunPassed,
		ExpiresAt:        now.Add(ghostDraftTTL),
		Status:           GhostDraftIssued,
		DigestKeys:       map[string]struct{}{dk: {}},
	}
	g.activeDigests[dk] = id
	return id, digest, nil
}

func (g *GhostDraftStore) Revalidate(
	draftID, actor, tenant, headRev string,
	mode arkv1.TransactionMode,
	ops []*arkv1.TransactionOperation,
	dryRunPassed bool,
) (string, error) {
	if mode != arkv1.TransactionMode_TRANSACTION_MODE_STAGED {
		return "", ErrGhostWrongMode
	}
	newDigest, err := CanonicalOperationsDigest(ops)
	if err != nil {
		return "", err
	}
	normActor := normalizeGhostActor(actor)
	reqTenant, tenantErr := singleGhostOpsTenant(ops, tenant)
	if tenantErr != nil {
		return "", tenantErr
	}

	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.nowFn()
	g.pruneLocked(now)
	rec, ok := g.drafts[draftID]
	if !ok {
		return "", fmt.Errorf("%w: %q", ErrGhostUnknown, draftID)
	}
	if rec.Status == GhostDraftExpired || now.After(rec.ExpiresAt) {
		rec.Status = GhostDraftExpired
		return "", fmt.Errorf("%w: %q", ErrGhostExpired, draftID)
	}
	if rec.Status == GhostDraftConsumed {
		return "", fmt.Errorf("%w: %q", ErrGhostConsumed, draftID)
	}
	if rec.Status == GhostDraftInFlight {
		return "", fmt.Errorf("%w: %q", ErrGhostInFlight, draftID)
	}
	if rec.Actor != normActor {
		return "", fmt.Errorf("%w: expected %s, got %s", ErrGhostWrongActor, rec.Actor, normActor)
	}
	if rec.TenantID != reqTenant {
		return "", fmt.Errorf("%w: expected %s, got %s", ErrGhostWrongTenant, rec.TenantID, reqTenant)
	}
	g.deleteDigestKeysLocked(rec)
	newKey := ghostDigestKey(rec.TenantID, newDigest)
	rec.OperationsDigest = newDigest
	rec.HeadRevisionID = headRev
	rec.DryRunPassed = dryRunPassed
	rec.DigestKeys = map[string]struct{}{newKey: {}}
	g.activeDigests[newKey] = rec.DraftID
	return newDigest, nil
}

func (g *GhostDraftStore) RequiresGhostGate(tenant string, ops []*arkv1.TransactionOperation) (string, bool) {
	for _, op := range ops {
		if op != nil && strings.TrimSpace(op.SourceGhostDraftId) != "" {
			return strings.TrimSpace(op.SourceGhostDraftId), true
		}
	}
	digest, err := CanonicalOperationsDigest(ops)
	if err != nil {
		return "", false
	}
	normTenant, _ := singleGhostOpsTenant(ops, tenant)
	g.mu.Lock()
	defer g.mu.Unlock()
	g.pruneLocked(g.nowFn())
	id, ok := g.activeDigests[ghostDigestKey(normTenant, digest)]
	return id, ok
}

func (g *GhostDraftStore) BeginCommit(
	draftID, actor string,
	mode arkv1.TransactionMode,
	confirmed bool,
	expectedHeadRev string,
	ops []*arkv1.TransactionOperation,
) error {
	if mode != arkv1.TransactionMode_TRANSACTION_MODE_STAGED {
		return ErrGhostWrongMode
	}
	if !confirmed {
		return ErrGhostUnconfirmed
	}
	if strings.TrimSpace(expectedHeadRev) == "" {
		return ErrGhostMissingHead
	}
	digest, err := CanonicalOperationsDigest(ops)
	if err != nil {
		return err
	}
	normActor := normalizeGhostActor(actor)
	reqTenant, tenantErr := singleGhostOpsTenant(ops, "")
	if tenantErr != nil {
		return tenantErr
	}

	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.nowFn()
	g.pruneLocked(now)
	rec, ok := g.drafts[draftID]
	if !ok {
		return fmt.Errorf("%w: %q", ErrGhostUnknown, draftID)
	}
	if rec.Status == GhostDraftExpired || now.After(rec.ExpiresAt) {
		rec.Status = GhostDraftExpired
		return fmt.Errorf("%w: %q", ErrGhostExpired, draftID)
	}
	if rec.Status == GhostDraftConsumed {
		return fmt.Errorf("%w: %q", ErrGhostConsumed, draftID)
	}
	if rec.Status == GhostDraftInFlight {
		return fmt.Errorf("%w: %q", ErrGhostInFlight, draftID)
	}
	if rec.Actor != normActor {
		return fmt.Errorf("%w: expected %s, got %s", ErrGhostWrongActor, rec.Actor, normActor)
	}
	if rec.TenantID != reqTenant {
		return fmt.Errorf("%w: expected %s, got %s", ErrGhostWrongTenant, rec.TenantID, reqTenant)
	}
	if !rec.DryRunPassed {
		return fmt.Errorf("%w: %q", ErrGhostDryRunFailed, draftID)
	}
	if rec.OperationsDigest != digest {
		return fmt.Errorf("%w: %q", ErrGhostDigestMismatch, draftID)
	}
	if rec.HeadRevisionID != "" && rec.HeadRevisionID != expectedHeadRev {
		return fmt.Errorf("%w: expected %s, got %s", ErrGhostHeadMismatch, rec.HeadRevisionID, expectedHeadRev)
	}
	rec.Status = GhostDraftInFlight
	return nil
}

func (g *GhostDraftStore) CompleteCommit(draftID string) {
	if strings.TrimSpace(draftID) == "" {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.nowFn()
	g.pruneLocked(now)
	rec, ok := g.drafts[draftID]
	if !ok {
		return
	}
	rec.Status = GhostDraftConsumed
	rec.ConsumedAt = now
	g.deleteDigestKeysLocked(rec)
}

func (g *GhostDraftStore) AbortCommit(draftID string) {
	if strings.TrimSpace(draftID) == "" {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	rec, ok := g.drafts[draftID]
	if !ok {
		return
	}
	if rec.Status == GhostDraftInFlight {
		rec.Status = GhostDraftIssued
	}
}

func normalizeGhostActor(actor string) string {
	trimmed := strings.TrimSpace(actor)
	if trimmed == "" {
		return "admin@ark"
	}
	return trimmed
}

func ghostDigestKey(tenant, digest string) string {
	return adapters.NormalizeTenant(tenant) + "|" + digest
}

func singleGhostOpsTenant(ops []*arkv1.TransactionOperation, fallbackTenant string) (string, error) {
	var reqTenant string
	for _, op := range ops {
		if op == nil {
			continue
		}
		t := adapters.NormalizeTenant(op.TenantId)
		if reqTenant == "" {
			reqTenant = t
		} else if reqTenant != t {
			return "", errors.New("ghost operations span multiple tenants")
		}
	}
	if reqTenant == "" {
		return adapters.NormalizeTenant(fallbackTenant), nil
	}
	return reqTenant, nil
}
