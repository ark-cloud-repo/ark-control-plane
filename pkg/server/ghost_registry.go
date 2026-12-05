package server

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/ark-cloud-os/ark-control-plane/pkg/adapters"
	arkv1 "github.com/ark-cloud-os/ark-proto/gen/go/ark/v1"
)

const ghostDraftTTL = 15 * time.Minute

type ghostDraftRecord struct {
	DraftID          string
	TenantID         string
	OperationsDigest string
	HeadRevisionID   string
	DryRunPassed     bool
	ExpiresAt        time.Time
	Consumed         bool
}

type ghostDraftStore struct {
	mu     sync.Mutex
	drafts map[string]*ghostDraftRecord
}

func newGhostDraftStore() *ghostDraftStore {
	return &ghostDraftStore{
		drafts: make(map[string]*ghostDraftRecord),
	}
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
}

func CanonicalOperationsDigest(ops []*arkv1.TransactionOperation) (string, error) {
	items := make([]canonicalOp, 0, len(ops))
	for _, op := range ops {
		if op == nil {
			continue
		}
		var spec map[string]any
		if op.Spec != nil {
			spec = op.Spec.AsMap()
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
		})
	}
	raw, err := json.Marshal(items)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

func (g *ghostDraftStore) Register(
	tenant string,
	headRev string,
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
	now := time.Now().UTC()

	g.mu.Lock()
	defer g.mu.Unlock()
	for k, rec := range g.drafts {
		if now.After(rec.ExpiresAt) || rec.Consumed {
			delete(g.drafts, k)
		}
	}
	g.drafts[id] = &ghostDraftRecord{
		DraftID:          id,
		TenantID:         adapters.NormalizeTenant(tenant),
		OperationsDigest: digest,
		HeadRevisionID:   headRev,
		DryRunPassed:     dryRunPassed,
		ExpiresAt:        now.Add(ghostDraftTTL),
	}
	return id, digest, nil
}

func (g *ghostDraftStore) VerifyAndConsume(
	draftID string,
	confirmed bool,
	expectedHeadRev string,
	ops []*arkv1.TransactionOperation,
) error {
	if !confirmed {
		return errors.New("ghost blueprint requires explicit confirmation (ghost_confirmed=true)")
	}
	if expectedHeadRev == "" {
		return errors.New("expected_head_revision_id is required when committing a ghost blueprint")
	}
	digest, err := CanonicalOperationsDigest(ops)
	if err != nil {
		return err
	}

	var reqTenant string
	for _, op := range ops {
		if op != nil {
			t := adapters.NormalizeTenant(op.TenantId)
			if reqTenant == "" {
				reqTenant = t
			} else if reqTenant != t {
				return errors.New("ghost operations span multiple tenants")
			}
		}
	}

	g.mu.Lock()
	defer g.mu.Unlock()
	rec, ok := g.drafts[draftID]
	if !ok {
		return fmt.Errorf("unknown or expired ghost_draft_id %q", draftID)
	}
	if time.Now().UTC().After(rec.ExpiresAt) {
		delete(g.drafts, draftID)
		return fmt.Errorf("ghost_draft_id %q expired; recompile intent", draftID)
	}
	if rec.Consumed {
		return fmt.Errorf("ghost_draft_id %q has already been committed", draftID)
	}
	if !rec.DryRunPassed {
		return fmt.Errorf("ghost_draft_id %q failed dry-run validation", draftID)
	}
	if rec.TenantID != reqTenant {
		return fmt.Errorf("ghost_draft_id %q tenant mismatch (%s != %s)", draftID, rec.TenantID, reqTenant)
	}
	if rec.OperationsDigest != digest {
		return fmt.Errorf("ghost_draft_id %q operations modified after compile; re-run dry-run", draftID)
	}
	if rec.HeadRevisionID != "" && rec.HeadRevisionID != expectedHeadRev {
		return fmt.Errorf("ghost_draft_id %q head mismatch (%s != %s)", draftID, rec.HeadRevisionID, expectedHeadRev)
	}
	rec.Consumed = true
	return nil
}
