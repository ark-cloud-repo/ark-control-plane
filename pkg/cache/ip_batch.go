package cache

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

type IPClaim struct {
	IP      string
	OwnerID string
}

type BatchReservation struct {
	Token          uint64
	Committed      bool
	HandoffDone    bool
	DesiredClaims  []IPClaim
	NewlyLocked    []IPClaim
	DualHeldOld    []IPClaim
	HandoffHeldIPs []string
}

func (s *Store) ReserveBatchIPs(newClaims, oldRetained []IPClaim) (*BatchReservation, error) {
	sorted := normalizeClaims(newClaims)

	s.ipMu.Lock()
	defer s.ipMu.Unlock()

	if s.ipPendingTokens == nil {
		s.ipPendingTokens = make(map[string]uint64)
	}

	seen := make(map[string]string, len(sorted))
	for _, claim := range sorted {
		if prevOwner, ok := seen[claim.IP]; ok && prevOwner != claim.OwnerID {
			return nil, fmt.Errorf("ip %s duplicated in batch (%s vs %s)", claim.IP, prevOwner, claim.OwnerID)
		}
		seen[claim.IP] = claim.OwnerID
		if existing, taken := s.ipLocks[claim.IP]; taken && existing != claim.OwnerID {
			return nil, fmt.Errorf("ip %s already allocated to %s", claim.IP, existing)
		}
		if s.ipPendingTokens[claim.IP] != 0 {
			return nil, fmt.Errorf("ip %s already reserved by in-flight batch", claim.IP)
		}
	}

	if s.ipHandoffHoldCount == nil {
		s.ipHandoffHoldCount = make(map[string]int)
	}
	s.nextIPToken++
	tok := s.nextIPToken
	res := &BatchReservation{
		Token:         tok,
		DesiredClaims: append([]IPClaim(nil), sorted...),
	}
	newSet := make(map[string]bool, len(sorted))
	heldSet := make(map[string]bool, len(sorted)+len(oldRetained))
	for _, claim := range sorted {
		newSet[claim.IP+"|"+claim.OwnerID] = true
		heldSet[claim.IP] = true
		if existing, taken := s.ipLocks[claim.IP]; !taken || existing != claim.OwnerID {
			s.ipLocks[claim.IP] = claim.OwnerID
			s.ipPendingTokens[claim.IP] = tok
			res.NewlyLocked = append(res.NewlyLocked, claim)
		}
	}
	for _, old := range normalizeClaims(oldRetained) {
		heldSet[old.IP] = true
		if !newSet[old.IP+"|"+old.OwnerID] {
			res.DualHeldOld = append(res.DualHeldOld, old)
		}
	}
	for ip := range heldSet {
		res.HandoffHeldIPs = append(res.HandoffHeldIPs, ip)
		s.ipHandoffHoldCount[ip]++
	}
	sort.Strings(res.HandoffHeldIPs)
	s.ipProtectEpoch++
	return res, nil
}

func (s *Store) releaseHandoffHoldsLocked(res *BatchReservation) {
	if res == nil || res.HandoffDone {
		return
	}
	res.HandoffDone = true
	for _, ip := range res.HandoffHeldIPs {
		if cnt := s.ipHandoffHoldCount[ip]; cnt <= 1 {
			delete(s.ipHandoffHoldCount, ip)
		} else {
			s.ipHandoffHoldCount[ip] = cnt - 1
		}
	}
	s.ipProtectEpoch++
}

func (s *Store) clearDeferredForDesiredClaimsLocked(res *BatchReservation) {
	if res == nil || s.ipDeferredReleases == nil {
		return
	}
	for _, claim := range res.DesiredClaims {
		if curOwner, ok := s.ipDeferredReleases[claim.IP]; ok && curOwner == claim.OwnerID {
			delete(s.ipDeferredReleases, claim.IP)
		}
	}
}

func (s *Store) MarkBatchReservationCommitted(res *BatchReservation) {
	if res == nil || res.Token == 0 {
		return
	}
	s.ipMu.Lock()
	defer s.ipMu.Unlock()
	res.Committed = true
	s.clearDeferredForDesiredClaimsLocked(res)
	s.ipProtectEpoch++
}

func (s *Store) CompleteBatchHandoff(res *BatchReservation) {
	if res == nil || res.Token == 0 {
		return
	}
	s.ipMu.Lock()
	defer s.ipMu.Unlock()
	res.Committed = true
	s.clearDeferredForDesiredClaimsLocked(res)
	for _, claim := range res.NewlyLocked {
		if s.ipPendingTokens[claim.IP] == res.Token {
			delete(s.ipPendingTokens, claim.IP)
		}
	}
	s.releaseHandoffHoldsLocked(res)
}

func (s *Store) CommitBatchReservation(res *BatchReservation) {
	s.CompleteBatchHandoff(res)
	s.ipMu.Lock()
	checker := s.activeBatchIPChecker
	hasDeferred := len(s.ipDeferredReleases) > 0
	s.ipMu.Unlock()
	if hasDeferred {
		s.FlushDeferredIPReleases(checker)
	}
}

func (s *Store) AbortBatchReservation(res *BatchReservation) {
	if res == nil || res.Token == 0 {
		return
	}
	s.ipMu.Lock()
	if res.Committed {
		s.ipMu.Unlock()
		return
	}
	for _, claim := range res.NewlyLocked {
		if s.ipPendingTokens[claim.IP] == res.Token {
			delete(s.ipPendingTokens, claim.IP)
			if s.ipLocks[claim.IP] == claim.OwnerID {
				delete(s.ipLocks, claim.IP)
			}
			if s.ipDeferredReleases != nil {
				delete(s.ipDeferredReleases, claim.IP)
			}
		}
	}
	s.releaseHandoffHoldsLocked(res)
	checker := s.activeBatchIPChecker
	hasDeferred := len(s.ipDeferredReleases) > 0
	s.ipMu.Unlock()
	if hasDeferred {
		s.FlushDeferredIPReleases(checker)
	}
}

func (s *Store) FinalizeBatchReservation(res *BatchReservation) {
	if res == nil || len(res.DualHeldOld) == 0 {
		return
	}
	s.ipMu.Lock()
	defer s.ipMu.Unlock()
	for _, old := range res.DualHeldOld {
		if s.isIPProtectedLocked(old.IP) {
			s.deferIPReleaseLocked(old.IP, old.OwnerID)
			continue
		}
		if s.ipLocks[old.IP] == old.OwnerID {
			delete(s.ipLocks, old.IP)
			if s.ipDeferredReleases != nil {
				delete(s.ipDeferredReleases, old.IP)
			}
		}
	}
}

func normalizeClaims(claims []IPClaim) []IPClaim {
	if len(claims) == 0 {
		return nil
	}
	dedup := make(map[string]IPClaim, len(claims))
	for _, c := range claims {
		ip := strings.TrimSpace(c.IP)
		owner := strings.TrimSpace(c.OwnerID)
		if ip == "" || owner == "" {
			continue
		}
		key := ip + "|" + owner
		dedup[key] = IPClaim{IP: ip, OwnerID: owner}
	}
	out := make([]IPClaim, 0, len(dedup))
	for _, c := range dedup {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool {
		ai, erri := netip.ParseAddr(out[i].IP)
		aj, errj := netip.ParseAddr(out[j].IP)
		if erri == nil && errj == nil {
			if cmp := ai.Compare(aj); cmp != 0 {
				return cmp < 0
			}
		}
		if out[i].IP != out[j].IP {
			return out[i].IP < out[j].IP
		}
		return out[i].OwnerID < out[j].OwnerID
	})
	return out
}
