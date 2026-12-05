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
	Token       uint64
	Committed   bool
	NewlyLocked []IPClaim
	DualHeldOld []IPClaim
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

	s.nextIPToken++
	tok := s.nextIPToken
	res := &BatchReservation{Token: tok}
	newSet := make(map[string]bool, len(sorted))
	for _, claim := range sorted {
		newSet[claim.IP+"|"+claim.OwnerID] = true
		if existing, taken := s.ipLocks[claim.IP]; !taken || existing != claim.OwnerID {
			s.ipLocks[claim.IP] = claim.OwnerID
			s.ipPendingTokens[claim.IP] = tok
			res.NewlyLocked = append(res.NewlyLocked, claim)
		}
	}
	for _, old := range normalizeClaims(oldRetained) {
		if !newSet[old.IP+"|"+old.OwnerID] {
			res.DualHeldOld = append(res.DualHeldOld, old)
		}
	}
	return res, nil
}

func (s *Store) CommitBatchReservation(res *BatchReservation) {
	if res == nil || res.Token == 0 {
		return
	}
	s.ipMu.Lock()
	defer s.ipMu.Unlock()
	res.Committed = true
	for _, claim := range res.NewlyLocked {
		if s.ipPendingTokens[claim.IP] == res.Token {
			delete(s.ipPendingTokens, claim.IP)
		}
	}
}

func (s *Store) AbortBatchReservation(res *BatchReservation) {
	if res == nil || res.Token == 0 || len(res.NewlyLocked) == 0 {
		return
	}
	s.ipMu.Lock()
	defer s.ipMu.Unlock()
	if res.Committed {
		return
	}
	for _, claim := range res.NewlyLocked {
		if s.ipPendingTokens[claim.IP] == res.Token {
			delete(s.ipPendingTokens, claim.IP)
			if s.ipLocks[claim.IP] == claim.OwnerID {
				delete(s.ipLocks, claim.IP)
			}
		}
	}
}

func (s *Store) FinalizeBatchReservation(res *BatchReservation) {
	if res == nil || len(res.DualHeldOld) == 0 {
		return
	}
	s.ipMu.Lock()
	defer s.ipMu.Unlock()
	for _, old := range res.DualHeldOld {
		if s.ipLocks[old.IP] == old.OwnerID {
			delete(s.ipLocks, old.IP)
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
