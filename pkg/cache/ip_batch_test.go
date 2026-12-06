package cache

import "testing"

func TestDeferredIPReleaseFlushedOnOverlappingAbortAndPreservedOnCommit(t *testing.T) {
	t.Run("single_overlap_abort_releases_deferred_retired_ip", func(t *testing.T) {
		s := NewStore(true)
		if err := s.ReserveIP("10.20.1.71", "vm-r1"); err != nil {
			t.Fatalf("ReserveIP initial: %v", err)
		}

		res1, err := s.ReserveBatchIPs(
			[]IPClaim{{IP: "10.20.1.72", OwnerID: "vm-r1"}},
			[]IPClaim{{IP: "10.20.1.71", OwnerID: "vm-r1"}},
		)
		if err != nil {
			t.Fatalf("ReserveBatchIPs res1: %v", err)
		}
		s.MarkBatchReservationCommitted(res1)
		s.CompleteBatchHandoff(res1)

		res2, err := s.ReserveBatchIPs(
			[]IPClaim{{IP: "10.20.1.71", OwnerID: "vm-r1"}},
			[]IPClaim{{IP: "10.20.1.72", OwnerID: "vm-r1"}},
		)
		if err != nil {
			t.Fatalf("ReserveBatchIPs res2: %v", err)
		}

		s.ReleaseObservedPriorIP("vm-r1", "10.20.1.71")
		if owner, taken := s.HasIP("10.20.1.71"); !taken || owner != "vm-r1" {
			t.Fatalf("expected 10.20.1.71 protected while res2 holds handoff, got (%q, %v)", owner, taken)
		}

		s.AbortBatchReservation(res2)

		if owner, taken := s.HasIP("10.20.1.71"); taken {
			t.Fatalf("expected deferred 10.20.1.71 freed after res2 abort, still held by %q", owner)
		}
		if owner, taken := s.HasIP("10.20.1.72"); !taken || owner != "vm-r1" {
			t.Fatalf("expected active 10.20.1.72 preserved for vm-r1, got (%q, %v)", owner, taken)
		}
		if err := s.ReserveIP("10.20.1.71", "vm-r2"); err != nil {
			t.Fatalf("expected freed 10.20.1.71 reusable for vm-r2: %v", err)
		}
	})

	t.Run("multiple_overlaps_retain_until_last_hold_aborts", func(t *testing.T) {
		s := NewStore(true)
		if err := s.ReserveIP("10.20.1.71", "vm-r1"); err != nil {
			t.Fatalf("ReserveIP: %v", err)
		}
		res2, err := s.ReserveBatchIPs(
			[]IPClaim{{IP: "10.20.1.71", OwnerID: "vm-r1"}},
			nil,
		)
		if err != nil {
			t.Fatalf("ReserveBatchIPs res2: %v", err)
		}
		res3, err := s.ReserveBatchIPs(
			[]IPClaim{{IP: "10.20.1.73", OwnerID: "vm-r1"}},
			[]IPClaim{{IP: "10.20.1.71", OwnerID: "vm-r1"}},
		)
		if err != nil {
			t.Fatalf("ReserveBatchIPs res3: %v", err)
		}

		s.ReleaseObservedPriorIP("vm-r1", "10.20.1.71")

		s.AbortBatchReservation(res2)
		if owner, taken := s.HasIP("10.20.1.71"); !taken || owner != "vm-r1" {
			t.Fatalf("expected 10.20.1.71 still protected while res3 holds, got (%q, %v)", owner, taken)
		}

		s.AbortBatchReservation(res3)
		if owner, taken := s.HasIP("10.20.1.71"); taken {
			t.Fatalf("expected 10.20.1.71 freed after last overlap aborts, held by %q", owner)
		}
	})

	t.Run("overlapping_commit_on_retired_ip_clears_deferred_release", func(t *testing.T) {
		s := NewStore(true)
		if err := s.ReserveIP("10.20.1.71", "vm-r1"); err != nil {
			t.Fatalf("ReserveIP: %v", err)
		}
		res2, err := s.ReserveBatchIPs(
			[]IPClaim{{IP: "10.20.1.71", OwnerID: "vm-r1"}},
			nil,
		)
		if err != nil {
			t.Fatalf("ReserveBatchIPs res2: %v", err)
		}

		s.ReleaseObservedPriorIP("vm-r1", "10.20.1.71")

		s.MarkBatchReservationCommitted(res2)
		s.CompleteBatchHandoff(res2)
		s.FlushDeferredIPReleases(nil)

		if owner, taken := s.HasIP("10.20.1.71"); !taken || owner != "vm-r1" {
			t.Fatalf("expected committed res2 desired IP 10.20.1.71 retained, got (%q, %v)", owner, taken)
		}
	})

	t.Run("active_batch_checker_protects_and_epoch_retries", func(t *testing.T) {
		s := NewStore(true)
		if err := s.ReserveIP("10.20.1.71", "vm-r1"); err != nil {
			t.Fatalf("ReserveIP: %v", err)
		}
		resHold, err := s.ReserveBatchIPs(
			[]IPClaim{{IP: "10.20.1.71", OwnerID: "vm-r1"}},
			nil,
		)
		if err != nil {
			t.Fatalf("ReserveBatchIPs resHold: %v", err)
		}
		s.ReleaseObservedPriorIP("vm-r1", "10.20.1.71")

		activeHeld := true
		s.SetActiveBatchIPChecker(func(ip string) bool {
			return activeHeld && ip == "10.20.1.71"
		})
		s.AbortBatchReservation(resHold)
		if owner, taken := s.HasIP("10.20.1.71"); !taken || owner != "vm-r1" {
			t.Fatalf("expected activeBatchIPChecker to preserve 10.20.1.71, got (%q, %v)", owner, taken)
		}

		calls := 0
		var raceRes *BatchReservation
		activeHeld = false
		s.FlushDeferredIPReleases(func(ip string) bool {
			calls++
			if calls == 1 {
				var rErr error
				raceRes, rErr = s.ReserveBatchIPs(
					[]IPClaim{{IP: "10.20.1.74", OwnerID: "vm-r1"}},
					[]IPClaim{{IP: "10.20.1.71", OwnerID: "vm-r1"}},
				)
				if rErr != nil {
					t.Fatalf("concurrent ReserveBatchIPs: %v", rErr)
				}
				return false
			}
			return true
		})
		if calls < 1 {
			t.Fatal("expected epoch checker invocation")
		}
		if owner, taken := s.HasIP("10.20.1.71"); !taken || owner != "vm-r1" {
			t.Fatalf("expected concurrent epoch bump to abort flush and retain 10.20.1.71, got (%q, %v)", owner, taken)
		}
		s.AbortBatchReservation(raceRes)
		if owner, taken := s.HasIP("10.20.1.71"); taken {
			t.Fatalf("expected 10.20.1.71 freed after concurrent reservation aborted, held by %q", owner)
		}
	})
}
