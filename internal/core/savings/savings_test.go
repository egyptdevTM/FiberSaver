package savings

import (
	"math"
	"strings"
	"testing"
	"time"
)

func TestTrackerPersistenceAndRollover(t *testing.T) {
	tr := NewTracker("2026-12-01")
	tr.AddLANExcluded(500_000, 100_000)
	tr.UpdateDNS(10)
	tr.UpdateVideo(2_000_000, 6_000_000, 1, 3.4, 3.5)

	snap := tr.Snapshot()
	if snap.LANExcludedBytes != 600_000 {
		t.Fatalf("LANExcludedBytes = %d, want 600000", snap.LANExcludedBytes)
	}
	if snap.DNSBlockedCount != 10 {
		t.Fatalf("DNSBlockedCount = %d, want 10", snap.DNSBlockedCount)
	}
	wantDNSEst := uint64(10) * DefaultDNSQueryEstBytes
	if snap.DNSSavedEstBytes != wantDNSEst {
		t.Fatalf("DNSSavedEstBytes = %d, want %d", snap.DNSSavedEstBytes, wantDNSEst)
	}
	if snap.TotalSavedEstBytes != wantDNSEst+6_000_000 {
		t.Fatalf("TotalSavedEstBytes = %d, want %d", snap.TotalSavedEstBytes, wantDNSEst+6_000_000)
	}
	txt := FormatCompact(snap)
	if !strings.Contains(txt, "3.4/3.5M") {
		t.Fatalf("expected live video rate in compact summary, got %q", txt)
	}

	raw, err := tr.SaveJSON()
	if err != nil {
		t.Fatalf("SaveJSON: %v", err)
	}

	// Reload into a fresh tracker simulating service restart inside same cycle.
	tr2 := NewTracker("2026-12-01")
	if err := tr2.LoadJSON(raw, "2026-12-01"); err != nil {
		t.Fatalf("LoadJSON: %v", err)
	}
	tr2.UpdateDNS(5)
	snap2 := tr2.Snapshot()
	if snap2.DNSBlockedCount != 15 || snap2.VideoSavedEstBytes != 6_000_000 || snap2.LANExcludedBytes != 600_000 {
		t.Fatalf("unexpected reloaded snapshot: %+v", snap2)
	}

	// Advance billing cycle: totals must reset cleanly and ignore pre-rollover monotonic counts.
	tr2.RollCycle("2027-01-01")
	snap3 := tr2.Snapshot()
	if snap3.DNSBlockedCount != 0 || snap3.VideoSavedEstBytes != 0 || snap3.LANExcludedBytes != 0 {
		t.Fatalf("expected zero totals after cycle rollover, got %+v", snap3)
	}
	tr2.UpdateDNS(5)
	if got := tr2.Snapshot().DNSBlockedCount; got != 0 {
		t.Fatalf("pre-rollover DNS count bled into new cycle: got %d, want 0", got)
	}
	tr2.UpdateDNS(8)
	if got := tr2.Snapshot().DNSBlockedCount; got != 3 {
		t.Fatalf("expected only post-rollover DNS delta 3, got %d", got)
	}
}

func TestLoadJSONDifferentCycleStartsClean(t *testing.T) {
	tr := NewTracker("2026-12-01")
	tr.UpdateDNS(42)
	raw, err := tr.SaveJSON()
	if err != nil {
		t.Fatalf("SaveJSON: %v", err)
	}
	tr2 := NewTracker("2027-01-01")
	if err := tr2.LoadJSON(raw, "2027-01-01"); err != nil {
		t.Fatalf("LoadJSON: %v", err)
	}
	if got := tr2.Snapshot().DNSBlockedCount; got != 0 {
		t.Fatalf("expected 0 after loading stale cycle, got %d", got)
	}
}

func TestRateSamplesClassifyIdleSavingUsingAndReset(t *testing.T) {
	tr := NewTracker("2026-12-01")
	t0 := time.Date(2026, 12, 24, 18, 0, 0, 0, time.UTC)
	if got := tr.Snapshot().RateState; got != RateStateWarming {
		t.Fatalf("empty rate state = %q, want warming", got)
	}
	tr.RecordRateSample(t0, 10_000_000, 5_000_000)
	tr.RecordRateSample(t0.Add(2*time.Minute), 10_400_000, 5_100_000)
	snap := tr.Snapshot()
	if snap.RateState != RateStateIdle {
		t.Fatalf("expected idle for <1 MB/min, got %q (used=%.0f saved=%.0f)", snap.RateState, snap.UsedBytesPerMin, snap.SavedBytesPerMin)
	}
	// Active download outpacing saved bytes -> using.
	tr2 := NewTracker("2026-12-01")
	tr2.RecordRateSample(t0, 10_000_000, 5_000_000)
	tr2.RecordRateSample(t0.Add(2*time.Minute), 20_000_000, 7_000_000)
	if got := tr2.Snapshot().RateState; got != RateStateUsing {
		t.Fatalf("expected using, got %q", got)
	}
	// Active video pacing outpacing used bytes -> saving.
	tr3 := NewTracker("2026-12-01")
	tr3.RecordRateSample(t0, 10_000_000, 5_000_000)
	tr3.RecordRateSample(t0.Add(2*time.Minute), 15_000_000, 20_000_000)
	if got := tr3.Snapshot().RateState; got != RateStateSaving {
		t.Fatalf("expected saving, got %q", got)
	}
	// Non-monotonic reset (e.g. ISP sync or rollover) returns to warming cleanly.
	tr3.RecordRateSample(t0.Add(3*time.Minute), 1_000_000, 0)
	if got := tr3.Snapshot().RateState; got != RateStateWarming {
		t.Fatalf("expected warming after reset, got %q", got)
	}
}

func TestUpdateDNSResetAtZeroOffsetAndClampsNaNVideoRates(t *testing.T) {
	tr := NewTracker("2026-12-01")
	tr.UpdateDNS(10)
	tr.UpdateDNS(3) // simulated proxy restart while offset == 0
	tr.UpdateDNS(5)
	if got := tr.Snapshot().DNSBlockedCount; got != 15 {
		t.Fatalf("DNSBlockedCount = %d, want 15 after reset", got)
	}
	tr.UpdateVideo(1_000, 500, 1, math.NaN(), math.Inf(1))
	snap := tr.Snapshot()
	if math.IsNaN(snap.VideoLiveMbps) || math.IsInf(snap.VideoCapMbps, 0) || snap.VideoLiveMbps != 0 || snap.VideoCapMbps != 0 {
		t.Fatalf("expected non-finite video rates clamped to 0, got live=%v cap=%v", snap.VideoLiveMbps, snap.VideoCapMbps)
	}
}
