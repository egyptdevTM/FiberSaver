package hourly

import (
	"math"
	"strings"
	"testing"
	"time"
)

func TestGuardRejectsNaNAndInfCap(t *testing.T) {
	g := NewGuard()
	t0 := time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC)
	_ = g.Record(t0, 1_000_000_000, math.NaN(), "chrome.exe")
	st := g.Record(t0.Add(time.Minute), 9_000_000_000, math.Inf(1), "chrome.exe")
	if st.BrakeActive {
		t.Fatalf("NaN/Inf cap must disable brake safely, got %+v", st)
	}
	st = g.Record(t0.Add(2*time.Minute), 12_000_000_000, 1e12, "chrome.exe")
	if st.BrakeActive {
		t.Fatalf("huge finite cap must not overflow int64 and trip brake, got %+v", st)
	}
}

func TestGuardTripsHysteresisAndResetsOnCycleRoll(t *testing.T) {
	g := NewGuard()
	t0 := time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC)

	st := g.Record(t0, 10_000_000_000, 3.0, "chrome.exe")
	if st.BrakeActive || st.HourBytes != 0 {
		t.Fatalf("seed should not trip brake: %+v", st)
	}

	st = g.Record(t0.Add(20*time.Minute), 12_500_000_000, 3.0, "chrome.exe")
	if st.BrakeActive {
		t.Fatalf("2.5 GB/hr should stay below 3.0 GB cap: %+v", st)
	}

	st = g.Record(t0.Add(30*time.Minute), 13_400_000_000, 3.0, "steam.exe")
	if !st.BrakeActive || !strings.Contains(st.WarningMessage, "steam.exe") {
		t.Fatalf("3.4 GB/hr should trip brake with culprit: %+v", st)
	}

	// Still inside the rolling hour -> hysteresis keeps brake engaged even at 2.4 GB.
	st = g.Record(t0.Add(55*time.Minute), 13_400_000_000, 3.0, "")
	if !st.BrakeActive {
		t.Fatalf("brake should hold while hourBytes remains above 70%% release threshold: %+v", st)
	}

	// After the 20/30-min burst rolls past 60 min, delta drops to 0 and brake releases.
	st = g.Record(t0.Add(95*time.Minute), 13_400_000_000, 3.0, "")
	if st.BrakeActive {
		t.Fatalf("expected brake release after quiet hour: %+v", st)
	}

	// Cycle roll (counter drops) resets brake cleanly.
	_ = g.Record(t0.Add(100*time.Minute), 17_000_000_000, 3.0, "qbittorrent.exe")
	st = g.Record(t0.Add(101*time.Minute), 100_000, 3.0, "")
	if st.BrakeActive || st.HourBytes != 0 {
		t.Fatalf("expected reset on cycle roll: %+v", st)
	}
}

func TestGuardDropsIdleSleepBaselineOnPostWakeBurst(t *testing.T) {
	g := NewGuard()
	t0 := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	_ = g.Record(t0, 1_000_000_000, 3.0, "")
	// Wake 10h later with zero usage during sleep, then burn 4 GB in 5 minutes.
	_ = g.Record(t0.Add(10*time.Hour), 1_000_000_000, 3.0, "")
	st := g.Record(t0.Add(10*time.Hour+5*time.Minute), 5_000_000_000, 3.0, "steam.exe")
	if !st.BrakeActive {
		t.Fatalf("expected post-wake 4 GB/5m burst to trip hourly brake immediately, got %+v", st)
	}
}

func TestGuardDropsIdleSleepBaselineWithKeepalive(t *testing.T) {
	g := NewGuard()
	t0 := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	_ = g.Record(t0, 1_000_000_000, 3.0, "")
	// Wake 10h later with 10 KB keepalive noise, then burn 4 GB in 5 minutes.
	_ = g.Record(t0.Add(10*time.Hour), 1_000_010_000, 3.0, "")
	st := g.Record(t0.Add(10*time.Hour+5*time.Minute), 5_000_010_000, 3.0, "steam.exe")
	if !st.BrakeActive {
		t.Fatalf("expected post-wake 4 GB/5m burst after 10 KB keepalive to trip hourly brake, got %+v", st)
	}
}

func TestGuardKeepsBaselineDuringActiveLongTransfer(t *testing.T) {
	g := NewGuard()
	t0 := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	_ = g.Record(t0, 1_000_000_000, 3.0, "")
	// Steady 2 GB/hr transfer over 2h (4 GB total, above idle threshold), then 1 GB in 5m.
	_ = g.Record(t0.Add(2*time.Hour), 5_000_000_000, 3.0, "")
	st := g.Record(t0.Add(2*time.Hour+5*time.Minute), 6_000_000_000, 3.0, "")
	// Prorated across 2h05m: 5 GB / 2.083h = 2.4 GB/hr < 3.0 GB/hr cap.
	if st.BrakeActive {
		t.Fatalf("active 2 GB/hr transfer should not be treated as idle sleep gap, got %+v", st)
	}
}
