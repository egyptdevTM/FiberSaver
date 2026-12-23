package hourly

import (
	"strings"
	"testing"
	"time"
)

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
