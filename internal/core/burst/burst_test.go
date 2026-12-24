package burst

import (
	"strings"
	"testing"
	"time"
)

func TestDetectorSeedsThenAlertsAndExpires(t *testing.T) {
	d := NewDetector(5*time.Minute, 500_000_000)
	t0 := time.Date(2026, 12, 23, 18, 0, 0, 0, time.UTC)

	// First reading seeds historic total; must NOT alert.
	if a := d.Record(t0, []Sample{{Name: "steam.exe", TotalBytes: 2_000_000_000}}); a != nil {
		t.Fatalf("unexpected alert on baseline seed: %+v", a)
	}

	// Small delta stays quiet.
	if a := d.Record(t0.Add(time.Minute), []Sample{{Name: "steam.exe", TotalBytes: 2_200_000_000}}); a != nil {
		t.Fatalf("unexpected alert below threshold: %+v", a)
	}

	// Cumulative 600 MB in 2 minutes triggers actionable launcher hint.
	a := d.Record(t0.Add(2*time.Minute), []Sample{{Name: "steam.exe", TotalBytes: 2_600_000_000}})
	if a == nil {
		t.Fatalf("expected burst alert for steam.exe")
	}
	if a.BytesInWindow != 600_000_000 || !strings.Contains(a.Hint, "Steam Settings") {
		t.Fatalf("unexpected alert payload: %+v", a)
	}

	// After the 5-minute window rolls past, the burst expires.
	if a := d.Record(t0.Add(8*time.Minute), []Sample{{Name: "steam.exe", TotalBytes: 2_600_000_000}}); a != nil {
		t.Fatalf("expected burst to expire, got %+v", a)
	}
}

func TestDetectorIgnoresUnattributed(t *testing.T) {
	d := NewDetector(5*time.Minute, 100)
	t0 := time.Now().UTC()
	if a := d.Record(t0, []Sample{{Name: "unattributed", TotalBytes: 1000}}); a != nil {
		t.Fatalf("unexpected alert: %+v", a)
	}
	if a := d.Record(t0.Add(time.Second), []Sample{{Name: "unattributed", TotalBytes: 10_000}}); a != nil {
		t.Fatalf("unexpected alert for unattributed: %+v", a)
	}
}

func TestDetectorClearsHistoryOnCounterReset(t *testing.T) {
	d := NewDetector(5*time.Minute, 500)
	t0 := time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC)
	_ = d.Record(t0, []Sample{{Name: "steam.exe", TotalBytes: 100}})
	_ = d.Record(t0.Add(time.Minute), []Sample{{Name: "steam.exe", TotalBytes: 500}}) // +400
	// Counter drops (cycle reset): prior +400 must be discarded so +200 does not alert.
	if a := d.Record(t0.Add(2*time.Minute), []Sample{{Name: "steam.exe", TotalBytes: 50}}); a != nil {
		t.Fatalf("unexpected alert on reset: %+v", a)
	}
	if a := d.Record(t0.Add(3*time.Minute), []Sample{{Name: "steam.exe", TotalBytes: 250}}); a != nil {
		t.Fatalf("pre-reset burst leaked into post-reset delta: %+v", a)
	}
}

func TestDetectorUploadBurstAlert(t *testing.T) {
	d := NewDetector(5*time.Minute, 500_000_000)
	t0 := time.Date(2026, 12, 24, 15, 0, 0, 0, time.UTC)
	_ = d.Record(t0, []Sample{{Name: "OneDrive.exe", TotalBytes: 100_000_000, TxBytes: 100_000_000}})
	a := d.Record(t0.Add(time.Minute), []Sample{{Name: "OneDrive.exe", TotalBytes: 380_000_000, TxBytes: 380_000_000}})
	if a == nil || !a.IsUpload || !strings.Contains(a.Hint, "uploaded") {
		t.Fatalf("expected upload burst alert for OneDrive.exe, got %+v", a)
	}
}
