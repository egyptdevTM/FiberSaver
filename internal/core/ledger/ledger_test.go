package ledger

import (
	"strings"
	"testing"
	"time"
)

func TestSchemaContainsRollupTables(t *testing.T) {
	for _, want := range []string{"journal_mode = WAL", "usage_5m", "usage_hourly", "usage_daily", "meta"} {
		if !strings.Contains(SchemaSQL, want) {
			t.Fatalf("SchemaSQL missing %q", want)
		}
	}
}

func TestMonthlyCycleClamping(t *testing.T) {
	// Renewal day 31 during February (non-leap year 2026) clamps to Feb 28.
	now := time.Date(2026, time.February, 15, 10, 0, 0, 0, time.UTC)
	win, err := MonthlyCycle(now, 31)
	if err != nil {
		t.Fatalf("MonthlyCycle: %v", err)
	}
	wantStart := time.Date(2026, time.January, 31, 0, 0, 0, 0, time.UTC)
	wantEnd := time.Date(2026, time.February, 28, 0, 0, 0, 0, time.UTC)
	if !win.Start.Equal(wantStart) || !win.End.Equal(wantEnd) {
		t.Fatalf("got [%v, %v), want [%v, %v)", win.Start, win.End, wantStart, wantEnd)
	}

	// On Feb 28 itself, the new cycle starts Feb 28 and ends March 31.
	now2 := time.Date(2026, time.February, 28, 0, 0, 0, 0, time.UTC)
	win2, err := MonthlyCycle(now2, 31)
	if err != nil {
		t.Fatalf("MonthlyCycle on clamp day: %v", err)
	}
	wantEnd2 := time.Date(2026, time.March, 31, 0, 0, 0, 0, time.UTC)
	if !win2.Start.Equal(wantEnd) || !win2.End.Equal(wantEnd2) {
		t.Fatalf("got [%v, %v), want [%v, %v)", win2.Start, win2.End, wantEnd, wantEnd2)
	}
}

func TestMonthlyCycleRejectsInvalidDay(t *testing.T) {
	if _, err := MonthlyCycle(time.Now(), 0); err == nil {
		t.Fatal("expected error for renewalDay=0")
	}
	if _, err := MonthlyCycle(time.Now(), 32); err == nil {
		t.Fatal("expected error for renewalDay=32")
	}
}

func TestEvaluateThresholds(t *testing.T) {
	const capGB int64 = 100
	tests := []struct {
		name   string
		used   int64
		cutoff bool
		want   Threshold
	}{
		{"below 75", 74, true, Normal},
		{"at 75", 75, true, Warn75},
		{"at 90", 90, true, Tighten90},
		{"at 100 cutoff off", 100, false, Tighten90},
		{"at 100 cutoff on", 100, true, Cutoff100},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			st, err := Evaluate(tc.used, capGB, tc.cutoff)
			if err != nil {
				t.Fatalf("Evaluate: %v", err)
			}
			if st.Threshold != tc.want {
				t.Fatalf("got %v, want %v", st.Threshold, tc.want)
			}
		})
	}
}
