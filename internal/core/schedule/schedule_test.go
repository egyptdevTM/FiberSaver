package schedule

import (
	"math"
	"testing"
	"time"
)

func TestRuleActiveSameDayAndOvernight(t *testing.T) {
	daytime := Rule{Enabled: true, StartHour: 17, EndHour: 23, CapMbps: 1.0}
	if err := daytime.Validate(); err != nil {
		t.Fatal(err)
	}
	if !daytime.Active(time.Date(2026, 12, 23, 18, 30, 0, 0, time.Local)) {
		t.Fatalf("expected 18:30 active in 17..23")
	}
	if daytime.Active(time.Date(2026, 12, 23, 23, 0, 0, 0, time.Local)) {
		t.Fatalf("expected 23:00 inactive in [17, 23)")
	}

	overnight := Rule{Enabled: true, StartHour: 22, EndHour: 8, CapMbps: 0.5}
	if !overnight.Active(time.Date(2026, 12, 23, 23, 15, 0, 0, time.Local)) {
		t.Fatalf("expected 23:15 active in 22..08")
	}
	if !overnight.Active(time.Date(2026, 12, 24, 3, 0, 0, 0, time.Local)) {
		t.Fatalf("expected 03:00 active in 22..08")
	}
	if overnight.Active(time.Date(2026, 12, 24, 12, 0, 0, 0, time.Local)) {
		t.Fatalf("expected 12:00 inactive in 22..08")
	}

	if err := (Rule{Enabled: true, StartHour: 10, EndHour: 10, CapMbps: 1}).Validate(); err == nil {
		t.Fatalf("expected validation error for equal start/end hours")
	}
	if err := (Rule{Enabled: true, StartHour: 22, EndHour: 8, CapMbps: math.NaN()}).Validate(); err == nil {
		t.Fatalf("expected validation error for NaN cap")
	}
	if err := (Rule{Enabled: true, StartHour: 22, EndHour: 8, CapMbps: math.Inf(1)}).Validate(); err == nil {
		t.Fatalf("expected validation error for Inf cap")
	}
}
