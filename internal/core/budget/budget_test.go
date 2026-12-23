package budget

import (
	"math"
	"testing"
	"time"
)

func TestComputeOffsetAndEffectiveUsed(t *testing.T) {
	off, err := ComputeOffset(82_000_000_000, 12_000_000_000)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if off != 70_000_000_000 {
		t.Fatalf("got offset %d, want 70000000000", off)
	}
	if got := EffectiveUsed(15_000_000_000, off); got != 85_000_000_000 {
		t.Fatalf("got effective %d, want 85000000000", got)
	}
	if got := EffectiveUsed(1_000, -5_000); got != 0 {
		t.Fatalf("expected clamp to 0, got %d", got)
	}
	if _, err := ComputeOffset(-1, 0); err == nil {
		t.Fatalf("expected error on negative ISP reading")
	}
}

func TestEvaluateDailyBudgetLevels(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC) // mid-cycle (day 16 of 31)
	capBytes := int64(250_000_000_000)

	safe, err := Evaluate(80_000_000_000, capBytes, now, 1)
	if err != nil {
		t.Fatalf("safe eval error: %v", err)
	}
	if safe.Level != LevelSafe {
		t.Fatalf("expected safe, got %s (ratio=%.2f)", safe.Level, safe.PaceRatio)
	}
	if safe.DaysLeft != 16 {
		t.Fatalf("expected 16 days left, got %d", safe.DaysLeft)
	}

	slow, err := Evaluate(145_000_000_000, capBytes, now, 1)
	if err != nil {
		t.Fatalf("slow eval error: %v", err)
	}
	if slow.Level != LevelSlowDown {
		t.Fatalf("expected slow_down, got %s (ratio=%.2f)", slow.Level, slow.PaceRatio)
	}

	hard, err := Evaluate(210_000_000_000, capBytes, now, 1)
	if err != nil {
		t.Fatalf("hard eval error: %v", err)
	}
	if hard.Level != LevelSaveHard {
		t.Fatalf("expected save_hard, got %s (ratio=%.2f)", hard.Level, hard.PaceRatio)
	}
}

func TestStepDownCapNeverExceedsPreferred(t *testing.T) {
	if got := StepDownCap(CapMbps480p, LevelSafe); got != CapMbps480p {
		t.Fatalf("got %.1f, want 2.0", got)
	}
	if got := StepDownCap(CapMbps720p, LevelSlowDown); got != CapMbps480p {
		t.Fatalf("got %.1f, want 2.0", got)
	}
	if got := StepDownCap(CapMbps360p, LevelSaveHard); got != CapMbps240p {
		t.Fatalf("got %.1f, want 0.5", got)
	}
	if got := StepDownCap(math.NaN(), LevelSafe); got != CapMbps720p {
		t.Fatalf("expected NaN preferred cap to default to 720p, got %v", got)
	}
	if got := StepDownCap(math.Inf(1), LevelSafe); got != CapMbps720p {
		t.Fatalf("expected Inf preferred cap to default to 720p, got %v", got)
	}
}
