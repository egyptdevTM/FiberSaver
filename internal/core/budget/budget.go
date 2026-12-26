package budget

import (
	"fmt"
	"math"
	"time"

	"github.com/egyptdevTM/FiberSaver/internal/core/ledger"
)

const (
	LevelSafe     = "safe"
	LevelSlowDown = "slow_down"
	LevelSaveHard = "save_hard"

	CapMbps240p  = 0.5
	CapMbps360p  = 1.0
	CapMbps480p  = 2.0
	CapMbps720p  = 3.5
	CapMbps1080p = 5.5
	CapMbps1440p = 12.0 // 2K ABR preset (no savings claimed vs 8.0 Mbps HD baseline)
	CapMbps2160p = 25.0 // 4K ABR preset (no savings claimed vs 8.0 Mbps HD baseline)
)

// CommonBundleGB lists popular editable home/mobile quota sizes in GB (no ISP pricing).
var CommonBundleGB = []float64{140, 200, 250, 400, 600, 1000}

// Plan reports daily remaining budget and recommended video pacing cap for the active cycle.
type Plan struct {
	EffectiveUsedBytes  int64   `json:"effective_used_bytes"`
	RemainingBytes      int64   `json:"remaining_bytes"`
	DaysLeft            int     `json:"days_left"`
	DaysElapsed         int     `json:"days_elapsed"`
	DailyAllowanceBytes int64   `json:"daily_allowance_bytes"`
	PaceRatio           float64 `json:"pace_ratio"` // actual daily avg / ideal even daily avg
	Level               string  `json:"level"`      // safe, slow_down, save_hard
	RecommendedCapMbps  float64 `json:"recommended_cap_mbps"`
	AvgDailyBytes       int64   `json:"avg_daily_bytes"`
	ProjectedCycleBytes int64   `json:"projected_cycle_bytes"`
	DaysUntilEmpty      int     `json:"days_until_empty"` // 0 if already empty, -1 if zero burn so far
	RunsOutEarlyDays    int     `json:"runs_out_early_days"`
}

// ComputeOffset returns the household adjustment needed so FiberSaver matches an ISP app reading
// (for example My WE or Ana Vodafone). A negative reading is rejected.
func ComputeOffset(ispReportedBytes, deviceUsedBytes int64) (int64, error) {
	if ispReportedBytes < 0 {
		return 0, fmt.Errorf("ispReportedBytes must be non-negative, got %d", ispReportedBytes)
	}
	if deviceUsedBytes < 0 {
		deviceUsedBytes = 0
	}
	return ispReportedBytes - deviceUsedBytes, nil
}

// EffectiveUsed combines local device usage with an optional household offset,
// clamped to [0, math.MaxInt64] so extreme offsets never wrap negative to 0.
func EffectiveUsed(deviceUsedBytes, offsetBytes int64) int64 {
	if deviceUsedBytes < 0 {
		deviceUsedBytes = 0
	}
	if offsetBytes > 0 && deviceUsedBytes > math.MaxInt64-offsetBytes {
		return math.MaxInt64
	}
	total := deviceUsedBytes + offsetBytes
	if total < 0 {
		return 0
	}
	return total
}

// Evaluate computes the daily safe budget and auto-step video cap across the monthly cycle.
func Evaluate(effectiveUsedBytes, capBytes int64, now time.Time, renewalDay int) (Plan, error) {
	if capBytes <= 0 {
		return Plan{}, fmt.Errorf("capBytes must be positive, got %d", capBytes)
	}
	if effectiveUsedBytes < 0 {
		effectiveUsedBytes = 0
	}
	win, err := ledger.MonthlyCycle(now, renewalDay)
	if err != nil {
		return Plan{}, err
	}
	u := now.UTC()
	totalDays := int(math.Ceil(win.End.Sub(win.Start).Hours() / 24.0))
	if totalDays < 1 {
		totalDays = 30
	}
	daysElapsed := int(u.Sub(win.Start).Hours()/24.0) + 1
	if daysElapsed < 1 {
		daysElapsed = 1
	}
	if daysElapsed > totalDays {
		daysElapsed = totalDays
	}
	daysLeft := int(math.Ceil(win.End.Sub(u).Hours() / 24.0))
	if daysLeft < 1 {
		daysLeft = 1
	}

	remaining := capBytes - effectiveUsedBytes
	if remaining < 0 {
		remaining = 0
	}
	dailyAllow := remaining / int64(daysLeft)

	idealUsed := (float64(capBytes) / float64(totalDays)) * float64(daysElapsed)
	paceRatio := 0.0
	if idealUsed > 0 {
		paceRatio = float64(effectiveUsedBytes) / idealUsed
	}

	level := LevelSafe
	switch {
	case remaining == 0 || paceRatio >= 1.25 || float64(effectiveUsedBytes) >= float64(capBytes)*0.90:
		level = LevelSaveHard
	case paceRatio >= 1.05 || float64(effectiveUsedBytes) >= float64(capBytes)*0.75:
		level = LevelSlowDown
	}

	avgDaily := effectiveUsedBytes / int64(daysElapsed)
	var projected int64
	if avgDaily > math.MaxInt64/int64(totalDays) {
		projected = math.MaxInt64
	} else {
		projected = avgDaily * int64(totalDays)
	}
	daysUntilEmpty := -1
	runsOutEarly := 0
	if remaining == 0 {
		daysUntilEmpty = 0
		runsOutEarly = daysLeft
	} else if avgDaily > 0 {
		d := remaining / avgDaily
		if d > math.MaxInt {
			daysUntilEmpty = math.MaxInt
		} else {
			daysUntilEmpty = int(d)
		}
		if daysUntilEmpty == 0 {
			daysUntilEmpty = 1
		}
		if daysUntilEmpty < daysLeft {
			runsOutEarly = daysLeft - daysUntilEmpty
		}
	}

	return Plan{
		EffectiveUsedBytes:  effectiveUsedBytes,
		RemainingBytes:      remaining,
		DaysLeft:            daysLeft,
		DaysElapsed:         daysElapsed,
		DailyAllowanceBytes: dailyAllow,
		PaceRatio:           paceRatio,
		Level:               level,
		RecommendedCapMbps:  StepDownCap(CapMbps720p, level),
		AvgDailyBytes:       avgDaily,
		ProjectedCycleBytes: projected,
		DaysUntilEmpty:      daysUntilEmpty,
		RunsOutEarlyDays:    runsOutEarly,
	}, nil
}

// StepDownCap lowers a user's preferred video cap smoothly when pacing runs hot.
// It never raises the cap above preferredMbps and floors at 240p (0.5 Mbps).
func StepDownCap(preferredMbps float64, level string) float64 {
	if math.IsNaN(preferredMbps) || math.IsInf(preferredMbps, 0) || preferredMbps <= 0 {
		preferredMbps = CapMbps720p
	}
	if preferredMbps < CapMbps240p {
		return CapMbps240p
	}
	var ceiling float64
	switch level {
	case LevelSaveHard:
		ceiling = CapMbps360p
		if preferredMbps <= CapMbps360p {
			ceiling = CapMbps240p
		}
	case LevelSlowDown:
		ceiling = CapMbps480p
		if preferredMbps <= CapMbps480p {
			ceiling = CapMbps360p
		}
	default:
		ceiling = preferredMbps
	}
	if preferredMbps < ceiling {
		return preferredMbps
	}
	if ceiling < CapMbps240p {
		return CapMbps240p
	}
	return ceiling
}
