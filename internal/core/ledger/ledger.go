package ledger

import (
	"context"
	_ "embed"
	"fmt"
	"time"
)

//go:embed schema.sql
var SchemaSQL string

const (
	RetentionDays = 90
	Prune5mSQL    = `DELETE FROM usage_5m WHERE bucket_unix < ?;`
	PruneHourSQL  = `DELETE FROM usage_hourly WHERE bucket_unix < ?;`
	PruneDailySQL = `DELETE FROM usage_daily WHERE day_unix < ?;`
)

// Threshold represents progressive quota trigger states across a billing cycle.
type Threshold uint8

const (
	Normal Threshold = iota
	Warn75
	Tighten90
	Cutoff100
)

func (t Threshold) String() string {
	switch t {
	case Normal:
		return "normal"
	case Warn75:
		return "warn_75"
	case Tighten90:
		return "tighten_90"
	case Cutoff100:
		return "cutoff_100"
	default:
		return "unknown"
	}
}

// CycleWindow describes an ISP monthly billing cycle [Start, End).
type CycleWindow struct {
	Start time.Time
	End   time.Time
}

// Status captures current quota consumption and recommended enforcement level.
type Status struct {
	UsedBytes   int64
	CapBytes    int64
	PercentUsed float64
	Threshold   Threshold
	Action      string
}

// Row represents one aggregated usage record for persistence.
type Row struct {
	BucketUnix int64
	PID        uint32
	Name       string
	RxBytes    int64
	TxBytes    int64
}

// Store abstracts SQLite WAL persistence so core logic stays OS-agnostic.
// Wire modernc.org/sqlite behind this interface once dependencies are approved.
type Store interface {
	InitSchema(ctx context.Context) error
	Add5m(ctx context.Context, rows []Row) error
	TotalBetween(ctx context.Context, start, end time.Time) (int64, error)
	PruneOlderThan(ctx context.Context, cutoff time.Time) error
}

// MonthlyCycle computes the active [Start, End) UTC billing window for renewalDay (1..31),
// clamping short months (e.g., renewal day 31 becomes Feb 28/29).
func MonthlyCycle(now time.Time, renewalDay int) (CycleWindow, error) {
	if renewalDay < 1 || renewalDay > 31 {
		return CycleWindow{}, fmt.Errorf("renewalDay must be between 1 and 31, got %d", renewalDay)
	}
	u := now.UTC()
	curStart := clampedMonthDate(u.Year(), u.Month(), renewalDay)
	if !u.Before(curStart) {
		// Compute next month from day 1 to avoid AddDate overflow on day 31.
		ny, nm := shiftMonth(u.Year(), u.Month(), 1)
		return CycleWindow{
			Start: curStart,
			End:   clampedMonthDate(ny, nm, renewalDay),
		}, nil
	}
	py, pm := shiftMonth(u.Year(), u.Month(), -1)
	return CycleWindow{
		Start: clampedMonthDate(py, pm, renewalDay),
		End:   curStart,
	}, nil
}

// Evaluate maps cumulative cycle usage against capBytes to progressive triggers:
// 75% desktop alert, 90% auto-tighten (1080p->720p + WFP updater blocks), and
// optional 100% cutoff for non-whitelisted background apps.
func Evaluate(usedBytes, capBytes int64, cutoffEnabled bool) (Status, error) {
	if usedBytes < 0 {
		return Status{}, fmt.Errorf("usedBytes must be non-negative, got %d", usedBytes)
	}
	if capBytes <= 0 {
		return Status{}, fmt.Errorf("capBytes must be positive, got %d", capBytes)
	}
	pct := (float64(usedBytes) / float64(capBytes)) * 100.0
	st := Status{
		UsedBytes:   usedBytes,
		CapBytes:    capBytes,
		PercentUsed: pct,
		Threshold:   Normal,
		Action:      "none",
	}
	switch {
	case pct >= 100.0:
		if cutoffEnabled {
			st.Threshold = Cutoff100
			st.Action = "block_non_whitelisted_background_apps"
		} else {
			st.Threshold = Tighten90
			st.Action = "tighten_video_720p_and_block_updaters"
		}
	case pct >= 90.0:
		st.Threshold = Tighten90
		st.Action = "tighten_video_720p_and_block_updaters"
	case pct >= 75.0:
		st.Threshold = Warn75
		st.Action = "notify_user"
	}
	return st, nil
}

// PruneCutoff returns the timestamp older than RetentionDays (90 days).
func PruneCutoff(now time.Time) time.Time {
	return now.UTC().AddDate(0, 0, -RetentionDays)
}

func shiftMonth(year int, month time.Month, delta int) (int, time.Month) {
	first := time.Date(year, month, 1, 0, 0, 0, 0, time.UTC).AddDate(0, delta, 0)
	return first.Year(), first.Month()
}

func clampedMonthDate(year int, month time.Month, day int) time.Time {
	lastDay := time.Date(year, month+1, 0, 0, 0, 0, 0, time.UTC).Day()
	if day > lastDay {
		day = lastDay
	}
	return time.Date(year, month, day, 0, 0, 0, 0, time.UTC)
}
