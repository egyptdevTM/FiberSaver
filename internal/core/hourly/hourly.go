package hourly

import (
	"fmt"
	"math"
	"time"
)

const (
	Window               = 60 * time.Minute
	DefaultCapGB         = 3.0
	ReleaseHysteresis    = 0.70       // Release brake only once rolling burn falls below 70% of cap.
	IdleRateBytesPerHour = 50_000_000 // 50 MB/hr: keepalive noise threshold for sleep-anchor reset.
)

func isIdleGap(prev, next sample) bool {
	span := next.at.Sub(prev.at)
	if span <= Window {
		return false
	}
	delta := next.totalBytes - prev.totalBytes
	return float64(delta)*(float64(Window)/float64(span)) <= IdleRateBytesPerHour
}

type sample struct {
	at         time.Time
	totalBytes int64
}

// Status reports live rolling 60-minute quota consumption and emergency-brake state.
type Status struct {
	HourBytes      int64   `json:"hour_bytes"`
	BurnGBPerHour  float64 `json:"burn_gb_per_hour"`
	CapGBPerHour   float64 `json:"cap_gb_per_hour"`
	BrakeActive    bool    `json:"brake_active"`
	WarningMessage string  `json:"warning_message,omitempty"`
}

// Guard tracks cumulative cycle bytes across a rolling 60-minute window and trips
// an emergency 240p brake when an hourly runaway burn exceeds CapGBPerHour.
type Guard struct {
	samples     []sample
	brakeActive bool
}

func NewGuard() *Guard {
	return &Guard{}
}

// Record ingests the latest cumulative cycle byte counter (never resets on small noise)
// and evaluates the rolling 60-minute burn against capGB (<= 0 disables the brake).
func (g *Guard) Record(now time.Time, cumulativeBytes int64, capGB float64, topApp string) Status {
	if cumulativeBytes < 0 {
		cumulativeBytes = 0
	}
	cutoff := now.Add(-Window)

	// Reset window on cycle roll or backwards NTP clock step.
	if n := len(g.samples); n > 0 && (cumulativeBytes < g.samples[n-1].totalBytes || now.Before(g.samples[n-1].at)) {
		g.samples = g.samples[:0]
		g.brakeActive = false
	}
	g.samples = append(g.samples, sample{at: now, totalBytes: cumulativeBytes})

	// Keep the last sample at or before cutoff so delta covers the full rolling hour.
	drop := 0
	for drop+1 < len(g.samples) && g.samples[drop+1].at.Before(cutoff) {
		drop++
	}
	if drop > 0 {
		g.samples = append([]sample(nil), g.samples[drop:]...)
	}
	// After a long sleep with only low-rate keepalive traffic, anchor at wake-up so post-wake bursts trip immediately.
	for len(g.samples) >= 3 && g.samples[0].at.Before(cutoff) && isIdleGap(g.samples[0], g.samples[1]) {
		g.samples = append([]sample(nil), g.samples[1:]...)
	}

	var hourBytes int64
	if len(g.samples) >= 2 {
		rawDelta := g.samples[len(g.samples)-1].totalBytes - g.samples[0].totalBytes
		if rawDelta > 0 {
			span := g.samples[len(g.samples)-1].at.Sub(g.samples[0].at)
			// Prorate across sleep/idle gaps > 60m so waking up never trips a false hourly brake.
			if span > Window {
				scaled := float64(rawDelta) * (float64(Window) / float64(span))
				if scaled >= float64(math.MaxInt64) {
					hourBytes = math.MaxInt64
				} else {
					hourBytes = int64(scaled)
				}
			} else {
				hourBytes = rawDelta
			}
		}
	}
	burnGB := float64(hourBytes) / 1_000_000_000.0

	if math.IsNaN(capGB) || math.IsInf(capGB, 0) || capGB <= 0 {
		g.brakeActive = false
		return Status{HourBytes: hourBytes, BurnGBPerHour: burnGB, CapGBPerHour: 0}
	}

	capBytes := capGB * 1_000_000_000.0
	hourBytesF := float64(hourBytes)
	if !g.brakeActive && hourBytesF >= capBytes {
		g.brakeActive = true
	} else if g.brakeActive && hourBytesF < capBytes*ReleaseHysteresis {
		g.brakeActive = false
	}

	var msg string
	if g.brakeActive {
		if topApp != "" {
			msg = fmt.Sprintf("High usage: %.1f GB/hr (%s). Video slowed to 240p.", burnGB, topApp)
		} else {
			msg = fmt.Sprintf("High usage: %.1f GB/hr. Video slowed to 240p.", burnGB)
		}
	}
	return Status{
		HourBytes:      hourBytes,
		BurnGBPerHour:  burnGB,
		CapGBPerHour:   capGB,
		BrakeActive:    g.brakeActive,
		WarningMessage: msg,
	}
}
