package burst

import (
	"fmt"
	"strings"
	"time"
)

const (
	DefaultWindow    = 5 * time.Minute
	DefaultThreshold = int64(500 * 1_000_000) // 500 MB in 5 minutes
)

// Sample represents one periodic cumulative byte total for an application.
type Sample struct {
	Name       string
	TotalBytes int64
}

// Alert warns about a large background or update download burst without touching the app.
type Alert struct {
	AppName       string `json:"app_name"`
	BytesInWindow int64  `json:"bytes_in_window"`
	WindowSeconds int64  `json:"window_seconds"`
	Hint          string `json:"hint"`
}

type point struct {
	at    time.Time
	bytes int64
}

// Detector watches sliding-window per-app byte deltas to spot surprise multi-GB downloads.
type Detector struct {
	window    time.Duration
	threshold int64
	history   map[string][]point
	lastSeen  map[string]int64
}

func NewDetector(window time.Duration, thresholdBytes int64) *Detector {
	if window <= 0 {
		window = DefaultWindow
	}
	if thresholdBytes <= 0 {
		thresholdBytes = DefaultThreshold
	}
	return &Detector{
		window:    window,
		threshold: thresholdBytes,
		history:   make(map[string][]point),
		lastSeen:  make(map[string]int64),
	}
}

// Record ingests cumulative totals and returns the largest active burst alert, if any.
func (d *Detector) Record(now time.Time, samples []Sample) *Alert {
	cutoff := now.Add(-d.window)
	var top *Alert

	for _, s := range samples {
		name := strings.TrimSpace(s.Name)
		if name == "" || strings.EqualFold(name, "unattributed") || s.TotalBytes < 0 {
			continue
		}
		key := strings.ToLower(name)
		prev, hasPrev := d.lastSeen[key]
		d.lastSeen[key] = s.TotalBytes
		if !hasPrev {
			// Seed baseline without alerting on historic cycle totals.
			continue
		}
		delta := s.TotalBytes - prev
		if delta < 0 {
			// Counter reset or billing rollover: drop prior window history.
			delete(d.history, key)
			continue
		}
		if delta == 0 {
			d.pruneKey(key, cutoff)
			continue
		}
		hist := append(d.history[key], point{at: now, bytes: delta})
		hist = prunePoints(hist, cutoff)
		d.history[key] = hist

		var sum int64
		for _, p := range hist {
			sum += p.bytes
		}
		if sum >= d.threshold && (top == nil || sum > top.BytesInWindow) {
			top = &Alert{
				AppName:       name,
				BytesInWindow: sum,
				WindowSeconds: int64(d.window.Seconds()),
				Hint:          hintForApp(name, sum),
			}
		}
	}

	for key := range d.history {
		d.pruneKey(key, cutoff)
	}
	// Keep lastSeen bounded across months of short-lived executables.
	const maxTrackedApps = 256
	if len(d.lastSeen) > maxTrackedApps {
		for key := range d.lastSeen {
			if _, active := d.history[key]; !active {
				delete(d.lastSeen, key)
			}
			if len(d.lastSeen) <= maxTrackedApps {
				break
			}
		}
	}
	return top
}

func (d *Detector) pruneKey(key string, cutoff time.Time) {
	hist := prunePoints(d.history[key], cutoff)
	if len(hist) == 0 {
		delete(d.history, key)
		return
	}
	d.history[key] = hist
}

func prunePoints(pts []point, cutoff time.Time) []point {
	i := 0
	for i < len(pts) && pts[i].at.Before(cutoff) {
		i++
	}
	if i == 0 {
		return pts
	}
	return append([]point(nil), pts[i:]...)
}

func hintForApp(name string, bytes int64) string {
	low := strings.ToLower(name)
	mb := float64(bytes) / 1_000_000.0
	switch {
	case strings.Contains(low, "steam"):
		return fmt.Sprintf("Steam pulled %.0f MB. Set a download limit inside Steam Settings > Downloads.", mb)
	case strings.Contains(low, "epic"):
		return fmt.Sprintf("Epic pulled %.0f MB. Limit downloads in Epic Settings > Throttle Downloads.", mb)
	case strings.Contains(low, "riot"):
		return fmt.Sprintf("Riot pulled %.0f MB. Pause background updates until off-peak hours.", mb)
	case strings.Contains(low, "battle.net"), strings.Contains(low, "agent"):
		return fmt.Sprintf("%s pulled %.0f MB. Cap updates inside launcher Settings > Downloads.", name, mb)
	case strings.Contains(low, "svchost"), strings.Contains(low, "delivery"):
		return fmt.Sprintf("Windows pulled %.0f MB. Keep Delivery Optimization capped or pause updates.", mb)
	case strings.Contains(low, "torrent"), strings.Contains(low, "deluge"), strings.Contains(low, "transmission"), strings.Contains(low, "tixati"):
		return fmt.Sprintf("%s pulled/seeded %.0f MB. Pause finished torrents to stop burning fiber quota.", name, mb)
	case strings.Contains(low, "idman"), strings.Contains(low, "fdm"), strings.Contains(low, "jdownloader"), strings.Contains(low, "aria2"):
		return fmt.Sprintf("%s pulled %.0f MB. Set a speed limit or pause bulk downloads.", name, mb)
	case strings.Contains(low, "onedrive"), strings.Contains(low, "googledrive"), strings.Contains(low, "dropbox"), strings.Contains(low, "icloud"):
		return fmt.Sprintf("%s synced %.0f MB. Pause cloud sync or mark connection metered.", name, mb)
	case strings.Contains(low, "telegram"), strings.Contains(low, "discord"):
		return fmt.Sprintf("%s used %.0f MB. Turn off auto-download media in app Settings.", name, mb)
	default:
		return fmt.Sprintf("%s pulled %.0f MB recently. Pause large downloads if saving quota.", name, mb)
	}
}
