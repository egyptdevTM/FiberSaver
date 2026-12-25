package burst

import (
	"fmt"
	"math"
	"strings"
	"time"
)

const (
	DefaultWindow          = 5 * time.Minute
	DefaultThreshold       = int64(500 * 1_000_000) // 500 MB downloaded in 5 minutes
	DefaultUploadThreshold = int64(250 * 1_000_000) // 250 MB uploaded in 5 minutes
)

// Sample represents one periodic cumulative byte total for an application.
type Sample struct {
	Name       string
	TotalBytes int64
	TxBytes    int64
}

// Alert warns about a large background download or upload burst without touching the app.
type Alert struct {
	AppName       string `json:"app_name"`
	BytesInWindow int64  `json:"bytes_in_window"`
	WindowSeconds int64  `json:"window_seconds"`
	IsUpload      bool   `json:"is_upload,omitempty"`
	Hint          string `json:"hint"`
}

type point struct {
	at    time.Time
	bytes int64
}

// Detector watches sliding-window per-app byte deltas to spot surprise multi-GB downloads and uploads.
type Detector struct {
	window      time.Duration
	threshold   int64
	txThreshold int64
	history     map[string][]point
	lastSeen    map[string]int64
	txHistory   map[string][]point
	txLastSeen  map[string]int64
	lastSeenAt  map[string]time.Time
	txSeenAt    map[string]time.Time
	lastTime    time.Time
}

func NewDetector(window time.Duration, thresholdBytes int64) *Detector {
	if window <= 0 {
		window = DefaultWindow
	}
	if thresholdBytes <= 0 {
		thresholdBytes = DefaultThreshold
	}
	return &Detector{
		window:      window,
		threshold:   thresholdBytes,
		txThreshold: DefaultUploadThreshold,
		history:     make(map[string][]point),
		lastSeen:    make(map[string]int64),
		txHistory:   make(map[string][]point),
		txLastSeen:  make(map[string]int64),
		lastSeenAt:  make(map[string]time.Time),
		txSeenAt:    make(map[string]time.Time),
	}
}

// Record ingests cumulative totals and returns the largest active download or upload burst alert.
func (d *Detector) Record(now time.Time, samples []Sample) *Alert {
	if !d.lastTime.IsZero() && now.Before(d.lastTime) {
		clear(d.history)
		clear(d.lastSeen)
		clear(d.txHistory)
		clear(d.txLastSeen)
		clear(d.lastSeenAt)
		clear(d.txSeenAt)
		d.lastTime = now
		return nil
	}
	d.lastTime = now
	cutoff := now.Add(-d.window)
	var top *Alert

	for _, s := range samples {
		name := strings.TrimSpace(s.Name)
		if name == "" || strings.EqualFold(name, "unattributed") {
			continue
		}
		key := strings.ToLower(name)
		if s.TotalBytes >= 0 {
			prev, hasPrev := d.lastSeen[key]
			d.lastSeen[key] = s.TotalBytes
			d.lastSeenAt[key] = now
			if hasPrev {
				delta := s.TotalBytes - prev
				if delta < 0 {
					delete(d.history, key)
				} else {
					pts := d.history[key]
					if delta > 0 {
						pts = append(pts, point{at: now, bytes: delta})
					}
					hist := prunePoints(pts, cutoff)
					if len(hist) == 0 {
						delete(d.history, key)
					} else {
						d.history[key] = hist
						var sum int64
						for _, p := range hist {
							if p.bytes > math.MaxInt64-sum {
								sum = math.MaxInt64
								break
							}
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
				}
			}
		}

		// Track upload bursts separately so silent cloud backups/seeding get surfaced clearly.
		if s.TxBytes >= 0 {
			prevTx, hasTx := d.txLastSeen[key]
			d.txLastSeen[key] = s.TxBytes
			d.txSeenAt[key] = now
			if hasTx {
				txDelta := s.TxBytes - prevTx
				if txDelta < 0 {
					delete(d.txHistory, key)
				} else {
					txPts := d.txHistory[key]
					if txDelta > 0 {
						txPts = append(txPts, point{at: now, bytes: txDelta})
					}
					txHist := prunePoints(txPts, cutoff)
					if len(txHist) == 0 {
						delete(d.txHistory, key)
					} else {
						d.txHistory[key] = txHist
						var txSum int64
						for _, p := range txHist {
							if p.bytes > math.MaxInt64-txSum {
								txSum = math.MaxInt64
								break
							}
							txSum += p.bytes
						}
						if txSum >= d.txThreshold && (top == nil || txSum > top.BytesInWindow) {
							top = &Alert{
								AppName:       name,
								BytesInWindow: txSum,
								WindowSeconds: int64(d.window.Seconds()),
								IsUpload:      true,
								Hint:          fmt.Sprintf("%s uploaded %.0f MB recently. Pause cloud sync, backups, or seeding to save quota.", name, float64(txSum)/1_000_000.0),
							}
						}
					}
				}
			}
		}
	}

	for key := range d.history {
		d.pruneKey(key, cutoff)
	}
	for key := range d.txHistory {
		d.pruneMapKey(d.txHistory, key, cutoff)
	}
	// Evict oldest-seen inactive entries first so active apps never lose their baseline.
	const maxTrackedApps = 256
	evictOldest(d.lastSeen, d.lastSeenAt, d.history, maxTrackedApps)
	evictOldest(d.txLastSeen, d.txSeenAt, d.txHistory, maxTrackedApps)
	return top
}

func evictOldest(last map[string]int64, seenAt map[string]time.Time, active map[string][]point, max int) {
	for len(last) > max {
		var oldestKey string
		var oldestTime time.Time
		found := false
		for k := range last {
			if _, isAct := active[k]; isAct {
				continue
			}
			ts := seenAt[k]
			if !found || ts.Before(oldestTime) {
				oldestKey = k
				oldestTime = ts
				found = true
			}
		}
		if !found {
			// Hard cap: evict oldest overall so churn across >256 active apps cannot grow unboundedly.
			for k, ts := range seenAt {
				if !found || ts.Before(oldestTime) {
					oldestKey = k
					oldestTime = ts
					found = true
				}
			}
			if !found {
				return
			}
			delete(active, oldestKey)
		}
		delete(last, oldestKey)
		delete(seenAt, oldestKey)
	}
}

func (d *Detector) pruneKey(key string, cutoff time.Time) {
	d.pruneMapKey(d.history, key, cutoff)
}

func (d *Detector) pruneMapKey(m map[string][]point, key string, cutoff time.Time) {
	hist := prunePoints(m[key], cutoff)
	if len(hist) == 0 {
		delete(m, key)
		return
	}
	m[key] = hist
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
	case strings.Contains(low, "battle.net"), low == "agent.exe":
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
