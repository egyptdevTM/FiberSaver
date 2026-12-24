package savings

import (
	"encoding/json"
	"fmt"
	"math"
	"sync"
	"time"
)

// Constants used to compute transparent, conservative estimates alongside exact counters.
const (
	// DefaultDNSQueryEstBytes is a conservative average payload avoided per blocked
	// ad/tracker/telemetry DNS query (NXDOMAIN vs TCP/TLS handshake + response).
	DefaultDNSQueryEstBytes uint64 = 8 * 1024

	// DefaultVideoBaselineMbps represents a realistic unthrottled HD desktop ABR
	// baseline avoided when a paced video CDN tunnel is actively constrained.
	DefaultVideoBaselineMbps float64 = 8.0

	// IdleRateThresholdBytesPerMin marks periods under 1 MB/min (~60 MB/hr) as idle shielding.
	IdleRateThresholdBytesPerMin float64 = 1_000_000.0
	rateWindowMinDuration                = 10 * time.Second
	rateWindowMaxDuration                = 10 * time.Minute
	maxRateSamples                       = 16
)

const (
	RateStateWarming = "warming"
	RateStateIdle    = "idle"
	RateStateSaving  = "saving"
	RateStateUsing   = "using"
)

type rateSample struct {
	at    time.Time
	used  uint64
	saved uint64
}

// PersistedState is stored under SQLite meta so cycle savings survive restarts.
type PersistedState struct {
	CycleStart         string `json:"cycle_start"`
	LANExcludedBytes   uint64 `json:"lan_excluded_bytes"`
	DNSBlockedBase     uint64 `json:"dns_blocked_base"`
	VideoPacedBase     uint64 `json:"video_paced_base"`
	VideoSavedEstBase  uint64 `json:"video_saved_est_base"`
}

// Snapshot reports both exact measured values and transparently labeled estimates
// for the active billing cycle.
type Snapshot struct {
	CycleStart string

	// Exact measured counters:
	LANExcludedBytes   uint64
	DNSBlockedCount    uint64
	VideoPacedBytes    uint64
	ActiveVideoTunnels int64
	VideoLiveMbps      float64
	VideoCapMbps       float64

	// Transparent estimates derived from exact counters:
	DNSSavedEstBytes   uint64
	VideoSavedEstBytes uint64
	TotalSavedEstBytes uint64

	// Rolling live rate (measured deltas over recent snapshots):
	UsedBytesPerMin  float64
	SavedBytesPerMin float64
	RateState        string
}

// Tracker aggregates real-time exact counters and conservative estimated savings
// across service snapshots and restarts without inventing unmeasured byte totals.
type Tracker struct {
	mu               sync.Mutex
	cycleStart       string
	lanExcludedBytes uint64
	dnsBlockedBase    uint64
	dnsBlockedOffset  uint64
	dnsBlockedLive    uint64
	lastRawDNS        uint64
	videoPacedBase    uint64
	videoPacedOffset  uint64
	videoPacedLive    uint64
	lastRawVideoPaced uint64
	videoSavedBase    uint64
	videoSavedOffset  uint64
	videoSavedLive    uint64
	lastRawVideoSaved uint64
	activeVideo       int64
	videoLiveMbps    float64
	videoCapMbps     float64
	rateSamples      []rateSample
}

func NewTracker(cycleStart string) *Tracker {
	return &Tracker{cycleStart: cycleStart}
}

// LoadJSON restores prior cycle totals if they belong to the same billing cycle.
func (t *Tracker) LoadJSON(raw string, currentCycleStart string) error {
	var s PersistedState
	if err := json.Unmarshal([]byte(raw), &s); err != nil {
		return err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if s.CycleStart != currentCycleStart {
		t.cycleStart = currentCycleStart
		t.lanExcludedBytes = 0
		t.dnsBlockedBase = 0
		t.dnsBlockedOffset += t.dnsBlockedLive
		t.dnsBlockedLive = 0
		t.videoPacedBase = 0
		t.videoPacedOffset += t.videoPacedLive
		t.videoPacedLive = 0
		t.videoSavedBase = 0
		t.videoSavedOffset += t.videoSavedLive
		t.videoSavedLive = 0
		t.rateSamples = nil
		return nil
	}
	t.cycleStart = s.CycleStart
	t.lanExcludedBytes = s.LANExcludedBytes
	t.dnsBlockedBase = s.DNSBlockedBase
	t.videoPacedBase = s.VideoPacedBase
	t.videoSavedBase = s.VideoSavedEstBase
	return nil
}

// SaveJSON serializes cumulative cycle totals including live in-memory deltas.
func (t *Tracker) SaveJSON() (string, error) {
	t.mu.Lock()
	s := PersistedState{
		CycleStart:        t.cycleStart,
		LANExcludedBytes:  t.lanExcludedBytes,
		DNSBlockedBase:    t.dnsBlockedBase + t.dnsBlockedLive,
		VideoPacedBase:    t.videoPacedBase + t.videoPacedLive,
		VideoSavedEstBase: t.videoSavedBase + t.videoSavedLive,
	}
	t.mu.Unlock()
	b, err := json.Marshal(s)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// RollCycle resets counters cleanly when the billing cycle advances while
// keeping offsets so monotonic process-lifetime stats never bleed into the new cycle.
func (t *Tracker) RollCycle(currentCycleStart string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.cycleStart == currentCycleStart {
		return
	}
	t.cycleStart = currentCycleStart
	t.lanExcludedBytes = 0
	t.dnsBlockedBase = 0
	t.dnsBlockedOffset += t.dnsBlockedLive
	t.dnsBlockedLive = 0
	t.videoPacedBase = 0
	t.videoPacedOffset += t.videoPacedLive
	t.videoPacedLive = 0
	t.videoSavedBase = 0
	t.videoSavedOffset += t.videoSavedLive
	t.videoSavedLive = 0
	t.rateSamples = nil
}

// RecordRateSample appends an honest (used, saved) observation for rolling rate computation.
// Non-monotonic resets (e.g. cycle rollover or ISP sync) clear prior samples cleanly.
func (t *Tracker) RecordRateSample(now time.Time, usedBytes, savedEstBytes uint64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if n := len(t.rateSamples); n > 0 {
		last := t.rateSamples[n-1]
		if now.Before(last.at) || usedBytes < last.used || savedEstBytes < last.saved {
			t.rateSamples = t.rateSamples[:0]
		} else if now.Equal(last.at) {
			t.rateSamples[n-1] = rateSample{at: now, used: usedBytes, saved: savedEstBytes}
			return
		}
	}
	t.rateSamples = append(t.rateSamples, rateSample{at: now, used: usedBytes, saved: savedEstBytes})
	cutoff := now.Add(-rateWindowMaxDuration)
	keep := 0
	for keep < len(t.rateSamples)-1 && t.rateSamples[keep].at.Before(cutoff) {
		keep++
	}
	if keep > 0 {
		t.rateSamples = append(t.rateSamples[:0], t.rateSamples[keep:]...)
	}
	if len(t.rateSamples) > maxRateSamples {
		t.rateSamples = append(t.rateSamples[:0], t.rateSamples[len(t.rateSamples)-maxRateSamples:]...)
	}
}

func computeRateLocked(samples []rateSample) (usedPerMin, savedPerMin float64, state string) {
	if len(samples) < 2 {
		return 0, 0, RateStateWarming
	}
	first := samples[0]
	last := samples[len(samples)-1]
	dt := last.at.Sub(first.at)
	if dt < rateWindowMinDuration {
		return 0, 0, RateStateWarming
	}
	if last.used < first.used || last.saved < first.saved {
		return 0, 0, RateStateWarming
	}
	mins := dt.Minutes()
	usedPerMin = float64(last.used-first.used) / mins
	savedPerMin = float64(last.saved-first.saved) / mins
	if usedPerMin < IdleRateThresholdBytesPerMin && savedPerMin < IdleRateThresholdBytesPerMin {
		return usedPerMin, savedPerMin, RateStateIdle
	}
	if savedPerMin >= usedPerMin {
		return usedPerMin, savedPerMin, RateStateSaving
	}
	return usedPerMin, savedPerMin, RateStateUsing
}

// AddLANExcluded records non-loopback LAN bytes prevented from billing the ISP cap.
func (t *Tracker) AddLANExcluded(rxBytes, txBytes uint64) {
	if rxBytes == 0 && txBytes == 0 {
		return
	}
	t.mu.Lock()
	t.lanExcludedBytes += rxBytes + txBytes
	t.mu.Unlock()
}

// UpdateDNS sets the current process's monotonic blocked DNS query count.
func (t *Tracker) UpdateDNS(blocked uint64) {
	t.mu.Lock()
	if blocked < t.lastRawDNS || blocked < t.dnsBlockedOffset {
		// Proxy restarted and reset its monotonic counter; preserve cycle total in base.
		t.dnsBlockedBase += t.dnsBlockedLive
		t.dnsBlockedOffset = 0
		t.dnsBlockedLive = 0
	}
	t.lastRawDNS = blocked
	if blocked >= t.dnsBlockedOffset {
		t.dnsBlockedLive = blocked - t.dnsBlockedOffset
	}
	t.mu.Unlock()
}

// UpdateVideo sets the current process's monotonic Tier 1.5 video pacing counters.
func (t *Tracker) UpdateVideo(pacedBytes, savedEstBytes uint64, activeTunnels int64, liveMbps, capMbps float64) {
	if math.IsNaN(liveMbps) || math.IsInf(liveMbps, 0) || liveMbps < 0 {
		liveMbps = 0
	}
	if math.IsNaN(capMbps) || math.IsInf(capMbps, 0) || capMbps < 0 {
		capMbps = 0
	}
	t.mu.Lock()
	if pacedBytes < t.lastRawVideoPaced || pacedBytes < t.videoPacedOffset {
		t.videoPacedBase += t.videoPacedLive
		t.videoPacedOffset = 0
		t.videoPacedLive = 0
	}
	if savedEstBytes < t.lastRawVideoSaved || savedEstBytes < t.videoSavedOffset {
		t.videoSavedBase += t.videoSavedLive
		t.videoSavedOffset = 0
		t.videoSavedLive = 0
	}
	t.lastRawVideoPaced = pacedBytes
	t.lastRawVideoSaved = savedEstBytes
	if pacedBytes >= t.videoPacedOffset {
		t.videoPacedLive = pacedBytes - t.videoPacedOffset
	}
	if savedEstBytes >= t.videoSavedOffset {
		t.videoSavedLive = savedEstBytes - t.videoSavedOffset
	}
	t.activeVideo = activeTunnels
	t.videoLiveMbps = liveMbps
	t.videoCapMbps = capMbps
	t.mu.Unlock()
}

// Snapshot returns a consistent view of exact counters and derived estimates.
func (t *Tracker) Snapshot() Snapshot {
	t.mu.Lock()
	defer t.mu.Unlock()
	dnsBlocked := t.dnsBlockedBase + t.dnsBlockedLive
	dnsEst := dnsBlocked * DefaultDNSQueryEstBytes
	videoPaced := t.videoPacedBase + t.videoPacedLive
	videoEst := t.videoSavedBase + t.videoSavedLive
	usedPerMin, savedPerMin, rateState := computeRateLocked(t.rateSamples)
	return Snapshot{
		CycleStart:         t.cycleStart,
		LANExcludedBytes:   t.lanExcludedBytes,
		DNSBlockedCount:    dnsBlocked,
		VideoPacedBytes:    videoPaced,
		ActiveVideoTunnels: t.activeVideo,
		VideoLiveMbps:      t.videoLiveMbps,
		VideoCapMbps:       t.videoCapMbps,
		DNSSavedEstBytes:   dnsEst,
		VideoSavedEstBytes: videoEst,
		TotalSavedEstBytes: dnsEst + videoEst,
		UsedBytesPerMin:    usedPerMin,
		SavedBytesPerMin:   savedPerMin,
		RateState:          rateState,
	}
}

// FormatCompact returns a concise real-time summary suitable for the tray UI.
func FormatCompact(s Snapshot) string {
	savedStr := formatBytesCompact(s.TotalSavedEstBytes)
	lanStr := formatBytesCompact(s.LANExcludedBytes)
	if s.ActiveVideoTunnels > 0 && s.VideoCapMbps > 0 {
		return fmt.Sprintf("Saved ~%s (video %.1f/%.1fM, %d DNS, %s LAN)",
			savedStr, s.VideoLiveMbps, s.VideoCapMbps, s.DNSBlockedCount, lanStr)
	}
	if s.LANExcludedBytes > 0 && s.VideoCapMbps > 0 {
		return fmt.Sprintf("Saved ~%s (%s LAN excl | PAC %.1fM)",
			savedStr, lanStr, s.VideoCapMbps)
	}
	if s.LANExcludedBytes > 0 {
		return fmt.Sprintf("Saved ~%s (%d DNS blk, %s LAN excl)",
			savedStr, s.DNSBlockedCount, lanStr)
	}
	if s.DNSBlockedCount > 0 || s.VideoSavedEstBytes > 0 {
		return fmt.Sprintf("Saved ~%s est (%d DNS blk, %s video)",
			savedStr, s.DNSBlockedCount, formatBytesCompact(s.VideoPacedBytes))
	}
	if s.VideoCapMbps > 0 {
		return fmt.Sprintf("Ready (PAC %.1f Mbps | %d DNS blk)", s.VideoCapMbps, s.DNSBlockedCount)
	}
	return "Saved: ~0.0 MB est (0 DNS blk)"
}

func formatBytesCompact(b uint64) string {
	switch {
	case b >= 1_000_000_000:
		return fmt.Sprintf("%.2f GB", float64(b)/1_000_000_000)
	case b >= 1_000_000:
		return fmt.Sprintf("%.1f MB", float64(b)/1_000_000)
	case b >= 1_000:
		return fmt.Sprintf("%.0f KB", float64(b)/1_000)
	default:
		return fmt.Sprintf("%d B", b)
	}
}
