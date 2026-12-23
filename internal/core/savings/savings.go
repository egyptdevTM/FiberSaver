package savings

import (
	"encoding/json"
	"fmt"
	"sync"
)

// Constants used to compute transparent, conservative estimates alongside exact counters.
const (
	// DefaultDNSQueryEstBytes is a conservative average payload avoided per blocked
	// ad/tracker/telemetry DNS query (NXDOMAIN vs TCP/TLS handshake + response).
	DefaultDNSQueryEstBytes uint64 = 8 * 1024

	// DefaultVideoBaselineMbps represents a realistic unthrottled HD desktop ABR
	// baseline avoided when a paced video CDN tunnel is actively constrained.
	DefaultVideoBaselineMbps float64 = 8.0
)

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
}

// Tracker aggregates real-time exact counters and conservative estimated savings
// across service snapshots and restarts without inventing unmeasured byte totals.
type Tracker struct {
	mu               sync.Mutex
	cycleStart       string
	lanExcludedBytes uint64
	dnsBlockedBase   uint64
	dnsBlockedOffset uint64
	dnsBlockedLive   uint64
	videoPacedBase   uint64
	videoPacedOffset uint64
	videoPacedLive   uint64
	videoSavedBase   uint64
	videoSavedOffset uint64
	videoSavedLive   uint64
	activeVideo      int64
	videoLiveMbps    float64
	videoCapMbps     float64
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
	if blocked < t.dnsBlockedOffset {
		// Proxy restarted and reset its monotonic counter; preserve cycle total in base.
		t.dnsBlockedBase += t.dnsBlockedLive
		t.dnsBlockedOffset = 0
	}
	t.dnsBlockedLive = blocked - t.dnsBlockedOffset
	t.mu.Unlock()
}

// UpdateVideo sets the current process's monotonic Tier 1.5 video pacing counters.
func (t *Tracker) UpdateVideo(pacedBytes, savedEstBytes uint64, activeTunnels int64, liveMbps, capMbps float64) {
	t.mu.Lock()
	if pacedBytes < t.videoPacedOffset {
		t.videoPacedBase += t.videoPacedLive
		t.videoPacedOffset = 0
	}
	if savedEstBytes < t.videoSavedOffset {
		t.videoSavedBase += t.videoSavedLive
		t.videoSavedOffset = 0
	}
	t.videoPacedLive = pacedBytes - t.videoPacedOffset
	t.videoSavedLive = savedEstBytes - t.videoSavedOffset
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
