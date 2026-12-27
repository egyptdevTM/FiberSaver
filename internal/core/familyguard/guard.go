package familyguard

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"time"
)

const (
	// SafeHomeDailyBytes is 5 GB/day (150 GB monthly WE bundle / 30 days).
	SafeHomeDailyBytes int64 = 5_000_000_000
	// WarnOtherTotalBytes triggers a gentle heads-up when other devices exceed 5 GB.
	WarnOtherTotalBytes int64 = 5_000_000_000
	// CriticalOtherTotalBytes flags heavy non-PC burn (10 GB+).
	CriticalOtherTotalBytes int64 = 10_000_000_000
	// WarnOtherDeltaBytes triggers a recent-burn alert (5 GB+ since last check).
	WarnOtherDeltaBytes int64 = 5_000_000_000
	// CriticalOtherDeltaBytes triggers a critical recent-burn alert (10 GB+ since last check).
	CriticalOtherDeltaBytes int64 = 10_000_000_000
	// MaxSnapshots caps persisted SQLite meta history.
	MaxSnapshots = 12
)

// Snapshot records a paired ISP-reported household total and local PC total.
type Snapshot struct {
	UnixSec  int64  `json:"unix_sec"`
	CycleKey string `json:"cycle_key"`
	ISPBytes int64  `json:"isp_bytes"`
	PCBytes  int64  `json:"pc_bytes"`
}

// Report summarizes non-PC household consumption and strict-budget guidance.
type Report struct {
	OtherDevicesBytes      int64   `json:"other_devices_bytes"`
	OtherDevicesDeltaBytes int64   `json:"other_devices_delta_bytes,omitempty"`
	PCDeltaBytes           int64   `json:"pc_delta_bytes,omitempty"`
	DeltaHours             float64 `json:"delta_hours,omitempty"`
	OtherDevicesSharePct   float64 `json:"other_devices_share_pct,omitempty"`
	AlertLevel             string  `json:"alert_level,omitempty"` // "", "warn", "critical"
	StrictBudget           bool    `json:"strict_budget,omitempty"`
	DailyAllowanceGB       float64 `json:"daily_allowance_gb,omitempty"`
	LANDNSActive           bool    `json:"lan_dns_active,omitempty"`
	LANIP                  string  `json:"lan_ip,omitempty"`
	RouterURL              string  `json:"router_url,omitempty"`
}

// AppendSnapshot adds s to snaps (keeping only matching cycleKey entries and at most MaxSnapshots).
func AppendSnapshot(snaps []Snapshot, s Snapshot) []Snapshot {
	if s.CycleKey == "" || s.ISPBytes < 0 {
		return snaps
	}
	if s.PCBytes < 0 {
		s.PCBytes = 0
	}
	var out []Snapshot
	for _, old := range snaps {
		if old.CycleKey == s.CycleKey {
			out = append(out, old)
		}
	}
	out = append(out, s)
	sort.SliceStable(out, func(i, j int) bool {
		return out[i].UnixSec < out[j].UnixSec
	})
	if len(out) > MaxSnapshots {
		out = out[len(out)-MaxSnapshots:]
	}
	return out
}

// ParseSnapshots decodes a JSON array from SQLite meta, returning nil on empty input.
func ParseSnapshots(raw string) ([]Snapshot, error) {
	if raw == "" {
		return nil, nil
	}
	var out []Snapshot
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil, fmt.Errorf("parse family snapshots: %w", err)
	}
	return out, nil
}

// EncodeSnapshots marshals snaps to compact JSON.
func EncodeSnapshots(snaps []Snapshot) (string, error) {
	b, err := json.Marshal(snaps)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// StrictDailyThreshold returns the daily allowance below which StrictBudget engages:
// 80% of capBytes/totalDays when capBytes > 0, falling back to SafeHomeDailyBytes otherwise.
func StrictDailyThreshold(capBytes int64, totalDays int) int64 {
	if capBytes <= 0 {
		return SafeHomeDailyBytes
	}
	if totalDays <= 0 {
		totalDays = 30
	}
	baseline := capBytes / int64(totalDays)
	return (baseline * 4) / 5
}

// Evaluate produces an honest whole-house burn report without inflating or guessing bytes.
// Callers that know the active cycle cap and length should prefer EvaluateWithCap.
func Evaluate(snaps []Snapshot, cycleKey string, pcBytes, offsetBytes, dailyAllowanceBytes int64) Report {
	return EvaluateWithCap(snaps, cycleKey, pcBytes, offsetBytes, dailyAllowanceBytes, 0, 0)
}

// EvaluateWithCap matches Evaluate while deriving StrictBudget proportionally from the plan cap.
func EvaluateWithCap(snaps []Snapshot, cycleKey string, pcBytes, offsetBytes, dailyAllowanceBytes, capBytes int64, totalDays int) Report {
	if pcBytes < 0 {
		pcBytes = 0
	}
	otherTotal := offsetBytes
	if otherTotal < 0 {
		otherTotal = 0
	}
	effectiveTotal := pcBytes + otherTotal
	var sharePct float64
	if effectiveTotal > 0 && otherTotal > 0 {
		sharePct = (float64(otherTotal) / float64(effectiveTotal)) * 100.0
	}

	var r Report
	r.OtherDevicesBytes = otherTotal
	r.OtherDevicesSharePct = sharePct
	r.RouterURL = "http://192.168.1.1"
	strictLimit := StrictDailyThreshold(capBytes, totalDays)
	if dailyAllowanceBytes >= 0 {
		r.DailyAllowanceGB = float64(dailyAllowanceBytes) / 1_000_000_000.0
		if effectiveTotal > 0 && dailyAllowanceBytes < strictLimit {
			r.StrictBudget = true
		}
	}

	var cycleSnaps []Snapshot
	for _, s := range snaps {
		if s.CycleKey == cycleKey && s.ISPBytes >= 0 {
			cycleSnaps = append(cycleSnaps, s)
		}
	}
	sort.SliceStable(cycleSnaps, func(i, j int) bool {
		return cycleSnaps[i].UnixSec < cycleSnaps[j].UnixSec
	})

	if len(cycleSnaps) >= 2 {
		latest := cycleSnaps[len(cycleSnaps)-1]
		baseline := cycleSnaps[len(cycleSnaps)-2]
		// Prefer the most recent baseline at least 1 hour earlier so rapid double-syncs do not hide daily burn.
		for i := len(cycleSnaps) - 2; i >= 0; i-- {
			if latest.UnixSec-cycleSnaps[i].UnixSec >= 3600 {
				baseline = cycleSnaps[i]
				break
			}
		}
		dt := latest.UnixSec - baseline.UnixSec
		if dt > 0 {
			r.DeltaHours = float64(dt) / 3600.0
			ispDelta := latest.ISPBytes - baseline.ISPBytes
			pcDelta := latest.PCBytes - baseline.PCBytes
			if pcDelta < 0 {
				pcDelta = 0
			}
			if ispDelta > 0 {
				otherDelta := ispDelta - pcDelta
				if otherDelta < 0 {
					otherDelta = 0
				}
				r.PCDeltaBytes = pcDelta
				r.OtherDevicesDeltaBytes = otherDelta
			}
		}
	}

	// Honest alert thresholds (delta-first when available, total-share fallback on first sync).
	switch {
	case r.OtherDevicesDeltaBytes >= CriticalOtherDeltaBytes:
		r.AlertLevel = "critical"
	case r.OtherDevicesDeltaBytes >= WarnOtherDeltaBytes:
		r.AlertLevel = "warn"
	case r.OtherDevicesBytes >= CriticalOtherTotalBytes && sharePct >= 60.0:
		r.AlertLevel = "critical"
	case r.OtherDevicesBytes >= WarnOtherTotalBytes && sharePct >= 50.0:
		r.AlertLevel = "warn"
	case r.StrictBudget && r.OtherDevicesBytes >= 2_000_000_000 && sharePct >= 50.0:
		r.AlertLevel = "warn"
	}

	return r
}

// DetectLANIPv4 returns the best active private RFC 1918 IPv4 address for router DNS setup.
func DetectLANIPv4() string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	return PickLANIPv4(ifaces, func(iface net.Interface) ([]net.Addr, error) {
		return iface.Addrs()
	})
}

// PickLANIPv4 selects a private LAN IPv4 address, preferring 192.168.x.x.
func PickLANIPv4(ifaces []net.Interface, addrsFn func(net.Interface) ([]net.Addr, error)) string {
	var best string
	bestRank := 99
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 || iface.Flags&net.FlagPointToPoint != 0 {
			continue
		}
		if isVirtualInterfaceName(iface.Name) {
			continue
		}
		addrs, err := addrsFn(iface)
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok || ipNet.IP == nil {
				continue
			}
			addr, ok := netip.AddrFromSlice(ipNet.IP.To4())
			if !ok || !addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() {
				continue
			}
			b := addr.As4()
			rank := 3
			switch {
			case b[0] == 192 && b[1] == 168:
				rank = 1
			case b[0] == 10:
				rank = 2
			case b[0] == 172 && b[1] >= 16 && b[1] <= 31:
				rank = 3
			}
			if rank < bestRank {
				bestRank = rank
				best = addr.String()
			}
		}
	}
	return best
}

func isVirtualInterfaceName(name string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	for _, tok := range []string{
		"vethernet", "wsl", "docker", "vmware", "virtualbox", "vbox",
		"hyper-v", "tailscale", "zerotier", "wireguard", "wintun",
		"tap-", "tun", "proton", "cloudflarewarp", "warp", "npcap", "bluetooth",
	} {
		if strings.Contains(low, tok) {
			return true
		}
	}
	return false
}

// FormatGB formats bytes cleanly for compact banners (e.g. 18.4 GB).
func FormatGB(bytes int64) string {
	if bytes < 0 {
		bytes = 0
	}
	if bytes >= 1_000_000_000 {
		return fmt.Sprintf("%.1f GB", float64(bytes)/1_000_000_000.0)
	}
	return fmt.Sprintf("%.0f MB", float64(bytes)/1_000_000.0)
}

// SnapshotFromSync creates a cycle snapshot stamped at now.
func SnapshotFromSync(now time.Time, cycleKey string, ispBytes, pcBytes int64) Snapshot {
	if ispBytes < 0 {
		ispBytes = 0
	}
	if pcBytes < 0 {
		pcBytes = 0
	}
	return Snapshot{
		UnixSec:  now.UTC().Unix(),
		CycleKey: cycleKey,
		ISPBytes: ispBytes,
		PCBytes:  pcBytes,
	}
}
