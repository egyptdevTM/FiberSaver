package familyguard

import (
	"net"
	"testing"
	"time"
)

func TestEvaluateDeltaAndStrictBudget(t *testing.T) {
	t0 := time.Date(2026, 12, 24, 1, 0, 0, 0, time.UTC)
	snaps := []Snapshot{
		SnapshotFromSync(t0, "2026-12-01", 29_000_000_000, 3_000_000_000),
		SnapshotFromSync(t0.Add(24*time.Hour), "2026-12-01", 50_000_000_000, 5_550_000_000),
	}
	rep := Evaluate(snaps, "2026-12-01", 5_550_000_000, 44_450_000_000, 3_330_000_000)
	if rep.AlertLevel != "critical" {
		t.Fatalf("AlertLevel = %q, want critical", rep.AlertLevel)
	}
	if !rep.StrictBudget {
		t.Fatal("expected StrictBudget=true for 3.33 GB/day allowance")
	}
	if rep.OtherDevicesDeltaBytes != 18_450_000_000 {
		t.Fatalf("OtherDevicesDeltaBytes = %d, want 18450000000", rep.OtherDevicesDeltaBytes)
	}
	if rep.PCDeltaBytes != 2_550_000_000 {
		t.Fatalf("PCDeltaBytes = %d, want 2550000000", rep.PCDeltaBytes)
	}
	if rep.OtherDevicesSharePct < 88 || rep.OtherDevicesSharePct > 90 {
		t.Fatalf("unexpected share pct: %.2f", rep.OtherDevicesSharePct)
	}
}

func TestEvaluateFirstSyncFallbackAndCycleIsolation(t *testing.T) {
	// Stale previous-cycle snapshots must be ignored.
	snaps := []Snapshot{
		{UnixSec: 1000, CycleKey: "2026-11-01", ISPBytes: 80_000_000_000, PCBytes: 2_000_000_000},
		{UnixSec: 2000, CycleKey: "2026-12-01", ISPBytes: 12_000_000_000, PCBytes: 2_000_000_000},
	}
	rep := Evaluate(snaps, "2026-12-01", 2_000_000_000, 10_000_000_000, 6_000_000_000)
	if rep.OtherDevicesDeltaBytes != 0 {
		t.Fatalf("expected 0 delta with single current-cycle snapshot, got %d", rep.OtherDevicesDeltaBytes)
	}
	if rep.AlertLevel != "critical" {
		t.Fatalf("expected critical fallback alert for 10 GB other-device share, got %q", rep.AlertLevel)
	}
	if rep.StrictBudget {
		t.Fatal("expected StrictBudget=false for 6 GB/day allowance")
	}
}

func TestAppendSnapshotCapsAndFiltersCycle(t *testing.T) {
	var snaps []Snapshot
	for i := 0; i < 20; i++ {
		snaps = AppendSnapshot(snaps, Snapshot{UnixSec: int64(i * 3600), CycleKey: "2026-12-01", ISPBytes: int64(i) * 1e9, PCBytes: 1e8})
	}
	if len(snaps) != MaxSnapshots {
		t.Fatalf("len(snaps) = %d, want %d", len(snaps), MaxSnapshots)
	}
	snaps = AppendSnapshot(snaps, Snapshot{UnixSec: 999999, CycleKey: "2027-01-01", ISPBytes: 1e9, PCBytes: 1e8})
	if len(snaps) != 1 || snaps[0].CycleKey != "2027-01-01" {
		t.Fatalf("expected rollover reset to new cycle, got %+v", snaps)
	}
}

func TestPickLANIPv4Prefers192168(t *testing.T) {
	ifaces := []net.Interface{
		{Name: "Loopback", Flags: net.FlagUp | net.FlagLoopback},
		{Name: "Corp", Flags: net.FlagUp},
		{Name: "HomeLAN", Flags: net.FlagUp},
	}
	addrs := map[string][]net.Addr{
		"Loopback": {&net.IPNet{IP: net.ParseIP("127.0.0.1"), Mask: net.CIDRMask(8, 32)}},
		"Corp":     {&net.IPNet{IP: net.ParseIP("10.0.0.5"), Mask: net.CIDRMask(8, 32)}},
		"HomeLAN":  {&net.IPNet{IP: net.ParseIP("192.168.1.10"), Mask: net.CIDRMask(24, 32)}},
	}
	got := PickLANIPv4(ifaces, func(i net.Interface) ([]net.Addr, error) { return addrs[i.Name], nil })
	if got != "192.168.1.10" {
		t.Fatalf("PickLANIPv4 = %q, want 192.168.1.10", got)
	}
}
