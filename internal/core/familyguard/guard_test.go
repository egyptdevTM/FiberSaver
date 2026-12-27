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

func TestStrictBudgetAtZeroAndSkipsVirtualAdaptersAndClockSkew(t *testing.T) {
	// Zero daily allowance left (100% exhausted) must keep StrictBudget true.
	repZero := Evaluate(nil, "2026-12-01", 150_000_000_000, 0, 0)
	if !repZero.StrictBudget {
		t.Fatal("expected StrictBudget=true when dailyAllowanceBytes == 0")
	}

	// Inverted / unsorted snapshots must be sorted and never emit false delta on dt <= 0.
	unsorted := []Snapshot{
		{UnixSec: 5000, CycleKey: "2026-12-01", ISPBytes: 25_000_000_000, PCBytes: 5_000_000_000},
		{UnixSec: 1000, CycleKey: "2026-12-01", ISPBytes: 10_000_000_000, PCBytes: 1_000_000_000},
	}
	repSorted := Evaluate(unsorted, "2026-12-01", 5_000_000_000, 20_000_000_000, 6_000_000_000)
	if repSorted.OtherDevicesDeltaBytes != 11_000_000_000 {
		t.Fatalf("OtherDevicesDeltaBytes = %d, want 11000000000", repSorted.OtherDevicesDeltaBytes)
	}

	sameTime := []Snapshot{
		{UnixSec: 5000, CycleKey: "2026-12-01", ISPBytes: 10_000_000_000, PCBytes: 1_000_000_000},
		{UnixSec: 5000, CycleKey: "2026-12-01", ISPBytes: 25_000_000_000, PCBytes: 1_000_000_000},
	}
	repSame := Evaluate(sameTime, "2026-12-01", 1_000_000_000, 0, 6_000_000_000)
	if repSame.OtherDevicesDeltaBytes != 0 {
		t.Fatalf("expected 0 delta when dt == 0, got %d", repSame.OtherDevicesDeltaBytes)
	}

	// Virtual/VPN adapters must be ignored even if they use 192.168.x.x.
	ifaces := []net.Interface{
		{Name: "vEthernet (Default Switch)", Flags: net.FlagUp},
		{Name: "VMware Network Adapter VMnet8", Flags: net.FlagUp},
		{Name: "Ethernet", Flags: net.FlagUp},
	}
	addrs := map[string][]net.Addr{
		"vEthernet (Default Switch)":    {&net.IPNet{IP: net.ParseIP("192.168.56.1"), Mask: net.CIDRMask(24, 32)}},
		"VMware Network Adapter VMnet8": {&net.IPNet{IP: net.ParseIP("192.168.211.1"), Mask: net.CIDRMask(24, 32)}},
		"Ethernet":                      {&net.IPNet{IP: net.ParseIP("10.0.0.15"), Mask: net.CIDRMask(24, 32)}},
	}
	if got := PickLANIPv4(ifaces, func(i net.Interface) ([]net.Addr, error) { return addrs[i.Name], nil }); got != "10.0.0.15" {
		t.Fatalf("PickLANIPv4 = %q, want 10.0.0.15 (skip virtual 192.168.x.x)", got)
	}
}

func TestAppendSnapshotSortsByUnixSecBeforeTrimming(t *testing.T) {
	var snaps []Snapshot
	for i := 1; i <= MaxSnapshots; i++ {
		snaps = AppendSnapshot(snaps, Snapshot{UnixSec: int64(i * 3600), CycleKey: "2026-12-01", ISPBytes: int64(i) * 1e9, PCBytes: 1e8})
	}
	// Insert an out-of-order older snapshot; newest snapshot must never be evicted,
	// and result must remain sorted ascending by UnixSec.
	snaps = AppendSnapshot(snaps, Snapshot{UnixSec: 1800, CycleKey: "2026-12-01", ISPBytes: 5e8, PCBytes: 1e8})
	if len(snaps) != MaxSnapshots {
		t.Fatalf("len(snaps) = %d, want %d", len(snaps), MaxSnapshots)
	}
	for i := 1; i < len(snaps); i++ {
		if snaps[i].UnixSec < snaps[i-1].UnixSec {
			t.Fatalf("snaps not sorted at index %d: %+v", i, snaps)
		}
	}
	if snaps[len(snaps)-1].UnixSec != int64(MaxSnapshots*3600) {
		t.Fatalf("newest snapshot lost: last=%+v", snaps[len(snaps)-1])
	}
}

func TestEvaluateWithCapProportionalStrictBudget(t *testing.T) {
	// Fresh 100 GB / 30-day bundle: 3.33 GB/day allowance is 100% normal pace, NOT strict budget.
	rep100Ok := EvaluateWithCap(nil, "2026-12-01", 1_000_000_000, 0, 3_300_000_000, 100_000_000_000, 30)
	if rep100Ok.StrictBudget {
		t.Fatalf("fresh 100 GB plan (3.30 GB/day left) should not force StrictBudget: %+v", rep100Ok)
	}
	// Same 100 GB / 30-day bundle dropped below 80% pace (2.67 GB/day) -> StrictBudget true.
	rep100Tight := EvaluateWithCap(nil, "2026-12-01", 20_000_000_000, 0, 2_500_000_000, 100_000_000_000, 30)
	if !rep100Tight.StrictBudget {
		t.Fatalf("tight 100 GB plan (2.50 GB/day left) should enable StrictBudget: %+v", rep100Tight)
	}
	// 250 GB / 30-day bundle (baseline 8.33 GB/day, 80% = 6.67 GB/day): 6.0 GB/day -> StrictBudget true.
	rep250Tight := EvaluateWithCap(nil, "2026-12-01", 70_000_000_000, 0, 6_000_000_000, 250_000_000_000, 30)
	if !rep250Tight.StrictBudget {
		t.Fatalf("tight 250 GB plan (6.0 GB/day left) should enable StrictBudget: %+v", rep250Tight)
	}
}
