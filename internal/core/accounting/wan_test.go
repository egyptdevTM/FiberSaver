package accounting

import (
	"net/netip"
	"testing"
	"time"
)

func TestIsWANAddress(t *testing.T) {
	tests := []struct {
		name string
		addr string
		want bool
	}{
		{"invalid zero addr", "", false},
		{"ipv4 unspecified", "0.0.0.0", false},
		{"ipv4 loopback", "127.0.0.1", false},
		{"ipv4 rfc1918 10", "10.1.2.3", false},
		{"ipv4 rfc1918 172", "172.16.5.4", false},
		{"ipv4 rfc1918 192", "192.168.1.1", false},
		{"ipv4 link-local", "169.254.10.20", false},
		{"ipv4 multicast", "224.0.0.251", false},
		{"ipv4 mapped private", "::ffff:192.168.1.10", false},
		{"ipv4 mapped public", "::ffff:142.250.180.14", true},
		{"ipv4 cgnat counts as wan", "100.64.12.34", true},
		{"ipv4 public", "1.1.1.1", true},
		{"ipv6 loopback", "::1", false},
		{"ipv6 ula", "fd00::1", false},
		{"ipv6 link-local", "fe80::1", false},
		{"ipv6 site-local zoned", "fec0::1%eth0", false},
		{"ipv6 compat zoned", "::127.0.0.1%eth0", false},
		{"ipv6 multicast", "ff02::1", false},
		{"ipv6 public", "2606:4700:4700::1111", true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var addr netip.Addr
			if tc.addr != "" {
				var err error
				addr, err = netip.ParseAddr(tc.addr)
				if err != nil {
					t.Fatalf("parse %q: %v", tc.addr, err)
				}
			}
			if got := IsWANAddress(addr); got != tc.want {
				t.Fatalf("IsWANAddress(%q) = %v, want %v", tc.addr, got, tc.want)
			}
		})
	}
}

func TestReconcilerDeltaAndReset(t *testing.T) {
	r := NewReconciler()
	base := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)

	// First flush seeds baseline NIC counters.
	s1, err := r.Flush(base, []NICCounter{{InterfaceLUID: 1, InOctets: 1000, OutOctets: 500}})
	if err != nil {
		t.Fatalf("first flush: %v", err)
	}
	if s1.NICRxDelta != 0 || s1.NICTxDelta != 0 {
		t.Fatalf("expected zero baseline deltas, got rx=%d tx=%d", s1.NICRxDelta, s1.NICTxDelta)
	}

	// Record mixed LAN and WAN events.
	if r.Record(PacketEvent{PID: 42, Remote: netip.MustParseAddr("192.168.1.5"), RxBytes: 9000}) {
		t.Fatal("LAN event must not be attributed as WAN")
	}
	if !r.Record(PacketEvent{PID: 42, Remote: netip.MustParseAddr("142.250.180.14"), RxBytes: 700, TxBytes: 100}) {
		t.Fatal("WAN event should be recorded")
	}

	s2, err := r.Flush(base.Add(time.Minute), []NICCounter{{InterfaceLUID: 1, InOctets: 2000, OutOctets: 800}})
	if err != nil {
		t.Fatalf("second flush: %v", err)
	}
	if s2.NICRxDelta != 1000 || s2.NICTxDelta != 300 {
		t.Fatalf("unexpected NIC delta: rx=%d tx=%d", s2.NICRxDelta, s2.NICTxDelta)
	}
	// LAN 9000 B wire estimate exceeds remaining 300 B, so unattributed WAN rx clamps to 0.
	if s2.LANRxBytes != 9000 {
		t.Fatalf("expected LANRxBytes=9000, got %d", s2.LANRxBytes)
	}
	if s2.UnattributedRx != 0 || s2.UnattributedTx != 200 {
		t.Fatalf("unexpected unattributed delta: rx=%d tx=%d", s2.UnattributedRx, s2.UnattributedTx)
	}
	if len(s2.Processes) != 1 || s2.Processes[0].PID != 42 || s2.Processes[0].RxBytes != 700 {
		t.Fatalf("unexpected process totals: %+v", s2.Processes)
	}

	// Simulate NIC counter reset.
	s3, err := r.Flush(base.Add(2*time.Minute), []NICCounter{{InterfaceLUID: 1, InOctets: 50, OutOctets: 20}})
	if err != nil {
		t.Fatalf("third flush: %v", err)
	}
	if !s3.CounterReset {
		t.Fatal("expected CounterReset to be true")
	}
	if s3.NICRxDelta != 0 || s3.NICTxDelta != 0 {
		t.Fatalf("expected zero deltas on reset, got rx=%d tx=%d", s3.NICRxDelta, s3.NICTxDelta)
	}
}

func TestReconcilerExcludesLargeLANTransfer(t *testing.T) {
	r := NewReconciler()
	base := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	_, err := r.Flush(base, []NICCounter{{InterfaceLUID: 1, InOctets: 0, OutOctets: 0}})
	if err != nil {
		t.Fatalf("baseline flush: %v", err)
	}

	const gb = uint64(1_000_000_000)
	wanPayload := 10 * gb
	lanPayload := 50 * gb
	nicTotal := uint64(62_170_000_000) // ~10.37 GB WAN + ~51.80 GB LAN on the wire

	r.Record(PacketEvent{PID: 100, Remote: netip.MustParseAddr("142.250.180.14"), RxBytes: wanPayload})
	r.Record(PacketEvent{PID: 200, Remote: netip.MustParseAddr("192.168.1.50"), RxBytes: lanPayload})
	// Loopback must never subtract from physical NIC counters.
	r.Record(PacketEvent{PID: 300, Remote: netip.MustParseAddr("127.0.0.1"), RxBytes: 5 * gb})

	s, err := r.Flush(base.Add(time.Minute), []NICCounter{{InterfaceLUID: 1, InOctets: nicTotal}})
	if err != nil {
		t.Fatalf("flush: %v", err)
	}
	billed := s.Processes[0].RxBytes + s.UnattributedRx
	if billed < 10_300_000_000 || billed > 10_450_000_000 {
		t.Fatalf("expected billed WAN around 10.37 GB, got %d B (lan=%d unattr=%d)", billed, s.LANRxBytes, s.UnattributedRx)
	}
	if s.LANRxBytes != lanPayload {
		t.Fatalf("expected LANRxBytes=%d, got %d", lanPayload, s.LANRxBytes)
	}
}

func TestReconcilerClampsETWOvercountToNICDelta(t *testing.T) {
	r := NewReconciler()
	base := time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)
	// Baseline window: stray ETW events before NIC baseline must not bill.
	r.Record(PacketEvent{PID: 10, Remote: netip.MustParseAddr("142.250.180.14"), RxBytes: 500_000})
	b, err := r.Flush(base, []NICCounter{{InterfaceLUID: 1, InOctets: 1000, OutOctets: 1000}})
	if err != nil {
		t.Fatalf("baseline flush: %v", err)
	}
	if len(b.Processes) != 0 || b.UnattributedRx != 0 {
		t.Fatalf("baseline window must emit zero billed usage, got %+v", b)
	}

	// Next window: ETW reports 400 KB RX + 200 KB TX across two PIDs, but NIC only saw 200 KB RX + 50 KB TX.
	r.Record(PacketEvent{PID: 1, Remote: netip.MustParseAddr("142.250.180.14"), RxBytes: 300_000, TxBytes: 150_000})
	r.Record(PacketEvent{PID: 2, Remote: netip.MustParseAddr("1.1.1.1"), RxBytes: 100_000, TxBytes: 50_000})
	s, err := r.Flush(base.Add(time.Minute), []NICCounter{{InterfaceLUID: 1, InOctets: 201_000, OutOctets: 51_000}})
	if err != nil {
		t.Fatalf("flush: %v", err)
	}
	var sumRx, sumTx uint64
	for _, p := range s.Processes {
		sumRx += p.RxBytes
		sumTx += p.TxBytes
	}
	if sumRx+s.UnattributedRx != 200_000 {
		t.Fatalf("billed RX=%d, want exact NIC delta 200000", sumRx+s.UnattributedRx)
	}
	if sumTx+s.UnattributedTx != 50_000 {
		t.Fatalf("billed TX=%d, want exact NIC delta 50000", sumTx+s.UnattributedTx)
	}

	// Counter reset window with zero NIC delta must not emit phantom ETW rows.
	r.Record(PacketEvent{PID: 1, Remote: netip.MustParseAddr("142.250.180.14"), RxBytes: 999_000})
	sr, err := r.Flush(base.Add(2*time.Minute), []NICCounter{{InterfaceLUID: 1, InOctets: 0, OutOctets: 0}})
	if err != nil || !sr.CounterReset || len(sr.Processes) != 0 || sr.UnattributedRx != 0 {
		t.Fatalf("reset window should emit zero billed rows, got %+v err=%v", sr, err)
	}
}

func TestIsPublicSSRFTarget(t *testing.T) {
	tests := []struct {
		addr string
		want bool
	}{
		{"1.1.1.1", true},
		{"8.8.8.8", true},
		{"2606:4700:4700::1111", true},
		{"100.64.0.1", false},
		{"100.127.255.254", false},
		{"0.1.2.3", false},
		{"240.0.0.1", false},
		{"255.255.255.255", false},
		{"127.0.0.1", false},
		{"192.168.1.1", false},
		{"10.0.0.1", false},
		{"192.0.2.1", false},
		{"198.51.100.1", false},
		{"203.0.113.1", false},
		{"64:ff9b::127.0.0.1", false},
		{"64:ff9b::127.0.0.1%eth0", false},
		{"2002:c0a8:0101::", false},
		{"2002:c0a8:0101::%eth0", false},
		{"2001:db8::1%eth0", false},
		{"::1", false},
	}
	for _, tc := range tests {
		ip := netip.MustParseAddr(tc.addr)
		if got := IsPublicSSRFTarget(ip); got != tc.want {
			t.Fatalf("IsPublicSSRFTarget(%q) = %v, want %v", tc.addr, got, tc.want)
		}
	}
}

func TestReconcilerRejectsZeroTime(t *testing.T) {
	r := NewReconciler()
	if _, err := r.Flush(time.Time{}, nil); err == nil {
		t.Fatal("expected error for zero timestamp")
	}
}
