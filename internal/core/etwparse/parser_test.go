package etwparse

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"
)

func TestParsePayloadIPv4Fixture(t *testing.T) {
	// Frozen TCPv4 Recv payload fixture: PID=4242, Size=1460, daddr=192.168.1.5, saddr=142.250.180.14, dport=54321, sport=443.
	buf := make([]byte, 20)
	binary.LittleEndian.PutUint32(buf[0:4], 4242)
	binary.LittleEndian.PutUint32(buf[4:8], 1460)
	copy(buf[8:12], []byte{192, 168, 1, 5})
	copy(buf[12:16], []byte{142, 250, 180, 14})
	binary.BigEndian.PutUint16(buf[16:18], 54321)
	binary.BigEndian.PutUint16(buf[18:20], 443)

	p, ok, err := ParsePayload(EventTCPv4Recv, buf)
	if err != nil || !ok {
		t.Fatalf("ParsePayload failed: ok=%v err=%v", ok, err)
	}
	if p.PID != 4242 || p.Size != 1460 || p.IsSend || p.IsIPv6 {
		t.Fatalf("unexpected parsed fields: %+v", p)
	}
	ev := p.ToPacketEvent(time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC))
	if ev.RxBytes != 1460 || ev.TxBytes != 0 {
		t.Fatalf("unexpected byte direction: rx=%d tx=%d", ev.RxBytes, ev.TxBytes)
	}
	if ev.Remote != netip.MustParseAddr("142.250.180.14") {
		t.Fatalf("expected remote WAN peer, got %v", ev.Remote)
	}
}

func TestParsePayloadIPv6Fixture(t *testing.T) {
	// Frozen UDPv6 Send payload fixture: PID=9001, Size=1200, daddr=2606:4700:4700::1111, saddr=fe80::1, dport=443, sport=55555.
	buf := make([]byte, 44)
	binary.LittleEndian.PutUint32(buf[0:4], 9001)
	binary.LittleEndian.PutUint32(buf[4:8], 1200)
	dst := netip.MustParseAddr("2606:4700:4700::1111").As16()
	src := netip.MustParseAddr("fe80::1").As16()
	copy(buf[8:24], dst[:])
	copy(buf[24:40], src[:])
	binary.BigEndian.PutUint16(buf[40:42], 443)
	binary.BigEndian.PutUint16(buf[42:44], 55555)

	p, ok, err := ParsePayload(EventUDPv6Send, buf)
	if err != nil || !ok {
		t.Fatalf("ParsePayload IPv6 failed: ok=%v err=%v", ok, err)
	}
	if p.PID != 9001 || !p.IsSend || !p.IsIPv6 || p.DstPort != 443 {
		t.Fatalf("unexpected IPv6 fields: %+v", p)
	}
	ev := p.ToPacketEvent(time.Now().UTC())
	if ev.TxBytes != 1200 || ev.Remote != netip.MustParseAddr("2606:4700:4700::1111") {
		t.Fatalf("unexpected IPv6 packet event: %+v", ev)
	}
}

func TestParsePayloadRejectsTruncatedAndIgnoresOtherIDs(t *testing.T) {
	if _, ok, err := ParsePayload(12, make([]byte, 20)); ok || err != nil {
		t.Fatalf("connect event 12 should be ignored, got ok=%v err=%v", ok, err)
	}
	if _, _, err := ParsePayload(EventTCPv4Send, make([]byte, 19)); err == nil {
		t.Fatal("expected error for truncated IPv4 payload")
	}
	if _, _, err := ParsePayload(EventUDPv6Recv, make([]byte, 43)); err == nil {
		t.Fatal("expected error for truncated IPv6 payload")
	}
}

func TestToPacketEventUsesDirectionOnCGNAT(t *testing.T) {
	// On a CGNAT adapter (100.64.5.10), Recv from a local LAN peer (192.168.1.5)
	// must pick SrcAddr (192.168.1.5) as Remote, NOT local DstAddr (100.64.5.10).
	recv := ParsedEvent{
		EventID: EventTCPv4Recv,
		PID:     777,
		Size:    1400,
		DstAddr: netip.MustParseAddr("100.64.5.10"),
		SrcAddr: netip.MustParseAddr("192.168.1.5"),
		IsSend:  false,
	}
	evRecv := recv.ToPacketEvent(time.Now().UTC())
	if evRecv.Remote != netip.MustParseAddr("192.168.1.5") {
		t.Fatalf("Recv on CGNAT picked wrong remote: %v, want 192.168.1.5", evRecv.Remote)
	}

	// Send to a local LAN peer from a CGNAT adapter must pick DstAddr (192.168.1.5).
	send := ParsedEvent{
		EventID: EventTCPv4Send,
		PID:     777,
		Size:    800,
		DstAddr: netip.MustParseAddr("192.168.1.5"),
		SrcAddr: netip.MustParseAddr("100.64.5.10"),
		IsSend:  true,
	}
	evSend := send.ToPacketEvent(time.Now().UTC())
	if evSend.Remote != netip.MustParseAddr("192.168.1.5") {
		t.Fatalf("Send on CGNAT picked wrong remote: %v, want 192.168.1.5", evSend.Remote)
	}
}
