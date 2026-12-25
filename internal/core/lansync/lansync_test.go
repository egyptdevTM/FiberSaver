package lansync

import (
	"net/netip"
	"testing"
	"time"
)

func TestEncodeVerifyAndRejects(t *testing.T) {
	now := time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC)
	token := "home-wifi-pair-token-2026"
	raw, err := Encode(Packet{
		DeviceID:  "phone-ali",
		CycleKey:  "2026-12-01",
		UsedBytes: 4_500_000_000,
		UnixSec:   now.Unix(),
	}, token)
	if err != nil {
		t.Fatalf("encode failed: %v", err)
	}

	lanPeer := netip.MustParseAddr("192.168.1.42")
	got, err := DecodeAndVerify(raw, lanPeer, token, now.Add(10*time.Second))
	if err != nil {
		t.Fatalf("expected valid LAN packet: %v", err)
	}
	if got.UsedBytes != 4_500_000_000 {
		t.Fatalf("got %d bytes", got.UsedBytes)
	}

	if _, err := DecodeAndVerify(raw, netip.MustParseAddr("8.8.8.8"), token, now); err == nil {
		t.Fatalf("expected public IP peer rejection")
	}
	if _, err := DecodeAndVerify(raw, lanPeer, "wrong-pairing-token-123", now); err == nil {
		t.Fatalf("expected bad HMAC rejection")
	}
	if _, err := DecodeAndVerify(raw, lanPeer, token, now.Add(5*time.Minute)); err == nil {
		t.Fatalf("expected stale replay rejection")
	}
}

func TestAggregatorExcludesSelfAndRollsCycle(t *testing.T) {
	now := time.Now().UTC()
	agg := NewAggregator("2026-12-01")
	agg.Update(Packet{DeviceID: "pc-1", CycleKey: "2026-12-01", UsedBytes: 100}, now)
	agg.Update(Packet{DeviceID: "phone-1", CycleKey: "2026-12-01", UsedBytes: 250}, now)
	agg.Update(Packet{DeviceID: "phone-2", CycleKey: "2026-12-01", UsedBytes: 150}, now)

	bytes, count := agg.Summary("pc-1")
	if bytes != 400 || count != 2 {
		t.Fatalf("got %d bytes / %d peers, want 400 / 2", bytes, count)
	}

	// Next cycle resets old devices cleanly.
	agg.Update(Packet{DeviceID: "phone-1", CycleKey: "2027-01-01", UsedBytes: 50}, now)
	bytes, count = agg.Summary("pc-1")
	if bytes != 50 || count != 1 {
		t.Fatalf("got %d bytes / %d peers after roll, want 50 / 1", bytes, count)
	}

	// Expired peer older than MaxPeerAge is pruned from Summary.
	agg.Update(Packet{DeviceID: "old-phone", CycleKey: "2027-01-01", UsedBytes: 999}, now.Add(-MaxPeerAge-time.Minute))
	bytes, count = agg.Summary("pc-1")
	if bytes != 50 || count != 1 {
		t.Fatalf("expected stale peer pruned, got %d / %d", bytes, count)
	}

	// Older unixSec replay must not overwrite a newer reading for the same peer.
	agg.Update(Packet{DeviceID: "phone-1", CycleKey: "2027-01-01", UsedBytes: 500, UnixSec: 200}, now)
	agg.Update(Packet{DeviceID: "phone-1", CycleKey: "2027-01-01", UsedBytes: 10, UnixSec: 150}, now)
	bytes, count = agg.Summary("pc-1")
	if bytes != 500 || count != 1 {
		t.Fatalf("expected replay ignored, got %d / %d", bytes, count)
	}
}
