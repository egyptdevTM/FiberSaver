package dnsproxy

import (
	"testing"
	"time"
)

func TestRespCacheRewritesTxIDAndExpires(t *testing.T) {
	c := newRespCache()
	now := time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC)

	reply := make([]byte, 12)
	reply[0], reply[1] = 0xAA, 0xBB
	reply[2], reply[3] = 0x81, 0x80 // QR=1, RCODE=0 (NOERROR)
	c.put("youtube.com", qtypeA, reply, 60*time.Second, now)

	req := make([]byte, 12)
	req[0], req[1] = 0x12, 0x34
	hit, ok := c.get(req, "YOUTUBE.COM", qtypeA, now.Add(30*time.Second))
	if !ok {
		t.Fatalf("expected cache hit")
	}
	if hit[0] != 0x12 || hit[1] != 0x34 {
		t.Fatalf("txID not rewritten: got %x %x", hit[0], hit[1])
	}
	if _, ok := c.get(req, "youtube.com", qtypeA, now.Add(61*time.Second)); ok {
		t.Fatalf("expected cache expiry after TTL")
	}
	// Errors (NXDOMAIN / SERVFAIL) must not be cached.
	errReply := []byte{0, 0, 0x81, 0x83, 0, 0, 0, 0, 0, 0, 0, 0}
	c.put("bad.example", qtypeA, errReply, 60*time.Second, now)
	if _, ok := c.get(req, "bad.example", qtypeA, now.Add(time.Second)); ok {
		t.Fatalf("error response must not be cached")
	}
}
