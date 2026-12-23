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
	// Errors (NXDOMAIN / SERVFAIL) and truncated (TC=1) replies must not be cached.
	errReply := []byte{0, 0, 0x81, 0x83, 0, 0, 0, 0, 0, 0, 0, 0}
	c.put("bad.example", qtypeA, errReply, 60*time.Second, now)
	if _, ok := c.get(req, "bad.example", qtypeA, now.Add(time.Second)); ok {
		t.Fatalf("error response must not be cached")
	}
	tcReply := []byte{0, 0, 0x83, 0x80, 0, 0, 0, 0, 0, 0, 0, 0} // QR=1, TC=1, RCODE=0
	c.put("trunc.example", qtypeA, tcReply, 60*time.Second, now)
	if _, ok := c.get(req, "trunc.example", qtypeA, now.Add(time.Second)); ok {
		t.Fatalf("truncated TC=1 response must not be cached")
	}
}

func TestSkipNameRejectsReservedLabelsAndRFC2181TTL(t *testing.T) {
	if _, err := skipName([]byte{0x40, 'a', 0}, 0); err == nil {
		t.Fatal("expected reserved label prefix 0x40 to be rejected")
	}
	if _, err := skipName([]byte{0x80, 'a', 0}, 0); err == nil {
		t.Fatal("expected reserved label prefix 0x80 to be rejected")
	}
	// Construct a minimal DNS response with 1 question ("a.co") and 1 A answer with MSB TTL (0x80000010).
	resp := []byte{
		0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
		1, 'a', 2, 'c', 'o', 0, 0, 1, 0, 1,
		0xC0, 0x0C, 0, 1, 0, 1,
		0x80, 0x00, 0x00, 0x10,
		0, 4, 1, 2, 3, 4,
	}
	if got := parseMinAnswerTTL(resp); got != 0 {
		t.Fatalf("RFC 2181 MSB-set TTL must be treated as 0, got %v", got)
	}
}

func TestReadNameRejectsHeaderCompressionPointer(t *testing.T) {
	pkt := []byte{
		0x01, 0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0xC0, 0x00, // pointer to offset 0 inside DNS header
		0x00, 0x01, 0x00, 0x01,
	}
	if _, _, err := readName(pkt, dnsHeaderLen); err == nil {
		t.Fatal("expected compression pointer into DNS header to be rejected")
	}
}
