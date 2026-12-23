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
	reply[6], reply[7] = 0x00, 0x01 // ANCOUNT=1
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
	// Errors (NXDOMAIN / SERVFAIL), NODATA (ANCOUNT=0), and truncated (TC=1) replies must not be cached.
	errReply := []byte{0, 0, 0x81, 0x83, 0, 0, 0, 0, 0, 0, 0, 0}
	c.put("bad.example", qtypeA, errReply, 60*time.Second, now)
	if _, ok := c.get(req, "bad.example", qtypeA, now.Add(time.Second)); ok {
		t.Fatalf("error response must not be cached")
	}
	noData := []byte{0, 0, 0x81, 0x80, 0, 0, 0, 0, 0, 0, 0, 0}
	c.put("empty.example", qtypeAAAA, noData, 60*time.Second, now)
	if _, ok := c.get(req, "empty.example", qtypeAAAA, now.Add(time.Second)); ok {
		t.Fatalf("empty NODATA response must not be cached")
	}
	tcReply := []byte{0, 0, 0x83, 0x80, 0, 0, 0, 1, 0, 0, 0, 0} // QR=1, TC=1, RCODE=0, ANCOUNT=1
	c.put("trunc.example", qtypeA, tcReply, 60*time.Second, now)
	if _, ok := c.get(req, "trunc.example", qtypeA, now.Add(time.Second)); ok {
		t.Fatalf("truncated TC=1 response must not be cached")
	}
}

func TestRespCacheSeparatesQTypesUsingParseQuestionName(t *testing.T) {
	c := newRespCache()
	now := time.Date(2026, 12, 24, 1, 0, 0, 0, time.UTC)

	qA := buildQuery(0x1111, "www.google.com", qtypeA)
	// Append an EDNS0 OPT pseudo-record to ensure parseQuestionType ignores trailing bytes.
	qAWithEDNS := append(append([]byte(nil), qA...), 0x00, 0x00, 0x29, 0x04, 0xD0, 0, 0, 0, 0, 0, 0)
	dom, qEnd, err := ParseQuestionName(qAWithEDNS)
	if err != nil {
		t.Fatalf("ParseQuestionName: %v", err)
	}
	if gotType := parseQuestionType(qAWithEDNS, qEnd); gotType != qtypeA {
		t.Fatalf("parseQuestionType(A+EDNS) = %d, want %d", gotType, qtypeA)
	}
	if gotClass := parseQuestionClass(qAWithEDNS, qEnd); gotClass != qclassIN {
		t.Fatalf("parseQuestionClass = %d, want %d", gotClass, qclassIN)
	}

	replyA := append([]byte(nil), qA...)
	replyA[2], replyA[3] = 0x81, 0x80
	replyA[6], replyA[7] = 0x00, 0x01
	c.put(dom, qtypeA, replyA, 60*time.Second, now)

	// Querying AAAA (28), CNAME (5), TXT (16), or HTTPS (65) MUST NOT hit the A cache entry.
	for _, qt := range []uint16{qtypeAAAA, 5, 16, 65} {
		q := buildQuery(0x2222, "www.google.com", qt)
		_, qe, pErr := ParseQuestionName(q)
		if pErr != nil {
			t.Fatalf("ParseQuestionName(%d): %v", qt, pErr)
		}
		if got := parseQuestionType(q, qe); got != qt {
			t.Fatalf("parseQuestionType(%d) = %d, want %d", qt, got, qt)
		}
		if _, ok := c.get(q, dom, qt, now.Add(time.Second)); ok {
			t.Fatalf("qtype %d must NOT receive cached A response for %s", qt, dom)
		}
	}
	if _, ok := c.get(qAWithEDNS, dom, qtypeA, now.Add(time.Second)); !ok {
		t.Fatalf("expected matching A query to hit cache")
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
