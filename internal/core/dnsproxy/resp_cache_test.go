package dnsproxy

import (
	"testing"
	"time"
)

func buildTestAResponse(id uint16, domain string, ttl uint32) []byte {
	q := buildQuery(id, domain, qtypeA)
	q[2], q[3] = 0x81, 0x80 // QR=1, RD=1, RA=1, RCODE=0
	q[6], q[7] = 0x00, 0x01 // ANCOUNT=1
	rr := []byte{0xC0, 0x0C, 0, 1, 0, 1, byte(ttl >> 24), byte(ttl >> 16), byte(ttl >> 8), byte(ttl), 0, 4, 142, 250, 180, 14}
	return append(q, rr...)
}

func TestRespCacheRewritesTxIDDecrementsTTLAndExpires(t *testing.T) {
	c := newRespCache()
	now := time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC)

	reply := buildTestAResponse(0xAABB, "youtube.com", 60)
	c.put("youtube.com", qtypeA, reply, 60*time.Second, now)

	req := buildQuery(0x1234, "youtube.com", qtypeA)
	hit, ok := c.get(req, "YOUTUBE.COM", qtypeA, now.Add(30*time.Second))
	if !ok {
		t.Fatalf("expected cache hit")
	}
	if hit[0] != 0x12 || hit[1] != 0x34 {
		t.Fatalf("txID not rewritten: got %x %x", hit[0], hit[1])
	}
	gotTTL, ttlOK := parseMinAnswerTTL(hit)
	if !ttlOK || gotTTL != 30*time.Second {
		t.Fatalf("expected decremented TTL 30s, got (%v, %v)", gotTTL, ttlOK)
	}
	if _, ok := c.get(req, "youtube.com", qtypeA, now.Add(61*time.Second)); ok {
		t.Fatalf("expected cache expiry after TTL")
	}
	// Errors (NXDOMAIN / SERVFAIL), NODATA (ANCOUNT=0), truncated (TC=1), and TTL=0 replies must not be cached.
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
	tcReply := buildTestAResponse(0x0001, "trunc.example", 60)
	tcReply[2] |= 0x02 // TC=1
	c.put("trunc.example", qtypeA, tcReply, 60*time.Second, now)
	if _, ok := c.get(req, "trunc.example", qtypeA, now.Add(time.Second)); ok {
		t.Fatalf("truncated TC=1 response must not be cached")
	}
	zeroTTL := buildTestAResponse(0x0002, "zero.example", 0)
	if ttl, ok := parseMinAnswerTTL(zeroTTL); ok || ttl != 0 {
		t.Fatalf("TTL=0 must not be cacheable, got (%v, %v)", ttl, ok)
	}
	c.put("zero.example", qtypeA, zeroTTL, 0, now)
	if _, ok := c.get(buildQuery(0x0003, "zero.example", qtypeA), "zero.example", qtypeA, now.Add(time.Second)); ok {
		t.Fatalf("TTL=0 response must not be cached")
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

	replyA := buildTestAResponse(0x1111, "www.google.com", 60)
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
	if got, ok := parseMinAnswerTTL(resp); ok || got != 0 {
		t.Fatalf("RFC 2181 MSB-set TTL must not be cacheable, got (%v, %v)", got, ok)
	}
	// Truncated second RR must fail parseMinAnswerTTL rather than caching partial answers.
	trunc := append([]byte(nil), buildTestAResponse(0x11, "a.co", 60)...)
	trunc[6], trunc[7] = 0, 2
	trunc = append(trunc, 0xC0, 0x0C, 0, 1) // truncated RR
	if _, ok := parseMinAnswerTTL(trunc); ok {
		t.Fatal("expected truncated RR to fail parseMinAnswerTTL")
	}

	// CD=1 (Checking Disabled) replies must NEVER be cached to avoid poisoning CD=0 callers.
	cdReply := buildTestAResponse(0x5678, "dnssec.example", 60)
	cdReply[3] |= 0x10 // CD=1
	c := newRespCache()
	now := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	c.put("dnssec.example", qtypeA, cdReply, 60*time.Second, now)
	if _, ok := c.get(buildQuery(0x5679, "dnssec.example", qtypeA), "dnssec.example", qtypeA, now.Add(time.Second)); ok {
		t.Fatal("CD=1 response must not be cached")
	}
}

func TestReadNameAllowsLongIPv6PTRAndErrorSetsQDCount1(t *testing.T) {
	// 34-label ip6.arpa PTR name exceeds old maxPtrHops=16 label limit.
	ptr := "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa"
	q := buildQuery(0x7777, ptr, 12)
	got, _, err := ParseQuestionName(q)
	if err != nil || got != ptr {
		t.Fatalf("ParseQuestionName(%s) = (%q, %v)", ptr, got, err)
	}
	// buildErrorResponse with QDCOUNT=2 must echo QDCOUNT=1 when only first question is included.
	q2 := buildQuery(0x8888, "example.com", qtypeA)
	q2[4], q2[5] = 0, 2
	errResp := buildErrorResponse(q2, len(q2), rcodeNXDomain)
	if errResp[4] != 0 || errResp[5] != 1 {
		t.Fatalf("expected QDCOUNT=1 in error response, got %d%d", errResp[4], errResp[5])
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
