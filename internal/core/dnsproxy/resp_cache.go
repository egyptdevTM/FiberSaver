package dnsproxy

import (
	"encoding/binary"
	"strings"
	"sync"
	"time"
)

const (
	maxRespCacheEntries = 1024
	minCacheTTL         = 30 * time.Second
	maxCacheTTL         = 3600 * time.Second
)

type cachedDNSResp struct {
	wire      []byte
	expiresAt time.Time
}

// respCache caches NOERROR DNS answers in RAM (bounded, TTL-capped) so repeated
// lookups skip redundant HTTPS DoH round-trips over metered fiber or mobile links.
type respCache struct {
	mu      sync.Mutex
	entries map[string]cachedDNSResp
}

func newRespCache() *respCache {
	return &respCache{entries: make(map[string]cachedDNSResp)}
}

func cacheKey(domain string, qtype uint16) string {
	return strings.ToLower(strings.TrimSpace(domain)) + "|" + itoaU16(qtype)
}

func itoaU16(v uint16) string {
	var b [6]byte
	i := len(b)
	if v == 0 {
		return "0"
	}
	for v > 0 {
		i--
		b[i] = byte('0' + v%10)
		v /= 10
	}
	return string(b[i:])
}

func (c *respCache) get(req []byte, domain string, qtype uint16, now time.Time) ([]byte, bool) {
	if len(req) < dnsHeaderLen || domain == "" || qtype == 0 {
		return nil, false
	}
	key := cacheKey(domain, qtype)
	c.mu.Lock()
	ent, ok := c.entries[key]
	if ok && !now.Before(ent.expiresAt) {
		delete(c.entries, key)
		ok = false
	}
	c.mu.Unlock()
	if !ok || len(ent.wire) < dnsHeaderLen {
		return nil, false
	}
	out := make([]byte, len(ent.wire))
	copy(out, ent.wire)
	// Rewrite transaction ID and preserve caller RD bit.
	out[0], out[1] = req[0], req[1]
	out[2] = (out[2] &^ 0x01) | (req[2] & 0x01)
	return out, true
}

func (c *respCache) put(domain string, qtype uint16, resp []byte, ttl time.Duration, now time.Time) {
	if domain == "" || qtype == 0 || len(resp) < dnsHeaderLen || len(resp) > maxDNSPacket {
		return
	}
	// Cache only complete NOERROR responses with at least one answer (QR=1, TC=0, RCODE=0, ANCOUNT>0).
	if (resp[2]&0x80) == 0 || (resp[2]&0x02) != 0 || (resp[3]&0x0F) != 0 || binary.BigEndian.Uint16(resp[6:8]) == 0 {
		return
	}
	if ttl <= 0 {
		ttl = minCacheTTL
	}
	if ttl < minCacheTTL {
		ttl = minCacheTTL
	}
	if ttl > maxCacheTTL {
		ttl = maxCacheTTL
	}
	buf := make([]byte, len(resp))
	copy(buf, resp)

	c.mu.Lock()
	if len(c.entries) >= maxRespCacheEntries {
		for k, v := range c.entries {
			if !now.Before(v.expiresAt) {
				delete(c.entries, k)
			}
		}
		if len(c.entries) >= maxRespCacheEntries {
			for k := range c.entries {
				delete(c.entries, k)
				break
			}
		}
	}
	c.entries[cacheKey(domain, qtype)] = cachedDNSResp{
		wire:      buf,
		expiresAt: now.Add(ttl),
	}
	c.mu.Unlock()
}

func (c *respCache) clear() {
	c.mu.Lock()
	clear(c.entries)
	c.mu.Unlock()
}

// parseQuestionType reads the QTYPE immediately preceding qEnd
// (ParseQuestionName returns the offset right after QTYPE [2B] + QCLASS [2B]).
func parseQuestionType(req []byte, qEnd int) uint16 {
	if qEnd < dnsHeaderLen+4 || qEnd > len(req) {
		return 0
	}
	return binary.BigEndian.Uint16(req[qEnd-4 : qEnd-2])
}

func parseQuestionClass(req []byte, qEnd int) uint16 {
	if qEnd < dnsHeaderLen+4 || qEnd > len(req) {
		return 0
	}
	return binary.BigEndian.Uint16(req[qEnd-2 : qEnd])
}

func parseMinAnswerTTL(resp []byte) time.Duration {
	if len(resp) < dnsHeaderLen {
		return 0
	}
	qd := int(binary.BigEndian.Uint16(resp[4:6]))
	an := int(binary.BigEndian.Uint16(resp[6:8]))
	if an == 0 {
		return 0
	}
	off := dnsHeaderLen
	for i := 0; i < qd; i++ {
		next, err := skipName(resp, off)
		if err != nil || next+4 > len(resp) {
			return 0
		}
		off = next + 4
	}
	var minTTL uint32
	found := false
	for i := 0; i < an; i++ {
		next, err := skipName(resp, off)
		if err != nil || next+10 > len(resp) {
			break
		}
		ttl := binary.BigEndian.Uint32(resp[next+4 : next+8])
		// RFC 2181 section 8: TTLs with the MSB set must be treated as 0.
		if ttl&0x80000000 != 0 {
			ttl = 0
		}
		rdLen := int(binary.BigEndian.Uint16(resp[next+8 : next+10]))
		off = next + 10 + rdLen
		if off > len(resp) {
			break
		}
		if !found || ttl < minTTL {
			minTTL = ttl
			found = true
		}
	}
	if !found {
		return 0
	}
	return time.Duration(minTTL) * time.Second
}

func skipName(msg []byte, off int) (int, error) {
	for off < len(msg) {
		l := int(msg[off])
		if l == 0 {
			return off + 1, nil
		}
		if l&0xC0 == 0xC0 {
			if off+1 >= len(msg) {
				return 0, errBadName
			}
			return off + 2, nil
		}
		if l&0xC0 != 0 {
			return 0, errBadName
		}
		off += 1 + l
	}
	return 0, errBadName
}

var errBadName = &badNameErr{}

type badNameErr struct{}

func (*badNameErr) Error() string { return "bad DNS name" }
