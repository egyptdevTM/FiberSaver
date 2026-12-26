package dnsproxy

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/egyptdevTM/FiberSaver/internal/core/dnsfilter"
)

const (
	dnsHeaderLen     = 12
	maxDNSPacket     = 4096
	maxPtrHops       = 16
	maxConcurrentDNS = 64

	rcodeNoError  = 0
	rcodeServFail = 2
	rcodeNXDomain = 3

	qtypeA    uint16 = 1
	qtypeAAAA uint16 = 28
	qclassIN  uint16 = 1

	upstreamCooldownDuration = 10 * time.Second
)

var emergencyUDPUpstreams = []string{"8.8.8.8:53", "8.8.4.4:53", "1.1.1.1:53"}

// Stats holds live proxy counters for diagnostics and CLI status output.
type Stats struct {
	Queries   uint64
	Forwarded uint64
	Blocked   uint64
	Canary    uint64
	LANBypass uint64
	CacheHits uint64
	Errors    uint64
}

// Config configures the local fail-open UDP/TCP DNS proxy.
// Upstreams accept either host:port (UDP with TC=1 TCP retry) or https://... (RFC 8484 DoH).
type Config struct {
	ListenAddr      string
	ExtraListenAddr string // Optional best-effort secondary listen address (e.g. "[::1]:53")
	Upstreams       []string // Primary/fallback upstream resolvers
	LANUpstreams    []string // DHCP/router resolvers used for .local and .home.arpa
	Timeout         time.Duration
	AllowLANOnly    bool // Reject non-RFC1918/non-local clients so LAN DNS mode never acts as an open resolver.
	allowTestDoH    bool // Unit tests only.
}

func isLocalClientAddr(addr net.Addr) bool {
	if addr == nil {
		return false
	}
	var ip net.IP
	switch a := addr.(type) {
	case *net.UDPAddr:
		ip = a.IP
	case *net.TCPAddr:
		ip = a.IP
	default:
		host, _, err := net.SplitHostPort(addr.String())
		if err != nil {
			return false
		}
		if na, pErr := netip.ParseAddr(host); pErr == nil {
			na = na.Unmap()
			return na.IsLoopback() || na.IsPrivate() || na.IsLinkLocalUnicast()
		}
		return false
	}
	if ip == nil {
		return false
	}
	na, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	na = na.Unmap()
	return na.IsLoopback() || na.IsPrivate() || na.IsLinkLocalUnicast()
}

// Proxy listens on UDP, applies dnsfilter suffix-tree rules, answers blocked
// and canary queries with NXDOMAIN, forwards LAN suffixes to LAN resolvers, and
// caches A/AAAA answers for Tier 2 ECH fallback.
type Proxy struct {
	cfg       Config
	filter    *dnsfilter.Filter
	cache     *dnsfilter.DomainCache
	respCache *respCache
	dialer    net.Dialer
	dohClient *http.Client
	sem       chan struct{}
	tcpSem    chan struct{}

	cooldownMu      sync.Mutex
	upstreamCoolMap map[string]time.Time

	queries   atomic.Uint64
	forwarded atomic.Uint64
	blocked   atomic.Uint64
	canary    atomic.Uint64
	lanBypass atomic.Uint64
	cacheHits atomic.Uint64
	errCount  atomic.Uint64
}

func New(cfg Config, filter *dnsfilter.Filter, cache *dnsfilter.DomainCache) (*Proxy, error) {
	if strings.TrimSpace(cfg.ListenAddr) == "" {
		return nil, fmt.Errorf("listen address must not be empty")
	}
	if len(cfg.Upstreams) == 0 {
		return nil, fmt.Errorf("at least one upstream resolver is required")
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 2 * time.Second
	}
	if filter == nil {
		filter = dnsfilter.New(true)
	}
	if cache == nil {
		cache = dnsfilter.NewDomainCache()
	}
	if isNonLoopbackListenAddr(cfg.ListenAddr) || isNonLoopbackListenAddr(cfg.ExtraListenAddr) {
		cfg.AllowLANOnly = true
	}
	if len(cfg.LANUpstreams) == 0 && !isAllDoH(cfg.Upstreams) {
		cfg.LANUpstreams = cfg.Upstreams
	}
	p := &Proxy{
		cfg:             cfg,
		filter:          filter,
		cache:           cache,
		respCache:       newRespCache(),
		dialer:          net.Dialer{Timeout: cfg.Timeout},
		sem:             make(chan struct{}, maxConcurrentDNS),
		tcpSem:          make(chan struct{}, maxConcurrentDNS/2),
		upstreamCoolMap: make(map[string]time.Time),
	}
	p.dohClient = p.newDoHClient()
	return p, nil
}

func (p *Proxy) Stats() Stats {
	return Stats{
		Queries:   p.queries.Load(),
		Forwarded: p.forwarded.Load(),
		Blocked:   p.blocked.Load(),
		Canary:    p.canary.Load(),
		LANBypass: p.lanBypass.Load(),
		CacheHits: p.cacheHits.Load(),
		Errors:    p.errCount.Load(),
	}
}

// SetExtraBlocked updates runtime-only blocked domains (e.g. Study Mode) live without restart.
func (p *Proxy) SetExtraBlocked(domains []string) {
	p.filter.SetExtraBlocked(domains)
	p.ClearResponseCache()
}

// ClearResponseCache drops cached DNS answers (used after live blocklist updates).
func (p *Proxy) ClearResponseCache() {
	if p.respCache != nil {
		p.respCache.clear()
	}
}

// ReloadBlocklist atomically swaps in rules from path and clears cached answers.
func (p *Proxy) ReloadBlocklist(path string) error {
	fh, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = fh.Close() }()
	if _, _, err := p.filter.LoadAdblock(fh); err != nil {
		return err
	}
	p.ClearResponseCache()
	return nil
}

// CachedDomains returns unique unexpired domain names currently held in the DNS domain cache.
func (p *Proxy) CachedDomains(now time.Time) []string {
	if p.cache == nil {
		return nil
	}
	return p.cache.Domains(now)
}

// Serve binds ListenAddr, signals the bound address via ready (if non-nil),
// and handles queries until ctx is cancelled.
func (p *Proxy) Serve(ctx context.Context, ready chan<- string) error {
	extraCtx, cancelExtra := context.WithCancel(ctx)
	defer cancelExtra()
	if strings.TrimSpace(p.cfg.ExtraListenAddr) != "" {
		go p.serveExtraBestEffort(extraCtx, p.cfg.ExtraListenAddr)
	}
	return p.serveUDP(ctx, p.cfg.ListenAddr, ready)
}

func (p *Proxy) serveExtraBestEffort(ctx context.Context, addr string) {
	go func() {
		_ = p.serveTCP(ctx, addr, nil)
	}()
	_ = p.serveUDP(ctx, addr, nil)
}

func (p *Proxy) serveUDP(ctx context.Context, listenAddr string, ready chan<- string) error {
	pc, err := net.ListenPacket("udp", listenAddr)
	if err != nil {
		return fmt.Errorf("listen UDP %s: %w", listenAddr, err)
	}
	defer func() { _ = pc.Close() }()

	if ready != nil {
		ready <- pc.LocalAddr().String()
	}

	stopClose := context.AfterFunc(ctx, func() { _ = pc.Close() })
	defer stopClose()

	buf := make([]byte, maxDNSPacket)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			p.errCount.Add(1)
			time.Sleep(5 * time.Millisecond)
			continue
		}
		if p.cfg.AllowLANOnly && !isLocalClientAddr(addr) {
			p.errCount.Add(1)
			continue
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		select {
		case p.sem <- struct{}{}:
			go func() {
				defer func() { <-p.sem }()
				p.handlePacket(ctx, pc, addr, pkt)
			}()
		default:
			p.errCount.Add(1)
		}
	}
}

// ServeTCP accepts RFC 1035 length-prefixed DNS-over-TCP queries on ListenAddr
// (used by clients when responses truncate over UDP or for large DNSSEC answers).
func (p *Proxy) ServeTCP(ctx context.Context, ready chan<- string) error {
	return p.serveTCP(ctx, p.cfg.ListenAddr, ready)
}

func (p *Proxy) serveTCP(ctx context.Context, listenAddr string, ready chan<- string) error {
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return fmt.Errorf("listen TCP %s: %w", listenAddr, err)
	}
	defer func() { _ = ln.Close() }()

	if ready != nil {
		ready <- ln.Addr().String()
	}

	stopClose := context.AfterFunc(ctx, func() { _ = ln.Close() })
	defer stopClose()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			p.errCount.Add(1)
			time.Sleep(5 * time.Millisecond)
			continue
		}
		if p.cfg.AllowLANOnly && !isLocalClientAddr(conn.RemoteAddr()) {
			p.errCount.Add(1)
			_ = conn.Close()
			continue
		}
		select {
		case p.tcpSem <- struct{}{}:
			go func() {
				defer func() { <-p.tcpSem }()
				p.handleTCPConn(ctx, conn)
			}()
		default:
			p.errCount.Add(1)
			_ = conn.Close()
		}
	}
}

func isNonLoopbackListenAddr(addr string) bool {
	trimmed := strings.TrimSpace(addr)
	if trimmed == "" {
		return false
	}
	host, _, err := net.SplitHostPort(trimmed)
	if err != nil {
		return false
	}
	h := strings.Trim(strings.TrimSpace(host), "[]")
	if h == "" {
		return true
	}
	if ip, pErr := netip.ParseAddr(h); pErr == nil {
		return !ip.Unmap().IsLoopback()
	}
	hl := strings.TrimSuffix(strings.ToLower(h), ".")
	return hl != "localhost" && !strings.HasSuffix(hl, ".localhost")
}

func (p *Proxy) handleTCPConn(ctx context.Context, conn net.Conn) {
	defer func() { _ = conn.Close() }()
	stopClose := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopClose()
	if p.cfg.AllowLANOnly && !isLocalClientAddr(conn.RemoteAddr()) {
		p.errCount.Add(1)
		return
	}
	dl := p.connDeadline(ctx)
	_ = conn.SetReadDeadline(dl)

	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		p.errCount.Add(1)
		return
	}
	msgLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if msgLen == 0 || msgLen > maxDNSPacket {
		p.errCount.Add(1)
		return
	}
	req := make([]byte, msgLen)
	if _, err := io.ReadFull(conn, req); err != nil {
		p.errCount.Add(1)
		return
	}
	// Give TCP DNS its own failover budget across upstreams + emergency fallback (matches UDP).
	failoverBudget := 3 * p.cfg.Timeout
	if failoverBudget < 8*time.Second {
		failoverBudget = 8 * time.Second
	}
	qCtx, qCancel := context.WithTimeout(ctx, failoverBudget)
	defer qCancel()
	p.queries.Add(1)
	resp := p.ProcessQuery(qCtx, req)
	if len(resp) == 0 || len(resp) > 65535 {
		p.errCount.Add(1)
		return
	}
	_ = conn.SetWriteDeadline(time.Now().Add(p.cfg.Timeout))
	// Combine 2-byte length prefix + response into a single write to avoid Nagle delay.
	frame := make([]byte, 2+len(resp))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(resp)))
	copy(frame[2:], resp)
	if _, err := conn.Write(frame); err != nil {
		p.errCount.Add(1)
	}
}

func (p *Proxy) handlePacket(ctx context.Context, pc net.PacketConn, client net.Addr, req []byte) {
	if p.cfg.AllowLANOnly && !isLocalClientAddr(client) {
		p.errCount.Add(1)
		return
	}
	p.queries.Add(1)
	resp := p.ProcessQuery(ctx, req)
	if len(resp) == 0 {
		p.errCount.Add(1)
		return
	}
	// Never send oversized replies over UDP (IPv4 limit / stub resolver drop); signal TC=1 for TCP retry.
	if len(resp) > maxDNSPacket {
		if _, qEnd, err := ParseQuestionName(req); err == nil {
			tc := buildErrorResponse(req, qEnd, rcodeNoError)
			if len(tc) >= dnsHeaderLen {
				tc[2] |= 0x02 // TC=1
				resp = tc
			}
		} else {
			p.errCount.Add(1)
			return
		}
	}
	_, err := pc.WriteTo(resp, client)
	if err != nil {
		p.errCount.Add(1)
	}
}

// ProcessQuery evaluates one raw DNS wire query and returns the wire response.
func (p *Proxy) ProcessQuery(ctx context.Context, req []byte) []byte {
	// Drop incoming DNS responses (QR=1) to prevent reflection/loops.
	if len(req) >= dnsHeaderLen && (req[2]&0x80) != 0 {
		return nil
	}
	domain, qEnd, err := ParseQuestionName(req)
	if err != nil {
		p.errCount.Add(1)
		return buildErrorResponse(req, dnsHeaderLen, 1) // RFC 1035 FORMERR
	}

	action := p.filter.Check(domain)
	switch action {
	case dnsfilter.ActionBlockCanary:
		p.canary.Add(1)
		p.blocked.Add(1)
		return buildBlockedResponse(req, qEnd)
	case dnsfilter.ActionBlockList:
		p.blocked.Add(1)
		return buildBlockedResponse(req, qEnd)
	case dnsfilter.ActionBypassLAN:
		p.lanBypass.Add(1)
		// Never leak .local / .home.arpa queries to public DoH resolvers.
		if len(p.cfg.LANUpstreams) == 0 || isAllDoH(p.cfg.LANUpstreams) {
			return buildBlockedResponse(req, qEnd)
		}
		return p.forwardFailOpen(ctx, req, qEnd, domain, p.cfg.LANUpstreams)
	default:
		qdCount := binary.BigEndian.Uint16(req[4:6])
		qtype := parseQuestionType(req, qEnd)
		qclass := parseQuestionClass(req, qEnd)
		// Exclude CD=1 (DNSSEC Checking Disabled) so unvalidated answers never poison validating callers.
		cacheableQuery := p.respCache != nil && qdCount == 1 && qtype != 0 && qclass == qclassIN && (req[3]&0x10) == 0
		now := time.Now().UTC()
		if cacheableQuery {
			if hit, ok := p.respCache.get(req, domain, qtype, now); ok {
				p.cacheHits.Add(1)
				return hit
			}
		}
		p.forwarded.Add(1)
		resp := p.forwardFailOpen(ctx, req, qEnd, domain, p.cfg.Upstreams)
		// Never cache truncated (TC=1), non-response (QR=0), error, or empty NODATA replies.
		if cacheableQuery && len(resp) >= dnsHeaderLen &&
			(resp[2]&0x80) != 0 && (resp[2]&0x02) == 0 && (resp[3]&0x0F) == 0 &&
			binary.BigEndian.Uint16(resp[6:8]) > 0 {
			if ttl, ok := parseMinAnswerTTL(resp); ok && ttl > 0 {
				p.respCache.put(domain, qtype, resp, ttl, now)
			}
		}
		return resp
	}
}

// ResetConnections drops pooled idle DoH connections and clears upstream
// failure cooldowns so network transitions (USB tether / Wi-Fi reconnect) recover
// immediately without requiring a service restart.
func (p *Proxy) ResetConnections() {
	if p.dohClient != nil {
		p.dohClient.CloseIdleConnections()
	}
	p.cooldownMu.Lock()
	clear(p.upstreamCoolMap)
	p.cooldownMu.Unlock()
}

func (p *Proxy) orderUpstreams(upstreams []string, now time.Time) []string {
	if len(upstreams) <= 1 {
		return upstreams
	}
	p.cooldownMu.Lock()
	var ready, cooling []string
	for _, u := range upstreams {
		if until, ok := p.upstreamCoolMap[u]; ok && now.Before(until) {
			cooling = append(cooling, u)
		} else {
			ready = append(ready, u)
		}
	}
	p.cooldownMu.Unlock()
	if len(cooling) == 0 {
		return upstreams
	}
	if len(ready) == 0 {
		return cooling
	}
	return append(ready, cooling...)
}

func (p *Proxy) markUpstreamFailed(upstream string, now time.Time) {
	p.cooldownMu.Lock()
	p.upstreamCoolMap[upstream] = now.Add(upstreamCooldownDuration)
	p.cooldownMu.Unlock()
}

func (p *Proxy) markUpstreamOK(upstream string) {
	p.cooldownMu.Lock()
	delete(p.upstreamCoolMap, upstream)
	p.cooldownMu.Unlock()
}

func (p *Proxy) forwardFailOpen(ctx context.Context, req []byte, qEnd int, domain string, upstreams []string) []byte {
	perTimeout := p.cfg.Timeout
	if perTimeout <= 0 || perTimeout > 2*time.Second {
		perTimeout = 2 * time.Second
	}
	ordered := p.orderUpstreams(upstreams, time.Now().UTC())
	for _, upstream := range ordered {
		if ctx.Err() != nil {
			break
		}
		uCtx, cancel := context.WithTimeout(ctx, perTimeout)
		var resp []byte
		var err error
		if isDoHUpstream(upstream) {
			resp, err = p.exchangeDoH(uCtx, upstream, req)
		} else {
			resp, err = p.exchangeUDP(uCtx, upstream, req)
			if err == nil && len(resp) >= dnsHeaderLen && (resp[2]&0x02) != 0 {
				// Retry over TCP with a fresh sub-deadline if upstream truncated UDP (TC=1).
				tCtx, tCancel := context.WithTimeout(ctx, perTimeout)
				if tcpResp, tErr := p.exchangeTCP(tCtx, upstream, req); tErr == nil && len(tcpResp) >= dnsHeaderLen {
					resp = tcpResp
				}
				tCancel()
			}
		}
		cancel()
		if ctx.Err() != nil {
			break
		}
		if err != nil || len(resp) < dnsHeaderLen {
			p.markUpstreamFailed(upstream, time.Now().UTC())
			continue
		}
		if binary.BigEndian.Uint16(req[4:6]) == 1 {
			qt := parseQuestionType(req, qEnd)
			qc := parseQuestionClass(req, qEnd)
			if !matchesEchoedQuestion(resp, domain, qt, qc) {
				p.markUpstreamFailed(upstream, time.Now().UTC())
				continue
			}
		}
		p.markUpstreamOK(upstream)
		p.recordAnswers(resp, domain, time.Now().UTC())
		return resp
	}

	// Only flush idle HTTPS sockets and try emergency UDP if the caller context is still live.
	if ctx.Err() != nil {
		p.errCount.Add(1)
		return buildErrorResponse(req, qEnd, rcodeServFail)
	}
	if p.dohClient != nil {
		p.dohClient.CloseIdleConnections()
	}

	// Fail-open emergency UDP/53 fallback keeps Windows connected during brief
	// DoH/TLS disruptions, captive portals, or tether reconnects.
	if !p.cfg.allowTestDoH && isAllDoH(upstreams) {
		for _, fallback := range emergencyUDPUpstreams {
			if ctx.Err() != nil {
				break
			}
			fCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
			resp, err := p.exchangeUDP(fCtx, fallback, req)
			if err == nil && len(resp) >= dnsHeaderLen && (resp[2]&0x02) != 0 {
				tCtx, tCancel := context.WithTimeout(ctx, 1500*time.Millisecond)
				if tcpResp, tErr := p.exchangeTCP(tCtx, fallback, req); tErr == nil && len(tcpResp) >= dnsHeaderLen {
					resp = tcpResp
				}
				tCancel()
			}
			cancel()
			if err == nil && len(resp) >= dnsHeaderLen {
				if binary.BigEndian.Uint16(req[4:6]) == 1 {
					qt := parseQuestionType(req, qEnd)
					qc := parseQuestionClass(req, qEnd)
					if !matchesEchoedQuestion(resp, domain, qt, qc) {
						continue
					}
				}
				p.recordAnswers(resp, domain, time.Now().UTC())
				return resp
			}
		}
	}

	p.errCount.Add(1)
	return buildErrorResponse(req, qEnd, rcodeServFail)
}

func (p *Proxy) connDeadline(ctx context.Context) time.Time {
	dl := time.Now().Add(p.cfg.Timeout)
	if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(dl) {
		return ctxDL
	}
	return dl
}

func (p *Proxy) exchangeUDP(ctx context.Context, upstream string, req []byte) ([]byte, error) {
	conn, err := p.dialer.DialContext(ctx, "udp", upstream)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	if err := conn.SetDeadline(p.connDeadline(ctx)); err != nil {
		return nil, err
	}
	if _, err := conn.Write(req); err != nil {
		return nil, err
	}
	resp := make([]byte, maxDNSPacket)
	n, err := conn.Read(resp)
	if err != nil {
		return nil, err
	}
	if n < dnsHeaderLen || len(req) < 2 || resp[0] != req[0] || resp[1] != req[1] || (resp[2]&0x80) == 0 {
		return nil, fmt.Errorf("invalid or mismatched DNS UDP response from %s", upstream)
	}
	return resp[:n], nil
}

func (p *Proxy) exchangeTCP(ctx context.Context, upstream string, req []byte) ([]byte, error) {
	if len(req) == 0 || len(req) > 65535 {
		return nil, fmt.Errorf("invalid DNS TCP request length %d", len(req))
	}
	conn, err := p.dialer.DialContext(ctx, "tcp", upstream)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	if err := conn.SetDeadline(p.connDeadline(ctx)); err != nil {
		return nil, err
	}
	frame := make([]byte, 2+len(req))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(req)))
	copy(frame[2:], req)
	if _, err := conn.Write(frame); err != nil {
		return nil, err
	}
	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, err
	}
	respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if respLen < dnsHeaderLen || respLen > 65535 {
		return nil, fmt.Errorf("invalid DNS TCP response length %d", respLen)
	}
	resp := make([]byte, respLen)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, err
	}
	if len(req) < 2 || resp[0] != req[0] || resp[1] != req[1] || (resp[2]&0x80) == 0 {
		return nil, fmt.Errorf("invalid or mismatched DNS TCP response from %s", upstream)
	}
	return resp, nil
}

func (p *Proxy) recordAnswers(resp []byte, queryDomain string, now time.Time) {
	if len(resp) < dnsHeaderLen {
		return
	}
	rcode := resp[3] & 0x0F
	if rcode != rcodeNoError {
		return
	}
	qdCount := int(binary.BigEndian.Uint16(resp[4:6]))
	anCount := int(binary.BigEndian.Uint16(resp[6:8]))
	if anCount == 0 {
		return
	}
	off := dnsHeaderLen
	for i := 0; i < qdCount; i++ {
		_, next, err := readName(resp, off)
		if err != nil || next+4 > len(resp) {
			return
		}
		off = next + 4
	}
	for i := 0; i < anCount; i++ {
		_, next, err := readName(resp, off)
		if err != nil || next+10 > len(resp) {
			return
		}
		rtype := binary.BigEndian.Uint16(resp[next : next+2])
		rclass := binary.BigEndian.Uint16(resp[next+2 : next+4])
		rawTTL := binary.BigEndian.Uint32(resp[next+4 : next+8])
		// RFC 2181 section 8: TTLs with MSB set must be treated as 0.
		if rawTTL&0x80000000 != 0 {
			rawTTL = 0
		}
		ttl := time.Duration(rawTTL) * time.Second
		if ttl > maxCacheTTL {
			ttl = maxCacheTTL
		}
		rdLen := int(binary.BigEndian.Uint16(resp[next+8 : next+10]))
		rdataStart := next + 10
		rdataEnd := rdataStart + rdLen
		if rdataEnd > len(resp) {
			return
		}
		if rclass == qclassIN && ttl > 0 {
			if rtype == qtypeA && rdLen == 4 {
				var b4 [4]byte
				copy(b4[:], resp[rdataStart:rdataEnd])
				p.cache.Put(netip.AddrFrom4(b4), queryDomain, ttl, now)
			} else if rtype == qtypeAAAA && rdLen == 16 {
				var b16 [16]byte
				copy(b16[:], resp[rdataStart:rdataEnd])
				p.cache.Put(netip.AddrFrom16(b16), queryDomain, ttl, now)
			}
		}
		off = rdataEnd
	}
}

// ParseQuestionName extracts the first QNAME and the byte offset immediately
// following its QTYPE/QCLASS fields.
func ParseQuestionName(pkt []byte) (string, int, error) {
	if len(pkt) < dnsHeaderLen+5 {
		return "", 0, fmt.Errorf("dns packet too short: %d bytes", len(pkt))
	}
	qdCount := binary.BigEndian.Uint16(pkt[4:6])
	if qdCount == 0 {
		return "", 0, fmt.Errorf("dns packet has zero questions")
	}
	name, next, err := readName(pkt, dnsHeaderLen)
	if err != nil {
		return "", 0, err
	}
	if next+4 > len(pkt) {
		return "", 0, fmt.Errorf("truncated dns question trailer")
	}
	return name, next + 4, nil
}

func readName(pkt []byte, offset int) (string, int, error) {
	var labels []string
	cur := offset
	next := offset
	jumped := false
	ptrHops := 0
	wireLen := 0

	for {
		if cur >= len(pkt) {
			return "", 0, fmt.Errorf("truncated dns name")
		}
		length := int(pkt[cur])
		if length == 0 {
			if !jumped {
				next = cur + 1
			}
			return strings.Join(labels, "."), next, nil
		}
		if length&0xC0 == 0xC0 {
			ptrHops++
			if ptrHops > maxPtrHops {
				return "", 0, fmt.Errorf("dns compression pointer loop detected")
			}
			if cur+1 >= len(pkt) {
				return "", 0, fmt.Errorf("truncated dns compression pointer")
			}
			ptr := ((length & 0x3F) << 8) | int(pkt[cur+1])
			// Reject header/self/forward compression pointers (RFC 1035 pointers refer backwards past header).
			if ptr < dnsHeaderLen || ptr >= cur || ptr >= len(pkt) {
				return "", 0, fmt.Errorf("dns compression pointer out of bounds")
			}
			if !jumped {
				next = cur + 2
				jumped = true
			}
			cur = ptr
			continue
		}
		if length&0xC0 != 0 {
			return "", 0, fmt.Errorf("invalid dns label prefix 0x%02x", length)
		}
		wireLen += 1 + length
		// RFC 1035 max wire name length is 255 bytes including terminating zero byte.
		if wireLen >= 255 {
			return "", 0, fmt.Errorf("dns name exceeds maximum length")
		}
		cur++
		if cur+length > len(pkt) {
			return "", 0, fmt.Errorf("truncated dns label")
		}
		labels = append(labels, string(pkt[cur:cur+length]))
		cur += length
	}
}

func buildErrorResponse(req []byte, questionEnd int, rcode byte) []byte {
	if len(req) < dnsHeaderLen {
		return nil
	}
	if questionEnd > len(req) || questionEnd < dnsHeaderLen {
		questionEnd = dnsHeaderLen
	}
	resp := make([]byte, questionEnd)
	copy(resp, req[:questionEnd])
	// Preserve transaction ID and RD flag; set QR=1 (response), RA=1, and rcode.
	rd := req[2] & 0x01
	resp[2] = 0x80 | rd
	resp[3] = 0x80 | (rcode & 0x0F)
	if questionEnd == dnsHeaderLen {
		resp[4], resp[5] = 0, 0
	} else {
		// Only the first question is echoed into error replies.
		resp[4], resp[5] = 0, 1
	}
	resp[6], resp[7] = 0, 0
	resp[8], resp[9] = 0, 0
	resp[10], resp[11] = 0, 0
	return resp
}

// buildBlockedResponse returns NXDOMAIN with a minimal RFC 2308 negative-cache SOA
// (300 s TTL) so Windows and browsers stop retrying blocked ad/telemetry domains in a tight loop.
func buildBlockedResponse(req []byte, questionEnd int) []byte {
	base := buildErrorResponse(req, questionEnd, rcodeNXDomain)
	if base == nil || len(base) <= dnsHeaderLen {
		return base
	}
	// Authority SOA for root zone ".": NAME(1) + TYPE(2) + CLASS(2) + TTL(4) + RDLENGTH(2) + MNAME(1) + RNAME(1) + 5*uint32(20) = 33 bytes.
	const negTTL = uint32(300)
	soa := make([]byte, 0, 33)
	soa = append(soa, 0x00)       // NAME = .
	soa = append(soa, 0x00, 0x06) // TYPE = SOA (6)
	soa = append(soa, 0x00, 0x01) // CLASS = IN (1)
	soa = binary.BigEndian.AppendUint32(soa, negTTL)
	soa = binary.BigEndian.AppendUint16(soa, 22) // RDLENGTH: 1 + 1 + 20
	soa = append(soa, 0x00, 0x00)                // MNAME = ., RNAME = .
	soa = binary.BigEndian.AppendUint32(soa, 1)  // SERIAL
	soa = binary.BigEndian.AppendUint32(soa, 300)
	soa = binary.BigEndian.AppendUint32(soa, 300)
	soa = binary.BigEndian.AppendUint32(soa, 300)
	soa = binary.BigEndian.AppendUint32(soa, negTTL) // MINIMUM

	out := make([]byte, len(base)+len(soa))
	copy(out, base)
	copy(out[len(base):], soa)
	out[8], out[9] = 0, 1 // NSCOUNT = 1
	return out
}
