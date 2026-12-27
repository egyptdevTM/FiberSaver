package dnsproxy

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/egyptdevTM/FiberSaver/internal/core/dnsfilter"
)

func buildQuery(id uint16, domain string, qtype uint16) []byte {
	pkt := make([]byte, 12)
	binary.BigEndian.PutUint16(pkt[0:2], id)
	pkt[2] = 0x01 // RD
	binary.BigEndian.PutUint16(pkt[4:6], 1)
	for _, lbl := range strings.Split(strings.TrimSuffix(domain, "."), ".") {
		pkt = append(pkt, byte(len(lbl)))
		pkt = append(pkt, lbl...)
	}
	pkt = append(pkt, 0)
	trailer := make([]byte, 4)
	binary.BigEndian.PutUint16(trailer[0:2], qtype)
	binary.BigEndian.PutUint16(trailer[2:4], qclassIN)
	return append(pkt, trailer...)
}

func startFakeDNS(t *testing.T, replyIP [4]byte) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen fake dns: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			req := buf[:n]
			resp := make([]byte, n)
			copy(resp, req)
			resp[2] = 0x81
			resp[3] = 0x80
			binary.BigEndian.PutUint16(resp[6:8], 1) // ANCOUNT=1
			// Compression pointer to question name at offset 12.
			rr := []byte{0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4}
			rr = append(rr, replyIP[:]...)
			resp = append(resp, rr...)
			_, _ = pc.WriteTo(resp, addr)
		}
	}()
	return pc.LocalAddr().String()
}

func TestProxyBlockCanaryLANAndCache(t *testing.T) {
	wanUpstream := startFakeDNS(t, [4]byte{142, 250, 180, 14})
	lanUpstream := startFakeDNS(t, [4]byte{192, 168, 1, 50})

	flt := dnsfilter.New(true)
	if _, _, err := flt.LoadAdblock(strings.NewReader("||ads.example.com^\n@@||safe.ads.example.com^\n")); err != nil {
		t.Fatalf("LoadAdblock: %v", err)
	}
	cache := dnsfilter.NewDomainCache()
	p, err := New(Config{
		ListenAddr:   "127.0.0.1:0",
		Upstreams:    []string{wanUpstream},
		LANUpstreams: []string{lanUpstream},
		Timeout:      time.Second,
	}, flt, cache)
	if err != nil {
		t.Fatalf("New proxy: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready := make(chan string, 1)
	go func() { _ = p.Serve(ctx, ready) }()
	listenAddr := <-ready

	send := func(domain string) []byte {
		conn, err := net.DialTimeout("udp", listenAddr, time.Second)
		if err != nil {
			t.Fatalf("dial proxy: %v", err)
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetDeadline(time.Now().Add(time.Second))
		if _, err := conn.Write(buildQuery(0x1234, domain, qtypeA)); err != nil {
			t.Fatalf("write query: %v", err)
		}
		resp := make([]byte, 512)
		n, err := conn.Read(resp)
		if err != nil {
			t.Fatalf("read resp: %v", err)
		}
		return resp[:n]
	}

	// Blocked domain returns NXDOMAIN with negative-cache SOA (NSCOUNT=1) to damp retry storms.
	if r := send("tracker.ads.example.com"); r[3]&0x0F != rcodeNXDomain || r[9] != 1 {
		t.Fatalf("expected NXDOMAIN with NSCOUNT=1 for blocked domain, got rcode=%d nscount=%d", r[3]&0x0F, r[9])
	}
	// Firefox canary returns NXDOMAIN with negative-cache SOA.
	if r := send(dnsfilter.FirefoxCanaryDomain); r[3]&0x0F != rcodeNXDomain || r[9] != 1 {
		t.Fatalf("expected NXDOMAIN with NSCOUNT=1 for canary, got rcode=%d nscount=%d", r[3]&0x0F, r[9])
	}
	// Exception forwards to WAN upstream and caches answer.
	if r := send("safe.ads.example.com"); r[3]&0x0F != rcodeNoError {
		t.Fatalf("expected NOERROR for exception domain, got rcode=%d", r[3]&0x0F)
	}
	dom, ok := cache.Lookup(netip.MustParseAddr("142.250.180.14"), time.Now().UTC())
	if !ok || dom != "safe.ads.example.com" {
		t.Fatalf("expected cached domain, got (%q, %v)", dom, ok)
	}
	// .local forwards to LAN upstream.
	if r := send("printer.local"); r[3]&0x0F != rcodeNoError {
		t.Fatalf("expected NOERROR for .local, got rcode=%d", r[3]&0x0F)
	}
	if _, ok := cache.Lookup(netip.MustParseAddr("192.168.1.50"), time.Now().UTC()); !ok {
		t.Fatal("expected .local response IP cached from LAN upstream")
	}

	stats := p.Stats()
	if stats.Blocked != 2 || stats.Canary != 1 || stats.LANBypass != 1 || stats.Forwarded != 1 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
}

func TestLANBypassNeverLeaksToPublicDoH(t *testing.T) {
	p, err := New(Config{
		ListenAddr:   "127.0.0.1:0",
		Upstreams:    []string{"https://8.8.8.8/dns-query"},
		allowTestDoH: true,
		Timeout:      500 * time.Millisecond,
	}, dnsfilter.New(true), dnsfilter.NewDomainCache())
	if err != nil {
		t.Fatalf("New proxy: %v", err)
	}
	for _, dom := range []string{"printer.local", "router.home.arpa"} {
		resp := p.ProcessQuery(context.Background(), buildQuery(0x4321, dom, qtypeA))
		if len(resp) < dnsHeaderLen || resp[3]&0x0F != rcodeNXDomain {
			t.Fatalf("ProcessQuery(%q) expected local NXDOMAIN without leaking to DoH, got %v", dom, resp)
		}
	}
	if got := p.Stats().LANBypass; got != 2 {
		t.Fatalf("LANBypass = %d, want 2", got)
	}
}

func TestProxyTCPFallback(t *testing.T) {
	flt := dnsfilter.New(true)
	if _, _, err := flt.LoadAdblock(strings.NewReader("||blocked.test^\n")); err != nil {
		t.Fatalf("LoadAdblock: %v", err)
	}
	p, err := New(Config{
		ListenAddr: "127.0.0.1:0",
		Upstreams:  []string{"127.0.0.1:1"},
		Timeout:    time.Second,
	}, flt, dnsfilter.NewDomainCache())
	if err != nil {
		t.Fatalf("New proxy: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready := make(chan string, 1)
	go func() { _ = p.ServeTCP(ctx, ready) }()
	listenAddr := <-ready

	conn, err := net.DialTimeout("tcp", listenAddr, time.Second)
	if err != nil {
		t.Fatalf("dial tcp proxy: %v", err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(time.Second))

	q := buildQuery(0x4321, "sub.blocked.test", qtypeA)
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(q)))
	if _, err := conn.Write(lenBuf[:]); err != nil {
		t.Fatalf("write tcp len: %v", err)
	}
	if _, err := conn.Write(q); err != nil {
		t.Fatalf("write tcp query: %v", err)
	}

	var respLenBuf [2]byte
	if _, err := io.ReadFull(conn, respLenBuf[:]); err != nil {
		t.Fatalf("read tcp resp len: %v", err)
	}
	respLen := int(binary.BigEndian.Uint16(respLenBuf[:]))
	resp := make([]byte, respLen)
	if _, err := io.ReadFull(conn, resp); err != nil {
		t.Fatalf("read tcp resp: %v", err)
	}
	if resp[3]&0x0F != rcodeNXDomain {
		t.Fatalf("expected NXDOMAIN over TCP, got rcode=%d", resp[3]&0x0F)
	}
}

func TestProxyRetriesTCPOnTruncatedUDP(t *testing.T) {
	// Bind TCP first in a retry loop so Hyper-V/WinNAT excluded TCP ephemeral
	// port ranges on Windows CI runners cannot cause bind permission errors.
	var tcpLn net.Listener
	var udpPC net.PacketConn
	var lastErr error
	for attempt := 0; attempt < 16; attempt++ {
		tl, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			lastErr = err
			continue
		}
		pc, err := net.ListenPacket("udp4", tl.Addr().String())
		if err != nil {
			_ = tl.Close()
			lastErr = err
			continue
		}
		tcpLn = tl
		udpPC = pc
		break
	}
	if tcpLn == nil || udpPC == nil {
		t.Fatalf("failed to reserve matching loopback tcp+udp port: %v", lastErr)
	}
	defer func() { _ = udpPC.Close() }()
	defer func() { _ = tcpLn.Close() }()

	go func() {
		buf := make([]byte, 512)
		n, addr, rErr := udpPC.ReadFrom(buf)
		if rErr != nil || n < dnsHeaderLen {
			return
		}
		resp := make([]byte, n)
		copy(resp, buf[:n])
		resp[2] = 0x82 // QR=1, TC=1 (truncated!)
		resp[3] = 0x80
		_, _ = udpPC.WriteTo(resp, addr)
	}()

	var tcpHit atomic.Bool
	go func() {
		c, aErr := tcpLn.Accept()
		if aErr != nil {
			return
		}
		defer func() { _ = c.Close() }()
		var lb [2]byte
		if _, err := io.ReadFull(c, lb[:]); err != nil {
			return
		}
		req := make([]byte, binary.BigEndian.Uint16(lb[:]))
		if _, err := io.ReadFull(c, req); err != nil {
			return
		}
		tcpHit.Store(true)
		resp := make([]byte, len(req))
		copy(resp, req)
		resp[2] = 0x80 // QR=1, TC=0
		resp[3] = 0x80
		binary.BigEndian.PutUint16(lb[:], uint16(len(resp)))
		_, _ = c.Write(lb[:])
		_, _ = c.Write(resp)
	}()

	p, err := New(Config{
		ListenAddr: "127.0.0.1:0",
		Upstreams:  []string{udpPC.LocalAddr().String()},
		Timeout:    time.Second,
	}, dnsfilter.New(false), dnsfilter.NewDomainCache())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	q := buildQuery(0x9876, "dnssec.example.com", qtypeA)
	resp := p.ProcessQuery(context.Background(), q)
	if !tcpHit.Load() {
		t.Fatal("expected TCP retry when UDP upstream set TC=1")
	}
	if len(resp) < dnsHeaderLen || (resp[2]&0x02) != 0 {
		t.Fatalf("expected non-truncated TCP response, got flags=0x%02x", resp[2])
	}
}
