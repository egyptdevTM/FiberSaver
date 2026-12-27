package pacproxy

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestPACScriptAndAllowlist(t *testing.T) {
	srv, err := New(Config{ListenAddr: "127.0.0.1:0", CapMbps: 3.5})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	pac := srv.PACScript("127.0.0.1:18881")
	if !strings.Contains(pac, "googlevideo.com") || !strings.Contains(pac, "PROXY 127.0.0.1:18881; DIRECT") {
		t.Fatalf("unexpected PAC script:\n%s", pac)
	}
	if !strings.Contains(pac, `"https://"`) {
		t.Fatalf("PAC script must guard plain HTTP downloads with https:// check:\n%s", pac)
	}
	if !srv.isAllowedHost("rr1---sn-abcd.googlevideo.com") {
		t.Fatal("expected googlevideo subdomain to be allowed")
	}
	if srv.isAllowedHost("bank.example.com") {
		t.Fatal("non-video host must be rejected")
	}
	if srv.isAllowedHost("evilgooglevideo.com") {
		t.Fatal("suffix spoofing host must be rejected")
	}
	for _, bulk := range []string{
		"assets1.xboxlive.com",
		"gst.prod.dl.playstation.net",
		"updates.cdn-apple.com",
		"dl.google.com",
	} {
		if srv.classifyHost(bulk) != laneBulk {
			t.Fatalf("expected %q to classify as laneBulk", bulk)
		}
	}
	srv.SetSuffixes(append(DefaultVideoCDNSuffixes, "custom-video.example.org"))
	if srv.classifyHost("cdn.custom-video.example.org") != laneVideo {
		t.Fatal("SetSuffixes did not activate newly learned video suffix")
	}
	srv.SetSuffixes([]string{"localhost", "127.0.0.1", "router.local", "bad..host.com", "good-video.example.org"})
	if srv.classifyHost("localhost") != laneNone || srv.classifyHost("127.0.0.1") != laneNone || srv.classifyHost("router.local") != laneNone || srv.classifyHost("bad..host.com") != laneNone {
		t.Fatal("SetSuffixes must reject unsafe/local/IP suffixes")
	}
	if srv.classifyHost("cdn.good-video.example.org") != laneVideo {
		t.Fatal("SetSuffixes should still keep valid video suffix")
	}
	if _, err := New(Config{ListenAddr: "127.0.0.1:0", Suffixes: []string{"127.0.0.1", "localhost"}}); err == nil {
		t.Fatal("New must fail when all suffixes are unsafe/local/IP (without allowTestNet)")
	}
}

func TestRecordVideoWindowChunkUsesActiveCap(t *testing.T) {
	srv, err := New(Config{ListenAddr: "127.0.0.1:0", CapMbps: 2.0, BaselineMbps: 8.0})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	// 3 MB delivered while at 25 Mbps (above 8 Mbps baseline) -> 0 raw saved.
	srv.recordVideoWindowChunk(3_000_000, 25.0)
	if got := srv.windowRawSaved.Load(); got != 0 {
		t.Fatalf("expected 0 raw saved at 25 Mbps, got %d", got)
	}
	// 100 KB delivered at 2 Mbps (4x below 8 Mbps baseline) -> 300 KB raw saved.
	srv.recordVideoWindowChunk(100_000, 2.0)
	if got := srv.windowRawSaved.Load(); got != 300_000 {
		t.Fatalf("expected 300000 raw saved for 100 KB at 2 Mbps, got %d", got)
	}
}

func TestConnectTunnelRejectsNonVideoAndPacesLoopback(t *testing.T) {
	// Start a fake upstream video server streaming 1 MB of bytes.
	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen upstream: %v", err)
	}
	defer func() { _ = upLn.Close() }()

	const payloadBytes = 1_000_000
	go func() {
		conn, aErr := upLn.Accept()
		if aErr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		chunk := make([]byte, 16*1024)
		rem := payloadBytes
		for rem > 0 {
			sz := len(chunk)
			if rem < sz {
				sz = rem
			}
			if _, wErr := conn.Write(chunk[:sz]); wErr != nil {
				return
			}
			rem -= sz
		}
	}()

	_, upPort, _ := net.SplitHostPort(upLn.Addr().String())
	srv, err := New(Config{
		ListenAddr:   "127.0.0.1:0",
		CapMbps:      8.0, // ~1 second for 1 MB so the test runs fast and deterministically
		BaselineMbps: 20.0,
		Suffixes:     []string{"127.0.0.1"},
		allowTestNet: true,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ready := make(chan string, 1)
	go func() { _ = srv.Serve(ctx, ready) }()
	proxyAddr := <-ready

	// Verify /proxy.pac serves valid fail-open script.
	resp, err := http.Get("http://" + proxyAddr + "/proxy.pac")
	if err != nil {
		t.Fatalf("GET /proxy.pac: %v", err)
	}
	pacBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(pacBody), "; DIRECT") {
		t.Fatalf("unexpected /proxy.pac response: code=%d body=%s", resp.StatusCode, string(pacBody))
	}

	// Verify disallowed host gets 403 Forbidden (prevents open-proxy abuse).
	badConn, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	_, _ = fmt.Fprintf(badConn, "CONNECT bank.example.com:443 HTTP/1.1\r\nHost: bank.example.com:443\r\n\r\n")
	line, _ := bufio.NewReader(badConn).ReadString('\n')
	_ = badConn.Close()
	if !strings.Contains(line, "403") {
		t.Fatalf("expected 403 Forbidden for non-video host, got %q", line)
	}

	// Verify paced CONNECT transfer completes near 8 Mbps.
	start := time.Now()
	c, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatalf("dial proxy connect: %v", err)
	}
	defer func() { _ = c.Close() }()
	_, _ = fmt.Fprintf(c, "CONNECT 127.0.0.1:%s HTTP/1.1\r\nHost: 127.0.0.1:%s\r\n\r\n", upPort, upPort)
	br := bufio.NewReader(c)
	statusLine, err := br.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "200") {
		t.Fatalf("CONNECT failed: line=%q err=%v", statusLine, err)
	}
	_, _ = br.ReadString('\n') // blank header terminator

	got, err := io.Copy(io.Discard, br)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("read paced tunnel: %v", err)
	}
	if got != payloadBytes {
		t.Fatalf("got %d bytes, want %d", got, payloadBytes)
	}
	achievedMbps := (float64(got) * 8.0) / elapsed.Seconds() / 1_000_000.0
	t.Logf("loopback CONNECT paced %d bytes in %s (%.2f Mbps, target 8.00 Mbps)", got, elapsed.Round(time.Millisecond), achievedMbps)
	if achievedMbps > 10.5 || achievedMbps < 5.5 {
		t.Fatalf("paced rate %.2f Mbps outside expected tolerance around 8.00 Mbps", achievedMbps)
	}
	if srv.Stats().PacedBytes != payloadBytes {
		t.Fatalf("Stats().PacedBytes = %d, want %d", srv.Stats().PacedBytes, payloadBytes)
	}
}

func TestBuildSuffixesRejectsIPsAndLocalNames(t *testing.T) {
	custom := []string{
		"127.0.0.1",
		"192.168.1.1",
		"localhost",
		"sub.localhost",
		"printer.local",
		"router.home.arpa",
		"video.example.org",
	}
	got := BuildSuffixes(false, custom)
	seen := make(map[string]bool, len(got))
	for _, s := range got {
		seen[s] = true
	}
	for _, bad := range custom[:6] {
		if seen[bad] {
			t.Fatalf("BuildSuffixes must reject %q", bad)
		}
	}
	if !seen["video.example.org"] {
		t.Fatal("expected valid custom domain video.example.org to be included")
	}
}

func TestIdleTunnelClosesOnContextCancel(t *testing.T) {
	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen upstream: %v", err)
	}
	defer func() { _ = upLn.Close() }()

	doneUp := make(chan struct{})
	go func() {
		defer close(doneUp)
		c, aErr := upLn.Accept()
		if aErr != nil {
			return
		}
		defer func() { _ = c.Close() }()
		_, _ = io.Copy(io.Discard, c)
	}()

	_, upPort, _ := net.SplitHostPort(upLn.Addr().String())
	srv, err := New(Config{
		ListenAddr:   "127.0.0.1:0",
		CapMbps:      8.0,
		Suffixes:     []string{"127.0.0.1"},
		allowTestNet: true,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan string, 1)
	go func() { _ = srv.Serve(ctx, ready) }()
	proxyAddr := <-ready

	c, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer func() { _ = c.Close() }()
	_, _ = fmt.Fprintf(c, "CONNECT 127.0.0.1:%s HTTP/1.1\r\nHost: 127.0.0.1:%s\r\n\r\n", upPort, upPort)
	br := bufio.NewReader(c)
	line, err := br.ReadString('\n')
	if err != nil || !strings.Contains(line, "200") {
		t.Fatalf("CONNECT failed: line=%q err=%v", line, err)
	}
	_, _ = br.ReadString('\n')

	cancel()
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 16)
	_, rErr := br.Read(buf)
	if rErr == nil {
		t.Fatal("expected idle tunnel read to unblock with EOF/error after context cancel")
	}
	select {
	case <-doneUp:
	case <-time.After(2 * time.Second):
		t.Fatal("expected upstream side of tunnel to close after context cancel")
	}
}

func TestClassifyHostSeparatesVideoAndBulkLanes(t *testing.T) {
	srv, err := New(Config{ListenAddr: "127.0.0.1:0", CapMbps: 2.0})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if got := srv.classifyHost("rr1.googlevideo.com"); got != laneVideo {
		t.Fatalf("expected laneVideo for googlevideo, got %v", got)
	}
	if got := srv.classifyHost("cache.steamcontent.com"); got != laneBulk {
		t.Fatalf("expected laneBulk for steamcontent, got %v", got)
	}
	if got := srv.classifyHost("dl.delivery.mp.microsoft.com"); got != laneBulk {
		t.Fatalf("expected laneBulk for windows update delivery, got %v", got)
	}
	if got := srv.classifyHost("login.mybank.com"); got != laneNone {
		t.Fatalf("expected laneNone for banking/login host, got %v", got)
	}
	if pac := srv.PACScript("127.0.0.1:18881"); !strings.Contains(pac, "steamcontent.com") {
		t.Fatalf("expected bulk CDN inside PAC script:\n%s", pac)
	}
}
