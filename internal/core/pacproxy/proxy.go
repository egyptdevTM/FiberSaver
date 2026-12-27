package pacproxy

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/egyptdevTM/FiberSaver/internal/core/accounting"
	"github.com/egyptdevTM/FiberSaver/internal/core/savings"
)

const (
	DefaultListenAddr  = "127.0.0.1:18881"
	DefaultCapMbps     = 3.5 // 720p ABR preset
	DefaultBulkCapMbps = 8.0 // Smooth background download/update lane (~3.6 GB/hr home)
	BulkCapHotspotMbps = 3.0 // Gentler hotspot bulk lane (~1.35 GB/hr)
	CapMbps240p        = 0.5 // 240p / Audio-First preset
	CapMbps360p        = 1.0
	CapMbps480p        = 2.0
	CapMbps720p        = 3.5
	CapMbps1080p       = 5.5
	CapMbps1440p       = 12.0 // 2K preset
	CapMbps2160p       = 25.0 // 4K preset
	chunkBytes         = 8 * 1024
	maxConcurrentConn  = 64
)

// DefaultBulkDownloadSuffixes lists verified OS update, browser updater, and
// game-launcher patch CDNs paced on a separate BulkCapMbps lane so background
// downloads never starve video playback or slow browsing/games/auth/banking.
var DefaultBulkDownloadSuffixes = []string{
	"dl.delivery.mp.microsoft.com",
	"tlu.dl.delivery.mp.microsoft.com",
	"download.windowsupdate.com",
	"au.download.windowsupdate.com",
	"assets1.xboxlive.com",
	"assets2.xboxlive.com",
	"xvcf1.xboxlive.com",
	"dl.playstation.net",
	"gst.prod.dl.playstation.net",
	"gs2.ww.prod.dl.playstation.net",
	"updates.cdn-apple.com",
	"swcdn.apple.com",
	"appldnld.apple.com",
	"steamcontent.com",
	"cdn.cloudflare.steamstatic.com",
	"cdn.akamai.steamstatic.com",
	"download.epicgames.com",
	"epicgames-download1.akamaized.net",
	"blzddist1-a.akamaihd.net",
	"gvt1.com",
	"dl.google.com",
}

// DefaultVideoCDNSuffixes lists verified video CDN host suffixes paced by Tier 1.5.
// Everything outside this allowlist returns DIRECT in /proxy.pac and is rejected on CONNECT.
var DefaultVideoCDNSuffixes = []string{
	"googlevideo.com",
	"nflxvideo.net",
	"ttvnw.net",
	"jtvnw.net",
	"twitchcdn.net",
	"aiv-cdn.net",
	"aiv-delivery.net",
	"dssott.com",
	"tiktokcdn.com",
	"tiktokcdn-us.com",
	"tiktokcdn-eu.com",
	"tiktokv.com",
	"tiktokv.us",
	"muscdn.com",
	"byteoversea.com",
	"ibytedtos.com",
	"video.twimg.com",
	"v.redd.it",
	"dmcdn.net",
	"vimeocdn.com",
	"live-video.net",
	"sndcdn.com",
	"jwpcdn.com",
	"jwpsrv.com",
	"brightcove.net",
}

// SocialVideoSuffixes are opt-in because these CDNs also serve images and attachments.
var SocialVideoSuffixes = []string{
	"fbcdn.net",
	"cdninstagram.com",
	"cdn.discordapp.com",
	"media.discordapp.net",
	"sc-cdn.net",
}

// BuildSuffixes combines default video CDNs with optional social and validated custom domains.
func BuildSuffixes(includeSocial bool, custom []string) []string {
	out := append([]string(nil), DefaultVideoCDNSuffixes...)
	if includeSocial {
		out = append(out, SocialVideoSuffixes...)
	}
	seen := make(map[string]struct{}, len(out))
	for _, s := range out {
		seen[s] = struct{}{}
	}
	for _, raw := range custom {
		d := strings.ToLower(strings.Trim(strings.TrimSpace(raw), "."))
		if !isSafeSuffix(d) {
			continue
		}
		if _, dup := seen[d]; dup {
			continue
		}
		seen[d] = struct{}{}
		out = append(out, d)
	}
	return out
}

func isSafeSuffix(d string) bool {
	if len(d) < 4 || len(d) > 253 || !strings.Contains(d, ".") {
		return false
	}
	if _, err := netip.ParseAddr(d); err == nil {
		return false
	}
	if d == "localhost" || strings.HasSuffix(d, ".localhost") ||
		d == "local" || strings.HasSuffix(d, ".local") ||
		d == "home.arpa" || strings.HasSuffix(d, ".home.arpa") {
		return false
	}
	for _, r := range d {
		isAZ := r >= 'a' && r <= 'z'
		is09 := r >= '0' && r <= '9'
		if !isAZ && !is09 && r != '-' && r != '.' {
			return false
		}
	}
	return !strings.Contains(d, "..") && !strings.HasPrefix(d, "-") && !strings.HasSuffix(d, "-")
}

// Config configures the driverless Tier 1.5 local PAC + HTTP CONNECT video and bulk pacer.
type Config struct {
	ListenAddr   string
	CapMbps      float64
	BulkCapMbps  float64 // Separate lane for OS/updater/launcher bulk downloads (0 = default, <0 = off)
	BaselineMbps float64 // Used only to compute transparent estimated savings while saturated.
	Suffixes     []string
	BulkSuffixes []string
	DialTimeout  time.Duration
	allowTestNet bool // Unit tests only.
}

// Stats reports real-time exact throughput and transparent estimated savings.
type Stats struct {
	PacedBytes       uint64
	BulkPacedBytes   uint64
	SavedEstBytes    uint64
	ActiveTunnels    int64
	LiveMbps         float64
	CapMbps          float64
	BulkCapMbps      float64
	RejectedRequests uint64
}

// Server serves /proxy.pac and paces HTTP CONNECT tunnels exclusively for verified
// video CDNs and separate bulk update/download CDNs using lossless TCP backpressure.
type Server struct {
	cfg          Config
	suffixes     atomic.Pointer[[]string]
	bulkSuffixes []string
	sem          chan struct{}
	dialer       net.Dialer

	capMbpsBits     atomic.Uint64 // float64 bits
	bulkCapMbpsBits atomic.Uint64 // float64 bits
	pacedBytes      atomic.Uint64
	bulkPacedBytes  atomic.Uint64
	savedEst        atomic.Uint64
	active          atomic.Int64
	rejected        atomic.Uint64
	throttledSec    atomic.Bool
	windowBytes     atomic.Uint64
	windowRawSaved  atomic.Uint64
	liveMbpsBits    atomic.Uint64 // float64 bits
	boundAddr       atomic.Value  // string

	// Separate pacing clocks so bulk updates never starve smooth video streams.
	paceMu        sync.Mutex
	nextAvail     time.Time
	bulkPaceMu    sync.Mutex
	bulkNextAvail time.Time
}

func New(cfg Config) (*Server, error) {
	addr := strings.TrimSpace(cfg.ListenAddr)
	if addr == "" {
		addr = DefaultListenAddr
	}
	capMbps := cfg.CapMbps
	if capMbps == 0 {
		capMbps = DefaultCapMbps
	}
	if math.IsNaN(capMbps) || math.IsInf(capMbps, 0) || capMbps <= 0 {
		return nil, fmt.Errorf("cap_mbps must be finite and positive, got %v", capMbps)
	}
	baseMbps := cfg.BaselineMbps
	if baseMbps == 0 {
		baseMbps = savings.DefaultVideoBaselineMbps
	}
	if math.IsNaN(baseMbps) || math.IsInf(baseMbps, 0) || baseMbps < 0 {
		return nil, fmt.Errorf("baseline_mbps must be finite and non-negative, got %v", baseMbps)
	}
	timeout := cfg.DialTimeout
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	suffixes := cfg.Suffixes
	if len(suffixes) == 0 {
		suffixes = DefaultVideoCDNSuffixes
	}
	norm := make([]string, 0, len(suffixes))
	for _, s := range suffixes {
		s = strings.ToLower(strings.Trim(strings.TrimSpace(s), "."))
		if s != "" && (cfg.allowTestNet || isSafeSuffix(s)) {
			norm = append(norm, s)
		}
	}
	if len(norm) == 0 {
		return nil, fmt.Errorf("at least one video CDN suffix is required")
	}
	bulkCap := cfg.BulkCapMbps
	if bulkCap == 0 {
		bulkCap = DefaultBulkCapMbps
	}
	var bulkNorm []string
	if bulkCap > 0 {
		if math.IsNaN(bulkCap) || math.IsInf(bulkCap, 0) {
			return nil, fmt.Errorf("bulk_cap_mbps must be finite, got %v", bulkCap)
		}
		rawBulk := cfg.BulkSuffixes
		if len(rawBulk) == 0 && !cfg.allowTestNet {
			rawBulk = DefaultBulkDownloadSuffixes
		}
		for _, s := range rawBulk {
			s = strings.ToLower(strings.Trim(strings.TrimSpace(s), "."))
			if s != "" {
				bulkNorm = append(bulkNorm, s)
			}
		}
	}

	cfg.ListenAddr = addr
	cfg.CapMbps = capMbps
	cfg.BulkCapMbps = bulkCap
	cfg.BaselineMbps = baseMbps
	cfg.DialTimeout = timeout

	s := &Server{
		cfg:          cfg,
		bulkSuffixes: bulkNorm,
		sem:          make(chan struct{}, maxConcurrentConn),
		dialer:       net.Dialer{Timeout: timeout},
	}
	s.suffixes.Store(&norm)
	s.capMbpsBits.Store(math.Float64bits(capMbps))
	if bulkCap > 0 {
		s.bulkCapMbpsBits.Store(math.Float64bits(bulkCap))
	}
	return s, nil
}

// SetBulkCapMbps updates the background bulk download lane ceiling dynamically.
func (s *Server) SetBulkCapMbps(mbps float64) error {
	if math.IsNaN(mbps) || math.IsInf(mbps, 0) || mbps <= 0 {
		return fmt.Errorf("bulk_cap_mbps must be finite and positive, got %v", mbps)
	}
	s.bulkCapMbpsBits.Store(math.Float64bits(mbps))
	return nil
}

func (s *Server) BulkCapMbps() float64 {
	return math.Float64frombits(s.bulkCapMbpsBits.Load())
}

// SetCapMbps updates the shared pacing ceiling dynamically without dropping active streams.
func (s *Server) SetCapMbps(mbps float64) error {
	if math.IsNaN(mbps) || math.IsInf(mbps, 0) || mbps <= 0 {
		return fmt.Errorf("cap_mbps must be finite and positive, got %v", mbps)
	}
	s.capMbpsBits.Store(math.Float64bits(mbps))
	return nil
}

func (s *Server) CapMbps() float64 {
	return math.Float64frombits(s.capMbpsBits.Load())
}

// Stats returns live measured bytes, active tunnels, throughput, and estimated savings.
func (s *Server) Stats() Stats {
	return Stats{
		PacedBytes:       s.pacedBytes.Load(),
		BulkPacedBytes:   s.bulkPacedBytes.Load(),
		SavedEstBytes:    s.savedEst.Load(),
		ActiveTunnels:    s.active.Load(),
		LiveMbps:         math.Float64frombits(s.liveMbpsBits.Load()),
		CapMbps:          s.CapMbps(),
		BulkCapMbps:      s.BulkCapMbps(),
		RejectedRequests: s.rejected.Load(),
	}
}

// SetSuffixes atomically swaps the paced video CDN suffix list without dropping active streams.
func (s *Server) SetSuffixes(suffixes []string) {
	norm := make([]string, 0, len(suffixes))
	for _, raw := range suffixes {
		d := strings.ToLower(strings.Trim(strings.TrimSpace(raw), "."))
		if d != "" && (s.cfg.allowTestNet || isSafeSuffix(d)) {
			norm = append(norm, d)
		}
	}
	if len(norm) == 0 {
		return
	}
	s.suffixes.Store(&norm)
}

func (s *Server) getSuffixes() []string {
	if p := s.suffixes.Load(); p != nil {
		return *p
	}
	return nil
}

// PACScript generates the fail-open FindProxyForURL script bound to proxyHostPort.
func (s *Server) PACScript(proxyHostPort string) string {
	var b strings.Builder
	b.WriteString("function FindProxyForURL(url, host) {\n")
	b.WriteString("  var h = host.toLowerCase().replace(/\\.+$/, \"\");\n")
	// Only proxy HTTPS URLs (CONNECT tunnel); plain HTTP downloads must go DIRECT to avoid 405.
	b.WriteString("  if (url.substring(0, 8).toLowerCase() !== \"https://\") { return \"DIRECT\"; }\n")
	b.WriteString("  if (")
	first := true
	for _, suf := range s.getSuffixes() {
		if !first {
			b.WriteString(" || ")
		}
		first = false
		fmt.Fprintf(&b, "dnsDomainIs(h, %q) || h === %q", "."+suf, suf)
	}
	for _, suf := range s.bulkSuffixes {
		if !first {
			b.WriteString(" || ")
		}
		first = false
		fmt.Fprintf(&b, "dnsDomainIs(h, %q) || h === %q", "."+suf, suf)
	}
	b.WriteString(") {\n")
	fmt.Fprintf(&b, "    return %q;\n", "PROXY "+proxyHostPort+"; DIRECT")
	b.WriteString("  }\n")
	b.WriteString("  return \"DIRECT\";\n")
	b.WriteString("}\n")
	return b.String()
}

// Serve listens on Loopback TCP until ctx is cancelled, sending the bound address on ready.
func (s *Server) Serve(ctx context.Context, ready chan<- string) error {
	ln, err := net.Listen("tcp", s.cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("listen PAC proxy %s: %w", s.cfg.ListenAddr, err)
	}
	defer func() { _ = ln.Close() }()

	bound := ln.Addr().String()
	s.boundAddr.Store(bound)
	if ready != nil {
		ready <- bound
	}

	stopDone := make(chan struct{})
	defer close(stopDone)
	go func() {
		select {
		case <-ctx.Done():
			_ = ln.Close()
		case <-stopDone:
		}
	}()

	// Sample 1-second live throughput and accrue estimated savings only when saturated.
	go s.sampleLoop(ctx)

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("accept PAC proxy: %w", err)
		}
		select {
		case s.sem <- struct{}{}:
			go func(c net.Conn) {
				defer func() {
					<-s.sem
					_ = c.Close()
				}()
				s.handleConn(ctx, c)
			}(conn)
		default:
			s.rejected.Add(1)
			_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
			_, _ = io.WriteString(conn, "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n")
			_ = conn.Close()
		}
	}
}

func (s *Server) sampleLoop(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			s.liveMbpsBits.Store(math.Float64bits(0))
			return
		case <-ticker.C:
			bytesSec := s.windowBytes.Swap(0)
			rawSaved := s.windowRawSaved.Swap(0)
			wasThrottled := s.throttledSec.Swap(false)
			liveMbps := (float64(bytesSec) * 8.0) / 1_000_000.0
			s.liveMbpsBits.Store(math.Float64bits(liveMbps))
			capMbps := s.CapMbps()
			// Scale chunk-time raw saved bytes by fillRatio so sparse 64 KB bursts
			// never inflate and cap switches never retroactively re-price 4K bytes.
			if bytesSec > 0 && rawSaved > 0 && (wasThrottled || liveMbps >= capMbps*0.65) {
				capBytesPerSec := (capMbps * 1_000_000.0) / 8.0
				fillRatio := 1.0
				if capBytesPerSec > 0 {
					fillRatio = float64(bytesSec) / capBytesPerSec
					if fillRatio > 1.0 {
						fillRatio = 1.0
					}
				}
				avoided := float64(rawSaved) * fillRatio
				if math.IsNaN(avoided) || math.IsInf(avoided, 0) || avoided < 0 {
					avoided = 0
				} else if avoided > float64(math.MaxUint64) {
					avoided = float64(math.MaxUint64)
				}
				s.savedEst.Add(uint64(avoided))
			}
		}
	}
}

func hostMatchesTarget(hostHdr, target string) bool {
	if strings.EqualFold(hostHdr, target) {
		return true
	}
	th, _, tErr := net.SplitHostPort(target)
	if tErr != nil {
		return false
	}
	// Allow Host header that omits the explicit port already present on CONNECT target.
	if _, _, hErr := net.SplitHostPort(hostHdr); hErr != nil {
		return strings.EqualFold(strings.Trim(hostHdr, "[]"), th)
	}
	return false
}

func (s *Server) handleConn(ctx context.Context, client net.Conn) {
	_ = client.SetDeadline(time.Now().Add(15 * time.Second))
	br := bufio.NewReader(client)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	defer func() { _ = req.Body.Close() }()

	if req.Method == http.MethodGet && (req.URL.Path == "/proxy.pac" || req.URL.Path == "/pac") {
		proxyAddr, _ := s.boundAddr.Load().(string)
		if proxyAddr == "" {
			proxyAddr = s.cfg.ListenAddr
		}
		body := s.PACScript(proxyAddr)
		resp := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig\r\nCache-Control: no-store\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
		_, _ = io.WriteString(client, resp)
		return
	}

	if req.Method != http.MethodConnect {
		s.rejected.Add(1)
		_, _ = io.WriteString(client, "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return
	}

	target := req.URL.Host
	if target == "" {
		target = req.Host
	} else if req.Host != "" && !hostMatchesTarget(req.Host, target) {
		s.rejected.Add(1)
		_, _ = io.WriteString(client, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return
	}
	host, port, err := net.SplitHostPort(target)
	if err != nil || host == "" || port == "" {
		s.rejected.Add(1)
		_, _ = io.WriteString(client, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return
	}
	lane := s.classifyHost(host)
	if lane == laneNone {
		s.rejected.Add(1)
		_, _ = io.WriteString(client, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return
	}
	// Only tunnel standard web/video ports outside unit tests to block port abuse.
	if !s.cfg.allowTestNet && port != "443" && port != "80" {
		s.rejected.Add(1)
		_, _ = io.WriteString(client, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return
	}

	upstream, err := s.dialChecked(ctx, host, port)
	if err != nil {
		s.rejected.Add(1)
		_, _ = io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return
	}
	defer func() { _ = upstream.Close() }()

	stopCancel := context.AfterFunc(ctx, func() {
		_ = client.Close()
		_ = upstream.Close()
	})
	defer stopCancel()
	if _, err := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	// Clear setup deadline only after sending 200 Connection Established.
	_ = client.SetDeadline(time.Time{})
	_ = upstream.SetDeadline(time.Time{})

	s.active.Add(1)
	defer s.active.Add(-1)

	tunnelCtx, cancelTunnel := context.WithCancel(ctx)
	defer cancelTunnel()
	var dlMu sync.Mutex
	var upHalfClosed bool
	upDone := make(chan error, 1)
	downDone := make(chan error, 1)
	// Upstream requests (client -> CDN) flow unthrottled so ABR switches remain snappy.
	go func() {
		_, err := io.Copy(upstream, br)
		if err == nil {
			dlMu.Lock()
			upHalfClosed = true
			if tc, ok := upstream.(*net.TCPConn); ok {
				_ = tc.CloseWrite()
			}
			_ = upstream.SetReadDeadline(time.Now().Add(15 * time.Second))
			dlMu.Unlock()
		}
		upDone <- err
	}()
	// Downstream media or bulk downloads are paced on separate clocks so updates never starve video.
	go func() {
		s.copyPaced(tunnelCtx, client, upstream, lane == laneBulk, &dlMu, &upHalfClosed)
		downDone <- nil
	}()
	select {
	case <-downDone:
		cancelTunnel()
		_ = client.Close()
		_ = upstream.Close()
		<-upDone
	case upErr := <-upDone:
		if upErr != nil {
			cancelTunnel()
			_ = client.Close()
			_ = upstream.Close()
		}
		<-downDone
		cancelTunnel()
		_ = client.Close()
		_ = upstream.Close()
	}
}

var copyBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, chunkBytes)
		return &b
	},
}

func (s *Server) copyPaced(ctx context.Context, dst io.Writer, src io.Reader, isBulk bool, dlMu *sync.Mutex, upHalfClosed *bool) {
	bp := copyBufPool.Get().(*[]byte)
	buf := *bp
	defer copyBufPool.Put(bp)

	var timer *time.Timer
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	srcConn, isConn := src.(net.Conn)
	for {
		if ctx.Err() != nil {
			return
		}
		if isConn {
			if dlMu != nil && upHalfClosed != nil {
				dlMu.Lock()
				if !*upHalfClosed {
					_ = srcConn.SetReadDeadline(time.Now().Add(180 * time.Second))
				}
				dlMu.Unlock()
			} else {
				_ = srcConn.SetReadDeadline(time.Now().Add(180 * time.Second))
			}
		}
		n, err := src.Read(buf)
		if n > 0 {
			wait, activeCapMbps := s.reserveWait(n, isBulk)
			if wait > 0 {
				if !isBulk {
					s.throttledSec.Store(true)
				}
				if timer == nil {
					timer = time.NewTimer(wait)
				} else {
					if !timer.Stop() {
						select {
						case <-timer.C:
						default:
						}
					}
					timer.Reset(wait)
				}
				select {
				case <-ctx.Done():
					return
				case <-timer.C:
				}
			}
			wn, wErr := dst.Write(buf[:n])
			if wn > 0 {
				if isBulk {
					// Track bulk paced bytes separately; never inflate them into fake video savings.
					s.bulkPacedBytes.Add(uint64(wn))
				} else {
					s.pacedBytes.Add(uint64(wn))
					s.recordVideoWindowChunk(wn, activeCapMbps)
				}
			}
			if wErr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

func (s *Server) recordVideoWindowChunk(wn int, activeCapMbps float64) {
	s.windowBytes.Add(uint64(wn))
	if activeCapMbps > 0 && s.cfg.BaselineMbps > activeCapMbps {
		chunkRaw := float64(wn) * ((s.cfg.BaselineMbps / activeCapMbps) - 1.0)
		if !math.IsNaN(chunkRaw) && !math.IsInf(chunkRaw, 0) && chunkRaw > 0 {
			if chunkRaw > float64(math.MaxUint64) {
				chunkRaw = float64(math.MaxUint64)
			}
			s.windowRawSaved.Add(uint64(chunkRaw))
		}
	}
}

func (s *Server) reserveWait(n int, isBulk bool) (time.Duration, float64) {
	var mbps float64
	var mu *sync.Mutex
	var next *time.Time
	if isBulk {
		mbps = s.BulkCapMbps()
		mu = &s.bulkPaceMu
		next = &s.bulkNextAvail
	} else {
		mbps = s.CapMbps()
		mu = &s.paceMu
		next = &s.nextAvail
	}
	bytesPerSec := (mbps * 1_000_000.0) / 8.0
	if bytesPerSec <= 0 {
		return 0, mbps
	}
	const maxDebt = 2 * time.Second
	durF := float64(time.Second) * float64(n) / bytesPerSec
	var dur time.Duration
	if durF >= float64(maxDebt) {
		dur = maxDebt
	} else {
		dur = time.Duration(durF)
	}
	now := time.Now()
	mu.Lock()
	if next.Before(now) {
		*next = now
	}
	wait := next.Sub(now)
	// Clamp runaway scheduling debt after bursts/cancellations so new tunnels never stall.
	if wait > maxDebt {
		*next = now.Add(maxDebt)
		wait = maxDebt
	}
	*next = next.Add(dur)
	mu.Unlock()
	return wait, mbps
}

type hostLane uint8

const (
	laneNone hostLane = iota
	laneVideo
	laneBulk
)

func (s *Server) classifyHost(host string) hostLane {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	for _, suf := range s.getSuffixes() {
		if h == suf || strings.HasSuffix(h, "."+suf) {
			return laneVideo
		}
	}
	for _, suf := range s.bulkSuffixes {
		if h == suf || strings.HasSuffix(h, "."+suf) {
			return laneBulk
		}
	}
	return laneNone
}

func (s *Server) isAllowedHost(host string) bool {
	return s.classifyHost(host) != laneNone
}

func (s *Server) dialChecked(ctx context.Context, host, port string) (net.Conn, error) {
	target := net.JoinHostPort(host, port)
	if s.cfg.allowTestNet {
		return s.dialer.DialContext(ctx, "tcp", target)
	}
	return accounting.DialPublicIPv4First(ctx, &s.dialer, "tcp", target)
}
