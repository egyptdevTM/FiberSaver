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
	DefaultListenAddr = "127.0.0.1:18881"
	DefaultCapMbps    = 3.5 // 720p ABR preset
	CapMbps240p       = 0.5 // 240p / Audio-First preset
	CapMbps360p       = 1.0
	CapMbps480p       = 2.0
	CapMbps720p       = 3.5
	CapMbps1080p      = 5.5
	chunkBytes        = 8 * 1024
	maxConcurrentConn = 64
)

// DefaultVideoCDNSuffixes lists verified video CDN host suffixes paced by Tier 1.5.
// Everything outside this allowlist returns DIRECT in /proxy.pac and is rejected on CONNECT.
var DefaultVideoCDNSuffixes = []string{
	"googlevideo.com",
	"nflxvideo.net",
	"ttvnw.net",
	"jtvnw.net",
	"aiv-cdn.net",
	"aiv-delivery.net",
	"dssott.com",
	"tiktokcdn.com",
	"tiktokv.com",
	"byteoversea.com",
	"ibytedtos.com",
	"video.twimg.com",
	"v.redd.it",
	"dmcdn.net",
	"vimeocdn.com",
	"live-video.net",
}

// SocialVideoSuffixes are opt-in because these CDNs also serve images and attachments.
var SocialVideoSuffixes = []string{
	"fbcdn.net",
	"cdninstagram.com",
	"cdn.discordapp.com",
	"media.discordapp.net",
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

// Config configures the driverless Tier 1.5 local PAC + HTTP CONNECT video pacer.
type Config struct {
	ListenAddr   string
	CapMbps      float64
	BaselineMbps float64 // Used only to compute transparent estimated savings while saturated.
	Suffixes     []string
	DialTimeout  time.Duration
	allowTestNet bool // Unit tests only.
}

// Stats reports real-time exact throughput and transparent estimated savings.
type Stats struct {
	PacedBytes       uint64
	SavedEstBytes    uint64
	ActiveTunnels    int64
	LiveMbps         float64
	CapMbps          float64
	RejectedRequests uint64
}

// Server serves /proxy.pac and paces HTTP CONNECT tunnels exclusively for video CDN
// hosts using lossless TCP receive-window backpressure (zero drivers, zero TLS MITM).
type Server struct {
	cfg      Config
	suffixes []string
	sem      chan struct{}
	dialer   net.Dialer

	capMbpsBits  atomic.Uint64 // float64 bits
	pacedBytes   atomic.Uint64
	savedEst     atomic.Uint64
	active       atomic.Int64
	rejected     atomic.Uint64
	throttledSec atomic.Bool
	windowBytes  atomic.Uint64
	liveMbpsBits atomic.Uint64 // float64 bits
	boundAddr    atomic.Value  // string

	// Shared pacing clock across concurrent video tunnels so total stream rate stays capped.
	paceMu    sync.Mutex
	nextAvail time.Time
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
		if s != "" {
			norm = append(norm, s)
		}
	}
	if len(norm) == 0 {
		return nil, fmt.Errorf("at least one video CDN suffix is required")
	}

	cfg.ListenAddr = addr
	cfg.CapMbps = capMbps
	cfg.BaselineMbps = baseMbps
	cfg.DialTimeout = timeout

	s := &Server{
		cfg:      cfg,
		suffixes: norm,
		sem:      make(chan struct{}, maxConcurrentConn),
		dialer:   net.Dialer{Timeout: timeout},
	}
	s.capMbpsBits.Store(math.Float64bits(capMbps))
	return s, nil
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
		SavedEstBytes:    s.savedEst.Load(),
		ActiveTunnels:    s.active.Load(),
		LiveMbps:         math.Float64frombits(s.liveMbpsBits.Load()),
		CapMbps:          s.CapMbps(),
		RejectedRequests: s.rejected.Load(),
	}
}

// PACScript generates the fail-open FindProxyForURL script bound to proxyHostPort.
func (s *Server) PACScript(proxyHostPort string) string {
	var b strings.Builder
	b.WriteString("function FindProxyForURL(url, host) {\n")
	b.WriteString("  var h = host.toLowerCase().replace(/\\.+$/, \"\");\n")
	b.WriteString("  if (")
	for i, suf := range s.suffixes {
		if i > 0 {
			b.WriteString(" || ")
		}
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
			wasThrottled := s.throttledSec.Swap(false)
			liveMbps := (float64(bytesSec) * 8.0) / 1_000_000.0
			s.liveMbpsBits.Store(math.Float64bits(liveMbps))
			capMbps := s.CapMbps()
			// Scale conservative estimated video savings proportionally to actual bytes
			// delivered so sparse 64 KB bursts never inflate into a full second of saved HD.
			if bytesSec > 0 && (wasThrottled || liveMbps >= capMbps*0.65) && s.cfg.BaselineMbps > capMbps {
				capBytesPerSec := (capMbps * 1_000_000.0) / 8.0
				fillRatio := float64(bytesSec) / capBytesPerSec
				if fillRatio > 1.0 {
					fillRatio = 1.0
				}
				avoidedBytes := uint64(float64(bytesSec) * ((s.cfg.BaselineMbps / capMbps) - 1.0) * fillRatio)
				s.savedEst.Add(avoidedBytes)
			}
		}
	}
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

	host, port, err := net.SplitHostPort(req.Host)
	if err != nil || host == "" || port == "" {
		s.rejected.Add(1)
		_, _ = io.WriteString(client, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return
	}
	if !s.isAllowedHost(host) {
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

	// Clear setup deadline for long-running video streams.
	_ = client.SetDeadline(time.Time{})
	_ = upstream.SetDeadline(time.Time{})
	if _, err := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}

	s.active.Add(1)
	defer s.active.Add(-1)

	errCh := make(chan struct{}, 2)
	// Upstream requests (client -> CDN) flow unthrottled so ABR switches remain snappy.
	go func() {
		_, _ = io.Copy(upstream, br)
		errCh <- struct{}{}
	}()
	// Downstream media (CDN -> client) is paced to CapMbps with lossless backpressure.
	go func() {
		s.copyPaced(ctx, client, upstream)
		errCh <- struct{}{}
	}()
	<-errCh
}

var copyBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, chunkBytes)
		return &b
	},
}

func (s *Server) copyPaced(ctx context.Context, dst io.Writer, src io.Reader) {
	bp := copyBufPool.Get().(*[]byte)
	buf := *bp
	defer copyBufPool.Put(bp)

	var timer *time.Timer
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	for {
		if ctx.Err() != nil {
			return
		}
		n, err := src.Read(buf)
		if n > 0 {
			wait := s.reserveWait(n)
			if wait > 0 {
				s.throttledSec.Store(true)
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
				s.pacedBytes.Add(uint64(wn))
				s.windowBytes.Add(uint64(wn))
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

func (s *Server) reserveWait(n int) time.Duration {
	bytesPerSec := (s.CapMbps() * 1_000_000.0) / 8.0
	if bytesPerSec <= 0 {
		return 0
	}
	dur := time.Duration(float64(time.Second) * float64(n) / bytesPerSec)
	now := time.Now()
	s.paceMu.Lock()
	if s.nextAvail.Before(now) {
		s.nextAvail = now
	}
	wait := s.nextAvail.Sub(now)
	// Clamp runaway scheduling debt after bursts/cancellations so new tunnels never stall.
	const maxDebt = 2 * time.Second
	if wait > maxDebt {
		s.nextAvail = now.Add(maxDebt)
		wait = maxDebt
	}
	s.nextAvail = s.nextAvail.Add(dur)
	s.paceMu.Unlock()
	return wait
}

func (s *Server) isAllowedHost(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	for _, suf := range s.suffixes {
		if h == suf || strings.HasSuffix(h, "."+suf) {
			return true
		}
	}
	return false
}

func (s *Server) dialChecked(ctx context.Context, host, port string) (net.Conn, error) {
	target := net.JoinHostPort(host, port)
	if s.cfg.allowTestNet {
		return s.dialer.DialContext(ctx, "tcp", target)
	}
	return accounting.DialPublicIPv4First(ctx, &s.dialer, "tcp", target)
}
