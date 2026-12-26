package dnsproxy

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/egyptdevTM/FiberSaver/internal/core/accounting"
)

const (
	dohContentType = "application/dns-message"
	maxDoHResponse = 65535
)

var bootstrapDNSAddrs = []string{"8.8.8.8:53", "1.1.1.1:53", "9.9.9.9:53"}

func isDoHUpstream(raw string) bool {
	s := strings.ToLower(strings.TrimSpace(raw))
	return strings.HasPrefix(s, "https://") || strings.HasPrefix(s, "http://")
}

func isAllDoH(upstreams []string) bool {
	if len(upstreams) == 0 {
		return false
	}
	for _, u := range upstreams {
		if !isDoHUpstream(u) {
			return false
		}
	}
	return true
}

func (p *Proxy) newDoHClient() *http.Client {
	dialer := &net.Dialer{Timeout: p.cfg.Timeout}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if p.cfg.allowTestDoH {
				return dialer.DialContext(ctx, network, addr)
			}
			return dialDoHPublic(ctx, dialer, network, addr)
		},
		TLSHandshakeTimeout:   p.cfg.Timeout,
		ResponseHeaderTimeout: p.cfg.Timeout,
		ExpectContinueTimeout: time.Second,
		MaxIdleConnsPerHost:   4,
		IdleConnTimeout:       45 * time.Second,
	}
	return &http.Client{
		Timeout:   p.cfg.Timeout,
		Transport: transport,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return fmt.Errorf("DoH redirects are not allowed")
		},
	}
}

// dialDoHPublic avoids self-recursive lookups against 127.0.0.1:53 by dialing
// IP literals directly and resolving hostname DoH endpoints strictly via
// direct IP-literal bootstrap resolvers while preserving WAN-only SSRF guards.
func dialDoHPublic(ctx context.Context, dialer *net.Dialer, network, addr string) (net.Conn, error) {
	if dialer == nil {
		dialer = &net.Dialer{Timeout: 2 * time.Second}
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	cleanHost := strings.TrimSuffix(strings.TrimSpace(host), ".")
	if ip, pErr := netip.ParseAddr(cleanHost); pErr == nil {
		u := ip.Unmap()
		if !accounting.IsPublicSSRFTarget(u) {
			return nil, fmt.Errorf("blocked non-public DoH target %s", u)
		}
		return dialer.DialContext(ctx, network, net.JoinHostPort(u.String(), port))
	}

	var ips []netip.Addr
	var lastLookupErr error
	for _, ns := range bootstrapDNSAddrs {
		if ctx.Err() != nil {
			lastLookupErr = ctx.Err()
			break
		}
		nsTimeout := 750 * time.Millisecond
		if dl, ok := ctx.Deadline(); ok {
			if rem := time.Until(dl) / 2; rem < nsTimeout {
				if rem <= 50*time.Millisecond {
					break
				}
				nsTimeout = rem
			}
		}
		r := &net.Resolver{
			PreferGo: true,
			Dial: func(rCtx context.Context, _, _ string) (net.Conn, error) {
				d := net.Dialer{Timeout: nsTimeout}
				return d.DialContext(rCtx, "udp", ns)
			},
		}
		lCtx, cancel := context.WithTimeout(ctx, nsTimeout)
		got, lErr := r.LookupNetIP(lCtx, "ip", cleanHost)
		cancel()
		if lErr == nil && len(got) > 0 {
			ips = got
			break
		}
		lastLookupErr = lErr
	}
	if len(ips) == 0 {
		if lastLookupErr == nil {
			lastLookupErr = fmt.Errorf("no IP addresses resolved for DoH host %s", cleanHost)
		}
		return nil, lastLookupErr
	}
	for _, ip := range ips {
		if !accounting.IsPublicSSRFTarget(ip) {
			return nil, fmt.Errorf("blocked non-public DoH target %s (%s)", cleanHost, ip)
		}
	}
	var lastErr error
	hasV6 := false
	for _, ip := range ips {
		if ip.Unmap().Is6() {
			hasV6 = true
			break
		}
	}
	for _, wantV4 := range []bool{true, false} {
		var v4Deadline time.Time
		if wantV4 && hasV6 {
			if dl, ok := ctx.Deadline(); ok {
				if rem := time.Until(dl); rem > 400*time.Millisecond {
					v4Deadline = time.Now().Add(rem / 2)
				}
			}
		}
		for _, ip := range ips {
			u := ip.Unmap()
			if u.Is4() != wantV4 {
				continue
			}
			attemptCtx := ctx
			var cancel context.CancelFunc
			if !v4Deadline.IsZero() {
				attemptCtx, cancel = context.WithDeadline(ctx, v4Deadline)
			}
			conn, dErr := dialer.DialContext(attemptCtx, network, net.JoinHostPort(u.String(), port))
			if cancel != nil {
				cancel()
			}
			if dErr == nil {
				return conn, nil
			}
			lastErr = dErr
		}
	}
	return nil, lastErr
}

func (p *Proxy) exchangeDoH(ctx context.Context, upstreamURL string, req []byte) ([]byte, error) {
	u, err := url.Parse(strings.TrimSpace(upstreamURL))
	if err != nil {
		return nil, fmt.Errorf("invalid DoH URL: %w", err)
	}
	if err := accounting.ValidatePublicHTTPSURL(u, p.cfg.allowTestDoH); err != nil {
		return nil, fmt.Errorf("blocked DoH upstream: %w", err)
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(req))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", dohContentType)
	httpReq.Header.Set("Accept", dohContentType)

	resp, err := p.dohClient.Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DoH HTTP %d from %s", resp.StatusCode, u.Host)
	}
	if ct := strings.ToLower(resp.Header.Get("Content-Type")); ct != "" && !strings.Contains(ct, dohContentType) {
		return nil, fmt.Errorf("unexpected DoH content-type %q from %s", ct, u.Host)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxDoHResponse+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxDoHResponse {
		return nil, fmt.Errorf("DoH response exceeds %d bytes", maxDoHResponse)
	}
	if len(body) < dnsHeaderLen || len(req) < 2 || body[0] != req[0] || body[1] != req[1] || (body[2]&0x80) == 0 {
		return nil, fmt.Errorf("invalid or mismatched DoH DNS response from %s", u.Host)
	}
	return body, nil
}
