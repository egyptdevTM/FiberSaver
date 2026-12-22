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

	"github.com/kokonata7000/FiberSaver/internal/core/accounting"
)

const (
	dohContentType = "application/dns-message"
	maxDoHResponse = 65535
)

func isDoHUpstream(raw string) bool {
	s := strings.ToLower(strings.TrimSpace(raw))
	return strings.HasPrefix(s, "https://") || strings.HasPrefix(s, "http://")
}

func (p *Proxy) newDoHClient() *http.Client {
	dialer := &net.Dialer{Timeout: p.cfg.Timeout}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if p.cfg.allowTestDoH {
				return dialer.DialContext(ctx, network, addr)
			}
			return accounting.DialPublicIPv4First(ctx, dialer, network, addr)
		},
		TLSHandshakeTimeout: p.cfg.Timeout,
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     60 * time.Second,
	}
	return &http.Client{
		Timeout:   p.cfg.Timeout,
		Transport: transport,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return fmt.Errorf("DoH redirects are not allowed")
		},
	}
}

func (p *Proxy) exchangeDoH(ctx context.Context, upstreamURL string, req []byte) ([]byte, error) {
	u, err := url.Parse(strings.TrimSpace(upstreamURL))
	if err != nil {
		return nil, fmt.Errorf("invalid DoH URL: %w", err)
	}
	if !p.cfg.allowTestDoH && u.Scheme != "https" {
		return nil, fmt.Errorf("DoH upstream must use https://")
	}
	if u.User != nil {
		return nil, fmt.Errorf("DoH URL credentials are not allowed")
	}
	if !p.cfg.allowTestDoH {
		if ip, pErr := netip.ParseAddr(u.Hostname()); pErr == nil && !accounting.IsWANAddress(ip) {
			return nil, fmt.Errorf("blocked non-WAN DoH IP %s", ip)
		}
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
