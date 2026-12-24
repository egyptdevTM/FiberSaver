package accounting

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
)

// ValidatePublicHTTPSURL enforces HTTPS-only, no credentials, and non-local/public
// target checks (shared by listfetch and updater to prevent SSRF drift).
func ValidatePublicHTTPSURL(u *url.URL, allowTestNet bool) error {
	if u == nil || u.Host == "" {
		return fmt.Errorf("URL must include a host")
	}
	if !allowTestNet && u.Scheme != "https" {
		return fmt.Errorf("only https:// URLs are allowed (got %q)", u.Scheme)
	}
	if allowTestNet && u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("unsupported URL scheme %q", u.Scheme)
	}
	if u.User != nil {
		return fmt.Errorf("URL credentials are not allowed")
	}
	if !allowTestNet {
		host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(u.Hostname())), ".")
		if ip, err := netip.ParseAddr(host); err == nil && !IsPublicSSRFTarget(ip) {
			return fmt.Errorf("blocked non-public IP %s", ip)
		}
		if host == "localhost" || strings.HasSuffix(host, ".localhost") ||
			host == "local" || strings.HasSuffix(host, ".local") ||
			host == "home.arpa" || strings.HasSuffix(host, ".home.arpa") {
			return fmt.Errorf("blocked local host %q", host)
		}
	}
	return nil
}

// DialPublicIPv4First resolves addr, rejects the entire target if any resolved IP
// is non-WAN (SSRF protection), and dials validated IPs preferring IPv4 first
// so dual-stack hosts succeed on IPv4-only tethers and ISPs.
func DialPublicIPv4First(ctx context.Context, dialer *net.Dialer, network, addr string) (net.Conn, error) {
	if dialer == nil {
		dialer = &net.Dialer{}
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	return dialValidatedIPs(ctx, dialer, network, host, port, ips)
}

func dialValidatedIPs(ctx context.Context, dialer *net.Dialer, network, host, port string, ips []netip.Addr) (net.Conn, error) {
	if len(ips) == 0 {
		return nil, fmt.Errorf("no IP addresses resolved for %s", host)
	}
	for _, ip := range ips {
		if !IsPublicSSRFTarget(ip) {
			return nil, fmt.Errorf("blocked non-public target %s (%s)", host, ip)
		}
	}
	var lastErr error
	for _, wantV4 := range []bool{true, false} {
		for _, ip := range ips {
			u := ip.Unmap()
			if u.Is4() != wantV4 {
				continue
			}
			conn, dErr := dialer.DialContext(ctx, network, net.JoinHostPort(u.String(), port))
			if dErr == nil {
				return conn, nil
			}
			lastErr = dErr
		}
	}
	return nil, lastErr
}
