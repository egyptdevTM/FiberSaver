package accounting

import (
	"context"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"testing"
)

func TestValidatePublicHTTPSURL(t *testing.T) {
	bad := []string{
		"http://example.com/a",
		"https://user:pass@example.com/a",
		"https://127.0.0.1/a",
		"https://192.168.1.5/a",
		"https://100.64.0.1/a",
		"https://0.1.2.3/a",
		"https://240.0.0.1/a",
		"https://localhost/a",
		"https://router.local/a",
	}
	for _, raw := range bad {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatalf("parse %q: %v", raw, err)
		}
		if err := ValidatePublicHTTPSURL(u, false); err == nil {
			t.Fatalf("expected %q to be rejected", raw)
		}
	}
	okURL, _ := url.Parse("https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.txt")
	if err := ValidatePublicHTTPSURL(okURL, false); err != nil {
		t.Fatalf("expected valid https URL allowed, got %v", err)
	}
}

func TestDialValidatedIPsBlocksPrivateAndEmpty(t *testing.T) {
	d := &net.Dialer{}
	if _, err := dialValidatedIPs(context.Background(), d, "tcp", "empty.test", "443", nil); err == nil {
		t.Fatal("expected error for empty IP list")
	}
	mixed := []netip.Addr{
		netip.MustParseAddr("142.250.180.14"),
		netip.MustParseAddr("192.168.1.1"),
	}
	if _, err := dialValidatedIPs(context.Background(), d, "tcp", "rebind.test", "443", mixed); err == nil || !strings.Contains(err.Error(), "blocked non-public") {
		t.Fatalf("expected SSRF block on mixed public/private IPs, got %v", err)
	}
	cgnat := []netip.Addr{netip.MustParseAddr("100.64.12.34")}
	if _, err := dialValidatedIPs(context.Background(), d, "tcp", "cgnat.test", "443", cgnat); err == nil || !strings.Contains(err.Error(), "blocked non-public") {
		t.Fatalf("expected CGNAT SSRF target to be blocked, got %v", err)
	}
	mappedPriv := []netip.Addr{netip.MustParseAddr("::ffff:127.0.0.1")}
	if _, err := dialValidatedIPs(context.Background(), d, "tcp", "mapped.test", "443", mappedPriv); err == nil {
		t.Fatal("expected IPv4-mapped loopback to be blocked")
	}
}
