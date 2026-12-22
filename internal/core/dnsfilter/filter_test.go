package dnsfilter

import (
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestFilterAdblockSuffixTree(t *testing.T) {
	rules := `
! HaGeZi sample rules
[Adblock Plus 2.0]
||doubleclick.net^
||telemetry.example.com^$third-party
||*.wildcard.example.com^
@@||safe.telemetry.example.com^
ads.plain.test
0.0.0.0 malware.hosts.test
127.0.0.1 localhost
`
	f := New(true)
	blocked, allow, err := f.LoadAdblock(strings.NewReader(rules))
	if err != nil {
		t.Fatalf("LoadAdblock: %v", err)
	}
	if blocked != 4 || allow != 1 {
		t.Fatalf("got blocked=%d allow=%d, want 4, 1", blocked, allow)
	}

	tests := []struct {
		domain string
		want   ForwardAction
	}{
		{"doubleclick.net", ActionBlockList},
		{"stats.g.doubleclick.net.", ActionBlockList},
		{"a.b.telemetry.example.com", ActionBlockList},
		{"safe.telemetry.example.com", ActionForward},
		{"ads.plain.test", ActionBlockList},
		{"malware.hosts.test", ActionBlockList},
		{"localhost", ActionForward},
		{"printer.local", ActionBypassLAN},
		{"router.home.arpa", ActionBypassLAN},
		{FirefoxCanaryDomain, ActionBlockCanary},
		{"youtube.com", ActionForward},
	}

	for _, tc := range tests {
		if got := f.Check(tc.domain); got != tc.want {
			t.Fatalf("Check(%q) = %s, want %s", tc.domain, got, tc.want)
		}
	}
}

func TestDomainCacheTTLAndPrune(t *testing.T) {
	c := NewDomainCache()
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	ip := netip.MustParseAddr("::ffff:142.250.180.14")

	c.Put(ip, "rr1.googlevideo.com.", 60*time.Second, now)

	got, ok := c.Lookup(netip.MustParseAddr("142.250.180.14"), now.Add(30*time.Second))
	if !ok || got != "rr1.googlevideo.com" {
		t.Fatalf("expected cache hit, got (%q, %v)", got, ok)
	}

	if _, ok := c.Lookup(ip, now.Add(60*time.Second)); ok {
		t.Fatal("expected cache miss after TTL expiry")
	}
	if removed := c.PruneExpired(now.Add(61 * time.Second)); removed != 1 {
		t.Fatalf("expected 1 pruned entry, got %d", removed)
	}
}
