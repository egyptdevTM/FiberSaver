package dnsproxy

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/egyptdevTM/FiberSaver/internal/core/dnsfilter"
)

func TestProxyDoHUpstream(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != dohContentType {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		req, err := io.ReadAll(r.Body)
		if err != nil || len(req) < dnsHeaderLen {
			http.Error(w, "short body", http.StatusBadRequest)
			return
		}
		resp := make([]byte, len(req))
		copy(resp, req)
		resp[2] = 0x80 // QR=1
		resp[3] = 0x80 // NOERROR
		w.Header().Set("Content-Type", dohContentType)
		_, _ = w.Write(resp)
	}))
	defer srv.Close()

	p, err := New(Config{
		ListenAddr:   "127.0.0.1:0",
		Upstreams:    []string{srv.URL},
		Timeout:      2 * time.Second,
		allowTestDoH: true,
	}, dnsfilter.New(false), dnsfilter.NewDomainCache())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	q := buildQuery(0x55AA, "encrypted.example.com", qtypeA)
	resp := p.ProcessQuery(context.Background(), q)
	if len(resp) < dnsHeaderLen || resp[0] != 0x55 || resp[1] != 0xAA || (resp[2]&0x80) == 0 {
		t.Fatalf("unexpected DoH response: %x", resp)
	}

	// Strict mode must reject plaintext http:// DoH URLs.
	strict, err := New(Config{
		ListenAddr: "127.0.0.1:0",
		Upstreams:  []string{"http://1.1.1.1/dns-query"},
		Timeout:    time.Second,
	}, dnsfilter.New(false), dnsfilter.NewDomainCache())
	if err != nil {
		t.Fatalf("New strict: %v", err)
	}
	if _, err := strict.exchangeDoH(context.Background(), "http://1.1.1.1/dns-query", q); err == nil {
		t.Fatal("expected strict mode to reject http:// DoH upstream")
	}
}

func TestUpstreamCooldownSkipsFailingAndResets(t *testing.T) {
	p, err := New(Config{
		ListenAddr:   "127.0.0.1:0",
		Upstreams:    []string{"https://primary.invalid/dns-query", "https://backup.invalid/dns-query"},
		Timeout:      time.Second,
		allowTestDoH: true,
	}, dnsfilter.New(false), dnsfilter.NewDomainCache())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	now := time.Now().UTC()
	p.markUpstreamFailed("https://primary.invalid/dns-query", now)
	ord := p.orderUpstreams(p.cfg.Upstreams, now.Add(time.Second))
	if ord[0] != "https://backup.invalid/dns-query" {
		t.Fatalf("expected healthy backup first during cooldown, got %v", ord)
	}
	p.ResetConnections()
	ord2 := p.orderUpstreams(p.cfg.Upstreams, now.Add(time.Second))
	if ord2[0] != "https://primary.invalid/dns-query" {
		t.Fatalf("expected ResetConnections to clear cooldowns, got %v", ord2)
	}
}

func TestDialDoHPublicRejectsNonWANLiterals(t *testing.T) {
	for _, addr := range []string{"127.0.0.1:443", "192.168.1.1:443", "10.0.0.1:443", "100.64.0.1:443", "0.1.2.3:443", "240.0.0.1:443"} {
		if _, err := dialDoHPublic(context.Background(), nil, "tcp", addr); err == nil {
			t.Fatalf("expected dialDoHPublic to reject non-public target %s", addr)
		}
	}
}
