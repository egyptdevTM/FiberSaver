package listfetch

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestFetcherETagCaching(t *testing.T) {
	const etag = `"v1-abc"`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", etag)
		_, _ = w.Write([]byte("||ads.example.com^\n"))
	}))
	defer srv.Close()

	f := New(5 * time.Second)
	f.allowTestNet = true
	dest := filepath.Join(t.TempDir(), "pro.txt")

	res1, err := f.Fetch(context.Background(), srv.URL, dest)
	if err != nil {
		t.Fatalf("first Fetch: %v", err)
	}
	if res1.NotModified || res1.ETag != etag {
		t.Fatalf("unexpected first result: %+v", res1)
	}
	data, err := os.ReadFile(dest)
	if err != nil || string(data) != "||ads.example.com^\n" {
		t.Fatalf("unexpected file contents: %q err=%v", string(data), err)
	}

	res2, err := f.Fetch(context.Background(), srv.URL, dest)
	if err != nil {
		t.Fatalf("second Fetch: %v", err)
	}
	if !res2.NotModified {
		t.Fatalf("expected HTTP 304 NotModified on second fetch, got %+v", res2)
	}
}

func TestFetcherBlocksSSRFAndInsecureHTTP(t *testing.T) {
	f := New(2 * time.Second)
	dest := filepath.Join(t.TempDir(), "x.txt")
	for _, bad := range []string{
		"http://example.com/list.txt",
		"https://127.0.0.1/list.txt",
		"https://192.168.1.1/list.txt",
		"https://localhost/list.txt",
		"https://router.local/list.txt",
		"https://user:pass@example.com/list.txt",
	} {
		if _, err := f.Fetch(context.Background(), bad, dest); err == nil {
			t.Fatalf("expected SSRF/scheme block for %q", bad)
		}
	}
}

func TestPresetURL(t *testing.T) {
	u, err := PresetURL("hagezi-pro")
	if err != nil || u != PresetHaGeZiMultiPro {
		t.Fatalf("unexpected preset result: %q %v", u, err)
	}
	if _, err := PresetURL("unknown"); err == nil {
		t.Fatal("expected error for unknown preset")
	}
}
