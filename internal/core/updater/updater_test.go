package updater

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestIsNewerVersion(t *testing.T) {
	tests := []struct {
		cur, next string
		want      bool
	}{
		{"0.5.0-dev", "0.5.0", true},
		{"0.5.0", "0.5.1", true},
		{"0.5.0", "1.0.0", true},
		{"0.5.1", "0.5.0", false},
		{"0.5.0", "0.5.0", false},
		{"0.14.0+win-amd64", "0.14.0", false},
		{"0.14.0-rc1+win", "0.14.0", true},
	}
	for _, tc := range tests {
		got, err := IsNewerVersion(tc.cur, tc.next)
		if err != nil || got != tc.want {
			t.Fatalf("IsNewerVersion(%q, %q) = (%v, %v), want %v", tc.cur, tc.next, got, err, tc.want)
		}
	}
}

func TestCheckAndVerifySHA256(t *testing.T) {
	payload := []byte("FiberSaver binary bytes")
	sum := sha256.Sum256(payload)
	hexSum := hex.EncodeToString(sum[:])

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(Manifest{
			Version:     "0.6.0",
			AssetName:   "FiberSaver-0.6.0-win-x64-installer.exe",
			DownloadURL: "https://github.com/example/fibersaver/releases/latest/download/FiberSaver.exe",
			SHA256:      hexSum,
		})
	}))
	defer srv.Close()

	ch := NewChecker(5 * time.Second)
	ch.allowTestNet = true
	res, err := ch.Check(context.Background(), srv.URL, "0.5.0-dev")
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if !res.UpdateAvailable || res.Latest != "0.6.0" {
		t.Fatalf("unexpected check result: %+v", res)
	}
	if err := VerifySHA256(bytes.NewReader(payload), hexSum); err != nil {
		t.Fatalf("VerifySHA256 should succeed: %v", err)
	}
	if err := VerifySHA256(bytes.NewReader([]byte("tampered")), hexSum); err == nil {
		t.Fatal("VerifySHA256 must fail closed on mismatch")
	}
}

func TestCheckRejectsBadHashAndUnsafeDownloadURL(t *testing.T) {
	validHex := hex.EncodeToString(make([]byte, 32))
	cases := []struct {
		name string
		m    Manifest
	}{
		{
			name: "non-hex sha256",
			m: Manifest{
				Version:     "0.6.0",
				AssetName:   "a.exe",
				DownloadURL: "https://github.com/example/fibersaver/releases/latest/download/a.exe",
				SHA256:      "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
			},
		},
		{
			name: "http download url",
			m: Manifest{
				Version:     "0.6.0",
				AssetName:   "a.exe",
				DownloadURL: "http://example.com/a.exe",
				SHA256:      validHex,
			},
		},
		{
			name: "private download url",
			m: Manifest{
				Version:     "0.6.0",
				AssetName:   "a.exe",
				DownloadURL: "https://127.0.0.1/a.exe",
				SHA256:      validHex,
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_ = json.NewEncoder(w).Encode(tc.m)
			}))
			defer srv.Close()

			ch := NewChecker(5 * time.Second)
			ch.allowTestNet = true
			// Force strict URL check on DownloadURL by testing non-allowTestNet?
			// Note: allowTestNet skips scheme/IP check only on httptest server; test strict validator directly too.
			if tc.name == "non-hex sha256" {
				if _, err := ch.Check(context.Background(), srv.URL, "0.5.0-dev"); err == nil {
					t.Fatal("expected error for non-hex sha256")
				}
				return
			}
			strict := NewChecker(5 * time.Second)
			u, err := strict.validateRawURL(tc.m.DownloadURL)
			_ = u
			if err == nil {
				t.Fatalf("expected strict validator to reject %s", tc.m.DownloadURL)
			}
		})
	}
}
