package debuglog

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoggerDisabledWritesNothing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "logs", DefaultFileName)
	l := New(path, false)
	l.Log("info", "engine", "snapshot_done", map[string]any{"used_bytes": 123})
	if err := l.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("disabled logger must not create file, err=%v", err)
	}
}

func TestLoggerRedactsRotateTailSummaryAndClear(t *testing.T) {
	path := filepath.Join(t.TempDir(), "logs", DefaultFileName)
	l := New(path, true)
	l.maxSize = 380

	l.Log("info", "ipc", "ipc_cmd", map[string]any{
		"cmd":            "set_profile",
		"lan_sync_token": "super-secret-value",
		"api_key":        "abc",
	})
	l.Log("error", "dns", "dns_fail", map[string]any{"error": "bind failed"})
	l.Log("info", "engine", "snapshot_done", map[string]any{"used_bytes": 5000, "pid_hits": 4})
	if err := l.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile active: %v", err)
	}
	if strings.Contains(string(raw), "super-secret-value") {
		t.Fatal("secret token leaked into active log")
	}
	if bak, bErr := os.ReadFile(path + ".1"); bErr == nil {
		if strings.Contains(string(bak), "super-secret-value") {
			t.Fatal("secret token leaked into rotated log")
		}
		if !strings.Contains(string(bak), "[REDACTED]") {
			t.Fatal("expected [REDACTED] placeholder in rotated log")
		}
	}

	sum, err := Summarize(path)
	if err != nil {
		t.Fatalf("Summarize: %v", err)
	}
	if sum.TotalEvents < 1 {
		t.Fatalf("expected >=1 event in active log, got %+v", sum)
	}
	tail, err := ReadTail(path, 5, "engine", "")
	if err != nil {
		t.Fatalf("ReadTail: %v", err)
	}
	if len(tail) != 1 || tail[0].Event != "snapshot_done" {
		t.Fatalf("unexpected filtered tail: %+v", tail)
	}
	if err := Clear(path); err != nil {
		t.Fatalf("Clear: %v", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("active log should be removed by Clear")
	}
}

func TestRedactScrubsNestedMultiAndURLUserinfo(t *testing.T) {
	in := map[string]any{
		"nested": map[string]any{
			"url":      "https://alice:secretpass@example.com/path",
			"multi":    "Bearer aaa111 and bearer bbb222 and gho_xyz999",
			"my-jwt":   "raw-jwt-value",
		},
	}
	out := redactValue(in).(map[string]any)["nested"].(map[string]any)
	for _, leak := range []string{"secretpass", "aaa111", "bbb222", "gho_xyz999", "raw-jwt-value"} {
		for k, v := range out {
			if strings.Contains(v.(string), leak) {
				t.Fatalf("field %s leaked %q: %v", k, leak, v)
			}
		}
	}

	// Expanding Unicode runes before ASCII secret prefixes must never panic or shift offsets.
	expanding := "İİİİİİ ghp_secret123456 Bearer  tok999 https://user:p@ssword@example.com/a?token=qtok777"
	scrubbed := scrubSecretValue(expanding)
	for _, leak := range []string{"ghp_secret123456", "tok999", "p@ssword", "ssword", "qtok777"} {
		if strings.Contains(scrubbed, leak) {
			t.Fatalf("scrubbed leaked %q: %q", leak, scrubbed)
		}
	}
	ms := redactValue(map[string]string{"Authorization": "Basic  abc", "note": "Bearer\ttabtok"}).(map[string]string)
	if ms["Authorization"] != "[REDACTED]" || strings.Contains(ms["note"], "tabtok") {
		t.Fatalf("map[string]string leak: %+v", ms)
	}
}
