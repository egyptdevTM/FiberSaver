package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRecoverDryRunPreviewsAllBackups(t *testing.T) {
	dataDir := t.TempDir()
	bakDir := filepath.Join(dataDir, "backups")
	if err := os.MkdirAll(bakDir, 0o700); err != nil {
		t.Fatalf("mkdir backups: %v", err)
	}
	names := []string{
		"browser-proxy-backup.json",
		"wininet-proxy-backup.json",
		"mtu-backup.json",
		"browser-doh-backup.json",
		"firefox-policies-backup.json",
	}
	for _, name := range names {
		if err := os.WriteFile(filepath.Join(bakDir, name), []byte("{}"), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}

	origStdout := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	os.Stdout = w
	code := runRecover(dataDir, true, true)
	_ = w.Close()
	os.Stdout = origStdout

	var buf bytes.Buffer
	_, _ = io.Copy(&buf, r)
	_ = r.Close()
	out := buf.String()

	if code != 0 {
		t.Fatalf("runRecover dry-run exit=%d, want 0 (out=%q)", code, out)
	}
	for _, want := range []string{
		"browser-proxy-backup.json",
		"wininet-proxy-backup.json",
		"mtu-backup.json",
		"browser-doh-backup.json",
		"firefox-policies-backup.json",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("dry-run output missing preview for %s:\n%s", want, out)
		}
	}
}
