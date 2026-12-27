package winapi

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestFirefoxPoliciesApplyAndRevert(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "distribution", "policies.json")
	backup := filepath.Join(dir, "backups", "firefox-policies-backup.json")

	// Case 1: file did not exist before.
	applied, err := ApplyFirefoxPolicies(target, backup)
	if err != nil || !applied {
		t.Fatalf("ApplyFirefoxPolicies(new) = (%v, %v), want (true, nil)", applied, err)
	}
	raw, err := os.ReadFile(target)
	if err != nil {
		t.Fatalf("read policies.json: %v", err)
	}
	var doc map[string]map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal policies.json: %v", err)
	}
	if doc["policies"]["DisableTelemetry"] != true || doc["policies"]["NetworkPrediction"] != false {
		t.Fatalf("unexpected policies.json content: %s", string(raw))
	}
	reverted, err := revertFirefoxPoliciesAllowed(backup, []string{dir})
	if err != nil || !reverted {
		t.Fatalf("RevertFirefoxPolicies(new) = (%v, %v), want (true, nil)", reverted, err)
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Fatalf("expected policies.json to be deleted after revert, err=%v", err)
	}

	// Case 2: file existed before with unrelated custom policy key.
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		t.Fatal(err)
	}
	orig := `{"policies":{"Homepage":{"URL":"https://example.com"}}}`
	if err := os.WriteFile(target, []byte(orig), 0o644); err != nil {
		t.Fatal(err)
	}
	applied, err = ApplyFirefoxPolicies(target, backup)
	if err != nil || !applied {
		t.Fatalf("ApplyFirefoxPolicies(existing) = (%v, %v)", applied, err)
	}
	raw, _ = os.ReadFile(target)
	var merged map[string]map[string]any
	if err := json.Unmarshal(raw, &merged); err != nil {
		t.Fatal(err)
	}
	if merged["policies"]["Homepage"] == nil {
		t.Fatalf("expected existing Homepage policy preserved, got %s", string(raw))
	}
	if _, err := revertFirefoxPoliciesAllowed(backup, []string{dir}); err != nil {
		t.Fatalf("RevertFirefoxPolicies(existing): %v", err)
	}
	restored, _ := os.ReadFile(target)
	if string(restored) != orig {
		t.Fatalf("expected exact original file restored, got %q", string(restored))
	}
}

func TestRevertFirefoxPoliciesRejectsTamperedTargetPath(t *testing.T) {
	dir := t.TempDir()
	evil := filepath.Join(dir, "evil.txt")
	if err := os.WriteFile(evil, []byte("keep-me"), 0o600); err != nil {
		t.Fatal(err)
	}
	backup := filepath.Join(dir, "firefox-policies-backup.json")
	raw, _ := json.Marshal(FirefoxPolicyBackup{
		Version:    1,
		TargetPath: evil,
		Existed:    false,
	})
	if err := os.WriteFile(backup, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := RevertFirefoxPolicies(backup); err == nil {
		t.Fatal("expected RevertFirefoxPolicies to reject arbitrary target_path outside Firefox dir")
	}
	if _, err := os.Stat(evil); err != nil {
		t.Fatalf("evil.txt must never be deleted: %v", err)
	}
}
