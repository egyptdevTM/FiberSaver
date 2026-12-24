package policy

import (
	"path/filepath"
	"testing"
	"time"
)

func TestValidateValueRejectsDeprecatedDODownloadMode(t *testing.T) {
	if err := ValidateValue("do_download_mode", 100); err == nil {
		t.Fatal("DODownloadMode=100 must be rejected")
	}
	if err := ValidateValue("do_download_mode", 2); err == nil {
		t.Fatal("DODownloadMode=2 must be rejected")
	}
	if err := ValidateValue("do_download_mode", 0); err != nil {
		t.Fatalf("DODownloadMode=0 should be allowed: %v", err)
	}
	if err := ValidateValue("do_download_mode", 1); err != nil {
		t.Fatalf("DODownloadMode=1 should be allowed: %v", err)
	}
	if err := ValidateValue("nonexistent", 1); err == nil {
		t.Fatal("unknown policy ID must be rejected")
	}
	if err := ValidateValue("chrome_quic_allowed", 0); err != nil {
		t.Fatalf("chrome_quic_allowed=0 should be allowed: %v", err)
	}
	if err := ValidateValue("edge_quic_allowed", 2); err == nil {
		t.Fatal("edge_quic_allowed=2 must be rejected")
	}
}

func TestCatalogContainsCoreDefaults(t *testing.T) {
	required := []string{
		"do_download_mode",
		"store_auto_download",
		"onedrive_metered_pause",
		"chrome_network_prediction",
		"edge_network_prediction",
		"windows_telemetry",
		"do_max_bg_kbps",
		"do_max_fg_kbps",
		"chrome_quic_allowed",
		"edge_quic_allowed",
		"brave_network_prediction",
		"brave_quic_allowed",
		"firefox_doh_disabled",
		"win_search_web_off",
		"win_consumer_features_off",
		"edge_sidebar_off",
		"edge_ntp_content_off",
		"edge_shopping_off",
		"win_cloud_content_off",
		"win_soft_landing_off",
		"win_widgets_off",
		"win_search_highlights_off",
	}
	for _, id := range required {
		if _, ok := Find(id); !ok {
			t.Fatalf("catalog missing policy %q", id)
		}
	}
	if err := ValidateValue("win_search_web_off", 2); err == nil {
		t.Fatal("win_search_web_off=2 must be rejected")
	}
	if err := ValidateValue("edge_sidebar_off", 0); err != nil {
		t.Fatalf("edge_sidebar_off=0 should be allowed: %v", err)
	}
	if err := ValidateValue("win_widgets_off", 2); err == nil {
		t.Fatal("win_widgets_off=2 must be rejected")
	}
	if err := ValidateValue("win_search_highlights_off", 0); err != nil {
		t.Fatalf("win_search_highlights_off=0 should be allowed: %v", err)
	}
}

func TestBackupRoundTripAndValidation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "policy-backup.json")

	orig := Backup{
		Version:   BackupSchemaVersion,
		CreatedAt: time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC),
		Entries: []BackupEntry{
			{
				PolicyID:      "do_download_mode",
				Hive:          "HKLM",
				Key:           `SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization`,
				ValueName:     "DODownloadMode",
				Existed:       true,
				PreviousValue: 1,
			},
			{
				PolicyID:  "store_auto_download",
				Hive:      "HKLM",
				Key:       `SOFTWARE\Policies\Microsoft\WindowsStore`,
				ValueName: "AutoDownload",
				Existed:   false,
			},
		},
	}

	if err := SaveBackup(path, orig); err != nil {
		t.Fatalf("SaveBackup: %v", err)
	}
	loaded, err := LoadBackup(path)
	if err != nil {
		t.Fatalf("LoadBackup: %v", err)
	}
	if len(loaded.Entries) != 2 {
		t.Fatalf("expected 2 entries, got %d", len(loaded.Entries))
	}
	if !loaded.Entries[0].Existed || loaded.Entries[0].PreviousValue != 1 {
		t.Fatalf("entry 0 mismatch: %+v", loaded.Entries[0])
	}
	if loaded.Entries[1].Existed {
		t.Fatalf("entry 1 should record Existed=false: %+v", loaded.Entries[1])
	}

	// Reject empty entry slice.
	if err := SaveBackup(filepath.Join(dir, "empty.json"), Backup{Version: BackupSchemaVersion}); err == nil {
		t.Fatal("expected error for empty backup")
	}

	// Reject duplicate registry target entries.
	dup := orig
	dup.Entries = append(dup.Entries, orig.Entries[0])
	if err := SaveBackup(filepath.Join(dir, "dup.json"), dup); err == nil {
		t.Fatal("expected error for duplicate backup target")
	}
}
