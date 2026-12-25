package policy

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	BackupSchemaVersion       = 1
	DeprecatedDODownloadMode  = uint32(100)
	DODownloadModeHTTPOnly    = uint32(0)
	DODownloadModeLANPeering  = uint32(1)
)

// Spec defines a single reversible Windows registry policy backed up before edits.
type Spec struct {
	ID          string `json:"id"`
	Label       string `json:"label"`
	Hive        string `json:"hive"`
	Key         string `json:"key"`
	ValueName   string `json:"value_name"`
	SaveValue   uint32 `json:"save_value"`
	Optional    bool   `json:"optional"`
	Caveat      string `json:"caveat"`
}

// Catalog returns the Tier 1 reversible Windows 11 background suppression policies.
// Ethernet DusmSvc and Wi-Fi netsh metering are handled via winapi.Metering because
// they target per-adapter GUIDs and SSIDs dynamically.
func Catalog() []Spec {
	return []Spec{
		{
			ID:        "do_download_mode",
			Label:     "Delivery Optimization",
			Hive:      "HKLM",
			Key:       `SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization`,
			ValueName: "DODownloadMode",
			SaveValue: DODownloadModeHTTPOnly,
			Caveat:    "Use 0 (HTTP only) or 1 (LAN). Never set deprecated value 100.",
		},
		{
			ID:        "store_auto_download",
			Label:     "Store Updates",
			Hive:      "HKLM",
			Key:       `SOFTWARE\Policies\Microsoft\WindowsStore`,
			ValueName: "AutoDownload",
			SaveValue: 2,
			Caveat:    "Stops silent Store and Xbox app updates; manual updates remain active.",
		},
		{
			ID:        "onedrive_metered_pause",
			Label:     "OneDrive Pause",
			Hive:      "HKCU",
			Key:       `Software\Microsoft\OneDrive`,
			ValueName: "UserSettingMeteredNetworkEnabled",
			SaveValue: 1,
			Caveat:    "Takes effect once Ethernet or Wi-Fi is marked metered.",
		},
		{
			ID:        "chrome_network_prediction",
			Label:     "Chrome Preload",
			Hive:      "HKLM",
			Key:       `SOFTWARE\Policies\Google\Chrome`,
			ValueName: "NetworkPredictionOptions",
			SaveValue: 2,
			Caveat:    "Value 2 disables speculative preconnect and prerendering.",
		},
		{
			ID:        "edge_network_prediction",
			Label:     "Edge Preload",
			Hive:      "HKLM",
			Key:       `SOFTWARE\Policies\Microsoft\Edge`,
			ValueName: "NetworkPredictionOptions",
			SaveValue: 2,
			Caveat:    "Value 2 disables speculative preconnect and prerendering.",
		},
		{
			ID:        "windows_telemetry",
			Label:     "Windows Telemetry",
			Hive:      "HKLM",
			Key:       `SOFTWARE\Policies\Microsoft\Windows\DataCollection`,
			ValueName: "AllowTelemetry",
			SaveValue: 1,
			Optional:  true,
			Caveat:    "Home/Pro ignore 0 unless DiagTrack is disabled; affects Feedback tooling.",
		},
		{
			ID:        "do_max_bg_kbps",
			Label:     "DO Background Cap",
			Hive:      "HKLM",
			Key:       `SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization`,
			ValueName: "DOMaxBackgroundDownloadBandwidth",
			SaveValue: 250,
			Optional:  true,
			Caveat:    "Value is in KB/s (250 KB/s = 2 Mbps). 0 restores dynamic bandwidth.",
		},
		{
			ID:        "do_max_fg_kbps",
			Label:     "DO Foreground Cap",
			Hive:      "HKLM",
			Key:       `SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization`,
			ValueName: "DOMaxForegroundDownloadBandwidth",
			SaveValue: 1000,
			Optional:  true,
			Caveat:    "Value is in KB/s (1000 KB/s = 8 Mbps). 0 restores dynamic bandwidth.",
		},
		{
			ID:        "chrome_quic_allowed",
			Label:     "Chrome QUIC",
			Hive:      "HKLM",
			Key:       `SOFTWARE\Policies\Google\Chrome`,
			ValueName: "QuicAllowed",
			SaveValue: 0,
			Optional:  true,
			Caveat:    "Value 0 disables QUIC/HTTP3 UDP/443 to prevent ERR_QUIC_PROTOCOL_ERROR on PPPoE/CGNAT fiber.",
		},
		{
			ID:        "edge_quic_allowed",
			Label:     "Edge QUIC",
			Hive:      "HKLM",
			Key:       `SOFTWARE\Policies\Microsoft\Edge`,
			ValueName: "QuicAllowed",
			SaveValue: 0,
			Optional:  true,
			Caveat:    "Value 0 disables QUIC/HTTP3 UDP/443 to prevent ERR_QUIC_PROTOCOL_ERROR on PPPoE/CGNAT fiber.",
		},
		{
			ID:        "brave_network_prediction",
			Label:     "Brave Preload",
			Hive:      "HKLM",
			Key:       `SOFTWARE\Policies\BraveSoftware\Brave`,
			ValueName: "NetworkPredictionOptions",
			SaveValue: 2,
			Optional:  true,
			Caveat:    "Value 2 disables speculative preconnect and prerendering in Brave.",
		},
		{
			ID:        "brave_quic_allowed",
			Label:     "Brave QUIC",
			Hive:      "HKLM",
			Key:       `SOFTWARE\Policies\BraveSoftware\Brave`,
			ValueName: "QuicAllowed",
			SaveValue: 0,
			Optional:  true,
			Caveat:    "Value 0 disables QUIC/HTTP3 UDP/443 in Brave.",
		},
		{
			ID:        "firefox_doh_disabled",
			Label:     "Firefox DoH Off",
			Hive:      "HKLM",
			Key:       `SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS`,
			ValueName: "Enabled",
			SaveValue: 0,
			Optional:  true,
			Caveat:    "Value 0 disables Firefox built-in DoH override so DNS uses FiberSaver's encrypted upstream.",
		},
		{
			ID:        "chrome_background_mode",
			Label:     "Chrome Bg Off",
			Hive:      "HKLM",
			Key:       `SOFTWARE\Policies\Google\Chrome`,
			ValueName: "BackgroundModeEnabled",
			SaveValue: 0,
			Optional:  true,
			Caveat:    "Stops Chrome from running background downloads after all windows are closed.",
		},
		{
			ID:        "edge_background_mode",
			Label:     "Edge Bg Off",
			Hive:      "HKLM",
			Key:       `SOFTWARE\Policies\Microsoft\Edge`,
			ValueName: "BackgroundModeEnabled",
			SaveValue: 0,
			Optional:  true,
			Caveat:    "Stops Edge from running background downloads after all windows are closed.",
		},
		{
			ID:        "brave_background_mode",
			Label:     "Brave Bg Off",
			Hive:      "HKLM",
			Key:       `SOFTWARE\Policies\BraveSoftware\Brave`,
			ValueName: "BackgroundModeEnabled",
			SaveValue: 0,
			Optional:  true,
			Caveat:    "Stops Brave from running background downloads after all windows are closed.",
		},
		{
			ID:        "edge_startup_boost",
			Label:     "Edge Boost Off",
			Hive:      "HKLM",
			Key:       `SOFTWARE\Policies\Microsoft\Edge`,
			ValueName: "StartupBoostEnabled",
			SaveValue: 0,
			Optional:  true,
			Caveat:    "Stops Edge from pre-launching silently at Windows boot.",
		},
		{
			ID:        "chrome_metrics_off",
			Label:     "Chrome Metrics",
			Hive:      "HKLM",
			Key:       `SOFTWARE\Policies\Google\Chrome`,
			ValueName: "MetricsReportingEnabled",
			SaveValue: 0,
			Optional:  true,
			Caveat:    "Stops Chrome from uploading background usage telemetry.",
		},
		{
			ID:        "edge_metrics_off",
			Label:     "Edge Metrics",
			Hive:      "HKLM",
			Key:       `SOFTWARE\Policies\Microsoft\Edge`,
			ValueName: "MetricsReportingEnabled",
			SaveValue: 0,
			Optional:  true,
			Caveat:    "Stops Edge from uploading background usage telemetry.",
		},
		{
			ID:        "bits_bandwidth_enable",
			Label:     "BITS Cap On",
			Hive:      "HKLM",
			Key:       `SOFTWARE\Policies\Microsoft\Windows\BITS`,
			ValueName: "EnableBITSMaxBandwidth",
			SaveValue: 1,
			Optional:  true,
			Caveat:    "Enables Windows BITS background transfer rate cap (prevents silent multi-GB/hr bursts).",
		},
		{
			ID:        "bits_max_kbps",
			Label:     "BITS Rate Cap",
			Hive:      "HKLM",
			Key:       `SOFTWARE\Policies\Microsoft\Windows\BITS`,
			ValueName: "MaxTransferRateOnSchedule",
			SaveValue: 2000,
			Optional:  true,
			Caveat:    "Caps scheduled Windows BITS transfers to 2000 kbps (~2 Mbps).",
		},
		{
			ID:        "bits_max_off_kbps",
			Label:     "BITS Off-Sched",
			Hive:      "HKLM",
			Key:       `SOFTWARE\Policies\Microsoft\Windows\BITS`,
			ValueName: "MaxTransferRateOffSchedule",
			SaveValue: 2000,
			Optional:  true,
			Caveat:    "Caps unscheduled Windows BITS transfers to 2000 kbps (~2 Mbps).",
		},
		{
			ID:        "win_search_web_off",
			Label:     "Search Web Off",
			Hive:      "HKLM",
			Key:       `SOFTWARE\Policies\Microsoft\Windows\Windows Search`,
			ValueName: "DisableWebSearch",
			SaveValue: 1,
			Optional:  true,
			Caveat:    "Stops silent Bing web previews and prefetching while typing in Start search.",
		},
		{
			ID:        "win_consumer_features_off",
			Label:     "Promo Apps Off",
			Hive:      "HKLM",
			Key:       `SOFTWARE\Policies\Microsoft\Windows\CloudContent`,
			ValueName: "DisableWindowsConsumerFeatures",
			SaveValue: 1,
			Optional:  true,
			Caveat:    "Stops silent promoted Store app downloads in the background.",
		},
		{
			ID:        "edge_sidebar_off",
			Label:     "Edge Sidebar Off",
			Hive:      "HKLM",
			Key:       `SOFTWARE\Policies\Microsoft\Edge`,
			ValueName: "HubsSidebarEnabled",
			SaveValue: 0,
			Optional:  true,
			Caveat:    "Stops Edge sidebar background feeds, shopping checks, and Copilot prefetch.",
		},
		{
			ID:        "edge_ntp_content_off",
			Label:     "Edge News Feed",
			Hive:      "HKLM",
			Key:       `SOFTWARE\Policies\Microsoft\Edge`,
			ValueName: "NewTabPageContentEnabled",
			SaveValue: 0,
			Optional:  true,
			Caveat:    "Stops Edge New Tab from loading heavy MSN news and video feeds on every tab open.",
		},
		{
			ID:        "edge_shopping_off",
			Label:     "Edge Shopping",
			Hive:      "HKLM",
			Key:       `SOFTWARE\Policies\Microsoft\Edge`,
			ValueName: "EdgeShoppingAssistantEnabled",
			SaveValue: 0,
			Optional:  true,
			Caveat:    "Stops silent shopping price-check requests in Edge.",
		},
		{
			ID:        "win_cloud_content_off",
			Label:     "Spotlight Off",
			Hive:      "HKLM",
			Key:       `SOFTWARE\Policies\Microsoft\Windows\CloudContent`,
			ValueName: "DisableCloudOptimizedContent",
			SaveValue: 1,
			Optional:  true,
			Caveat:    "Stops silent 4K lock-screen Spotlight images and cloud tips downloads.",
		},
		{
			ID:        "win_soft_landing_off",
			Label:     "Win Tips Off",
			Hive:      "HKLM",
			Key:       `SOFTWARE\Policies\Microsoft\Windows\CloudContent`,
			ValueName: "DisableSoftLanding",
			SaveValue: 1,
			Optional:  true,
			Caveat:    "Stops silent Windows tips and promoted feature asset downloads.",
		},
		{
			ID:        "win_widgets_off",
			Label:     "Widgets Off",
			Hive:      "HKLM",
			Key:       `SOFTWARE\Policies\Microsoft\Dsh`,
			ValueName: "AllowNewsAndInterests",
			SaveValue: 0,
			Optional:  true,
			Caveat:    "Stops Windows 11 Widgets/MSN feeds; skipped on builds where Windows protects Microsoft\\Dsh (use Widgets settings instead).",
		},
		{
			ID:        "win_search_highlights_off",
			Label:     "Search Feeds Off",
			Hive:      "HKLM",
			Key:       `SOFTWARE\Policies\Microsoft\Windows\Windows Search`,
			ValueName: "EnableDynamicContentInWSB",
			SaveValue: 0,
			Optional:  true,
			Caveat:    "Stops dynamic Bing images and Search Highlights from loading silently in the taskbar.",
		},
	}
}

// Find looks up a policy specification by ID.
func Find(id string) (Spec, bool) {
	for _, s := range Catalog() {
		if s.ID == id {
			return s, true
		}
	}
	return Spec{}, false
}

// ValidateValue rejects unsafe or deprecated values before touching the registry.
func ValidateValue(id string, value uint32) error {
	spec, ok := Find(id)
	if !ok {
		return fmt.Errorf("unknown policy %q", id)
	}
	if spec.ID == "do_download_mode" {
		if value == DeprecatedDODownloadMode {
			return fmt.Errorf("DODownloadMode=100 is deprecated in Windows 11 and refused")
		}
		if value != DODownloadModeHTTPOnly && value != DODownloadModeLANPeering {
			return fmt.Errorf("DODownloadMode must be 0 or 1, got %d", value)
		}
	}
	if spec.ID == "chrome_quic_allowed" || spec.ID == "edge_quic_allowed" || spec.ID == "brave_quic_allowed" || spec.ID == "firefox_doh_disabled" ||
		spec.ID == "win_search_web_off" || spec.ID == "win_consumer_features_off" || spec.ID == "edge_sidebar_off" ||
		spec.ID == "edge_ntp_content_off" || spec.ID == "edge_shopping_off" ||
		spec.ID == "win_cloud_content_off" || spec.ID == "win_soft_landing_off" ||
		spec.ID == "win_widgets_off" || spec.ID == "win_search_highlights_off" ||
		spec.ID == "onedrive_metered_pause" || spec.ID == "chrome_background_mode" ||
		spec.ID == "edge_background_mode" || spec.ID == "brave_background_mode" ||
		spec.ID == "edge_startup_boost" || spec.ID == "chrome_metrics_off" ||
		spec.ID == "edge_metrics_off" || spec.ID == "bits_bandwidth_enable" {
		if value != 0 && value != 1 {
			return fmt.Errorf("%s must be 0 or 1, got %d", spec.ID, value)
		}
	}
	if spec.ID == "chrome_network_prediction" || spec.ID == "edge_network_prediction" || spec.ID == "brave_network_prediction" {
		if value > 2 {
			return fmt.Errorf("%s must be 0..2, got %d", spec.ID, value)
		}
	}
	if spec.ID == "store_auto_download" && value != 2 && value != 4 {
		return fmt.Errorf("store_auto_download must be 2 or 4, got %d", value)
	}
	if spec.ID == "windows_telemetry" && value > 3 {
		return fmt.Errorf("windows_telemetry must be 0..3, got %d", value)
	}
	if (spec.ID == "do_max_bg_kbps" || spec.ID == "do_max_fg_kbps" || spec.ID == "bits_max_kbps" || spec.ID == "bits_max_off_kbps") && value > 10_000_000 {
		return fmt.Errorf("%s must be <= 10000000 kbps, got %d", spec.ID, value)
	}
	return nil
}

// BackupEntry captures the prior state of a single registry value.
type BackupEntry struct {
	PolicyID      string `json:"policy_id"`
	Hive          string `json:"hive"`
	Key           string `json:"key"`
	ValueName     string `json:"value_name"`
	Existed       bool   `json:"existed"`
	PreviousValue uint32 `json:"previous_value,omitempty"`
}

// Backup stores a complete reversible snapshot written prior to applying changes.
type Backup struct {
	Version   int           `json:"version"`
	CreatedAt time.Time     `json:"created_at"`
	Entries   []BackupEntry `json:"entries"`
}

// SaveBackup writes a backup snapshot atomically via a temp file in the same directory.
func SaveBackup(path string, b Backup) error {
	if path == "" {
		return fmt.Errorf("backup path must not be empty")
	}
	if b.Version == 0 {
		b.Version = BackupSchemaVersion
	}
	if b.CreatedAt.IsZero() {
		b.CreatedAt = time.Now().UTC()
	}
	if err := validateBackup(b); err != nil {
		return err
	}

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create backup directory: %w", err)
	}
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal backup: %w", err)
	}
	data = append(data, '\n')

	tmp, err := os.CreateTemp(dir, ".fibersaver-backup-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp backup file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpPath) }

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("write temp backup: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("sync temp backup: %w", err)
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return fmt.Errorf("close temp backup: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		cleanup()
		return fmt.Errorf("commit backup file: %w", err)
	}
	return nil
}

// LoadBackup reads and validates a backup snapshot from disk.
func LoadBackup(path string) (Backup, error) {
	if path == "" {
		return Backup{}, fmt.Errorf("backup path must not be empty")
	}
	const maxBackupBytes = 1 << 20
	fi, err := os.Lstat(path)
	if err != nil {
		return Backup{}, fmt.Errorf("read backup: %w", err)
	}
	if !fi.Mode().IsRegular() || fi.Size() > maxBackupBytes {
		return Backup{}, fmt.Errorf("backup must be a regular file under 1 MiB")
	}
	f, err := os.Open(path)
	if err != nil {
		return Backup{}, fmt.Errorf("read backup: %w", err)
	}
	hfi, err := f.Stat()
	if err != nil || !hfi.Mode().IsRegular() || hfi.Size() > maxBackupBytes {
		_ = f.Close()
		return Backup{}, fmt.Errorf("backup must be a regular file under 1 MiB")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBackupBytes+1))
	_ = f.Close()
	if err != nil {
		return Backup{}, fmt.Errorf("read backup: %w", err)
	}
	if len(data) > maxBackupBytes {
		return Backup{}, fmt.Errorf("backup exceeds 1 MiB limit")
	}
	var b Backup
	if err := json.Unmarshal(data, &b); err != nil {
		return Backup{}, fmt.Errorf("parse backup JSON: %w", err)
	}
	if err := validateBackup(b); err != nil {
		return Backup{}, err
	}
	return b, nil
}

func validateBackup(b Backup) error {
	if b.Version != BackupSchemaVersion {
		return fmt.Errorf("unsupported backup schema version %d", b.Version)
	}
	if len(b.Entries) == 0 {
		return fmt.Errorf("backup must contain at least one entry")
	}
	seen := make(map[string]struct{}, len(b.Entries))
	for i, e := range b.Entries {
		if e.PolicyID == "" || e.Hive == "" || e.Key == "" || e.ValueName == "" {
			return fmt.Errorf("backup entry %d is missing required identifier fields", i)
		}
		if e.Hive != "HKLM" && e.Hive != "HKCU" {
			return fmt.Errorf("backup entry %d has unsupported hive %q", i, e.Hive)
		}
		spec, ok := Find(e.PolicyID)
		if !ok {
			return fmt.Errorf("backup entry %d references unknown policy %q", i, e.PolicyID)
		}
		if !strings.EqualFold(e.Hive, spec.Hive) || !strings.EqualFold(e.Key, spec.Key) || !strings.EqualFold(e.ValueName, spec.ValueName) {
			return fmt.Errorf("backup entry %d registry target does not match catalog for %q", i, e.PolicyID)
		}
		target := strings.ToUpper(e.Hive + `\` + e.Key + `\` + e.ValueName)
		if _, dup := seen[target]; dup {
			return fmt.Errorf("backup entry %d duplicates registry target %s", i, target)
		}
		seen[target] = struct{}{}
	}
	return nil
}
