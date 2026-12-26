package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	SchemaVersion = 1
	DefaultCapGB  = 250.0
	DefaultDay    = 1
)

// Config holds reusable, machine-independent FiberSaver settings.
// Leave Adapters empty to auto-detect active non-loopback WAN adapters.
type Config struct {
	Version                 int      `json:"version"`
	DataDir                 string   `json:"data_dir"`
	CapGB                   float64  `json:"cap_gb"`
	RenewalDay              int      `json:"renewal_day"`
	CutoffEnabled           bool     `json:"cutoff_enabled"`
	Adapters                []string `json:"adapters,omitempty"`
	IncludeOptionalPolicies bool     `json:"include_optional_policies"`
	AutoApplyDefaults       bool     `json:"auto_apply_defaults"`
	DNSEnabled              bool     `json:"dns_enabled,omitempty"`
	DNSListenAddr           string   `json:"dns_listen_addr,omitempty"`
	DNSUpstreams            []string `json:"dns_upstreams,omitempty"`
	DNSBlocklistPreset      string   `json:"dns_blocklist_preset,omitempty"`
	LANDNSEnabled           bool     `json:"lan_dns_enabled,omitempty"`
	PACEnabled              bool     `json:"pac_enabled,omitempty"`
	PACListenAddr           string   `json:"pac_listen_addr,omitempty"`
	PACCapMbps              float64  `json:"pac_cap_mbps,omitempty"`
	SocialVideo             bool     `json:"social_video,omitempty"`
	CustomVideoDomains      []string `json:"custom_video_domains,omitempty"`
	HouseholdOffsetBytes    int64    `json:"household_offset_bytes,omitempty"`
	HouseholdOffsetCycle    string   `json:"household_offset_cycle,omitempty"`
	AutoQuality             bool     `json:"auto_quality,omitempty"`
	StudyMode               bool     `json:"study_mode,omitempty"`
	Profile                 string   `json:"profile,omitempty"`
	LANSyncEnabled          bool     `json:"lan_sync_enabled,omitempty"`
	LANSyncToken            string   `json:"lan_sync_token,omitempty"`
	DeviceID                string   `json:"device_id,omitempty"`
	AutoMeterEthernet       bool     `json:"auto_meter_ethernet,omitempty"`
	AutoFixQUIC             *bool    `json:"auto_fix_quic,omitempty"`
	Tier2OptIn              bool     `json:"tier2_opt_in,omitempty"`
	Tier2DLLPath            string   `json:"tier2_dll_path,omitempty"`
	Tier2ExpectedSHA256     string   `json:"tier2_expected_sha256,omitempty"`
	SaverScheduleEnabled    bool     `json:"saver_schedule_enabled,omitempty"`
	SaverStartHour          int      `json:"saver_start_hour,omitempty"`
	SaverEndHour            int      `json:"saver_end_hour,omitempty"`
	SaverCapMbps            float64  `json:"saver_cap_mbps,omitempty"`
	HourlyCapGB             float64  `json:"hourly_cap_gb,omitempty"`
	DebugLog                bool     `json:"debug_log,omitempty"`
	ZeroKnowledgeV14Applied bool     `json:"zk_v14_applied,omitempty"`
}

// EnsureZeroKnowledgeDefaults upgrades unset legacy settings once so fresh and
// upgrading users immediately get smooth, zero-config protection without overriding
// subsequent explicit user toggles.
func (c *Config) EnsureZeroKnowledgeDefaults() bool {
	if c.ZeroKnowledgeV14Applied {
		return false
	}
	if c.Profile == "" {
		c.Profile = "max-saver"
	}
	if math.IsNaN(c.PACCapMbps) || math.IsInf(c.PACCapMbps, 0) || c.PACCapMbps <= 0 {
		c.PACCapMbps = 2.0
	}
	if c.DNSBlocklistPreset == "" {
		c.DNSBlocklistPreset = "hagezi-pro-plus"
	}
	c.ZeroKnowledgeV14Applied = true
	return true
}

// AutoFixQUICEnabled reports whether the live dynamic WFP UDP/443 guard and
// automatic PPPoE/FTTH path-MTU self-healing are enabled (default: true).
func (c Config) AutoFixQUICEnabled() bool {
	return c.AutoFixQUIC == nil || *c.AutoFixQUIC
}

// UpgradeLegacyUpstreams migrates pre-v0.9.5 unencrypted legacy defaults
// (1.1.1.1:53 / 9.9.9.9:53) to IP-literal Google DoH without overwriting
// any custom upstream list configured by the user.
func (c *Config) UpgradeLegacyUpstreams() bool {
	isLegacy := len(c.DNSUpstreams) == 0 ||
		(len(c.DNSUpstreams) == 2 &&
			strings.TrimSpace(c.DNSUpstreams[0]) == "1.1.1.1:53" &&
			strings.TrimSpace(c.DNSUpstreams[1]) == "9.9.9.9:53")
	if !isLegacy {
		return false
	}
	c.DNSUpstreams = Default(c.DataDir).DNSUpstreams
	return true
}

// Default returns a valid baseline configuration rooted at dataDir.
// Max Saver is the default profile with smooth, non-jarring limits (480p home / 360p hotspot).
// AutoApplyDefaults stays false so registry policies change only after explicit opt-in.
func Default(dataDir string) Config {
	return Config{
		Version:                 SchemaVersion,
		DataDir:                 dataDir,
		CapGB:                   DefaultCapGB,
		RenewalDay:              DefaultDay,
		AutoApplyDefaults:       false,
		DNSListenAddr:           "127.0.0.1:53",
		DNSUpstreams:            []string{"https://8.8.8.8/dns-query", "https://8.8.4.4/dns-query", "https://1.1.1.1/dns-query"},
		DNSBlocklistPreset:      "hagezi-pro-plus",
		PACListenAddr:           "127.0.0.1:18881",
		PACCapMbps:              2.0, // 480p smooth default (crisp on screens, ~75% saved vs 1080p/4K)
		SocialVideo:             true,
		AutoQuality:             true,
		Profile:                 "max-saver",
		HourlyCapGB:             3.0,
		ZeroKnowledgeV14Applied: true,
	}
}

func (c Config) BlocklistPath() string {
	return filepath.Join(c.DataDir, "lists", "blocklist.txt")
}

func (c Config) BackupPath() string {
	return filepath.Join(c.DataDir, "backups", "policy-backup.json")
}

func (c Config) DBPath() string {
	return filepath.Join(c.DataDir, "fibersaver.db")
}

func (c Config) CapBytes() int64 {
	return int64(c.CapGB * 1_000_000_000)
}

func validateHostPort(addr string) (string, error) {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return "", err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", fmt.Errorf("port %q must be between 1 and 65535", portStr)
	}
	return host, nil
}

func (c Config) Validate() error {
	if c.Version != SchemaVersion {
		return fmt.Errorf("unsupported config version %d (expected %d)", c.Version, SchemaVersion)
	}
	if strings.TrimSpace(c.DataDir) == "" {
		return fmt.Errorf("data_dir must not be empty")
	}
	if math.IsNaN(c.CapGB) || math.IsInf(c.CapGB, 0) || c.CapGB <= 0 || c.CapGB > 100000 || c.CapBytes() <= 0 {
		return fmt.Errorf("cap_gb must be a finite number between 0 and 100000, got %v", c.CapGB)
	}
	if c.RenewalDay < 1 || c.RenewalDay > 31 {
		return fmt.Errorf("renewal_day must be between 1 and 31, got %d", c.RenewalDay)
	}
	for i, a := range c.Adapters {
		if strings.TrimSpace(a) == "" {
			return fmt.Errorf("adapters[%d] must not be empty", i)
		}
	}
	if c.DNSEnabled {
		if _, err := validateHostPort(c.DNSListenAddr); err != nil {
			return fmt.Errorf("dns_listen_addr must be a valid host:port when dns_enabled is true: %w", err)
		}
	}
	if c.LANDNSEnabled {
		if !c.DNSEnabled {
			return fmt.Errorf("lan_dns_enabled requires dns_enabled to be true")
		}
		host, err := validateHostPort(c.DNSListenAddr)
		if err != nil {
			return fmt.Errorf("dns_listen_addr must be a valid host:port when lan_dns_enabled is true: %w", err)
		}
		hLow := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
		if hLow == "localhost" || strings.HasSuffix(hLow, ".localhost") {
			return fmt.Errorf("lan_dns_enabled requires non-loopback dns_listen_addr, got %q", c.DNSListenAddr)
		}
		if ip, err := netip.ParseAddr(host); err == nil && ip.Unmap().IsLoopback() {
			return fmt.Errorf("lan_dns_enabled requires non-loopback dns_listen_addr, got %q", c.DNSListenAddr)
		}
	}
	if cyc := strings.TrimSpace(c.HouseholdOffsetCycle); cyc != "" {
		if _, err := time.Parse(time.DateOnly, cyc); err != nil {
			return fmt.Errorf("household_offset_cycle must be YYYY-MM-DD, got %q", c.HouseholdOffsetCycle)
		}
	}
	if c.PACEnabled {
		if _, err := validateHostPort(c.PACListenAddr); err != nil {
			return fmt.Errorf("pac_listen_addr must be a valid host:port when pac_enabled is true: %w", err)
		}
		if math.IsNaN(c.PACCapMbps) || math.IsInf(c.PACCapMbps, 0) || c.PACCapMbps <= 0 || c.PACCapMbps > 10000 {
			return fmt.Errorf("pac_cap_mbps must be between 0 and 10000 when pac_enabled is true, got %v", c.PACCapMbps)
		}
	}
	if math.IsNaN(c.HourlyCapGB) || math.IsInf(c.HourlyCapGB, 0) || c.HourlyCapGB < 0 || c.HourlyCapGB > 500 {
		return fmt.Errorf("hourly_cap_gb must be between 0 and 500, got %v", c.HourlyCapGB)
	}
	if c.SaverScheduleEnabled {
		if c.SaverStartHour < 0 || c.SaverStartHour > 23 || c.SaverEndHour < 0 || c.SaverEndHour > 23 || c.SaverStartHour == c.SaverEndHour {
			return fmt.Errorf("saver schedule hours must differ and be 0..23")
		}
		if math.IsNaN(c.SaverCapMbps) || math.IsInf(c.SaverCapMbps, 0) || c.SaverCapMbps <= 0 || c.SaverCapMbps > 10000 {
			return fmt.Errorf("saver_cap_mbps must be between 0 and 10000 when saver_schedule_enabled is true, got %v", c.SaverCapMbps)
		}
	}
	return nil
}

// Load reads and validates a JSON config file.
func Load(path string) (Config, error) {
	if strings.TrimSpace(path) == "" {
		return Config{}, fmt.Errorf("config path must not be empty")
	}
	const maxConfigBytes = 256 << 10
	fi, err := os.Lstat(path)
	if err != nil {
		return Config{}, fmt.Errorf("read config: %w", err)
	}
	if !fi.Mode().IsRegular() || fi.Size() > maxConfigBytes {
		return Config{}, fmt.Errorf("config must be a regular file under 256 KiB")
	}
	f, err := os.Open(path)
	if err != nil {
		return Config{}, fmt.Errorf("read config: %w", err)
	}
	defer func() { _ = f.Close() }()
	hfi, err := f.Stat()
	if err != nil || !hfi.Mode().IsRegular() || hfi.Size() > maxConfigBytes {
		return Config{}, fmt.Errorf("config must be a regular file under 256 KiB")
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxConfigBytes+1))
	if err != nil {
		return Config{}, fmt.Errorf("read config: %w", err)
	}
	if len(raw) > maxConfigBytes {
		return Config{}, fmt.Errorf("config exceeds 256 KiB limit")
	}
	// Strip UTF-8 BOM written by Windows PowerShell 5.1 / Notepad so service startup never breaks.
	raw = bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
	var c Config
	if err := json.Unmarshal(raw, &c); err != nil {
		return Config{}, fmt.Errorf("parse config JSON: %w", err)
	}
	if err := c.Validate(); err != nil {
		return Config{}, err
	}
	return c, nil
}

// Save writes cfg atomically via a temp file in the destination directory.
func Save(path string, cfg Config) error {
	if strings.TrimSpace(path) == "" {
		return fmt.Errorf("config path must not be empty")
	}
	if cfg.Version == 0 {
		cfg.Version = SchemaVersion
	}
	if err := cfg.Validate(); err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create config directory: %w", err)
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	data = append(data, '\n')

	tmp, err := os.CreateTemp(dir, ".fibersaver-config-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp config: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpPath) }

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("write temp config: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		cleanup()
		return fmt.Errorf("sync temp config: %w", err)
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return fmt.Errorf("close temp config: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		cleanup()
		return fmt.Errorf("commit config: %w", err)
	}
	return nil
}
