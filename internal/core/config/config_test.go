package config

import (
	"math"
	"path/filepath"
	"testing"
)

func TestDefaultAndSaveLoad(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")

	cfg := Default(dir)
	if cfg.AutoApplyDefaults {
		t.Fatal("AutoApplyDefaults must default to false for explicit consent")
	}
	if len(cfg.DNSUpstreams) == 0 || cfg.DNSUpstreams[0] != "https://8.8.8.8/dns-query" {
		t.Fatalf("expected IP-literal Google DoH as default primary upstream, got %v", cfg.DNSUpstreams)
	}
	if cfg.Profile != "max-saver" || cfg.PACCapMbps != 2.0 || cfg.DNSBlocklistPreset != "hagezi-pro-plus" || !cfg.SocialVideo || !cfg.AutoQuality {
		t.Fatalf("expected smooth max-saver defaults, got %+v", cfg)
	}
	cfg.CapGB = 500
	cfg.RenewalDay = 15
	cfg.CutoffEnabled = true
	if err := Save(path, cfg); err != nil {
		t.Fatalf("Save: %v", err)
	}

	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if loaded.CapGB != 500 || loaded.RenewalDay != 15 || !loaded.CutoffEnabled {
		t.Fatalf("unexpected loaded config: %+v", loaded)
	}
	if loaded.CapBytes() != 500_000_000_000 {
		t.Fatalf("unexpected CapBytes: %d", loaded.CapBytes())
	}
}

func TestValidateRejectsBadValues(t *testing.T) {
	dir := t.TempDir()

	badCap := Default(dir)
	badCap.CapGB = 0
	if err := badCap.Validate(); err == nil {
		t.Fatal("expected error for cap_gb=0")
	}

	badDay := Default(dir)
	badDay.RenewalDay = 32
	if err := badDay.Validate(); err == nil {
		t.Fatal("expected error for renewal_day=32")
	}

	badDir := Default("")
	if err := badDir.Validate(); err == nil {
		t.Fatal("expected error for empty data_dir")
	}

	badAdapter := Default(dir)
	badAdapter.Adapters = []string{"  "}
	if err := badAdapter.Validate(); err == nil {
		t.Fatal("expected error for blank adapter entry")
	}

	nanCap := Default(dir)
	nanCap.CapGB = math.NaN()
	if err := nanCap.Validate(); err == nil {
		t.Fatal("expected error for NaN cap_gb")
	}

	infCap := Default(dir)
	infCap.CapGB = math.Inf(1)
	if err := infCap.Validate(); err == nil {
		t.Fatal("expected error for +Inf cap_gb")
	}

	legacy := Default(dir)
	legacy.DNSUpstreams = []string{"1.1.1.1:53", "9.9.9.9:53"}
	if !legacy.UpgradeLegacyUpstreams() || legacy.DNSUpstreams[0] != "https://8.8.8.8/dns-query" {
		t.Fatalf("expected legacy upstreams migrated, got %v", legacy.DNSUpstreams)
	}
	custom := Default(dir)
	custom.DNSUpstreams = []string{"https://dns.quad9.net/dns-query"}
	if custom.UpgradeLegacyUpstreams() {
		t.Fatal("custom upstreams must never be overwritten")
	}

	locLAN := Default(dir)
	locLAN.DNSEnabled = true
	locLAN.LANDNSEnabled = true
	locLAN.DNSListenAddr = "localhost:53"
	if err := locLAN.Validate(); err == nil {
		t.Fatal("expected error for lan_dns_enabled with localhost:53")
	}

	badPort := Default(dir)
	badPort.DNSEnabled = true
	badPort.DNSListenAddr = "127.0.0.1:99999"
	if err := badPort.Validate(); err == nil {
		t.Fatal("expected error for out-of-range port 99999")
	}
}
