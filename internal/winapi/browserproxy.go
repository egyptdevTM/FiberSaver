package winapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// StringRegistry abstracts REG_SZ read/write/delete for testable browser policies.
type StringRegistry interface {
	ReadString(hive, key, name string) (string, bool, error)
	WriteString(hive, key, name, value string) error
	DeleteValue(hive, key, name string) error
}

// BrowserProxyBackupEntry captures the exact prior state of one ProxySettings value.
type BrowserProxyBackupEntry struct {
	Browser       string `json:"browser"`
	Hive          string `json:"hive"`
	Key           string `json:"key"`
	ValueName     string `json:"value_name"`
	Existed       bool   `json:"existed"`
	PreviousValue string `json:"previous_value,omitempty"`
}

// BrowserProxyBackup stores reversible state for Chrome/Edge ProxySettings.
type BrowserProxyBackup struct {
	Version int                       `json:"version"`
	Entries []BrowserProxyBackupEntry `json:"entries"`
}

type browserProxyTarget struct {
	name string
	key  string
}

var browserProxyTargets = []browserProxyTarget{
	{name: "chrome", key: `SOFTWARE\Policies\Google\Chrome`},
	{name: "edge", key: `SOFTWARE\Policies\Microsoft\Edge`},
	{name: "brave", key: `SOFTWARE\Policies\BraveSoftware\Brave`},
}

// ApplyBrowserDoHOff writes DnsOverHttpsMode="off" (REG_SZ) for Chrome, Edge, and
// Brave so built-in browser Secure DNS cannot bypass FiberSaver's encrypted 8.8.8.8
// DoH proxy (127.0.0.1:53) or re-introduce ISP-blackholed Cloudflare IPs.
func ApplyBrowserDoHOff(reg StringRegistry, backupPath string) (BrowserProxyBackup, error) {
	if reg == nil {
		return BrowserProxyBackup{}, fmt.Errorf("registry store must not be nil")
	}
	if strings.TrimSpace(backupPath) == "" {
		return BrowserProxyBackup{}, fmt.Errorf("backup path must not be empty")
	}
	if _, err := os.Stat(backupPath); err == nil {
		return BrowserProxyBackup{}, fmt.Errorf("backup %s already exists (revert first to preserve original DoH settings)", backupPath)
	} else if !errors.Is(err, os.ErrNotExist) {
		return BrowserProxyBackup{}, err
	}
	b := BrowserProxyBackup{Version: 1}
	for _, t := range browserProxyTargets {
		prev, existed, rErr := reg.ReadString("HKLM", t.key, "DnsOverHttpsMode")
		if rErr != nil {
			return BrowserProxyBackup{}, fmt.Errorf("read %s DnsOverHttpsMode: %w", t.name, rErr)
		}
		b.Entries = append(b.Entries, BrowserProxyBackupEntry{
			Browser:       t.name,
			Hive:          "HKLM",
			Key:           t.key,
			ValueName:     "DnsOverHttpsMode",
			Existed:       existed,
			PreviousValue: prev,
		})
	}
	if err := saveBrowserBackupAtomic(backupPath, b); err != nil {
		return BrowserProxyBackup{}, err
	}
	written := 0
	for _, t := range browserProxyTargets {
		if err := reg.WriteString("HKLM", t.key, "DnsOverHttpsMode", "off"); err != nil {
			if written == 0 {
				_ = os.Remove(backupPath)
			}
			return BrowserProxyBackup{}, fmt.Errorf("write %s DnsOverHttpsMode: %w", t.name, err)
		}
		written++
	}
	return b, nil
}

// RevertBrowserDoHOff restores or deletes Chrome/Edge/Brave DnsOverHttpsMode.
func RevertBrowserDoHOff(reg StringRegistry, backupPath string) (int, error) {
	return RevertBrowserPAC(reg, backupPath)
}

// IsBrowserDoHOff reports whether all Chromium targets disable built-in DoH override.
func IsBrowserDoHOff(reg StringRegistry) bool {
	if reg == nil {
		return false
	}
	for _, t := range browserProxyTargets {
		val, ok, err := reg.ReadString("HKLM", t.key, "DnsOverHttpsMode")
		if err != nil || !ok || !strings.EqualFold(strings.TrimSpace(val), "off") {
			return false
		}
	}
	return true
}

const winINetSettingsKey = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`

// ApplySystemWinINetPAC writes HKCU WinINet AutoConfigURL pointing to the
// fail-open loopback /proxy.pac so Firefox (system proxy mode), Brave, WebView2,
// Electron, and WinINet desktop apps also pace video CDNs while keeping all
// non-video traffic DIRECT. Preserves prior AutoConfigURL in backupPath.
func ApplySystemWinINetPAC(reg StringRegistry, pacURL, backupPath string) error {
	if reg == nil {
		return fmt.Errorf("registry store must not be nil")
	}
	if err := ValidateLoopbackPACURL(pacURL); err != nil {
		return err
	}
	if strings.TrimSpace(backupPath) == "" {
		return fmt.Errorf("backup path must not be empty")
	}
	if _, err := os.Stat(backupPath); err == nil {
		return fmt.Errorf("backup %s already exists (revert first to preserve original WinINet PAC)", backupPath)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	prev, existed, err := reg.ReadString("HKCU", winINetSettingsKey, "AutoConfigURL")
	if err != nil {
		return fmt.Errorf("read WinINet AutoConfigURL: %w", err)
	}
	b := BrowserProxyBackup{
		Version: 1,
		Entries: []BrowserProxyBackupEntry{{
			Browser:       "wininet",
			Hive:          "HKCU",
			Key:           winINetSettingsKey,
			ValueName:     "AutoConfigURL",
			Existed:       existed,
			PreviousValue: prev,
		}},
	}
	if err := saveBrowserBackupAtomic(backupPath, b); err != nil {
		return err
	}
	if err := reg.WriteString("HKCU", winINetSettingsKey, "AutoConfigURL", strings.TrimSpace(pacURL)); err != nil {
		_ = os.Remove(backupPath)
		return err
	}
	return nil
}

// RevertSystemWinINetPAC restores or deletes HKCU WinINet AutoConfigURL from backupPath.
func RevertSystemWinINetPAC(reg StringRegistry, backupPath string) (int, error) {
	return RevertBrowserPAC(reg, backupPath)
}

// IsSystemWinINetPACWired reports whether HKCU WinINet AutoConfigURL points to FiberSaver.
func IsSystemWinINetPACWired(reg StringRegistry) bool {
	if reg == nil {
		return false
	}
	val, ok, err := reg.ReadString("HKCU", winINetSettingsKey, "AutoConfigURL")
	return err == nil && ok && ValidateLoopbackPACURL(val) == nil
}

// ValidateLoopbackPACURL accepts strictly http://127.0.0.1:<port>/proxy.pac (fail closed).
func ValidateLoopbackPACURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("invalid PAC URL: %w", err)
	}
	portNum, pErr := strconv.Atoi(u.Port())
	if u.Scheme != "http" || u.Hostname() != "127.0.0.1" || pErr != nil || portNum < 1 || portNum > 65535 || u.Path != "/proxy.pac" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return fmt.Errorf("PAC URL must match http://127.0.0.1:<port>/proxy.pac, got %q", raw)
	}
	return nil
}

// BuildProxySettingsJSON returns Chrome/Edge's modern REG_SZ ProxySettings JSON.
// ProxyPacMandatory stays false so stopping FiberSaver fails open to direct traffic.
func BuildProxySettingsJSON(pacURL string) (string, error) {
	if err := ValidateLoopbackPACURL(pacURL); err != nil {
		return "", err
	}
	payload := struct {
		ProxyMode         string `json:"ProxyMode"`
		ProxyPacURL       string `json:"ProxyPacUrl"`
		ProxyPacMandatory bool   `json:"ProxyPacMandatory"`
	}{
		ProxyMode:         "pac_script",
		ProxyPacURL:       strings.TrimSpace(pacURL),
		ProxyPacMandatory: false,
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// ApplyBrowserPAC backs up existing Chrome/Edge ProxySettings values once and
// writes the fail-open Tier 1.5 PAC policy. Refuses to overwrite an existing
// backup so original user settings are never lost.
func ApplyBrowserPAC(reg StringRegistry, pacURL, backupPath string) (BrowserProxyBackup, error) {
	if reg == nil {
		return BrowserProxyBackup{}, fmt.Errorf("registry store must not be nil")
	}
	if strings.TrimSpace(backupPath) == "" {
		return BrowserProxyBackup{}, fmt.Errorf("backup path must not be empty")
	}
	valJSON, err := BuildProxySettingsJSON(pacURL)
	if err != nil {
		return BrowserProxyBackup{}, err
	}
	if _, err := os.Stat(backupPath); err == nil {
		return BrowserProxyBackup{}, fmt.Errorf("backup %s already exists (revert first to preserve original browser proxy settings)", backupPath)
	} else if !errors.Is(err, os.ErrNotExist) {
		return BrowserProxyBackup{}, err
	}

	b := BrowserProxyBackup{Version: 1}
	for _, t := range browserProxyTargets {
		prev, existed, rErr := reg.ReadString("HKLM", t.key, "ProxySettings")
		if rErr != nil {
			return BrowserProxyBackup{}, fmt.Errorf("read %s ProxySettings: %w", t.name, rErr)
		}
		b.Entries = append(b.Entries, BrowserProxyBackupEntry{
			Browser:       t.name,
			Hive:          "HKLM",
			Key:           t.key,
			ValueName:     "ProxySettings",
			Existed:       existed,
			PreviousValue: prev,
		})
	}

	if err := saveBrowserBackupAtomic(backupPath, b); err != nil {
		return BrowserProxyBackup{}, err
	}
	written := 0
	for _, t := range browserProxyTargets {
		if err := reg.WriteString("HKLM", t.key, "ProxySettings", valJSON); err != nil {
			if written == 0 {
				_ = os.Remove(backupPath)
			}
			return BrowserProxyBackup{}, fmt.Errorf("write %s ProxySettings: %w", t.name, err)
		}
		written++
	}
	return b, nil
}

// RevertBrowserPAC restores Chrome/Edge ProxySettings from backupPath and removes the backup.
func RevertBrowserPAC(reg StringRegistry, backupPath string) (int, error) {
	if reg == nil {
		return 0, fmt.Errorf("registry store must not be nil")
	}
	raw, err := os.ReadFile(backupPath)
	if err != nil {
		return 0, err
	}
	var b BrowserProxyBackup
	if err := json.Unmarshal(raw, &b); err != nil {
		return 0, fmt.Errorf("parse browser proxy backup: %w", err)
	}
	var errs []error
	reverted := 0
	for _, e := range b.Entries {
		if e.Existed {
			if err := reg.WriteString(e.Hive, e.Key, e.ValueName, e.PreviousValue); err != nil {
				errs = append(errs, fmt.Errorf("restore %s %s: %w", e.Browser, e.ValueName, err))
				continue
			}
		} else {
			if err := reg.DeleteValue(e.Hive, e.Key, e.ValueName); err != nil {
				errs = append(errs, fmt.Errorf("delete %s %s: %w", e.Browser, e.ValueName, err))
				continue
			}
		}
		reverted++
	}
	if len(errs) == 0 {
		_ = os.Remove(backupPath)
	}
	return reverted, errors.Join(errs...)
}

// IsBrowserPACWired reports whether all Chromium targets currently point ProxySettings
// at FiberSaver's loopback /proxy.pac endpoint (aligned with IsBrowserDoHOff).
func IsBrowserPACWired(reg StringRegistry) bool {
	if reg == nil {
		return false
	}
	for _, t := range browserProxyTargets {
		val, ok, err := reg.ReadString("HKLM", t.key, "ProxySettings")
		if err != nil || !ok {
			return false
		}
		var parsed struct {
			ProxyPacURL string `json:"ProxyPacUrl"`
		}
		if json.Unmarshal([]byte(val), &parsed) != nil || ValidateLoopbackPACURL(parsed.ProxyPacURL) != nil {
			return false
		}
	}
	return true
}

// EnsureMissingBrowserPAC wires any unwired browser target (e.g. Brave added on
// upgrade from older installs) while preserving existing backup entries verbatim.
func EnsureMissingBrowserPAC(reg StringRegistry, pacURL, backupPath string) (int, error) {
	if reg == nil {
		return 0, fmt.Errorf("registry store must not be nil")
	}
	valJSON, err := BuildProxySettingsJSON(pacURL)
	if err != nil {
		return 0, err
	}
	var b BrowserProxyBackup
	if raw, rErr := os.ReadFile(backupPath); rErr == nil {
		if uErr := json.Unmarshal(raw, &b); uErr != nil {
			return 0, fmt.Errorf("parse browser proxy backup: %w", uErr)
		}
	} else if !errors.Is(rErr, os.ErrNotExist) {
		return 0, rErr
	}
	if b.Version == 0 {
		b.Version = 1
	}
	backed := make(map[string]bool, len(b.Entries))
	for _, e := range b.Entries {
		backed[strings.ToLower(e.Browser)] = true
	}
	var missing []browserProxyTarget
	for _, t := range browserProxyTargets {
		val, ok, rErr := reg.ReadString("HKLM", t.key, "ProxySettings")
		if rErr != nil {
			return 0, fmt.Errorf("read %s ProxySettings: %w", t.name, rErr)
		}
		if ok {
			var parsed struct {
				ProxyPacURL string `json:"ProxyPacUrl"`
			}
			if json.Unmarshal([]byte(val), &parsed) == nil && strings.EqualFold(strings.TrimSpace(parsed.ProxyPacURL), strings.TrimSpace(pacURL)) {
				continue
			}
		}
		missing = append(missing, t)
		if !backed[strings.ToLower(t.name)] {
			b.Entries = append(b.Entries, BrowserProxyBackupEntry{
				Browser:       t.name,
				Hive:          "HKLM",
				Key:           t.key,
				ValueName:     "ProxySettings",
				Existed:       ok,
				PreviousValue: val,
			})
		}
	}
	if len(missing) == 0 {
		return 0, nil
	}
	if err := saveBrowserBackupAtomic(backupPath, b); err != nil {
		return 0, err
	}
	for _, t := range missing {
		if err := reg.WriteString("HKLM", t.key, "ProxySettings", valJSON); err != nil {
			return 0, fmt.Errorf("write %s ProxySettings: %w", t.name, err)
		}
	}
	return len(missing), nil
}

func saveBrowserBackupAtomic(path string, b BrowserProxyBackup) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp, err := os.CreateTemp(dir, ".fibersaver-bproxy-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpPath) }
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		cleanup()
		return err
	}
	return nil
}
