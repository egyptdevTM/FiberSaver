//go:build windows

package winapi

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const dusmProfilesRoot = `SOFTWARE\Microsoft\DusmSvc\Profiles`

// WindowsServiceControl restarts Windows services using System32\sc.exe with
// separate arguments (never shell string concatenation).
type WindowsServiceControl struct{}

var _ ServiceControl = (*WindowsServiceControl)(nil)

func NewWindowsServiceControl() *WindowsServiceControl {
	return &WindowsServiceControl{}
}

func (s *WindowsServiceControl) Restart(ctx context.Context, serviceName string) error {
	if err := ValidateServiceName(serviceName); err != nil {
		return err
	}
	scPath := system32Tool("sc.exe")
	_ = exec.CommandContext(ctx, scPath, "stop", serviceName).Run()

	// Wait for locale-independent numeric STATE : 1 (STOPPED) up to 15s before starting.
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		qOut, _ := exec.CommandContext(ctx, scPath, "query", serviceName).Output()
		if isSCStateStopped(string(qOut)) {
			break
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		time.Sleep(250 * time.Millisecond)
	}

	for {
		out, err := exec.CommandContext(ctx, scPath, "start", serviceName).CombinedOutput()
		if err == nil {
			return nil
		}
		msg := strings.TrimSpace(string(out))
		if strings.Contains(msg, "1056") {
			return nil
		}
		if strings.Contains(msg, "1061") && time.Now().Before(deadline) {
			time.Sleep(250 * time.Millisecond)
			continue
		}
		return fmt.Errorf("start service %s failed: %s (%w)", serviceName, msg, err)
	}
}

func isSCStateStopped(output string) bool {
	for _, line := range strings.Split(output, "\n") {
		upper := strings.ToUpper(strings.TrimSpace(line))
		// Ignore TYPE (e.g., "TYPE : 1 KERNEL_DRIVER") and exit-code lines that may contain ": 1".
		if upper == "" || strings.Contains(upper, "TYPE") || strings.Contains(upper, "EXIT_CODE") || strings.Contains(upper, "(0X") {
			continue
		}
		if strings.Contains(upper, ": 1 ") || strings.HasSuffix(upper, ": 1") {
			return true
		}
	}
	return false
}

// WindowsMetering manages Ethernet DusmSvc UserCost and Wi-Fi netsh cost=fixed.
type WindowsMetering struct {
	reg       *WindowsRegistry
	svc       ServiceControl
	wifiMu    sync.Mutex
	wifiCache []AdapterCost
	wifiAt    time.Time
}

var _ Metering = (*WindowsMetering)(nil)

func NewWindowsMetering(reg *WindowsRegistry, svc ServiceControl) *WindowsMetering {
	return &WindowsMetering{reg: reg, svc: svc}
}

func (m *WindowsMetering) ListAdapters(ctx context.Context) ([]AdapterCost, error) {
	var adapters []AdapterCost

	guids, err := m.reg.ListSubkeys("HKLM", dusmProfilesRoot)
	if err != nil {
		return nil, fmt.Errorf("list DusmSvc profiles: %w", err)
	}
	for _, g := range guids {
		norm, err := NormalizeGUID(g)
		if err != nil {
			continue
		}
		subRoot := dusmProfilesRoot + `\` + norm
		children, err := m.reg.ListSubkeys("HKLM", subRoot)
		if err != nil || len(children) == 0 {
			continue
		}
		metered := false
		for _, child := range children {
			v, err := m.reg.ReadDWORD("HKLM", subRoot+`\`+child, "UserCost")
			if err == nil && v.Exists && v.Value == 2 {
				metered = true
				break
			}
		}
		adapters = append(adapters, AdapterCost{
			ID:      norm,
			Name:    "DusmSvc profile " + norm,
			Kind:    "ethernet",
			Metered: metered,
		})
	}

	// Cache Wi-Fi netsh enumeration for 5 minutes so 60s snapshots avoid spawning
	// netsh subprocesses repeatedly on low-RAM machines.
	m.wifiMu.Lock()
	cached := len(m.wifiCache) > 0 || !m.wifiAt.IsZero()
	fresh := cached && time.Since(m.wifiAt) < 5*time.Minute
	wifiCopy := append([]AdapterCost(nil), m.wifiCache...)
	m.wifiMu.Unlock()
	if fresh {
		return append(adapters, wifiCopy...), nil
	}

	var wifiList []AdapterCost
	netshPath := system32Tool("netsh.exe")
	out, err := exec.CommandContext(ctx, netshPath, "wlan", "show", "profiles").Output()
	if err == nil {
		for _, ssid := range ParseNetshProfiles(string(out)) {
			if ValidateSSID(ssid) != nil {
				continue
			}
			metered := false
			pOut, pErr := exec.CommandContext(ctx, netshPath, "wlan", "show", "profile", "name="+ssid).Output()
			if pErr == nil {
				metered, _ = ParseNetshCost(string(pOut))
			}
			wifiList = append(wifiList, AdapterCost{
				ID:      ssid,
				Name:    ssid,
				Kind:    "wifi",
				Metered: metered,
			})
		}
	}
	m.wifiMu.Lock()
	m.wifiCache = wifiList
	m.wifiAt = time.Now()
	m.wifiMu.Unlock()
	return append(adapters, wifiList...), nil
}

// SetEthernetMetered writes UserCost=2 (or 0 to revert) under DusmSvc\Profiles\<GUID>\*
// and restarts DusmSvc so Windows applies the new cost without relying on DefaultMediaCost.
func (m *WindowsMetering) SetEthernetMetered(ctx context.Context, interfaceGUID string, metered bool) error {
	norm, err := NormalizeGUID(interfaceGUID)
	if err != nil {
		return err
	}
	subRoot := dusmProfilesRoot + `\` + norm
	children, err := m.reg.ListSubkeys("HKLM", subRoot)
	if err != nil {
		return err
	}
	target := uint32(0)
	if metered {
		target = 2
	}
	if len(children) == 0 {
		// Fresh Windows 11 machines often lack a child subkey until toggled once in Settings.
		children = []string{"*"}
	}
	for _, child := range children {
		if err := m.reg.WriteDWORD("HKLM", subRoot+`\`+child, "UserCost", target); err != nil {
			return err
		}
	}
	return m.svc.Restart(ctx, "DusmSvc")
}

// SetWiFiMetered runs netsh.exe wlan set profileparameter name=<SSID> cost=fixed|unrestricted.
func (m *WindowsMetering) SetWiFiMetered(ctx context.Context, ssid string, metered bool) error {
	if err := ValidateSSID(ssid); err != nil {
		return err
	}
	cost := "unrestricted"
	if metered {
		cost = "fixed"
	}
	netshPath := system32Tool("netsh.exe")
	out, err := exec.CommandContext(ctx, netshPath, "wlan", "set", "profileparameter", "name="+ssid, "cost="+cost).CombinedOutput()
	if err != nil {
		return fmt.Errorf("netsh set Wi-Fi cost failed: %s (%w)", strings.TrimSpace(string(out)), err)
	}
	m.wifiMu.Lock()
	m.wifiAt = time.Time{}
	m.wifiMu.Unlock()
	return nil
}

func system32Tool(name string) string {
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	return filepath.Join(root, "System32", name)
}
