package winapi

import (
	"path/filepath"
	"strings"
	"testing"
)

type fakeStringReg struct {
	vals map[string]string
}

func newFakeStringReg() *fakeStringReg {
	return &fakeStringReg{vals: make(map[string]string)}
}

func (f *fakeStringReg) ReadString(hive, key, name string) (string, bool, error) {
	v, ok := f.vals[hive+`\`+key+`\`+name]
	return v, ok, nil
}

func (f *fakeStringReg) WriteString(hive, key, name, value string) error {
	f.vals[hive+`\`+key+`\`+name] = value
	return nil
}

func (f *fakeStringReg) DeleteValue(hive, key, name string) error {
	delete(f.vals, hive+`\`+key+`\`+name)
	return nil
}

func TestBrowserPACApplyRevertAndValidation(t *testing.T) {
	if _, err := BuildProxySettingsJSON("https://evil.example/proxy.pac"); err == nil {
		t.Fatal("non-loopback PAC URL must be rejected")
	}
	if _, err := BuildProxySettingsJSON("http://127.0.0.1:18881/other"); err == nil {
		t.Fatal("unexpected PAC path must be rejected")
	}
	if _, err := BuildProxySettingsJSON("http://127.0.0.1:0/proxy.pac"); err == nil {
		t.Fatal("port 0 PAC URL must be rejected")
	}

	reg := newFakeStringReg()
	chromeKey := `HKLM\SOFTWARE\Policies\Google\Chrome\ProxySettings`
	edgeKey := `HKLM\SOFTWARE\Policies\Microsoft\Edge\ProxySettings`
	reg.vals[chromeKey] = `{"ProxyMode":"direct"}`

	backup := filepath.Join(t.TempDir(), "browser-proxy-backup.json")
	if _, err := ApplyBrowserPAC(reg, "http://127.0.0.1:18881/proxy.pac", backup); err != nil {
		t.Fatalf("ApplyBrowserPAC: %v", err)
	}
	if !IsBrowserPACWired(reg) {
		t.Fatal("expected IsBrowserPACWired=true after ApplyBrowserPAC")
	}
	if !strings.Contains(reg.vals[chromeKey], `"ProxyPacMandatory":false`) {
		t.Fatalf("expected fail-open Chrome ProxySettings, got %s", reg.vals[chromeKey])
	}
	if !strings.Contains(reg.vals[edgeKey], `http://127.0.0.1:18881/proxy.pac`) {
		t.Fatalf("expected Edge ProxySettings, got %s", reg.vals[edgeKey])
	}

	// Double-apply must fail closed so original backup isn't clobbered.
	if _, err := ApplyBrowserPAC(reg, "http://127.0.0.1:18881/proxy.pac", backup); err == nil {
		t.Fatal("expected duplicate ApplyBrowserPAC to fail closed")
	}

	n, err := RevertBrowserPAC(reg, backup)
	if err != nil || n != 3 {
		t.Fatalf("RevertBrowserPAC = (%d, %v), want (3, nil)", n, err)
	}
	if got := reg.vals[chromeKey]; got != `{"ProxyMode":"direct"}` {
		t.Fatalf("Chrome value not restored: got %q", got)
	}
	if _, exists := reg.vals[edgeKey]; exists {
		t.Fatalf("Edge value should have been deleted on revert, still exists")
	}
	if IsBrowserPACWired(reg) {
		t.Fatal("expected IsBrowserPACWired=false after RevertBrowserPAC")
	}

	dohBackup := filepath.Join(t.TempDir(), "browser-doh-backup.json")
	if _, err := ApplyBrowserDoHOff(reg, dohBackup); err != nil {
		t.Fatalf("ApplyBrowserDoHOff: %v", err)
	}
	if !IsBrowserDoHOff(reg) {
		t.Fatal("expected IsBrowserDoHOff=true after ApplyBrowserDoHOff")
	}
	if dn, err := RevertBrowserDoHOff(reg, dohBackup); err != nil || dn != 3 {
		t.Fatalf("RevertBrowserDoHOff = (%d, %v), want (3, nil)", dn, err)
	}
	if IsBrowserDoHOff(reg) {
		t.Fatal("expected IsBrowserDoHOff=false after RevertBrowserDoHOff")
	}

	winBackup := filepath.Join(t.TempDir(), "wininet-proxy-backup.json")
	if err := ApplySystemWinINetPAC(reg, "http://127.0.0.1:18881/proxy.pac", winBackup); err != nil {
		t.Fatalf("ApplySystemWinINetPAC: %v", err)
	}
	if !IsSystemWinINetPACWired(reg) {
		t.Fatal("expected IsSystemWinINetPACWired=true")
	}
	if n, err := RevertSystemWinINetPAC(reg, winBackup); err != nil || n != 1 {
		t.Fatalf("RevertSystemWinINetPAC = (%d, %v), want (1, nil)", n, err)
	}
	if IsSystemWinINetPACWired(reg) {
		t.Fatal("expected IsSystemWinINetPACWired=false after revert")
	}
}
