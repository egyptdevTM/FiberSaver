package winapi

import "testing"

func TestIsSafeConflictTarget(t *testing.T) {
	const self = 1234
	// Critical Windows processes and FiberSaver itself must NEVER be targeted.
	for _, sys := range []string{"System", "svchost.exe", "lsass.exe", "csrss.exe", "services.exe", "explorer.exe", "FiberSaver.exe", "chrome.exe", "Discord.exe"} {
		if IsSafeConflictTarget(999, self, sys) {
			t.Fatalf("refuse to kill %q", sys)
		}
	}
	if IsSafeConflictTarget(self, self, "AcrylicService.exe") {
		t.Fatal("must never terminate self PID")
	}
	if IsSafeConflictTarget(0, self, "AcrylicService.exe") || IsSafeConflictTarget(4, self, "AcrylicService.exe") {
		t.Fatal("must never terminate PID 0 or 4")
	}
	// Known external non-system conflicting DNS/proxy executables are allowed.
	for _, ext := range []string{"AcrylicService.exe", "dnscrypt-proxy.exe", "AdGuardHome.exe", "unbound.exe", "coredns.exe"} {
		if !IsSafeConflictTarget(5555, self, ext) {
			t.Fatalf("expected %q to be recognized as safe conflict target", ext)
		}
	}
}
