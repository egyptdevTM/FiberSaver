package winapi

import "strings"

// protectedSystemProcesses lists critical Windows images that FiberSaver must
// never terminate even if they hold a local listening port.
var protectedSystemProcesses = map[string]bool{
	"system":       true,
	"svchost.exe":  true,
	"lsass.exe":    true,
	"csrss.exe":    true,
	"services.exe": true,
	"wininit.exe":  true,
	"winlogon.exe": true,
	"explorer.exe": true,
	"smss.exe":     true,
}

// knownConflictingProxies lists external non-system local DNS/proxy executables
// safe to stop when FiberSaver is explicitly primed to own port 53 or 18881.
var knownConflictingProxies = []string{
	"acrylicservice.exe",
	"acrylicui.exe",
	"dnscrypt-proxy.exe",
	"stubby.exe",
	"unbound.exe",
	"adguardhome.exe",
	"coredns.exe",
	"smartdns.exe",
	"privoxy.exe",
	"bind.exe",
	"named.exe",
}

// IsSafeConflictTarget reports whether a process holding one of FiberSaver's
// local ports is a non-system external conflicting proxy safe to stop.
func IsSafeConflictTarget(pid uint32, selfPID uint32, imageName string) bool {
	if pid == 0 || pid == 4 || pid == selfPID {
		return false
	}
	low := strings.ToLower(strings.TrimSpace(imageName))
	if low == "" || protectedSystemProcesses[low] || strings.HasPrefix(low, "fibersaver") {
		return false
	}
	for _, match := range knownConflictingProxies {
		if low == match {
			return true
		}
	}
	return false
}
