//go:build windows

package winapi

import "fmt"

const (
	defenderRTPKey  = `SOFTWARE\Microsoft\Windows Defender\Real-Time Protection`
	defenderFeatKey = `SOFTWARE\Microsoft\Windows Defender\Features`
)

// DefenderStatus reports read-only Microsoft Defender Real-Time Protection health.
// FiberSaver never modifies Defender settings or claims to replace antivirus software.
type DefenderStatus struct {
	RealTimeEnabled  bool
	TamperProtection bool
	Warning          string
}

// ReadDefenderStatus inspects Defender registry state safely without invoking PowerShell.
func ReadDefenderStatus(reg Registry) DefenderStatus {
	if reg == nil {
		return DefenderStatus{Warning: "registry unavailable"}
	}
	st := DefenderStatus{}
	v, err := reg.ReadDWORD("HKLM", defenderRTPKey, "DisableRealtimeMonitoring")
	switch {
	case err != nil:
		st.RealTimeEnabled = false
		st.Warning = fmt.Sprintf("Microsoft Defender status unavailable: %v", err)
	case v.Exists && v.Value != 0:
		st.RealTimeEnabled = false
		st.Warning = "Microsoft Defender Real-Time Protection is disabled"
	default:
		// Missing DisableRealtimeMonitoring with err == nil is the default enabled state on Windows.
		st.RealTimeEnabled = true
	}
	if tv, tErr := reg.ReadDWORD("HKLM", defenderFeatKey, "TamperProtection"); tErr == nil && tv.Exists {
		// Values 1 or 5 indicate Tamper Protection enabled on Windows 11.
		st.TamperProtection = tv.Value == 1 || tv.Value == 5
	}
	return st
}
