//go:build windows

package winapi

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
	st := DefenderStatus{RealTimeEnabled: true}
	if v, err := reg.ReadDWORD("HKLM", defenderRTPKey, "DisableRealtimeMonitoring"); err == nil && v.Exists && v.Value != 0 {
		st.RealTimeEnabled = false
		st.Warning = "Microsoft Defender Real-Time Protection is disabled"
	}
	if v, err := reg.ReadDWORD("HKLM", defenderFeatKey, "TamperProtection"); err == nil && v.Exists {
		// Values 1 or 5 indicate Tamper Protection enabled on Windows 11.
		st.TamperProtection = v.Value == 1 || v.Value == 5
	}
	return st
}
