//go:build windows

package winapi

const hvciKey = `SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity`

// HVCIEnabled reports whether Windows 11 Memory Integrity (HVCI) is enabled.
// Tier 1 requires no third-party driver and works when HVCI is on; future Tier 2
// WinDivert activation must stay gated behind !HVCIEnabled.
func HVCIEnabled(reg Registry) (enabled bool, err error) {
	v, err := reg.ReadDWORD("HKLM", hvciKey, "Enabled")
	if err != nil {
		return false, err
	}
	return v.Exists && v.Value != 0, nil
}
