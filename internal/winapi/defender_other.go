//go:build !windows

package winapi

// DefenderStatus reports read-only Microsoft Defender health.
type DefenderStatus struct {
	RealTimeEnabled  bool
	TamperProtection bool
	Warning          string
}

func ReadDefenderStatus(_ Registry) DefenderStatus {
	return DefenderStatus{Warning: "Defender check requires Windows"}
}
