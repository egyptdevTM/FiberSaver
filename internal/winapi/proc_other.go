//go:build !windows

package winapi

func ProcessName(pid uint32) string {
	if pid == 0 {
		return "unattributed"
	}
	return ""
}
