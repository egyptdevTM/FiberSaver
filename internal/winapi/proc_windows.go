//go:build windows

package winapi

import (
	"path/filepath"

	"golang.org/x/sys/windows"
)

// ProcessName returns the base executable name for pid (e.g., "chrome.exe"),
// or "" if the process exited or access is denied.
func ProcessName(pid uint32) string {
	if pid == 0 {
		return "unattributed"
	}
	if pid == 4 {
		return "System"
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer func() { _ = windows.CloseHandle(h) }()

	buf := make([]uint16, 1024)
	size := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &size); err != nil {
		return ""
	}
	return filepath.Base(windows.UTF16ToString(buf[:size]))
}
