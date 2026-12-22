//go:build windows

package winapi

import (
	"fmt"

	"golang.org/x/sys/windows"
)

var (
	wininetDLL             = windows.NewLazySystemDLL("wininet.dll")
	procInternetSetOptionW = wininetDLL.NewProc("InternetSetOptionW")
)

const (
	internetOptionRefresh         = 37
	internetOptionSettingsChanged = 39
)

// NotifyWinINetChanged notifies WinINet processes that proxy settings changed
// so running browsers, WebView2, and Electron apps refresh AutoConfigURL immediately.
func NotifyWinINetChanged() error {
	if r1, _, err := procInternetSetOptionW.Call(0, internetOptionSettingsChanged, 0, 0); r1 == 0 {
		return fmt.Errorf("InternetSetOptionW(SETTINGS_CHANGED): %w", err)
	}
	if r1, _, err := procInternetSetOptionW.Call(0, internetOptionRefresh, 0, 0); r1 == 0 {
		return fmt.Errorf("InternetSetOptionW(REFRESH): %w", err)
	}
	return nil
}
