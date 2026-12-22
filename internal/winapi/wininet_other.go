//go:build !windows

package winapi

// NotifyWinINetChanged is a no-op outside Windows.
func NotifyWinINetChanged() error { return nil }
