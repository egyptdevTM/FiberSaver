//go:build !windows || (!amd64 && !arm64)

package winapi

// ServiceOwnersByPID returns nil on non-Windows platforms.
func ServiceOwnersByPID() map[uint32]string {
	return nil
}
