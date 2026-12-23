//go:build !windows || (!amd64 && !arm64)

package winapi

func ClearLocalPortConflicts(_ uint16, _ bool) []string {
	return nil
}
