//go:build !windows

package winapi

import "fmt"

func VerifyAuthenticode(_, _ string) (string, error) {
	return "", fmt.Errorf("Authenticode verification requires Windows")
}
