//go:build !windows

package winapi

import "fmt"

func IsElevated() bool { return false }

func SelfElevate(_ []string) error {
	return fmt.Errorf("UAC elevation requires Windows")
}
