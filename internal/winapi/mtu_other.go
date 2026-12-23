//go:build !windows

package winapi

import (
	"context"
	"fmt"
)

func ListSubinterfaceMTUs(_ context.Context) ([]SubinterfaceMTU, error) {
	return nil, fmt.Errorf("MTU inspection requires Windows")
}

func ProbePathMTU(_ context.Context, _ string) (int, error) {
	return 0, fmt.Errorf("MTU probing requires Windows")
}

func SetInterfaceMTU(_ context.Context, _ string, _ int) error {
	return fmt.Errorf("setting MTU requires Windows")
}

func BackupAndApplyMTU(_ context.Context, _ string, _ int, _ string) (int, error) {
	return 0, fmt.Errorf("setting MTU requires Windows")
}

func RevertSavedMTU(_ context.Context, _ string) (int, error) {
	return 0, fmt.Errorf("reverting MTU requires Windows")
}
