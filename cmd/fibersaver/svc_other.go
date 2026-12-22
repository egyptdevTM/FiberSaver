//go:build !windows

package main

import (
	"context"
	"fmt"
	"time"

	"github.com/kokonata7000/FiberSaver/internal/core/config"
)

func isRunningAsService() (bool, error) { return false, nil }

func runAsWindowsService(_ config.Config, _ string, _ time.Duration) error {
	return fmt.Errorf("Windows service mode requires Windows")
}

func runServiceLoop(_ context.Context, _ config.Config, _ string, _ time.Duration) error {
	return fmt.Errorf("service mode requires Windows")
}

func installWindowsService(_ string) error {
	return fmt.Errorf("service installation requires Windows")
}

func uninstallWindowsService() error {
	return fmt.Errorf("service uninstallation requires Windows")
}

func restartWindowsService() error {
	return fmt.Errorf("service restart requires Windows")
}

func ensureServiceRunning(_ string) (string, error) {
	return "", fmt.Errorf("service auto-start requires Windows")
}
