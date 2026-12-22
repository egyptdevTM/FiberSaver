//go:build !windows

package main

import (
	"fmt"

	"github.com/kokonata7000/FiberSaver/internal/core/policy"
	"github.com/kokonata7000/FiberSaver/internal/winapi"
)

func openPlatform() (policy.RegistryStore, winapi.Metering, winapi.NetworkCounters, error) {
	return nil, nil, nil, fmt.Errorf("live Windows commands require Windows")
}

func defaultDataDir() string {
	return "data"
}

func probeWFPDynamicSession() error {
	return fmt.Errorf("WFP dynamic session probe requires Windows")
}
