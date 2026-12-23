//go:build windows

package main

import (
	"os"
	"path/filepath"

	"github.com/egyptdevTM/FiberSaver/internal/core/policy"
	"github.com/egyptdevTM/FiberSaver/internal/winapi"
)

func openPlatform() (policy.RegistryStore, winapi.Metering, winapi.NetworkCounters, error) {
	reg := winapi.NewWindowsRegistry()
	svc := winapi.NewWindowsServiceControl()
	meter := winapi.NewWindowsMetering(reg, svc)
	counters := winapi.NewWindowsCounters()
	return reg, meter, counters, nil
}

func defaultDataDir() string {
	pd := os.Getenv("ProgramData")
	if pd == "" {
		pd = `C:\ProgramData`
	}
	return filepath.Join(pd, "FiberSaver")
}

func probeWFPDynamicSession() error {
	s, err := winapi.OpenDynamicWFPSession("FiberSaver Probe", "Verify dynamic WFP session creation")
	if err != nil {
		return err
	}
	return s.Close()
}
