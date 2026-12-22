//go:build !windows

package main

import (
	"context"
	"fmt"
)

func purgeNRPTRules(_ context.Context, _ bool) error {
	return fmt.Errorf("NRPT recovery requires Windows")
}

func resetAdapterDHCP(_ context.Context, _ string, _ bool) error {
	return fmt.Errorf("DNS DHCP reset requires Windows")
}
