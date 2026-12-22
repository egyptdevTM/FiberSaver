//go:build windows

package winapi

import "testing"

func TestHVCIEnabledReadsRegistry(t *testing.T) {
	reg := NewWindowsRegistry()
	enabled, err := HVCIEnabled(reg)
	if err != nil {
		t.Fatalf("HVCIEnabled: %v", err)
	}
	t.Logf("live Windows HVCI (Memory Integrity) enabled=%t", enabled)
}
