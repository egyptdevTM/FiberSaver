//go:build windows && (amd64 || arm64)

package winapi

import (
	"errors"
	"os"
	"syscall"
	"testing"
)

func TestDynamicWFPSessionAndAppBlockLifecycle(t *testing.T) {
	s, err := OpenDynamicWFPSession("FiberSaver Test", "Dynamic filter ABI verification")
	if err != nil {
		if errors.Is(err, syscall.ERROR_ACCESS_DENIED) {
			t.Skip("skipping live WFP test without Administrator privileges")
		}
		t.Fatalf("OpenDynamicWFPSession: %v", err)
	}
	defer func() {
		if err := s.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	}()

	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	ids, err := s.BlockAppOutbound("FiberSaver Test Block", exe)
	if err != nil {
		t.Fatalf("BlockAppOutbound: %v", err)
	}
	if len(ids) != 2 || ids[0] == 0 || ids[1] == 0 {
		t.Fatalf("expected 2 non-zero BFE filter IDs, got %v", ids)
	}
	for _, id := range ids {
		if err := s.DeleteFilter(id); err != nil {
			t.Fatalf("DeleteFilter(%d): %v", id, err)
		}
	}
}
