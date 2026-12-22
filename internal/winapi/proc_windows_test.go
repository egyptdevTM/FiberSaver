//go:build windows

package winapi

import (
	"os"
	"strings"
	"testing"
)

func TestProcessNameSelfAndSystem(t *testing.T) {
	if got := ProcessName(0); got != "unattributed" {
		t.Fatalf("PID 0 = %q, want unattributed", got)
	}
	self := ProcessName(uint32(os.Getpid()))
	if self == "" || !strings.HasSuffix(strings.ToLower(self), ".exe") {
		t.Fatalf("expected .exe process name for self PID, got %q", self)
	}
}
