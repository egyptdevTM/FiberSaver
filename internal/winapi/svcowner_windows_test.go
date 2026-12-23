//go:build windows && (amd64 || arm64)

package winapi

import (
	"testing"
)

func TestServiceOwnersByPIDLiveTable(t *testing.T) {
	// Smoke-test that GetExtendedTcpTable succeeds without crashing and returns
	// sane non-empty module names when TCP sockets are present.
	owners := ServiceOwnersByPID()
	t.Logf("resolved %d TCP owner modules via iphlpapi", len(owners))
	for pid, name := range owners {
		if pid == 0 {
			t.Fatal("PID 0 must not be included in service owners map")
		}
		if name == "" {
			t.Fatalf("empty module name recorded for PID %d", pid)
		}
	}
}
