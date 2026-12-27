//go:build windows && (amd64 || arm64)

package winapi

import (
	"net"
	"os"
	"testing"
)

func TestListeningPIDsOnPortFindsUDPAndNeverKillsSelf(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	defer func() { _ = pc.Close() }()

	port := uint16(pc.LocalAddr().(*net.UDPAddr).Port)
	pids := listeningPIDsOnPort(port, true)
	selfPID := uint32(os.Getpid())
	if _, ok := pids[selfPID]; !ok {
		t.Fatalf("expected listeningPIDsOnPort(%d, true) to contain self PID %d, got %v", port, selfPID, pids)
	}
	if got := ClearLocalPortConflicts(port, true); len(got) != 0 {
		t.Fatalf("expected ClearLocalPortConflicts to ignore self PID, got %v", got)
	}
}
