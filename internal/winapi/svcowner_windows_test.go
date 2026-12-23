//go:build windows && (amd64 || arm64)

package winapi

import (
	"net"
	"os"
	"testing"
)

func TestServiceOwnersByPIDLiveTable(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp4: %v", err)
	}
	defer ln.Close()

	selfPID := uint32(os.Getpid())
	owners := ServiceOwnersByPID()
	t.Logf("resolved %d TCP owner modules via iphlpapi", len(owners))
	if len(owners) == 0 {
		t.Fatal("expected at least one resolved TCP owner module from live table")
	}
	for pid, name := range owners {
		if pid == 0 {
			t.Fatal("PID 0 must not be included in service owners map")
		}
		if name == "" {
			t.Fatalf("empty module name recorded for PID %d", pid)
		}
	}
	if owners[selfPID] == "" {
		t.Fatalf("expected own PID %d to resolve in ServiceOwnersByPID()", selfPID)
	}

	port := uint16(ln.Addr().(*net.TCPAddr).Port)
	pids := listeningPIDsOnPort(port, false)
	if _, ok := pids[selfPID]; !ok {
		t.Fatalf("expected listeningPIDsOnPort(%d) to include self PID %d, got %v", port, selfPID, pids)
	}
}

func TestListeningPIDsOnPortIPv6AndUDP(t *testing.T) {
	selfPID := uint32(os.Getpid())

	if ln6, err := net.Listen("tcp6", "[::1]:0"); err == nil {
		defer ln6.Close()
		port := uint16(ln6.Addr().(*net.TCPAddr).Port)
		pids := listeningPIDsOnPort(port, false)
		if _, ok := pids[selfPID]; !ok {
			t.Fatalf("expected IPv6 listeningPIDsOnPort(%d) to include self PID %d, got %v", port, selfPID, pids)
		}
	}

	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp4: %v", err)
	}
	defer pc.Close()
	port := uint16(pc.LocalAddr().(*net.UDPAddr).Port)
	pids := listeningPIDsOnPort(port, true)
	if _, ok := pids[selfPID]; !ok {
		t.Fatalf("expected UDP listeningPIDsOnPort(%d) to include self PID %d, got %v", port, selfPID, pids)
	}
}

func TestIsSCStateStoppedRejectsNonStateLines(t *testing.T) {
	runningDriver := `
SERVICE_NAME: FooDrv
        TYPE               : 1  KERNEL_DRIVER
        STATE              : 4  RUNNING
        WIN32_EXIT_CODE    : 1  (0x1)
        SERVICE_EXIT_CODE  : 1  (0x1)
`
	if isSCStateStopped(runningDriver) {
		t.Fatal("must not treat TYPE : 1 or EXIT_CODE : 1 as STOPPED")
	}
	stoppedSvc := `
SERVICE_NAME: AcrylicDNSProxySvc
        TYPE               : 10  WIN32_OWN_PROCESS
        STATE              : 1  STOPPED
        WIN32_EXIT_CODE    : 0  (0x0)
`
	if !isSCStateStopped(stoppedSvc) {
		t.Fatal("expected STATE : 1 STOPPED to be recognized")
	}
}
