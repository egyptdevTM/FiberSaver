//go:build windows && (amd64 || arm64)

package winapi

import (
	"context"
	"encoding/binary"
	"os"
	"os/exec"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var procGetExtendedUdpTable = iphlpapiOwner.NewProc("GetExtendedUdpTable")

const udpTableOwnerPID uint32 = 1

// ClearLocalPortConflicts stops known non-system external DNS/proxy processes
// holding the requested local port (e.g., 53 or 18881). Critical Windows system
// processes (System, svchost.exe, lsass.exe, etc.) and FiberSaver itself are never terminated.
func ClearLocalPortConflicts(port uint16, includeUDP bool) []string {
	selfPID := uint32(os.Getpid())
	// Fast path: spawn zero sc.exe subprocesses when the port is already free.
	pids := listeningPIDsOnPort(port, includeUDP)
	if len(pids) == 0 {
		return nil
	}
	var stopped []string

	if port == 53 {
		for _, svc := range []string{"AcrylicDNSProxySvc", "dnscrypt-proxy", "AdGuardHome", "unbound"} {
			stopServiceIfRunning(svc)
		}
		pids = listeningPIDsOnPort(port, includeUDP)
	}

	for pid := range pids {
		name := ProcessName(pid)
		if !IsSafeConflictTarget(pid, selfPID, name) {
			continue
		}
		if terminatePID(pid) {
			stopped = append(stopped, name)
		}
	}
	return stopped
}

func stopServiceIfRunning(name string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	scPath := system32Tool("sc.exe")
	out, err := exec.CommandContext(ctx, scPath, "query", name).Output()
	if err != nil || isSCStateStopped(string(out)) {
		return
	}
	_ = exec.CommandContext(ctx, scPath, "stop", name).Run()
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return
		}
		qOut, _ := exec.CommandContext(ctx, scPath, "query", name).Output()
		if isSCStateStopped(string(qOut)) {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func terminatePID(pid uint32) bool {
	h, err := windows.OpenProcess(windows.PROCESS_TERMINATE, false, pid)
	if err != nil {
		return false
	}
	defer func() { _ = windows.CloseHandle(h) }()
	return windows.TerminateProcess(h, 1) == nil
}

func listeningPIDsOnPort(port uint16, includeUDP bool) map[uint32]struct{} {
	out := make(map[uint32]struct{})
	wantPort := uint32(port)

	// IPv4 TCP listeners (table[0] @ +8, MIB_TCPROW_OWNER_MODULE: State @ +0, LocalPort @ +8 BE, OwningPid @ +20).
	if buf := fetchExtendedTCPTable(afInet); len(buf) >= tcpTableHeaderSize {
		count := int(binary.LittleEndian.Uint32(buf[:4]))
		for i := 0; i < count && tcpTableHeaderSize+(i+1)*tcpRow4Size <= len(buf); i++ {
			off := tcpTableHeaderSize + i*tcpRow4Size
			state := binary.LittleEndian.Uint32(buf[off : off+4])
			if state != mibTCPStateListen {
				continue
			}
			lp := uint32(binary.BigEndian.Uint16(buf[off+8 : off+10]))
			pid := binary.LittleEndian.Uint32(buf[off+20 : off+24])
			if lp == wantPort && pid > 0 {
				out[pid] = struct{}{}
			}
		}
	}
	// IPv6 TCP listeners (table[0] @ +8, MIB_TCP6ROW_OWNER_MODULE: LocalPort @ +20 BE, State @ +48, OwningPid @ +52).
	if buf := fetchExtendedTCPTable(afInet6); len(buf) >= tcpTableHeaderSize {
		count := int(binary.LittleEndian.Uint32(buf[:4]))
		for i := 0; i < count && tcpTableHeaderSize+(i+1)*tcpRow6Size <= len(buf); i++ {
			off := tcpTableHeaderSize + i*tcpRow6Size
			state := binary.LittleEndian.Uint32(buf[off+tcpRow6StateOffset : off+tcpRow6StateOffset+4])
			if state != mibTCPStateListen {
				continue
			}
			lp := uint32(binary.BigEndian.Uint16(buf[off+20 : off+22]))
			pid := binary.LittleEndian.Uint32(buf[off+tcpRow6PIDOffset : off+tcpRow6PIDOffset+4])
			if lp == wantPort && pid > 0 {
				out[pid] = struct{}{}
			}
		}
	}
	if includeUDP {
		collectUDPPIDs(afInet, 12, 4, 8, wantPort, out)
		collectUDPPIDs(afInet6, 28, 20, 24, wantPort, out)
	}
	return out
}

func collectUDPPIDs(family uint32, rowSize, portOff, pidOff int, wantPort uint32, out map[uint32]struct{}) {
	var size uint32
	_, _, _ = procGetExtendedUdpTable.Call(0, uintptr(unsafe.Pointer(&size)), 0, uintptr(family), uintptr(udpTableOwnerPID), 0)
	if size == 0 {
		return
	}
	buf := make([]byte, size+1024)
	size = uint32(len(buf))
	r2, _, _ := procGetExtendedUdpTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, uintptr(family), uintptr(udpTableOwnerPID), 0)
	if r2 != 0 || len(buf) < 4 {
		return
	}
	count := int(binary.LittleEndian.Uint32(buf[:4]))
	for i := 0; i < count && 4+(i+1)*rowSize <= len(buf); i++ {
		off := 4 + i*rowSize
		lp := uint32(binary.BigEndian.Uint16(buf[off+portOff : off+portOff+2]))
		pid := binary.LittleEndian.Uint32(buf[off+pidOff : off+pidOff+4])
		if lp == wantPort && pid > 0 {
			out[pid] = struct{}{}
		}
	}
}
