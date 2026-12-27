//go:build windows && (amd64 || arm64)

package winapi

import (
	"encoding/binary"
	"os"
	"runtime"
	"sort"
	"unsafe"
)

var procGetExtendedUdpTable = iphlpapiOwner.NewProc("GetExtendedUdpTable")

const udpTableOwnerPID uint32 = 1

// ClearLocalPortConflicts reports known non-system external DNS/proxy processes
// holding the requested local port (e.g., 53 or 18881) without force-killing
// them. FiberSaver never calls TerminateProcess or stops other services
// silently without explicit user consent.
func ClearLocalPortConflicts(port uint16, includeUDP bool) []string {
	selfPID := uint32(os.Getpid())
	pids := listeningPIDsOnPort(port, includeUDP)
	if len(pids) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(pids))
	var conflicts []string
	for pid := range pids {
		name := ProcessName(pid)
		if !IsSafeConflictTarget(pid, selfPID, name) {
			continue
		}
		if _, dup := seen[name]; dup {
			continue
		}
		seen[name] = struct{}{}
		conflicts = append(conflicts, name)
	}
	sort.Strings(conflicts)
	return conflicts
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
	runtime.KeepAlive(&size)
	if size == 0 {
		return
	}
	buf := make([]byte, size+1024)
	size = uint32(len(buf))
	r2, _, _ := procGetExtendedUdpTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, uintptr(family), uintptr(udpTableOwnerPID), 0)
	runtime.KeepAlive(buf)
	runtime.KeepAlive(&size)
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
