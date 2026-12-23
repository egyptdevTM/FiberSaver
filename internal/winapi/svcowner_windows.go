//go:build windows && (amd64 || arm64)

package winapi

import (
	"encoding/binary"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	iphlpapiOwner                   = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetExtendedTcpTable         = iphlpapiOwner.NewProc("GetExtendedTcpTable")
	procGetOwnerModuleFromTcpEntry  = iphlpapiOwner.NewProc("GetOwnerModuleFromTcpEntry")
	procGetOwnerModuleFromTcp6Entry = iphlpapiOwner.NewProc("GetOwnerModuleFromTcp6Entry")
)

const (
	afInet                 uint32 = 2
	afInet6                uint32 = 23
	tcpTableOwnerModuleAll uint32 = 8
	tcpipOwnerModuleBasic  uint32 = 0
	errInsufficientBuffer         = 122
)

// mibTCPRowOwnerModule mirrors MIB_TCPROW_OWNER_MODULE (160 bytes on amd64).
type mibTCPRowOwnerModule struct {
	State             uint32
	LocalAddr         uint32
	LocalPort         uint32
	RemoteAddr        uint32
	RemotePort        uint32
	OwningPid         uint32
	CreateTimestamp   int64
	OwningModuleInfo  [16]uint64
}

// tcpipOwnerModuleBasicInfo mirrors TCPIP_OWNER_MODULE_BASIC_INFO (16 bytes on amd64).
type tcpipOwnerModuleBasicInfo struct {
	ModuleName *uint16
	ModulePath *uint16
}

// Compile-time amd64 C-ABI assertions matching docs/win32_contracts.md.
const (
	_ = unsafe.Sizeof(mibTCPRowOwnerModule{}) - 160
	_ = 160 - unsafe.Sizeof(mibTCPRowOwnerModule{})
	_ = unsafe.Offsetof(mibTCPRowOwnerModule{}.OwningPid) - 20
	_ = 20 - unsafe.Offsetof(mibTCPRowOwnerModule{}.OwningPid)
	_ = unsafe.Offsetof(mibTCPRowOwnerModule{}.CreateTimestamp) - 24
	_ = 24 - unsafe.Offsetof(mibTCPRowOwnerModule{}.CreateTimestamp)
	_ = unsafe.Offsetof(mibTCPRowOwnerModule{}.OwningModuleInfo) - 32
	_ = 32 - unsafe.Offsetof(mibTCPRowOwnerModule{}.OwningModuleInfo)

	_ = unsafe.Sizeof(tcpipOwnerModuleBasicInfo{}) - 16
	_ = 16 - unsafe.Sizeof(tcpipOwnerModuleBasicInfo{})
)

// ServiceOwnersByPID returns a map from PID to owning Windows service or module
// name using IP Helper's documented GetExtendedTcpTable(TCP_TABLE_OWNER_MODULE_ALL)
// + GetOwnerModuleFromTcpEntry / Tcp6Entry (no remote TEB walking).
func ServiceOwnersByPID() map[uint32]string {
	out := make(map[uint32]string)
	collectTCPv4Owners(out)
	collectTCPv6Owners(out)
	return out
}

func collectTCPv4Owners(out map[uint32]string) {
	buf := fetchExtendedTCPTable(afInet)
	if len(buf) < 4 {
		return
	}
	count := int(binary.LittleEndian.Uint32(buf[:4]))
	rowSize := int(unsafe.Sizeof(mibTCPRowOwnerModule{}))
	if 4+count*rowSize > len(buf) {
		return
	}
	for i := 0; i < count; i++ {
		off := 4 + i*rowSize
		row := (*mibTCPRowOwnerModule)(unsafe.Pointer(&buf[off]))
		if row.OwningPid == 0 {
			continue
		}
		if _, exists := out[row.OwningPid]; exists {
			continue
		}
		if name := queryModuleName(procGetOwnerModuleFromTcpEntry, unsafe.Pointer(row)); name != "" {
			out[row.OwningPid] = name
		}
	}
}

func collectTCPv6Owners(out map[uint32]string) {
	buf := fetchExtendedTCPTable(afInet6)
	if len(buf) < 4 {
		return
	}
	count := int(binary.LittleEndian.Uint32(buf[:4]))
	// MIB_TCP6ROW_OWNER_MODULE is 192 bytes on amd64; OwningPid is at offset 52.
	// Use byte-offset reading safely to avoid relying on unasserted padding.
	const row6Size = 192
	const pid6Off = 52
	if 4+count*row6Size > len(buf) {
		return
	}
	for i := 0; i < count; i++ {
		off := 4 + i*row6Size
		pid := binary.LittleEndian.Uint32(buf[off+pid6Off : off+pid6Off+4])
		if pid == 0 {
			continue
		}
		if _, exists := out[pid]; exists {
			continue
		}
		if name := queryModuleName(procGetOwnerModuleFromTcp6Entry, unsafe.Pointer(&buf[off])); name != "" {
			out[pid] = name
		}
	}
}

func fetchExtendedTCPTable(family uint32) []byte {
	var size uint32
	r1, _, _ := procGetExtendedTcpTable.Call(0, uintptr(unsafe.Pointer(&size)), 0, uintptr(family), uintptr(tcpTableOwnerModuleAll), 0)
	if r1 != errInsufficientBuffer || size == 0 {
		return nil
	}
	// Pad slightly so sockets opened between calls still fit in one pass.
	buf := make([]byte, size+4096)
	size = uint32(len(buf))
	r1, _, _ = procGetExtendedTcpTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, uintptr(family), uintptr(tcpTableOwnerModuleAll), 0)
	if r1 != 0 {
		return nil
	}
	if int(size) < len(buf) {
		buf = buf[:size]
	}
	return buf
}

func queryModuleName(proc *windows.LazyProc, entryPtr unsafe.Pointer) string {
	var size uint32
	r1, _, _ := proc.Call(uintptr(entryPtr), uintptr(tcpipOwnerModuleBasic), 0, uintptr(unsafe.Pointer(&size)))
	if r1 != errInsufficientBuffer || size < uint32(unsafe.Sizeof(tcpipOwnerModuleBasicInfo{})) || size > 64*1024 {
		return ""
	}
	buf := make([]byte, size)
	r1, _, _ = proc.Call(uintptr(entryPtr), uintptr(tcpipOwnerModuleBasic), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)))
	if r1 != 0 {
		return ""
	}
	info := (*tcpipOwnerModuleBasicInfo)(unsafe.Pointer(&buf[0]))
	if info.ModuleName == nil {
		return ""
	}
	name := strings.TrimSpace(windows.UTF16PtrToString(info.ModuleName))
	return name
}
