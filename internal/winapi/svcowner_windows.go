//go:build windows && (amd64 || arm64)

package winapi

import (
	"encoding/binary"
	"runtime"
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

	// Both MIB_TCPTABLE_OWNER_MODULE and MIB_TCP6TABLE_OWNER_MODULE align
	// table[0] to byte offset 8 because each row embeds an 8-byte aligned
	// LARGE_INTEGER CreateTimestamp field (verified live on Windows 11).
	tcpTableHeaderSize = 8
	tcpRow4Size        = 160
	tcpRow6Size        = 192
	tcpRow6StateOffset = 48
	tcpRow6PIDOffset   = 52
	mibTCPStateListen  = 2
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
	if len(buf) < tcpTableHeaderSize {
		return
	}
	count := int(binary.LittleEndian.Uint32(buf[:4]))
	if count <= 0 || count > (len(buf)-tcpTableHeaderSize)/tcpRow4Size {
		return
	}
	for i := 0; i < count; i++ {
		off := tcpTableHeaderSize + i*tcpRow4Size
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
	runtime.KeepAlive(buf)
}

func collectTCPv6Owners(out map[uint32]string) {
	buf := fetchExtendedTCPTable(afInet6)
	if len(buf) < tcpTableHeaderSize {
		return
	}
	count := int(binary.LittleEndian.Uint32(buf[:4]))
	// MIB_TCP6ROW_OWNER_MODULE is 192 bytes on amd64/arm64; OwningPid is at offset 52.
	if count <= 0 || count > (len(buf)-tcpTableHeaderSize)/tcpRow6Size {
		return
	}
	for i := 0; i < count; i++ {
		off := tcpTableHeaderSize + i*tcpRow6Size
		pid := binary.LittleEndian.Uint32(buf[off+tcpRow6PIDOffset : off+tcpRow6PIDOffset+4])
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
	runtime.KeepAlive(buf)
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
	runtime.KeepAlive(buf)
	return name
}
