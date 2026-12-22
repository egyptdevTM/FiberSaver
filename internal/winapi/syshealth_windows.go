//go:build windows

package winapi

import (
	"fmt"
	"path/filepath"
	"runtime/debug"
	"unsafe"

	"golang.org/x/sys/windows"
)

type memoryStatusEx struct {
	Length               uint32
	MemoryLoad           uint32
	TotalPhys            uint64
	AvailPhys            uint64
	TotalPageFile        uint64
	AvailPageFile        uint64
	TotalVirtual         uint64
	AvailVirtual         uint64
	AvailExtendedVirtual uint64
}

// Compile-time assertion matching Windows SDK sysinfoapi.h MEMORYSTATUSEX (64 bytes).
const (
	_ = unsafe.Sizeof(memoryStatusEx{}) - 64
	_ = 64 - unsafe.Sizeof(memoryStatusEx{})
)

var (
	kernel32Health            = windows.NewLazySystemDLL("kernel32.dll")
	procGlobalMemoryStatusEx  = kernel32Health.NewProc("GlobalMemoryStatusEx")
	procK32EmptyWorkingSetSvc = kernel32Health.NewProc("K32EmptyWorkingSet")
)

// SystemMemory captures current physical and pagefile memory availability.
type SystemMemory struct {
	LoadPct         uint32
	TotalPhysMB     uint64
	AvailPhysMB     uint64
	TotalPageFileMB uint64
	AvailPageFileMB uint64
}

// ReadSystemMemory queries GlobalMemoryStatusEx.
func ReadSystemMemory() (SystemMemory, error) {
	ms := memoryStatusEx{Length: uint32(unsafe.Sizeof(memoryStatusEx{}))}
	r1, _, lastErr := procGlobalMemoryStatusEx.Call(uintptr(unsafe.Pointer(&ms)))
	if r1 == 0 {
		return SystemMemory{}, fmt.Errorf("GlobalMemoryStatusEx failed: %w", lastErr)
	}
	const mib = 1024 * 1024
	return SystemMemory{
		LoadPct:         ms.MemoryLoad,
		TotalPhysMB:     ms.TotalPhys / mib,
		AvailPhysMB:     ms.AvailPhys / mib,
		TotalPageFileMB: ms.TotalPageFile / mib,
		AvailPageFileMB: ms.AvailPageFile / mib,
	}, nil
}

// FreeDiskBytes returns bytes available to the calling user on the volume containing path.
func FreeDiskBytes(path string) (uint64, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return 0, err
	}
	p, err := windows.UTF16PtrFromString(abs)
	if err != nil {
		return 0, err
	}
	var freeAvail, totalBytes, totalFree uint64
	if err := windows.GetDiskFreeSpaceEx(p, &freeAvail, &totalBytes, &totalFree); err != nil {
		return 0, fmt.Errorf("GetDiskFreeSpaceEx(%s): %w", abs, err)
	}
	return freeAvail, nil
}

// TrimCurrentProcess sheds unused Go heap pages and trims the OS working set
// so FiberSaver yields RAM immediately under system memory pressure.
func TrimCurrentProcess() {
	debug.FreeOSMemory()
	h, err := windows.GetCurrentProcess()
	if err == nil {
		_, _, _ = procK32EmptyWorkingSetSvc.Call(uintptr(h))
	}
}
