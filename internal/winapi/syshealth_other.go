//go:build !windows

package winapi

import (
	"fmt"
	"runtime/debug"
)

type SystemMemory struct {
	LoadPct         uint32
	TotalPhysMB     uint64
	AvailPhysMB     uint64
	TotalPageFileMB uint64
	AvailPageFileMB uint64
}

func ReadSystemMemory() (SystemMemory, error) {
	return SystemMemory{}, fmt.Errorf("GlobalMemoryStatusEx requires Windows")
}

func FreeDiskBytes(_ string) (uint64, error) {
	return 0, fmt.Errorf("disk free space query requires Windows")
}

func TrimCurrentProcess() {
	debug.FreeOSMemory()
}
