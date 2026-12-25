//go:build windows

package winapi

import (
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/egyptdevTM/FiberSaver/internal/core/games"
)

var (
	advapi32SCM             = windows.NewLazySystemDLL("advapi32.dll")
	procOpenSCManagerW      = advapi32SCM.NewProc("OpenSCManagerW")
	procOpenServiceW        = advapi32SCM.NewProc("OpenServiceW")
	procQueryServiceStatus  = advapi32SCM.NewProc("QueryServiceStatus")
	procCloseServiceHandle  = advapi32SCM.NewProc("CloseServiceHandle")
)

const (
	scManagerConnect    = 0x0001
	serviceQueryStatus  = 0x0004
	serviceStateRunning = 4
)

type winServiceStatus struct {
	ServiceType             uint32
	CurrentState            uint32
	ControlsAccepted        uint32
	Win32ExitCode           uint32
	ServiceSpecificExitCode uint32
	CheckPoint              uint32
	WaitHint                uint32
}

// DetectGameStatus inspects running game launchers via Toolhelp32 and running
// kernel anti-cheat drivers via read-only SCM queries (zero subprocess spawns,
// zero process injection, zero anti-cheat risk).
func DetectGameStatus() games.Status {
	procs := listRunningProcessNames()
	drivers := listRunningAntiCheatDrivers()
	return games.Evaluate(procs, drivers)
}

func listRunningProcessNames() []string {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil
	}
	defer func() { _ = windows.CloseHandle(snap) }()

	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	if err := windows.Process32First(snap, &entry); err != nil {
		return nil
	}
	var names []string
	for {
		names = append(names, syscall.UTF16ToString(entry.ExeFile[:]))
		if err := windows.Process32Next(snap, &entry); err != nil {
			break
		}
	}
	return names
}

func listRunningAntiCheatDrivers() []string {
	scm, _, _ := procOpenSCManagerW.Call(0, 0, scManagerConnect)
	if scm == 0 {
		return nil
	}
	defer func() { _, _, _ = procCloseServiceHandle.Call(scm) }()

	var running []string
	for _, name := range games.AntiCheatDrivers {
		namePtr, err := windows.UTF16PtrFromString(name)
		if err != nil {
			continue
		}
		hSvc, _, _ := procOpenServiceW.Call(scm, uintptr(unsafe.Pointer(namePtr)), serviceQueryStatus)
		runtime.KeepAlive(namePtr)
		if hSvc == 0 {
			continue
		}
		var st winServiceStatus
		ok, _, _ := procQueryServiceStatus.Call(hSvc, uintptr(unsafe.Pointer(&st)))
		_, _, _ = procCloseServiceHandle.Call(hSvc)
		if ok != 0 && st.CurrentState == serviceStateRunning {
			running = append(running, name)
		}
	}
	return running
}
