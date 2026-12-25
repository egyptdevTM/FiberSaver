//go:build windows

package winapi

import (
	"fmt"
	"os"
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	shell32Elevate     = windows.NewLazySystemDLL("shell32.dll")
	procShellExecuteW  = shell32Elevate.NewProc("ShellExecuteW")
)

const swShowNormal = 1

// IsElevated reports whether the current process holds an elevated Administrator token.
func IsElevated() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

// SelfElevate re-launches the current executable with the UAC "runas" verb.
func SelfElevate(args []string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	verbPtr, _ := windows.UTF16PtrFromString("runas")
	exePtr, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return err
	}
	quoted := make([]string, 0, len(args))
	for _, a := range args {
		quoted = append(quoted, windows.EscapeArg(a))
	}
	argStr := strings.Join(quoted, " ")
	argPtr, err := windows.UTF16PtrFromString(argStr)
	if err != nil {
		return err
	}
	r1, _, lastErr := procShellExecuteW.Call(
		0,
		uintptr(unsafe.Pointer(verbPtr)),
		uintptr(unsafe.Pointer(exePtr)),
		uintptr(unsafe.Pointer(argPtr)),
		0,
		swShowNormal,
	)
	runtime.KeepAlive(verbPtr)
	runtime.KeepAlive(exePtr)
	runtime.KeepAlive(argPtr)
	if r1 <= 32 {
		return fmt.Errorf("UAC elevation failed (code %d): %w", r1, lastErr)
	}
	return nil
}
