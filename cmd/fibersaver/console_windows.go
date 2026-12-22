//go:build windows

package main

import (
	"os"

	"golang.org/x/sys/windows"
)

const attachParentProcess = ^uint32(0) // (DWORD)-1

var (
	kernel32Console   = windows.NewLazySystemDLL("kernel32.dll")
	procAttachConsole = kernel32Console.NewProc("AttachConsole")
)

// attachParentConsole connects a -H=windowsgui binary back to the invoking
// PowerShell/cmd console when stdout/stderr are not already redirected to pipes/files.
func attachParentConsole() {
	outH, errOut := windows.GetStdHandle(windows.STD_OUTPUT_HANDLE)
	errH, errErr := windows.GetStdHandle(windows.STD_ERROR_HANDLE)
	hasOut := errOut == nil && outH != 0 && outH != windows.InvalidHandle
	hasErr := errErr == nil && errH != 0 && errH != windows.InvalidHandle
	if hasOut && hasErr {
		return
	}
	r1, _, _ := procAttachConsole.Call(uintptr(attachParentProcess))
	if r1 == 0 {
		return
	}
	if !hasOut {
		if f, err := os.OpenFile("CONOUT$", os.O_WRONLY, 0); err == nil {
			os.Stdout = f
		}
	}
	if !hasErr {
		if f, err := os.OpenFile("CONOUT$", os.O_WRONLY, 0); err == nil {
			os.Stderr = f
		}
	}
}
