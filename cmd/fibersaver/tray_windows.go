//go:build windows && (amd64 || arm64)

package main

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/egyptdevTM/FiberSaver/internal/core/appcover"
	"github.com/egyptdevTM/FiberSaver/internal/core/config"
	"github.com/egyptdevTM/FiberSaver/internal/dashboard"
	"github.com/egyptdevTM/FiberSaver/internal/ipc"
	"github.com/egyptdevTM/FiberSaver/internal/service"
	"github.com/egyptdevTM/FiberSaver/internal/winapi"
)

const (
	trayMemoryLimit = 6 << 20 // Ceiling while open; DIB frees when hidden to tray.

	clientW = 540
	clientH = 588

	wmAppTray        = 0x8000 + 1
	wmAppIPCResult   = 0x8000 + 2
	wmAppQuit        = 0x8000 + 3
	wmDestroy        = 0x0002
	wmClose          = 0x0010
	wmQueryEndSess   = 0x0011
	wmEndSession     = 0x0016
	wmPaint          = 0x000F
	wmEraseBkgnd     = 0x0014
	wmSettingChange  = 0x001A
	wmCommand        = 0x0111
	wmTimer          = 0x0113
	wmKeyDown        = 0x0100
	wmCtlColorEdit   = 0x0133
	wmMouseMove      = 0x0200
	wmLButtonDown    = 0x0201
	wmLButtonUp      = 0x0202
	wmLButtonDbl     = 0x0203
	wmRButtonUp      = 0x0205
	wmMouseLeave     = 0x02A3
	wmDPIChanged     = 0x02E0
	wmSetFont        = 0x0030
	emSetCueBanner   = 0x1501
	vkEscape         = 0x1B
	vkReturn         = 0x0D
	vkF5             = 0x74
	vkTab            = 0x09

	wsOverlapped  = 0x00000000
	wsCaption     = 0x00C00000
	wsSysMenu     = 0x00080000
	wsMinimizeBox = 0x00020000
	wsClipChild   = 0x02000000
	wsChild       = 0x40000000
	wsVisible     = 0x10000000
	wsTabStop     = 0x00010000
	esAutoHScroll = 0x0080

	swHide    = 0
	swShow    = 5
	swRestore = 9
	swpNoMove = 0x0002
	swpNoZ    = 0x0004
	swpNoAct  = 0x0010

	dwmDarkMode     = 20
	dwmCornerPref   = 33
	dwmBorderColor  = 34
	dwmCaptionColor = 35
	dwmTextColor    = 36
	dwmRoundCorners = 2

	nimAdd    = 0x00000000
	nimModify = 0x00000001
	nimDelete = 0x00000002

	nifMessage = 0x00000001
	nifIcon    = 0x00000002
	nifTip     = 0x00000004

	mfString     = 0x00000000
	mfChecked    = 0x00000008
	mfSeparator  = 0x00000800
	tpmBottom    = 0x0020
	tpmRightBtn  = 0x0002
	tpmReturnCmd = 0x0100

	tmeLeave = 0x00000002

	dtLeft        = 0x00000000
	dtCenter      = 0x00000001
	dtRight       = 0x00000002
	dtVCenter     = 0x00000004
	dtSingleLine  = 0x00000020
	dtNoPrefix    = 0x00000800
	dtEndEllipsis = 0x00008000

	biRGB        = 0
	dibRGBColors = 0
	srcCopy      = 0x00CC0020
	transparent  = 1
	opaqueMode   = 2

	fwNormal   = 400
	fwSemiBold = 600
	fwBold     = 700
	cleartypeQ = 5
	defaultCS  = 1

	idcArrow = 32512
	idcHand  = 32649

	idMenuOpen      = 1001
	idMenuRefr      = 1002
	idMenuPause     = 1003
	idMenuDNS       = 1004
	idMenuDataDir   = 1005
	idMenuDiag      = 1006
	idMenuRevert    = 1007
	idMenuUninstall = 1008
	idMenuExit      = 1009
	idMenuPAC       = 1010
	idMenuDashboard = 1011
	idMenuRestart   = 1012
	idMenuPAC480    = 1013
	idMenuPAC720    = 1014
	idMenuPAC1080   = 1015
	idMenuCap100    = 1016
	idMenuCap250    = 1017
	idMenuCap500    = 1018
	idMenuCap1000   = 1019
	idMenuRenew1    = 1020
	idMenuRenew15   = 1021
	idMenuRenew25   = 1022
	idMenuQUIC      = 1023
	idMenuPAC360    = 1024
	idMenuPAC240    = 1025
	idMenuSocial    = 1026
	idMenuAutoQ     = 1027
	idMenuStudy     = 1028
	idMenuProfWE    = 1029
	idMenuProfVoda  = 1030
	idMenuProfStudy = 1031
	idMenuProfBal   = 1032
	idMenuProfMax   = 1033
	idMenuPAC1440   = 1034
	idMenuPAC2160   = 1035

	idBtnRefresh = 2001
	idBtnPause   = 2002
	idBtnHide    = 2003
	idBtnDash    = 2004
	idBtnDNS     = 2005
	idBtnPAC     = 2006
	idBtn360     = 2013
	idBtn240     = 2015
	idBtn480     = 2007
	idBtn720     = 2008
	idBtn1080    = 2009
	idBtn1440    = 2016
	idBtn2160    = 2017
	idBtnSaveCap = 2010
	idBtnSaveRen = 2011
	idBtnRestart = 2012
	idBtnDetails = 2014

	idEditCap     = 2101
	idEditRenewal = 2102

	idTimerPoll = 3001
	trayIconID  = 1

	trayMutexName    = `Local\FiberSaverTrayInstance`
	trayWindowClass  = "FiberSaverTrayClass"
	errAlreadyExists = syscall.Errno(183)
)

type wndClassExW struct {
	CbSize        uint32
	Style         uint32
	LpfnWndProc   uintptr
	CbClsExtra    int32
	CbWndExtra    int32
	HInstance     uintptr
	HIcon         uintptr
	HCursor       uintptr
	HbrBackground uintptr
	LpszMenuName  *uint16
	LpszClassName *uint16
	HIconSm       uintptr
}

type notifyIconDataW struct {
	CbSize           uint32
	HWnd             uintptr
	UID              uint32
	UFlags           uint32
	UCallbackMessage uint32
	HIcon            uintptr
	SzTip            [128]uint16
	DwState          uint32
	DwStateMask      uint32
	SzInfo           [256]uint16
	UVersion         uint32
	SzInfoTitle      [64]uint16
	DwInfoFlags      uint32
	GuidItem         windows.GUID
	HBalloonIcon     uintptr
}

type point struct {
	X int32
	Y int32
}

type rect struct {
	Left   int32
	Top    int32
	Right  int32
	Bottom int32
}

type sizeStruct struct {
	CX int32
	CY int32
}

type msg struct {
	HWnd     uintptr
	Message  uint32
	WParam   uintptr
	LParam   uintptr
	Time     uint32
	Pt       point
	LPrivate uint32
}

type iconInfo struct {
	FIcon    int32
	XHotspot uint32
	YHotspot uint32
	HbmMask  uintptr
	HbmColor uintptr
}

type paintStruct struct {
	Hdc         uintptr
	FErase      int32
	RcPaint     rect
	FRestore    int32
	FIncUpdate  int32
	RgbReserved [32]byte
}

type bitmapInfoHeader struct {
	BiSize          uint32
	BiWidth         int32
	BiHeight        int32
	BiPlanes        uint16
	BiBitCount      uint16
	BiCompression   uint32
	BiSizeImage     uint32
	BiXPelsPerMeter int32
	BiYPelsPerMeter int32
	BiClrUsed       uint32
	BiClrImportant  uint32
}

type bitmapInfo struct {
	Header bitmapInfoHeader
	Colors [1]uint32
}

type trackMouseEvent struct {
	CbSize      uint32
	DwFlags     uint32
	HwndTrack   uintptr
	DwHoverTime uint32
}

// Compile-time amd64 Win32 struct size assertions.
const (
	_ = unsafe.Sizeof(wndClassExW{}) - 80
	_ = 80 - unsafe.Sizeof(wndClassExW{})
	_ = unsafe.Sizeof(notifyIconDataW{}) - 976
	_ = 976 - unsafe.Sizeof(notifyIconDataW{})
	_ = unsafe.Sizeof(msg{}) - 48
	_ = 48 - unsafe.Sizeof(msg{})
	_ = unsafe.Sizeof(rect{}) - 16
	_ = 16 - unsafe.Sizeof(rect{})
	_ = unsafe.Sizeof(paintStruct{}) - 72
	_ = 72 - unsafe.Sizeof(paintStruct{})
	_ = unsafe.Sizeof(bitmapInfoHeader{}) - 40
	_ = 40 - unsafe.Sizeof(bitmapInfoHeader{})
	_ = unsafe.Sizeof(trackMouseEvent{}) - 24
	_ = 24 - unsafe.Sizeof(trackMouseEvent{})
)

var (
	user32   = windows.NewLazySystemDLL("user32.dll")
	shell32  = windows.NewLazySystemDLL("shell32.dll")
	gdi32    = windows.NewLazySystemDLL("gdi32.dll")
	kernel32 = windows.NewLazySystemDLL("kernel32.dll")
	dwmapi   = windows.NewLazySystemDLL("dwmapi.dll")

	procGetModuleHandleW   = kernel32.NewProc("GetModuleHandleW")
	procK32EmptyWorkingSet = kernel32.NewProc("K32EmptyWorkingSet")
	procCreateMutexW       = kernel32.NewProc("CreateMutexW")
	procRtlMoveMemory      = kernel32.NewProc("RtlMoveMemory")

	procDwmSetWindowAttr = dwmapi.NewProc("DwmSetWindowAttribute")

	procGetDpiForWindow     = user32.NewProc("GetDpiForWindow")
	procRegisterClassExW    = user32.NewProc("RegisterClassExW")
	procCreateWindowExW     = user32.NewProc("CreateWindowExW")
	procFindWindowW         = user32.NewProc("FindWindowW")
	procDefWindowProcW      = user32.NewProc("DefWindowProcW")
	procDestroyWindow       = user32.NewProc("DestroyWindow")
	procShowWindow          = user32.NewProc("ShowWindow")
	procMoveWindow          = user32.NewProc("MoveWindow")
	procSetWindowPos        = user32.NewProc("SetWindowPos")
	procSetForegroundWin    = user32.NewProc("SetForegroundWindow")
	procSetFocus            = user32.NewProc("SetFocus")
	procGetFocus            = user32.NewProc("GetFocus")
	procGetMessageW         = user32.NewProc("GetMessageW")
	procTranslateMessage    = user32.NewProc("TranslateMessage")
	procDispatchMessageW    = user32.NewProc("DispatchMessageW")
	procPostMessageW        = user32.NewProc("PostMessageW")
	procPostQuitMessage     = user32.NewProc("PostQuitMessage")
	procLoadCursorW         = user32.NewProc("LoadCursorW")
	procSetCursor           = user32.NewProc("SetCursor")
	procSetWindowTextW      = user32.NewProc("SetWindowTextW")
	procGetWindowTextW      = user32.NewProc("GetWindowTextW")
	procSendMessageW        = user32.NewProc("SendMessageW")
	procSetTimer            = user32.NewProc("SetTimer")
	procKillTimer           = user32.NewProc("KillTimer")
	procCreatePopupMenu     = user32.NewProc("CreatePopupMenu")
	procAppendMenuW         = user32.NewProc("AppendMenuW")
	procTrackPopupMenu      = user32.NewProc("TrackPopupMenu")
	procDestroyMenu         = user32.NewProc("DestroyMenu")
	procGetCursorPos        = user32.NewProc("GetCursorPos")
	procCreateIconIndirect  = user32.NewProc("CreateIconIndirect")
	procDestroyIcon         = user32.NewProc("DestroyIcon")
	procBeginPaint          = user32.NewProc("BeginPaint")
	procEndPaint            = user32.NewProc("EndPaint")
	procInvalidateRect      = user32.NewProc("InvalidateRect")
	procGetClientRect       = user32.NewProc("GetClientRect")
	procAdjustWindowRectEx  = user32.NewProc("AdjustWindowRectEx")
	procSystemParamsInfoW   = user32.NewProc("SystemParametersInfoW")
	procDrawTextW           = user32.NewProc("DrawTextW")
	procTrackMouseEvent     = user32.NewProc("TrackMouseEvent")

	procShellNotifyIconW = shell32.NewProc("Shell_NotifyIconW")
	procShellExecuteW    = shell32.NewProc("ShellExecuteW")

	procCreateFontW       = gdi32.NewProc("CreateFontW")
	procCreateSolidBrush  = gdi32.NewProc("CreateSolidBrush")
	procDeleteObject      = gdi32.NewProc("DeleteObject")
	procCreateBitmap      = gdi32.NewProc("CreateBitmap")
	procCreateCompatDC    = gdi32.NewProc("CreateCompatibleDC")
	procDeleteDC          = gdi32.NewProc("DeleteDC")
	procSelectObject      = gdi32.NewProc("SelectObject")
	procCreateDIBSection  = gdi32.NewProc("CreateDIBSection")
	procBitBlt            = gdi32.NewProc("BitBlt")
	procSetBkMode         = gdi32.NewProc("SetBkMode")
	procSetBkColor        = gdi32.NewProc("SetBkColor")
	procSetTextColor      = gdi32.NewProc("SetTextColor")
	procGetTextExtentPt32 = gdi32.NewProc("GetTextExtentPoint32W")
)

type hitBtn struct {
	id   int
	rect rect
}

type ipcOutcome struct {
	resp    ipc.Response
	top     []ipc.TopProcessEntry
	err     error
	doneMsg string
	isBg    bool
	bgMsg   string
	bgErr   bool
}

type uiFonts struct {
	hero    uintptr
	title   uintptr
	value   uintptr
	body    uintptr
	semi    uintptr
	small   uintptr
	kicker  uintptr
	caption uintptr
}

func (f *uiFonts) free() {
	for _, h := range []*uintptr{&f.hero, &f.title, &f.value, &f.body, &f.semi, &f.small, &f.kicker, &f.caption} {
		if *h != 0 {
			_, _, _ = procDeleteObject.Call(*h)
			*h = 0
		}
	}
}

type dibSurface struct {
	hdc  uintptr
	hBmp uintptr
	old  uintptr
	buf  pixelBuf
}

func (d *dibSurface) ensure(refDC uintptr, w, h int) bool {
	if w <= 0 || h <= 0 {
		return false
	}
	if d.hdc != 0 && d.buf.w == w && d.buf.h == h {
		return true
	}
	d.free()
	hdc, _, _ := procCreateCompatDC.Call(refDC)
	if hdc == 0 {
		return false
	}
	var bi bitmapInfo
	bi.Header = bitmapInfoHeader{
		BiSize:        uint32(unsafe.Sizeof(bitmapInfoHeader{})),
		BiWidth:       int32(w),
		BiHeight:      int32(-h), // top-down
		BiPlanes:      1,
		BiBitCount:    32,
		BiCompression: biRGB,
	}
	var bits unsafe.Pointer
	hBmp, _, _ := procCreateDIBSection.Call(hdc, uintptr(unsafe.Pointer(&bi)), dibRGBColors, uintptr(unsafe.Pointer(&bits)), 0, 0)
	if hBmp == 0 || bits == nil {
		_, _, _ = procDeleteDC.Call(hdc)
		return false
	}
	old, _, _ := procSelectObject.Call(hdc, hBmp)
	d.hdc = hdc
	d.hBmp = hBmp
	d.old = old
	d.buf = pixelBuf{
		w:   w,
		h:   h,
		pix: unsafe.Slice((*uint32)(bits), w*h),
	}
	return true
}

func (d *dibSurface) free() {
	if d.hdc != 0 {
		if d.old != 0 {
			_, _, _ = procSelectObject.Call(d.hdc, d.old)
			d.old = 0
		}
		_, _, _ = procDeleteDC.Call(d.hdc)
		d.hdc = 0
	}
	if d.hBmp != 0 {
		_, _, _ = procDeleteObject.Call(d.hBmp)
		d.hBmp = 0
	}
	d.buf = pixelBuf{}
}

type trayApp struct {
	pipeName      string
	bootstrapNote string
	hWnd          uintptr
	hIcon         uintptr
	hCursorArrow  uintptr
	hCursorHand   uintptr

	editCap     uintptr
	editRenewal uintptr
	editBrush   uintptr

	fonts   uiFonts
	surface dibSurface
	palette uiPalette
	dpi     int

	buttons       []hitBtn
	hoverID       int
	pressID       int
	trackingMouse bool
	showDetails   bool

	dashCancel context.CancelFunc
	dashURL    string

	lastStatus *ipc.StatusPayload
	lastTop    []ipc.TopProcessEntry
	lastErr    string
	capNote    string
	renNote    string
	toast      string
	toastErr   bool
	toastUntil time.Time

	inFlight atomic.Bool
	mu       sync.Mutex
	pending  []ipcOutcome
}

var activeTray *trayApp

func runTray(pipeName string, startOpen bool, bootstrapNote string) error {
	debug.SetGCPercent(20)
	debug.SetMemoryLimit(trayMemoryLimit)

	mutexPtr := utf16Ptr(trayMutexName)
	hMutex, _, lastErr := procCreateMutexW.Call(0, 0, uintptr(unsafe.Pointer(mutexPtr)))
	if hMutex == 0 {
		return fmt.Errorf("CreateMutexW failed: %w", lastErr)
	}
	defer func() { _ = windows.CloseHandle(windows.Handle(hMutex)) }()
	if lastErr == errAlreadyExists {
		existing, _, _ := procFindWindowW.Call(uintptr(unsafe.Pointer(utf16Ptr(trayWindowClass))), 0)
		if existing != 0 {
			_, _, _ = procShowWindow.Call(existing, swRestore)
			_, _, _ = procSetForegroundWin.Call(existing)
		}
		return nil
	}

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	activeTray = &trayApp{
		pipeName:      pipeName,
		bootstrapNote: bootstrapNote,
		palette:       paletteForDarkMode(isWin11DarkMode()),
		dpi:           96,
	}
	defer func() { activeTray = nil }()
	return activeTray.run(startOpen)
}

func (a *trayApp) run(startOpen bool) error {
	hInst, _, _ := procGetModuleHandleW.Call(0)
	a.hCursorArrow, _, _ = procLoadCursorW.Call(0, idcArrow)
	a.hCursorHand, _, _ = procLoadCursorW.Call(0, idcHand)
	a.hIcon = createBrandIcon()
	defer func() {
		if a.hIcon != 0 {
			_, _, _ = procDestroyIcon.Call(a.hIcon)
		}
	}()

	className := utf16Ptr(trayWindowClass)
	wc := wndClassExW{
		CbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
		LpfnWndProc:   syscall.NewCallback(trayWndProc),
		HInstance:     hInst,
		HIcon:         a.hIcon,
		HCursor:       a.hCursorArrow,
		HbrBackground: 0,
		LpszClassName: className,
		HIconSm:       a.hIcon,
	}
	if atom, _, err := procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc))); atom == 0 {
		return fmt.Errorf("RegisterClassExW failed: %w", err)
	}

	style := uint32(wsOverlapped | wsCaption | wsSysMenu | wsMinimizeBox | wsClipChild)
	var wr = rect{0, 0, clientW, clientH}
	_, _, _ = procAdjustWindowRectEx.Call(uintptr(unsafe.Pointer(&wr)), uintptr(style), 0, 0)
	winW := int(wr.Right - wr.Left)
	winH := int(wr.Bottom - wr.Top)
	x, y := centeredPos(winW, winH)

	hWnd, _, err := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(className)),
		uintptr(unsafe.Pointer(utf16Ptr("FiberSaver"))),
		uintptr(style),
		uintptr(x), uintptr(y), uintptr(winW), uintptr(winH),
		0, 0, hInst, 0,
	)
	if hWnd == 0 {
		return fmt.Errorf("CreateWindowExW failed: %w", err)
	}
	a.hWnd = hWnd
	a.dpi = windowDPI(hWnd)
	if a.dpi != 96 {
		sw, sh := a.outerSizeForClient()
		nx, ny := centeredPos(sw, sh)
		_, _, _ = procSetWindowPos.Call(hWnd, 0, uintptr(nx), uintptr(ny), uintptr(sw), uintptr(sh), swpNoZ|swpNoAct)
	}

	a.applyDWMTheme()
	a.rebuildFontsAndBrushes()
	a.createInputs(hInst)
	a.layoutInputs()

	defer func() {
		a.surface.free()
		a.fonts.free()
		if a.editBrush != 0 {
			_, _, _ = procDeleteObject.Call(a.editBrush)
			a.editBrush = 0
		}
		if a.dashCancel != nil {
			a.dashCancel()
		}
	}()

	if !a.updateTrayIcon(nimAdd, "FiberSaver: connecting...") {
		return fmt.Errorf("Shell_NotifyIconW(NIM_ADD) failed")
	}
	defer a.deleteTrayIcon()

	a.dispatchIPC(ipc.Request{Cmd: "status"}, true, "")
	_, _, _ = procSetTimer.Call(a.hWnd, idTimerPoll, 5000, 0)
	defer procKillTimer.Call(a.hWnd, idTimerPoll)

	if startOpen {
		_, _, _ = procShowWindow.Call(a.hWnd, swShow)
		_, _, _ = procSetForegroundWin.Call(a.hWnd)
		a.invalidate()
		debug.FreeOSMemory()
	} else {
		trimWorkingSet()
	}

	var m msg
	for {
		ret, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(ret) <= 0 {
			break
		}
		if m.Message == wmKeyDown {
			if m.WParam == vkEscape {
				a.hideToTray()
				continue
			}
			if m.WParam == vkF5 {
				a.dispatchIPC(ipc.Request{Cmd: "status"}, true, "")
				continue
			}
			if m.WParam == vkReturn {
				if m.HWnd == a.editCap {
					a.saveCapFromEdit()
					continue
				}
				if m.HWnd == a.editRenewal {
					a.saveRenewalFromEdit()
					continue
				}
			}
			if m.WParam == vkTab {
				if m.HWnd == a.editCap {
					_, _, _ = procSetFocus.Call(a.editRenewal)
					continue
				}
				if m.HWnd == a.editRenewal {
					_, _, _ = procSetFocus.Call(a.editCap)
					continue
				}
			}
		}
		_, _, _ = procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		_, _, _ = procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}
	return nil
}

func (a *trayApp) scale(px int) int {
	if a.dpi <= 0 || a.dpi == 96 {
		return px
	}
	return (px * a.dpi) / 96
}

func (a *trayApp) outerSizeForClient() (int, int) {
	style := uint32(wsOverlapped | wsCaption | wsSysMenu | wsMinimizeBox | wsClipChild)
	wr := rect{0, 0, int32(a.scale(clientW)), int32(a.scale(clientH))}
	_, _, _ = procAdjustWindowRectEx.Call(uintptr(unsafe.Pointer(&wr)), uintptr(style), 0, 0)
	return int(wr.Right - wr.Left), int(wr.Bottom - wr.Top)
}

func (a *trayApp) applyDWMTheme() {
	if a.hWnd == 0 {
		return
	}
	var dark int32
	if a.palette.dark {
		dark = 1
	}
	var round int32 = dwmRoundCorners
	capCol := a.palette.captionBg
	txtCol := a.palette.captionFg
	bordCol := a.palette.borderCol
	_, _, _ = procDwmSetWindowAttr.Call(a.hWnd, dwmDarkMode, uintptr(unsafe.Pointer(&dark)), 4)
	_, _, _ = procDwmSetWindowAttr.Call(a.hWnd, dwmCornerPref, uintptr(unsafe.Pointer(&round)), 4)
	_, _, _ = procDwmSetWindowAttr.Call(a.hWnd, dwmCaptionColor, uintptr(unsafe.Pointer(&capCol)), 4)
	_, _, _ = procDwmSetWindowAttr.Call(a.hWnd, dwmTextColor, uintptr(unsafe.Pointer(&txtCol)), 4)
	_, _, _ = procDwmSetWindowAttr.Call(a.hWnd, dwmBorderColor, uintptr(unsafe.Pointer(&bordCol)), 4)
}

func (a *trayApp) rebuildFontsAndBrushes() {
	oldFonts := a.fonts
	nextFonts := uiFonts{
		hero:    makeFont(a.scale(29), fwBold, "Segoe UI"),
		title:   makeFont(a.scale(18), fwBold, "Segoe UI"),
		value:   makeFont(a.scale(21), fwNormal, "Segoe UI Semibold"),
		semi:    makeFont(a.scale(13), fwNormal, "Segoe UI Semibold"),
		body:    makeFont(a.scale(13), fwNormal, "Segoe UI"),
		small:   makeFont(a.scale(12), fwNormal, "Segoe UI"),
		kicker:  makeFont(a.scale(10), fwNormal, "Segoe UI Semibold"),
		caption: makeFont(a.scale(11), fwNormal, "Segoe UI Semibold"),
	}
	a.fonts = nextFonts
	if a.editCap != 0 {
		_, _, _ = procSendMessageW.Call(a.editCap, wmSetFont, a.fonts.body, 1)
	}
	if a.editRenewal != 0 {
		_, _, _ = procSendMessageW.Call(a.editRenewal, wmSetFont, a.fonts.body, 1)
	}
	// Free old HFONTs only after live EDIT controls switch to the new font handle.
	oldFonts.free()
	if a.editBrush != 0 {
		_, _, _ = procDeleteObject.Call(a.editBrush)
	}
	a.editBrush, _, _ = procCreateSolidBrush.Call(uintptr(a.palette.inputBg.colorRef()))
}

func (a *trayApp) createInputs(hInst uintptr) {
	style := uintptr(wsChild | wsVisible | wsTabStop | esAutoHScroll)
	a.editCap, _, _ = procCreateWindowExW.Call(
		0, uintptr(unsafe.Pointer(utf16Ptr("EDIT"))), 0, style,
		0, 0, 10, 10, a.hWnd, idEditCap, hInst, 0,
	)
	a.editRenewal, _, _ = procCreateWindowExW.Call(
		0, uintptr(unsafe.Pointer(utf16Ptr("EDIT"))), 0, style,
		0, 0, 10, 10, a.hWnd, idEditRenewal, hInst, 0,
	)
	_, _, _ = procSendMessageW.Call(a.editCap, wmSetFont, a.fonts.body, 1)
	_, _, _ = procSendMessageW.Call(a.editRenewal, wmSetFont, a.fonts.body, 1)
	_, _, _ = procSendMessageW.Call(a.editCap, emSetCueBanner, 1, uintptr(unsafe.Pointer(utf16Ptr("e.g. 150"))))
	_, _, _ = procSendMessageW.Call(a.editRenewal, emSetCueBanner, 1, uintptr(unsafe.Pointer(utf16Ptr("1-31"))))
}

func (a *trayApp) layoutInputs() {
	if a.editCap != 0 {
		_, _, _ = procMoveWindow.Call(a.editCap,
			uintptr(a.scale(91)), uintptr(a.scale(282)),
			uintptr(a.scale(58)), uintptr(a.scale(17)), 1)
	}
	if a.editRenewal != 0 {
		_, _, _ = procMoveWindow.Call(a.editRenewal,
			uintptr(a.scale(319)), uintptr(a.scale(282)),
			uintptr(a.scale(34)), uintptr(a.scale(17)), 1)
	}
}

func (a *trayApp) hideToTray() {
	_, _, _ = procShowWindow.Call(a.hWnd, swHide)
	a.surface.free()
	trimWorkingSet()
}

func (a *trayApp) invalidate() {
	if a.hWnd != 0 {
		_, _, _ = procInvalidateRect.Call(a.hWnd, 0, 0)
	}
}

func (a *trayApp) dispatchIPC(req ipc.Request, fetchTop bool, doneMsg string) bool {
	if !a.inFlight.CompareAndSwap(false, true) {
		return false
	}
	pipe := a.pipeName
	hWnd := a.hWnd
	timeout := 1500 * time.Millisecond
	if req.Cmd != "status" && req.Cmd != "top_processes" {
		timeout = 3500 * time.Millisecond
	}
	go func() {
		defer a.inFlight.Store(false)
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		resp, err := ipc.Call(ctx, pipe, req)
		cancel()

		var top []ipc.TopProcessEntry
		if fetchTop && err == nil && resp.OK {
			tctx, tcancel := context.WithTimeout(context.Background(), 1000*time.Millisecond)
			tresp, terr := ipc.Call(tctx, pipe, ipc.Request{Cmd: "top_processes"})
			tcancel()
			if terr == nil && tresp.OK {
				top = tresp.TopProcesses
			}
		}

		a.mu.Lock()
		a.pending = append(a.pending, ipcOutcome{resp: resp, top: top, err: err, doneMsg: doneMsg})
		a.mu.Unlock()
		_, _, _ = procPostMessageW.Call(hWnd, wmAppIPCResult, 0, 0)
	}()
	return true
}

func (a *trayApp) postBgToast(msg string, isErr bool) {
	if a.hWnd == 0 {
		return
	}
	a.mu.Lock()
	a.pending = append(a.pending, ipcOutcome{isBg: true, bgMsg: msg, bgErr: isErr})
	a.mu.Unlock()
	_, _, _ = procPostMessageW.Call(a.hWnd, wmAppIPCResult, 0, 0)
}

func (a *trayApp) sendAction(req ipc.Request, fetchTop bool, pendingMsg, doneMsg string) {
	if !a.dispatchIPC(req, fetchTop, doneMsg) {
		a.setToast("Busy, try again", true, 3*time.Second)
		a.invalidate()
		return
	}
	if pendingMsg != "" {
		a.setToast(pendingMsg, false, 0)
	}
	a.invalidate()
}

func (a *trayApp) applyPendingOutcome() {
	a.mu.Lock()
	if len(a.pending) == 0 {
		a.mu.Unlock()
		return
	}
	items := make([]ipcOutcome, len(a.pending))
	copy(items, a.pending)
	a.pending = a.pending[:0]
	a.mu.Unlock()
	for _, out := range items {
		if out.isBg {
			a.setToast(out.bgMsg, out.bgErr, 5*time.Second)
			a.invalidate()
			continue
		}
		a.applyResponse(out.resp, out.top, out.err, out.doneMsg)
	}
}

func (a *trayApp) setToast(msg string, isErr bool, ttl time.Duration) {
	a.toast = msg
	a.toastErr = isErr
	if ttl > 0 {
		a.toastUntil = time.Now().Add(ttl)
	} else {
		a.toastUntil = time.Time{}
	}
}

func (a *trayApp) applyResponse(resp ipc.Response, top []ipc.TopProcessEntry, err error, doneMsg string) {
	if err != nil || !resp.OK || resp.Status == nil {
		if err == nil && !resp.OK && resp.Error != "" && a.lastStatus != nil {
			msg := resp.Error
			if strings.Contains(msg, "administrator privileges required") {
				msg = "Admin required"
			}
			a.setToast(msg, true, 5*time.Second)
			a.invalidate()
			return
		}
		a.lastStatus = nil
		a.lastTop = nil
		if err == nil && resp.Error != "" {
			a.lastErr = resp.Error
		} else {
			a.lastErr = "Service stopped"
		}
		devLogTrayStatus(nil, err)
		a.setToast("", false, 0)
		a.updateTrayIcon(nimModify, "FiberSaver: service stopped")
		a.invalidate()
		return
	}

	st := resp.Status
	a.lastStatus = st
	devLogTrayStatus(st, nil)
	a.lastErr = ""
	if top != nil {
		a.lastTop = aggregateTopApps(top)
	}
	if doneMsg != "" {
		a.setToast(doneMsg, false, 4*time.Second)
	} else if !a.toastUntil.IsZero() && time.Now().After(a.toastUntil) {
		a.toast = ""
		a.toastErr = false
		a.toastUntil = time.Time{}
	}

	focus, _, _ := procGetFocus.Call()
	if focus != a.editCap {
		capGB := float64(st.CapBytes) / 1_000_000_000
		_, _, _ = procSendMessageW.Call(a.editCap, emSetCueBanner, 1, uintptr(unsafe.Pointer(utf16Ptr(fmt.Sprintf("%.0f", capGB)))))
	}
	if focus != a.editRenewal && st.RenewalDay >= 1 {
		_, _, _ = procSendMessageW.Call(a.editRenewal, emSetCueBanner, 1, uintptr(unsafe.Pointer(utf16Ptr(strconv.Itoa(st.RenewalDay)))))
	}

	state := "Active"
	if st.PauseForGames {
		state = "Paused"
	}
	savedTip := ""
	if st.Savings != nil {
		savedTip = fmt.Sprintf(" | ~%s (%.1f%%) saved", fmtBytesShort(st.Savings.TotalSavedEstBytes), st.Savings.EffectiveAvoidedPct)
	}
	a.updateTrayIcon(nimModify, fmt.Sprintf("FiberSaver: %s | %.1f%% used%s", state, st.PercentUsed, savedTip))
	a.invalidate()
}

func (a *trayApp) saveCapFromEdit() {
	raw := strings.TrimSpace(getWindowText(a.editCap))
	val, err := strconv.ParseFloat(raw, 64)
	if err != nil || math.IsNaN(val) || math.IsInf(val, 0) || val < 0.1 || val > 100000 {
		a.capNote = "0.1-100000"
		a.setToast("Enter cap 0.1 to 100000 GB", true, 4*time.Second)
		a.invalidate()
		return
	}
	a.capNote = ""
	if !a.dispatchIPC(ipc.Request{Cmd: "set_cap_gb", CapGB: val}, false, fmt.Sprintf("Cap saved: %.1f GB", val)) {
		a.setToast("Busy, try again", true, 3*time.Second)
		a.invalidate()
		return
	}
	a.setToast(fmt.Sprintf("Saving cap %.1f GB...", val), false, 0)
	setText(a.editCap, "")
	_, _, _ = procSetFocus.Call(a.hWnd)
	a.invalidate()
}

func (a *trayApp) saveRenewalFromEdit() {
	raw := strings.TrimSpace(getWindowText(a.editRenewal))
	val, err := strconv.Atoi(raw)
	if err != nil || val < 1 || val > 31 {
		a.renNote = "1-31"
		a.setToast("Enter renewal day 1 to 31", true, 4*time.Second)
		a.invalidate()
		return
	}
	a.renNote = ""
	if !a.dispatchIPC(ipc.Request{Cmd: "set_renewal_day", RenewalDay: val}, false, fmt.Sprintf("Renewal day saved: %d", val)) {
		a.setToast("Busy, try again", true, 3*time.Second)
		a.invalidate()
		return
	}
	a.setToast(fmt.Sprintf("Saving renewal day %d...", val), false, 0)
	setText(a.editRenewal, "")
	_, _, _ = procSetFocus.Call(a.hWnd)
	a.invalidate()
}

func (a *trayApp) onPaint() {
	var ps paintStruct
	hdc, _, _ := procBeginPaint.Call(a.hWnd, uintptr(unsafe.Pointer(&ps)))
	if hdc == 0 {
		return
	}
	defer procEndPaint.Call(a.hWnd, uintptr(unsafe.Pointer(&ps)))

	var cr rect
	_, _, _ = procGetClientRect.Call(a.hWnd, uintptr(unsafe.Pointer(&cr)))
	cw, ch := int(cr.Right-cr.Left), int(cr.Bottom-cr.Top)
	if !a.surface.ensure(hdc, cw, ch) {
		return
	}

	a.render(cw, ch)
	_, _, _ = procBitBlt.Call(hdc, 0, 0, uintptr(cw), uintptr(ch), a.surface.hdc, 0, 0, srcCopy)
}

func (a *trayApp) regBtn(id, x, y, w, h int) (int, int, int, int) {
	sx, sy, sw, sh := a.scale(x), a.scale(y), a.scale(w), a.scale(h)
	a.buttons = append(a.buttons, hitBtn{
		id:   id,
		rect: rect{int32(sx), int32(sy), int32(sx + sw), int32(sy + sh)},
	})
	return sx, sy, sw, sh
}

func (a *trayApp) drawText(x, y, w, h int, text string, font uintptr, col rgba, flags uint32) {
	if text == "" || w <= 0 || h <= 0 {
		return
	}
	oldFont, _, _ := procSelectObject.Call(a.surface.hdc, font)
	if oldFont != 0 {
		defer procSelectObject.Call(a.surface.hdc, oldFont)
	}
	_, _, _ = procSetBkMode.Call(a.surface.hdc, transparent)
	_, _, _ = procSetTextColor.Call(a.surface.hdc, uintptr(col.colorRef()))
	rc := rect{int32(x), int32(y), int32(x + w), int32(y + h)}
	u, err := windows.UTF16FromString(text)
	if err == nil && len(u) > 0 {
		_, _, _ = procDrawTextW.Call(a.surface.hdc, uintptr(unsafe.Pointer(&u[0])), uintptr(len(u)-1), uintptr(unsafe.Pointer(&rc)), uintptr(flags|dtNoPrefix))
	}
}

func (a *trayApp) measureTextWidth(text string, font uintptr) int {
	if text == "" {
		return 0
	}
	oldFont, _, _ := procSelectObject.Call(a.surface.hdc, font)
	if oldFont != 0 {
		defer procSelectObject.Call(a.surface.hdc, oldFont)
	}
	var sz sizeStruct
	u, err := windows.UTF16FromString(text)
	if err == nil && len(u) > 1 {
		_, _, _ = procGetTextExtentPt32.Call(a.surface.hdc, uintptr(unsafe.Pointer(&u[0])), uintptr(len(u)-1), uintptr(unsafe.Pointer(&sz)))
	}
	return int(sz.CX)
}

func (a *trayApp) drawPillButton(id, x, y, w, h int, label string, active, warnActive bool, dotCol rgba) {
	sx, sy, sw, sh := a.regBtn(id, x, y, w, h)
	p := a.palette
	b := &a.surface.buf
	hovered := a.hoverID == id
	pressed := a.pressID == id

	bg := p.btnBg
	bord := p.btnBorder
	fg := p.text
	if active {
		if warnActive {
			bg = p.warnBg
			bord = p.warn
			fg = p.warn
		} else {
			bg = p.accentDim
			bord = p.accent
			fg = p.accent
			if p.dark {
				fg = p.accentHi
			}
		}
	}
	if hovered && !pressed {
		if active {
			bord = p.accentHi
			if warnActive {
				bord = p.warn
			}
		} else {
			bg = p.btnHover
		}
	}
	if pressed && !active {
		bg = p.btnPress
	}
	b.drawRoundRect(sx, sy, sw, sh, a.scale(7), bg, bg, bord, 1.0)
	if dotCol.a > 0 {
		dr := float64(a.scale(3)) + 0.3
		dotGap := a.scale(13)
		tw := a.measureTextWidth(label, a.fonts.semi)
		groupW := dotGap + tw
		if groupW > sw-a.scale(14) {
			groupW = sw - a.scale(14)
		}
		gx := sx + (sw-groupW)/2
		b.fillCircle(float64(gx+a.scale(3)), float64(sy)+float64(sh)*0.5, dr, dotCol)
		a.drawText(gx+dotGap, sy, sw-(gx-sx)-dotGap-a.scale(6), sh, label, a.fonts.semi, fg, dtLeft|dtVCenter|dtSingleLine|dtEndEllipsis)
	} else {
		a.drawText(sx+a.scale(6), sy, sw-a.scale(12), sh, label, a.fonts.semi, fg, dtCenter|dtVCenter|dtSingleLine|dtEndEllipsis)
	}
}

func (a *trayApp) drawCard(x, y, w, h int, hero bool) {
	sx, sy, sw, sh := a.scale(x), a.scale(y), a.scale(w), a.scale(h)
	p := a.palette
	b := &a.surface.buf
	rad := a.scale(12)
	if !p.dark {
		b.drawSoftShadow(sx, sy+a.scale(1), sw, sh, rad, a.scale(5), 14)
	}
	if hero {
		b.drawRoundRect(sx, sy, sw, sh, rad, p.heroStart, p.heroEnd, p.heroBorder, 1.0)
	} else {
		b.drawRoundRect(sx, sy, sw, sh, rad, p.card, p.card, p.cardBorder, 1.0)
	}
}

func (a *trayApp) render(cw, ch int) {
	a.buttons = a.buttons[:0]
	p := a.palette
	b := &a.surface.buf
	b.fill(p.bg)

	st := a.lastStatus

	// 1. Header
	b.drawBrandMark(a.scale(18), a.scale(16), a.scale(34), p.dark)
	titleText := "FiberSaver"
	subText := "v" + service.Version + "  ·  Connecting..."
	statusLabel := "Connecting"
	statusCol := p.textMuted
	statusBg := p.pillBg
	if st != nil {
		if st.Version != "" && st.Version != service.Version {
			subText = fmt.Sprintf("Restart needed (v%s vs v%s)", service.Version, st.Version)
		} else {
			subText = fmt.Sprintf("v%s  ·  Up %s", service.Version, ipc.FormatUptime(st.UptimeSeconds))
		}
		if st.PauseForGames {
			statusLabel = "Paused"
			statusCol = p.warn
			statusBg = p.warnBg
		} else if !st.DefenderOK || (st.Version != "" && st.Version != service.Version) {
			statusLabel = "Needs Attention"
			statusCol = p.warn
			statusBg = p.warnBg
		} else {
			statusLabel = "Saving"
			statusCol = p.accent
			if p.dark {
				statusCol = p.accentHi
			}
			statusBg = p.accentDim
		}
	} else if a.lastErr != "" {
		subText = "v" + service.Version + "  ·  " + a.lastErr
		statusLabel = "Off"
		statusCol = p.danger
		statusBg = p.dangerBg
	}
	a.drawText(a.scale(62), a.scale(13), a.scale(250), a.scale(24), titleText, a.fonts.title, p.text, dtLeft|dtVCenter|dtSingleLine)
	a.drawText(a.scale(62), a.scale(36), a.scale(256), a.scale(18), subText, a.fonts.small, p.textMuted, dtLeft|dtVCenter|dtSingleLine|dtEndEllipsis)

	// Status pill (sized cleanly to its content)
	sDotGap := a.scale(11)
	sTextW := a.measureTextWidth(statusLabel, a.fonts.caption)
	pw := sDotGap + sTextW + a.scale(20)
	if pw < a.scale(68) {
		pw = a.scale(68)
	}
	px := a.scale(412) - pw
	py := a.scale(21)
	ph := a.scale(26)
	b.drawRoundRect(px, py, pw, ph, a.scale(13), statusBg, statusBg, rgba{}, 0)
	sgx := px + (pw-(sDotGap+sTextW))/2
	b.fillCircle(float64(sgx+a.scale(3)), float64(py)+float64(ph)*0.5, float64(a.scale(3)), statusCol)
	a.drawText(sgx+sDotGap, py, sTextW+a.scale(4), ph, statusLabel, a.fonts.caption, statusCol, dtLeft|dtVCenter|dtSingleLine)

	// Dashboard button
	a.drawPillButton(idBtnDash, 420, 20, 102, 28, "Dashboard", false, false, rgba{})

	// 2. Hero Savings Card
	a.drawCard(18, 66, 504, 110, true)
	a.drawText(a.scale(34), a.scale(76), a.scale(200), a.scale(16), "ESTIMATED SAVED", a.fonts.kicker, p.accent, dtLeft|dtVCenter|dtSingleLine)

	heroBadge := "EXACT + EST"
	heroBadgeCol := p.accent
	heroBadgeBg := p.accentDim
	savedMain := "~0.0 MB"
	savedSub := "waiting for service"
	dnsBlockedStr := "0"
	videoPacedStr := "0.0 MB"
	lanExclStr := "0.0 MB"
	if st != nil && st.Savings != nil {
		sv := st.Savings
		savedMain = "~" + fmtBytesShort(sv.TotalSavedEstBytes)
		savedSub = fmt.Sprintf("%.2f%% of cap  ·  %.1f%% avoided", sv.QuotaSavedPct, sv.EffectiveAvoidedPct)
		dnsBlockedStr = fmtCommas(sv.DNSBlockedCount)
		videoPacedStr = fmtBytesShort(sv.VideoPacedBytes)
		lanExclStr = fmtBytesShort(sv.LANExcludedBytes)
		if sv.ActiveVideoTunnels > 0 {
			heroBadge = fmt.Sprintf("LIVE %.1f Mbps", sv.VideoLiveMbps)
		} else if sv.RateState == "idle" {
			heroBadge = "IDLE · SHIELDING"
		} else if sv.RateState == "saving" {
			heroBadge = fmt.Sprintf("SAVING ~%s/m", fmtBytesShort(uint64(sv.SavedBytesPerMin)))
		} else if sv.RateState == "using" {
			heroBadge = fmt.Sprintf("USED %s/m", fmtBytesShort(uint64(sv.UsedBytesPerMin)))
		}
	} else if st == nil && a.lastErr != "" {
		savedMain = "Offline"
		savedSub = "start FiberSaver service to resume tracking"
		heroBadge = "OFFLINE"
		heroBadgeCol = p.danger
		heroBadgeBg = p.dangerBg
	}

	bw := a.measureTextWidth(heroBadge, a.fonts.kicker) + a.scale(18)
	bx := a.scale(506) - bw
	by := a.scale(75)
	b.drawRoundRect(bx, by, bw, a.scale(18), a.scale(9), heroBadgeBg, heroBadgeBg, rgba{}, 0)
	a.drawText(bx, by, bw, a.scale(18), heroBadge, a.fonts.kicker, heroBadgeCol, dtCenter|dtVCenter|dtSingleLine)

	mainW := a.measureTextWidth(savedMain, a.fonts.hero)
	a.drawText(a.scale(34), a.scale(93), mainW+a.scale(8), a.scale(36), savedMain, a.fonts.hero, p.text, dtLeft|dtVCenter|dtSingleLine)
	subX := a.scale(34) + mainW + a.scale(14)
	a.drawText(subX, a.scale(102), a.scale(506)-subX, a.scale(22), savedSub, a.fonts.body, p.textMuted, dtLeft|dtVCenter|dtSingleLine|dtEndEllipsis)

	b.fillHLine(a.scale(34), a.scale(136), a.scale(472), p.heroBorder)
	a.drawText(a.scale(34), a.scale(142), a.scale(150), a.scale(15), "Ads Blocked", a.fonts.small, p.textMuted, dtLeft|dtVCenter|dtSingleLine)
	a.drawText(a.scale(34), a.scale(156), a.scale(150), a.scale(17), dnsBlockedStr, a.fonts.semi, p.text, dtLeft|dtVCenter|dtSingleLine)

	a.drawText(a.scale(194), a.scale(142), a.scale(150), a.scale(15), "Video Slowed", a.fonts.small, p.textMuted, dtLeft|dtVCenter|dtSingleLine)
	a.drawText(a.scale(194), a.scale(156), a.scale(150), a.scale(17), videoPacedStr, a.fonts.semi, p.text, dtLeft|dtVCenter|dtSingleLine)

	a.drawText(a.scale(354), a.scale(142), a.scale(150), a.scale(15), "Local Excluded", a.fonts.small, p.textMuted, dtLeft|dtVCenter|dtSingleLine)
	a.drawText(a.scale(354), a.scale(156), a.scale(150), a.scale(17), lanExclStr, a.fonts.semi, p.text, dtLeft|dtVCenter|dtSingleLine)

	// 3. Monthly Quota Card
	a.drawCard(18, 186, 504, 126, false)
	a.drawText(a.scale(34), a.scale(197), a.scale(140), a.scale(15), "MONTHLY QUOTA", a.fonts.kicker, p.textSubtle, dtLeft|dtVCenter|dtSingleLine)

	cycleStr := "Day 1 cycle"
	quotaStr := "0.000 / 0.0 GB"
	pct := 0.0
	pctCol := p.accent
	pctBg := p.accentDim
	if st != nil {
		if st.DaysLeft > 0 {
			bLbl := "Safe"
			if st.BudgetLevel == "save_hard" {
				bLbl = "Save hard"
			} else if st.BudgetLevel == "slow_down" {
				bLbl = "Slow down"
			}
			cycleStr = fmt.Sprintf("%s: %.1f GB/d  ·  %dd left", bLbl, float64(st.DailyAllowanceBytes)/1_000_000_000, st.DaysLeft)
			if st.RunsOutEarlyDays > 0 {
				cycleStr = fmt.Sprintf("%s  ·  short %dd", cycleStr, st.RunsOutEarlyDays)
			}
			if st.HourlyBurnGB >= 0.2 {
				cycleStr = fmt.Sprintf("%.1f GB/hr  ·  %s", st.HourlyBurnGB, cycleStr)
			}
			if st.NetworkTier == "mobile_hotspot" {
				cycleStr = "Hotspot  ·  " + cycleStr
			}
		} else if st.RenewalDay > 0 {
			cycleStr = fmt.Sprintf("%s to %s  ·  Day %d", st.CycleStart, st.CycleEnd, st.RenewalDay)
		} else {
			cycleStr = fmt.Sprintf("%s to %s", st.CycleStart, st.CycleEnd)
		}
		usedGB := float64(st.UsedBytes) / 1_000_000_000
		capGB := float64(st.CapBytes) / 1_000_000_000
		quotaStr = fmt.Sprintf("%.3f / %.1f GB", usedGB, capGB)
		pct = st.PercentUsed
		if pct >= 90 {
			pctCol = p.danger
			pctBg = p.dangerBg
		} else if pct >= 75 {
			pctCol = p.warn
			pctBg = p.warnBg
		} else if p.dark {
			pctCol = p.accentHi
		}
	}
	a.drawText(a.scale(180), a.scale(196), a.scale(326), a.scale(16), cycleStr, a.fonts.small, p.textMuted, dtRight|dtVCenter|dtSingleLine)
	a.drawText(a.scale(34), a.scale(214), a.scale(380), a.scale(28), quotaStr, a.fonts.value, p.text, dtLeft|dtVCenter|dtSingleLine)

	pctLabel := fmt.Sprintf("%.1f%%", pct)
	pw2 := a.measureTextWidth(pctLabel, a.fonts.semi) + a.scale(18)
	b.drawRoundRect(a.scale(506)-pw2, a.scale(218), pw2, a.scale(22), a.scale(11), pctBg, pctBg, rgba{}, 0)
	a.drawText(a.scale(506)-pw2, a.scale(218), pw2, a.scale(22), pctLabel, a.fonts.semi, pctCol, dtCenter|dtVCenter|dtSingleLine)

	// Progress track + fill
	barX, barY, barW, barH := a.scale(34), a.scale(249), a.scale(472), a.scale(10)
	b.drawRoundRect(barX, barY, barW, barH, barH/2, p.trackBg, p.trackBg, rgba{}, 0)
	if pct > 0 {
		clamped := pct
		if clamped > 100 {
			clamped = 100
		}
		fw := int(float64(barW) * (clamped / 100.0))
		if fw < barH {
			fw = barH
		}
		fStart, fEnd := p.accent, p.accentHi
		if pct >= 90 {
			fStart, fEnd = p.danger, p.danger
		} else if pct >= 75 {
			fStart, fEnd = p.warn, p.warn
		}
		b.drawRoundRect(barX, barY, fw, barH, barH/2, fStart, fEnd, rgba{}, 0)
	}

	b.fillHLine(a.scale(34), a.scale(268), a.scale(472), p.divider)

	// Inline Cap GB + Renewal Day inputs
	focus, _, _ := procGetFocus.Call()
	a.drawText(a.scale(34), a.scale(276), a.scale(50), a.scale(26), "Cap GB", a.fonts.small, p.textMuted, dtLeft|dtVCenter|dtSingleLine)
	capBord := p.inputBord
	if focus == a.editCap {
		capBord = p.inputFocus
	}
	b.drawRoundRect(a.scale(84), a.scale(277), a.scale(72), a.scale(26), a.scale(6), p.inputBg, p.inputBg, capBord, 1.0)
	a.drawPillButton(idBtnSaveCap, 162, 277, 54, 26, "Save", false, false, rgba{})

	a.drawText(a.scale(244), a.scale(276), a.scale(66), a.scale(26), "Renew day", a.fonts.small, p.textMuted, dtLeft|dtVCenter|dtSingleLine)
	renBord := p.inputBord
	if focus == a.editRenewal {
		renBord = p.inputFocus
	}
	b.drawRoundRect(a.scale(312), a.scale(277), a.scale(48), a.scale(26), a.scale(6), p.inputBg, p.inputBg, renBord, 1.0)
	a.drawPillButton(idBtnSaveRen, 366, 277, 54, 26, "Save", false, false, rgba{})

	inlineNote := "Enter saves"
	inlineCol := p.textSubtle
	if a.capNote != "" {
		inlineNote = a.capNote
		inlineCol = p.warn
	} else if a.renNote != "" {
		inlineNote = a.renNote
		inlineCol = p.warn
	}
	a.drawText(a.scale(424), a.scale(276), a.scale(82), a.scale(26), inlineNote, a.fonts.small, inlineCol, dtRight|dtVCenter|dtSingleLine)

	// 4. Controls Card
	a.drawCard(18, 322, 504, 104, false)
	a.drawText(a.scale(34), a.scale(332), a.scale(100), a.scale(15), "CONTROLS", a.fonts.kicker, p.textSubtle, dtLeft|dtVCenter|dtSingleLine)

	dnsOn := st != nil && st.DNSActive
	pacOn := st != nil && st.PACActive
	paused := st != nil && st.PauseForGames
	pacWarn := pacOn && st != nil && !st.BrowserPACWired

	// Collapsed Details toggle keeps acronyms (WFP, ETW, QUIC, MTU, Def) off the default view.
	healthX := a.scale(506)
	if !a.showDetails {
		detLabel := "Details ▸"
		needsWarn := st != nil && (!st.DefenderOK || pacWarn || st.DiskWarning != "")
		dw := 70
		if needsWarn {
			dw = 82
		}
		detDot := rgba{}
		if needsWarn {
			detDot = p.warn
		}
		a.drawPillButton(idBtnDetails, 506-dw, 329, dw, 20, detLabel, needsWarn, needsWarn, detDot)
	} else {
		_, _, _, _ = a.regBtn(idBtnDetails, 456, 329, 50, 20)
		a.drawText(a.scale(456), a.scale(329), a.scale(50), a.scale(20), "Hide ▾", a.fonts.caption, p.accent, dtRight|dtVCenter|dtSingleLine)
		healthX = a.scale(452)
		drawDotChip := func(label string, ok bool, warn bool) {
			cw := a.measureTextWidth(label, a.fonts.caption) + a.scale(16)
			healthX -= cw
			dc := p.textSubtle
			if ok {
				dc = p.accent
				if p.dark {
					dc = p.accentHi
				}
			} else if warn {
				dc = p.warn
			}
			b.fillCircle(float64(healthX+a.scale(4)), float64(a.scale(339)), float64(a.scale(3)), dc)
			a.drawText(healthX+a.scale(10), a.scale(331), cw-a.scale(10), a.scale(16), label, a.fonts.caption, p.textMuted, dtLeft|dtVCenter|dtSingleLine)
			healthX -= a.scale(6)
		}
		if st != nil {
			drawDotChip(fmt.Sprintf("M %d/%d", st.AdaptersMetered, st.AdaptersActive), st.AdaptersMetered > 0, st.AdaptersActive > 0)
			quicLabel := "QUIC"
			if st.PathMTU > 0 && st.PathMTU < 1500 {
				quicLabel = fmt.Sprintf("MTU %d", st.PathMTU)
			}
			drawDotChip(quicLabel, st.QUICGuardActive, false)
			drawDotChip("Def", st.DefenderOK, !st.DefenderOK)
			drawDotChip("ETW", st.ETWActive, false)
			drawDotChip("WFP", st.WFPActive, false)
		}
	}

	dotOff := p.textSubtle
	dotOn := p.accent
	if p.dark {
		dotOn = p.accentHi
	}
	dnsDot := dotOff
	if dnsOn {
		dnsDot = dotOn
	}
	pacDot := dotOff
	if pacWarn {
		pacDot = p.warn
	} else if pacOn {
		pacDot = dotOn
	}
	pauseDot := dotOff
	pauseLabel := "Pause for Games"
	if paused {
		pauseDot = p.warn
		pauseLabel = "Resume Saving"
	}

	a.drawPillButton(idBtnDNS, 34, 353, 146, 30, "Ad Blocker", dnsOn, false, dnsDot)
	pacLabel := "Video Saver"
	if pacWarn {
		pacLabel = "Check Setup"
	}
	a.drawPillButton(idBtnPAC, 188, 353, 146, 30, pacLabel, pacOn, pacWarn, pacDot)
	a.drawPillButton(idBtnPause, 342, 353, 164, 30, pauseLabel, paused, paused, pauseDot)

	// Video quality segmented selector (7 presets: 240p..4K)
	a.drawText(a.scale(34), a.scale(391), a.scale(48), a.scale(26), "Quality", a.fonts.small, p.textMuted, dtLeft|dtVCenter|dtSingleLine)
	b.drawRoundRect(a.scale(84), a.scale(391), a.scale(327), a.scale(26), a.scale(7), p.segBg, p.segBg, p.cardBorder, 1.0)
	curCapMbps := 0.0
	if st != nil && st.Savings != nil {
		curCapMbps = st.Savings.VideoCapMbps
	}
	segs := []struct {
		id    int
		label string
		sel   bool
	}{
		{idBtn240, "240p", pacOn && !paused && curCapMbps > 0 && curCapMbps <= 0.7},
		{idBtn360, "360p", pacOn && !paused && curCapMbps > 0.7 && curCapMbps <= 1.2},
		{idBtn480, "480p", pacOn && !paused && curCapMbps > 1.2 && curCapMbps <= 2.1},
		{idBtn720, "720p", pacOn && !paused && curCapMbps > 2.1 && curCapMbps <= 3.6},
		{idBtn1080, "1080p", pacOn && !paused && curCapMbps > 3.6 && curCapMbps <= 8.0},
		{idBtn1440, "2K", pacOn && !paused && curCapMbps > 8.0 && curCapMbps <= 16.0},
		{idBtn2160, "4K", pacOn && !paused && curCapMbps > 16.0},
	}
	for i, sg := range segs {
		sx, sy, sw, sh := a.regBtn(sg.id, 87+i*46, 394, 45, 20)
		fg := p.textMuted
		if sg.sel {
			b.drawRoundRect(sx, sy, sw, sh, a.scale(5), p.accent, p.accent, rgba{}, 0)
			fg = p.accentText
		} else if a.hoverID == sg.id {
			b.drawRoundRect(sx, sy, sw, sh, a.scale(5), p.cardHover, p.cardHover, rgba{}, 0)
			fg = p.text
		}
		a.drawText(sx, sy, sw, sh, sg.label, a.fonts.caption, fg, dtCenter|dtVCenter|dtSingleLine)
	}

	rateNote := "Pacer off"
	rateCol := p.textSubtle
	if pacOn && st != nil && st.Savings != nil {
		if paused {
			rateNote = "Paused"
			rateCol = p.warn
		} else if len(st.AntiCheatActive) > 0 {
			rateNote = "Game safe: " + strings.Join(st.AntiCheatActive, ", ")
			rateCol = p.accent
		} else {
			rateNote = fmt.Sprintf("%.1f Mbps", st.Savings.VideoCapMbps)
			rateCol = p.textMuted
		}
	}
	a.drawText(a.scale(418), a.scale(391), a.scale(88), a.scale(26), rateNote, a.fonts.small, rateCol, dtRight|dtVCenter|dtSingleLine|dtEndEllipsis)

	// 5. Top Apps Card
	a.drawCard(18, 436, 504, 96, false)
	a.drawText(a.scale(34), a.scale(446), a.scale(100), a.scale(15), "TOP APPS", a.fonts.kicker, p.textSubtle, dtLeft|dtVCenter|dtSingleLine)

	sysStr := ""
	sysCol := p.textMuted
	if a.showDetails {
		sysStr = localTrayMemText()
		if st != nil {
			sysStr = fmt.Sprintf("Svc %.1f MB  ·  RAM %d%%  ·  %.1f GB free", st.ServiceAllocMB, st.RAMLoadPct, float64(st.DataFreeMB)/1024.0)
			if st.RAMLoadPct >= 90 || st.DiskWarning != "" {
				sysCol = p.warn
			}
		}
	} else if st != nil && st.AdaptersActive > 0 {
		sysStr = fmt.Sprintf("%d/%d metered", st.AdaptersMetered, st.AdaptersActive)
	}
	if sysStr != "" {
		a.drawText(a.scale(140), a.scale(445), a.scale(366), a.scale(16), sysStr, a.fonts.small, sysCol, dtRight|dtVCenter|dtSingleLine)
	}

	// Optional alert line
	alert := ""
	if st != nil {
		switch {
		case st.HourlyBrakeActive && st.HourlyWarning != "":
			alert = st.HourlyWarning
		case st.BurstAlert != nil && st.BurstAlert.Hint != "":
			alert = st.BurstAlert.Hint
		case st.DiskWarning != "":
			alert = "Disk: " + st.DiskWarning
		case !st.DefenderOK && st.DefenderWarning != "":
			alert = "Defender: " + st.DefenderWarning
		case st.LastError != "":
			alert = st.LastError
		}
	}

	if len(a.lastTop) == 0 {
		empty := "Waiting for network traffic..."
		if st == nil {
			empty = "Service stopped. Run FiberSaver.exe -install or restart service."
		} else if alert != "" {
			empty = alert
		}
		a.drawText(a.scale(34), a.scale(476), a.scale(472), a.scale(32), empty, a.fonts.body, p.textMuted, dtCenter|dtVCenter|dtSingleLine|dtEndEllipsis)
	} else {
		maxRows := 3
		if alert != "" {
			maxRows = 2
			a.drawText(a.scale(34), a.scale(507), a.scale(472), a.scale(18), alert, a.fonts.small, p.warn, dtLeft|dtVCenter|dtSingleLine|dtEndEllipsis)
		}
		if len(a.lastTop) < maxRows {
			maxRows = len(a.lastTop)
		}
		var maxBytes int64 = 1
		for _, r := range a.lastTop[:maxRows] {
			if tot := r.RxBytes + r.TxBytes; tot > maxBytes {
				maxBytes = tot
			}
		}
		for i, r := range a.lastTop[:maxRows] {
			ry := 466 + i*21
			name := strings.TrimSuffix(r.Name, ".exe")
			if name == "" {
				name = fmt.Sprintf("pid %d", r.PID)
			} else if name == "unattributed" {
				name = "other"
			}
			cov := appcover.Classify(r.Name)
			catShort := shortCategory(cov.Category)

			a.drawText(a.scale(34), a.scale(ry), a.scale(148), a.scale(18), name, a.fonts.body, p.text, dtLeft|dtVCenter|dtSingleLine|dtEndEllipsis)

			catW := a.scale(56)
			b.drawRoundRect(a.scale(188), a.scale(ry+1), catW, a.scale(16), a.scale(8), p.pillBg, p.pillBg, rgba{}, 0)
			a.drawText(a.scale(188), a.scale(ry+1), catW, a.scale(16), catShort, a.fonts.kicker, p.textSubtle, dtCenter|dtVCenter|dtSingleLine)

			tot := r.RxBytes + r.TxBytes
			mbW := a.scale(158)
			mx := a.scale(256)
			my := a.scale(ry + 6)
			b.drawRoundRect(mx, my, mbW, a.scale(6), a.scale(3), p.trackBg, p.trackBg, rgba{}, 0)
			fw := int(float64(mbW) * (float64(tot) / float64(maxBytes)))
			if tot > 0 && fw < a.scale(6) {
				fw = a.scale(6)
			}
			if fw > 0 {
				b.drawRoundRect(mx, my, fw, a.scale(6), a.scale(3), p.accent, p.accentHi, rgba{}, 0)
			}

			a.drawText(a.scale(424), a.scale(ry), a.scale(82), a.scale(18), fmtBytesShort(uint64(tot)), a.fonts.semi, p.text, dtRight|dtVCenter|dtSingleLine)
		}
	}

	// 6. Footer Bar
	a.drawPillButton(idBtnRefresh, 18, 544, 86, 30, "Refresh", false, false, rgba{})
	a.drawPillButton(idBtnRestart, 112, 544, 90, 30, "Restart", false, false, rgba{})

	toastText := a.toast
	toastCol := p.textMuted
	if a.toastErr {
		toastCol = p.danger
	}
	if toastText == "" {
		toastText = a.getBootstrapNote()
		toastCol = p.textMuted
	}
	if toastText != "" {
		a.drawText(a.scale(212), a.scale(544), a.scale(216), a.scale(30), toastText, a.fonts.small, toastCol, dtCenter|dtVCenter|dtSingleLine|dtEndEllipsis)
	}
	a.drawPillButton(idBtnHide, 436, 544, 86, 30, "Hide", false, false, rgba{})
}

func shortCategory(c appcover.Category) string {
	switch c {
	case appcover.CatSystemBG:
		return "SYSTEM"
	case appcover.CatBrowser:
		return "WEB"
	case appcover.CatCloudSync:
		return "CLOUD"
	case appcover.CatDesktopApp:
		return "DESKTOP"
	case appcover.CatGame:
		return "GAME"
	case appcover.CatHeavyDL:
		return "BULK DL"
	default:
		return "APP"
	}
}

func fmtBytesShort(bytes uint64) string {
	switch {
	case bytes >= 1_000_000_000:
		return fmt.Sprintf("%.2f GB", float64(bytes)/1_000_000_000)
	case bytes >= 1_000_000:
		return fmt.Sprintf("%.1f MB", float64(bytes)/1_000_000)
	case bytes >= 1_000:
		return fmt.Sprintf("%.1f KB", float64(bytes)/1_000)
	default:
		return fmt.Sprintf("%d B", bytes)
	}
}

func fmtCommas(v uint64) string {
	s := strconv.FormatUint(v, 10)
	if len(s) <= 3 {
		return s
	}
	var out []byte
	rem := len(s) % 3
	if rem > 0 {
		out = append(out, s[:rem]...)
	}
	for i := rem; i < len(s); i += 3 {
		if len(out) > 0 {
			out = append(out, ',')
		}
		out = append(out, s[i:i+3]...)
	}
	return string(out)
}

func (a *trayApp) hitTest(x, y int32) int {
	for _, btn := range a.buttons {
		if x >= btn.rect.Left && x < btn.rect.Right && y >= btn.rect.Top && y < btn.rect.Bottom {
			return btn.id
		}
	}
	return 0
}

func (a *trayApp) getBootstrapNote() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.bootstrapNote
}

func localTrayMemText() string {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return fmt.Sprintf("Tray %.1f MB", float64(ms.Alloc)/(1024*1024))
}

func (a *trayApp) showContextMenu() {
	menu, _, _ := procCreatePopupMenu.Call()
	if menu == 0 {
		return
	}
	defer procDestroyMenu.Call(menu)

	pauseFlags := uintptr(mfString)
	if a.lastStatus != nil && a.lastStatus.PauseForGames {
		pauseFlags |= mfChecked
	}
	dnsFlags := uintptr(mfString)
	if a.lastStatus != nil && a.lastStatus.DNSActive {
		dnsFlags |= mfChecked
	}
	pacFlags := uintptr(mfString)
	if a.lastStatus != nil && a.lastStatus.PACActive {
		pacFlags |= mfChecked
	}
	quicFlags := uintptr(mfString)
	if a.lastStatus != nil && a.lastStatus.QUICGuardActive {
		quicFlags |= mfChecked
	}
	_, _, _ = procAppendMenuW.Call(menu, mfString, idMenuOpen, uintptr(unsafe.Pointer(utf16Ptr("Open FiberSaver"))))
	_, _, _ = procAppendMenuW.Call(menu, mfString, idMenuDashboard, uintptr(unsafe.Pointer(utf16Ptr("Open Dashboard"))))
	_, _, _ = procAppendMenuW.Call(menu, mfString, idMenuRefr, uintptr(unsafe.Pointer(utf16Ptr("Refresh"))))
	_, _, _ = procAppendMenuW.Call(menu, pauseFlags, idMenuPause, uintptr(unsafe.Pointer(utf16Ptr("Pause for Games"))))
	_, _, _ = procAppendMenuW.Call(menu, dnsFlags, idMenuDNS, uintptr(unsafe.Pointer(utf16Ptr("Ad Blocker"))))
	_, _, _ = procAppendMenuW.Call(menu, pacFlags, idMenuPAC, uintptr(unsafe.Pointer(utf16Ptr("Video Saver"))))
	_, _, _ = procAppendMenuW.Call(menu, quicFlags, idMenuQUIC, uintptr(unsafe.Pointer(utf16Ptr("QUIC Guard"))))
	if a.lastStatus != nil && a.lastStatus.PACActive {
		var f240, f360, f480, f720, f1080, f1440, f2160 uintptr = mfString, mfString, mfString, mfString, mfString, mfString, mfString
		if !a.lastStatus.PauseForGames && a.lastStatus.Savings != nil {
			c := a.lastStatus.Savings.VideoCapMbps
			if c > 0 {
				switch {
				case c <= 0.7:
					f240 |= mfChecked
				case c <= 1.2:
					f360 |= mfChecked
				case c <= 2.1:
					f480 |= mfChecked
				case c <= 3.6:
					f720 |= mfChecked
				case c <= 8.0:
					f1080 |= mfChecked
				case c <= 16.0:
					f1440 |= mfChecked
				default:
					f2160 |= mfChecked
				}
			}
		}
		_, _, _ = procAppendMenuW.Call(menu, f240, idMenuPAC240, uintptr(unsafe.Pointer(utf16Ptr("  Video: 240p (0.5 Mbps)"))))
		_, _, _ = procAppendMenuW.Call(menu, f360, idMenuPAC360, uintptr(unsafe.Pointer(utf16Ptr("  Video: 360p (1.0 Mbps)"))))
		_, _, _ = procAppendMenuW.Call(menu, f480, idMenuPAC480, uintptr(unsafe.Pointer(utf16Ptr("  Video: 480p (2.0 Mbps)"))))
		_, _, _ = procAppendMenuW.Call(menu, f720, idMenuPAC720, uintptr(unsafe.Pointer(utf16Ptr("  Video: 720p (3.5 Mbps)"))))
		_, _, _ = procAppendMenuW.Call(menu, f1080, idMenuPAC1080, uintptr(unsafe.Pointer(utf16Ptr("  Video: 1080p (5.5 Mbps)"))))
		_, _, _ = procAppendMenuW.Call(menu, f1440, idMenuPAC1440, uintptr(unsafe.Pointer(utf16Ptr("  Video: 2K / 1440p (12.0 Mbps)"))))
		_, _, _ = procAppendMenuW.Call(menu, f2160, idMenuPAC2160, uintptr(unsafe.Pointer(utf16Ptr("  Video: 4K / 2160p (25.0 Mbps)"))))
	}
	socFlags := uintptr(mfString)
	autoQFlags := uintptr(mfString)
	studyFlags := uintptr(mfString)
	if a.lastStatus != nil {
		if a.lastStatus.SocialVideo {
			socFlags |= mfChecked
		}
		if a.lastStatus.AutoQuality {
			autoQFlags |= mfChecked
		}
		if a.lastStatus.StudyMode {
			studyFlags |= mfChecked
		}
	}
	_, _, _ = procAppendMenuW.Call(menu, autoQFlags, idMenuAutoQ, uintptr(unsafe.Pointer(utf16Ptr("Auto Quality"))))
	_, _, _ = procAppendMenuW.Call(menu, socFlags, idMenuSocial, uintptr(unsafe.Pointer(utf16Ptr("Social Video (Reels/IG)"))))
	_, _, _ = procAppendMenuW.Call(menu, studyFlags, idMenuStudy, uintptr(unsafe.Pointer(utf16Ptr("Study Mode"))))
	_, _, _ = procAppendMenuW.Call(menu, mfSeparator, 0, 0)
	_, _, _ = procAppendMenuW.Call(menu, mfString, idMenuProfMax, uintptr(unsafe.Pointer(utf16Ptr("Profile: Max Saver"))))
	_, _, _ = procAppendMenuW.Call(menu, mfString, idMenuProfWE, uintptr(unsafe.Pointer(utf16Ptr("Profile: WE Home"))))
	_, _, _ = procAppendMenuW.Call(menu, mfString, idMenuProfVoda, uintptr(unsafe.Pointer(utf16Ptr("Profile: Vodafone Hotspot"))))
	_, _, _ = procAppendMenuW.Call(menu, mfString, idMenuProfStudy, uintptr(unsafe.Pointer(utf16Ptr("Profile: Study"))))
	_, _, _ = procAppendMenuW.Call(menu, mfString, idMenuProfBal, uintptr(unsafe.Pointer(utf16Ptr("Profile: Balanced"))))
	_, _, _ = procAppendMenuW.Call(menu, mfSeparator, 0, 0)
	curCap := 0.0
	if a.lastStatus != nil {
		curCap = float64(a.lastStatus.CapBytes) / 1_000_000_000
	}
	capFlag := func(target float64) uintptr {
		if absFloat(curCap-target) < 0.5 {
			return mfString | mfChecked
		}
		return mfString
	}
	_, _, _ = procAppendMenuW.Call(menu, capFlag(100), idMenuCap100, uintptr(unsafe.Pointer(utf16Ptr("Cap: 100 GB"))))
	_, _, _ = procAppendMenuW.Call(menu, capFlag(250), idMenuCap250, uintptr(unsafe.Pointer(utf16Ptr("Cap: 250 GB"))))
	_, _, _ = procAppendMenuW.Call(menu, capFlag(500), idMenuCap500, uintptr(unsafe.Pointer(utf16Ptr("Cap: 500 GB"))))
	_, _, _ = procAppendMenuW.Call(menu, capFlag(1000), idMenuCap1000, uintptr(unsafe.Pointer(utf16Ptr("Cap: 1000 GB"))))
	curDay := 0
	if a.lastStatus != nil {
		curDay = a.lastStatus.RenewalDay
	}
	dayFlag := func(target int) uintptr {
		if curDay == target {
			return mfString | mfChecked
		}
		return mfString
	}
	_, _, _ = procAppendMenuW.Call(menu, dayFlag(1), idMenuRenew1, uintptr(unsafe.Pointer(utf16Ptr("Renew: Day 1"))))
	_, _, _ = procAppendMenuW.Call(menu, dayFlag(15), idMenuRenew15, uintptr(unsafe.Pointer(utf16Ptr("Renew: Day 15"))))
	_, _, _ = procAppendMenuW.Call(menu, dayFlag(25), idMenuRenew25, uintptr(unsafe.Pointer(utf16Ptr("Renew: Day 25"))))
	_, _, _ = procAppendMenuW.Call(menu, mfSeparator, 0, 0)
	_, _, _ = procAppendMenuW.Call(menu, mfString, idMenuDataDir, uintptr(unsafe.Pointer(utf16Ptr("Open Data"))))
	_, _, _ = procAppendMenuW.Call(menu, mfString, idMenuDiag, uintptr(unsafe.Pointer(utf16Ptr("Save Diagnostics"))))
	_, _, _ = procAppendMenuW.Call(menu, mfString, idMenuRestart, uintptr(unsafe.Pointer(utf16Ptr("Restart Service"))))
	_, _, _ = procAppendMenuW.Call(menu, mfString, idMenuRevert, uintptr(unsafe.Pointer(utf16Ptr("Revert Policies"))))
	_, _, _ = procAppendMenuW.Call(menu, mfString, idMenuUninstall, uintptr(unsafe.Pointer(utf16Ptr("Uninstall Service"))))
	_, _, _ = procAppendMenuW.Call(menu, mfSeparator, 0, 0)
	_, _, _ = procAppendMenuW.Call(menu, mfString, idMenuExit, uintptr(unsafe.Pointer(utf16Ptr("Exit"))))

	var pt point
	_, _, _ = procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	_, _, _ = procSetForegroundWin.Call(a.hWnd)

	cmd, _, _ := procTrackPopupMenu.Call(
		menu,
		tpmBottom|tpmRightBtn|tpmReturnCmd,
		uintptr(pt.X), uintptr(pt.Y),
		0, a.hWnd, 0,
	)
	// Per Microsoft Learn, post WM_NULL after TrackPopupMenu so menu dismissal completes cleanly.
	_, _, _ = procPostMessageW.Call(a.hWnd, 0, 0, 0)
	a.handleCommand(int(cmd))
}

func (a *trayApp) handleCommand(id int) {
	switch id {
	case idMenuOpen:
		a.dispatchIPC(ipc.Request{Cmd: "status"}, true, "")
		_, _, _ = procShowWindow.Call(a.hWnd, swRestore)
		_, _, _ = procSetForegroundWin.Call(a.hWnd)
		a.invalidate()
	case idMenuDashboard, idBtnDash:
		a.openDashboard()
	case idMenuRefr, idBtnRefresh:
		a.sendAction(ipc.Request{Cmd: "status"}, true, "Refreshing...", "Updated")
	case idMenuPause, idBtnPause:
		next := true
		if a.lastStatus != nil {
			next = !a.lastStatus.PauseForGames
		}
		done := "Rules resumed"
		if next {
			done = "Paused for games"
		}
		a.sendAction(ipc.Request{Cmd: "pause_games", Value: &next}, false, "Updating pause state...", done)
	case idBtnDetails:
		a.showDetails = !a.showDetails
		a.invalidate()
	case idMenuDNS, idBtnDNS:
		next := true
		if a.lastStatus != nil && a.lastStatus.DNSActive {
			next = false
		}
		done := "Ad blocker OFF"
		if next {
			done = "Ad blocker ON"
		}
		a.sendAction(ipc.Request{Cmd: "set_dns", Value: &next}, false, "Updating ad blocker...", done)
	case idMenuPAC, idBtnPAC:
		next := true
		if a.lastStatus != nil && a.lastStatus.PACActive {
			next = false
		}
		done := "Video saver OFF"
		if next {
			done = "Video saver ON"
		}
		a.sendAction(ipc.Request{Cmd: "set_pac", Value: &next}, false, "Updating video saver...", done)
	case idMenuQUIC:
		next := true
		if a.lastStatus != nil && a.lastStatus.QUICGuardActive {
			next = false
		}
		done := "QUIC guard OFF"
		if next {
			done = "QUIC guard ON"
		}
		a.sendAction(ipc.Request{Cmd: "set_quic_guard", Value: &next}, false, "Toggling QUIC guard...", done)
	case idMenuPAC240, idBtn240:
		a.sendAction(ipc.Request{Cmd: "set_pac_cap", Mbps: 0.5}, false, "Updating video cap...", "Video cap: 240p")
	case idMenuPAC360, idBtn360:
		a.sendAction(ipc.Request{Cmd: "set_pac_cap", Mbps: 1.0}, false, "Updating video cap...", "Video cap: 360p")
	case idMenuSocial:
		next := true
		if a.lastStatus != nil && a.lastStatus.SocialVideo {
			next = false
		}
		done := "Social video OFF"
		if next {
			done = "Social video ON"
		}
		a.sendAction(ipc.Request{Cmd: "set_social_video", Value: &next}, false, "Updating social video...", done)
	case idMenuAutoQ:
		next := true
		if a.lastStatus != nil && a.lastStatus.AutoQuality {
			next = false
		}
		done := "Auto quality OFF"
		if next {
			done = "Auto quality ON"
		}
		a.sendAction(ipc.Request{Cmd: "set_auto_quality", Value: &next}, false, "Updating auto quality...", done)
	case idMenuStudy:
		next := true
		if a.lastStatus != nil && a.lastStatus.StudyMode {
			next = false
		}
		done := "Study mode OFF"
		if next {
			done = "Study mode ON"
		}
		a.sendAction(ipc.Request{Cmd: "set_study_mode", Value: &next}, false, "Updating study mode...", done)
	case idMenuProfMax:
		a.sendAction(ipc.Request{Cmd: "set_profile", Profile: "max-saver"}, false, "Switching profile...", "Profile: Max Saver")
	case idMenuProfWE:
		a.sendAction(ipc.Request{Cmd: "set_profile", Profile: "we-home"}, false, "Switching profile...", "Profile: WE Home")
	case idMenuProfVoda:
		a.sendAction(ipc.Request{Cmd: "set_profile", Profile: "vodafone-hotspot"}, false, "Switching profile...", "Profile: Vodafone Hotspot")
	case idMenuProfStudy:
		a.sendAction(ipc.Request{Cmd: "set_profile", Profile: "study"}, false, "Switching profile...", "Profile: Study")
	case idMenuProfBal:
		a.sendAction(ipc.Request{Cmd: "set_profile", Profile: "balanced"}, false, "Switching profile...", "Profile: Balanced")
	case idMenuPAC480, idBtn480:
		a.sendAction(ipc.Request{Cmd: "set_pac_cap", Mbps: 2.0}, false, "Updating video cap...", "Video cap: 480p")
	case idMenuPAC720, idBtn720:
		a.sendAction(ipc.Request{Cmd: "set_pac_cap", Mbps: 3.5}, false, "Updating video cap...", "Video cap: 720p")
	case idMenuPAC1080, idBtn1080:
		a.sendAction(ipc.Request{Cmd: "set_pac_cap", Mbps: 5.5}, false, "Updating video cap...", "Video cap: 1080p")
	case idMenuPAC1440, idBtn1440:
		a.sendAction(ipc.Request{Cmd: "set_pac_cap", Mbps: 12.0}, false, "Updating video cap...", "Video cap: 2K (1440p)")
	case idMenuPAC2160, idBtn2160:
		a.sendAction(ipc.Request{Cmd: "set_pac_cap", Mbps: 25.0}, false, "Updating video cap...", "Video cap: 4K (2160p)")
	case idBtnSaveCap:
		a.saveCapFromEdit()
	case idBtnSaveRen:
		a.saveRenewalFromEdit()
	case idMenuCap100:
		a.sendAction(ipc.Request{Cmd: "set_cap_gb", CapGB: 100}, false, "Saving cap...", "Cap saved: 100 GB")
	case idMenuCap250:
		a.sendAction(ipc.Request{Cmd: "set_cap_gb", CapGB: 250}, false, "Saving cap...", "Cap saved: 250 GB")
	case idMenuCap500:
		a.sendAction(ipc.Request{Cmd: "set_cap_gb", CapGB: 500}, false, "Saving cap...", "Cap saved: 500 GB")
	case idMenuCap1000:
		a.sendAction(ipc.Request{Cmd: "set_cap_gb", CapGB: 1000}, false, "Saving cap...", "Cap saved: 1000 GB")
	case idMenuRenew1:
		a.sendAction(ipc.Request{Cmd: "set_renewal_day", RenewalDay: 1}, false, "Saving renewal day...", "Renewal day: 1")
	case idMenuRenew15:
		a.sendAction(ipc.Request{Cmd: "set_renewal_day", RenewalDay: 15}, false, "Saving renewal day...", "Renewal day: 15")
	case idMenuRenew25:
		a.sendAction(ipc.Request{Cmd: "set_renewal_day", RenewalDay: 25}, false, "Saving renewal day...", "Renewal day: 25")
	case idBtnHide:
		a.hideToTray()
	case idMenuDataDir:
		dir := defaultDataDir()
		_ = os.MkdirAll(dir, 0o700)
		if !shellOpenPath(dir) {
			a.setToast("Could not open folder", true, 4*time.Second)
			a.invalidate()
		}
	case idMenuDiag:
		go func() {
			outPath := filepath.Join(defaultDataDir(), "diagnostics-"+time.Now().UTC().Format("20060102-150405")+".json")
			note := "Diagnostics saved"
			isErr := false
			if err := writeDiagnosticFile(outPath, a.pipeName); err != nil {
				note = fmt.Sprintf("Diagnostics failed: %v", err)
				isErr = true
			} else {
				shellOpenPath(filepath.Dir(outPath))
			}
			a.postBgToast(note, isErr)
		}()
	case idMenuRestart, idBtnRestart:
		a.setToast("Restarting service...", false, 0)
		a.invalidate()
		go func() {
			note := "Service restarted"
			isErr := false
			if !winapi.IsElevated() {
				if err := winapi.SelfElevate([]string{"-restart"}); err != nil {
					note = fmt.Sprintf("Admin needed: %v", err)
					isErr = true
				} else {
					note = "Restart requested"
				}
			} else if err := restartWindowsService(); err != nil {
				note = fmt.Sprintf("Restart failed: %v", err)
				isErr = true
			}
			a.postBgToast(note, isErr)
			a.dispatchIPC(ipc.Request{Cmd: "status"}, true, "")
		}()
	case idMenuRevert:
		go func() {
			dataDir := defaultDataDir()
			if !winapi.IsElevated() {
				if err := winapi.SelfElevate([]string{"-recover", "-data-dir", dataDir, "-revert-policies"}); err != nil {
					a.postBgToast(fmt.Sprintf("Elevation cancelled: %v", err), true)
				} else {
					_ = disableAutoApply(dataDir)
					a.postBgToast("Elevated revert requested", false)
				}
				return
			}
			code := runRecover(dataDir, false, true)
			note := "Revert failed"
			isErr := true
			if code == 0 {
				if err := disableAutoApply(dataDir); err != nil {
					note = fmt.Sprintf("Reverted; config error: %v", err)
				} else {
					note = "Policies and DNS restored"
					isErr = false
				}
			}
			a.postBgToast(note, isErr)
			a.dispatchIPC(ipc.Request{Cmd: "status"}, false, "")
		}()
	case idMenuUninstall:
		hWnd := a.hWnd
		go func() {
			dataDir := defaultDataDir()
			if !winapi.IsElevated() {
				if err := winapi.SelfElevate([]string{"-uninstall", "-data-dir", dataDir, "-revert-policies"}); err != nil {
					a.postBgToast(fmt.Sprintf("Uninstall needs admin: %v", err), true)
					return
				}
				_, _, _ = procPostMessageW.Call(hWnd, wmAppQuit, 0, 0)
				return
			}
			// Stop service before recovering policies/DNS so the running engine cannot re-apply state.
			stopWindowsService()
			recCode := runRecover(dataDir, false, true)
			if err := uninstallWindowsService(); err != nil {
				a.postBgToast(fmt.Sprintf("Uninstall failed: %v", err), true)
				return
			}
			if recCode != 0 {
				a.postBgToast("Service removed, but policy/DNS recovery reported errors (run -recover -revert-policies)", true)
				return
			}
			_, _, _ = procPostMessageW.Call(hWnd, wmAppQuit, 0, 0)
		}()
	case idMenuExit:
		_, _, _ = procDestroyWindow.Call(a.hWnd)
	}
}

func trayWndProc(hWnd uintptr, message uint32, wParam, lParam uintptr) uintptr {
	a := activeTray
	if a == nil {
		ret, _, _ := procDefWindowProcW.Call(hWnd, uintptr(message), wParam, lParam)
		return ret
	}
	switch message {
	case wmAppTray:
		switch lParam {
		case wmLButtonUp, wmLButtonDbl:
			a.handleCommand(idMenuOpen)
		case wmRButtonUp:
			a.showContextMenu()
		}
		return 0
	case wmAppIPCResult:
		a.applyPendingOutcome()
		return 0
	case wmPaint:
		a.onPaint()
		return 0
	case wmEraseBkgnd:
		return 1
	case wmCtlColorEdit:
		_, _, _ = procSetBkMode.Call(wParam, opaqueMode)
		_, _, _ = procSetBkColor.Call(wParam, uintptr(a.palette.inputBg.colorRef()))
		_, _, _ = procSetTextColor.Call(wParam, uintptr(a.palette.text.colorRef()))
		return a.editBrush
	case wmMouseMove:
		if !a.trackingMouse {
			tme := trackMouseEvent{
				CbSize:    uint32(unsafe.Sizeof(trackMouseEvent{})),
				DwFlags:   tmeLeave,
				HwndTrack: hWnd,
			}
			_, _, _ = procTrackMouseEvent.Call(uintptr(unsafe.Pointer(&tme)))
			a.trackingMouse = true
		}
		x := int32(int16(lParam & 0xFFFF))
		y := int32(int16((lParam >> 16) & 0xFFFF))
		hit := a.hitTest(x, y)
		if hit != 0 {
			_, _, _ = procSetCursor.Call(a.hCursorHand)
		} else {
			_, _, _ = procSetCursor.Call(a.hCursorArrow)
		}
		if hit != a.hoverID {
			a.hoverID = hit
			a.invalidate()
		}
		return 0
	case wmMouseLeave:
		a.trackingMouse = false
		if a.hoverID != 0 || a.pressID != 0 {
			a.hoverID = 0
			a.pressID = 0
			a.invalidate()
		}
		return 0
	case wmLButtonDown:
		x := int32(int16(lParam & 0xFFFF))
		y := int32(int16((lParam >> 16) & 0xFFFF))
		hit := a.hitTest(x, y)
		if hit != 0 {
			a.pressID = hit
			a.invalidate()
		} else {
			// Clicking outside inputs clears focus border cleanly.
			_, _, _ = procSetFocus.Call(hWnd)
			a.invalidate()
		}
		return 0
	case wmLButtonUp:
		x := int32(int16(lParam & 0xFFFF))
		y := int32(int16((lParam >> 16) & 0xFFFF))
		hit := a.hitTest(x, y)
		pressed := a.pressID
		a.pressID = 0
		if pressed != 0 && hit == pressed {
			a.handleCommand(hit)
		}
		a.invalidate()
		return 0
	case wmCommand:
		// EN_SETFOCUS (0x0100) / EN_KILLFOCUS (0x0200) redraw input border highlights.
		hi := (wParam >> 16) & 0xFFFF
		lo := int(wParam & 0xFFFF)
		if lo == idEditCap || lo == idEditRenewal {
			if hi == 0x0100 || hi == 0x0200 {
				a.invalidate()
			}
			return 0
		}
		a.handleCommand(lo)
		return 0
	case wmSettingChange:
		dark := isWin11DarkMode()
		if dark != a.palette.dark {
			a.palette = paletteForDarkMode(dark)
			a.applyDWMTheme()
			a.rebuildFontsAndBrushes()
			a.invalidate()
		}
		return 0
	case wmDPIChanged:
		newDPI := int(wParam & 0xFFFF)
		if newDPI >= 96 && newDPI <= 480 && newDPI != a.dpi {
			a.dpi = newDPI
			// Release GDI DC holding old fonts before rebuildFontsAndBrushes calls DeleteObject.
			a.surface.free()
			a.rebuildFontsAndBrushes()
			a.layoutInputs()
			sw, sh := a.outerSizeForClient()
			if lParam != 0 {
				var suggested rect
				_, _, _ = procRtlMoveMemory.Call(uintptr(unsafe.Pointer(&suggested)), lParam, unsafe.Sizeof(suggested))
				_, _, _ = procSetWindowPos.Call(hWnd, 0, uintptr(suggested.Left), uintptr(suggested.Top), uintptr(sw), uintptr(sh), swpNoZ|swpNoAct)
			} else {
				_, _, _ = procSetWindowPos.Call(hWnd, 0, 0, 0, uintptr(sw), uintptr(sh), swpNoMove|swpNoZ|swpNoAct)
			}
			a.invalidate()
		}
		return 0
	case wmTimer:
		if wParam == idTimerPoll {
			a.dispatchIPC(ipc.Request{Cmd: "status"}, true, "")
		}
		return 0
	case wmQueryEndSess:
		return 1
	case wmEndSession:
		if wParam != 0 {
			a.deleteTrayIcon()
			_, _, _ = procDestroyWindow.Call(hWnd)
		}
		return 0
	case wmAppQuit:
		_, _, _ = procDestroyWindow.Call(hWnd)
		return 0
	case wmClose:
		a.hideToTray()
		return 0
	case wmDestroy:
		_, _, _ = procPostQuitMessage.Call(0)
		return 0
	}
	ret, _, _ := procDefWindowProcW.Call(hWnd, uintptr(message), wParam, lParam)
	return ret
}

func (a *trayApp) updateTrayIcon(action uint32, tip string) bool {
	nid := notifyIconDataW{
		CbSize:           uint32(unsafe.Sizeof(notifyIconDataW{})),
		HWnd:             a.hWnd,
		UID:              trayIconID,
		UFlags:           nifMessage | nifIcon | nifTip,
		UCallbackMessage: wmAppTray,
		HIcon:            a.hIcon,
	}
	copyUTF16(nid.SzTip[:], tip)
	ret, _, _ := procShellNotifyIconW.Call(uintptr(action), uintptr(unsafe.Pointer(&nid)))
	return ret != 0
}

func (a *trayApp) deleteTrayIcon() {
	nid := notifyIconDataW{
		CbSize: uint32(unsafe.Sizeof(notifyIconDataW{})),
		HWnd:   a.hWnd,
		UID:    trayIconID,
	}
	_, _, _ = procShellNotifyIconW.Call(nimDelete, uintptr(unsafe.Pointer(&nid)))
}

func createBrandIcon() uintptr {
	const w, h = 32, 32
	buf := pixelBuf{w: w, h: h, pix: make([]uint32, w*h)}
	buf.drawBrandMark(1, 1, 30, false)
	mask := make([]byte, w*h/8)
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			d := sdRoundRect(float64(x)+0.5, float64(y)+0.5, 16, 16, 15, 15, 7.5)
			if d > 0.25 {
				buf.pix[y*w+x] = 0
				byteIdx := (y*w + x) / 8
				bitIdx := uint(7 - ((y*w + x) % 8))
				mask[byteIdx] |= 1 << bitIdx
			}
		}
	}
	hColor, _, _ := procCreateBitmap.Call(w, h, 1, 32, uintptr(unsafe.Pointer(&buf.pix[0])))
	hMask, _, _ := procCreateBitmap.Call(w, h, 1, 1, uintptr(unsafe.Pointer(&mask[0])))
	if hColor != 0 {
		defer procDeleteObject.Call(hColor)
	}
	if hMask != 0 {
		defer procDeleteObject.Call(hMask)
	}
	if hColor == 0 || hMask == 0 {
		return 0
	}

	ii := iconInfo{FIcon: 1, HbmMask: hMask, HbmColor: hColor}
	icon, _, _ := procCreateIconIndirect.Call(uintptr(unsafe.Pointer(&ii)))
	return icon
}

func centeredPos(winW, winH int) (int, int) {
	const spiGetWorkArea = 0x0030
	var wa rect
	r, _, _ := procSystemParamsInfoW.Call(spiGetWorkArea, 0, uintptr(unsafe.Pointer(&wa)), 0)
	if r == 0 || wa.Right <= wa.Left {
		return 160, 80
	}
	x := int(wa.Left) + (int(wa.Right-wa.Left)-winW)/2
	y := int(wa.Top) + (int(wa.Bottom-wa.Top)-winH)/2
	if x < int(wa.Left) {
		x = int(wa.Left)
	}
	if y < int(wa.Top) {
		y = int(wa.Top)
	}
	return x, y
}

func makeFont(height, weight int, face string) uintptr {
	h, _, _ := procCreateFontW.Call(
		uintptr(int32(-height)), 0, 0, 0,
		uintptr(weight), 0, 0, 0,
		defaultCS, 0, 0, cleartypeQ, 0,
		uintptr(unsafe.Pointer(utf16Ptr(face))),
	)
	return h
}

func setText(hWnd uintptr, s string) {
	if hWnd == 0 {
		return
	}
	_, _, _ = procSetWindowTextW.Call(hWnd, uintptr(unsafe.Pointer(utf16Ptr(s))))
}

func getWindowText(hWnd uintptr) string {
	if hWnd == 0 {
		return ""
	}
	var buf [64]uint16
	n, _, _ := procGetWindowTextW.Call(hWnd, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if n == 0 {
		return ""
	}
	return windows.UTF16ToString(buf[:n])
}

func utf16Ptr(s string) *uint16 {
	p, err := windows.UTF16PtrFromString(s)
	if err != nil {
		return windows.StringToUTF16Ptr("")
	}
	return p
}

func copyUTF16(dst []uint16, s string) {
	u, err := windows.UTF16FromString(s)
	if err != nil {
		return
	}
	if len(u) > len(dst) {
		u = u[:len(dst)]
		// Avoid splitting a UTF-16 surrogate pair when truncating tray tooltip.
		if len(u) >= 2 && u[len(u)-2] >= 0xD800 && u[len(u)-2] <= 0xDBFF {
			u[len(u)-2] = 0
		}
		u[len(u)-1] = 0
	}
	copy(dst, u)
}

func trimWorkingSet() {
	debug.FreeOSMemory()
	h, err := windows.GetCurrentProcess()
	if err == nil {
		_, _, _ = procK32EmptyWorkingSet.Call(uintptr(h))
	}
}

func shellOpenPath(path string) bool {
	verbPtr := utf16Ptr("open")
	pathPtr := utf16Ptr(path)
	ret, _, _ := procShellExecuteW.Call(0, uintptr(unsafe.Pointer(verbPtr)), uintptr(unsafe.Pointer(pathPtr)), 0, 0, swShow)
	runtime.KeepAlive(verbPtr)
	runtime.KeepAlive(pathPtr)
	return ret > 32
}

func disableAutoApply(dataDir string) error {
	cfgPath := filepath.Join(dataDir, "config.json")
	cfg, err := config.Load(cfgPath)
	if errors.Is(err, os.ErrNotExist) {
		cfg = config.Default(dataDir)
	} else if err != nil {
		return err
	}
	cfg.AutoApplyDefaults = false
	return config.Save(cfgPath, cfg)
}

func (a *trayApp) openDashboard() {
	if a.dashURL != "" {
		if !shellOpenPath(a.dashURL) {
			a.setToast("Could not open browser", true, 4*time.Second)
			a.invalidate()
		}
		return
	}
	pipe := a.pipeName
	srv, err := dashboard.New(func(ctx context.Context) (ipc.Response, ipc.Response, error) {
		st, sErr := ipc.Call(ctx, pipe, ipc.Request{Cmd: "status"})
		if sErr != nil {
			return ipc.Response{}, ipc.Response{}, sErr
		}
		top, _ := ipc.Call(ctx, pipe, ipc.Request{Cmd: "top_processes"})
		return st, top, nil
	})
	if err != nil {
		a.setToast("Dashboard init failed", true, 4*time.Second)
		a.invalidate()
		return
	}
	srv.SetCapSetter(func(ctx context.Context, capGB float64) (ipc.Response, error) {
		return ipc.Call(ctx, pipe, ipc.Request{Cmd: "set_cap_gb", CapGB: capGB})
	})
	srv.SetRenewalSetter(func(ctx context.Context, day int) (ipc.Response, error) {
		return ipc.Call(ctx, pipe, ipc.Request{Cmd: "set_renewal_day", RenewalDay: day})
	})
	srv.SetISPUsedSetter(func(ctx context.Context, gb float64) (ipc.Response, error) {
		return ipc.Call(ctx, pipe, ipc.Request{Cmd: "set_isp_used_gb", ISPUsedGB: gb})
	})
	srv.SetProfileSetter(func(ctx context.Context, profile string) (ipc.Response, error) {
		return ipc.Call(ctx, pipe, ipc.Request{Cmd: "set_profile", Profile: profile})
	})
	srv.SetToggleSetter(func(ctx context.Context, cmd string, on bool) (ipc.Response, error) {
		v := on
		return ipc.Call(ctx, pipe, ipc.Request{Cmd: cmd, Value: &v})
	})
	srv.SetApproveHostSetter(func(ctx context.Context, host string) (ipc.Response, error) {
		return ipc.Call(ctx, pipe, ipc.Request{Cmd: "approve_video_host", Host: host})
	})
	ctx, cancel := context.WithCancel(context.Background())
	url, err := srv.Start(ctx)
	if err != nil {
		cancel()
		a.setToast("Dashboard failed to start", true, 4*time.Second)
		a.invalidate()
		return
	}
	a.dashCancel = cancel
	a.dashURL = url
	if !shellOpenPath(url) {
		a.setToast("Could not open browser", true, 4*time.Second)
		a.invalidate()
	}
}

func isWin11DarkMode() bool {
	reg := winapi.NewWindowsRegistry()
	v, err := reg.ReadDWORD("HKCU", `Software\Microsoft\Windows\CurrentVersion\Themes\Personalize`, "AppsUseLightTheme")
	return err == nil && v.Exists && v.Value == 0
}

func windowDPI(hWnd uintptr) int {
	if procGetDpiForWindow.Find() == nil {
		r, _, _ := procGetDpiForWindow.Call(hWnd)
		if r >= 96 && r <= 480 {
			return int(r)
		}
	}
	return 96
}

func absFloat(v float64) float64 {
	if v < 0 {
		return -v
	}
	return v
}
