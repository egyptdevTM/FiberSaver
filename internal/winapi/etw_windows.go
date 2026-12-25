//go:build windows && (amd64 || arm64)

package winapi

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/egyptdevTM/FiberSaver/internal/core/accounting"
	"github.com/egyptdevTM/FiberSaver/internal/core/etwparse"
)

var (
	advapi32ETW         = windows.NewLazySystemDLL("advapi32.dll")
	procStartTraceW     = advapi32ETW.NewProc("StartTraceW")
	procControlTraceW   = advapi32ETW.NewProc("ControlTraceW")
	procEnableTraceEx2  = advapi32ETW.NewProc("EnableTraceEx2")
	procOpenTraceW      = advapi32ETW.NewProc("OpenTraceW")
	procProcessTrace    = advapi32ETW.NewProc("ProcessTrace")
	procCloseTrace      = advapi32ETW.NewProc("CloseTrace")
)

const (
	etwSessionName          = "FiberSaverKernelNetwork"
	wnodeFlagTracedGUID     = 0x00020000
	eventTraceRealTimeMode  = 0x00000100
	eventTraceControlQuery  = 0
	eventTraceControlStop   = 1
	eventControlEnable      = 1
	traceLevelInformation   = 4
	processTraceRealTime    = 0x00000100
	processTraceEventRecord = 0x10000000
	invalidProcessTraceH    = ^uintptr(0)
	errAlreadyExists        = syscall.Errno(183)

	// 128 KB x 64 buffers = 8 MB max ring to absorb gigabit QUIC/UDP bursts.
	etwBufferSizeKB  = 128
	etwMinBuffers    = 8
	etwMaxBuffers    = 64
)

type wnodeHeader struct {
	BufferSize        uint32
	ProviderID        uint32
	HistoricalContext uint64
	TimeStamp         int64
	GUID              windows.GUID
	ClientContext     uint32
	Flags             uint32
}

type eventTraceProperties struct {
	Wnode               wnodeHeader
	BufferSize          uint32
	MinimumBuffers      uint32
	MaximumBuffers      uint32
	MaximumFileSize     uint32
	LogFileMode         uint32
	FlushTimer          uint32
	EnableFlags         uint32
	AgeLimit            int32
	NumberOfBuffers     uint32
	FreeBuffers         uint32
	EventsLost          uint32
	BuffersWritten      uint32
	LogBuffersLost      uint32
	RealTimeBuffersLost uint32
	LoggerThreadID      uintptr
	LogFileNameOffset   uint32
	LoggerNameOffset    uint32
}

type eventTraceLogfileW struct {
	LogFileName         *uint16
	LoggerName          *uint16
	CurrentTime         int64
	BuffersRead         uint32
	ProcessTraceMode    uint32
	CurrentEvent        [88]byte
	LogfileHeader       [280]byte
	BufferCallback      uintptr
	BufferSize          uint32
	Filled              uint32
	EventsLost          uint32
	_                   uint32
	EventRecordCallback uintptr
	IsKernelTrace       uint32
	_                   uint32
	Context             uintptr
}

// Compile-time amd64 ETW struct assertions matching Windows SDK evntrace.h.
const (
	_ = unsafe.Sizeof(wnodeHeader{}) - 48
	_ = 48 - unsafe.Sizeof(wnodeHeader{})
	_ = unsafe.Sizeof(eventTraceProperties{}) - 120
	_ = 120 - unsafe.Sizeof(eventTraceProperties{})
	_ = unsafe.Offsetof(eventTraceProperties{}.LoggerNameOffset) - 116
	_ = 116 - unsafe.Offsetof(eventTraceProperties{}.LoggerNameOffset)
	_ = unsafe.Sizeof(eventTraceLogfileW{}) - 448
	_ = 448 - unsafe.Sizeof(eventTraceLogfileW{})
	_ = unsafe.Offsetof(eventTraceLogfileW{}.EventRecordCallback) - 424
	_ = 424 - unsafe.Offsetof(eventTraceLogfileW{}.EventRecordCallback)
	_ = unsafe.Offsetof(eventTraceLogfileW{}.Context) - 440
	_ = 440 - unsafe.Offsetof(eventTraceLogfileW{}.Context)
)

var (
	etwCallbackMu    sync.RWMutex
	etwActiveSink    func(accounting.PacketEvent)
	etwSessionActive bool
	etwCBOnce        sync.Once
	etwCBAddr        uintptr
)

func etwRecordCallback(rec *EventRecord) uintptr {
	if rec == nil {
		return 0
	}
	etwCallbackMu.RLock()
	sink := etwActiveSink
	etwCallbackMu.RUnlock()
	if sink == nil {
		return 0
	}
	if rec.UserData == nil || rec.UserDataLength == 0 {
		return 0
	}
	data := unsafe.Slice(rec.UserData, rec.UserDataLength)
	parsed, ok, err := etwparse.ParsePayload(rec.EventHeader.EventDescriptor.ID, data)
	if err != nil || !ok {
		return 0
	}
	// Avoid time.Now() on the hot ETW path; flush timestamps belong to the snapshot tick.
	sink(parsed.ToPacketEvent(time.Time{}))
	return 0
}

// KernelNetworkETW consumes real-time Microsoft-Windows-Kernel-Network events
// using payload ProcessId attribution (never EVENT_HEADER.ProcessId).
type KernelNetworkETW struct {
	sessionName string

	mu            sync.Mutex
	sessionHandle uintptr
	running       bool
}

var (
	_ ETWStream        = (*KernelNetworkETW)(nil)
	_ ETWStatsProvider = (*KernelNetworkETW)(nil)
)

func NewKernelNetworkETW(sessionName string) *KernelNetworkETW {
	if sessionName == "" {
		sessionName = etwSessionName
	}
	return &KernelNetworkETW{sessionName: sessionName}
}

// QueryStats polls the active ETW session via EVENT_TRACE_CONTROL_QUERY to
// surface kernel event or real-time buffer drops.
func (e *KernelNetworkETW) QueryStats() (ETWStats, error) {
	e.mu.Lock()
	handle := e.sessionHandle
	running := e.running
	e.mu.Unlock()
	if !running || handle == 0 {
		return ETWStats{}, fmt.Errorf("ETW session is not running")
	}
	namePtr, err := windows.UTF16PtrFromString(e.sessionName)
	if err != nil {
		return ETWStats{}, err
	}
	buf, props := allocTraceProps(e.sessionName)
	r1, _, _ := procControlTraceW.Call(
		handle,
		uintptr(unsafe.Pointer(namePtr)),
		uintptr(unsafe.Pointer(&buf[0])),
		eventTraceControlQuery,
	)
	runtime.KeepAlive(namePtr)
	if r1 != 0 {
		runtime.KeepAlive(buf)
		return ETWStats{}, fmt.Errorf("ControlTraceW(QUERY) failed: %w", syscall.Errno(r1))
	}
	stats := ETWStats{
		EventsLost:          props.EventsLost,
		RealTimeBuffersLost: props.RealTimeBuffersLost,
	}
	runtime.KeepAlive(buf)
	return stats, nil
}

func (e *KernelNetworkETW) Start(ctx context.Context, onEvent func(accounting.PacketEvent)) error {
	if onEvent == nil {
		return fmt.Errorf("ETW callback must not be nil")
	}
	// Reserve the single in-process sink slot BEFORE calling StartTraceW so a
	// duplicate Start() never stops or leaks a live kernel trace session.
	etwCallbackMu.Lock()
	if etwSessionActive || etwActiveSink != nil {
		etwCallbackMu.Unlock()
		return fmt.Errorf("ETW Kernel-Network session already active in this process")
	}
	etwSessionActive = true
	etwActiveSink = onEvent
	etwCallbackMu.Unlock()
	defer func() {
		etwCallbackMu.Lock()
		etwActiveSink = nil
		etwSessionActive = false
		etwCallbackMu.Unlock()
	}()

	etwCBOnce.Do(func() {
		etwCBAddr = syscall.NewCallback(etwRecordCallback)
	})

	buf, props := allocTraceProps(e.sessionName)
	props.LogFileMode = eventTraceRealTimeMode
	props.BufferSize = etwBufferSizeKB
	props.MinimumBuffers = etwMinBuffers
	props.MaximumBuffers = etwMaxBuffers
	props.FlushTimer = 1

	namePtr, err := windows.UTF16PtrFromString(e.sessionName)
	if err != nil {
		return err
	}

	var sessionHandle uintptr
	r1, _, _ := procStartTraceW.Call(
		uintptr(unsafe.Pointer(&sessionHandle)),
		uintptr(unsafe.Pointer(namePtr)),
		uintptr(unsafe.Pointer(&buf[0])),
	)
	runtime.KeepAlive(namePtr)
	runtime.KeepAlive(buf)
	if syscall.Errno(r1) == errAlreadyExists {
		stopBuf, _ := allocTraceProps(e.sessionName)
		_, _, _ = procControlTraceW.Call(0, uintptr(unsafe.Pointer(namePtr)), uintptr(unsafe.Pointer(&stopBuf[0])), eventTraceControlStop)
		runtime.KeepAlive(stopBuf)
		buf, props = allocTraceProps(e.sessionName)
		props.LogFileMode = eventTraceRealTimeMode
		props.BufferSize = etwBufferSizeKB
		props.MinimumBuffers = etwMinBuffers
		props.MaximumBuffers = etwMaxBuffers
		props.FlushTimer = 1
		r1, _, _ = procStartTraceW.Call(
			uintptr(unsafe.Pointer(&sessionHandle)),
			uintptr(unsafe.Pointer(namePtr)),
			uintptr(unsafe.Pointer(&buf[0])),
		)
		runtime.KeepAlive(namePtr)
		runtime.KeepAlive(buf)
	}
	if r1 != 0 {
		return fmt.Errorf("StartTraceW(%s) failed: %w", e.sessionName, syscall.Errno(r1))
	}

	e.mu.Lock()
	e.sessionHandle = sessionHandle
	e.running = true
	e.mu.Unlock()
	defer func() {
		e.mu.Lock()
		e.running = false
		e.sessionHandle = 0
		e.mu.Unlock()
	}()

	var stopOnce sync.Once
	stopSession := func() {
		stopOnce.Do(func() {
			stopBuf, _ := allocTraceProps(e.sessionName)
			_, _, _ = procControlTraceW.Call(sessionHandle, uintptr(unsafe.Pointer(namePtr)), uintptr(unsafe.Pointer(&stopBuf[0])), eventTraceControlStop)
			runtime.KeepAlive(namePtr)
			runtime.KeepAlive(stopBuf)
		})
	}
	defer stopSession()

	provGUID := windows.GUID(KernelNetworkProviderGUID)
	// Match keywords for IPv4 (0x10) and IPv6 (0x20) network events.
	const ipv4AndIPv6 = uint64(0x30)
	r1, _, _ = procEnableTraceEx2.Call(
		sessionHandle,
		uintptr(unsafe.Pointer(&provGUID)),
		eventControlEnable,
		traceLevelInformation,
		uintptr(ipv4AndIPv6),
		0,
		0,
		0,
	)
	runtime.KeepAlive(&provGUID)
	if r1 != 0 {
		return fmt.Errorf("EnableTraceEx2 failed: %w", syscall.Errno(r1))
	}

	logfile := eventTraceLogfileW{
		LoggerName:          namePtr,
		ProcessTraceMode:    processTraceRealTime | processTraceEventRecord,
		EventRecordCallback: etwCBAddr,
	}
	traceHandle, _, lastErr := procOpenTraceW.Call(uintptr(unsafe.Pointer(&logfile)))
	runtime.KeepAlive(namePtr)
	runtime.KeepAlive(&logfile)
	if traceHandle == invalidProcessTraceH {
		return fmt.Errorf("OpenTraceW failed: %w", lastErr)
	}
	defer func() { _, _, _ = procCloseTrace.Call(traceHandle) }()

	var wg sync.WaitGroup
	done := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		select {
		case <-ctx.Done():
			stopSession()
		case <-done:
		}
	}()
	defer func() {
		close(done)
		wg.Wait()
	}()

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	handles := [1]uintptr{traceHandle}
	r1, _, _ = procProcessTrace.Call(uintptr(unsafe.Pointer(&handles[0])), 1, 0, 0)
	runtime.KeepAlive(&handles)
	if r1 != 0 && !errors.Is(ctx.Err(), context.Canceled) && ctx.Err() == nil {
		return fmt.Errorf("ProcessTrace failed: %w", syscall.Errno(r1))
	}
	return nil
}

func allocTraceProps(sessionName string) ([]byte, *eventTraceProperties) {
	nameUTF16, _ := windows.UTF16FromString(sessionName)
	propSize := int(unsafe.Sizeof(eventTraceProperties{}))
	nameBytes := len(nameUTF16) * 2
	total := propSize + nameBytes + 512
	buf := make([]byte, total)
	props := (*eventTraceProperties)(unsafe.Pointer(&buf[0]))
	props.Wnode.BufferSize = uint32(total)
	props.Wnode.Flags = wnodeFlagTracedGUID
	props.Wnode.ClientContext = 1 // QPC clock
	props.LoggerNameOffset = uint32(propSize)
	dst := unsafe.Slice((*uint16)(unsafe.Pointer(&buf[propSize])), len(nameUTF16))
	copy(dst, nameUTF16)
	return buf, props
}
