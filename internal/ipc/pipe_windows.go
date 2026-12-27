//go:build windows

package ipc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	pipeAccessDuplex          = 0x00000003
	fileFlagFirstPipeInstance = 0x00080000
	pipeTypeMessage           = 0x00000004
	pipeReadModeMessage       = 0x00000002
	pipeWait                  = 0x00000000
	pipeRejectRemoteClients   = 0x00000008
	pipeMaxInstances          = 8
	pipeBufferSize            = 16 * 1024

	// SYSTEM + Administrators full access; Interactive desktop user gets read/write data
	// WITHOUT FILE_CREATE_PIPE_INSTANCE (0x0004) so unprivileged users cannot squat pipe slots.
	// Mutating verbs additionally verify caller token membership via ImpersonateNamedPipeClient.
	pipeSDDL = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12019b;;;IU)"
	// Matching client access mask without FILE_CREATE_PIPE_INSTANCE / WRITE_DAC / WRITE_OWNER.
	pipeClientAccess = 0x0012019b

	waitPollSliceMS = 50
)

// serverIOTimeout bounds how long an idle/slow client may hold one of the pipeMaxInstances slots.
var serverIOTimeout = 5 * time.Second

var (
	kernel32                       = windows.NewLazySystemDLL("kernel32.dll")
	advapi32IPC                    = windows.NewLazySystemDLL("advapi32.dll")
	procCreateNamedPipeW           = kernel32.NewProc("CreateNamedPipeW")
	procConnectNamedPipe           = kernel32.NewProc("ConnectNamedPipe")
	procDisconnectNamedPipe        = kernel32.NewProc("DisconnectNamedPipe")
	procWaitNamedPipeW             = kernel32.NewProc("WaitNamedPipeW")
	procImpersonateNamedPipeClient = advapi32IPC.NewProc("ImpersonateNamedPipeClient")
	procRevertToSelf               = advapi32IPC.NewProc("RevertToSelf")
	errPipeConnected               = syscall.Errno(535)
)

// Server serves JSON message requests over a local Windows Named Pipe.
type Server struct {
	pipeName string
	handler  func(Request, bool) Response
}

func NewServer(pipeName string, handler func(Request) Response) (*Server, error) {
	if handler == nil {
		return nil, fmt.Errorf("IPC handler must not be nil")
	}
	return NewPrivilegedServer(pipeName, func(req Request, _ bool) Response {
		return handler(req)
	})
}

// NewPrivilegedServer passes whether the connected Named Pipe client holds an
// enabled SYSTEM or Administrators token into handler so mutating verbs fail closed.
func NewPrivilegedServer(pipeName string, handler func(Request, bool) Response) (*Server, error) {
	if pipeName == "" {
		pipeName = DefaultPipeName
	}
	if handler == nil {
		return nil, fmt.Errorf("IPC handler must not be nil")
	}
	return &Server{pipeName: pipeName, handler: handler}, nil
}

// Serve listens on the Named Pipe using overlapped I/O until ctx is cancelled.
func (s *Server) Serve(ctx context.Context, ready chan<- struct{}) error {
	sd, err := windows.SecurityDescriptorFromString(pipeSDDL)
	if err != nil {
		return fmt.Errorf("parse pipe security descriptor: %w", err)
	}
	sa := windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
	}
	namePtr, err := windows.UTF16PtrFromString(s.pipeName)
	if err != nil {
		return err
	}

	var wg sync.WaitGroup
	sem := make(chan struct{}, pipeMaxInstances)
	first := true
	for {
		if ctx.Err() != nil {
			wg.Wait()
			return nil
		}
		h, err := createPipeInstance(namePtr, &sa, first)
		if err != nil {
			// When all pipeMaxInstances are busy, wait briefly instead of exiting Serve permanently.
			if errors.Is(err, syscall.Errno(231)) && ctx.Err() == nil { // ERROR_PIPE_BUSY
				select {
				case <-ctx.Done():
					wg.Wait()
					return nil
				case <-time.After(50 * time.Millisecond):
				}
				continue
			}
			wg.Wait()
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		if first {
			first = false
			if ready != nil {
				close(ready)
			}
		}

		connected, cErr := connectNamedPipeOverlapped(ctx, h)
		if ctx.Err() != nil {
			_ = windows.CloseHandle(h)
			wg.Wait()
			return nil
		}
		if cErr != nil || !connected {
			_ = windows.CloseHandle(h)
			continue
		}
		select {
		case sem <- struct{}{}:
			wg.Add(1)
			go func(handle windows.Handle) {
				defer func() {
					_, _, _ = procDisconnectNamedPipe.Call(uintptr(handle))
					_ = windows.CloseHandle(handle)
					<-sem
					wg.Done()
				}()
				s.serveConn(ctx, handle)
			}(h)
		default:
			wCtx, wCancel := context.WithTimeout(ctx, serverIOTimeout)
			writeResponse(wCtx, h, Response{OK: false, Error: "service busy"})
			wCancel()
			_ = windows.FlushFileBuffers(h)
			_, _, _ = procDisconnectNamedPipe.Call(uintptr(h))
			_ = windows.CloseHandle(h)
		}
	}
}

var ipcBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, MaxMessageBytes)
		return &b
	},
}

func (s *Server) serveConn(parentCtx context.Context, h windows.Handle) {
	ioCtx, ioCancel := context.WithTimeout(parentCtx, serverIOTimeout)
	defer ioCancel()

	bp := ipcBufPool.Get().(*[]byte)
	buf := *bp
	defer ipcBufPool.Put(bp)

	n, err := readFileOverlapped(ioCtx, h, buf)
	if err != nil {
		if errors.Is(err, windows.ERROR_MORE_DATA) {
			writeResponse(ioCtx, h, Response{OK: false, Error: "request exceeds maximum message size"})
			_ = windows.FlushFileBuffers(h)
		}
		return
	}
	if n == 0 {
		return
	}
	var req Request
	if err := json.Unmarshal(buf[:n], &req); err != nil {
		writeResponse(ioCtx, h, Response{OK: false, Error: "invalid request JSON"})
		_ = windows.FlushFileBuffers(h)
		return
	}
	callerAdmin := isPipeCallerAdmin(h)
	writeResponse(ioCtx, h, s.handler(req, callerAdmin))
	// Ensure the client reads the response before DisconnectNamedPipe discards unread bytes.
	_ = windows.FlushFileBuffers(h)
}

func isPipeCallerAdmin(h windows.Handle) bool {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	r1, _, _ := procImpersonateNamedPipeClient.Call(uintptr(h))
	if r1 == 0 {
		return false
	}
	defer func() { _, _, _ = procRevertToSelf.Call() }()

	var tok windows.Token
	if err := windows.OpenThreadToken(windows.CurrentThread(), windows.TOKEN_QUERY, true, &tok); err != nil {
		return false
	}
	defer func() { _ = tok.Close() }()

	adminSID, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err == nil {
		if ok, mErr := tok.IsMember(adminSID); mErr == nil && ok {
			return true
		}
	}
	sysSID, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err == nil {
		if ok, mErr := tok.IsMember(sysSID); mErr == nil && ok {
			return true
		}
	}
	return false
}

func writeResponse(ctx context.Context, h windows.Handle, resp Response) {
	data, err := json.Marshal(resp)
	if err != nil || len(data) > MaxMessageBytes {
		data = []byte(`{"ok":false,"error":"response encoding failed"}`)
	}
	_, _ = writeFileOverlapped(ctx, h, data)
}

func createPipeInstance(namePtr *uint16, sa *windows.SecurityAttributes, first bool) (windows.Handle, error) {
	openMode := uintptr(pipeAccessDuplex | windows.FILE_FLAG_OVERLAPPED)
	if first {
		// Fail closed if another process already squatted this pipe name.
		openMode |= fileFlagFirstPipeInstance
	}
	pipeMode := uintptr(pipeTypeMessage | pipeReadModeMessage | pipeWait | pipeRejectRemoteClients)
	r1, _, lastErr := procCreateNamedPipeW.Call(
		uintptr(unsafe.Pointer(namePtr)),
		openMode,
		pipeMode,
		pipeMaxInstances,
		pipeBufferSize,
		pipeBufferSize,
		0,
		uintptr(unsafe.Pointer(sa)),
	)
	runtime.KeepAlive(namePtr)
	runtime.KeepAlive(sa)
	h := windows.Handle(r1)
	if h == windows.InvalidHandle {
		return 0, fmt.Errorf("CreateNamedPipeW failed: %w", lastErr)
	}
	return h, nil
}

func connectNamedPipeOverlapped(ctx context.Context, h windows.Handle) (bool, error) {
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return false, err
	}
	defer func() { _ = windows.CloseHandle(ev) }()

	var ov windows.Overlapped
	ov.HEvent = ev
	r1, _, lastErr := procConnectNamedPipe.Call(uintptr(h), uintptr(unsafe.Pointer(&ov)))
	runtime.KeepAlive(&ov)
	if r1 != 0 || errors.Is(lastErr, errPipeConnected) {
		return true, nil
	}
	if !errors.Is(lastErr, windows.ERROR_IO_PENDING) {
		return false, lastErr
	}
	_, waitErr := waitOverlapped(ctx, h, &ov)
	if waitErr != nil {
		return false, waitErr
	}
	return true, nil
}

func readFileOverlapped(ctx context.Context, h windows.Handle, buf []byte) (uint32, error) {
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = windows.CloseHandle(ev) }()

	var ov windows.Overlapped
	ov.HEvent = ev
	var n uint32
	err = windows.ReadFile(h, buf, &n, &ov)
	if err == nil {
		runtime.KeepAlive(buf)
		runtime.KeepAlive(&ov)
		return n, nil
	}
	if !errors.Is(err, windows.ERROR_IO_PENDING) {
		runtime.KeepAlive(buf)
		runtime.KeepAlive(&ov)
		return n, err
	}
	n, wErr := waitOverlapped(ctx, h, &ov)
	runtime.KeepAlive(buf)
	return n, wErr
}

func writeFileOverlapped(ctx context.Context, h windows.Handle, data []byte) (uint32, error) {
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = windows.CloseHandle(ev) }()

	var ov windows.Overlapped
	ov.HEvent = ev
	var n uint32
	err = windows.WriteFile(h, data, &n, &ov)
	if err == nil {
		runtime.KeepAlive(data)
		runtime.KeepAlive(&ov)
		return n, nil
	}
	if !errors.Is(err, windows.ERROR_IO_PENDING) {
		runtime.KeepAlive(data)
		runtime.KeepAlive(&ov)
		return n, err
	}
	n, wErr := waitOverlapped(ctx, h, &ov)
	runtime.KeepAlive(data)
	return n, wErr
}

func waitOverlapped(ctx context.Context, h windows.Handle, ov *windows.Overlapped) (uint32, error) {
	var n uint32
	for {
		if ctx.Err() != nil {
			_ = windows.CancelIoEx(h, ov)
			// Wait for the cancelled I/O to finish before returning so the kernel
			// never writes into a buffer that has already been recycled to ipcBufPool.
			err := windows.GetOverlappedResult(h, ov, &n, true)
			runtime.KeepAlive(ov)
			if err == nil {
				return n, nil
			}
			return n, ctx.Err()
		}
		waitMS := uint32(waitPollSliceMS)
		if dl, ok := ctx.Deadline(); ok {
			rem := time.Until(dl).Milliseconds()
			if rem <= 0 {
				continue
			}
			if rem < int64(waitMS) {
				waitMS = uint32(rem)
			}
		}
		res, err := windows.WaitForSingleObject(ov.HEvent, waitMS)
		if res == windows.WAIT_OBJECT_0 {
			gErr := windows.GetOverlappedResult(h, ov, &n, false)
			runtime.KeepAlive(ov)
			return n, gErr
		}
		if res == uint32(windows.WAIT_TIMEOUT) {
			continue
		}
		_ = windows.CancelIoEx(h, ov)
		_ = windows.GetOverlappedResult(h, ov, &n, true)
		runtime.KeepAlive(ov)
		if err != nil {
			return n, err
		}
		return n, fmt.Errorf("WaitForSingleObject unexpected status: %d", res)
	}
}

// Call sends one JSON request to the service Named Pipe and returns the response.
func Call(ctx context.Context, pipeName string, req Request) (Response, error) {
	if pipeName == "" {
		pipeName = DefaultPipeName
	}
	namePtr, err := windows.UTF16PtrFromString(pipeName)
	if err != nil {
		return Response{}, err
	}

	timeoutMS := uint32(1500)
	ioCtx := ctx
	var ioCancel context.CancelFunc
	if dl, ok := ctx.Deadline(); ok {
		rem := time.Until(dl).Milliseconds()
		if rem <= 0 {
			return Response{}, context.DeadlineExceeded
		}
		if rem < int64(timeoutMS) {
			timeoutMS = uint32(rem)
		}
	} else {
		ioCtx, ioCancel = context.WithTimeout(ctx, time.Duration(timeoutMS)*time.Millisecond)
		defer ioCancel()
	}

	h, err := openPipeWithRetry(namePtr, timeoutMS)
	if err != nil {
		return Response{}, err
	}
	defer func() { _ = windows.CloseHandle(h) }()

	data, err := json.Marshal(req)
	if err != nil {
		return Response{}, fmt.Errorf("marshal request: %w", err)
	}
	if len(data) > MaxMessageBytes {
		return Response{}, fmt.Errorf("request exceeds %d bytes", MaxMessageBytes)
	}
	if _, err := writeFileOverlapped(ioCtx, h, data); err != nil {
		return Response{}, fmt.Errorf("write pipe: %w", err)
	}
	bp := ipcBufPool.Get().(*[]byte)
	buf := *bp
	defer ipcBufPool.Put(bp)
	read, err := readFileOverlapped(ioCtx, h, buf)
	if err != nil {
		return Response{}, fmt.Errorf("read pipe: %w", err)
	}
	var resp Response
	if err := json.Unmarshal(buf[:read], &resp); err != nil {
		return Response{}, fmt.Errorf("decode response: %w", err)
	}
	return resp, nil
}

func openPipeWithRetry(namePtr *uint16, timeoutMS uint32) (windows.Handle, error) {
	deadline := time.Now().Add(time.Duration(timeoutMS) * time.Millisecond)
	for {
		h, err := windows.CreateFile(namePtr, pipeClientAccess, 0, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OVERLAPPED, 0)
		if err == nil {
			mode := uint32(pipeReadModeMessage)
			_ = windows.SetNamedPipeHandleState(h, &mode, nil, nil)
			return h, nil
		}
		if errors.Is(err, windows.ERROR_PIPE_BUSY) && time.Now().Before(deadline) {
			rem := uint32(time.Until(deadline).Milliseconds())
			if rem == 0 {
				rem = 1
			}
			_, _, _ = procWaitNamedPipeW.Call(uintptr(unsafe.Pointer(namePtr)), uintptr(rem))
			runtime.KeepAlive(namePtr)
			continue
		}
		return 0, fmt.Errorf("connect pipe: %w", err)
	}
}
