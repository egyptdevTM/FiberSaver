//go:build windows

package ipc

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestNamedPipeRoundTrip(t *testing.T) {
	pipeName := fmt.Sprintf(`\\.\pipe\FiberSaverTest-%d-%d`, os.Getpid(), time.Now().UnixNano())
	srv, err := NewServer(pipeName, func(req Request) Response {
		if req.Cmd == "status" {
			return Response{
				OK: true,
				Status: &StatusPayload{
					Version:       "test",
					PauseForGames: req.Value != nil && *req.Value,
				},
			}
		}
		return Response{OK: false, Error: "unknown cmd"}
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan struct{})
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Serve(ctx, ready) }()
	<-ready

	resp, err := Call(ctx, pipeName, Request{Cmd: "status"})
	if err != nil {
		t.Fatalf("Call status: %v", err)
	}
	if !resp.OK || resp.Status == nil || resp.Status.Version != "test" {
		t.Fatalf("unexpected response: %+v", resp)
	}

	// Verify FILE_FLAG_FIRST_PIPE_INSTANCE blocks a second server squatting the same pipe name.
	squatSrv, err := NewServer(pipeName, func(_ Request) Response { return Response{OK: true} })
	if err != nil {
		t.Fatalf("NewServer squat: %v", err)
	}
	if sErr := squatSrv.Serve(ctx, nil); sErr == nil {
		t.Fatal("expected duplicate pipe server to fail closed via FILE_FLAG_FIRST_PIPE_INSTANCE")
	}

	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("Serve exit error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Serve did not exit cleanly after cancel")
	}
}

func TestIdleClientTimesOutAndServerExitsOnCancel(t *testing.T) {
	origTimeout := serverIOTimeout
	serverIOTimeout = 250 * time.Millisecond
	defer func() { serverIOTimeout = origTimeout }()

	pipeName := fmt.Sprintf(`\\.\pipe\FiberSaverIdle-%d-%d`, os.Getpid(), time.Now().UnixNano())
	srv, err := NewServer(pipeName, func(req Request) Response {
		return Response{OK: true, Status: &StatusPayload{Version: "ok"}}
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan struct{})
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Serve(ctx, ready) }()
	<-ready

	namePtr, err := windows.UTF16PtrFromString(pipeName)
	if err != nil {
		t.Fatalf("UTF16PtrFromString: %v", err)
	}
	// Saturate all pipeMaxInstances with silent idle clients that never write a request.
	var conns []windows.Handle
	defer func() {
		for _, h := range conns {
			_ = windows.CloseHandle(h)
		}
	}()
	for i := 0; i < pipeMaxInstances; i++ {
		h, oErr := openPipeWithRetry(namePtr, 1000)
		if oErr != nil {
			t.Fatalf("open idle client %d: %v", i, oErr)
		}
		conns = append(conns, h)
	}

	// Wait past serverIOTimeout so idle clients are evicted and slots reopen.
	time.Sleep(600 * time.Millisecond)

	callCtx, callCancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer callCancel()
	resp, cErr := Call(callCtx, pipeName, Request{Cmd: "status"})
	if cErr != nil || !resp.OK {
		t.Fatalf("expected live call to succeed after idle clients evicted, got resp=%+v err=%v", resp, cErr)
	}

	cancel()
	select {
	case sErr := <-errCh:
		if sErr != nil {
			t.Fatalf("Serve exit error: %v", sErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Serve did not exit cleanly after cancel")
	}
}
