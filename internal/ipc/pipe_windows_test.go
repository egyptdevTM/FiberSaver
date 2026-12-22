//go:build windows

package ipc

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"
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
