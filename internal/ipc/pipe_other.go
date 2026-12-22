//go:build !windows

package ipc

import (
	"context"
	"fmt"
)

type Server struct{}

func NewServer(_ string, _ func(Request) Response) (*Server, error) {
	return nil, fmt.Errorf("named pipe IPC requires Windows")
}

func NewPrivilegedServer(_ string, _ func(Request, bool) Response) (*Server, error) {
	return nil, fmt.Errorf("named pipe IPC requires Windows")
}

func (s *Server) Serve(_ context.Context, _ chan<- struct{}) error {
	return fmt.Errorf("named pipe IPC requires Windows")
}

func Call(_ context.Context, _ string, _ Request) (Response, error) {
	return Response{}, fmt.Errorf("named pipe IPC requires Windows")
}
