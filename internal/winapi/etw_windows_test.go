//go:build windows && (amd64 || arm64)

package winapi

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/egyptdevTM/FiberSaver/internal/core/accounting"
)

func TestKernelNetworkETWLiveSession(t *testing.T) {
	sessionName := fmt.Sprintf("FiberSaverETWTest-%d", os.Getpid())
	stream := NewKernelNetworkETW(sessionName)

	ctx, cancel := context.WithTimeout(context.Background(), 2500*time.Millisecond)
	defer cancel()

	var count atomic.Int64
	errCh := make(chan error, 1)
	go func() {
		errCh <- stream.Start(ctx, func(ev accounting.PacketEvent) {
			if ev.PID > 0 && (ev.RxBytes > 0 || ev.TxBytes > 0) {
				count.Add(1)
			}
		})
	}()

	// Generate guaranteed local loopback UDP traffic so ETW emits events immediately.
	go func() {
		time.Sleep(400 * time.Millisecond)
		pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			return
		}
		defer func() { _ = pc.Close() }()
		conn, err := net.Dial("udp4", pc.LocalAddr().String())
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		payload := make([]byte, 512)
		for i := 0; i < 8; i++ {
			_, _ = conn.Write(payload)
			time.Sleep(50 * time.Millisecond)
		}
	}()

	err := <-errCh
	if err != nil {
		if errors.Is(err, syscall.ERROR_ACCESS_DENIED) {
			t.Skip("skipping live ETW test without Administrator privileges")
		}
		t.Fatalf("ETW Start failed: %v", err)
	}
	t.Logf("live ETW captured %d Kernel-Network events with payload PID", count.Load())
	if count.Load() == 0 {
		t.Fatal("expected at least 1 live Kernel-Network event with payload PID > 0")
	}
}
