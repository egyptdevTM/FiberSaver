//go:build windows && (amd64 || arm64)

package winapi

import (
	"context"
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/egyptdevTM/FiberSaver/internal/core/tier2"
)

// Verified constants from official upstream basil00/Divert v2.2.2 include/windivert.h (LGPLv3).
const (
	WinDivertLayerNetwork  uintptr = 0
	WinDivertLayerFlow     uintptr = 2
	WinDivertFlagSniff     uint64  = 0x0001
	WinDivertFlagRecvOnly  uint64  = 0x0004
	WinDivertParamQueueLen uintptr = 0
	WinDivertParamQueueTim uintptr = 1
	WinDivertParamQueueSiz uintptr = 2
	WinDivertShutdownRecv  uintptr = 0x1
	WinDivertShutdownSend  uintptr = 0x2
	WinDivertShutdownBoth  uintptr = 0x3

	winDivertQueueSizeMin int64 = 65535
	winDivertQueueSizeMax int64 = 33554432
	winDivertMaxPacketBuf       = 65535
)

// WinDivertDefaultWANFilter excludes loopback, impostor, RFC 1918 IPv4 LAN,
// link-local (169.254/16), multicast (224/4), limited broadcast,
// IPv6 loopback (::1), ULA (fc00::/7), link-local (fe80::/10), and multicast (ff00::/8).
// Exclusions are gated on direction so NAT'd inbound WAN downloads (DstAddr = RFC 1918) are still captured.
const WinDivertDefaultWANFilter = "!loopback and !impostor and (" +
	"(ip and ((outbound and " +
	"(ip.DstAddr < 10.0.0.0 or ip.DstAddr > 10.255.255.255) and " +
	"(ip.DstAddr < 172.16.0.0 or ip.DstAddr > 172.31.255.255) and " +
	"(ip.DstAddr < 192.168.0.0 or ip.DstAddr > 192.168.255.255) and " +
	"(ip.DstAddr < 127.0.0.0 or ip.DstAddr > 127.255.255.255) and " +
	"(ip.DstAddr < 169.254.0.0 or ip.DstAddr > 169.254.255.255) and " +
	"(ip.DstAddr < 224.0.0.0 or ip.DstAddr > 239.255.255.255) and " +
	"ip.DstAddr != 255.255.255.255) or (inbound and " +
	"(ip.SrcAddr < 10.0.0.0 or ip.SrcAddr > 10.255.255.255) and " +
	"(ip.SrcAddr < 172.16.0.0 or ip.SrcAddr > 172.31.255.255) and " +
	"(ip.SrcAddr < 192.168.0.0 or ip.SrcAddr > 192.168.255.255) and " +
	"(ip.SrcAddr < 127.0.0.0 or ip.SrcAddr > 127.255.255.255) and " +
	"(ip.SrcAddr < 169.254.0.0 or ip.SrcAddr > 169.254.255.255) and " +
	"(ip.SrcAddr < 224.0.0.0 or ip.SrcAddr > 239.255.255.255) and " +
	"ip.SrcAddr != 255.255.255.255))) or " +
	"(ipv6 and ((outbound and ipv6.DstAddr != ::1 and " +
	"(ipv6.DstAddr < fc00:: or ipv6.DstAddr > fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff) and " +
	"(ipv6.DstAddr < fe80:: or ipv6.DstAddr > febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff) and " +
	"(ipv6.DstAddr < ff00:: or ipv6.DstAddr > ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff)) or " +
	"(inbound and ipv6.SrcAddr != ::1 and " +
	"(ipv6.SrcAddr < fc00:: or ipv6.SrcAddr > fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff) and " +
	"(ipv6.SrcAddr < fe80:: or ipv6.SrcAddr > febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff) and " +
	"(ipv6.SrcAddr < ff00:: or ipv6.SrcAddr > ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff))))" +
	")"

// Verified bit position of WINDIVERT_ADDRESS.Outbound from windivert.h v2.2.2 (Layer:8, Event:8, Sniffed:1, Outbound:1).
const winDivertFlagOutbound uint32 = 1 << 17

// WinDivertDataNetwork mirrors WINDIVERT_DATA_NETWORK (8 bytes).
type WinDivertDataNetwork struct {
	IfIdx    uint32
	SubIfIdx uint32
}

// WinDivertDataFlow mirrors WINDIVERT_DATA_FLOW (64 bytes padded to align 8).
type WinDivertDataFlow struct {
	EndpointId       uint64
	ParentEndpointId uint64
	ProcessId        uint32
	LocalAddr        [4]uint32
	RemoteAddr       [4]uint32
	LocalPort        uint16
	RemotePort       uint16
	Protocol         uint8
	_                [7]byte
}

// WinDivertAddress mirrors WINDIVERT_ADDRESS (80 bytes, align 8) from windivert.h v2.2.2.
type WinDivertAddress struct {
	Timestamp int64
	Flags     uint32
	Reserved2 uint32
	Data      [64]byte
}

// Compile-time C-ABI size and offset assertions matching upstream windivert.c checks.
const (
	_ = unsafe.Sizeof(WinDivertAddress{}) - 80
	_ = 80 - unsafe.Sizeof(WinDivertAddress{})
	_ = unsafe.Offsetof(WinDivertAddress{}.Flags) - 8
	_ = 8 - unsafe.Offsetof(WinDivertAddress{}.Flags)
	_ = unsafe.Offsetof(WinDivertAddress{}.Reserved2) - 12
	_ = 12 - unsafe.Offsetof(WinDivertAddress{}.Reserved2)
	_ = unsafe.Offsetof(WinDivertAddress{}.Data) - 16
	_ = 16 - unsafe.Offsetof(WinDivertAddress{}.Data)
	_ = unsafe.Sizeof(WinDivertDataNetwork{}) - 8
	_ = 8 - unsafe.Sizeof(WinDivertDataNetwork{})
	_ = unsafe.Sizeof(WinDivertDataFlow{}) - 64
	_ = 64 - unsafe.Sizeof(WinDivertDataFlow{})
	_ = unsafe.Offsetof(WinDivertDataFlow{}.Protocol) - 56
	_ = 56 - unsafe.Offsetof(WinDivertDataFlow{}.Protocol)
)

// WinDivertStats exposes runtime Tier 2 counters.
type WinDivertStats struct {
	PacketsPaced  uint64
	BytesPaced    uint64
	UploadBytes   uint64
	DownloadBytes uint64
	FlowEvents    uint64
	QueueBytes    int64
}

var winDivertBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, winDivertMaxPacketBuf)
		return &b
	},
}

// WinDivertShaper dynamically loads an unmodified, SHA-256-verified LGPLv3
// WinDivert 2.2.2 DLL via LazyDLL (zero static linking, never bundled in installer).
type WinDivertShaper struct {
	dllPath    string
	queueBytes int64
	rateMbps   float64

	dll       *windows.LazyDLL
	openProc  *windows.LazyProc
	recvEx    *windows.LazyProc
	sendEx    *windows.LazyProc
	calcCS    *windows.LazyProc
	setParam  *windows.LazyProc
	shutdown  *windows.LazyProc
	closeProc *windows.LazyProc

	mu         sync.Mutex
	flowHandle windows.Handle
	netHandle  windows.Handle
	packets    atomic.Uint64
	bytes      atomic.Uint64
	upBytes    atomic.Uint64
	downBytes  atomic.Uint64
	flowEvents atomic.Uint64
}

// NewWinDivertShaper gates creation behind every Tier 2 safety invariant
// (OptIn, HVCI OFF, no active anti-cheat, regular file <= 16 MB, constant-time SHA-256).
func NewWinDivertShaper(in tier2.GateInput) (*WinDivertShaper, tier2.Decision, error) {
	dec := tier2.Evaluate(in)
	if !dec.Allowed {
		return nil, dec, fmt.Errorf("tier2 denied: %s", dec.Reason)
	}
	dll := windows.NewLazyDLL(in.DLLPath)
	rate := in.RateMbps
	if rate <= 0 {
		rate = 2.0
	}
	s := &WinDivertShaper{
		dllPath:    in.DLLPath,
		queueBytes: dec.QueueBytes,
		rateMbps:   rate,
		dll:        dll,
		openProc:   dll.NewProc("WinDivertOpen"),
		recvEx:     dll.NewProc("WinDivertRecvEx"),
		sendEx:     dll.NewProc("WinDivertSendEx"),
		calcCS:     dll.NewProc("WinDivertHelperCalcChecksums"),
		setParam:   dll.NewProc("WinDivertSetParam"),
		shutdown:   dll.NewProc("WinDivertShutdown"),
		closeProc:  dll.NewProc("WinDivertClose"),
	}
	return s, dec, nil
}

// Stats returns live paced packet/byte totals and configured 60 ms queue bytes.
func (s *WinDivertShaper) Stats() WinDivertStats {
	return WinDivertStats{
		PacketsPaced:  s.packets.Load(),
		BytesPaced:    s.bytes.Load(),
		UploadBytes:   s.upBytes.Load(),
		DownloadBytes: s.downBytes.Load(),
		FlowEvents:    s.flowEvents.Load(),
		QueueBytes:    s.queueBytes,
	}
}

// Start opens dual FLOW (sniff) + NETWORK handles and paces packets until ctx
// is cancelled. Re-injects via the same handle after WinDivertHelperCalcChecksums.
func (s *WinDivertShaper) Start(ctx context.Context) error {
	if err := s.dll.Load(); err != nil {
		return fmt.Errorf("load WinDivert DLL: %w", err)
	}
	flowFilter := append([]byte("true"), 0)
	fh, _, fErr := s.openProc.Call(
		uintptr(unsafe.Pointer(&flowFilter[0])),
		WinDivertLayerFlow,
		0,
		uintptr(WinDivertFlagSniff|WinDivertFlagRecvOnly),
	)
	runtime.KeepAlive(flowFilter)
	if fh == 0 || windows.Handle(fh) == windows.InvalidHandle {
		return fmt.Errorf("WinDivertOpen FLOW failed: %w", fErr)
	}
	netFilter := append([]byte(WinDivertDefaultWANFilter), 0)
	nh, _, nErr := s.openProc.Call(
		uintptr(unsafe.Pointer(&netFilter[0])),
		WinDivertLayerNetwork,
		0,
		0,
	)
	runtime.KeepAlive(netFilter)
	if nh == 0 || windows.Handle(nh) == windows.InvalidHandle {
		_, _, _ = s.closeProc.Call(fh)
		return fmt.Errorf("WinDivertOpen NETWORK failed: %w", nErr)
	}

	qSize := s.queueBytes
	if qSize < winDivertQueueSizeMin {
		qSize = winDivertQueueSizeMin
	}
	if qSize > winDivertQueueSizeMax {
		qSize = winDivertQueueSizeMax
	}
	if ok, _, pErr := s.setParam.Call(nh, WinDivertParamQueueSiz, uintptr(qSize)); ok == 0 {
		_, _, _ = s.closeProc.Call(fh)
		_, _, _ = s.closeProc.Call(nh)
		return fmt.Errorf("WinDivertSetParam QUEUE_SIZE failed: %w", pErr)
	}

	s.mu.Lock()
	s.flowHandle = windows.Handle(fh)
	s.netHandle = windows.Handle(nh)
	s.mu.Unlock()

	defer s.Close()

	stopDone := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(stopDone)
		s.mu.Lock()
		f := s.flowHandle
		n := s.netHandle
		s.mu.Unlock()
		if f != 0 && f != windows.InvalidHandle {
			_, _, _ = s.shutdown.Call(uintptr(f), WinDivertShutdownRecv)
		}
		if n != 0 && n != windows.InvalidHandle {
			// Stop receiving first so in-flight packets can still reinject via SendEx before Close.
			_, _, _ = s.shutdown.Call(uintptr(n), WinDivertShutdownRecv)
		}
	})
	defer func() {
		if !stop() {
			// Wait for an in-flight AfterFunc callback to finish before defer s.Close() frees handles.
			<-stopDone
		}
	}()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		s.sniffFlowLoop(ctx, windows.Handle(fh))
	}()
	go func() {
		defer wg.Done()
		s.paceNetworkLoop(ctx, windows.Handle(nh))
	}()
	wg.Wait()
	return nil
}

func (s *WinDivertShaper) sniffFlowLoop(ctx context.Context, h windows.Handle) {
	var addr WinDivertAddress
	var addrLen uint32
	for ctx.Err() == nil {
		addrLen = uint32(unsafe.Sizeof(addr))
		ok, _, _ := s.recvEx.Call(
			uintptr(h),
			0,
			0,
			0,
			0,
			uintptr(unsafe.Pointer(&addr)),
			uintptr(unsafe.Pointer(&addrLen)),
			0,
		)
		if ok == 0 {
			return
		}
		s.flowEvents.Add(1)
	}
}

func (s *WinDivertShaper) paceNetworkLoop(ctx context.Context, h windows.Handle) {
	bp := winDivertBufPool.Get().(*[]byte)
	buf := *bp
	defer winDivertBufPool.Put(bp)

	var addr WinDivertAddress
	var recvLen, addrLen, sendLen uint32
	var nextAvail time.Time
	bytesPerSec := (s.rateMbps * 1_000_000.0) / 8.0

	for ctx.Err() == nil {
		addrLen = uint32(unsafe.Sizeof(addr))
		recvLen = 0
		ok, _, _ := s.recvEx.Call(
			uintptr(h),
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(len(buf)),
			uintptr(unsafe.Pointer(&recvLen)),
			0,
			uintptr(unsafe.Pointer(&addr)),
			uintptr(unsafe.Pointer(&addrLen)),
			0,
		)
		if ok == 0 || recvLen == 0 {
			return
		}
		if bytesPerSec > 0 {
			dur := time.Duration(float64(time.Second) * float64(recvLen) / bytesPerSec)
			now := time.Now()
			if nextAvail.Before(now) {
				nextAvail = now
			}
			wait := nextAvail.Sub(now)
			if wait > 60*time.Millisecond {
				wait = 60 * time.Millisecond
				nextAvail = now.Add(wait)
			}
			nextAvail = nextAvail.Add(dur)
			if wait > 0 {
				t := time.NewTimer(wait)
				select {
				case <-ctx.Done():
					t.Stop()
					// Reinject immediately so shutdown never drops an in-flight packet.
				case <-t.C:
				}
			}
		}
		_, _, _ = s.calcCS.Call(
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(recvLen),
			uintptr(unsafe.Pointer(&addr)),
			0,
		)
		sendOk, _, _ := s.sendEx.Call(
			uintptr(h),
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(recvLen),
			uintptr(unsafe.Pointer(&sendLen)),
			0,
			uintptr(unsafe.Pointer(&addr)),
			uintptr(addrLen),
			0,
		)
		if sendOk == 0 || sendLen == 0 {
			continue
		}
		s.packets.Add(1)
		s.bytes.Add(uint64(sendLen))
		if addr.Flags&winDivertFlagOutbound != 0 {
			s.upBytes.Add(uint64(sendLen))
		} else {
			s.downBytes.Add(uint64(sendLen))
		}
	}
}

// Close shuts down and closes both WinDivert handles safely.
func (s *WinDivertShaper) Close() {
	s.mu.Lock()
	fh := s.flowHandle
	nh := s.netHandle
	s.flowHandle = 0
	s.netHandle = 0
	s.mu.Unlock()
	if fh != 0 && fh != windows.InvalidHandle {
		_, _, _ = s.shutdown.Call(uintptr(fh), WinDivertShutdownBoth)
		_, _, _ = s.closeProc.Call(uintptr(fh))
	}
	if nh != 0 && nh != windows.InvalidHandle {
		_, _, _ = s.shutdown.Call(uintptr(nh), WinDivertShutdownBoth)
		_, _, _ = s.closeProc.Call(uintptr(nh))
	}
}
