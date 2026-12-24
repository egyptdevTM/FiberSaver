//go:build windows && (amd64 || arm64)

package winapi

import (
	"fmt"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	procFwpmSubLayerAdd0 = fwpuclnt.NewProc("FwpmSubLayerAdd0")
)

const (
	fwpUint8  uint32 = 1
	fwpUint16 uint32 = 2
)

var (
	// FWPM_CONDITION_IP_PROTOCOL: {3971ef2b-623e-4f9a-8cb1-6e79b806b9a7}
	conditionIPProtocol = windows.GUID{
		Data1: 0x3971ef2b,
		Data2: 0x623e,
		Data3: 0x4f9a,
		Data4: [8]byte{0x8c, 0xb1, 0x6e, 0x79, 0xb8, 0x06, 0xb9, 0xa7},
	}
	// FWPM_CONDITION_IP_REMOTE_PORT: {c35a604d-d22b-4e1a-91b4-68f674ee674b}
	conditionIPRemotePort = windows.GUID{
		Data1: 0xc35a604d,
		Data2: 0xd22b,
		Data3: 0x4e1a,
		Data4: [8]byte{0x91, 0xb4, 0x68, 0xf6, 0x74, 0xee, 0x67, 0x4b},
	}
	// FiberSaver dynamic sublayer GUID: {5f2c4e18-7a9b-4d12-8e4c-1b0d9a3e5f70}
	FiberSaverSublayerKey = windows.GUID{
		Data1: 0x5f2c4e18,
		Data2: 0x7a9b,
		Data3: 0x4d12,
		Data4: [8]byte{0x8e, 0x4c, 0x1b, 0x0d, 0x9a, 0x3e, 0x5f, 0x70},
	}
)

// FwpmSublayer0 mirrors FWPM_SUBLAYER0 (72 bytes on amd64).
type FwpmSublayer0 struct {
	SubLayerKey  windows.GUID
	DisplayData  FwpmDisplayData0
	Flags        uint32
	ProviderKey  *windows.GUID
	ProviderData FwpByteBlob
	Weight       uint16
}

// FwpV4AddrAndMask mirrors FWP_V4_ADDR_AND_MASK (8 bytes).
type FwpV4AddrAndMask struct {
	Addr uint32
	Mask uint32
}

// FwpV6AddrAndMask mirrors FWP_V6_ADDR_AND_MASK (17 bytes).
type FwpV6AddrAndMask struct {
	Addr         [16]uint8
	PrefixLength uint8
}

// Compile-time amd64 C-ABI assertions matching docs/win32_contracts.md.
const (
	_ = unsafe.Sizeof(FwpmSublayer0{}) - 72
	_ = 72 - unsafe.Sizeof(FwpmSublayer0{})
	_ = unsafe.Offsetof(FwpmSublayer0{}.DisplayData) - 16
	_ = 16 - unsafe.Offsetof(FwpmSublayer0{}.DisplayData)
	_ = unsafe.Offsetof(FwpmSublayer0{}.Flags) - 32
	_ = 32 - unsafe.Offsetof(FwpmSublayer0{}.Flags)
	_ = unsafe.Offsetof(FwpmSublayer0{}.ProviderKey) - 40
	_ = 40 - unsafe.Offsetof(FwpmSublayer0{}.ProviderKey)
	_ = unsafe.Offsetof(FwpmSublayer0{}.ProviderData) - 48
	_ = 48 - unsafe.Offsetof(FwpmSublayer0{}.ProviderData)
	_ = unsafe.Offsetof(FwpmSublayer0{}.Weight) - 64
	_ = 64 - unsafe.Offsetof(FwpmSublayer0{}.Weight)

	_ = unsafe.Sizeof(FwpV4AddrAndMask{}) - 8
	_ = 8 - unsafe.Sizeof(FwpV4AddrAndMask{})
	_ = unsafe.Sizeof(FwpV6AddrAndMask{}) - 17
	_ = 17 - unsafe.Sizeof(FwpV6AddrAndMask{})
)

// AddSublayer registers a dynamic WFP sublayer for FiberSaver's rules.
func (s *WFPSession) AddSublayer(key windows.GUID, name, description string, weight uint16) error {
	if s == nil {
		return fmt.Errorf("WFP session is not open")
	}
	namePtr, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	descPtr, err := windows.UTF16PtrFromString(description)
	if err != nil {
		return err
	}
	sl := FwpmSublayer0{
		SubLayerKey: key,
		DisplayData: FwpmDisplayData0{Name: namePtr, Description: descPtr},
		Weight:      weight,
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.handle == 0 {
		return fmt.Errorf("WFP session is not open")
	}
	// FWP_E_ALREADY_EXISTS: sublayer already registered in this dynamic session.
	const fwpAlreadyExists uintptr = 0x80320009
	r1, _, _ := procFwpmSubLayerAdd0.Call(s.handle, uintptr(unsafe.Pointer(&sl)), 0)
	runtime.KeepAlive(namePtr)
	runtime.KeepAlive(descPtr)
	runtime.KeepAlive(&sl)
	if r1 != 0 && r1 != fwpAlreadyExists {
		return fmt.Errorf("FwpmSubLayerAdd0 failed: %w", syscall.Errno(r1))
	}
	return nil
}

// BlockQUIC ensures FiberSaver's dynamic sublayer exists and blocks outbound
// IPv4+IPv6 UDP/443 so open Chrome, Edge, Firefox, Brave, and Electron apps fall
// back instantaneously to TCP/HTTP2 without restart or TLS inspection.
// Filters vanish automatically if the dynamic session closes or FiberSaver crashes.
func (s *WFPSession) BlockQUIC() ([]uint64, error) {
	if err := s.AddSublayer(FiberSaverSublayerKey, "FiberSaver", "FiberSaver dynamic bandwidth and QUIC guard filters", 0); err != nil {
		return nil, err
	}
	return s.BlockRemotePort(FiberSaverSublayerKey, "FiberSaver Block QUIC UDP/443", 17, 443)
}

// BlockDoT ensures FiberSaver's dynamic sublayer exists and blocks outbound
// IPv4+IPv6 TCP/853 (DNS-over-TLS) while FiberSaver's local encrypted DoH proxy
// is active so apps cannot leak to an alternate ISP-blackholed resolver.
func (s *WFPSession) BlockDoT() ([]uint64, error) {
	if err := s.AddSublayer(FiberSaverSublayerKey, "FiberSaver", "FiberSaver dynamic bandwidth and QUIC guard filters", 0); err != nil {
		return nil, err
	}
	return s.BlockRemotePort(FiberSaverSublayerKey, "FiberSaver Block DoT TCP/853", 6, 853)
}

// BlockRemotePort adds dynamic outbound IPv4+IPv6 block filters for protocol (TCP=6, UDP=17)
// and remote port (e.g., 53 or 853) inside the specified sublayer.
func (s *WFPSession) BlockRemotePort(sublayer windows.GUID, name string, proto uint8, port uint16) ([]uint64, error) {
	if s == nil {
		return nil, fmt.Errorf("WFP session is not open")
	}
	if proto != 6 && proto != 17 {
		return nil, fmt.Errorf("unsupported IP protocol %d (use 6 for TCP or 17 for UDP)", proto)
	}
	if port == 0 {
		return nil, fmt.Errorf("remote port must be non-zero")
	}
	namePtr, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	conds := [2]FwpmFilterCondition0{
		{
			FieldKey:  conditionIPProtocol,
			MatchType: fwpMatchEqual,
			ConditionValue: FwpConditionValue0{
				Type:  fwpUint8,
				Value: uintptr(proto),
			},
		},
		{
			FieldKey:  conditionIPRemotePort,
			MatchType: fwpMatchEqual,
			ConditionValue: FwpConditionValue0{
				Type:  fwpUint16,
				Value: uintptr(port),
			},
		},
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.handle == 0 {
		return nil, fmt.Errorf("WFP session is not open")
	}

	var ids []uint64
	for _, layer := range []windows.GUID{layerALEAuthConnectV4, layerALEAuthConnectV6} {
		filter := FwpmFilter0{
			DisplayData:         FwpmDisplayData0{Name: namePtr},
			LayerKey:            layer,
			SubLayerKey:         sublayer,
			Weight:              FwpValue0{Type: fwpEmpty},
			NumFilterConditions: uint32(len(conds)),
			FilterCondition:     &conds[0],
			Action:              FwpmAction0{Type: fwpActionBlock},
		}
		var id uint64
		r1, _, _ := procFwpmFilterAdd0.Call(
			s.handle,
			uintptr(unsafe.Pointer(&filter)),
			0,
			uintptr(unsafe.Pointer(&id)),
		)
		runtime.KeepAlive(namePtr)
		runtime.KeepAlive(&conds)
		runtime.KeepAlive(&filter)
		if r1 != 0 {
			for _, prev := range ids {
				_ = s.deleteFilterLocked(prev)
			}
			return nil, fmt.Errorf("FwpmFilterAdd0(port=%d) failed: %w", port, syscall.Errno(r1))
		}
		ids = append(ids, id)
	}
	return ids, nil
}
