//go:build windows && (amd64 || arm64)

package winapi

import (
	"fmt"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	fwpuclnt                    = windows.NewLazySystemDLL("fwpuclnt.dll")
	procFwpmEngineOpen0         = fwpuclnt.NewProc("FwpmEngineOpen0")
	procFwpmEngineClose         = fwpuclnt.NewProc("FwpmEngineClose0")
	procFwpmGetAppIdFromFile    = fwpuclnt.NewProc("FwpmGetAppIdFromFileName0")
	procFwpmFreeMemory0         = fwpuclnt.NewProc("FwpmFreeMemory0")
	procFwpmFilterAdd0          = fwpuclnt.NewProc("FwpmFilterAdd0")
	procFwpmFilterDeleteById0   = fwpuclnt.NewProc("FwpmFilterDeleteById0")
)

const (
	rpcCAuthnWinNT         = 10
	fwpmSessionFlagDynamic = 0x00000001

	fwpEmpty        uint32 = 0
	fwpByteBlobType uint32 = 12
	fwpMatchEqual   uint32 = 0
	fwpActionBlock  uint32 = 0x00001001
)

var (
	// FWPM_LAYER_ALE_AUTH_CONNECT_V4: {c38d57d1-05a7-4c33-904f-7fbceee60e82}
	layerALEAuthConnectV4 = windows.GUID{
		Data1: 0xc38d57d1,
		Data2: 0x05a7,
		Data3: 0x4c33,
		Data4: [8]byte{0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82},
	}
	// FWPM_LAYER_ALE_AUTH_CONNECT_V6: {4a72393b-319f-44bc-84c3-ba54dcb3b6b4}
	layerALEAuthConnectV6 = windows.GUID{
		Data1: 0x4a72393b,
		Data2: 0x319f,
		Data3: 0x44bc,
		Data4: [8]byte{0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4},
	}
	// FWPM_CONDITION_ALE_APP_ID: {d78e1e87-8644-4ea5-9437-d809ecefc971}
	conditionALEAppID = windows.GUID{
		Data1: 0xd78e1e87,
		Data2: 0x8644,
		Data3: 0x4ea5,
		Data4: [8]byte{0x94, 0x37, 0xd8, 0x09, 0xec, 0xef, 0xc9, 0x71},
	}
)

// FwpmDisplayData0 mirrors FWPM_DISPLAY_DATA0 (16 bytes on amd64).
type FwpmDisplayData0 struct {
	Name        *uint16
	Description *uint16
}

// FwpmSession0 mirrors FWPM_SESSION0 (72 bytes on amd64).
type FwpmSession0 struct {
	SessionKey           windows.GUID
	DisplayData          FwpmDisplayData0
	Flags                uint32
	TxnWaitTimeoutInMSec uint32
	ProcessID            uint32
	SID                  uintptr
	Username             uintptr
	KernelMode           int32
}

// FwpByteBlob mirrors FWP_BYTE_BLOB (16 bytes on amd64).
type FwpByteBlob struct {
	Size uint32
	Data uintptr
}

// FwpValue0 mirrors FWP_VALUE0 (16 bytes on amd64).
type FwpValue0 struct {
	Type  uint32
	Value uint64
}

// FwpConditionValue0 mirrors FWP_CONDITION_VALUE0 (16 bytes on amd64).
type FwpConditionValue0 struct {
	Type  uint32
	Value uintptr
}

// FwpmAction0 mirrors FWPM_ACTION0 (20 bytes).
type FwpmAction0 struct {
	Type       uint32
	FilterType windows.GUID
}

// FwpmFilterCondition0 mirrors FWPM_FILTER_CONDITION0 (40 bytes on amd64).
type FwpmFilterCondition0 struct {
	FieldKey       windows.GUID
	MatchType      uint32
	ConditionValue FwpConditionValue0
}

// FwpmFilter0 mirrors FWPM_FILTER0 (200 bytes on amd64).
type FwpmFilter0 struct {
	FilterKey           windows.GUID
	DisplayData         FwpmDisplayData0
	Flags               uint32
	ProviderKey         *windows.GUID
	ProviderData        FwpByteBlob
	LayerKey            windows.GUID
	SubLayerKey         windows.GUID
	Weight              FwpValue0
	NumFilterConditions uint32
	FilterCondition     *FwpmFilterCondition0
	Action              FwpmAction0
	_                   uint32    // Match C union 8-byte alignment after 20-byte Action.
	Context             [2]uint64 // Union of uint64 rawContext and 16-byte GUID providerContextKey.
	Reserved            *windows.GUID
	FilterID            uint64
	EffectiveWeight     FwpValue0
}

// Compile-time C-ABI assertions matching docs/win32_contracts.md.
const (
	_ = unsafe.Sizeof(FwpmDisplayData0{}) - 16
	_ = 16 - unsafe.Sizeof(FwpmDisplayData0{})

	_ = unsafe.Sizeof(FwpmSession0{}) - 72
	_ = 72 - unsafe.Sizeof(FwpmSession0{})
	_ = unsafe.Offsetof(FwpmSession0{}.DisplayData) - 16
	_ = 16 - unsafe.Offsetof(FwpmSession0{}.DisplayData)
	_ = unsafe.Offsetof(FwpmSession0{}.Flags) - 32
	_ = 32 - unsafe.Offsetof(FwpmSession0{}.Flags)
	_ = unsafe.Offsetof(FwpmSession0{}.TxnWaitTimeoutInMSec) - 36
	_ = 36 - unsafe.Offsetof(FwpmSession0{}.TxnWaitTimeoutInMSec)
	_ = unsafe.Offsetof(FwpmSession0{}.ProcessID) - 40
	_ = 40 - unsafe.Offsetof(FwpmSession0{}.ProcessID)
	_ = unsafe.Offsetof(FwpmSession0{}.SID) - 48
	_ = 48 - unsafe.Offsetof(FwpmSession0{}.SID)
	_ = unsafe.Offsetof(FwpmSession0{}.Username) - 56
	_ = 56 - unsafe.Offsetof(FwpmSession0{}.Username)
	_ = unsafe.Offsetof(FwpmSession0{}.KernelMode) - 64
	_ = 64 - unsafe.Offsetof(FwpmSession0{}.KernelMode)

	_ = unsafe.Sizeof(FwpByteBlob{}) - 16
	_ = 16 - unsafe.Sizeof(FwpByteBlob{})
	_ = unsafe.Sizeof(FwpValue0{}) - 16
	_ = 16 - unsafe.Sizeof(FwpValue0{})
	_ = unsafe.Sizeof(FwpConditionValue0{}) - 16
	_ = 16 - unsafe.Sizeof(FwpConditionValue0{})
	_ = unsafe.Sizeof(FwpmAction0{}) - 20
	_ = 20 - unsafe.Sizeof(FwpmAction0{})
	_ = unsafe.Sizeof(FwpmFilterCondition0{}) - 40
	_ = 40 - unsafe.Sizeof(FwpmFilterCondition0{})

	_ = unsafe.Sizeof(FwpmFilter0{}) - 200
	_ = 200 - unsafe.Sizeof(FwpmFilter0{})
	_ = unsafe.Offsetof(FwpmFilter0{}.LayerKey) - 64
	_ = 64 - unsafe.Offsetof(FwpmFilter0{}.LayerKey)
	_ = unsafe.Offsetof(FwpmFilter0{}.SubLayerKey) - 80
	_ = 80 - unsafe.Offsetof(FwpmFilter0{}.SubLayerKey)
	_ = unsafe.Offsetof(FwpmFilter0{}.Weight) - 96
	_ = 96 - unsafe.Offsetof(FwpmFilter0{}.Weight)
	_ = unsafe.Offsetof(FwpmFilter0{}.NumFilterConditions) - 112
	_ = 112 - unsafe.Offsetof(FwpmFilter0{}.NumFilterConditions)
	_ = unsafe.Offsetof(FwpmFilter0{}.FilterCondition) - 120
	_ = 120 - unsafe.Offsetof(FwpmFilter0{}.FilterCondition)
	_ = unsafe.Offsetof(FwpmFilter0{}.Action) - 128
	_ = 128 - unsafe.Offsetof(FwpmFilter0{}.Action)
	_ = unsafe.Offsetof(FwpmFilter0{}.Context) - 152
	_ = 152 - unsafe.Offsetof(FwpmFilter0{}.Context)
	_ = unsafe.Offsetof(FwpmFilter0{}.FilterID) - 176
	_ = 176 - unsafe.Offsetof(FwpmFilter0{}.FilterID)
	_ = unsafe.Offsetof(FwpmFilter0{}.EffectiveWeight) - 184
	_ = 184 - unsafe.Offsetof(FwpmFilter0{}.EffectiveWeight)
)

// WFPSession manages a dynamic user-mode Base Filtering Engine session.
// Any filters added inside a dynamic session vanish automatically on Close or crash.
type WFPSession struct {
	mu     sync.Mutex
	handle uintptr
}

// OpenDynamicWFPSession connects to the local BFE with FWPM_SESSION_FLAG_DYNAMIC.
func OpenDynamicWFPSession(name, description string) (*WFPSession, error) {
	namePtr, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	descPtr, err := windows.UTF16PtrFromString(description)
	if err != nil {
		return nil, err
	}
	session := FwpmSession0{
		DisplayData: FwpmDisplayData0{
			Name:        namePtr,
			Description: descPtr,
		},
		Flags: fwpmSessionFlagDynamic,
	}

	var handle uintptr
	r1, _, _ := procFwpmEngineOpen0.Call(
		0,
		uintptr(rpcCAuthnWinNT),
		0,
		uintptr(unsafe.Pointer(&session)),
		uintptr(unsafe.Pointer(&handle)),
	)
	runtime.KeepAlive(namePtr)
	runtime.KeepAlive(descPtr)
	runtime.KeepAlive(&session)
	if r1 != 0 {
		return nil, fmt.Errorf("FwpmEngineOpen0 failed: %w", syscall.Errno(r1))
	}
	return &WFPSession{handle: handle}, nil
}

// BlockAppOutbound adds dynamic outbound ALE block filters for exePath across
// both IPv4 and IPv6 and returns the assigned BFE filter IDs.
func (s *WFPSession) BlockAppOutbound(name, exePath string) ([]uint64, error) {
	if s == nil {
		return nil, fmt.Errorf("WFP session is not open")
	}
	if strings.TrimSpace(name) == "" {
		return nil, fmt.Errorf("filter name must not be empty")
	}
	if strings.TrimSpace(exePath) == "" || !filepath.IsAbs(exePath) {
		return nil, fmt.Errorf("executable path must be absolute, got %q", exePath)
	}
	pathPtr, err := windows.UTF16PtrFromString(exePath)
	if err != nil {
		return nil, err
	}
	namePtr, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}

	var appID uintptr
	r1, _, _ := procFwpmGetAppIdFromFile.Call(uintptr(unsafe.Pointer(pathPtr)), uintptr(unsafe.Pointer(&appID)))
	runtime.KeepAlive(pathPtr)
	if r1 != 0 {
		return nil, fmt.Errorf("FwpmGetAppIdFromFileName0(%q) failed: %w", exePath, syscall.Errno(r1))
	}
	defer procFwpmFreeMemory0.Call(uintptr(unsafe.Pointer(&appID)))

	cond := FwpmFilterCondition0{
		FieldKey:  conditionALEAppID,
		MatchType: fwpMatchEqual,
		ConditionValue: FwpConditionValue0{
			Type:  fwpByteBlobType,
			Value: appID,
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
			Weight:              FwpValue0{Type: fwpEmpty},
			NumFilterConditions: 1,
			FilterCondition:     &cond,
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
		runtime.KeepAlive(&cond)
		runtime.KeepAlive(&filter)
		if r1 != 0 {
			for _, prev := range ids {
				_ = s.deleteFilterLocked(prev)
			}
			return nil, fmt.Errorf("FwpmFilterAdd0 failed: %w", syscall.Errno(r1))
		}
		ids = append(ids, id)
	}
	return ids, nil
}

func (s *WFPSession) deleteFilterLocked(filterID uint64) error {
	if s.handle == 0 {
		return fmt.Errorf("WFP session is not open")
	}
	r1, _, _ := procFwpmFilterDeleteById0.Call(s.handle, uintptr(filterID))
	if r1 != 0 {
		return fmt.Errorf("FwpmFilterDeleteById0(%d) failed: %w", filterID, syscall.Errno(r1))
	}
	return nil
}

func (s *WFPSession) DeleteFilter(filterID uint64) error {
	if s == nil {
		return fmt.Errorf("WFP session is not open")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.deleteFilterLocked(filterID)
}

func (s *WFPSession) Handle() uintptr {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.handle
}

func (s *WFPSession) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.handle == 0 {
		return nil
	}
	r1, _, _ := procFwpmEngineClose.Call(s.handle)
	s.handle = 0
	if r1 != 0 {
		return fmt.Errorf("FwpmEngineClose0 failed: %w", syscall.Errno(r1))
	}
	return nil
}
