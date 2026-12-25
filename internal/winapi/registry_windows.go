//go:build windows

package winapi

import (
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/egyptdevTM/FiberSaver/internal/core/policy"
)

var (
	advapi32         = windows.NewLazySystemDLL("advapi32.dll")
	procRegCreateKey = advapi32.NewProc("RegCreateKeyExW")
	procRegSetValue  = advapi32.NewProc("RegSetValueExW")
	procRegDelValue  = advapi32.NewProc("RegDeleteValueW")
	procRegDelKey    = advapi32.NewProc("RegDeleteKeyW")
	procRegEnumKey   = advapi32.NewProc("RegEnumKeyExW")
)

const (
	regOptionNonVolatile = 0
	errNoMoreItems       = syscall.Errno(259)
	errMoreData          = syscall.Errno(234)
)

// WindowsRegistry accesses 64-bit HKLM/HKCU registry values using advapi32.dll.
type WindowsRegistry struct{}

var (
	_ Registry             = (*WindowsRegistry)(nil)
	_ policy.RegistryStore = (*WindowsRegistry)(nil)
)

func NewWindowsRegistry() *WindowsRegistry {
	return &WindowsRegistry{}
}

func (r *WindowsRegistry) ReadDWORD(hive, key, name string) (RegistryValue, error) {
	root, err := parseHive(hive)
	if err != nil {
		return RegistryValue{}, err
	}
	subPtr, err := syscall.UTF16PtrFromString(key)
	if err != nil {
		return RegistryValue{}, err
	}
	valPtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return RegistryValue{}, err
	}

	var hKey syscall.Handle
	err = syscall.RegOpenKeyEx(root, subPtr, 0, syscall.KEY_QUERY_VALUE|syscall.KEY_WOW64_64KEY, &hKey)
	if errors.Is(err, syscall.ERROR_FILE_NOT_FOUND) {
		return RegistryValue{Exists: false}, nil
	}
	if err != nil {
		return RegistryValue{}, wrapRegErr("open key", hive, key, err)
	}
	defer func() { _ = syscall.RegCloseKey(hKey) }()

	var valType uint32
	var buf [4]byte
	bufLen := uint32(len(buf))
	err = syscall.RegQueryValueEx(hKey, valPtr, nil, &valType, &buf[0], &bufLen)
	if errors.Is(err, syscall.ERROR_FILE_NOT_FOUND) {
		return RegistryValue{Exists: false}, nil
	}
	if err != nil {
		return RegistryValue{}, wrapRegErr("query value", hive, key+`\`+name, err)
	}
	if valType != syscall.REG_DWORD || bufLen != 4 {
		return RegistryValue{}, fmt.Errorf("registry value %s\\%s\\%s is not REG_DWORD (type=%d size=%d)", hive, key, name, valType, bufLen)
	}
	return RegistryValue{Exists: true, Value: binary.LittleEndian.Uint32(buf[:])}, nil
}

func (r *WindowsRegistry) WriteDWORD(hive, key, name string, value uint32) error {
	root, err := parseHive(hive)
	if err != nil {
		return err
	}
	subPtr, err := syscall.UTF16PtrFromString(key)
	if err != nil {
		return err
	}
	valPtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return err
	}

	var hKey syscall.Handle
	r1, _, _ := procRegCreateKey.Call(
		uintptr(root),
		uintptr(unsafe.Pointer(subPtr)),
		0,
		0,
		uintptr(regOptionNonVolatile),
		uintptr(syscall.KEY_SET_VALUE|syscall.KEY_WOW64_64KEY),
		0,
		uintptr(unsafe.Pointer(&hKey)),
		0,
	)
	runtime.KeepAlive(subPtr)
	if r1 != 0 {
		return wrapRegErr("create/open key", hive, key, syscall.Errno(r1))
	}
	defer func() { _ = syscall.RegCloseKey(hKey) }()

	var buf [4]byte
	binary.LittleEndian.PutUint32(buf[:], value)
	r1, _, _ = procRegSetValue.Call(
		uintptr(hKey),
		uintptr(unsafe.Pointer(valPtr)),
		0,
		uintptr(syscall.REG_DWORD),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
	)
	runtime.KeepAlive(valPtr)
	runtime.KeepAlive(&buf)
	if r1 != 0 {
		return wrapRegErr("set value", hive, key+`\`+name, syscall.Errno(r1))
	}
	return nil
}

func (r *WindowsRegistry) DeleteValue(hive, key, name string) error {
	root, err := parseHive(hive)
	if err != nil {
		return err
	}
	subPtr, err := syscall.UTF16PtrFromString(key)
	if err != nil {
		return err
	}
	valPtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return err
	}

	var hKey syscall.Handle
	err = syscall.RegOpenKeyEx(root, subPtr, 0, syscall.KEY_SET_VALUE|syscall.KEY_WOW64_64KEY, &hKey)
	if errors.Is(err, syscall.ERROR_FILE_NOT_FOUND) {
		return nil
	}
	if err != nil {
		return wrapRegErr("open key for delete", hive, key, err)
	}
	defer func() { _ = syscall.RegCloseKey(hKey) }()

	r1, _, _ := procRegDelValue.Call(uintptr(hKey), uintptr(unsafe.Pointer(valPtr)))
	runtime.KeepAlive(valPtr)
	if r1 != 0 && syscall.Errno(r1) != syscall.ERROR_FILE_NOT_FOUND {
		return wrapRegErr("delete value", hive, key+`\`+name, syscall.Errno(r1))
	}
	return nil
}

// ReadString reads a REG_SZ value. Returns ("", false, nil) when absent.
func (r *WindowsRegistry) ReadString(hive, key, name string) (string, bool, error) {
	root, err := parseHive(hive)
	if err != nil {
		return "", false, err
	}
	subPtr, err := syscall.UTF16PtrFromString(key)
	if err != nil {
		return "", false, err
	}
	valPtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return "", false, err
	}

	var hKey syscall.Handle
	err = syscall.RegOpenKeyEx(root, subPtr, 0, syscall.KEY_QUERY_VALUE|syscall.KEY_WOW64_64KEY, &hKey)
	if errors.Is(err, syscall.ERROR_FILE_NOT_FOUND) {
		return "", false, nil
	}
	if err != nil {
		return "", false, wrapRegErr("open key", hive, key, err)
	}
	defer func() { _ = syscall.RegCloseKey(hKey) }()

	var valType uint32
	var bufLen uint32
	err = syscall.RegQueryValueEx(hKey, valPtr, nil, &valType, nil, &bufLen)
	if errors.Is(err, syscall.ERROR_FILE_NOT_FOUND) {
		return "", false, nil
	}
	if err != nil {
		return "", false, wrapRegErr("query string size", hive, key+`\`+name, err)
	}
	if valType != syscall.REG_SZ && valType != syscall.REG_EXPAND_SZ {
		return "", false, fmt.Errorf("registry value %s\\%s\\%s is not REG_SZ (type=%d)", hive, key, name, valType)
	}
	if bufLen == 0 {
		return "", true, nil
	}
	for attempt := 0; attempt < 4; attempt++ {
		words := (bufLen + 1) / 2
		if words == 0 {
			return "", true, nil
		}
		u16 := make([]uint16, words)
		raw := (*byte)(unsafe.Pointer(&u16[0]))
		qLen := uint32(len(u16) * 2)
		err = syscall.RegQueryValueEx(hKey, valPtr, nil, &valType, raw, &qLen)
		if errors.Is(err, syscall.ERROR_MORE_DATA) {
			bufLen = qLen
			continue
		}
		if errors.Is(err, syscall.ERROR_FILE_NOT_FOUND) {
			return "", false, nil
		}
		if err != nil {
			return "", false, wrapRegErr("query string value", hive, key+`\`+name, err)
		}
		if valType != syscall.REG_SZ && valType != syscall.REG_EXPAND_SZ {
			return "", false, fmt.Errorf("registry value %s\\%s\\%s is not REG_SZ (type=%d)", hive, key, name, valType)
		}
		return syscall.UTF16ToString(u16[:qLen/2]), true, nil
	}
	return "", false, wrapRegErr("query string value", hive, key+`\`+name, syscall.ERROR_MORE_DATA)
}

// WriteString creates or updates a REG_SZ value under the 64-bit registry view.
func (r *WindowsRegistry) WriteString(hive, key, name, value string) error {
	u16, err := syscall.UTF16FromString(value)
	if err != nil {
		return err
	}
	raw := unsafe.Slice((*byte)(unsafe.Pointer(&u16[0])), len(u16)*2)
	return r.writeRawValue(hive, key, name, syscall.REG_SZ, raw)
}

// WriteMultiString creates or updates a REG_MULTI_SZ value under the 64-bit registry view.
func (r *WindowsRegistry) WriteMultiString(hive, key, name string, values []string) error {
	var u16 []uint16
	for _, s := range values {
		if s == "" {
			return fmt.Errorf("REG_MULTI_SZ element must not be empty")
		}
		part, err := syscall.UTF16FromString(s)
		if err != nil {
			return err
		}
		u16 = append(u16, part...)
	}
	if len(values) == 0 {
		u16 = []uint16{0, 0}
	} else {
		u16 = append(u16, 0)
	}
	raw := unsafe.Slice((*byte)(unsafe.Pointer(&u16[0])), len(u16)*2)
	return r.writeRawValue(hive, key, name, syscall.REG_MULTI_SZ, raw)
}

func (r *WindowsRegistry) writeRawValue(hive, key, name string, valType uint32, raw []byte) error {
	root, err := parseHive(hive)
	if err != nil {
		return err
	}
	subPtr, err := syscall.UTF16PtrFromString(key)
	if err != nil {
		return err
	}
	valPtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	var hKey syscall.Handle
	r1, _, _ := procRegCreateKey.Call(
		uintptr(root),
		uintptr(unsafe.Pointer(subPtr)),
		0,
		0,
		uintptr(regOptionNonVolatile),
		uintptr(syscall.KEY_SET_VALUE|syscall.KEY_WOW64_64KEY),
		0,
		uintptr(unsafe.Pointer(&hKey)),
		0,
	)
	runtime.KeepAlive(subPtr)
	if r1 != 0 {
		return wrapRegErr("create/open key", hive, key, syscall.Errno(r1))
	}
	defer func() { _ = syscall.RegCloseKey(hKey) }()

	var dataPtr uintptr
	if len(raw) > 0 {
		dataPtr = uintptr(unsafe.Pointer(&raw[0]))
	}
	r1, _, _ = procRegSetValue.Call(
		uintptr(hKey),
		uintptr(unsafe.Pointer(valPtr)),
		0,
		uintptr(valType),
		dataPtr,
		uintptr(len(raw)),
	)
	runtime.KeepAlive(valPtr)
	runtime.KeepAlive(raw)
	if r1 != 0 {
		return wrapRegErr("set value", hive, key+`\`+name, syscall.Errno(r1))
	}
	return nil
}

// DeleteKey removes an empty subkey directly via advapi32 (no PowerShell spawn).
func (r *WindowsRegistry) DeleteKey(hive, key string) error {
	root, err := parseHive(hive)
	if err != nil {
		return err
	}
	subPtr, err := syscall.UTF16PtrFromString(key)
	if err != nil {
		return err
	}
	r1, _, _ := procRegDelKey.Call(uintptr(root), uintptr(unsafe.Pointer(subPtr)))
	runtime.KeepAlive(subPtr)
	if r1 != 0 && syscall.Errno(r1) != syscall.ERROR_FILE_NOT_FOUND {
		return wrapRegErr("delete key", hive, key, syscall.Errno(r1))
	}
	return nil
}

// ListSubkeys enumerates direct child key names under hive\key.
func (r *WindowsRegistry) ListSubkeys(hive, key string) ([]string, error) {
	root, err := parseHive(hive)
	if err != nil {
		return nil, err
	}
	subPtr, err := syscall.UTF16PtrFromString(key)
	if err != nil {
		return nil, err
	}

	var hKey syscall.Handle
	err = syscall.RegOpenKeyEx(root, subPtr, 0, syscall.KEY_ENUMERATE_SUB_KEYS|syscall.KEY_WOW64_64KEY, &hKey)
	if errors.Is(err, syscall.ERROR_FILE_NOT_FOUND) {
		return nil, nil
	}
	if err != nil {
		return nil, wrapRegErr("open key for enum", hive, key, err)
	}
	defer func() { _ = syscall.RegCloseKey(hKey) }()

	var names []string
	buf := make([]uint16, 256)
	for idx := uint32(0); ; idx++ {
		n := uint32(len(buf))
		r1, _, _ := procRegEnumKey.Call(
			uintptr(hKey),
			uintptr(idx),
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&n)),
			0,
			0,
			0,
			0,
		)
		errno := syscall.Errno(r1)
		if errno == errNoMoreItems {
			break
		}
		if errno == errMoreData {
			buf = make([]uint16, len(buf)*2)
			idx--
			continue
		}
		if r1 != 0 {
			return nil, wrapRegErr("enumerate subkeys", hive, key, errno)
		}
		names = append(names, syscall.UTF16ToString(buf[:n]))
	}
	return names, nil
}

func parseHive(hive string) (syscall.Handle, error) {
	switch hive {
	case "HKLM":
		return syscall.HKEY_LOCAL_MACHINE, nil
	case "HKCU":
		return syscall.HKEY_CURRENT_USER, nil
	default:
		return 0, fmt.Errorf("unsupported registry hive %q", hive)
	}
}

func wrapRegErr(op, hive, target string, err error) error {
	if errors.Is(err, syscall.ERROR_ACCESS_DENIED) {
		return fmt.Errorf("%s %s\\%s: access denied (re-run from an Administrator terminal): %w", op, hive, target, err)
	}
	return fmt.Errorf("%s %s\\%s: %w", op, hive, target, err)
}
