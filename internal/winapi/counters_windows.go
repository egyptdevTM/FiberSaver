//go:build windows

package winapi

import (
	"context"
	"fmt"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/kokonata7000/FiberSaver/internal/core/accounting"
)

var (
	iphlpapi        = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetIfTable2 = iphlpapi.NewProc("GetIfTable2")
)

const (
	ifTypeEthernetCSMACD = 6
	ifTypeSoftwareLoop   = 24
	ifTypeIEEE80211      = 71
	ifTypeTunnel         = 131
	ifOperStatusUp       = 1
	hardwareFlagBit      = 0x01
)

// WindowsCounters reads interface discovery metadata and cumulative byte counters
// via iphlpapi.dll GetIfTable2 and releases memory with FreeMibTable.
type WindowsCounters struct{}

var _ NetworkCounters = (*WindowsCounters)(nil)

func NewWindowsCounters() *WindowsCounters {
	return &WindowsCounters{}
}

func (c *WindowsCounters) ListAdapterInfo(ctx context.Context) ([]AdapterInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var table *windows.MibIfTable2
	r1, _, _ := procGetIfTable2.Call(uintptr(unsafe.Pointer(&table)))
	if r1 != 0 {
		return nil, fmt.Errorf("GetIfTable2 failed: %w", syscall.Errno(r1))
	}
	if table == nil {
		return nil, nil
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))

	if table.NumEntries == 0 {
		return nil, nil
	}
	rows := unsafe.Slice(&table.Table[0], table.NumEntries)
	out := make([]AdapterInfo, 0, len(rows))
	for i := range rows {
		r := &rows[i]
		out = append(out, AdapterInfo{
			LUID:        r.InterfaceLuid,
			Index:       r.InterfaceIndex,
			GUID:        strings.ToUpper(r.InterfaceGuid.String()),
			Alias:       windows.UTF16ToString(r.Alias[:]),
			Description: windows.UTF16ToString(r.Description[:]),
			MediaKind:   classifyMedia(r.Type),
			Hardware:    (r.InterfaceAndOperStatusFlags & hardwareFlagBit) != 0,
			Up:          r.OperStatus == ifOperStatusUp,
			RxSpeedBps:  r.ReceiveLinkSpeed,
			TxSpeedBps:  r.TransmitLinkSpeed,
			InOctets:    r.InOctets,
			OutOctets:   r.OutOctets,
		})
	}
	return out, nil
}

// ReadNICCounters returns cumulative counters for hardware non-loopback WAN
// candidate adapters that are currently up.
func (c *WindowsCounters) ReadNICCounters(ctx context.Context) ([]accounting.NICCounter, error) {
	infos, err := c.ListAdapterInfo(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]accounting.NICCounter, 0, len(infos))
	for _, a := range infos {
		if !IsWANCandidate(a) {
			continue
		}
		out = append(out, accounting.NICCounter{
			InterfaceLUID: a.LUID,
			InOctets:      a.InOctets,
			OutOctets:     a.OutOctets,
		})
	}
	return out, nil
}

// IsWANCandidate reports whether an interface should be counted toward ISP quota
// by default (physical, currently up, Ethernet/Wi-Fi/other non-loopback, non-tunnel).
func IsWANCandidate(a AdapterInfo) bool {
	if !a.Hardware || !a.Up {
		return false
	}
	return a.MediaKind != "loopback" && a.MediaKind != "tunnel"
}

func classifyMedia(ifType uint32) string {
	switch ifType {
	case ifTypeEthernetCSMACD:
		return "ethernet"
	case ifTypeIEEE80211:
		return "wifi"
	case ifTypeSoftwareLoop:
		return "loopback"
	case ifTypeTunnel:
		return "tunnel"
	default:
		return "other"
	}
}
