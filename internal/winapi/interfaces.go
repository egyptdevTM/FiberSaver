package winapi

import (
	"context"

	"github.com/egyptdevTM/FiberSaver/internal/core/accounting"
	"github.com/egyptdevTM/FiberSaver/internal/core/policy"
)

// AdapterInfo describes a live network interface discovered via GetIfTable2.
type AdapterInfo struct {
	LUID        uint64
	Index       uint32
	GUID        string
	Alias       string
	Description string
	MediaKind   string // "ethernet", "wifi", "loopback", "tunnel", or "other"
	Hardware    bool
	Up          bool
	RxSpeedBps  uint64
	TxSpeedBps  uint64
	InOctets    uint64
	OutOctets   uint64
}

// NetworkCounters wraps IP Helper GetIfTable2/FreeMibTable calls.
type NetworkCounters interface {
	ReadNICCounters(ctx context.Context) ([]accounting.NICCounter, error)
	ListAdapterInfo(ctx context.Context) ([]AdapterInfo, error)
}

// ETWStats reports kernel ETW loss counters polled via EVENT_TRACE_CONTROL_QUERY.
type ETWStats struct {
	EventsLost          uint32
	RealTimeBuffersLost uint32
}

// ETWStatsProvider is optionally implemented by ETWStream adapters that support
// live loss-counter polling without blocking the event callback.
type ETWStatsProvider interface {
	QueryStats() (ETWStats, error)
}

// ETWStream wraps Microsoft-Windows-Kernel-Network ETW consumption.
// Implementations must extract ProcessId from the event payload (UserData),
// never from EVENT_HEADER.ProcessId.
type ETWStream interface {
	Start(ctx context.Context, onEvent func(accounting.PacketEvent)) error
}

// RegistryValue aliases policy.DWORDValue so one Windows adapter satisfies both
// winapi.Registry and policy.RegistryStore without conversion wrappers.
type RegistryValue = policy.DWORDValue

// Registry confines Windows registry access behind an OS-agnostic interface.
type Registry interface {
	ReadDWORD(hive, key, name string) (RegistryValue, error)
	WriteDWORD(hive, key, name string, value uint32) error
	DeleteValue(hive, key, name string) error
}

// AdapterCost reports whether a network adapter or Wi-Fi profile is metered.
type AdapterCost struct {
	ID      string
	Name    string
	Kind    string // "ethernet" or "wifi"
	Metered bool
}

// Metering wraps Ethernet DusmSvc UserCost=2 and Wi-Fi netsh cost=fixed controls.
type Metering interface {
	ListAdapters(ctx context.Context) ([]AdapterCost, error)
	SetEthernetMetered(ctx context.Context, interfaceGUID string, metered bool) error
	SetWiFiMetered(ctx context.Context, ssid string, metered bool) error
}

// ServiceControl manages Windows services such as DusmSvc.
type ServiceControl interface {
	Restart(ctx context.Context, serviceName string) error
}

// FirewallController confines dynamic user-mode WFP filter mutations behind a
// small interface so Engine can enforce and pause quota rules safely.
type FirewallController interface {
	BlockAppOutbound(name, exePath string) ([]uint64, error)
	DeleteFilter(filterID uint64) error
}

// QUICBlocker is optionally implemented by FirewallController to block outbound
// UDP/443 inside a dynamic WFP session so open browsers instantly fall back to
// TCP/HTTP2 without restart, TLS inspection, or permanent OS changes.
type QUICBlocker interface {
	BlockQUIC() ([]uint64, error)
}

// DoTBlocker is optionally implemented by FirewallController to block outbound
// private DNS-over-TLS (TCP/853) inside a dynamic WFP session when FiberSaver's
// local encrypted DoH proxy is active, preventing ISP-blackholed fallback leaks.
type DoTBlocker interface {
	BlockDoT() ([]uint64, error)
}
