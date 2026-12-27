package accounting

import (
	"fmt"
	"math"
	"net/netip"
	"sync"
	"time"
)

// DefaultLANWireFactor estimates L2/L3/L4 header overhead on 1500-byte IPv4/TCP
// LAN frames (Ethernet + IPv4 + TCP ~ 54 B / 1460 B ~ 3.7%, blended ~3.6%) so
// discarded local LAN payloads subtract cleanly from GetIfTable2 NIC octets.
const DefaultLANWireFactor = 1.036

var (
	prefixCGNAT      = netip.MustParsePrefix("100.64.0.0/10")
	prefixThisNet    = netip.MustParsePrefix("0.0.0.0/8")
	prefixReserved   = netip.MustParsePrefix("240.0.0.0/4")
	prefixIETFProto  = netip.MustParsePrefix("192.0.0.0/24")
	prefixTestNet1   = netip.MustParsePrefix("192.0.2.0/24")
	prefixBench      = netip.MustParsePrefix("198.18.0.0/15")
	prefixTestNet2   = netip.MustParsePrefix("198.51.100.0/24")
	prefixTestNet3   = netip.MustParsePrefix("203.0.113.0/24")
	prefixNAT64      = netip.MustParsePrefix("64:ff9b::/96")
	prefixLocalNAT64 = netip.MustParsePrefix("64:ff9b:1::/48")
	prefix6to4       = netip.MustParsePrefix("2002::/16")
	prefixTeredo     = netip.MustParsePrefix("2001::/32")
	prefixDoc6       = netip.MustParsePrefix("2001:db8::/32")
	prefixDiscard6   = netip.MustParsePrefix("100::/64")
	prefixCompat6    = netip.MustParsePrefix("::/96")
	prefixSIIT6      = netip.MustParsePrefix("::ffff:0:0:0/96")
	prefixSiteLocal6 = netip.MustParsePrefix("fec0::/10")
	addrBroadcast    = netip.MustParseAddr("255.255.255.255")
)

// IsWANAddress reports whether addr counts against an ISP quota.
// Loopback, RFC 1918/ULA private LAN, link-local, multicast, unspecified,
// broadcast, and reserved ranges are excluded. CGNAT (100.64.0.0/10) stays
// included because ISPs use it for subscriber uplinks.
func IsWANAddress(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	unmapped := addr.Unmap().WithZone("")
	if unmapped.IsUnspecified() ||
		unmapped.IsLoopback() ||
		unmapped.IsPrivate() ||
		unmapped.IsLinkLocalUnicast() ||
		unmapped.IsLinkLocalMulticast() ||
		unmapped.IsMulticast() {
		return false
	}
	if unmapped.Is4() {
		if unmapped == addrBroadcast ||
			prefixThisNet.Contains(unmapped) ||
			prefixReserved.Contains(unmapped) {
			return false
		}
	} else if prefixCompat6.Contains(unmapped) || prefixSiteLocal6.Contains(unmapped) {
		return false
	}
	return true
}

// IsPublicSSRFTarget reports whether addr is safe for outbound HTTP/DoH/update
// fetches. Stricter than IsWANAddress: also blocks CGNAT, documentation/benchmark
// ranges, and IPv4-embedding IPv6 transition prefixes (NAT64, 6to4).
func IsPublicSSRFTarget(addr netip.Addr) bool {
	if !IsWANAddress(addr) {
		return false
	}
	unmapped := addr.Unmap().WithZone("")
	if unmapped.Is4() {
		if prefixCGNAT.Contains(unmapped) ||
			prefixIETFProto.Contains(unmapped) ||
			prefixTestNet1.Contains(unmapped) ||
			prefixBench.Contains(unmapped) ||
			prefixTestNet2.Contains(unmapped) ||
			prefixTestNet3.Contains(unmapped) {
			return false
		}
		return true
	}
	if prefixNAT64.Contains(unmapped) ||
		prefixLocalNAT64.Contains(unmapped) ||
		prefix6to4.Contains(unmapped) ||
		prefixTeredo.Contains(unmapped) ||
		prefixDoc6.Contains(unmapped) ||
		prefixDiscard6.Contains(unmapped) ||
		prefixSIIT6.Contains(unmapped) ||
		prefixCompat6.Contains(unmapped) ||
		prefixSiteLocal6.Contains(unmapped) {
		return false
	}
	return true
}

// PacketEvent represents one ETW byte sample after reading ProcessId from the
// event payload (never from EVENT_HEADER.ProcessId).
type PacketEvent struct {
	Timestamp time.Time
	PID       uint32
	Remote    netip.Addr
	RxBytes   uint64
	TxBytes   uint64
}

// NICCounter represents a cumulative byte snapshot from GetIfTable2.
type NICCounter struct {
	InterfaceLUID uint64
	InOctets      uint64
	OutOctets     uint64
}

// ProcessTotal holds WAN byte totals for one process inside a flush window.
type ProcessTotal struct {
	PID     uint32
	RxBytes uint64
	TxBytes uint64
}

// Snapshot is the reconciled output ready to flush to the quota ledger.
type Snapshot struct {
	Timestamp      time.Time
	Processes      []ProcessTotal
	NICRxDelta     uint64
	NICTxDelta     uint64
	LANRxBytes     uint64
	LANTxBytes     uint64
	UnattributedRx uint64
	UnattributedTx uint64
	CounterReset   bool
}

// Reconciler aggregates ETW per-process WAN bytes and cross-checks them against
// cumulative GetIfTable2 NIC counters without diverting packets.
// Record() holds only recMu for nanoseconds so ETW callbacks never contend with
// SQLite writes or IPC status reads.
type Reconciler struct {
	flushMu    sync.Mutex
	recMu      sync.Mutex
	byPID      map[uint32]ProcessTotal
	lanRx      uint64
	lanTx      uint64
	lanFactor  float64
	lastNIC    map[uint64]NICCounter
	lastSample bool
}

func NewReconciler() *Reconciler {
	return &Reconciler{
		byPID:     make(map[uint32]ProcessTotal),
		lanFactor: DefaultLANWireFactor,
		lastNIC:   make(map[uint64]NICCounter),
	}
}

// Record adds a single ETW event. Public WAN events are attributed to their PID
// and return true. Non-loopback LAN events are accumulated separately so Flush
// subtracts them from physical NIC deltas instead of billing local transfers.
func (r *Reconciler) Record(ev PacketEvent) bool {
	if ev.RxBytes == 0 && ev.TxBytes == 0 {
		return false
	}
	if !ev.Remote.IsValid() {
		return false
	}
	unmapped := ev.Remote.Unmap().WithZone("")
	if unmapped.IsLoopback() || unmapped.IsUnspecified() {
		return false
	}
	if !IsWANAddress(unmapped) {
		r.recMu.Lock()
		r.lanRx += ev.RxBytes
		r.lanTx += ev.TxBytes
		r.recMu.Unlock()
		return false
	}
	r.recMu.Lock()
	cur := r.byPID[ev.PID]
	cur.PID = ev.PID
	cur.RxBytes += ev.RxBytes
	cur.TxBytes += ev.TxBytes
	r.byPID[ev.PID] = cur
	r.recMu.Unlock()
	return true
}

// Flush returns accumulated per-process totals reconciled against current NIC
// counters, then clears the in-memory delta window.
func (r *Reconciler) Flush(now time.Time, counters []NICCounter) (Snapshot, error) {
	if now.IsZero() {
		return Snapshot{}, fmt.Errorf("flush timestamp must not be zero")
	}
	r.flushMu.Lock()
	defer r.flushMu.Unlock()

	wasSeeded := r.lastSample
	var nicRxDelta, nicTxDelta uint64
	var reset bool
	seen := make(map[uint64]struct{}, len(counters))
	for _, c := range counters {
		seen[c.InterfaceLUID] = struct{}{}
		prev, ok := r.lastNIC[c.InterfaceLUID]
		if ok && wasSeeded {
			// Guard against adapter resets or driver reloads wrapping deltas.
			if c.InOctets < prev.InOctets || c.OutOctets < prev.OutOctets {
				reset = true
			} else {
				nicRxDelta += c.InOctets - prev.InOctets
				nicTxDelta += c.OutOctets - prev.OutOctets
			}
		}
		r.lastNIC[c.InterfaceLUID] = c
	}
	for luid := range r.lastNIC {
		if _, ok := seen[luid]; !ok {
			delete(r.lastNIC, luid)
		}
	}
	r.lastSample = true

	r.recMu.Lock()
	procs := make([]ProcessTotal, 0, len(r.byPID))
	var procRx, procTx uint64
	for _, p := range r.byPID {
		procs = append(procs, p)
		procRx += p.RxBytes
		procTx += p.TxBytes
	}
	clear(r.byPID)
	lanRx := r.lanRx
	lanTx := r.lanTx
	r.lanRx = 0
	r.lanTx = 0
	factor := r.lanFactor
	r.recMu.Unlock()

	// On the initial baseline seed snapshot or any NIC counter reset, never emit
	// unanchored ETW rows that could misattribute across NICs or invent phantom usage.
	if !wasSeeded || reset {
		return Snapshot{
			Timestamp:    now.UTC(),
			LANRxBytes:   lanRx,
			LANTxBytes:   lanTx,
			CounterReset: reset,
		}, nil
	}

	lanRxWire := scaleBytes(lanRx, factor)
	lanTxWire := scaleBytes(lanTx, factor)

	// Ground truth ceiling for physical ISP billing is nicRxDelta/nicTxDelta.
	// If ETW over-reports (retransmits, offload batching, or duplicate events),
	// scale per-PID totals down so SUM(proc) never exceeds physical NIC delta.
	// Subtract lanRxWire only from the unattributed residual so a LAN burst
	// slightly ahead of GetIfTable2 never wipes out confirmed WAN PID traffic.
	if procRx > nicRxDelta {
		procs, procRx = scaleProcessRx(procs, procRx, nicRxDelta)
	}
	if procTx > nicTxDelta {
		procs, procTx = scaleProcessTx(procs, procTx, nicTxDelta)
	}

	unattrRx := subSat(subSat(nicRxDelta, procRx), lanRxWire)
	unattrTx := subSat(subSat(nicTxDelta, procTx), lanTxWire)

	return Snapshot{
		Timestamp:      now.UTC(),
		Processes:      procs,
		NICRxDelta:     nicRxDelta,
		NICTxDelta:     nicTxDelta,
		LANRxBytes:     lanRx,
		LANTxBytes:     lanTx,
		UnattributedRx: unattrRx,
		UnattributedTx: unattrTx,
		CounterReset:   reset,
	}, nil
}

func scaleProcessRx(procs []ProcessTotal, total, target uint64) ([]ProcessTotal, uint64) {
	if total == 0 || target == 0 {
		for i := range procs {
			procs[i].RxBytes = 0
		}
		return procs, 0
	}
	ratio := float64(target) / float64(total)
	var sum uint64
	for i := range procs {
		v := uint64(math.Floor(float64(procs[i].RxBytes) * ratio))
		procs[i].RxBytes = v
		sum += v
	}
	return procs, sum
}

func scaleProcessTx(procs []ProcessTotal, total, target uint64) ([]ProcessTotal, uint64) {
	if total == 0 || target == 0 {
		for i := range procs {
			procs[i].TxBytes = 0
		}
		return procs, 0
	}
	ratio := float64(target) / float64(total)
	var sum uint64
	for i := range procs {
		v := uint64(math.Floor(float64(procs[i].TxBytes) * ratio))
		procs[i].TxBytes = v
		sum += v
	}
	return procs, sum
}

func scaleBytes(b uint64, factor float64) uint64 {
	if b == 0 || factor <= 1.0 {
		return b
	}
	scaled := math.Round(float64(b) * factor)
	if scaled >= float64(math.MaxUint64) {
		return math.MaxUint64
	}
	return uint64(scaled)
}

func subSat(a, b uint64) uint64 {
	if b >= a {
		return 0
	}
	return a - b
}
