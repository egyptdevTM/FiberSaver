package etwparse

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"time"

	"github.com/kokonata7000/FiberSaver/internal/core/accounting"
)

// Event IDs verified from `wevtutil gp Microsoft-Windows-Kernel-Network /ge:true /gm:true`.
const (
	EventTCPv4Send uint16 = 10
	EventTCPv4Recv uint16 = 11
	EventTCPv6Send uint16 = 26
	EventTCPv6Recv uint16 = 27
	EventUDPv4Send uint16 = 42
	EventUDPv4Recv uint16 = 43
	EventUDPv6Send uint16 = 58
	EventUDPv6Recv uint16 = 59

	ipv4MinPayload = 20
	ipv6MinPayload = 44
)

// ParsedEvent holds normalized fields decoded directly from ETW UserData payload.
type ParsedEvent struct {
	EventID uint16
	PID     uint32
	Size    uint32
	DstAddr netip.Addr
	SrcAddr netip.Addr
	DstPort uint16
	SrcPort uint16
	IsSend  bool
	IsIPv6  bool
}

// ParsePayload decodes a Microsoft-Windows-Kernel-Network data-transfer payload.
// Callers MUST pass EVENT_RECORD.UserData; PID is read strictly from payload offset 0,
// never from EVENT_HEADER.ProcessId.
func ParsePayload(eventID uint16, userData []byte) (ParsedEvent, bool, error) {
	isSend, isIPv6, ok := classifyEvent(eventID)
	if !ok {
		return ParsedEvent{}, false, nil
	}
	if !isIPv6 {
		if len(userData) < ipv4MinPayload {
			return ParsedEvent{}, false, fmt.Errorf("event %d payload too short: %d < %d", eventID, len(userData), ipv4MinPayload)
		}
		var dst, src [4]byte
		copy(dst[:], userData[8:12])
		copy(src[:], userData[12:16])
		return ParsedEvent{
			EventID: eventID,
			PID:     binary.LittleEndian.Uint32(userData[0:4]),
			Size:    binary.LittleEndian.Uint32(userData[4:8]),
			DstAddr: netip.AddrFrom4(dst),
			SrcAddr: netip.AddrFrom4(src),
			DstPort: binary.BigEndian.Uint16(userData[16:18]),
			SrcPort: binary.BigEndian.Uint16(userData[18:20]),
			IsSend:  isSend,
			IsIPv6:  false,
		}, true, nil
	}

	if len(userData) < ipv6MinPayload {
		return ParsedEvent{}, false, fmt.Errorf("event %d payload too short: %d < %d", eventID, len(userData), ipv6MinPayload)
	}
	var dst, src [16]byte
	copy(dst[:], userData[8:24])
	copy(src[:], userData[24:40])
	return ParsedEvent{
		EventID: eventID,
		PID:     binary.LittleEndian.Uint32(userData[0:4]),
		Size:    binary.LittleEndian.Uint32(userData[4:8]),
		DstAddr: netip.AddrFrom16(dst),
		SrcAddr: netip.AddrFrom16(src),
		DstPort: binary.BigEndian.Uint16(userData[40:42]),
		SrcPort: binary.BigEndian.Uint16(userData[42:44]),
		IsSend:  isSend,
		IsIPv6:  true,
	}, true, nil
}

// ToPacketEvent converts a ParsedEvent into an accounting.PacketEvent, picking
// the WAN peer address cleanly across send/receive layouts.
func (p ParsedEvent) ToPacketEvent(ts time.Time) accounting.PacketEvent {
	remote := p.DstAddr
	if !accounting.IsWANAddress(remote) && accounting.IsWANAddress(p.SrcAddr) {
		remote = p.SrcAddr
	}
	ev := accounting.PacketEvent{
		Timestamp: ts,
		PID:       p.PID,
		Remote:    remote,
	}
	if p.IsSend {
		ev.TxBytes = uint64(p.Size)
	} else {
		ev.RxBytes = uint64(p.Size)
	}
	return ev
}

func classifyEvent(eventID uint16) (isSend, isIPv6, ok bool) {
	switch eventID {
	case EventTCPv4Send, EventUDPv4Send:
		return true, false, true
	case EventTCPv4Recv, EventUDPv4Recv:
		return false, false, true
	case EventTCPv6Send, EventUDPv6Send:
		return true, true, true
	case EventTCPv6Recv, EventUDPv6Recv:
		return false, true, true
	default:
		return false, false, false
	}
}
