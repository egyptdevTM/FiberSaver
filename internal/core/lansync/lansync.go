package lansync

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"net/netip"
	"strings"
	"sync"
	"time"
)

const (
	MaxSkew       = 120 * time.Second
	MaxPeerAge    = 24 * time.Hour
	MaxPeers      = 64
	DefaultPort   = 18882
	MinTokenBytes = 12
)

// Packet carries one device's current-cycle byte count across local Wi-Fi only.
type Packet struct {
	DeviceID  string `json:"device_id"`
	CycleKey  string `json:"cycle_key"`
	UsedBytes int64  `json:"used_bytes"`
	UnixSec   int64  `json:"unix_sec"`
	MAC       string `json:"mac"`
}

// IsLocalPeer permits only private LAN, link-local, and loopback peers (zero cloud/WAN).
func IsLocalPeer(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	return addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast()
}

// Sign computes the HMAC-SHA256 tag over the canonical packet fields.
func Sign(p Packet, token string) (string, error) {
	if len(strings.TrimSpace(token)) < MinTokenBytes {
		return "", fmt.Errorf("pairing token must be at least %d characters", MinTokenBytes)
	}
	mac := hmac.New(sha256.New, []byte(token))
	_, _ = fmt.Fprintf(mac, "%s|%s|%d|%d", strings.TrimSpace(p.DeviceID), strings.TrimSpace(p.CycleKey), p.UsedBytes, p.UnixSec)
	return hex.EncodeToString(mac.Sum(nil)), nil
}

// Encode builds a signed JSON datagram ready for local Wi-Fi delivery.
func Encode(p Packet, token string) ([]byte, error) {
	sig, err := Sign(p, token)
	if err != nil {
		return nil, err
	}
	p.MAC = sig
	return json.Marshal(p)
}

// DecodeAndVerify rejects non-LAN peers, malformed payloads, bad HMACs, and stale replays.
func DecodeAndVerify(raw []byte, src netip.Addr, token string, now time.Time) (Packet, error) {
	if !IsLocalPeer(src) {
		return Packet{}, fmt.Errorf("rejected non-LAN peer %s", src)
	}
	var p Packet
	if err := json.Unmarshal(raw, &p); err != nil {
		return Packet{}, fmt.Errorf("invalid sync packet: %w", err)
	}
	p.DeviceID = strings.TrimSpace(p.DeviceID)
	p.CycleKey = strings.TrimSpace(p.CycleKey)
	if p.DeviceID == "" || p.CycleKey == "" || p.UsedBytes < 0 {
		return Packet{}, fmt.Errorf("invalid sync packet fields")
	}
	if len(p.CycleKey) != 10 {
		return Packet{}, fmt.Errorf("invalid sync cycle key %q", p.CycleKey)
	}
	if _, err := time.Parse("2006-01-02", p.CycleKey); err != nil {
		return Packet{}, fmt.Errorf("invalid sync cycle key %q", p.CycleKey)
	}
	want, err := Sign(p, token)
	if err != nil {
		return Packet{}, err
	}
	gotBytes, err := hex.DecodeString(strings.TrimSpace(p.MAC))
	if err != nil {
		return Packet{}, fmt.Errorf("invalid sync MAC encoding")
	}
	wantBytes, _ := hex.DecodeString(want)
	if !hmac.Equal(gotBytes, wantBytes) {
		return Packet{}, fmt.Errorf("sync authentication failed")
	}
	diff := now.UTC().Sub(time.Unix(p.UnixSec, 0).UTC())
	if diff < -MaxSkew || diff > MaxSkew {
		return Packet{}, fmt.Errorf("sync packet outside freshness window")
	}
	return p, nil
}

// Aggregator tracks the latest byte usage reported by each paired device in the current cycle.
type Aggregator struct {
	mu       sync.Mutex
	cycleKey string
	devices  map[string]peerEntry
}

type peerEntry struct {
	usedBytes int64
	unixSec   int64
	updatedAt time.Time
}

func NewAggregator(cycleKey string) *Aggregator {
	return &Aggregator{
		cycleKey: cycleKey,
		devices:  make(map[string]peerEntry),
	}
}

// Update stores the latest signed reading from peer deviceID for the active cycle.
func (a *Aggregator) Update(p Packet, now time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if p.CycleKey != a.cycleKey {
		pt, pErr := time.Parse("2006-01-02", p.CycleKey)
		if pErr != nil || pt.After(now.UTC().AddDate(0, 0, 45)) {
			return
		}
		if p.CycleKey > a.cycleKey {
			a.cycleKey = p.CycleKey
			a.devices = make(map[string]peerEntry)
		} else {
			return
		}
	}
	p.DeviceID = strings.TrimSpace(p.DeviceID)
	if prev, exists := a.devices[p.DeviceID]; exists {
		// Reject replayed/out-of-order packets inside the freshness window.
		if p.UnixSec < prev.unixSec || (p.UnixSec == prev.unixSec && p.UsedBytes < prev.usedBytes) {
			return
		}
	} else if len(a.devices) >= MaxPeers {
		// Evict expired peers before refusing a new paired device.
		cutoff := now.UTC().Add(-MaxPeerAge)
		for id, ent := range a.devices {
			if ent.updatedAt.Before(cutoff) {
				delete(a.devices, id)
			}
		}
		if len(a.devices) >= MaxPeers {
			return
		}
	}
	a.devices[p.DeviceID] = peerEntry{usedBytes: p.UsedBytes, unixSec: p.UnixSec, updatedAt: now.UTC()}
}

// Summary returns the total synced peer bytes (excluding selfID) and active peer count,
// pruning peers silent longer than MaxPeerAge.
func (a *Aggregator) Summary(selfID string) (peerBytes int64, peerCount int) {
	selfID = strings.TrimSpace(selfID)
	a.mu.Lock()
	defer a.mu.Unlock()
	cutoff := time.Now().UTC().Add(-MaxPeerAge)
	for id, ent := range a.devices {
		if ent.updatedAt.Before(cutoff) {
			delete(a.devices, id)
			continue
		}
		if id == selfID {
			continue
		}
		if ent.usedBytes > 0 && peerBytes > math.MaxInt64-ent.usedBytes {
			peerBytes = math.MaxInt64
		} else if ent.usedBytes > 0 {
			peerBytes += ent.usedBytes
		}
		peerCount++
	}
	return peerBytes, peerCount
}
