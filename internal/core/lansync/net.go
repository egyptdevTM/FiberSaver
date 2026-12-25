package lansync

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"
)

const (
	maxSyncDatagram = 1024
	DefaultInterval = 30 * time.Second
)

// ServeUDP listens on :port (filtering strictly to RFC 1918/link-local/loopback peers)
// and updates agg with verified HMAC-SHA256 peer quota datagrams until ctx is cancelled.
func ServeUDP(ctx context.Context, port int, token string, agg *Aggregator) error {
	if len(strings.TrimSpace(token)) < MinTokenBytes {
		return fmt.Errorf("pairing token must be at least %d characters", MinTokenBytes)
	}
	if agg == nil {
		return fmt.Errorf("aggregator must not be nil")
	}
	if port <= 0 || port > 65535 {
		port = DefaultPort
	}
	pc, err := net.ListenPacket("udp4", fmt.Sprintf(":%d", port))
	if err != nil {
		return fmt.Errorf("listen lansync UDP:%d: %w", port, err)
	}
	defer func() { _ = pc.Close() }()

	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = pc.Close()
		case <-done:
		}
	}()

	buf := make([]byte, maxSyncDatagram)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			time.Sleep(5 * time.Millisecond)
			continue
		}
		udpAddr, ok := addr.(*net.UDPAddr)
		if !ok {
			continue
		}
		na, ok := netip.AddrFromSlice(udpAddr.IP)
		if !ok {
			continue
		}
		na = na.Unmap()
		if !IsLocalPeer(na) {
			continue
		}
		pkt, err := DecodeAndVerify(buf[:n], na, token, time.Now().UTC())
		if err != nil {
			continue
		}
		agg.Update(pkt, time.Now().UTC())
	}
}

// BroadcastOnce sends one HMAC-SHA256 signed usage datagram over the local subnet broadcast.
func BroadcastOnce(port int, token string, p Packet) error {
	if port <= 0 || port > 65535 {
		port = DefaultPort
	}
	raw, err := Encode(p, token)
	if err != nil {
		return err
	}
	conn, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4bcast, Port: port})
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	_, err = conn.Write(raw)
	return err
}
