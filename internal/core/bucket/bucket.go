package bucket

import (
	"fmt"
	"time"
)

const (
	DefaultMTU      = 1500
	SojournMillis   = 60
	minBurstPackets = 4
)

// Decision indicates how the shaper should handle a packet at the current time.
type Decision uint8

const (
	Pass Decision = iota
	Queue
	Drop
)

// QueueBytes computes the dynamic overflow queue size for a 60 ms sojourn budget:
// Q_bytes = max(4 * MTU, (rateBps / 8) * 0.060).
// Integer arithmetic avoids floating-point drift on rate boundaries.
func QueueBytes(rateBps int64, mtu int) (int64, error) {
	if rateBps <= 0 {
		return 0, fmt.Errorf("rateBps must be positive, got %d", rateBps)
	}
	if mtu <= 0 || mtu > 65535 {
		return 0, fmt.Errorf("mtu must be between 1 and 65535, got %d", mtu)
	}
	floor := int64(minBurstPackets) * int64(mtu)
	if rateBps > (1<<62)/SojournMillis {
		return 0, fmt.Errorf("rateBps %d overflows 60 ms queue calculation", rateBps)
	}
	sojourn := (rateBps / 8) * SojournMillis / 1000
	if sojourn < floor {
		return floor, nil
	}
	return sojourn, nil
}

// MaxDelayMS returns the worst-case queuing delay in milliseconds for a queue
// of sizeBytes draining at rateBps.
func MaxDelayMS(sizeBytes, rateBps int64) float64 {
	if sizeBytes <= 0 || rateBps <= 0 {
		return 0
	}
	bytesPerSec := float64(rateBps) / 8.0
	return (float64(sizeBytes) / bytesPerSec) * 1000.0
}

// TokenBucket enforces a rate limit with a bounded 60 ms sojourn queue.
// It holds no OS handles and takes explicit timestamps for deterministic tests.
type TokenBucket struct {
	rateBps    int64
	burstBytes int64
	queueLimit int64
	tokens     float64
	queued     int64
	lastRefill time.Time
}

func NewTokenBucket(rateBps int64, mtu int, now time.Time) (*TokenBucket, error) {
	qBytes, err := QueueBytes(rateBps, mtu)
	if err != nil {
		return nil, err
	}
	return &TokenBucket{
		rateBps:    rateBps,
		burstBytes: qBytes,
		queueLimit: qBytes,
		tokens:     float64(qBytes),
		lastRefill: now,
	}, nil
}

func (b *TokenBucket) RateBps() int64    { return b.rateBps }
func (b *TokenBucket) QueueLimit() int64 { return b.queueLimit }
func (b *TokenBucket) Queued() int64     { return b.queued }

// Evaluate refills tokens up to now, drains queued bytes if possible, and
// classifies a packet of pktBytes as Pass, Queue, or Drop.
func (b *TokenBucket) Evaluate(pktBytes int64, now time.Time) (Decision, error) {
	if pktBytes <= 0 {
		return Drop, fmt.Errorf("pktBytes must be positive, got %d", pktBytes)
	}
	b.refill(now)

	// Drain queued bytes incrementally as tokens refill to prevent head-of-line stalls.
	if b.queued > 0 && b.tokens >= 1 {
		drain := int64(b.tokens)
		if drain > b.queued {
			drain = b.queued
		}
		b.tokens -= float64(drain)
		b.queued -= drain
	}

	if b.queued == 0 && b.tokens >= float64(pktBytes) {
		b.tokens -= float64(pktBytes)
		return Pass, nil
	}
	if pktBytes <= b.queueLimit-b.queued {
		b.queued += pktBytes
		return Queue, nil
	}
	return Drop, nil
}

func (b *TokenBucket) refill(now time.Time) {
	if !now.After(b.lastRefill) {
		return
	}
	elapsedSec := now.Sub(b.lastRefill).Seconds()
	b.lastRefill = now
	b.tokens += elapsedSec * (float64(b.rateBps) / 8.0)
	maxTokens := float64(b.burstBytes)
	if b.tokens > maxTokens {
		b.tokens = maxTokens
	}
}
