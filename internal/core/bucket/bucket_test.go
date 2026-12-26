package bucket

import (
	"math"
	"testing"
	"time"
)

func TestQueueBytes(t *testing.T) {
	tests := []struct {
		name    string
		rateBps int64
		mtu     int
		want    int64
	}{
		{"floor at 0.5 Mbps", 500_000, DefaultMTU, 6_000},
		{"480p 2.0 Mbps", 2_000_000, DefaultMTU, 15_000},
		{"720p 3.5 Mbps", 3_500_000, DefaultMTU, 26_250},
		{"1080p 5.5 Mbps", 5_500_000, DefaultMTU, 41_250},
		{"1440p 12.0 Mbps", 12_000_000, DefaultMTU, 90_000},
		{"2160p 25.0 Mbps", 25_000_000, DefaultMTU, 187_500},
		{"100 Mbps", 100_000_000, DefaultMTU, 750_000},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := QueueBytes(tc.rateBps, tc.mtu)
			if err != nil {
				t.Fatalf("QueueBytes error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("QueueBytes(%d, %d) = %d, want %d", tc.rateBps, tc.mtu, got, tc.want)
			}
		})
	}
}

func TestQueueBytesValidation(t *testing.T) {
	if _, err := QueueBytes(0, DefaultMTU); err == nil {
		t.Fatal("expected error for zero rate")
	}
	if _, err := QueueBytes(2_000_000, 0); err == nil {
		t.Fatal("expected error for zero MTU")
	}
}

func TestMaxDelayMatchesSojournAt2Mbps(t *testing.T) {
	q, err := QueueBytes(2_000_000, DefaultMTU)
	if err != nil {
		t.Fatalf("QueueBytes: %v", err)
	}
	delay := MaxDelayMS(q, 2_000_000)
	if math.Abs(delay-60.0) > 0.01 {
		t.Fatalf("expected ~60.0 ms delay at 2 Mbps, got %.2f ms", delay)
	}
	fixed256 := MaxDelayMS(256*DefaultMTU, 2_000_000)
	if math.Abs(fixed256-1536.0) > 0.1 {
		t.Fatalf("expected ~1536 ms for fixed 256-pkt queue, got %.2f ms", fixed256)
	}
}

func TestTokenBucketPassQueueDrop(t *testing.T) {
	start := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	tb, err := NewTokenBucket(2_000_000, DefaultMTU, start) // 15,000 byte burst/queue
	if err != nil {
		t.Fatalf("NewTokenBucket: %v", err)
	}

	// Consumes entire initial 15,000-byte burst.
	dec, err := tb.Evaluate(15_000, start)
	if err != nil || dec != Pass {
		t.Fatalf("expected Pass for burst, got dec=%v err=%v", dec, err)
	}

	// Next 10,000 bytes fit inside 15,000-byte queue.
	dec, err = tb.Evaluate(10_000, start)
	if err != nil || dec != Queue {
		t.Fatalf("expected Queue, got dec=%v err=%v", dec, err)
	}

	// Next 6,000 bytes overflow the 15,000-byte queue.
	dec, err = tb.Evaluate(6_000, start)
	if err != nil || dec != Drop {
		t.Fatalf("expected Drop on overflow, got dec=%v err=%v", dec, err)
	}

	// After 60 ms, 15,000 bytes refill so queued bytes drain and new packet passes.
	dec, err = tb.Evaluate(4_000, start.Add(60*time.Millisecond))
	if err != nil || dec != Pass {
		t.Fatalf("expected Pass after 60 ms refill, got dec=%v err=%v", dec, err)
	}
	if tb.Queued() != 0 {
		t.Fatalf("expected empty queue after drain, got %d", tb.Queued())
	}
}
