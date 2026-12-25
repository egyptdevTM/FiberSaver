package selftest

import (
	"fmt"
	"io"
	"math"
	"net"
	"time"

	"github.com/egyptdevTM/FiberSaver/internal/core/bucket"
)

// Result captures the deterministic token-bucket loopback shaping check.
type Result struct {
	TargetMbps    float64
	AchievedMbps  float64
	DeltaPct      float64
	QueueBytes    int64
	MaxDelayMS    float64
	DroppedBytes  int64
	Passed        bool
	FailureReason string
}

// RunPacingCheck simulates a transfer through bucket.TokenBucket at targetMbps
// (default 5 Mbps, matching the validation protocol) over durationSec seconds
// using fixed 1 ms ticks so results are deterministic and fast in CI.
func RunPacingCheck(targetMbps float64, durationSec int) (Result, error) {
	if math.IsNaN(targetMbps) || math.IsInf(targetMbps, 0) || targetMbps <= 0 || targetMbps > 10000 {
		return Result{}, fmt.Errorf("targetMbps must be finite and between 0 and 10000, got %v", targetMbps)
	}
	if durationSec <= 0 {
		durationSec = 5
	}
	rateBps := int64(targetMbps * 1_000_000)
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	tb, err := bucket.NewTokenBucket(rateBps, bucket.DefaultMTU, now)
	if err != nil {
		return Result{}, err
	}

	const pktBytes int64 = bucket.DefaultMTU
	var offeredBytes, droppedBytes int64
	totalTicks := durationSec * 1000

	// Offer 2x target line rate each millisecond to confirm capping and bounded drop.
	offeredPerTick := ((rateBps / 8) * 2) / 1000
	if offeredPerTick < pktBytes {
		offeredPerTick = pktBytes
	}

	for tick := 0; tick < totalTicks; tick++ {
		t := now.Add(time.Duration(tick) * time.Millisecond)
		for rem := offeredPerTick; rem > 0; rem -= pktBytes {
			sz := pktBytes
			if rem < sz {
				sz = rem
			}
			dec, dErr := tb.Evaluate(sz, t)
			if dErr != nil {
				return Result{}, dErr
			}
			offeredBytes += sz
			if dec == bucket.Drop {
				droppedBytes += sz
			}
		}
	}

	// Bytes actually delivered equal offered minus dropped minus bytes still queued.
	deliveredBytes := offeredBytes - droppedBytes - tb.Queued()
	achievedMbps := (float64(deliveredBytes) * 8.0) / (float64(durationSec) * 1_000_000.0)
	deltaPct := ((achievedMbps - targetMbps) / targetMbps) * 100.0
	maxDelay := bucket.MaxDelayMS(tb.QueueLimit(), rateBps)

	res := Result{
		TargetMbps:   targetMbps,
		AchievedMbps: achievedMbps,
		DeltaPct:     deltaPct,
		QueueBytes:   tb.QueueLimit(),
		MaxDelayMS:   maxDelay,
		DroppedBytes: droppedBytes,
		Passed:       true,
	}
	if math.Abs(deltaPct) > 5.0 {
		res.Passed = false
		res.FailureReason = fmt.Sprintf("achieved %.2f Mbps (delta %.1f%% exceeds +-5%%)", achievedMbps, deltaPct)
	} else if maxDelay > 80.0 {
		res.Passed = false
		res.FailureReason = fmt.Sprintf("max queue delay %.1f ms exceeds 80 ms", maxDelay)
	}
	return res, nil
}

// LoopbackResult captures a real TCP socket pacing check over 127.0.0.1.
type LoopbackResult struct {
	TargetMbps   float64
	AchievedMbps float64
	DeltaPct     float64
	Bytes        int64
	ElapsedMS    int64
	Passed       bool
}

// RunLoopbackSocketCheck streams payloadBytes across a real loopback TCP socket
// using 8 KB paced writes to verify OS socket pacing end to end.
func RunLoopbackSocketCheck(targetMbps float64, payloadBytes int) (LoopbackResult, error) {
	if math.IsNaN(targetMbps) || math.IsInf(targetMbps, 0) || targetMbps <= 0 {
		return LoopbackResult{}, fmt.Errorf("targetMbps must be finite and positive, got %v", targetMbps)
	}
	if payloadBytes <= 0 {
		payloadBytes = 512_000
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return LoopbackResult{}, fmt.Errorf("listen loopback: %w", err)
	}
	defer func() { _ = ln.Close() }()

	errCh := make(chan error, 1)
	bytesPerSec := (targetMbps * 1_000_000.0) / 8.0
	go func() {
		conn, aErr := ln.Accept()
		if aErr != nil {
			errCh <- aErr
			return
		}
		defer func() { _ = conn.Close() }()
		buf := make([]byte, 8*1024)
		rem := payloadBytes
		next := time.Now()
		for rem > 0 {
			sz := len(buf)
			if rem < sz {
				sz = rem
			}
			now := time.Now()
			if next.After(now) {
				time.Sleep(next.Sub(now))
			}
			if _, wErr := conn.Write(buf[:sz]); wErr != nil {
				errCh <- wErr
				return
			}
			next = next.Add(time.Duration(float64(time.Second) * float64(sz) / bytesPerSec))
			rem -= sz
		}
		errCh <- nil
	}()

	start := time.Now()
	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		return LoopbackResult{}, fmt.Errorf("dial loopback: %w", err)
	}
	got, rErr := io.Copy(io.Discard, client)
	_ = client.Close()
	elapsed := time.Since(start)
	if rErr != nil {
		return LoopbackResult{}, rErr
	}
	if sErr := <-errCh; sErr != nil {
		return LoopbackResult{}, sErr
	}
	if elapsed <= 0 {
		return LoopbackResult{}, fmt.Errorf("elapsed duration must be positive")
	}
	achieved := (float64(got) * 8.0) / elapsed.Seconds() / 1_000_000.0
	delta := ((achieved - targetMbps) / targetMbps) * 100.0
	return LoopbackResult{
		TargetMbps:   targetMbps,
		AchievedMbps: achieved,
		DeltaPct:     delta,
		Bytes:        got,
		ElapsedMS:    elapsed.Milliseconds(),
		Passed:       math.Abs(delta) <= 20.0,
	}, nil
}
