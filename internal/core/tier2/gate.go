package tier2

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"io"
	"math"
	"os"
	"strings"

	"github.com/egyptdevTM/FiberSaver/internal/core/bucket"
)

const maxWinDivertDLLBytes = 16 << 20 // WinDivert.dll is ~40 KB; refuse oversized files.

// GateInput captures every invariant required before opt-in WinDivert 2.2.2 may load.
type GateInput struct {
	OptIn           bool
	HVCIEnabled     bool
	AntiCheatActive []string
	DLLPath         string
	ExpectedSHA256  string
	RateMbps        float64
	MTU             int
}

// Decision reports whether Tier 2 packet shaping is allowed and the dynamic 60 ms queue size.
type Decision struct {
	Allowed    bool
	Reason     string
	QueueBytes int64
}

// Evaluate enforces all Tier 2 safety invariants and fails closed on any missing check.
func Evaluate(in GateInput) Decision {
	if !in.OptIn {
		return Decision{Allowed: false, Reason: "Tier 2 is opt-in and disabled by default."}
	}
	if in.HVCIEnabled {
		return Decision{Allowed: false, Reason: "Blocked because Windows Memory Integrity (HVCI) is enabled."}
	}
	if len(in.AntiCheatActive) > 0 {
		return Decision{
			Allowed: false,
			Reason:  fmt.Sprintf("Paused for anti-cheat safety: %s.", strings.Join(in.AntiCheatActive, ", ")),
		}
	}
	exp := strings.ToLower(strings.TrimSpace(in.ExpectedSHA256))
	if len(exp) != 64 || strings.TrimSpace(in.DLLPath) == "" {
		return Decision{Allowed: false, Reason: "Missing pinned WinDivert SHA-256 or DLL path."}
	}
	if _, err := hex.DecodeString(exp); err != nil {
		return Decision{Allowed: false, Reason: "Pinned WinDivert SHA-256 must be valid hex."}
	}
	fi, err := os.Lstat(in.DLLPath)
	if err != nil {
		return Decision{Allowed: false, Reason: fmt.Sprintf("Cannot stat WinDivert DLL: %v", err)}
	}
	if !fi.Mode().IsRegular() || fi.Size() <= 0 || fi.Size() > maxWinDivertDLLBytes {
		return Decision{Allowed: false, Reason: "WinDivert DLL must be a regular file (not symlink) under 16 MB."}
	}
	f, err := os.Open(in.DLLPath)
	if err != nil {
		return Decision{Allowed: false, Reason: fmt.Sprintf("Cannot open WinDivert DLL: %v", err)}
	}
	if hfi, sErr := f.Stat(); sErr != nil || !hfi.Mode().IsRegular() || hfi.Size() <= 0 || hfi.Size() > maxWinDivertDLLBytes {
		_ = f.Close()
		return Decision{Allowed: false, Reason: "WinDivert DLL must be a regular file under 16 MB."}
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxWinDivertDLLBytes+1))
	_ = f.Close()
	if err != nil {
		return Decision{Allowed: false, Reason: fmt.Sprintf("Cannot read WinDivert DLL: %v", err)}
	}
	if int64(len(raw)) > maxWinDivertDLLBytes {
		return Decision{Allowed: false, Reason: "WinDivert DLL exceeds 16 MB limit."}
	}
	sum := sha256.Sum256(raw)
	actual := hex.EncodeToString(sum[:])
	if subtle.ConstantTimeCompare([]byte(actual), []byte(exp)) != 1 {
		return Decision{Allowed: false, Reason: "WinDivert SHA-256 mismatch; refusing to load."}
	}
	mtu := in.MTU
	if mtu <= 0 {
		mtu = 1500
	}
	if mtu < 576 {
		mtu = 576
	} else if mtu > 65535 {
		mtu = 65535
	}
	rate := in.RateMbps
	if math.IsNaN(rate) || math.IsInf(rate, 0) || rate <= 0 {
		rate = 2.0
	}
	if rate > 10000 {
		rate = 10000
	}
	rateBps := int64(rate * 1_000_000)
	if rateBps < 1 {
		rateBps = 1
	}
	qBytes, err := bucket.QueueBytes(rateBps, mtu)
	if err != nil {
		return Decision{Allowed: false, Reason: err.Error()}
	}
	return Decision{
		Allowed:    true,
		Reason:     "All Tier 2 safety invariants passed.",
		QueueBytes: qBytes,
	}
}
