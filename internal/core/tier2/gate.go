package tier2

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"strings"

	"github.com/egyptdevTM/FiberSaver/internal/core/bucket"
)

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
	raw, err := os.ReadFile(in.DLLPath)
	if err != nil {
		return Decision{Allowed: false, Reason: fmt.Sprintf("Cannot read WinDivert DLL: %v", err)}
	}
	sum := sha256.Sum256(raw)
	actual := hex.EncodeToString(sum[:])
	if actual != exp {
		return Decision{Allowed: false, Reason: "WinDivert SHA-256 mismatch; refusing to load."}
	}
	mtu := in.MTU
	if mtu <= 0 {
		mtu = 1500
	}
	rate := in.RateMbps
	if rate <= 0 {
		rate = 2.0
	}
	qBytes, err := bucket.QueueBytes(int64(rate*1_000_000), mtu)
	if err != nil {
		return Decision{Allowed: false, Reason: err.Error()}
	}
	return Decision{
		Allowed:    true,
		Reason:     "All Tier 2 safety invariants passed.",
		QueueBytes: qBytes,
	}
}
