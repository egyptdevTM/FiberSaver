package tier2

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEvaluateFailsClosedAndComputes60msQueue(t *testing.T) {
	dir := t.TempDir()
	dll := filepath.Join(dir, "WinDivert.dll")
	data := []byte("mock-windivert-binary")
	if err := os.WriteFile(dll, data, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	goodHex := hex.EncodeToString(sum[:])

	if d := Evaluate(GateInput{OptIn: false}); d.Allowed {
		t.Fatalf("expected deny when OptIn=false")
	}
	if d := Evaluate(GateInput{OptIn: true, HVCIEnabled: true, DLLPath: dll, ExpectedSHA256: goodHex}); d.Allowed {
		t.Fatalf("expected deny when HVCI is enabled")
	}
	if d := Evaluate(GateInput{OptIn: true, AntiCheatActive: []string{"Vanguard"}, DLLPath: dll, ExpectedSHA256: goodHex}); d.Allowed || !strings.Contains(d.Reason, "Vanguard") {
		t.Fatalf("expected deny for anti-cheat, got %+v", d)
	}
	if d := Evaluate(GateInput{OptIn: true, DLLPath: dll, ExpectedSHA256: strings.Repeat("0", 64)}); d.Allowed {
		t.Fatalf("expected deny on SHA-256 mismatch")
	}
	ok := Evaluate(GateInput{OptIn: true, DLLPath: dll, ExpectedSHA256: goodHex, RateMbps: 2.0, MTU: 1500})
	if !ok.Allowed || ok.QueueBytes != 15000 {
		t.Fatalf("expected allowed with 15000 B 60ms queue at 2 Mbps, got %+v", ok)
	}
}
