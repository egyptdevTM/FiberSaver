//go:build windows && (amd64 || arm64)

package winapi

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unsafe"

	"github.com/egyptdevTM/FiberSaver/internal/core/tier2"
)

func TestWinDivertABISizesAndFailClosedGate(t *testing.T) {
	if sz := unsafe.Sizeof(WinDivertAddress{}); sz != 80 {
		t.Fatalf("WinDivertAddress size = %d, want 80", sz)
	}
	if sz := unsafe.Sizeof(WinDivertDataNetwork{}); sz != 8 {
		t.Fatalf("WinDivertDataNetwork size = %d, want 8", sz)
	}
	if off := unsafe.Offsetof(WinDivertDataFlow{}.Protocol); off != 56 {
		t.Fatalf("WinDivertDataFlow.Protocol offset = %d, want 56", off)
	}

	dir := t.TempDir()
	dll := filepath.Join(dir, "WinDivert.dll")
	data := []byte("mock-windivert-not-real")
	if err := os.WriteFile(dll, data, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	goodHex := hex.EncodeToString(sum[:])

	if _, dec, err := NewWinDivertShaper(tier2.GateInput{OptIn: false}); err == nil || dec.Allowed {
		t.Fatalf("expected fail-closed when OptIn=false")
	}
	if _, dec, err := NewWinDivertShaper(tier2.GateInput{OptIn: true, HVCIEnabled: true, DLLPath: dll, ExpectedSHA256: goodHex}); err == nil || dec.Allowed {
		t.Fatalf("expected fail-closed when HVCI=true")
	}
	if _, dec, err := NewWinDivertShaper(tier2.GateInput{OptIn: true, AntiCheatActive: []string{"Vanguard"}, DLLPath: dll, ExpectedSHA256: goodHex}); err == nil || dec.Allowed {
		t.Fatalf("expected fail-closed when anti-cheat active")
	}
	if _, dec, err := NewWinDivertShaper(tier2.GateInput{OptIn: true, DLLPath: dll, ExpectedSHA256: strings.Repeat("a", 64)}); err == nil || dec.Allowed {
		t.Fatalf("expected fail-closed on SHA-256 mismatch")
	}
	sh, dec, err := NewWinDivertShaper(tier2.GateInput{OptIn: true, DLLPath: dll, ExpectedSHA256: goodHex, RateMbps: 2.0, MTU: 1500})
	if err != nil || !dec.Allowed || sh == nil || dec.QueueBytes != 15000 {
		t.Fatalf("expected valid gate + shaper init without loading DLL, got sh=%v dec=%+v err=%v", sh, dec, err)
	}
}
