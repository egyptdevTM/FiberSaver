//go:build !windows

package winapi

import (
	"context"
	"fmt"

	"github.com/egyptdevTM/FiberSaver/internal/core/tier2"
)

type WinDivertStats struct {
	PacketsPaced  uint64
	BytesPaced    uint64
	UploadBytes   uint64
	DownloadBytes uint64
	FlowEvents    uint64
	QueueBytes    int64
}

type WinDivertShaper struct{}

func NewWinDivertShaper(in tier2.GateInput) (*WinDivertShaper, tier2.Decision, error) {
	dec := tier2.Evaluate(in)
	return nil, dec, fmt.Errorf("WinDivert Tier 2 is Windows-only")
}

func (s *WinDivertShaper) Start(_ context.Context) error { return fmt.Errorf("WinDivert is Windows-only") }
func (s *WinDivertShaper) Stats() WinDivertStats         { return WinDivertStats{} }
func (s *WinDivertShaper) Close()                        {}
