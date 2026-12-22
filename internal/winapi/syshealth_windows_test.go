//go:build windows

package winapi

import "testing"

func TestReadSystemMemoryAndFreeDisk(t *testing.T) {
	mem, err := ReadSystemMemory()
	if err != nil {
		t.Fatalf("ReadSystemMemory: %v", err)
	}
	if mem.TotalPhysMB == 0 {
		t.Fatalf("expected non-zero TotalPhysMB, got %+v", mem)
	}
	free, err := FreeDiskBytes(t.TempDir())
	if err != nil {
		t.Fatalf("FreeDiskBytes: %v", err)
	}
	t.Logf("RAM load=%d%% avail=%d/%d MB | temp drive free=%d MB", mem.LoadPct, mem.AvailPhysMB, mem.TotalPhysMB, free/(1024*1024))
}
