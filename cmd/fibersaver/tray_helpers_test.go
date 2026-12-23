package main

import (
	"testing"

	"github.com/kokonata7000/FiberSaver/internal/ipc"
)

func TestAggregateTopAppsMergesAndSorts(t *testing.T) {
	in := []ipc.TopProcessEntry{
		{PID: 10, Name: "chrome.exe", RxBytes: 500, TxBytes: 100},
		{PID: 20, Name: "Discord.exe", RxBytes: 400, TxBytes: 50},
		{PID: 21, Name: "discord.exe", RxBytes: 300, TxBytes: 50},
		{PID: 30, Name: "", RxBytes: 50, TxBytes: 0},
		{PID: 31, Name: "", RxBytes: 60, TxBytes: 0},
	}
	got := aggregateTopApps(in)
	if len(got) != 4 {
		t.Fatalf("len = %d, want 4 (%+v)", len(got), got)
	}
	if got[0].Name != "Discord.exe" || got[0].RxBytes+got[0].TxBytes != 800 {
		t.Fatalf("top app = %+v, want Discord.exe with 800 bytes", got[0])
	}
	if got[1].Name != "chrome.exe" || got[1].RxBytes+got[1].TxBytes != 600 {
		t.Fatalf("second app = %+v, want chrome.exe with 600 bytes", got[1])
	}
}
