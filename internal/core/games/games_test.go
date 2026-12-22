package games

import (
	"reflect"
	"testing"
)

func TestEvaluateAntiCheatAndLaunchers(t *testing.T) {
	st := Evaluate(
		[]string{"chrome.exe", "STEAM.EXE", "Battle.net.exe"},
		[]string{"vgk", "unrelated_drv"},
	)
	if !st.Tier2Blocked {
		t.Fatal("expected Tier2Blocked=true when vgk is running")
	}
	if !reflect.DeepEqual(st.AntiCheatRunning, []string{"vgk"}) {
		t.Fatalf("AntiCheatRunning = %v, want [vgk]", st.AntiCheatRunning)
	}
	if !reflect.DeepEqual(st.LaunchersRunning, []string{"Steam", "Battle.net"}) {
		t.Fatalf("LaunchersRunning = %v, want [Steam Battle.net]", st.LaunchersRunning)
	}

	clean := Evaluate([]string{"notepad.exe"}, nil)
	if clean.Tier2Blocked || len(clean.LaunchersRunning) != 0 {
		t.Fatalf("expected clean state, got %+v", clean)
	}
}
