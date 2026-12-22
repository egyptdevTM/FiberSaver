package selftest

import "testing"

func TestRunPacingCheck5Mbps(t *testing.T) {
	res, err := RunPacingCheck(5.0, 5)
	if err != nil {
		t.Fatalf("RunPacingCheck: %v", err)
	}
	if !res.Passed {
		t.Fatalf("expected pacing check pass, got %+v", res)
	}
	if res.DroppedBytes == 0 {
		t.Fatal("expected excess offered bytes to drop cleanly")
	}
}

func TestRunPacingCheckRejectsInvalidRate(t *testing.T) {
	if _, err := RunPacingCheck(0, 5); err == nil {
		t.Fatal("expected error for zero rate")
	}
}

func TestRunLoopbackSocketCheck(t *testing.T) {
	res, err := RunLoopbackSocketCheck(8.0, 500_000)
	if err != nil {
		t.Fatalf("RunLoopbackSocketCheck: %v", err)
	}
	if !res.Passed {
		t.Fatalf("expected loopback pacing pass, got %+v", res)
	}
	if res.Bytes != 500_000 {
		t.Fatalf("got %d bytes, want 500000", res.Bytes)
	}
}
