package main

import "testing"

func TestShouldKeepDNSEnabled(t *testing.T) {
	if !shouldKeepDNSEnabled(true, false) {
		t.Fatal("free port 53 must enable DNS")
	}
	if !shouldKeepDNSEnabled(false, true) {
		t.Fatal("FiberSaver holding its own port 53 must keep DNS enabled on setup re-run")
	}
	if shouldKeepDNSEnabled(false, false) {
		t.Fatal("external process holding port 53 must disable local DNS to avoid conflict")
	}
}
