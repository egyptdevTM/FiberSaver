package winapi

import (
	"path/filepath"
	"testing"
)

func TestParseNetshSubinterfaces(t *testing.T) {
	sample := `
   MTU  MediaSenseState   Bytes In  Bytes Out  Interface
------  ---------------  ---------  ---------  -------------
4294967295                1          0     123456  Loopback Pseudo-Interface 1
  1500                1   50000000    8000000  Ethernet 4
  1492                5          0          0  Wi-Fi 2
`
	subs := ParseNetshSubinterfaces(sample)
	if len(subs) != 3 {
		t.Fatalf("got %d entries, want 3: %+v", len(subs), subs)
	}
	if subs[1].Name != "Ethernet 4" || subs[1].MTU != 1500 || !subs[1].Connected {
		t.Fatalf("entry 1 mismatch: %+v", subs[1])
	}
	if subs[2].Name != "Wi-Fi 2" || subs[2].MTU != 1492 || subs[2].Connected {
		t.Fatalf("entry 2 mismatch: %+v", subs[2])
	}
}

func TestMTUValidationAndPingParsing(t *testing.T) {
	if err := ValidateMTU(1279); err == nil {
		t.Fatal("expected MTU 1279 to be rejected")
	}
	if err := ValidateMTU(1501); err == nil {
		t.Fatal("expected MTU 1501 to be rejected")
	}
	if err := ValidateMTU(1492); err != nil {
		t.Fatalf("expected MTU 1492 valid: %v", err)
	}
	if _, err := ValidateProbeHost("1.1.1.1 & whoami"); err == nil {
		t.Fatal("shell metacharacter in probe host must be rejected")
	}
	if !IsPingReplyOK("Reply from 1.1.1.1: bytes=1464 time=32ms TTL=56") {
		t.Fatal("expected valid ping reply")
	}
	if IsPingReplyOK("Packet needs to be fragmented but DF set.") {
		t.Fatal("expected DF fragmentation failure to return false")
	}
	if IsPingReplyOK("Request timed out.\n(100% loss)") {
		t.Fatal("expected timeout/loss to return false")
	}
}

func TestMTUBackupRoundTrip(t *testing.T) {
	p := filepath.Join(t.TempDir(), "mtu-backup.json")
	orig := MTUBackup{Version: 1, Entries: []MTUBackupEntry{{Alias: "Ethernet 4", PreviousMTU: 1500}}}
	if err := SaveMTUBackup(p, orig); err != nil {
		t.Fatalf("SaveMTUBackup: %v", err)
	}
	got, err := LoadMTUBackup(p)
	if err != nil {
		t.Fatalf("LoadMTUBackup: %v", err)
	}
	if len(got.Entries) != 1 || got.Entries[0].Alias != "Ethernet 4" || got.Entries[0].PreviousMTU != 1500 {
		t.Fatalf("backup mismatch: %+v", got)
	}
}
