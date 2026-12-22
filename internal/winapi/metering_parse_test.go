package winapi

import (
	"reflect"
	"testing"
)

func TestNormalizeGUID(t *testing.T) {
	got, err := NormalizeGUID("a1b2c3d4-e5f6-1111-2222-333344445555")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := "{A1B2C3D4-E5F6-1111-2222-333344445555}"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	for _, bad := range []string{"", "not-a-guid", "{A1B2C3D4-E5F6-1111-2222-33334444555G}", `..\System`} {
		if _, err := NormalizeGUID(bad); err == nil {
			t.Fatalf("expected error for %q", bad)
		}
	}
}

func TestValidateSSID(t *testing.T) {
	if err := ValidateSSID("FiberHome-5G"); err != nil {
		t.Fatalf("valid SSID rejected: %v", err)
	}
	for _, bad := range []string{"", "bad\nname", "bad\x00name", "123456789012345678901234567890123"} {
		if err := ValidateSSID(bad); err == nil {
			t.Fatalf("expected error for %q", bad)
		}
	}
}

func TestValidateServiceName(t *testing.T) {
	if err := ValidateServiceName("DusmSvc"); err != nil {
		t.Fatalf("valid service rejected: %v", err)
	}
	if err := ValidateServiceName("DusmSvc & calc"); err == nil {
		t.Fatal("expected error for shell metacharacters")
	}
}

func TestParseNetshProfilesAndCost(t *testing.T) {
	sample := `
Profiles on interface Wi-Fi:

Group policy profiles (read only)
---------------------------------
    <None>

User profiles
-------------
    All User Profile     : HomeFiber-5G
    All User Profile     : Backup Hotspot
`
	got := ParseNetshProfiles(sample)
	want := []string{"HomeFiber-5G", "Backup Hotspot"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}

	metered, found := ParseNetshCost("    Cost                   : Fixed\r\n")
	if !found || !metered {
		t.Fatalf("expected fixed/metered, got metered=%v found=%v", metered, found)
	}
	metered, found = ParseNetshCost("    Cost                   : Unrestricted\r\n")
	if !found || metered {
		t.Fatalf("expected unrestricted, got metered=%v found=%v", metered, found)
	}
}
