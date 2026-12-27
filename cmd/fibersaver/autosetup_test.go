package main

import (
	"testing"

	"github.com/egyptdevTM/FiberSaver/internal/core/config"
)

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

func TestApplySetupProfileResetsStickyOptionalPolicies(t *testing.T) {
	for _, prof := range []string{"basic", "balanced", "we-home", "vodafone-hotspot", "study"} {
		cfg := config.Default(t.TempDir())
		cfg.IncludeOptionalPolicies = true
		cfg.SocialVideo = true
		if _, _, ok := applySetupProfile(&cfg, prof); !ok {
			t.Fatalf("applySetupProfile(%q) returned ok=false", prof)
		}
		if cfg.IncludeOptionalPolicies {
			t.Fatalf("profile %q must reset sticky IncludeOptionalPolicies to false", prof)
		}
		if prof != "vodafone-hotspot" && cfg.SocialVideo {
			t.Fatalf("profile %q must reset sticky SocialVideo to false", prof)
		}
	}
	for _, prof := range []string{"strict", "max-saver"} {
		cfg := config.Default(t.TempDir())
		if _, _, ok := applySetupProfile(&cfg, prof); !ok {
			t.Fatalf("applySetupProfile(%q) returned ok=false", prof)
		}
		if !cfg.IncludeOptionalPolicies {
			t.Fatalf("profile %q must enable IncludeOptionalPolicies", prof)
		}
	}
}
