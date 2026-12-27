package autocover

import "testing"

func TestSafeVideoHostAllowsVideoAndBlocksSensitive(t *testing.T) {
	yes := []string{"video.examplecdn.net", "cdn.video.examplecdn.net", "vod.egyptstream.com", "hls.mediahub.tv", "r1.googlevideo.com"}
	for _, h := range yes {
		if !SafeVideoHost(h) {
			t.Fatalf("expected SafeVideoHost(%q)=true", h)
		}
	}
	no := []string{
		"stream.example.com",
		"streams.api.example.com",
		"blockstream.info",
		"myvideo.com",
		"fooddash.com",
		"video.mybank.com",
		"login.stream.com",
		"vod.gov.eg",
		"valorant.riotgames.com",
		"auth.example.com",
		"mail.google.com",
		"bad..host.com",
		"short",
	}
	for _, h := range no {
		if SafeVideoHost(h) {
			t.Fatalf("expected SafeVideoHost(%q)=false", h)
		}
	}
}

func TestHighConfidenceVideoHostExcludesBroadVideoLabel(t *testing.T) {
	if HighConfidenceVideoHost("video.examplecdn.net") {
		t.Fatal("broad video. label must not be silently auto-learned")
	}
	if HighConfidenceVideoHost("stream.example.com") {
		t.Fatal("broad stream. label must not be silently auto-learned")
	}
	for _, h := range []string{"vod.egyptstream.com", "hls.mediahub.tv", "r1.googlevideo.com", "video.twimg.com"} {
		if !HighConfidenceVideoHost(h) {
			t.Fatalf("expected HighConfidenceVideoHost(%q)=true", h)
		}
	}
}

func TestClassifyNetworkAndAutoTighten(t *testing.T) {
	if got := ClassifyNetwork("ethernet", "Realtek PCIe GbE Family Controller"); got != TierHomeFiber {
		t.Fatalf("expected home_fiber, got %s", got)
	}
	if got := ClassifyNetwork("ethernet", "Remote NDIS Compatible Device"); got != TierHotspotOrMobile {
		t.Fatalf("expected mobile_hotspot for RNDIS tether, got %s", got)
	}
	if got := ClassifyNetwork("wwan", "LTE Modem"); got != TierHotspotOrMobile {
		t.Fatalf("expected mobile_hotspot for wwan, got %s", got)
	}
	v, h := AutoTightenTargets(TierHotspotOrMobile, 3.5, 3.0)
	if v != 1.0 || h != 1.5 {
		t.Fatalf("got %.1f Mbps / %.1f GB, want 1.0 / 1.5", v, h)
	}
	v2, h2 := AutoTightenTargets(TierHomeFiber, 2.0, 3.0)
	if v2 != 2.0 || h2 != 3.0 {
		t.Fatalf("got %.1f Mbps / %.1f GB, want 2.0 / 3.0", v2, h2)
	}
	if _, hOff := AutoTightenTargets(TierHotspotOrMobile, 2.0, 0); hOff != 0 {
		t.Fatalf("explicit hourly cap 0 (disabled) must stay 0, got %.1f", hOff)
	}
}

func TestUnknownHeavyProcess(t *testing.T) {
	if IsUnknownHeavyProcess("newapp.exe", 50_000_000) {
		t.Fatalf("50 MB should not trigger")
	}
	if !IsUnknownHeavyProcess("newapp.exe", 200_000_000) {
		t.Fatalf("200 MB should trigger")
	}
	if IsUnknownHeavyProcess("unattributed", 500_000_000) {
		t.Fatalf("unattributed must be ignored")
	}
}
