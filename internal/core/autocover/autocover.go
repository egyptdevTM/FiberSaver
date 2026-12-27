package autocover

import (
	"math"
	"strings"
)

// SafeVideoHost evaluates whether an unknown domain is a safe candidate to suggest
// for explicit user approval without ever touching banking, auth, gov, or game hosts.
func SafeVideoHost(raw string) bool {
	return matchVideoHost(raw, suggestVideoLabelTokens)
}

// HighConfidenceVideoHost is stricter than SafeVideoHost and is safe for silent
// auto-learning: it excludes broad "video."/"stream."/"streams." labels so
// non-video APIs, SSE streams, and call endpoints are never auto-throttled.
func HighConfidenceVideoHost(raw string) bool {
	return matchVideoHost(raw, autoLearnVideoLabelTokens)
}

func matchVideoHost(raw string, labelTokens []string) bool {
	d := strings.ToLower(strings.Trim(strings.TrimSpace(raw), "."))
	if len(d) < 6 || len(d) > 253 || !strings.Contains(d, ".") {
		return false
	}
	for _, r := range d {
		isAZ := r >= 'a' && r <= 'z'
		is09 := r >= '0' && r <= '9'
		if !isAZ && !is09 && r != '-' && r != '.' {
			return false
		}
	}
	if strings.Contains(d, "..") || strings.HasPrefix(d, "-") || strings.HasSuffix(d, "-") {
		return false
	}
	for _, lbl := range strings.Split(d, ".") {
		if len(lbl) == 0 || len(lbl) > 63 || strings.HasPrefix(lbl, "-") || strings.HasSuffix(lbl, "-") {
			return false
		}
	}
	// Hard deny-list: never slow banking, government, auth, mail, payment, or game traffic.
	for _, block := range neverPaceTokens {
		if strings.Contains(d, block) {
			return false
		}
	}
	if strings.HasSuffix(d, ".gov") || strings.Contains(d, ".gov.") ||
		strings.HasSuffix(d, ".edu") || strings.Contains(d, ".edu.") ||
		d == "ea.com" || strings.HasSuffix(d, ".ea.com") ||
		d == "mail.google.com" || strings.HasPrefix(d, "mail.") || strings.Contains(d, ".mail.") ||
		strings.HasPrefix(d, "sso.") || strings.Contains(d, ".sso.") ||
		strings.HasPrefix(d, "pay.") || strings.Contains(d, ".pay.") {
		return false
	}
	for _, tok := range labelTokens {
		if strings.HasPrefix(d, tok) || strings.Contains(d, "."+tok) {
			return true
		}
	}
	// Match dedicated video CDN identifiers and exact Twitter video host.
	if d == "video.twimg.com" || strings.HasSuffix(d, ".video.twimg.com") {
		return true
	}
	for _, allow := range videoSubstringTokens {
		if strings.Contains(d, allow) {
			return true
		}
	}
	return false
}

var neverPaceTokens = []string{
	"bank", "banque", "fawry", "instapay", "vodafonecash", "stripe", "paypal", "visa", "mastercard",
	"auth", "login", "oauth", "accounts.", "signin",
	"smtp", "imap", "whatsapp", "signal", "telegram",
	"zoom", "teams", "meet.google", "webex", "discord", "slack",
	"riot", "valorant", "steam", "epicgames", "battle.net", "ubisoft", "xbox", "playstation",
	"windowsupdate", "microsoftonline", "appleid", "icloud",
}

var suggestVideoLabelTokens = []string{
	"video.", "vod.", "hls.", "reels.", "shorts.", "vcdn.", "v-cdn.",
}

var autoLearnVideoLabelTokens = []string{
	"vod.", "hls.", "reels.", "shorts.", "vcdn.", "v-cdn.",
}

var videoSubstringTokens = []string{
	"videodelivery", "googlevideo", "nflxvideo", "tiktokcdn",
}

// NetworkTier classifies an active adapter name/media kind for automatic quota tightening.
type NetworkTier uint8

const (
	TierHomeFiber NetworkTier = iota
	TierHotspotOrMobile
)

func (t NetworkTier) String() string {
	if t == TierHotspotOrMobile {
		return "mobile_hotspot"
	}
	return "home_fiber"
}

// ClassifyNetwork detects mobile/tethered/hotspot links automatically so FiberSaver
// tightens smoothly to 360p + 1.5 GB/hr without manual switching.
func ClassifyNetwork(mediaKind, adapterDesc string) NetworkTier {
	m := strings.ToLower(strings.TrimSpace(mediaKind))
	d := strings.ToLower(strings.TrimSpace(adapterDesc))
	if m == "wwan" || m == "mobile" || m == "cellular" {
		return TierHotspotOrMobile
	}
	if strings.Contains(d, "remote ndis") || strings.Contains(m, "remote ndis") {
		return TierHotspotOrMobile
	}
	tokens := splitAlphaNum(m + " " + d)
	// Do not match bare "5g" in Wi-Fi adapter descriptions (dual-band 5 GHz home Wi-Fi is not a mobile hotspot).
	for _, kw := range []string{"rndis", "tether", "tethering", "hotspot", "mobile", "cellular", "lte", "usbnet", "iphone", "android"} {
		if tokens[kw] {
			return TierHotspotOrMobile
		}
	}
	return TierHomeFiber
}

func splitAlphaNum(s string) map[string]bool {
	out := make(map[string]bool)
	fields := strings.FieldsFunc(s, func(r rune) bool {
		return !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'))
	})
	for _, f := range fields {
		out[f] = true
	}
	return out
}

// AutoTightenTargets returns safe, non-jarring video and hourly caps for a detected network tier.
// A configuredHourlyGB of 0 explicitly disables the hourly emergency brake.
func AutoTightenTargets(tier NetworkTier, configuredCapMbps, configuredHourlyGB float64) (videoMbps, hourlyGB float64) {
	videoMbps = configuredCapMbps
	if math.IsNaN(videoMbps) || math.IsInf(videoMbps, 0) || videoMbps <= 0 {
		videoMbps = 2.0
	}
	hourlyGB = configuredHourlyGB
	if math.IsNaN(hourlyGB) || math.IsInf(hourlyGB, 0) || hourlyGB < 0 {
		hourlyGB = 3.0
	}
	if tier == TierHotspotOrMobile {
		if videoMbps > 1.0 {
			videoMbps = 1.0 // 360p on hotspot/mobile
		}
		if hourlyGB > 1.5 {
			hourlyGB = 1.5
		}
	}
	return videoMbps, hourlyGB
}

// IsUnknownHeavyProcess reports whether an unlisted process exceeded the quiet fallback threshold
// (150 MB within a short window) so users still get coverage without static allowlist gaps.
func IsUnknownHeavyProcess(name string, windowBytes int64) bool {
	const threshold = int64(150 * 1_000_000)
	low := strings.ToLower(strings.TrimSpace(name))
	if low == "" || low == "unattributed" || low == "system" {
		return false
	}
	return windowBytes >= threshold
}
