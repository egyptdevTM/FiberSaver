package winapi

import (
	"fmt"
	"strings"
)

// NormalizeGUID validates and normalizes a Windows interface GUID to "{UPPER-HEX}".
func NormalizeGUID(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if strings.HasPrefix(s, "{") && strings.HasSuffix(s, "}") {
		s = s[1 : len(s)-1]
	}
	parts := strings.Split(s, "-")
	wantLens := []int{8, 4, 4, 4, 12}
	if len(parts) != len(wantLens) {
		return "", fmt.Errorf("invalid interface GUID %q", raw)
	}
	for i, part := range parts {
		if len(part) != wantLens[i] {
			return "", fmt.Errorf("invalid interface GUID %q", raw)
		}
		for _, ch := range part {
			isHex := (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F')
			if !isHex {
				return "", fmt.Errorf("invalid interface GUID %q", raw)
			}
		}
	}
	return "{" + strings.ToUpper(s) + "}", nil
}

// ValidateSSID rejects empty, oversized, or control-character Wi-Fi profile names.
func ValidateSSID(ssid string) error {
	if ssid == "" {
		return fmt.Errorf("Wi-Fi SSID must not be empty")
	}
	if len(ssid) > 32 {
		return fmt.Errorf("Wi-Fi SSID exceeds 32 bytes")
	}
	for _, r := range ssid {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("Wi-Fi SSID contains control characters")
		}
	}
	return nil
}

// ValidateServiceName allows only safe Windows service identifier characters.
func ValidateServiceName(name string) error {
	if name == "" {
		return fmt.Errorf("service name must not be empty")
	}
	for _, r := range name {
		ok := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_'
		if !ok {
			return fmt.Errorf("invalid service name %q", name)
		}
	}
	return nil
}

// ParseNetshProfiles extracts Wi-Fi profile names from `netsh wlan show profiles`.
func ParseNetshProfiles(output string) []string {
	var profiles []string
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		idx := strings.Index(line, ":")
		if idx <= 0 {
			continue
		}
		left := strings.ToLower(strings.TrimSpace(line[:idx]))
		if !strings.Contains(left, "profile") || !strings.Contains(left, "user") {
			continue
		}
		name := strings.TrimSpace(line[idx+1:])
		if name != "" {
			profiles = append(profiles, name)
		}
	}
	return profiles
}

// ParseNetshCost reports whether a `netsh wlan show profile name=<SSID>` output
// marks Cost as Fixed or Approaching Data Limit / Over Data Limit.
func ParseNetshCost(output string) (metered bool, found bool) {
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		idx := strings.Index(line, ":")
		if idx <= 0 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(line[:idx]))
		if key != "cost" {
			continue
		}
		val := strings.ToLower(strings.TrimSpace(line[idx+1:]))
		switch {
		case strings.Contains(val, "fixed"), strings.Contains(val, "roaming"):
			return true, true
		case strings.Contains(val, "unrestricted"):
			return false, true
		}
	}
	return false, false
}
