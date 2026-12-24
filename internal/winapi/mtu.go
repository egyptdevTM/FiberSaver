package winapi

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	// MinSafeMTU enforces the RFC 8200 / IPv6 floor so a bad setting never breaks connectivity.
	MinSafeMTU = 1280
	MaxSafeMTU = 1500
	// Standard IPv4 (20 B) + ICMP echo (8 B) overhead added to ping -l payload.
	ICMPHeaderBytes = 28
)

// CandidateMTUs lists common fiber/PPPoE/CGNAT path MTUs in descending order.
var CandidateMTUs = []int{1500, 1492, 1480, 1472, 1452, 1428, 1400, 1280}

// SubinterfaceMTU describes one IPv4 interface entry from netsh.
type SubinterfaceMTU struct {
	Name      string
	MTU       int
	Connected bool
}

// MTUBackupEntry records the original MTU before FiberSaver modifies an adapter.
type MTUBackupEntry struct {
	Alias       string `json:"alias"`
	PreviousMTU int    `json:"previous_mtu"`
}

// MTUBackup stores reversible per-adapter MTU values.
type MTUBackup struct {
	Version int              `json:"version"`
	Entries []MTUBackupEntry `json:"entries"`
}

// ValidateMTU rejects values outside [1280, 1500].
func ValidateMTU(mtu int) error {
	if mtu < MinSafeMTU || mtu > MaxSafeMTU {
		return fmt.Errorf("MTU must be between %d and %d, got %d", MinSafeMTU, MaxSafeMTU, mtu)
	}
	return nil
}

// ValidateProbeHost permits strictly literal public/routable IPv4 addresses or clean hostnames
// with no whitespace or shell metacharacters.
func ValidateProbeHost(host string) (string, error) {
	h := strings.TrimSpace(host)
	if h == "" {
		return "1.1.1.1", nil
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		if !addr.Is4() {
			return "", fmt.Errorf("probe host must be IPv4, got %q", host)
		}
		return addr.String(), nil
	}
	if len(h) > 253 || strings.HasPrefix(h, "-") || strings.Contains(h, "..") {
		return "", fmt.Errorf("invalid probe host %q", host)
	}
	for _, r := range h {
		ok := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '-'
		if !ok {
			return "", fmt.Errorf("invalid probe host %q", host)
		}
	}
	return h, nil
}

// ParseNetshSubinterfaces extracts MTU, connection state, and interface alias from
// `netsh interface ipv4 show subinterfaces` output.
func ParseNetshSubinterfaces(out string) []SubinterfaceMTU {
	var res []SubinterfaceMTU
	for _, rawLine := range strings.Split(out, "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(rawLine, "\r"))
		if line == "" || strings.HasPrefix(line, "-") || strings.HasPrefix(strings.ToLower(line), "mtu") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		mtu, err := strconv.Atoi(fields[0])
		if err != nil || mtu <= 0 {
			continue
		}
		// Columns: MTU  MediaSenseState  BytesIn  BytesOut  Interface (alias may contain spaces)
		state := fields[1]
		// Reconstruct alias starting after the 4th whitespace-delimited column in original line.
		alias := extractAliasAfterColumns(line, 4)
		if alias == "" {
			continue
		}
		res = append(res, SubinterfaceMTU{
			Name:      alias,
			MTU:       mtu,
			Connected: state == "1",
		})
	}
	return res
}

func extractAliasAfterColumns(line string, cols int) string {
	inSpace := false
	seen := 0
	for i := 0; i < len(line); i++ {
		sp := line[i] == ' ' || line[i] == '\t'
		if i == 0 && !sp {
			seen = 1
		} else if inSpace && !sp {
			seen++
			if seen > cols {
				return strings.TrimSpace(line[i:])
			}
		}
		inSpace = sp
	}
	return ""
}

// IsPingReplyOK reports whether Windows ping.exe output received an echo reply without DF fragmentation.
func IsPingReplyOK(out string) bool {
	low := strings.ToLower(out)
	if strings.Contains(low, "needs to be fragmented") ||
		strings.Contains(low, "100% loss") ||
		strings.Contains(low, "request timed out") ||
		strings.Contains(low, "general failure") ||
		strings.Contains(low, "transmit failed") {
		return false
	}
	return strings.Contains(low, "ttl=") || strings.Contains(low, "bytes=")
}

// SaveMTUBackup writes MTUBackup atomically.
func SaveMTUBackup(path string, b MTUBackup) error {
	if b.Version == 0 {
		b.Version = 1
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp, err := os.CreateTemp(dir, ".fibersaver-mtu-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpPath) }
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		cleanup()
		return err
	}
	return nil
}

// LoadMTUBackup reads an MTUBackup JSON file.
func LoadMTUBackup(path string) (MTUBackup, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return MTUBackup{}, err
	}
	var b MTUBackup
	if err := json.Unmarshal(raw, &b); err != nil {
		return MTUBackup{}, err
	}
	return b, nil
}
