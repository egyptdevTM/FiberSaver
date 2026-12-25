package updater

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/egyptdevTM/FiberSaver/internal/core/accounting"
)

const (
	MaxManifestBytes = 256 * 1024
	MaxRedirects     = 5
)

// Manifest matches the static releases/latest/download/latest.json format
// (avoids GitHub API 60 req/hr CGNAT rate limits).
type Manifest struct {
	Version      string `json:"version"`
	AssetName    string `json:"asset_name"`
	DownloadURL  string `json:"download_url"`
	SHA256       string `json:"sha256"`
	ReleaseNotes string `json:"release_notes,omitempty"`
}

// CheckResult describes the outcome of comparing local vs remote version.
type CheckResult struct {
	Current         string
	Latest          string
	UpdateAvailable bool
	Manifest        *Manifest
}

// Checker fetches static latest.json over HTTPS with SSRF protection.
type Checker struct {
	timeout      time.Duration
	allowTestNet bool // Unit tests only.
}

func NewChecker(timeout time.Duration) *Checker {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &Checker{timeout: timeout}
}

func (c *Checker) Check(ctx context.Context, manifestURL, currentVersion string) (CheckResult, error) {
	parsed, err := url.Parse(strings.TrimSpace(manifestURL))
	if err != nil {
		return CheckResult{}, fmt.Errorf("invalid manifest URL: %w", err)
	}
	if err := c.validateURL(parsed); err != nil {
		return CheckResult{}, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		return CheckResult{}, err
	}
	req.Header.Set("User-Agent", "FiberSaver/"+currentVersion)

	client := c.httpClient()
	defer client.CloseIdleConnections()
	resp, err := client.Do(req)
	if err != nil {
		return CheckResult{}, fmt.Errorf("fetch update manifest: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return CheckResult{}, fmt.Errorf("unexpected HTTP status %d fetching manifest", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxManifestBytes+1))
	if err != nil {
		return CheckResult{}, err
	}
	if len(body) > MaxManifestBytes {
		return CheckResult{}, fmt.Errorf("update manifest exceeds %d bytes", MaxManifestBytes)
	}

	var m Manifest
	if err := json.Unmarshal(body, &m); err != nil {
		return CheckResult{}, fmt.Errorf("parse update manifest: %w", err)
	}
	if strings.TrimSpace(m.Version) == "" || strings.TrimSpace(m.SHA256) == "" || strings.TrimSpace(m.DownloadURL) == "" {
		return CheckResult{}, fmt.Errorf("update manifest missing required fields")
	}
	if _, err := parseSHA256Hex(m.SHA256); err != nil {
		return CheckResult{}, fmt.Errorf("update manifest sha256: %w", err)
	}
	dlParsed, err := url.Parse(strings.TrimSpace(m.DownloadURL))
	if err != nil {
		return CheckResult{}, fmt.Errorf("invalid manifest download_url: %w", err)
	}
	if err := c.validateURL(dlParsed); err != nil {
		return CheckResult{}, fmt.Errorf("invalid manifest download_url: %w", err)
	}
	if name := strings.TrimSpace(m.AssetName); name != "" {
		if !isSafeAssetName(name) {
			return CheckResult{}, fmt.Errorf("update manifest asset_name contains unsafe path characters")
		}
	}

	avail, err := IsNewerVersion(currentVersion, m.Version)
	if err != nil {
		return CheckResult{}, err
	}
	return CheckResult{
		Current:         currentVersion,
		Latest:          m.Version,
		UpdateAvailable: avail,
		Manifest:        &m,
	}, nil
}

// VerifySHA256 fails closed unless r's exact SHA-256 matches expectedHex.
func VerifySHA256(r io.Reader, expectedHex string) error {
	want, err := parseSHA256Hex(expectedHex)
	if err != nil {
		return fmt.Errorf("expected SHA-256: %w", err)
	}
	h := sha256.New()
	if _, err := io.Copy(h, r); err != nil {
		return fmt.Errorf("hash download: %w", err)
	}
	got := hex.EncodeToString(h.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
		return fmt.Errorf("SHA-256 mismatch: got %s, want %s", got, want)
	}
	return nil
}

func isSafeAssetName(name string) bool {
	if strings.ContainsAny(name, `/\:<>|"?*`) || name == "." || name == ".." || strings.Contains(name, "..") || strings.HasSuffix(name, ".") {
		return false
	}
	for _, r := range name {
		if r < 32 {
			return false
		}
	}
	base := strings.ToUpper(strings.TrimRight(strings.Split(name, ".")[0], " "))
	switch base {
	case "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$",
		"COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
		"LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9":
		return false
	}
	return true
}

func parseSHA256Hex(raw string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if len(s) != 64 {
		return "", fmt.Errorf("must be 64 hex characters")
	}
	if _, err := hex.DecodeString(s); err != nil {
		return "", fmt.Errorf("must be valid hexadecimal: %w", err)
	}
	return s, nil
}

// IsNewerVersion compares semantic version strings (e.g. "0.5.0-dev" vs "0.5.1").
func IsNewerVersion(current, candidate string) (bool, error) {
	cParts, err := parseCoreSemver(current)
	if err != nil {
		return false, fmt.Errorf("invalid current version %q: %w", current, err)
	}
	nParts, err := parseCoreSemver(candidate)
	if err != nil {
		return false, fmt.Errorf("invalid candidate version %q: %w", candidate, err)
	}
	for i := 0; i < 3; i++ {
		if nParts[i] > cParts[i] {
			return true, nil
		}
		if nParts[i] < cParts[i] {
			return false, nil
		}
	}
	// Release beats pre-release of the same core version (e.g., 0.5.0 > 0.5.0-dev).
	// Ignore hyphens that appear only inside +build metadata.
	curPre := hasPreRelease(current)
	candPre := hasPreRelease(candidate)
	return curPre && !candPre, nil
}

func hasPreRelease(v string) bool {
	s := strings.TrimSpace(v)
	if i := strings.IndexByte(s, '+'); i >= 0 {
		s = s[:i]
	}
	return strings.ContainsRune(s, '-')
}

func parseCoreSemver(v string) ([3]int, error) {
	var out [3]int
	s := strings.TrimPrefix(strings.TrimSpace(v), "v")
	if i := strings.IndexAny(s, "-+"); i >= 0 {
		s = s[:i]
	}
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return out, fmt.Errorf("expected major.minor.patch")
	}
	for i, p := range parts {
		if p == "" {
			return out, fmt.Errorf("invalid numeric component %q", p)
		}
		for j := 0; j < len(p); j++ {
			if p[j] < '0' || p[j] > '9' {
				return out, fmt.Errorf("invalid numeric component %q", p)
			}
		}
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return out, fmt.Errorf("invalid numeric component %q", p)
		}
		out[i] = n
	}
	return out, nil
}

func (c *Checker) validateRawURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, err
	}
	if err := c.validateURL(u); err != nil {
		return nil, err
	}
	return u, nil
}

func (c *Checker) validateURL(u *url.URL) error {
	return accounting.ValidatePublicHTTPSURL(u, c.allowTestNet)
}

func (c *Checker) httpClient() *http.Client {
	dialer := &net.Dialer{Timeout: c.timeout}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if c.allowTestNet {
				return dialer.DialContext(ctx, network, addr)
			}
			return accounting.DialPublicIPv4First(ctx, dialer, network, addr)
		},
		TLSHandshakeTimeout: c.timeout,
	}
	return &http.Client{
		Timeout:   c.timeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > MaxRedirects {
				return fmt.Errorf("too many redirects")
			}
			return c.validateURL(req.URL)
		},
	}
}
