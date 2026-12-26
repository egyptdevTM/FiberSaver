package listfetch

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/egyptdevTM/FiberSaver/internal/core/accounting"
)

const (
	MaxListBytes  = 64 * 1024 * 1024
	MaxRedirects  = 5
	DefaultTimeout = 20 * time.Second

	// Preset URLs (user-fetched dynamically, MIT / open upstream lists).
	PresetHaGeZiMultiPro  = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.txt"
	PresetHaGeZiProPlus   = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.plus.txt"
	PresetHaGeZiUltimate  = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/ultimate.txt"
	PresetHaGeZiTIF       = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/tif.txt"
	PresetOISDBig         = "https://big.oisd.nl"
)

// Meta stores HTTP cache validators alongside the downloaded blocklist.
type Meta struct {
	URL          string    `json:"url"`
	ETag         string    `json:"etag,omitempty"`
	LastModified string    `json:"last_modified,omitempty"`
	FetchedAt    time.Time `json:"fetched_at"`
	Bytes        int64     `json:"bytes"`
}

// Result reports whether the blocklist was updated or kept from cache (HTTP 304).
type Result struct {
	NotModified bool
	Bytes       int64
	ETag        string
	Path        string
}

// Fetcher downloads Adblock-syntax DNS blocklists over HTTPS with SSRF guards,
// redirect validation, size limits, and ETag/If-Modified-Since caching.
type Fetcher struct {
	timeout      time.Duration
	allowTestNet bool // Only set by in-package unit tests.
}

func New(timeout time.Duration) *Fetcher {
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	return &Fetcher{timeout: timeout}
}

// PresetURL resolves a named preset ("hagezi-pro", "hagezi-pro-plus", "hagezi-ultimate", "hagezi-tif", or "oisd-big") to its URL.
func PresetURL(name string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "hagezi-pro", "hagezi", "default":
		return PresetHaGeZiMultiPro, nil
	case "hagezi-pro-plus", "pro-plus", "proplus":
		return PresetHaGeZiProPlus, nil
	case "hagezi-ultimate", "ultimate", "strict":
		return PresetHaGeZiUltimate, nil
	case "hagezi-tif", "tif", "malware":
		return PresetHaGeZiTIF, nil
	case "oisd-big", "oisd":
		return PresetOISDBig, nil
	default:
		return "", fmt.Errorf("unknown blocklist preset %q (use hagezi-pro, hagezi-pro-plus, hagezi-ultimate, hagezi-tif, or oisd-big)", name)
	}
}

// Fetch conditionally downloads rawURL to destPath using <destPath>.meta.json validators.
func (f *Fetcher) Fetch(ctx context.Context, rawURL, destPath string) (Result, error) {
	if strings.TrimSpace(destPath) == "" {
		return Result{}, fmt.Errorf("destination path must not be empty")
	}
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return Result{}, fmt.Errorf("invalid URL: %w", err)
	}
	if err := f.validateURL(parsed); err != nil {
		return Result{}, err
	}

	metaPath := destPath + ".meta.json"
	prevMeta, hasPrev := loadMeta(metaPath)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		return Result{}, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("User-Agent", "FiberSaver/0.15.7 (Windows; +https://github.com/egyptdevTM/FiberSaver)")
	sentConditional := false
	if hasPrev && prevMeta.URL == parsed.String() {
		if st, sErr := os.Stat(destPath); sErr == nil && st.Size() > 0 && (prevMeta.Bytes == 0 || st.Size() == prevMeta.Bytes) {
			if prevMeta.ETag != "" {
				req.Header.Set("If-None-Match", prevMeta.ETag)
				sentConditional = true
			}
			if prevMeta.LastModified != "" {
				req.Header.Set("If-Modified-Since", prevMeta.LastModified)
				sentConditional = true
			}
		}
	}

	client, tr := f.httpClient()
	defer tr.CloseIdleConnections()
	resp, err := client.Do(req)
	if err != nil {
		return Result{}, fmt.Errorf("fetch blocklist: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusNotModified {
		actualCond := resp.Request != nil && (resp.Request.Header.Get("If-None-Match") != "" || resp.Request.Header.Get("If-Modified-Since") != "")
		if !sentConditional || !actualCond {
			return Result{}, fmt.Errorf("server returned unexpected 304 without conditional request")
		}
		if st, statErr := os.Stat(destPath); statErr == nil {
			cachedBytes := prevMeta.Bytes
			if cachedBytes == 0 {
				cachedBytes = st.Size()
			}
			return Result{
				NotModified: true,
				Bytes:       cachedBytes,
				ETag:        prevMeta.ETag,
				Path:        destPath,
			}, nil
		}
		return Result{}, fmt.Errorf("server returned 304 but cached file %s is missing", destPath)
	}
	if resp.StatusCode != http.StatusOK {
		return Result{}, fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
	}
	if ct := strings.ToLower(resp.Header.Get("Content-Type")); strings.Contains(ct, "text/html") || strings.Contains(ct, "application/json") {
		return Result{}, fmt.Errorf("unexpected blocklist content-type %q", ct)
	}

	dir := filepath.Dir(destPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return Result{}, fmt.Errorf("create list directory: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".fibersaver-list-*.tmp")
	if err != nil {
		return Result{}, fmt.Errorf("create temp list file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpPath) }

	limited := io.LimitReader(resp.Body, MaxListBytes+1)
	n, err := io.Copy(tmp, limited)
	if err != nil {
		_ = tmp.Close()
		cleanup()
		return Result{}, fmt.Errorf("write list file: %w", err)
	}
	if n == 0 {
		_ = tmp.Close()
		cleanup()
		return Result{}, fmt.Errorf("blocklist response was empty")
	}
	if n > MaxListBytes {
		_ = tmp.Close()
		cleanup()
		return Result{}, fmt.Errorf("blocklist exceeds maximum allowed size (%d bytes)", MaxListBytes)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		cleanup()
		return Result{}, fmt.Errorf("sync list file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return Result{}, fmt.Errorf("close list file: %w", err)
	}
	if err := os.Rename(tmpPath, destPath); err != nil {
		cleanup()
		return Result{}, fmt.Errorf("commit list file: %w", err)
	}

	meta := Meta{
		URL:          parsed.String(),
		ETag:         resp.Header.Get("ETag"),
		LastModified: resp.Header.Get("Last-Modified"),
		FetchedAt:    time.Now().UTC(),
		Bytes:        n,
	}
	if err := saveMeta(metaPath, meta); err != nil {
		_ = os.Remove(metaPath)
		return Result{}, fmt.Errorf("save list metadata: %w", err)
	}
	return Result{
		NotModified: false,
		Bytes:       n,
		ETag:        meta.ETag,
		Path:        destPath,
	}, nil
}

func (f *Fetcher) validateURL(u *url.URL) error {
	return accounting.ValidatePublicHTTPSURL(u, f.allowTestNet)
}

func (f *Fetcher) httpClient() (*http.Client, *http.Transport) {
	dialer := &net.Dialer{Timeout: f.timeout}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if f.allowTestNet {
				return dialer.DialContext(ctx, network, addr)
			}
			return accounting.DialPublicIPv4First(ctx, dialer, network, addr)
		},
		TLSHandshakeTimeout:   f.timeout,
		ResponseHeaderTimeout: f.timeout,
	}
	return &http.Client{
		Transport: transport,
		Timeout:   f.timeout * 4,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > MaxRedirects {
				return fmt.Errorf("too many redirects (max %d)", MaxRedirects)
			}
			if len(via) > 0 && !strings.EqualFold(req.URL.Host, via[0].URL.Host) {
				req.Header.Del("If-None-Match")
				req.Header.Del("If-Modified-Since")
			}
			return f.validateURL(req.URL)
		},
	}, transport
}

func loadMeta(path string) (Meta, bool) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Meta{}, false
	}
	var m Meta
	if err := json.Unmarshal(raw, &m); err != nil {
		return Meta{}, false
	}
	return m, true
}

func saveMeta(path string, m Meta) error {
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".fibersaver-meta-*.tmp")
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
