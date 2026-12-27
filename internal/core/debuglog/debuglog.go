package debuglog

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	DefaultFileName = "fibersaver-dev.jsonl"
	MaxFileBytes    = 4 << 20 // 4 MiB active file + 1 rotated .1 backup (8 MiB max).
	maxLineBytes    = 16 * 1024
)

// Entry is a single structured local JSONL diagnostic record.
type Entry struct {
	TS        string         `json:"ts"`
	Level     string         `json:"level"`
	Component string         `json:"component"`
	Event     string         `json:"event"`
	Fields    map[string]any `json:"fields,omitempty"`
}

// Summary aggregates local JSONL log counts for rapid precision triage.
type Summary struct {
	Path        string         `json:"path"`
	Bytes       int64          `json:"bytes"`
	TotalEvents int            `json:"total_events"`
	ByLevel     map[string]int `json:"by_level"`
	ByEvent     map[string]int `json:"by_event"`
	LastTS      string         `json:"last_ts,omitempty"`
	LastError   string         `json:"last_error,omitempty"`
}

// Logger writes opt-in local JSONL records with bounded rotation and secret redaction.
// Zero network I/O is performed and disabled calls return without allocations.
type Logger struct {
	path    string
	maxSize int64
	enabled atomic.Bool

	mu   sync.Mutex
	file *os.File
	size int64
}

// DefaultPath returns the canonical local dev log location inside dataDir.
func DefaultPath(dataDir string) string {
	return filepath.Join(dataDir, "logs", DefaultFileName)
}

// New creates a Logger rooted at path. File creation is deferred until the first
// enabled Log call so unused loggers leave zero files on disk.
func New(path string, enabled bool) *Logger {
	l := &Logger{
		path:    path,
		maxSize: MaxFileBytes,
	}
	l.enabled.Store(enabled && strings.TrimSpace(path) != "")
	return l
}

func (l *Logger) Path() string {
	if l == nil {
		return ""
	}
	return l.path
}

func (l *Logger) Enabled() bool {
	return l != nil && l.enabled.Load()
}

func (l *Logger) SetEnabled(on bool) {
	if l == nil {
		return
	}
	l.enabled.Store(on && strings.TrimSpace(l.path) != "")
}

func (l *Logger) Log(level, component, event string, fields map[string]any) {
	if l == nil || !l.enabled.Load() {
		return
	}
	if level == "" {
		level = "info"
	}
	ent := Entry{
		TS:        time.Now().UTC().Format(time.RFC3339Nano),
		Level:     level,
		Component: component,
		Event:     event,
		Fields:    redactFields(fields),
	}
	raw, err := json.Marshal(ent)
	if err != nil {
		return
	}
	raw = append(raw, '\n')
	if len(raw) > maxLineBytes {
		return
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.ensureOpenLocked(); err != nil {
		return
	}
	if l.size+int64(len(raw)) > l.maxSize {
		if err := l.rotateLocked(); err != nil {
			// Re-open or keep existing file rather than silently dropping logs forever on Windows sharing violation.
			_ = l.ensureOpenLocked()
			if l.file == nil {
				return
			}
		}
	}
	n, err := l.file.Write(raw)
	if err == nil {
		l.size += int64(n)
	}
}

func (l *Logger) Close() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file == nil {
		return nil
	}
	err := l.file.Close()
	l.file = nil
	l.size = 0
	return err
}

func (l *Logger) ensureOpenLocked() error {
	if l.file != nil {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(l.path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return err
	}
	l.file = f
	l.size = info.Size()
	return nil
}

func (l *Logger) rotateLocked() error {
	if l.file != nil {
		_ = l.file.Close()
		l.file = nil
		l.size = 0
	}
	bak := l.path + ".1"
	if err := os.Rename(l.path, bak); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return l.ensureOpenLocked()
}

func redactFields(in map[string]any) map[string]any {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		if isSensitiveKey(k) {
			out[k] = "[REDACTED]"
			continue
		}
		out[k] = redactValue(v)
	}
	return out
}

func redactValue(v any) any {
	switch t := v.(type) {
	case string:
		return scrubSecretValue(t)
	case map[string]any:
		return redactFields(t)
	case map[string]string:
		out := make(map[string]string, len(t))
		for k, s := range t {
			if isSensitiveKey(k) {
				out[k] = "[REDACTED]"
			} else {
				out[k] = scrubSecretValue(s)
			}
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, el := range t {
			out[i] = redactValue(el)
		}
		return out
	case []string:
		out := make([]string, len(t))
		for i, s := range t {
			out[i] = scrubSecretValue(s)
		}
		return out
	case error:
		if t == nil {
			return nil
		}
		return scrubSecretValue(t.Error())
	case fmt.Stringer:
		if t == nil {
			return nil
		}
		return scrubSecretValue(t.String())
	default:
		return v
	}
}

// indexASCIIFold finds needle (lowercase pure ASCII) inside s[from:] without
// changing UTF-8 byte lengths (avoids panics on runes like 'İ' U+0130).
func indexASCIIFold(s, needle string, from int) int {
	n := len(needle)
	if n == 0 || from < 0 || from+n > len(s) {
		return -1
	}
	for i := from; i+n <= len(s); i++ {
		match := true
		for j := 0; j < n; j++ {
			b := s[i+j]
			if b >= 'A' && b <= 'Z' {
				b += 'a' - 'A'
			}
			if b != needle[j] {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}

func isSecretStopChar(b byte) bool {
	return b == ' ' || b == '\t' || b == '\r' || b == '\n' || b == '"' || b == '\'' || b == '&' || b == ';' || b == '#'
}

func isIdentByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

func scrubSecretValue(s string) string {
	// Scrub URL userinfo credentials (scheme://user:pass@host) using LastIndexByte('@').
	for idx := 0; idx < len(s); {
		pos := strings.Index(s[idx:], "://")
		if pos < 0 {
			break
		}
		start := idx + pos + 3
		end := start
		for end < len(s) && s[end] != '/' && s[end] != '?' && s[end] != '#' && !isSecretStopChar(s[end]) {
			end++
		}
		if at := strings.LastIndexByte(s[start:end], '@'); at >= 0 {
			s = s[:start] + "[REDACTED]@" + s[start+at+1:]
			idx = start + len("[REDACTED]@")
			continue
		}
		idx = start
	}
	for _, p := range []string{"bearer", "basic"} {
		searchFrom := 0
		for searchFrom < len(s) {
			i := indexASCIIFold(s, p, searchFrom)
			if i < 0 {
				break
			}
			after := i + len(p)
			if (i > 0 && isIdentByte(s[i-1])) || after >= len(s) || (s[after] != ' ' && s[after] != '\t') {
				searchFrom = after
				continue
			}
			valStart := after
			for valStart < len(s) && (s[valStart] == ' ' || s[valStart] == '\t') {
				valStart++
			}
			end := valStart
			for end < len(s) && !isSecretStopChar(s[end]) {
				end++
			}
			if end == valStart || s[valStart:end] == "[REDACTED]" {
				searchFrom = end
				continue
			}
			s = s[:valStart] + "[REDACTED]" + s[end:]
			searchFrom = valStart + len("[REDACTED]")
		}
	}
	for _, p := range []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "token=", "password=", "api_key=", "secret="} {
		searchFrom := 0
		for searchFrom < len(s) {
			i := indexASCIIFold(s, p, searchFrom)
			if i < 0 {
				break
			}
			valStart := i + len(p)
			end := valStart
			for end < len(s) && !isSecretStopChar(s[end]) {
				end++
			}
			if end == valStart || s[valStart:end] == "[REDACTED]" {
				searchFrom = end
				continue
			}
			s = s[:valStart] + "[REDACTED]" + s[end:]
			searchFrom = valStart + len("[REDACTED]")
		}
	}
	return s
}

func isSensitiveKey(k string) bool {
	norm := strings.NewReplacer("-", "", "_", "", " ", "").Replace(strings.ToLower(strings.TrimSpace(k)))
	if norm == "etwsession" {
		return false
	}
	for _, needle := range []string{
		"token", "secret", "password", "passwd", "authorization",
		"cookie", "apikey", "privatekey", "session", "credential", "jwt",
	} {
		if strings.Contains(norm, needle) {
			return true
		}
	}
	return norm == "key" || norm == "auth"
}

// ReadTail returns up to limit recent entries matching optional component/event filters.
func ReadTail(path string, limit int, componentFilter, eventFilter string) ([]Entry, error) {
	if limit <= 0 {
		limit = 40
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	compLow := strings.ToLower(strings.TrimSpace(componentFilter))
	evLow := strings.ToLower(strings.TrimSpace(eventFilter))
	var ring []Entry
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 8*1024), maxLineBytes+4096)
	for sc.Scan() {
		var e Entry
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			continue
		}
		if compLow != "" && strings.ToLower(e.Component) != compLow {
			continue
		}
		if evLow != "" && strings.ToLower(e.Event) != evLow {
			continue
		}
		ring = append(ring, e)
		if len(ring) > limit {
			ring = ring[1:]
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return ring, nil
}

// Summarize computes event/level counts and last error from the active log file.
func Summarize(path string) (Summary, error) {
	sum := Summary{
		Path:    path,
		ByLevel: make(map[string]int),
		ByEvent: make(map[string]int),
	}
	info, err := os.Stat(path)
	if err != nil {
		return sum, err
	}
	sum.Bytes = info.Size()
	f, err := os.Open(path)
	if err != nil {
		return sum, err
	}
	defer func() { _ = f.Close() }()

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 8*1024), maxLineBytes+4096)
	for sc.Scan() {
		var e Entry
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			continue
		}
		sum.TotalEvents++
		sum.ByLevel[e.Level]++
		sum.ByEvent[e.Event]++
		sum.LastTS = e.TS
		if e.Level == "error" {
			if msg, ok := e.Fields["error"].(string); ok && msg != "" {
				sum.LastError = msg
			} else {
				sum.LastError = e.Event
			}
		}
	}
	if err := sc.Err(); err != nil {
		return sum, err
	}
	return sum, nil
}

// Clear removes the active log file and its rotated .1 backup if present.
func Clear(path string) error {
	var errs []error
	for _, p := range []string{path, path + ".1"} {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// FormatTopEvents returns event names sorted by descending frequency for summary output.
func FormatTopEvents(counts map[string]int, limit int) []string {
	type kv struct {
		k string
		v int
	}
	items := make([]kv, 0, len(counts))
	for k, v := range counts {
		items = append(items, kv{k: k, v: v})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].v != items[j].v {
			return items[i].v > items[j].v
		}
		return items[i].k < items[j].k
	})
	if limit > 0 && len(items) > limit {
		items = items[:limit]
	}
	out := make([]string, 0, len(items))
	for _, it := range items {
		out = append(out, fmt.Sprintf("%s=%d", it.k, it.v))
	}
	return out
}
