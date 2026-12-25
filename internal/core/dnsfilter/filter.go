package dnsfilter

import (
	"bufio"
	"io"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

const FirefoxCanaryDomain = "use-application-dns.net"

// StudyModeDomains lists optional reversible distraction domains blocked while Study Mode is on.
var StudyModeDomains = []string{
	"tiktok.com",
	"tiktokcdn.com",
	"instagram.com",
	"facebook.com",
	"fb.com",
	"twitch.tv",
	"x.com",
	"twitter.com",
}

// ForwardAction describes how the fail-open local DNS proxy handles a queried domain.
type ForwardAction uint8

const (
	ActionForward ForwardAction = iota
	ActionBypassLAN
	ActionBlockList
	ActionBlockCanary
)

func (a ForwardAction) String() string {
	switch a {
	case ActionForward:
		return "forward"
	case ActionBypassLAN:
		return "bypass_lan"
	case ActionBlockList:
		return "block_list"
	case ActionBlockCanary:
		return "block_canary_nxdomain"
	default:
		return "unknown"
	}
}

// domainIndex stores sorted, deduplicated domains inside a single contiguous
// string arena indexed by uint32 offsets (zero pointers for GC to scan).
// Cuts 230k-domain list RAM from ~48 MB (tree) / ~19 MB (map) down to ~5 MB.
type domainIndex struct {
	arena   string
	offsets []uint32 // length == count + 1; entry i is arena[offsets[i]:offsets[i+1]]
}

func buildDomainIndex(domains []string) domainIndex {
	if len(domains) == 0 {
		return domainIndex{}
	}
	slices.Sort(domains)
	domains = slices.Compact(domains)

	var total int
	for _, d := range domains {
		total += len(d)
	}
	var b strings.Builder
	b.Grow(total)
	offsets := make([]uint32, len(domains)+1)
	for i, d := range domains {
		offsets[i] = uint32(b.Len())
		b.WriteString(d)
	}
	offsets[len(domains)] = uint32(b.Len())
	return domainIndex{arena: b.String(), offsets: offsets}
}

func (idx domainIndex) count() int {
	if len(idx.offsets) <= 1 {
		return 0
	}
	return len(idx.offsets) - 1
}

func (idx domainIndex) at(i int) string {
	return idx.arena[idx.offsets[i]:idx.offsets[i+1]]
}

func (idx domainIndex) contains(target string) bool {
	n := idx.count()
	if n == 0 {
		return false
	}
	i := sort.Search(n, func(i int) bool {
		return idx.at(i) >= target
	})
	return i < n && idx.at(i) == target
}

// matches walks domain suffixes with zero heap allocations (a.b.c.com -> b.c.com -> c.com).
func (idx domainIndex) matches(dom string) bool {
	if idx.count() == 0 || dom == "" {
		return false
	}
	cur := dom
	for {
		if idx.contains(cur) {
			return true
		}
		dot := strings.IndexByte(cur, '.')
		if dot < 0 {
			return false
		}
		cur = cur[dot+1:]
		if !strings.ContainsRune(cur, '.') {
			return false
		}
	}
}

// Filter matches queried domains against an Adblock-syntax or hosts-file blocklist
// (such as HaGeZi Multi Pro, HaGeZi TIF, or OISD Big) using a compact sorted index.
type Filter struct {
	mu            sync.RWMutex
	blocked       domainIndex
	allowed       domainIndex
	extraBlocked  domainIndex
	blockCanary   bool
	blockedRules  int
	exceptionRule int
}

// SetExtraBlocked atomically replaces reversible runtime-only blocked domains (for Study Mode).
func (f *Filter) SetExtraBlocked(domains []string) {
	var clean []string
	for _, raw := range domains {
		if d := normalizeDomain(raw); d != "" {
			clean = append(clean, d)
		}
	}
	next := buildDomainIndex(clean)
	f.mu.Lock()
	f.extraBlocked = next
	f.mu.Unlock()
}

func New(blockFirefoxCanary bool) *Filter {
	return &Filter{blockCanary: blockFirefoxCanary}
}

// LoadAdblock parses Adblock-style rules (||example.com^, @@||allow.example.com^)
// and hosts-file rules (0.0.0.0 domain) from r and atomically swaps them in.
func (f *Filter) LoadAdblock(r io.Reader) (blockedCount, allowCount int, err error) {
	var rawBlock, rawAllow []string

	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 256*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "!") || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "[") {
			continue
		}
		if strings.HasPrefix(line, "@@||") {
			if dom := extractAdblockDomain(strings.TrimPrefix(line, "@@||")); dom != "" {
				rawAllow = append(rawAllow, dom)
			}
			continue
		}
		if strings.HasPrefix(line, "||") {
			if dom := extractAdblockDomain(strings.TrimPrefix(line, "||")); dom != "" {
				rawBlock = append(rawBlock, dom)
			}
			continue
		}
		if strings.HasPrefix(line, "0.0.0.0 ") || strings.HasPrefix(line, "0.0.0.0\t") ||
			strings.HasPrefix(line, "127.0.0.1 ") || strings.HasPrefix(line, "127.0.0.1\t") ||
			strings.HasPrefix(line, ":: ") || strings.HasPrefix(line, "::\t") ||
			strings.HasPrefix(line, "::1 ") || strings.HasPrefix(line, "::1\t") {
			if i := strings.IndexByte(line, '#'); i >= 0 {
				line = line[:i]
			}
			fields := strings.Fields(line)
			for _, f := range fields[1:] {
				if _, err := netip.ParseAddr(f); err == nil {
					continue
				}
				if dom := normalizeDomain(f); dom != "" && dom != "localhost" {
					rawBlock = append(rawBlock, dom)
				}
			}
			continue
		}
		if !strings.ContainsAny(line, " /\\$*?=:;#@") {
			if _, err := netip.ParseAddr(line); err == nil {
				continue
			}
			if dom := normalizeDomain(line); dom != "" {
				rawBlock = append(rawBlock, dom)
			}
		}
	}
	if err := sc.Err(); err != nil {
		return 0, 0, err
	}

	nextBlock := buildDomainIndex(rawBlock)
	nextAllow := buildDomainIndex(rawAllow)
	blockedCount = nextBlock.count()
	allowCount = nextAllow.count()

	f.mu.Lock()
	f.blocked = nextBlock
	f.allowed = nextAllow
	f.blockedRules = blockedCount
	f.exceptionRule = allowCount
	f.mu.Unlock()
	return blockedCount, allowCount, nil
}

// Stats returns the currently loaded deduplicated rule counts.
func (f *Filter) Stats() (blockedCount, allowCount int) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.blockedRules, f.exceptionRule
}

// Check classifies a DNS query domain while honoring LAN bypass and exceptions.
func (f *Filter) Check(rawDomain string) ForwardAction {
	if strings.Trim(strings.ToLower(strings.TrimSpace(rawDomain)), ".") == "local" {
		return ActionBypassLAN
	}
	dom := normalizeDomain(rawDomain)
	if dom == "" {
		return ActionForward
	}
	if strings.HasSuffix(dom, ".local") ||
		strings.HasSuffix(dom, ".home.arpa") || dom == "home.arpa" {
		return ActionBypassLAN
	}

	f.mu.RLock()
	defer f.mu.RUnlock()

	if f.blockCanary && dom == FirefoxCanaryDomain {
		return ActionBlockCanary
	}
	if f.extraBlocked.matches(dom) {
		return ActionBlockList
	}
	if f.allowed.matches(dom) {
		return ActionForward
	}
	if f.blocked.matches(dom) {
		return ActionBlockList
	}
	return ActionForward
}

func extractAdblockDomain(s string) string {
	// Reject path-scoped rules and non-DNS modifiers (especially $badfilter/$elemhide/$csp/$domain=).
	if strings.ContainsRune(s, '/') || strings.ContainsRune(s, '*') {
		return ""
	}
	if i := strings.IndexByte(s, '$'); i >= 0 {
		modStr := strings.ToLower(strings.TrimSpace(s[i+1:]))
		if modStr == "" {
			return ""
		}
		for _, part := range strings.Split(modStr, ",") {
			switch strings.TrimSpace(part) {
			case "important", "all", "third-party", "3p", "document", "doc":
			default:
				return ""
			}
		}
		s = s[:i]
	}
	if i := strings.IndexByte(s, '^'); i >= 0 {
		if i != len(s)-1 {
			return ""
		}
		s = s[:i]
	}
	return normalizeDomain(s)
}

func normalizeDomain(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.Trim(s, ".")
	if s == "" || !strings.Contains(s, ".") {
		return ""
	}
	return s
}

type cacheEntry struct {
	domain    string
	expiresAt time.Time
}

// DomainCache maps resolved IPs back to hostnames with DNS TTL expiration so
// Tier 2 shaping has a fallback when Encrypted Client Hello (ECH) is used.
type DomainCache struct {
	mu      sync.RWMutex
	entries map[netip.Addr]cacheEntry
}

func NewDomainCache() *DomainCache {
	return &DomainCache{entries: make(map[netip.Addr]cacheEntry)}
}

const maxDomainCacheEntries = 4096

func (c *DomainCache) Put(ip netip.Addr, domain string, ttl time.Duration, now time.Time) {
	if !ip.IsValid() || ttl <= 0 {
		return
	}
	dom := normalizeDomain(domain)
	if dom == "" {
		return
	}
	key := ip.Unmap()
	c.mu.Lock()
	if _, exists := c.entries[key]; !exists && len(c.entries) >= maxDomainCacheEntries {
		for k, e := range c.entries {
			if !now.Before(e.expiresAt) {
				delete(c.entries, k)
			}
		}
		if len(c.entries) >= maxDomainCacheEntries {
			for k := range c.entries {
				delete(c.entries, k)
				break
			}
		}
	}
	c.entries[key] = cacheEntry{domain: dom, expiresAt: now.Add(ttl)}
	c.mu.Unlock()
}

func (c *DomainCache) Lookup(ip netip.Addr, now time.Time) (string, bool) {
	if !ip.IsValid() {
		return "", false
	}
	key := ip.Unmap()
	c.mu.RLock()
	e, ok := c.entries[key]
	c.mu.RUnlock()
	if !ok || !now.Before(e.expiresAt) {
		return "", false
	}
	return e.domain, true
}

func (c *DomainCache) Domains(now time.Time) []string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	seen := make(map[string]struct{}, len(c.entries))
	out := make([]string, 0, len(c.entries))
	for _, e := range c.entries {
		if !now.Before(e.expiresAt) {
			continue
		}
		if _, dup := seen[e.domain]; dup {
			continue
		}
		seen[e.domain] = struct{}{}
		out = append(out, e.domain)
	}
	return out
}

func (c *DomainCache) PruneExpired(now time.Time) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	removed := 0
	for ip, e := range c.entries {
		if !now.Before(e.expiresAt) {
			delete(c.entries, ip)
			removed++
		}
	}
	return removed
}
