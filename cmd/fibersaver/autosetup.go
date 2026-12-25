package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"math"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/egyptdevTM/FiberSaver/internal/core/config"
	"github.com/egyptdevTM/FiberSaver/internal/core/listfetch"
	"github.com/egyptdevTM/FiberSaver/internal/core/pacproxy"
	"github.com/egyptdevTM/FiberSaver/internal/core/policy"
	"github.com/egyptdevTM/FiberSaver/internal/ipc"
	"github.com/egyptdevTM/FiberSaver/internal/winapi"
)

func runSetup(args []string) int {
	fs := flag.NewFlagSet("setup", flag.ContinueOnError)
	profile := fs.String("profile", "balanced", "setup profile: basic, balanced, strict, max-saver, we-home, vodafone-hotspot, or study")
	dataDir := fs.String("data-dir", defaultDataDir(), "FiberSaver data directory")
	capGB := fs.Float64("cap-gb", 0, "optional monthly quota cap in GB (preserves existing if 0)")
	renewalDay := fs.Int("renewal-day", 0, "optional billing cycle renewal day 1-31 (preserves existing if 0)")
	dryRun := fs.Bool("dry-run", false, "preview setup actions without modifying the system")
	noList := fs.Bool("no-blocklist", false, "skip downloading DNS threat/ad blocklist")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	prof := strings.ToLower(strings.TrimSpace(*profile))
	switch prof {
	case "basic", "balanced", "strict", "max-saver", "we-home", "vodafone-hotspot", "study":
	default:
		fmt.Fprintf(os.Stderr, "error: invalid -profile %q (use basic, balanced, strict, max-saver, we-home, vodafone-hotspot, or study)\n", *profile)
		return 2
	}
	if !*dryRun && !winapi.IsElevated() {
		fmt.Fprintln(os.Stderr, "error: administrator privileges required for setup (or pass -dry-run)")
		return 1
	}

	cfgPath := filepath.Join(*dataDir, "config.json")
	cfg, err := config.Load(cfgPath)
	if errors.Is(err, os.ErrNotExist) {
		cfg = config.Default(*dataDir)
	} else if err != nil {
		fmt.Fprintf(os.Stderr, "error loading config: %v\n", err)
		return 1
	}

	if *capGB != 0 {
		if math.IsNaN(*capGB) || math.IsInf(*capGB, 0) || *capGB < 0.1 || *capGB > 100000 {
			fmt.Fprintln(os.Stderr, "error: -cap-gb must be between 0.1 and 100000")
			return 2
		}
		cfg.CapGB = *capGB
	}
	if *renewalDay != 0 {
		if *renewalDay < 1 || *renewalDay > 31 {
			fmt.Fprintln(os.Stderr, "error: -renewal-day must be between 1 and 31")
			return 2
		}
		cfg.RenewalDay = *renewalDay
	}

	var policyIDs []string
	var preset string
	switch prof {
	case "basic":
		policyIDs = []string{
			"do_download_mode",
			"store_auto_download",
			"onedrive_metered_pause",
			"chrome_network_prediction",
			"edge_network_prediction",
		}
		preset = "hagezi-tif"
		cfg.Profile = prof
		cfg.PACEnabled = false
		cfg.SocialVideo = false
		cfg.StudyMode = false
		cfg.CutoffEnabled = false
	case "balanced":
		policyIDs = []string{
			"do_download_mode",
			"store_auto_download",
			"onedrive_metered_pause",
			"chrome_network_prediction",
			"edge_network_prediction",
			"brave_network_prediction",
			"chrome_quic_allowed",
			"edge_quic_allowed",
			"brave_quic_allowed",
			"firefox_doh_disabled",
			"do_max_bg_kbps",
			"do_max_fg_kbps",
		}
		preset = "hagezi-pro"
		cfg.Profile = prof
		cfg.PACEnabled = true
		cfg.PACListenAddr = pacproxy.DefaultListenAddr
		cfg.PACCapMbps = 3.5 // 720p ABR preset
		cfg.HourlyCapGB = 3.0
		cfg.AutoQuality = false
		cfg.SocialVideo = false
		cfg.StudyMode = false
		cfg.AutoMeterEthernet = true
		cfg.CutoffEnabled = false
	case "strict":
		policyIDs = []string{
			"do_download_mode",
			"store_auto_download",
			"onedrive_metered_pause",
			"chrome_network_prediction",
			"edge_network_prediction",
			"brave_network_prediction",
			"chrome_background_mode",
			"edge_background_mode",
			"brave_background_mode",
			"edge_startup_boost",
			"chrome_metrics_off",
			"edge_metrics_off",
			"chrome_quic_allowed",
			"edge_quic_allowed",
			"brave_quic_allowed",
			"firefox_doh_disabled",
			"do_max_bg_kbps",
			"do_max_fg_kbps",
			"bits_bandwidth_enable",
			"bits_max_kbps",
			"bits_max_off_kbps",
			"win_search_highlights_off",
			"windows_telemetry",
		}
		preset = "hagezi-pro-plus"
		cfg.Profile = prof
		cfg.IncludeOptionalPolicies = true
		cfg.PACEnabled = true
		cfg.PACListenAddr = pacproxy.DefaultListenAddr
		cfg.PACCapMbps = pacproxy.CapMbps480p
		cfg.HourlyCapGB = 2.0
		cfg.AutoQuality = true
		cfg.SocialVideo = false
		cfg.StudyMode = false
		cfg.AutoMeterEthernet = true
		cfg.CutoffEnabled = false
	case "max-saver":
		policyIDs = []string{
			"do_download_mode",
			"store_auto_download",
			"onedrive_metered_pause",
			"chrome_network_prediction",
			"edge_network_prediction",
			"brave_network_prediction",
			"chrome_background_mode",
			"edge_background_mode",
			"brave_background_mode",
			"edge_startup_boost",
			"chrome_metrics_off",
			"edge_metrics_off",
			"chrome_quic_allowed",
			"edge_quic_allowed",
			"brave_quic_allowed",
			"firefox_doh_disabled",
			"do_max_bg_kbps",
			"do_max_fg_kbps",
			"bits_bandwidth_enable",
			"bits_max_kbps",
			"bits_max_off_kbps",
			"win_search_web_off",
			"win_consumer_features_off",
			"edge_sidebar_off",
			"edge_ntp_content_off",
			"edge_shopping_off",
			"win_cloud_content_off",
			"win_soft_landing_off",
			"win_search_highlights_off",
		}
		preset = "hagezi-pro-plus"
		cfg.Profile = prof
		cfg.IncludeOptionalPolicies = true
		cfg.PACEnabled = true
		cfg.PACListenAddr = pacproxy.DefaultListenAddr
		cfg.PACCapMbps = pacproxy.CapMbps480p // Smooth default; tightens to 360p on hotspot or when budget warns
		cfg.HourlyCapGB = 3.0
		cfg.SocialVideo = true
		cfg.AutoQuality = true
		cfg.StudyMode = false
		cfg.AutoMeterEthernet = true
		cfg.CutoffEnabled = false
	case "we-home":
		policyIDs = []string{
			"do_download_mode",
			"store_auto_download",
			"onedrive_metered_pause",
			"chrome_network_prediction",
			"edge_network_prediction",
			"brave_network_prediction",
			"chrome_background_mode",
			"edge_background_mode",
			"chrome_quic_allowed",
			"edge_quic_allowed",
			"brave_quic_allowed",
			"firefox_doh_disabled",
			"do_max_bg_kbps",
			"do_max_fg_kbps",
		}
		preset = "hagezi-pro"
		cfg.Profile = prof
		cfg.PACEnabled = true
		cfg.PACListenAddr = pacproxy.DefaultListenAddr
		cfg.PACCapMbps = pacproxy.CapMbps480p
		cfg.HourlyCapGB = 3.0
		cfg.AutoQuality = true
		cfg.StudyMode = false
		cfg.AutoMeterEthernet = true
		cfg.CutoffEnabled = false
	case "vodafone-hotspot":
		policyIDs = []string{
			"do_download_mode",
			"store_auto_download",
			"onedrive_metered_pause",
			"chrome_network_prediction",
			"edge_network_prediction",
			"brave_network_prediction",
			"chrome_background_mode",
			"edge_background_mode",
			"chrome_quic_allowed",
			"edge_quic_allowed",
			"brave_quic_allowed",
			"firefox_doh_disabled",
			"do_max_bg_kbps",
			"do_max_fg_kbps",
		}
		preset = "hagezi-pro"
		cfg.Profile = prof
		cfg.PACEnabled = true
		cfg.PACListenAddr = pacproxy.DefaultListenAddr
		cfg.PACCapMbps = pacproxy.CapMbps360p
		cfg.HourlyCapGB = 1.5
		cfg.SocialVideo = true
		cfg.AutoQuality = true
		cfg.StudyMode = false
		cfg.AutoMeterEthernet = true
		cfg.CutoffEnabled = false
	case "study":
		policyIDs = []string{
			"do_download_mode",
			"store_auto_download",
			"onedrive_metered_pause",
			"chrome_network_prediction",
			"edge_network_prediction",
			"brave_network_prediction",
			"chrome_background_mode",
			"edge_background_mode",
			"chrome_quic_allowed",
			"edge_quic_allowed",
			"brave_quic_allowed",
			"firefox_doh_disabled",
			"do_max_bg_kbps",
			"do_max_fg_kbps",
		}
		preset = "hagezi-pro"
		cfg.Profile = prof
		cfg.PACEnabled = true
		cfg.PACListenAddr = pacproxy.DefaultListenAddr
		cfg.PACCapMbps = pacproxy.CapMbps240p
		cfg.HourlyCapGB = 1.5
		cfg.AutoQuality = false
		cfg.StudyMode = true
		cfg.AutoMeterEthernet = true
		cfg.CutoffEnabled = false
	}
	cfg.DNSBlocklistPreset = preset

	// Detect external port 53 conflict before enabling local DNS, without treating
	// FiberSaver's own running DNS proxy as a conflict (fixes live No Internet outage on re-run).
	checkAddr := strings.TrimSpace(cfg.DNSListenAddr)
	if checkAddr == "" {
		checkAddr = "127.0.0.1:53"
	}
	port53Free := isDNSAddrFree(checkAddr)
	selfDNS := !port53Free && isOwnServiceHoldingDNS()
	if shouldKeepDNSEnabled(port53Free, selfDNS) {
		cfg.DNSEnabled = true
		if cfg.DNSListenAddr == "" {
			cfg.DNSListenAddr = "127.0.0.1:53"
		}
		if selfDNS {
			fmt.Println("dns: port 53 is held by FiberSaver itself (keeping local DNS enabled)")
		}
	} else {
		cfg.DNSEnabled = false
		fmt.Println("dns: port 53 already in use by another process (keeping existing resolver untouched; set dns_listen_addr to 127.0.0.1:5353 if chaining)")
		if _, err := os.Stat(filepath.Join(*dataDir, "backups", "dns-backup.json")); err == nil {
			fmt.Println("dns: warning: adapters may still point to 127.0.0.1; run FiberSaver.exe -recover if internet drops")
		}
	}

	fmt.Printf("FiberSaver setup: profile=%s cap=%.1fGB renewal_day=%d pac=%t (%.1f Mbps) dns=%t dry_run=%t\n",
		prof, cfg.CapGB, cfg.RenewalDay, cfg.PACEnabled, cfg.PACCapMbps, cfg.DNSEnabled, *dryRun)

	if *dryRun {
		fmt.Println("policies:", strings.Join(policyIDs, ", "))
		if !*noList {
			fmt.Printf("blocklist: would fetch %s -> %s\n", preset, cfg.BlocklistPath())
		}
		if cfg.PACEnabled {
			fmt.Printf("browsers: would wire Chrome/Edge ProxySettings -> http://%s/proxy.pac\n", cfg.PACListenAddr)
			fmt.Printf("desktop apps: would wire WinINet AutoConfigURL -> http://%s/proxy.pac\n", cfg.PACListenAddr)
		}
		fmt.Println("undo: FiberSaver.exe -recover -revert-policies")
		return 0
	}

	if err := config.Save(cfgPath, cfg); err != nil {
		fmt.Fprintf(os.Stderr, "error saving config: %v\n", err)
		return 1
	}

	reg, meter, counters, err := openPlatform()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	eng, err := policy.NewEngine(reg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	specs, err := policy.SelectSpecs(policyIDs, true)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	_, changes, err := eng.Apply(specs, nil, cfg.BackupPath(), false)
	if err != nil {
		fmt.Fprintf(os.Stderr, "policy error: %v\n", err)
		return 1
	}
	appliedCount := 0
	for _, c := range changes {
		if c.Action == "set" {
			appliedCount++
		}
	}
	fmt.Printf("policies: applied %d change(s) (original backup preserved at %s)\n", appliedCount, cfg.BackupPath())

	// Optionally fetch malware/ad DNS blocklist if enough free disk space exists.
	if !*noList {
		freeBytes, fErr := winapi.FreeDiskBytes(cfg.DataDir)
		if fErr == nil && freeBytes < (512<<20) {
			fmt.Println("blocklist: skipped download (<512 MB free disk space)")
		} else if listURL, uErr := listfetch.PresetURL(preset); uErr == nil {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			res, dErr := listfetch.New(25*time.Second).Fetch(ctx, listURL, cfg.BlocklistPath())
			cancel()
			if dErr != nil {
				fmt.Printf("blocklist: warning fetching %s: %v\n", preset, dErr)
			} else if res.NotModified {
				fmt.Printf("blocklist: %s up to date (%d bytes)\n", preset, res.Bytes)
			} else {
				fmt.Printf("blocklist: fetched %s (%d bytes)\n", preset, res.Bytes)
			}
		}
	}

	// Wire Chrome/Edge ProxySettings for Tier 1.5 Video Pacer (reversible with backup).
	if cfg.PACEnabled {
		if wr, ok := reg.(winapi.StringRegistry); ok {
			bBackup := filepath.Join(cfg.DataDir, "backups", "browser-proxy-backup.json")
			if n, bErr := winapi.EnsureMissingBrowserPAC(wr, "http://"+cfg.PACListenAddr+"/proxy.pac", bBackup); bErr != nil {
				fmt.Printf("browsers: warning wiring ProxySettings: %v\n", bErr)
			} else if n > 0 {
				fmt.Printf("browsers: wired %d browser ProxySettings target(s) (backup: %s)\n", n, bBackup)
			} else {
				fmt.Println("browsers: Chrome/Edge/Brave already wired to loopback /proxy.pac")
			}
			wBackup := filepath.Join(cfg.DataDir, "backups", "wininet-proxy-backup.json")
			if winapi.IsSystemWinINetPACWired(wr) {
				fmt.Println("desktop apps: WinINet AutoConfigURL already wired to loopback /proxy.pac")
			} else if wErr := winapi.ApplySystemWinINetPAC(wr, "http://"+cfg.PACListenAddr+"/proxy.pac", wBackup); wErr != nil {
				fmt.Printf("desktop apps: warning wiring WinINet PAC: %v\n", wErr)
			} else {
				if nErr := winapi.NotifyWinINetChanged(); nErr != nil {
					fmt.Printf("desktop apps: WinINet refresh warning: %v\n", nErr)
				}
				fmt.Printf("desktop apps: wired WinINet AutoConfigURL (backup: %s)\n", wBackup)
			}
			dBackup := filepath.Join(cfg.DataDir, "backups", "browser-doh-backup.json")
			if winapi.IsBrowserDoHOff(wr) {
				fmt.Println("browsers: Chrome/Edge/Brave DoH override already disabled")
			} else if _, dErr := winapi.ApplyBrowserDoHOff(wr, dBackup); dErr != nil {
				fmt.Printf("browsers: warning disabling DoH override: %v\n", dErr)
			} else {
				fmt.Printf("browsers: disabled built-in DoH override (backup: %s)\n", dBackup)
			}
			if ffPath := winapi.DefaultFirefoxPoliciesPath(); ffPath != "" {
				ffBackup := filepath.Join(cfg.DataDir, "backups", "firefox-policies-backup.json")
				if applied, fErr := winapi.ApplyFirefoxPolicies(ffPath, ffBackup); fErr != nil {
					fmt.Printf("browsers: warning applying Firefox policies.json: %v\n", fErr)
				} else if applied {
					fmt.Printf("browsers: applied reversible Firefox policies.json (backup: %s)\n", ffBackup)
				} else {
					fmt.Println("browsers: Firefox policies.json already configured")
				}
			}
		}
	}

	// Best-effort metering on active hardware Ethernet adapter(s) for balanced/strict.
	if prof != "basic" {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		if infos, iErr := counters.ListAdapterInfo(ctx); iErr == nil {
			for _, a := range infos {
				if a.Hardware && a.Up && a.MediaKind == "ethernet" {
					if mErr := meter.SetEthernetMetered(ctx, a.GUID, true); mErr != nil {
						fmt.Printf("metering: warning on %s: %v\n", a.Alias, mErr)
					} else {
						fmt.Printf("metering: marked %s (%s) as metered\n", a.Alias, a.GUID)
					}
				}
			}
		}
		cancel()
	}

	if svcState, sErr := ensureServiceRunning(*dataDir); sErr != nil {
		fmt.Printf("service: warning: %v\n", sErr)
	} else {
		fmt.Printf("service: %s\n", svcState)
		if svcState == "already running" {
			if rErr := restartWindowsService(); rErr != nil {
				fmt.Printf("service: restart warning: %v\n", rErr)
			} else {
				fmt.Println("service: restarted to load updated config")
			}
		}
	}

	fmt.Println("undo anytime: FiberSaver.exe -recover -revert-policies")
	return 0
}

func shouldKeepDNSEnabled(port53Free, selfDNSActive bool) bool {
	return port53Free || selfDNSActive
}

func isOwnServiceHoldingDNS() bool {
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	resp, err := ipc.Call(ctx, ipc.DefaultPipeName, ipc.Request{Cmd: "status"})
	return err == nil && resp.OK && resp.Status != nil && resp.Status.DNSActive
}

func isDNSAddrFree(addr string) bool {
	if !checkSingleDNSAddrFree(addr, false) {
		return false
	}
	if addr == "127.0.0.1:53" || addr == "0.0.0.0:53" {
		// On IPv4-only hosts, ignore IPv6 family-unavailable errors on [::1]:53.
		return checkSingleDNSAddrFree("[::1]:53", true)
	}
	return true
}

func checkSingleDNSAddrFree(addr string, allowNoIPv6 bool) bool {
	network := "udp4"
	tcpNet := "tcp4"
	if strings.Contains(addr, "[") {
		network = "udp6"
		tcpNet = "tcp6"
	}
	pc, err := net.ListenPacket(network, addr)
	if err != nil {
		if allowNoIPv6 && isIPv6UnavailableErr(err) {
			return true
		}
		return false
	}
	_ = pc.Close()
	ln, err := net.Listen(tcpNet, addr)
	if err != nil {
		if allowNoIPv6 && isIPv6UnavailableErr(err) {
			return true
		}
		return false
	}
	_ = ln.Close()
	return true
}

func isIPv6UnavailableErr(err error) bool {
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "address family not supported") ||
		strings.Contains(msg, "requested address is not valid") ||
		strings.Contains(msg, "cannot assign requested address")
}
