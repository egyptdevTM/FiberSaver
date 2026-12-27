package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/egyptdevTM/FiberSaver/internal/core/accounting"
	"github.com/egyptdevTM/FiberSaver/internal/core/appcover"
	"github.com/egyptdevTM/FiberSaver/internal/core/bucket"
	"github.com/egyptdevTM/FiberSaver/internal/core/config"
	"github.com/egyptdevTM/FiberSaver/internal/core/dnsfilter"
	"github.com/egyptdevTM/FiberSaver/internal/core/dnsproxy"
	"github.com/egyptdevTM/FiberSaver/internal/core/games"
	"github.com/egyptdevTM/FiberSaver/internal/core/ledger"
	"github.com/egyptdevTM/FiberSaver/internal/core/listfetch"
	"github.com/egyptdevTM/FiberSaver/internal/core/pacproxy"
	"github.com/egyptdevTM/FiberSaver/internal/core/policy"
	"github.com/egyptdevTM/FiberSaver/internal/core/selftest"
	"github.com/egyptdevTM/FiberSaver/internal/core/tier2"
	"github.com/egyptdevTM/FiberSaver/internal/core/updater"
	"github.com/egyptdevTM/FiberSaver/internal/dashboard"
	"github.com/egyptdevTM/FiberSaver/internal/ipc"
	"github.com/egyptdevTM/FiberSaver/internal/service"
	"github.com/egyptdevTM/FiberSaver/internal/store/sqlite"
	"github.com/egyptdevTM/FiberSaver/internal/winapi"
)

const (
	version             = service.Version
	metaLastNICCounters = "last_nic_counters"
	serviceMemoryLimit  = 20 << 20
)

func main() {
	// Detect Windows SCM launch before parsing UI/CLI flags.
	if isSvc, err := isRunningAsService(); err == nil && isSvc {
		debug.SetGCPercent(25)
		debug.SetMemoryLimit(serviceMemoryLimit)
		os.Exit(runServiceFlags(os.Args[1:], true))
	}

	// Double-click (no arguments) requires Administrator privileges so all tray
	// controls, ETW, WFP, and service actions work reliably without permission failures.
	// AutoApplyDefaults remains false so Windows policies change only on explicit opt-in.
	if len(os.Args) < 2 {
		if !winapi.IsElevated() {
			if err := winapi.SelfElevate(os.Args[1:]); err != nil {
				attachParentConsole()
				fmt.Fprintf(os.Stderr, "administrator privileges required: %v\n", err)
				os.Exit(1)
			}
			return
		}
		stopTrayLog := initDevTrayLogger()
		defer stopTrayLog()
		if err := runTray(ipc.DefaultPipeName, false, ""); err != nil {
			attachParentConsole()
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
		return
	}

	switch os.Args[1] {
	case "-show", "--show", "-pipe", "--pipe", "-no-auto", "--no-auto":
		fs := flag.NewFlagSet("tray", flag.ContinueOnError)
		show := fs.Bool("show", false, "open status window on startup")
		pipeName := fs.String("pipe", ipc.DefaultPipeName, "Named Pipe IPC path")
		_ = fs.Bool("no-auto", false, "deprecated: tray never modifies system state automatically")
		if err := fs.Parse(os.Args[1:]); err != nil {
			attachParentConsole()
			os.Exit(2)
		}
		if !winapi.IsElevated() {
			if err := winapi.SelfElevate(os.Args[1:]); err != nil {
				attachParentConsole()
				fmt.Fprintf(os.Stderr, "administrator privileges required: %v\n", err)
				os.Exit(1)
			}
			return
		}
		stopTrayLog := initDevTrayLogger()
		defer stopTrayLog()
		if err := runTray(*pipeName, *show, ""); err != nil {
			attachParentConsole()
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
		return

	case "-bootstrap", "--bootstrap":
		attachParentConsole()
		if !winapi.IsElevated() {
			if err := winapi.SelfElevate(os.Args[1:]); err != nil {
				fmt.Fprintf(os.Stderr, "administrator privileges required: %v\n", err)
				os.Exit(1)
			}
			return
		}
		fs := flag.NewFlagSet("bootstrap", flag.ContinueOnError)
		dataDir := fs.String("data-dir", defaultDataDir(), "FiberSaver data directory")
		if err := fs.Parse(os.Args[2:]); err != nil {
			os.Exit(2)
		}
		note, bErr := runDefaultBootstrap(*dataDir)
		if bErr != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", bErr)
			os.Exit(1)
		}
		fmt.Printf("ok: %s\n", note)
		return

	case "-service", "--service":
		debug.SetGCPercent(25)
		debug.SetMemoryLimit(serviceMemoryLimit)
		os.Exit(runServiceFlags(os.Args[2:], true))

	case "-console", "--console":
		attachParentConsole()
		debug.SetGCPercent(25)
		debug.SetMemoryLimit(serviceMemoryLimit)
		os.Exit(runServiceFlags(os.Args[2:], false))

	case "-install", "--install":
		attachParentConsole()
		if !winapi.IsElevated() {
			fmt.Fprintln(os.Stderr, "error: administrator privileges required for -install")
			os.Exit(1)
		}
		fs := flag.NewFlagSet("install", flag.ContinueOnError)
		dataDir := fs.String("data-dir", defaultDataDir(), "FiberSaver data directory")
		if err := fs.Parse(os.Args[2:]); err != nil {
			os.Exit(2)
		}
		if err := installWindowsService(*dataDir); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("ok: installed FiberSaver SCM service (crashes 1-2 restart, crash 3 runs FiberSaver.exe -recover)")
		return

	case "-restart", "--restart":
		attachParentConsole()
		if !winapi.IsElevated() {
			if err := winapi.SelfElevate(os.Args[1:]); err != nil {
				fmt.Fprintf(os.Stderr, "administrator privileges required for -restart: %v\n", err)
				os.Exit(1)
			}
			return
		}
		if err := restartWindowsService(); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("ok: restarted FiberSaver SCM service")
		return

	case "-uninstall", "--uninstall":
		attachParentConsole()
		fs := flag.NewFlagSet("uninstall", flag.ContinueOnError)
		dataDir := fs.String("data-dir", defaultDataDir(), "FiberSaver data directory")
		revert := fs.Bool("revert-policies", false, "run recovery and revert saved policies before uninstall")
		if err := fs.Parse(os.Args[2:]); err != nil {
			os.Exit(2)
		}
		if !winapi.IsElevated() {
			fmt.Fprintln(os.Stderr, "error: administrator privileges required for -uninstall")
			os.Exit(1)
		}
		if *revert {
			stopWindowsService()
			if code := runRecover(*dataDir, false, true); code != 0 {
				fmt.Fprintf(os.Stderr, "warning: policy/DNS recovery returned exit code %d; continuing service removal\n", code)
			}
		}
		if err := uninstallWindowsService(); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("ok: removed FiberSaver SCM service")
		return

	case "-recover", "--recover":
		attachParentConsole()
		fs := flag.NewFlagSet("recover", flag.ContinueOnError)
		dataDir := fs.String("data-dir", defaultDataDir(), "FiberSaver data directory")
		dryRun := fs.Bool("dry-run", false, "preview recovery actions without modifying system state")
		revertPolicies := fs.Bool("revert-policies", false, "also revert policy-backup.json if present")
		if err := fs.Parse(os.Args[2:]); err != nil {
			os.Exit(2)
		}
		if !*dryRun && !winapi.IsElevated() {
			fmt.Fprintln(os.Stderr, "error: administrator privileges required for -recover (use -dry-run to preview)")
			os.Exit(1)
		}
		os.Exit(runRecover(*dataDir, *dryRun, *revertPolicies))
	}

	// Any CLI subcommand attaches back to the caller's PowerShell/cmd console.
	attachParentConsole()

	switch os.Args[1] {
	case "version":
		fmt.Printf("FiberSaver %s%s (single-binary native tray, service, recover, and CLI)\n", version, devVersionSuffix())
	case "setup":
		os.Exit(runSetup(os.Args[2:]))
	case "config":
		os.Exit(runConfig(os.Args[2:]))
	case "adapters":
		os.Exit(runAdapters(os.Args[2:]))
	case "usage":
		os.Exit(runUsage(os.Args[2:]))
	case "policy":
		os.Exit(runPolicy(os.Args[2:]))
	case "meter":
		os.Exit(runMeter(os.Args[2:]))
	case "dns":
		os.Exit(runDNS(os.Args[2:]))
	case "pac":
		os.Exit(runPAC(os.Args[2:]))
	case "dashboard":
		os.Exit(runDashboard(os.Args[2:]))
	case "wfp":
		os.Exit(runWFP(os.Args[2:]))
	case "tier2":
		os.Exit(runTier2(os.Args[2:]))
	case "security":
		os.Exit(runSecurity(os.Args[2:]))
	case "games":
		os.Exit(runGames(os.Args[2:]))
	case "apps":
		os.Exit(runApps(os.Args[2:]))
	case "fix":
		os.Exit(runFix(os.Args[2:]))
	case "diag":
		os.Exit(runDiag(os.Args[2:]))
	case "selftest":
		os.Exit(runSelftest(os.Args[2:]))
	case "update":
		os.Exit(runUpdate(os.Args[2:]))
	case "bucket":
		os.Exit(runBucket(os.Args[2:]))
	case "quota":
		os.Exit(runQuota(os.Args[2:]))
	case "devlog":
		if handled, code := runDevLogCommand(os.Args[2:]); handled {
			os.Exit(code)
		}
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", os.Args[1])
		printUsage()
		os.Exit(2)
	case "help", "-h", "--help":
		printUsage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", os.Args[1])
		printUsage()
		os.Exit(2)
	}
}

func runServiceFlags(args []string, useSCM bool) int {
	fs := flag.NewFlagSet("service", flag.ContinueOnError)
	_ = fs.Bool("service", false, "SCM launch marker")
	dataDir := fs.String("data-dir", defaultDataDir(), "FiberSaver data directory")
	cfgPath := fs.String("config", "", "override config.json path")
	pipeName := fs.String("pipe", ipc.DefaultPipeName, "Named Pipe IPC path")
	interval := fs.Duration("interval", 60*time.Second, "GetIfTable2 snapshot interval")
	debugLogFlag := registerDevServiceFlags(fs)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	resolvedCfg := *cfgPath
	if resolvedCfg == "" {
		resolvedCfg = filepath.Join(*dataDir, "config.json")
	}
	cfg, err := config.Load(resolvedCfg)
	if errors.Is(err, os.ErrNotExist) {
		cfg = config.Default(*dataDir)
	} else if err != nil {
		fmt.Fprintf(os.Stderr, "error loading config %s: %v\n", resolvedCfg, err)
		return 1
	}
	applyDevConfigDefaults(&cfg)
	stopDevLog := initDevLogger(cfg.DataDir, *debugLogFlag)
	defer stopDevLog()

	if useSCM {
		if err := runAsWindowsService(cfg, *pipeName, *interval); err != nil {
			fmt.Fprintf(os.Stderr, "service error: %v\n", err)
			return 1
		}
		return 0
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	fmt.Printf("FiberSaver %s service console mode (pipe=%s, interval=%s, Ctrl+C to stop)\n",
		version, *pipeName, *interval)
	if err := runServiceLoop(ctx, cfg, *pipeName, *interval); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	fmt.Println("FiberSaver service stopped cleanly")
	return 0
}

func printUsage() {
	fmt.Fprintln(os.Stderr, "Usage: FiberSaver.exe [mode | command] [flags]")
	fmt.Fprintln(os.Stderr, "")
	fmt.Fprintln(os.Stderr, "Modes:")
	fmt.Fprintln(os.Stderr, "  (no args)                       Elevate (requireAdministrator) and open tray UI")
	fmt.Fprintln(os.Stderr, "  -show [-pipe path]              Launch tray and open status window")
	fmt.Fprintln(os.Stderr, "  -bootstrap [-data-dir path]     Explicit elevated setup (config + SCM service)")
	fmt.Fprintln(os.Stderr, "  -console [flags]                Run service loop in foreground (ETW + WFP + IPC)")
	fmt.Fprintln(os.Stderr, "  -install [-data-dir path]       Register Windows SCM service + crash-3 recovery")
	fmt.Fprintln(os.Stderr, "  -restart                        Restart Windows SCM service cleanly")
	fmt.Fprintln(os.Stderr, "  -uninstall                      Stop and unregister Windows SCM service")
	fmt.Fprintln(os.Stderr, "  -recover [-dry-run]             Purge FiberSaver NRPT rules & restore saved DNS")
	fmt.Fprintln(os.Stderr, "")
	fmt.Fprintln(os.Stderr, "Commands:")
	fmt.Fprintln(os.Stderr, "  version                         Print version")
	fmt.Fprintln(os.Stderr, "  setup [-profile balanced]       Reusable auto-setup (basic|balanced|strict, -dry-run)")
	fmt.Fprintln(os.Stderr, "  config init|show|set-cap|set-renewal  Create, print, or set cap/renewal day")
	fmt.Fprintln(os.Stderr, "  adapters [-all]                 Discover network adapters via GetIfTable2")
	fmt.Fprintln(os.Stderr, "  usage snapshot|status|prune|reset  Track GetIfTable2 deltas in SQLite WAL")
	fmt.Fprintln(os.Stderr, "  policy list|plan|apply|revert   Manage reversible Tier 1 Windows policies")
	fmt.Fprintln(os.Stderr, "  policy validate|backup-verify   Validate policy values or backup JSON")
	fmt.Fprintln(os.Stderr, "  meter status|ethernet|wifi      Inspect or toggle Windows metering")
	fmt.Fprintln(os.Stderr, "  dns check|list-fetch|serve      Suffix-tree check, ETag fetch, UDP+TCP proxy")
	fmt.Fprintln(os.Stderr, "  pac serve|apply-browsers|revert-browsers  Tier 1.5 video CDN PAC pacer")
	fmt.Fprintln(os.Stderr, "  dashboard [-pipe path]          Serve embedded localhost dashboard (0 MB idle)")
	fmt.Fprintln(os.Stderr, "  wfp check                       Open and close a dynamic WFP BFE session")
	fmt.Fprintln(os.Stderr, "  tier2 status                    Check opt-in WinDivert 2.2.2 safety gate")
	fmt.Fprintln(os.Stderr, "  security check                  Check Defender, HVCI, binary integrity, and threat list")
	fmt.Fprintln(os.Stderr, "  games status                    Detect anti-cheats, active launchers, and safe cap hints")
	fmt.Fprintln(os.Stderr, "  apps status                     Show live protection layers for all desktop apps/processes")
	fmt.Fprintln(os.Stderr, "  fix quic status|probe|apply|revert  Fix ERR_QUIC_PROTOCOL_ERROR (QuicAllowed + PPPoE MTU)")
	fmt.Fprintln(os.Stderr, "  diag [-out file]                Export sanitized zero-PII diagnostic JSON")
	fmt.Fprintln(os.Stderr, "  selftest [-rate-mbps 5]         Run deterministic token-bucket shaping check")
	fmt.Fprintln(os.Stderr, "  update check -url <latest.json> Check static GitHub release manifest")
	fmt.Fprintln(os.Stderr, "  bucket calc -rate-mbps [-mtu]   Calculate 60 ms dynamic queue vs fixed queues")
	fmt.Fprintln(os.Stderr, "  quota eval -used-gb -cap-gb     Evaluate monthly quota threshold")
	if isDevBuild {
		fmt.Fprintln(os.Stderr, "  devlog tail|summary|clear|path  Inspect opt-in local JSONL dev logs")
	}
}

func formatIPCError(err error, resp ipc.Response) string {
	if err != nil {
		return err.Error()
	}
	if resp.Error != "" {
		return resp.Error
	}
	return "service returned failure"
}

func isSamePath(a, b string) bool {
	ca, errA := filepath.Abs(a)
	cb, errB := filepath.Abs(b)
	if errA != nil || errB != nil {
		return strings.EqualFold(filepath.Clean(a), filepath.Clean(b))
	}
	return strings.EqualFold(filepath.Clean(ca), filepath.Clean(cb))
}

func defaultConfigPath() string {
	return filepath.Join(defaultDataDir(), "config.json")
}

func defaultBackupPath() string {
	return filepath.Join(defaultDataDir(), "backups", "policy-backup.json")
}

func loadConfigOrDefault(path string) (config.Config, bool, error) {
	cfg, err := config.Load(path)
	if errors.Is(err, os.ErrNotExist) {
		return config.Default(defaultDataDir()), false, nil
	}
	if err != nil {
		return config.Config{}, false, err
	}
	return cfg, true, nil
}

func runConfig(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: fibersaver config <init|show>")
		return 2
	}
	switch args[0] {
	case "init":
		fs := flag.NewFlagSet("config init", flag.ContinueOnError)
		file := fs.String("file", defaultConfigPath(), "config JSON path")
		dataDir := fs.String("data-dir", defaultDataDir(), "directory for DB and backups")
		capGB := fs.Float64("cap-gb", config.DefaultCapGB, "monthly ISP cap in GB")
		renewalDay := fs.Int("renewal-day", config.DefaultDay, "monthly renewal day (1..31)")
		cutoff := fs.Bool("cutoff", false, "enable 100% hard cutoff for background apps")
		includeOpt := fs.Bool("include-optional", false, "include optional policies by default")
		noAutoApply := fs.Bool("no-auto-apply", false, "disable automatic policy application on launch")
		force := fs.Bool("force", false, "overwrite existing config file")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if !*force {
			if _, err := os.Stat(*file); err == nil {
				fmt.Fprintf(os.Stderr, "config already exists at %s (pass -force to overwrite)\n", *file)
				return 1
			}
		}
		if math.IsNaN(*capGB) || math.IsInf(*capGB, 0) || *capGB < 0.1 || *capGB > 100000 {
			fmt.Fprintln(os.Stderr, "error: -cap-gb must be between 0.1 and 100000")
			return 2
		}
		if *renewalDay < 1 || *renewalDay > 31 {
			fmt.Fprintln(os.Stderr, "error: -renewal-day must be between 1 and 31")
			return 2
		}
		cfg := config.Default(*dataDir)
		cfg.CapGB = *capGB
		cfg.RenewalDay = *renewalDay
		cfg.CutoffEnabled = *cutoff
		cfg.IncludeOptionalPolicies = *includeOpt
		cfg.AutoApplyDefaults = !*noAutoApply
		if err := config.Save(*file, cfg); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		fmt.Printf("ok: saved config to %s\n", *file)
		return 0

	case "show":
		fs := flag.NewFlagSet("config show", flag.ContinueOnError)
		file := fs.String("file", defaultConfigPath(), "config JSON path")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		cfg, loaded, err := loadConfigOrDefault(*file)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		out, err := json.MarshalIndent(cfg, "", "  ")
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		if !loaded {
			fmt.Fprintf(os.Stderr, "note: %s not found; showing defaults\n", *file)
		}
		fmt.Println(string(out))
		return 0

	case "set-cap":
		fs := flag.NewFlagSet("config set-cap", flag.ContinueOnError)
		file := fs.String("file", defaultConfigPath(), "config JSON path")
		capGB := fs.Float64("gb", 0, "custom monthly quota cap in GB (0.1..100000)")
		renewalDay := fs.Int("renewal-day", 0, "optional renewal day (1..31)")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if math.IsNaN(*capGB) || math.IsInf(*capGB, 0) || *capGB < 0.1 || *capGB > 100000 {
			fmt.Fprintln(os.Stderr, "error: -gb must be between 0.1 and 100000")
			return 2
		}
		if *renewalDay != 0 && (*renewalDay < 1 || *renewalDay > 31) {
			fmt.Fprintln(os.Stderr, "error: -renewal-day must be between 1 and 31")
			return 2
		}
		useLive := isSamePath(*file, defaultConfigPath())
		if useLive {
			capCtx, capCancel := context.WithTimeout(context.Background(), 2*time.Second)
			resp, ipcErr := ipc.Call(capCtx, ipc.DefaultPipeName, ipc.Request{Cmd: "set_cap_gb", CapGB: *capGB})
			capCancel()
			if ipcErr == nil && !resp.OK {
				fmt.Fprintf(os.Stderr, "error: %s\n", resp.Error)
				return 1
			}
			if ipcErr == nil && resp.OK && *renewalDay != 0 {
				// Independent deadline so a slow set_cap_gb never starves set_renewal_day.
				renCtx, renCancel := context.WithTimeout(context.Background(), 2*time.Second)
				rResp, rErr := ipc.Call(renCtx, ipc.DefaultPipeName, ipc.Request{Cmd: "set_renewal_day", RenewalDay: *renewalDay})
				renCancel()
				if rErr == nil && rResp.OK {
					fmt.Printf("ok (live): cap set to %.1f GB renewal_day=%d\n", *capGB, *renewalDay)
					return 0
				}
				msg := rResp.Error
				if rErr != nil {
					msg = rErr.Error()
				}
				fmt.Fprintf(os.Stderr, "error updating live renewal_day (cap was updated to %.1f GB): %s\n", *capGB, msg)
				return 1
			}
			if ipcErr == nil && resp.OK {
				fmt.Printf("ok (live): cap set to %.1f GB\n", *capGB)
				return 0
			}
		}
		cfg, _, err := loadConfigOrDefault(*file)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		cfg.CapGB = *capGB
		if *renewalDay >= 1 && *renewalDay <= 31 {
			cfg.RenewalDay = *renewalDay
		}
		if err := config.Save(*file, cfg); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		fmt.Printf("ok: saved cap=%.1f GB renewal_day=%d to %s\n", cfg.CapGB, cfg.RenewalDay, *file)
		return 0

	case "set-renewal":
		fs := flag.NewFlagSet("config set-renewal", flag.ContinueOnError)
		file := fs.String("file", defaultConfigPath(), "config JSON path")
		day := fs.Int("day", 0, "custom monthly renewal day (1..31)")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if *day < 1 || *day > 31 {
			fmt.Fprintln(os.Stderr, "error: -day must be between 1 and 31")
			return 2
		}
		if isSamePath(*file, defaultConfigPath()) {
			ipcCtx, ipcCancel := context.WithTimeout(context.Background(), 2*time.Second)
			resp, ipcErr := ipc.Call(ipcCtx, ipc.DefaultPipeName, ipc.Request{Cmd: "set_renewal_day", RenewalDay: *day})
			ipcCancel()
			if ipcErr == nil && !resp.OK {
				fmt.Fprintf(os.Stderr, "error: %s\n", resp.Error)
				return 1
			}
			if ipcErr == nil && resp.OK {
				cycle := ""
				if resp.Status != nil {
					cycle = fmt.Sprintf(" (cycle %s to %s)", resp.Status.CycleStart, resp.Status.CycleEnd)
				}
				fmt.Printf("ok (live): renewal day set to %d%s\n", *day, cycle)
				return 0
			}
		}
		cfg, _, err := loadConfigOrDefault(*file)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		cfg.RenewalDay = *day
		if err := config.Save(*file, cfg); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		fmt.Printf("ok: saved renewal_day=%d to %s\n", cfg.RenewalDay, *file)
		return 0

	case "set-isp-used":
		fs := flag.NewFlagSet("config set-isp-used", flag.ContinueOnError)
		gb := fs.Float64("gb", -1, "current used GB from My WE / Ana Vodafone (0..100000)")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if math.IsNaN(*gb) || math.IsInf(*gb, 0) || *gb < 0 || *gb > 100000 {
			fmt.Fprintln(os.Stderr, "error: -gb must be between 0 and 100000")
			return 2
		}
		ipcCtx, ipcCancel := context.WithTimeout(context.Background(), 2*time.Second)
		resp, err := ipc.Call(ipcCtx, ipc.DefaultPipeName, ipc.Request{Cmd: "set_isp_used_gb", ISPUsedGB: *gb})
		ipcCancel()
		if err != nil || !resp.OK {
			fmt.Fprintf(os.Stderr, "error: %s\n", formatIPCError(err, resp))
			return 1
		}
		fmt.Printf("ok (live): synced household usage to %.2f GB\n", *gb)
		return 0

	case "set-hourly-cap":
		fs := flag.NewFlagSet("config set-hourly-cap", flag.ContinueOnError)
		gb := fs.Float64("gb", -1, "emergency hourly burn cap in GB (0=off, 0.1..500)")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if math.IsNaN(*gb) || math.IsInf(*gb, 0) || (*gb != 0 && (*gb < 0.1 || *gb > 500)) {
			fmt.Fprintln(os.Stderr, "error: -gb must be 0 (off) or between 0.1 and 500")
			return 2
		}
		v := *gb
		ipcCtx, ipcCancel := context.WithTimeout(context.Background(), 2*time.Second)
		resp, err := ipc.Call(ipcCtx, ipc.DefaultPipeName, ipc.Request{Cmd: "set_hourly_cap_gb", HourlyCapGB: &v})
		ipcCancel()
		if err != nil || !resp.OK {
			fmt.Fprintf(os.Stderr, "error: %s\n", formatIPCError(err, resp))
			return 1
		}
		if v == 0 {
			fmt.Println("ok (live): hourly emergency brake disabled")
		} else {
			fmt.Printf("ok (live): hourly emergency brake set to %.1f GB/hr (auto 240p)\n", v)
		}
		return 0

	case "lan-dns":
		valStr := ""
		if len(args) >= 2 {
			valStr = strings.ToLower(strings.TrimSpace(args[1]))
		}
		if valStr != "on" && valStr != "off" {
			fmt.Fprintln(os.Stderr, "usage: config lan-dns <on|off>")
			return 2
		}
		want := valStr == "on"
		ipcCtx, ipcCancel := context.WithTimeout(context.Background(), 4*time.Second)
		resp, err := ipc.Call(ipcCtx, ipc.DefaultPipeName, ipc.Request{Cmd: "set_lan_dns", Value: &want})
		ipcCancel()
		if err != nil || !resp.OK {
			fmt.Fprintf(os.Stderr, "error: %s\n", formatIPCError(err, resp))
			return 1
		}
		if want {
			ip := ""
			if resp.Status != nil && resp.Status.FamilyGuard != nil {
				ip = resp.Status.FamilyGuard.LANIP
			}
			if ip != "" {
				fmt.Printf("ok (live): Family Router DNS ON (LAN-only). Set router Primary DNS=%s, Secondary DNS=8.8.8.8\n", ip)
			} else {
				fmt.Println("ok (live): Family Router DNS ON (LAN-only). Set router Primary DNS to this PC's LAN IP, Secondary DNS=8.8.8.8")
			}
		} else {
			fmt.Println("ok (live): Family Router DNS OFF (back to 127.0.0.1:53). Restore router DHCP DNS to automatic if you pointed it here.")
		}
		return 0

	case "profile":
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, "usage: config profile <max-saver|we-home|vodafone-hotspot|study|balanced>")
			return 2
		}
		prof := strings.ToLower(strings.TrimSpace(args[1]))
		ipcCtx, ipcCancel := context.WithTimeout(context.Background(), 3*time.Second)
		resp, err := ipc.Call(ipcCtx, ipc.DefaultPipeName, ipc.Request{Cmd: "set_profile", Profile: prof})
		ipcCancel()
		if err != nil || !resp.OK {
			fmt.Fprintf(os.Stderr, "error: %s\n", formatIPCError(err, resp))
			return 1
		}
		fmt.Printf("ok (live): switched profile to %s\n", prof)
		return 0

	default:
		fmt.Fprintf(os.Stderr, "unknown config subcommand %q\n", args[0])
		return 2
	}
}

func runAdapters(args []string) int {
	fs := flag.NewFlagSet("adapters", flag.ContinueOnError)
	showAll := fs.Bool("all", false, "include loopback, tunnel, virtual, and down interfaces")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	_, meter, counters, err := openPlatform()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	infos, err := counters.ListAdapterInfo(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	meteredByID := make(map[string]bool)
	if mList, mErr := meter.ListAdapters(ctx); mErr == nil {
		for _, m := range mList {
			meteredByID[strings.ToUpper(m.ID)] = m.Metered
		}
	}

	w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(w, "ALIAS\tKIND\tUP\tHW\tMETERED\tRX_MB\tTX_MB\tGUID\tDESCRIPTION")
	shown := 0
	for _, a := range infos {
		if !*showAll && !(a.Hardware && a.Up && a.MediaKind != "loopback" && a.MediaKind != "tunnel") {
			continue
		}
		metered := meteredByID[strings.ToUpper(a.GUID)]
		fmt.Fprintf(w, "%s\t%s\t%t\t%t\t%t\t%.1f\t%.1f\t%s\t%s\n",
			a.Alias,
			a.MediaKind,
			a.Up,
			a.Hardware,
			metered,
			float64(a.InOctets)/1_000_000,
			float64(a.OutOctets)/1_000_000,
			a.GUID,
			a.Description,
		)
		shown++
	}
	_ = w.Flush()
	if shown == 0 {
		fmt.Println("no active hardware WAN adapters found (re-run with -all to inspect every interface)")
	}
	return 0
}

func runUsage(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: fibersaver usage <snapshot|status|prune> [flags]")
		return 2
	}
	fs := flag.NewFlagSet("usage "+args[0], flag.ContinueOnError)
	cfgPath := fs.String("config", defaultConfigPath(), "config JSON path")
	dbOverride := fs.String("db", "", "override SQLite DB path")
	yesReset := fs.Bool("yes", false, "confirm wiping historical usage rows on usage reset")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}

	cfg, _, err := loadConfigOrDefault(*cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	dbPath := cfg.DBPath()
	if strings.TrimSpace(*dbOverride) != "" {
		dbPath = *dbOverride
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// Fast path: ask the running service over IPC before touching SQLite directly.
	if args[0] == "snapshot" && strings.TrimSpace(*dbOverride) == "" && isSamePath(*cfgPath, defaultConfigPath()) {
		ipcCtx, ipcCancel := context.WithTimeout(ctx, 2*time.Second)
		resp, ipcErr := ipc.Call(ipcCtx, ipc.DefaultPipeName, ipc.Request{Cmd: "snapshot"})
		ipcCancel()
		if ipcErr == nil && resp.OK && resp.Status != nil {
			fmt.Printf("ok (via service): used=%.3f / %.2f GB (%.1f%%)\n",
				float64(resp.Status.UsedBytes)/1_000_000_000,
				float64(resp.Status.CapBytes)/1_000_000_000,
				resp.Status.PercentUsed)
			return 0
		}
	}

	st, err := sqlite.Open(ctx, dbPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	defer func() { _ = st.Close() }()

	now := time.Now().UTC()
	win, err := ledger.MonthlyCycle(now, cfg.RenewalDay)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	switch args[0] {
	case "snapshot":
		_, _, counters, err := openPlatform()
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		infos, err := counters.ListAdapterInfo(ctx)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		current := service.SelectCounters(infos, cfg.Adapters)
		prev, err := loadNICState(ctx, st)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}

		var deltaRx, deltaTx uint64
		var reset bool
		hasBaseline := len(prev) > 0
		if hasBaseline {
			for _, cur := range current {
				old, ok := prev[cur.InterfaceLUID]
				if !ok {
					continue
				}
				if cur.InOctets < old.InOctets || cur.OutOctets < old.OutOctets {
					reset = true
					continue
				}
				deltaRx += cur.InOctets - old.InOctets
				deltaTx += cur.OutOctets - old.OutOctets
			}
		}

		// Record usage delta before advancing baseline so transient DB errors never drop bytes.
		if hasBaseline && (deltaRx > 0 || deltaTx > 0) {
			err := st.Add5m(ctx, []ledger.Row{{
				BucketUnix: now.Unix(),
				PID:        0,
				Name:       "unattributed",
				RxBytes:    clampInt64(deltaRx),
				TxBytes:    clampInt64(deltaTx),
			}})
			if err != nil {
				fmt.Fprintf(os.Stderr, "error: %v\n", err)
				return 1
			}
		}
		if err := saveNICState(ctx, st, current); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}

		total, err := st.TotalBetween(ctx, win.Start, win.End)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		if !hasBaseline {
			fmt.Printf("baseline saved for %d adapter(s) in %s\n", len(current), dbPath)
		} else {
			fmt.Printf("recorded delta: rx=%.2f MB tx=%.2f MB (reset=%t)\n",
				float64(deltaRx)/1_000_000, float64(deltaTx)/1_000_000, reset)
		}
		printUsageSummary(win, total, cfg)
		return 0

	case "status":
		total, err := st.TotalBetween(ctx, win.Start, win.End)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		printUsageSummary(win, total, cfg)
		top, err := st.TopProcesses(ctx, win.Start, win.End, 10)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		if len(top) > 0 {
			svcOwners := winapi.ServiceOwnersByPID()
			w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
			fmt.Fprintln(w, "PID\tNAME\tRX_MB\tTX_MB")
			for _, p := range top {
				name := winapi.ProcessName(p.PID)
				if name != "" && strings.EqualFold(name, "svchost.exe") {
					if svcName := svcOwners[p.PID]; svcName != "" && !strings.EqualFold(svcName, "svchost.exe") {
						name = "svchost(" + svcName + ")"
					}
				}
				if name == "" {
					name = p.Name
				}
				if name == "" {
					name = "-"
				}
				fmt.Fprintf(w, "%d\t%s\t%.2f\t%.2f\n", p.PID, name, float64(p.RxBytes)/1_000_000, float64(p.TxBytes)/1_000_000)
			}
			_ = w.Flush()
		}
		return 0

	case "reset":
		if !*yesReset {
			fmt.Fprintln(os.Stderr, "refusing to reset historical usage without -yes (run: FiberSaver.exe usage reset -yes)")
			return 2
		}
		if err := st.ResetUsage(ctx); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		fmt.Println("ok: cleared usage history and baselines (restart FiberSaver service to re-seed cleanly)")
		return 0

	case "prune":
		cutoff := ledger.PruneCutoff(now)
		if err := st.PruneOlderThan(ctx, cutoff); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		fmt.Printf("ok: pruned rollup rows older than %s\n", cutoff.Format("2006-01-02"))
		return 0

	default:
		fmt.Fprintf(os.Stderr, "unknown usage subcommand %q\n", args[0])
		return 2
	}
}

func clampInt64(v uint64) int64 {
	if v > math.MaxInt64 {
		return math.MaxInt64
	}
	return int64(v)
}

func loadNICState(ctx context.Context, st *sqlite.Store) (map[uint64]accounting.NICCounter, error) {
	raw, ok, err := st.GetMeta(ctx, metaLastNICCounters)
	if err != nil || !ok || raw == "" {
		return nil, err
	}
	var list []accounting.NICCounter
	if err := json.Unmarshal([]byte(raw), &list); err != nil {
		return nil, fmt.Errorf("parse saved NIC state: %w", err)
	}
	out := make(map[uint64]accounting.NICCounter, len(list))
	for _, c := range list {
		out[c.InterfaceLUID] = c
	}
	return out, nil
}

func saveNICState(ctx context.Context, st *sqlite.Store, counters []accounting.NICCounter) error {
	raw, err := json.Marshal(counters)
	if err != nil {
		return fmt.Errorf("marshal NIC state: %w", err)
	}
	return st.SetMeta(ctx, metaLastNICCounters, string(raw))
}

func printUsageSummary(win ledger.CycleWindow, totalBytes int64, cfg config.Config) {
	fmt.Printf("Cycle: %s to %s UTC\n", win.Start.Format("2006-01-02"), win.End.Format("2006-01-02"))
	st, err := ledger.Evaluate(totalBytes, cfg.CapBytes(), cfg.CutoffEnabled)
	if err != nil {
		fmt.Printf("Used: %.3f GB\n", float64(totalBytes)/1_000_000_000)
		return
	}
	fmt.Printf("Used: %.3f / %.2f GB (%.1f%%)\n", float64(totalBytes)/1_000_000_000, cfg.CapGB, st.PercentUsed)
	fmt.Printf("Threshold: %s (action: %s)\n", st.Threshold, st.Action)
}

func runPolicy(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: fibersaver policy <list|plan|apply|revert|validate|backup-verify>")
		return 2
	}
	switch args[0] {
	case "list":
		w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(w, "ID\tLABEL\tTARGET\tSAVE\tOPT")
		for _, s := range policy.Catalog() {
			target := s.Hive + `\` + s.Key + `\` + s.ValueName
			opt := "no"
			if s.Optional {
				opt = "yes"
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%s\n", s.ID, s.Label, target, s.SaveValue, opt)
		}
		_ = w.Flush()
		return 0

	case "plan":
		return runPolicyPlanOrApply(args[1:], false)

	case "apply":
		return runPolicyPlanOrApply(args[1:], true)

	case "revert":
		fs := flag.NewFlagSet("policy revert", flag.ContinueOnError)
		backupPath := fs.String("backup", defaultBackupPath(), "backup JSON path")
		dryRun := fs.Bool("dry-run", false, "preview changes without modifying the registry")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		reg, _, _, err := openPlatform()
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		eng, err := policy.NewEngine(reg)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		changes, err := eng.Revert(*backupPath, *dryRun)
		printChanges(changes)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		if *dryRun {
			fmt.Println("dry-run: no registry values changed")
		}
		return 0

	case "validate":
		fs := flag.NewFlagSet("policy validate", flag.ContinueOnError)
		id := fs.String("id", "", "policy ID")
		valStr := fs.String("value", "", "DWORD value")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if *id == "" || *valStr == "" {
			fmt.Fprintln(os.Stderr, "both -id and -value are required")
			return 2
		}
		parsed, err := strconv.ParseUint(*valStr, 10, 32)
		if err != nil {
			fmt.Fprintf(os.Stderr, "invalid DWORD value %q: %v\n", *valStr, err)
			return 2
		}
		if err := policy.ValidateValue(*id, uint32(parsed)); err != nil {
			fmt.Fprintf(os.Stderr, "invalid: %v\n", err)
			return 1
		}
		fmt.Printf("ok: %s=%d\n", *id, parsed)
		return 0

	case "backup-verify":
		fs := flag.NewFlagSet("policy backup-verify", flag.ContinueOnError)
		file := fs.String("file", "", "backup JSON path")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if *file == "" {
			fmt.Fprintln(os.Stderr, "-file is required")
			return 2
		}
		b, err := policy.LoadBackup(*file)
		if err != nil {
			fmt.Fprintf(os.Stderr, "invalid backup: %v\n", err)
			return 1
		}
		fmt.Printf("ok: schema v%d, %d entries, created %s\n", b.Version, len(b.Entries), b.CreatedAt.UTC().Format("2006-01-02T15:04:05Z"))
		return 0

	default:
		fmt.Fprintf(os.Stderr, "unknown policy subcommand %q\n", args[0])
		return 2
	}
}

func runPolicyPlanOrApply(args []string, apply bool) int {
	name := "policy plan"
	if apply {
		name = "policy apply"
	}
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	idsRaw := fs.String("ids", "", "comma-separated policy IDs (default: all non-optional)")
	includeOpt := fs.Bool("include-optional", false, "include optional policies such as windows_telemetry")
	doMode := fs.Int("do-mode", -1, "override DODownloadMode (0=HTTP only, 1=LAN peering)")
	backupPath := fs.String("backup", defaultBackupPath(), "backup JSON path written before apply")
	dryRun := fs.Bool("dry-run", false, "preview changes without writing backup or registry")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	var ids []string
	if strings.TrimSpace(*idsRaw) != "" {
		ids = strings.Split(*idsRaw, ",")
	}
	specs, err := policy.SelectSpecs(ids, *includeOpt)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}
	var overrides map[string]uint32
	if *doMode >= 0 {
		foundDO := false
		for _, s := range specs {
			if s.ID == "do_download_mode" {
				foundDO = true
				break
			}
		}
		if !foundDO {
			fmt.Fprintln(os.Stderr, "error: -do-mode requires do_download_mode to be selected")
			return 2
		}
		overrides = map[string]uint32{"do_download_mode": uint32(*doMode)}
	}

	reg, _, _, err := openPlatform()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	eng, err := policy.NewEngine(reg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}

	if !apply {
		changes, err := eng.Plan(specs, overrides)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		printChanges(changes)
		return 0
	}

	_, changes, err := eng.Apply(specs, overrides, *backupPath, *dryRun)
	printChanges(changes)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	if *dryRun {
		fmt.Println("dry-run: no backup written and no registry values changed")
		return 0
	}
	changed := 0
	for _, c := range changes {
		if c.Action == "set" {
			changed++
		}
	}
	if changed == 0 {
		fmt.Println("already compliant: no changes needed")
		return 0
	}
	fmt.Printf("applied %d change(s); backup saved at %s\n", changed, *backupPath)
	return 0
}

func printChanges(changes []policy.Change) {
	if len(changes) == 0 {
		return
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(w, "ACTION\tPOLICY\tBEFORE\tAFTER\tTARGET")
	for _, c := range changes {
		before := "<unset>"
		if c.Existed {
			before = strconv.FormatUint(uint64(c.Before), 10)
		}
		after := strconv.FormatUint(uint64(c.After), 10)
		if c.Action == "delete" {
			after = "<delete>"
		}
		target := c.Hive + `\` + c.Key + `\` + c.ValueName
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", c.Action, c.PolicyID, before, after, target)
	}
	_ = w.Flush()
}

func runMeter(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: fibersaver meter <status|ethernet|wifi>")
		return 2
	}
	_, meter, counters, err := openPlatform()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	switch args[0] {
	case "status":
		adapters, err := meter.ListAdapters(ctx)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		if len(adapters) == 0 {
			fmt.Println("no DusmSvc Ethernet or Wi-Fi profiles found")
			return 0
		}
		byGUID := make(map[string]winapi.AdapterInfo)
		if infos, cErr := counters.ListAdapterInfo(ctx); cErr == nil {
			for _, inf := range infos {
				byGUID[strings.ToUpper(inf.GUID)] = inf
			}
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(w, "KIND\tMETERED\tID\tNAME")
		for _, a := range adapters {
			name := a.Name
			if inf, ok := byGUID[strings.ToUpper(a.ID)]; ok {
				name = fmt.Sprintf("%s (%s)", inf.Alias, inf.Description)
			}
			fmt.Fprintf(w, "%s\t%t\t%s\t%s\n", a.Kind, a.Metered, a.ID, name)
		}
		_ = w.Flush()
		return 0

	case "ethernet":
		fs := flag.NewFlagSet("meter ethernet", flag.ContinueOnError)
		guid := fs.String("guid", "", "network interface GUID")
		metered := fs.Bool("metered", true, "true to set UserCost=2, false for UserCost=0")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if *guid == "" {
			fmt.Fprintln(os.Stderr, "-guid is required")
			return 2
		}
		if err := meter.SetEthernetMetered(ctx, *guid, *metered); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		fmt.Printf("ok: ethernet %s metered=%t (DusmSvc restarted)\n", *guid, *metered)
		return 0

	case "wifi":
		fs := flag.NewFlagSet("meter wifi", flag.ContinueOnError)
		ssid := fs.String("ssid", "", "Wi-Fi profile SSID")
		metered := fs.Bool("metered", true, "true for cost=fixed, false for cost=unrestricted")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if *ssid == "" {
			fmt.Fprintln(os.Stderr, "-ssid is required")
			return 2
		}
		if err := meter.SetWiFiMetered(ctx, *ssid, *metered); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		fmt.Printf("ok: wifi %q metered=%t\n", *ssid, *metered)
		return 0

	default:
		fmt.Fprintf(os.Stderr, "unknown meter subcommand %q\n", args[0])
		return 2
	}
}

func runDNS(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: fibersaver dns <check|list-fetch|serve> [flags]")
		return 2
	}
	switch args[0] {
	case "list-fetch":
		fs := flag.NewFlagSet("dns list-fetch", flag.ContinueOnError)
		preset := fs.String("preset", "hagezi-pro", "preset name: hagezi-pro or oisd-big")
		rawURL := fs.String("url", "", "custom HTTPS blocklist URL (overrides -preset)")
		outPath := fs.String("out", filepath.Join(defaultDataDir(), "lists", "blocklist.txt"), "destination file path")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		targetURL := strings.TrimSpace(*rawURL)
		if targetURL == "" {
			u, err := listfetch.PresetURL(*preset)
			if err != nil {
				fmt.Fprintf(os.Stderr, "error: %v\n", err)
				return 2
			}
			targetURL = u
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		res, err := listfetch.New(20 * time.Second).Fetch(ctx, targetURL, *outPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		if res.NotModified {
			fmt.Printf("ok: unchanged (HTTP 304) %s (%d bytes)\n", res.Path, res.Bytes)
		} else {
			fmt.Printf("ok: updated %s (%d bytes, etag=%s)\n", res.Path, res.Bytes, res.ETag)
		}
		return 0

	case "check":
		fs := flag.NewFlagSet("dns check", flag.ContinueOnError)
		domain := fs.String("domain", "", "domain name to evaluate")
		listPath := fs.String("list", "", "optional Adblock-format blocklist file")
		noCanary := fs.Bool("no-canary", false, "disable Firefox DoH canary NXDOMAIN rule")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if strings.TrimSpace(*domain) == "" {
			fmt.Fprintln(os.Stderr, "-domain is required")
			return 2
		}
		f := dnsfilter.New(!*noCanary)
		if strings.TrimSpace(*listPath) != "" {
			fh, err := os.Open(*listPath)
			if err != nil {
				fmt.Fprintf(os.Stderr, "error: %v\n", err)
				return 1
			}
			defer func() { _ = fh.Close() }()
			blocked, allowed, err := f.LoadAdblock(fh)
			if err != nil {
				fmt.Fprintf(os.Stderr, "error: %v\n", err)
				return 1
			}
			fmt.Printf("loaded: %d block rules, %d allow rules\n", blocked, allowed)
		}
		fmt.Printf("%s -> %s\n", *domain, f.Check(*domain))
		return 0

	case "serve":
		fs := flag.NewFlagSet("dns serve", flag.ContinueOnError)
		listen := fs.String("listen", "127.0.0.1:53", "UDP listen address")
		upstreamsRaw := fs.String("upstream", "https://8.8.8.8/dns-query,https://8.8.4.4/dns-query,https://1.1.1.1/dns-query", "comma-separated upstream DNS host:port or DoH URL list")
		lanRaw := fs.String("lan-upstream", "", "comma-separated LAN/DHCP DNS host:port list for .local/.home.arpa")
		listPath := fs.String("list", "", "optional Adblock-format blocklist file")
		noCanary := fs.Bool("no-canary", false, "disable Firefox DoH canary NXDOMAIN rule")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		flt := dnsfilter.New(!*noCanary)
		if strings.TrimSpace(*listPath) != "" {
			fh, err := os.Open(*listPath)
			if err != nil {
				fmt.Fprintf(os.Stderr, "error: %v\n", err)
				return 1
			}
			blocked, allowed, err := flt.LoadAdblock(fh)
			_ = fh.Close()
			if err != nil {
				fmt.Fprintf(os.Stderr, "error: %v\n", err)
				return 1
			}
			fmt.Printf("loaded: %d block rules, %d allow rules\n", blocked, allowed)
		}
		var upstreams, lanUpstreams []string
		for _, u := range strings.Split(*upstreamsRaw, ",") {
			if u = strings.TrimSpace(u); u != "" {
				upstreams = append(upstreams, u)
			}
		}
		for _, u := range strings.Split(*lanRaw, ",") {
			if u = strings.TrimSpace(u); u != "" {
				lanUpstreams = append(lanUpstreams, u)
			}
		}
		p, err := dnsproxy.New(dnsproxy.Config{
			ListenAddr:   *listen,
			Upstreams:    upstreams,
			LANUpstreams: lanUpstreams,
			Timeout:      2 * time.Second,
		}, flt, dnsfilter.NewDomainCache())
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 2
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		udpReady := make(chan string, 1)
		tcpReady := make(chan string, 1)
		errCh := make(chan error, 2)
		go func() { errCh <- p.Serve(ctx, udpReady) }()
		go func() { errCh <- p.ServeTCP(ctx, tcpReady) }()

		var udpAddr, tcpAddr string
		for udpAddr == "" || tcpAddr == "" {
			select {
			case udpAddr = <-udpReady:
			case tcpAddr = <-tcpReady:
			case err := <-errCh:
				stop()
				fmt.Fprintf(os.Stderr, "error: %v\n", err)
				return 1
			}
		}
		fmt.Printf("dns proxy listening on udp://%s and tcp://%s (Ctrl+C to stop)\n", udpAddr, tcpAddr)
		var serveErr error
		for i := 0; i < 2; i++ {
			if err := <-errCh; err != nil && serveErr == nil {
				serveErr = err
				stop()
			}
		}
		if serveErr != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", serveErr)
			return 1
		}
		st := p.Stats()
		fmt.Printf("stopped: queries=%d forwarded=%d blocked=%d canary=%d lan=%d errors=%d\n",
			st.Queries, st.Forwarded, st.Blocked, st.Canary, st.LANBypass, st.Errors)
		return 0

	default:
		fmt.Fprintf(os.Stderr, "unknown dns subcommand %q\n", args[0])
		return 2
	}
}

func runPAC(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: FiberSaver.exe pac <serve|apply-browsers|revert-browsers> [flags]")
		return 2
	}
	switch args[0] {
	case "apply-browsers":
		fs := flag.NewFlagSet("pac apply-browsers", flag.ContinueOnError)
		pacURL := fs.String("url", "http://"+pacproxy.DefaultListenAddr+"/proxy.pac", "loopback PAC URL")
		dataDir := fs.String("data-dir", defaultDataDir(), "FiberSaver data directory")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if !winapi.IsElevated() {
			fmt.Fprintln(os.Stderr, "error: administrator privileges required to write browser ProxySettings policies")
			return 1
		}
		reg := winapi.NewWindowsRegistry()
		backupPath := filepath.Join(*dataDir, "backups", "browser-proxy-backup.json")
		if n, err := winapi.EnsureMissingBrowserPAC(reg, *pacURL, backupPath); err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		} else if n == 0 {
			fmt.Println("ok: Chrome/Edge/Brave ProxySettings already wired to loopback /proxy.pac")
		} else {
			fmt.Printf("ok: applied fail-open ProxySettings (%s) for %d browser(s); backup saved at %s\n", *pacURL, n, backupPath)
		}
		if ffPath := winapi.DefaultFirefoxPoliciesPath(); ffPath != "" {
			fBackup := filepath.Join(*dataDir, "backups", "firefox-policies-backup.json")
			if applied, fErr := winapi.ApplyFirefoxPolicies(ffPath, fBackup); fErr != nil {
				fmt.Fprintf(os.Stderr, "warning: Firefox policy: %v\n", fErr)
			} else if applied {
				fmt.Printf("ok: applied reversible Firefox policies.json (backup at %s)\n", fBackup)
			} else {
				fmt.Println("ok: Firefox policies.json already configured")
			}
		}
		wBackup := filepath.Join(*dataDir, "backups", "wininet-proxy-backup.json")
		if winapi.IsSystemWinINetPACWired(reg) {
			fmt.Println("ok: system-wide WinINet AutoConfigURL already wired to loopback /proxy.pac")
			if nErr := winapi.NotifyWinINetChanged(); nErr != nil {
				fmt.Fprintf(os.Stderr, "warning: WinINet refresh: %v\n", nErr)
			}
		} else if err := winapi.ApplySystemWinINetPAC(reg, *pacURL, wBackup); err != nil {
			fmt.Fprintf(os.Stderr, "warning: WinINet AutoConfigURL: %v\n", err)
		} else {
			if nErr := winapi.NotifyWinINetChanged(); nErr != nil {
				fmt.Fprintf(os.Stderr, "warning: WinINet refresh: %v\n", nErr)
			}
			fmt.Printf("ok: applied system-wide WinINet AutoConfigURL (backup at %s)\n", wBackup)
		}
		dBackup := filepath.Join(*dataDir, "backups", "browser-doh-backup.json")
		if winapi.IsBrowserDoHOff(reg) {
			fmt.Println("ok: Chrome/Edge/Brave built-in DoH override already disabled")
		} else if _, err := winapi.ApplyBrowserDoHOff(reg, dBackup); err != nil {
			fmt.Fprintf(os.Stderr, "warning: browser DoH override: %v\n", err)
		} else {
			fmt.Printf("ok: disabled Chrome/Edge/Brave built-in DoH override (backup at %s)\n", dBackup)
		}
		return 0

	case "revert-browsers":
		fs := flag.NewFlagSet("pac revert-browsers", flag.ContinueOnError)
		dataDir := fs.String("data-dir", defaultDataDir(), "FiberSaver data directory")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if !winapi.IsElevated() {
			fmt.Fprintln(os.Stderr, "error: administrator privileges required to revert browser ProxySettings policies")
			return 1
		}
		reg := winapi.NewWindowsRegistry()
		backupPath := filepath.Join(*dataDir, "backups", "browser-proxy-backup.json")
		var failed bool
		if _, sErr := os.Stat(backupPath); sErr == nil {
			n, err := winapi.RevertBrowserPAC(reg, backupPath)
			if err != nil {
				fmt.Fprintf(os.Stderr, "error: %v\n", err)
				failed = true
			} else {
				fmt.Printf("ok: reverted %d browser ProxySettings entries\n", n)
			}
		} else if errors.Is(sErr, os.ErrNotExist) {
			fmt.Println("browser proxy: no backup present (skipping)")
		} else {
			fmt.Fprintf(os.Stderr, "error: %v\n", sErr)
			failed = true
		}
		wBackup := filepath.Join(*dataDir, "backups", "wininet-proxy-backup.json")
		if _, sErr := os.Stat(wBackup); sErr == nil {
			if wn, wErr := winapi.RevertSystemWinINetPAC(reg, wBackup); wErr != nil {
				fmt.Fprintf(os.Stderr, "warning: revert WinINet AutoConfigURL: %v\n", wErr)
				failed = true
			} else {
				if nErr := winapi.NotifyWinINetChanged(); nErr != nil {
					fmt.Fprintf(os.Stderr, "warning: WinINet refresh: %v\n", nErr)
				}
				fmt.Printf("ok: reverted %d WinINet AutoConfigURL entry\n", wn)
			}
		}
		dBackup := filepath.Join(*dataDir, "backups", "browser-doh-backup.json")
		if _, sErr := os.Stat(dBackup); sErr == nil {
			if dn, dErr := winapi.RevertBrowserDoHOff(reg, dBackup); dErr != nil {
				fmt.Fprintf(os.Stderr, "warning: revert browser DoH: %v\n", dErr)
				failed = true
			} else {
				fmt.Printf("ok: reverted %d browser DoH entries\n", dn)
			}
		}
		ffBackup := filepath.Join(*dataDir, "backups", "firefox-policies-backup.json")
		if _, sErr := os.Stat(ffBackup); sErr == nil {
			if reverted, fErr := winapi.RevertFirefoxPolicies(ffBackup); fErr != nil {
				fmt.Fprintf(os.Stderr, "warning: revert Firefox policy: %v\n", fErr)
				failed = true
			} else if reverted {
				fmt.Println("ok: reverted Firefox distribution/policies.json")
			}
		}
		if failed {
			return 1
		}
		return 0

	case "serve":
	default:
		fmt.Fprintln(os.Stderr, "usage: FiberSaver.exe pac <serve|apply-browsers|revert-browsers> [flags]")
		return 2
	}
	fs := flag.NewFlagSet("pac serve", flag.ContinueOnError)
	listen := fs.String("listen", pacproxy.DefaultListenAddr, "loopback HTTP/1.1 listen address")
	capMbps := fs.Float64("cap-mbps", pacproxy.DefaultCapMbps, "video CDN pacing cap in Mbps (0.5=240p, 1.0=360p, 2.0=480p, 3.5=720p, 5.5=1080p, 12.0=1440p/2K, 25.0=2160p/4K)")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if math.IsNaN(*capMbps) || math.IsInf(*capMbps, 0) || *capMbps <= 0 || *capMbps > 1000 {
		fmt.Fprintln(os.Stderr, "error: -cap-mbps must be between 0 and 1000")
		return 2
	}
	srv, err := pacproxy.New(pacproxy.Config{
		ListenAddr: *listen,
		CapMbps:    *capMbps,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ready := make(chan string, 1)
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Serve(ctx, ready) }()
	select {
	case addr := <-ready:
		fmt.Printf("Tier 1.5 video pacer listening on http://%s/proxy.pac (cap=%.1f Mbps, Ctrl+C to stop)\n", addr, *capMbps)
	case err := <-errCh:
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	if err := <-errCh; err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	st := srv.Stats()
	fmt.Printf("stopped: paced=%.2f MB saved_est=%.2f MB rejected=%d\n",
		float64(st.PacedBytes)/1_000_000, float64(st.SavedEstBytes)/1_000_000, st.RejectedRequests)
	return 0
}

func runDashboard(args []string) int {
	fs := flag.NewFlagSet("dashboard", flag.ContinueOnError)
	pipeName := fs.String("pipe", ipc.DefaultPipeName, "Named Pipe IPC path")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	srv, err := dashboard.New(func(ctx context.Context) (ipc.Response, ipc.Response, error) {
		st, sErr := ipc.Call(ctx, *pipeName, ipc.Request{Cmd: "status"})
		if sErr != nil {
			return ipc.Response{}, ipc.Response{}, sErr
		}
		top, _ := ipc.Call(ctx, *pipeName, ipc.Request{Cmd: "top_processes"})
		return st, top, nil
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	srv.SetCapSetter(func(ctx context.Context, capGB float64) (ipc.Response, error) {
		return ipc.Call(ctx, *pipeName, ipc.Request{Cmd: "set_cap_gb", CapGB: capGB})
	})
	srv.SetRenewalSetter(func(ctx context.Context, day int) (ipc.Response, error) {
		return ipc.Call(ctx, *pipeName, ipc.Request{Cmd: "set_renewal_day", RenewalDay: day})
	})
	srv.SetISPUsedSetter(func(ctx context.Context, gb float64) (ipc.Response, error) {
		return ipc.Call(ctx, *pipeName, ipc.Request{Cmd: "set_isp_used_gb", ISPUsedGB: gb})
	})
	srv.SetProfileSetter(func(ctx context.Context, prof string) (ipc.Response, error) {
		return ipc.Call(ctx, *pipeName, ipc.Request{Cmd: "set_profile", Profile: prof})
	})
	srv.SetToggleSetter(func(ctx context.Context, cmd string, on bool) (ipc.Response, error) {
		v := on
		return ipc.Call(ctx, *pipeName, ipc.Request{Cmd: cmd, Value: &v})
	})
	srv.SetApproveHostSetter(func(ctx context.Context, host string) (ipc.Response, error) {
		return ipc.Call(ctx, *pipeName, ipc.Request{Cmd: "approve_video_host", Host: host})
	})
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	launchURL, err := srv.Start(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	fmt.Printf("FiberSaver dashboard ready (Ctrl+C to stop):\n%s\n", launchURL)
	<-ctx.Done()
	return 0
}

func runApps(args []string) int {
	if len(args) == 0 || args[0] != "status" {
		fmt.Fprintln(os.Stderr, "usage: FiberSaver.exe apps status")
		return 2
	}
	reg := winapi.NewWindowsRegistry()
	fmt.Printf("Chrome/Edge PAC policy: %t\n", winapi.IsBrowserPACWired(reg))
	fmt.Printf("WinINet system PAC:     %t\n", winapi.IsSystemWinINetPACWired(reg))

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	stResp, sErr := ipc.Call(ctx, ipc.DefaultPipeName, ipc.Request{Cmd: "status"})
	topResp, tErr := ipc.Call(ctx, ipc.DefaultPipeName, ipc.Request{Cmd: "top_processes"})
	cancel()
	if sErr == nil && stResp.OK && stResp.Status != nil {
		s := stResp.Status
		fmt.Printf("System DNS filter:      %t (%d queries, %d blocked)\n", s.DNSActive, s.DNSQueries, s.DNSBlocked)
		fmt.Printf("Metered adapters:       %d active / %d metered\n", s.AdaptersActive, s.AdaptersMetered)
	}
	if tErr != nil || !topResp.OK {
		fmt.Println("Live processes: service unavailable (start FiberSaver service for live breakdown)")
		return 0
	}
	if len(topResp.TopProcesses) == 0 {
		fmt.Println("Live processes: waiting for traffic")
		return 0
	}
	fmt.Println("")
	w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(w, "APP\tCATEGORY\tMB\tPROTECTION LAYERS")
	for _, p := range topResp.TopProcesses {
		cov := appcover.Classify(p.Name)
		mb := float64(p.RxBytes+p.TxBytes) / 1_000_000
		fmt.Fprintf(w, "%s\t%s\t%.2f\t%s\n", p.Name, cov.Category, mb, cov.Layers)
	}
	_ = w.Flush()
	return 0
}

func runGames(args []string) int {
	if len(args) == 0 || args[0] != "status" {
		fmt.Fprintln(os.Stderr, "usage: FiberSaver.exe games status")
		return 2
	}
	st := winapi.DetectGameStatus()
	fmt.Println("Game Safety Mode: driverless Tier 1/1.5 only (never touches live match packets or injects DLLs)")
	if len(st.AntiCheatRunning) == 0 {
		fmt.Println("Active kernel anti-cheats: none")
	} else {
		fmt.Printf("Active kernel anti-cheats: %s (Tier 2 WinDivert hard-gated OFF)\n", strings.Join(st.AntiCheatRunning, ", "))
	}
	if len(st.LaunchersRunning) == 0 {
		fmt.Println("Active game launchers:     none")
	} else {
		fmt.Printf("Active game launchers:     %s\n", strings.Join(st.LaunchersRunning, ", "))
	}
	fmt.Println("")
	fmt.Println("Safe launcher download caps (saves GBs on patches without hurting ping/FPS):")
	for _, l := range games.Launchers {
		fmt.Printf("  - %s: %s\n", l.DisplayName, l.CapHint)
	}
	return 0
}

func runSecurity(args []string) int {
	if len(args) == 0 || args[0] != "check" {
		fmt.Fprintln(os.Stderr, "usage: FiberSaver.exe security check")
		return 2
	}
	fmt.Println("Note: FiberSaver complements (does not replace) Microsoft Defender antivirus.")
	fmt.Printf("Elevated admin:     %t\n", winapi.IsElevated())
	reg := winapi.NewWindowsRegistry()
	def := winapi.ReadDefenderStatus(reg)
	fmt.Printf("Defender Real-Time: %t (Tamper Protection: %t)\n", def.RealTimeEnabled, def.TamperProtection)
	if def.Warning != "" {
		fmt.Printf("Defender Warning:   %s\n", def.Warning)
	}
	if hvci, err := winapi.HVCIEnabled(reg); err == nil {
		fmt.Printf("Memory Integrity:   %t\n", hvci)
	} else {
		fmt.Printf("Memory Integrity:   unknown (%v)\n", err)
	}
	if exe, err := os.Executable(); err == nil {
		signed, pErr := winapi.CheckPECertificatePadding(exe)
		if pErr != nil {
			fmt.Printf("Binary PE check:    FAIL (%v)\n", pErr)
			return 1
		}
		if signed {
			subj, aErr := winapi.VerifyAuthenticode(exe, "")
			if aErr != nil {
				fmt.Printf("Authenticode:       FAIL (%v)\n", aErr)
				return 1
			}
			fmt.Printf("Authenticode:       valid (%s, padding OK)\n", subj)
		} else {
			fmt.Println("Authenticode:       unsigned dev build (PE structure OK, no padding smuggling)")
		}
	}
	listPath := filepath.Join(defaultDataDir(), "lists", "blocklist.txt")
	if fi, err := os.Stat(listPath); err == nil {
		fmt.Printf("DNS blocklist:      present (%d bytes)\n", fi.Size())
	} else {
		fmt.Println("DNS blocklist:      missing (fetch malware/phishing preset via: FiberSaver.exe dns list-fetch -preset hagezi-tif)")
	}
	return 0
}

func runWFP(args []string) int {
	if len(args) == 0 || args[0] != "check" {
		fmt.Fprintln(os.Stderr, "usage: fibersaver wfp check")
		return 2
	}
	if err := probeWFPDynamicSession(); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	fmt.Println("ok: opened and closed dynamic WFP session (FWPM_SESSION_FLAG_DYNAMIC)")
	return 0
}

func runTier2(args []string) int {
	if len(args) == 0 || args[0] != "status" {
		fmt.Fprintln(os.Stderr, "usage: FiberSaver.exe tier2 status")
		return 2
	}
	cfg, _, err := loadConfigOrDefault(defaultConfigPath())
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	reg := winapi.NewWindowsRegistry()
	hvci, _ := winapi.HVCIEnabled(reg)
	gs := winapi.DetectGameStatus()
	dec := tier2.Evaluate(tier2.GateInput{
		OptIn:           cfg.Tier2OptIn,
		HVCIEnabled:     hvci,
		AntiCheatActive: gs.AntiCheatRunning,
		DLLPath:         cfg.Tier2DLLPath,
		ExpectedSHA256:  cfg.Tier2ExpectedSHA256,
		RateMbps:        cfg.PACCapMbps,
		MTU:             1500,
	})
	fmt.Printf("Tier 2 (opt-in dynamic LGPLv3 WinDivert 2.2.2): allowed=%t\n", dec.Allowed)
	fmt.Printf("Reason:      %s\n", dec.Reason)
	if dec.QueueBytes > 0 {
		fmt.Printf("Queue (60ms): %d bytes\n", dec.QueueBytes)
	}
	fmt.Println("Upstream:    https://github.com/basil00/Divert (excluded from base installer)")
	return 0
}

func runSelftest(args []string) int {
	fs := flag.NewFlagSet("selftest", flag.ContinueOnError)
	rateMbps := fs.Float64("rate-mbps", 5.0, "target pacing rate in Mbps")
	seconds := fs.Int("seconds", 5, "simulated transfer duration in seconds")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	res, err := selftest.RunPacingCheck(*rateMbps, *seconds)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}
	fmt.Printf("target=%.2f Mbps achieved=%.2f Mbps delta=%+.2f%% queue=%d B max_delay=%.1f ms dropped=%d B\n",
		res.TargetMbps, res.AchievedMbps, res.DeltaPct, res.QueueBytes, res.MaxDelayMS, res.DroppedBytes)
	if !res.Passed {
		fmt.Fprintf(os.Stderr, "FAIL: %s\n", res.FailureReason)
		return 1
	}
	lb, lErr := selftest.RunLoopbackSocketCheck(8.0, 500_000)
	if lErr != nil {
		fmt.Fprintf(os.Stderr, "loopback error: %v\n", lErr)
		return 1
	}
	fmt.Printf("loopback: target=%.2f Mbps achieved=%.2f Mbps delta=%+.2f%% bytes=%d elapsed=%dms\n",
		lb.TargetMbps, lb.AchievedMbps, lb.DeltaPct, lb.Bytes, lb.ElapsedMS)
	if !lb.Passed {
		fmt.Fprintln(os.Stderr, "FAIL: loopback TCP pacing exceeded +-20% tolerance")
		return 1
	}
	fmt.Println("PASS: dynamic 60 ms token bucket and loopback TCP socket pacing passed")
	return 0
}

func runUpdate(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: FiberSaver.exe update <check|verify> [flags]")
		return 2
	}
	if args[0] == "verify" {
		fs := flag.NewFlagSet("update verify", flag.ContinueOnError)
		filePath := fs.String("file", "", "downloaded installer or EXE path")
		sha := fs.String("sha256", "", "expected 64-char hex SHA-256")
		signer := fs.String("signer", "SignPath Foundation", "required Authenticode signer substring (empty to skip subject match)")
		if err := fs.Parse(args[1:]); err != nil {
			return 2
		}
		if strings.TrimSpace(*filePath) == "" || strings.TrimSpace(*sha) == "" {
			fmt.Fprintln(os.Stderr, "-file and -sha256 are required")
			return 2
		}
		fh, err := os.Open(*filePath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
			return 1
		}
		err = updater.VerifySHA256(fh, *sha)
		_ = fh.Close()
		if err != nil {
			fmt.Fprintf(os.Stderr, "SHA-256 FAIL: %v\n", err)
			return 1
		}
		subj, aErr := winapi.VerifyAuthenticode(*filePath, *signer)
		if aErr != nil {
			fmt.Fprintf(os.Stderr, "Authenticode FAIL: %v\n", aErr)
			return 1
		}
		fmt.Printf("PASS: SHA-256 OK, PE padding OK, Authenticode signer=%q\n", subj)
		return 0
	}
	if args[0] != "check" {
		fmt.Fprintln(os.Stderr, "usage: FiberSaver.exe update <check|verify> [flags]")
		return 2
	}
	fs := flag.NewFlagSet("update check", flag.ContinueOnError)
	manifestURL := fs.String("url", "", "static latest.json HTTPS URL")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if strings.TrimSpace(*manifestURL) == "" {
		fmt.Fprintln(os.Stderr, "-url is required (use static releases/latest/download/latest.json)")
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	res, err := updater.NewChecker(10*time.Second).Check(ctx, *manifestURL, version)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
	if !res.UpdateAvailable {
		fmt.Printf("up to date: current=%s latest=%s\n", res.Current, res.Latest)
		return 0
	}
	fmt.Printf("update available: %s -> %s (%s)\n", res.Current, res.Latest, res.Manifest.AssetName)
	return 0
}

func runBucket(args []string) int {
	if len(args) == 0 || args[0] != "calc" {
		fmt.Fprintln(os.Stderr, "usage: fibersaver bucket calc -rate-mbps <float> [-mtu <int>]")
		return 2
	}
	fs := flag.NewFlagSet("bucket calc", flag.ContinueOnError)
	rateMbps := fs.Float64("rate-mbps", 0, "target rate cap in Mbps")
	mtu := fs.Int("mtu", bucket.DefaultMTU, "MTU in bytes")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if math.IsNaN(*rateMbps) || math.IsInf(*rateMbps, 0) || *rateMbps <= 0 || *rateMbps > 10000 {
		fmt.Fprintf(os.Stderr, "error: -rate-mbps must be a finite number between 0 and 10000, got %v\n", *rateMbps)
		return 2
	}
	rateBps := int64(*rateMbps * 1_000_000)
	qBytes, err := bucket.QueueBytes(rateBps, *mtu)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}
	fmt.Printf("Rate: %.2f Mbps (MTU %d B)\n", *rateMbps, *mtu)
	fmt.Printf("Dynamic 60 ms queue: %d B (%.1f ms max delay)\n", qBytes, bucket.MaxDelayMS(qBytes, rateBps))
	fmt.Printf("Fixed 256-pkt queue: %d B (%.1f ms max delay)\n", 256*(*mtu), bucket.MaxDelayMS(int64(256*(*mtu)), rateBps))
	fmt.Printf("Fixed 1 MiB queue:   %d B (%.1f ms max delay)\n", 1<<20, bucket.MaxDelayMS(1<<20, rateBps))
	return 0
}

func runQuota(args []string) int {
	if len(args) == 0 || args[0] != "eval" {
		fmt.Fprintln(os.Stderr, "usage: fibersaver quota eval -used-gb <float> -cap-gb <float> [-cutoff]")
		return 2
	}
	fs := flag.NewFlagSet("quota eval", flag.ContinueOnError)
	usedGB := fs.Float64("used-gb", 0, "used gigabytes")
	capGB := fs.Float64("cap-gb", 0, "monthly cap gigabytes")
	cutoff := fs.Bool("cutoff", false, "enable 100% hard cutoff for non-whitelisted background apps")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if math.IsNaN(*usedGB) || math.IsInf(*usedGB, 0) || *usedGB < 0 || *usedGB > 100000 ||
		math.IsNaN(*capGB) || math.IsInf(*capGB, 0) || *capGB <= 0 || *capGB > 100000 {
		fmt.Fprintln(os.Stderr, "error: -used-gb must be finite 0..100000 and -cap-gb must be finite 0..100000")
		return 2
	}
	const gb = 1_000_000_000
	st, err := ledger.Evaluate(int64(*usedGB*gb), int64(*capGB*gb), *cutoff)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 2
	}
	fmt.Printf("Used: %.1f%% (%.2f / %.2f GB)\n", st.PercentUsed, *usedGB, *capGB)
	fmt.Printf("Threshold: %s\n", st.Threshold)
	fmt.Printf("Action: %s\n", st.Action)
	return 0
}
