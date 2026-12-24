//go:build dev

package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"sync"

	"github.com/egyptdevTM/FiberSaver/internal/core/config"
	"github.com/egyptdevTM/FiberSaver/internal/core/debuglog"
	"github.com/egyptdevTM/FiberSaver/internal/ipc"
)

const isDevBuild = true

var (
	devLogMu   sync.RWMutex
	devLog     *debuglog.Logger
	trayPrevMu sync.Mutex
	trayPrev   string
)

func devVersionSuffix() string { return "-dev [debug+tier2-optin+hvci-check+etw]" }

// devETWSessionName isolates dev ETW traces from production "FiberSaverKernelNetwork"
// so running FiberSaver-dev.exe never stops or steals production's live ETW session.
func devETWSessionName() string { return "FiberSaverKernelNetworkDev" }

func initDevTrayLogger() func() {
	if env := strings.TrimSpace(os.Getenv("FIBERSAVER_DEBUG_LOG")); env != "" {
		switch strings.ToLower(env) {
		case "0", "false", "off":
			return func() {}
		}
	}
	dataDir := defaultDevDataDir()
	path := debuglog.DefaultPath(dataDir)
	logger := debuglog.New(path, true)
	devLogMu.Lock()
	devLog = logger
	devLogMu.Unlock()
	logger.Log("info", "tray", "tray_start", map[string]any{
		"version":      version,
		"data_dir":     dataDir,
		"log_path":     path,
		"etw_session":  devETWSessionName(),
	})
	return func() {
		logger.Log("info", "tray", "tray_stop", map[string]any{"version": version})
		devLogMu.Lock()
		if devLog == logger {
			devLog = nil
		}
		devLogMu.Unlock()
		_ = logger.Close()
	}
}

func registerDevServiceFlags(fs *flag.FlagSet) *bool {
	return fs.Bool("debug-log", true, "enable local JSONL debug logging (default true in dev build)")
}

// applyDevConfigDefaults turns on dev-only defaults without bypassing any safety gate.
// HVCI itself is a Windows Core Isolation OS setting (read-only checked; conflicts with Tier 2 WinDivert).
func applyDevConfigDefaults(raw any) {
	cfg, ok := raw.(*config.Config)
	if !ok || cfg == nil {
		return
	}
	cfg.DebugLog = true
	cfg.Tier2OptIn = true
}

func initDevLogger(dataDir string, enabled bool) func() {
	if env := strings.TrimSpace(os.Getenv("FIBERSAVER_DEBUG_LOG")); env != "" {
		switch strings.ToLower(env) {
		case "0", "false", "off":
			enabled = false
		case "1", "true", "on":
			enabled = true
		}
	}
	if !enabled {
		return func() {}
	}
	path := debuglog.DefaultPath(dataDir)
	logger := debuglog.New(path, true)
	devLogMu.Lock()
	devLog = logger
	devLogMu.Unlock()
	logger.Log("info", "dev", "service_start", map[string]any{
		"version":      version,
		"data_dir":     dataDir,
		"log_path":     path,
		"etw_session":  devETWSessionName(),
		"debug_log":    true,
		"tier2_opt_in": true,
		"etw_default":  true,
		"hvci_check":   true,
	})
	return func() {
		logger.Log("info", "dev", "service_stop", map[string]any{"version": version})
		devLogMu.Lock()
		if devLog == logger {
			devLog = nil
		}
		devLogMu.Unlock()
		_ = logger.Close()
	}
}

func devLogEvent(level, component, event string, fields map[string]any) {
	devLogMu.RLock()
	l := devLog
	devLogMu.RUnlock()
	if l != nil {
		l.Log(level, component, event, fields)
	}
}

// devLogTrayStatus emits low-noise transition records whenever live service health,
// rate state, errors, or memory pressure change (zero port/DB conflict with production).
func devLogTrayStatus(st *ipc.StatusPayload, ipcErr error) {
	devLogMu.RLock()
	l := devLog
	devLogMu.RUnlock()
	if l == nil {
		return
	}
	if ipcErr != nil || st == nil {
		msg := "service stopped"
		if ipcErr != nil {
			msg = ipcErr.Error()
		}
		sig := "err|" + msg
		trayPrevMu.Lock()
		changed := sig != trayPrev
		trayPrev = sig
		trayPrevMu.Unlock()
		if changed {
			l.Log("warn", "tray", "ipc_error", map[string]any{"error": msg})
		}
		return
	}
	rateState := ""
	if st.Savings != nil {
		rateState = st.Savings.RateState
	}
	highRAM := st.RAMLoadPct >= 90
	sysBucket := int(st.ServiceSysMB/8.0) * 8
	sig := fmt.Sprintf("ok|%t|%t|%t|%s|%s|%t|%d",
		st.ETWActive, st.DNSActive, st.PACActive, rateState, st.LastError, highRAM, sysBucket)
	trayPrevMu.Lock()
	changed := sig != trayPrev
	trayPrev = sig
	trayPrevMu.Unlock()
	if !changed {
		return
	}
	l.Log("info", "tray", "status_change", map[string]any{
		"version":       st.Version,
		"etw_active":    st.ETWActive,
		"dns_active":    st.DNSActive,
		"pac_active":    st.PACActive,
		"rate_state":    rateState,
		"last_error":    st.LastError,
		"ram_load_pct":  st.RAMLoadPct,
		"avail_phys_mb": st.AvailPhysMB,
		"svc_alloc_mb":  float64(int(st.ServiceAllocMB*10)) / 10.0,
		"svc_sys_mb":    float64(int(st.ServiceSysMB*10)) / 10.0,
	})
}

func runDevLogCommand(args []string) (bool, int) {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: FiberSaver-dev.exe devlog <tail|summary|clear|path> [-data-dir path] [-n 40] [-component c] [-event e] [-json]")
		return true, 2
	}
	sub := strings.ToLower(strings.TrimSpace(args[0]))
	fs := flag.NewFlagSet("devlog "+sub, flag.ContinueOnError)
	dataDir := fs.String("data-dir", defaultDevDataDir(), "dev data directory containing logs/fibersaver-dev.jsonl")
	limit := fs.Int("n", 40, "number of recent log entries for tail")
	comp := fs.String("component", "", "filter by component")
	ev := fs.String("event", "", "filter by event name")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args[1:]); err != nil {
		return true, 2
	}
	path := debuglog.DefaultPath(*dataDir)

	switch sub {
	case "path":
		fmt.Println(path)
		return true, 0

	case "clear":
		if err := debuglog.Clear(path); err != nil {
			fmt.Fprintf(os.Stderr, "error clearing log: %v\n", err)
			return true, 1
		}
		fmt.Printf("ok: cleared %s (and .1 backup if present)\n", path)
		return true, 0

	case "summary":
		sum, err := debuglog.Summarize(path)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error reading log %s: %v\n", path, err)
			return true, 1
		}
		if *asJSON {
			_ = json.NewEncoder(os.Stdout).Encode(sum)
			return true, 0
		}
		fmt.Printf("Log: %s (%d bytes, %d events)\n", sum.Path, sum.Bytes, sum.TotalEvents)
		if sum.LastTS != "" {
			fmt.Printf("Last event: %s\n", sum.LastTS)
		}
		if sum.LastError != "" {
			fmt.Printf("Last error: %s\n", sum.LastError)
		}
		fmt.Printf("Levels: %s\n", strings.Join(debuglog.FormatTopEvents(sum.ByLevel, 10), ", "))
		fmt.Printf("Top events: %s\n", strings.Join(debuglog.FormatTopEvents(sum.ByEvent, 12), ", "))
		return true, 0

	case "tail":
		entries, err := debuglog.ReadTail(path, *limit, *comp, *ev)
		if err != nil {
			fmt.Fprintf(os.Stderr, "error reading log %s: %v\n", path, err)
			return true, 1
		}
		if *asJSON {
			_ = json.NewEncoder(os.Stdout).Encode(entries)
			return true, 0
		}
		if len(entries) == 0 {
			fmt.Println("no matching log entries")
			return true, 0
		}
		for _, e := range entries {
			if len(e.Fields) == 0 {
				fmt.Printf("%s [%s] %s.%s\n", e.TS, e.Level, e.Component, e.Event)
				continue
			}
			fRaw, _ := json.Marshal(e.Fields)
			fmt.Printf("%s [%s] %s.%s %s\n", e.TS, e.Level, e.Component, e.Event, string(fRaw))
		}
		return true, 0

	default:
		fmt.Fprintf(os.Stderr, "unknown devlog subcommand %q (use tail|summary|clear|path)\n", sub)
		return true, 2
	}
}

func defaultDevDataDir() string {
	pd := os.Getenv("ProgramData")
	if pd == "" {
		pd = `C:\ProgramData`
	}
	return pd + `\FiberSaver-dev`
}
