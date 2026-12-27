//go:build windows

package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/windows/svc"

	"github.com/egyptdevTM/FiberSaver/internal/core/config"
	"github.com/egyptdevTM/FiberSaver/internal/core/dnsfilter"
	"github.com/egyptdevTM/FiberSaver/internal/core/dnsproxy"
	"github.com/egyptdevTM/FiberSaver/internal/core/listfetch"
	"github.com/egyptdevTM/FiberSaver/internal/core/pacproxy"
	"github.com/egyptdevTM/FiberSaver/internal/ipc"
	"github.com/egyptdevTM/FiberSaver/internal/service"
	"github.com/egyptdevTM/FiberSaver/internal/store/sqlite"
	"github.com/egyptdevTM/FiberSaver/internal/winapi"
)

const windowsServiceName = "FiberSaver"

func isRunningAsService() (bool, error) {
	return svc.IsWindowsService()
}

func runAsWindowsService(cfg config.Config, pipeName string, interval time.Duration) error {
	return svc.Run(windowsServiceName, &scmHandler{
		cfg:      cfg,
		pipeName: pipeName,
		interval: interval,
	})
}

type scmHandler struct {
	cfg      config.Config
	pipeName string
	interval time.Duration
}

func (h *scmHandler) Execute(_ []string, r <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	const accepted = svc.AcceptStop | svc.AcceptShutdown
	changes <- svc.Status{State: svc.StartPending}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() { errCh <- runServiceLoop(ctx, h.cfg, h.pipeName, h.interval) }()

	changes <- svc.Status{State: svc.Running, Accepts: accepted}

	for {
		select {
		case err := <-errCh:
			changes <- svc.Status{State: svc.StopPending}
			if err != nil {
				return true, 1
			}
			return false, 0

		case c := <-r:
			switch c.Cmd {
			case svc.Interrogate:
				changes <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				changes <- svc.Status{State: svc.StopPending}
				cancel()
				<-errCh
				return false, 0
			}
		}
	}
}

func runServiceLoop(ctx context.Context, cfg config.Config, pipeName string, interval time.Duration) error {
	if cfg.EnsureZeroKnowledgeDefaults() {
		_ = config.Save(filepath.Join(cfg.DataDir, "config.json"), cfg)
	}
	st, err := sqlite.Open(ctx, cfg.DBPath())
	if err != nil {
		return fmt.Errorf("open sqlite %s: %w", cfg.DBPath(), err)
	}
	defer func() { _ = st.Close() }()

	reg := winapi.NewWindowsRegistry()
	meter := winapi.NewWindowsMetering(reg, winapi.NewWindowsServiceControl())
	counters := winapi.NewWindowsCounters()
	etw := winapi.NewKernelNetworkETW(devETWSessionName())

	wfp, wfpErr := winapi.OpenDynamicWFPSession("FiberSaver Service", "Crash-safe dynamic Tier 1 WFP session")
	wfpActive := wfpErr == nil
	if wfpActive {
		defer func() { _ = wfp.Close() }()
	}

	eng := service.NewEngine(cfg, st, counters, meter, etw, interval, wfpActive)
	if isDevBuild {
		eng.SetEventLogger(devLogEvent)
	}
	if wfpActive {
		eng.SetFirewall(wfp)
		defer eng.ClearDynamicFilters()
	}
	eng.EnableAutoMTUProbe(winapi.ProbePathMTU)
	if wfpErr != nil {
		eng.SetError(fmt.Sprintf("WFP dynamic session unavailable: %v", wfpErr))
	}
	if hvci, hErr := winapi.HVCIEnabled(reg); hErr == nil {
		eng.SetHVCI(hvci)
	}
	eng.SetDefender(winapi.ReadDefenderStatus(reg))
	loopCtx, loopCancel := context.WithCancel(ctx)
	var fetchWG sync.WaitGroup

	eng.SetDNSFactory(func(c config.Config) (*dnsproxy.Proxy, error) {
		return buildConfiguredDNSProxy(loopCtx, &fetchWG, c)
	})
	eng.SetPACFactory(func(c config.Config) (*pacproxy.Server, error) {
		clearPortFromAddr(c.PACListenAddr, false)
		return pacproxy.New(pacproxy.Config{
			ListenAddr: c.PACListenAddr,
			CapMbps:    c.PACCapMbps,
			Suffixes:   pacproxy.BuildSuffixes(c.SocialVideo, c.CustomVideoDomains),
		})
	})
	if cfg.DNSEnabled {
		if dnsSrv, dErr := buildConfiguredDNSProxy(loopCtx, &fetchWG, cfg); dErr != nil {
			eng.SetError(fmt.Sprintf("DNS proxy init failed: %v", dErr))
		} else {
			eng.SetDNSProxy(dnsSrv)
		}
	}
	if cfg.PACEnabled {
		clearPortFromAddr(cfg.PACListenAddr, false)
		if pacSrv, pErr := pacproxy.New(pacproxy.Config{
			ListenAddr: cfg.PACListenAddr,
			CapMbps:    cfg.PACCapMbps,
			Suffixes:   pacproxy.BuildSuffixes(cfg.SocialVideo, cfg.CustomVideoDomains),
		}); pErr != nil {
			eng.SetError(fmt.Sprintf("PAC video pacer init failed: %v", pErr))
		} else {
			eng.SetPACProxy(pacSrv)
		}
	}

	srv, err := ipc.NewPrivilegedServer(pipeName, eng.HandleIPCWithAuth)
	if err != nil {
		loopCancel()
		fetchWG.Wait()
		return err
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		eng.Run(loopCtx)
	}()

	err = srv.Serve(ctx, nil)
	loopCancel()
	<-done
	fetchWG.Wait()
	return err
}

func installWindowsService(dataDir string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	absExe, err := filepath.Abs(exe)
	if err != nil {
		return err
	}
	scPath := system32Exe("sc.exe")

	cleanDataDir := trimTrailingBackslashForQuote(dataDir)
	if strings.ContainsAny(cleanDataDir, "\"\r\n\x00") || strings.ContainsAny(absExe, "\"\r\n\x00") {
		return fmt.Errorf("executable or data directory path contains invalid quote/control characters")
	}
	binPath := fmt.Sprintf(`"%s" -service -data-dir "%s"`, absExe, cleanDataDir)
	out, err := exec.Command(scPath, "create", windowsServiceName,
		"binPath=", binPath,
		"start=", "auto",
		"DisplayName=", "FiberSaver Bandwidth Saver",
	).CombinedOutput()
	if err != nil {
		if strings.Contains(string(out), "1073") {
			cOut, cErr := exec.Command(scPath, "config", windowsServiceName,
				"binPath=", binPath,
				"start=", "auto",
				"DisplayName=", "FiberSaver Bandwidth Saver",
			).CombinedOutput()
			if cErr != nil {
				return fmt.Errorf("sc config failed: %s (%w)", strings.TrimSpace(string(cOut)), cErr)
			}
		} else {
			return fmt.Errorf("sc create failed: %s (%w)", strings.TrimSpace(string(out)), err)
		}
	}

	_, _ = exec.Command(scPath, "description", windowsServiceName,
		"Single-binary driverless Tier 1 bandwidth saver, ETW quota monitor, and local policy engine.").CombinedOutput()

	// SCM crash policy: restart on crashes 1 and 2, invoke this same EXE with -recover on crash 3.
	recoverCmd := fmt.Sprintf(`"%s" -recover -data-dir "%s"`, absExe, cleanDataDir)
	out, err = exec.Command(scPath, "failure", windowsServiceName,
		"reset=", "86400",
		"actions=", "restart/5000/restart/15000/run/1000",
		"command=", recoverCmd,
	).CombinedOutput()
	if err != nil {
		return fmt.Errorf("sc failure failed: %s (%w)", strings.TrimSpace(string(out)), err)
	}
	_, _ = exec.Command(scPath, "failureflag", windowsServiceName, "1").CombinedOutput()
	return nil
}

func stopWindowsService() {
	scPath := system32Exe("sc.exe")
	_ = exec.Command(scPath, "stop", windowsServiceName).Run()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		qOut, _ := exec.Command(scPath, "query", windowsServiceName).Output()
		text := string(qOut)
		if strings.Contains(text, "1060") || isServiceState(text, "1") {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
}

func uninstallWindowsService() error {
	scPath := system32Exe("sc.exe")
	stopWindowsService()
	out, err := exec.Command(scPath, "delete", windowsServiceName).CombinedOutput()
	if err != nil {
		return fmt.Errorf("sc delete failed: %s (%w)", strings.TrimSpace(string(out)), err)
	}
	return nil
}

func isServiceState(scQueryOutput, code string) bool {
	want := ": " + code + " "
	for _, line := range strings.Split(scQueryOutput, "\n") {
		up := strings.ToUpper(strings.TrimSpace(line))
		if strings.Contains(up, want) &&
			!strings.Contains(up, "TYPE") &&
			!strings.Contains(up, "EXIT_CODE") &&
			!strings.Contains(up, "(0X") {
			return true
		}
	}
	return false
}

func trimTrailingBackslashForQuote(p string) string {
	cleaned := filepath.Clean(strings.TrimSpace(p))
	// Preserve trailing backslash on bare drive roots like "C:\" by escaping it for CreateProcess quoting.
	if len(cleaned) == 3 && cleaned[1] == ':' && cleaned[2] == '\\' {
		return cleaned + `\`
	}
	return strings.TrimRight(cleaned, `\`)
}

func restartWindowsService() error {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return winapi.NewWindowsServiceControl().Restart(ctx, windowsServiceName)
}

// ensureServiceRunning installs the SCM service (with crash-3 recovery) if missing
// and starts it if stopped. Safe to call on every launch.
func ensureServiceRunning(dataDir string) (string, error) {
	scPath := system32Exe("sc.exe")
	out, err := exec.Command(scPath, "query", windowsServiceName).CombinedOutput()
	text := string(out)
	if err != nil {
		if strings.Contains(text, "1060") {
			if err := installWindowsService(dataDir); err != nil {
				return "", err
			}
			sOut, sErr := exec.Command(scPath, "start", windowsServiceName).CombinedOutput()
			if sErr != nil && !strings.Contains(string(sOut), "1056") {
				return "", fmt.Errorf("start installed service: %s (%w)", strings.TrimSpace(string(sOut)), sErr)
			}
			return "installed and started", nil
		}
		return "", fmt.Errorf("query service: %s (%w)", strings.TrimSpace(text), err)
	}
	if isServiceState(text, "4") || strings.Contains(strings.ToUpper(text), "RUNNING") {
		return "already running", nil
	}
	sOut, sErr := exec.Command(scPath, "start", windowsServiceName).CombinedOutput()
	if sErr != nil && !strings.Contains(string(sOut), "1056") {
		return "", fmt.Errorf("start service: %s (%w)", strings.TrimSpace(string(sOut)), sErr)
	}
	return "started", nil
}

func buildConfiguredDNSProxy(parentCtx context.Context, bgWG *sync.WaitGroup, cfg config.Config) (*dnsproxy.Proxy, error) {
	flt := dnsfilter.New(true)
	listPath := cfg.BlocklistPath()
	var fetchURL string
	if fh, err := os.Open(listPath); err == nil {
		_, _, loadErr := flt.LoadAdblock(fh)
		_ = fh.Close()
		if loadErr != nil {
			return nil, fmt.Errorf("parse blocklist %s: %w", listPath, loadErr)
		}
		debug.FreeOSMemory()
	} else if cfg.DNSBlocklistPreset != "" {
		freeBytes, fErr := winapi.FreeDiskBytes(cfg.DataDir)
		const minFetchFree = uint64(512 << 20)
		// Skip multi-MB blocklist downloads on nearly-full drives.
		if fErr != nil || freeBytes >= minFetchFree {
			if presetURL, pErr := listfetch.PresetURL(cfg.DNSBlocklistPreset); pErr == nil {
				fetchURL = presetURL
			}
		}
	}

	cfg.UpgradeLegacyUpstreams()
	upstreams := cfg.DNSUpstreams
	if len(upstreams) == 0 {
		upstreams = config.Default(cfg.DataDir).DNSUpstreams
	}
	listen := strings.TrimSpace(cfg.DNSListenAddr)
	if listen == "" {
		listen = "127.0.0.1:53"
	}
	clearPortFromAddr(listen, true)
	if cfg.StudyMode {
		flt.SetExtraBlocked(dnsfilter.StudyModeDomains)
	}
	extraListen := ""
	if listen == "127.0.0.1:53" || listen == "0.0.0.0:53" {
		extraListen = "[::1]:53"
	}
	proxy, err := dnsproxy.New(dnsproxy.Config{
		ListenAddr:      listen,
		ExtraListenAddr: extraListen,
		Upstreams:       upstreams,
		Timeout:         3 * time.Second,
		AllowLANOnly:    cfg.LANDNSEnabled,
	}, flt, dnsfilter.NewDomainCache())
	if err != nil {
		return nil, err
	}
	if fetchURL != "" && parentCtx.Err() == nil {
		bgWG.Add(1)
		go func() {
			defer bgWG.Done()
			ctx, cancel := context.WithTimeout(parentCtx, 25*time.Second)
			defer cancel()
			if _, fErr := listfetch.New(20 * time.Second).Fetch(ctx, fetchURL, listPath); fErr == nil && parentCtx.Err() == nil {
				if rfh, oErr := os.Open(listPath); oErr == nil {
					if _, _, lErr := flt.LoadAdblock(rfh); lErr == nil {
						proxy.ClearResponseCache()
					}
					_ = rfh.Close()
				}
			}
		}()
	}
	return proxy, nil
}

func clearPortFromAddr(addr string, includeUDP bool) {
	_, portStr, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || port == 0 {
		return
	}
	winapi.ClearLocalPortConflicts(uint16(port), includeUDP)
}

func system32Exe(name string) string {
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	return filepath.Join(root, "System32", name)
}
