package service

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/egyptdevTM/FiberSaver/internal/core/accounting"
	"github.com/egyptdevTM/FiberSaver/internal/core/autocover"
	"github.com/egyptdevTM/FiberSaver/internal/core/budget"
	"github.com/egyptdevTM/FiberSaver/internal/core/burst"
	"github.com/egyptdevTM/FiberSaver/internal/core/config"
	"github.com/egyptdevTM/FiberSaver/internal/core/dnsfilter"
	"github.com/egyptdevTM/FiberSaver/internal/core/dnsproxy"
	"github.com/egyptdevTM/FiberSaver/internal/core/familyguard"
	"github.com/egyptdevTM/FiberSaver/internal/core/hourly"
	"github.com/egyptdevTM/FiberSaver/internal/core/lansync"
	"github.com/egyptdevTM/FiberSaver/internal/core/ledger"
	"github.com/egyptdevTM/FiberSaver/internal/core/listfetch"
	"github.com/egyptdevTM/FiberSaver/internal/core/pacproxy"
	"github.com/egyptdevTM/FiberSaver/internal/core/savings"
	"github.com/egyptdevTM/FiberSaver/internal/core/schedule"
	"github.com/egyptdevTM/FiberSaver/internal/core/tier2"
	"github.com/egyptdevTM/FiberSaver/internal/ipc"
	"github.com/egyptdevTM/FiberSaver/internal/store/sqlite"
	"github.com/egyptdevTM/FiberSaver/internal/winapi"
)

const (
	Version             = "0.15.8"
	metaLastNICCounters = "last_nic_counters"
	metaSavingsCycle    = "savings_cycle_v1"
	metaFamilySnapshots = "family_isp_snapshots_v1"

	DiskWarnBytes     uint64 = 2 << 30
	DiskCriticalBytes uint64 = 256 << 20
	HighRAMLoadPct    uint32 = 90
	LowAvailPhysMB    uint64 = 512

	maxAutoLearnedVideoHosts = 64
)

// SystemHealth holds sampled free disk space and RAM pressure metrics.
type SystemHealth struct {
	DataFreeBytes uint64
	HasDisk       bool
	RAMLoadPct    uint32
	AvailPhysMB   uint64
	HasRAM        bool
}

// Engine owns FiberSaver's background accounting loop, optional ETW per-PID
// stream, SQLite WAL quota ledger, dynamic WFP state, and IPC status payload.
type Engine struct {
	cfg        config.Config
	store      *sqlite.Store
	counters   winapi.NetworkCounters
	meter      winapi.Metering
	etw        winapi.ETWStream
	dns        *dnsproxy.Proxy
	pac        *pacproxy.Server
	dnsFactory func(config.Config) (*dnsproxy.Proxy, error)
	pacFactory func(config.Config) (*pacproxy.Server, error)
	wfp        winapi.FirewallController
	savings    *savings.Tracker
	reconciler *accounting.Reconciler
	burstDet    *burst.Detector
	hourlyGuard *hourly.Guard
	syncAgg     *lansync.Aggregator
	wfpActive  bool
	hvciOn     bool
	startedAt  time.Time
	interval   time.Duration
	healthProbe func(dataDir string) SystemHealth
	trimMem     func()
	mtuProbe    func(ctx context.Context, host string) (int, error)

	mu               sync.Mutex
	cfgMu            sync.Mutex
	pacReloadMu      sync.Mutex
	familyLoadMu     sync.Mutex
	snapMu           sync.Mutex
	burstMu          sync.Mutex
	hourlyMu         sync.Mutex
	quicMu           sync.Mutex
	dotMu            sync.Mutex
	lastDNSReset     time.Time
	runCtx           context.Context
	pauseForGames    bool
	etwActive        bool
	etwEventsLost    uint32
	etwBuffersLost   uint32
	dnsActive        bool
	dnsDone          chan struct{}
	dnsCancel        context.CancelFunc
	pacActive        bool
	pacDone          chan struct{}
	pacCancel        context.CancelFunc
	defenderOK       bool
	defenderWarn     string
	antiCheatActive  []string
	launchersActive  []string
	loadedSavings    bool
	loadedFamilySnaps bool
	familySnaps       []familyguard.Snapshot
	activeFilterIDs  []uint64
	quicFilterIDs    []uint64
	dotFilterIDs     []uint64
	quicGuardActive  bool
	lastAdapterSig   string
	lastLinkSig      string
	pathMTU          int
	adapterMTU       int
	mtuProbing       bool
	lastSnapshotUnix int64
	lastErr          string
	errByComp        map[string]string
	lastUsedBytes    int64
	lastAdapters     int
	lastMetered      int
	lastPruneDay     string
	seededReconciler bool
	dataFreeMB       uint64
	diskWarning      string
	ramLoadPct       uint32
	availPhysMB      uint64
	burstAlert        *burst.Alert
	hourlyStatus      hourly.Status
	networkTier       autocover.NetworkTier
	topAppName        string
	topAppBytes       int64
	lastSavedSavJSON  string
	lastSavedCounters string
	cachedLANIP       string
	cachedLANIPAt     time.Time
	cachedShields     []string
	cachedShieldsAt   time.Time
	cachedPACWired    bool
	cachedPACWiredAt  time.Time
	cachedSugHosts    []string
	cachedSugHostsAt  time.Time
	prevDNSEnabled    *bool
	prevDNSListen     string

	tier2CacheMu    sync.Mutex
	tier2CacheValid bool
	tier2CacheKey   tier2CacheKey
	tier2CacheDec   tier2.Decision
	tier2EvalCount  atomic.Int64

	pidMu        sync.Mutex
	pidEpoch     uint64
	pidNames     map[uint32]string
	resolvePIDFn func(uint32) string
	eventLog     func(level, component, event string, fields map[string]any)
	bgWG         sync.WaitGroup
}

func NewEngine(
	cfg config.Config,
	store *sqlite.Store,
	counters winapi.NetworkCounters,
	meter winapi.Metering,
	etw winapi.ETWStream,
	interval time.Duration,
	wfpActive bool,
) *Engine {
	if interval <= 0 {
		interval = 60 * time.Second
	}
	now := time.Now().UTC()
	win, _ := ledger.MonthlyCycle(now, cfg.RenewalDay)
	return &Engine{
		cfg:        cfg,
		store:      store,
		counters:   counters,
		meter:      meter,
		etw:        etw,
		savings:    savings.NewTracker(win.Start.Format("2006-01-02")),
		reconciler: accounting.NewReconciler(),
		burstDet:    burst.NewDetector(burst.DefaultWindow, burst.DefaultThreshold),
		hourlyGuard: hourly.NewGuard(),
		syncAgg:     lansync.NewAggregator(win.Start.Format("2006-01-02")),
		wfpActive:  wfpActive,
		startedAt: time.Now().UTC(),
		interval:  interval,
		healthProbe: func(dataDir string) SystemHealth {
			var h SystemHealth
			if free, err := winapi.FreeDiskBytes(dataDir); err == nil {
				h.DataFreeBytes = free
				h.HasDisk = true
			}
			if mem, err := winapi.ReadSystemMemory(); err == nil {
				h.RAMLoadPct = mem.LoadPct
				h.AvailPhysMB = mem.AvailPhysMB
				h.HasRAM = true
			}
			return h
		},
		trimMem:      winapi.TrimCurrentProcess,
		pidNames:     make(map[uint32]string),
		resolvePIDFn: winapi.ProcessName,
	}
}

// SetDNSProxy attaches an optional fail-open local DNS proxy started with Run.
func (e *Engine) SetDNSProxy(p *dnsproxy.Proxy) {
	e.mu.Lock()
	e.dns = p
	e.mu.Unlock()
}

// SetPACProxy attaches an optional Tier 1.5 video CDN PAC/CONNECT pacer started with Run.
func (e *Engine) SetPACProxy(p *pacproxy.Server) {
	e.mu.Lock()
	e.pac = p
	e.mu.Unlock()
}

// SetFirewall injects a dynamic WFP controller so Engine can apply and release
// outbound filters when quota thresholds or Pause for Games change.
func (e *Engine) SetFirewall(fw winapi.FirewallController) {
	e.mu.Lock()
	e.wfp = fw
	if fw != nil {
		e.wfpActive = true
	}
	e.mu.Unlock()
}

// ClearDynamicFilters removes any dynamic WFP filters currently tracked by Engine.
func (e *Engine) ClearDynamicFilters() {
	e.quicMu.Lock()
	defer e.quicMu.Unlock()
	e.dotMu.Lock()
	defer e.dotMu.Unlock()

	e.mu.Lock()
	fw := e.wfp
	ids := append([]uint64(nil), e.activeFilterIDs...)
	ids = append(ids, e.quicFilterIDs...)
	ids = append(ids, e.dotFilterIDs...)
	e.activeFilterIDs = nil
	e.quicFilterIDs = nil
	e.dotFilterIDs = nil
	e.quicGuardActive = false
	e.mu.Unlock()
	if fw == nil {
		return
	}
	for _, id := range ids {
		_ = fw.DeleteFilter(id)
	}
}

// EnableAutoMTUProbe enables automatic read-only DF-bit path MTU probing and
// reversible PPPoE/FTTH MTU self-healing on startup and network adapter changes.
func (e *Engine) EnableAutoMTUProbe(probe func(ctx context.Context, host string) (int, error)) {
	e.mu.Lock()
	e.mtuProbe = probe
	e.mu.Unlock()
}

// syncQUICGuard arms or removes the crash-safe dynamic WFP UDP/443 block so open
// browsers fall back instantaneously to TCP/HTTP2 with zero restart or TLS MITM.
func (e *Engine) syncQUICGuard() {
	e.quicMu.Lock()
	defer e.quicMu.Unlock()

	e.mu.Lock()
	want := e.cfg.AutoFixQUICEnabled() && !e.pauseForGames
	fw := e.wfp
	existing := e.quicFilterIDs
	if want && len(existing) > 0 {
		e.quicGuardActive = true
		e.mu.Unlock()
		return
	}
	if !want && len(existing) == 0 {
		e.quicGuardActive = false
		e.mu.Unlock()
		return
	}
	if !want {
		e.quicFilterIDs = nil
		e.quicGuardActive = false
		e.mu.Unlock()
		if fw != nil {
			for _, id := range existing {
				_ = fw.DeleteFilter(id)
			}
		}
		return
	}
	e.mu.Unlock()

	if fw == nil {
		return
	}
	qb, ok := fw.(winapi.QUICBlocker)
	if !ok {
		return
	}
	ids, err := qb.BlockQUIC()
	if err != nil {
		e.SetError(fmt.Sprintf("QUIC guard WFP filter failed: %v", err))
		return
	}
	e.mu.Lock()
	// Guard against concurrent pause/disable while BlockQUIC was executing.
	stillWant := e.cfg.AutoFixQUICEnabled() && !e.pauseForGames
	if !stillWant {
		e.mu.Unlock()
		for _, id := range ids {
			_ = fw.DeleteFilter(id)
		}
		return
	}
	e.quicFilterIDs = ids
	e.quicGuardActive = true
	e.mu.Unlock()
}

// syncDoTGuard blocks outbound private DNS-over-TLS (TCP/853) inside the dynamic
// WFP session while FiberSaver's local encrypted DoH proxy is active so apps cannot
// silently leak to an ISP-blackholed resolver. Drops immediately on pause or crash.
func (e *Engine) syncDoTGuard() {
	e.dotMu.Lock()
	defer e.dotMu.Unlock()

	e.mu.Lock()
	want := e.dnsActive && !e.pauseForGames
	fw := e.wfp
	existing := e.dotFilterIDs
	if want && len(existing) > 0 {
		e.mu.Unlock()
		return
	}
	if !want && len(existing) == 0 {
		e.mu.Unlock()
		return
	}
	if !want {
		e.dotFilterIDs = nil
		e.mu.Unlock()
		if fw != nil {
			for _, id := range existing {
				_ = fw.DeleteFilter(id)
			}
		}
		return
	}
	e.mu.Unlock()

	if fw == nil {
		return
	}
	db, ok := fw.(winapi.DoTBlocker)
	if !ok {
		return
	}
	ids, err := db.BlockDoT()
	if err != nil {
		e.SetError(fmt.Sprintf("DoT guard WFP filter failed: %v", err))
		return
	}
	e.mu.Lock()
	stillWant := e.dnsActive && !e.pauseForGames
	if !stillWant {
		e.mu.Unlock()
		for _, id := range ids {
			_ = fw.DeleteFilter(id)
		}
		return
	}
	e.dotFilterIDs = ids
	e.mu.Unlock()
}

func (e *Engine) autoProbeAndHealMTU(ctx context.Context, activeAliases []string, cfg config.Config) {
	defer func() {
		e.mu.Lock()
		e.mtuProbing = false
		e.mu.Unlock()
	}()
	e.mu.Lock()
	probe := e.mtuProbe
	e.mu.Unlock()
	if probe == nil || len(activeAliases) == 0 {
		return
	}

	pCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	detected, err := probe(pCtx, "1.1.1.1")
	if err != nil {
		return
	}
	subs, sErr := winapi.ListSubinterfaceMTUs(pCtx)
	if sErr != nil {
		return
	}
	subByAlias := make(map[string]winapi.SubinterfaceMTU, len(subs))
	for _, s := range subs {
		subByAlias[strings.ToLower(s.Name)] = s
	}

	firstMTU := 0
	mtuBackup := filepath.Join(cfg.DataDir, "backups", "mtu-backup.json")
	for _, alias := range activeAliases {
		sub, ok := subByAlias[strings.ToLower(alias)]
		if !ok {
			continue
		}
		curMTU := sub.MTU
		if curMTU > detected && detected >= winapi.MinSafeMTU && detected < winapi.MaxSafeMTU {
			if _, aErr := winapi.BackupAndApplyMTU(pCtx, alias, detected, mtuBackup); aErr == nil {
				curMTU = detected
			}
		}
		if firstMTU == 0 {
			firstMTU = curMTU
		}
	}
	e.mu.Lock()
	e.pathMTU = detected
	e.adapterMTU = firstMTU
	e.mu.Unlock()
}

// SetDNSFactory registers a builder enabling instant hot-toggle of the DNS proxy.
func (e *Engine) SetDNSFactory(fn func(config.Config) (*dnsproxy.Proxy, error)) {
	e.mu.Lock()
	e.dnsFactory = fn
	e.mu.Unlock()
}

// SetPACFactory registers a builder enabling instant hot-toggle of the Tier 1.5 PAC proxy.
func (e *Engine) SetPACFactory(fn func(config.Config) (*pacproxy.Server, error)) {
	e.mu.Lock()
	e.pacFactory = fn
	e.mu.Unlock()
}

// SetDefender records read-only Microsoft Defender Real-Time Protection state.
func (e *Engine) SetDefender(st winapi.DefenderStatus) {
	e.mu.Lock()
	e.defenderOK = st.RealTimeEnabled
	e.defenderWarn = st.Warning
	e.mu.Unlock()
}

// SetHVCI records the Windows Memory Integrity pre-flight state for status reporting.
func (e *Engine) SetHVCI(enabled bool) {
	e.mu.Lock()
	e.hvciOn = enabled
	e.mu.Unlock()
}

// Run starts optional live ETW attribution and ticks GetIfTable2 reconciliation
// into SQLite WAL until ctx is cancelled.
func (e *Engine) Run(ctx context.Context) {
	e.mu.Lock()
	e.runCtx = ctx
	dnsSrv := e.dns
	pacSrv := e.pac
	e.mu.Unlock()
	if pacSrv != nil {
		_ = e.startPAC(ctx, pacSrv)
	}
	if dnsSrv != nil {
		_ = e.startDNS(ctx, dnsSrv)
	}
	e.syncQUICGuard()
	e.syncDoTGuard()

	if e.cfg.LANSyncEnabled && len(strings.TrimSpace(e.cfg.LANSyncToken)) >= lansync.MinTokenBytes && e.syncAgg != nil {
		token := e.cfg.LANSyncToken
		devID := e.resolvedDeviceID(e.cfg.DeviceID)
		go func() {
			_ = lansync.ServeUDP(ctx, lansync.DefaultPort, token, e.syncAgg)
		}()
		go func() {
			t := time.NewTicker(lansync.DefaultInterval)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					e.mu.Lock()
					usedNow := e.lastUsedBytes
					renDay := e.cfg.RenewalDay
					e.mu.Unlock()
					win, _ := ledger.MonthlyCycle(time.Now().UTC(), renDay)
					_ = lansync.BroadcastOnce(lansync.DefaultPort, token, lansync.Packet{
						DeviceID:  devID,
						CycleKey:  win.Start.Format("2006-01-02"),
						UsedBytes: usedNow,
						UnixSec:   time.Now().UTC().Unix(),
					})
				}
			}
		}()
	}

	if e.etw != nil {
		go func() {
			e.mu.Lock()
			e.etwActive = true
			e.mu.Unlock()
			err := e.etw.Start(ctx, func(ev accounting.PacketEvent) {
				// Reconciler uses its own tiny recMu so ETW bursts never contend with e.mu.
				e.recordPIDName(ev.PID)
				e.reconciler.Record(ev)
			})
			e.mu.Lock()
			e.etwActive = false
			if err != nil && ctx.Err() == nil {
				e.setCompErrorLocked("etw", fmt.Sprintf("ETW unavailable (using NIC totals): %v", err))
			} else if err == nil {
				e.setCompErrorLocked("etw", "")
			}
			e.mu.Unlock()
		}()
	}

	e.takeSnapshot(ctx)
	debug.FreeOSMemory()

	ticker := time.NewTicker(e.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			// Persist final usage and live savings counters on graceful stop/restart.
			shCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			e.takeSnapshot(shCtx)
			cancel()
			e.bgWG.Wait()
			return
		case <-ticker.C:
			e.takeSnapshot(ctx)
		}
	}
}

// HandleIPC processes an IPC request assuming an unprivileged caller (fail closed).
func (e *Engine) HandleIPC(req ipc.Request) ipc.Response {
	return e.HandleIPCWithAuth(req, false)
}

// SetEventLogger attaches an optional local structured event sink (used by dev builds).
// Leaving it unset keeps release paths allocation-free.
func (e *Engine) SetEventLogger(fn func(level, component, event string, fields map[string]any)) {
	e.mu.Lock()
	e.eventLog = fn
	e.mu.Unlock()
}

func (e *Engine) logEvent(level, component, event string, fields map[string]any) {
	e.mu.Lock()
	fn := e.eventLog
	e.mu.Unlock()
	if fn != nil {
		fn(level, component, event, fields)
	}
}

// HandleIPCWithAuth processes one local Named Pipe request, requiring an
// elevated SYSTEM or Administrators caller for state-mutating verbs.
func (e *Engine) HandleIPCWithAuth(req ipc.Request, callerAdmin bool) ipc.Response {
	resp := e.handleIPCWithAuth(req, callerAdmin)
	if req.Cmd != "status" && req.Cmd != "top_processes" {
		level := "info"
		if !resp.OK {
			level = "warn"
		}
		fields := map[string]any{"cmd": req.Cmd, "admin": callerAdmin, "ok": resp.OK}
		if req.Profile != "" {
			fields["profile"] = req.Profile
		}
		if req.Host != "" {
			fields["host"] = req.Host
		}
		if resp.Error != "" {
			fields["error"] = resp.Error
		}
		e.logEvent(level, "ipc", "ipc_cmd", fields)
	}
	return resp
}

func (e *Engine) handleIPCWithAuth(req ipc.Request, callerAdmin bool) ipc.Response {
	switch req.Cmd {
	case "status":
		st := e.statusPayload()
		return ipc.Response{OK: true, Status: &st}

	case "snapshot":
		e.mu.Lock()
		dnsSrv := e.dns
		allowReset := callerAdmin || time.Since(e.lastDNSReset) > 5*time.Second
		if dnsSrv != nil && allowReset {
			e.lastDNSReset = time.Now()
		}
		e.mu.Unlock()
		if dnsSrv != nil && allowReset {
			dnsSrv.ResetConnections()
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		e.takeSnapshot(ctx)
		cancel()
		st := e.statusPayload()
		return ipc.Response{OK: true, Status: &st}

	case "pause_games":
		if !callerAdmin {
			return ipc.Response{OK: false, Error: "administrator privileges required for pause_games"}
		}
		if req.Value == nil {
			return ipc.Response{OK: false, Error: "pause_games requires boolean value"}
		}
		e.mu.Lock()
		e.pauseForGames = *req.Value
		pausedNow := e.pauseForGames
		if pausedNow {
			e.burstAlert = nil
		}
		dnsSrv := e.dns
		studyOn := e.cfg.StudyMode
		pacSrv := e.pac
		baseCap := e.cfg.PACCapMbps
		usedNow := e.lastUsedBytes
		capBytes := e.cfg.CapBytes()
		e.mu.Unlock()
		if dnsSrv != nil {
			if !pausedNow && studyOn {
				dnsSrv.SetExtraBlocked(dnsfilter.StudyModeDomains)
			} else {
				dnsSrv.SetExtraBlocked(nil)
			}
		}
		if pausedNow {
			e.ClearDynamicFilters()
			if pacSrv != nil {
				_ = pacSrv.SetCapMbps(100.0)
				_ = pacSrv.SetBulkCapMbps(100.0)
			}
		} else if pacSrv != nil && baseCap > 0 {
			_ = pacSrv.SetCapMbps(e.computeEffectiveVideoCap(time.Now().UTC(), usedNow))
			_ = pacSrv.SetBulkCapMbps(e.computeEffectiveBulkCap())
		}
		_ = capBytes
		e.syncQUICGuard()
		e.syncDoTGuard()
		st := e.statusPayload()
		return ipc.Response{OK: true, Status: &st}

	case "set_quic_guard":
		if !callerAdmin {
			return ipc.Response{OK: false, Error: "administrator privileges required for set_quic_guard"}
		}
		if req.Value == nil {
			return ipc.Response{OK: false, Error: "set_quic_guard requires boolean value"}
		}
		v := *req.Value
		e.cfgMu.Lock()
		e.mu.Lock()
		cfgCopy := e.cfg
		cfgCopy.AutoFixQUIC = &v
		dataDir := cfgCopy.DataDir
		e.mu.Unlock()
		if err := config.Save(filepath.Join(dataDir, "config.json"), cfgCopy); err != nil {
			e.cfgMu.Unlock()
			return ipc.Response{OK: false, Error: fmt.Sprintf("save auto_fix_quic: %v", err)}
		}
		e.mu.Lock()
		e.cfg = cfgCopy
		e.lastAdapterSig = "" // force re-probe on next snapshot when re-enabled
		e.mu.Unlock()
		e.cfgMu.Unlock()
		e.syncQUICGuard()
		st := e.statusPayload()
		return ipc.Response{OK: true, Status: &st}

	case "set_dns":
		if !callerAdmin {
			return ipc.Response{OK: false, Error: "administrator privileges required for set_dns"}
		}
		if req.Value == nil {
			return ipc.Response{OK: false, Error: "set_dns requires boolean value"}
		}
		want := *req.Value
		e.cfgMu.Lock()
		e.mu.Lock()
		prevCfg := e.cfg
		cfgCopy := e.cfg
		cfgCopy.DNSEnabled = want
		if !want {
			cfgCopy.LANDNSEnabled = false
		}
		runCtx := e.runCtx
		dnsFac := e.dnsFactory
		e.mu.Unlock()
		cfgPath := filepath.Join(cfgCopy.DataDir, "config.json")
		if err := config.Save(cfgPath, cfgCopy); err != nil {
			e.cfgMu.Unlock()
			return ipc.Response{OK: false, Error: fmt.Sprintf("save dns config: %v", err)}
		}
		if want && runCtx != nil && dnsFac != nil {
			newSrv, dErr := dnsFac(cfgCopy)
			if dErr != nil {
				_ = config.Save(cfgPath, prevCfg)
				e.cfgMu.Unlock()
				e.setCompError("dns", fmt.Sprintf("DNS proxy start failed: %v", dErr))
				return ipc.Response{OK: false, Error: fmt.Sprintf("start DNS proxy: %v", dErr)}
			}
			e.stopDNSAndWait()
			if sErr := e.startDNS(runCtx, newSrv); sErr != nil {
				// Restore previous running DNS proxy best-effort on bind failure.
				if prevCfg.DNSEnabled {
					if restoreSrv, rErr := dnsFac(prevCfg); rErr == nil {
						_ = e.startDNS(runCtx, restoreSrv)
					}
				}
				_ = config.Save(cfgPath, prevCfg)
				e.cfgMu.Unlock()
				e.setCompError("dns", fmt.Sprintf("DNS proxy bind failed: %v", sErr))
				e.syncDoTGuard()
				return ipc.Response{OK: false, Error: fmt.Sprintf("DNS bind failed: %v", sErr)}
			}
			e.mu.Lock()
			e.cfg = cfgCopy
			e.mu.Unlock()
			e.clearCompError("dns")
		} else if !want {
			e.mu.Lock()
			e.cfg = cfgCopy
			e.prevDNSEnabled = nil
			e.prevDNSListen = ""
			e.mu.Unlock()
			e.stopDNSAndWait()
			e.clearCompError("dns")
			e.clearCompError("lan_dns")
		} else {
			e.mu.Lock()
			e.cfg = cfgCopy
			e.mu.Unlock()
			e.setCompError("dns", "DNS preference saved; restart FiberSaver service to apply")
		}
		e.cfgMu.Unlock()
		e.syncDoTGuard()
		st := e.statusPayload()
		return ipc.Response{OK: true, Status: &st}

	case "set_pac":
		if !callerAdmin {
			return ipc.Response{OK: false, Error: "administrator privileges required for set_pac"}
		}
		if req.Value == nil {
			return ipc.Response{OK: false, Error: "set_pac requires boolean value"}
		}
		want := *req.Value
		e.cfgMu.Lock()
		e.pacReloadMu.Lock()
		e.mu.Lock()
		prevCfg := e.cfg
		cfgCopy := e.cfg
		cfgCopy.PACEnabled = want
		if cfgCopy.PACListenAddr == "" {
			cfgCopy.PACListenAddr = pacproxy.DefaultListenAddr
		}
		if cfgCopy.PACCapMbps <= 0 {
			cfgCopy.PACCapMbps = pacproxy.DefaultCapMbps
		}
		runCtx := e.runCtx
		pacFac := e.pacFactory
		e.mu.Unlock()
		cfgPath := filepath.Join(cfgCopy.DataDir, "config.json")
		if err := config.Save(cfgPath, cfgCopy); err != nil {
			e.pacReloadMu.Unlock()
			e.cfgMu.Unlock()
			return ipc.Response{OK: false, Error: fmt.Sprintf("save PAC config: %v", err)}
		}
		if want && runCtx != nil && pacFac != nil {
			newSrv, pErr := pacFac(cfgCopy)
			if pErr != nil {
				_ = config.Save(cfgPath, prevCfg)
				e.pacReloadMu.Unlock()
				e.cfgMu.Unlock()
				e.setCompError("pac", fmt.Sprintf("PAC pacer start failed: %v", pErr))
				return ipc.Response{OK: false, Error: fmt.Sprintf("start PAC pacer: %v", pErr)}
			}
			e.stopPACAndWait()
			if sErr := e.startPAC(runCtx, newSrv); sErr != nil {
				if prevCfg.PACEnabled {
					if restoreSrv, rErr := pacFac(prevCfg); rErr == nil {
						_ = e.startPAC(runCtx, restoreSrv)
					}
				}
				_ = config.Save(cfgPath, prevCfg)
				e.pacReloadMu.Unlock()
				e.cfgMu.Unlock()
				e.setCompError("pac", fmt.Sprintf("PAC pacer bind failed: %v", sErr))
				return ipc.Response{OK: false, Error: fmt.Sprintf("PAC bind failed: %v", sErr)}
			}
			e.mu.Lock()
			e.cfg = cfgCopy
			usedNow := e.lastUsedBytes
			paused := e.pauseForGames
			e.mu.Unlock()
			e.clearCompError("pac")
			if !paused {
				_ = newSrv.SetCapMbps(e.computeEffectiveVideoCap(time.Now().UTC(), usedNow))
			}
		} else if !want {
			e.mu.Lock()
			e.cfg = cfgCopy
			prevCancel := e.pacCancel
			e.pacCancel = nil
			e.pacActive = false
			e.pac = nil
			e.mu.Unlock()
			e.clearCompError("pac")
			if prevCancel != nil {
				prevCancel()
			}
		} else {
			e.mu.Lock()
			e.cfg = cfgCopy
			e.mu.Unlock()
			e.setCompError("pac", "Video pacer preference saved; restart FiberSaver service to apply")
		}
		e.pacReloadMu.Unlock()
		e.cfgMu.Unlock()
		st := e.statusPayload()
		return ipc.Response{OK: true, Status: &st}

	case "set_pac_cap":
		if !callerAdmin {
			return ipc.Response{OK: false, Error: "administrator privileges required for set_pac_cap"}
		}
		if math.IsNaN(req.Mbps) || math.IsInf(req.Mbps, 0) || req.Mbps <= 0 || req.Mbps > 1000 {
			return ipc.Response{OK: false, Error: "set_pac_cap requires mbps between 0 and 1000"}
		}
		e.cfgMu.Lock()
		e.mu.Lock()
		cfgCopy := e.cfg
		cfgCopy.PACCapMbps = req.Mbps
		dataDir := cfgCopy.DataDir
		e.mu.Unlock()
		if err := config.Save(filepath.Join(dataDir, "config.json"), cfgCopy); err != nil {
			e.cfgMu.Unlock()
			return ipc.Response{OK: false, Error: fmt.Sprintf("save PAC cap: %v", err)}
		}
		e.mu.Lock()
		e.cfg = cfgCopy
		pacSrv := e.pac
		paused := e.pauseForGames
		usedNow := e.lastUsedBytes
		e.mu.Unlock()
		e.cfgMu.Unlock()
		// Respect active game pause, hourly brake, schedule, and mobile hotspot caps.
		if pacSrv != nil && !paused {
			_ = pacSrv.SetCapMbps(e.computeEffectiveVideoCap(time.Now().UTC(), usedNow))
		}
		st := e.statusPayload()
		return ipc.Response{OK: true, Status: &st}

	case "set_cap_gb":
		if !callerAdmin {
			return ipc.Response{OK: false, Error: "administrator privileges required for set_cap_gb"}
		}
		if math.IsNaN(req.CapGB) || math.IsInf(req.CapGB, 0) || req.CapGB < 0.1 || req.CapGB > 100000 {
			return ipc.Response{OK: false, Error: "set_cap_gb requires cap_gb between 0.1 and 100000"}
		}
		e.cfgMu.Lock()
		e.mu.Lock()
		cfgCopy := e.cfg
		cfgCopy.CapGB = req.CapGB
		dataDir := cfgCopy.DataDir
		e.mu.Unlock()
		if err := config.Save(filepath.Join(dataDir, "config.json"), cfgCopy); err != nil {
			e.cfgMu.Unlock()
			return ipc.Response{OK: false, Error: fmt.Sprintf("save cap_gb: %v", err)}
		}
		e.mu.Lock()
		e.cfg = cfgCopy
		pacSrv := e.pac
		usedNow := e.lastUsedBytes
		paused := e.pauseForGames
		baseCap := e.cfg.PACCapMbps
		e.mu.Unlock()
		e.cfgMu.Unlock()
		if pacSrv != nil && baseCap > 0 && !paused {
			_ = pacSrv.SetCapMbps(e.computeEffectiveVideoCap(time.Now().UTC(), usedNow))
		}
		st := e.statusPayload()
		return ipc.Response{OK: true, Status: &st}

	case "set_renewal_day":
		if !callerAdmin {
			return ipc.Response{OK: false, Error: "administrator privileges required for set_renewal_day"}
		}
		if req.RenewalDay < 1 || req.RenewalDay > 31 {
			return ipc.Response{OK: false, Error: "set_renewal_day requires renewal_day between 1 and 31"}
		}
		now := time.Now().UTC()
		win, err := ledger.MonthlyCycle(now, req.RenewalDay)
		if err != nil {
			return ipc.Response{OK: false, Error: err.Error()}
		}
		e.cfgMu.Lock()
		e.mu.Lock()
		cfgCopy := e.cfg
		cfgCopy.RenewalDay = req.RenewalDay
		dataDir := cfgCopy.DataDir
		e.mu.Unlock()
		if err := config.Save(filepath.Join(dataDir, "config.json"), cfgCopy); err != nil {
			e.cfgMu.Unlock()
			return ipc.Response{OK: false, Error: fmt.Sprintf("save renewal_day: %v", err)}
		}
		e.mu.Lock()
		e.cfg = cfgCopy
		pacSrv := e.pac
		paused := e.pauseForGames
		baseCap := e.cfg.PACCapMbps
		usedNow := e.lastUsedBytes
		e.hourlyStatus = hourly.Status{}
		e.mu.Unlock()
		e.cfgMu.Unlock()
		e.hourlyMu.Lock()
		e.hourlyGuard = hourly.NewGuard()
		e.hourlyMu.Unlock()
		if e.store != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			total, tErr := e.store.TotalBetween(ctx, win.Start, win.End)
			if tErr == nil {
				usedNow = total
				e.mu.Lock()
				e.lastUsedBytes = total
				e.mu.Unlock()
			}
			e.savings.RollCycle(win.Start.Format("2006-01-02"))
			if rawSav, mErr := e.savings.SaveJSON(); mErr == nil {
				if sErr := e.store.SetMeta(ctx, metaSavingsCycle, rawSav); sErr == nil {
					e.mu.Lock()
					e.lastSavedSavJSON = rawSav
					e.mu.Unlock()
				}
			}
			cancel()
		} else {
			e.savings.RollCycle(win.Start.Format("2006-01-02"))
		}
		if pacSrv != nil && baseCap > 0 && !paused {
			_ = pacSrv.SetCapMbps(e.computeEffectiveVideoCap(now, usedNow))
		}
		st := e.statusPayload()
		return ipc.Response{OK: true, Status: &st}

	case "set_isp_used_gb":
		if !callerAdmin {
			return ipc.Response{OK: false, Error: "administrator privileges required for set_isp_used_gb"}
		}
		if math.IsNaN(req.ISPUsedGB) || math.IsInf(req.ISPUsedGB, 0) || req.ISPUsedGB < 0 || req.ISPUsedGB > 100000 {
			return ipc.Response{OK: false, Error: "set_isp_used_gb requires isp_used_gb between 0 and 100000"}
		}
		now := time.Now().UTC()
		e.cfgMu.Lock()
		e.mu.Lock()
		cfgCopy := e.cfg
		win, _ := ledger.MonthlyCycle(now, cfgCopy.RenewalDay)
		cycleKey := win.Start.Format("2006-01-02")
		usedNow := e.lastUsedBytes
		e.mu.Unlock()
		var peerBytes int64
		if e.syncAgg != nil {
			peerBytes, _ = e.syncAgg.Summary(e.resolvedDeviceID(cfgCopy.DeviceID))
		}
		trackedTotal := usedNow + peerBytes
		ispBytes := int64(req.ISPUsedGB * 1_000_000_000)
		off, err := budget.ComputeOffset(ispBytes, trackedTotal)
		if err != nil {
			e.cfgMu.Unlock()
			return ipc.Response{OK: false, Error: err.Error()}
		}
		cfgCopy.HouseholdOffsetBytes = off
		cfgCopy.HouseholdOffsetCycle = cycleKey
		dataDir := cfgCopy.DataDir
		if err := config.Save(filepath.Join(dataDir, "config.json"), cfgCopy); err != nil {
			e.cfgMu.Unlock()
			return ipc.Response{OK: false, Error: fmt.Sprintf("save household offset: %v", err)}
		}
		snap := familyguard.SnapshotFromSync(now, cycleKey, ispBytes, trackedTotal)
		e.recordFamilySnapshot(snap)
		e.mu.Lock()
		e.cfg = cfgCopy
		pacSrv := e.pac
		paused := e.pauseForGames
		baseCap := e.cfg.PACCapMbps
		e.mu.Unlock()
		e.cfgMu.Unlock()
		if pacSrv != nil && baseCap > 0 && !paused {
			_ = pacSrv.SetCapMbps(e.computeEffectiveVideoCap(now, usedNow))
		}
		st := e.statusPayload()
		return ipc.Response{OK: true, Status: &st}

	case "set_lan_dns":
		if !callerAdmin {
			return ipc.Response{OK: false, Error: "administrator privileges required for set_lan_dns"}
		}
		if req.Value == nil {
			return ipc.Response{OK: false, Error: "set_lan_dns requires boolean value"}
		}
		want := *req.Value
		e.cfgMu.Lock()
		e.mu.Lock()
		prevCfg := e.cfg
		cfgCopy := e.cfg
		cfgCopy.LANDNSEnabled = want
		nextPrevEn := e.prevDNSEnabled
		nextPrevListen := e.prevDNSListen
		if want {
			if !prevCfg.LANDNSEnabled {
				en := prevCfg.DNSEnabled
				nextPrevEn = &en
				nextPrevListen = prevCfg.DNSListenAddr
			}
			cfgCopy.DNSEnabled = true
			cfgCopy.DNSListenAddr = "0.0.0.0:53"
		} else {
			if nextPrevEn != nil {
				cfgCopy.DNSEnabled = *nextPrevEn
				nextPrevEn = nil
			}
			if nextPrevListen != "" {
				cfgCopy.DNSListenAddr = nextPrevListen
				nextPrevListen = ""
			} else if cfgCopy.DNSListenAddr == "0.0.0.0:53" {
				cfgCopy.DNSListenAddr = "127.0.0.1:53"
			}
		}
		runCtx := e.runCtx
		dnsFac := e.dnsFactory
		e.mu.Unlock()
		cfgPath := filepath.Join(cfgCopy.DataDir, "config.json")
		if err := config.Save(cfgPath, cfgCopy); err != nil {
			e.cfgMu.Unlock()
			return ipc.Response{OK: false, Error: fmt.Sprintf("save lan dns config: %v", err)}
		}
		if runCtx != nil && dnsFac != nil {
			e.stopDNSAndWait()
			if cfgCopy.DNSEnabled {
				newSrv, dErr := dnsFac(cfgCopy)
				if dErr != nil {
					if prevCfg.DNSEnabled {
						if restoreSrv, rErr := dnsFac(prevCfg); rErr == nil {
							_ = e.startDNS(runCtx, restoreSrv)
						}
					}
					_ = config.Save(cfgPath, prevCfg)
					e.cfgMu.Unlock()
					e.setCompError("lan_dns", fmt.Sprintf("LAN DNS proxy init failed: %v", dErr))
					e.syncDoTGuard()
					return ipc.Response{OK: false, Error: fmt.Sprintf("init LAN DNS proxy: %v", dErr)}
				}
				if sErr := e.startDNS(runCtx, newSrv); sErr != nil {
					if prevCfg.DNSEnabled {
						if restoreSrv, rErr := dnsFac(prevCfg); rErr == nil {
							_ = e.startDNS(runCtx, restoreSrv)
						}
					}
					_ = config.Save(cfgPath, prevCfg)
					e.cfgMu.Unlock()
					e.setCompError("lan_dns", fmt.Sprintf("LAN DNS bind failed: %v", sErr))
					e.syncDoTGuard()
					return ipc.Response{OK: false, Error: fmt.Sprintf("LAN DNS bind failed: %v", sErr)}
				}
			}
			e.clearCompError("lan_dns")
		} else {
			e.setCompError("lan_dns", "Family Router DNS preference saved; restart FiberSaver service to apply")
		}
		e.mu.Lock()
		e.cfg = cfgCopy
		e.prevDNSEnabled = nextPrevEn
		e.prevDNSListen = nextPrevListen
		e.mu.Unlock()
		e.cfgMu.Unlock()
		e.syncDoTGuard()
		st := e.statusPayload()
		return ipc.Response{OK: true, Status: &st}

	case "set_auto_quality":
		if !callerAdmin {
			return ipc.Response{OK: false, Error: "administrator privileges required for set_auto_quality"}
		}
		if req.Value == nil {
			return ipc.Response{OK: false, Error: "set_auto_quality requires boolean value"}
		}
		e.cfgMu.Lock()
		e.mu.Lock()
		cfgCopy := e.cfg
		cfgCopy.AutoQuality = *req.Value
		dataDir := cfgCopy.DataDir
		e.mu.Unlock()
		if err := config.Save(filepath.Join(dataDir, "config.json"), cfgCopy); err != nil {
			e.cfgMu.Unlock()
			return ipc.Response{OK: false, Error: fmt.Sprintf("save auto_quality: %v", err)}
		}
		e.mu.Lock()
		e.cfg = cfgCopy
		pacSrv := e.pac
		paused := e.pauseForGames
		usedNow := e.lastUsedBytes
		e.mu.Unlock()
		e.cfgMu.Unlock()
		if pacSrv != nil && !paused {
			_ = pacSrv.SetCapMbps(e.computeEffectiveVideoCap(time.Now().UTC(), usedNow))
		}
		st := e.statusPayload()
		return ipc.Response{OK: true, Status: &st}

	case "set_study_mode":
		if !callerAdmin {
			return ipc.Response{OK: false, Error: "administrator privileges required for set_study_mode"}
		}
		if req.Value == nil {
			return ipc.Response{OK: false, Error: "set_study_mode requires boolean value"}
		}
		on := *req.Value
		e.cfgMu.Lock()
		e.mu.Lock()
		cfgCopy := e.cfg
		cfgCopy.StudyMode = on
		dataDir := cfgCopy.DataDir
		e.mu.Unlock()
		if err := config.Save(filepath.Join(dataDir, "config.json"), cfgCopy); err != nil {
			e.cfgMu.Unlock()
			return ipc.Response{OK: false, Error: fmt.Sprintf("save study_mode: %v", err)}
		}
		e.mu.Lock()
		e.cfg = cfgCopy
		dnsSrv := e.dns
		paused := e.pauseForGames
		e.mu.Unlock()
		e.cfgMu.Unlock()
		if dnsSrv != nil {
			if on && !paused {
				dnsSrv.SetExtraBlocked(dnsfilter.StudyModeDomains)
			} else {
				dnsSrv.SetExtraBlocked(nil)
			}
		}
		st := e.statusPayload()
		return ipc.Response{OK: true, Status: &st}

	case "set_social_video":
		if !callerAdmin {
			return ipc.Response{OK: false, Error: "administrator privileges required for set_social_video"}
		}
		if req.Value == nil {
			return ipc.Response{OK: false, Error: "set_social_video requires boolean value"}
		}
		on := *req.Value
		e.cfgMu.Lock()
		e.mu.Lock()
		prevCfg := e.cfg
		cfgCopy := e.cfg
		cfgCopy.SocialVideo = on
		dataDir := cfgCopy.DataDir
		e.mu.Unlock()
		cfgPath := filepath.Join(dataDir, "config.json")
		if err := config.Save(cfgPath, cfgCopy); err != nil {
			e.cfgMu.Unlock()
			return ipc.Response{OK: false, Error: fmt.Sprintf("save social_video: %v", err)}
		}
		if err := e.reloadPAC(cfgCopy); err != nil {
			_ = config.Save(cfgPath, prevCfg)
			if prevCfg.PACEnabled {
				_ = e.restorePAC(prevCfg)
			}
			e.cfgMu.Unlock()
			e.setCompError("pac", fmt.Sprintf("PAC reload failed: %v", err))
			return ipc.Response{OK: false, Error: fmt.Sprintf("PAC reload failed: %v", err)}
		}
		e.mu.Lock()
		e.cfg = cfgCopy
		e.cachedSugHostsAt = time.Time{}
		e.mu.Unlock()
		e.cfgMu.Unlock()
		e.clearCompError("pac")
		st := e.statusPayload()
		return ipc.Response{OK: true, Status: &st}

	case "approve_video_host":
		if !callerAdmin {
			return ipc.Response{OK: false, Error: "administrator privileges required for approve_video_host"}
		}
		host := strings.ToLower(strings.Trim(strings.TrimSpace(req.Host), "."))
		if !autocover.SafeVideoHost(host) {
			return ipc.Response{OK: false, Error: fmt.Sprintf("host %q is not eligible for video pacing", req.Host)}
		}
		e.cfgMu.Lock()
		e.mu.Lock()
		prevCfg := e.cfg
		cfgCopy := e.cfg
		for _, existing := range cfgCopy.CustomVideoDomains {
			if strings.EqualFold(existing, host) {
				e.mu.Unlock()
				e.cfgMu.Unlock()
				st := e.statusPayload()
				return ipc.Response{OK: true, Status: &st}
			}
		}
		cfgCopy.CustomVideoDomains = append(append([]string(nil), cfgCopy.CustomVideoDomains...), host)
		dataDir := cfgCopy.DataDir
		e.mu.Unlock()
		cfgPath := filepath.Join(dataDir, "config.json")
		if err := config.Save(cfgPath, cfgCopy); err != nil {
			e.cfgMu.Unlock()
			return ipc.Response{OK: false, Error: fmt.Sprintf("save custom video host: %v", err)}
		}
		if err := e.reloadPAC(cfgCopy); err != nil {
			_ = config.Save(cfgPath, prevCfg)
			if prevCfg.PACEnabled {
				_ = e.restorePAC(prevCfg)
			}
			e.cfgMu.Unlock()
			e.setCompError("pac", fmt.Sprintf("PAC reload failed: %v", err))
			return ipc.Response{OK: false, Error: fmt.Sprintf("PAC reload failed: %v", err)}
		}
		e.mu.Lock()
		e.cfg = cfgCopy
		e.cachedSugHostsAt = time.Time{}
		e.mu.Unlock()
		e.cfgMu.Unlock()
		e.clearCompError("pac")
		st := e.statusPayload()
		return ipc.Response{OK: true, Status: &st}

	case "set_hourly_cap_gb":
		if !callerAdmin {
			return ipc.Response{OK: false, Error: "administrator privileges required for set_hourly_cap_gb"}
		}
		if req.HourlyCapGB == nil {
			return ipc.Response{OK: false, Error: "set_hourly_cap_gb requires hourly_cap_gb"}
		}
		val := *req.HourlyCapGB
		if math.IsNaN(val) || math.IsInf(val, 0) || val < 0 || val > 500 {
			return ipc.Response{OK: false, Error: "hourly_cap_gb must be between 0 (off) and 500"}
		}
		e.cfgMu.Lock()
		e.mu.Lock()
		cfgCopy := e.cfg
		cfgCopy.HourlyCapGB = val
		dataDir := cfgCopy.DataDir
		e.mu.Unlock()
		if err := config.Save(filepath.Join(dataDir, "config.json"), cfgCopy); err != nil {
			e.cfgMu.Unlock()
			return ipc.Response{OK: false, Error: fmt.Sprintf("save hourly_cap_gb: %v", err)}
		}
		e.mu.Lock()
		e.cfg = cfgCopy
		usedNow := e.lastUsedBytes
		pacSrv := e.pac
		paused := e.pauseForGames
		tierNow := e.networkTier
		e.mu.Unlock()
		e.cfgMu.Unlock()
		e.hourlyMu.Lock()
		if e.hourlyGuard != nil {
			_, effHourly := autocover.AutoTightenTargets(tierNow, cfgCopy.PACCapMbps, val)
			hSt := e.hourlyGuard.Record(time.Now().UTC(), usedNow, effHourly, "")
			e.mu.Lock()
			e.hourlyStatus = hSt
			e.mu.Unlock()
		}
		e.hourlyMu.Unlock()
		if pacSrv != nil && !paused {
			_ = pacSrv.SetCapMbps(e.computeEffectiveVideoCap(time.Now().UTC(), usedNow))
		}
		st := e.statusPayload()
		return ipc.Response{OK: true, Status: &st}

	case "set_profile":
		if !callerAdmin {
			return ipc.Response{OK: false, Error: "administrator privileges required for set_profile"}
		}
		prof := strings.ToLower(strings.TrimSpace(req.Profile))
		e.cfgMu.Lock()
		e.mu.Lock()
		prevCfg := e.cfg
		cfgCopy := e.cfg
		prevSocial := cfgCopy.SocialVideo
		e.mu.Unlock()
		switch prof {
		case "max-saver":
			cfgCopy.Profile = prof
			cfgCopy.PACCapMbps = budget.CapMbps480p // Smooth default; tightens to 360p on hotspot or when budget warns
			cfgCopy.HourlyCapGB = 3.0
			cfgCopy.AutoQuality = true
			cfgCopy.SocialVideo = true
			cfgCopy.StudyMode = false
			cfgCopy.DNSBlocklistPreset = "hagezi-pro-plus"
		case "we-home":
			cfgCopy.Profile = prof
			cfgCopy.PACCapMbps = budget.CapMbps480p
			cfgCopy.HourlyCapGB = 3.0
			cfgCopy.AutoQuality = true
			cfgCopy.StudyMode = false
		case "vodafone-hotspot":
			cfgCopy.Profile = prof
			cfgCopy.PACCapMbps = budget.CapMbps360p
			cfgCopy.HourlyCapGB = 1.5
			cfgCopy.AutoQuality = true
			cfgCopy.SocialVideo = true
			cfgCopy.StudyMode = false
		case "study":
			cfgCopy.Profile = prof
			cfgCopy.PACCapMbps = budget.CapMbps240p
			cfgCopy.HourlyCapGB = 1.5
			cfgCopy.AutoQuality = false
			cfgCopy.StudyMode = true
		case "balanced":
			cfgCopy.Profile = prof
			cfgCopy.PACCapMbps = budget.CapMbps720p
			cfgCopy.HourlyCapGB = 3.0
			cfgCopy.AutoQuality = false
			cfgCopy.SocialVideo = false
			cfgCopy.StudyMode = false
		default:
			e.cfgMu.Unlock()
			return ipc.Response{OK: false, Error: fmt.Sprintf("unknown profile %q", req.Profile)}
		}
		if err := config.Save(filepath.Join(cfgCopy.DataDir, "config.json"), cfgCopy); err != nil {
			e.cfgMu.Unlock()
			return ipc.Response{OK: false, Error: fmt.Sprintf("save profile: %v", err)}
		}
		e.mu.Lock()
		e.cfg = cfgCopy
		dnsSrv := e.dns
		pacSrv := e.pac
		paused := e.pauseForGames
		usedNow := e.lastUsedBytes
		tierNow := e.networkTier
		e.mu.Unlock()
		if dnsSrv != nil {
			if cfgCopy.StudyMode && !paused {
				dnsSrv.SetExtraBlocked(dnsfilter.StudyModeDomains)
			} else {
				dnsSrv.SetExtraBlocked(nil)
			}
		}
		if prevSocial != cfgCopy.SocialVideo {
			if err := e.reloadPAC(cfgCopy); err != nil {
				_ = config.Save(filepath.Join(prevCfg.DataDir, "config.json"), prevCfg)
				e.mu.Lock()
				e.cfg = prevCfg
				e.mu.Unlock()
				if dnsSrv != nil {
					if prevCfg.StudyMode && !paused {
						dnsSrv.SetExtraBlocked(dnsfilter.StudyModeDomains)
					} else {
						dnsSrv.SetExtraBlocked(nil)
					}
				}
				if prevCfg.PACEnabled {
					_ = e.restorePAC(prevCfg)
				}
				e.cfgMu.Unlock()
				e.setCompError("pac", fmt.Sprintf("PAC reload failed: %v", err))
				return ipc.Response{OK: false, Error: fmt.Sprintf("PAC reload failed: %v", err)}
			}
		} else if pacSrv != nil && !paused {
			_ = pacSrv.SetCapMbps(e.computeEffectiveVideoCap(time.Now().UTC(), usedNow))
		}
		// Record hourly guard only after reloadPAC succeeds so failed profile switches never mutate brake state.
		e.hourlyMu.Lock()
		if e.hourlyGuard != nil {
			_, effHourly := autocover.AutoTightenTargets(tierNow, cfgCopy.PACCapMbps, cfgCopy.HourlyCapGB)
			hSt := e.hourlyGuard.Record(time.Now().UTC(), usedNow, effHourly, "")
			e.mu.Lock()
			e.hourlyStatus = hSt
			e.mu.Unlock()
		}
		e.hourlyMu.Unlock()
		e.mu.Lock()
		e.cachedSugHostsAt = time.Time{}
		e.mu.Unlock()
		e.cfgMu.Unlock()
		st := e.statusPayload()
		return ipc.Response{OK: true, Status: &st}

	case "top_processes":
		now := time.Now().UTC()
		e.mu.Lock()
		renewalDay := e.cfg.RenewalDay
		e.mu.Unlock()
		win, err := ledger.MonthlyCycle(now, renewalDay)
		if err != nil {
			return ipc.Response{OK: false, Error: err.Error()}
		}
		if e.store == nil {
			return ipc.Response{OK: false, Error: "usage store unavailable"}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		rows, err := e.store.TopProcesses(ctx, win.Start, win.End, 60)
		if err != nil {
			return ipc.Response{OK: false, Error: err.Error()}
		}
		svcOwners := winapi.ServiceOwnersByPID()
		merged := make(map[string]*ipc.TopProcessEntry, len(rows))
		for _, r := range rows {
			// Prefer persisted app_name so Windows PID reuse never rewrites exited app history.
			name := r.Name
			if name == "" {
				name = resolveProcessName(r.PID, svcOwners)
			}
			// Collapse unresolvable pre-0.15.1 exited PIDs into one honest label instead of spamming "pid XXXX".
			if name == "" {
				name = "Older closed apps"
			} else if strings.EqualFold(name, "FiberSaver.exe") {
				// Clarify that traffic on FiberSaver's PID is proxied user video CDN streams, not overhead.
				name = "FiberSaver (video proxy)"
			}
			key := strings.ToLower(name)
			if existing, ok := merged[key]; ok {
				existing.RxBytes += r.RxBytes
				existing.TxBytes += r.TxBytes
				if key == "older closed apps" {
					existing.PID = 0
				}
			} else {
				pid := r.PID
				if key == "older closed apps" {
					pid = 0
				}
				merged[key] = &ipc.TopProcessEntry{
					PID:     pid,
					Name:    name,
					RxBytes: r.RxBytes,
					TxBytes: r.TxBytes,
				}
			}
		}
		out := make([]ipc.TopProcessEntry, 0, len(merged))
		for _, entry := range merged {
			out = append(out, *entry)
		}
		sort.Slice(out, func(i, j int) bool {
			return (out[i].RxBytes + out[i].TxBytes) > (out[j].RxBytes + out[j].TxBytes)
		})
		if len(out) > 10 {
			out = out[:10]
		}
		return ipc.Response{OK: true, TopProcesses: out}

	default:
		return ipc.Response{OK: false, Error: fmt.Sprintf("unknown command %q", req.Cmd)}
	}
}

func (e *Engine) stopDNSAndWait() {
	e.mu.Lock()
	cancel := e.dnsCancel
	done := e.dnsDone
	e.dnsCancel = nil
	e.dnsDone = nil
	e.dnsActive = false
	e.dns = nil
	e.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if done != nil {
		select {
		case <-done:
		case <-time.After(1500 * time.Millisecond):
		}
	}
}

func (e *Engine) startDNS(parent context.Context, dnsSrv *dnsproxy.Proxy) error {
	ctx, cancel := context.WithCancel(parent)
	done := make(chan struct{})
	e.mu.Lock()
	prevCancel := e.dnsCancel
	e.dns = dnsSrv
	e.dnsCancel = cancel
	e.dnsDone = done
	e.dnsActive = false
	e.mu.Unlock()
	if prevCancel != nil {
		prevCancel()
	}

	udpReady := make(chan string, 1)
	tcpReady := make(chan string, 1)
	errCh := make(chan error, 2)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		errCh <- dnsSrv.Serve(ctx, udpReady)
	}()
	go func() {
		defer wg.Done()
		errCh <- dnsSrv.ServeTCP(ctx, tcpReady)
	}()

	timer := time.NewTimer(600 * time.Millisecond)
	defer timer.Stop()
	var uOK, tOK bool
	var bindErr error
	for !(uOK && tOK) {
		select {
		case <-udpReady:
			uOK = true
		case <-tcpReady:
			tOK = true
		case err := <-errCh:
			if err != nil {
				bindErr = err
				cancel()
				goto done
			}
		case <-timer.C:
			goto done
		}
	}
done:
	e.mu.Lock()
	if bindErr != nil {
		if e.dns == dnsSrv {
			e.dnsActive = false
			e.dns = nil
			e.dnsCancel = nil
			e.dnsDone = nil
			e.setCompErrorLocked("dns", fmt.Sprintf("DNS proxy bind failed (port 53 in use?): %v", bindErr))
		}
		e.mu.Unlock()
		// Wait briefly for both sockets to close so an immediate fallback bind never hits EADDRINUSE.
		waitDone := make(chan struct{})
		go func() { wg.Wait(); close(waitDone) }()
		select {
		case <-waitDone:
		case <-time.After(1500 * time.Millisecond):
		}
		close(done)
		return bindErr
	}
	e.dnsActive = uOK && tOK
	e.mu.Unlock()

	if !(uOK && tOK) {
		go func(haveU, haveT bool) {
			for !(haveU && haveT) {
				select {
				case <-udpReady:
					haveU = true
				case <-tcpReady:
					haveT = true
				case <-ctx.Done():
					return
				}
			}
			e.mu.Lock()
			if e.dns == dnsSrv && ctx.Err() == nil {
				e.dnsActive = true
			}
			e.mu.Unlock()
		}(uOK, tOK)
	}

	go func() {
		defer close(done)
		firstErr := <-errCh
		if firstErr != nil && ctx.Err() == nil {
			e.mu.Lock()
			if e.dns == dnsSrv {
				e.dnsActive = false
				e.setCompErrorLocked("dns", fmt.Sprintf("DNS proxy error: %v", firstErr))
			}
			e.mu.Unlock()
			cancel()
		}
		secondErr := <-errCh
		if secondErr != nil && ctx.Err() == nil {
			e.mu.Lock()
			if e.dns == dnsSrv {
				e.dnsActive = false
				e.setCompErrorLocked("dns", fmt.Sprintf("DNS proxy error: %v", secondErr))
			}
			e.mu.Unlock()
		}
		e.mu.Lock()
		if e.dns == dnsSrv {
			e.dnsActive = false
			e.dns = nil
			e.dnsCancel = nil
			e.dnsDone = nil
		}
		e.mu.Unlock()
	}()
	return nil
}

func (e *Engine) stopPACAndWait() {
	e.mu.Lock()
	cancel := e.pacCancel
	done := e.pacDone
	e.pacCancel = nil
	e.pacDone = nil
	e.pacActive = false
	e.pac = nil
	e.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if done != nil {
		select {
		case <-done:
		case <-time.After(1500 * time.Millisecond):
		}
	}
}

func (e *Engine) startPAC(parent context.Context, pacSrv *pacproxy.Server) error {
	ctx, cancel := context.WithCancel(parent)
	done := make(chan struct{})
	e.mu.Lock()
	prevCancel := e.pacCancel
	e.pac = pacSrv
	e.pacCancel = cancel
	e.pacDone = done
	e.pacActive = false
	e.mu.Unlock()
	if prevCancel != nil {
		prevCancel()
	}

	ready := make(chan string, 1)
	errCh := make(chan error, 1)
	go func() { errCh <- pacSrv.Serve(ctx, ready) }()

	select {
	case <-ready:
		e.mu.Lock()
		if e.pac == pacSrv {
			e.pacActive = true
		}
		e.mu.Unlock()
	case err := <-errCh:
		cancel()
		e.mu.Lock()
		if e.pac == pacSrv {
			e.pacActive = false
			e.pac = nil
			e.pacCancel = nil
			e.pacDone = nil
			if err != nil {
				e.setCompErrorLocked("pac", fmt.Sprintf("PAC video pacer bind failed: %v", err))
			}
		}
		e.mu.Unlock()
		close(done)
		return err
	case <-time.After(600 * time.Millisecond):
		// Keep pacActive false until ready fires rather than reporting an unconfirmed bind.
		go func() {
			select {
			case <-ready:
				e.mu.Lock()
				if e.pac == pacSrv && ctx.Err() == nil {
					e.pacActive = true
				}
				e.mu.Unlock()
			case <-ctx.Done():
			}
		}()
	}

	go func() {
		defer close(done)
		pErr := <-errCh
		e.mu.Lock()
		if e.pac == pacSrv {
			e.pacActive = false
			if pErr != nil && ctx.Err() == nil {
				e.setCompErrorLocked("pac", fmt.Sprintf("PAC video pacer error: %v", pErr))
			}
		}
		e.mu.Unlock()
	}()
	return nil
}

func (e *Engine) setCompErrorLocked(comp, msg string) {
	if e.errByComp == nil {
		e.errByComp = make(map[string]string)
	}
	if msg == "" {
		delete(e.errByComp, comp)
	} else {
		e.errByComp[comp] = msg
	}
	e.recomputeLastErrLocked()
}

func (e *Engine) recomputeLastErrLocked() {
	for _, k := range []string{"dns", "lan_dns", "pac", "etw", "engine"} {
		if v := e.errByComp[k]; v != "" {
			e.lastErr = v
			return
		}
	}
	for _, v := range e.errByComp {
		if v != "" {
			e.lastErr = v
			return
		}
	}
	e.lastErr = ""
}

func (e *Engine) setCompError(comp, msg string) {
	e.mu.Lock()
	e.setCompErrorLocked(comp, msg)
	fn := e.eventLog
	e.mu.Unlock()
	if msg != "" && fn != nil {
		fn("error", comp, "error", map[string]any{"error": msg})
	}
}

func (e *Engine) clearCompError(comp string) {
	e.mu.Lock()
	e.setCompErrorLocked(comp, "")
	e.mu.Unlock()
}

// SetError records a diagnostic message surfaced in status responses.
func (e *Engine) SetError(msg string) {
	if strings.HasPrefix(msg, "ETW ") {
		e.setCompError("etw", msg)
		return
	}
	e.setCompError("engine", msg)
}

func (e *Engine) statusPayload() ipc.StatusPayload {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)

	now := time.Now().UTC()

	e.mu.Lock()
	wfpOn := e.wfpActive
	renewalDay := e.cfg.RenewalDay
	capBytes := e.cfg.CapBytes()
	cutoffEnabled := e.cfg.CutoffEnabled
	used := e.lastUsedBytes
	paused := e.pauseForGames
	active := e.lastAdapters
	metered := e.lastMetered
	lastSnap := e.lastSnapshotUnix
	lastErr := e.lastErr
	etwOn := e.etwActive
	etwLost := e.etwEventsLost
	etwBufLost := e.etwBuffersLost
	quicOn := e.quicGuardActive
	pathMTU := e.pathMTU
	adapterMTU := e.adapterMTU
	dnsOn := e.dnsActive
	dnsSrv := e.dns
	pacOn := e.pacActive
	pacSrv := e.pac
	hvciOn := e.hvciOn
	defOK := e.defenderOK
	defWarn := e.defenderWarn
	acActive := append([]string(nil), e.antiCheatActive...)
	lActive := append([]string(nil), e.launchersActive...)
	dataFreeMB := e.dataFreeMB
	diskWarn := e.diskWarning
	ramLoad := e.ramLoadPct
	availPhys := e.availPhysMB
	socialVideo := e.cfg.SocialVideo
	autoQuality := e.cfg.AutoQuality
	studyMode := e.cfg.StudyMode
	activeProfile := e.cfg.Profile
	lanDNS := e.cfg.LANDNSEnabled
	lanSync := e.cfg.LANSyncEnabled
	deviceID := e.cfg.DeviceID
	offsetBytes := e.cfg.HouseholdOffsetBytes
	offsetCycle := e.cfg.HouseholdOffsetCycle
	bAlert := e.burstAlert
	hStatus := e.hourlyStatus
	netTier := e.networkTier
	topName := e.topAppName
	topBytes := e.topAppBytes
	socialFlag := e.cfg.SocialVideo
	customHosts := append([]string(nil), e.cfg.CustomVideoDomains...)
	t2In := tier2.GateInput{
		OptIn:           e.cfg.Tier2OptIn,
		HVCIEnabled:     hvciOn,
		AntiCheatActive: acActive,
		DLLPath:         e.cfg.Tier2DLLPath,
		ExpectedSHA256:  e.cfg.Tier2ExpectedSHA256,
		RateMbps:        e.cfg.PACCapMbps,
		MTU:             pathMTU,
	}
	sugCached := e.cachedSugHosts
	sugFresh := now.Sub(e.cachedSugHostsAt) < 15*time.Second
	shields := e.cachedShields
	shieldsFresh := now.Sub(e.cachedShieldsAt) < 30*time.Second
	browserWired := e.cachedPACWired
	wiredFresh := now.Sub(e.cachedPACWiredAt) < 15*time.Second
	lanIP := e.cachedLANIP
	lanIPFresh := now.Sub(e.cachedLANIPAt) < 30*time.Second
	e.mu.Unlock()

	var suggestedHosts []string
	if sugFresh {
		suggestedHosts = append([]string(nil), sugCached...)
	} else if dnsSrv != nil {
		suggestedHosts = pickSuggestedVideoHosts(
			dnsSrv.CachedDomains(now),
			pacproxy.BuildSuffixes(socialFlag, customHosts),
			5,
		)
		e.mu.Lock()
		e.cachedSugHosts = append([]string(nil), suggestedHosts...)
		e.cachedSugHostsAt = now
		e.mu.Unlock()
	}
	if !shieldsFresh {
		shields = activePolicyShields(winapi.NewWindowsRegistry())
		e.mu.Lock()
		e.cachedShields = append([]string(nil), shields...)
		e.cachedShieldsAt = now
		e.mu.Unlock()
	}
	// Cache Tier 2 gate checks by input fields and file size/mtime so 2s status polls
	// never re-read and SHA-256 hash up to 16 MB on every poll.
	t2Dec := e.cachedTier2Decision(t2In)

	var dnsQueries, dnsBlocked, dnsCacheHits uint64
	if dnsSrv != nil {
		ds := dnsSrv.Stats()
		dnsQueries = ds.Queries
		dnsBlocked = ds.Blocked
		dnsCacheHits = ds.CacheHits
		e.savings.UpdateDNS(ds.Blocked)
	}
	var bulkPaced uint64
	var bulkCap float64
	if pacSrv != nil {
		ps := pacSrv.Stats()
		bulkPaced = ps.BulkPacedBytes
		bulkCap = ps.BulkCapMbps
		e.savings.UpdateVideo(ps.PacedBytes, ps.SavedEstBytes, ps.ActiveTunnels, ps.LiveMbps, ps.CapMbps)
	}
	if pacOn && !wiredFresh {
		browserWired = winapi.IsBrowserPACWired(winapi.NewWindowsRegistry())
		e.mu.Lock()
		e.cachedPACWired = browserWired
		e.cachedPACWiredAt = now
		e.mu.Unlock()
	} else if !pacOn {
		browserWired = false
	}
	savSnap := e.savings.Snapshot()
	win, _ := ledger.MonthlyCycle(now, renewalDay)
	cycleKey := win.Start.Format("2006-01-02")
	activeOffset := int64(0)
	if offsetCycle == cycleKey {
		activeOffset = offsetBytes
	}
	var peerBytes int64
	var peerCount int
	if e.syncAgg != nil {
		peerBytes, peerCount = e.syncAgg.Summary(e.resolvedDeviceID(deviceID))
	}
	effectiveUsed := budget.EffectiveUsed(used+peerBytes, activeOffset)
	var dailyAllow int64
	var daysLeft, daysUntilEmpty, runsOutEarly int
	budgetLevel := budget.LevelSafe
	if plan, pErr := budget.Evaluate(effectiveUsed, capBytes, now, renewalDay); pErr == nil {
		dailyAllow = plan.DailyAllowanceBytes
		daysLeft = plan.DaysLeft
		daysUntilEmpty = plan.DaysUntilEmpty
		runsOutEarly = plan.RunsOutEarlyDays
		budgetLevel = plan.Level
	}
	e.ensureFamilySnapsLoaded()
	e.mu.Lock()
	snapsCopy := append([]familyguard.Snapshot(nil), e.familySnaps...)
	e.mu.Unlock()
	cycleDays := int(win.End.Sub(win.Start).Hours() / 24)
	famRep := familyguard.EvaluateWithCap(snapsCopy, cycleKey, used+peerBytes, activeOffset, dailyAllow, capBytes, cycleDays)
	famRep.LANDNSActive = lanDNS && dnsOn
	if famRep.LANDNSActive || famRep.AlertLevel != "" || famRep.StrictBudget {
		if !lanIPFresh {
			lanIP = familyguard.DetectLANIPv4()
			e.mu.Lock()
			e.cachedLANIP = lanIP
			e.cachedLANIPAt = now
			e.mu.Unlock()
		}
		famRep.LANIP = lanIP
	}
	e.mu.Lock()
	schedRule := schedule.Rule{
		Enabled:   e.cfg.SaverScheduleEnabled,
		StartHour: e.cfg.SaverStartHour,
		EndHour:   e.cfg.SaverEndHour,
		CapMbps:   e.cfg.SaverCapMbps,
	}
	e.mu.Unlock()
	schedActive := schedRule.Active(time.Now().Local())
	var quotaSavedPct, effectiveAvoidedPct float64
	if capBytes > 0 {
		quotaSavedPct = (float64(savSnap.TotalSavedEstBytes) / float64(capBytes)) * 100.0
	}
	if denom := float64(effectiveUsed) + float64(savSnap.TotalSavedEstBytes); denom > 0 {
		effectiveAvoidedPct = (float64(savSnap.TotalSavedEstBytes) / denom) * 100.0
	}
	savPayload := &ipc.SavingsPayload{
		LANExcludedBytes:    savSnap.LANExcludedBytes,
		DNSBlockedCount:     savSnap.DNSBlockedCount,
		DNSSavedEstBytes:    savSnap.DNSSavedEstBytes,
		VideoPacedBytes:     savSnap.VideoPacedBytes,
		BulkPacedBytes:      bulkPaced,
		VideoSavedEstBytes:  savSnap.VideoSavedEstBytes,
		TotalSavedEstBytes:  savSnap.TotalSavedEstBytes,
		QuotaSavedPct:       quotaSavedPct,
		EffectiveAvoidedPct: effectiveAvoidedPct,
		ActiveVideoTunnels:  savSnap.ActiveVideoTunnels,
		VideoLiveMbps:       savSnap.VideoLiveMbps,
		VideoCapMbps:        savSnap.VideoCapMbps,
		BulkCapMbps:         bulkCap,
		UsedBytesPerMin:     savSnap.UsedBytesPerMin,
		SavedBytesPerMin:    savSnap.SavedBytesPerMin,
		RateState:           savSnap.RateState,
	}

	eval, err := ledger.Evaluate(effectiveUsed, capBytes, cutoffEnabled)
	threshold := "unknown"
	action := "none"
	pct := 0.0
	if err == nil {
		threshold = eval.Threshold.String()
		action = eval.Action
		pct = eval.PercentUsed
	}

	return ipc.StatusPayload{
		Version:              Version,
		UptimeSeconds:        int64(time.Since(e.startedAt).Seconds()),
		UsedBytes:            effectiveUsed,
		CapBytes:             capBytes,
		PercentUsed:          pct,
		Threshold:            threshold,
		Action:               action,
		CycleStart:           cycleKey,
		CycleEnd:             win.End.Format("2006-01-02"),
		RenewalDay:           renewalDay,
		AdaptersActive:       active,
		AdaptersMetered:      metered,
		WFPActive:            wfpOn,
		QUICGuardActive:      quicOn,
		PathMTU:              pathMTU,
		AdapterMTU:           adapterMTU,
		ETWActive:            etwOn,
		ETWEventsLost:        etwLost,
		ETWBuffersLost:       etwBufLost,
		DNSActive:            dnsOn,
		DNSQueries:           dnsQueries,
		DNSBlocked:           dnsBlocked,
		PACActive:            pacOn,
		BrowserPACWired:      browserWired,
		Savings:              savPayload,
		HVCIEnabled:          hvciOn,
		DefenderOK:           defOK,
		DefenderWarning:      defWarn,
		AntiCheatActive:      acActive,
		LaunchersActive:      lActive,
		DataFreeMB:           dataFreeMB,
		DiskWarning:          diskWarn,
		RAMLoadPct:           ramLoad,
		AvailPhysMB:          availPhys,
		PauseForGames:        paused,
		SocialVideo:          socialVideo,
		AutoQuality:          autoQuality,
		StudyMode:            studyMode,
		ActiveProfile:        activeProfile,
		LANDNSEnabled:        lanDNS,
		LANSyncEnabled:       lanSync,
		SyncedPeerCount:      peerCount,
		SyncedPeerBytes:      peerBytes,
		HouseholdOffsetBytes: activeOffset,
		DailyAllowanceBytes:  dailyAllow,
		DaysLeft:             daysLeft,
		BudgetLevel:          budgetLevel,
		DaysUntilEmpty:       daysUntilEmpty,
		RunsOutEarlyDays:     runsOutEarly,
		DNSCacheHits:         dnsCacheHits,
		ScheduleActive:       schedActive,
		HourlyBurnGB:         hStatus.BurnGBPerHour,
		HourlyCapGB:          hStatus.CapGBPerHour,
		HourlyBrakeActive:    hStatus.BrakeActive,
		HourlyWarning:        hStatus.WarningMessage,
		NetworkTier:          netTier.String(),
		BurstAlert:           bAlert,
		FamilyGuard:          &famRep,
		ActivePolicyShields:  shields,
		SuggestedVideoHosts:  suggestedHosts,
		TopAppName:           topName,
		TopAppBytes:          topBytes,
		Tier2Allowed:         t2Dec.Allowed,
		Tier2Reason:          t2Dec.Reason,
		Tier2QueueBytes:      t2Dec.QueueBytes,
		ServiceAllocMB:       float64(ms.Alloc) / (1024 * 1024),
		ServiceSysMB:         float64(ms.Sys) / (1024 * 1024),
		LastSnapshotUnix:     lastSnap,
		LastError:            lastErr,
	}
}

func (e *Engine) takeSnapshot(ctx context.Context) {
	e.snapMu.Lock()
	defer e.snapMu.Unlock()

	now := time.Now().UTC()
	if e.counters == nil || e.store == nil {
		return
	}

	e.mu.Lock()
	cfgSnap := e.cfg
	e.mu.Unlock()

	// Sample disk space and system RAM pressure before performing any writes.
	pauseWrites := false
	if e.healthProbe != nil {
		h := e.healthProbe(cfgSnap.DataDir)
		warn := ""
		if h.HasDisk {
			switch {
			case h.DataFreeBytes < DiskCriticalBytes:
				warn = "critical disk space (<256 MB free): writes paused"
				pauseWrites = true
			case h.DataFreeBytes < DiskWarnBytes:
				warn = "low disk space (<2 GB free)"
			}
		}
		if h.HasRAM && (h.RAMLoadPct >= HighRAMLoadPct || h.AvailPhysMB < LowAvailPhysMB) {
			if e.trimMem != nil {
				e.trimMem()
			}
		}
		e.mu.Lock()
		if h.HasDisk {
			e.dataFreeMB = h.DataFreeBytes / (1024 * 1024)
			e.diskWarning = warn
		}
		if h.HasRAM {
			e.ramLoadPct = h.RAMLoadPct
			e.availPhysMB = h.AvailPhysMB
		}
		e.mu.Unlock()
	}

	infos, err := e.counters.ListAdapterInfo(ctx)
	if err != nil {
		e.SetError(fmt.Sprintf("list adapters: %v", err))
		return
	}
	current := SelectCounters(infos, cfgSnap.Adapters)

	meteredCount := 0
	meteredByGUID := make(map[string]bool)
	if e.meter != nil {
		if mList, mErr := e.meter.ListAdapters(ctx); mErr == nil {
			for _, m := range mList {
				if m.Metered {
					meteredCount++
					meteredByGUID[strings.ToUpper(m.ID)] = true
				}
			}
		}
		// Autonomously meter newly connected hardware Ethernet adapters (e.g., new USB tether).
		if cfgSnap.AutoMeterEthernet && !pauseWrites {
			for _, a := range infos {
				if a.Hardware && a.Up && a.MediaKind == "ethernet" && !meteredByGUID[strings.ToUpper(a.GUID)] {
					if mErr := e.meter.SetEthernetMetered(ctx, a.GUID, true); mErr == nil {
						meteredByGUID[strings.ToUpper(a.GUID)] = true
						meteredCount++
					}
				}
			}
		}
	}

	if pauseWrites {
		e.mu.Lock()
		e.lastAdapters = len(current)
		e.lastMetered = meteredCount
		e.lastSnapshotUnix = now.Unix()
		e.mu.Unlock()
		return
	}

	prev, err := loadSavedCounters(ctx, e.store)
	if err != nil {
		e.SetError(fmt.Sprintf("load counter baseline: %v", err))
		return
	}

	if e.etw != nil {
		if qp, ok := e.etw.(winapi.ETWStatsProvider); ok {
			if stats, qErr := qp.QueryStats(); qErr == nil {
				e.mu.Lock()
				e.etwEventsLost = stats.EventsLost
				e.etwBuffersLost = stats.RealTimeBuffersLost
				e.mu.Unlock()
			}
		}
	}

	e.mu.Lock()
	needSeed := !e.seededReconciler
	e.seededReconciler = true
	e.mu.Unlock()
	// Seed reconciler baseline on first run from persisted SQLite meta if available.
	if needSeed && len(prev) > 0 {
		savedList := make([]accounting.NICCounter, 0, len(prev))
		for _, c := range prev {
			savedList = append(savedList, c)
		}
		_, _ = e.reconciler.Flush(now, savedList)
	}
	snap, recErr := e.reconciler.Flush(now, current)
	if recErr != nil {
		e.SetError(fmt.Sprintf("reconcile counters: %v", recErr))
		return
	}

	var rows []ledger.Row
	var svcOwners map[uint32]string
	var pidCacheHits, pidUnresolved int
	if len(snap.Processes) > 0 {
		svcOwners = winapi.ServiceOwnersByPID()
	}
	for _, p := range snap.Processes {
		name := resolveProcessName(p.PID, svcOwners)
		if name == "" {
			if cached := e.cachedPIDName(p.PID); cached != "" {
				name = cached
				pidCacheHits++
			} else {
				pidUnresolved++
			}
		}
		rows = append(rows, ledger.Row{
			BucketUnix: now.Unix(),
			PID:        p.PID,
			Name:       name,
			RxBytes:    clampInt64(p.RxBytes),
			TxBytes:    clampInt64(p.TxBytes),
		})
	}
	// Reset short-lived PID name cache every snapshot window so PID reuse cannot mislabel later buckets.
	e.resetPIDNames()
	if snap.UnattributedRx > 0 || snap.UnattributedTx > 0 {
		rows = append(rows, ledger.Row{
			BucketUnix: now.Unix(),
			PID:        0,
			Name:       "unattributed",
			RxBytes:    clampInt64(snap.UnattributedRx),
			TxBytes:    clampInt64(snap.UnattributedTx),
		})
	}
	// Commit usage deltas before advancing the saved NIC baseline so transient
	// write failures never silently drop a snapshot window.
	if len(rows) > 0 {
		if err := e.store.Add5m(ctx, rows); err != nil {
			e.SetError(fmt.Sprintf("record usage: %v", err))
			return
		}
	}
	// Skip SQLite meta rewrite when counters did not change (cuts SSD/HDD wear and WAL churn).
	curCounterSig := ""
	if rawCnt, mErr := json.Marshal(current); mErr == nil {
		curCounterSig = string(rawCnt)
	}
	e.mu.Lock()
	skipCntWrite := curCounterSig != "" && curCounterSig == e.lastSavedCounters
	e.mu.Unlock()
	if !skipCntWrite {
		if err := saveCounters(ctx, e.store, current); err != nil {
			e.SetError(fmt.Sprintf("save counter baseline: %v", err))
			return
		}
		if curCounterSig != "" {
			e.mu.Lock()
			e.lastSavedCounters = curCounterSig
			e.mu.Unlock()
		}
	}

	// Update and persist exact LAN-excluded bytes + cycle savings counters (skip when unchanged).
	cycleKey := ""
	if cWin, cErr := ledger.MonthlyCycle(now, cfgSnap.RenewalDay); cErr == nil {
		cycleKey = cWin.Start.Format("2006-01-02")
	}
	if cycleKey != "" {
		e.mu.Lock()
		needLoadSav := !e.loadedSavings
		dnsSrv := e.dns
		pacSrv := e.pac
		prevSavJSON := e.lastSavedSavJSON
		e.mu.Unlock()
		if needLoadSav {
			if raw, ok, gErr := e.store.GetMeta(ctx, metaSavingsCycle); gErr == nil {
				if ok && raw != "" {
					_ = e.savings.LoadJSON(raw, cycleKey)
					prevSavJSON = raw
				}
				e.mu.Lock()
				e.loadedSavings = true
				e.mu.Unlock()
			}
		}
		e.savings.RollCycle(cycleKey)
		e.savings.AddLANExcluded(snap.LANRxBytes, snap.LANTxBytes)
		if dnsSrv != nil {
			e.savings.UpdateDNS(dnsSrv.Stats().Blocked)
		}
		if pacSrv != nil {
			ps := pacSrv.Stats()
			e.savings.UpdateVideo(ps.PacedBytes, ps.SavedEstBytes, ps.ActiveTunnels, ps.LiveMbps, ps.CapMbps)
		}
		if rawSav, mErr := e.savings.SaveJSON(); mErr == nil && rawSav != prevSavJSON {
			if sErr := e.store.SetMeta(ctx, metaSavingsCycle, rawSav); sErr == nil {
				e.mu.Lock()
				e.lastSavedSavJSON = rawSav
				e.mu.Unlock()
			}
		}
	}

	// Prune 90-day-old rollups and refresh blocklist via ETag at most once per UTC day.
	dayKey := now.Format("2006-01-02")
	e.mu.Lock()
	shouldPrune := e.lastPruneDay != dayKey
	e.mu.Unlock()
	if shouldPrune {
		if err := e.store.PruneOlderThan(ctx, ledger.PruneCutoff(now)); err == nil {
			if info, sErr := os.Stat(cfgSnap.DBPath() + "-wal"); sErr == nil && info.Size() > (256<<10) {
				if cErr := e.store.CheckpointTruncate(ctx); cErr != nil {
					e.logEvent("warn", "sqlite", "wal_checkpoint_failed", map[string]any{"op": "truncate", "error": cErr.Error()})
				}
			} else if cErr := e.store.Checkpoint(ctx); cErr != nil {
				e.logEvent("warn", "sqlite", "wal_checkpoint_failed", map[string]any{"op": "passive", "error": cErr.Error()})
			}
			e.mu.Lock()
			e.lastPruneDay = dayKey
			e.mu.Unlock()
		}
		pruneOldDiagnostics(cfgSnap.DataDir, now.AddDate(0, 0, -7))
		if cfgSnap.DNSEnabled && cfgSnap.DNSBlocklistPreset != "" && !pauseWrites {
			if presetURL, uErr := listfetch.PresetURL(cfgSnap.DNSBlocklistPreset); uErr == nil {
				listPath := cfgSnap.BlocklistPath()
				e.mu.Lock()
				liveDNS := e.dns
				parentCtx := e.runCtx
				e.mu.Unlock()
				if parentCtx == nil {
					parentCtx = context.Background()
				}
				go func() {
					fCtx, fCancel := context.WithTimeout(parentCtx, 25*time.Second)
					defer fCancel()
					if res, fErr := listfetch.New(20 * time.Second).Fetch(fCtx, presetURL, listPath); fErr == nil && !res.NotModified && liveDNS != nil {
						e.mu.Lock()
						same := e.dns == liveDNS
						e.mu.Unlock()
						if same {
							_ = liveDNS.ReloadBlocklist(listPath)
							debug.FreeOSMemory()
						}
					}
				}()
			}
		}
	} else if !pauseWrites {
		// Truncate SQLite WAL back to 0 bytes once it grows past 256 KiB (PASSIVE alone leaves file size unchanged).
		if info, sErr := os.Stat(cfgSnap.DBPath() + "-wal"); sErr == nil && info.Size() > (256<<10) {
			if cErr := e.store.CheckpointTruncate(ctx); cErr != nil {
				e.logEvent("warn", "sqlite", "wal_checkpoint_failed", map[string]any{"op": "truncate", "error": cErr.Error()})
			}
		}
	}

	win, err := ledger.MonthlyCycle(now, cfgSnap.RenewalDay)
	var total int64
	if err == nil {
		total, err = e.store.TotalBetween(ctx, win.Start, win.End)
	}
	if err != nil {
		e.SetError(fmt.Sprintf("query cycle total: %v", err))
		return
	}

	e.mu.Lock()
	if e.cfg.RenewalDay == cfgSnap.RenewalDay {
		e.lastUsedBytes = total
	}
	e.lastAdapters = len(current)
	e.lastMetered = meteredCount
	e.lastSnapshotUnix = now.Unix()
	e.setCompErrorLocked("engine", "")
	pacSrv := e.pac
	paused := e.pauseForGames
	baseCap := e.cfg.PACCapMbps
	capBytes := e.cfg.CapBytes()
	autoQ := e.cfg.AutoQuality
	offBytes := e.cfg.HouseholdOffsetBytes
	offCycle := e.cfg.HouseholdOffsetCycle
	deviceID := e.cfg.DeviceID
	e.mu.Unlock()

	// Smart Download Guard + Hourly Emergency Brake (aggregate across multi-PID apps first).
	topCulprit := ""
	if e.burstDet != nil && !paused && e.store != nil {
		if topRows, rErr := e.store.TopProcesses(ctx, win.Start, win.End, 24); rErr == nil {
			svcOwners := winapi.ServiceOwnersByPID()
			merged := make(map[string]int64, len(topRows))
			mergedTx := make(map[string]int64, len(topRows))
			displayNames := make(map[string]string, len(topRows))
			for _, tr := range topRows {
				nm := tr.Name
				if nm == "" {
					nm = resolveProcessName(tr.PID, svcOwners)
				}
				if nm == "" || strings.EqualFold(nm, "unattributed") {
					continue
				}
				if strings.EqualFold(nm, "FiberSaver.exe") {
					nm = "FiberSaver (video proxy)"
				}
				key := strings.ToLower(nm)
				merged[key] += tr.RxBytes + tr.TxBytes
				mergedTx[key] += tr.TxBytes
				if _, ok := displayNames[key]; !ok {
					displayNames[key] = nm
				}
			}
			samples := make([]burst.Sample, 0, len(merged))
			var maxB int64
			var topName string
			for key, tot := range merged {
				nm := displayNames[key]
				if tot > maxB && !strings.EqualFold(nm, "unattributed") {
					maxB = tot
					topCulprit = nm
					topName = nm
				}
				samples = append(samples, burst.Sample{Name: nm, TotalBytes: tot, TxBytes: mergedTx[key]})
			}
			e.burstMu.Lock()
			alert := e.burstDet.Record(now, samples)
			e.burstMu.Unlock()
			if alert != nil && alert.AppName != "" {
				topCulprit = alert.AppName
			}
			e.mu.Lock()
			e.burstAlert = alert
			e.topAppName = topName
			e.topAppBytes = maxB
			e.mu.Unlock()
		}
	} else if paused {
		e.mu.Lock()
		e.burstAlert = nil
		e.mu.Unlock()
	}

	// Detect active VPN/WARP tunnel adapter (read-only telemetry for coexistence audits).
	vpnTunnelActive := false
	for _, a := range infos {
		if a.Up && a.MediaKind == "tunnel" {
			vpnTunnelActive = true
			break
		}
	}
	// Detect mobile hotspot / USB tether automatically so caps tighten smoothly without manual toggling.
	netTier := autocover.TierHomeFiber
	for _, a := range infos {
		if a.Hardware && a.Up && a.MediaKind != "loopback" && a.MediaKind != "tunnel" {
			if autocover.ClassifyNetwork(a.MediaKind, a.Alias+" "+a.Description) == autocover.TierHotspotOrMobile {
				netTier = autocover.TierHotspotOrMobile
				break
			}
		}
	}
	tierVideoCap, tierHourlyCap := autocover.AutoTightenTargets(netTier, baseCap, cfgSnap.HourlyCapGB)
	if cfgSnap.Profile == "max-saver" && netTier == autocover.TierHotspotOrMobile && tierHourlyCap > 1.5 {
		tierHourlyCap = 1.5
	}
	e.mu.Lock()
	e.networkTier = netTier
	e.mu.Unlock()

	var hSt hourly.Status
	e.hourlyMu.Lock()
	if e.hourlyGuard != nil {
		hSt = e.hourlyGuard.Record(now, total, tierHourlyCap, topCulprit)
		e.mu.Lock()
		e.hourlyStatus = hSt
		e.mu.Unlock()
	}
	e.hourlyMu.Unlock()

	// Record honest rolling rate sample using effective household usage and cumulative estimated savings.
	if e.savings != nil {
		activeOff := int64(0)
		if offCycle == cycleKey {
			activeOff = offBytes
		}
		var peerB int64
		if e.syncAgg != nil {
			peerB, _ = e.syncAgg.Summary(e.resolvedDeviceID(deviceID))
		}
		effUsedNow := budget.EffectiveUsed(total+peerB, activeOff)
		if effUsedNow < 0 {
			effUsedNow = 0
		}
		e.savings.RecordRateSample(now, uint64(effUsedNow), e.savings.Snapshot().TotalSavedEstBytes)
	}

	// Autonomous adaptive video & bulk caps based on network tier + quota + budget + schedule + hourly brake.
	if pacSrv != nil && baseCap > 0 {
		_ = pacSrv.SetCapMbps(e.computeEffectiveVideoCap(now, total))
		_ = pacSrv.SetBulkCapMbps(e.computeEffectiveBulkCap())
	}
	_ = capBytes
	_ = autoQ
	_ = tierVideoCap

	// Flush stale pooled DoH connections on any active adapter change/reconnect
	// and auto-restart DNS proxy if it unexpectedly stopped while enabled.
	var linkParts []string
	var activeAliases []string
	for _, a := range infos {
		if a.Hardware && a.Up && a.MediaKind != "loopback" && a.MediaKind != "tunnel" {
			linkParts = append(linkParts, strings.ToUpper(a.GUID)+":"+a.Alias)
			activeAliases = append(activeAliases, a.Alias)
		}
	}
	sort.Strings(linkParts)
	linkSig := strings.Join(linkParts, "|")
	e.mu.Lock()
	linkChanged := linkSig != e.lastLinkSig
	e.lastLinkSig = linkSig
	dnsSrvNow := e.dns
	dnsIsActive := e.dnsActive
	dnsEnabledNow := e.cfg.DNSEnabled
	dnsFac := e.dnsFactory
	runCtx := e.runCtx
	e.mu.Unlock()
	if linkChanged && dnsSrvNow != nil {
		dnsSrvNow.ResetConnections()
		e.logEvent("info", "net", "link_changed", map[string]any{"adapters": len(activeAliases)})
	}
	// Auto-learn high-confidence video/media hosts from live DNS cache while
	// strictly enforcing autocover.SafeVideoHost banking/auth/gov/game deny-lists.
	if dnsSrvNow != nil && !pauseWrites {
		e.autoLearnSafeVideoHosts(now, dnsSrvNow)
	}
	if dnsEnabledNow && !dnsIsActive && dnsFac != nil && runCtx != nil {
		if e.cfgMu.TryLock() {
			e.mu.Lock()
			stillEnabled := e.cfg.DNSEnabled
			stillInactive := !e.dnsActive
			inFlight := e.dns != nil && e.dnsDone != nil
			curCfg := e.cfg
			fac := e.dnsFactory
			rCtx := e.runCtx
			e.mu.Unlock()
			if stillEnabled && stillInactive && !inFlight && fac != nil && rCtx != nil {
				e.stopDNSAndWait()
				if newDNS, dErr := fac(curCfg); dErr == nil {
					if sErr := e.startDNS(rCtx, newDNS); sErr == nil {
						e.clearCompError("dns")
						e.logEvent("info", "dns", "dns_restart", map[string]any{"ok": true})
					}
				}
			}
			e.cfgMu.Unlock()
		}
	}

	e.syncQUICGuard()
	e.syncDoTGuard()

	// Automatically probe and heal PPPoE/FTTH MTU mismatches whenever the active
	// hardware link changes (e.g., switching from USB tether to WE fiber).
	if cfgSnap.AutoFixQUICEnabled() {
		e.mu.Lock()
		runAlive := ctx.Err() == nil && (e.runCtx == nil || e.runCtx.Err() == nil)
		shouldProbe := runAlive && linkSig != "" && linkSig != e.lastAdapterSig && !e.mtuProbing && !e.pauseForGames && e.mtuProbe != nil
		if shouldProbe {
			e.lastAdapterSig = linkSig
			e.mtuProbing = true
			e.bgWG.Add(1)
		}
		e.mu.Unlock()
		if shouldProbe {
			go func() {
				defer e.bgWG.Done()
				e.autoProbeAndHealMTU(ctx, activeAliases, cfgSnap)
			}()
		}
	}

	// Refresh Defender and game/anti-cheat state silently (zero subprocess spawns).
	e.SetDefender(winapi.ReadDefenderStatus(winapi.NewWindowsRegistry()))
	gs := winapi.DetectGameStatus()
	e.mu.Lock()
	e.antiCheatActive = gs.AntiCheatRunning
	e.launchersActive = gs.LaunchersRunning
	freeMB := e.dataFreeMB
	ramPct := e.ramLoadPct
	evLog := e.eventLog
	etwOn := e.etwActive
	etwLost := e.etwEventsLost
	etwBufLost := e.etwBuffersLost
	hvciNow := e.hvciOn
	t2OptIn := e.cfg.Tier2OptIn
	t2DLL := e.cfg.Tier2DLLPath
	t2SHA := e.cfg.Tier2ExpectedSHA256
	acNow := append([]string(nil), e.antiCheatActive...)
	pMTU := e.pathMTU
	capNow := e.cfg.PACCapMbps
	e.mu.Unlock()
	if evLog != nil {
		sav := e.savings.Snapshot()
		var dnsHitPct, unattrPct int64
		if dnsSrvNow != nil {
			ds := dnsSrvNow.Stats()
			if allowed := ds.Queries - ds.Blocked; ds.Queries >= ds.Blocked && allowed > 0 {
				dnsHitPct = int64((float64(ds.CacheHits) / float64(allowed)) * 100.0)
			}
		}
		var attributed uint64
		for _, p := range snap.Processes {
			attributed += p.RxBytes + p.TxBytes
		}
		if totSnap := attributed + snap.UnattributedRx + snap.UnattributedTx; totSnap > 0 {
			unattrPct = int64((float64(snap.UnattributedRx+snap.UnattributedTx) / float64(totSnap)) * 100.0)
		}
		var walKB int64
		if info, sErr := os.Stat(cfgSnap.DBPath() + "-wal"); sErr == nil {
			walKB = info.Size() / 1024
		}
		var ms runtime.MemStats
		runtime.ReadMemStats(&ms)
		t2Dec := e.cachedTier2Decision(tier2.GateInput{
			OptIn:           t2OptIn,
			HVCIEnabled:     hvciNow,
			AntiCheatActive: acNow,
			DLLPath:         t2DLL,
			ExpectedSHA256:  t2SHA,
			RateMbps:        capNow,
			MTU:             pMTU,
		})
		evLog("info", "engine", "snapshot_done", map[string]any{
			"used_bytes":        total,
			"proc_count":        len(snap.Processes),
			"unattr_rx":         snap.UnattributedRx,
			"unattr_tx":         snap.UnattributedTx,
			"etw_unattr_pct":    unattrPct,
			"pid_cache_hits":    pidCacheHits,
			"pid_unresolved":    pidUnresolved,
			"lan_excl_rx":       snap.LANRxBytes,
			"lan_excl_tx":       snap.LANTxBytes,
			"rate_state":        sav.RateState,
			"used_per_min":      int64(sav.UsedBytesPerMin),
			"saved_per_min":     int64(sav.SavedBytesPerMin),
			"net_tier":          netTier.String(),
			"vpn_tunnel_active": vpnTunnelActive,
			"dns_active":        dnsIsActive,
			"dns_cache_hit_pct": dnsHitPct,
			"etw_active":        etwOn,
			"etw_events_lost":   etwLost,
			"etw_buffers_lost":  etwBufLost,
			"hvci_enabled":      hvciNow,
			"tier2_opt_in":      t2OptIn,
			"tier2_allowed":     t2Dec.Allowed,
			"tier2_reason":      t2Dec.Reason,
			"wal_kb":            walKB,
			"svc_sys_mb":        int64(ms.Sys / (1024 * 1024)),
			"disk_free_mb":      freeMB,
			"ram_load_pct":      ramPct,
			"duration_ms":       time.Since(now).Milliseconds(),
		})
	}
}

// SelectCounters returns cumulative counters for configured GUIDs, or active
// hardware non-loopback non-tunnel adapters when allowGUIDs is empty.
func SelectCounters(infos []winapi.AdapterInfo, allowGUIDs []string) []accounting.NICCounter {
	allow := make(map[string]bool, len(allowGUIDs))
	for _, g := range allowGUIDs {
		if norm, err := winapi.NormalizeGUID(g); err == nil {
			allow[norm] = true
		}
	}
	var out []accounting.NICCounter
	for _, a := range infos {
		if len(allow) > 0 {
			if !allow[strings.ToUpper(a.GUID)] {
				continue
			}
		} else if !(a.Hardware && a.Up && a.MediaKind != "loopback" && a.MediaKind != "tunnel") {
			continue
		}
		out = append(out, accounting.NICCounter{
			InterfaceLUID: a.LUID,
			InOctets:      a.InOctets,
			OutOctets:     a.OutOctets,
		})
	}
	return out
}

func clampInt64(v uint64) int64 {
	if v > math.MaxInt64 {
		return math.MaxInt64
	}
	return int64(v)
}

func loadSavedCounters(ctx context.Context, st *sqlite.Store) (map[uint64]accounting.NICCounter, error) {
	raw, ok, err := st.GetMeta(ctx, metaLastNICCounters)
	if err != nil || !ok || raw == "" {
		return nil, err
	}
	var list []accounting.NICCounter
	if err := json.Unmarshal([]byte(raw), &list); err != nil {
		return nil, err
	}
	out := make(map[uint64]accounting.NICCounter, len(list))
	for _, c := range list {
		out[c.InterfaceLUID] = c
	}
	return out, nil
}

func (e *Engine) computeEffectiveBulkCap() float64 {
	e.mu.Lock()
	paused := e.pauseForGames
	netTier := e.networkTier
	e.mu.Unlock()
	if paused {
		return 100.0
	}
	if netTier == autocover.TierHotspotOrMobile {
		return pacproxy.BulkCapHotspotMbps
	}
	return pacproxy.DefaultBulkCapMbps
}

func (e *Engine) computeEffectiveVideoCap(now time.Time, deviceUsed int64) float64 {
	e.mu.Lock()
	cfg := e.cfg
	paused := e.pauseForGames
	netTier := e.networkTier
	hBrake := e.hourlyStatus.BrakeActive
	e.mu.Unlock()

	if paused {
		return 100.0
	}
	baseCap := cfg.PACCapMbps
	if baseCap <= 0 {
		baseCap = budget.CapMbps480p
	}
	tierVideoCap, _ := autocover.AutoTightenTargets(netTier, baseCap, cfg.HourlyCapGB)
	// Max Saver keeps smooth 480p on home fiber and tightens gently to 360p on hotspots (240p only on hourly brake / save_hard).
	if cfg.Profile == "max-saver" && netTier == autocover.TierHotspotOrMobile && tierVideoCap > budget.CapMbps360p {
		tierVideoCap = budget.CapMbps360p
	}
	targetCap := tierVideoCap

	capBytes := cfg.CapBytes()
	if capBytes > 0 {
		win, _ := ledger.MonthlyCycle(now, cfg.RenewalDay)
		cycleKey := win.Start.Format("2006-01-02")
		activeOff := int64(0)
		if cfg.HouseholdOffsetCycle == cycleKey {
			activeOff = cfg.HouseholdOffsetBytes
		}
		var peerBytes int64
		if e.syncAgg != nil {
			peerBytes, _ = e.syncAgg.Summary(e.resolvedDeviceID(cfg.DeviceID))
		}
		effUsed := budget.EffectiveUsed(deviceUsed+peerBytes, activeOff)
		if cfg.AutoQuality {
			if plan, pErr := budget.Evaluate(effUsed, capBytes, now, cfg.RenewalDay); pErr == nil {
				level := plan.Level
				// Tighten smoothly when remaining household budget falls below 80% of normal daily pace.
				cycleDays := int(win.End.Sub(win.Start).Hours() / 24)
				if effUsed > 0 && plan.DailyAllowanceBytes < familyguard.StrictDailyThreshold(capBytes, cycleDays) && level == budget.LevelSafe {
					level = budget.LevelSlowDown
				}
				if step := budget.StepDownCap(tierVideoCap, level); step < targetCap {
					targetCap = step
				}
			}
		} else {
			pct := (float64(effUsed) / float64(capBytes)) * 100.0
			if pct >= 90.0 && targetCap > 2.0 {
				targetCap = 2.0
			} else if pct >= 75.0 && targetCap > 2.5 {
				targetCap = 2.5
			}
		}
	}
	sched := schedule.Rule{
		Enabled:   cfg.SaverScheduleEnabled,
		StartHour: cfg.SaverStartHour,
		EndHour:   cfg.SaverEndHour,
		CapMbps:   cfg.SaverCapMbps,
	}
	if sched.Active(now.Local()) && sched.CapMbps > 0 && sched.CapMbps < targetCap {
		targetCap = sched.CapMbps
	}
	if hBrake && targetCap > budget.CapMbps240p {
		targetCap = budget.CapMbps240p
	}
	return targetCap
}

func (e *Engine) resolvedDeviceID(raw string) string {
	devID := strings.TrimSpace(raw)
	if devID != "" {
		return devID
	}
	if hn, err := os.Hostname(); err == nil && strings.TrimSpace(hn) != "" {
		return strings.TrimSpace(hn)
	}
	return "windows-pc"
}

func (e *Engine) reloadPAC(cfgCopy config.Config) error {
	return e.reloadPACInternal(cfgCopy, false)
}

func (e *Engine) restorePAC(cfgCopy config.Config) error {
	return e.reloadPACInternal(cfgCopy, true)
}

func (e *Engine) reloadPACInternal(cfgCopy config.Config, force bool) error {
	e.pacReloadMu.Lock()
	defer e.pacReloadMu.Unlock()
	e.mu.Lock()
	pacActive := e.pacActive
	pacFac := e.pacFactory
	parent := e.runCtx
	prevPAC := e.pac
	e.mu.Unlock()
	if (!pacActive && !force) || pacFac == nil || parent == nil {
		return nil
	}
	e.stopPACAndWait()
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			time.Sleep(150 * time.Millisecond)
		}
		newPAC, err := pacFac(cfgCopy)
		if err != nil {
			lastErr = err
			continue
		}
		if err := e.startPAC(parent, newPAC); err != nil {
			lastErr = err
			continue
		}
		e.mu.Lock()
		usedNow := e.lastUsedBytes
		e.mu.Unlock()
		_ = newPAC.SetCapMbps(e.computeEffectiveVideoCap(time.Now().UTC(), usedNow))
		_ = newPAC.SetBulkCapMbps(e.computeEffectiveBulkCap())
		return nil
	}
	e.mu.Lock()
	if e.pac == nil || e.pac == prevPAC {
		e.pacActive = false
		e.pac = nil
	}
	e.mu.Unlock()
	return lastErr
}

func pruneOldDiagnostics(dataDir string, cutoff time.Time) {
	entries, err := os.ReadDir(dataDir)
	if err != nil {
		return
	}
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		name := ent.Name()
		if !strings.HasPrefix(name, "diagnostics-") || !strings.HasSuffix(name, ".json") {
			continue
		}
		if info, iErr := ent.Info(); iErr == nil && info.ModTime().Before(cutoff) {
			_ = os.Remove(filepath.Join(dataDir, name))
		}
	}
}

func (e *Engine) ensureFamilySnapsLoaded() {
	e.familyLoadMu.Lock()
	defer e.familyLoadMu.Unlock()
	e.mu.Lock()
	if e.loadedFamilySnaps {
		e.mu.Unlock()
		return
	}
	st := e.store
	e.mu.Unlock()
	if st == nil {
		e.mu.Lock()
		e.loadedFamilySnaps = true
		e.mu.Unlock()
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	raw, ok, err := st.GetMeta(ctx, metaFamilySnapshots)
	cancel()
	if err != nil {
		// Leave loadedFamilySnaps false so transient SQLite errors retry on next call.
		return
	}
	var loaded []familyguard.Snapshot
	if ok && raw != "" {
		if snaps, pErr := familyguard.ParseSnapshots(raw); pErr == nil {
			loaded = snaps
		}
	}
	e.mu.Lock()
	for _, s := range e.familySnaps {
		loaded = familyguard.AppendSnapshot(loaded, s)
	}
	e.familySnaps = loaded
	e.loadedFamilySnaps = true
	e.mu.Unlock()
}

func (e *Engine) recordFamilySnapshot(s familyguard.Snapshot) {
	e.ensureFamilySnapsLoaded()
	e.mu.Lock()
	next := familyguard.AppendSnapshot(e.familySnaps, s)
	e.familySnaps = next
	st := e.store
	e.mu.Unlock()
	if st == nil {
		return
	}
	if raw, err := familyguard.EncodeSnapshots(next); err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = st.SetMeta(ctx, metaFamilySnapshots, raw)
		cancel()
	}
}

func (e *Engine) recordPIDName(pid uint32) {
	if pid == 0 {
		return
	}
	e.pidMu.Lock()
	if e.pidNames == nil {
		e.pidNames = make(map[uint32]string)
	}
	if _, seen := e.pidNames[pid]; seen || len(e.pidNames) >= 512 {
		e.pidMu.Unlock()
		return
	}
	epoch := e.pidEpoch
	fn := e.resolvePIDFn
	e.pidMu.Unlock()
	if fn == nil {
		return
	}
	if name := fn(pid); name != "" {
		e.pidMu.Lock()
		if e.pidEpoch == epoch && len(e.pidNames) < 512 {
			e.pidNames[pid] = name
		}
		e.pidMu.Unlock()
	}
}

func (e *Engine) cachedPIDName(pid uint32) string {
	e.pidMu.Lock()
	name := e.pidNames[pid]
	e.pidMu.Unlock()
	return name
}

func (e *Engine) resetPIDNames() {
	e.pidMu.Lock()
	e.pidEpoch++
	if e.pidNames != nil {
		clear(e.pidNames)
	}
	e.pidMu.Unlock()
}

func resolveProcessName(pid uint32, svcOwners map[uint32]string) string {
	name := winapi.ProcessName(pid)
	if name == "" {
		return ""
	}
	if strings.EqualFold(name, "svchost.exe") && svcOwners != nil {
		if svcName := svcOwners[pid]; svcName != "" && !strings.EqualFold(svcName, "svchost.exe") {
			return "svchost(" + svcName + ")"
		}
	}
	return name
}

func saveCounters(ctx context.Context, st *sqlite.Store, list []accounting.NICCounter) error {
	raw, err := json.Marshal(list)
	if err != nil {
		return err
	}
	return st.SetMeta(ctx, metaLastNICCounters, string(raw))
}

func (e *Engine) autoLearnSafeVideoHosts(now time.Time, dnsSrv *dnsproxy.Proxy) {
	if !e.cfgMu.TryLock() {
		return
	}
	defer e.cfgMu.Unlock()
	e.mu.Lock()
	if e.pauseForGames || !e.cfg.PACEnabled || len(e.cfg.CustomVideoDomains) >= maxAutoLearnedVideoHosts {
		e.mu.Unlock()
		return
	}
	prevCfg := e.cfg
	cfgCopy := e.cfg
	existing := pacproxy.BuildSuffixes(cfgCopy.SocialVideo, cfgCopy.CustomVideoDomains)
	e.mu.Unlock()

	candidates := filterVideoHosts(dnsSrv.CachedDomains(now), existing, maxAutoLearnedVideoHosts-len(cfgCopy.CustomVideoDomains), autocover.HighConfidenceVideoHost)
	if len(candidates) == 0 {
		return
	}
	cfgCopy.CustomVideoDomains = append(append([]string(nil), cfgCopy.CustomVideoDomains...), candidates...)
	cfgPath := filepath.Join(cfgCopy.DataDir, "config.json")
	if err := config.Save(cfgPath, cfgCopy); err != nil {
		return
	}
	e.mu.Lock()
	pacSrv := e.pac
	e.mu.Unlock()
	if pacSrv != nil {
		// Atomic suffix swap keeps live video streams uninterrupted.
		pacSrv.SetSuffixes(pacproxy.BuildSuffixes(cfgCopy.SocialVideo, cfgCopy.CustomVideoDomains))
	} else if err := e.reloadPAC(cfgCopy); err != nil {
		_ = config.Save(cfgPath, prevCfg)
		if prevCfg.PACEnabled {
			_ = e.restorePAC(prevCfg)
		}
		return
	}
	e.mu.Lock()
	e.cfg = cfgCopy
	e.cachedSugHostsAt = time.Time{}
	e.mu.Unlock()
}

func pickSuggestedVideoHosts(cached, existing []string, limit int) []string {
	return filterVideoHosts(cached, existing, limit, autocover.SafeVideoHost)
}

func filterVideoHosts(cached, existing []string, limit int, matchFn func(string) bool) []string {
	if limit <= 0 || len(cached) == 0 {
		return nil
	}
	sort.Strings(cached)
	var out []string
	for _, raw := range cached {
		d := strings.ToLower(strings.Trim(strings.TrimSpace(raw), "."))
		if !matchFn(d) {
			continue
		}
		covered := false
		for _, suf := range existing {
			s := strings.ToLower(strings.Trim(strings.TrimSpace(suf), "."))
			if d == s || strings.HasSuffix(d, "."+s) {
				covered = true
				break
			}
		}
		if covered {
			continue
		}
		out = append(out, d)
		if len(out) >= limit {
			break
		}
	}
	return out
}

func activePolicyShields(reg winapi.Registry) []string {
	if reg == nil {
		return nil
	}
	var out []string
	if v, err := reg.ReadDWORD("HKLM", `SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization`, "DODownloadMode"); err == nil && v.Exists && v.Value <= 1 {
		out = append(out, "Windows Update")
	}
	if v, err := reg.ReadDWORD("HKLM", `SOFTWARE\Policies\Microsoft\WindowsStore`, "AutoDownload"); err == nil && v.Exists && v.Value == 2 {
		out = append(out, "Store")
	}
	if v, err := reg.ReadDWORD("HKCU", `Software\Microsoft\OneDrive`, "UserSettingMeteredNetworkEnabled"); err == nil && v.Exists && v.Value == 1 {
		out = append(out, "OneDrive")
	}
	if v, err := reg.ReadDWORD("HKLM", `SOFTWARE\Policies\Microsoft\Windows\BITS`, "EnableBITSMaxBandwidth"); err == nil && v.Exists && v.Value == 1 {
		out = append(out, "BITS Cap")
	}
	cBg, cErr := reg.ReadDWORD("HKLM", `SOFTWARE\Policies\Google\Chrome`, "BackgroundModeEnabled")
	eBg, eErr := reg.ReadDWORD("HKLM", `SOFTWARE\Policies\Microsoft\Edge`, "BackgroundModeEnabled")
	if (cErr == nil && cBg.Exists && cBg.Value == 0) || (eErr == nil && eBg.Exists && eBg.Value == 0) {
		out = append(out, "Browser Bg Off")
	}
	wsOff, wsErr := reg.ReadDWORD("HKLM", `SOFTWARE\Policies\Microsoft\Windows\Windows Search`, "DisableWebSearch")
	wdOff, wdErr := reg.ReadDWORD("HKLM", `SOFTWARE\Policies\Microsoft\Dsh`, "AllowNewsAndInterests")
	if (wsErr == nil && wsOff.Exists && wsOff.Value == 1) || (wdErr == nil && wdOff.Exists && wdOff.Value == 0) {
		out = append(out, "Search/Widgets Off")
	}
	if v, err := reg.ReadDWORD("HKLM", `SOFTWARE\Policies\Microsoft\Windows\CloudContent`, "DisableCloudOptimizedContent"); err == nil && v.Exists && v.Value == 1 {
		out = append(out, "Spotlight Off")
	}
	return out
}

type tier2CacheKey struct {
	OptIn           bool
	HVCIEnabled     bool
	AntiCheat       string
	DLLPath         string
	ExpectedSHA256  string
	RateMbps        float64
	MTU             int
	StatOK          bool
	FileSize        int64
	ModTimeUnixNano int64
}

func (e *Engine) cachedTier2Decision(in tier2.GateInput) tier2.Decision {
	key := tier2CacheKey{
		OptIn:          in.OptIn,
		HVCIEnabled:    in.HVCIEnabled,
		AntiCheat:      strings.Join(in.AntiCheatActive, "\x00"),
		DLLPath:        in.DLLPath,
		ExpectedSHA256: in.ExpectedSHA256,
		RateMbps:       in.RateMbps,
		MTU:            in.MTU,
	}
	if in.OptIn && strings.TrimSpace(in.DLLPath) != "" {
		if fi, err := os.Lstat(in.DLLPath); err == nil {
			key.StatOK = true
			key.FileSize = fi.Size()
			key.ModTimeUnixNano = fi.ModTime().UnixNano()
		}
	}
	e.tier2CacheMu.Lock()
	if e.tier2CacheValid && e.tier2CacheKey == key {
		dec := e.tier2CacheDec
		e.tier2CacheMu.Unlock()
		return dec
	}
	e.tier2CacheMu.Unlock()

	e.tier2EvalCount.Add(1)
	dec := tier2.Evaluate(in)

	e.tier2CacheMu.Lock()
	e.tier2CacheKey = key
	e.tier2CacheDec = dec
	e.tier2CacheValid = true
	e.tier2CacheMu.Unlock()
	return dec
}
