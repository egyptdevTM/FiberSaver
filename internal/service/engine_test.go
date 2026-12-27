package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/egyptdevTM/FiberSaver/internal/core/accounting"
	"github.com/egyptdevTM/FiberSaver/internal/core/autocover"
	"github.com/egyptdevTM/FiberSaver/internal/core/burst"
	"github.com/egyptdevTM/FiberSaver/internal/core/config"
	"github.com/egyptdevTM/FiberSaver/internal/core/dnsfilter"
	"github.com/egyptdevTM/FiberSaver/internal/core/dnsproxy"
	"github.com/egyptdevTM/FiberSaver/internal/core/pacproxy"
	"github.com/egyptdevTM/FiberSaver/internal/core/tier2"
	"github.com/egyptdevTM/FiberSaver/internal/ipc"
	"github.com/egyptdevTM/FiberSaver/internal/store/sqlite"
	"github.com/egyptdevTM/FiberSaver/internal/winapi"
)

type fakeCounters struct {
	rx uint64
	tx uint64
}

func (f *fakeCounters) ReadNICCounters(_ context.Context) ([]accounting.NICCounter, error) {
	return []accounting.NICCounter{{InterfaceLUID: 1, InOctets: f.rx, OutOctets: f.tx}}, nil
}

func (f *fakeCounters) ListAdapterInfo(_ context.Context) ([]winapi.AdapterInfo, error) {
	return []winapi.AdapterInfo{{
		LUID:      1,
		GUID:      "{11111111-1111-1111-1111-111111111111}",
		Alias:     "Ethernet",
		MediaKind: "ethernet",
		Hardware:  true,
		Up:        true,
		InOctets:  f.rx,
		OutOctets: f.tx,
	}}, nil
}

func TestEngineReconcilesETWAndNICDeltas(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	cfg := config.Default(dir)
	cfg.CapGB = 100
	cfg.DNSBlocklistPreset = ""
	st, err := sqlite.Open(ctx, filepath.Join(dir, "svc.db"))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer func() { _ = st.Close() }()

	fc := &fakeCounters{rx: 1_000_000, tx: 200_000}
	eng := NewEngine(cfg, st, fc, nil, nil, time.Minute, true)

	// Baseline snapshot.
	resp := eng.HandleIPC(ipc.Request{Cmd: "snapshot"})
	if !resp.OK || resp.Status == nil || resp.Status.UsedBytes != 0 {
		t.Fatalf("unexpected baseline response: %+v", resp)
	}

	// Simulate ETW attributing 300 KB of the 500 KB NIC delta to PID 4242.
	eng.reconciler.Record(accounting.PacketEvent{
		Timestamp: time.Now().UTC(),
		PID:       4242,
		Remote:    netip.MustParseAddr("142.250.180.14"),
		RxBytes:   250_000,
		TxBytes:   50_000,
	})
	fc.rx += 400_000
	fc.tx += 100_000

	resp = eng.HandleIPC(ipc.Request{Cmd: "snapshot"})
	if !resp.OK || resp.Status.UsedBytes != 500_000 {
		t.Fatalf("expected 500000 used bytes, got %+v", resp.Status)
	}

	now := time.Now().UTC()
	top, err := st.TopProcesses(ctx, now.Add(-time.Hour), now.Add(time.Hour), 5)
	if err != nil {
		t.Fatalf("TopProcesses: %v", err)
	}
	if len(top) != 2 || top[0].PID != 4242 || top[0].RxBytes != 250_000 || top[1].PID != 0 || top[1].RxBytes != 150_000 {
		t.Fatalf("unexpected per-PID reconciliation: %+v", top)
	}

	val := true
	denied := eng.HandleIPC(ipc.Request{Cmd: "pause_games", Value: &val})
	if denied.OK {
		t.Fatal("expected unprivileged pause_games call to be rejected")
	}
	resp = eng.HandleIPCWithAuth(ipc.Request{Cmd: "pause_games", Value: &val}, true)
	if !resp.OK || !resp.Status.PauseForGames {
		t.Fatalf("expected pause_for_games=true, got %+v", resp)
	}

	topResp := eng.HandleIPC(ipc.Request{Cmd: "top_processes"})
	if !topResp.OK || len(topResp.TopProcesses) != 2 {
		t.Fatalf("expected 2 top_processes entries, got %+v", topResp)
	}
	if topResp.TopProcesses[1].Name != "unattributed" {
		t.Fatalf("expected PID 0 named unattributed, got %+v", topResp.TopProcesses[1])
	}
	if got := clampInt64(^uint64(0)); got != 9223372036854775807 {
		t.Fatalf("clampInt64 overflow = %d", got)
	}

	eng.SetHVCI(true)
	stResp := eng.HandleIPC(ipc.Request{Cmd: "status"})
	if !stResp.OK || stResp.Status == nil || !stResp.Status.HVCIEnabled {
		t.Fatalf("expected hvci_enabled=true, got %+v", stResp.Status)
	}

	// Verify low-disk pauses writes and high-RAM triggers trim.
	trimmed := false
	eng.healthProbe = func(_ string) SystemHealth {
		return SystemHealth{
			DataFreeBytes: 100 << 20, // < 256 MiB critical floor
			HasDisk:       true,
			RAMLoadPct:    93,
			AvailPhysMB:   300,
			HasRAM:        true,
		}
	}
	eng.trimMem = func() { trimmed = true }
	fc.rx += 999_000
	lowResp := eng.HandleIPC(ipc.Request{Cmd: "snapshot"})
	if !trimmed {
		t.Fatal("expected TrimCurrentProcess callback under high RAM load")
	}
	if lowResp.Status.DiskWarning == "" {
		t.Fatal("expected critical disk warning")
	}
	if lowResp.Status.UsedBytes != 500_000 {
		t.Fatalf("expected writes paused at 500000 bytes, got %d", lowResp.Status.UsedBytes)
	}

	dnsOn := true
	dnsDenied := eng.HandleIPC(ipc.Request{Cmd: "set_dns", Value: &dnsOn})
	if dnsDenied.OK {
		t.Fatal("expected unprivileged set_dns call to be rejected")
	}
	dnsResp := eng.HandleIPCWithAuth(ipc.Request{Cmd: "set_dns", Value: &dnsOn}, true)
	if !dnsResp.OK {
		t.Fatalf("expected set_dns OK, got %+v", dnsResp)
	}
	loadedCfg, err := config.Load(filepath.Join(dir, "config.json"))
	if err != nil || !loadedCfg.DNSEnabled {
		t.Fatalf("expected persisted dns_enabled=true, got cfg=%+v err=%v", loadedCfg, err)
	}

	// Verify set_pac is admin-gated and persisted cleanly.
	pacOn := true
	if eng.HandleIPC(ipc.Request{Cmd: "set_pac", Value: &pacOn}).OK {
		t.Fatal("expected unprivileged set_pac call to be rejected")
	}
	pacResp := eng.HandleIPCWithAuth(ipc.Request{Cmd: "set_pac", Value: &pacOn}, true)
	if !pacResp.OK {
		t.Fatalf("expected set_pac OK, got %+v", pacResp)
	}
	loadedCfg, err = config.Load(filepath.Join(dir, "config.json"))
	if err != nil || !loadedCfg.PACEnabled {
		t.Fatalf("expected persisted pac_enabled=true, got cfg=%+v err=%v", loadedCfg, err)
	}
	if pacResp.Status == nil || pacResp.Status.Savings == nil {
		t.Fatalf("expected real-time savings payload in status, got %+v", pacResp.Status)
	}
	eng.SetDefender(winapi.DefenderStatus{RealTimeEnabled: true, TamperProtection: true})
	dResp := eng.HandleIPC(ipc.Request{Cmd: "status"})
	if !dResp.OK || !dResp.Status.DefenderOK {
		t.Fatalf("expected defender_ok=true, got %+v", dResp.Status)
	}
}

func TestStartPACHonestBindStatusAndCollision(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Occupy a loopback port so we prove startPAC refuses to report pac_active=true on bind failure.
	occ, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen occupied port: %v", err)
	}
	defer func() { _ = occ.Close() }()

	dataDir := t.TempDir()
	eng := NewEngine(config.Default(dataDir), nil, nil, nil, nil, time.Minute, false)
	badPAC, err := pacproxy.New(pacproxy.Config{ListenAddr: occ.Addr().String(), CapMbps: 3.5})
	if err != nil {
		t.Fatalf("pacproxy.New bad: %v", err)
	}
	if err := eng.startPAC(ctx, badPAC); err == nil {
		t.Fatal("expected startPAC to fail when port is already occupied")
	}
	if st := eng.HandleIPC(ipc.Request{Cmd: "status"}).Status; st.PACActive {
		t.Fatal("pac_active must stay false after bind failure")
	}

	goodPAC, err := pacproxy.New(pacproxy.Config{ListenAddr: "127.0.0.1:0", CapMbps: 3.5})
	if err != nil {
		t.Fatalf("pacproxy.New good: %v", err)
	}
	if err := eng.startPAC(ctx, goodPAC); err != nil {
		t.Fatalf("expected startPAC on ephemeral port to succeed: %v", err)
	}
	if st := eng.HandleIPC(ipc.Request{Cmd: "status"}).Status; !st.PACActive {
		t.Fatal("expected pac_active=true once listener bound")
	}
	if eng.HandleIPC(ipc.Request{Cmd: "set_pac_cap", Mbps: 2.0}).OK {
		t.Fatal("expected unprivileged set_pac_cap to be rejected")
	}
	capResp := eng.HandleIPCWithAuth(ipc.Request{Cmd: "set_pac_cap", Mbps: 2.0}, true)
	if !capResp.OK || capResp.Status.Savings.VideoCapMbps != 2.0 {
		t.Fatalf("expected live video cap updated to 2.0 Mbps, got %+v", capResp)
	}
	if eng.HandleIPCWithAuth(ipc.Request{Cmd: "set_pac_cap", Mbps: -1}, true).OK {
		t.Fatal("expected negative set_pac_cap to be rejected")
	}
	if eng.HandleIPC(ipc.Request{Cmd: "set_cap_gb", CapGB: 500}).OK {
		t.Fatal("expected unprivileged set_cap_gb to be rejected")
	}
	capGBResp := eng.HandleIPCWithAuth(ipc.Request{Cmd: "set_cap_gb", CapGB: 500}, true)
	if !capGBResp.OK || capGBResp.Status.CapBytes != 500_000_000_000 {
		t.Fatalf("expected CapBytes=500GB, got %+v", capGBResp)
	}
	if eng.HandleIPCWithAuth(ipc.Request{Cmd: "set_cap_gb", CapGB: 0}, true).OK {
		t.Fatal("expected zero cap_gb to be rejected")
	}
	if eng.HandleIPC(ipc.Request{Cmd: "set_renewal_day", RenewalDay: 15}).OK {
		t.Fatal("expected unprivileged set_renewal_day to be rejected")
	}
	if eng.HandleIPCWithAuth(ipc.Request{Cmd: "set_renewal_day", RenewalDay: 0}, true).OK {
		t.Fatal("expected renewal_day=0 to be rejected")
	}
	if eng.HandleIPCWithAuth(ipc.Request{Cmd: "set_renewal_day", RenewalDay: 32}, true).OK {
		t.Fatal("expected renewal_day=32 to be rejected")
	}
	renResp := eng.HandleIPCWithAuth(ipc.Request{Cmd: "set_renewal_day", RenewalDay: 15}, true)
	if !renResp.OK || renResp.Status == nil || renResp.Status.RenewalDay != 15 {
		t.Fatalf("expected RenewalDay=15, got %+v", renResp)
	}
	reloadedCfg, err := config.Load(filepath.Join(dataDir, "config.json"))
	if err != nil || reloadedCfg.RenewalDay != 15 {
		t.Fatalf("expected persisted RenewalDay=15, got (%v, %+v)", err, reloadedCfg.RenewalDay)
	}
	// Changing video quality preset while paused must persist preference without un-pausing live cap.
	pauseOn := true
	if pOn := eng.HandleIPCWithAuth(ipc.Request{Cmd: "pause_games", Value: &pauseOn}, true); !pOn.OK || pOn.Status.Savings.VideoCapMbps != 100.0 {
		t.Fatalf("expected pause_games=true to uncap immediately to 100.0, got %+v", pOn)
	}
	if pResp := eng.HandleIPCWithAuth(ipc.Request{Cmd: "set_pac_cap", Mbps: 3.5}, true); !pResp.OK || pResp.Status.Savings.VideoCapMbps != 100.0 {
		t.Fatalf("expected live VideoCapMbps to stay paused at 100.0, got %+v", pResp)
	}
	pauseOff := false
	if pOff := eng.HandleIPCWithAuth(ipc.Request{Cmd: "pause_games", Value: &pauseOff}, true); !pOff.OK || pOff.Status.Savings.VideoCapMbps != 3.5 {
		t.Fatalf("expected pause_games=false to restore saved 3.5 Mbps cap, got %+v", pOff)
	}
}

func TestEngineShutdownFlushesSavings(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	dir := t.TempDir()
	cfg := config.Default(dir)
	st, err := sqlite.Open(ctx, filepath.Join(dir, "flush.db"))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer func() { _ = st.Close() }()

	fc := &fakeCounters{rx: 1000, tx: 500}
	eng := NewEngine(cfg, st, fc, nil, nil, time.Hour, false)
	done := make(chan struct{})
	go func() {
		defer close(done)
		eng.Run(ctx)
	}()
	time.Sleep(50 * time.Millisecond)

	// Record LAN bytes right before shutdown and verify they persist via final flush.
	eng.reconciler.Record(accounting.PacketEvent{
		PID:     42,
		Remote:  netip.MustParseAddr("192.168.1.5"),
		RxBytes: 12345,
	})
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Engine.Run did not exit promptly")
	}
	raw, ok, err := st.GetMeta(context.Background(), metaSavingsCycle)
	if err != nil || !ok || raw == "" {
		t.Fatalf("expected persisted savings meta on shutdown, ok=%v err=%v", ok, err)
	}
	if !strings.Contains(raw, "12345") {
		t.Fatalf("expected 12345 LAN excluded bytes flushed on shutdown, got %s", raw)
	}
}

type fakeQUICFirewall struct {
	blocked int
	deleted []uint64
}

func (f *fakeQUICFirewall) BlockAppOutbound(_, _ string) ([]uint64, error) { return nil, nil }
func (f *fakeQUICFirewall) DeleteFilter(id uint64) error {
	f.deleted = append(f.deleted, id)
	return nil
}
func (f *fakeQUICFirewall) BlockQUIC() ([]uint64, error) {
	f.blocked++
	return []uint64{101, 102}, nil
}

func TestEngineQUICGuardLiveToggleAndGamePause(t *testing.T) {
	dir := t.TempDir()
	eng := NewEngine(config.Default(dir), nil, nil, nil, nil, time.Minute, true)
	fw := &fakeQUICFirewall{}
	eng.SetFirewall(fw)
	eng.syncQUICGuard()

	if st := eng.HandleIPC(ipc.Request{Cmd: "status"}).Status; !st.QUICGuardActive || fw.blocked != 1 {
		t.Fatalf("expected QUIC guard active on default config, got active=%t blocked=%d", st.QUICGuardActive, fw.blocked)
	}
	// Pause for Games must remove dynamic UDP/443 filters immediately.
	pauseOn := true
	if st := eng.HandleIPCWithAuth(ipc.Request{Cmd: "pause_games", Value: &pauseOn}, true).Status; st.QUICGuardActive || len(fw.deleted) != 2 {
		t.Fatalf("expected pause_games=true to drop QUIC filters, got active=%t deleted=%v", st.QUICGuardActive, fw.deleted)
	}
	// Resume must re-arm dynamic UDP/443 filters immediately.
	pauseOff := false
	if st := eng.HandleIPCWithAuth(ipc.Request{Cmd: "pause_games", Value: &pauseOff}, true).Status; !st.QUICGuardActive || fw.blocked != 2 {
		t.Fatalf("expected pause_games=false to re-arm QUIC guard, got active=%t blocked=%d", st.QUICGuardActive, fw.blocked)
	}
	// Explicit opt-out via set_quic_guard persists and removes filters.
	off := false
	if eng.HandleIPC(ipc.Request{Cmd: "set_quic_guard", Value: &off}).OK {
		t.Fatal("expected unprivileged set_quic_guard to be rejected")
	}
	if st := eng.HandleIPCWithAuth(ipc.Request{Cmd: "set_quic_guard", Value: &off}, true).Status; st.QUICGuardActive || len(fw.deleted) != 4 {
		t.Fatalf("expected set_quic_guard=false to disable guard, got active=%t deleted=%v", st.QUICGuardActive, fw.deleted)
	}
}

func TestEngineMaxSaverApproveHostAndSuggested(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Default(dir)
	eng := NewEngine(cfg, nil, nil, nil, nil, time.Minute, false)

	// Switch to max-saver profile.
	profResp := eng.HandleIPCWithAuth(ipc.Request{Cmd: "set_profile", Profile: "max-saver"}, true)
	if !profResp.OK || profResp.Status == nil || profResp.Status.ActiveProfile != "max-saver" {
		t.Fatalf("expected max-saver profile OK, got %+v", profResp)
	}
	loaded, err := config.Load(filepath.Join(dir, "config.json"))
	if err != nil || loaded.PACCapMbps != 2.0 || loaded.HourlyCapGB != 3.0 || !loaded.SocialVideo || !loaded.AutoQuality || loaded.DNSBlocklistPreset != "hagezi-pro-plus" {
		t.Fatalf("unexpected persisted max-saver config: %+v err=%v", loaded, err)
	}

	// approve_video_host rejects banking/auth hosts and accepts high-confidence video hosts.
	if eng.HandleIPCWithAuth(ipc.Request{Cmd: "approve_video_host", Host: "login.mybank.com"}, true).OK {
		t.Fatal("expected banking/login host to be rejected")
	}
	if eng.HandleIPC(ipc.Request{Cmd: "approve_video_host", Host: "video.example.org"}).OK {
		t.Fatal("expected unprivileged approve_video_host to be rejected")
	}
	if okResp := eng.HandleIPCWithAuth(ipc.Request{Cmd: "approve_video_host", Host: "video.example.org"}, true); !okResp.OK {
		t.Fatalf("expected video.example.org approval OK, got %+v", okResp)
	}

	// pickSuggestedVideoHosts excludes already-covered hosts and unsafe domains.
	got := pickSuggestedVideoHosts(
		[]string{"bank.example.com", "rr1.googlevideo.com", "video.example.org", "hls.newstream.net"},
		pacproxy.BuildSuffixes(true, []string{"video.example.org"}),
		5,
	)
	if len(got) != 1 || got[0] != "hls.newstream.net" {
		t.Fatalf("pickSuggestedVideoHosts = %v, want [hls.newstream.net]", got)
	}

	// autoLearnSafeVideoHosts adds safe matches automatically and blocks banking/auth hosts.
	cfg2 := config.Default(t.TempDir())
	cfg2.PACEnabled = true
	eng2 := NewEngine(cfg2, nil, nil, nil, nil, time.Minute, false)
	dc := dnsfilter.NewDomainCache()
	now := time.Now().UTC()
	dc.Put(netip.MustParseAddr("1.2.3.4"), "hls.autolearn.net", 5*time.Minute, now)
	dc.Put(netip.MustParseAddr("1.2.3.5"), "login.mybank.com", 5*time.Minute, now)
	dc.Put(netip.MustParseAddr("1.2.3.6"), "stream.api.example.com", 5*time.Minute, now)
	dc.Put(netip.MustParseAddr("1.2.3.7"), "video.api.example.com", 5*time.Minute, now)
	dp, err := dnsproxy.New(dnsproxy.Config{
		ListenAddr: "127.0.0.1:0",
		Upstreams:  []string{"1.1.1.1:53"},
	}, dnsfilter.New(false), dc)
	if err != nil {
		t.Fatalf("dnsproxy.New: %v", err)
	}
	eng2.autoLearnSafeVideoHosts(now, dp)
	saved, err := config.Load(filepath.Join(cfg2.DataDir, "config.json"))
	if err != nil {
		t.Fatalf("load saved config: %v", err)
	}
	if len(saved.CustomVideoDomains) != 1 || saved.CustomVideoDomains[0] != "hls.autolearn.net" {
		t.Fatalf("expected only hls.autolearn.net auto-learned, got %v", saved.CustomVideoDomains)
	}
}

func TestEngineCachesShortLivedPIDName(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	cfg := config.Default(dir)
	cfg.CapGB = 100
	cfg.DNSBlocklistPreset = ""
	st, err := sqlite.Open(ctx, filepath.Join(dir, "pidcache.db"))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer func() { _ = st.Close() }()

	fc := &fakeCounters{rx: 100_000, tx: 50_000}
	eng := NewEngine(cfg, st, fc, nil, nil, time.Minute, true)
	if r := eng.HandleIPC(ipc.Request{Cmd: "snapshot"}); !r.OK {
		t.Fatalf("baseline snapshot failed: %+v", r)
	}

	eng.resolvePIDFn = func(pid uint32) string {
		if pid == 99999 {
			return "shortlived.exe"
		}
		return ""
	}
	eng.recordPIDName(99999)
	eng.reconciler.Record(accounting.PacketEvent{
		Timestamp: time.Now().UTC(),
		PID:       99999,
		Remote:    netip.MustParseAddr("142.250.180.14"),
		RxBytes:   12_345,
		TxBytes:   6_789,
	})
	// Simulate process exiting before takeSnapshot runs.
	eng.resolvePIDFn = func(_ uint32) string { return "" }
	fc.rx += 12_345
	fc.tx += 6_789
	if r := eng.HandleIPC(ipc.Request{Cmd: "snapshot"}); !r.OK {
		t.Fatalf("snapshot failed: %+v", r)
	}
	if cached := eng.cachedPIDName(99999); cached != "" {
		t.Fatalf("expected PID name cache cleared after snapshot, got %q", cached)
	}
	now := time.Now().UTC()
	topAfter, err := st.TopProcesses(ctx, now.Add(-time.Hour), now.Add(time.Hour), 10)
	if err != nil {
		t.Fatalf("TopProcesses: %v", err)
	}
	for _, r := range topAfter {
		if r.PID == 99999 && r.Name == "shortlived.exe" {
			return
		}
	}
	t.Fatalf("expected short-lived PID 99999 persisted as shortlived.exe, got %+v", topAfter)
}

type noopETW struct{}

func (noopETW) Start(_ context.Context, _ func(accounting.PacketEvent)) error { return nil }

func TestSnapshotPreservesETWErrorWhenInactive(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	cfg := config.Default(dir)
	cfg.CapGB = 100
	cfg.DNSBlocklistPreset = ""
	st, err := sqlite.Open(ctx, filepath.Join(dir, "etwerr.db"))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer func() { _ = st.Close() }()

	fc := &fakeCounters{rx: 1000, tx: 500}
	eng := NewEngine(cfg, st, fc, nil, noopETW{}, time.Minute, true)
	eng.SetError("ETW unavailable (using NIC totals): access denied")
	if r := eng.HandleIPC(ipc.Request{Cmd: "snapshot"}); !r.OK {
		t.Fatalf("snapshot failed: %+v", r)
	}
	got := eng.HandleIPC(ipc.Request{Cmd: "status"}).Status.LastError
	if !strings.HasPrefix(got, "ETW ") {
		t.Fatalf("expected ETW error preserved across snapshot, got %q", got)
	}
}

func TestFamilyGuardSyncStrictBudgetAndLanDNSAuth(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	cfg := config.Default(dir)
	cfg.CapGB = 150
	cfg.RenewalDay = 1
	cfg.AutoQuality = true
	cfg.PACCapMbps = 2.0
	st, err := sqlite.Open(ctx, filepath.Join(dir, "family.db"))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer func() { _ = st.Close() }()

	eng := NewEngine(cfg, st, &fakeCounters{rx: 1000, tx: 500}, nil, nil, time.Minute, true)
	// Non-admin must be denied set_lan_dns.
	wantOn := true
	if r := eng.HandleIPCWithAuth(ipc.Request{Cmd: "set_lan_dns", Value: &wantOn}, false); r.OK {
		t.Fatal("expected non-admin set_lan_dns rejected")
	}
	// Admin syncs ISP total to 130 GB (only 20 GB left -> under 5 GB/day on most cycle days).
	r := eng.HandleIPCWithAuth(ipc.Request{Cmd: "set_isp_used_gb", ISPUsedGB: 130}, true)
	if !r.OK || r.Status == nil || r.Status.FamilyGuard == nil {
		t.Fatalf("set_isp_used_gb failed: %+v", r)
	}
	if r.Status.FamilyGuard.OtherDevicesBytes < 120_000_000_000 {
		t.Fatalf("expected OtherDevicesBytes >= 120 GB, got %d", r.Status.FamilyGuard.OtherDevicesBytes)
	}
	if r.Status.FamilyGuard.AlertLevel != "critical" {
		t.Fatalf("expected critical alert, got %q", r.Status.FamilyGuard.AlertLevel)
	}
	// Admin toggle flips LAN DNS config cleanly to 0.0.0.0:53 and back to 127.0.0.1:53.
	if r := eng.HandleIPCWithAuth(ipc.Request{Cmd: "set_lan_dns", Value: &wantOn}, true); !r.OK || !r.Status.LANDNSEnabled {
		t.Fatalf("set_lan_dns ON failed: %+v", r)
	}
	if eng.cfg.DNSListenAddr != "0.0.0.0:53" {
		t.Fatalf("DNSListenAddr = %q, want 0.0.0.0:53", eng.cfg.DNSListenAddr)
	}
	wantOff := false
	if r := eng.HandleIPCWithAuth(ipc.Request{Cmd: "set_lan_dns", Value: &wantOff}, true); !r.OK || r.Status.LANDNSEnabled {
		t.Fatalf("set_lan_dns OFF failed: %+v", r)
	}
	if eng.cfg.DNSListenAddr != "127.0.0.1:53" {
		t.Fatalf("DNSListenAddr = %q, want 127.0.0.1:53", eng.cfg.DNSListenAddr)
	}
	// Strict <5 GB/day check steps 480p (2.0 Mbps) down smoothly to 360p (1.0 Mbps).
	eng.mu.Lock()
	eng.cfg.HouseholdOffsetBytes = 130_000_000_000
	eng.cfg.HouseholdOffsetCycle = "2026-12-01"
	eng.mu.Unlock()
	checkTime := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	if got := eng.computeEffectiveVideoCap(checkTime, 1_000_000_000); got > 1.0 {
		t.Fatalf("expected strict-budget cap <= 1.0 Mbps, got %.2f", got)
	}
}

func TestStartDNSClearsPointersOnExitForWatchdog(t *testing.T) {
	cfg := config.Default(t.TempDir())
	eng := NewEngine(cfg, nil, nil, nil, nil, time.Minute, false)
	dp, err := dnsproxy.New(dnsproxy.Config{
		ListenAddr: "127.0.0.1:0",
		Upstreams:  []string{"1.1.1.1:53"},
	}, dnsfilter.New(false), dnsfilter.NewDomainCache())
	if err != nil {
		t.Fatalf("dnsproxy.New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	if err := eng.startDNS(ctx, dp); err != nil {
		cancel()
		t.Fatalf("startDNS: %v", err)
	}
	eng.mu.Lock()
	done := eng.dnsDone
	eng.mu.Unlock()
	if done == nil {
		cancel()
		t.Fatal("expected dnsDone to be set while running")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for DNS exit goroutine")
	}
	eng.mu.Lock()
	dnsPtr, cancelFn, doneCh, active := eng.dns, eng.dnsCancel, eng.dnsDone, eng.dnsActive
	eng.mu.Unlock()
	if dnsPtr != nil || cancelFn != nil || doneCh != nil || active {
		t.Fatalf("expected DNS state cleared on exit so watchdog can restart, got dns=%v cancel=%v done=%v active=%v", dnsPtr != nil, cancelFn != nil, doneCh != nil, active)
	}
}

func TestTier2CacheAndBurstAlertClearedOnPause(t *testing.T) {
	dir := t.TempDir()
	dllPath := filepath.Join(dir, "WinDivert.dll")
	payload := []byte("mock-windivert-dll-bytes")
	if err := os.WriteFile(dllPath, payload, 0o600); err != nil {
		t.Fatalf("write mock dll: %v", err)
	}
	sum := sha256.Sum256(payload)
	hexSum := hex.EncodeToString(sum[:])

	cfg := config.Default(dir)
	cfg.Tier2OptIn = true
	cfg.Tier2DLLPath = dllPath
	cfg.Tier2ExpectedSHA256 = hexSum
	eng := NewEngine(cfg, nil, nil, nil, nil, time.Minute, false)

	in := tier2.GateInput{
		OptIn:          true,
		DLLPath:        dllPath,
		ExpectedSHA256: hexSum,
		RateMbps:       2.0,
		MTU:            1492,
	}
	d1 := eng.cachedTier2Decision(in)
	if !d1.Allowed {
		t.Fatalf("expected initial decision Allowed=true, got %+v", d1)
	}
	d2 := eng.cachedTier2Decision(in)
	if d2 != d1 || eng.tier2EvalCount.Load() != 1 {
		t.Fatalf("expected cache hit (evals=1), got evals=%d d2=%+v", eng.tier2EvalCount.Load(), d2)
	}
	// Modify file content/size -> cache must invalidate immediately and fail closed.
	if err := os.WriteFile(dllPath, append(payload, []byte("-tampered")...), 0o600); err != nil {
		t.Fatalf("rewrite dll: %v", err)
	}
	d3 := eng.cachedTier2Decision(in)
	if d3.Allowed || eng.tier2EvalCount.Load() != 2 {
		t.Fatalf("expected cache invalidation on file change (Allowed=false, evals=2), got evals=%d d3=%+v", eng.tier2EvalCount.Load(), d3)
	}

	// Pause for Games must clear any frozen burstAlert immediately.
	eng.mu.Lock()
	eng.burstAlert = &burst.Alert{AppName: "steam.exe", BytesInWindow: 1_200_000_000, WindowSeconds: 60}
	eng.mu.Unlock()
	pauseOn := true
	resp := eng.HandleIPCWithAuth(ipc.Request{Cmd: "pause_games", Value: &pauseOn}, true)
	if !resp.OK || resp.Status == nil || resp.Status.BurstAlert != nil {
		t.Fatalf("expected burstAlert cleared on pause_games=true, got %+v", resp.Status)
	}
}

func TestEngineRunWaitsForBackgroundMTUProbe(t *testing.T) {
	cfg := config.Default(t.TempDir())
	eng := NewEngine(cfg, nil, nil, nil, nil, time.Hour, false)
	started := make(chan struct{})
	release := make(chan struct{})
	finished := make(chan struct{})

	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		eng.Run(ctx)
	}()

	eng.bgWG.Add(1)
	go func() {
		defer eng.bgWG.Done()
		defer close(finished)
		close(started)
		<-release
	}()
	<-started

	cancel()
	select {
	case <-runDone:
		t.Fatal("Engine.Run returned while background task was still running")
	case <-time.After(150 * time.Millisecond):
	}
	close(release)
	select {
	case <-runDone:
	case <-time.After(2 * time.Second):
		t.Fatal("Engine.Run did not exit after background task completed")
	}
	select {
	case <-finished:
	default:
		t.Fatal("Engine.Run returned before background task finished")
	}
}

func TestManualVideoQualitySelectionRespectedOnHotspotAndHighUsage(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	dir := t.TempDir()
	cfg := config.Default(dir)
	cfg.Profile = "we-home"
	cfg.PACEnabled = true
	cfg.PACCapMbps = 2.0
	cfg.AutoQuality = true
	cfg.CapGB = 100
	cfg.RenewalDay = 1
	cfg.HouseholdOffsetCycle = "2026-12-01"
	cfg.HouseholdOffsetBytes = 92_000_000_000 // 92% used

	eng := NewEngine(cfg, nil, nil, nil, nil, time.Hour, false)
	pacSrv, err := pacproxy.New(pacproxy.Config{ListenAddr: "127.0.0.1:0", CapMbps: 1.0})
	if err != nil {
		t.Fatalf("pacproxy.New: %v", err)
	}
	if err := eng.startPAC(ctx, pacSrv); err != nil {
		t.Fatalf("startPAC: %v", err)
	}

	eng.mu.Lock()
	eng.networkTier = autocover.TierHotspotOrMobile
	eng.mu.Unlock()

	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)

	// With AutoQuality ON, hotspot (1.0 Mbps) + 92% used (save_hard) steps down to 240p (0.5 Mbps).
	if got := eng.computeEffectiveVideoCap(now, 0); got != 0.5 {
		t.Fatalf("AutoQuality=true on hotspot at 92%% used: got %.1f Mbps, want 0.5", got)
	}

	// Explicit quality selection turns AutoQuality OFF and takes effect immediately on hotspot + 92% usage.
	resp := eng.HandleIPCWithAuth(ipc.Request{Cmd: "set_pac_cap", Mbps: 12.0}, true)
	if !resp.OK || resp.Status == nil {
		t.Fatalf("set_pac_cap(12.0) failed: %+v", resp)
	}
	if resp.Status.AutoQuality {
		t.Fatal("expected set_pac_cap to switch AutoQuality off for manual selection")
	}
	if resp.Status.Savings.VideoCapMbps != 12.0 {
		t.Fatalf("expected live VideoCapMbps=12.0 on hotspot, got %.1f", resp.Status.Savings.VideoCapMbps)
	}
	if got := eng.computeEffectiveVideoCap(now, 0); got != 12.0 {
		t.Fatalf("AutoQuality=false on hotspot at 92%% usage: got %.1f Mbps, want 12.0", got)
	}
}
