package ipc

import (
	"time"

	"github.com/egyptdevTM/FiberSaver/internal/core/burst"
	"github.com/egyptdevTM/FiberSaver/internal/core/familyguard"
)

const (
	DefaultPipeName = `\\.\pipe\FiberSaverService`
	MaxMessageBytes = 64 * 1024
)

// Request is a single JSON message sent from the tray or CLI to fibersaver-svc.
type Request struct {
	Cmd        string  `json:"cmd"`
	Value      *bool   `json:"value,omitempty"`
	Mbps       float64 `json:"mbps,omitempty"`
	CapGB       float64  `json:"cap_gb,omitempty"`
	ISPUsedGB   float64  `json:"isp_used_gb,omitempty"`
	HourlyCapGB *float64 `json:"hourly_cap_gb,omitempty"`
	RenewalDay  int      `json:"renewal_day,omitempty"`
	Profile     string   `json:"profile,omitempty"`
	Host        string   `json:"host,omitempty"`
}

// TopProcessEntry summarizes billing-cycle usage for one process (PID 0 = unattributed).
type TopProcessEntry struct {
	PID     uint32 `json:"pid"`
	Name    string `json:"name"`
	RxBytes int64  `json:"rx_bytes"`
	TxBytes int64  `json:"tx_bytes"`
}

// Response is returned by fibersaver-svc for every IPC request.
type Response struct {
	OK           bool              `json:"ok"`
	Error        string            `json:"error,omitempty"`
	Status       *StatusPayload    `json:"status,omitempty"`
	TopProcesses []TopProcessEntry `json:"top_processes,omitempty"`
}

// SavingsPayload exposes real-time exact counters and conservative estimated savings.
type SavingsPayload struct {
	LANExcludedBytes    uint64  `json:"lan_excluded_bytes"`
	DNSBlockedCount     uint64  `json:"dns_blocked_count"`
	DNSSavedEstBytes    uint64  `json:"dns_saved_est_bytes"`
	VideoPacedBytes     uint64  `json:"video_paced_bytes"`
	BulkPacedBytes      uint64  `json:"bulk_paced_bytes,omitempty"`
	VideoSavedEstBytes  uint64  `json:"video_saved_est_bytes"`
	TotalSavedEstBytes  uint64  `json:"total_saved_est_bytes"`
	QuotaSavedPct       float64 `json:"quota_saved_pct"`
	EffectiveAvoidedPct float64 `json:"effective_avoided_pct"`
	ActiveVideoTunnels  int64   `json:"active_video_tunnels"`
	VideoLiveMbps       float64 `json:"video_live_mbps"`
	VideoCapMbps        float64 `json:"video_cap_mbps"`
	BulkCapMbps         float64 `json:"bulk_cap_mbps,omitempty"`
	UsedBytesPerMin     float64 `json:"used_bytes_per_min,omitempty"`
	SavedBytesPerMin    float64 `json:"saved_bytes_per_min,omitempty"`
	RateState           string  `json:"rate_state,omitempty"`
}

// StatusPayload reports live service metrics, quota usage, and toggle state.
type StatusPayload struct {
	Version          string          `json:"version"`
	UptimeSeconds    int64           `json:"uptime_seconds"`
	UsedBytes        int64           `json:"used_bytes"`
	CapBytes         int64           `json:"cap_bytes"`
	PercentUsed      float64         `json:"percent_used"`
	Threshold        string          `json:"threshold"`
	Action           string          `json:"action"`
	CycleStart       string          `json:"cycle_start"`
	CycleEnd         string          `json:"cycle_end"`
	RenewalDay       int             `json:"renewal_day,omitempty"`
	AdaptersActive   int             `json:"adapters_active"`
	AdaptersMetered  int             `json:"adapters_metered"`
	WFPActive        bool            `json:"wfp_active"`
	QUICGuardActive  bool            `json:"quic_guard_active,omitempty"`
	PathMTU          int             `json:"path_mtu,omitempty"`
	AdapterMTU       int             `json:"adapter_mtu,omitempty"`
	ETWActive        bool            `json:"etw_active"`
	ETWEventsLost    uint32          `json:"etw_events_lost,omitempty"`
	ETWBuffersLost   uint32          `json:"etw_buffers_lost,omitempty"`
	DNSActive        bool            `json:"dns_active"`
	DNSQueries       uint64          `json:"dns_queries"`
	DNSBlocked       uint64          `json:"dns_blocked"`
	PACActive        bool            `json:"pac_active"`
	BrowserPACWired  bool            `json:"browser_pac_wired"`
	Savings          *SavingsPayload `json:"savings,omitempty"`
	HVCIEnabled      bool            `json:"hvci_enabled"`
	DefenderOK       bool            `json:"defender_ok"`
	DefenderWarning  string          `json:"defender_warning,omitempty"`
	AntiCheatActive  []string        `json:"anticheat_active,omitempty"`
	LaunchersActive  []string        `json:"launchers_active,omitempty"`
	DataFreeMB       uint64  `json:"data_free_mb"`
	DiskWarning      string  `json:"disk_warning,omitempty"`
	RAMLoadPct       uint32  `json:"ram_load_pct"`
	AvailPhysMB      uint64  `json:"avail_phys_mb"`
	PauseForGames        bool         `json:"pause_for_games"`
	SocialVideo          bool         `json:"social_video,omitempty"`
	AutoQuality          bool         `json:"auto_quality,omitempty"`
	StudyMode            bool         `json:"study_mode,omitempty"`
	ActiveProfile        string       `json:"active_profile,omitempty"`
	LANDNSEnabled        bool         `json:"lan_dns_enabled,omitempty"`
	LANSyncEnabled       bool         `json:"lan_sync_enabled,omitempty"`
	SyncedPeerCount      int          `json:"synced_peer_count,omitempty"`
	SyncedPeerBytes      int64        `json:"synced_peer_bytes,omitempty"`
	HouseholdOffsetBytes int64        `json:"household_offset_bytes,omitempty"`
	DailyAllowanceBytes  int64        `json:"daily_allowance_bytes,omitempty"`
	DaysLeft             int          `json:"days_left,omitempty"`
	BudgetLevel          string       `json:"budget_level,omitempty"`
	DaysUntilEmpty       int          `json:"days_until_empty,omitempty"`
	RunsOutEarlyDays     int          `json:"runs_out_early_days,omitempty"`
	DNSCacheHits         uint64       `json:"dns_cache_hits,omitempty"`
	ScheduleActive       bool         `json:"schedule_active,omitempty"`
	HourlyBurnGB         float64      `json:"hourly_burn_gb,omitempty"`
	HourlyCapGB          float64      `json:"hourly_cap_gb,omitempty"`
	HourlyBrakeActive    bool         `json:"hourly_brake_active,omitempty"`
	HourlyWarning        string       `json:"hourly_warning,omitempty"`
	NetworkTier          string              `json:"network_tier,omitempty"`
	BurstAlert           *burst.Alert        `json:"burst_alert,omitempty"`
	FamilyGuard          *familyguard.Report `json:"family_guard,omitempty"`
	ActivePolicyShields  []string            `json:"active_policy_shields,omitempty"`
	SuggestedVideoHosts  []string     `json:"suggested_video_hosts,omitempty"`
	TopAppName           string       `json:"top_app_name,omitempty"`
	TopAppBytes          int64        `json:"top_app_bytes,omitempty"`
	Tier2Allowed         bool         `json:"tier2_allowed,omitempty"`
	Tier2Reason          string       `json:"tier2_reason,omitempty"`
	Tier2QueueBytes      int64        `json:"tier2_queue_bytes,omitempty"`
	ServiceAllocMB       float64      `json:"service_alloc_mb"`
	ServiceSysMB     float64 `json:"service_sys_mb"`
	LastSnapshotUnix int64   `json:"last_snapshot_unix"`
	LastError        string  `json:"last_error,omitempty"`
}

// FormatUptime formats seconds as a compact human-readable duration.
func FormatUptime(seconds int64) string {
	if seconds < 0 {
		seconds = 0
	}
	d := time.Duration(seconds) * time.Second
	h := int(d.Hours())
	m := int(d.Minutes()) % 60
	s := int(d.Seconds()) % 60
	if h > 0 {
		return d.Truncate(time.Minute).String()
	}
	if m > 0 {
		return (time.Duration(m)*time.Minute + time.Duration(s)*time.Second).String()
	}
	return (time.Duration(s) * time.Second).String()
}
