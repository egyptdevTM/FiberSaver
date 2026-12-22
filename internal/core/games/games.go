package games

import "strings"

// AntiCheatDrivers lists kernel anti-cheat driver/service names monitored before
// any Tier 2 WinDivert activation. While any of these runs, FiberSaver stays
// strictly in driverless Tier 1/1.5 mode to prevent crashes, kicks, or bans.
var AntiCheatDrivers = []string{
	"vgk",
	"EasyAntiCheat",
	"EasyAntiCheat_EOS",
	"BEDaisy",
	"EAAntiCheat",
	"atvi-randgrid_sr",
	"atvi-randgrid_msstore",
	"FACEIT",
}

// LauncherSpec identifies a game launcher executable and safe bandwidth-saving advice.
type LauncherSpec struct {
	ExeName     string
	DisplayName string
	CapHint     string
}

// Launchers lists major PC game launchers whose background patches consume large quotas.
var Launchers = []LauncherSpec{
	{ExeName: "steam.exe", DisplayName: "Steam", CapHint: "Settings > Downloads > Limit bandwidth + disable background updates while playing"},
	{ExeName: "epicgameslauncher.exe", DisplayName: "Epic Games", CapHint: "Settings > Throttle Downloads + pause auto-updates"},
	{ExeName: "battle.net.exe", DisplayName: "Battle.net", CapHint: "Settings > Downloads > Network Bandwidth limit (pre-release & latest updates)"},
	{ExeName: "riotclientservices.exe", DisplayName: "Riot Client", CapHint: "Keep auto-patching limited; Vanguard (vgk) keeps Tier 2 disabled automatically"},
	{ExeName: "eadesktop.exe", DisplayName: "EA App", CapHint: "Settings > Download > Limit download rate + disable background updates"},
	{ExeName: "upc.exe", DisplayName: "Ubisoft Connect", CapHint: "Settings > Downloads > Bandwidth usage limit"},
	{ExeName: "galaxyclient.exe", DisplayName: "GOG Galaxy", CapHint: "Settings > Installing, updating > Limit bandwidth"},
}

// Status summarizes live game-safety and launcher state.
type Status struct {
	AntiCheatRunning []string
	LaunchersRunning []string
	Tier2Blocked     bool // True whenever any kernel anti-cheat is active.
}

// Evaluate classifies running process names and active anti-cheat driver names.
func Evaluate(runningProcs []string, runningDrivers []string) Status {
	procSet := make(map[string]bool, len(runningProcs))
	for _, p := range runningProcs {
		low := strings.ToLower(strings.TrimSpace(p))
		if low != "" {
			procSet[low] = true
		}
	}
	drvSet := make(map[string]bool, len(runningDrivers))
	for _, d := range runningDrivers {
		low := strings.ToLower(strings.TrimSpace(d))
		if low != "" {
			drvSet[low] = true
		}
	}

	var st Status
	for _, d := range AntiCheatDrivers {
		if drvSet[strings.ToLower(d)] {
			st.AntiCheatRunning = append(st.AntiCheatRunning, d)
		}
	}
	for _, l := range Launchers {
		if procSet[strings.ToLower(l.ExeName)] {
			st.LaunchersRunning = append(st.LaunchersRunning, l.DisplayName)
		}
	}
	st.Tier2Blocked = len(st.AntiCheatRunning) > 0
	return st
}
