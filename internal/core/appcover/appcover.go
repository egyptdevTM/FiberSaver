package appcover

import "strings"

// Category groups Windows processes by their safe driverless coverage layer.
type Category string

const (
	CatSystemBG   Category = "system_bg"
	CatBrowser    Category = "browser_web"
	CatCloudSync  Category = "cloud_sync"
	CatDesktopApp Category = "desktop_app"
	CatGame       Category = "game_launcher"
	CatHeavyDL    Category = "heavy_downloader"
	CatOther      Category = "other_desktop"
)

// Coverage describes the exact active protection layers for a process.
type Coverage struct {
	Category Category
	Layers   string
}

var categoryTable = map[string]Category{
	// System / updaters
	"svchost(dosvc)":    CatSystemBG,
	"svchost(bits)":     CatSystemBG,
	"svchost(wuauserv)": CatSystemBG,
	"trustedinstaller.exe": CatSystemBG,
	"tiworker.exe":         CatSystemBG,
	"wuauclt.exe":          CatSystemBG,
	"musnotification.exe":  CatSystemBG,
	"googleupdate.exe":     CatSystemBG,
	"msedgeupdate.exe":     CatSystemBG,
	"braveupdate.exe":      CatSystemBG,

	// Web browsers
	"chrome.exe":    CatBrowser,
	"msedge.exe":    CatBrowser,
	"firefox.exe":   CatBrowser,
	"brave.exe":     CatBrowser,
	"opera.exe":     CatBrowser,
	"vivaldi.exe":   CatBrowser,
	"arc.exe":       CatBrowser,
	"librewolf.exe": CatBrowser,
	"waterfox.exe":  CatBrowser,
	"floorp.exe":    CatBrowser,
	"zen.exe":       CatBrowser,
	"helium.exe":    CatBrowser,
	"thorium.exe":   CatBrowser,
	"tor.exe":       CatBrowser,

	// Cloud sync clients
	"onedrive.exe":        CatCloudSync,
	"googledrivefs.exe":   CatCloudSync,
	"dropbox.exe":         CatCloudSync,
	"icloudservices.exe":  CatCloudSync,
	"megasync.exe":        CatCloudSync,

	// Desktop chat / media / collaboration apps
	"discord.exe":  CatDesktopApp,
	"spotify.exe":  CatDesktopApp,
	"telegram.exe": CatDesktopApp,
	"whatsapp.exe": CatDesktopApp,
	"teams.exe":    CatDesktopApp,
	"ms-teams.exe": CatDesktopApp,
	"slack.exe":    CatDesktopApp,
	"zoom.exe":     CatDesktopApp,

	// Game launchers (game-safe: never touch live match packets)
	"steam.exe":              CatGame,
	"epicgameslauncher.exe":  CatGame,
	"battle.net.exe":         CatGame,
	"riotclientservices.exe": CatGame,
	"eadesktop.exe":          CatGame,
	"upc.exe":                CatGame,
	"galaxyclient.exe":       CatGame,

	// P2P / torrent / bulk downloaders (common cause of silent multi-GB/hr burn)
	"qbittorrent.exe":     CatHeavyDL,
	"utorrent.exe":        CatHeavyDL,
	"bittorrent.exe":      CatHeavyDL,
	"transmission-qt.exe": CatHeavyDL,
	"deluge.exe":          CatHeavyDL,
	"tixati.exe":          CatHeavyDL,
	"webtorrent.exe":      CatHeavyDL,
	"aria2c.exe":          CatHeavyDL,
	"idman.exe":           CatHeavyDL,
	"fdm.exe":             CatHeavyDL,
	"jdownloader2.exe":    CatHeavyDL,
}

// Classify maps a process label (including svchost(<service>)) to its safe
// driverless FiberSaver protection layers.
func Classify(processName string) Coverage {
	low := strings.ToLower(strings.TrimSpace(processName))
	if low == "" || low == "unattributed" || low == "other" || strings.HasPrefix(low, "pid ") {
		return Coverage{Category: CatOther, Layers: "DNS + NIC accounting"}
	}
	cat, ok := categoryTable[low]
	if !ok {
		return Coverage{Category: CatOther, Layers: "DNS + Metering + Accounting"}
	}
	switch cat {
	case CatSystemBG:
		return Coverage{Category: cat, Layers: "DO KB/s cap + Store=2 + Metering + DNS"}
	case CatBrowser:
		return Coverage{Category: cat, Layers: "PAC video + Preload off + DNS + DoH"}
	case CatCloudSync:
		return Coverage{Category: cat, Layers: "Metered pause + DNS + Accounting"}
	case CatDesktopApp:
		return Coverage{Category: cat, Layers: "WinINet PAC + Metering + DNS"}
	case CatGame:
		return Coverage{Category: cat, Layers: "Game-safe (DNS + Anti-cheat guard + cap hint)"}
	case CatHeavyDL:
		return Coverage{Category: cat, Layers: "Bulk DL monitor (Burst + Hourly brake alert)"}
	default:
		return Coverage{Category: CatOther, Layers: "DNS + Metering + Accounting"}
	}
}
