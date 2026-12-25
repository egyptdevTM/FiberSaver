import Foundation
import FiberSaverCore

func printUsage() {
    print("""
    FiberSaver Apple CLI (Swift) v\(FiberSaverMeta.version)
    Commands:
      version
      selftest
      status
      pac-print
      dns-check <domain>
      interfaces
    """)
}

let args = Array(CommandLine.arguments.dropFirst())
let cmd = args.first ?? "status"

switch cmd {
case "version":
    print("FiberSaver Apple (Swift) v\(FiberSaverMeta.version)")
case "selftest":
    let pac = PacScript.render(port: FiberSaverMeta.defaultPacPort)
    precondition(pac.contains("https://"), "PAC missing https:// guard")
    precondition(!NetGuard.isPublicSSRFTarget("100.64.0.1"), "CGNAT SSRF check failed")
    precondition(!NetGuard.isPublicSSRFTarget("2001:db8::1"), "IPv6 doc SSRF check failed")
    precondition(NetGuard.isPublicSSRFTarget("8.8.8.8"), "Public IP check failed")
    let filter = DnsFilter()
    let loaded = filter.load(text: "0.0.0.0 ads.example.com\n@@||ok.ads.example.com^\n")
    precondition(loaded == 1, "DnsFilter load failed")
    precondition(filter.isBlocked("sub.ads.example.com"), "DnsFilter block failed")
    precondition(!filter.isBlocked("ok.ads.example.com"), "DnsFilter allow failed")
    print("selftest OK")
case "status":
    let cfg = (try? FiberSaverConfig.load(from: FiberSaverConfig.defaultConfigURL())) ?? FiberSaverConfig()
    let hw = InterfaceStats.readHardwareTotals()
    let localUsed = Int64(min(hw.rxBytes + hw.txBytes, UInt64(Int64.max / 2)))
    let plan = Budget.evaluate(
        now: Date(),
        monthlyCapGB: cfg.monthlyCapGB,
        renewalDay: cfg.renewalDay,
        localUsedBytes: localUsed,
        ispReportedUsedGB: cfg.ispReportedUsedGB
    )
    print("profile=\(cfg.profile.rawValue) cap_gb=\(cfg.monthlyCapGB) video_mbps=\(cfg.videoCapMbps) bulk_mbps=\(cfg.bulkCapMbps) days_left=\(plan.daysLeft) used_bytes=\(plan.effectiveUsedBytes) interfaces=\(hw.interfaces.joined(separator: ","))")
case "pac-print":
    let cfg = (try? FiberSaverConfig.load(from: FiberSaverConfig.defaultConfigURL())) ?? FiberSaverConfig()
    print(PacScript.render(port: cfg.pacPort, customHosts: cfg.customVideoDomains))
case "dns-check":
    guard args.count >= 2 else {
        fputs("usage: fibersaver dns-check <domain>\n", stderr)
        exit(2)
    }
    let domain = args[1]
    let filter = DnsFilter()
    let listURL = FiberSaverConfig.defaultConfigURL().deletingLastPathComponent().appendingPathComponent("blocklist.txt")
    filter.loadFile(at: listURL)
    print(filter.isBlocked(domain) ? "BLOCKED" : "ALLOW")
case "interfaces":
    let hw = InterfaceStats.readHardwareTotals()
    print("rx=\(hw.rxBytes) tx=\(hw.txBytes) ifaces=\(hw.interfaces.joined(separator: ","))")
default:
    printUsage()
}
