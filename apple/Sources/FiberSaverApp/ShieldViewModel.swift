import Foundation
import SwiftUI
import FiberSaverCore
#if canImport(NetworkExtension)
@preconcurrency import NetworkExtension
#endif

@MainActor
final class ShieldViewModel: ObservableObject {
    @Published var config: FiberSaverConfig
    @Published var isActive = false
    @Published var lastError: String?
    @Published var inputError: String?
    @Published var totals = SQLiteStore.Totals(
        rxBytes: 0, txBytes: 0, dnsQueries: 0, dnsBlocked: 0, videoPaced: 0, videoSaved: 0, bulkPaced: 0
    )
    @Published var plan: BudgetPlan
    @Published var family: FamilyReport
    @Published var savings: SavingsSnapshot
    @Published var showDetails = false
    @Published var showFamily = false
    @Published var capInput: String
    @Published var renewInput: String
    @Published var ispInput: String

    private let configURL = FiberSaverConfig.defaultConfigURL()
    private let store: SQLiteStore?
    private let estimator = SavingsEstimator()
    nonisolated(unsafe) private var timer: Timer?
    nonisolated(unsafe) private var vpnStatusObserver: NSObjectProtocol?

    var l10n: L10n { L10n(config.language) }
    var isArabic: Bool { config.language.isArabic }

    var statusTitle: String {
        if lastError != nil { return l10n.statusNeedsAttention }
        if !isActive { return l10n.statusOff }
        if config.pauseForGames { return l10n.statusPaused }
        return l10n.statusSaving
    }

    init() {
        let loaded = (try? FiberSaverConfig.load(from: FiberSaverConfig.defaultConfigURL())) ?? FiberSaverConfig()
        self.config = loaded
        self.store = try? SQLiteStore(url: FiberSaverConfig.defaultDatabaseURL())
        self.capInput = String(format: "%.0f", loaded.monthlyCapGB)
        self.renewInput = String(loaded.renewalDay)
        self.ispInput = String(format: "%.1f", loaded.ispReportedUsedGB)
        let p = Budget.evaluate(now: Date(), monthlyCapGB: loaded.monthlyCapGB, renewalDay: loaded.renewalDay, localUsedBytes: 0, ispReportedUsedGB: loaded.ispReportedUsedGB)
        self.plan = p
        self.family = FamilyGuard.evaluate(snapshots: loaded.familySnapshots, plan: p, ispReportedUsedGB: loaded.ispReportedUsedGB, localUsedBytes: 0)
        self.savings = estimator.snapshot(dnsBlockedCount: 0, videoPacedBytes: 0, videoSavedEstBytes: 0, bulkPacedBytes: 0)
        refreshStats()
        syncTunnelStatus()
        #if canImport(NetworkExtension)
        vpnStatusObserver = NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange,
            object: nil,
            queue: .main
        ) { [weak self] note in
            guard let conn = note.object as? NEVPNConnection else { return }
            let st = conn.status
            Task { @MainActor in
                self?.isActive = (st == .connected || st == .connecting)
            }
        }
        #endif
        timer = Timer.scheduledTimer(withTimeInterval: 5.0, repeats: true) { [weak self] _ in
            Task { @MainActor in
                self?.refreshStats()
            }
        }
    }

    deinit {
        timer?.invalidate()
        if let obs = vpnStatusObserver {
            NotificationCenter.default.removeObserver(obs)
        }
    }

    private func currentLocalUsedBytes(totals t: SQLiteStore.Totals) -> Int64 {
        #if os(macOS)
        let hw = InterfaceStats.readHardwareTotals()
        return max(t.rxBytes + t.txBytes, Int64(min(hw.rxBytes + hw.txBytes, UInt64(Int64.max / 2))))
        #else
        return t.rxBytes + t.txBytes
        #endif
    }

    func refreshStats() {
        let bounds = Budget.cycleBounds(now: Date(), renewalDay: config.renewalDay)
        let startDay = SQLiteStore.dayKey(bounds.start)
        let t = (try? store?.sumSince(dayInclusive: startDay)) ?? totals
        totals = t
        let localUsed = currentLocalUsedBytes(totals: t)
        let p = Budget.evaluate(
            now: Date(),
            monthlyCapGB: config.monthlyCapGB,
            renewalDay: config.renewalDay,
            localUsedBytes: localUsed,
            ispReportedUsedGB: config.ispReportedUsedGB
        )
        plan = p
        family = FamilyGuard.evaluate(
            snapshots: config.familySnapshots,
            plan: p,
            ispReportedUsedGB: config.ispReportedUsedGB,
            localUsedBytes: localUsed
        )
        let snap = estimator.snapshot(
            dnsBlockedCount: t.dnsBlocked,
            videoPacedBytes: t.videoPaced,
            videoSavedEstBytes: t.videoSaved,
            bulkPacedBytes: t.bulkPaced
        )
        estimator.recordSample(now: Date(), usedBytes: p.effectiveUsedBytes, savedBytes: snap.totalSavedEstBytes)
        savings = estimator.snapshot(
            dnsBlockedCount: t.dnsBlocked,
            videoPacedBytes: t.videoPaced,
            videoSavedEstBytes: t.videoSaved,
            bulkPacedBytes: t.bulkPaced
        )
    }

    func persistAndPushConfig() {
        config.sanitize()
        do {
            try config.save(to: configURL)
            lastError = nil
        } catch {
            lastError = error.localizedDescription
        }
        refreshStats()
        #if canImport(NetworkExtension)
        guard let data = try? JSONEncoder().encode(config) else { return }
        NETunnelProviderManager.loadAllFromPreferences { managers, _ in
            guard let mgr = managers?.first(where: { ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == FiberSaverMeta.tunnelBundleID }),
                  let session = mgr.connection as? NETunnelProviderSession
            else { return }
            try? session.sendProviderMessage(data) { _ in }
        }
        #endif
    }

    func toggleShield() {
        #if canImport(NetworkExtension)
        NETunnelProviderManager.loadAllFromPreferences { [weak self] managers, loadErr in
            Task { @MainActor in
                guard let self else { return }
                if let loadErr {
                    self.lastError = loadErr.localizedDescription
                    return
                }
                let mgr = managers?.first(where: { ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == FiberSaverMeta.tunnelBundleID }) ?? NETunnelProviderManager()
                let proto = (mgr.protocolConfiguration as? NETunnelProviderProtocol) ?? NETunnelProviderProtocol()
                proto.providerBundleIdentifier = FiberSaverMeta.tunnelBundleID
                proto.serverAddress = "127.0.0.1"
                mgr.protocolConfiguration = proto
                mgr.localizedDescription = "FiberSaver Local Shield"
                mgr.isEnabled = true

                if mgr.connection.status == .connected || mgr.connection.status == .connecting {
                    mgr.connection.stopVPNTunnel()
                    self.isActive = false
                    return
                }
                mgr.saveToPreferences { saveErr in
                    if let saveErr {
                        Task { @MainActor in
                            self.lastError = saveErr.localizedDescription
                        }
                        return
                    }
                    // Reload preferences before first-time startVPNTunnel to avoid NEVPNErrorDomain Code=1.
                    mgr.loadFromPreferences { reloadErr in
                        Task { @MainActor in
                            if let reloadErr {
                                self.lastError = reloadErr.localizedDescription
                                return
                            }
                            do {
                                try mgr.connection.startVPNTunnel()
                                self.isActive = true
                                self.lastError = nil
                            } catch {
                                self.lastError = error.localizedDescription
                            }
                        }
                    }
                }
            }
        }
        #else
        lastError = "NetworkExtension unavailable on this target."
        #endif
    }

    func syncTunnelStatus() {
        #if canImport(NetworkExtension)
        NETunnelProviderManager.loadAllFromPreferences { [weak self] managers, _ in
            let matched = managers?.first(where: { ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == FiberSaverMeta.tunnelBundleID })
            let status = matched?.connection.status
            Task { @MainActor in
                guard let status else { return }
                self?.isActive = (status == .connected || status == .connecting)
            }
        }
        #endif
    }

    func setQuality(_ preset: QualityPreset) {
        config.pauseForGames = false
        config.videoCapMbps = preset.mbps
        config.autoQuality = false
        persistAndPushConfig()
    }

    func togglePauseForGames() {
        config.pauseForGames.toggle()
        persistAndPushConfig()
    }

    func boostSavings() {
        config.pauseForGames = false
        if config.videoCapMbps > QualityPreset.p360.mbps {
            config.videoCapMbps = QualityPreset.p360.mbps
        }
        config.blocklistPreset = "hagezi-pro-plus"
        config.dnsEnabled = true
        config.pacEnabled = true
        config.autoQuality = true
        persistAndPushConfig()
    }

    private static func normalizeDigits(_ raw: String) -> String {
        var out = ""
        out.reserveCapacity(raw.count)
        for ch in raw.trimmingCharacters(in: .whitespacesAndNewlines) {
            guard let scalar = ch.unicodeScalars.first, ch.unicodeScalars.count == 1 else {
                out.append(ch)
                continue
            }
            let v = scalar.value
            if v >= 0x0660 && v <= 0x0669 {
                out.append(Character(UnicodeScalar(0x30 + (v - 0x0660))!))
            } else if v >= 0x06F0 && v <= 0x06F9 {
                out.append(Character(UnicodeScalar(0x30 + (v - 0x06F0))!))
            } else if ch == "\u{066B}" {
                out.append(".")
            } else if ch == "\u{066C}" || ch.isWhitespace {
                continue
            } else {
                out.append(ch)
            }
        }
        guard !out.isEmpty else { return "" }
        let hasComma = out.contains(",")
        let hasDot = out.contains(".")
        if hasComma && hasDot {
            if let lastC = out.lastIndex(of: ","), let lastD = out.lastIndex(of: "."), lastC > lastD {
                out = out.replacingOccurrences(of: ".", with: "").replacingOccurrences(of: ",", with: ".")
            } else {
                out = out.replacingOccurrences(of: ",", with: "")
            }
        } else if hasComma {
            if out.range(of: #"^\d{1,3}(,\d{3})+$"#, options: .regularExpression) != nil {
                out = out.replacingOccurrences(of: ",", with: "")
            } else if out.filter({ $0 == "," }).count == 1 {
                out = out.replacingOccurrences(of: ",", with: ".")
            } else {
                return ""
            }
        }
        return out.range(of: #"^\d+(\.\d+)?$"#, options: .regularExpression) != nil ? out : ""
    }

    func applyQuotaInputs() {
        guard let cap = Double(Self.normalizeDigits(capInput)),
              cap.isFinite, cap >= 0.1, cap <= 100_000 else {
            inputError = l10n.badCapMsg
            return
        }
        guard let day = Int(Self.normalizeDigits(renewInput)),
              day >= 1, day <= 31 else {
            inputError = l10n.badDayMsg
            return
        }
        inputError = nil
        config.monthlyCapGB = cap
        config.renewalDay = day
        persistAndPushConfig()
    }

    func syncIspUsage() {
        guard let gb = Double(Self.normalizeDigits(ispInput)),
              gb.isFinite, gb >= 0, gb <= 100_000 else {
            inputError = l10n.badIspMsg
            return
        }
        inputError = nil
        config.ispReportedUsedGB = gb
        let ispBytes = Int64(min(gb * Budget.bytesPerGB, Double(Int64.max / 2)))
        let localUsed = currentLocalUsedBytes(totals: totals)
        config.familySnapshots = FamilyGuard.appendSnapshot(
            config.familySnapshots,
            nowUnixSec: Int64(Date().timeIntervalSince1970),
            ispUsedBytes: ispBytes,
            localUsedBytes: localUsed
        )
        persistAndPushConfig()
    }

    func setLanguage(_ lang: AppLanguage) {
        config.language = lang
        persistAndPushConfig()
    }

    func toggleLanguage() {
        setLanguage(config.language == .en ? .arEG : .en)
    }
}
