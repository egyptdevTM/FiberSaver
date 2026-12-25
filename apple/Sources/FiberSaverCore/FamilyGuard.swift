import Foundation

public struct IspSnapshot: Codable, Equatable, Sendable {
    public let unixSec: Int64
    public let ispUsedBytes: Int64
    public let localUsedBytes: Int64

    public init(unixSec: Int64, ispUsedBytes: Int64, localUsedBytes: Int64) {
        self.unixSec = max(0, unixSec)
        self.ispUsedBytes = max(0, ispUsedBytes)
        self.localUsedBytes = max(0, localUsedBytes)
    }
}

public struct FamilyReport: Equatable, Sendable {
    public let otherDevicesTotalBytes: Int64
    public let otherDevicesDeltaBytes: Int64
    public let deltaSpanHours: Double
    public let otherDevicesSharePct: Double
    public let strictBudget: Bool
    public let routerURL: String
    public let hasAlert: Bool
}

public enum FamilyGuard {
    public static let maxSnapshots = 12
    public static let routerURLString = "http://192.168.1.1"
    public static let strictDailyThresholdBytes: Int64 = 5_000_000_000

    public static func normalizeSnapshots(_ list: [IspSnapshot]) -> [IspSnapshot] {
        let sorted = list
            .filter { $0.unixSec > 0 }
            .sorted { $0.unixSec < $1.unixSec }
        if sorted.count <= maxSnapshots { return sorted }
        return Array(sorted.suffix(maxSnapshots))
    }

    public static func appendSnapshot(
        _ existing: [IspSnapshot],
        nowUnixSec: Int64,
        ispUsedBytes: Int64,
        localUsedBytes: Int64
    ) -> [IspSnapshot] {
        var next = existing.filter { $0.unixSec != nowUnixSec && $0.unixSec > 0 }
        next.append(IspSnapshot(
            unixSec: nowUnixSec,
            ispUsedBytes: max(0, ispUsedBytes),
            localUsedBytes: max(0, localUsedBytes)
        ))
        return normalizeSnapshots(next)
    }

    public static func evaluate(
        snapshots: [IspSnapshot],
        plan: BudgetPlan,
        ispReportedUsedGB: Double,
        localUsedBytes: Int64
    ) -> FamilyReport {
        let ordered = normalizeSnapshots(snapshots)
        let safeIspGB = (ispReportedUsedGB.isFinite && ispReportedUsedGB > 0) ? ispReportedUsedGB : 0
        let ispBytes = Int64(min(safeIspGB * Budget.bytesPerGB, Double(Int64.max / 2)))
        let localSafe = max(0, localUsedBytes)
        let effTotal = max(ispBytes, localSafe)
        let otherTotal = max(0, ispBytes - localSafe)
        let sharePct: Double = effTotal > 0 ? min(100.0, (Double(otherTotal) / Double(effTotal)) * 100.0) : 0.0

        var deltaBytes: Int64 = 0
        var spanHours: Double = 0
        if ordered.count >= 2, let newest = ordered.last {
            // Prefer a baseline at least 1 hour old so rapid double-taps do not distort the rate.
            let baseline = ordered.dropLast().last(where: { newest.unixSec - $0.unixSec >= 3600 }) ?? ordered[ordered.count - 2]
            let dt = newest.unixSec - baseline.unixSec
            if dt > 0 {
                let dIsp = newest.ispUsedBytes - baseline.ispUsedBytes
                let dLocal = max(0, newest.localUsedBytes - baseline.localUsedBytes)
                if dIsp >= 0 {
                    deltaBytes = max(0, dIsp - dLocal)
                    spanHours = Double(dt) / 3600.0
                }
            }
        }

        let strictBudget = plan.remainingBytes == 0 || plan.dailyAllowanceBytes < strictDailyThresholdBytes
        let hasAlert = otherTotal >= 2_000_000_000 || deltaBytes >= 1_000_000_000 || strictBudget

        return FamilyReport(
            otherDevicesTotalBytes: otherTotal,
            otherDevicesDeltaBytes: deltaBytes,
            deltaSpanHours: spanHours,
            otherDevicesSharePct: sharePct,
            strictBudget: strictBudget,
            routerURL: routerURLString,
            hasAlert: hasAlert
        )
    }
}
