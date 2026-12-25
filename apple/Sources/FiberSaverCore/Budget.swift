import Foundation

public struct BudgetPlan: Equatable, Sendable {
    public let effectiveUsedBytes: Int64
    public let remainingBytes: Int64
    public let daysLeft: Int
    public let daysUntilEmpty: Int
    public let runsOutEarlyDays: Int
    public let dailyAllowanceBytes: Int64
    public let recommendedCapMbps: Double
    public let warning: Bool
}

public enum Budget {
    public static let bytesPerGB: Double = 1_000_000_000.0
    public static let bytesPerMiB: Double = 1_048_576.0

    public static func daysInMonth(year: Int, month: Int) -> Int {
        var comps = DateComponents()
        comps.year = year
        comps.month = month
        comps.day = 1
        var cal = Calendar(identifier: .gregorian)
        cal.timeZone = TimeZone(secondsFromGMT: 0) ?? .current
        guard let date = cal.date(from: comps),
              let range = cal.range(of: .day, in: .month, for: date)
        else {
            return 30
        }
        return range.count
    }

    public static func clampedDate(year: Int, month: Int, renewalDay: Int, calendar: Calendar) -> Date {
        let clampedDay = min(max(renewalDay, 1), daysInMonth(year: year, month: month))
        var comps = DateComponents()
        comps.year = year
        comps.month = month
        comps.day = clampedDay
        comps.hour = 0
        comps.minute = 0
        comps.second = 0
        return calendar.date(from: comps) ?? Date(timeIntervalSince1970: 0)
    }

    public static func cycleBounds(now: Date, renewalDay: Int, timeZone: TimeZone = .current) -> (start: Date, end: Date) {
        var cal = Calendar(identifier: .gregorian)
        cal.timeZone = timeZone
        let parts = cal.dateComponents([.year, .month, .day], from: now)
        let year = parts.year ?? 2026
        let month = parts.month ?? 1
        let day = parts.day ?? 1
        let rDay = min(max(renewalDay, 1), 31)

        let thisCycleDay = min(rDay, daysInMonth(year: year, month: month))
        let startYear: Int
        let startMonth: Int
        if day >= thisCycleDay {
            startYear = year
            startMonth = month
        } else if month == 1 {
            startYear = year - 1
            startMonth = 12
        } else {
            startYear = year
            startMonth = month - 1
        }
        let endYear = startMonth == 12 ? startYear + 1 : startYear
        let endMonth = startMonth == 12 ? 1 : startMonth + 1

        let start = clampedDate(year: startYear, month: startMonth, renewalDay: rDay, calendar: cal)
        let end = clampedDate(year: endYear, month: endMonth, renewalDay: rDay, calendar: cal)
        return (start, end)
    }

    public static func evaluate(
        now: Date,
        monthlyCapGB: Double,
        renewalDay: Int,
        localUsedBytes: Int64,
        ispReportedUsedGB: Double
    ) -> BudgetPlan {
        let safeCapGB = (monthlyCapGB.isFinite && monthlyCapGB > 0) ? monthlyCapGB : 0
        let safeIspGB = (ispReportedUsedGB.isFinite && ispReportedUsedGB > 0) ? ispReportedUsedGB : 0
        let capBytes = Int64(min(safeCapGB * bytesPerGB, Double(Int64.max / 2)))
        let ispBytes = Int64(min(safeIspGB * bytesPerGB, Double(Int64.max / 2)))
        let localSafe = max(Int64(0), localUsedBytes)
        let effectiveUsed = max(localSafe, ispBytes)
        let remaining = max(Int64(0), capBytes - effectiveUsed)

        let bounds = cycleBounds(now: now, renewalDay: renewalDay)
        let totalSecs = max(86_400.0, bounds.end.timeIntervalSince(bounds.start))
        let elapsedSecs = max(3_600.0, min(totalSecs, now.timeIntervalSince(bounds.start)))
        let leftSecs = max(0.0, bounds.end.timeIntervalSince(now))
        let daysLeft = max(1, Int(ceil(leftSecs / 86_400.0)))

        let dailyAllowance = remaining / Int64(daysLeft)
        let burnPerDay = Double(effectiveUsed) / (elapsedSecs / 86_400.0)
        let daysUntilEmpty: Int
        if burnPerDay <= 1.0 {
            daysUntilEmpty = daysLeft
        } else {
            let est = Double(remaining) / burnPerDay
            daysUntilEmpty = est >= Double(Int.max / 4) ? daysLeft : max(0, Int(est.rounded(.down)))
        }
        let runsOutEarlyDays = max(0, daysLeft - daysUntilEmpty)

        var recCap = QualityPreset.p480.mbps
        var warn = false
        if capBytes > 0 {
            if remaining == 0 || dailyAllowance < Int64(2.0 * bytesPerGB) || runsOutEarlyDays >= 5 {
                recCap = QualityPreset.p240.mbps
                warn = true
            } else if dailyAllowance < Int64(5.0 * bytesPerGB) || runsOutEarlyDays >= 2 {
                recCap = QualityPreset.p360.mbps
                warn = true
            }
        }

        return BudgetPlan(
            effectiveUsedBytes: effectiveUsed,
            remainingBytes: remaining,
            daysLeft: daysLeft,
            daysUntilEmpty: daysUntilEmpty,
            runsOutEarlyDays: runsOutEarlyDays,
            dailyAllowanceBytes: dailyAllowance,
            recommendedCapMbps: recCap,
            warning: warn
        )
    }

    public static func effectiveVideoCap(
        configuredMbps: Double,
        autoQuality: Bool,
        pauseForGames: Bool,
        isCellularOrHotspot: Bool,
        plan: BudgetPlan?,
        strictFamilyBudget: Bool,
        hourlyBrake: Bool
    ) -> Double {
        if pauseForGames { return 100.0 }
        var cap = (configuredMbps.isFinite && configuredMbps > 0) ? configuredMbps : QualityPreset.p480.mbps
        if !autoQuality { return cap }
        if isCellularOrHotspot {
            cap = min(cap, QualityPreset.p360.mbps)
        }
        if strictFamilyBudget {
            cap = min(cap, QualityPreset.p360.mbps)
        }
        if let p = plan, p.warning {
            cap = min(cap, p.recommendedCapMbps)
        }
        if hourlyBrake {
            cap = min(cap, QualityPreset.p240.mbps)
        }
        return max(QualityPreset.p240.mbps, cap)
    }
}
