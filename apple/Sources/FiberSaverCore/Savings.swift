import Foundation

public enum RateState: String, Equatable, Sendable {
    case warming
    case idle
    case saving
    case using
}

public struct SavingsSnapshot: Equatable, Sendable {
    public let dnsBlockedCount: Int64
    public let dnsSavedEstBytes: Int64
    public let videoPacedBytes: Int64
    public let videoSavedEstBytes: Int64
    public let bulkPacedBytes: Int64
    public let totalSavedEstBytes: Int64
    public let usedBytesPerMin: Double
    public let savedBytesPerMin: Double
    public let rateState: RateState
}

public final class SavingsEstimator: @unchecked Sendable {
    public static let defaultDNSQueryEstBytes: Int64 = 8_192
    public static let defaultVideoBaselineMbps: Double = 8.0
    public static let idleThresholdBytesPerMin: Double = 1_048_576.0

    private let lock = NSLock()
    private var lastTime: Date?
    private var lastUsed: Int64 = 0
    private var lastSaved: Int64 = 0
    private var usedPerMin: Double = 0
    private var savedPerMin: Double = 0
    private var state: RateState = .warming

    public init() {}

    public static func estimateVideoSavedBytes(pacedBytes: Int64, activeCapMbps: Double) -> Int64 {
        guard pacedBytes > 0, activeCapMbps.isFinite, activeCapMbps > 0 else { return 0 }
        guard activeCapMbps < defaultVideoBaselineMbps else { return 0 }
        let ratio = (defaultVideoBaselineMbps - activeCapMbps) / activeCapMbps
        let est = Double(pacedBytes) * min(ratio, 15.0)
        guard est.isFinite, est > 0 else { return 0 }
        return Int64(min(est, Double(Int64.max / 4)))
    }

    public func recordSample(now: Date, usedBytes: Int64, savedBytes: Int64) {
        lock.lock()
        defer { lock.unlock() }

        let safeUsed = max(0, usedBytes)
        let safeSaved = max(0, savedBytes)
        guard let prevTime = lastTime else {
            lastTime = now
            lastUsed = safeUsed
            lastSaved = safeSaved
            state = .warming
            return
        }

        let dtSec = now.timeIntervalSince(prevTime)
        if dtSec < 10.0 {
            return
        }
        if safeUsed < lastUsed || safeSaved < lastSaved || dtSec > 600.0 {
            lastTime = now
            lastUsed = safeUsed
            lastSaved = safeSaved
            usedPerMin = 0
            savedPerMin = 0
            state = .warming
            return
        }

        let mins = dtSec / 60.0
        usedPerMin = Double(safeUsed - lastUsed) / mins
        savedPerMin = Double(safeSaved - lastSaved) / mins
        lastTime = now
        lastUsed = safeUsed
        lastSaved = safeSaved

        if usedPerMin < Self.idleThresholdBytesPerMin && savedPerMin < Self.idleThresholdBytesPerMin {
            state = .idle
        } else if savedPerMin >= usedPerMin {
            state = .saving
        } else {
            state = .using
        }
    }

    public func snapshot(
        dnsBlockedCount: Int64,
        videoPacedBytes: Int64,
        videoSavedEstBytes: Int64,
        bulkPacedBytes: Int64
    ) -> SavingsSnapshot {
        lock.lock()
        defer { lock.unlock() }

        let safeDns = max(0, dnsBlockedCount)
        let dnsEst = min(safeDns, Int64.max / Self.defaultDNSQueryEstBytes) * Self.defaultDNSQueryEstBytes
        let vidSaved = max(0, videoSavedEstBytes)
        let total = min(dnsEst, Int64.max - vidSaved) + vidSaved
        // BulkPacedBytes is intentionally excluded from totalSavedEstBytes (slowing a fixed patch does not erase bytes).
        return SavingsSnapshot(
            dnsBlockedCount: safeDns,
            dnsSavedEstBytes: dnsEst,
            videoPacedBytes: max(0, videoPacedBytes),
            videoSavedEstBytes: vidSaved,
            bulkPacedBytes: max(0, bulkPacedBytes),
            totalSavedEstBytes: total,
            usedBytesPerMin: usedPerMin,
            savedBytesPerMin: savedPerMin,
            rateState: state
        )
    }
}
