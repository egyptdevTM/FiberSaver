import Foundation

public struct HourlyStatus: Equatable, Sendable {
    public let hourBytes: Int64
    public let burnGBPerHour: Double
    public let capGBPerHour: Double
    public let overCap: Bool
}

public final class HourlyGuard: @unchecked Sendable {
    private let lock = NSLock()
    private var lastSampleTime: Date?
    private var lastTotalBytes: Int64 = 0
    private var hourBucketStart: Int64 = 0
    private var hourDeltaBytes: Int64 = 0

    public init() {}

    public func update(now: Date, cumulativeBytes: Int64, capGBPerHour: Double) -> HourlyStatus {
        lock.lock()
        defer { lock.unlock() }

        let safeTotal = max(Int64(0), cumulativeBytes)
        let safeCap = (capGBPerHour.isFinite && capGBPerHour > 0) ? capGBPerHour : 0
        let epochSec = Int64(now.timeIntervalSince1970)
        let bucket = epochSec - (epochSec % 3600)

        if bucket != hourBucketStart {
            hourBucketStart = bucket
            hourDeltaBytes = 0
        }

        if let prevTime = lastSampleTime {
            let dt = now.timeIntervalSince(prevTime)
            if dt <= 0 || dt > 600 || safeTotal < lastTotalBytes {
                // Drop post-sleep gaps and clock rollbacks rather than attributing a full idle jump to one hour.
                lastSampleTime = now
                lastTotalBytes = safeTotal
            } else {
                let delta = safeTotal - lastTotalBytes
                let room = Int64.max - hourDeltaBytes
                hourDeltaBytes += min(delta, room)
                lastSampleTime = now
                lastTotalBytes = safeTotal
            }
        } else {
            lastSampleTime = now
            lastTotalBytes = safeTotal
        }

        let burnGB = Double(hourDeltaBytes) / Budget.bytesPerGB
        let over = safeCap > 0 && burnGB >= safeCap
        return HourlyStatus(
            hourBytes: hourDeltaBytes,
            burnGBPerHour: burnGB,
            capGBPerHour: safeCap,
            overCap: over
        )
    }

    public func reset() {
        lock.lock()
        defer { lock.unlock() }
        lastSampleTime = nil
        lastTotalBytes = 0
        hourBucketStart = 0
        hourDeltaBytes = 0
    }
}
