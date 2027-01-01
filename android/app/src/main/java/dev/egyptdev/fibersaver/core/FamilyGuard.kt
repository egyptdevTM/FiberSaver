package dev.egyptdev.fibersaver.core

data class FamilySnapshot(
    val unixSec: Long,
    val cycleKey: String,
    val ispBytes: Long,
    val deviceBytes: Long
)

data class FamilyReport(
    val otherDevicesBytes: Long,
    val otherDevicesDeltaBytes: Long,
    val deviceDeltaBytes: Long,
    val otherSharePct: Double,
    val alertLevel: String,
    val strictBudget: Boolean
)

/**
 * Tracks paired ISP-reported household totals and local phone totals to surface
 * honest non-device home Wi-Fi burn alerts without guessing or inflating savings.
 */
object FamilyGuard {
    const val SAFE_HOME_DAILY_BYTES = 5_000_000_000L
    const val WARN_OTHER_BYTES = 5_000_000_000L
    const val CRITICAL_OTHER_BYTES = 10_000_000_000L
    const val MAX_SNAPSHOTS = 12
    const val ROUTER_URL = "http://192.168.1.1"

    fun appendSnapshot(snaps: List<FamilySnapshot>, next: FamilySnapshot): List<FamilySnapshot> {
        if (next.cycleKey.isEmpty() || next.ispBytes < 0L) return snaps
        val safeNext = next.copy(deviceBytes = next.deviceBytes.coerceAtLeast(0L))
        val kept = snaps.filter { it.cycleKey == safeNext.cycleKey }.toMutableList()
        kept.add(safeNext)
        kept.sortBy { it.unixSec }
        return if (kept.size > MAX_SNAPSHOTS) kept.takeLast(MAX_SNAPSHOTS) else kept
    }

    fun encodeSnapshots(snaps: List<FamilySnapshot>): String =
        snaps.joinToString("\n") { "${it.unixSec}|${it.cycleKey}|${it.ispBytes}|${it.deviceBytes}" }

    fun parseSnapshots(raw: String): List<FamilySnapshot> {
        if (raw.isBlank()) return emptyList()
        return raw.lineSequence().mapNotNull { line ->
            val p = line.trim().split('|')
            if (p.size != 4) return@mapNotNull null
            val ts = p[0].toLongOrNull() ?: return@mapNotNull null
            val ck = p[1]
            val isp = p[2].toLongOrNull() ?: return@mapNotNull null
            val dev = p[3].toLongOrNull() ?: return@mapNotNull null
            if (ck.isEmpty() || isp < 0L || dev < 0L) null else FamilySnapshot(ts, ck, isp, dev)
        }.toList()
    }

    fun evaluate(
        snaps: List<FamilySnapshot>,
        cycleKey: String,
        deviceBytes: Long,
        offsetBytes: Long,
        dailyAllowanceBytes: Long
    ): FamilyReport {
        val safeDev = deviceBytes.coerceAtLeast(0L)
        val otherTotal = offsetBytes.coerceAtLeast(0L)
        val effTotal = (safeDev + offsetBytes).coerceAtLeast(0L)
        val sharePct = if (effTotal > 0L && otherTotal > 0L) {
            ((otherTotal.toDouble() / effTotal.toDouble()) * 100.0).coerceAtMost(100.0)
        } else 0.0
        val strict = effTotal > 0L && dailyAllowanceBytes in 0L until SAFE_HOME_DAILY_BYTES

        val cycleSnaps = snaps
            .filter { it.cycleKey == cycleKey && it.ispBytes >= 0L }
            .sortedBy { it.unixSec }
        var otherDelta = 0L
        var devDelta = 0L
        if (cycleSnaps.size >= 2) {
            val latest = cycleSnaps.last()
            var baseline = cycleSnaps[cycleSnaps.size - 2]
            for (i in cycleSnaps.size - 2 downTo 0) {
                if (latest.unixSec - cycleSnaps[i].unixSec >= 3600L) {
                    baseline = cycleSnaps[i]
                    break
                }
            }
            if (latest.unixSec > baseline.unixSec) {
                val ispDelta = latest.ispBytes - baseline.ispBytes
                val rawDevDelta = (latest.deviceBytes - baseline.deviceBytes).coerceAtLeast(0L)
                if (ispDelta > 0L) {
                    devDelta = rawDevDelta
                    otherDelta = (ispDelta - rawDevDelta).coerceAtLeast(0L)
                }
            }
        }

        val level = when {
            otherDelta >= CRITICAL_OTHER_BYTES -> "critical"
            otherDelta >= WARN_OTHER_BYTES -> "warn"
            otherTotal >= CRITICAL_OTHER_BYTES && sharePct >= 60.0 -> "critical"
            otherTotal >= WARN_OTHER_BYTES && sharePct >= 50.0 -> "warn"
            strict && otherTotal >= 2_000_000_000L && sharePct >= 50.0 -> "warn"
            else -> ""
        }
        return FamilyReport(
            otherDevicesBytes = otherTotal,
            otherDevicesDeltaBytes = otherDelta,
            deviceDeltaBytes = devDelta,
            otherSharePct = sharePct,
            alertLevel = level,
            strictBudget = strict
        )
    }
}
