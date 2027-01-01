package dev.egyptdev.fibersaver.core

import java.time.Instant
import java.time.YearMonth
import java.time.ZoneOffset
import java.time.ZonedDateTime
import kotlin.math.min

data class CycleWindow(val startMs: Long, val endMs: Long, val key: String)

object CycleMath {
    const val DNS_QUERY_EST_BYTES = 8L * 1024L
    const val VIDEO_BASELINE_MBPS = 8.0

    fun monthlyCycle(nowMs: Long, renewalDay: Int): CycleWindow {
        val day = renewalDay.coerceIn(1, 31)
        val now = ZonedDateTime.ofInstant(Instant.ofEpochMilli(nowMs), ZoneOffset.UTC)
        val ym = YearMonth.from(now)
        val thisStartDay = min(day, ym.lengthOfMonth())
        val startDate = if (now.dayOfMonth >= thisStartDay) {
            ym.atDay(thisStartDay)
        } else {
            val prev = ym.minusMonths(1)
            prev.atDay(min(day, prev.lengthOfMonth()))
        }
        val nextYm = YearMonth.from(startDate).plusMonths(1)
        val endDate = nextYm.atDay(min(day, nextYm.lengthOfMonth()))
        return CycleWindow(
            startMs = startDate.atStartOfDay(ZoneOffset.UTC).toInstant().toEpochMilli(),
            endMs = endDate.atStartOfDay(ZoneOffset.UTC).toInstant().toEpochMilli(),
            key = startDate.toString()
        )
    }

    fun thresholdLevel(pctUsed: Double): Int = when {
        pctUsed >= 100.0 -> 100
        pctUsed >= 90.0 -> 90
        pctUsed >= 75.0 -> 75
        else -> 0
    }

    fun videoSavedEstimatePerSec(bytesSec: Long, capMbps: Double, baselineMbps: Double = VIDEO_BASELINE_MBPS): Long {
        if (bytesSec <= 0L || capMbps <= 0.0 || baselineMbps <= capMbps) return 0L
        val capBytesSec = (capMbps * 1_000_000.0) / 8.0
        val fillRatio = min(1.0, bytesSec.toDouble() / capBytesSec)
        val avoidedBytesSec = ((baselineMbps - capMbps) * 1_000_000.0) / 8.0
        return (avoidedBytesSec * fillRatio).toLong().coerceAtLeast(0L)
    }

    fun formatBytes(bytes: Long): String = when {
        bytes >= 1_000_000_000L -> String.format(java.util.Locale.US, "%.2f GB", bytes / 1_000_000_000.0)
        bytes >= 1_000_000L -> String.format(java.util.Locale.US, "%.1f MB", bytes / 1_000_000.0)
        bytes >= 1_000L -> String.format(java.util.Locale.US, "%.1f KB", bytes / 1_000.0)
        else -> "$bytes B"
    }
}
