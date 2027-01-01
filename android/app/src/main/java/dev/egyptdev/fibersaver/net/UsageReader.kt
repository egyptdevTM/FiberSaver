package dev.egyptdev.fibersaver.net

import android.app.AppOpsManager
import android.app.usage.NetworkStats
import android.app.usage.NetworkStatsManager
import android.content.Context
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.os.Process
import dev.egyptdev.fibersaver.data.UsageDb

data class AppUsageRow(
    val label: String,
    val totalBytes: Long,
    val packageName: String? = null,
    val wifiBytes: Long = 0L,
    val mobileBytes: Long = 0L,
    val todayBytes: Long = 0L
)

data class UsageSummary(
    val selectedTotalBytes: Long,
    val wifiTotalBytes: Long,
    val mobileTotalBytes: Long,
    val todayTotalBytes: Long,
    val rows: List<AppUsageRow>
)

object UsageReader {
    fun hasUsagePermission(ctx: Context): Boolean {
        val appOps = ctx.getSystemService(Context.APP_OPS_SERVICE) as AppOpsManager
        val mode = if (android.os.Build.VERSION.SDK_INT >= 29) {
            appOps.unsafeCheckOpNoThrow(
                AppOpsManager.OPSTR_GET_USAGE_STATS,
                Process.myUid(),
                ctx.packageName
            )
        } else {
            @Suppress("DEPRECATION")
            appOps.checkOpNoThrow(
                AppOpsManager.OPSTR_GET_USAGE_STATS,
                Process.myUid(),
                ctx.packageName
            )
        }
        return mode == AppOpsManager.MODE_ALLOWED
    }

    fun readCycleUsage(ctx: Context, startMs: Long, endMs: Long, scope: String = "all"): Pair<Long, List<AppUsageRow>> {
        val summary = readDetailedUsage(ctx, startMs, endMs, scope)
        return summary.selectedTotalBytes to summary.rows
    }

    private val uidNameCache = java.util.concurrent.ConcurrentHashMap<Int, String>()

    @Suppress("DEPRECATION")
    fun readTotalBytes(
        ctx: Context,
        startMs: Long,
        endMs: Long,
        scope: String = "all"
    ): Long {
        if (!hasUsagePermission(ctx) || endMs <= startMs) return 0L
        val nsm = ctx.getSystemService(Context.NETWORK_STATS_SERVICE) as NetworkStatsManager
        val dummy = HashMap<Int, Long>()
        val wifi = if (scope != "mobile") accumulateNetworkType(nsm, ConnectivityManager.TYPE_WIFI, startMs, endMs, dummy) else 0L
        val mobile = if (scope != "wifi") accumulateNetworkType(nsm, ConnectivityManager.TYPE_MOBILE, startMs, endMs, dummy) else 0L
        return when (scope) {
            "wifi" -> wifi
            "mobile" -> mobile
            else -> wifi + mobile
        }
    }

    fun readDetailedUsage(
        ctx: Context,
        startMs: Long,
        endMs: Long,
        scope: String = "all",
        nowMs: Long = System.currentTimeMillis()
    ): UsageSummary {
        if (!hasUsagePermission(ctx)) return UsageSummary(0L, 0L, 0L, 0L, emptyList())
        val nsm = ctx.getSystemService(Context.NETWORK_STATS_SERVICE) as NetworkStatsManager
        val pm = ctx.packageManager
        val db = UsageDb.getInstance(ctx)

        val wifiByUid = HashMap<Int, Long>()
        val mobileByUid = HashMap<Int, Long>()
        val wifiTotal = accumulateNetworkType(nsm, ConnectivityManager.TYPE_WIFI, startMs, endMs, wifiByUid)
        val mobileTotal = accumulateNetworkType(nsm, ConnectivityManager.TYPE_MOBILE, startMs, endMs, mobileByUid)

        val todayStart = maxOf(startMs, nowMs - 86_400_000L)
        val todayEnd = minOf(endMs, nowMs)
        val todayWifiByUid = HashMap<Int, Long>()
        val todayMobileByUid = HashMap<Int, Long>()
        val todayWifiTotal = if (todayEnd > todayStart) {
            accumulateNetworkType(nsm, ConnectivityManager.TYPE_WIFI, todayStart, todayEnd, todayWifiByUid)
        } else 0L
        val todayMobileTotal = if (todayEnd > todayStart) {
            accumulateNetworkType(nsm, ConnectivityManager.TYPE_MOBILE, todayStart, todayEnd, todayMobileByUid)
        } else 0L

        val selectedTotal = when (scope) {
            "wifi" -> wifiTotal
            "mobile" -> mobileTotal
            else -> wifiTotal + mobileTotal
        }
        val todayTotal = when (scope) {
            "wifi" -> todayWifiTotal
            "mobile" -> todayMobileTotal
            else -> todayWifiTotal + todayMobileTotal
        }

        val allUids = HashSet<Int>(wifiByUid.size + mobileByUid.size)
        if (scope != "mobile") allUids.addAll(wifiByUid.keys)
        if (scope != "wifi") allUids.addAll(mobileByUid.keys)

        val infoFlags = PackageManager.MATCH_UNINSTALLED_PACKAGES or PackageManager.MATCH_DISABLED_COMPONENTS
        val rows = allUids
            .map { uid ->
                val wb = wifiByUid[uid] ?: 0L
                val mb = mobileByUid[uid] ?: 0L
                val sel = when (scope) {
                    "wifi" -> wb
                    "mobile" -> mb
                    else -> wb + mb
                }
                val td = when (scope) {
                    "wifi" -> todayWifiByUid[uid] ?: 0L
                    "mobile" -> todayMobileByUid[uid] ?: 0L
                    else -> (todayWifiByUid[uid] ?: 0L) + (todayMobileByUid[uid] ?: 0L)
                }
                Triple(uid, sel, Triple(wb, mb, td))
            }
            .filter { it.second > 0L }
            .sortedByDescending { it.second }
            .take(5)
            .map { (uid, bytes, details) ->
                val userId = if (uid >= 100_000) uid / 100_000 else 0
                val appId = if (uid >= 100_000) uid % 100_000 else uid
                val pkgs = if (uid >= 0) pm.getPackagesForUid(uid)?.takeIf { it.isNotEmpty() } else null
                val pkg = pkgs?.get(0)
                val baseName = when {
                    pkg != null -> {
                        val resolved = try {
                            @Suppress("DEPRECATION")
                            pm.getApplicationLabel(pm.getApplicationInfo(pkg, infoFlags)).toString()
                        } catch (_: Exception) {
                            null
                        }
                        if (!resolved.isNullOrBlank()) {
                            if (uidNameCache.put(uid, resolved) != resolved) {
                                db.saveUidName(uid, resolved)
                            }
                            resolved
                        } else {
                            uidNameCache[uid] ?: db.getUidName(uid) ?: pkg
                        }
                    }
                    else -> {
                        val cached = db.getUidName(uid)
                        val special = specialUidName(appId)
                        when {
                            !cached.isNullOrBlank() -> cached
                            special != null -> special
                            else -> {
                                val raw = if (uid >= 0) pm.getNameForUid(uid) else null
                                cleanUidLabel(raw, appId)
                            }
                        }
                    }
                }
                val displayName = if (userId > 0 && !baseName.contains("Profile")) {
                    "$baseName (Profile $userId)"
                } else {
                    baseName
                }
                AppUsageRow(
                    label = displayName,
                    totalBytes = bytes,
                    packageName = if (userId == 0) pkg else null,
                    wifiBytes = details.first,
                    mobileBytes = details.second,
                    todayBytes = details.third
                )
            }
        return UsageSummary(
            selectedTotalBytes = selectedTotal,
            wifiTotalBytes = wifiTotal,
            mobileTotalBytes = mobileTotal,
            todayTotalBytes = todayTotal,
            rows = rows
        )
    }

    @Suppress("DEPRECATION")
    private fun accumulateNetworkType(
        nsm: NetworkStatsManager,
        netType: Int,
        startMs: Long,
        endMs: Long,
        outByUid: HashMap<Int, Long>
    ): Long {
        var total = 0L
        var stats: NetworkStats? = null
        try {
            stats = nsm.querySummary(netType, null, startMs, endMs) ?: return 0L
            val bucket = NetworkStats.Bucket()
            while (stats.hasNextBucket()) {
                stats.getNextBucket(bucket)
                // Guard against OEM NetworkStatsManager quirks returning tagged duplicate rows.
                if (bucket.tag != NetworkStats.Bucket.TAG_NONE) continue
                val bytes = bucket.rxBytes + bucket.txBytes
                if (bytes <= 0L) continue
                total += bytes
                val uid = bucket.uid
                if (uid >= 0 || uid == NetworkStats.Bucket.UID_REMOVED || uid == NetworkStats.Bucket.UID_TETHERING) {
                    outByUid[uid] = (outByUid[uid] ?: 0L) + bytes
                }
            }
        } catch (_: Exception) {
            // Device may lack mobile radio or restrict subscriber queries.
        } finally {
            try { stats?.close() } catch (_: Exception) {}
        }
        return total
    }

    internal fun formatRowText(
        label: String,
        totalBytes: Long,
        todayBytes: Long,
        wifiBytes: Long,
        mobileBytes: Long,
        scope: String
    ): String {
        val parts = mutableListOf<String>(dev.egyptdev.fibersaver.core.CycleMath.formatBytes(totalBytes))
        if (todayBytes > 0L) {
            parts.add("24h: " + dev.egyptdev.fibersaver.core.CycleMath.formatBytes(todayBytes))
        }
        if (scope == "all" && wifiBytes > 0L && mobileBytes > 0L) {
            parts.add("W " + dev.egyptdev.fibersaver.core.CycleMath.formatBytes(wifiBytes) +
                " / M " + dev.egyptdev.fibersaver.core.CycleMath.formatBytes(mobileBytes))
        }
        return String.format(java.util.Locale.US, "%s  (%s)", label.take(24), parts.joinToString(" · "))
    }

    internal fun cleanUidLabel(raw: String?, uid: Int): String {
        val cleaned = raw?.substringBefore(':')?.trim().orEmpty()
        return when {
            cleaned == "android.uid.system" -> "Android System"
            cleaned == "android.uid.phone" -> "Phone / Radio"
            cleaned == "android.uid.networkstack" -> "Network Stack"
            cleaned == "com.google.uid.shared" -> "Google Services"
            cleaned.contains('.') -> cleaned.substringAfterLast('.')
            cleaned.isNotEmpty() -> cleaned
            uid in 1000..9999 -> "System Services"
            uid >= 10000 -> "Other / Closed App"
            else -> "Android OS"
        }
    }

    internal fun specialUidName(uid: Int): String? = when (uid) {
        NetworkStats.Bucket.UID_TETHERING -> "Hotspot / Tethering"
        NetworkStats.Bucket.UID_REMOVED -> "Uninstalled Apps"
        0 -> "Android OS"
        1000 -> "Android System"
        1001 -> "Phone / Radio"
        1002 -> "Bluetooth"
        1010 -> "Wi-Fi System"
        1013 -> "Media Server"
        1014 -> "DHCP"
        1016 -> "VPN Service"
        1019 -> "DRM Service"
        1020 -> "mDNS / Cast"
        1021 -> "Location / GPS"
        1027 -> "NFC"
        1029 -> "Mobile 464XLAT"
        1040 -> "Media Extractor"
        1041 -> "Audio Server"
        1046 -> "Media Codec"
        1047 -> "Camera"
        1051 -> "Network DNS"
        1052 -> "Tether DNS"
        1053 -> "WebView"
        1066 -> "System Stats"
        1068 -> "Secure Element"
        1072 -> "Credentials"
        1073 -> "Network Stack"
        1077 -> "Storage"
        1082 -> "ART Runtime"
        2000 -> "USB / ADB"
        2903 -> "Modem / Radio"
        9999 -> "Unassigned"
        else -> null
    }
}
