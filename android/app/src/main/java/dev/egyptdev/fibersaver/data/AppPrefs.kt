package dev.egyptdev.fibersaver.data

import android.content.Context

class AppPrefs(ctx: Context) {
    private val sp = ctx.getSharedPreferences("fibersaver_prefs", Context.MODE_PRIVATE)

    var capGb: Double
        get() = sp.getString("cap_gb", "150.0")?.toDoubleOrNull()?.takeIf { it.isFinite() }?.coerceIn(0.1, 100000.0) ?: 150.0
        set(v) {
            val safe = if (v.isFinite()) v.coerceIn(0.1, 100000.0) else 150.0
            sp.edit().putString("cap_gb", safe.toString()).apply()
        }

    var renewalDay: Int
        get() = sp.getInt("renewal_day", 1).coerceIn(1, 31)
        set(v) = sp.edit().putInt("renewal_day", v.coerceIn(1, 31)).apply()

    var videoCapMbps: Double
        get() = sp.getString("video_cap_mbps", "2.0")?.toDoubleOrNull()?.takeIf { it.isFinite() }?.coerceIn(0.5, 100.0) ?: 2.0
        set(v) {
            val safe = if (v.isFinite()) v.coerceIn(0.5, 100.0) else 2.0
            sp.edit().putString("video_cap_mbps", safe.toString()).apply()
        }

    var pausedForGames: Boolean
        get() = sp.getBoolean("paused_games", false)
        set(v) = sp.edit().putBoolean("paused_games", v).apply()

    var blocklistEtag: String
        get() = sp.getString("list_etag", "") ?: ""
        set(v) = sp.edit().putString("list_etag", v).apply()

    var lastAlertLevel: Int
        get() = sp.getInt("last_alert_level", 0)
        set(v) = sp.edit().putInt("last_alert_level", v).apply()

    var householdOffsetBytes: Long
        get() = sp.getLong("hh_offset_bytes", 0L)
        set(v) = sp.edit().putLong("hh_offset_bytes", v).apply()

    var householdOffsetCycle: String
        get() = sp.getString("hh_offset_cycle", "") ?: ""
        set(v) = sp.edit().putString("hh_offset_cycle", v).apply()

    var hourlyBrakeActive: Boolean
        get() = sp.getBoolean("hourly_brake_active", false)
        set(v) = sp.edit().putBoolean("hourly_brake_active", v).apply()

    var pacProxyEnabled: Boolean
        get() = sp.getBoolean("pac_proxy_enabled", android.os.Build.VERSION.SDK_INT >= 29)
        set(v) = sp.edit().putBoolean("pac_proxy_enabled", v).apply()

    var maxSaverActive: Boolean
        get() = sp.getBoolean("max_saver_active", false)
        set(v) = sp.edit().putBoolean("max_saver_active", v).apply()

    var strictBudgetActive: Boolean
        get() = sp.getBoolean("strict_budget_active", false)
        set(v) = sp.edit().putBoolean("strict_budget_active", v).apply()

    var autoQuality: Boolean
        get() = sp.getBoolean("auto_quality", true)
        set(v) = sp.edit().putBoolean("auto_quality", v).apply()

    var familySnapshotsRaw: String
        get() = sp.getString("family_snaps_raw", "") ?: ""
        set(v) = sp.edit().putString("family_snaps_raw", v).apply()

    var usageScope: String
        get() = sp.getString("usage_scope", "all")?.takeIf { it == "wifi" || it == "mobile" || it == "all" } ?: "all"
        set(v) {
            val safe = if (v == "wifi" || v == "mobile") v else "all"
            sp.edit().putString("usage_scope", safe).apply()
        }

    companion object {
        const val CAP_240P = 0.5
        const val CAP_360P = 1.0
        const val CAP_480P = 2.0
        const val CAP_720P = 3.5
        const val CAP_1080P = 5.5
        const val CAP_1440P = 12.0
        const val CAP_2160P = 25.0
    }
}
