package dev.egyptdev.fibersaver.ui

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.provider.Settings
import android.view.View
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.TextView
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import com.google.android.material.button.MaterialButtonToggleGroup
import com.google.android.material.progressindicator.LinearProgressIndicator
import dev.egyptdev.fibersaver.R
import dev.egyptdev.fibersaver.core.CycleMath
import dev.egyptdev.fibersaver.data.AppPrefs
import dev.egyptdev.fibersaver.data.UsageDb
import dev.egyptdev.fibersaver.net.UsageReader
import dev.egyptdev.fibersaver.service.FiberSaverVpnService

class MainActivity : AppCompatActivity() {
    private lateinit var prefs: AppPrefs
    private lateinit var db: UsageDb
    private val ui = Handler(Looper.getMainLooper())
    private val usageExec = java.util.concurrent.Executors.newSingleThreadExecutor()

    private fun normalizeDigits(raw: String): String {
        val sb = StringBuilder(raw.length)
        for (ch in raw.trim()) {
            when (ch) {
                in '٠'..'٩' -> sb.append(('0'.code + (ch.code - 0x0660)).toChar())
                in '۰'..'۹' -> sb.append(('0'.code + (ch.code - 0x06F0)).toChar())
                '٫' -> sb.append('.')
                '٬' -> {}
                else -> if (!ch.isWhitespace()) sb.append(ch)
            }
        }
        var t = sb.toString()
        if (t.isEmpty()) return ""
        val hasComma = t.contains(',')
        val hasDot = t.contains('.')
        if (hasComma && hasDot) {
            t = if (t.lastIndexOf(',') > t.lastIndexOf('.')) {
                t.replace(".", "").replace(",", ".")
            } else {
                t.replace(",", "")
            }
        } else if (hasComma) {
            t = when {
                Regex("^\\d{1,3}(,\\d{3})+$").matches(t) -> t.replace(",", "")
                t.count { it == ',' } == 1 -> t.replace(",", ".")
                else -> return ""
            }
        }
        return if (Regex("^\\d+(\\.\\d+)?$").matches(t)) t else ""
    }
    @Volatile private var usageBusy = false
    @Volatile private var pendingRefresh = false
    @Volatile private var lastHourlyCheckMs = 0L
    private var lastHourlyGb = 0.0
    private var rateWindowStartMs = 0L
    private var rateWindowUsed = 0L
    private var rateWindowSaved = 0L
    private var lastSavedRendered = -1L
    private var familyAutoExpanded = false
    private var pulseAnimator: android.animation.AnimatorSet? = null

    private val vpnConsent = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { res ->
        if (res.resultCode == Activity.RESULT_OK) startVpn()
    }
    private val notifPerm = registerForActivityResult(ActivityResultContracts.RequestPermission()) { _ ->
        requestAndStartVpn()
    }

    private val pollTask = object : Runnable {
        override fun run() {
            refreshUi()
            ui.postDelayed(this, 2500)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        androidx.core.view.WindowCompat.setDecorFitsSystemWindows(window, false)
        setContentView(R.layout.activity_main)
        val isDark = (resources.configuration.uiMode and android.content.res.Configuration.UI_MODE_NIGHT_MASK) ==
            android.content.res.Configuration.UI_MODE_NIGHT_YES
        androidx.core.view.WindowInsetsControllerCompat(window, window.decorView).apply {
            isAppearanceLightStatusBars = !isDark
            isAppearanceLightNavigationBars = !isDark
        }
        val scrollRoot = findViewById<View>(R.id.scrollRoot)
        scrollRoot.background = buildOpticalLatticeDrawable(isDark)
        androidx.core.view.ViewCompat.setOnApplyWindowInsetsListener(scrollRoot) { v, insets ->
            val bars = insets.getInsets(
                androidx.core.view.WindowInsetsCompat.Type.systemBars() or
                    androidx.core.view.WindowInsetsCompat.Type.ime()
            )
            v.setPadding(bars.left, bars.top, bars.right, bars.bottom)
            insets
        }
        val isRtl = resources.configuration.layoutDirection == View.LAYOUT_DIRECTION_RTL
        findViewById<View>(R.id.imgPrismWatermark)?.translationX =
            (if (isRtl) -24f else 24f) * resources.displayMetrics.density
        playCardEntrance()
        prefs = AppPrefs(this)
        db = UsageDb.getInstance(this)

        val langBtn = findViewById<Button>(R.id.btnLang)
        langBtn.setOnClickListener { view ->
            val menu = android.widget.PopupMenu(this, view)
            val locales = listOf(
                "English" to "en",
                "العربية · مصر" to "ar-EG",
                "العربية · فصحى" to "ar",
                "العربية · خليجي" to "ar-SA",
                "العربية · شامي" to "ar-JO",
                "العربية · مغاربي" to "ar-MA"
            )
            locales.forEachIndexed { idx, pair ->
                menu.menu.add(0, idx, idx, pair.first)
            }
            menu.setOnMenuItemClickListener { item ->
                val tag = locales.getOrNull(item.itemId)?.second ?: return@setOnMenuItemClickListener false
                androidx.appcompat.app.AppCompatDelegate.setApplicationLocales(
                    androidx.core.os.LocaleListCompat.forLanguageTags(tag)
                )
                true
            }
            menu.show()
        }

        val inputCap = findViewById<EditText>(R.id.inputCapGb)
        val inputDay = findViewById<EditText>(R.id.inputRenewDay)
        inputCap.setText(prefs.capGb.toString())
        inputDay.setText(prefs.renewalDay.toString())

        findViewById<Button>(R.id.btnSaveQuota).setOnClickListener {
            val cap = normalizeDigits(inputCap.text.toString()).toDoubleOrNull()
            val day = normalizeDigits(inputDay.text.toString()).toIntOrNull()
            if (cap == null || !cap.isFinite() || cap < 0.1 || cap > 100000.0) {
                Toast.makeText(this, getString(R.string.toast_cap_bad), Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            if (day == null || day !in 1..31) {
                Toast.makeText(this, getString(R.string.toast_day_bad), Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            prefs.capGb = cap
            prefs.renewalDay = day
            Toast.makeText(this, getString(R.string.toast_saved), Toast.LENGTH_SHORT).show()
            refreshUi()
        }

        findViewById<Button>(R.id.btnToggleVpn).setOnClickListener {
            if (FiberSaverVpnService.isRunning) {
                startService(Intent(this, FiberSaverVpnService::class.java).setAction(FiberSaverVpnService.ACTION_STOP))
            } else {
                if (Build.VERSION.SDK_INT >= 33 &&
                    ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
                ) {
                    notifPerm.launch(Manifest.permission.POST_NOTIFICATIONS)
                } else {
                    requestAndStartVpn()
                }
            }
            ui.postDelayed({ refreshUi() }, 300)
        }

        findViewById<Button>(R.id.btnPauseGames).setOnClickListener {
            prefs.pausedForGames = !prefs.pausedForGames
            if (FiberSaverVpnService.isRunning) {
                startService(Intent(this, FiberSaverVpnService::class.java).setAction(FiberSaverVpnService.ACTION_REFRESH_CAP))
            }
            refreshUi()
        }

        val toggle = findViewById<MaterialButtonToggleGroup>(R.id.toggleQuality)
        val initialId = when {
            prefs.videoCapMbps <= 0.7 -> R.id.btn240p
            prefs.videoCapMbps <= 1.2 -> R.id.btn360p
            prefs.videoCapMbps <= 2.1 -> R.id.btn480p
            prefs.videoCapMbps <= 3.6 -> R.id.btn720p
            prefs.videoCapMbps <= 8.0 -> R.id.btn1080p
            prefs.videoCapMbps <= 16.0 -> R.id.btn1440p
            else -> R.id.btn2160p
        }
        toggle.check(initialId)
        toggle.addOnButtonCheckedListener { _, checkedId, isChecked ->
            if (!isChecked) return@addOnButtonCheckedListener
            val nextCap = when (checkedId) {
                R.id.btn240p -> AppPrefs.CAP_240P
                R.id.btn360p -> AppPrefs.CAP_360P
                R.id.btn480p -> AppPrefs.CAP_480P
                R.id.btn720p -> AppPrefs.CAP_720P
                R.id.btn1080p -> AppPrefs.CAP_1080P
                R.id.btn1440p -> AppPrefs.CAP_1440P
                else -> AppPrefs.CAP_2160P
            }
            prefs.videoCapMbps = nextCap
            prefs.autoQuality = false
            if (nextCap > AppPrefs.CAP_360P) {
                prefs.maxSaverActive = false
            }
            if (FiberSaverVpnService.isRunning) {
                startService(Intent(this, FiberSaverVpnService::class.java).setAction(FiberSaverVpnService.ACTION_REFRESH_CAP))
            }
            refreshUi()
        }

        findViewById<Button>(R.id.btnUpdateList).setOnClickListener {
            startService(Intent(this, FiberSaverVpnService::class.java).setAction(FiberSaverVpnService.ACTION_UPDATE_LIST))
            Toast.makeText(this, getString(R.string.toast_updating), Toast.LENGTH_SHORT).show()
        }
        val scopeToggle = findViewById<MaterialButtonToggleGroup>(R.id.toggleUsageScope)
        scopeToggle.check(
            when (prefs.usageScope) {
                "wifi" -> R.id.btnScopeWifi
                "mobile" -> R.id.btnScopeMobile
                else -> R.id.btnScopeAll
            }
        )
        scopeToggle.addOnButtonCheckedListener { _, checkedId, isChecked ->
            if (!isChecked) return@addOnButtonCheckedListener
            prefs.usageScope = when (checkedId) {
                R.id.btnScopeWifi -> "wifi"
                R.id.btnScopeMobile -> "mobile"
                else -> "all"
            }
            refreshUi()
        }
        val detailsBtn = findViewById<Button>(R.id.btnToggleDetails)
        val detailsBox = findViewById<LinearLayout>(R.id.layoutDetails)
        detailsBtn.setOnClickListener {
            val expand = detailsBox.visibility != View.VISIBLE
            detailsBox.visibility = if (expand) View.VISIBLE else View.GONE
            detailsBtn.text = getString(if (expand) R.string.details_hide else R.string.details_show)
        }
        val familyBtn = findViewById<Button>(R.id.btnToggleFamily)
        val familyBox = findViewById<View>(R.id.layoutFamily)
        familyBtn.setOnClickListener {
            val expand = familyBox.visibility != View.VISIBLE
            familyBox.visibility = if (expand) View.VISIBLE else View.GONE
            familyBtn.text = getString(if (expand) R.string.family_hide else R.string.family_show)
        }
        findViewById<Button>(R.id.btnOpenRouter).setOnClickListener {
            safeLaunchSettings(
                Intent(Intent.ACTION_VIEW, android.net.Uri.parse(dev.egyptdev.fibersaver.core.FamilyGuard.ROUTER_URL))
            )
        }
        findViewById<Button>(R.id.btnUsageAccess).setOnClickListener {
            safeLaunchSettings(Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS))
        }
        findViewById<Button>(R.id.btnDataSaver).setOnClickListener {
            safeLaunchSettings(
                Intent(Settings.ACTION_IGNORE_BACKGROUND_DATA_RESTRICTIONS_SETTINGS)
                    .setData(android.net.Uri.parse("package:$packageName"))
            )
        }
        findViewById<Button>(R.id.btnWifiLimit).setOnClickListener {
            safeLaunchSettings(Intent(Settings.ACTION_WIFI_SETTINGS))
        }
        val pacProxyBtn = findViewById<Button>(R.id.btnTogglePacProxy)
        pacProxyBtn.visibility = if (Build.VERSION.SDK_INT >= 29) View.VISIBLE else View.GONE
        pacProxyBtn.setOnClickListener {
            prefs.pacProxyEnabled = !prefs.pacProxyEnabled
            if (FiberSaverVpnService.isRunning) {
                // Single in-service restart avoids Android 12+ background FGS crash on delayed start.
                startService(Intent(this, FiberSaverVpnService::class.java).setAction(FiberSaverVpnService.ACTION_RESTART))
            }
            refreshUi()
        }
        findViewById<Button>(R.id.btnBoostSavings).setOnClickListener {
            prefs.maxSaverActive = true
            if (prefs.videoCapMbps > AppPrefs.CAP_360P) {
                toggle.check(R.id.btn360p)
            }
            prefs.autoQuality = true
            if (FiberSaverVpnService.isRunning) {
                startService(Intent(this, FiberSaverVpnService::class.java).setAction(FiberSaverVpnService.ACTION_REFRESH_CAP))
            }
            Toast.makeText(this, getString(R.string.toast_saved), Toast.LENGTH_SHORT).show()
            refreshUi()
        }
        val inputIsp = findViewById<EditText>(R.id.inputIspUsedGb)
        findViewById<Button>(R.id.btnSyncIsp).setOnClickListener {
            val ispGb = normalizeDigits(inputIsp.text.toString()).toDoubleOrNull()
            if (ispGb == null || !ispGb.isFinite() || ispGb < 0.0 || ispGb > 100000.0) {
                Toast.makeText(this, getString(R.string.toast_isp_bad), Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            if (!UsageReader.hasUsagePermission(this)) {
                Toast.makeText(this, getString(R.string.waiting_usage), Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            if (usageExec.isShutdown) return@setOnClickListener
            val appCtx = applicationContext
            val winNow = CycleMath.monthlyCycle(System.currentTimeMillis(), prefs.renewalDay)
            usageExec.execute {
                try {
                    // Always use canonical "all" scope for household/quota math so TOP APPS filters never skew ISP sync.
                    val devBytes = UsageReader.readTotalBytes(appCtx, winNow.startMs, winNow.endMs, "all")
                    val ispBytes = (ispGb * 1_000_000_000.0).toLong()
                    val prevSnaps = dev.egyptdev.fibersaver.core.FamilyGuard.parseSnapshots(prefs.familySnapshotsRaw)
                    val nextSnaps = dev.egyptdev.fibersaver.core.FamilyGuard.appendSnapshot(
                        prevSnaps,
                        dev.egyptdev.fibersaver.core.FamilySnapshot(
                            unixSec = System.currentTimeMillis() / 1000L,
                            cycleKey = winNow.key,
                            ispBytes = ispBytes,
                            deviceBytes = devBytes
                        )
                    )
                    val encoded = dev.egyptdev.fibersaver.core.FamilyGuard.encodeSnapshots(nextSnaps)
                    // Persist atomically inside single-thread usageExec so rapid taps cannot drop snapshots.
                    prefs.householdOffsetBytes = ispBytes - devBytes
                    prefs.householdOffsetCycle = winNow.key
                    prefs.familySnapshotsRaw = encoded
                    ui.post {
                        if (isFinishing || isDestroyed) return@post
                        Toast.makeText(this, getString(R.string.toast_saved), Toast.LENGTH_SHORT).show()
                        refreshUi()
                    }
                } catch (_: Exception) {
                    ui.post {
                        if (!isFinishing && !isDestroyed) {
                            Toast.makeText(this, getString(R.string.toast_isp_bad), Toast.LENGTH_SHORT).show()
                        }
                    }
                }
            }
        }
    }

    private fun safeLaunchSettings(intent: Intent) {
        try {
            startActivity(intent)
        } catch (_: android.content.ActivityNotFoundException) {
            Toast.makeText(this, getString(R.string.toast_settings_unavailable), Toast.LENGTH_SHORT).show()
        } catch (_: SecurityException) {
            Toast.makeText(this, getString(R.string.toast_settings_unavailable), Toast.LENGTH_SHORT).show()
        }
    }

    private fun requestAndStartVpn() {
        val prep = VpnService.prepare(this)
        if (prep != null) vpnConsent.launch(prep) else startVpn()
    }

    private fun startVpn() {
        startForegroundService(Intent(this, FiberSaverVpnService::class.java).setAction(FiberSaverVpnService.ACTION_START))
    }

    private fun buildOpticalLatticeDrawable(isDark: Boolean): android.graphics.drawable.Drawable {
        val density = resources.displayMetrics.density
        val step = (22f * density).toInt().coerceAtLeast(16)
        val dotRadius = (1.05f * density).coerceAtLeast(1f)
        val bgColor = ContextCompat.getColor(this, R.color.fs_bg)
        val accent = ContextCompat.getColor(this, R.color.fs_accent)
        val dotAlpha = if (isDark) 28 else 26
        val dotColor = android.graphics.Color.argb(
            dotAlpha,
            android.graphics.Color.red(accent),
            android.graphics.Color.green(accent),
            android.graphics.Color.blue(accent)
        )
        val tile = android.graphics.Bitmap.createBitmap(step, step, android.graphics.Bitmap.Config.ARGB_8888)
        val canvas = android.graphics.Canvas(tile)
        canvas.drawColor(bgColor)
        val paint = android.graphics.Paint(android.graphics.Paint.ANTI_ALIAS_FLAG).apply { color = dotColor }
        canvas.drawCircle(step / 2f, step / 2f, dotRadius, paint)
        return android.graphics.drawable.BitmapDrawable(resources, tile).apply {
            setTileModeXY(android.graphics.Shader.TileMode.REPEAT, android.graphics.Shader.TileMode.REPEAT)
        }
    }

    private fun playCardEntrance() {
        if (!android.animation.ValueAnimator.areAnimatorsEnabled()) return
        val curve = android.view.animation.PathInterpolator(0.22f, 1f, 0.36f, 1f)
        val risePx = 8f * resources.displayMetrics.density
        val ids = intArrayOf(R.id.cardHero, R.id.cardQuota, R.id.cardControls, R.id.cardTopApps)
        ids.forEachIndexed { idx, id ->
            val v = findViewById<View>(id) ?: return@forEachIndexed
            v.alpha = 0f
            v.translationY = risePx
            v.animate()
                .alpha(1f)
                .translationY(0f)
                .setStartDelay(idx * 60L)
                .setDuration(360L)
                .setInterpolator(curve)
                .start()
        }
    }

    private fun updateStatusVisuals(active: Boolean, paused: Boolean) {
        val dot = findViewById<View>(R.id.viewStatusDot)
        val pill = findViewById<View>(R.id.statusPillContainer)
        val label = findViewById<TextView>(R.id.txtStatusPill)
        val isSaving = active && !paused
        val isPaused = active && paused
        val dotColor = ContextCompat.getColor(
            this,
            when {
                isSaving -> R.color.fs_ok
                isPaused -> R.color.fs_warn
                else -> R.color.fs_muted
            }
        )
        val pillBg = ContextCompat.getColor(
            this,
            when {
                isSaving -> R.color.fs_ok_soft
                isPaused -> R.color.fs_warn_soft
                else -> R.color.fs_hero
            }
        )
        val textColor = ContextCompat.getColor(
            this,
            when {
                isSaving -> R.color.fs_ok
                isPaused -> R.color.fs_warn
                else -> R.color.fs_muted
            }
        )
        dot.background?.mutate()?.setTint(dotColor)
        pill.background?.mutate()?.let { bg ->
            if (bg is android.graphics.drawable.GradientDrawable) {
                bg.setColor(pillBg)
                bg.setStroke((1f * resources.displayMetrics.density).toInt().coerceAtLeast(1), dotColor and 0x55FFFFFF)
            }
        }
        label.setTextColor(textColor)
        if (isSaving && android.animation.ValueAnimator.areAnimatorsEnabled()) {
            if (pulseAnimator == null) {
                val sx = android.animation.ObjectAnimator.ofFloat(dot, View.SCALE_X, 1f, 1.24f).apply {
                    repeatCount = android.animation.ValueAnimator.INFINITE
                    repeatMode = android.animation.ValueAnimator.REVERSE
                }
                val sy = android.animation.ObjectAnimator.ofFloat(dot, View.SCALE_Y, 1f, 1.24f).apply {
                    repeatCount = android.animation.ValueAnimator.INFINITE
                    repeatMode = android.animation.ValueAnimator.REVERSE
                }
                val al = android.animation.ObjectAnimator.ofFloat(dot, View.ALPHA, 1f, 0.72f).apply {
                    repeatCount = android.animation.ValueAnimator.INFINITE
                    repeatMode = android.animation.ValueAnimator.REVERSE
                }
                pulseAnimator = android.animation.AnimatorSet().apply {
                    duration = 1400L
                    interpolator = android.view.animation.AccelerateDecelerateInterpolator()
                    playTogether(sx, sy, al)
                    start()
                }
            }
        } else {
            pulseAnimator?.cancel()
            pulseAnimator = null
            dot.scaleX = 1f
            dot.scaleY = 1f
            dot.alpha = 1f
        }
    }

    private fun refreshUi() {
        val active = FiberSaverVpnService.isRunning
        findViewById<TextView>(R.id.txtStatusPill).text = getString(
            when {
                !active -> R.string.status_off
                prefs.pausedForGames -> R.string.status_paused
                else -> R.string.status_saving
            }
        )
        updateStatusVisuals(active, prefs.pausedForGames)
        findViewById<Button>(R.id.btnToggleVpn).text = getString(if (active) R.string.stop_shield else R.string.start_shield)
        findViewById<Button>(R.id.btnPauseGames).text = getString(if (prefs.pausedForGames) R.string.resume_rules else R.string.pause_games)

        val win = CycleMath.monthlyCycle(System.currentTimeMillis(), prefs.renewalDay)
        val scopeSnap = prefs.usageScope
        if (usageBusy) {
            pendingRefresh = true
            return
        }
        if (usageExec.isShutdown) return
        val appCtx = applicationContext
        usageBusy = true
        usageExec.execute {
            try {
                val stats = db.read(win.key)
                val usageSummary = UsageReader.readDetailedUsage(appCtx, win.startMs, win.endMs, scopeSnap)
                val nowCheck = System.currentTimeMillis()
                val doHourly = (nowCheck - lastHourlyCheckMs) >= 30_000L
                val hrBytes = if (doHourly) UsageReader.readTotalBytes(appCtx, nowCheck - 3_600_000L, nowCheck, "all") else -1L
                ui.post {
                    if (isFinishing || isDestroyed) return@post
                    renderUiData(win, stats, usageSummary, doHourly, hrBytes, scopeSnap, active)
                }
            } catch (_: Exception) {
                // Swallow transient OEM NetStats/SQLite errors so polling never wedges.
            } finally {
                usageBusy = false
                if (pendingRefresh && !isFinishing && !isDestroyed) {
                    pendingRefresh = false
                    ui.post { if (!isFinishing && !isDestroyed) refreshUi() }
                }
            }
        }
    }

    private fun renderUiData(
        win: dev.egyptdev.fibersaver.core.CycleWindow,
        stats: dev.egyptdev.fibersaver.data.CycleStats,
        usageSummary: dev.egyptdev.fibersaver.net.UsageSummary,
        doHourly: Boolean,
        hrBytes: Long,
        scopeSnap: String,
        active: Boolean
    ) {
        val estDns = stats.dnsBlocked * CycleMath.DNS_QUERY_EST_BYTES
        val totalSaved = estDns + stats.videoSavedEstBytes
        val savedHeroTv = findViewById<TextView>(R.id.txtSavedHero)
        savedHeroTv.text = "~" + CycleMath.formatBytes(totalSaved)
        val animOn = android.animation.ValueAnimator.areAnimatorsEnabled()
        if (animOn && lastSavedRendered >= 0L && totalSaved > lastSavedRendered) {
            savedHeroTv.alpha = 0.68f
            savedHeroTv.animate().alpha(1f).setDuration(240L).start()
        }
        lastSavedRendered = totalSaved
        findViewById<TextView>(R.id.txtSavedMeta).text =
            getString(R.string.meta_saved_fmt, stats.dnsBlocked, CycleMath.formatBytes(stats.videoPacedBytes))
        findViewById<Button>(R.id.btnTogglePacProxy).text =
            getString(if (prefs.pacProxyEnabled) R.string.pac_proxy_on else R.string.pac_proxy_off)

        // Canonical combined total for quota/ISP/FamilyGuard; scopeSnap applies only to TOP APPS.
        val devUsedBytes = usageSummary.wifiTotalBytes + usageSummary.mobileTotalBytes
        val topApps = usageSummary.rows
        findViewById<TextView>(R.id.txtNetworkSplit).text = getString(
            R.string.network_split_fmt,
            CycleMath.formatBytes(usageSummary.wifiTotalBytes),
            CycleMath.formatBytes(usageSummary.mobileTotalBytes),
            CycleMath.formatBytes(usageSummary.todayTotalBytes)
        )
        val activeOff = if (prefs.householdOffsetCycle == win.key) prefs.householdOffsetBytes else 0L
        val usedBytes = (devUsedBytes + activeOff).coerceAtLeast(0L)
        val denom = (usedBytes + totalSaved).toDouble()
        val avoidedPct = if (denom > 0.0) (totalSaved.toDouble() / denom) * 100.0 else 0.0
        findViewById<TextView>(R.id.txtSavedRatio).text = getString(
            R.string.saved_vs_used_fmt,
            CycleMath.formatBytes(totalSaved),
            CycleMath.formatBytes(usedBytes),
            avoidedPct
        )
        findViewById<LinearProgressIndicator>(R.id.progressSavedRatio).setProgressCompat(
            (avoidedPct * 10.0).toInt().coerceIn(0, 1000), animOn
        )
        val rateNowMs = System.currentTimeMillis()
        if (rateWindowStartMs == 0L || usedBytes < rateWindowUsed || totalSaved < rateWindowSaved || (rateNowMs - rateWindowStartMs) > 600_000L) {
            rateWindowStartMs = rateNowMs
            rateWindowUsed = usedBytes
            rateWindowSaved = totalSaved
        }
        val dtMs = rateNowMs - rateWindowStartMs
        val rateTv = findViewById<TextView>(R.id.txtSavedRate)
        if (dtMs < 10_000L) {
            rateTv.text = getString(R.string.rate_warming)
        } else {
            val mins = dtMs.toDouble() / 60_000.0
            val usedPerMin = ((usedBytes - rateWindowUsed).toDouble() / mins).toLong().coerceAtLeast(0L)
            val savedPerMin = ((totalSaved - rateWindowSaved).toDouble() / mins).toLong().coerceAtLeast(0L)
            rateTv.text = if (active && !prefs.pausedForGames && usedPerMin < 1_000_000L && savedPerMin < 1_000_000L) {
                getString(R.string.rate_idle_fmt, CycleMath.formatBytes(usedPerMin))
            } else {
                getString(R.string.rate_live_fmt, CycleMath.formatBytes(savedPerMin), CycleMath.formatBytes(usedPerMin))
            }
        }
        findViewById<Button>(R.id.btnBoostSavings).visibility =
            if (totalSaved < usedBytes && prefs.videoCapMbps > AppPrefs.CAP_360P) View.VISIBLE else View.GONE
        val capBytes = prefs.capGb * 1_000_000_000.0
        val pct = if (capBytes > 0) (usedBytes / capBytes) * 100.0 else 0.0
        findViewById<TextView>(R.id.txtCycleHeader).text = getString(R.string.cycle_header_fmt, win.key, prefs.renewalDay)
        findViewById<TextView>(R.id.txtQuotaText).text = String.format(
            java.util.Locale.US,
            "%.2f / %.1f GB (%.1f%%)",
            usedBytes / 1_000_000_000.0, prefs.capGb, pct
        )
        val quotaBar = findViewById<LinearProgressIndicator>(R.id.progressQuota)
        quotaBar.setIndicatorColor(
            ContextCompat.getColor(
                this,
                when {
                    pct >= 90.0 -> R.color.fs_danger
                    pct >= 75.0 -> R.color.fs_warn
                    else -> R.color.fs_accent
                }
            )
        )
        quotaBar.setProgressCompat((pct * 10).toInt().coerceIn(0, 1000), animOn)

        val nowMs = System.currentTimeMillis()
        val daysLeft = (((win.endMs - nowMs).coerceAtLeast(0L) + 86_399_999L) / 86_400_000L).toInt().coerceAtLeast(1)
        val daysElapsed = (((nowMs - win.startMs).coerceAtLeast(0L)) / 86_400_000L).toInt() + 1
        val totalDays = (((win.endMs - win.startMs).coerceAtLeast(86_400_000L)) / 86_400_000L).toInt().coerceAtLeast(1)
        val remGb = ((capBytes - usedBytes) / 1_000_000_000.0).coerceAtLeast(0.0)
        val allowGbDay = remGb / daysLeft.toDouble()
        val idealUsed = (capBytes / totalDays.toDouble()) * daysElapsed.toDouble()
        val ratio = if (idealUsed > 0.0) usedBytes / idealUsed else 0.0
        val levelText = getString(
            when {
                remGb <= 0.0 || ratio >= 1.25 || pct >= 90.0 -> R.string.budget_hard
                ratio >= 1.05 || pct >= 75.0 -> R.string.budget_slow
                else -> R.string.budget_safe
            }
        )
        val avgDaily = usedBytes.toDouble() / daysElapsed.toDouble()
        val daysUntilEmpty = if (avgDaily > 0.0) (((capBytes - usedBytes).coerceAtLeast(0.0)) / avgDaily).toInt() else daysLeft
        val early = (daysLeft - daysUntilEmpty).coerceAtLeast(0)
        findViewById<TextView>(R.id.txtDailyBudget).text = if (early > 0 && avgDaily > 0.0) {
            getString(R.string.budget_early_fmt, levelText, allowGbDay, early)
        } else {
            getString(R.string.budget_fmt, levelText, allowGbDay, daysLeft)
        }
        if (doHourly && hrBytes >= 0L) {
            lastHourlyCheckMs = System.currentTimeMillis()
            lastHourlyGb = hrBytes / 1_000_000_000.0
            val wasBrake = prefs.hourlyBrakeActive
            val nextBrake = when {
                prefs.pausedForGames -> false
                !wasBrake && lastHourlyGb >= 2.0 -> true
                wasBrake && lastHourlyGb < 1.4 -> false
                else -> wasBrake
            }
            if (nextBrake != wasBrake) {
                prefs.hourlyBrakeActive = nextBrake
                if (active) {
                    startService(Intent(this, FiberSaverVpnService::class.java).setAction(FiberSaverVpnService.ACTION_REFRESH_CAP))
                }
            }
        }
        if (prefs.hourlyBrakeActive && !prefs.pausedForGames) {
            findViewById<TextView>(R.id.txtDailyBudget).text = getString(R.string.hourly_warn_fmt, lastHourlyGb)
        }

        val dailyAllowBytes = (allowGbDay * 1_000_000_000.0).toLong()
        val famSnaps = dev.egyptdev.fibersaver.core.FamilyGuard.parseSnapshots(prefs.familySnapshotsRaw)
        val famRep = dev.egyptdev.fibersaver.core.FamilyGuard.evaluate(
            snaps = famSnaps,
            cycleKey = win.key,
            deviceBytes = devUsedBytes,
            offsetBytes = activeOff,
            dailyAllowanceBytes = dailyAllowBytes
        )
        val wasStrict = prefs.strictBudgetActive
        if (famRep.strictBudget != wasStrict) {
            prefs.strictBudgetActive = famRep.strictBudget
            if (active) {
                startService(Intent(this, FiberSaverVpnService::class.java).setAction(FiberSaverVpnService.ACTION_REFRESH_CAP))
            }
        }
        val famParts = mutableListOf<String>()
        if (famRep.otherDevicesDeltaBytes > 0L) {
            famParts.add(getString(R.string.family_other_delta_fmt, CycleMath.formatBytes(famRep.otherDevicesDeltaBytes)))
        } else if (famRep.otherDevicesBytes > 0L) {
            famParts.add(
                getString(
                    R.string.family_other_total_fmt,
                    CycleMath.formatBytes(famRep.otherDevicesBytes),
                    famRep.otherSharePct
                )
            )
        }
        if (famRep.strictBudget) {
            famParts.add(getString(R.string.family_strict_hint))
        }
        val famSummaryTv = findViewById<TextView>(R.id.txtFamilySummary)
        if (famParts.isNotEmpty()) {
            val summaryText = famParts.joinToString(" · ")
            famSummaryTv.text = summaryText
            if (!familyAutoExpanded && (famRep.alertLevel == "warn" || famRep.alertLevel == "critical")) {
                familyAutoExpanded = true
                findViewById<View>(R.id.layoutFamily).visibility = View.VISIBLE
                findViewById<Button>(R.id.btnToggleFamily).text = getString(R.string.family_hide)
            }
        } else {
            famSummaryTv.text = getString(R.string.family_default_hint)
        }

        val effCap = when {
            prefs.pausedForGames -> 100.0
            prefs.hourlyBrakeActive -> minOf(prefs.videoCapMbps, AppPrefs.CAP_240P)
            prefs.autoQuality && prefs.strictBudgetActive -> minOf(prefs.videoCapMbps, AppPrefs.CAP_360P)
            else -> prefs.videoCapMbps
        }
        findViewById<TextView>(R.id.txtPacInfo).text = getString(R.string.details_pac_fmt, effCap)

        val topBox = findViewById<LinearLayout>(R.id.layoutTopAppButtons)
        findViewById<TextView>(R.id.txtTopApps).text = if (!UsageReader.hasUsagePermission(this)) {
            topBox.removeAllViews()
            getString(R.string.waiting_usage)
        } else if (topApps.isEmpty()) {
            topBox.removeAllViews()
            getString(R.string.no_traffic_yet)
        } else {
            // Reuse child Button views in place so 2.5s polls never drop taps or TalkBack focus.
            while (topBox.childCount > topApps.size) {
                topBox.removeViewAt(topBox.childCount - 1)
            }
            topApps.forEachIndexed { idx, row ->
                val pkg = row.packageName
                val btn = if (idx < topBox.childCount) {
                    topBox.getChildAt(idx) as Button
                } else {
                    Button(this).apply {
                        textSize = 12f
                        isAllCaps = false
                        topBox.addView(this)
                    }
                }
                btn.text = UsageReader.formatRowText(
                    label = row.label,
                    totalBytes = row.totalBytes,
                    todayBytes = row.todayBytes,
                    wifiBytes = row.wifiBytes,
                    mobileBytes = row.mobileBytes,
                    scope = scopeSnap
                )
                btn.isEnabled = pkg != null
                if (pkg != null) {
                    btn.setOnClickListener {
                        try {
                            startActivity(
                                Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS)
                                    .setData(android.net.Uri.parse("package:$pkg"))
                            )
                        } catch (_: Exception) {}
                    }
                } else {
                    btn.setOnClickListener(null)
                }
            }
            getString(R.string.tap_app_tip)
        }
    }

    override fun onDestroy() {
        pulseAnimator?.cancel()
        pulseAnimator = null
        ui.removeCallbacksAndMessages(null)
        usageExec.shutdownNow()
        super.onDestroy()
    }

    override fun onResume() {
        super.onResume()
        ui.post(pollTask)
    }

    override fun onPause() {
        pulseAnimator?.cancel()
        pulseAnimator = null
        ui.removeCallbacks(pollTask)
        super.onPause()
    }
}
