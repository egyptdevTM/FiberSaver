package dev.egyptdev.fibersaver.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkRequest
import android.net.ProxyInfo
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import dev.egyptdev.fibersaver.R
import dev.egyptdev.fibersaver.core.CycleMath
import dev.egyptdev.fibersaver.core.DnsFilter
import dev.egyptdev.fibersaver.core.DohClient
import dev.egyptdev.fibersaver.core.PacketCodec
import dev.egyptdev.fibersaver.data.AppPrefs
import dev.egyptdev.fibersaver.data.UsageDb
import dev.egyptdev.fibersaver.net.LocalPacPacer
import dev.egyptdev.fibersaver.ui.MainActivity
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

class FiberSaverVpnService : VpnService() {
    private var tun: ParcelFileDescriptor? = null
    private val running = AtomicBoolean(false)
    private val tunLoopExecutor = Executors.newSingleThreadExecutor()
    private val dnsWorker = Executors.newFixedThreadPool(12)
    private val bgWorker = Executors.newSingleThreadExecutor()
    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    private lateinit var prefs: AppPrefs
    private lateinit var db: UsageDb
    private val filter = DnsFilter()
    private val doh = DohClient()
    private val dnsCache = LinkedHashMap<String, Pair<ByteArray, Long>>(128, 0.75f, true)
    private var pacer: LocalPacPacer? = null

    override fun onCreate() {
        super.onCreate()
        prefs = AppPrefs(this)
        db = UsageDb.getInstance(this)
        createChannels()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopShield()
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_REFRESH_CAP -> {
                applyPacerCaps()
                if (!isRunning) {
                    stopSelf(startId)
                    return START_NOT_STICKY
                }
                return START_STICKY
            }
            ACTION_RESTART -> {
                stopShield()
                startForeground(NOTIF_ID, buildNotification(getString(R.string.notif_active)))
                startShield()
                return START_STICKY
            }
            ACTION_UPDATE_LIST -> {
                val stayAlive = isRunning
                try {
                    bgWorker.execute {
                        updateBlocklist()
                        if (!isRunning) stopSelf(startId)
                    }
                } catch (_: java.util.concurrent.RejectedExecutionException) {
                    if (!stayAlive) stopSelf(startId)
                }
                return if (stayAlive) START_STICKY else START_NOT_STICKY
            }
        }
        startForeground(NOTIF_ID, buildNotification(getString(R.string.notif_active)))
        startShield()
        return START_STICKY
    }

    private fun applyPacerCaps() {
        pacer?.capMbps = when {
            prefs.pausedForGames -> 100.0
            prefs.hourlyBrakeActive -> minOf(prefs.videoCapMbps, AppPrefs.CAP_240P)
            prefs.autoQuality && prefs.strictBudgetActive -> minOf(prefs.videoCapMbps, AppPrefs.CAP_360P)
            else -> prefs.videoCapMbps
        }
        pacer?.bulkCapMbps = if (prefs.pausedForGames) 100.0 else 8.0
    }

    private fun startShield() {
        if (!running.compareAndSet(false, true)) return
        isRunning = true

        val listFile = File(filesDir, "hagezi-pro.txt")
        try {
            bgWorker.execute {
                if (listFile.exists()) {
                    filter.loadFile(listFile)
                } else {
                    updateBlocklist()
                }
            }
        } catch (_: java.util.concurrent.RejectedExecutionException) {}

        // Start loopback PAC pacer BEFORE establishing VPN so Android 10+ proxy binds immediately.
        pacerRunning = false
        pacer = LocalPacPacer(18881) { paced, saved ->
            val key = CycleMath.monthlyCycle(System.currentTimeMillis(), prefs.renewalDay).key
            db.addVideo(key, paced, saved)
        }.also {
            try {
                it.start()
                pacerRunning = true
            } catch (_: Exception) {
                pacerRunning = false
            }
        }
        applyPacerCaps()

        registerNetworkWatcher()

        // Route ONLY virtual DNS (10.23.45.2/32) through TUN so normal TCP flows
        // directly over the hardware radio with zero battery/throughput overhead.
        val builder = Builder()
            .setSession("FiberSaver")
            .setMtu(1492)
            .addAddress("10.23.45.1", 32)
            .addDnsServer("10.23.45.2")
            .addRoute("10.23.45.2", 32)
        if (Build.VERSION.SDK_INT >= 29 && prefs.pacProxyEnabled && pacerRunning) {
            try {
                builder.setHttpProxy(ProxyInfo.buildPacProxy(Uri.parse("http://127.0.0.1:18881/proxy.pac")))
            } catch (_: Exception) {
                // Fail open if OS rejects loopback PAC proxy.
            }
        }

        tun = try {
            builder.establish()
        } catch (_: Exception) {
            null
        }
        val pfd = tun ?: run {
            stopShield()
            stopSelf()
            return
        }

        tunLoopExecutor.execute { runDnsLoop(pfd) }
    }

    private fun registerNetworkWatcher() {
        try {
            val cm = getSystemService(ConnectivityManager::class.java) ?: return
            val cb = object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) {
                    doh.resetCooldowns()
                    synchronized(dnsCache) { dnsCache.clear() }
                }
                override fun onLost(network: Network) {
                    doh.resetCooldowns()
                    synchronized(dnsCache) { dnsCache.clear() }
                }
            }
            cm.registerNetworkCallback(NetworkRequest.Builder().build(), cb)
            networkCallback = cb
        } catch (_: Exception) {
            // Optional fast-recovery hint; service continues cleanly without it.
        }
    }

    private fun unregisterNetworkWatcher() {
        val cb = networkCallback ?: return
        networkCallback = null
        try {
            val cm = getSystemService(ConnectivityManager::class.java)
            cm?.unregisterNetworkCallback(cb)
        } catch (_: Exception) {}
    }

    private fun runDnsLoop(pfd: ParcelFileDescriptor) {
        val inp = FileInputStream(pfd.fileDescriptor)
        val out = FileOutputStream(pfd.fileDescriptor)
        val outLock = Any()
        val buf = ByteArray(4096)

        while (running.get()) {
            val n = try { inp.read(buf) } catch (_: Exception) { break }
            if (n <= 0) continue
            val copy = buf.copyOf(n)
            val info = PacketCodec.parseIpv4UdpDns(copy, n) ?: continue
            try {
                dnsWorker.execute {
                    val query = copy.copyOfRange(info.udpPayloadOffset, info.udpPayloadOffset + info.udpPayloadLen)
                    val cycleKey = CycleMath.monthlyCycle(System.currentTimeMillis(), prefs.renewalDay).key
                    val blocked = !prefs.pausedForGames && filter.isBlocked(info.qname)
                    val replyDns = if (blocked) {
                        db.addDns(cycleKey, 1, 1)
                        PacketCodec.buildNxDomain(query, query.size)
                    } else {
                        db.addDns(cycleKey, 1, 0)
                        val qKey = "${info.qname.lowercase(java.util.Locale.ROOT)}|${info.qtype}"
                        val nowMs = System.currentTimeMillis()
                        val cached = synchronized(dnsCache) {
                            dnsCache[qKey]?.takeIf { it.second > nowMs }?.first?.copyOf()
                        }
                        if (cached != null && cached.size >= 2) {
                            cached[0] = query[0]
                            cached[1] = query[1]
                            cached
                        } else {
                            val fresh = doh.exchange(query) { sock -> protect(sock) } ?: return@execute
                            val isResp = fresh.size >= 12 && (fresh[2].toInt() and 0x80) != 0
                            val isTrunc = fresh.size >= 12 && (fresh[2].toInt() and 0x02) != 0
                            val isNoErr = fresh.size >= 12 && (fresh[3].toInt() and 0x0F) == 0
                            if (isResp && !isTrunc && isNoErr) {
                                val ttlSec = PacketCodec.extractMinAnswerTtlSec(fresh)
                                if (ttlSec > 0) {
                                    synchronized(dnsCache) {
                                        if (dnsCache.size >= 256) {
                                            val it = dnsCache.entries.iterator()
                                            if (it.hasNext()) { it.next(); it.remove() }
                                        }
                                        dnsCache[qKey] = fresh.copyOf() to (nowMs + ttlSec * 1000L)
                                    }
                                }
                            }
                            fresh
                        }
                    }
                    val safeReply = if (20 + 8 + replyDns.size > 1492) {
                        PacketCodec.buildTruncatedReply(query, query.size)
                    } else {
                        replyDns
                    }
                    val ipReply = PacketCodec.wrapIpv4UdpReply(copy, info, safeReply) ?: return@execute
                    synchronized(outLock) {
                        try { out.write(ipReply) } catch (_: Exception) {}
                    }
                }
            } catch (_: java.util.concurrent.RejectedExecutionException) {
                break
            }
        }
    }

    private fun updateBlocklist() {
        try {
            val target = File(filesDir, "hagezi-pro.txt")
            val (updated, etag) = filter.fetchPreset(target, prefs.blocklistEtag)
            if (updated) {
                val loaded = filter.loadFile(target)
                if (loaded > 0) {
                    prefs.blocklistEtag = etag
                    synchronized(dnsCache) { dnsCache.clear() }
                }
            }
        } catch (_: Exception) {
            // Keep existing cached rules intact on transient fetch failure.
        }
    }

    override fun onRevoke() {
        stopShield()
        stopSelf()
        super.onRevoke()
    }

    private fun stopShield() {
        running.set(false)
        isRunning = false
        pacerRunning = false
        unregisterNetworkWatcher()
        try { pacer?.stop() } catch (_: Exception) {}
        pacer = null
        try { tun?.close() } catch (_: Exception) {}
        tun = null
    }

    override fun onDestroy() {
        stopShield()
        tunLoopExecutor.shutdownNow()
        dnsWorker.shutdownNow()
        bgWorker.shutdownNow()
        super.onDestroy()
    }

    private fun createChannels() {
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(
            NotificationChannel(CHANNEL_ID, getString(R.string.notif_channel), NotificationManager.IMPORTANCE_LOW)
        )
    }

    private fun buildNotification(text: String): Notification {
        val pi = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_stat_fibersaver)
            .setContentTitle("FiberSaver")
            .setContentText(text)
            .setContentIntent(pi)
            .setOngoing(true)
            .build()
    }

    companion object {
        @Volatile var isRunning: Boolean = false
        @Volatile var pacerRunning: Boolean = false
        const val CHANNEL_ID = "fibersaver_vpn"
        const val NOTIF_ID = 1001
        const val ACTION_START = "dev.egyptdev.fibersaver.START"
        const val ACTION_STOP = "dev.egyptdev.fibersaver.STOP"
        const val ACTION_RESTART = "dev.egyptdev.fibersaver.RESTART"
        const val ACTION_REFRESH_CAP = "dev.egyptdev.fibersaver.REFRESH_CAP"
        const val ACTION_UPDATE_LIST = "dev.egyptdev.fibersaver.UPDATE_LIST"
    }
}
