package dev.egyptdev.fibersaver.net

import dev.egyptdev.fibersaver.core.CycleMath
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import kotlin.math.max

/**
 * Loopback-only HTTP/1.1 PAC + CONNECT video CDN pacer mirroring desktop FiberSaver.
 * Non-video hosts return DIRECT in /proxy.pac and are rejected on CONNECT.
 */
class LocalPacPacer(
    private val port: Int = 18881,
    private val onStatsTick: (pacedBytes: Long, savedEstBytes: Long) -> Unit
) {
    private val running = AtomicBoolean(false)
    private val pool = Executors.newFixedThreadPool(48)
    private val activeSockets = java.util.Collections.newSetFromMap(java.util.concurrent.ConcurrentHashMap<Socket, Boolean>())
    @Volatile private var acceptThread: Thread? = null
    private val statsExec = java.util.concurrent.Executors.newSingleThreadScheduledExecutor()
    private val pacedBytes = AtomicLong(0)
    private val windowBytes = AtomicLong(0)
    private val paceLock = Any()
    private val bulkPaceLock = Any()
    @Volatile private var nextAvailNs = 0L
    @Volatile private var bulkNextAvailNs = 0L
    @Volatile var capMbps: Double = 2.0
    @Volatile var bulkCapMbps: Double = 8.0
    @Volatile private var serverSocket: ServerSocket? = null

    fun pacScript(): String {
        val all = ALLOWED_SUFFIXES + BULK_SUFFIXES
        val cond = all.joinToString(" || ") { "dnsDomainIs(h, '.$it') || h === '$it'" }
        return "function FindProxyForURL(url, host) {\n" +
            "  if (url.substring(0, 6).toLowerCase() !== 'https:') return 'DIRECT';\n" +
            "  var h = host.toLowerCase().replace(/\\.+$/, '');\n" +
            "  if ($cond) return 'PROXY 127.0.0.1:$port; DIRECT';\n" +
            "  return 'DIRECT';\n" +
            "}\n"
    }

    fun start() {
        if (!running.compareAndSet(false, true)) return
        val ss = try {
            ServerSocket().apply {
                reuseAddress = true
                bind(java.net.InetSocketAddress(InetAddress.getByName("127.0.0.1"), port), 64)
            }
        } catch (e: Exception) {
            running.set(false)
            throw e
        }
        serverSocket = ss
        acceptThread = Thread({
            while (running.get()) {
                try {
                    val client = ss.accept()
                    activeSockets.add(client)
                    try {
                        pool.execute { handleClient(client) }
                    } catch (_: java.util.concurrent.RejectedExecutionException) {
                        activeSockets.remove(client)
                        try { client.close() } catch (_: Exception) {}
                    }
                } catch (_: Exception) {
                    if (!running.get()) break
                }
            }
        }, "fs-pac-accept").apply { isDaemon = true; start() }
        statsExec.scheduleAtFixedRate({
            if (!running.get()) return@scheduleAtFixedRate
            val bytes = windowBytes.getAndSet(0)
            if (bytes > 0 && capMbps < CycleMath.VIDEO_BASELINE_MBPS) {
                try {
                    val saved = CycleMath.videoSavedEstimatePerSec(bytes, capMbps)
                    onStatsTick(bytes, saved)
                } catch (_: Exception) {
                    // Never allow a transient storage error to cancel scheduled stats ticks.
                }
            }
        }, 1000L, 1000L, java.util.concurrent.TimeUnit.MILLISECONDS)
    }

    fun stop() {
        running.set(false)
        synchronized(paceLock) { nextAvailNs = 0L }
        synchronized(bulkPaceLock) { bulkNextAvailNs = 0L }
        try { serverSocket?.close() } catch (_: Exception) {}
        activeSockets.forEach { s -> try { s.close() } catch (_: Exception) {} }
        activeSockets.clear()
        acceptThread?.interrupt()
        acceptThread = null
        statsExec.shutdownNow()
        pool.shutdownNow()
    }

    private fun isPublicAddress(addr: InetAddress): Boolean {
        if (addr.isAnyLocalAddress || addr.isLoopbackAddress || addr.isLinkLocalAddress ||
            addr.isSiteLocalAddress || addr.isMulticastAddress) return false
        val b = addr.address
        if (b.size == 4) {
            val b0 = b[0].toInt() and 0xFF
            val b1 = b[1].toInt() and 0xFF
            val b2 = b[2].toInt() and 0xFF
            if (b0 == 0 || b0 == 127 || b0 >= 224) return false
            if (b0 == 100 && b1 in 64..127) return false // CGNAT
            if (b0 == 192 && b1 == 0 && (b2 == 0 || b2 == 2)) return false // IETF/TEST-NET-1
            if (b0 == 198 && (b1 == 18 || b1 == 19)) return false // benchmark
            if (b0 == 198 && b1 == 51 && b2 == 100) return false // TEST-NET-2
            if (b0 == 203 && b1 == 0 && b2 == 113) return false // TEST-NET-3
        } else if (b.size == 16) {
            val b0 = b[0].toInt() and 0xFF
            val b1 = b[1].toInt() and 0xFF
            val b2 = b[2].toInt() and 0xFF
            val b3 = b[3].toInt() and 0xFF
            if ((b0 and 0xFE) == 0xFC) return false // ULA fc00::/7
            if (b0 == 0x20 && b1 == 0x01 && b2 == 0x0D && b3 == 0xB8) return false // 2001:db8::/32 docs
            if (b0 == 0x20 && b1 == 0x01 && b2 == 0x00 && b3 == 0x00) return false // 2001::/32 Teredo
            if (b0 == 0x20 && b1 == 0x02) return false // 2002::/16 6to4
            if (b0 == 0x00 && b1 == 0x64 && b2 == 0xFF && b3 == 0x9B) return false // 64:ff9b::/96 NAT64
            if (b0 == 0x01 && b1 == 0x00 && b2 == 0x00 && b3 == 0x00) return false // 100::/64 discard
        }
        return true
    }

    private fun handleClient(client: Socket) {
        try {
        client.use { sock ->
            sock.soTimeout = 15_000
            val inp = BufferedInputStream(sock.getInputStream())
            val out = BufferedOutputStream(sock.getOutputStream())
            val reqLine = readLineAscii(inp) ?: return
            // Bound header lines and bytes so stalled local clients cannot exhaust memory/threads.
            var hdrCount = 0
            var hdrBytes = reqLine.length
            while (true) {
                val h = readLineAscii(inp) ?: break
                if (h.isEmpty()) break
                hdrCount++
                hdrBytes += h.length
                if (hdrCount > 64 || hdrBytes > 16384) return
            }
            val parts = reqLine.split(' ')
            if (parts.size < 2) return
            val method = parts[0].uppercase(java.util.Locale.ROOT)
            val target = parts[1]
            val targetPath = target.substringBefore('?')

            if (method == "GET" && (targetPath == "/proxy.pac" || targetPath == "/pac")) {
                val body = pacScript().toByteArray(Charsets.UTF_8)
                val hdr = "HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig\r\nCache-Control: no-store\r\nContent-Length: ${body.size}\r\nConnection: close\r\n\r\n"
                out.write(hdr.toByteArray(Charsets.US_ASCII))
                out.write(body)
                out.flush()
                return
            }
            if (method != "CONNECT") {
                out.write("HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".toByteArray())
                out.flush()
                return
            }
            val colonIdx = target.lastIndexOf(':')
            if (colonIdx <= 0 || colonIdx + 1 >= target.length) {
                out.write("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".toByteArray())
                out.flush()
                return
            }
            val host = target.substring(0, colonIdx).lowercase(java.util.Locale.ROOT).trimEnd('.')
            val dstPort = target.substring(colonIdx + 1).toIntOrNull()
            if (dstPort == null || (dstPort != 443 && dstPort != 80)) {
                out.write("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".toByteArray())
                out.flush()
                return
            }
            val isBulk = isBulkHost(host)
            if (!isVideoHost(host) && !isBulk) {
                out.write("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".toByteArray())
                out.flush()
                return
            }
            val upstream = try {
                val addrs = InetAddress.getAllByName(host)
                val pubAddr = addrs.firstOrNull { isPublicAddress(it) }
                    ?: throw SecurityException("non-public upstream address")
                Socket().apply {
                    connect(java.net.InetSocketAddress(pubAddr, dstPort), 8_000)
                }
            } catch (_: Exception) {
                out.write("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".toByteArray())
                out.flush()
                return
            }
            upstream.use { up ->
                // Long idle timeout prevents stalled half-open tunnels from pinning worker threads forever.
                sock.soTimeout = 180_000
                up.soTimeout = 180_000
                out.write("HTTP/1.1 200 Connection Established\r\n\r\n".toByteArray())
                out.flush()
                val upThread = Thread {
                    try {
                        pipePlain(inp, up.getOutputStream())
                        try { up.shutdownOutput() } catch (_: Exception) {}
                    } catch (_: Exception) {
                        try { up.close() } catch (_: Exception) {}
                        try { sock.close() } catch (_: Exception) {}
                    }
                }
                upThread.start()
                try {
                    pipePaced(up.getInputStream(), out, isBulk)
                } catch (_: Exception) {
                } finally {
                    try { up.close() } catch (_: Exception) {}
                    try { sock.close() } catch (_: Exception) {}
                }
                try { upThread.join(250) } catch (_: Exception) {}
            }
        }
        } finally {
            activeSockets.remove(client)
        }
    }

    private fun pipePlain(src: InputStream, dst: OutputStream) {
        val buf = ByteArray(8192)
        while (running.get()) {
            val n = src.read(buf)
            if (n <= 0) break
            dst.write(buf, 0, n)
            dst.flush()
        }
    }

    private fun pipePaced(src: InputStream, dst: OutputStream, isBulk: Boolean) {
        val buf = ByteArray(8192)
        while (running.get()) {
            val n = src.read(buf)
            if (n <= 0) break
            val waitMs = reserveWaitMs(n, isBulk)
            if (waitMs > 0) Thread.sleep(waitMs)
            dst.write(buf, 0, n)
            dst.flush()
            if (!isBulk && capMbps < CycleMath.VIDEO_BASELINE_MBPS) {
                pacedBytes.addAndGet(n.toLong())
                windowBytes.addAndGet(n.toLong())
            }
        }
    }

    private fun reserveWaitMs(bytes: Int, isBulk: Boolean): Long {
        val activeMbps = if (isBulk) bulkCapMbps else capMbps
        val bytesPerSec = (activeMbps * 1_000_000.0) / 8.0
        if (bytesPerSec <= 0.0) return 0L
        val durNs = (bytes.toDouble() / bytesPerSec * 1_000_000_000.0).toLong()
        val now = System.nanoTime()
        val lock = if (isBulk) bulkPaceLock else paceLock
        synchronized(lock) {
            var next = if (isBulk) bulkNextAvailNs else nextAvailNs
            if (next < now) next = now
            var waitNs = next - now
            val maxDebtNs = 2_000_000_000L
            if (waitNs > maxDebtNs) {
                next = now + maxDebtNs
                waitNs = maxDebtNs
            }
            next += durNs
            if (isBulk) bulkNextAvailNs = next else nextAvailNs = next
            return max(0L, waitNs / 1_000_000L)
        }
    }

    private fun isVideoHost(host: String): Boolean =
        ALLOWED_SUFFIXES.any { host == it || host.endsWith(".$it") }

    private fun isBulkHost(host: String): Boolean =
        BULK_SUFFIXES.any { host == it || host.endsWith(".$it") }

    private fun readLineAscii(inp: InputStream): String? {
        val sb = StringBuilder()
        while (true) {
            val b = inp.read()
            if (b < 0) return if (sb.isEmpty()) null else sb.toString()
            if (b == '\n'.code) return sb.toString().trimEnd('\r')
            sb.append(b.toChar())
            if (sb.length > 4096) return null
        }
    }

    companion object {
        val ALLOWED_SUFFIXES = listOf(
            "googlevideo.com",
            "nflxvideo.net",
            "ttvnw.net",
            "jtvnw.net",
            "twitchcdn.net",
            "aiv-cdn.net",
            "aiv-delivery.net",
            "dssott.com",
            "tiktokcdn.com",
            "tiktokcdn-us.com",
            "tiktokcdn-eu.com",
            "tiktokv.com",
            "tiktokv.us",
            "muscdn.com",
            "byteoversea.com",
            "ibytedtos.com",
            "video.twimg.com",
            "v.redd.it",
            "dmcdn.net",
            "vimeocdn.com",
            "live-video.net",
            "sndcdn.com",
            "jwpcdn.com",
            "jwpsrv.com",
            "brightcove.net"
        )
        val BULK_SUFFIXES = listOf(
            "gvt1.com",
            "dl.google.com",
            "dl.delivery.mp.microsoft.com",
            "tlu.dl.delivery.mp.microsoft.com",
            "download.windowsupdate.com",
            "au.download.windowsupdate.com",
            "assets1.xboxlive.com",
            "assets2.xboxlive.com",
            "xvcf1.xboxlive.com",
            "dl.playstation.net",
            "gst.prod.dl.playstation.net",
            "gs2.ww.prod.dl.playstation.net",
            "updates.cdn-apple.com",
            "swcdn.apple.com",
            "appldnld.apple.com",
            "steamcontent.com",
            "cdn.cloudflare.steamstatic.com",
            "cdn.akamai.steamstatic.com",
            "download.epicgames.com",
            "epicgames-download1.akamaized.net",
            "blzddist1-a.akamaihd.net"
        )
    }
}
