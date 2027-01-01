package dev.egyptdev.fibersaver.core

import java.io.ByteArrayOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.URL
import java.util.concurrent.ConcurrentHashMap
import javax.net.ssl.HttpsURLConnection

/**
 * IP-literal RFC 8484 DoH client defaulting to Google 8.8.8.8 with per-upstream
 * failure cooldown, bounded reads, safe disconnect, and fail-open UDP/53 fallback.
 */
class DohClient(
    private val upstreams: List<String> = DEFAULT_UPSTREAMS
) {
    private val coolUntilMs = ConcurrentHashMap<String, Long>()

    fun resetCooldowns() {
        coolUntilMs.clear()
    }

    internal fun markFailed(urlStr: String, nowMs: Long = System.currentTimeMillis()) {
        coolUntilMs[urlStr] = nowMs + COOLDOWN_MS
    }

    internal fun orderUpstreams(nowMs: Long = System.currentTimeMillis()): List<String> {
        if (upstreams.size <= 1) return upstreams
        val ready = ArrayList<String>(upstreams.size)
        val cooling = ArrayList<String>()
        for (u in upstreams) {
            val until = coolUntilMs[u] ?: 0L
            if (nowMs < until) cooling.add(u) else ready.add(u)
        }
        return when {
            cooling.isEmpty() -> upstreams
            ready.isEmpty() -> cooling
            else -> ready + cooling
        }
    }

    fun exchange(query: ByteArray, protectSocket: ((DatagramSocket) -> Boolean)? = null): ByteArray? {
        if (query.size < 12) return null
        val deadlineMs = System.currentTimeMillis() + MAX_QUERY_DEADLINE_MS
        val ordered = orderUpstreams()
        for (urlStr in ordered) {
            val rem = (deadlineMs - System.currentTimeMillis()).toInt()
            if (rem < 250) break
            var conn: HttpsURLConnection? = null
            try {
                conn = (URL(urlStr).openConnection() as HttpsURLConnection).apply {
                    requestMethod = "POST"
                    doOutput = true
                    connectTimeout = minOf(CONNECT_TIMEOUT_MS, rem)
                    readTimeout = minOf(READ_TIMEOUT_MS, rem)
                    instanceFollowRedirects = false
                    setRequestProperty("Content-Type", "application/dns-message")
                    setRequestProperty("Accept", "application/dns-message")
                }
                conn.outputStream.use { it.write(query) }
                if (conn.responseCode == 200) {
                    val ct = conn.getHeaderField("Content-Type")?.lowercase(java.util.Locale.ROOT).orEmpty()
                    if (ct.isEmpty() || ct.contains("application/dns-message")) {
                        val body = conn.inputStream.use { inp -> readBounded(inp, MAX_DNS_BYTES) }
                        if (body != null && isValidReply(query, body)) {
                            coolUntilMs.remove(urlStr)
                            return body
                        }
                    }
                } else {
                    try { conn.errorStream?.close() } catch (_: Exception) {}
                }
                markFailed(urlStr)
            } catch (_: Exception) {
                markFailed(urlStr)
            } finally {
                try { conn?.disconnect() } catch (_: Exception) {}
            }
        }
        return exchangeUdpFallback(query, protectSocket, deadlineMs)
    }

    private fun exchangeUdpFallback(
        query: ByteArray,
        protectSocket: ((DatagramSocket) -> Boolean)?,
        overallDeadlineMs: Long = System.currentTimeMillis() + (UDP_FALLBACK_TIMEOUT_MS * 2)
    ): ByteArray? {
        val deadlineMs = overallDeadlineMs
        for (ip in FALLBACK_UDP_IPS) {
            val rem = (deadlineMs - System.currentTimeMillis()).toInt()
            if (rem < 200) break
            var sock: DatagramSocket? = null
            try {
                sock = DatagramSocket()
                sock.soTimeout = minOf(UDP_FALLBACK_TIMEOUT_MS, rem)
                if (protectSocket != null && !protectSocket(sock)) {
                    continue
                }
                val addr = InetAddress.getByName(ip)
                val reqPkt = DatagramPacket(query, query.size, addr, 53)
                sock.send(reqPkt)
                val respBuf = ByteArray(4096)
                val respPkt = DatagramPacket(respBuf, respBuf.size)
                sock.receive(respPkt)
                val body = respBuf.copyOf(respPkt.length)
                if (isValidReply(query, body)) {
                    return body
                }
            } catch (_: Exception) {
                // Continue to next IP-literal fallback resolver.
            } finally {
                try { sock?.close() } catch (_: Exception) {}
            }
        }
        return null
    }

    private fun readBounded(inp: java.io.InputStream, maxBytes: Int): ByteArray? {
        val out = ByteArrayOutputStream(512)
        val buf = ByteArray(1024)
        var total = 0
        while (true) {
            val n = inp.read(buf)
            if (n < 0) break
            total += n
            if (total > maxBytes) return null
            out.write(buf, 0, n)
        }
        return out.toByteArray()
    }

    private fun isValidReply(query: ByteArray, body: ByteArray): Boolean =
        body.size >= 12 &&
            body[0] == query[0] &&
            body[1] == query[1] &&
            (body[2].toInt() and 0x80) != 0

    companion object {
        const val CONNECT_TIMEOUT_MS = 2000
        const val READ_TIMEOUT_MS = 2000
        const val UDP_FALLBACK_TIMEOUT_MS = 1500
        const val MAX_QUERY_DEADLINE_MS = 5500L
        const val COOLDOWN_MS = 10_000L
        const val MAX_DNS_BYTES = 65535
        val DEFAULT_UPSTREAMS = listOf(
            "https://8.8.8.8/dns-query",
            "https://8.8.4.4/dns-query",
            "https://1.1.1.1/dns-query"
        )
        val FALLBACK_UDP_IPS = listOf("8.8.8.8", "8.8.4.4", "1.1.1.1")
    }
}
