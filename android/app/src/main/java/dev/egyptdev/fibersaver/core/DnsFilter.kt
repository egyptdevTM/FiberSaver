package dev.egyptdev.fibersaver.core

import java.io.File
import java.net.HttpURLConnection
import java.net.URL

class DnsFilter {
    private data class RuleSet(val blocked: HashSet<String> = HashSet(), val allowed: HashSet<String> = HashSet())
    @Volatile private var rules: RuleSet = RuleSet()
    private val fetchLock = Any()

    val ruleCount: Int get() = rules.blocked.size

    fun isBlocked(rawDomain: String): Boolean {
        val dom = rawDomain.trim().trimEnd('.').lowercase(java.util.Locale.ROOT)
        if (dom.isEmpty()) return false
        if (dom == FIREFOX_CANARY) return true
        val cur = rules
        if (matchesSuffix(dom, cur.allowed)) return false
        return matchesSuffix(dom, cur.blocked)
    }

    private fun matchesSuffix(domain: String, set: HashSet<String>): Boolean {
        if (set.isEmpty()) return false
        var cur = domain
        while (true) {
            if (set.contains(cur)) return true
            val dot = cur.indexOf('.')
            if (dot < 0 || dot + 1 >= cur.length) return false
            cur = cur.substring(dot + 1)
        }
    }

    internal fun parseLine(raw: String): Pair<Boolean, String>? {
        val pre = raw.trim()
        if (pre.isEmpty() || pre.contains("##") || pre.contains("#@#") ||
            pre.contains("#?#") || pre.contains("#%#") || pre.contains("#@$#")
        ) return null
        val noComment = pre.substringBefore('#').trim()
        if (noComment.isEmpty() || noComment.startsWith("!") || noComment.startsWith("[")) return null
        return when {
            noComment.startsWith("@@||") -> {
                extractAdblockDomain(noComment.substring(4))?.let { false to it }
            }
            noComment.startsWith("||") -> {
                extractAdblockDomain(noComment.substring(2))?.let { true to it }
            }
            noComment.startsWith("0.0.0.0 ") || noComment.startsWith("0.0.0.0\t") ||
                noComment.startsWith("127.0.0.1 ") || noComment.startsWith("127.0.0.1\t") -> {
                val parts = noComment.split(Regex("\\s+"))
                if (parts.size >= 2) {
                    val d = parts[1].lowercase(java.util.Locale.ROOT).trimEnd('.')
                    if (isValidHostDomain(d)) true to d else null
                } else null
            }
            else -> null
        }
    }

    private fun isValidHostDomain(d: String): Boolean {
        if (d.isEmpty() || d.startsWith('.') || !d.contains('.') || d.contains("..") || d == "localhost") return false
        if (d.any { it.isWhitespace() || it == '/' || it == ':' }) return false
        val parts = d.split('.')
        if (parts.any { it.isEmpty() || it.startsWith('-') || it.endsWith('-') }) return false
        // Reject raw IPv4 literals in hosts files.
        if (parts.size == 4 && parts.all { p -> p.toIntOrNull()?.let { it in 0..255 } == true }) return false
        return true
    }

    fun loadFile(file: File): Int {
        if (!file.exists()) return 0
        val nextBlock = HashSet<String>(65536)
        val nextAllow = HashSet<String>(1024)
        file.bufferedReader().useLines { lines ->
            lines.forEach { raw ->
                val parsed = parseLine(raw) ?: return@forEach
                if (parsed.first) nextBlock.add(parsed.second) else nextAllow.add(parsed.second)
            }
        }
        // Return 0 (not old blocked.size) when empty/corrupt so callers never poison cached ETag.
        if (nextBlock.isEmpty()) return 0
        rules = RuleSet(nextBlock, nextAllow)
        return nextBlock.size
    }

    private fun extractAdblockDomain(rest: String): String? {
        if (rest.contains('/') || rest.contains('*')) return null
        val dollar = rest.indexOf('$')
        var domPart = rest
        if (dollar >= 0) {
            val modStr = rest.substring(dollar + 1).trim().lowercase(java.util.Locale.ROOT)
            if (modStr.isEmpty()) return null
            for (part in modStr.split(',')) {
                when (part.trim()) {
                    "important", "all", "third-party", "3p", "document", "doc" -> {}
                    else -> return null
                }
            }
            domPart = rest.substring(0, dollar)
        }
        val caret = domPart.indexOf('^')
        if (caret >= 0 && caret != domPart.length - 1) return null
        val candidate = (if (caret >= 0) domPart.substring(0, caret) else domPart)
            .lowercase(java.util.Locale.ROOT)
            .trimEnd('.')
        return if (isValidHostDomain(candidate)) candidate else null
    }

    fun fetchPreset(targetFile: File, currentEtag: String, url: String = HAGEZI_PRO_PLUS_URL): Pair<Boolean, String> {
        synchronized(fetchLock) {
            val conn = (URL(url).openConnection() as HttpURLConnection).apply {
                connectTimeout = 10_000
                readTimeout = 25_000
                instanceFollowRedirects = true
                setRequestProperty("User-Agent", "FiberSaver-Android/0.16.0")
                if (currentEtag.isNotBlank() && targetFile.exists()) {
                    setRequestProperty("If-None-Match", currentEtag)
                }
            }
            var tmp: File? = null
            try {
                val code = conn.responseCode
                if (code == HttpURLConnection.HTTP_NOT_MODIFIED) return false to currentEtag
                if (code != HttpURLConnection.HTTP_OK) {
                    try { conn.errorStream?.close() } catch (_: Exception) {}
                    throw IllegalStateException("HTTP $code")
                }
                val parent = targetFile.parentFile ?: File(".")
                parent.mkdirs()
                tmp = File.createTempFile("blocklist-", ".tmp", parent)
                var written = 0L
                conn.inputStream.use { inp ->
                    tmp.outputStream().use { out ->
                        val buf = ByteArray(16 * 1024)
                        while (true) {
                            val n = inp.read(buf)
                            if (n < 0) break
                            written += n
                            if (written > MAX_LIST_BYTES) throw IllegalStateException("blocklist too large")
                            out.write(buf, 0, n)
                        }
                    }
                }
                if (written <= 0L) throw IllegalStateException("empty blocklist response")
                val minRequired = if (targetFile.exists() && targetFile.length() > 10_000L) 100 else 1
                var validRules = 0
                tmp.bufferedReader().useLines { lines ->
                    for (raw in lines) {
                        val parsed = parseLine(raw)
                        if (parsed != null && parsed.first) {
                            validRules++
                            if (validRules >= minRequired) break
                        }
                    }
                }
                if (validRules < minRequired) throw IllegalStateException("blocklist too small ($validRules valid rules)")
                if (!tmp.renameTo(targetFile)) {
                    tmp.copyTo(targetFile, overwrite = true)
                    tmp.delete()
                }
                tmp = null
                val newEtag = conn.getHeaderField("ETag") ?: ""
                return true to newEtag
            } finally {
                try { tmp?.delete() } catch (_: Exception) {}
                conn.disconnect()
            }
        }
    }

    companion object {
        const val FIREFOX_CANARY = "use-application-dns.net"
        const val HAGEZI_PRO_URL = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.txt"
        const val HAGEZI_PRO_PLUS_URL = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.plus.txt"
        const val HAGEZI_TIF_URL = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/tif.txt"
        const val MAX_LIST_BYTES = 16L * 1024L * 1024L
    }
}
