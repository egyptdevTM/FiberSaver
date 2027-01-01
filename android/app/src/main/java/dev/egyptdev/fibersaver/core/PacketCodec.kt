package dev.egyptdev.fibersaver.core

data class DnsPacketInfo(
    val ipHeaderLen: Int,
    val udpPayloadOffset: Int,
    val udpPayloadLen: Int,
    val srcPort: Int,
    val dstPort: Int,
    val qname: String,
    val qtype: Int,
    val txId: Int
)

object PacketCodec {
    fun parseIpv4UdpDns(packet: ByteArray, length: Int): DnsPacketInfo? {
        val safeLen = minOf(length, packet.size)
        if (safeLen < 28) return null
        val version = (packet[0].toInt() and 0xF0) ushr 4
        if (version != 4) return null
        val ihl = (packet[0].toInt() and 0x0F) * 4
        if (ihl < 20 || safeLen < ihl + 8 + 12) return null
        // Reject fragmented IPv4 packets (MF flag or non-zero fragment offset).
        if ((u16(packet, 6) and 0x3FFF) != 0) return null
        val ipTotalLen = u16(packet, 2)
        if (ipTotalLen < ihl + 8 + 12 || ipTotalLen > safeLen) return null
        val proto = packet[9].toInt() and 0xFF
        if (proto != 17) return null

        val srcPort = u16(packet, ihl)
        val dstPort = u16(packet, ihl + 2)
        if (dstPort != 53) return null
        val udpLen = u16(packet, ihl + 4)
        if (udpLen < 20 || ihl + udpLen > ipTotalLen) return null

        val dnsOff = ihl + 8
        val dnsLen = udpLen - 8
        val dnsEnd = dnsOff + dnsLen
        // Drop DNS responses (QR=1) aimed at local DNS port.
        if ((packet[dnsOff + 2].toInt() and 0x80) != 0) return null
        val txId = u16(packet, dnsOff)
        val qdCount = u16(packet, dnsOff + 4)
        if (qdCount < 1) return null
        val parsed = parseQNameWithEnd(packet, dnsOff, dnsEnd, dnsOff + 12) ?: return null
        val qtype = if (parsed.second + 2 <= dnsEnd) u16(packet, parsed.second) else 0
        return DnsPacketInfo(ihl, dnsOff, dnsLen, srcPort, dstPort, parsed.first, qtype, txId)
    }

    /** Returns minimum answer TTL in seconds (clamped 10..300s), or 0 when uncacheable. */
    fun extractMinAnswerTtlSec(resp: ByteArray): Int {
        if (resp.size < 12) return 0
        val qd = u16(resp, 4)
        val an = u16(resp, 6)
        if (an <= 0) return 0
        var off = 12
        for (i in 0 until qd) {
            val end = skipWireName(resp, off, resp.size) ?: return 0
            if (end + 4 > resp.size) return 0
            off = end + 4
        }
        var minTtl = Long.MAX_VALUE
        var found = false
        for (i in 0 until an) {
            val end = skipWireName(resp, off, resp.size) ?: return 0
            if (end + 10 > resp.size) return 0
            val ttl = ((resp[end + 4].toLong() and 0xFF) shl 24) or
                ((resp[end + 5].toLong() and 0xFF) shl 16) or
                ((resp[end + 6].toLong() and 0xFF) shl 8) or
                (resp[end + 7].toLong() and 0xFF)
            if ((ttl and 0x80000000L) != 0L || ttl == 0L) return 0
            val rdLen = u16(resp, end + 8)
            off = end + 10 + rdLen
            if (off > resp.size) return 0
            if (ttl < minTtl) {
                minTtl = ttl
                found = true
            }
        }
        if (!found) return 0
        return minTtl.coerceIn(10L, 300L).toInt()
    }

    private fun skipWireName(buf: ByteArray, startOff: Int, end: Int): Int? {
        var off = startOff
        var steps = 0
        while (off < end && steps < 128) {
            val len = buf[off].toInt() and 0xFF
            if (len == 0) return off + 1
            if ((len and 0xC0) == 0xC0) return if (off + 1 < end) off + 2 else null
            if ((len and 0xC0) != 0 || off + 1 + len > end) return null
            off += 1 + len
            steps++
        }
        return null
    }

    private fun parseQNameWithEnd(buf: ByteArray, dnsStart: Int, dnsEnd: Int, startOff: Int): Pair<String, Int>? {
        val sb = StringBuilder(64)
        var off = startOff
        var endOff = -1
        var jumped = false
        var jumps = 0
        while (off < dnsEnd && jumps < 32) {
            val len = buf[off].toInt() and 0xFF
            if (len == 0) {
                if (!jumped) endOff = off + 1
                return sb.toString() to endOff
            }
            if ((len and 0xC0) == 0xC0) {
                if (off + 1 >= dnsEnd) return null
                if (!jumped) {
                    endOff = off + 2
                    jumped = true
                }
                val ptr = ((len and 0x3F) shl 8) or (buf[off + 1].toInt() and 0xFF)
                val target = dnsStart + ptr
                if (target < dnsStart + 12 || target >= dnsEnd) return null
                off = target
                jumps++
                continue
            }
            if (len > 63 || off + 1 + len > dnsEnd) return null
            if (sb.isNotEmpty()) sb.append('.')
            for (i in 0 until len) {
                sb.append((buf[off + 1 + i].toInt() and 0xFF).toChar())
            }
            off += 1 + len
        }
        return null
    }

    fun buildNxDomain(query: ByteArray, qLen: Int): ByteArray {
        val safeLen = minOf(qLen, query.size)
        if (safeLen < 12) return query.copyOf(safeLen)
        val parsed = parseQNameWithEnd(query, 0, safeLen, 12)
        val qEnd = if (parsed != null && parsed.second + 4 <= safeLen) parsed.second + 4 else safeLen
        val canAttachSoa = parsed != null && parsed.second + 4 <= safeLen
        // RFC 2308 root SOA (33B, TTL=300s) damps tight ad/tracker retry storms on Android.
        val out = ByteArray(if (canAttachSoa) qEnd + 33 else qEnd)
        System.arraycopy(query, 0, out, 0, qEnd)
        val rd = query[2].toInt() and 0x01
        out[2] = (0x80 or rd).toByte()
        out[3] = 0x83.toByte()
        // Only the first question is echoed into NXDOMAIN replies.
        out[4] = if (canAttachSoa) 0 else query[4]
        out[5] = if (canAttachSoa) 1 else query[5]
        for (i in 6..11) out[i] = 0
        if (canAttachSoa) {
            out[9] = 1 // NSCOUNT = 1
            var o = qEnd
            out[o++] = 0x00 // NAME = .
            out[o++] = 0x00; out[o++] = 0x06 // TYPE = SOA
            out[o++] = 0x00; out[o++] = 0x01 // CLASS = IN
            putU32(out, o, 300); o += 4 // TTL
            putU16(out, o, 22); o += 2 // RDLENGTH
            out[o++] = 0x00; out[o++] = 0x00 // MNAME = ., RNAME = .
            putU32(out, o, 1); o += 4 // SERIAL
            putU32(out, o, 300); o += 4 // REFRESH
            putU32(out, o, 300); o += 4 // RETRY
            putU32(out, o, 300); o += 4 // EXPIRE
            putU32(out, o, 300) // MINIMUM
        }
        return out
    }

    private fun putU32(buf: ByteArray, off: Int, value: Int) {
        buf[off] = ((value ushr 24) and 0xFF).toByte()
        buf[off + 1] = ((value ushr 16) and 0xFF).toByte()
        buf[off + 2] = ((value ushr 8) and 0xFF).toByte()
        buf[off + 3] = (value and 0xFF).toByte()
    }

    fun buildTruncatedReply(query: ByteArray, qLen: Int): ByteArray {
        val safeLen = minOf(qLen, query.size)
        if (safeLen < 12) return query.copyOf(safeLen)
        val parsed = parseQNameWithEnd(query, 0, safeLen, 12)
        val qEnd = if (parsed != null && parsed.second + 4 <= safeLen) parsed.second + 4 else 12
        val out = ByteArray(qEnd)
        System.arraycopy(query, 0, out, 0, qEnd)
        val rd = query[2].toInt() and 0x01
        // QR=1, TC=1, RD preserved, RA=1, RCODE=0 (signals caller to retry via TCP).
        out[2] = (0x82 or rd).toByte()
        out[3] = 0x80.toByte()
        out[4] = 0
        out[5] = if (qEnd > 12) 1 else 0
        for (i in 6..11) out[i] = 0
        return out
    }

    fun wrapIpv4UdpReply(reqPacket: ByteArray, info: DnsPacketInfo, dnsReply: ByteArray): ByteArray? {
        val totalLen = 20 + 8 + dnsReply.size
        if (totalLen > 65535) return null
        val out = ByteArray(totalLen)
        out[0] = 0x45.toByte()
        putU16(out, 2, totalLen)
        out[8] = 64.toByte()
        out[9] = 17.toByte()
        // Swap src and dst IPv4 addresses
        System.arraycopy(reqPacket, 16, out, 12, 4)
        System.arraycopy(reqPacket, 12, out, 16, 4)
        putU16(out, 10, ipv4Checksum(out, 20))
        // UDP header (checksum 0 is valid per RFC 768 on IPv4)
        putU16(out, 20, info.dstPort)
        putU16(out, 22, info.srcPort)
        putU16(out, 24, 8 + dnsReply.size)
        System.arraycopy(dnsReply, 0, out, 28, dnsReply.size)
        return out
    }

    private fun ipv4Checksum(hdr: ByteArray, len: Int): Int {
        var sum = 0
        var i = 0
        while (i < len) {
            sum += u16(hdr, i)
            i += 2
        }
        while ((sum ushr 16) != 0) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        return sum.inv() and 0xFFFF
    }

    private fun u16(b: ByteArray, off: Int): Int =
        ((b[off].toInt() and 0xFF) shl 8) or (b[off + 1].toInt() and 0xFF)

    private fun putU16(b: ByteArray, off: Int, v: Int) {
        b[off] = ((v ushr 8) and 0xFF).toByte()
        b[off + 1] = (v and 0xFF).toByte()
    }
}
