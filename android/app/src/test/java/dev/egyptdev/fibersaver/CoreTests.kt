package dev.egyptdev.fibersaver

import dev.egyptdev.fibersaver.core.CycleMath
import dev.egyptdev.fibersaver.core.DnsFilter
import dev.egyptdev.fibersaver.core.DohClient
import dev.egyptdev.fibersaver.core.PacketCodec
import dev.egyptdev.fibersaver.net.UsageReader
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class CoreTests {
    @Test
    fun monthlyCycleClampsFeb() {
        // 2026-02-20 UTC with renewal day 31 -> starts 2026-01-31, ends 2026-02-28
        val win = CycleMath.monthlyCycle(1771545600_000L, 31)
        assertEquals("2026-01-31", win.key)
        assertTrue(win.endMs > win.startMs)
    }

    @Test
    fun dnsFilterBlocksFirefoxCanary() {
        val f = DnsFilter()
        assertTrue(f.isBlocked(DnsFilter.FIREFOX_CANARY))
    }

    @Test
    fun dnsFilterParsesTabSeparatedHosts() {
        val f = DnsFilter()
        val parsed = f.parseLine("0.0.0.0\tads.example.com")
        assertEquals(true to "ads.example.com", parsed)
        val parsedLocal = f.parseLine("127.0.0.1\ttracker.test")
        assertEquals(true to "tracker.test", parsedLocal)
    }

    @Test
    fun nxDomainSetsRcode3() {
        val query = ByteArray(20)
        query[0] = 0x12; query[1] = 0x34; query[2] = 0x01; query[5] = 0x01
        val resp = PacketCodec.buildNxDomain(query, query.size)
        assertEquals(0x12.toByte(), resp[0])
        assertEquals(0x34.toByte(), resp[1])
        assertEquals(0x83.toByte(), resp[3])
    }

    @Test
    fun nxDomainAttachesNegativeCacheSoaAndStripsEdns() {
        // 12B header + "ad.test" (9B) + QTYPE/QCLASS (4B) + fake 11B EDNS OPT tail
        val q = ByteArray(12 + 9 + 4 + 11)
        q[0] = 0x11; q[1] = 0x22; q[2] = 0x01; q[5] = 0x01; q[11] = 0x01
        val qname = byteArrayOf(2, 'a'.code.toByte(), 'd'.code.toByte(), 4, 't'.code.toByte(), 'e'.code.toByte(), 's'.code.toByte(), 't'.code.toByte(), 0)
        System.arraycopy(qname, 0, q, 12, qname.size)
        q[22] = 1; q[24] = 1 // QTYPE=A, QCLASS=IN
        val resp = PacketCodec.buildNxDomain(q, q.size)
        assertEquals(25 + 33, resp.size)
        assertEquals(0x83.toByte(), resp[3])
        assertEquals(1.toByte(), resp[9])  // NSCOUNT = 1 (SOA)
        assertEquals(0.toByte(), resp[11]) // ARCOUNT = 0 (EDNS stripped)
    }

    @Test
    fun parseIpv4UdpDnsExtractsQtype() {
        // 20B IPv4 + 8B UDP + 12B DNS header + "example.com" (13B) + QTYPE=28 (AAAA) + QCLASS=1
        val dnsLen = 12 + 13 + 4
        val pkt = ByteArray(20 + 8 + dnsLen)
        pkt[0] = 0x45.toByte()
        pkt[2] = (pkt.size ushr 8).toByte()
        pkt[3] = (pkt.size and 0xFF).toByte()
        pkt[9] = 17.toByte()
        val udpLen = 8 + dnsLen
        pkt[22] = 0; pkt[23] = 53 // dst port 53
        pkt[24] = (udpLen ushr 8).toByte(); pkt[25] = (udpLen and 0xFF).toByte()
        val d = 28
        pkt[d] = 0xAB.toByte(); pkt[d + 1] = 0xCD.toByte()
        pkt[d + 5] = 1 // QDCOUNT = 1
        val qname = byteArrayOf(
            7, 'e'.code.toByte(), 'x'.code.toByte(), 'a'.code.toByte(), 'm'.code.toByte(),
            'p'.code.toByte(), 'l'.code.toByte(), 'e'.code.toByte(),
            3, 'c'.code.toByte(), 'o'.code.toByte(), 'm'.code.toByte(), 0
        )
        System.arraycopy(qname, 0, pkt, d + 12, qname.size)
        pkt[d + 12 + qname.size] = 0
        pkt[d + 12 + qname.size + 1] = 28 // AAAA
        pkt[d + 12 + qname.size + 3] = 1  // IN
        val info = PacketCodec.parseIpv4UdpDns(pkt, pkt.size)!!
        assertEquals("example.com", info.qname)
        assertEquals(28, info.qtype)
    }

    @Test
    fun dohClientCooldownOrdersHealthyFirst() {
        val c = DohClient(listOf("https://8.8.8.8/dns-query", "https://1.1.1.1/dns-query"))
        val t0 = 1_000_000L
        c.markFailed("https://8.8.8.8/dns-query", t0)
        assertEquals("https://1.1.1.1/dns-query", c.orderUpstreams(t0 + 1000L).first())
        c.resetCooldowns()
        assertEquals("https://8.8.8.8/dns-query", c.orderUpstreams(t0 + 1000L).first())
    }

    @Test
    fun truncatedReplySetsTcBitAndPreservesId() {
        val q = ByteArray(12 + 9 + 4)
        q[0] = 0x42; q[1] = 0x43; q[2] = 0x01; q[5] = 0x01
        val qname = byteArrayOf(2, 'a'.code.toByte(), 'd'.code.toByte(), 4, 't'.code.toByte(), 'e'.code.toByte(), 's'.code.toByte(), 't'.code.toByte(), 0)
        System.arraycopy(qname, 0, q, 12, qname.size)
        q[22] = 1; q[24] = 1
        val resp = PacketCodec.buildTruncatedReply(q, q.size)
        assertEquals(0x42.toByte(), resp[0])
        assertEquals(0x43.toByte(), resp[1])
        assertTrue((resp[2].toInt() and 0x82) == 0x82) // QR=1, TC=1
        assertEquals(0x80.toByte(), resp[3]) // RA=1, RCODE=0
    }

    @Test
    fun dnsFilterStripsInlineCommentAndRejectsIpLiterals() {
        val f = DnsFilter()
        assertEquals(true to "ads.example.com", f.parseLine("0.0.0.0 ads.example.com # tracker"))
        assertEquals(null, f.parseLine("0.0.0.0 192.168.1.1"))
    }

    @Test
    fun familyGuardDeltaAlertAndStrictBudget() {
        val snaps = listOf(
            dev.egyptdev.fibersaver.core.FamilySnapshot(1_000_000L, "2026-12-01", 29_000_000_000L, 3_000_000_000L),
            dev.egyptdev.fibersaver.core.FamilySnapshot(1_086_400L, "2026-12-01", 50_000_000_000L, 5_550_000_000L)
        )
        val rep = dev.egyptdev.fibersaver.core.FamilyGuard.evaluate(
            snaps = snaps,
            cycleKey = "2026-12-01",
            deviceBytes = 5_550_000_000L,
            offsetBytes = 44_450_000_000L,
            dailyAllowanceBytes = 3_330_000_000L
        )
        assertEquals("critical", rep.alertLevel)
        assertTrue(rep.strictBudget)
        assertEquals(18_450_000_000L, rep.otherDevicesDeltaBytes)
    }

    @Test
    fun familyGuardRoundTripAndCycleIsolation() {
        var snaps = emptyList<dev.egyptdev.fibersaver.core.FamilySnapshot>()
        snaps = dev.egyptdev.fibersaver.core.FamilyGuard.appendSnapshot(
            snaps, dev.egyptdev.fibersaver.core.FamilySnapshot(100L, "2026-11-01", 50_000_000_000L, 1_000_000_000L)
        )
        snaps = dev.egyptdev.fibersaver.core.FamilyGuard.appendSnapshot(
            snaps, dev.egyptdev.fibersaver.core.FamilySnapshot(200L, "2026-12-01", 12_000_000_000L, 2_000_000_000L)
        )
        val decoded = dev.egyptdev.fibersaver.core.FamilyGuard.parseSnapshots(
            dev.egyptdev.fibersaver.core.FamilyGuard.encodeSnapshots(snaps)
        )
        assertEquals(1, decoded.size)
        assertEquals("2026-12-01", decoded.first().cycleKey)
    }

    @Test
    fun usageRowFormatShows24hAndWifiMobileSplit() {
        val allTxt = UsageReader.formatRowText(
            label = "Hotspot / Tethering",
            totalBytes = 70_000_000_000L,
            todayBytes = 730_000_000L,
            wifiBytes = 45_000_000_000L,
            mobileBytes = 25_000_000_000L,
            scope = "all"
        )
        assertTrue(allTxt.contains("70.00 GB"))
        assertTrue(allTxt.contains("24h: 730.0 MB"))
        assertTrue(allTxt.contains("W 45.00 GB / M 25.00 GB"))

        val wifiTxt = UsageReader.formatRowText(
            label = "Hotspot / Tethering",
            totalBytes = 45_000_000_000L,
            todayBytes = 340_000_000L,
            wifiBytes = 45_000_000_000L,
            mobileBytes = 0L,
            scope = "wifi"
        )
        assertTrue(wifiTxt.contains("45.00 GB"))
        assertTrue(wifiTxt.contains("24h: 340.0 MB"))
        assertTrue(!wifiTxt.contains("/ M "))
    }

    @Test
    fun familyGuardStrictBudgetOnZeroAllowanceAndClockSkew() {
        val repZero = dev.egyptdev.fibersaver.core.FamilyGuard.evaluate(
            snaps = emptyList(),
            cycleKey = "2026-12-01",
            deviceBytes = 150_000_000_000L,
            offsetBytes = 0L,
            dailyAllowanceBytes = 0L
        )
        assertTrue(repZero.strictBudget)

        val repNegOff = dev.egyptdev.fibersaver.core.FamilyGuard.evaluate(
            snaps = emptyList(),
            cycleKey = "2026-12-01",
            deviceBytes = 10_000_000_000L,
            offsetBytes = -5_000_000_000L,
            dailyAllowanceBytes = 6_000_000_000L
        )
        assertEquals(0L, repNegOff.otherDevicesBytes)
        assertTrue(!repNegOff.strictBudget)

        val unsorted = listOf(
            dev.egyptdev.fibersaver.core.FamilySnapshot(2000L, "2026-12-01", 20_000_000_000L, 2_000_000_000L),
            dev.egyptdev.fibersaver.core.FamilySnapshot(1000L, "2026-12-01", 10_000_000_000L, 1_000_000_000L)
        )
        val repSorted = dev.egyptdev.fibersaver.core.FamilyGuard.evaluate(
            snaps = unsorted,
            cycleKey = "2026-12-01",
            deviceBytes = 2_000_000_000L,
            offsetBytes = 18_000_000_000L,
            dailyAllowanceBytes = 6_000_000_000L
        )
        assertEquals(9_000_000_000L, repSorted.otherDevicesDeltaBytes)
    }

    @Test
    fun specialAndroidUidsResolveReadableNames() {
        assertEquals("Android OS", UsageReader.specialUidName(0))
        assertEquals("Android System", UsageReader.specialUidName(1000))
        assertEquals("Hotspot / Tethering", UsageReader.specialUidName(-5))
        assertEquals("Uninstalled Apps", UsageReader.specialUidName(-4))
        assertEquals("Network Stack", UsageReader.specialUidName(1073))
        assertEquals("Mobile 464XLAT", UsageReader.specialUidName(1029))
        assertEquals("Android System", UsageReader.cleanUidLabel("android.uid.system:1000", 1000))
        assertEquals("Google Services", UsageReader.cleanUidLabel("com.google.uid.shared:10123", 10123))
        assertEquals("Other / Closed App", UsageReader.cleanUidLabel(null, 10247))
    }
}
