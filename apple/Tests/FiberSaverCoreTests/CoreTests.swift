import XCTest
@testable import FiberSaverCore

final class CoreTests: XCTestCase {
    private func makeDnsQuery(id: UInt16 = 0x1234, domain: String, qtype: UInt16 = 1, cd: Bool = false, withEdns: Bool = false) -> [UInt8] {
        var pkt: [UInt8] = [
            UInt8((id >> 8) & 0xFF), UInt8(id & 0xFF),
            0x01, cd ? 0x10 : 0x00,
            0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, withEdns ? 0x01 : 0x00,
        ]
        for label in domain.split(separator: ".") {
            let utf8 = Array(label.utf8)
            pkt.append(UInt8(utf8.count))
            pkt.append(contentsOf: utf8)
        }
        pkt.append(0x00)
        pkt.append(contentsOf: [UInt8((qtype >> 8) & 0xFF), UInt8(qtype & 0xFF)])
        pkt.append(contentsOf: [0x00, 0x01])
        if withEdns {
            pkt.append(contentsOf: [0x00, 0x00, 0x29, 0x04, 0xD0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
        }
        return pkt
    }

    private func makeDnsResponse(for query: [UInt8], ttl: UInt32, cd: Bool = false) -> [UInt8] {
        guard let q = DnsPacket.parseQuery(query) else { return [] }
        var resp = Array(query[0..<q.questionEndOffset])
        resp[2] = 0x81
        resp[3] = cd ? 0x90 : 0x80
        resp[6] = 0x00
        resp[7] = 0x01
        resp[10] = 0x00
        resp[11] = 0x00
        resp.append(contentsOf: [0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01])
        resp.append(contentsOf: [
            UInt8((ttl >> 24) & 0xFF),
            UInt8((ttl >> 16) & 0xFF),
            UInt8((ttl >> 8) & 0xFF),
            UInt8(ttl & 0xFF),
        ])
        resp.append(contentsOf: [0x00, 0x04, 142, 251, 150, 119])
        return resp
    }

    func testSSRFBlocksPrivateCgnatAndSpecialV6() {
        let blocked = [
            "0.0.0.1", "10.0.0.1", "100.64.0.1", "127.0.0.1", "169.254.1.1",
            "172.16.5.5", "192.0.2.1", "192.88.99.1", "192.168.1.1", "198.18.0.1",
            "198.51.100.2", "203.0.113.5", "224.0.0.1", "255.255.255.255",
            "::", "::1", "::ffff:127.0.0.1", "64:ff9b::1", "2001::1", "2001:db8::1",
            "2002::1", "fc00::1", "fe80::1", "fec0::1", "ff02::1",
            "localhost", "printer.local", "router.home.arpa",
        ]
        for host in blocked {
            XCTAssertFalse(NetGuard.isPublicSSRFTarget(host), "expected blocked: \(host)")
        }
        XCTAssertTrue(NetGuard.isPublicSSRFTarget("8.8.8.8"))
        XCTAssertTrue(NetGuard.isPublicSSRFTarget("1.1.1.1"))
        XCTAssertTrue(NetGuard.isPublicSSRFTarget("2606:4700:4700::1111"))
        XCTAssertTrue(NetGuard.isPublicSSRFTarget("rr1.googlevideo.com"))
    }

    func testDnsFilterAdblockHostsModifierAndCanary() {
        let sample = """
        # comment
        0.0.0.0 ads.example.com # inline comment
        :: ipv6ads.example.com
        ::1 localhost
        ||tracker.example.org^$third-party
        ||badempty.example.org^$
        ||badmod.example.org^$dnstype=AAAA
        ||192.0.2.1^
        @@||ok.ads.example.com^
        """
        let filter = DnsFilter()
        let count = filter.load(text: sample)
        XCTAssertEqual(count, 3)
        XCTAssertTrue(filter.isBlocked("sub.ads.example.com"))
        XCTAssertTrue(filter.isBlocked("ipv6ads.example.com"))
        XCTAssertTrue(filter.isBlocked("tracker.example.org"))
        XCTAssertFalse(filter.isBlocked("ok.ads.example.com"))
        XCTAssertFalse(filter.isBlocked("badempty.example.org"))
        XCTAssertFalse(filter.isBlocked("badmod.example.org"))
        XCTAssertFalse(filter.isBlocked("device.local"))
        XCTAssertTrue(filter.isBlocked("use-application-dns.net"))
    }

    func testDnsPacketSoaEdnsStripQrAndCdHandling() {
        let q = makeDnsQuery(domain: "ads.example.com", withEdns: true)
        let nx = DnsPacket.buildNxDomain(for: q)
        XCTAssertNotNil(nx)
        if let nx {
            XCTAssertEqual(DnsPacket.readU16(nx, at: 6), 0) // ANCOUNT
            XCTAssertEqual(DnsPacket.readU16(nx, at: 8), 1) // NSCOUNT (SOA)
            XCTAssertEqual(DnsPacket.readU16(nx, at: 10), 0) // ARCOUNT (EDNS stripped)
            XCTAssertEqual(nx[3] & 0x0F, 3) // NXDOMAIN
            XCTAssertNil(DnsPacket.parseQuery(nx)) // QR=1 dropped
        }

        let cdQuery = makeDnsQuery(domain: "example.com", cd: true)
        let normalQuery = makeDnsQuery(id: 0x5555, domain: "example.com", cd: false)
        let resp = makeDnsResponse(for: normalQuery, ttl: 0x8000_0064) // MSB set
        XCTAssertEqual(DnsPacket.extractMinAnswerTTL(resp), 10)

        let cache = DnsCache(maxEntries: 64)
        if let qNorm = DnsPacket.parseQuery(normalQuery), let qCd = DnsPacket.parseQuery(cdQuery) {
            cache.store(query: qNorm, response: resp)
            XCTAssertNil(cache.lookup(query: qCd)) // CD=1 never hits shared cache
            let hit = cache.lookup(query: DnsQuery(id: 0x9999, name: "example.com", qtype: 1, qclass: 1, checkingDisabled: false, questionEndOffset: qNorm.questionEndOffset))
            XCTAssertNotNil(hit)
            if let hit {
                XCTAssertEqual(DnsPacket.readU16(hit, at: 0), 0x9999)
            }
        }

        // Compression pointers targeting header (< 12) or forward (>= cur) must fail.
        var headerPtr = [UInt8](repeating: 0, count: 14)
        headerPtr[12] = 0xC0
        headerPtr[13] = 0x00
        XCTAssertNil(DnsPacket.parseName(headerPtr, start: 12))
        var fwdPtr = [UInt8](repeating: 0, count: 16)
        fwdPtr[12] = 0xC0
        fwdPtr[13] = 0x0E
        fwdPtr[14] = 0x00
        XCTAssertNil(DnsPacket.parseName(fwdPtr, start: 12))

        // TC=1 truncated responses must not be cached, and cache hits decrement TTL.
        let tcQuery = makeDnsQuery(id: 0x7777, domain: "trunc.example.com")
        var tcResp = makeDnsResponse(for: tcQuery, ttl: 120)
        tcResp[2] |= 0x02
        if let qTc = DnsPacket.parseQuery(tcQuery) {
            cache.store(query: qTc, response: tcResp)
            XCTAssertNil(cache.lookup(query: qTc))
        }
        let ttlQuery = makeDnsQuery(id: 0x8888, domain: "ttl.example.com")
        let ttlResp = makeDnsResponse(for: ttlQuery, ttl: 120)
        let t0 = Date(timeIntervalSince1970: 1_700_000_000)
        if let qTtl = DnsPacket.parseQuery(ttlQuery) {
            cache.store(query: qTtl, response: ttlResp, now: t0)
            if let hitLater = cache.lookup(query: qTtl, now: t0.addingTimeInterval(30)) {
                XCTAssertLessThanOrEqual(DnsPacket.extractMinAnswerTTL(hitLater), 90)
            } else {
                XCTFail("expected cache hit before TTL expiry")
            }
        }
    }

    func testPacScriptHasHttpsGuardAndDenyList() {
        let pac = PacScript.render(port: 18881, customHosts: ["cdn.media.example.net", "login.bank.example.com"])
        XCTAssertTrue(pac.contains("https://"))
        XCTAssertTrue(pac.contains("cdn.media.example.net"))
        XCTAssertFalse(pac.contains("login.bank.example.com"))
        XCTAssertTrue(pac.contains("; DIRECT"))
        XCTAssertFalse(PacScript.videoSuffixes.contains("ytimg.com"))
        XCTAssertFalse(PacScript.videoSuffixes.contains("twimg.com"))
        XCTAssertFalse(PacScript.videoSuffixes.contains("ibyteimg.com"))
        XCTAssertTrue(PacScript.videoSuffixes.contains("video.twimg.com"))
        XCTAssertTrue(PacScript.videoSuffixes.contains("fbcdn.net"))
        XCTAssertTrue(PacScript.videoSuffixes.contains("cdninstagram.com"))
    }

    func testMonthlyCycleClampsFeb31AndAdaptiveCap() {
        var cal = Calendar(identifier: .gregorian)
        cal.timeZone = TimeZone(secondsFromGMT: 0) ?? .current
        let date = cal.date(from: DateComponents(year: 2026, month: 2, day: 15)) ?? Date()
        let bounds = Budget.cycleBounds(now: date, renewalDay: 31, timeZone: cal.timeZone)
        let endDay = cal.component(.day, from: bounds.end)
        XCTAssertEqual(endDay, 28)

        let cap = Budget.effectiveVideoCap(
            configuredMbps: 2.0,
            autoQuality: true,
            pauseForGames: true,
            isCellularOrHotspot: true,
            plan: nil,
            strictFamilyBudget: true,
            hourlyBrake: true
        )
        XCTAssertEqual(cap, 100.0)

        let manualCap = Budget.effectiveVideoCap(
            configuredMbps: 12.0,
            autoQuality: false,
            pauseForGames: false,
            isCellularOrHotspot: true,
            plan: nil,
            strictFamilyBudget: true,
            hourlyBrake: true
        )
        XCTAssertEqual(manualCap, 12.0)
    }

    func testHourlyDropsIdleSleepBaseline() {
        let guardObj = HourlyGuard()
        let t0 = Date(timeIntervalSince1970: 1_700_000_000)
        _ = guardObj.update(now: t0, cumulativeBytes: 1_000_000, capGBPerHour: 2.0)
        let afterSleep = guardObj.update(now: t0.addingTimeInterval(900), cumulativeBytes: 5_000_000_000, capGBPerHour: 2.0)
        XCTAssertEqual(afterSleep.hourBytes, 0)
        XCTAssertFalse(afterSleep.overCap)
    }

    func testFamilyGuardStrictBudgetZeroAllowanceAndClockSkew() {
        let plan = BudgetPlan(
            effectiveUsedBytes: 150_000_000_000,
            remainingBytes: 0,
            daysLeft: 10,
            daysUntilEmpty: 0,
            runsOutEarlyDays: 10,
            dailyAllowanceBytes: 0,
            recommendedCapMbps: 0.5,
            warning: true
        )
        let snaps = [
            IspSnapshot(unixSec: 1_700_007_200, ispUsedBytes: 30_000_000_000, localUsedBytes: 2_000_000_000),
            IspSnapshot(unixSec: 1_700_000_000, ispUsedBytes: 20_000_000_000, localUsedBytes: 1_000_000_000),
        ]
        let report = FamilyGuard.evaluate(snapshots: snaps, plan: plan, ispReportedUsedGB: 30.0, localUsedBytes: 2_000_000_000)
        XCTAssertTrue(report.strictBudget)
        XCTAssertEqual(report.otherDevicesDeltaBytes, 9_000_000_000)
    }

    func testSavingsExcludesBulkPacedBytes() {
        let est = SavingsEstimator()
        let snap = est.snapshot(dnsBlockedCount: 10, videoPacedBytes: 1_000_000, videoSavedEstBytes: 3_000_000, bulkPacedBytes: 50_000_000)
        XCTAssertEqual(snap.dnsSavedEstBytes, 10 * 8_192)
        XCTAssertEqual(snap.totalSavedEstBytes, 10 * 8_192 + 3_000_000)
        XCTAssertEqual(snap.bulkPacedBytes, 50_000_000)
    }

    func testInterfaceStatsSkipsVirtualAdapters() {
        XCTAssertFalse(InterfaceStats.isHardwareWANInterface("lo0"))
        XCTAssertFalse(InterfaceStats.isHardwareWANInterface("utun3"))
        XCTAssertFalse(InterfaceStats.isHardwareWANInterface("awdl0"))
        XCTAssertFalse(InterfaceStats.isHardwareWANInterface("llw0"))
        XCTAssertFalse(InterfaceStats.isHardwareWANInterface("bridge0"))
        XCTAssertFalse(InterfaceStats.isHardwareWANInterface("vmnet1"))
        XCTAssertTrue(InterfaceStats.isHardwareWANInterface("en0"))
        XCTAssertTrue(InterfaceStats.isHardwareWANInterface("pdp_ip0"))
    }

    func testSQLiteStoreRoundtripAndPrune() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("fs-test-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: dir) }
        let store = try SQLiteStore(url: dir.appendingPathComponent("fibersaver.db"))
        try store.addDaily(day: "2026-01-01", rxBytes: 100, dnsBlocked: 2, bulkPaced: 500)
        try store.addDaily(day: "2026-12-25", rxBytes: 1000, txBytes: 200, dnsQueries: 10, dnsBlocked: 4, videoPaced: 300, videoSaved: 900, bulkPaced: 400)
        let sum = try store.sumSince(dayInclusive: "2026-12-01")
        XCTAssertEqual(sum.rxBytes, 1000)
        XCTAssertEqual(sum.dnsBlocked, 4)
        XCTAssertEqual(sum.bulkPaced, 400)
        let pruned = try store.pruneOlderThan(dayExclusive: "2026-06-01")
        XCTAssertEqual(pruned, 1)
    }

    func testAllArabicDialectsAndLegacyDecode() throws {
        XCTAssertEqual(AppLanguage.allCases.count, 6)
        let decodedLegacy = try JSONDecoder().decode(AppLanguage.self, from: Data(#""ar""#.utf8))
        XCTAssertEqual(decodedLegacy, .arEG)
        for lang in AppLanguage.allCases {
            let l = L10n(lang)
            XCTAssertFalse(l.statusSaving.isEmpty)
            XCTAssertFalse(l.statusPaused.isEmpty)
            XCTAssertFalse(l.pauseForGames.isEmpty)
            XCTAssertFalse(l.savedVsUsed.isEmpty)
            XCTAssertFalse(l.badCapMsg.isEmpty)
            XCTAssertEqual(lang.isArabic, lang != .en)
        }
    }

    func test2KAnd4KPresetsAndHonestSavings() {
        XCTAssertEqual(QualityPreset.p1440.mbps, 12.0)
        XCTAssertEqual(QualityPreset.p2160.mbps, 25.0)
        XCTAssertEqual(QualityPreset.nearest(forMbps: 12.0), .p1440)
        XCTAssertEqual(QualityPreset.nearest(forMbps: 25.0), .p2160)
        XCTAssertEqual(QualityPreset.p1440.shortLabel, "2K")
        XCTAssertEqual(QualityPreset.p2160.shortLabel, "4K")
        XCTAssertEqual(SavingsEstimator.estimateVideoSavedBytes(pacedBytes: 1_000_000_000, activeCapMbps: 12.0), 0)
        XCTAssertEqual(SavingsEstimator.estimateVideoSavedBytes(pacedBytes: 1_000_000_000, activeCapMbps: 25.0), 0)
    }
}
