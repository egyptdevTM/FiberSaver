#if canImport(NetworkExtension)
import Foundation
import Darwin
@preconcurrency import NetworkExtension
import FiberSaverCore

public final class PacketTunnelProvider: NEPacketTunnelProvider {
    private let dnsFilter = DnsFilter()
    private let dnsCache = DnsCache(maxEntries: 1024)
    private let dohClient = DohClient()
    private var pacServer: PacProxyServer?
    private var store: SQLiteStore?
    private var statsTimer: DispatchSourceTimer?
    private var config = FiberSaverConfig()
    private var isStopping = false

    private let stateLock = NSLock()
    private var pendingDnsQueries: Int64 = 0
    private var pendingDnsBlocked: Int64 = 0
    private var lastVideoBytes: Int64 = 0
    private var lastBulkBytes: Int64 = 0

    private static let tunnelIP = "198.18.0.1"
    private static let dnsVirtualIP = "198.18.0.2"

    public override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        stateLock.lock()
        isStopping = false
        let cfgURL = FiberSaverConfig.defaultConfigURL()
        if let loaded = try? FiberSaverConfig.load(from: cfgURL) {
            config = loaded
        }
        stateLock.unlock()
        store = try? SQLiteStore(url: FiberSaverConfig.defaultDatabaseURL())
        if let cutoff = Calendar(identifier: .gregorian).date(byAdding: .day, value: -90, to: Date()) {
            _ = try? store?.pruneOlderThan(dayExclusive: SQLiteStore.dayKey(cutoff))
        }

        let listURL = cfgURL.deletingLastPathComponent().appendingPathComponent("blocklist.txt")
        let metaURL = cfgURL.deletingLastPathComponent().appendingPathComponent("blocklist-meta.json")
        if config.dnsEnabled {
            dnsFilter.loadFile(at: listURL)
            let preset = config.blocklistPreset
            Task { [weak self] in
                guard let self else { return }
                if let res = try? await DnsFilter.fetchAndCache(preset: preset, destURL: listURL, metaURL: metaURL),
                   res.updated
                {
                    let count = self.dnsFilter.loadFile(at: listURL)
                    if count > 0 { self.dnsCache.clear() }
                }
            }
        }

        let effectiveVideo = Budget.effectiveVideoCap(
            configuredMbps: config.videoCapMbps,
            autoQuality: config.autoQuality,
            pauseForGames: config.pauseForGames,
            isCellularOrHotspot: false,
            plan: nil,
            strictFamilyBudget: false,
            hourlyBrake: false
        )
        let effectiveBulk = config.pauseForGames ? 100.0 : config.bulkCapMbps

        if config.pacEnabled {
            let server = PacProxyServer(
                port: config.pacPort,
                videoCapMbps: effectiveVideo,
                bulkCapMbps: effectiveBulk,
                customHosts: config.customVideoDomains
            )
            do {
                try server.start()
                pacServer = server
            } catch {
                // Keep DNS shield running even if local PAC listener port is busy.
                pacServer = nil
            }
        }

        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        let ipv4 = NEIPv4Settings(addresses: [Self.tunnelIP], subnetMasks: ["255.255.255.0"])
        // Route ONLY the local virtual DNS IP into packetFlow; zero remote VPN routing of user traffic.
        ipv4.includedRoutes = [
            NEIPv4Route(destinationAddress: Self.dnsVirtualIP, subnetMask: "255.255.255.255"),
        ]
        settings.ipv4Settings = ipv4
        settings.mtu = 1492

        if config.dnsEnabled {
            let dns = NEDNSSettings(servers: [Self.dnsVirtualIP])
            dns.matchDomains = [""]
            dns.matchDomainsNoSearch = true
            settings.dnsSettings = dns
        }

        if config.pacEnabled && pacServer != nil {
            let proxy = NEProxySettings()
            proxy.autoProxyConfigurationEnabled = true
            proxy.proxyAutoConfigurationURL = URL(string: "http://127.0.0.1:\(config.pacPort)/proxy.pac")
            proxy.excludeSimpleHostnames = true
            proxy.exceptionList = ["localhost", "127.0.0.1", "*.local", "*.home.arpa", "192.168.0.0/16", "10.0.0.0/8"]
            settings.proxySettings = proxy
        }

        setTunnelNetworkSettings(settings) { [weak self] err in
            guard let self else {
                completionHandler(err)
                return
            }
            if let err {
                self.stateLock.lock()
                let p = self.pacServer
                self.pacServer = nil
                self.stateLock.unlock()
                p?.stop()
                completionHandler(err)
                return
            }
            self.startStatsTimer()
            if self.currentConfig().dnsEnabled {
                self.readPacketsLoop()
            }
            completionHandler(nil)
        }
    }

    private func currentConfig() -> FiberSaverConfig {
        stateLock.lock()
        defer { stateLock.unlock() }
        return config
    }

    private func setConfig(_ next: FiberSaverConfig) {
        stateLock.lock()
        config = next
        stateLock.unlock()
    }

    private func checkStopping() -> Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return isStopping
    }

    private func setStopping(_ value: Bool) {
        stateLock.lock()
        isStopping = value
        stateLock.unlock()
    }

    public override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        setStopping(true)
        stateLock.lock()
        let t = statsTimer
        statsTimer = nil
        stateLock.unlock()
        t?.cancel()
        flushStats()
        store?.checkpointIfLarge()
        stateLock.lock()
        let p = pacServer
        pacServer = nil
        stateLock.unlock()
        p?.stop()
        completionHandler()
    }

    public override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        guard let updated = try? JSONDecoder().decode(FiberSaverConfig.self, from: messageData) else {
            let errAck = Data("{\"ok\":false,\"error\":\"invalid config\"}".utf8)
            completionHandler?(errAck)
            return
        }
        let prev = currentConfig()
        var next = updated
        next.sanitize()
        setConfig(next)
        let effectiveVideo = Budget.effectiveVideoCap(
            configuredMbps: next.videoCapMbps,
            autoQuality: next.autoQuality,
            pauseForGames: next.pauseForGames,
            isCellularOrHotspot: false,
            plan: nil,
            strictFamilyBudget: false,
            hourlyBrake: false
        )
        let effectiveBulk = next.pauseForGames ? 100.0 : next.bulkCapMbps
        stateLock.lock()
        let p = pacServer
        stateLock.unlock()
        p?.updateCaps(videoMbps: effectiveVideo, bulkMbps: effectiveBulk, customHosts: next.customVideoDomains)
        if next.dnsEnabled && prev.blocklistPreset != next.blocklistPreset {
            let cfgURL = FiberSaverConfig.defaultConfigURL()
            let listURL = cfgURL.deletingLastPathComponent().appendingPathComponent("blocklist.txt")
            let metaURL = cfgURL.deletingLastPathComponent().appendingPathComponent("blocklist-meta.json")
            let preset = next.blocklistPreset
            Task { [weak self] in
                guard let self, !self.checkStopping() else { return }
                if let res = try? await DnsFilter.fetchAndCache(preset: preset, destURL: listURL, metaURL: metaURL),
                   res.updated, !self.checkStopping()
                {
                    let count = self.dnsFilter.loadFile(at: listURL)
                    if count > 0 { self.dnsCache.clear() }
                }
            }
        }
        let ack = Data("{\"ok\":true}".utf8)
        completionHandler?(ack)
    }

    private func startStatsTimer() {
        let timer = DispatchSource.makeTimerSource(queue: DispatchQueue.global(qos: .utility))
        timer.schedule(deadline: .now() + 15, repeating: 15)
        timer.setEventHandler { [weak self] in
            self?.flushStats()
        }
        timer.resume()
        stateLock.lock()
        statsTimer = timer
        stateLock.unlock()
    }

    private func flushStats() {
        stateLock.lock()
        let q = pendingDnsQueries
        let b = pendingDnsBlocked
        pendingDnsQueries = 0
        pendingDnsBlocked = 0
        let snap = pacServer?.snapshotCounters()
        let vCur = snap?.videoBytes ?? lastVideoBytes
        let kCur = snap?.bulkBytes ?? lastBulkBytes
        let vCap = snap?.activeVideoCap ?? config.videoCapMbps
        let vDelta = max(0, vCur - lastVideoBytes)
        let kDelta = max(0, kCur - lastBulkBytes)
        lastVideoBytes = vCur
        lastBulkBytes = kCur
        stateLock.unlock()

        guard q > 0 || b > 0 || vDelta > 0 || kDelta > 0 else { return }
        let paused = currentConfig().pauseForGames
        let saved = paused ? 0 : SavingsEstimator.estimateVideoSavedBytes(pacedBytes: vDelta, activeCapMbps: vCap)
        try? store?.addDaily(
            day: SQLiteStore.dayKey(Date()),
            dnsQueries: q,
            dnsBlocked: b,
            videoPaced: paused ? 0 : vDelta,
            videoSaved: saved,
            bulkPaced: kDelta
        )
        store?.checkpointIfLarge()
    }

    private func readPacketsLoop() {
        guard !checkStopping() else { return }
        packetFlow.readPackets { [weak self] packets, protocols in
            guard let self, !self.checkStopping() else { return }
            for (idx, packet) in packets.enumerated() {
                let proto = idx < protocols.count ? protocols[idx].int32Value : AF_INET
                guard proto == AF_INET else { continue }
                self.handleIPv4Packet(packet)
            }
            self.readPacketsLoop()
        }
    }

    private func handleIPv4Packet(_ data: Data) {
        let bytes = [UInt8](data)
        guard bytes.count >= 28 else { return }
        let version = bytes[0] >> 4
        guard version == 4 else { return }
        let ihl = Int(bytes[0] & 0x0F) * 4
        let totalLen = Int(DnsPacket.readU16(bytes, at: 2))
        guard ihl >= 20, totalLen >= ihl + 8, totalLen <= bytes.count else { return }
        // Skip non-first IPv4 fragments (MF or offset != 0)
        let fragField = DnsPacket.readU16(bytes, at: 6)
        if (fragField & 0x3FFF) != 0 { return }
        guard bytes[9] == 17 else { return } // UDP only

        let srcIP = Array(bytes[12..<16])
        let dstIP = Array(bytes[16..<20])
        let srcPort = DnsPacket.readU16(bytes, at: ihl)
        let dstPort = DnsPacket.readU16(bytes, at: ihl + 2)
        guard dstPort == 53 else { return }
        let udpLen = Int(DnsPacket.readU16(bytes, at: ihl + 4))
        guard udpLen >= 8, ihl + udpLen <= totalLen else { return }
        let dnsPayload = Array(bytes[(ihl + 8)..<(ihl + udpLen)])
        guard let query = DnsPacket.parseQuery(dnsPayload) else { return }

        stateLock.lock()
        pendingDnsQueries += 1
        stateLock.unlock()

        if NetGuard.isLocalOrLANHost(query.name) {
            // Never leak .local / .home.arpa / .lan hostnames to public DoH resolvers.
            if let nx = DnsPacket.buildNxDomain(for: dnsPayload) {
                writeIPv4UdpReply(srcIP: dstIP, dstIP: srcIP, srcPort: dstPort, dstPort: srcPort, payload: nx)
            }
            return
        }

        if dnsFilter.isBlocked(query.name) {
            stateLock.lock()
            pendingDnsBlocked += 1
            stateLock.unlock()
            if let nx = DnsPacket.buildNxDomain(for: dnsPayload) {
                writeIPv4UdpReply(srcIP: dstIP, dstIP: srcIP, srcPort: dstPort, dstPort: srcPort, payload: nx)
            }
            return
        }

        if let cached = dnsCache.lookup(query: query) {
            writeIPv4UdpReply(srcIP: dstIP, dstIP: srcIP, srcPort: dstPort, dstPort: srcPort, payload: cached)
            return
        }

        Task { [weak self] in
            guard let self else { return }
            if let reply = await self.dohClient.resolve(queryBytes: dnsPayload) {
                guard !self.checkStopping() else { return }
                self.dnsCache.store(query: query, response: reply)
                self.writeIPv4UdpReply(srcIP: dstIP, dstIP: srcIP, srcPort: dstPort, dstPort: srcPort, payload: reply)
            } else if let sf = DnsPacket.buildServFail(for: dnsPayload) {
                guard !self.checkStopping() else { return }
                self.writeIPv4UdpReply(srcIP: dstIP, dstIP: srcIP, srcPort: dstPort, dstPort: srcPort, payload: sf)
            }
        }
    }

    private func writeIPv4UdpReply(srcIP: [UInt8], dstIP: [UInt8], srcPort: UInt16, dstPort: UInt16, payload: [UInt8]) {
        let udpLen = 8 + payload.count
        let totalLen = 20 + udpLen
        guard totalLen <= 65_535 else { return }
        var pkt = [UInt8](repeating: 0, count: totalLen)
        pkt[0] = 0x45
        pkt[2] = UInt8((totalLen >> 8) & 0xFF)
        pkt[3] = UInt8(totalLen & 0xFF)
        pkt[8] = 64
        pkt[9] = 17
        pkt[12..<16] = srcIP[0..<4]
        pkt[16..<20] = dstIP[0..<4]
        let ipSum = Self.ipv4Checksum(Array(pkt[0..<20]))
        pkt[10] = UInt8((ipSum >> 8) & 0xFF)
        pkt[11] = UInt8(ipSum & 0xFF)

        pkt[20] = UInt8((srcPort >> 8) & 0xFF)
        pkt[21] = UInt8(srcPort & 0xFF)
        pkt[22] = UInt8((dstPort >> 8) & 0xFF)
        pkt[23] = UInt8(dstPort & 0xFF)
        pkt[24] = UInt8((udpLen >> 8) & 0xFF)
        pkt[25] = UInt8(udpLen & 0xFF)
        pkt[28..<totalLen] = payload[0..<payload.count]

        packetFlow.writePackets([Data(pkt)], withProtocols: [NSNumber(value: AF_INET)])
    }

    private static func ipv4Checksum(_ header: [UInt8]) -> UInt16 {
        var sum: UInt32 = 0
        var i = 0
        while i + 1 < header.count {
            sum += (UInt32(header[i]) << 8) | UInt32(header[i + 1])
            i += 2
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16)
        }
        return ~UInt16(sum & 0xFFFF)
    }
}
#endif
