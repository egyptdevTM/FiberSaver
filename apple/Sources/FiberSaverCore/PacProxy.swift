import Foundation
#if canImport(Darwin)
import Darwin
#endif
#if canImport(Network)
import Network

public final class PacProxyServer: @unchecked Sendable {
    private let queue = DispatchQueue(label: "dev.egyptdev.fibersaver.pac", qos: .utility, attributes: .concurrent)
    private let stateLock = NSLock()
    private var activeTunnels: Int = 0
    private static let maxTunnels: Int = 48
    private let port: UInt16
    private var listener: NWListener?

    private func tryAcquireTunnelSlot() -> Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        if activeTunnels >= Self.maxTunnels { return false }
        activeTunnels += 1
        return true
    }

    private func releaseTunnelSlot() {
        stateLock.lock()
        if activeTunnels > 0 { activeTunnels -= 1 }
        stateLock.unlock()
    }

    private var videoCapMbps: Double
    private var bulkCapMbps: Double
    private var customHosts: [String]
    private var videoPacedBytes: Int64 = 0
    private var bulkPacedBytes: Int64 = 0
    private var videoNextAvail: TimeInterval = 0
    private var bulkNextAvail: TimeInterval = 0

    private static let maxHeaderBytes = 16 * 1024
    private static let maxHeaderLines = 64
    private static let idleTimeoutSeconds: TimeInterval = 180

    public init(port: UInt16 = FiberSaverMeta.defaultPacPort, videoCapMbps: Double = 2.0, bulkCapMbps: Double = 8.0, customHosts: [String] = []) {
        self.port = port
        self.videoCapMbps = videoCapMbps
        self.bulkCapMbps = bulkCapMbps
        self.customHosts = customHosts
    }

    public func updateCaps(videoMbps: Double, bulkMbps: Double, customHosts: [String]) {
        stateLock.lock()
        self.videoCapMbps = max(0.25, min(100.0, videoMbps))
        self.bulkCapMbps = max(0.5, min(100.0, bulkMbps))
        self.customHosts = customHosts
        stateLock.unlock()
    }

    public func snapshotCounters() -> (videoBytes: Int64, bulkBytes: Int64, activeVideoCap: Double) {
        stateLock.lock()
        defer { stateLock.unlock() }
        return (videoPacedBytes, bulkPacedBytes, videoCapMbps)
    }

    public func start() throws {
        let params = NWParameters.tcp
        params.allowLocalEndpointReuse = true
        guard let nwPort = NWEndpoint.Port(rawValue: port) else {
            throw NSError(domain: "PacProxy", code: 1, userInfo: [NSLocalizedDescriptionKey: "invalid port"])
        }
        params.requiredLocalEndpoint = .hostPort(host: .ipv4(.loopback), port: nwPort)
        let listener = try NWListener(using: params)
        listener.stateUpdateHandler = { [weak self] state in
            if case .failed = state {
                self?.stop()
            }
        }
        listener.newConnectionHandler = { [weak self] conn in
            self?.handleIncoming(conn)
        }
        listener.start(queue: queue)
        stateLock.lock()
        self.listener = listener
        stateLock.unlock()
    }

    public func stop() {
        stateLock.lock()
        let current = listener
        listener = nil
        stateLock.unlock()
        current?.cancel()
    }

    private func handleIncoming(_ client: NWConnection) {
        client.start(queue: queue)
        let headDone = LockedBool()
        let headTimer = DispatchSource.makeTimerSource(queue: queue)
        headTimer.schedule(deadline: .now() + 10)
        headTimer.setEventHandler {
            if headDone.flipIfFalse() {
                client.cancel()
            }
        }
        headTimer.resume()
        readRequestHead(from: client, buffer: Data(), headDone: headDone, headTimer: headTimer)
    }

    private func readRequestHead(from client: NWConnection, buffer: Data, headDone: LockedBool, headTimer: DispatchSourceTimer) {
        client.receive(minimumIncompleteLength: 1, maximumLength: 4096) { [weak self] data, _, isComplete, error in
            guard let self else {
                headTimer.cancel()
                client.cancel()
                return
            }
            if error != nil || (isComplete && (data == nil || data?.isEmpty == true)) {
                headTimer.cancel()
                _ = headDone.flipIfFalse()
                client.cancel()
                return
            }
            var acc = buffer
            if let data { acc.append(data) }
            if acc.count > Self.maxHeaderBytes {
                headTimer.cancel()
                guard headDone.flipIfFalse() else { return }
                self.sendSimple(client, status: "431 Request Header Fields Too Large", body: "")
                return
            }
            if let range = acc.range(of: Data("\r\n\r\n".utf8)) {
                headTimer.cancel()
                guard headDone.flipIfFalse() else { return }
                let headerData = acc[..<range.lowerBound]
                guard let headerStr = String(data: headerData, encoding: .utf8) else {
                    self.sendSimple(client, status: "400 Bad Request", body: "")
                    return
                }
                let lines = headerStr.components(separatedBy: "\r\n")
                guard !lines.isEmpty, lines.count <= Self.maxHeaderLines else {
                    self.sendSimple(client, status: "400 Bad Request", body: "")
                    return
                }
                self.routeRequest(client, requestLine: lines[0])
                return
            }
            if isComplete {
                headTimer.cancel()
                _ = headDone.flipIfFalse()
                client.cancel()
                return
            }
            self.readRequestHead(from: client, buffer: acc, headDone: headDone, headTimer: headTimer)
        }
    }

    private func routeRequest(_ client: NWConnection, requestLine: String) {
        let parts = requestLine.split(separator: " ")
        guard parts.count >= 2 else {
            sendSimple(client, status: "400 Bad Request", body: "")
            return
        }
        let method = parts[0].uppercased()
        let target = String(parts[1])

        if method == "GET" && (target == "/proxy.pac" || target.hasPrefix("/proxy.pac?")) {
            stateLock.lock()
            let hosts = customHosts
            stateLock.unlock()
            let script = PacScript.render(port: port, customHosts: hosts)
            let body = Data(script.utf8)
            let head = "HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig\r\nCache-Control: no-store\r\nContent-Length: \(body.count)\r\nConnection: close\r\n\r\n"
            var resp = Data(head.utf8)
            resp.append(body)
            client.send(content: resp, completion: .contentProcessed { _ in client.cancel() })
            return
        }

        guard method == "CONNECT" else {
            sendSimple(client, status: "405 Method Not Allowed", body: "HTTPS CONNECT only\n")
            return
        }
        guard let (host, targetPort) = Self.parseAuthority(target),
              targetPort == 443,
              NetGuard.isPublicSSRFTarget(host)
        else {
            sendSimple(client, status: "403 Forbidden", body: "Blocked target\n")
            return
        }
        stateLock.lock()
        let currentCustom = customHosts
        stateLock.unlock()
        let isBulk = PacScript.isBulkHost(host)
        let isVideo = !isBulk && PacScript.isVideoHost(host, customHosts: currentCustom)
        guard isBulk || isVideo else {
            sendSimple(client, status: "403 Forbidden", body: "Host not in pacing allowlist\n")
            return
        }
        guard tryAcquireTunnelSlot() else {
            sendSimple(client, status: "503 Service Unavailable", body: "Busy\n")
            return
        }
        guard let verifiedIP = Self.resolvePublicIP(host: host) else {
            releaseTunnelSlot()
            sendSimple(client, status: "403 Forbidden", body: "Blocked non-public address\n")
            return
        }

        guard let endpointPort = NWEndpoint.Port(rawValue: targetPort) else {
            releaseTunnelSlot()
            sendSimple(client, status: "400 Bad Request", body: "")
            return
        }

        let upstream = NWConnection(host: NWEndpoint.Host(verifiedIP), port: endpointPort, using: .tcp)
        let started = LockedBool()
        let connectTimeout = DispatchSource.makeTimerSource(queue: queue)
        connectTimeout.schedule(deadline: .now() + 10)
        connectTimeout.setEventHandler { [weak self] in
            guard started.flipIfFalse() else { return }
            upstream.cancel()
            guard let self else {
                client.cancel()
                return
            }
            self.releaseTunnelSlot()
            self.sendSimple(client, status: "504 Gateway Timeout", body: "")
        }
        connectTimeout.resume()

        client.stateUpdateHandler = { state in
            if case .failed = state {
                connectTimeout.cancel()
                upstream.cancel()
            } else if case .cancelled = state {
                connectTimeout.cancel()
                upstream.cancel()
            }
        }

        upstream.stateUpdateHandler = { [weak self] state in
            guard let self else {
                connectTimeout.cancel()
                upstream.cancel()
                client.cancel()
                return
            }
            switch state {
            case .ready:
                connectTimeout.cancel()
                guard started.flipIfFalse() else { return }
                let ok = Data("HTTP/1.1 200 Connection Established\r\n\r\n".utf8)
                client.send(content: ok, completion: .contentProcessed { err in
                    if err != nil {
                        self.releaseTunnelSlot()
                        upstream.cancel()
                        client.cancel()
                        return
                    }
                    self.bridge(client: client, upstream: upstream, isBulk: isBulk)
                })
            case .failed, .cancelled:
                connectTimeout.cancel()
                guard started.flipIfFalse() else { return }
                self.releaseTunnelSlot()
                self.sendSimple(client, status: "502 Bad Gateway", body: "")
            default:
                break
            }
        }
        upstream.start(queue: queue)
    }

    private func bridge(client: NWConnection, upstream: NWConnection, isBulk: Bool) {
        let group = DispatchGroup()
        let lastActivity = LockedDate()

        let watchdog = DispatchSource.makeTimerSource(queue: queue)
        watchdog.schedule(deadline: .now() + 30, repeating: 30)
        watchdog.setEventHandler {
            if Date().timeIntervalSince(lastActivity.get()) > Self.idleTimeoutSeconds {
                client.cancel()
                upstream.cancel()
            }
        }
        watchdog.resume()

        group.enter()
        pump(from: client, to: upstream, pace: false, isBulk: false, activity: lastActivity) {
            upstream.send(content: nil, contentContext: .finalMessage, isComplete: true, completion: .contentProcessed { _ in })
            group.leave()
        }

        group.enter()
        pump(from: upstream, to: client, pace: true, isBulk: isBulk, activity: lastActivity) {
            client.send(content: nil, contentContext: .finalMessage, isComplete: true, completion: .contentProcessed { _ in })
            group.leave()
        }

        group.notify(queue: queue) { [weak self] in
            watchdog.cancel()
            client.cancel()
            upstream.cancel()
            self?.releaseTunnelSlot()
        }
    }

    private func pump(
        from src: NWConnection,
        to dst: NWConnection,
        pace: Bool,
        isBulk: Bool,
        activity: LockedDate,
        done: @escaping () -> Void
    ) {
        src.receive(minimumIncompleteLength: 1, maximumLength: 8192) { [weak self] data, _, isComplete, error in
            guard let self else { done(); return }
            if let data, !data.isEmpty {
                activity.touch()
                var delayMs = 0.0
                if pace {
                    self.stateLock.lock()
                    let capMbps = isBulk ? self.bulkCapMbps : self.videoCapMbps
                    if capMbps < 99.0 {
                        if isBulk {
                            self.bulkPacedBytes += Int64(data.count)
                        } else {
                            self.videoPacedBytes += Int64(data.count)
                        }
                        let bytesPerSec = (capMbps * 1_000_000.0) / 8.0
                        if bytesPerSec > 0 {
                            let now = ProcessInfo.processInfo.systemUptime
                            let maxDebt: TimeInterval = 2.0
                            var next = isBulk ? self.bulkNextAvail : self.videoNextAvail
                            if next < now { next = now }
                            var wait = next - now
                            if wait > maxDebt {
                                wait = maxDebt
                                next = now + maxDebt
                            }
                            let dur = min(maxDebt, Double(data.count) / bytesPerSec)
                            next += dur
                            if isBulk {
                                self.bulkNextAvail = next
                            } else {
                                self.videoNextAvail = next
                            }
                            delayMs = wait * 1000.0
                        }
                    }
                    self.stateLock.unlock()
                }
                let proceed = {
                    dst.send(content: data, completion: .contentProcessed { sendErr in
                        if sendErr != nil || isComplete {
                            done()
                        } else {
                            self.pump(from: src, to: dst, pace: pace, isBulk: isBulk, activity: activity, done: done)
                        }
                    })
                }
                if delayMs >= 1.0 {
                    self.queue.asyncAfter(deadline: .now() + .milliseconds(Int(delayMs)), execute: proceed)
                } else {
                    proceed()
                }
                return
            }
            if error != nil || isComplete {
                done()
            } else {
                self.pump(from: src, to: dst, pace: pace, isBulk: isBulk, activity: activity, done: done)
            }
        }
    }

    private static func resolvePublicIP(host: String) -> String? {
        if NetGuard.isPublicIP(host) {
            return host
        }
        #if canImport(Darwin)
        var hints = addrinfo()
        hints.ai_socktype = SOCK_STREAM
        hints.ai_family = AF_UNSPEC
        var res: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, nil, &hints, &res) == 0, let first = res else {
            return nil
        }
        defer { freeaddrinfo(res) }
        var preferredV4: String?
        var fallbackV6: String?
        var cur: UnsafeMutablePointer<addrinfo>? = first
        while let info = cur {
            var buf = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            if getnameinfo(info.pointee.ai_addr, info.pointee.ai_addrlen, &buf, socklen_t(buf.count), nil, 0, NI_NUMERICHOST) == 0 {
                let ip = String(cString: buf).split(separator: "%", maxSplits: 1).first.map(String.init) ?? ""
                guard NetGuard.isPublicIP(ip) else { return nil }
                if info.pointee.ai_family == AF_INET && preferredV4 == nil {
                    preferredV4 = ip
                } else if info.pointee.ai_family == AF_INET6 && fallbackV6 == nil {
                    fallbackV6 = ip
                }
            }
            cur = info.pointee.ai_next
        }
        return preferredV4 ?? fallbackV6
        #else
        return nil
        #endif
    }

    private func sendSimple(_ client: NWConnection, status: String, body: String) {
        let data = Data(body.utf8)
        let msg = "HTTP/1.1 \(status)\r\nContent-Type: text/plain\r\nContent-Length: \(data.count)\r\nConnection: close\r\n\r\n\(body)"
        client.send(content: Data(msg.utf8), completion: .contentProcessed { _ in client.cancel() })
    }

    public static func parseAuthority(_ authority: String) -> (host: String, port: UInt16)? {
        if authority.hasPrefix("[") {
            guard let close = authority.firstIndex(of: "]") else { return nil }
            let host = String(authority[authority.index(after: authority.startIndex)..<close])
            let rest = authority[authority.index(after: close)...]
            guard rest.hasPrefix(":"), let port = UInt16(rest.dropFirst()), port > 0 else { return nil }
            return (host, port)
        }
        guard let colon = authority.lastIndex(of: ":") else { return nil }
        let host = String(authority[..<colon])
        guard !host.isEmpty, let port = UInt16(authority[authority.index(after: colon)...]), port > 0 else { return nil }
        return (host, port)
    }
}

private final class LockedBool: @unchecked Sendable {
    private let lock = NSLock()
    private var flag = false

    func flipIfFalse() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        if flag { return false }
        flag = true
        return true
    }
}

private final class LockedDate: @unchecked Sendable {
    private let lock = NSLock()
    private var value = Date()

    func touch() {
        lock.lock()
        value = Date()
        lock.unlock()
    }

    func get() -> Date {
        lock.lock()
        defer { lock.unlock() }
        return value
    }
}
#endif
