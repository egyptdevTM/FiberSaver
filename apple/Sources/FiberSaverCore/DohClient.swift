import Foundation

public final class DohClient: @unchecked Sendable {
    public static let defaultUpstreams: [URL] = [
        URL(string: "https://8.8.8.8/dns-query")!,
        URL(string: "https://1.1.1.1/dns-query")!,
    ]

    private let lock = NSLock()
    private var cooldownUntil: [String: Date] = [:]
    private let upstreams: [URL]
    private let session: URLSession

    public init(upstreams: [URL] = DohClient.defaultUpstreams) {
        self.upstreams = upstreams
        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = 4.5
        cfg.timeoutIntervalForResource = 5.5
        cfg.httpShouldSetCookies = false
        self.session = URLSession(configuration: cfg)
    }

    deinit {
        session.finishTasksAndInvalidate()
    }

    public func resolve(queryBytes: [UInt8]) async -> [UInt8]? {
        let now = Date()
        let deadline = now.addingTimeInterval(5.5)
        for url in upstreams {
            if Date() >= deadline { break }
            let key = url.absoluteString
            let cooling: Bool = {
                lock.lock()
                defer { lock.unlock() }
                if let until = cooldownUntil[key], until > Date() { return true }
                return false
            }()
            if cooling { continue }

            var req = URLRequest(url: url, timeoutInterval: max(1.0, deadline.timeIntervalSinceNow))
            req.httpMethod = "POST"
            req.httpBody = Data(queryBytes)
            req.setValue("application/dns-message", forHTTPHeaderField: "Content-Type")
            req.setValue("application/dns-message", forHTTPHeaderField: "Accept")
            req.setValue("FiberSaver-Apple/\(FiberSaverMeta.version)", forHTTPHeaderField: "User-Agent")

            do {
                let (data, resp) = try await session.data(for: req)
                guard let http = resp as? HTTPURLResponse, http.statusCode == 200 else {
                    markCooldown(key, seconds: 10)
                    continue
                }
                if let ct = http.value(forHTTPHeaderField: "Content-Type")?.lowercased(),
                   !ct.contains("application/dns-message")
                {
                    markCooldown(key, seconds: 10)
                    continue
                }
                guard data.count >= 12, data.count <= 4096 else {
                    markCooldown(key, seconds: 10)
                    continue
                }
                let bytes = Array(data)
                if !DnsPacket.isResponse(bytes) {
                    markCooldown(key, seconds: 10)
                    continue
                }
                if let q = DnsPacket.parseQuery(queryBytes) {
                    guard DnsPacket.responseMatchesQuestion(bytes, name: q.name, qtype: q.qtype) else {
                        markCooldown(key, seconds: 10)
                        continue
                    }
                    return DnsPacket.rewriteTransactionID(bytes, id: q.id)
                }
                return bytes
            } catch {
                markCooldown(key, seconds: 10)
            }
        }
        return nil
    }

    private func markCooldown(_ key: String, seconds: TimeInterval) {
        lock.lock()
        cooldownUntil[key] = Date().addingTimeInterval(seconds)
        lock.unlock()
    }
}
