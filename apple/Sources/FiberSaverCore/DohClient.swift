import Foundation

public final class DohClient: @unchecked Sendable {
    public static let maxResponseBytes = 4096
    public static let defaultUpstreams: [URL] = [
        URL(string: "https://8.8.8.8/dns-query")!,
        URL(string: "https://1.1.1.1/dns-query")!,
    ]

    private let lock = NSLock()
    private var cooldownUntil: [String: Date] = [:]
    private let upstreams: [URL]

    public init(upstreams: [URL] = DohClient.defaultUpstreams) {
        self.upstreams = upstreams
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

            let rem = max(1.0, deadline.timeIntervalSinceNow)
            var req = URLRequest(url: url, timeoutInterval: rem)
            req.httpMethod = "POST"
            req.httpBody = Data(queryBytes)
            req.setValue("application/dns-message", forHTTPHeaderField: "Content-Type")
            req.setValue("application/dns-message", forHTTPHeaderField: "Accept")
            req.setValue("FiberSaver-Apple/\(FiberSaverMeta.version)", forHTTPHeaderField: "User-Agent")

            let cfg = URLSessionConfiguration.ephemeral
            cfg.timeoutIntervalForRequest = min(4.5, rem)
            cfg.timeoutIntervalForResource = rem
            cfg.httpShouldSetCookies = false
            cfg.requestCachePolicy = .reloadIgnoringLocalCacheData
            let delegate = LimitedDohDelegate(maxBytes: DohClient.maxResponseBytes)
            let session = URLSession(configuration: cfg, delegate: delegate, delegateQueue: nil)
            defer { session.finishTasksAndInvalidate() }

            do {
                let (data, resp) = try await delegate.fetch(session: session, request: req)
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
                guard data.count >= 12, data.count <= DohClient.maxResponseBytes else {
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

private final class LimitedDohDelegate: NSObject, URLSessionDataDelegate, @unchecked Sendable {
    private let maxBytes: Int
    private let lock = NSLock()
    private var buffer = Data()
    private var response: URLResponse?
    private var overflow = false
    private var resumed = false
    private var continuation: CheckedContinuation<(Data, URLResponse), Error>?
    private var activeTask: URLSessionDataTask?

    init(maxBytes: Int) {
        self.maxBytes = maxBytes
    }

    func fetch(session: URLSession, request: URLRequest) async throws -> (Data, URLResponse) {
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { cont in
                lock.lock()
                if Task.isCancelled {
                    lock.unlock()
                    cont.resume(throwing: CancellationError())
                    return
                }
                let task = session.dataTask(with: request)
                continuation = cont
                activeTask = task
                lock.unlock()
                task.resume()
            }
        } onCancel: {
            lock.lock()
            let t = activeTask
            lock.unlock()
            t?.cancel()
        }
    }

    func urlSession(
        _ session: URLSession,
        dataTask: URLSessionDataTask,
        didReceive response: URLResponse,
        completionHandler: @escaping (URLSession.ResponseDisposition) -> Void
    ) {
        lock.lock()
        self.response = response
        let tooBig = response.expectedContentLength > Int64(maxBytes)
        if tooBig {
            overflow = true
        }
        lock.unlock()
        completionHandler(tooBig ? .cancel : .allow)
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        lock.lock()
        if buffer.count + data.count > maxBytes {
            overflow = true
            lock.unlock()
            dataTask.cancel()
            return
        }
        buffer.append(data)
        lock.unlock()
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        lock.lock()
        guard !resumed, let cont = continuation else {
            lock.unlock()
            return
        }
        resumed = true
        continuation = nil
        activeTask = nil
        let didOverflow = overflow
        let resp = response
        let data = buffer
        buffer = Data()
        lock.unlock()

        if didOverflow {
            cont.resume(throwing: NSError(domain: "DohClient", code: 1, userInfo: [NSLocalizedDescriptionKey: "DoH response exceeds \(maxBytes) bytes"]))
            return
        }
        if let error {
            cont.resume(throwing: error)
            return
        }
        guard let resp else {
            cont.resume(throwing: NSError(domain: "DohClient", code: 2, userInfo: [NSLocalizedDescriptionKey: "invalid DoH response"]))
            return
        }
        cont.resume(returning: (data, resp))
    }
}
