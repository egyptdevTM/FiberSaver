import Foundation

public struct BlocklistMeta: Codable, Sendable {
    public let url: String
    public let etag: String
    public let lastModified: String

    public init(url: String, etag: String, lastModified: String) {
        self.url = url
        self.etag = etag
        self.lastModified = lastModified
    }
}

public final class DnsFilter: @unchecked Sendable {
    private struct RuleSet {
        var blocked: Set<String> = []
        var allowed: Set<String> = []
    }

    public static let allowedModifiers: Set<String> = [
        "important", "all", "third-party", "3p", "document", "doc",
    ]

    public static let firefoxCanaryDomain = "use-application-dns.net"

    private let lock = NSLock()
    private var rules = RuleSet()

    public init() {}

    public static func presetURL(for preset: String) -> URL? {
        let raw: String
        switch preset {
        case "hagezi-pro":
            raw = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/pro.txt"
        case "hagezi-pro-plus":
            raw = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/pro.plus.txt"
        case "hagezi-tif":
            raw = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/tif.txt"
        case "oisd-big":
            raw = "https://big.oisd.nl/"
        default:
            return nil
        }
        return URL(string: raw)
    }

    public static func normalizeDomain(_ raw: String) -> String {
        var d = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        while d.hasSuffix(".") { d.removeLast() }
        if d.hasPrefix(".") { d.removeFirst() }
        return d
    }

    public static func isValidDomain(_ d: String) -> Bool {
        if d.isEmpty || d.count > 253 || !d.contains(".") { return false }
        if NetGuard.isIPAddressLiteral(d) { return false }
        let labels = d.split(separator: ".", omittingEmptySubsequences: false)
        for label in labels {
            if label.isEmpty || label.count > 63 { return false }
            if label.hasPrefix("-") || label.hasSuffix("-") { return false }
            for ch in label.utf8 {
                let ok = (ch >= 0x61 && ch <= 0x7A)
                    || (ch >= 0x30 && ch <= 0x39)
                    || ch == 0x2D
                    || ch == 0x5F
                if !ok { return false }
            }
        }
        return true
    }

    /// Parses one hosts or adblock DNS rule line. Returns (isBlock, domain) or nil if ignored.
    public static func parseLine(_ rawLine: String) -> (isBlock: Bool, domain: String)? {
        var line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
        if line.isEmpty || line.hasPrefix("#") || line.hasPrefix("!") || line.hasPrefix("[") {
            return nil
        }
        // Reject adblock cosmetic/scriptlet rules before stripping inline hosts comments.
        if line.contains("##") || line.contains("#@#") || line.contains("#?#") || line.contains("#%#") || line.contains("#@$#") {
            return nil
        }
        if let hashIdx = line.firstIndex(of: "#") {
            line = String(line[..<hashIdx]).trimmingCharacters(in: .whitespacesAndNewlines)
        }
        if line.isEmpty { return nil }

        // Hosts syntax: "0.0.0.0 ads.example.com" / "127.0.0.1 ..." / ":: ..." / "::1 ..."
        let tokens = line.split(whereSeparator: { $0 == " " || $0 == "\t" })
        if tokens.count >= 2 {
            let ipTok = String(tokens[0])
            if ipTok == "0.0.0.0" || ipTok == "127.0.0.1" || ipTok == "::" || ipTok == "::1" {
                let dom = normalizeDomain(String(tokens[1]))
                if dom == "localhost" || NetGuard.isLocalOrLANHost(dom) || !isValidDomain(dom) {
                    return nil
                }
                return (true, dom)
            }
        }

        // Adblock DNS syntax: "||ads.example.com^" or "@@||good.example.com^"
        var isBlock = true
        if line.hasPrefix("@@") {
            isBlock = false
            line = String(line.dropFirst(2))
        }
        guard line.hasPrefix("||") else { return nil }
        line = String(line.dropFirst(2))

        if let dollarIdx = line.firstIndex(of: "$") {
            let modsRaw = String(line[line.index(after: dollarIdx)...])
            line = String(line[..<dollarIdx])
            let mods = modsRaw.split(separator: ",", omittingEmptySubsequences: false)
            if mods.isEmpty { return nil }
            for mod in mods {
                let m = mod.trimmingCharacters(in: .whitespaces).lowercased()
                if m.isEmpty || !allowedModifiers.contains(m) {
                    return nil
                }
            }
        }

        if let caretIdx = line.firstIndex(of: "^") {
            let after = line[line.index(after: caretIdx)...]
            if !after.isEmpty {
                return nil
            }
            line = String(line[..<caretIdx])
        }
        if line.contains("/") || line.contains("*") || line.contains("?") || line.contains(":") {
            return nil
        }

        let dom = normalizeDomain(line)
        guard isValidDomain(dom), !NetGuard.isLocalOrLANHost(dom) else { return nil }
        return (isBlock, dom)
    }

    @discardableResult
    public func load(text: String) -> Int {
        var next = RuleSet()
        text.enumerateLines { line, _ in
            guard let parsed = Self.parseLine(line) else { return }
            if parsed.isBlock {
                next.blocked.insert(parsed.domain)
            } else {
                next.allowed.insert(parsed.domain)
            }
        }
        guard !next.blocked.isEmpty else { return 0 }
        lock.lock()
        rules = next
        lock.unlock()
        return next.blocked.count
    }

    @discardableResult
    public func loadFile(at url: URL) -> Int {
        guard let attrs = try? FileManager.default.attributesOfItem(atPath: url.path),
              let size = (attrs[.size] as? NSNumber)?.intValue,
              size > 0, size <= FiberSaverMeta.maxBlocklistBytes,
              let data = try? Data(contentsOf: url),
              let text = String(data: data, encoding: .utf8)
        else {
            return 0
        }
        return load(text: text)
    }

    public func isBlocked(_ rawDomain: String) -> Bool {
        let dom = Self.normalizeDomain(rawDomain)
        if dom.isEmpty || NetGuard.isLocalOrLANHost(dom) { return false }
        if dom == Self.firefoxCanaryDomain || dom.hasSuffix("." + Self.firefoxCanaryDomain) {
            return true
        }
        lock.lock()
        let snapshot = rules
        lock.unlock()

        var candidate = dom
        while !candidate.isEmpty {
            if snapshot.allowed.contains(candidate) { return false }
            if snapshot.blocked.contains(candidate) { return true }
            guard let dot = candidate.firstIndex(of: ".") else { break }
            candidate = String(candidate[candidate.index(after: dot)...])
        }
        return false
    }

    public func stats() -> (blocked: Int, allowed: Int) {
        lock.lock()
        defer { lock.unlock() }
        return (rules.blocked.count, rules.allowed.count)
    }

    public static func fetchAndCache(
        preset: String,
        destURL: URL,
        metaURL: URL
    ) async throws -> (updated: Bool, bytes: Int) {
        guard let url = presetURL(for: preset) else {
            throw NSError(domain: "DnsFilter", code: 1, userInfo: [NSLocalizedDescriptionKey: "unknown preset \(preset)"])
        }
        var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 25)
        request.setValue("FiberSaver-Apple/\(FiberSaverMeta.version)", forHTTPHeaderField: "User-Agent")

        let prevMeta: BlocklistMeta? = (try? Data(contentsOf: metaURL)).flatMap {
            try? JSONDecoder().decode(BlocklistMeta.self, from: $0)
        }
        var sentConditional = false
        if let meta = prevMeta, meta.url == url.absoluteString, FileManager.default.fileExists(atPath: destURL.path) {
            if !meta.etag.isEmpty {
                request.setValue(meta.etag, forHTTPHeaderField: "If-None-Match")
                sentConditional = true
            }
            if !meta.lastModified.isEmpty {
                request.setValue(meta.lastModified, forHTTPHeaderField: "If-Modified-Since")
                sentConditional = true
            }
        }

        let sessionCfg = URLSessionConfiguration.ephemeral
        sessionCfg.httpShouldSetCookies = false
        sessionCfg.requestCachePolicy = .reloadIgnoringLocalCacheData
        let session = URLSession(configuration: sessionCfg)
        defer { session.finishTasksAndInvalidate() }
        let (asyncBytes, response) = try await session.bytes(for: request)
        guard let http = response as? HTTPURLResponse else {
            throw NSError(domain: "DnsFilter", code: 2, userInfo: [NSLocalizedDescriptionKey: "invalid HTTP response"])
        }
        if http.statusCode == 304 && sentConditional {
            let size = ((try? FileManager.default.attributesOfItem(atPath: destURL.path))?[.size] as? NSNumber)?.intValue ?? 0
            return (false, size)
        }
        guard http.statusCode == 200 else {
            throw NSError(domain: "DnsFilter", code: 3, userInfo: [NSLocalizedDescriptionKey: "blocklist HTTP \(http.statusCode)"])
        }
        var data = Data()
        data.reserveCapacity(min(256 * 1024, FiberSaverMeta.maxBlocklistBytes))
        for try await byte in asyncBytes {
            if data.count >= FiberSaverMeta.maxBlocklistBytes {
                throw NSError(domain: "DnsFilter", code: 4, userInfo: [NSLocalizedDescriptionKey: "blocklist exceeds 16 MB cap"])
            }
            data.append(byte)
        }
        if let ct = http.value(forHTTPHeaderField: "Content-Type")?.lowercased(),
           ct.contains("text/html") || ct.contains("application/json")
        {
            throw NSError(domain: "DnsFilter", code: 5, userInfo: [NSLocalizedDescriptionKey: "unexpected blocklist content-type"])
        }
        guard let text = String(data: data, encoding: .utf8) else {
            throw NSError(domain: "DnsFilter", code: 6, userInfo: [NSLocalizedDescriptionKey: "blocklist is not valid UTF-8"])
        }
        var hasRule = false
        text.enumerateLines { line, stop in
            if parseLine(line)?.isBlock == true {
                hasRule = true
                stop = true
            }
        }
        guard hasRule else {
            throw NSError(domain: "DnsFilter", code: 7, userInfo: [NSLocalizedDescriptionKey: "blocklist contained zero valid rules"])
        }

        let dir = destURL.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        try data.write(to: destURL, options: .atomic)

        let nextMeta = BlocklistMeta(
            url: url.absoluteString,
            etag: http.value(forHTTPHeaderField: "ETag") ?? "",
            lastModified: http.value(forHTTPHeaderField: "Last-Modified") ?? ""
        )
        if let metaData = try? JSONEncoder().encode(nextMeta) {
            try? metaData.write(to: metaURL, options: .atomic)
        }
        return (true, data.count)
    }
}
