import Foundation

public final class DnsCache: @unchecked Sendable {
    private struct Entry {
        let packet: [UInt8]
        let expiresAt: Date
        let lastAccess: Date
    }

    private let lock = NSLock()
    private let maxEntries: Int
    private var entries: [String: Entry] = [:]

    public init(maxEntries: Int = 1024) {
        self.maxEntries = max(64, maxEntries)
    }

    private func makeKey(name: String, qtype: UInt16) -> String {
        "\(DnsFilter.normalizeDomain(name))|\(qtype)"
    }

    public func lookup(query: DnsQuery, now: Date = Date()) -> [UInt8]? {
        // Never serve cached entries to DNSSEC Checking Disabled (CD=1) queries.
        if query.checkingDisabled { return nil }
        let key = makeKey(name: query.name, qtype: query.qtype)
        lock.lock()
        defer { lock.unlock() }
        guard let entry = entries[key] else { return nil }
        if entry.expiresAt <= now {
            entries.removeValue(forKey: key)
            return nil
        }
        entries[key] = Entry(packet: entry.packet, expiresAt: entry.expiresAt, lastAccess: now)
        let rem = max(1, UInt32(entry.expiresAt.timeIntervalSince(now)))
        let withID = DnsPacket.rewriteTransactionID(entry.packet, id: query.id)
        return DnsPacket.rewriteTTLs(withID, maxTTL: rem)
    }

    public func store(query: DnsQuery, response: [UInt8], now: Date = Date()) {
        // Exclude CD=1, TC=1 (truncated), and mismatched echoed questions from the shared cache.
        if query.checkingDisabled || DnsPacket.isCheckingDisabled(response) || DnsPacket.isTruncated(response) { return }
        guard DnsPacket.responseMatchesQuestion(response, name: query.name, qtype: query.qtype) else {
            return
        }
        let rcode = response[3] & 0x0F
        if rcode != 0 && rcode != 3 { return }
        let ttl = DnsPacket.extractMinAnswerTTL(response)
        let key = makeKey(name: query.name, qtype: query.qtype)
        lock.lock()
        defer { lock.unlock() }
        if entries.count >= maxEntries && entries[key] == nil {
            if let oldest = entries.min(by: { $0.value.lastAccess < $1.value.lastAccess })?.key {
                entries.removeValue(forKey: oldest)
            }
        }
        entries[key] = Entry(
            packet: response,
            expiresAt: now.addingTimeInterval(TimeInterval(ttl)),
            lastAccess: now
        )
    }

    public func clear() {
        lock.lock()
        entries.removeAll()
        lock.unlock()
    }
}
