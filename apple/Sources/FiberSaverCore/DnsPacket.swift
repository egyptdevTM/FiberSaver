import Foundation

public struct DnsQuery: Equatable, Sendable {
    public let id: UInt16
    public let name: String
    public let qtype: UInt16
    public let qclass: UInt16
    public let checkingDisabled: Bool
    public let questionEndOffset: Int
}

public enum DnsPacket {
    public static func readU16(_ bytes: [UInt8], at offset: Int) -> UInt16 {
        (UInt16(bytes[offset]) << 8) | UInt16(bytes[offset + 1])
    }

    public static func readU32(_ bytes: [UInt8], at offset: Int) -> UInt32 {
        (UInt32(bytes[offset]) << 24)
            | (UInt32(bytes[offset + 1]) << 16)
            | (UInt32(bytes[offset + 2]) << 8)
            | UInt32(bytes[offset + 3])
    }

    public static func isResponse(_ bytes: [UInt8]) -> Bool {
        guard bytes.count >= 12 else { return false }
        return (bytes[2] & 0x80) != 0
    }

    public static func isCheckingDisabled(_ bytes: [UInt8]) -> Bool {
        guard bytes.count >= 12 else { return false }
        return (bytes[3] & 0x10) != 0
    }

    public static func isTruncated(_ bytes: [UInt8]) -> Bool {
        guard bytes.count >= 12 else { return false }
        return (bytes[2] & 0x02) != 0
    }

    public static func parseName(_ bytes: [UInt8], start: Int) -> (name: String, nextOffset: Int)? {
        var idx = start
        var labels: [String] = []
        var jumps = 0
        var endOffset = 0
        var jumped = false

        while idx < bytes.count {
            let len = Int(bytes[idx])
            if len == 0 {
                if !jumped { endOffset = idx + 1 }
                let joined = labels.joined(separator: ".").lowercased()
                return (joined, endOffset)
            }
            if (len & 0xC0) == 0xC0 {
                guard idx + 1 < bytes.count else { return nil }
                jumps += 1
                if jumps > 10 { return nil }
                let ptr = ((len & 0x3F) << 8) | Int(bytes[idx + 1])
                // RFC 1035: compression pointers must target prior names past the 12-byte header.
                guard ptr >= 12 && ptr < idx else { return nil }
                if !jumped {
                    endOffset = idx + 2
                    jumped = true
                }
                idx = ptr
                continue
            }
            if (len & 0xC0) != 0 { return nil }
            guard idx + 1 + len <= bytes.count else { return nil }
            let slice = bytes[(idx + 1)..<(idx + 1 + len)]
            guard let label = String(bytes: slice, encoding: .utf8) else { return nil }
            labels.append(label)
            idx += 1 + len
            if !jumped { endOffset = idx }
        }
        return nil
    }

    public static func parseQuery(_ bytes: [UInt8]) -> DnsQuery? {
        guard bytes.count >= 17 else { return nil }
        if isResponse(bytes) { return nil } // Drop QR=1 responses
        let qdCount = readU16(bytes, at: 4)
        guard qdCount >= 1 else { return nil }
        guard let parsed = parseName(bytes, start: 12) else { return nil }
        guard parsed.nextOffset + 4 <= bytes.count else { return nil }
        let qtype = readU16(bytes, at: parsed.nextOffset)
        let qclass = readU16(bytes, at: parsed.nextOffset + 2)
        return DnsQuery(
            id: readU16(bytes, at: 0),
            name: DnsFilter.normalizeDomain(parsed.name),
            qtype: qtype,
            qclass: qclass,
            checkingDisabled: isCheckingDisabled(bytes),
            questionEndOffset: parsed.nextOffset + 4
        )
    }

    public static func responseMatchesQuestion(_ response: [UInt8], name: String, qtype: UInt16) -> Bool {
        guard response.count >= 17, isResponse(response) else { return false }
        guard readU16(response, at: 4) >= 1 else { return false }
        guard let parsed = parseName(response, start: 12),
              parsed.nextOffset + 4 <= response.count
        else {
            return false
        }
        let respName = DnsFilter.normalizeDomain(parsed.name)
        let respType = readU16(response, at: parsed.nextOffset)
        return respName == DnsFilter.normalizeDomain(name) && respType == qtype
    }

    /// Extracts the minimum answer TTL clamped to 10..300s (MSB-set RFC 2181 TTL treated as 0).
    public static func extractMinAnswerTTL(_ response: [UInt8]) -> Int {
        guard response.count >= 12 else { return 60 }
        let qd = Int(readU16(response, at: 4))
        let an = Int(readU16(response, at: 6))
        if an == 0 { return 60 }
        var offset = 12
        for _ in 0..<qd {
            guard let parsed = parseName(response, start: offset) else { return 60 }
            offset = parsed.nextOffset + 4
            if offset > response.count { return 60 }
        }
        var minTTL = 300
        var found = false
        for _ in 0..<an {
            guard let parsed = parseName(response, start: offset) else { break }
            offset = parsed.nextOffset
            guard offset + 10 <= response.count else { break }
            let rawTTL = readU32(response, at: offset + 4)
            let rdLen = Int(readU16(response, at: offset + 8))
            offset += 10
            guard offset + rdLen <= response.count else { break }
            let ttl = (rawTTL & 0x8000_0000) != 0 ? 0 : Int(min(rawTTL, 300))
            if !found || ttl < minTTL {
                minTTL = ttl
                found = true
            }
            offset += rdLen
        }
        if !found { return 60 }
        return max(10, min(300, minTTL))
    }

    /// Builds an NXDOMAIN reply stripping trailing EDNS0 OPT records and attaching a 33-byte RFC 2308 SOA.
    public static func buildNxDomain(for queryBytes: [UInt8], soaTTL: UInt32 = 300) -> [UInt8]? {
        guard let query = parseQuery(queryBytes) else { return nil }
        var out: [UInt8] = []
        out.reserveCapacity(query.questionEndOffset + 33)
        out.append(queryBytes[0])
        out.append(queryBytes[1])
        let rd = queryBytes[2] & 0x01
        out.append(0x80 | 0x04 | rd) // QR=1, AA=1, copy RD
        out.append(0x80 | 0x03)      // RA=1, RCODE=3 (NXDOMAIN)
        out.append(contentsOf: [0x00, 0x01]) // QDCOUNT=1
        out.append(contentsOf: [0x00, 0x00]) // ANCOUNT=0
        out.append(contentsOf: [0x00, 0x01]) // NSCOUNT=1 (RFC 2308 negative-cache SOA)
        out.append(contentsOf: [0x00, 0x00]) // ARCOUNT=0 (EDNS0 stripped)
        out.append(contentsOf: queryBytes[12..<query.questionEndOffset])

        // Minimal root SOA authority record (33 bytes total)
        out.append(0x00) // NAME: root "."
        out.append(contentsOf: [0x00, 0x06]) // TYPE: SOA
        out.append(contentsOf: [0x00, 0x01]) // CLASS: IN
        out.append(contentsOf: [
            UInt8((soaTTL >> 24) & 0xFF),
            UInt8((soaTTL >> 16) & 0xFF),
            UInt8((soaTTL >> 8) & 0xFF),
            UInt8(soaTTL & 0xFF),
        ])
        out.append(contentsOf: [0x00, 0x16]) // RDLENGTH = 22
        out.append(0x00) // MNAME = "."
        out.append(0x00) // RNAME = "."
        out.append(contentsOf: [0x00, 0x00, 0x00, 0x01]) // SERIAL = 1
        out.append(contentsOf: [0x00, 0x00, 0x0E, 0x10]) // REFRESH = 3600
        out.append(contentsOf: [0x00, 0x00, 0x02, 0x58]) // RETRY = 600
        out.append(contentsOf: [0x00, 0x01, 0x51, 0x80]) // EXPIRE = 86400
        out.append(contentsOf: [
            UInt8((soaTTL >> 24) & 0xFF),
            UInt8((soaTTL >> 16) & 0xFF),
            UInt8((soaTTL >> 8) & 0xFF),
            UInt8(soaTTL & 0xFF),
        ])
        return out
    }

    public static func rewriteTransactionID(_ packet: [UInt8], id: UInt16) -> [UInt8] {
        guard packet.count >= 2 else { return packet }
        var copy = packet
        copy[0] = UInt8((id >> 8) & 0xFF)
        copy[1] = UInt8(id & 0xFF)
        return copy
    }

    /// Rewrites TTLs across answer and authority records (skipping OPT type 41 pseudo-RRs).
    public static func rewriteTTLs(_ packet: [UInt8], maxTTL: UInt32) -> [UInt8] {
        guard packet.count >= 12 else { return packet }
        var copy = packet
        let qd = Int(readU16(copy, at: 4))
        let an = Int(readU16(copy, at: 6))
        let ns = Int(readU16(copy, at: 8))
        var offset = 12
        for _ in 0..<qd {
            guard let parsed = parseName(copy, start: offset) else { return copy }
            offset = parsed.nextOffset + 4
            if offset > copy.count { return copy }
        }
        let rrCount = an + ns
        for _ in 0..<rrCount {
            guard let parsed = parseName(copy, start: offset) else { return copy }
            offset = parsed.nextOffset
            guard offset + 10 <= copy.count else { return copy }
            let rrType = readU16(copy, at: offset)
            let rawTTL = readU32(copy, at: offset + 4)
            let rdLen = Int(readU16(copy, at: offset + 8))
            if rrType != 41 {
                let effective = (rawTTL & 0x8000_0000) != 0 ? 0 : min(rawTTL, maxTTL)
                copy[offset + 4] = UInt8((effective >> 24) & 0xFF)
                copy[offset + 5] = UInt8((effective >> 16) & 0xFF)
                copy[offset + 6] = UInt8((effective >> 8) & 0xFF)
                copy[offset + 7] = UInt8(effective & 0xFF)
            }
            offset += 10
            guard offset + rdLen <= copy.count else { return copy }
            offset += rdLen
        }
        return copy
    }

    public static func buildServFail(for queryBytes: [UInt8]) -> [UInt8]? {
        guard let query = parseQuery(queryBytes) else { return nil }
        var out: [UInt8] = [
            queryBytes[0], queryBytes[1],
            0x80 | (queryBytes[2] & 0x01),
            0x82, // RA=1, RCODE=2 (SERVFAIL)
            0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ]
        out.append(contentsOf: queryBytes[12..<query.questionEndOffset])
        return out
    }
}
