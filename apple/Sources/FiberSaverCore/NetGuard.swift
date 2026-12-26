import Foundation
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

public enum NetGuard {
    public static func parseIPv4(_ raw: String) -> [UInt8]? {
        let s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        var addr = in_addr()
        guard inet_pton(AF_INET, s, &addr) == 1 else { return nil }
        return withUnsafeBytes(of: addr.s_addr) { Array($0) }
    }

    public static func parseIPv6(_ raw: String) -> [UInt8]? {
        var s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if s.hasPrefix("[") && s.hasSuffix("]") && s.count >= 2 {
            s = String(s.dropFirst().dropLast())
        }
        if let pct = s.firstIndex(of: "%") {
            s = String(s[..<pct])
        }
        var addr = in6_addr()
        guard inet_pton(AF_INET6, s, &addr) == 1 else { return nil }
        return withUnsafeBytes(of: addr) { Array($0) }
    }

    public static func isIPAddressLiteral(_ host: String) -> Bool {
        var h = host.trimmingCharacters(in: .whitespacesAndNewlines)
        if h.hasPrefix("[") && h.hasSuffix("]") && h.count >= 2 {
            h = String(h.dropFirst().dropLast())
        }
        return parseIPv4(h) != nil || parseIPv6(h) != nil
    }

    public static func isPublicIPv4(_ b: [UInt8]) -> Bool {
        guard b.count == 4 else { return false }
        let a = b[0]
        let c = b[1]
        let d = b[2]
        if a == 0 { return false }                           // 0.0.0.0/8
        if a == 10 { return false }                          // 10.0.0.0/8
        if a == 100 && (c & 0xC0) == 64 { return false }     // 100.64.0.0/10 CGNAT
        if a == 127 { return false }                         // 127.0.0.0/8 loopback
        if a == 169 && c == 254 { return false }             // 169.254.0.0/16 link-local
        if a == 172 && c >= 16 && c <= 31 { return false }   // 172.16.0.0/12
        if a == 192 && c == 0 && d == 0 { return false }     // 192.0.0.0/24 IETF protocol
        if a == 192 && c == 0 && d == 2 { return false }     // 192.0.2.0/24 TEST-NET-1
        if a == 192 && c == 88 && d == 99 { return false }   // 192.88.99.0/24 6to4 anycast
        if a == 192 && c == 168 { return false }             // 192.168.0.0/16
        if a == 198 && (c == 18 || c == 19) { return false } // 198.18.0.0/15 benchmarking
        if a == 198 && c == 51 && d == 100 { return false }  // 198.51.100.0/24 TEST-NET-2
        if a == 203 && c == 0 && d == 113 { return false }   // 203.0.113.0/24 TEST-NET-3
        if a >= 224 { return false }                         // multicast, reserved, broadcast
        return true
    }

    public static func isPublicIPv6(_ b: [UInt8]) -> Bool {
        guard b.count == 16 else { return false }
        let allZero12 = b[0..<12].allSatisfy { $0 == 0 }
        let allZero15 = b[0..<15].allSatisfy { $0 == 0 }
        if allZero15 && (b[15] == 0 || b[15] == 1) { return false } // :: and ::1
        if allZero12 { return false }                                // ::/96 deprecated IPv4-compat
        if b[0..<10].allSatisfy({ $0 == 0 }) && b[10] == 0xFF && b[11] == 0xFF {
            return isPublicIPv4(Array(b[12..<16]))                   // ::ffff:0:0/96
        }
        // 64:ff9b::/96 and 64:ff9b:1::/48 NAT64
        if b[0] == 0x00 && b[1] == 0x64 && b[2] == 0xFF && b[3] == 0x9B {
            if b[4..<12].allSatisfy({ $0 == 0 }) { return false }
            if b[4] == 0x00 && b[5] == 0x01 { return false }
        }
        // 100::/64 discard-only
        if b[0] == 0x01 && b[1] == 0x00 && b[2..<8].allSatisfy({ $0 == 0 }) { return false }
        // 2001::/32 Teredo
        if b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x00 && b[3] == 0x00 { return false }
        // 2001:db8::/32 documentation
        if b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x0D && b[3] == 0xB8 { return false }
        // 2002::/16 6to4
        if b[0] == 0x20 && b[1] == 0x02 { return false }
        // fc00::/7 ULA
        if (b[0] & 0xFE) == 0xFC { return false }
        // fe80::/10 link-local
        if b[0] == 0xFE && (b[1] & 0xC0) == 0x80 { return false }
        // fec0::/10 deprecated site-local
        if b[0] == 0xFE && (b[1] & 0xC0) == 0xC0 { return false }
        // ff00::/8 multicast
        if b[0] == 0xFF { return false }
        return true
    }

    public static func isPublicIP(_ raw: String) -> Bool {
        if let v4 = parseIPv4(raw) {
            return isPublicIPv4(v4)
        }
        if let v6 = parseIPv6(raw) {
            return isPublicIPv6(v6)
        }
        return false
    }

    public static func isPublicSSRFTarget(_ rawHost: String) -> Bool {
        var host = rawHost.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        while host.hasSuffix(".") { host.removeLast() }
        if host.hasPrefix("[") && host.hasSuffix("]") && host.count >= 2 {
            host = String(host.dropFirst().dropLast())
        }
        if host.isEmpty { return false }
        if host == "localhost"
            || host.hasSuffix(".localhost")
            || host.hasSuffix(".local")
            || host.hasSuffix(".home.arpa")
            || host.hasSuffix(".internal")
            || host.hasSuffix(".lan")
        {
            return false
        }
        if let v4 = parseIPv4(host) {
            return isPublicIPv4(v4)
        }
        if let v6 = parseIPv6(host) {
            return isPublicIPv6(v6)
        }
        if host.contains(":") { return false }
        // Reject legacy BSD numeric/octal/hex IPv4 literals (e.g. 127.1, 0177.0.0.1, 0x7f000001).
        let labels = host.split(separator: ".", omittingEmptySubsequences: false)
        if labels.contains(where: { $0.isEmpty }) { return false }
        if let last = labels.last, last.allSatisfy({ $0.isASCII && $0.isNumber }) || last.hasPrefix("0x") {
            return false
        }
        return true
    }

    public static func isLocalOrLANHost(_ rawHost: String) -> Bool {
        var host = rawHost.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        while host.hasSuffix(".") { host.removeLast() }
        return host == "localhost"
            || host.hasSuffix(".localhost")
            || host.hasSuffix(".local")
            || host.hasSuffix(".home.arpa")
            || host.hasSuffix(".lan")
    }
}
