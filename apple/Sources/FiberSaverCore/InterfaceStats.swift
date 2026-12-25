import Foundation
#if canImport(Darwin)
import Darwin
#endif

public struct InterfaceBytes: Equatable, Sendable {
    public let rxBytes: UInt64
    public let txBytes: UInt64
    public let interfaces: [String]
}

public enum InterfaceStats {
    private static let virtualPrefixes = [
        "lo", "utun", "awdl", "llw", "bridge", "gif", "stf", "anpi", "ap", "vmnet", "vmenet", "docker", "tap", "tun",
    ]

    public static func isHardwareWANInterface(_ name: String) -> Bool {
        let low = name.lowercased()
        if low.isEmpty { return false }
        for prefix in virtualPrefixes where low.hasPrefix(prefix) {
            return false
        }
        return true
    }

    public static func readHardwareTotals() -> InterfaceBytes {
        #if canImport(Darwin)
        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0, let first = head else {
            return InterfaceBytes(rxBytes: 0, txBytes: 0, interfaces: [])
        }
        defer { freeifaddrs(first) }

        var rx: UInt64 = 0
        var tx: UInt64 = 0
        var names: [String] = []
        var cursor: UnsafeMutablePointer<ifaddrs>? = first
        while let cur = cursor {
            defer { cursor = cur.pointee.ifa_next }
            guard let addr = cur.pointee.ifa_addr, addr.pointee.sa_family == UInt8(AF_LINK) else {
                continue
            }
            let name = String(cString: cur.pointee.ifa_name)
            guard isHardwareWANInterface(name) else { continue }
            guard let rawData = cur.pointee.ifa_data else { continue }
            let ifData = rawData.assumingMemoryBound(to: if_data.self).pointee
            let inBytes = UInt64(ifData.ifi_ibytes)
            let outBytes = UInt64(ifData.ifi_obytes)
            if inBytes == 0 && outBytes == 0 { continue }
            rx &+= inBytes
            tx &+= outBytes
            names.append(name)
        }
        return InterfaceBytes(rxBytes: rx, txBytes: tx, interfaces: names)
        #else
        return InterfaceBytes(rxBytes: 0, txBytes: 0, interfaces: [])
        #endif
    }
}
