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
        #if os(macOS)
        return readHardwareTotals64BitSysctl()
        #elseif canImport(Darwin)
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

    #if os(macOS)
    private static func readHardwareTotals64BitSysctl() -> InterfaceBytes {
        var mib: [Int32] = [CTL_NET, PF_ROUTE, 0, 0, NET_RT_IFLIST2, 0]
        var len = 0
        guard sysctl(&mib, UInt32(mib.count), nil, &len, nil, 0) == 0, len > 0 else {
            return InterfaceBytes(rxBytes: 0, txBytes: 0, interfaces: [])
        }
        var buf = [UInt8](repeating: 0, count: len)
        guard sysctl(&mib, UInt32(mib.count), &buf, &len, nil, 0) == 0, len > 0 else {
            return InterfaceBytes(rxBytes: 0, txBytes: 0, interfaces: [])
        }

        var rx: UInt64 = 0
        var tx: UInt64 = 0
        var names: [String] = []
        let hdrSize = MemoryLayout<if_msghdr2>.size
        let sdlDataOff = MemoryLayout<sockaddr_dl>.offset(of: \sockaddr_dl.sdl_data) ?? 8
        buf.withUnsafeBytes { raw in
            var offset = 0
            while offset + MemoryLayout<if_msghdr>.size <= len {
                let msg = raw.loadUnaligned(fromByteOffset: offset, as: if_msghdr.self)
                let msgLen = Int(msg.ifm_msglen)
                if msgLen <= 0 || offset + msgLen > len { break }
                if Int32(msg.ifm_type) == RTM_IFINFO2 && offset + hdrSize <= len {
                    let msg2 = raw.loadUnaligned(fromByteOffset: offset, as: if_msghdr2.self)
                    let sdlOff = offset + hdrSize
                    if (msg2.ifm_addrs & RTA_IFP) != 0 && sdlOff + MemoryLayout<sockaddr_dl>.size <= offset + msgLen {
                        let sdl = raw.loadUnaligned(fromByteOffset: sdlOff, as: sockaddr_dl.self)
                        let nlen = Int(sdl.sdl_nlen)
                        let nameStart = sdlOff + sdlDataOff
                        if sdl.sdl_family == UInt8(AF_LINK) && nlen > 0 && nameStart + nlen <= offset + msgLen {
                            let nameBytes = raw[nameStart..<(nameStart + nlen)]
                            if let name = String(bytes: nameBytes, encoding: .utf8), isHardwareWANInterface(name) {
                                let inBytes = msg2.ifm_data.ifi_ibytes
                                let outBytes = msg2.ifm_data.ifi_obytes
                                if inBytes > 0 || outBytes > 0 {
                                    rx &+= inBytes
                                    tx &+= outBytes
                                    names.append(name)
                                }
                            }
                        }
                    }
                }
                offset += msgLen
            }
        }
        return InterfaceBytes(rxBytes: rx, txBytes: tx, interfaces: names)
    }
    #endif
}
