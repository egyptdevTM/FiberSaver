import Foundation

public enum FiberSaverMeta {
    public static let version = "0.1.0"
    public static let appGroupID = "group.dev.egyptdev.fibersaver"
    public static let tunnelBundleID = "dev.egyptdev.fibersaver.apple.tunnel"
    public static let defaultBlocklistPreset = "hagezi-pro-plus"
    public static let defaultPacPort: UInt16 = 18881
    public static let defaultDnsPort: UInt16 = 53
    public static let maxBlocklistBytes = 16 * 1024 * 1024
    public static let maxConfigBytes = 256 * 1024
}

public enum QualityPreset: String, CaseIterable, Codable, Sendable, Identifiable {
    case p240 = "240p"
    case p360 = "360p"
    case p480 = "480p"
    case p720 = "720p"
    case p1080 = "1080p"
    case p1440 = "1440p"
    case p2160 = "2160p"

    public var id: String { rawValue }

    public var shortLabel: String {
        switch self {
        case .p1440: return "2K"
        case .p2160: return "4K"
        default: return rawValue
        }
    }

    public var mbps: Double {
        switch self {
        case .p240: return 0.5
        case .p360: return 1.0
        case .p480: return 2.0
        case .p720: return 3.5
        case .p1080: return 6.0
        case .p1440: return 12.0
        case .p2160: return 25.0
        }
    }

    public static func nearest(forMbps value: Double) -> QualityPreset {
        guard value.isFinite, value > 0 else { return .p480 }
        if value <= 0.75 { return .p240 }
        if value <= 1.5 { return .p360 }
        if value <= 2.75 { return .p480 }
        if value <= 4.75 { return .p720 }
        if value <= 9.0 { return .p1080 }
        if value <= 18.0 { return .p1440 }
        return .p2160
    }
}

public enum SaverProfile: String, CaseIterable, Codable, Sendable, Identifiable {
    case maxSaver = "max-saver"
    case weHome = "we-home"
    case vodafoneHotspot = "vodafone-hotspot"
    case study = "study"
    case balanced = "balanced"

    public var id: String { rawValue }

    public var defaultCapMbps: Double {
        switch self {
        case .maxSaver: return 2.0
        case .weHome: return 2.0
        case .vodafoneHotspot: return 1.0
        case .study: return 2.0
        case .balanced: return 3.5
        }
    }

    public var defaultBulkMbps: Double {
        switch self {
        case .vodafoneHotspot: return 3.0
        case .balanced: return 12.0
        default: return 8.0
        }
    }

    public var defaultPreset: String {
        switch self {
        case .balanced: return "hagezi-pro"
        default: return "hagezi-pro-plus"
        }
    }
}

public enum AppLanguage: String, CaseIterable, Codable, Sendable, Identifiable {
    case en = "en"
    case arEG = "ar-eg"
    case arMSA = "ar-msa"
    case arGulf = "ar-gulf"
    case arLev = "ar-lev"
    case arMag = "ar-mag"

    public var id: String { rawValue }

    public var isArabic: Bool { self != .en }

    public var displayName: String {
        switch self {
        case .en: return "English"
        case .arEG: return "العربية · مصر"
        case .arMSA: return "العربية · فصحى"
        case .arGulf: return "العربية · خليجي"
        case .arLev: return "العربية · شامي"
        case .arMag: return "العربية · مغاربي"
        }
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        let raw = try container.decode(String.self).lowercased().replacingOccurrences(of: "_", with: "-")
        switch raw {
        case "ar", "ar-eg": self = .arEG
        case "ar-msa", "ar-001": self = .arMSA
        case "ar-gulf", "ar-sa", "ar-ae", "ar-kw", "ar-qa", "ar-bh", "ar-om": self = .arGulf
        case "ar-lev", "ar-jo", "ar-lb", "ar-ps", "ar-sy": self = .arLev
        case "ar-mag", "ar-ma", "ar-dz", "ar-tn": self = .arMag
        default:
            self = raw.hasPrefix("ar-") ? .arMSA : .en
        }
    }
}

public struct FiberSaverConfig: Codable, Equatable, Sendable {
    public var profile: SaverProfile
    public var monthlyCapGB: Double
    public var renewalDay: Int
    public var ispReportedUsedGB: Double
    public var hourlyCapGB: Double
    public var dnsEnabled: Bool
    public var blocklistPreset: String
    public var pacEnabled: Bool
    public var pacPort: UInt16
    public var videoCapMbps: Double
    public var bulkCapMbps: Double
    public var autoQuality: Bool
    public var pauseForGames: Bool
    public var language: AppLanguage
    public var customVideoDomains: [String]
    public var familySnapshots: [IspSnapshot]

    public init(
        profile: SaverProfile = .maxSaver,
        monthlyCapGB: Double = 150.0,
        renewalDay: Int = 1,
        ispReportedUsedGB: Double = 0.0,
        hourlyCapGB: Double = 2.0,
        dnsEnabled: Bool = true,
        blocklistPreset: String = FiberSaverMeta.defaultBlocklistPreset,
        pacEnabled: Bool = true,
        pacPort: UInt16 = FiberSaverMeta.defaultPacPort,
        videoCapMbps: Double = QualityPreset.p480.mbps,
        bulkCapMbps: Double = 8.0,
        autoQuality: Bool = true,
        pauseForGames: Bool = false,
        language: AppLanguage = .en,
        customVideoDomains: [String] = [],
        familySnapshots: [IspSnapshot] = []
    ) {
        self.profile = profile
        self.monthlyCapGB = monthlyCapGB
        self.renewalDay = renewalDay
        self.ispReportedUsedGB = ispReportedUsedGB
        self.hourlyCapGB = hourlyCapGB
        self.dnsEnabled = dnsEnabled
        self.blocklistPreset = blocklistPreset
        self.pacEnabled = pacEnabled
        self.pacPort = pacPort
        self.videoCapMbps = videoCapMbps
        self.bulkCapMbps = bulkCapMbps
        self.autoQuality = autoQuality
        self.pauseForGames = pauseForGames
        self.language = language
        self.customVideoDomains = customVideoDomains
        self.familySnapshots = familySnapshots
    }

    public mutating func sanitize() {
        if !monthlyCapGB.isFinite || monthlyCapGB < 0 {
            monthlyCapGB = 150.0
        }
        if renewalDay < 1 || renewalDay > 31 {
            renewalDay = 1
        }
        if !ispReportedUsedGB.isFinite || ispReportedUsedGB < 0 {
            ispReportedUsedGB = 0.0
        }
        if !hourlyCapGB.isFinite || hourlyCapGB < 0 {
            hourlyCapGB = 2.0
        }
        if pacPort == 0 {
            pacPort = FiberSaverMeta.defaultPacPort
        }
        if !videoCapMbps.isFinite || videoCapMbps < 0.25 {
            videoCapMbps = QualityPreset.p480.mbps
        } else if videoCapMbps > 100.0 {
            videoCapMbps = 100.0
        }
        if !bulkCapMbps.isFinite || bulkCapMbps < 0.5 {
            bulkCapMbps = 8.0
        } else if bulkCapMbps > 100.0 {
            bulkCapMbps = 100.0
        }
        if DnsFilter.presetURL(for: blocklistPreset) == nil {
            blocklistPreset = FiberSaverMeta.defaultBlocklistPreset
        }
        var seen = Set<String>()
        var cleaned: [String] = []
        for raw in customVideoDomains {
            guard let host = PacScript.normalizeSafeVideoHost(raw), !seen.contains(host) else {
                continue
            }
            seen.insert(host)
            cleaned.append(host)
            if cleaned.count >= PacScript.maxCustomHosts { break }
        }
        customVideoDomains = cleaned
        familySnapshots = FamilyGuard.normalizeSnapshots(familySnapshots)
    }

    public static func defaultConfigURL() -> URL {
        #if canImport(Darwin)
        if let container = FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier: FiberSaverMeta.appGroupID
        ) {
            return container.appendingPathComponent("config.json")
        }
        #endif
        let support = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)
        return support.appendingPathComponent("FiberSaver", isDirectory: true).appendingPathComponent("config.json")
    }

    public static func defaultDatabaseURL() -> URL {
        return defaultConfigURL().deletingLastPathComponent().appendingPathComponent("fibersaver.db")
    }

    public static func load(from url: URL) throws -> FiberSaverConfig {
        let fm = FileManager.default
        guard fm.fileExists(atPath: url.path) else {
            return FiberSaverConfig()
        }
        let attrs = try fm.attributesOfItem(atPath: url.path)
        if let fileType = attrs[.type] as? FileAttributeType, fileType != .typeRegular {
            throw NSError(domain: "FiberSaverConfig", code: 1, userInfo: [NSLocalizedDescriptionKey: "config must be a regular file"])
        }
        let size = (attrs[.size] as? NSNumber)?.intValue ?? 0
        guard size <= FiberSaverMeta.maxConfigBytes else {
            throw NSError(domain: "FiberSaverConfig", code: 2, userInfo: [NSLocalizedDescriptionKey: "config exceeds 256 KiB limit"])
        }
        var data = try Data(contentsOf: url)
        if data.starts(with: [0xEF, 0xBB, 0xBF]) {
            data = Data(data.dropFirst(3))
        }
        var cfg = try JSONDecoder().decode(FiberSaverConfig.self, from: data)
        cfg.sanitize()
        return cfg
    }

    public func save(to url: URL) throws {
        var copy = self
        copy.sanitize()
        let dir = url.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        let data = try encoder.encode(copy)
        try data.write(to: url, options: .atomic)
    }
}
