import Foundation

public enum PacScript {
    public static let maxCustomHosts = 64

    public static let videoSuffixes: [String] = [
        "googlevideo.com",
        "ytimg.com",
        "video.twimg.com",
        "twimg.com",
        "cdninstagram.com",
        "fbcdn.net",
        "tiktokcdn.com",
        "tiktokv.com",
        "byteoversea.com",
        "ibyteimg.com",
        "nflxvideo.net",
        "jtvnw.net",
        "ttvnw.net",
        "vimeocdn.com",
        "dmcdn.net",
    ]

    public static let bulkSuffixes: [String] = [
        "updates.cdn-apple.com",
        "swcdn.apple.com",
        "osxapps.itunes.apple.com",
        "iosapps.itunes.apple.com",
        "appldnld.apple.com",
        "dl.delivery.mp.microsoft.com",
        "tlu.dl.delivery.mp.microsoft.com",
        "download.windowsupdate.com",
        "au.download.windowsupdate.com",
        "assets1.xboxlive.com",
        "assets2.xboxlive.com",
        "xvcf1.xboxlive.com",
        "dl.playstation.net",
        "gst.prod.dl.playstation.net",
        "gs2.ww.prod.dl.playstation.net",
        "steamcontent.com",
        "cdn.cloudflare.steamstatic.com",
        "cdn.akamai.steamstatic.com",
        "download.epicgames.com",
        "epicgames-download1.akamaized.net",
        "blzddist1-a.akamaihd.net",
        "gvt1.com",
        "dl.google.com",
    ]

    private static let denyTokens: [String] = [
        "bank", "pay", "auth", "login", "sso", "oauth", "account", "gov",
        "mail", "gmail", "outlook", "icloud", "appleid", "stripe", "paypal",
        "fawry", "instapay", "vodafonecash", "game", "riot", "roblox", "steam",
    ]

    public static func hostMatchesSuffix(_ rawHost: String, suffixes: [String]) -> Bool {
        let host = DnsFilter.normalizeDomain(rawHost)
        guard !host.isEmpty else { return false }
        for suf in suffixes {
            if host == suf || host.hasSuffix("." + suf) {
                return true
            }
        }
        return false
    }

    public static func isBulkHost(_ rawHost: String) -> Bool {
        hostMatchesSuffix(rawHost, suffixes: bulkSuffixes)
    }

    public static func isVideoHost(_ rawHost: String, customHosts: [String]) -> Bool {
        var all = videoSuffixes
        for h in customHosts {
            if let safe = normalizeSafeVideoHost(h), !all.contains(safe) {
                all.append(safe)
            }
        }
        return hostMatchesSuffix(rawHost, suffixes: all)
    }

    public static func isVideoHost(_ rawHost: String, customHosts: [String]) -> Bool {
        if hostMatchesSuffix(rawHost, suffixes: videoSuffixes) { return true }
        return hostMatchesSuffix(rawHost, suffixes: customHosts)
    }

    public static func normalizeSafeVideoHost(_ raw: String) -> String? {
        let host = DnsFilter.normalizeDomain(raw)
        guard DnsFilter.isValidDomain(host), !NetGuard.isLocalOrLANHost(host) else { return nil }
        for token in denyTokens {
            if host.contains(token) { return nil }
        }
        return host
    }

    public static func render(port: UInt16, customHosts: [String] = []) -> String {
        var allVideo = videoSuffixes
        for h in customHosts {
            if let safe = normalizeSafeVideoHost(h), !allVideo.contains(safe) {
                allVideo.append(safe)
            }
        }
        let allDomains = (allVideo + bulkSuffixes).map { "\"\($0)\"" }.joined(separator: ",")
        return """
        function FindProxyForURL(url, host) {
          host = (host || "").toLowerCase().replace(/\\.+$/, "");
          if (!url || url.toLowerCase().indexOf("https://") !== 0) {
            return "DIRECT";
          }
          if (!host || isPlainHostName(host) || shExpMatch(host, "*.local") || shExpMatch(host, "*.home.arpa") || shExpMatch(host, "*.lan") || shExpMatch(host, "*.localhost")) {
            return "DIRECT";
          }
          var targets = [\(allDomains)];
          for (var i = 0; i < targets.length; i++) {
            var s = targets[i];
            if (host === s || host.slice(-(s.length + 1)) === "." + s) {
              return "PROXY 127.0.0.1:\(port); DIRECT";
            }
          }
          return "DIRECT";
        }
        """
    }
}
