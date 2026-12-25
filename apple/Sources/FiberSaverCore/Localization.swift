import Foundation

public struct L10n: Sendable {
    public let lang: AppLanguage

    public init(_ lang: AppLanguage) {
        self.lang = lang
    }

    private func t(_ en: String, _ ar: String) -> String {
        lang == .ar ? ar : en
    }

    public var appName: String { "FiberSaver" }
    public var statusSaving: String { t("Saving", "بيوفّر") }
    public var statusPaused: String { t("Paused for Games", "موقوف للعب") }
    public var statusOff: String { t("Off", "مقفول") }
    public var statusNeedsAttention: String { t("Needs Attention", "محتاج انتباه") }
    public var turnOn: String { t("Turn On", "شغّل") }
    public var turnOff: String { t("Turn Off", "اقفل") }
    public var pauseForGames: String { t("Pause for Games", "وقّف للعب") }
    public var resumeSaving: String { t("Resume", "كمّل التوفير") }
    public var boostSavings: String { t("Boost Savings", "زوّد التوفير") }
    public var savedVsUsed: String { t("Saved vs Used", "التوفير قدام الاستهلاك") }
    public var estimatedSaved: String { t("Saved", "متوفّر") }
    public var used: String { t("Used", "مستهلك") }
    public var quota: String { t("Quota", "الباقة") }
    public var capGB: String { t("Cap GB", "حجم الباقة") }
    public var renewDay: String { t("Renew day", "يوم التجديد") }
    public var ispUsedGB: String { t("ISP Used GB", "استهلاك الشركة") }
    public var syncISP: String { t("Sync ISP", "حدّث من الشركة") }
    public var videoQuality: String { t("Video Quality", "جودة الفيديو") }
    public var adBlocker: String { t("Ad Blocker", "مانع الإعلانات") }
    public var familyMode: String { t("Family Mode", "وضع البيت") }
    public var openRouter: String { t("Open Router", "افتح الراوتر") }
    public var details: String { t("Details", "التفاصيل") }
    public var settings: String { t("Settings", "الإعدادات") }
    public var lowDataModeTip: String {
        t(
            "Tip: Turn on Low Data Mode in iPhone Settings (Cellular / Wi-Fi) to stop hidden photo and app sync.",
            "نصيحة: شغّل Low Data Mode من إعدادات الآيفون عشان توقّف الرفع وتحديثات التطبيقات في الخلفية."
        )
    }
    public var iosCounterNote: String {
        t(
            "Apple does not allow apps to read other apps' byte counts on iOS. Enter your carrier GB above to track family usage.",
            "الآيفون مش بيسمح للبرامج تشوف استهلاك باقي التطبيقات. اكتب استهلاك الباقة من شركة النت عشان تتابع استهلاك البيت."
        )
    }
    public var rateWarming: String { t("Measuring...", "بيقيس...") }
    public var rateIdle: String { t("Idle (shielding)", "هادي (الحماية شغالة)") }
    public var rateSaving: String { t("Saving faster than using", "بتوفّر أسرع من الاستهلاك") }
    public var rateUsing: String { t("Heavy use right now", "استهلاك عالي دلوقتي") }
    public var updatesSlowed: String { t("Updates Slowed", "تحديثات اتهدّت") }
    public var adsBlocked: String { t("Ads Blocked", "إعلانات اتمنعت") }
    public var mode: String { t("Mode", "الوضع") }
}
