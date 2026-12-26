import Foundation

public struct L10n: Sendable {
    public let lang: AppLanguage

    public init(_ lang: AppLanguage) {
        self.lang = lang
    }

    private func t(_ en: String, eg: String, msa: String, gulf: String, lev: String, mag: String) -> String {
        switch lang {
        case .en: return en
        case .arEG: return eg
        case .arMSA: return msa
        case .arGulf: return gulf
        case .arLev: return lev
        case .arMag: return mag
        }
    }

    public var appName: String { "FiberSaver" }
    public var statusSaving: String {
        t("Saving", eg: "بيوفّر", msa: "يوفر الآن", gulf: "قاعد يوفّر", lev: "عم يوفّر", mag: "كيوفّر")
    }
    public var statusPaused: String {
        t("Paused for Games", eg: "موقوف للعب", msa: "متوقف للألعاب", gulf: "موقّف للألعاب", lev: "موقف للألعاب", mag: "متوقف للألعاب")
    }
    public var statusOff: String {
        t("Off", eg: "مقفول", msa: "مغلق", gulf: "مسكّر", lev: "مطفّي", mag: "مسدود")
    }
    public var statusNeedsAttention: String {
        t("Needs Attention", eg: "محتاج انتباه", msa: "يحتاج إلى مراجعة", gulf: "يحتاج مراجعة", lev: "بده مراجعة", mag: "خاصو مراجعة")
    }
    public var turnOn: String {
        t("Turn On", eg: "شغّل", msa: "تشغيل", gulf: "شغّل", lev: "شغّل", mag: "شغّل")
    }
    public var turnOff: String {
        t("Turn Off", eg: "اقفل", msa: "إيقاف", gulf: "سكّر", lev: "طفّي", mag: "وقّف")
    }
    public var pauseForGames: String {
        t("Pause for Games", eg: "وقّف للعب", msa: "إيقاف مؤقت للألعاب", gulf: "وقّف للعب", lev: "وقّف للألعاب", mag: "وقّف للعب")
    }
    public var resumeSaving: String {
        t("Resume", eg: "كمّل التوفير", msa: "استئناف التوفير", gulf: "كمّل التوفير", lev: "كمّل التوفير", mag: "كمّل التوفير")
    }
    public var boostSavings: String {
        t("Boost Savings", eg: "زوّد التوفير", msa: "زيادة التوفير", gulf: "زِد التوفير", lev: "قوّي التوفير", mag: "زيد التوفير")
    }
    public var savedVsUsed: String {
        t("Saved vs Used", eg: "التوفير قدام الاستهلاك", msa: "الموفّر مقابل المستهلك", gulf: "الموفّر مقابل المصروف", lev: "الموفّر مقابل الاستهلاك", mag: "الموفّر مقابل المستهلك")
    }
    public var estimatedSaved: String {
        t("Saved", eg: "متوفّر", msa: "موفّر", gulf: "موفّر", lev: "موفّر", mag: "موفّر")
    }
    public var used: String {
        t("Used", eg: "مستهلك", msa: "مستهلك", gulf: "مصروف", lev: "مستهلك", mag: "مستهلك")
    }
    public var quota: String {
        t("Quota", eg: "الباقة", msa: "الباقة", gulf: "الباقة", lev: "الباقة", mag: "الباقة")
    }
    public var capGB: String {
        t("Cap GB", eg: "حجم الباقة", msa: "حد الباقة (GB)", gulf: "حد الباقة (GB)", lev: "سعة الباقة (GB)", mag: "حجم الباقة (GB)")
    }
    public var renewDay: String {
        t("Renew day", eg: "يوم التجديد", msa: "يوم التجديد", gulf: "يوم التجديد", lev: "يوم التجديد", mag: "نهار التجديد")
    }
    public var ispUsedGB: String {
        t("ISP Used GB", eg: "استهلاك الشركة", msa: "استهلاك المزود (GB)", gulf: "استهلاك المزود (GB)", lev: "استهلاك الشركة (GB)", mag: "استهلاك الفورنيسور (GB)")
    }
    public var syncISP: String {
        t("Sync ISP", eg: "حدّث من الشركة", msa: "مزامنة المزود", gulf: "زامن المزود", lev: "زامن الشركة", mag: "زامن الاستهلاك")
    }
    public var videoQuality: String {
        t("Video Quality", eg: "جودة الفيديو", msa: "جودة الفيديو", gulf: "جودة الفيديو", lev: "جودة الفيديو", mag: "جودة الفيديو")
    }
    public var adBlocker: String {
        t("Ad Blocker", eg: "مانع الإعلانات", msa: "مانع الإعلانات", gulf: "مانع الإعلانات", lev: "مانع الإعلانات", mag: "مانع الإعلانات")
    }
    public var familyMode: String {
        t("Family Mode", eg: "وضع البيت", msa: "وضع العائلة", gulf: "وضع البيت", lev: "وضع البيت", mag: "وضع الدار")
    }
    public var openRouter: String {
        t("Open Router", eg: "افتح الراوتر", msa: "فتح الراوتر", gulf: "افتح الراوتر", lev: "افتح الراوتر", mag: "فتح الروتور")
    }
    public var details: String {
        t("Details", eg: "التفاصيل", msa: "التفاصيل", gulf: "التفاصيل", lev: "التفاصيل", mag: "التفاصيل")
    }
    public var settings: String {
        t("Settings", eg: "الإعدادات", msa: "الإعدادات", gulf: "الإعدادات", lev: "الإعدادات", mag: "الإعدادات")
    }
    public var language: String {
        t("Language", eg: "اللغة", msa: "اللغة", gulf: "اللغة", lev: "اللغة", mag: "اللغة")
    }
    public var save: String {
        t("Save", eg: "حفظ", msa: "حفظ", gulf: "حفظ", lev: "حفظ", mag: "تسجيل")
    }
    public var quit: String {
        t("Quit", eg: "خروج", msa: "إنهاء", gulf: "خروج", lev: "خروج", mag: "خروج")
    }
    public var lowDataModeTip: String {
        t(
            "Tip: Turn on Low Data Mode in iPhone Settings (Cellular / Wi-Fi) to stop hidden photo and app sync.",
            eg: "نصيحة: شغّل Low Data Mode من إعدادات الآيفون عشان توقّف الرفع وتحديثات التطبيقات في الخلفية.",
            msa: "نصيحة: فعّل نمط البيانات المنخفضة في إعدادات iPhone لإيقاف المزامنة والتحديثات في الخلفية.",
            gulf: "نصيحة: شغّل نمط البيانات المنخفضة في إعدادات الآيفون عشان توقّف التحديثات والرفع بالخلفية.",
            lev: "نصيحة: فعّل Low Data Mode بإعدادات الآيفون مشان توقف الرفع والتحديثات بالخلفية.",
            mag: "نصيحة: فعّل Low Data Mode فإعدادات الآيفون باش توقّف الرفع والتحديثات فالخلفية."
        )
    }
    public var iosCounterNote: String {
        t(
            "Apple does not allow apps to read other apps' byte counts on iOS. Enter your carrier GB above to track family usage.",
            eg: "الآيفون مش بيسمح للبرامج تشوف استهلاك باقي التطبيقات. اكتب استهلاك الباقة من شركة النت عشان تتابع استهلاك البيت.",
            msa: "لا يسمح نظام iOS للتطبيقات بقراءة استهلاك التطبيقات الأخرى. أدخل استهلاك مزود الخدمة أعلاه لمتابعة استهلاك المنزل.",
            gulf: "نظام iOS ما يسمح للتطبيقات تقرأ صرف باقي البرامج. اكتب صرف الباقة من شركة النت فوق عشان تتابع صرف البيت.",
            lev: "الآيفون ما بيسمح للتطبيقات تشوف صرف باقي البرامج. اكتب استهلاك الشركة فوق مشان تتابع صرف البيت.",
            mag: "نظام iOS ما كيسمحش للتطبيقات يشوفو استهلاك البرامج اللخرى. كتب استهلاك الباقة لفوق باش تتابع استهلاك الدار."
        )
    }
    public var rateWarming: String {
        t("Measuring...", eg: "بيقيس...", msa: "جارٍ القياس...", gulf: "قاعد يقيس...", lev: "عم يقيس...", mag: "كيعبر...")
    }
    public var rateIdle: String {
        t("Idle (shielding)", eg: "هادي (الحماية شغالة)", msa: "خامل (الحماية نشطة)", gulf: "هادي (الحماية شغالة)", lev: "هادي (الحماية شغالة)", mag: "هادي (الحماية خدامة)")
    }
    public var rateSaving: String {
        t("Saving faster than using", eg: "بتوفّر أسرع من الاستهلاك", msa: "التوفير أسرع من الاستهلاك", gulf: "توفّر أسرع من الصرف", lev: "عم توفّر أسرع من الصرف", mag: "كتوفّر أسرع من الاستهلاك")
    }
    public var rateUsing: String {
        t("Heavy use right now", eg: "استهلاك عالي دلوقتي", msa: "استهلاك مرتفع الآن", gulf: "صرف عالي الحين", lev: "صرف عالي هلق", mag: "استهلاك طالع دابا")
    }
    public var updatesSlowed: String {
        t("Updates Slowed", eg: "تحديثات اتهدّت", msa: "تحديثات مبطّأة", gulf: "تحديثات مهدّاة", lev: "تحديثات مهدّاة", mag: "تحديثات مبطّأة")
    }
    public var adsBlocked: String {
        t("Ads Blocked", eg: "إعلانات اتمنعت", msa: "إعلانات محجوبة", gulf: "إعلانات محجوبة", lev: "إعلانات ممنوعة", mag: "إعلانات تمنعات")
    }
    public var mode: String {
        t("Mode", eg: "الوضع", msa: "الوضع", gulf: "الوضع", lev: "الوضع", mag: "الوضع")
    }
    public var badCapMsg: String {
        t("Enter a cap from 0.1 to 100000 GB",
          eg: "اكتب باقة من 0.1 لـ 100000 جيجا",
          msa: "أدخل حد باقة بين 0.1 و 100000 GB",
          gulf: "اكتب باقة من 0.1 إلى 100000 GB",
          lev: "اكتب سعة بين 0.1 و 100000 GB",
          mag: "كتب حجم بين 0.1 و 100000 GB")
    }
    public var badDayMsg: String {
        t("Enter a renewal day from 1 to 31",
          eg: "اكتب يوم تجديد من 1 لـ 31",
          msa: "أدخل يوم تجديد بين 1 و 31",
          gulf: "اكتب يوم تجديد من 1 إلى 31",
          lev: "اكتب يوم تجديد من 1 إلى 31",
          mag: "كتب نهار التجديد من 1 حتى 31")
    }
    public var badIspMsg: String {
        t("Enter used GB from 0 to 100000",
          eg: "اكتب استهلاك من 0 لـ 100000 جيجا",
          msa: "أدخل الاستهلاك بين 0 و 100000 GB",
          gulf: "اكتب الصرف من 0 إلى 100000 GB",
          lev: "اكتب الاستهلاك من 0 إلى 100000 GB",
          mag: "كتب الاستهلاك من 0 حتى 100000 GB")
    }
}
