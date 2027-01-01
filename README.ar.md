<div dir="rtl">

# <img src="assets/fibersaver.svg" width="32" height="32" align="absmiddle" alt="FiberSaver"> FiberSaver

> **العربية (مصر)** | [English README](README.md) | [فهرس التوثيق العربي](docs/ar/README.md) | [إزاي البرنامج بيوفّر ويحسب الباقة](docs/ar/how_savings_work.md)

> **Buildable Beta (نسخة تجريبية قابلة للبناء على `main`):** الإصدار غير المنشور `v0.16.0` والنسخ التجريبية `v0.1.3` على فرع `main` هما **Buildable Betas** مخصّصان للمطوّرين اللي عايزين يبنوا من الكود، ويُقدَّمان **كما هما (AS IS)** بدون أي ضمان أو مسؤولية حسب رخصة [Apache-2.0](LICENSE) (القسمين 7 و 8). للاستخدام اليومي، حمّل آخر إصدار رسمي منشور (`v0.15.9` / `v0.1.2`) من [إصدارات GitHub](https://github.com/egyptdevTM/FiberSaver/releases).

حافظ على باقة النت في البيت أو الموبايل على ويندوز وأندرويد (`v0.16.0`، Buildable Beta)، مع **نسخة لينكس التجريبية** (`v0.1.3`، Rust، Buildable Beta) و**نسخة آبل التجريبية** (`v0.1.3`، Swift، iOS/iPadOS/macOS، Buildable Beta). بدون تعريفات إضافية في الوضع الافتراضي، بدون تجسس، بدون إعلانات، وبضغطة واحدة توقّف للعب أو ترجّع كل حاجة زي ما كانت.

## بداية سريعة (ويندوز)
1. حمّل `FiberSaver-0.15.9-win-x64-installer.exe` (أو النسخة المحمولة `win-x64` / `win-arm64`) من [إصدارات GitHub](https://github.com/egyptdevTM/FiberSaver/releases) (آخر إصدار منشور؛ `v0.16.0` ما زال Buildable Beta على `main`).
2. شغّل `FiberSaver.exe` (بيطلب صلاحية المسؤول مرة واحدة لحماية الاتصال).
3. اختار حجم باقتك الشهرية (**حجم الباقة**) و**يوم التجديد**. الوضع الافتراضي **Max Saver** بيظبط الفيديو على `480p` في البيت و `360p` على الهوت سبوت وبيمنع الإعلانات والتتبع (`hagezi-pro-plus`) وبيهدّي التحديثات في مسار منفصل.
4. بتلعب لعبة؟ اضغط **وقّف للعب**. عايز تفاصيل تقنية؟ افتح **تفاصيل فنية**.
5. عايز تحمي التلفزيون الذكي والبلايستيشن والآيفون؟ شوف [دليل إعداد الراوتر (WE وفودافون)](docs/ar/router_setup_egypt.md).
6. عايز تلغي كل التغييرات في أي وقت؟ كليك يمين على الأيقونة جنب الساعة واختار **Revert Policies** أو **Uninstall Service**.

## تطبيق أندرويد (`0.16.0`، بدون روت)
حمّل `FiberSaver-Android-0.16.0.apk` من [إصدارات GitHub](https://github.com/egyptdevTM/FiberSaver/releases) بعد النشر، أو ابنيه من [android/](android/) عبر [`.github/workflows/android.yml`](.github/workflows/android.yml) (أو الغلاف الخفيف لـ Colab [FiberSaver_Android_Build.ipynb](FiberSaver_Android_Build.ipynb)).
- تصميم **Fiber Prism** الجديد بأرقام ثابتة ونقطة حالة حية وتوافق كامل مع الوضع الفاتح والداكن و RTL المصري.
- **وضع البيت (`FamilyGuard`):** زامن رقم My WE أو Ana Vodafone عشان تعرف باقي أجهزة البيت سحبت كام، وتخفيض تلقائي لـ `360p` لو الباقي أقل من `5 GB/day`.
- منع إعلانات محلي (`hagezi-pro-plus`) + DoH مشفّر (`https://8.8.8.8/dns-query`) + تنظيم فيديو محلي لأندرويد 10+ وزر Quick Settings.

## نسخة لينكس التجريبية (`v0.1.3`، Rust)
حمّل `FiberSaver-Linux-Preview-0.1.3-x64.deb` و `FiberSaver-Linux-Preview-0.1.3-x64.tar.gz` و `SHA256SUMS-linux.txt` من [إصدارات GitHub](https://github.com/egyptdevTM/FiberSaver/releases)، أو ابنيها من [linux/](linux/) عبر [`.github/workflows/linux.yml`](.github/workflows/linux.yml) (أو الغلاف الخفيف لـ Colab [FiberSaver_Linux_Rust_Build.ipynb](FiberSaver_Linux_Rust_Build.ipynb)).
- التثبيت على Debian/Ubuntu: <bdi dir="ltr">`sudo dpkg -i FiberSaver-Linux-Preview-0.1.3-x64.deb && sudo systemctl enable --now fibersaver`</bdi>
- التراجع الكامل في أي وقت: <bdi dir="ltr">`sudo fibersaver recover`</bdi>

## نسخة آبل التجريبية (`v0.1.3`، Swift، iOS 16+ / macOS 13+)
حمّل `FiberSaver-iOS-Preview-0.1.3-unsigned.ipa` و `FiberSaver-macOS-Preview-0.1.3-unsigned.app.zip` و `FiberSaver-macOS-CLI-Preview-0.1.3-arm64.tar.gz` و `SHA256SUMS-apple.txt` من [إصدارات GitHub](https://github.com/egyptdevTM/FiberSaver/releases). الملفات **غير موقّعة** وتحتاج اختبار عملي على الأجهزة قبل الاعتماد اليومي.

## إزاي البرنامج بيوفّر ويحسب الباقة؟
اقرأ الدليل الكامل (مبسّط + المعادلات الحقيقية + مثال بالأرقام): [docs/ar/how_savings_work.md](docs/ar/how_savings_work.md) (والإنجليزي: [docs/how_savings_work.md](docs/how_savings_work.md)).

## التوثيق الكامل بالعربي
- [فهرس التوثيق العربي](docs/ar/README.md)
- [دليل اللهجات العربية (مصري، فصحى، خليجي، شامي، مغاربي)](docs/ar/dialects.md)
- [إزاي FiberSaver بيوفّر ويحسب التوفير قصاد الاستهلاك](docs/ar/how_savings_work.md)
- [إعداد راوتر البيت (WE وفودافون)](docs/ar/router_setup_egypt.md)
- [نظام التصميم Fiber Prism](docs/ar/DESIGN_SYSTEM.md)
- [مواصفات تنظيم الفيديو Tier 1.5](docs/ar/tier15_pac_spec.md)
- [التوقيع الرقمي والتوزيع و Tier 2](docs/ar/release_signing.md)
- [عقود Win32 و C-ABI](docs/ar/win32_contracts.md)
- [إشعارات الطرف الثالث والتراخيص](docs/ar/THIRD_PARTY_NOTICES.md)

## الأمان والخصوصية
FiberSaver مش بيبدّل Microsoft Defender. بدون تعريفات نواة في الوضع الافتراضي، بدون فك تشفير (TLS MITM)، بدون شهادات جذر، وبدون إرسال أي بيانات أو telemetry.

## الرخصة
Apache License 2.0 ([LICENSE](LICENSE)).

</div>
