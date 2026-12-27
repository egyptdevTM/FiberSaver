<div dir="rtl">

# سياسة التوقيع الرقمي والتوزيع و WinDivert الاختياري (Tier 2)

> **العربية (مصر)** | [English](../release_signing.md)

## 1. توقيع نسخ ويندوز (SignPath Foundation)
راجع [CODE_SIGNING_POLICY.md](CODE_SIGNING_POLICY.md) للسياسة العامة والأدوار ومتطلبات MFA وقائمة التقديم على SignPath Foundation.
- توقيع كل ملف تنفيذي داخلي (`FiberSaver.exe` وأدوات الاسترجاع) **قبل** تجميعه جوه مثبّت Inno Setup 7.
- إضافة ختم وقت `RFC 3161 SHA-256` وتشغيل `signtool verify /pa /all` كشرط أساسي في CI.
- بناء نسخ الإصدار باستخدام `CGO_ENABLED=0 -trimpath` ومن غير أي ضاغطات (`UPX`). نسخة التطوير (`scripts/build-dev.ps1` بعلامة `-tags dev`) مش بتتنزل أبداً مع الإصدارات. مع نشر شهادة مصدر SLSA Level 3 و `SHA256SUMS.txt` و `latest.json` الثابت.

## 2. مديري الحزم (Package Managers)
- **Winget:** الإرسال عن طريق Komac v2.17.2 مع رابط الإصدار الثابت وبصمة SHA-256.
- **Scoop:** ملف manifest بيشاور على النسخ المحمولة `win-x64` و `win-arm64` مع البصمات المطابقة.
- **Chocolatey:** تغليف المثبّت الموقّع بأوامر صامتة والتحقق من البصمة.

## 3. توقيع أندرويد
- إعادة استخدام نفس ملف المفتاح `PKCS12` خارج git (`MyDrive/FiberSaver/fibersaver-upload.jks` على Colab أو secret في CI) عشان التحديثات تتثبت فوق بعض من غير تعارض.
- استخدام كلمة سر قوية قبل النشر على Google Play أو F-Droid.
- التأكد من مطابقة بصمة `apksigner verify --print-certs` قبل رفع أي APK.

## 4. WinDivert 2.2.2 الاختياري (Tier 2، رخصة LGPLv3)
الطبقة التانية **مش موجودة جوه المثبّت الأساسي** ومحمية بشروط صارمة (`internal/core/tier2.Evaluate`):
1. موافقة صريحة من المستخدم (`tier2_opt_in: true`).
2. ميزة Memory Integrity (`HVCI`) في ويندوز تكون مقفولة.
3. مفيش أي برنامج مكافحة غش للألعاب شغال (`Vanguard`، `Easy Anti-Cheat`، `BattlEye`).
4. ملف `WinDivert.dll` الأصلي غير المعدّل يطابق بصمة SHA-256 من 64 حرف.
5. طابور ديناميكي `60 ms` بيتحسب من `bucket.QueueBytes(rateBps, mtu)`.
6. يتوفر كملفات منفصلة قابلة للاستبدال مع رابط المصدر وإشعار رخصة LGPLv3.

</div>
