<div dir="rtl">

# إشعارات الطرف الثالث والتراخيص

> **العربية (مصر)** | [English](../THIRD_PARTY_NOTICES.md)

برنامج FiberSaver مرخّص برخصة **Apache-2.0**.

## اعتمادية اختيارية ديناميكية: WinDivert 2.2.2 (LGPLv3)
- **المشروع:** WinDivert (Windows Packet Divert)
- **المصدر الرسمي:** https://github.com/basil00/Divert (إصدار `v2.2.2`)
- **الرخصة:** GNU Lesser General Public License v3.0 (LGPLv3)
- **التوزيع:** ملفات `WinDivert.dll` و `WinDivert64.sys` **غير موجودة** في المثبّت الأساسي وعمرها ما بتتربط بشكل ثابت (static link) جوه FiberSaver.
- **الاستخدام:** بيتم تحميل `WinDivert.dll` الأصلي ديناميكياً عبر `windows.NewLazyDLL` فقط لو المستخدم فعّل Tier 2 بنفسه، وكان `HVCI` مقفول، وبصمة SHA-256 مطابقة، ومفيش anti-cheat شغال. المستخدم يقدر يبدّل أو يمسح الملفات في أي وقت.

## اعتماديات نسخة لينكس (`fibersaver` `v0.1.1`، Rust)
- `rusqlite` `0.32` (MIT) مع SQLite المدمج (`libsqlite3-sys` `0.30`، ملكية عامة)
- `rustls` `0.23` (Apache-2.0 / ISC / MIT) مع `ring` `0.17` (ISC / BoringSSL / إشعارات OpenSSL بدون اعتمادية OpenSSL وقت التشغيل)
- `webpki-roots` `0.26` (MPL-2.0 / CDLA-Permissive-2.0)
- `serde` / `serde_json` `1.0` (MIT / Apache-2.0)

## نسخة آبل (`FiberSaverApple` `v0.1.1`، Swift)
- **صفر مكتبات طرف ثالث.** مبنية بالكامل بمكتبات آبل الأساسية فقط (`Foundation`, `SQLite3`, `Network`, `NetworkExtension`, `SwiftUI`).

</div>
