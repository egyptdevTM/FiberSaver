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

## اعتماديات نسخة ويندوز (`FiberSaver.exe`، `go.mod`)
- `golang.org/x/sys` `v0.51.0` (BSD-3-Clause)
- `modernc.org/sqlite` `v1.64.0` (BSD-3-Clause؛ يضم كود SQLite المترجم ملكية عامة وإشعار `LICENSE-SQLITE_VEC`)
- `modernc.org/libc` `v1.80.1` (BSD-3-Clause)
- `modernc.org/mathutil` `v1.7.1` (BSD-3-Clause)
- `modernc.org/memory` `v1.12.1` (BSD-3-Clause)
- `github.com/google/uuid` `v1.6.0` (BSD-3-Clause)
- `github.com/dustin/go-humanize` `v1.1.0` (MIT)
- `github.com/mattn/go-isatty` `v0.0.24` (MIT)
- `github.com/ncruces/go-strftime` `v1.1.0` (MIT)
- `github.com/remyoudompheng/bigfft` `v0.0.0-20230129092748-24d4a6f8daec` (BSD-3-Clause)

## اعتماديات نسخة لينكس (`fibersaver` `v0.1.3`، Rust)
- `rusqlite` `0.32` (MIT) مع SQLite المدمج (`libsqlite3-sys` `0.30`، ملكية عامة)
- `rustls` `0.23` (Apache-2.0 / ISC / MIT) مع `ring` `0.17` (ISC / BoringSSL / إشعارات OpenSSL بدون اعتمادية OpenSSL وقت التشغيل)
- `webpki-roots` `0.26` (MPL-2.0 / CDLA-Permissive-2.0)
- `serde` / `serde_json` `1.0` (MIT / Apache-2.0)

## نسخة آبل (`FiberSaverApple` `v0.1.3`، Swift)
- **صفر مكتبات طرف ثالث.** مبنية بالكامل بمكتبات آبل الأساسية فقط (`Foundation`, `SQLite3`, `Network`, `NetworkExtension`, `SwiftUI`).

</div>
