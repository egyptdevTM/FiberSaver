<div dir="rtl">

# سياسة التوقيع الرقمي للكود (Code Signing Policy)

> **العربية (مصر)** | [English](../CODE_SIGNING_POLICY.md)

**الحالة الحالية:** يتم التجهيز للتقديم على برنامج [SignPath Foundation](https://signpath.org/) للمشاريع مفتوحة المصدر. ملفات ويندوز الحالية غير موقّعة بشهادة Authenticode بعد، وتُشحن مع بصمات `SHA256SUMS.txt` وشهادة مصدر SLSA Level 3 من GitHub Actions (`actions/attest-build-provenance@v2`). هذه السياسة تنظّم التوقيع فور الموافقة.

## 1. جهة التوقيع والإشعار الرسمي
- التوقيع الرقمي المجاني لنسخ ويندوز مفتوحة المصدر مقدّم من [SignPath.io](https://signpath.io/)، والشهادة باسم **SignPath Foundation** ([signpath.org](https://signpath.org/)).
- المشروع مرخّص برخصة **Apache-2.0** (رخصة مفتوحة المصدر معتمدة من OSI، بدون ترخيص مزدوج تجاري وبدون أي كود مغلق المصدر).

## 2. نطاق التوقيع (إيه اللي بيتوقّع وإيه المستبعد)
**بيتوقّع (فقط بعد موافقة SignPath):**
- ملفات ويندوز الرسمية المبنية من tag إصدار (`v*`) عبر `.github/workflows/release.yml`:
  - `FiberSaver.exe` (`windows/amd64`) و `FiberSaver-arm64.exe` (`windows/arm64`) **قبل** تجميعها جوه ملفات ZIP المحمولة أو مثبّت Inno Setup.
  - مثبّت ويندوز Inno Setup 7 (<bdi dir="ltr">`FiberSaver-<version>-win-x64-installer.exe`</bdi>) بعد تغليف الملف التنفيذي الموقّع مسبقاً.

**مش بيتوقّع أبداً بهذه الشهادة:**
- أي بناء محلي على أجهزة شخصية.
- نسخ التطوير (`scripts/build-dev.ps1` بعلامة `-tags dev`).
- بناءات الفروع أو طلبات الدمج غير المُعلنة كإصدار رسمي.
- ملفات الطرف الثالث الاختيارية (`WinDivert.dll` و `WinDivert64.sys` برخصة LGPLv3)، المستبعدة من المثبّت الأساسي.
- منصات أخرى غير ويندوز (APK أندرويد موقّع بمفتاح PKCS12 منفصل، ولينكس وآبل لها مسارات مستقلة).

## 3. الأدوار وضوابط الأمان
بما إن المشروع يُدار حالياً بواسطة مطوّر واحد:
- **المؤلفون / المطوّرون (Authors):** `@egyptdevTM` (المساهمات الخارجية بتدخل فقط عن طريق Pull Requests بعد المراجعة).
- **المراجعون (Reviewers):** `@egyptdevTM` (أي تعديل على `main` أو tag إصدار لازم ينجح في `scripts/check_repo.py` و `go vet` و `go test` و `-tags dev` و `go test -race`).
- **المعتمدون (Approvers):** `@egyptdevTM` (يعتمد tags الإصدارات وطلبات التوقيع على SignPath).
- **التحقق بخطوتين (MFA/2FA):** إجباري على حسابات GitHub و SignPath اللي ليها صلاحية commit أو إدارة أو اعتماد توقيع.

## 4. مصدر البناء والتحقق داخل CI
- **أجهزة GitHub المستضافة فقط:** كل مهام البناء والتوقيع بتشتغل على GitHub-hosted runners (`windows-2025` / `windows-latest`)، وممنوع استخدام self-hosted runners في البرنامج المجاني.
- **رفع وتمرير الملفات:** الملفات غير الموقّعة بتترفع عبر `actions/upload-artifact` وتُمرّر بـ `github-artifact-id` إلى `SignPath/github-action-submit-signing-request@v3` مع `artifact-configuration-slug` و `SIGNPATH_API_TOKEN` و `SIGNPATH_ORGANIZATION_ID`.
- **نظافة الملفات التنفيذية:** البناء بيتم بـ `CGO_ENABLED=0 -trimpath` ومن غير أي ضاغطات (`UPX`).
- **بوابات التحقق:** كل ملف موقّع بياخد ختم وقت `RFC 3161 SHA-256` ولازم ينجح في `signtool verify /pa /all` قبل النشر مع `SHA256SUMS.txt` و `latest.json` الثابت وشهادة SLSA Level 3.
- **تحقق التحديث التلقائي:** محدّث ويندوز بيتأكد من بصمة SHA-256 واسم الناشر `"SignPath Foundation"` (من غير تثبيت thumbprint لشهادة واحدة قابلة للانتهاء).

## 5. الخصوصية والأمان
البرنامج مفيهوش تتبّع (telemetry)، ولا VPN، ولا فك تشفير TLS MITM، ولا شهادات جذر مخصصة، ولا ARP spoofing، ولا تعريفات مغلقة. التفاصيل الكاملة في [SECURITY.md](../SECURITY.md).

## 6. قائمة التقديم على SignPath Foundation
- [x] رخصة مفتوحة المصدر بدون ترخيص مزدوج تجاري (`LICENSE`، Apache-2.0)
- [x] وصف عام واضح وتوثيق شامل ([README.ar.md](../../README.ar.md))
- [x] صيانة نشطة وإصدارات منشورة على GitHub (`v0.15.9`+)
- [x] سياسة توقيع عامة (`docs/CODE_SIGNING_POLICY.md`)
- [x] مسار CI مستضاف على GitHub (`.github/workflows/release.yml`) مع SLSA Level 3
- [x] استبعاد `WinDivert 2.2.2` (LGPLv3) صراحةً من المثبّت الأساسي ومن نطاق التوقيع
- [ ] تأكيد تفعيل التحقق بخطوتين (2FA/MFA) على حساب `@egyptdevTM` على GitHub و SignPath
- [ ] تقديم الطلب عبر [signpath.org](https://signpath.org/) أو [بوابة SignPath للمصادر المفتوحة](https://signpath.io/solutions/open-source-community)
- [ ] إنشاء المنظمة واسم المشروع وإعداد `artifact-configuration` المتداخل (توقيع EXE قبل مثبّت Inno Setup) وسياسة توقيع الإصدارات
- [ ] إضافة `SIGNPATH_API_TOKEN` و `SIGNPATH_ORGANIZATION_ID` في أسرار GitHub وتفعيل `SignPath/github-action-submit-signing-request@v3` و `signtool verify /pa /all` داخل `.github/workflows/release.yml`

</div>
