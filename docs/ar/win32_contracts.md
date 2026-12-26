<div dir="rtl">

# عقود Win32 و C-ABI (ملخص عربي)

> **العربية (مصر)** | [English (المرجع الرسمي الكامل)](../win32_contracts.md)

الملف الإنجليزي [../win32_contracts.md](../win32_contracts.md) هو المرجع التقني الوحيد لإزاحات الذاكرة (`unsafe.Sizeof` و `unsafe.Offsetof`) للـ structs الخاصة بـ Windows و `WinDivert 2.2.2`، ومش بنكرر الأرقام هنا عشان نمنع أي اختلاف أو أخطاء تجميع.

## قواعد الأمان الأساسية
- **تجميع بدون `cgo`:** كل استدعاءات Win32 بتتم عبر `golang.org/x/sys/windows` (`LazyDLL`) داخل مجلد `internal/winapi/` فقط.
- **التحقق وقت التجميع (Compile-time assertions):** أي struct C-ABI بيتفحص حجمه وإزاحة كل حقل تلقائياً في الاختبارات عشان نضمن عدم تخمين أي offset من الذاكرة.
- **حماية الـ Garbage Collector:** كل استدعاء `LazyProc.Call` بيثبّت المؤشرات باستخدام `runtime.KeepAlive`.
- **تتبع ETW الدقيق:** قراءة `ProcessId` من داخل بيانات الحدث (payload) وليس من `EVENT_TRACE_HEADER.ProcessId`، عشان البيانات متتنسبش لعملية غلط.
- **جلسة WFP ديناميكية:** فتح `fwpuclnt.dll` بخيار `FWPM_SESSION_FLAG_DYNAMIC` عشان الفلاتر تختفي فوراً لو الخدمة وقفت فجأة.

</div>
