# SECURITY_FIXES — اصلاحات امنیتی نسخهٔ `1.4.0`

این سند نقص‌های تأییدشده در بررسی کد مبنای `1.3.0` (`versionCode 26`) و اصلاحات اعمال‌شده در `1.4.0` (`versionCode 27`) را به تفکیک مستند می‌کند.

---

## ۱. P0.1 — مسیر کامل ورود، اعتبارسنجی، لغو و بررسی امضای گواهی بانکی (`bankcert`)

### نقص تأییدشده در مبنای `1.3.0`
1. در `SignedRulesVerifier.parseAndValidateIndicator` فقط انواع `domain`، `package`، `cert` و `apk` پردازش می‌شدند و رکوردهای `bankcert` به‌صورت خاموش نادیده گرفته (`return null`) می‌شدند.
2. رکوردهای مخدوش یا انواع ناشناخته به جای رد کل بسته، به‌صورت خاموش رد می‌شدند.
3. مکانیزم صریح لغو مرجع (`revoke_*`) وجود نداشت؛ بنابراین merge با فهرست داخلی می‌توانست رکورد لغوشده را حفظ کند.
4. در `SignedRulesStore.importSignedBundle` در صورت شکست `tmp.renameTo(target)`، فایل هدف به‌صورت غیراتمیک مستقیماً بازنویسی می‌شد.
5. در `DeviceAudit.extractCertInfo` تنها `sigs[0]` بررسی می‌شد و مجموعهٔ کامل امضاکنندگان چندامضایی و سابقهٔ چرخش مجاز امضا در `SigningInfo` جداگانه تحلیل نمی‌شدند.
6. در `BankAppVerifier`، تطابق پیشوند بسته (`allowedPackagePrefixes`) می‌توانست شناسه بستهٔ غیررسمی دارای پیشوند مشابه را رد نکند.

### اصلاح اعمال‌شده در `1.4.0`
- **Schema واحد و Fail-Closed (`SignedRulesVerifier.java`):**
  - پشتیبانی صریح از `bankcert` (قالب `packageName:sha256` با نرمال‌سازی و اعتبارسنجی دقیق شناسه بسته و ۶۴ نویسه hex) و دستورهای لغو `revoke_bankcert` (دقیق یا `packageName:*`)، `revoke_domain`، `revoke_package`، `revoke_cert` و `revoke_apk`.
  - تفکیک کامل `cert` (بدافزار) از `bankcert` (مرجع بانکی معتبر) و رد کل بسته در صورت وجود هرگونه تضاد، نوع ناشناخته، رکورد مخدوش یا تلاش برای مسموم‌سازی دامنه‌های `VerifiedServices`.
  - جداسازی مسیر `verifyForReload` (بازخوانی پس از ری‌استارت با شرط `seq > bundledSeq`) از `verifyAndMerge` (ورود آپدیت جدید با شرط `seq > currentActiveSeq`).
- **ذخیره‌سازی اتمیک (`SignedRulesStore.java`):**
  - نوشتن به فایل موقت `.tmp` ← `flush()` + `fsync()` ← `renameTo(target)`. در صورت شکست rename، فایل موقت حذف و آخرین فایل معتبر قبلی دست‌نخورده حفظ می‌شود.
- **بررسی دقیق امضا و تطابق کامل بسته (`BankAppVerifier.java`, `DeviceAudit.java`, `ApkInspectActivity.java`):**
  - حذف کامل تطابق بر اساس پیشوند بسته؛ تأیید مرجع (`OFFICIAL_CERT_PINNED`) منوط به تطابق **دقیق** شناسه بسته و کل مجموعهٔ امضاکنندگان فعال است.
  - خواندن کامل `SigningInfo.getApkContentsSigners()` (برای کشف امضاکنندهٔ اضافی جعلی در بسته‌های چندامضایی) و `SigningInfo.getSigningCertificateHistory()` در API 28+ (برای پذیرش چرخش مجاز کلید) و اعلام صریح محدودیت در API < 28.
  - تفکیک وضعیت اصالت (`OFFICIAL_CERT_PINNED`, `OFFICIAL_MATCH`, `TAMPERED_SIGNING_CERT`, `VERIFICATION_UNAVAILABLE`) از خطر رفتاری (`behavioralWarnings`).
  - در بررسی فایل APK/XAPK/APKS، نبود یا شکست استخراج امضا منجر به `VERIFICATION_UNAVAILABLE` می‌شود و هرگز نتیجهٔ مثبت اصالت نمی‌دهد.
  - مبنای محلی (TOFU) در صورت ناهماهنگی امضا هرگز به‌صورت خودکار بازنویسی نمی‌شود.
  - شمارش واقعی `bankcert`های مرجع در نسخهٔ عمومی فعلی همچنان **صفر (`0`)** است تا زمانی که گواهی‌های رسمی با منشأ قابل‌ردیابی و تاریخ بررسی ثبت شوند.

---

## ۲. P0.2 — محافظت از اطلاعات حساس در خروجی‌ها، کلیپ‌بورد و TTS آفلاین

### نقص تأییدشده در مبنای `1.3.0`
1. در `QrPayloadRules.redactSensitivePayload` الگوی Regex برای رمز Wi-Fi (`[^;]*`) هنگام وجود جداکنندهٔ escape‌شده مانند `P:part1\;SECRET;H:false;;` روی اولین `;` متوقف می‌شد و بخش دوم رمز را افشا می‌کرد.
2. در `LinkCheckActivity` و `QrScanActivity` صرفاً `Locale("fa-IR")` تنظیم می‌شد بدون بررسی `Voice.isNetworkConnectionRequired() == false`.
3. در `LinkCheckActivity` احتمال اجرای مجدد `EXTRA_AUTO_PASTE` هنگام چرخش صفحه وجود داشت.

### اصلاح اعمال‌شده در `1.4.0`
- **مدل خروجی محدود و پارسر مقاوم (`QrPayloadRules.java`):**
  - پیاده‌سازی پارسر state-machine `parseWifiSafely` که `\;`، `\:`، `\\` و `\,` را به‌درستی مصرف کرده و بافر موقت رمز را بلافاصله پاک می‌کند؛ در خروجی فقط نوع حفاظت و نام کوتاه‌شدهٔ شبکه نمایش داده می‌شود.
  - برای لینک‌ها، فقط میزبان غیرقابل‌کلیک (`example[.]invalid`) پس از حذف کامل userinfo (`user:pass@`)، مسیر، query و fragment نمایش داده می‌شود.
  - برای کانفیگ‌های اتصال (`VpnConfigRules.java`)، UUID، رمز عبور، کلیدها و لینک خام هرگز وارد نتیجه، تاریخچه، اشتراک یا TTS نمی‌شوند و فیلد ورودی بلافاصله پس از تحلیل پاک می‌شود.
- **الزام صدای آفلاین محلی (`OfflineTtsHelper.java`):**
  - پیمایش `tts.getVoices()` در API 21+ و انتخاب فقط صدای فارسی با `isNetworkConnectionRequired() == false` و نبود `KEY_FEATURE_NOT_INSTALLED`. در صورت نبود صدای محلی، دکمهٔ خوانش صوتی غیرفعال و پیام شفاف نمایش داده می‌شود. فقط خلاصهٔ عمومی حکم و اقدام پیشنهادی خوانده می‌شود.
- **کنترل صریح کلیپ‌بورد (`LinkCheckActivity.java`):**
  - پردازش `Intent` ورودی فقط در `savedInstanceState == null` و حذف فوری `EXTRA_AUTO_PASTE` پس از یک بار مصرف.

---

## ۳. امنیت پردازش آرشیوهای XAPK و APKS (`ArchiveInspectRules.java`, `ApkInspectActivity.java`)
- بررسی ساختاری واقعی (بدون اتکا به پسوند یا MIME)، مسدودسازی Zip Path Traversal (`..`، مسیر مطلق، `\`، NUL)، استخراج فقط با نام تصادفی UUID در پوشهٔ خصوصی `cache/separ_scan_tmp/` و پاک‌سازی کامل در شروع، لغو، خطا و پایان.
- اعمال سقف‌های استریمی واقعی حین خواندن (بدون اتکا به `ZipEntry.getSize()`): ۲۵۶ ورودی، ۲۴ APK داخلی، ۴۸ MiB هر عضو، ۱۲۸ MiB مجموع، ۲۵ ثانیه زمان و عمق ۱.

---

## ۴. پایداری و شفافیت پایش پس‌زمینه (`ThreatMonitorJobService.java`, `ThreatNotifier.java`)
- مهاجرت خودکار جاب‌های قدیمی غیرماندگار با بررسی `isPersisted()` بدون بازسازی بی‌دلیل جاب سالم و با حفظ انتخاب خاموش کاربر.
- تفکیک کامل زمان بررسی دستی از زمان تلاش/موفقیت/خطای Job پس‌زمینه و تفکیک «ثبت Job» از «اجرای واقعی اسکن» در خودآزمایی.
