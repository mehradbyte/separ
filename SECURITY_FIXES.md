# SECURITY_FIXES — اصلاحات امنیتی نسخهٔ `1.4.0` و `1.5.0`

## ۰. حفره‌های امنیتی کشف و بسته‌شده در `1.5.0` (بر اساس کالبدشکافی و شبیه‌سازی MALVORA / Webamooz)

| شناسه | حفرهٔ تأییدشده در `1.4.0` | اصلاح اعمال‌شده در `1.5.0` | وضعیت آزمایشگاه تهاجمی |
|---|---|---|---|
| **M-01** | `readEntrySample` فقط فایل‌های `STORED` (`method=0`) با بیت رمزنگاری جعلی را می‌خواند و در فایل‌های `DEFLATED` (`method=8`) ناتوان بود | پیاده‌سازی `readEntryBytesRaw` با `RandomAccessFile` + `Inflater(true)` برای هر دو حالت `STORED`/`DEFLATED` و رمزگشایی آفلاین `AES-256-CTR` کانفیگ Velora | **PASS (`A01`)** |
| **M-02** | عدم تشخیص هم‌پوشانی هدرهای ZIP (`zip_overlap_trick`) و Fallback نبودن `ZipFile` در `ApkInspectActivity` | تشخیص دقیق هم‌پوشانی با بررسی هدر محلی واقعی + `listEntryNamesRaw` به‌عنوان Fallback در `ApkInspectActivity` | **PASS (`A02`)** |
| **M-03** | عدم تشخیص ترفند جعل امضا (`SignatureKiller` / `assets/origin.apk`) و فایل‌های `DEX`/`APK` رمز‌شده با `XOR` تک‌بایتی | بررسی صریح `SignatureKiller` و `detectSingleByteXorExecutable` (تطبیق ۷بایتی DEX و ۶بایتی ZIP) | **PASS (`A03`, `A04`)** |
| **M-04** | آستانهٔ ۱۵۰ KB برای دارایی‌های رمزنگاری‌شده باعث از دست رفتن پیلودهای ۲۲–۱۴۹ KB در کنار stub DEX می‌شد | افزودن شناسایی `smallEncryptedAsset` (`20–150 KB`, آنتروپی `>= 7.65`) و ارتقای قطعی به سطح قرمز فقط در کنار stub DEX یا دسترسی حساس (صفر هشدار کاذب روی `Delfan`-style) | **PASS (`A05`, `B01`)** |
| **M-05** | عدم اسکن `resources.arsc` برای شناسه‌های Firebase مخرب و عدم تشخیص خانواده‌های ایرانی `malvora.yar` | اسکن پنجره‌ای `resources.arsc` برای ۲۵ Firebase مخرب (با تطبیق مرزی) + امضاهای استاتیک ۶ خانواده (`Velora`, `Zirex`, `funytun`, `Lebeka`, `CatX`, `Spider`) + کتابخانهٔ `libnova*.so` و پکرهای بومی (با استثنا کردن `libpairip*`) | **PASS (`A06`–`A13`, `B02`)** |
| **M-06** | پوشش ناقص ترفند `changeicon` (`YouTube`, `Telegram`, `Google`, `Samsung` و چند آیکون لانچر) و عدم کشف ماندگاری `SyncAdapter` | افزودن `isPopularAppCloaking`، شمارش `LAUNCHER` aliases (`>= 3`) و بررسی `SyncAdapter`/`AccountAuthenticator` در کنار دسترسی حساس | **PASS (`A14`, `A15`, `B03`, `B04`)** |
| **M-07** | عدم تشخیص پیامک‌های سرقت آفلاین Velora (`ꜰ:` / `ꜱ:`) و فرمان‌های پیامکی کنترل از راه دور (`vpndomain` / `offmodeoff`) | افزودن قواعد تشخیصی در `LinkAnalyzer` و ارتقای هشدار «اقدام فوری» به **حالت هواپیما (Airplane Mode)** و بررسی صندوق `Sent` | **PASS (`A16`)** |
| **M-08** | جا افتادن TLDهای `.space` و `.lol` و مسیر `/Received.php` در `URL_PATTERN` و `HIGH_ABUSE_TLDS` و عدم شناسایی طعمه‌های موج آذر ۱۴۰۵ | تکمیل TLDها و مسیرهای C2 + قواعد طعمه‌های اجتماعی آذر ۱۴۰۵ + افزودن `bitpin.ir`، `tetherland.com` و `excoino.com` به `VerifiedServices` | **PASS (`A17`, `B05`)** |
| **M-09** | عدم تشخیص ۲۴ کیف‌پول TRON/TON کلاهبرداری در لینک و QR | افزودن `MalvoraThreatFeed.matchCryptoWallet` به `LinkAnalyzer` و `QrPayloadRules` | **PASS (`A18`)** |
| **M-10** | نقطه کور Multidex در `ApkStructureRules` (فقط `classes.dex` خوانده می‌شد و حجم فقط از `classes.dex` گرفته می‌شد) | اسکن تا ۱۲ فایل `classes*.dex` (سقف ترکیبی `512 KB`، با خواندن `UTF-8` فارسی) و جمع کل حجم DEX برای دقت `stub DEX` | **PASS (`A19`, `B07`)** |
| **M-11** | کتابخانه‌های بومی جعلی `.so` فاقد هدر ELF که حاوی DEX/ZIP/XOR یا پیلود رمزنگاری‌شده هستند | بررسی هدر ELF روی فایل‌های `lib/*/*.so` (`>= 8 KB`) و تشخیص `DEX`/`APK`/XOR و آنتروپی بالا | **PASS (`A20`)** |
| **M-12** | دراپرهای `.apk`/`.dex` پنهان‌شده خارج از `assets/` و `res/raw/` (مانند `res/drawable/stage2.apk`) | اسکن تمام مسیرهای APK (به‌جز `classes*.dex` ریشه) برای `.apk`/`.dex` و `.jar` در `assets/`/`res/raw/` | **PASS (`A21`)** |
| **M-13** | نبود قاعدهٔ هفتم `MALVORA_Persian_SMS_stealer_generic`، ۳ ربات تلگرام سرقت اطلاعات و ۲۶ امضای `mrherodot-cd996` + ۷ شمارهٔ عددی FCM | پیاده‌سازی هر ۷ قاعدهٔ `malvora.yar`، تشخیص `tg-bot` با مرز غیراعدادی، افزودن `mrherodot-cd996` و تطبیق بافت‌محور شماره‌های FCM در `resources.arsc` | **PASS (`A22`, `A23`)** |
| **M-14** | نبود سیگنال `dynamic_loading + anti_analysis` برای بدافزارهای پک‌شدهٔ ناشناخته | افزودن `hasDynamicDexLoading` و `hasAntiAnalysisCues` در سطح `hasReviewOnlyPackerCue()` (ارتقا فقط همراه با دسترسی حساس یا stub DEX؛ بدون هشدار کاذب روی اپ بانکی سالم) | **PASS (`A26`, `B08`)** |
| **M-15** | اسکنر هش داخلی `ApkInspectActivity` به `ZipFile` وابسته بود و با بیت رمزنگاری جعلی `0x0001` از کار می‌افتاد | جایگزینی با `ApkStructureRules.scanInternalKnownMalwareComponentsRaw` مبتنی بر Central Directory خام + `Inflater(true)` | **PASS (`A26`)** |
| **M-16** | جا افتادن بررسی `isPopularAppCloaking` در Activityها در `ApkInspectActivity`، نبود ۱۳ IPv4 C2 در لینک و VPN، و TLD/مسیرهای `.yt`/`.skin`/ZWSP | پوشش کامل Activityها در `ApkInspectActivity`، افزودن `matchMaliciousIp` در `LinkAnalyzer` و `VpnConfigRules`، پاک‌سازی نویسه‌های نامرئی در `parseUrl`، و افزودن `baambank.ir` به `VerifiedServices` | **PASS (`A24`, `A25`, `B08`)** |
| **M-17** | هشدارهای کاذب تست واقعی روی اندروید ۱۵ (`baseline.prof`, `.jsa`, `audience_network`, `chimera-modules`, نام داخلی `Settings` روی Activityهای غیرلانچر و پیام کلی در `buildForensicHighlightFa`) | تأیید magic واقعی `pro\0`/`prm\0` (ضد-فرار)، شرطی کردن ماژول‌های SDK، محدود کردن `isSystemAppImpersonation` به `LAUNCHER`، نمایش نام دقیق فایل، و استریم ۱۶ KB برای `Inflater(true)` + Fast-path هدر ELF | **PASS (`B09`–`B11` + `TECNO LI6`: کاهش قرمزها از `26` به `5`)** |

**باگ واقعی کشف‌شده حین تست آزمایشگاه `v1.5.0`:** استفادهٔ اشتباه از `VerifiedServices.hexToBytes` (ویژهٔ SHA-256 ۶۴کاراکتری) برای IV شانزده‌بایتی (۳۲کاراکتری) `AES-256-CTR` در `ApkStructureRules` که باعث بازگشت `null` در `A01` می‌شد؛ با تابع محلی `decodeHexBytes` برطرف و در تست `A01` تأیید شد.

---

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
