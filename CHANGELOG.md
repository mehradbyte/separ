# CHANGELOG — سپر (Separ)

## [1.5.1] (`versionCode 29`) — 2026-12-28 *(فقط کانال رسمی `direct`)*

> منبع شاخص‌ها: **MALVORA / Webamooz** — https://malvora.webamooz.com (`hregy/malvora@b3aeca01`، تاریخ ۲۶ دسامبر ۲۰۲۶، لایسنس داده‌ها `CC BY 4.0`).

### همگام‌سازی کامل با آپدیت ۲۶ دسامبر ۲۰۲۶ MALVORA (`2026.12.26-v8`, `seq=8`)
- **دامنه‌های مخرب (`MalvoraThreatFeed.DOMAINS_RAW`):** افزایش از `180` به **`189`** (`+9` دامنه جدید شامل پنل `Spider RAT` به نام `remotenewspider.shop` و `api.ele3ncsai0husy.sbs`، `Velora` شامل `api.haromsparon.click` / `haromsparon.click` / `c978e75f17.cp-stores.store`، `Lebeka` شامل `mmdbeti.cfd`، `XPhantom` شامل `wwontop.lol`، `ele3ncsai0husy.sbs` و `poogrszllslsd.store`).
- **سرورهای IPv4 مخرب C2 (`MalvoraThreatFeed.IPS_RAW`):** افزایش از `13` به **`15`** (`+2` سرور `Netix RAT / xnotice`: `213.176.28.76` و `81.168.119.37`).
- **هش‌های `SHA-256` نمونه‌های بدافزار (`MalvoraThreatFeed.APKS_RAW`):** افزایش از `162` به **`202`** (`+40` هش جدید).
- **شناسه‌های بستهٔ بیلدرهای بدافزار (`MalvoraThreatFeed.PACKAGES_RAW`):** افزایش از `38` به **`44`** (`+6` پکیج مطمئن: `com.drnull.v5`، `com.errorforcode.netix`، `com.sky.tools2`، `com.spider.legend`، `ir.avanegar.core`، `mad.net`؛ شناسه‌های عمومی `fox.com` و `s.com` برای جلوگیری از خطای کاذب عمداً حذف شدند).
- **ثابت ماندن بقیهٔ شاخص‌ها:** `26` شناسه Firebase، `7` شمارهٔ عددی FCM، `3` ربات تلگرام سرقت اطلاعات و `24` کیف‌پول TRON/TON کلاهبرداری (تغییر جدیدی در `b3aeca01` نداشتند).

### راستی‌آزمایی و خروجی رسمی نسخهٔ `1.5.1` (فقط کانال `direct`)
- `SeparCoreTests`: **`319/319` PASS** · `MalvoraAdversarialLab --mode verify`: **`26/26` شناسایی، `0/26` ازدست‌رفته، `11/11` نمونهٔ سالم بدون خطای کاذب**.
- `Separ-v1.5.1-direct-release.apk` (`ir.separ.android` · کد `29`): **`357,036` بایت (`348.67 KiB`)** · فقط مجوزهای `QUERY_ALL_PACKAGES`, `POST_NOTIFICATIONS`, `RECEIVE_BOOT_COMPLETED`.
- `SHA-256`: `550b338bfdce903c2e5190fa62d60460e5a2e82f95da688e4d5fc443be946294`
- تست زنده روی گوشی در این نوبت انجام نشد (دستگاهی به ADB متصل نبود).

---

## [1.5.0] (`versionCode 28`) — 2026-12-24 *(فقط کانال رسمی `direct`)*

> منبع شاخص‌ها و الگوریتم‌های مهندسی معکوس‌شده: **MALVORA / Webamooz** — https://malvora.webamooz.com (لایسانس داده‌ها `CC BY 4.0`، کد `MIT`).

### آزمایشگاه شبیه‌سازی تهاجمی ایزوله و بستن ۱۶ حفرهٔ کشف‌شده (Pass 1 + Pass 2)
- ایجاد و گسترش `tests/MalvoraAdversarialLab.java` (۲۶ سناریوی مصنوعی بی‌خطر روی دامنهٔ RFC-2606 `example.invalid` + ۱۱ تلهٔ سالم و ضد-فرار):
  - **مبنای `v1.4.0` (قبل از اصلاح، ۱۸ حملهٔ دور اول):** `0/18` شناسایی کامل · `18/18` ازدست‌رفته · `0/6` هشدار کاذب.
  - **نتیجهٔ نهایی `v1.5.0` (Pass 1 + Pass 2 + اصلاحات تست گوشی واقعی):** **`26/26` شناسایی کامل · `0/26` ازدست‌رفته · `11/11` نمونهٔ سالم/ضد-فرار بدون هشدار کاذب (`0/11` خطای کاذب)**.
- **رفع باگ واقعی کشف‌شده حین تست آزمایشگاه:** کلید IV الگوریتم `AES-256-CTR` در رمزگشای Velora (۱۶ بایت / ۳۲ کاراکتر هگز) به اشتباه به `VerifiedServices.hexToBytes` (ویژهٔ SHA-256 ۶۴کاراکتری) پاس داده می‌شد و `null` برمی‌گشت؛ با `decodeHexBytes` محلی در `ApkStructureRules` برطرف شد و در تست `A01` تأیید شد.

### ادغام کامل یافته‌های MALVORA (Pass 1 + Pass 2 · ۱۰۰٪ آفلاین، صفر مجوز جدید)
- **فهرست تهدیدات آفلاین ارتقایافته (`MalvoraThreatFeed` + `OfflineThreatList` · `2026.12.24-v7`, `seq=7`):**
  - جهش از ۱۶ شاخص به **۱۸۰ دامنه مخرب** (بدون دامنه‌های اشتراکی مثل `github.io`/`trycloudflare.com` و بدون دامنه‌های رسمی ایران)، **۳۸ شناسهٔ بستهٔ تکراری بیلدرها** (افزودن `com.mad.api`، `com.marmolak`، `com.nexo.pwqvt7lar6m` و `com.temptation.lydia` از توضیحات `indicators.csv`؛ بدون `fox.com`)، **۱۶۲ هش SHA-256 بدافزار بانکی**، **۲۶ شناسهٔ پروژهٔ Firebase مخرب** (شامل `mrherodot-cd996`)، **۷ شمارهٔ عددی FCM/Firebase**، **۱۳ آدرس IPv4 سرور C2**، **۳ شناسهٔ ربات تلگرام سرقت اطلاعات** و **۲۴ کیف‌پول TRON/TON کلاهبرداری**.
- **رمزگشایی آفلاین کانفیگ Velora/Vision (`AES-256-CTR`) روی گوشی:** رمزگشایی مستقیم `assets/dd.txt`، `assets/ddv.txt` و `assets/data.txt` (حتی روی ورودی‌های DEFLATED با پرچم رمزنگاری جعلی) و نمایش غیرقابل‌کلیک سرور اصلی و سرور جایگزین VPN.
- **خوانندهٔ ZIP ضد-فریب (`RandomAccessFile` + `Inflater(true)`) و سخت‌سازی Pass 2 در `ApkStructureRules` و `ApkInspectActivity`:**
  - Fallback به خواندن خام Central Directory در `ApkInspectActivity` و بازنویسی اسکنر هش اجزای داخلی با `scanInternalKnownMalwareComponentsRaw` (مقاوم در برابر بیت رمزنگاری جعلی).
  - **اسکن Multidex (`classes*.dex` تا ۱۲ فایل، سقف ۵۱۲ KB):** بستن حفرهٔ پنهان کردن کد مخرب در `classes2.dex` و اصلاح خطای کاذب اندازه‌گیری `stub DEX` با جمع زدن حجم کل فایل‌های `classes*.dex`.
  - **تشخیص کتابخانه‌های بومی جعلی `.so` (`lib/*/*.so` فاقد هدر ELF):** کشف DEX/APK/XOR یا پیلود رمزنگاری‌شدهٔ پنهان‌شده پشت پسوند `.so`.
  - **تشخیص دراپر `.apk`/`.dex` در هر مسیر داخل APK** (و `.jar` داخل `assets/` یا `res/raw/`).
  - کشف `zip_overlap_trick`، `SignatureKiller` (`assets/origin.apk`)، `xor_dex` تک‌بایتی، `libnova*.so` و کتابخانه‌های پکر شناخته‌شده (با حذف `libpairip*` سالم گوگل‌پلی) + سیگنال `dynamic_loading + anti_analysis` در سطح بررسی‌محور (`hasReviewOnlyPackerCue()` بدون هشدار کاذب روی اپ‌های سالم بانکی یا پک‌شده مثل الگوی `Delfan`).
- **اسکن `resources.arsc` برای ۲۶ پروژهٔ Firebase + ۷ شمارهٔ عددی FCM:** تطبیق دقیق `1:<num>:android:` یا تطبیق مرزی در بافت Firebase برای دور زدن پکرهای DEX.
- **پوشش کامل هر ۷ قاعدهٔ استاتیک `malvora.yar` + ۳ ربات تلگرام سرقت:** `Velora/Vision`، `Zirex` (دولت‌یار)، `funytun`، `Lebeka` (B4A)، `CatX`، `Spider RAT` و قاعدهٔ عمومی **`MALVORA_Persian_SMS_stealer_generic`** (`api.telegram.org/bot` + `SMS_RECEIVED`/`RECEIVE_SMS` + طعمهٔ فارسی UTF-8).
- **ارتقای `AuditRules`، `DeviceAudit` و `ApkInspectActivity`:** کشف استتار آیکون `changeicon` (`YouTube`, `Telegram`, `Google`, `Samsung`) در برچسب اپ و نام Activityها، تشخیص چندین آیکون لانچر هم‌زمان (`>= 3`) و ترکیب ماندگاری `SyncAdapter`/`AccountAuthenticator` با دسترسی پیامک یا دسترس‌پذیری.
- **ارتقای `LinkAnalyzer`، `VpnConfigRules`، `QrPayloadRules`، `VerifiedServices`، `ScamExamplesActivity` و `EmergencyHelpActivity`:**
  - افزودن TLDهای `.space`, `.lol`, `.cyou`, `.forum`, `.lifestyle`, `.food`, `.yachts`, `.yt`, `.cc`, `.skin`, `.lat`, `.help` (و پشتیبانی از `.tr`, `.ca`, `.my`, `.ro`, `.st` در الگو)، هاست‌های رایگان `edgeone.dev` و `freehost.io`، و مسیرهای `/Received.php`, `/GetSettings`, `/Gateway`, `/data/*/rat/*/`, `/recive.php`, `/file2.php`, `/botup/`, `/s/form.php`, `/mehr/rat.html`, `/iran_khoodro/`, `/seepah/`, `/ports/`, `/cmd_router`, `/dm.txt`.
  - حذف نویسه‌های نامرئی در `parseUrl` تا لینک‌های Velora دارای ZWSP (مثل `mcir.yt/g\u200B/app.apk`) کامل تحلیل شوند.
  - شناسایی ۱۳ آدرس IPv4 مخرب C2 در `LinkAnalyzer` و `VpnConfigRules`.
  - تشخیص پیامک‌های سرقت آفلاین Velora (`ꜰ:` / `ꜱ:`) و فرمان‌های پیامکی کنترل از راه دور (`vpndomain` / `offmodeoff` / `banksms`).
  - افزودن طعمه‌های موج آذر/دی ۱۴۰۵ (آگهی ترحیم، اعلامیه دفن، مجلس ختم، مدارک گم‌شده، کارنامه ماهانه، کارت پستال، مداحی، رفع فیلتری روبیکا، خدمات شاد، قبض گاز ملی، استخدامی) همراه با کارت پنجم آموزشی تعاملی در `ScamExamplesActivity`.
  - افزودن ۲۴ کیف‌پول TRON/TON مخرب در لینک و QR، و دامنه‌های رسمی `bitpin.ir`، `tetherland.com`، `excoino.com` و **`baambank.ir`** (بانک ملی بام).
  - ارتقای هشدار «اقدام فوری» به **حالت هواپیما (Airplane Mode)**، بررسی پیامک‌های ارسالی (`Sent`) و امن‌سازی صرافی‌ها و کیف‌پول‌های رمزارز.
- **ابزار تولید خودکار فید هفتگی (`tools/malvora_to_sepr.py`):** تبدیل آخرین CSVهای MALVORA به فایل خام طرحوارهٔ `schema=2` (با محافظت `baambank.ir`، فیلتر ضد-خطای‌کاذب و بدون ذخیرهٔ کلید خصوصی) برای امضای رسمی `.sepr`.

### اصلاحات کشف‌شده در تست زنده روی گوشی اندروید ۱۵ (`TECNO LI6` · کاهش قرمزهای کاذب از ۲۶ به ۵)
- تأیید هدر جادویی واقعی پروفایل‌های ART (`pro\0` / `prm\0`) در `hasBenignFileMagic` و استثنا کردن `assets/juspay/*.jsa` (رفع هشدار کاذب روی `Bazaar`، `MAX`، `Divar`، `Mi Store`، `RuStore`، `Bit24` و `Happ`؛ در تست `B11` فایل جعلی `.prof` فاقد هدر `pro\0` همچنان شکار می‌شود).
- عدم ارتقای بی‌قیدوشرط `assets/audience_network/classes.dex` (`Glow Hockey`) و `assets/chimera-modules/*.apk` (`Google Play Games`) در اپ‌های کامل بدون نشانهٔ مشکوک (`dexSize >= 1 MB`).
- محدود کردن بررسی `isSystemAppImpersonation` و کاراکتر مخفی نام Activity در `DeviceAudit` به `LAUNCHER` Activityها (رفع هشدار کاذب روی `ADM`، `Busuu`، `CamScanner`، `Cisco`، `Google Play Games`، `RAR` و `Reddit`؛ بدون تضعیف شکار `chrome`/`separ`/`popular` aliases غیرفعال).
- شفاف‌سازی پیام `buildForensicHighlightFa()` با نام دقیق فایل در گیر افتاده (مانند `assets/c` روی `com.isc.bsinew`)، استریم ۱۶ کیلوبایتی `Inflater(true)` و fast-path شصت‌وچهار بایتی برای هدر ELF.

### خروجی رسمی نسخهٔ `1.5.0` (فقط کانال `direct`)
- `Separ-v1.5.0-direct-release.apk` (`ir.separ.android` · کد `28`): **`362,540` بایت (`354.04 KiB`)** — افزایش فقط **`+32,176` بایت (`+31.42 KiB`)** نسبت به `v1.4.0-direct` (`330,364` بایت).
- `SHA-256`: `d4b6503ef1c0531af190812d8fe8785de5b2b081ec1e0deee5958064ef0d4253`

---

## [1.4.0] (`versionCode 27`) — 2026-12-19

### اصلاحات حیاتی (P0)
- **P0.1 — مسیر یکپارچه، سخت‌گیرانه و fail-closed برای ورود گواهی بانکی (`bankcert`) و لغو مرجع:**
  - هم‌ترازسازی کامل `SignedRulesVerifier`، `OfflineThreatList`، `SignedRulesStore`، `BankAppVerifier`، `DeviceAudit` و `ApkInspectActivity` با schema مشترک (`schema=2` در `SEPAR-RULES-V1`).
  - تفکیک کامل `cert` (گواهی بدافزار) از `bankcert` (گواهی مرجع رسمی بانک به قالب `packageName:sha256`) و رد کل فایل در صورت وجود تضاد، نوع ناشناخته یا رکورد مخدوش.
  - پشتیبانی از دستورهای صریح لغو (`revoke_bankcert`، `revoke_domain`، `revoke_package`، `revoke_cert`، `revoke_apk`) تا merge با فهرست داخلی هرگز مرجع لغوشده را برنگرداند.
  - ذخیره‌سازی اتمیک در `SignedRulesStore` (`tmp` ← `fsync` ← `rename`) و تفکیک reload پس از ری‌استارت (`verifyForReload`) از ورود آپدیت جدید (`verifyAndMerge`).
  - تطابق دقیق نام بسته (حذف تطابق بر اساس پیشوند بسته برای تأیید اصالت)، بررسی کل مجموعهٔ امضاکنندگان (`getApkContentsSigners`) و سابقهٔ چرخش مجاز امضا (`getSigningCertificateHistory`) در API 28+، و بازگرداندن وضعیت مستقل `VERIFICATION_UNAVAILABLE` هنگام نبود/عدم احراز امضا.
- **P0.2 — محافظت سخت‌گیرانه از اطلاعات حساس در تمام خروجی‌ها و صدای آفلاین:**
  - جایگزینی Regex قدیمی رمز وای‌فای با پارسر state-machine مقاوم در برابر جداکننده‌های escape‌شده (`\;`, `\:`, `\\`) در `QrPayloadRules`؛ رمز وای‌فای، اطلاعات ورود URL، مسیر حساس، query/fragment، OTP، کلیدهای VPN و شماره کارت هرگز در UI، اشتراک‌گذاری، کپی، تاریخچه یا TTS نمایش داده نمی‌شوند.
  - پیاده‌سازی `OfflineTtsHelper` با الزام صریح صدای محلی فارسی (`Voice.isNetworkConnectionRequired() == false`)؛ در نبود صدای محلی، خوانش صوتی غیرفعال شده و فقط متن نمایش داده می‌شود.
  - خواندن کلیپ‌بورد فقط با انتخاب آگاهانهٔ کاربر و مصرف یک‌بارهٔ `EXTRA_AUTO_PASTE` تا چرخش صفحه یا بازگشت به اپ باعث خواندن دوباره نشود.
- **P0.3 — هویت نسخه:**
  - ارتقای نسخه به `1.4.0` (`versionCode 27`) با حفظ شناسه و کلید امضای رسمی در هر دو کانال `direct` (`ir.separ.android`) و `play` (`ir.separ.android.play`).

### امکانات جدید (`v1.4.0`)
- **بررسی ساختاریافتهٔ آرشیوهای XAPK و APKS (`ArchiveInspectRules` + `ApkInspectActivity`):**
  - تشخیص ساختار APK/XAPK/APKS صرفاً از روی محتوای ZIP (نه نام/MIME)، محافظت در برابر Zip Path Traversal، فایل‌های موقت با نام تصادفی UUID و پاک‌سازی کامل در پایان/لغو/خطا.
  - سقف‌های سخت استریمی (۲۵۶ ورودی، ۲۴ عضو APK، ۴۸ MiB هر عضو، ۱۲۸ MiB مجموع، ۲۵ ثانیه، عمق ۱)، دکمهٔ لغو بررسی، تفکیک base/split/variant/sidecar، بررسی سازگاری امضا و گزارش صریح «بررسی ناقص».
- **راهنمای Private DNS در تنظیمات خانواده (`FamilySetupActivity`):**
  - باز کردن مسیر تنظیمات شبکه در API 28+، نمایش «در این نسخه در دسترس نیست» در API 23–27، بدون تغییر خودکار تنظیمات و بدون تحمیل ارائه‌دهنده.
- **تحلیل محلی تنظیمات اتصال در بخش پیشرفته (`VpnConfigRules` + `VpnConfigActivity`):**
  - پشتیبانی آفلاین از `vless://`، `vmess://`، `trojan://` و `ss://` (از متن یا QR) با خروجی ۳بخشی («چه چیزی دیدیم»، «چه چیزی را نمی‌توانیم بررسی کنیم»، «حالا چه کنم») و بدون افشای UUID، رمز یا کلید؛ بدون تماس شبکه یا دریافت لینک اشتراک.
- **پایش وضعیت واقعی، راهنمای اولین اجرا، خودآزمایی و تاریخچهٔ حداقلی:**
  - تفکیک کامل زمان بررسی دستی از سلامت و آخرین موفقیت Job پس‌زمینه (`ThreatMonitorJobService` + `MainActivity` + `SettingsActivity`).
  - اضافه شدن آمار پوشش اسکن در `PermissionsAuditActivity` (قابل‌مشاهده، بررسی‌شده، ردشده، خطادار، مدت و نسخهٔ قواعد).
  - اضافه شدن راهنمای کوتاه قابل رد کردن برای اولین اجرا (`OnboardingActivity`) با نمونهٔ آموزشی `example.invalid`.
  - اضافه شدن خودآزمایی اختیاری بدون آلوده‌سازی آمار واقعی، و تاریخچهٔ حداقلی پیش‌فرض خاموش با انقضای ۳۰روزه، خلاصهٔ هفتگی و حذف فوری (`CheckHistoryRules`).

### اصلاحات کشف‌شده در تست واقعی روی گوشی اندروید ۱۵ (`TECNO POVA 6 Neo`)
- حفظ نتیجهٔ بررسی هنگام چرخش صفحه در `LinkCheckActivity` از طریق `onSaveInstanceState` بدون بازخوانی کلیپ‌بورد و بدون ثبت تکراری تاریخچه.
- اصلاح شرط خط اول خودآزمایی (`SettingsActivity.runSelfTest`) برای ارزیابی دقیق نمونهٔ مصنوعی `example.invalid` همراه با تأیید تمیز ماندن دامنهٔ رسمی `adliran.ir` (قفل‌شده در تست ۳۰۴ هسته).
- اصلاح جهت‌چینی BiDi پاراگراف کارت ۶ (`DNS خصوصی`) در `FamilySetupActivity`.

### اندازهٔ APK نسبت به مبنا (`v1.3.0`)
- `Separ-v1.4.0-direct-release.apk`: **۳۳۰٬۳۶۴ بایت** (۳۲۲٫۶۲ KiB) — تغییر: **`+۲۴٬۵۲۵` بایت** نسبت به مبنای `v1.3.0` (`۳۰۵٬۸۳۹` بایت).
- `Separ-v1.4.0-play-release.apk`: **۳۳۱٬۵۹۶ بایت** (۳۲۳٫۸۲ KiB) — تغییر: **`+۲۴٬۵۰۹` بایت** نسبت به `v1.3.0-play` (`۳۰۷٬۰۸۷` بایت).
- علت عبور جزئی از هدف ۳۰۰ KiB (`۳۰۷٬۲۰۰` بایت): افزودن کنترل‌های امنیتی P0.1/P0.2، پارسر استریمی XAPK/APKS، تحلیلگر محلی ۴ پروتکل اتصال، راهنمای اولین اجرا، خودآزمایی، تاریخچهٔ حداقلی و حفظ کامل هر دو فونت وزیرمتن (`۱۳۶٫۶ KiB` فشرده) بدون حذف هیچ کنترل امنیتی یا دسترس‌پذیری.

---

## [1.3.0] (`versionCode 26`) — 2026-12-19
- بازطراحی کامل رابط کاربری، حالت تاریک خودکار، حالت پدر و مادر (۳ دکمهٔ بزرگ)، ویجت صفحه اصلی، Quick Settings Tile، بررسی QR از تصویر، `ACTION_PROCESS_TEXT`، تشخیص اولیهٔ جعل بانکی، گزارش تغییرات گوشی، `setPersisted(true)` و بررسی واقعی وضعیت اعلان و کانال.

## [1.2.3] (`versionCode 25`) — 2026-12-07
- دفاع در برابر کمپین‌های فیشینگ آذر ۱۴۰۵، بهبود تشخیص برنامه‌های سیستمی با امضای پلتفرم، و فهرست تهدیدات آفلاین `v5`.
