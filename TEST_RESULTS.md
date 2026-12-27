# TEST_RESULTS — نتایج آزمون‌ها و وضعیت پذیرش نسخهٔ `1.5.1` (`versionCode 29`)

تاریخ آخرین اجرا: `2026-12-28`  
محیط ساخت: Windows x86_64 · JDK `17.0.21.1+2` · Gradle `8.11.1` · Android SDK `compileSdk 35` · Build-Tools `35.0.0`  
وضعیت دستگاه واقعی اندروید (`adb devices`): **متصل نبود (`List of devices attached` خالی)** — تست زنده روی گوشی در نسخهٔ `1.5.1` اجرا نشد (آخرین تست زندهٔ کامل مربوط به `v1.5.0` روی `TECNO LI6` است).

## ۰. نتایج بیلد و آزمون نسخهٔ `1.5.1` (`versionCode 29`, همگام‌سازی `hregy/malvora@b3aeca01`)

| آزمون | دستور / ابزار | نتیجه | مدرک / جزئیات |
|---|---|---|---|
| کامپایل هسته + تست‌ها + آزمایشگاه تهاجمی | `javac -encoding UTF-8 -Xlint:all` | **PASS** | ۰ خطا، ۰ هشدار |
| مجموعهٔ تست واحد و رگرسیون هسته | `java ir.separ.android.core.SeparCoreTests` | **PASS** | **`319/319` PASS** (`+4` تست جدید `v1.5.1`: `remotenewspider.shop`، `81.168.119.37`، پکیج‌های جدید و حذف `fox.com`/`s.com`) |
| آزمایشگاه تهاجمی | `MalvoraAdversarialLab --mode verify` | **PASS** | **`attacks_detected=26/26`, `attacks_missed=0/26`, `benign_ok=11/11`, `false_positives=0/11`** |
| ساخت Release امضاشده (`direct` فقط) | `gradle :app:assembleDirectRelease` | **PASS** | `BUILD SUCCESSFUL in 42s` (شامل `lintVitalDirectRelease` و R8) |
| بررسی مجوزهای Manifest خروجی | `aapt2 dump badging` | **PASS** | `versionCode='29'`, `versionName='1.5.1'`, `minSdkVersion='23'`, `targetSdkVersion='35'`؛ فقط `QUERY_ALL_PACKAGES`, `POST_NOTIFICATIONS`, `RECEIVE_BOOT_COMPLETED` |
| بررسی امضای APK | `apksigner verify --verbose --print-certs` | **PASS** | `Verifies` (`v1=true`, `v2=true`, `v3=false`) · Signer SHA-256: `342abf24a80b81b55574d103250db0313f2846429bb486f131c07bb6220764aa` (RSA 4096) |
| خروجی نهایی | `Separ-v1.5.1-direct-release.apk` | **PASS** | **`357,036` بایت (`348.67 KiB`)** · `SHA-256: 550b338bfdce903c2e5190fa62d60460e5a2e82f95da688e4d5fc443be946294` |
| تست زنده روی گوشی واقعی | `adb devices -l` | **SKIPPED** | دستگاهی متصل نبود |

---

## آرشیو نتایج نسخهٔ `1.5.0` (`versionCode 28`)

تاریخ آخرین اجرا: `2026-12-24`  
محیط ساخت: Windows x86_64 · JDK `17.0.21.1+2` · Gradle `8.11.1` · Android SDK `compileSdk 35` · Build-Tools `35.0.0`  
وضعیت دستگاه واقعی اندروید (`adb devices`): **`115662548N000329` (`TECNO LI6`, Android 15 / API 35) — تست کامل زنده اجرا شد.**  
وضعیت مجازی‌سازی سخت‌افزاری میزبان برای Emulator: **`VirtualizationFirmwareEnabled = False`** (و بدون `emulator` / `system-images` در SDK). بنابراین آزمایشگاه تهاجمی به‌صورت **۱۰۰٪ ایزوله، امن و آفلاین در جاوای خالص (`tests/MalvoraAdversarialLab.java`)** اجرا شده و هیچ بدافزار واقعی روی سیستم کاربر اجرا نشده است.

> **اصل شفافیت:** نتایج JVM، آزمایشگاه شبیه‌سازی تهاجمی، بیلد رسمی و تست واقعی روی گوشی `TECNO LI6` (اندروید ۱۵) همگی با مدرک واقعی تفکیک و ثبت شده‌اند.

---

## ۱. آزمون‌های خودکار اجراشده روی JVM و ابزارهای رسمی بیلد (`v1.5.0`)

| آزمون | دستور / ابزار | نتیجه | مدرک / جزئیات |
|---|---|---|---|
| کامپایل هسته + تست‌ها + آزمایشگاه تهاجمی | `javac -encoding UTF-8 -Xlint:all` | **PASS** | ۰ خطا، ۰ هشدار در تمام کلاس‌های `core.*`، `SeparCoreTests.java` و `MalvoraAdversarialLab.java` |
| مجموعهٔ تست واحد و رگرسیون هسته | `java ir.separ.android.core.SeparCoreTests` | **PASS** | **۳۱۵ از ۳۱۵ تست پاس شد** (شامل تمام تست‌های P0 و قفل رگرسیون Pass 1 + Pass 2 MALVORA) |
| آزمایشگاه تهاجمی — مبنای `v1.4.0` (قبل، ۱۸ حملهٔ دور اول) | `MalvoraAdversarialLab --mode baseline` | **0/18 شناسایی** | `attacks_detected=0/18`, `attacks_missed=18/18`, `benign_ok=6/6`, `false_positives=0/6` *(در `A01` پرچم `fakeEnc` گرفته شد ولی کانفیگ DEFLATED رمزگشایی نشد)* |
| آزمایشگاه تهاجمی — نسخهٔ `v1.5.0` (Pass 1 + Pass 2 + اصلاحات QA واقعی) | `MalvoraAdversarialLab --mode verify` | **PASS (26/26 + 11/11)** | **`attacks_detected=26/26`, `attacks_missed=0/26`, `benign_ok=11/11`, `false_positives=0/11`** |
| ابزار تولید آپدیت هفتگی | `tools/malvora_to_sepr.py` | **PASS** | تولید `376` رکورد تمیز (`180` دامنه، `34` بسته، `162` هش APK، `47,029` بایت) با محافظت `baambank.ir` *(تأیید رمزنگاری `SEPR_PAYLOAD_VERIFY=PASS` در Pass 1)* |
| ساخت Release امضاشده (`direct` فقط) | `gradle assembleDirectRelease` | **PASS** | بیلد موفق با R8 minify + shrinkResources در ۲۰ ثانیه |
| Android Lint کانال `direct` | `gradle lintVitalDirectRelease` | **PASS** | بدون خطای Vital Lint |
| بررسی مجوزهای Manifest خروجی | `aapt2 dump permissions` | **PASS** | فقط `QUERY_ALL_PACKAGES`, `POST_NOTIFICATIONS`, `RECEIVE_BOOT_COMPLETED` (بدون `INTERNET`, `SMS`, `CAMERA`, `STORAGE`, `VPN`, `ACCESSIBILITY`, `OVERLAY`, `PHONE_STATE`) |
| بررسی امضای APK | `apksigner verify --verbose --print-certs` | **PASS** | معتبر (`v1=true`, `v2=true`, `v3=true`) · Signer SHA-256: `342abf24a80b81b55574d103250db0313f2846429bb486f131c07bb6220764aa` (RSA 4096) |

---

## ۲. فایل خروجی رسمی نسخهٔ `1.5.0` (فقط کانال `direct`)

| فایل | شناسه بسته | نسخه / کد | حجم دقیق | اختلاف با `1.4.0-direct` (`330,364 B`) | SHA-256 |
|---|---|---|---|---|---|
| `Separ-v1.5.0-direct-release.apk` | `ir.separ.android` | `1.5.0` / `28` | **۳۶۲٬۵۴۰ بایت** (`354.04 KiB`) | `+32,176 B` (`+31.42 KiB`) | `d4b6503ef1c0531af190812d8fe8785de5b2b081ec1e0deee5958064ef0d4253` |

---

## ۳. کارنامهٔ دقیق آزمایشگاه تهاجمی (`v1.4.0` در برابر `v1.5.0`)

| شناسه | تکنیک شبیه‌سازی‌شده (منبع: MALVORA / Webamooz) | مبنای `v1.4.0` | `v1.5.0` | مدرک کلیدی در `v1.5.0` |
|---|---|---|---|---|
| `A01` | کانفیگ Velora `dd.txt`/`ddv.txt` رمز‌شده (`AES-256-CTR` + `DEFLATED` + `fakeEnc`) | MISSED *(بدون رمزگشایی)* | **DETECTED** | `c2=c2[.]example[.]invalid, vpnC2=vpn-c2[.]example[.]invalid` |
| `A02` | هم‌پوشانی هدرهای ZIP (`zip_overlap_trick`) | MISSED | **DETECTED** | `parsed=true, highRisk=true, overlap=true` |
| `A03` | `SignatureKiller` / `assets/origin.apk` | MISSED | **DETECTED** | `highRisk=true, sigKiller=true` |
| `A04` | فایل `DEX` پنهان‌شده با `XOR` تک‌بایتی (`0x5A`) در `assets/` | MISSED | **DETECTED** | `highRisk=true, xorAsset=true` |
| `A05` | دارایی رمزنگاری‌شدهٔ کوچک (`42 KB`) کنار stub `DEX` (`22 KB`) | MISSED | **DETECTED** | `highRisk=true, smallStub=true` |
| `A06` | شناسهٔ پروژهٔ Firebase مخرب داخل `resources.arsc` | MISSED | **DETECTED** | `highRisk=true, firebase=fucker-eea7a` |
| `A07` | دراپر Velora (`app_config.cfg` + `state-filter.proto` + `libnova*.so`) | MISSED | **DETECTED** | `family=Velora/Vision` |
| `A08` | بدافزار `funytun` (`zzconf_payload.bin`) | MISSED | **DETECTED** | `family=funytun` |
| `A09` | بدافزار `Lebeka` (`anywheresoftware.b4a` + `url.txt`/`port.txt`) | MISSED | **DETECTED** | `family=Lebeka` |
| `A10` | بیلدر `CatX` (`gallerycatx` + `/Received.php`) | MISSED | **DETECTED** | `family=CatX` |
| `A11` | بدافزار `Zirex` (`com/zirex/`, `ZirexAppCore`, `emulator_score`) | MISSED | **DETECTED** | `family=Zirex` |
| `A12` | بدافزار `Spider RAT` (`com.spider.legend`, `/data/*/rat/*/`) | MISSED | **DETECTED** | `family=Spider RAT` |
| `A13` | کتابخانهٔ پکر `libjiagu.so` همراه با `READ_SMS` | MISSED | **DETECTED** | `reviewCue=true, tier=2` |
| `A14` | استتار `changeicon` (`YouTube`/`تلگرام`/`Google`/`Samsung`) + بستهٔ تکراری بیلدر | MISSED | **DETECTED** | `cloak=true, pkgHit=true, tier=2` |
| `A15` | ماندگاری `SyncAdapter` همراه با `READ_SMS` | MISSED | **DETECTED** | `tier=2` |
| `A16` | پیامک سرقت آفلاین (`ꜰ:` / `ꜱ:`) و فرمان `vpndomain` | MISSED | **DETECTED** | `r1=REVIEW_SIGNS, r2=REVIEW_SIGNS` |
| `A17` | لینک‌های خام `.space` و `.lol` + `/Received.php` + طعمه‌های آذر ۱۴۰۵ | MISSED | **DETECTED** | `r1=KNOWN_DANGER, r2=KNOWN_DANGER, r3=REVIEW_SIGNS` |
| `A18` | کیف‌پول‌های TRON و TON کلاهبرداری در لینک و QR | MISSED | **DETECTED** | `tron=KNOWN_DANGER, tonQr=KNOWN_DANGER` |
| `A19` | فرار Multidex (`Zirex` داخل `classes2.dex`) | *(Pass 2)* | **DETECTED** | `family=Zirex, totalDex=102000` |
| `A20` | کتابخانهٔ جعلی `.so` حاوی `DEX` خام (فاقد ELF) | *(Pass 2)* | **DETECTED** | `spoofed=lib/arm64-v8a/libhelper.so` |
| `A21` | دراپر خارج از `assets/` و `res/raw/` (`res/drawable/stage2.apk`) | *(Pass 2)* | **DETECTED** | `dropper=res/drawable/stage2.apk` |
| `A22` | سرقت پیامک فارسی از طریق ربات تلگرام (شناخته‌شده + عمومی `malvora.yar`) | *(Pass 2)* | **DETECTED** | `knownBot=Telegram-Exfil-Bot, generic=Persian-Telegram-SMS-Stealer` |
| `A23` | شمارهٔ عددی FCM (`284874448559`) و `mrherodot-cd996` در `resources.arsc` | *(Pass 2)* | **DETECTED** | `fb1=284874448559, fb2=mrherodot-cd996` |
| `A24` | سرور IPv4 مخرب (`103.77.224.22`, `159.223.209.173`) در لینک و VPN | *(Pass 2)* | **DETECTED** | `link=KNOWN_DANGER, vpn=HIGH_RISK` |
| `A25` | لینک Velora دارای ZWSP (`mcir.yt/g\u200B/app.apk`)، `.skin` و `/botup/index.php` | *(Pass 2)* | **DETECTED** | `r1=KNOWN_DANGER, r2=KNOWN_DANGER, r3=REVIEW_SIGNS` |
| `A26` | `DexClassLoader` + ضدانالیز + `RECEIVE_SMS` + اسکن خام با `fakeEnc` | *(Pass 2)* | **DETECTED** | `dyn=true, anti=true, reviewCue=true, tier=2, rawComp=null` |
| `B01` | اپ سالم پک‌شده (الگوی `Delfan` — بدون دسترسی حساس) | CLEAN_OK | **CLEAN_OK** | `highRisk=false, tier=1` |
| `B02` | اپ سالم گوگل‌پلی با `libpairipcore.so` | CLEAN_OK | **CLEAN_OK** | `highRisk=false, reviewCue=false` |
| `B03` | بسته‌های رسمی YouTube / Telegram / Chrome / Google / Samsung | CLEAN_OK | **CLEAN_OK** | `noFalseCloak=true` |
| `B04` | اپ سالم با `SyncAdapter` بدون SMS/Accessibility | CLEAN_OK | **CLEAN_OK** | `tier=0` |
| `B05` | آدرس‌های رسمی `bitpin.ir`, `tetherland.com`, `adliran.ir` | CLEAN_OK | **CLEAN_OK** | `evidence=0` |
| `B06` | APK سالم با PNG و فونت TTF معتبر | CLEAN_OK | **CLEAN_OK** | `highRisk=false` |
| `B07` | اپ سالم Multidex (`classes.dex` کوچک `18 KB` + `classes2.dex` بزرگ `400 KB` + ELF سالم) | *(Pass 2)* | **CLEAN_OK** | `totalDex=418000, tiny=false, highRisk=false` |
| `B08` | اپ بانکی سالم با `DexClassLoader` + ضددیباگ بدون مجوز حساس + `baambank.ir` رسمی | *(Pass 2)* | **CLEAN_OK** | `highRisk=false, tier=1, baamEvidence=0` |
| `B09` | پروفایل ART (`baseline.prof` با هدر `pro\0`) و `assets/juspay/*.jsa` | *(QA واقعی)* | **CLEAN_OK** | `highRisk=false, reviewCue=false` |
| `B10` | ماژول‌های `assets/audience_network/classes.dex` و `assets/chimera-modules/pgs_release.apk` در اپ‌های کامل | *(QA واقعی)* | **CLEAN_OK** | `metaDropper=null, chimeraDropper=null` |
| `B11` | ضد-فرار: فایل رمزنگاری‌شده به اسم `baseline.prof` بدون هدر `pro\0` کنار stub DEX | *(QA واقعی)* | **DETECTED** | `highRisk=true, smallEnc=assets/dexopt/baseline.prof` |

---

## ۴. نتایج تست زنده روی گوشی واقعی (`TECNO LI6` · Android 15 / API 35)

| کد | آزمون | وضعیت | مدرک / خروجی ثبت‌شده |
|---|---|---|---|
| `T0` | نصب `adb install -r` + بررسی مجوزهای نصب‌شده | **PASS** | `versionCode=28`, `versionName=1.5.0` · فقط ۳ مجوز (`QUERY_ALL_PACKAGES`, `POST_NOTIFICATIONS`, `RECEIVE_BOOT_COMPLETED`) |
| `T1` | اجرای `MainActivity` (شروع سرد) | **PASS** | `TotalTime: 727ms` (اول) / `847ms` (بازنصب) · کارت وضعیت زنده و دکمه‌ها سالم |
| `T2` | بررسی کامل امنیت گوشی (`PermissionsAuditActivity`) روی ۴۹۱ بسته (۱۵۳ برنامهٔ کاربر، ۳۳۸ سیستمی ردشده) | **PASS (پس از اصلاح)** | قبل از اصلاح: `26` قرمز / `48` زرد / `79` سبز (`31,425ms`). بعد از اصلاح: **`5` قرمز / `51` زرد / `97` سبز (`30,547ms` · قواعد `2026.12.24-v7`)**! تمامی هشدارهای کاذب (`Bazaar`, `Mi Store`, `Divar`, `MAX`, `Google Play Games`, `Glow Hockey`, `ADM`, `Busuu`, `CamScanner`, `Cisco`, `RAR`, `Reddit`) برطرف شدند؛ شکار واقعی `Memrise` (`assets/SignatureKiller/origin.apk`) حفظ شد. *(نکتهٔ بهینه‌سازی آینده: زمان ~۳۰.۵ ثانیه عمدتاً ناشی از IPCهای `PackageManager` در ۱۵۳ برنامه است و در نسخهٔ بعدی قابل کاهش خواهد بود.)* |
| `T3a` | `LinkCheckActivity` — IPv4 مخرب (`http://103.77.224.22/Received.php`) | **PASS** | «این لینک را باز نکن» + تطبیق آدرس IP با فهرست سرورهای بدافزار |
| `T3b` | `LinkCheckActivity` — فرمان پیامکی (`19lJT vpndomain evil.example.invalid`) | **PASS** | «با احتیاط بررسی کن» + `الگوی فرمان پیامکی کنترل بدافزار (SMS C2 / vpndomain)` |
| `T3c` | `LinkCheckActivity` — کیف‌پول TRON (`TWehmuU4DZAmHWLYkK7QC2rFY999yiCU6j`) | **PASS** | «این لینک را باز نکن» + `کیف پول رمزارز ثبت‌شده در شبکهٔ کلاهبرداری (TRON)` |
| `T3d` | `LinkCheckActivity` — دامنه‌های جدید (`mcir.yt/g/app.apk` و `kooro.skin`) | **PASS** | «این لینک را باز نکن» + تطبیق `mcir.yt` + `.apk` + `.yt` |
| `T3e` | `LinkCheckActivity` — دامنهٔ رسمی بانک ملی (`https://baambank.ir/login`) | **PASS** | «نشانهٔ خطر شناخته‌شده‌ای دیده نشد» + تطبیق رسمی بانک ملی ایران (۰ هشدار کاذب) |
| `T4` | `ScamExamplesActivity` — کارت ۵ (آذر/دی ۱۴۰۵) + اجرای نمونه | **PASS** | نمایش کارت ۵ و باز شدن `LinkCheckActivity` روی `tarhim-demo.example.invalid/app.apk` («با احتیاط بررسی کن») |
| `T5` | `EmergencyHelpActivity` — تیک «فایل یا برنامه‌ای نصب کردم» | **PASS** | نمایش قدم حالت هواپیما (Airplane Mode)، صندوق `Sent` (`ꜰ:` / `ꜱ:`) و هشدار ۴۸ صرافی رمزارز |
| `T6a/b` | `SettingsActivity` — نسخه، منبع `MALVORA` و خودآزمایی (Self-Test) | **PASS** | نمایش `1.5.0 (کد 28 · direct)` + `MALVORA / Webamooz` + `لینک: ✓ موفق`، `QR: ✓ موفق`، `دیتابیس (388 مورد): ✓ موفق`، `اعلان آزمایشی: ✓`، `Job: پایدار پس از ری‌استارت` |
| `T6c` | `VpnConfigActivity` — IPv4 مخرب داخل `vless://...@159.223.209.173:443` | **PASS** | «نشانهٔ پرخطر در تنظیمات» + `159[.]223[.]209[.]173` + Velora/Vision (بدون افشای UUID) |
| `T7` | `ApkInspectActivity` — انتخاب‌گر SAF | **PASS** | باز شدن تمیز `com.google.android.documentsui.picker.PickActivity` و بازگشت امن بدون مجوز حافظه |
| `LOG` | بررسی `adb logcat -d` | **PASS** | **`ZERO_CRASHES_ZERO_ANRS`** (صفر کرش، صفر ANR، صفر استثنای کنترل‌نشده) |
