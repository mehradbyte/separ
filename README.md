# سپر (Separ) — اپ اندروید متن‌باز ضد فیشینگ برای کاربران ایران

نسخهٔ رسمی فعلی: **`1.2.0`** (`versionCode 22`) · دانلود و پشتیبانی در تلگرام: [@SeparSupport_bot](https://t.me/SeparSupport_bot)  
پشتیبانی سازگار با نسخه‌های اندروید: **`minSdk 23` (اندروید ۶ مارشمالو) تا `targetSdk 35` (اندروید ۱۵)** — گوشی‌های قدیمی و ارزان‌قیمت ایران کاملاً پوشش داده می‌شوند و گوشی‌های جدیدتر بدون هیچ محدودیتی از امکانات کامل اندروید ۸ تا ۱۵ و Auto Blocker سامسونگ استفاده می‌کنند.

---

## قابلیت‌های نسخهٔ `1.0.0`

1. **سازگاری هوشمند بر اساس نسخهٔ اندروید (`API 23–35`) و برندهای بازار ایران:**
   - **اندروید ۶ و ۷ (`API 23–25`):** پشتیبانی از کلید سراسری «منابع ناشناس» (`Settings.Secure.INSTALL_NON_MARKET_APPS`) با قابلیت تأیید واقعی (`تأیید شده`).
   - **اندروید ۸ تا ۱۵ (`API 26–35`):** مسیر کامل مجزا برای هر برنامه (`ACTION_MANAGE_UNKNOWN_APP_SOURCES`) + راهنمای ویژهٔ **Auto Blocker سامسونگ** روی API 34+ (جهت برعکس کلید و هشدار اثر روی بازار/مایکت).
   - **برندهای تحت پوشش:** سامسونگ، شیائومی/ردمی/پوکو، هوآوی/آنر، **ریلمی/اوپو/وان‌پلاس**، **تکنو/اینفینیکس** و اندروید عمومی.
2. **راه‌اندازی سادهٔ حفاظت و دسترسی سریع (`ProtectionSetupActivity`):**
   - انتخاب «فروشگاه‌های منتخب» (Google Play، کافه‌بازار، مایکت).
   - اسکن پویای همهٔ برنامه‌های غیرسیستمی دارای `REQUEST_INSTALL_PACKAGES` (مرورگرها، پیام‌رسان‌ها، شاد، زاپیا، شیر ایت و فایل‌منیجرهای شخص ثالث) به‌جز فروشگاه‌های منتخب.
   - فهرست سریع برای بستن و تأیید یکجا، دکمهٔ «از قبل خاموش است»، وضعیت صادقانه (`تأیید شده` / `طبق تأیید شما` / `نیاز به بررسی`) و راهنمای به‌روزرسانی امن خودِ سپر.
3. **«بررسی با سپر» برای لینک، پیام و شماره فرستنده (`LinkCheckActivity`):**
   - ثبت‌شده در منوی اشتراک‌گذاری (`ACTION_SEND`, `text/plain`) + ورود دستی + فیلد اختیاری **شماره فرستندهٔ پیامک** (`09xx`).
   - پخش صوتی اختیاری (TTS فارسی) + دکمهٔ **ارسال این نتیجه برای فرد مورداعتماد**.
   - خروجی ۳ حالتی: **«خطر شناخته‌شده»**، **«نشانه برای بررسی»** و **«تأیید نشده»**.
4. **بررسی فایل نصبی APK پیش از نصب (`ApkInspectActivity`):**
   - از طریق منوی اشتراک‌گذاری مستقیم روی فایل (`ACTION_SEND`) یا انتخاب‌گر فایل (`ACTION_OPEN_DOCUMENT`) بدون نیاز به مجوز حافظه.
   - محاسبهٔ SHA-256، بررسی مجوزهای پیامک/نصب/Overlay، تشخیص نام‌های دارای کاراکتر مخفی (ZWNJ/ZWSP)، تشخیص جعل اسم «سپر»، الگوی پکر مشکوک (`classes.dex` کوچک در کنار `.so`) و دکمهٔ ارسال گزارش برای فرد مورداعتماد.
5. **بررسی امنیت گوشی (`PermissionsAuditActivity` و `DeviceAudit`):**
   - رنگ‌بندی و مرتب‌سازی ۳ سطحی (**قرمز پرریسک**، **زرد متوسط**، **سبز کم‌خطر**) با فیلترهای دسترسی و جست‌وجو + تشخیص بدافزارهای بدون آیکون، نام‌های مخفی و جعل «سپر» + ارسال مشخصات برنامه برای مشورت.
6. **ایمن‌سازی ۲ دقیقه‌ای گوشی خانواده (`FamilySetupActivity`) و تله‌های رایج در ایران (`ScamExamplesActivity`) + اقدام فوری (`EmergencyHelpActivity`).**
7. **پشتیبان‌گیری و انتقال تنظیمات آفلاین به نسخهٔ جدید (کلیپ‌بورد) و امضای رسمی Release با متغیرهای محیطی.**

---

## فهرست مجوزها و دلیل هرکدام

| مجوز / قابلیت | نسخهٔ `play` (کم‌دسترسی) | نسخهٔ `direct` (مستقیم / بازار / مایکت / F-Droid) | دلیل |
|---|---|---|---|
| `INTERNET` | **ندارد** | **ندارد** | تحلیل پایه کاملاً آفلاین است. |
| `READ_SMS` / `RECEIVE_SMS` / `SEND_SMS` | **ندارد** | **ندارد** | پیامک‌ها خوانده نمی‌شوند. |
| `READ_EXTERNAL_STORAGE` | **ندارد** | **ندارد** | بررسی APK از `ACTION_OPEN_DOCUMENT` (SAF) استفاده می‌کند. |
| `REQUEST_INSTALL_PACKAGES` | **ندارد** | **ندارد** | سپر خودش نصب‌کننده نیست تا سطح حمله کوچک بماند. |
| `BIND_ACCESSIBILITY_SERVICE` / `BIND_VPN_SERVICE` | **ندارد** | **ندارد** | نه سرویس دسترس‌پذیری دارد و نه VPN را اشغال می‌کند. |
| `QUERY_ALL_PACKAGES` | **ندارد** (`<queries>` محدود) | **دارد** | در نسخهٔ مستقیم برای بررسی کامل دسترسی همهٔ برنامه‌ها؛ در `play` حذف شده و محدودیت پوشش در UI گزارش می‌شود. |
| `android:allowBackup="false"` | **فعال** | **فعال** | جلوگیری از بکاپ ابری تنظیمات محلی. |

---

## مجوز انتشار و اصالت نسخه (GNU GPLv3)

- **مجوز کد منبع:** این پروژه تحت مجوز آزاد **GNU General Public License v3.0 (GPLv3)** منتشر شده است ([`LICENSE`](LICENSE)). هرگونه تغییر یا توزیع مجدد کد باید به‌صورت متن‌باز و تحت همین مجوز منتشر شود.
- **اصالت نسخه و نام تجاری:** شناسه‌های رسمی پروژه `ir.separ.android` و `ir.separ.android.play` هستند و جزئیات سیاست نام/برند و روش راستی‌آزمایی امضا در [`SECURITY_AND_AUTHENTICITY.md`](SECURITY_AND_AUTHENTICITY.md) آمده است.
- **اثرانگشت گواهی امضای رسمی (`Release Certificate SHA-256`):**  
  `34:2A:BF:24:A8:0B:81:B5:55:74:D1:03:25:0D:B0:31:3F:28:46:42:9B:B4:86:F1:31:C0:7B:B6:22:07:64:AA`

---

## دستور ساخت و اجرای آزمون‌ها

```powershell
# ۱. اجرای آزمون‌های واحد هسته روی JDK 17+
javac -encoding UTF-8 -Xlint:all -d .\build-test `
  app\src\main\java\ir\separ\android\core\AuditRules.java `
  app\src\main\java\ir\separ\android\core\VerifiedServices.java `
  app\src\main\java\ir\separ\android\core\OfflineThreatList.java `
  app\src\main\java\ir\separ\android\core\LinkAnalyzer.java `
  app\src\main\java\ir\separ\android\core\OemGuidance.java `
  app\src\main\java\ir\separ\android\core\ProtectionSetupModel.java `
  tests\SeparCoreTests.java
java -cp .\build-test ir.separ.android.core.SeparCoreTests

# ۲. ساخت APKها (نیازمند JDK 17+، Android SDK 35 و Gradle 8.11.1+)
gradle :app:assembleDirectDebug :app:assemblePlayDebug

# ۳. ساخت نسخهٔ رسمی Release (با تنظیم متغیرهای محیطی کلید امضا)
# SEPAR_KEYSTORE_PATH, SEPAR_KEYSTORE_PASSWORD, SEPAR_KEY_ALIAS, SEPAR_KEY_PASSWORD
gradle :app:assembleDirectRelease :app:assemblePlayRelease
```

راهنمای بدون نیاز به نصب اپ در [`docs/SETUP_GUIDE_NO_APP.md`](docs/SETUP_GUIDE_NO_APP.md) قرار دارد.

---

## مشارکت‌کنندگان (Contributors & Acknowledgments)

- **[@mehradbyte](https://github.com/mehradbyte)** — ایده‌پرداز، هدایت محصول، تست میدانی، تحلیل تهدیدهای بومی و انتشار
- **Antigravity (Google DeepMind)** — طراحی معماری، توسعهٔ کد هسته و اندروید، تست‌های خودکار و زیرساخت انتشار
- **OpenAI Codex / GPT** — بازبینی امنیتی و فیدبک ممیزی کد

هرگونه بررسی امنیتی، گزارش باگ یا Pull Request از سوی جامعهٔ برنامه‌نویسان و متخصصان امنیت استقبال می‌شود.
