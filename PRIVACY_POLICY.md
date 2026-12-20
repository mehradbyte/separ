# Privacy Policy — Separ (`سپر`)

**Effective Date:** December 20, 2026  
**Packages:** `ir.separ.android.play` (Google Play) and `ir.separ.android` (Direct / Open Source)  
**Developer:** MehradByte (`https://github.com/mehradbyte/separ`)

---

## English

### 1. Zero Data Collection & 100% Offline Architecture
**Separ (`سپر`) does not collect, transmit, store off-device, sell, or share any personal or sensitive user data.**

- Separ **does not request the `INTERNET` permission** (`android.permission.INTERNET` is completely absent from the app manifest). The app is technically incapable of opening network connections or uploading any data to any server.
- Separ includes **no ads, no analytics SDKs, no crash-reporting telemetry, no tracking pixels, and no user accounts**.

### 2. Permissions Used (Google Play Edition — `ir.separ.android.play`)
The Google Play edition requests only two minimal permissions:
- **`POST_NOTIFICATIONS` (optional):** Used strictly to show local on-device security notifications (such as periodic check warnings or user-initiated self-test notifications). Users can deny or disable this at any time.
- **`RECEIVE_BOOT_COMPLETED`:** Used strictly so Android's `JobScheduler` preserves the local periodic check schedule (`setPersisted(true)`) after device reboot.

Separ does **not** request `INTERNET`, `QUERY_ALL_PACKAGES` (Play edition), `READ_SMS`, `RECEIVE_SMS`, `CAMERA`, `READ_EXTERNAL_STORAGE`, `BIND_ACCESSIBILITY_SERVICE`, `BIND_VPN_SERVICE`, `SYSTEM_ALERT_WINDOW`, or `READ_PHONE_STATE`.

### 3. On-Device Processing Only
- **Link, SMS, QR Code, File (`APK`/`XAPK`/`APKS`), and Connection Config Checks:** All analysis happens strictly locally on your device. Files and images are opened only when explicitly selected by the user through the Android System Picker (Storage Access Framework) or Android Share Sheet. Temporary extracted archive data is stored in private app cache and deleted immediately after inspection.
- **Voice Reading (TTS):** Uses strictly local offline Persian voices when available on the device and refuses cloud/network voices.
- **Optional Minimal History:** Disabled by default. When explicitly enabled by the user, only non-identifying metadata (timestamp, category, severity level, generic reason code, rules version) is stored locally with 30-day automatic expiry and 1-tap instant deletion. Raw SMS text, URLs, phone numbers, Wi-Fi passwords, VPN secrets, or personal app lists are **never** stored.
- **Sharing Results:** Reports are shared with a trusted contact only when the user explicitly taps the Share button and confirms via Android's system share sheet.

### 4. Children's Privacy
Separ does not knowingly collect any personal information from anyone, including children under 13, because it collects zero data.

### 5. Contact
For privacy or security questions, open an issue at [github.com/mehradbyte/separ](https://github.com/mehradbyte/separ) or contact `@SeparSupport_bot` on Telegram.

---

## فارسی (سیاست حفظ حریم خصوصی سپر)

- **سپر هیچ دادهٔ شخصی یا غیرشخصی را جمع‌آوری، ارسال، ذخیرهٔ ابری یا با شخص ثالثی به اشتراک نمی‌گذارد.**
- سپر اصلاً **مجوز اینترنت (`INTERNET`) ندارد** و از نظر فنی امکان ارسال هیچ اطلاعاتی به هیچ سروری را ندارد. هیچ تبلیغ، تحلیل‌گر (Analytics)، تله‌متری یا حساب کاربری در برنامه وجود ندارد.
- نسخهٔ گوگل‌پلی (`ir.separ.android.play`) صرفاً دو مجوز حداقلی دارد: `POST_NOTIFICATIONS` (اختیاری برای اعلان محلی هشدار) و `RECEIVE_BOOT_COMPLETED` (برای حفظ زمان‌بندی پایش پس از ری‌استارت). مجوزهای پیامک، دوربین، گالری، حافظه، دسترس‌پذیری، VPN و `QUERY_ALL_PACKAGES` در این نسخه وجود ندارند.
- تمام بررسی‌های پیام، لینک، QR، فایل نصبی (`APK`/`XAPK`/`APKS`) و تنظیمات اتصال صرفاً به‌صورت آفلاین روی گوشی انجام می‌شود و فایل‌های موقت بلافاصله پاک می‌شوند.
- تاریخچهٔ حداقلی به‌طور پیش‌فرض خاموش است و حتی در صورت فعال‌سازی دستی کاربر، هرگز متن پیامک، لینک، شماره تلفن، رمز وای‌فای یا کلیدهای اتصال را ذخیره نمی‌کند و با یک لمس قابل پاک‌سازی کامل است.
