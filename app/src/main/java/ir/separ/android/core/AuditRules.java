package ir.separ.android.core;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Pure-Java rules for assessing app permission combinations and stealth indicators.
 * Compatible with Android API 23+ (no Java 9+ / API 24+ stdlib requirements).
 *
 * Key rules:
 * - Normal single-permission apps (e.g., camera alone) stay in tier 1, never priority tier 2.
 * - High-risk combinations (SMS + Accessibility, SMS + Admin, Accessibility + Admin) are tier 2 ("اول بررسی کن").
 * - Stealth RAT indicator: non-system app with NO launcher icon + sensitive permission (SMS / Accessibility / Admin)
 *   is elevated to tier 2 ("اول بررسی کن") with a clear explanation.
 * - Detects hidden/zero-width characters in app labels (e.g., ZWNJ/ZWSP tricks used to evade Settings search).
 * - Never claims definitive malware detection.
 */
public final class AuditRules {
    public static final String PREFIX = "android.permission.";

    public static final Set<String> SMS = names(
        "READ_SMS", "RECEIVE_SMS", "SEND_SMS", "RECEIVE_MMS", "RECEIVE_WAP_PUSH"
    );
    public static final Set<String> CONTACTS = names("READ_CONTACTS", "WRITE_CONTACTS");
    public static final Set<String> CAMERA = names("CAMERA");
    public static final Set<String> MIC = names("RECORD_AUDIO");
    public static final Set<String> LOCATION = names(
        "ACCESS_COARSE_LOCATION", "ACCESS_FINE_LOCATION", "ACCESS_BACKGROUND_LOCATION"
    );
    public static final Set<String> CALLS = names("READ_CALL_LOG", "WRITE_CALL_LOG");
    public static final Set<String> CALL_CONTROL = names("CALL_PHONE", "ANSWER_PHONE_CALLS");
    public static final Set<String> MEDIA = names(
        "READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE",
        "READ_MEDIA_IMAGES", "READ_MEDIA_VIDEO", "READ_MEDIA_AUDIO",
        "READ_MEDIA_VISUAL_USER_SELECTED"
    );
    public static final Set<String> NFC = names("NFC");

    private AuditRules() {}

    private static Set<String> names(String... names) {
        Set<String> values = new HashSet<>();
        for (String name : names) {
            values.add(PREFIX + name);
        }
        return Collections.unmodifiableSet(values);
    }

    /**
     * Detects invisible/spoofing characters commonly abused by Iranian banking RATs
     * to hide app names from Android Settings search (e.g., ZWSP, Bidi overrides, Braille Blank,
     * trailing/leading/abused ZWNJ, or blank app label).
     *
     * Precision guarantee (anti-false-positive on Persian OEM/localized apps):
     * - Legitimate multi-word Persian labels such as "ساعت‌جهانی و زنگ‌ها" or "به‌روزرسانی برنامه‌ها"
     *   use grammatical ZWNJ between Persian letters and are NOT flagged.
     * - Leading/trailing ZWNJ, doubled ZWNJ, ZWNJ next to spaces or Latin letters, or 2+ ZWNJs
     *   jammed inside a single short word (e.g. "دعو‌ت‌نامه") ARE flagged.
     */
    public static boolean hasSuspiciousHiddenNameChars(String rawLabel) {
        if (rawLabel == null) return false;
        if (rawLabel.trim().isEmpty()) return true;
        return hasHardHiddenNameChars(rawLabel);
    }

    /**
     * Checks strictly for invisible/spoofing characters WITHOUT treating an empty string as suspicious.
     * Used for internal non-exported Activity labels (which legitimate apps often leave empty to hide titles),
     * while still catching invisible spoofing chars (ZWSP, Bidi overrides, Braille Blank, abused ZWNJ) everywhere.
     */
    public static boolean hasHardHiddenNameChars(String rawLabel) {
        if (rawLabel == null || rawLabel.isEmpty()) return false;
        int len = rawLabel.length();
        int wordZwnjCount = 0;
        int wordLetterCount = 0;
        for (int i = 0; i < len; i++) {
            char c = rawLabel.charAt(i);
            // Zero-width space, zero-width joiner, LRM/RLM, BOM, Bidi overrides/isolates,
            // Braille Pattern Blank (U+2800 used by Velora/Vision), Hangul Filler (U+3164)
            if (c == '\u200B' || c == '\u200D' || c == '\u200E' || c == '\u200F'
                || c == '\uFEFF' || c == '\u2800' || c == '\u3164'
                || (c >= '\u202A' && c <= '\u202E')
                || (c >= '\u2066' && c <= '\u2069')) {
                return true;
            }
            if (Character.isWhitespace(c)) {
                if (wordZwnjCount >= 2 && wordLetterCount <= 10) {
                    return true;
                }
                wordZwnjCount = 0;
                wordLetterCount = 0;
                continue;
            }
            if (c == '\u200C') {
                // Leading or trailing ZWNJ (e.g., "دعوت نامه‌")
                if (i == 0 || i == len - 1) {
                    return true;
                }
                char prev = rawLabel.charAt(i - 1);
                char next = rawLabel.charAt(i + 1);
                // Consecutive ZWNJ, ZWNJ adjacent to whitespace, or ZWNJ used inside non-Persian/Arabic script (e.g., "Chro‌me")
                if (prev == '\u200C' || next == '\u200C'
                    || Character.isWhitespace(prev) || Character.isWhitespace(next)
                    || !isArabicOrPersianLetter(prev) || !isArabicOrPersianLetter(next)) {
                    return true;
                }
                wordZwnjCount++;
                if (wordZwnjCount >= 3) {
                    return true;
                }
            } else {
                wordLetterCount++;
            }
        }
        return wordZwnjCount >= 2 && wordLetterCount <= 10;
    }

    private static boolean isArabicOrPersianLetter(char c) {
        return (c >= '\u0600' && c <= '\u06FF') || (c >= '\uFB50' && c <= '\uFDFF') || (c >= '\uFE70' && c <= '\uFEFF');
    }

    /**
     * Detects apps impersonating "سپر" / "Separ" under an unofficial package name.
     */
    public static boolean isSeparImpersonation(String rawLabel, String packageName) {
        if (rawLabel == null || packageName == null) return false;
        if ("ir.separ.android".equals(packageName) || "ir.separ.android.play".equals(packageName)) {
            return false;
        }
        String cleaned = rawLabel
            .replaceAll("[\\p{Cc}\\u200B\\u200C\\u200D\\u200E\\u200F\\uFEFF\\u202A-\\u202E\\u2066-\\u2069]", "")
            .trim()
            .toLowerCase(java.util.Locale.ROOT);
        return cleaned.equals("سپر")
            || cleaned.startsWith("سپر ")
            || cleaned.contains("اپ سپر")
            || cleaned.contains("سپر ضد")
            || cleaned.equals("separ")
            || cleaned.startsWith("separ ");
    }

    /**
     * Detects non-system apps cloaking themselves as "chrome" / "گوگل کروم" under an unofficial package name
     * (observed in Velora/Vision banking trojan launcher cloaking).
     */
    public static boolean isChromeImpersonation(String rawLabel, String packageName) {
        if (rawLabel == null || packageName == null) return false;
        if ("com.android.chrome".equals(packageName) || packageName.startsWith("com.chrome.")) {
            return false;
        }
        String cleaned = cleanLabelForMatch(rawLabel);
        return cleaned.equals("chrome") || cleaned.equals("google chrome") || cleaned.equals("گوگل کروم");
    }

    /**
     * Detects non-system apps impersonating core Android/Google system apps (Google Play, Play Services,
     * Settings, System Update) to hide in the app drawer or trick victims into granting permissions.
     */
    public static boolean isSystemAppImpersonation(String rawLabel, String packageName) {
        if (rawLabel == null || packageName == null) return false;
        String cleaned = cleanLabelForMatch(rawLabel);
        if (cleaned.isEmpty()) return false;
        if (cleaned.equals("google play services") || cleaned.equals("خدمات گوگل پلی")) {
            return !"com.google.android.gms".equals(packageName);
        }
        if (cleaned.equals("google play") || cleaned.equals("google play store")
            || cleaned.equals("play store") || cleaned.equals("فروشگاه play") || cleaned.equals("گوگل پلی")) {
            return !"com.android.vending".equals(packageName);
        }
        if (cleaned.equals("settings") || cleaned.equals("تنظیمات")) {
            return !"com.android.settings".equals(packageName) && !packageName.startsWith("com.miui.")
                && !packageName.startsWith("com.samsung.");
        }
        if (cleaned.equals("system update") || cleaned.equals("android system")
            || cleaned.equals("به روزرسانی سیستم") || cleaned.equals("بروزرسانی سیستم")
            || cleaned.equals("آپدیت سیستم")) {
            return !packageName.startsWith("com.google.android.") && !packageName.startsWith("com.android.")
                && !packageName.startsWith("com.samsung.") && !packageName.startsWith("com.miui.");
        }
        return false;
    }

    /**
     * Detects Chrome-generated WebAPKs (org.chromium.webapk.*) masquerading as Iranian banking,
     * payment, government, or crypto apps — an ESET-documented phishing trick that bypasses
     * Android's "Install unknown apps" warning completely.
     */
    public static boolean isSuspiciousPhishingWebApk(String rawLabel, String packageName) {
        if (rawLabel == null || packageName == null) return false;
        if (!packageName.startsWith("org.chromium.webapk.")) return false;
        String cleaned = cleanLabelForMatch(rawLabel);
        if (cleaned.isEmpty()) return false;
        String[] sensitiveBrands = new String[]{
            "همراه بانک", "بانک ملی", "بانک ملت", "بانک صادرات", "بانک سپه", "بانک تجارت",
            "بانک سامان", "بانک پاسارگاد", "بانک مسکن", "بانک کشاورزی", "بلوبانک", "ویپاد",
            "شاپرک", "ثنا", "عدل ایران", "ابلاغیه", "کالابرگ", "سهام عدالت", "یارانه",
            "نوبیتکس", "رمزینکس", "والکس", "تارا", "سپر",
            "shaparak", "adliran", "blubank", "wepod", "nobitex", "ramzinex", "wallex", "separ"
        };
        for (String token : sensitiveBrands) {
            if (cleaned.contains(token)) return true;
        }
        return false;
    }

    /**
     * Detects non-system apps cloaking themselves as popular Velora/Zirex `changeicon` targets
     * (YouTube, Telegram, Google, Samsung) under unofficial package names.
     */
    public static boolean isPopularAppCloaking(String rawLabel, String packageName) {
        if (rawLabel == null || packageName == null) return false;
        String cleaned = cleanLabelForMatch(rawLabel);
        if (cleaned.isEmpty()) return false;
        String pkg = packageName.trim().toLowerCase(java.util.Locale.ROOT);
        if (cleaned.equals("youtube") || cleaned.equals("یوتیوب")) {
            return !"com.google.android.youtube".equals(pkg)
                && !pkg.startsWith("com.google.android.apps.youtube.");
        }
        if (cleaned.equals("telegram") || cleaned.equals("تلگرام")) {
            return !"org.telegram.messenger".equals(pkg)
                && !"org.telegram.messenger.web".equals(pkg)
                && !"org.telegram.plus".equals(pkg)
                && !"org.thunderdog.challegram".equals(pkg);
        }
        if (cleaned.equals("google") || cleaned.equals("گوگل")) {
            return !"com.google.android.googlequicksearchbox".equals(pkg)
                && !pkg.startsWith("com.google.android.");
        }
        if (cleaned.equals("samsung") || cleaned.equals("سامسونگ") || cleaned.equals("samsung members")) {
            return !pkg.startsWith("com.samsung.") && !pkg.startsWith("com.sec.");
        }
        return false;
    }

    private static String cleanLabelForMatch(String rawLabel) {
        return rawLabel
            .replace('\u064A', '\u06CC')
            .replace('\u0643', '\u06A9')
            .replaceAll("[\\p{Cc}\\u0640\\u200B\\u200C\\u200D\\u200E\\u200F\\uFEFF\\u2800\\u3164\\u202A-\\u202E\\u2066-\\u2069]", "")
            .trim()
            .toLowerCase(java.util.Locale.ROOT);
    }

    public static Assessment assess(
        Set<String> granted,
        boolean accessibilityActive,
        boolean deviceAdminActive,
        boolean overlayDeclared,
        boolean installerDeclared
    ) {
        return assess(granted, accessibilityActive, deviceAdminActive, overlayDeclared, installerDeclared, false, false, false);
    }

    public static Assessment assess(
        Set<String> granted,
        boolean accessibilityActive,
        boolean deviceAdminActive,
        boolean overlayDeclared,
        boolean installerDeclared,
        boolean hiddenLauncherIcon,
        boolean suspiciousNameChars
    ) {
        return assess(granted, accessibilityActive, deviceAdminActive, overlayDeclared, installerDeclared, hiddenLauncherIcon, suspiciousNameChars, false);
    }

    public static Assessment assess(
        Set<String> granted,
        boolean accessibilityActive,
        boolean deviceAdminActive,
        boolean overlayDeclared,
        boolean installerDeclared,
        boolean hiddenLauncherIcon,
        boolean suspiciousNameChars,
        boolean separImpersonation
    ) {
        return assess(granted, accessibilityActive, deviceAdminActive, overlayDeclared, installerDeclared, hiddenLauncherIcon, suspiciousNameChars, separImpersonation, false, false, null, false, false, false);
    }

    public static Assessment assess(
        Set<String> granted,
        boolean accessibilityActive,
        boolean deviceAdminActive,
        boolean overlayDeclared,
        boolean installerDeclared,
        boolean hiddenLauncherIcon,
        boolean suspiciousNameChars,
        boolean separImpersonation,
        boolean chromeImpersonation,
        boolean knownMalwareMatch,
        String knownMalwareDetail,
        boolean suspiciousPackerOrTampering,
        boolean notificationListenerActive,
        boolean notificationListenerDeclared
    ) {
        return assess(
            granted, accessibilityActive, deviceAdminActive, overlayDeclared, installerDeclared,
            hiddenLauncherIcon, suspiciousNameChars, separImpersonation, chromeImpersonation,
            knownMalwareMatch, knownMalwareDetail, suspiciousPackerOrTampering,
            notificationListenerActive, notificationListenerDeclared, false, false
        );
    }

    public static Assessment assess(
        Set<String> granted,
        boolean accessibilityActive,
        boolean deviceAdminActive,
        boolean overlayDeclared,
        boolean installerDeclared,
        boolean hiddenLauncherIcon,
        boolean suspiciousNameChars,
        boolean separImpersonation,
        boolean chromeImpersonation,
        boolean knownMalwareMatch,
        String knownMalwareDetail,
        boolean suspiciousPackerOrTampering,
        boolean notificationListenerActive,
        boolean notificationListenerDeclared,
        boolean systemAppImpersonation,
        boolean accessibilityDeclared
    ) {
        return assess(
            granted, accessibilityActive, deviceAdminActive, overlayDeclared, installerDeclared,
            hiddenLauncherIcon, suspiciousNameChars, separImpersonation, chromeImpersonation,
            knownMalwareMatch, knownMalwareDetail, suspiciousPackerOrTampering,
            notificationListenerActive, notificationListenerDeclared,
            systemAppImpersonation, accessibilityDeclared,
            false, false, false
        );
    }

    public static Assessment assess(
        Set<String> granted,
        boolean accessibilityActive,
        boolean deviceAdminActive,
        boolean overlayDeclared,
        boolean installerDeclared,
        boolean hiddenLauncherIcon,
        boolean suspiciousNameChars,
        boolean separImpersonation,
        boolean chromeImpersonation,
        boolean knownMalwareMatch,
        String knownMalwareDetail,
        boolean suspiciousPackerOrTampering,
        boolean notificationListenerActive,
        boolean notificationListenerDeclared,
        boolean systemAppImpersonation,
        boolean accessibilityDeclared,
        boolean phishingWebApk,
        boolean vpnServiceDeclared,
        boolean nfcHceDeclared
    ) {
        return assess(
            granted, accessibilityActive, deviceAdminActive, overlayDeclared, installerDeclared,
            hiddenLauncherIcon, suspiciousNameChars, separImpersonation, chromeImpersonation,
            knownMalwareMatch, knownMalwareDetail, suspiciousPackerOrTampering,
            notificationListenerActive, notificationListenerDeclared,
            systemAppImpersonation, accessibilityDeclared,
            phishingWebApk, vpnServiceDeclared, nfcHceDeclared,
            null
        );
    }

    public static Assessment assess(
        Set<String> granted,
        boolean accessibilityActive,
        boolean deviceAdminActive,
        boolean overlayDeclared,
        boolean installerDeclared,
        boolean hiddenLauncherIcon,
        boolean suspiciousNameChars,
        boolean separImpersonation,
        boolean chromeImpersonation,
        boolean knownMalwareMatch,
        String knownMalwareDetail,
        boolean suspiciousPackerOrTampering,
        boolean notificationListenerActive,
        boolean notificationListenerDeclared,
        boolean systemAppImpersonation,
        boolean accessibilityDeclared,
        boolean phishingWebApk,
        boolean vpnServiceDeclared,
        boolean nfcHceDeclared,
        BankAppVerifier.Result bankVerification
    ) {
        return assess(
            granted, accessibilityActive, deviceAdminActive, overlayDeclared, installerDeclared,
            hiddenLauncherIcon, suspiciousNameChars, separImpersonation, chromeImpersonation,
            knownMalwareMatch, knownMalwareDetail, suspiciousPackerOrTampering,
            notificationListenerActive, notificationListenerDeclared,
            systemAppImpersonation, accessibilityDeclared,
            phishingWebApk, vpnServiceDeclared, nfcHceDeclared,
            bankVerification,
            false, false, false, null, false
        );
    }

    public static Assessment assess(
        Set<String> granted,
        boolean accessibilityActive,
        boolean deviceAdminActive,
        boolean overlayDeclared,
        boolean installerDeclared,
        boolean hiddenLauncherIcon,
        boolean suspiciousNameChars,
        boolean separImpersonation,
        boolean chromeImpersonation,
        boolean knownMalwareMatch,
        String knownMalwareDetail,
        boolean suspiciousPackerOrTampering,
        boolean notificationListenerActive,
        boolean notificationListenerDeclared,
        boolean systemAppImpersonation,
        boolean accessibilityDeclared,
        boolean phishingWebApk,
        boolean vpnServiceDeclared,
        boolean nfcHceDeclared,
        BankAppVerifier.Result bankVerification,
        boolean popularAppCloak,
        boolean syncAdapterPersistence,
        boolean multiLauncherAliasCloak,
        String structuralMalwareDetail,
        boolean reviewOnlyPackerCue
    ) {
        Set<String> safeGranted = granted == null ? Collections.<String>emptySet() : granted;
        List<String> observed = new ArrayList<>();
        List<String> checks = new ArrayList<>();

        boolean sms = has(safeGranted, SMS);
        boolean calls = has(safeGranted, CALLS);
        boolean callControl = has(safeGranted, CALL_CONTROL);
        boolean contacts = has(safeGranted, CONTACTS);
        boolean camera = has(safeGranted, CAMERA);
        boolean mic = has(safeGranted, MIC);
        boolean location = has(safeGranted, LOCATION);
        boolean backgroundLocation = safeGranted.contains(PREFIX + "ACCESS_BACKGROUND_LOCATION");
        boolean media = has(safeGranted, MEDIA);
        boolean nfc = has(safeGranted, NFC);

        if (knownMalwareMatch) {
            observed.add(
                knownMalwareDetail != null && !knownMalwareDetail.isEmpty()
                    ? "تطبیق با شاخص بدافزار شناخته‌شده: " + knownMalwareDetail
                    : "تطبیق با شناسه یا گواهی امضای بدافزار بانکی شناخته‌شده (Velora / CatX)"
            );
        }
        if (sms) observed.add("دسترسی اعطاشده به پیامک یا پیام چندرسانه‌ای");
        if (safeGranted.contains(PREFIX + "SEND_SMS")) {
            observed.add("مجوز ارسال پیامک از خط شما (SEND_SMS — بدافزار می‌تواند پیامک فیشینگ از سیم‌کارت شما بفرستد)");
        }
        if (accessibilityActive) observed.add("سرویس دسترس‌پذیری در فهرست سرویس‌های فعال دیده شد");
        if (deviceAdminActive) observed.add("مدیر فعال دستگاه");
        if (notificationListenerActive) observed.add("دسترسی فعال به خواندن اعلان‌ها (Notification Listener — قابل سوءاستفاده برای خواندن رمز پویا)");
        if (callControl) observed.add("شماره‌گیری خودکار یا کنترل تماس (CALL_PHONE — قابل سوءاستفاده برای دایورت تماس و کد دستوری USSD)");
        if (calls) observed.add("سابقهٔ تماس");
        if (contacts) observed.add("مخاطبین");
        if (camera) observed.add("دوربین");
        if (mic) observed.add("میکروفون");
        if (backgroundLocation) {
            observed.add("موقعیت مکانی دائمی در پس‌زمینه (Background Location)");
        } else if (location) {
            observed.add("موقعیت مکانی");
        }
        if (media) observed.add("عکس، صدا یا فایل‌ها");
        if (sms && media) {
            observed.add("ترکیب پیامک + گالری عکس (بدافزارهای جدید مثل CatX عکس کارت بانکی و اسکرین‌شات رمزها را از گالری استخراج می‌کنند)");
        }

        if (hiddenLauncherIcon && (sms || accessibilityActive || deviceAdminActive || notificationListenerActive || callControl || media || mic || location)) {
            observed.add("آیکون قابل‌مشاهده در صفحهٔ اصلی ندارد (برنامهٔ پنهان با دسترسی حساس)");
        }
        if (suspiciousNameChars) {
            observed.add("نام برنامه دارای کاراکتر مخفی یا نیم‌فاصلهٔ غیرعادی است (تکنیک رایج برای پنهان شدن در جست‌وجوی تنظیمات)");
        }
        if (separImpersonation) {
            observed.add("هشدار جعل نام: این برنامه نام «سپر» را روی خود گذاشته اما شناسهٔ بستهٔ رسمی سپر نیست!");
        }
        if (chromeImpersonation) {
            observed.add("هشدار جعل نام کروم: این برنامه نام «Chrome» را روی خود گذاشته اما مرورگر رسمی گوگل کروم نیست!");
        }
        if (systemAppImpersonation) {
            observed.add("هشدار جعل برنامهٔ سیستمی: این برنامه نام یک برنامهٔ سیستمی (مثل گوگل پلی، تنظیمات یا آپدیت سیستم) را روی خود گذاشته اما برنامهٔ رسمی نیست!");
        }
        if (phishingWebApk) {
            observed.add("هشدار WebAPK جعلی: این آیکون یک برنامهٔ واقعی نیست؛ یک سایت تحت وب است که به اسم سرویس بانکی/دولتی روی صفحهٔ اصلی نصب شده و ممکن است صفحهٔ فیشینگ باشد!");
        }
        if (suspiciousPackerOrTampering) {
            observed.add(
                structuralMalwareDetail != null && !structuralMalwareDetail.isEmpty()
                    ? structuralMalwareDetail
                    : "ساختار فایل نصبی این برنامه دارای نشانهٔ پکر بدافزار، فایل مخفی با پسوند جعلی (دراپر) یا دستکاری ضدآنالیز ZIP است."
            );
        }
        if (popularAppCloak) {
            observed.add("هشدار استتار آیکون: این برنامه نام یک اپ مشهور (YouTube، Telegram، Google یا Samsung) را روی خود گذاشته اما شناسه بستهٔ رسمی آن نیست (تکنیک changeicon در Velora/Zirex)!");
        }
        if (syncAdapterPersistence && (sms || accessibilityActive || accessibilityDeclared || deviceAdminActive || notificationListenerActive)) {
            observed.add("سرویس ماندگاری پس‌زمینه (SyncAdapter/AccountAuthenticator) در کنار دسترسی پیامک یا دسترس‌پذیری (تکنیک ماندگاری Zirex / دولت‌یار)");
        }
        if (multiLauncherAliasCloak && (sms || accessibilityActive || accessibilityDeclared || deviceAdminActive || notificationListenerActive)) {
            observed.add("تعریف چندین آیکون لانچر هم‌زمان (تکنیک تغییر آیکون برای پنهان‌کاری در Velora/Zirex)");
        }
        if (reviewOnlyPackerCue) {
            checks.add("ساختار پکر/فشرده‌سازی یا دارایی رمزنگاری‌شده در APK دیده شد (به‌تنهایی قطعی نیست؛ همراه با دسترسی حساس پرخطر است)");
        }
        if (nfc && nfcHceDeclared) {
            observed.add("دسترسی NFC همراه با سرویس شبیه‌سازی کارت (HCE — قابل سوءاستفاده در حملات NFC Relay مثل NGate)");
        }
        if (vpnServiceDeclared && (sms || accessibilityActive || accessibilityDeclared || deviceAdminActive || notificationListenerActive)) {
            observed.add("سرویس VPN محلی در کنار دسترسی پیامک/دسترس‌پذیری (ترفند بدافزارهای جدید برای قطع کردن محافظت امنیتی و Play Protect)");
        }

        boolean bankAlert = bankVerification != null && bankVerification.status.isHighRisk;
        if (bankAlert && bankVerification.detailFa != null) {
            observed.add(bankVerification.status.labelFa + ": " + bankVerification.detailFa);
        }

        if (overlayDeclared) {
            checks.add("نمایش روی برنامه‌ها در اطلاعات نصب برنامه اعلام شده");
        }
        if (installerDeclared) {
            checks.add("درخواست نصب برنامه‌های دیگر در اطلاعات نصب برنامه اعلام شده");
        }
        if (notificationListenerDeclared && !notificationListenerActive) {
            checks.add("قابلیت خواندن اعلان‌ها (Notification Listener) در فایل برنامه تعریف شده");
        }
        if (accessibilityDeclared && !accessibilityActive) {
            checks.add("سرویس دسترس‌پذیری (Accessibility) در فایل برنامه تعریف شده (حتی اگر هنوز فعال نشده باشد)");
        }

        boolean classicPriority = (sms && (accessibilityActive || accessibilityDeclared || deviceAdminActive || notificationListenerActive || callControl))
            || (accessibilityActive && (deviceAdminActive || overlayDeclared || installerDeclared || camera || mic || location))
            || (notificationListenerActive && (accessibilityActive || deviceAdminActive));
        boolean spywareComboPriority = (sms && mic && (location || contacts || media))
            || (backgroundLocation && mic && (sms || contacts || media || calls));
        boolean vpnBlindingPriority = vpnServiceDeclared
            && (sms || accessibilityActive || accessibilityDeclared || deviceAdminActive || notificationListenerActive);
        boolean nfcRelayPriority = nfc && nfcHceDeclared
            && (sms || accessibilityActive || accessibilityDeclared || callControl || overlayDeclared || hiddenLauncherIcon);
        boolean stealthPriority = (hiddenLauncherIcon || suspiciousNameChars)
            && (sms || accessibilityActive || accessibilityDeclared || deviceAdminActive || notificationListenerActive || callControl || media || mic || location);
        boolean hasSensitiveForPackerOrCloak = sms || accessibilityActive || accessibilityDeclared
            || deviceAdminActive || notificationListenerActive || overlayDeclared || installerDeclared;
        boolean popularCloakPriority = popularAppCloak
            && (hasSensitiveForPackerOrCloak || hiddenLauncherIcon || multiLauncherAliasCloak
                || suspiciousPackerOrTampering || reviewOnlyPackerCue);
        boolean syncAdapterPriority = syncAdapterPersistence
            && (sms || accessibilityActive || accessibilityDeclared || deviceAdminActive || notificationListenerActive);
        boolean multiAliasPriority = multiLauncherAliasCloak
            && (sms || accessibilityActive || accessibilityDeclared || deviceAdminActive || notificationListenerActive);
        boolean packerWithSensitivePriority = reviewOnlyPackerCue && hasSensitiveForPackerOrCloak;
        boolean priority = knownMalwareMatch
            || bankAlert
            || separImpersonation
            || chromeImpersonation
            || systemAppImpersonation
            || popularCloakPriority
            || phishingWebApk
            || suspiciousPackerOrTampering
            || packerWithSensitivePriority
            || syncAdapterPriority
            || multiAliasPriority
            || classicPriority
            || spywareComboPriority
            || vpnBlindingPriority
            || nfcRelayPriority
            || stealthPriority;

        String reason = null;
        if (knownMalwareMatch) {
            reason = "این برنامه با شناسه بسته یا گواهی امضای بدافزار بانکی شناخته‌شده تطابق دارد؛ هرچه سریع‌تر آن را حذف کن.";
        } else if (bankAlert) {
            reason = bankVerification.detailFa != null ? bankVerification.detailFa : bankVerification.status.labelFa;
        } else if (separImpersonation) {
            reason = "این برنامه خودش را به‌جای «سپر» جا زده اما نسخهٔ رسمی نیست (شناسهٔ بستهٔ غیررسمی).";
        } else if (chromeImpersonation) {
            reason = "این برنامه خودش را به‌جای «گوگل کروم» جا زده اما شناسه بستهٔ رسمی کروم نیست (تکنیک پنهان‌کاری بدافزار Velora).";
        } else if (systemAppImpersonation) {
            reason = "این برنامه غیرسیستمی خودش را به‌جای برنامهٔ سیستمی (گوگل پلی، تنظیمات یا آپدیت سیستم) جا زده است.";
        } else if (phishingWebApk) {
            reason = "این آیکون یک وب‌اپلیکیشن (WebAPK) تحت مرورگر است که به نام سرویس بانکی/دولتی/صرافی روی صفحه نصب شده — روش جدید فیشینگ بدون فایل APK.";
        } else if (popularCloakPriority) {
            reason = "برنامه با نام یک اپ مشهور (YouTube/Telegram/Google/Samsung) استتار کرده و هم‌زمان دسترسی حساس یا رفتار پنهان‌کاری دارد (تکنیک Velora/Zirex).";
        } else if (suspiciousPackerOrTampering) {
            reason = structuralMalwareDetail != null && !structuralMalwareDetail.isEmpty()
                ? structuralMalwareDetail
                : "فایل این برنامه دارای دستکاری ضدآنالیز ZIP، پیلود مخفی با پسوند جعلی (دراپر) یا ساختار پکر بدافزار بانکی است.";
        } else if (packerWithSensitivePriority) {
            reason = "ساختار پکر یا فایل رمزنگاری‌شده در کنار دسترسی حساس (پیامک، دسترس‌پذیری، مدیریت دستگاه، Overlay یا نصب برنامه) دیده شد.";
        } else if (syncAdapterPriority) {
            reason = "ترکیب سرویس ماندگاری SyncAdapter/AccountAuthenticator با دسترسی پیامک یا دسترس‌پذیری دیده شد (تکنیک Zirex / دولت‌یار).";
        } else if (multiAliasPriority) {
            reason = "چندین آیکون لانچر هم‌زمان در کنار دسترسی حساس تعریف شده (تکنیک تغییر آیکون Velora/Zirex).";
        } else if (sms && accessibilityActive && deviceAdminActive) {
            reason = "پیامک، دسترس‌پذیری و مدیریت دستگاه هم‌زمان ثبت شده‌اند.";
        } else if (sms && (accessibilityActive || accessibilityDeclared)) {
            reason = "دسترسی پیامک و سرویس دسترس‌پذیری هم‌زمان در این برنامه ثبت شده‌اند.";
        } else if (sms && deviceAdminActive) {
            reason = "دسترسی پیامک و مدیریت دستگاه هم‌زمان ثبت شده‌اند.";
        } else if (sms && notificationListenerActive) {
            reason = "دسترسی پیامک و خواندن اعلان‌ها هم‌زمان فعال هستند.";
        } else if (sms && callControl) {
            reason = "دسترسی پیامک و شماره‌گیری خودکار (دایورت تماس/USSD) هم‌زمان ثبت شده‌اند (الگوی بدافزارهای بانکی مثل CatX).";
        } else if (accessibilityActive && deviceAdminActive) {
            reason = "دسترس‌پذیری و مدیریت دستگاه هم‌زمان ثبت شده‌اند.";
        } else if (accessibilityActive && overlayDeclared) {
            reason = "سرویس دسترس‌پذیری همراه با نمایش روی برنامه‌ها (Overlay) ثبت شده — الگوی فیلترشکن‌ها و اتوکلیکرهای مخرب برای سرقت رمز بانکی و کیف‌پول.";
        } else if (accessibilityActive && installerDeclared) {
            reason = "سرویس دسترس‌پذیری همراه با مجوز نصب برنامه ثبت شده — قابلیت نصب خودکار بدافزار بدون اجازهٔ کاربر.";
        } else if (accessibilityActive && (camera || mic || location)) {
            reason = "سرویس دسترس‌پذیری همراه با دوربین، میکروفون یا موقعیت مکانی فعال است (الگوی جاسوس‌افزارهایی مثل TZRat).";
        } else if (notificationListenerActive && (accessibilityActive || deviceAdminActive)) {
            reason = "خواندن اعلان‌ها همراه با دسترس‌پذیری یا مدیریت دستگاه فعال است.";
        } else if (spywareComboPriority) {
            reason = "ترکیب دسترسی‌های جاسوسی (شنود میکروفون، موقعیت مکانی و پیامک/مخاطبین/فایل‌ها) هم‌زمان فعال است — الگوی جاسوس‌افزارهای اندرویدی.";
        } else if (vpnBlindingPriority) {
            reason = "سرویس VPN محلی در کنار دسترسی پیامک/دسترس‌پذیری ثبت شده — ترفند بدافزارهای جدید برای قطع کردن محافظت امنیتی گوشی.";
        } else if (nfcRelayPriority) {
            reason = "دسترسی NFC و شبیه‌سازی کارت (HCE) در کنار دسترسی‌های حساس ثبت شده — الگوی حملات NFC Relay (مانند NGate).";
        } else if (stealthPriority) {
            reason = "برنامه نام مخفی یا بدون آیکون دارد و هم‌زمان دسترسی حساس (پیامک، میکروفون، موقعیت مکانی، گالری، تماس، اعلان‌ها یا دسترس‌پذیری) گرفته است.";
        }

        int tier = priority ? 2 : (!observed.isEmpty() || !checks.isEmpty() ? 1 : 0);
        return new Assessment(
            tier,
            observed,
            checks,
            reason,
            sms,
            calls || callControl || contacts,
            accessibilityActive || accessibilityDeclared || deviceAdminActive || notificationListenerActive || notificationListenerDeclared,
            camera || mic || location,
            media,
            bankAlert
        );
    }

    private static boolean has(Set<String> actual, Set<String> group) {
        return !Collections.disjoint(actual, group);
    }

    public static final class Assessment {
        public final int tier; // 2 = High/Red, 1 = Medium/Amber, 0 = Low/Safe/Green
        public final List<String> observed;
        public final List<String> checks;
        public final String reason;
        public final boolean hasSms;
        public final boolean hasCallsOrContacts;
        public final boolean hasAccessibilityOrAdmin;
        public final boolean hasCameraMicLocation;
        public final boolean hasMedia;
        public final boolean hasBankAlert;

        public Assessment(
            int tier,
            List<String> observed,
            List<String> checks,
            String reason,
            boolean hasSms,
            boolean hasCallsOrContacts,
            boolean hasAccessibilityOrAdmin,
            boolean hasCameraMicLocation,
            boolean hasMedia
        ) {
            this(tier, observed, checks, reason, hasSms, hasCallsOrContacts, hasAccessibilityOrAdmin, hasCameraMicLocation, hasMedia, false);
        }

        public Assessment(
            int tier,
            List<String> observed,
            List<String> checks,
            String reason,
            boolean hasSms,
            boolean hasCallsOrContacts,
            boolean hasAccessibilityOrAdmin,
            boolean hasCameraMicLocation,
            boolean hasMedia,
            boolean hasBankAlert
        ) {
            this.tier = tier;
            this.observed = Collections.unmodifiableList(new ArrayList<>(observed));
            this.checks = Collections.unmodifiableList(new ArrayList<>(checks));
            this.reason = reason;
            this.hasSms = hasSms;
            this.hasCallsOrContacts = hasCallsOrContacts;
            this.hasAccessibilityOrAdmin = hasAccessibilityOrAdmin;
            this.hasCameraMicLocation = hasCameraMicLocation;
            this.hasMedia = hasMedia;
            this.hasBankAlert = hasBankAlert;
        }
    }
}
