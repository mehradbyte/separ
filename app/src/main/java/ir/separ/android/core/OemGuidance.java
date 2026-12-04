package ir.separ.android.core;

import java.util.Locale;

/**
 * Pure-Java OEM & Android-version guidance for Unknown App Sources and Samsung Auto Blocker.
 *
 * Adaptive OS support:
 * - Android 6.0–7.1 (API 23–25): legacy global "Unknown sources" toggle in Security settings
 *   (no per-app toggle exists on Android < 8.0).
 * - Android 8.0–15+ (API 26–35): full modern per-app ACTION_MANAGE_UNKNOWN_APP_SOURCES flow.
 * - Samsung Android 14+ (API 34+): additional Auto Blocker guidance (inverted toggle + local store warning).
 * - Covers Iranian-market OEMs: Samsung, Xiaomi/Redmi/POCO, Huawei/Honor, Realme/OPPO/OnePlus, Tecno/Infinix, Generic.
 */
public final class OemGuidance {

    public enum Vendor {
        SAMSUNG("سامسونگ (One UI)"),
        XIAOMI("شیائومی / ردمی / پوکو (MIUI / HyperOS)"),
        HUAWEI_HONOR("هوآوی / آنر (EMUI / MagicOS)"),
        REALME_OPPO("ریلمی / اوپو / وان‌پلاس (ColorOS)"),
        TECNO_INFINIX("تکنو / اینفینیکس (HiOS / XOS)"),
        GENERIC("اندروید عمومی");

        public final String displayNameFa;

        Vendor(String displayNameFa) {
            this.displayNameFa = displayNameFa;
        }
    }

    public static final class Guide {
        public final Vendor vendor;
        public final boolean usesLegacyGlobalUnknownSources;
        public final boolean mayHaveSamsungAutoBlocker;
        public final String unknownSourcesManualPathFa;
        public final String unknownSourcesStepHintFa;
        public final String autoBlockerSummaryFa;
        public final String autoBlockerPathFa;
        public final String autoBlockerStoreWarningFa;
        public final String greyedOutHelpFa;

        public Guide(
            Vendor vendor,
            boolean usesLegacyGlobalUnknownSources,
            boolean mayHaveSamsungAutoBlocker,
            String unknownSourcesManualPathFa,
            String unknownSourcesStepHintFa,
            String autoBlockerSummaryFa,
            String autoBlockerPathFa,
            String autoBlockerStoreWarningFa,
            String greyedOutHelpFa
        ) {
            this.vendor = vendor;
            this.usesLegacyGlobalUnknownSources = usesLegacyGlobalUnknownSources;
            this.mayHaveSamsungAutoBlocker = mayHaveSamsungAutoBlocker;
            this.unknownSourcesManualPathFa = unknownSourcesManualPathFa;
            this.unknownSourcesStepHintFa = unknownSourcesStepHintFa;
            this.autoBlockerSummaryFa = autoBlockerSummaryFa;
            this.autoBlockerPathFa = autoBlockerPathFa;
            this.autoBlockerStoreWarningFa = autoBlockerStoreWarningFa;
            this.greyedOutHelpFa = greyedOutHelpFa;
        }
    }

    private OemGuidance() {}

    public static Vendor detectVendor(String manufacturer, String brand) {
        String combined = ((manufacturer == null ? "" : manufacturer) + " "
            + (brand == null ? "" : brand)).toLowerCase(Locale.ROOT);
        if (combined.contains("samsung")) return Vendor.SAMSUNG;
        if (combined.contains("xiaomi") || combined.contains("redmi") || combined.contains("poco")) {
            return Vendor.XIAOMI;
        }
        if (combined.contains("huawei") || combined.contains("honor")) {
            return Vendor.HUAWEI_HONOR;
        }
        if (combined.contains("realme") || combined.contains("oppo") || combined.contains("oneplus")) {
            return Vendor.REALME_OPPO;
        }
        if (combined.contains("tecno") || combined.contains("infinix")) {
            return Vendor.TECNO_INFINIX;
        }
        return Vendor.GENERIC;
    }

    public static Guide forDevice(String manufacturer, String brand, int sdkInt) {
        Vendor vendor = detectVendor(manufacturer, brand);
        boolean legacyGlobal = sdkInt > 0 && sdkInt < 26;
        boolean autoBlockerLikely = (vendor == Vendor.SAMSUNG) && (sdkInt >= 34 || sdkInt <= 0);

        if (legacyGlobal) {
            return new Guide(
                vendor,
                true,
                false,
                "تنظیمات ← امنیت (Security) یا قفل صفحه و امنیت ← منابع ناشناس (Unknown sources)",
                "در اندروید ۶ و ۷ یک کلید کلی به نام «منابع ناشناس» وجود دارد (تنظیم جداگانه برای هر برنامه ندارد). خاموش کردن آن جلوی نصب بدافزار از مرورگر و پیام‌رسان‌ها را می‌گیرد. توجه: اگر از بازار یا مایکت استفاده می‌کنی، فقط موقع به‌روزرسانی آن فروشگاه موقتاً روشن کن و بلافاصله دوباره خاموش کن.",
                "",
                "",
                "",
                "اگر کلید «منابع ناشناس» خاکستری بود، ممکن است سیاست امنیتی دستگاه یا کنترل والدین آن را قفل کرده باشد. در نوار جست‌وجوی تنظیمات عبارت «منابع ناشناس» یا «Unknown sources» را جست‌وجو کن."
            );
        }

        switch (vendor) {
            case SAMSUNG:
                return new Guide(
                    Vendor.SAMSUNG,
                    false,
                    autoBlockerLikely,
                    "تنظیمات ← برنامه‌ها (Apps) ← منوی سه‌نقطه بالا ← دسترسی ویژه (Special access) ← نصب برنامه‌های ناشناس (Install unknown apps)",
                    "در صفحهٔ هر مرورگر، پیام‌رسان یا فایل‌منیجر، کلید «اجازه از این منبع» باید خاموش (خاکستری/چپ) باشد. این کار جلوی نصب برنامه از لینک را می‌گیرد؛ ممکن است دانلود فایل همچنان انجام شود.",
                    "در گوشی‌های سامسونگ جدید، گزینهٔ «مسدودکنندهٔ خودکار» (Auto Blocker) وجود دارد. جهت این کلید برعکس صفحهٔ قبلی است: اینجا روشن کردن کلید محافظت را فعال می‌کند. سپر خودش این تنظیم را تغییر نمی‌دهد.",
                    "تنظیمات ← امنیت و حریم خصوصی (Security and privacy) ← مسدودکنندهٔ خودکار (Auto Blocker)",
                    "توجه مهم: روشن بودن Auto Blocker ممکن است نصب یا به‌روزرسانی برخی فروشگاه‌های داخلی مثل بازار یا مایکت را هم محدود کند. اگر از فروشگاه داخلی استفاده می‌کنی، قبل از تکیه بر آن، یک بار به‌روزرسانی فروشگاه منتخبت را امتحان کن.",
                    "اگر کلید «اجازه از این منبع» خاکستری و غیرقابل تغییر بود: ۱) ممکن است «مسدودکنندهٔ خودکار» سامسونگ روشن باشد (که خودش جلوی نصب از منابع ناشناس را می‌گیرد)، ۲) یا کنترل والدین / حساب کاری روی گوشی فعال باشد."
                );

            case XIAOMI:
                return new Guide(
                    Vendor.XIAOMI,
                    false,
                    false,
                    "تنظیمات ← حفاظت از حریم خصوصی (یا برنامه‌ها) ← مجوزهای ویژه ← نصب برنامه‌های ناشناس (Install unknown apps)",
                    "روی نام مرورگر، پیام‌رسان یا مدیریت فایل بزن و کلید «اجازه از این منبع» را خاموش کن. خاموش بودن این کلید جلوی نصب برنامه را می‌گیرد (اگرچه دانلود فایل ممکن است همچنان انجام شود).",
                    "",
                    "",
                    "",
                    "اگر صفحهٔ مستقیم باز نشد یا کلید پیدا نشد: در نوار جست‌وجوی بالای تنظیمات گوشی عبارت «منابع ناشناس» یا «unknown apps» را جست‌وجو کن."
                );

            case HUAWEI_HONOR:
                return new Guide(
                    Vendor.HUAWEI_HONOR,
                    false,
                    false,
                    "تنظیمات ← امنیت (Security) ← تنظیمات بیشتر ← نصب برنامه‌ها از منابع خارجی (Install apps from external sources)",
                    "برای مرورگر، پیام‌رسان‌ها و مدیریت فایل، گزینهٔ «اجازهٔ نصب برنامه» را خاموش کن. فقط فروشگاه منتخبی که خودت انتخاب کرده‌ای روشن بماند.",
                    "",
                    "",
                    "",
                    "در برخی مدل‌های هوآوی و آنر، نام گزینه «منابع خارجی» است. اگر گزینه خاکستری بود، وضعیت کنترل والدین یا مدیر دستگاه را بررسی کن."
                );

            case REALME_OPPO:
                return new Guide(
                    Vendor.REALME_OPPO,
                    false,
                    false,
                    "تنظیمات ← برنامه‌ها (Apps) ← دسترسی ویژه به برنامه‌ها ← نصب منابع ناشناس (Install unknown apps)",
                    "در گوشی‌های ریلمی/اوپو، برای مرورگر، پیام‌رسان‌ها و فایل‌منیجر کلید «اجازه از این منبع» را خاموش کن و فقط فروشگاه منتخبت را مجاز بگذار.",
                    "",
                    "",
                    "",
                    "در رابط کاربری ColorOS/Realme UI اگر صفحهٔ مستقیم باز نشد، در جست‌وجوی تنظیمات عبارت «منابع ناشناس» یا «Install unknown» را بزن."
                );

            case TECNO_INFINIX:
                return new Guide(
                    Vendor.TECNO_INFINIX,
                    false,
                    false,
                    "تنظیمات ← مدیریت برنامه‌ها (App Management) ← دسترسی ویژه (Special app access) ← نصب برنامه‌های ناشناس",
                    "در گوشی‌های تکنو/اینفینیکس برای مرورگر، پیام‌رسان‌ها و مدیریت فایل کلید «اجازه از این منبع» را خاموش کن.",
                    "",
                    "",
                    "",
                    "در HiOS/XOS اگر صفحهٔ مستقیم باز نشد، از بخش «مدیریت برنامه‌ها ← دسترسی ویژه» وارد شو."
                );

            case GENERIC:
            default:
                return new Guide(
                    Vendor.GENERIC,
                    false,
                    false,
                    "تنظیمات ← برنامه‌ها (Apps) ← دسترسی ویژه به برنامه‌ها (Special app access) ← نصب برنامه‌های ناشناس (Install unknown apps)",
                    "برای هر مرورگر، پیام‌رسان و فایل‌منیجر، کلید «اجازه از این منبع» را خاموش کن. این تنظیم نصب را محدود می‌کند؛ دانلود فایل ممکن است همچنان انجام شود.",
                    "",
                    "",
                    "",
                    "اگر میان‌بر مستقیم روی مدل گوشی تو کار نکرد، در نوار جست‌وجوی تنظیمات عبارت «نصب برنامه‌های ناشناس» یا «Install unknown apps» را بنویس."
                );
        }
    }
}
