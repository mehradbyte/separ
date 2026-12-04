package ir.separ.android.core;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Pure-Java model for Simple Protection Setup ("راه‌اندازی سادهٔ حفاظت"):
 * - Adaptive across Android 6–7 (API 23–25 legacy global toggle) and Android 8–15 (API 26–35 per-app toggle).
 * - Selected Stores ("فروشگاه‌های منتخب"): Google Play, Cafe Bazaar, Myket.
 * - Safe self-update guidance for Separ itself (solving the non-Play-Store update problem without weakening security).
 */
public final class ProtectionSetupModel {

    public enum Status {
        VERIFIED("بسته طبق بررسی سیستم"),
        USER_CONFIRMED("طبق گفتهٔ شما بسته است"),
        NEEDS_REVIEW("نیاز به بررسی");

        public final String labelFa;

        Status(String labelFa) {
            this.labelFa = labelFa;
        }
    }

    public enum SourceCategory {
        BROWSER("مرورگر"),
        MESSENGER("پیام‌رسان"),
        FILE_MANAGER("مدیریت فایل / انتقال فایل"),
        OTHER_INSTALLER("برنامهٔ دارای مجوز نصب");

        public final String labelFa;

        SourceCategory(String labelFa) {
            this.labelFa = labelFa;
        }
    }

    public static final class StoreOption {
        public final String packageName;
        public final String nameFa;
        public final String noteFa;

        public StoreOption(String packageName, String nameFa, String noteFa) {
            this.packageName = packageName;
            this.nameFa = nameFa;
            this.noteFa = noteFa;
        }
    }

    public static final class TargetSource {
        public final String packageName;
        public final String defaultNameFa;
        public final SourceCategory category;

        public TargetSource(String packageName, String defaultNameFa, SourceCategory category) {
            this.packageName = packageName;
            this.defaultNameFa = defaultNameFa;
            this.category = category;
        }
    }

    public static final class Summary {
        public final int totalTargets;
        public final int verifiedCount;
        public final int userConfirmedCount;
        public final int needsReviewCount;
        public final Status overallStatus;

        public Summary(int totalTargets, int verifiedCount, int userConfirmedCount, int needsReviewCount, Status overallStatus) {
            this.totalTargets = totalTargets;
            this.verifiedCount = verifiedCount;
            this.userConfirmedCount = userConfirmedCount;
            this.needsReviewCount = needsReviewCount;
            this.overallStatus = overallStatus;
        }
    }

    public static final List<StoreOption> SELECTED_STORES = Collections.unmodifiableList(Arrays.asList(
        new StoreOption(
            "com.android.vending",
            "گوگل پلی (Google Play)",
            "فروشگاه رسمی اندروید روی اغلب گوشی‌ها."
        ),
        new StoreOption(
            "com.farsitel.bazaar",
            "کافه‌بازار",
            "برای نصب و به‌روزرسانی برنامه‌های ایرانی (برنامه‌های نصب‌شده از آن همچنان توسط سپر بررسی می‌شوند)."
        ),
        new StoreOption(
            "ir.mservices.market",
            "مایکت",
            "برای نصب و به‌روزرسانی برنامه‌های ایرانی (برنامه‌های نصب‌شده از آن همچنان توسط سپر بررسی می‌شوند)."
        )
    ));

    /**
     * Returns official pre-installed OEM store candidate(s) matching the detected phone manufacturer.
     * IMPORTANT: The Android UI layer MUST ALSO verify that the candidate package is actually installed
     * AND cryptographically signed as a genuine system/OEM package before presenting or auto-allowing it
     * (preventing attackers from spoofing OEM store package names on other devices).
     */
    public static List<StoreOption> oemStoresForVendor(OemGuidance.Vendor vendor) {
        if (vendor == null) return Collections.emptyList();
        switch (vendor) {
            case SAMSUNG:
                return Collections.singletonList(new StoreOption(
                    "com.sec.android.app.samsungapps",
                    "گلکسی استور (Galaxy Store)",
                    "فروشگاه رسمی سامسونگ برای به‌روزرسانی برنامه‌های خود گوشی (برنامه‌های نصب‌شده از آن همچنان توسط سپر بررسی می‌شوند)."
                ));
            case XIAOMI:
                return Collections.unmodifiableList(Arrays.asList(
                    new StoreOption(
                        "com.xiaomi.mipicks",
                        "فروشگاه شیائومی (GetApps)",
                        "فروشگاه رسمی شیائومی برای به‌روزرسانی برنامه‌های خود گوشی (برنامه‌های نصب‌شده از آن همچنان توسط سپر بررسی می‌شوند)."
                    ),
                    new StoreOption(
                        "com.xiaomi.market",
                        "فروشگاه شیائومی (Mi Market)",
                        "فروشگاه رسمی شیائومی برای به‌روزرسانی برنامه‌های خود گوشی (برنامه‌های نصب‌شده از آن همچنان توسط سپر بررسی می‌شوند)."
                    )
                ));
            case HUAWEI_HONOR:
                return Collections.unmodifiableList(Arrays.asList(
                    new StoreOption(
                        "com.huawei.appmarket",
                        "اپ‌گالری هوآوی (AppGallery)",
                        "فروشگاه رسمی هوآوی برای نصب و به‌روزرسانی برنامه‌های گوشی (همچنان توسط سپر بررسی می‌شوند)."
                    ),
                    new StoreOption(
                        "com.hihonor.appmarket",
                        "فروشگاه رسمی آنر (Honor App Market)",
                        "فروشگاه رسمی آنر برای نصب و به‌روزرسانی برنامه‌های گوشی (همچنان توسط سپر بررسی می‌شوند)."
                    )
                ));
            case REALME_OPPO:
                return Collections.singletonList(new StoreOption(
                    "com.heytap.market",
                    "فروشگاه رسمی اوپو / ریلمی (App Market)",
                    "فروشگاه رسمی سازندهٔ گوشی (برنامه‌های نصب‌شده از آن همچنان توسط سپر بررسی می‌شوند)."
                ));
            default:
                return Collections.emptyList();
        }
    }

    public static final List<TargetSource> RISKY_INSTALL_SOURCES = Collections.unmodifiableList(Arrays.asList(
        new TargetSource("com.android.chrome", "گوگل کروم (Chrome)", SourceCategory.BROWSER),
        new TargetSource("com.sec.android.app.sbrowser", "مرورگر سامسونگ", SourceCategory.BROWSER),
        new TargetSource("com.mi.globalbrowser", "مرورگر شیائومی (Mi Browser)", SourceCategory.BROWSER),
        new TargetSource("org.mozilla.firefox", "فایرفاکس (Firefox)", SourceCategory.BROWSER),
        new TargetSource("com.microsoft.emmx", "اج (Edge)", SourceCategory.BROWSER),
        new TargetSource("com.opera.browser", "اپرا (Opera)", SourceCategory.BROWSER),
        new TargetSource("com.whatsapp", "واتساپ", SourceCategory.MESSENGER),
        new TargetSource("org.telegram.messenger", "تلگرام", SourceCategory.MESSENGER),
        new TargetSource("org.thunderdog.challegram", "تلگرام ایکس", SourceCategory.MESSENGER),
        new TargetSource("ir.eitaa.messenger", "ایتا", SourceCategory.MESSENGER),
        new TargetSource("ir.nasim", "بله", SourceCategory.MESSENGER),
        new TargetSource("ir.resaneh1.iptv", "روبیکا", SourceCategory.MESSENGER),
        new TargetSource("mobi.mmdt.ottplus", "سروش‌پلاس", SourceCategory.MESSENGER),
        new TargetSource("com.iGap.iGap", "آی‌گپ", SourceCategory.MESSENGER),
        new TargetSource("ir.medu.shad", "شاد (Shad)", SourceCategory.MESSENGER),
        new TargetSource("com.google.android.apps.nbu.files", "فایل‌های گوگل (Files)", SourceCategory.FILE_MANAGER),
        new TargetSource("com.sec.android.app.myfiles", "فایل‌های من سامسونگ", SourceCategory.FILE_MANAGER),
        new TargetSource("com.mi.android.globalFileexplorer", "مدیریت فایل شیائومی", SourceCategory.FILE_MANAGER),
        new TargetSource("ru.zdevs.zarchiver", "ZArchiver", SourceCategory.FILE_MANAGER),
        new TargetSource("com.dewmobile.kuaiya.play", "زاپیا (Zapya)", SourceCategory.FILE_MANAGER),
        new TargetSource("com.dewmobile.kuaiya", "زاپیا (Zapya)", SourceCategory.FILE_MANAGER),
        new TargetSource("com.lenovo.anyshare.gps", "شیر ایت (SHAREit)", SourceCategory.FILE_MANAGER),
        new TargetSource("cn.xender", "زندر (Xender)", SourceCategory.FILE_MANAGER),
        new TargetSource("pl.solidexplorer2", "Solid Explorer", SourceCategory.FILE_MANAGER),
        new TargetSource("com.cxinventor.file.explorer", "CX File Explorer", SourceCategory.FILE_MANAGER)
    ));

    private ProtectionSetupModel() {}

    /**
     * On Android 6–7 (API 23–25), Settings.Secure.INSTALL_NON_MARKET_APPS exposes the real global toggle state.
     * Only when the OS itself confirms it is OFF do we report VERIFIED.
     */
    public static Status statusFromLegacyGlobalSetting(boolean unknownSourcesDisabled) {
        return unknownSourcesDisabled ? Status.VERIFIED : Status.NEEDS_REVIEW;
    }

    /**
     * On Android 8+ (API 26+), opening Settings alone NEVER upgrades status to VERIFIED or USER_CONFIRMED.
     */
    public static Status statusAfterOpeningSettingsOnly(Status previous) {
        return previous == Status.VERIFIED ? Status.VERIFIED : Status.NEEDS_REVIEW;
    }

    /**
     * Explicit user attestation after returning from Settings produces USER_CONFIRMED, never VERIFIED.
     */
    public static Status statusAfterUserConfirmation(boolean userSaysDisabled) {
        return userSaysDisabled ? Status.USER_CONFIRMED : Status.NEEDS_REVIEW;
    }

    /**
     * Combines a live AppOps probe with persisted attestation on Android 8+:
     * - TRUE (MODE_IGNORED/ERRORED) -> VERIFIED
     * - FALSE (MODE_ALLOWED) -> NEEDS_REVIEW (overrides any prior confirmation!)
     * - null (MODE_DEFAULT or restricted probe) -> preserves USER_CONFIRMED only;
     *   NEVER retains a stale VERIFIED status when the live OS check could not confirm it.
     */
    public static Status statusFromAppOpsProbe(Boolean osDisabled, Status storedStatus) {
        if (Boolean.TRUE.equals(osDisabled)) {
            return Status.VERIFIED;
        }
        if (Boolean.FALSE.equals(osDisabled)) {
            return Status.NEEDS_REVIEW;
        }
        return storedStatus == Status.USER_CONFIRMED ? Status.USER_CONFIRMED : Status.NEEDS_REVIEW;
    }

    /**
     * Returns an accurate headline distinguishing all 3 setup outcomes (including mixed OS + user states).
     */
    public static String dashboardHeadlineFa(Summary summary) {
        if (summary == null || summary.totalTargets == 0) {
            return "وضعیت: نیاز به بررسی";
        }
        if (summary.overallStatus == Status.VERIFIED) {
            return "وضعیت: بسته طبق بررسی سیستم (" + summary.verifiedCount + " از " + summary.totalTargets + " برنامه)";
        }
        if (summary.overallStatus == Status.USER_CONFIRMED) {
            if (summary.verifiedCount > 0) {
                return "وضعیت: بسته (" + summary.verifiedCount + " بررسی سیستم · "
                    + summary.userConfirmedCount + " طبق گفتهٔ شما)";
            }
            return "وضعیت: طبق گفتهٔ شما بسته است (" + summary.userConfirmedCount + " از " + summary.totalTargets + " برنامه)";
        }
        return "وضعیت: نیاز به بررسی (" + summary.needsReviewCount + " برنامه باقی‌مانده)";
    }

    /**
     * Computes honest summary across installed target sources (API 23 safe — no Map.getOrDefault).
     */
    public static Summary summarize(List<String> installedTargetPackages, Map<String, Status> statuses) {
        if (installedTargetPackages == null || installedTargetPackages.isEmpty()) {
            return new Summary(0, 0, 0, 0, Status.NEEDS_REVIEW);
        }
        int verified = 0;
        int userConfirmed = 0;
        int needsReview = 0;
        for (String pkg : installedTargetPackages) {
            Status st = statuses == null ? null : statuses.get(pkg);
            if (st == null) st = Status.NEEDS_REVIEW;
            if (st == Status.VERIFIED) verified++;
            else if (st == Status.USER_CONFIRMED) userConfirmed++;
            else needsReview++;
        }
        Status overall;
        if (needsReview > 0) {
            overall = Status.NEEDS_REVIEW;
        } else if (verified == installedTargetPackages.size()) {
            overall = Status.VERIFIED;
        } else {
            overall = Status.USER_CONFIRMED;
        }
        return new Summary(installedTargetPackages.size(), verified, userConfirmed, needsReview, overall);
    }

    public static String storePolicySummaryFa(Set<String> selectedStorePackages, boolean samsungAutoBlockerLikely) {
        StringBuilder sb = new StringBuilder();
        sb.append("سیاست «فروشگاه‌های منتخب»: نصب از مرورگرها، پیام‌رسان‌ها و مدیریت فایل خاموش می‌ماند، ")
          .append("و فقط فروشگاه‌هایی که خودت انتخاب کرده‌ای برای نصب و به‌روزرسانی برنامه‌ها استفاده می‌شوند.\n");
        if (selectedStorePackages != null && (selectedStorePackages.contains("com.farsitel.bazaar")
            || selectedStorePackages.contains("ir.mservices.market"))) {
            sb.append("• اگر بازار یا مایکت را انتخاب کرده‌ای، بعد از بستن مرورگرها و پیام‌رسان‌ها، یک بار به‌روزرسانی یک برنامهٔ عادی را در همان فروشگاه امتحان کن.\n");
            if (samsungAutoBlockerLikely) {
                sb.append("• توجه سامسونگ: اگر Auto Blocker روشن باشد، ممکن است نصب یا به‌روزرسانی از بازار یا مایکت را محدود کند.\n");
            }
        }
        sb.append("• عملکرد واقعی به مدل گوشی، نسخهٔ اندروید و نحوهٔ نصب فروشگاه بستگی دارد؛ سپر قفل سراسری یا کارکرد همهٔ فروشگاه‌ها روی همهٔ دستگاه‌ها را تضمین نمی‌کند.");
        return sb.toString();
    }

    /**
     * Explains cleanly how users can update Separ itself even when Separ is not on Google Play,
     * without leaving Chrome/Telegram/File Manager permanently open.
     */
    public static String safeSelfUpdateGuidanceFa(Set<String> selectedStorePackages, boolean isLegacyAndroid) {
        boolean hasLocalStore = selectedStorePackages != null
            && (selectedStorePackages.contains("com.farsitel.bazaar")
                || selectedStorePackages.contains("ir.mservices.market"));

        StringBuilder sb = new StringBuilder();
        sb.append("چطور خودِ «سپر» را بعداً به‌روزرسانی کنم؟\n");
        if (hasLocalStore && !isLegacyAndroid) {
            sb.append("۱. بهترین و راحت‌ترین روش: اگر سپر را از کافه‌بازار، مایکت یا F-Droid نصب کرده‌ای، از همان فروشگاه منتخب به‌روزرسانی کن — هیچ نیازی به باز کردن اجازهٔ مرورگر یا پیام‌رسان نیست.\n");
        } else {
            sb.append("۱. بهترین روش: نصب و به‌روزرسانی سپر از فروشگاه منتخب (کافه‌بازار، مایکت یا F-Droid) است تا نیازی به تغییر تنظیمات نباشد.\n");
        }
        sb.append("۲. اگر فایل نصبی سپر را مستقیم از صفحهٔ رسمی پروژه (GitHub) دانلود می‌کنی:\n")
          .append("   • ابتدا اثرانگشت امضای نسخهٔ رسمی را چک کن.\n")
          .append("   • فقط برای همان یک لحظه، اجازهٔ نصب را برای فایل‌منیجر (یا روی اندروید ۶ و ۷ کلید منابع ناشناس) روشن کن.\n")
          .append("   • نسخهٔ جدید سپر را نصب کن و بلافاصله دوباره آن کلید را خاموش کن.\n")
          .append("• نکتهٔ امنیتی: سپر خودش دسترسی اینترنت یا نصب خودکار ندارد تا سطح حملهٔ گوشی کوچک بماند.");
        return sb.toString();
    }
}
