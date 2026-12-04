package ir.separ.android.core;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Pure-Java offline Device Integrity & Threat-Alert Deduplication rules.
 * Compatible with Android API 23+ (zero network calls, zero third-party deps).
 *
 * Covers 4 offline checks:
 * 1. Root indicators (su/Magisk binaries, root manager packages, test-keys build).
 * 2. Verified Boot / Bootloader lock state (ro.boot.verifiedbootstate, ro.boot.flash.locked).
 * 3. User-installed CA certificates (HTTPS MitM interception risk).
 * 4. Android security patch age (calm advisory when patch is older than 12 months).
 */
public final class DeviceIntegrityRules {

    public enum Severity {
        CRITICAL, // Real security compromise indicator (Root, User CA MitM)
        WARNING,  // Needs attention / advisory (Unlocked Bootloader, outdated security patch)
        OK
    }

    public static final class Finding {
        public final String id;
        public final Severity severity;
        public final String titleFa;
        public final String detailFa;
        public final String actionFa;

        public Finding(String id, Severity severity, String titleFa, String detailFa, String actionFa) {
            this.id = id;
            this.severity = severity;
            this.titleFa = titleFa;
            this.detailFa = detailFa;
            this.actionFa = actionFa;
        }
    }

    public static final class Assessment {
        public final List<Finding> findings;
        public final int criticalCount;
        public final int warningCount;
        public final String patchDateIso;
        public final int patchAgeMonths; // -1 if unavailable

        public Assessment(
            List<Finding> findings,
            int criticalCount,
            int warningCount,
            String patchDateIso,
            int patchAgeMonths
        ) {
            this.findings = Collections.unmodifiableList(new ArrayList<>(findings));
            this.criticalCount = criticalCount;
            this.warningCount = warningCount;
            this.patchDateIso = patchDateIso;
            this.patchAgeMonths = patchAgeMonths;
        }

        public boolean hasCritical() {
            return criticalCount > 0;
        }
    }

    private static final Pattern ISO_DATE_PATTERN = Pattern.compile("^(\\d{4})-(\\d{2})-(\\d{2})$");

    private DeviceIntegrityRules() {}

    /**
     * Evaluates raw signals collected offline from the device into clear Persian findings.
     */
    public static Assessment assess(
        boolean testKeysBuild,
        List<String> foundRootPaths,
        List<String> foundRootPackages,
        String verifiedBootState,
        String flashLocked,
        List<String> userCaCertSubjects,
        String securityPatchIso,
        int currentYear,
        int currentMonth
    ) {
        return assess(
            testKeysBuild, foundRootPaths, foundRootPackages,
            verifiedBootState, flashLocked, userCaCertSubjects,
            securityPatchIso, currentYear, currentMonth,
            null, null, null, null, null, null
        );
    }

    /**
     * Extended offline Device Integrity evaluation including Default SMS, Default Dialer,
     * and Autofill Service hijack checks (zero extra permissions).
     */
    public static Assessment assess(
        boolean testKeysBuild,
        List<String> foundRootPaths,
        List<String> foundRootPackages,
        String verifiedBootState,
        String flashLocked,
        List<String> userCaCertSubjects,
        String securityPatchIso,
        int currentYear,
        int currentMonth,
        String nonSystemDefaultSmsPkg,
        String nonSystemDefaultSmsLabel,
        String nonSystemDefaultDialerPkg,
        String nonSystemDefaultDialerLabel,
        String nonSystemAutofillPkg,
        String nonSystemAutofillLabel
    ) {
        List<Finding> findings = new ArrayList<>();
        int critical = 0;
        int warning = 0;

        // 1. Root indicators
        boolean hasRootPaths = foundRootPaths != null && !foundRootPaths.isEmpty();
        boolean hasRootPkgs = foundRootPackages != null && !foundRootPackages.isEmpty();
        if (hasRootPaths || hasRootPkgs || testKeysBuild) {
            List<String> cues = new ArrayList<>();
            if (hasRootPaths) cues.add("فایل‌های Root/Magisk (" + foundRootPaths.size() + " مورد)");
            if (hasRootPkgs) cues.add("برنامهٔ مدیریت Root (" + joinLimited(foundRootPackages, 2) + ")");
            if (testKeysBuild) cues.add("امضای بیلد غیررسمی (test-keys)");

            // test-keys alone on rare custom ROMs is warning; actual su/Magisk is critical
            Severity sev = (hasRootPaths || hasRootPkgs) ? Severity.CRITICAL : Severity.WARNING;
            if (sev == Severity.CRITICAL) critical++; else warning++;
            findings.add(new Finding(
                "root",
                sev,
                sev == Severity.CRITICAL ? "نشانهٔ Root شدن گوشی مشاهده شد" : "امضای سیستم‌عامل غیررسمی است (test-keys)",
                "موارد مشاهده‌شده: " + joinLimited(cues, 3) + ". "
                    + "اگر خودت گوشی را Root نکرده‌ای، امنیت پایهٔ سیستم‌عامل در خطر است و بدافزارها می‌توانند از محدودیت‌های اندروید عبور کنند.",
                "اگر خودت گوشی را Root یا رام غیررسمی نصب نکرده‌ای، اطلاعات مهم را جابه‌جا کن و سیستم‌عامل رسمی گوشی را دوباره نصب کن."
            ));
        }

        // 2. Bootloader / Verified Boot state
        String vbs = verifiedBootState == null ? "" : verifiedBootState.trim().toLowerCase(Locale.ROOT);
        String fl = flashLocked == null ? "" : flashLocked.trim();
        if ("orange".equals(vbs) || "red".equals(vbs) || "yellow".equals(vbs) || "0".equals(fl)) {
            warning++;
            String stateDesc = !vbs.isEmpty() ? "وضعیت Verified Boot: " + vbs : "قفل Bootloader باز است";
            findings.add(new Finding(
                "bootloader",
                Severity.WARNING,
                "قفل Bootloader باز یا سیستم‌عامل تأییدنشده است",
                stateDesc + ". وقتی Bootloader باز باشد، امکان نصب نرم‌افزارهای سطح پایین یا تغییر سیستم‌عامل وجود دارد.",
                "اگر گوشی را کارکرده خریده‌ای و خودت Bootloader را باز نکرده‌ای، پیش از ورود به برنامه‌های بانکی وضعیت رام رسمی گوشی را بررسی کن."
            ));
        }

        // 3. User-installed CA certificates (HTTPS MitM)
        if (userCaCertSubjects != null && !userCaCertSubjects.isEmpty()) {
            critical++;
            String sample = joinLimited(userCaCertSubjects, 2);
            findings.add(new Finding(
                "user_ca",
                Severity.CRITICAL,
                "گواهی امنیتی ناشناس روی گوشی نصب شده (" + userCaCertSubjects.size() + " مورد)",
                "گواهی‌های نصب‌شده توسط کاربر (" + sample + ") می‌توانند ترافیک رمزنگاری‌شدهٔ HTTPS برنامه‌ها را شنود کنند (حملهٔ MitM).",
                "اگر خودت برای کار برنامه‌نویسی یا VPN سازمانی این گواهی را نصب نکرده‌ای، از تنظیمات امنیت گوشی ← رمزگذاری و گواهی‌نامه‌ها ← گواهی‌نامه‌های کاربر آن را حذف کن."
            ));
        }

        // 4. Default SMS app hijacking (hides banking OTP messages silently)
        if (nonSystemDefaultSmsPkg != null && !nonSystemDefaultSmsPkg.trim().isEmpty()) {
            critical++;
            String label = (nonSystemDefaultSmsLabel != null && !nonSystemDefaultSmsLabel.trim().isEmpty())
                ? nonSystemDefaultSmsLabel.trim()
                : nonSystemDefaultSmsPkg.trim();
            findings.add(new Finding(
                "default_sms",
                Severity.CRITICAL,
                "برنامهٔ پیامک پیش‌فرض گوشی تغییر کرده است («" + label + "»)",
                "یک برنامهٔ غیرسیستمی جایگزین برنامهٔ پیامک اصلی گوشی شده است. بدافزارهای بانکی با این روش پیامک‌های رمز پویا را پنهان و سرقت می‌کنند.",
                "اگر خودت این برنامه را برای پیامک نصب نکرده‌ای، از تنظیمات «برنامه‌های پیش‌فرض» آن را به برنامهٔ پیامک اصلی گوشی برگردان و برنامهٔ مشکوک را حذف کن."
            ));
        }

        // 5. Default Dialer / Phone app hijacking
        if (nonSystemDefaultDialerPkg != null && !nonSystemDefaultDialerPkg.trim().isEmpty()) {
            critical++;
            String label = (nonSystemDefaultDialerLabel != null && !nonSystemDefaultDialerLabel.trim().isEmpty())
                ? nonSystemDefaultDialerLabel.trim()
                : nonSystemDefaultDialerPkg.trim();
            findings.add(new Finding(
                "default_dialer",
                Severity.CRITICAL,
                "برنامهٔ تماس (شماره‌گیر) پیش‌فرض تغییر کرده است («" + label + "»)",
                "یک برنامهٔ غیرسیستمی جایگزین تلفن اصلی گوشی شده است و می‌تواند تماس‌ها را مدیریت یا منحرف کند.",
                "اگر خودت شماره‌گیر جداگانه‌ای نصب نکرده‌ای، از تنظیمات «برنامه‌های پیش‌فرض» آن را به تلفن اصلی گوشی برگردان."
            ));
        }

        // 6. Non-system Autofill Service (calm warning so password-manager users are not alarmed)
        if (nonSystemAutofillPkg != null && !nonSystemAutofillPkg.trim().isEmpty()) {
            warning++;
            String label = (nonSystemAutofillLabel != null && !nonSystemAutofillLabel.trim().isEmpty())
                ? nonSystemAutofillLabel.trim()
                : nonSystemAutofillPkg.trim();
            findings.add(new Finding(
                "autofill",
                Severity.WARNING,
                "سرویس تکمیل خودکار رمزها روی برنامهٔ «" + label + "» تنظیم شده",
                "این برنامه می‌تواند رمزها و اطلاعات فرم‌هایی را که در برنامه‌ها تایپ می‌کنی بخواند. اگر خودت یک مدیر رمز معتبر (مثل Bitwarden) نصب کرده‌ای عادی است.",
                "اگر این برنامه را نمی‌شناسی، از تنظیمات «سرویس تکمیل خودکار (Autofill)» آن را خاموش کن."
            ));
        }

        // 7. Android Security Patch age (> 12 months => calm advisory, never alarming)
        int patchAge = computePatchAgeMonths(securityPatchIso, currentYear, currentMonth);
        if (patchAge > 12) {
            warning++;
            findings.add(new Finding(
                "patch_old",
                Severity.WARNING,
                "به‌روزرسانی امنیتی اندروید قدیمی است (" + securityPatchIso + ")",
                "آخرین پچ امنیتی این گوشی حدود " + patchAge + " ماه پیش منتشر شده است. گوشی‌های قدیمی‌تر در برابر آسیب‌پذیری‌های شناخته‌شده حساس‌ترند.",
                "در تنظیمات گوشی ← به‌روزرسانی نرم‌افزار چک کن آیا آپدیت جدیدی هست؛ اگر گوشی دیگر آپدیت نمی‌گیرد، بستن نصب از لینک‌ها و استفاده نکردن از لینک‌های مشکوک اهمیت دوچندان دارد."
            ));
        }

        return new Assessment(findings, critical, warning, securityPatchIso, patchAge);
    }

    /**
     * Parses "YYYY-MM-DD" and returns approximate months elapsed relative to (currentYear, currentMonth),
     * or -1 if invalid/unavailable.
     */
    public static int computePatchAgeMonths(String securityPatchIso, int currentYear, int currentMonth) {
        if (securityPatchIso == null || currentYear < 2015 || currentMonth < 1 || currentMonth > 12) {
            return -1;
        }
        Matcher m = ISO_DATE_PATTERN.matcher(securityPatchIso.trim());
        if (!m.matches()) return -1;
        try {
            int y = Integer.parseInt(m.group(1));
            int mo = Integer.parseInt(m.group(2));
            if (y < 2015 || mo < 1 || mo > 12) return -1;
            int diff = (currentYear - y) * 12 + (currentMonth - mo);
            return Math.max(0, diff);
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    /**
     * Pure-Java anti-spam alert gating logic:
     * - Returns false when currentFingerprint is empty (device is clean -> total silence).
     * - Returns true immediately if a NEW threat appeared that is not in lastFingerprint.
     * - Returns false if the exact same threat fingerprint was already alerted/viewed within cooldownMs.
     */
    public static boolean shouldSendThreatNotification(
        String currentFingerprint,
        String lastFingerprint,
        long lastNotifiedOrViewedMs,
        long nowMs,
        long repeatCooldownMs
    ) {
        if (currentFingerprint == null || currentFingerprint.trim().isEmpty()) {
            return false;
        }
        String curr = currentFingerprint.trim();
        String prev = lastFingerprint == null ? "" : lastFingerprint.trim();
        if (prev.isEmpty()) {
            return true;
        }
        if (!curr.equals(prev)) {
            // Check whether current contains any threat token NOT already present in prev
            String[] currTokens = curr.split(",");
            for (String tok : currTokens) {
                String t = tok.trim();
                if (!t.isEmpty() && !containsToken(prev, t)) {
                    return true;
                }
            }
            // Only fewer/resolved threats remain -> do NOT annoy the user with a notification
            return false;
        }
        // Identical unresolved threats: only remind after full cooldown (e.g. 7 days)
        return repeatCooldownMs > 0 && lastNotifiedOrViewedMs > 0 && (nowMs - lastNotifiedOrViewedMs) >= repeatCooldownMs;
    }

    private static boolean containsToken(String csv, String target) {
        for (String part : csv.split(",")) {
            if (target.equals(part.trim())) return true;
        }
        return false;
    }

    private static String joinLimited(List<String> items, int max) {
        StringBuilder sb = new StringBuilder();
        int count = Math.min(items.size(), max);
        for (int i = 0; i < count; i++) {
            if (i > 0) sb.append("، ");
            sb.append(items.get(i));
        }
        if (items.size() > max) {
            sb.append(" و ").append(items.size() - max).append(" مورد دیگر");
        }
        return sb.toString();
    }
}
