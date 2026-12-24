package ir.separ.android.core;

import java.util.Locale;

/**
 * Pure-Java offline analyzer for decoded QR code payloads with strict P0.2 privacy redaction.
 *
 * Security & Privacy guarantees (P0.2):
 * - Parses structured payloads (Wi-Fi with escaped delimiters `\;`, URLs, tel/USSD, sms, intent, VPN configs)
 *   into a minimal safe summary (`safePreviewFa`).
 * - NEVER exposes Wi-Fi passwords (including passwords containing `\;`, `\\`, `\:`, spaces, or Persian/RTL chars),
 *   URL credentials/queries/fragments/tokens/OTPs, card numbers, or raw VPN/login secrets in UI, share, copy, or TTS.
 * - Accurate non-exaggerated Persian wording ("درخواست نوشتن پیامک", carrier-first call-forwarding guidance).
 */
public final class QrPayloadRules {

    public enum PayloadType {
        URL("لینک وب"),
        USSD_OR_CALL("کد دستوری یا تماس (USSD / Tel)"),
        SMS_TRIGGER("درخواست نوشتن پیامک (SMS)"),
        WIFI_CONFIG("تنظیمات اتصال وای‌فای (Wi-Fi)"),
        APP_INSTALL_OR_INTENT("اجرا یا نصب برنامه (Intent / APK)"),
        VPN_CONFIG("تنظیمات اتصال (کانفیگ VPN)"),
        PLAIN_TEXT("متن ساده");

        public final String labelFa;

        PayloadType(String labelFa) {
            this.labelFa = labelFa;
        }
    }

    public static final class QrResult {
        public final PayloadType payloadType;
        /** Strictly redacted, privacy-safe summary ONLY — never contains raw secrets/passwords/tokens. */
        public final String safePreviewFa;
        public final LinkAnalyzer.Verdict verdict;
        public final String headlineFa;
        public final String explanationFa;
        public final String nextStepFa;
        public final LinkAnalyzer.Result linkResult;
        public final VpnConfigRules.Result vpnResult;

        QrResult(
            PayloadType payloadType,
            String safePreviewFa,
            LinkAnalyzer.Verdict verdict,
            String headlineFa,
            String explanationFa,
            String nextStepFa,
            LinkAnalyzer.Result linkResult,
            VpnConfigRules.Result vpnResult
        ) {
            this.payloadType = payloadType;
            this.safePreviewFa = safePreviewFa == null ? "" : safePreviewFa;
            this.verdict = verdict;
            this.headlineFa = headlineFa;
            this.explanationFa = explanationFa;
            this.nextStepFa = nextStepFa;
            this.linkResult = linkResult;
            this.vpnResult = vpnResult;
        }
    }

    private QrPayloadRules() {}

    public static QrResult analyze(String rawPayload, OfflineThreatList threatList) {
        String payload = rawPayload == null ? "" : rawPayload.trim();
        if (payload.isEmpty()) {
            return new QrResult(
                PayloadType.PLAIN_TEXT,
                "محتوای خالی",
                LinkAnalyzer.Verdict.UNVERIFIED,
                "محتوای QR خالی است",
                "متن یا لینکی داخل این بارکد پیدا نشد.",
                "دوباره تصویر واضح‌تری از کد QR انتخاب کن.",
                null,
                null
            );
        }

        String lower = payload.toLowerCase(Locale.ROOT);

        // 0. Local VPN config inside QR (vless / vmess / trojan / ss)
        if (VpnConfigRules.isSupportedScheme(payload)) {
            VpnConfigRules.Result vr = VpnConfigRules.analyze(payload, threatList);
            LinkAnalyzer.Verdict v = vr.verdict == VpnConfigRules.Verdict.HIGH_RISK
                ? LinkAnalyzer.Verdict.KNOWN_DANGER
                : (vr.verdict == VpnConfigRules.Verdict.CAUTION
                    ? LinkAnalyzer.Verdict.REVIEW_SIGNS
                    : LinkAnalyzer.Verdict.UNVERIFIED);
            String head = v == LinkAnalyzer.Verdict.KNOWN_DANGER
                ? "نشانهٔ پرخطر در تنظیمات اتصال دیده شد"
                : (v == LinkAnalyzer.Verdict.REVIEW_SIGNS
                    ? "تنظیمات اتصال نیازمند احتیاط است"
                    : "در بخش‌های قابل بررسی نشانهٔ مشخصی پیدا نشد");
            return new QrResult(
                PayloadType.VPN_CONFIG,
                "کانفیگ " + vr.protocolName + " (میزبان: " + vr.safeHostDisplay + " · کلیدها و رمزها پنهان شدند)",
                v,
                head,
                vr.whatWeSawFa + "\n" + vr.whatWeCannotCheckFa,
                vr.whatToDoFa,
                null,
                vr
            );
        }

        // 1. USSD / Call forwarding / tel: hijack inside QR
        if (lower.startsWith("tel:") || lower.startsWith("callto:")) {
            String target = payload.substring(payload.indexOf(':') + 1).trim();
            String safeTarget = redactLongNumbers(target);
            boolean isCallForward = target.contains("*21*") || target.contains("*61*")
                || target.contains("*62*") || target.contains("*67*")
                || target.contains("**21*") || (target.startsWith("*") && target.endsWith("#"));
            if (isCallForward) {
                return new QrResult(
                    PayloadType.USSD_OR_CALL,
                    "کد دستوری/تماس (غیرقابل‌کلیک): " + isolateLtr(safeTarget),
                    LinkAnalyzer.Verdict.KNOWN_DANGER,
                    "این کد QR را اجرا نکن!",
                    "داخل این QR یک کد دستوری تماس یا انتقال تماس پنهان شده که ممکن است برای دایورت تماس‌ها و دریافت رمز پویا سوءاستفاده شود.",
                    "این کد را شماره‌گیری نکن. اگر قبلاً اجرا کرده‌ای، در تنظیمات تلفن بخش «انتقال تماس (Call Forwarding)» را برای انتقال‌های ناشناس بررسی کن و در صورت نیاز با پشتیبانی اپراتور خودت تماس بگیر.",
                    null,
                    null
                );
            }
            return new QrResult(
                PayloadType.USSD_OR_CALL,
                "شماره تماس (غیرقابل‌کلیک): " + isolateLtr(safeTarget),
                LinkAnalyzer.Verdict.REVIEW_SIGNS,
                "کد QR شامل درخواست تماس است",
                "این کد می‌خواهد شماره‌گیر گوشی را برای تماس باز کند.",
                "پیش از تماس از معتبر بودن شماره مطمئن شو و هرگز رمز بانکی یا کد پیامکی را پشت تلفن نخوان.",
                null,
                null
            );
        }

        // 2. SMS compose trigger inside QR (smsto: / sms:) — accurate wording, never exposes body secrets
        if (lower.startsWith("smsto:") || lower.startsWith("sms:")) {
            return new QrResult(
                PayloadType.SMS_TRIGGER,
                "درخواست باز کردن صفحهٔ نوشتن پیامک (متن و گیرنده برای حفظ حریم خصوصی پنهان شد)",
                LinkAnalyzer.Verdict.REVIEW_SIGNS,
                "این QR درخواست نوشتن پیامک دارد",
                "اسکن کردن این بارکد صفحهٔ نوشتن پیامک را با متن و گیرندهٔ آماده باز می‌کند. این روش گاهی برای عضویت در سرویس‌های ناخواسته یا فریب بانکی به کار می‌رود.",
                "بدون بررسی دقیق گیرنده و متن پیامک، دکمهٔ ارسال را نزن.",
                null,
                null
            );
        }

        // 3. App intent / market / direct APK inside QR
        if (lower.startsWith("intent://") || lower.startsWith("market://") || lower.contains(".apk")) {
            LinkAnalyzer.Result lr = LinkAnalyzer.analyze(payload, "", threatList);
            return new QrResult(
                PayloadType.APP_INSTALL_OR_INTENT,
                "درخواست نصب یا اجرای برنامه · میزبان: " + isolateLtr(extractSafeHostOnly(payload)),
                LinkAnalyzer.Verdict.KNOWN_DANGER,
                "این کد QR برای نصب برنامه است — باز نکن!",
                "این QR به فایل نصبی یا دستور اجرای برنامه اشاره می‌کند و یکی از روش‌های رایج نصب بدافزار بانکی است.",
                "برنامه‌ها را هرگز از طریق QR یا لینک نصب نکن؛ فقط از فروشگاه رسمی استفاده کن.",
                lr,
                null
            );
        }

        // 4. Wi-Fi QR code (WIFI:T:...;S:...;P:...;;) — escape-aware parser, ZERO password exposure!
        if (lower.startsWith("wifi:")) {
            WifiSummary wifi = parseWifiSafely(payload);
            boolean openWifi = wifi.security.isEmpty() || "nopass".equalsIgnoreCase(wifi.security);
            String shortSsid = truncateSsid(wifi.ssid);
            String secLabel = openWifi ? "بدون رمز عبور (ناامن)" : "دارای رمز (" + wifi.security + ")";
            String safeSummary = "شبکهٔ وای‌فای · وضعیت حفاظت: " + secLabel
                + (shortSsid.isEmpty() ? "" : " · نام شبکه: " + shortSsid)
                + " (رمز عبور برای حفظ حریم خصوصی نمایش داده نمی‌شود)";
            String desc = "این بارکد برای اتصال به شبکهٔ وای‌فای"
                + (shortSsid.isEmpty() ? "" : " «" + shortSsid + "»")
                + " با وضعیت " + secLabel + " است.";
            return new QrResult(
                PayloadType.WIFI_CONFIG,
                safeSummary,
                openWifi ? LinkAnalyzer.Verdict.REVIEW_SIGNS : LinkAnalyzer.Verdict.UNVERIFIED,
                openWifi ? "وای‌فای بدون رمز (با احتیاط وصل شو)" : "کد اتصال وای‌فای شناسایی شد",
                desc,
                "روی وای‌فای‌های عمومی و ناشناس، وارد همراه بانک یا صفحهٔ پرداخت نشو و اگر مالک شبکه را نمی‌شناسی وصل نشو.",
                null,
                null
            );
        }

        // 4b. Known scammer TRON / TON crypto wallet inside QR (MALVORA / Webamooz)
        String scamWallet = MalvoraThreatFeed.matchCryptoWallet(payload);
        if (scamWallet != null) {
            String chain = scamWallet.substring(0, scamWallet.indexOf(':'));
            return new QrResult(
                PayloadType.PLAIN_TEXT,
                "آدرس کیف پول رمزارز (" + chain + ") — تطبیق با فهرست کلاهبرداری MALVORA (آدرس کامل برای امنیت پنهان شد)",
                LinkAnalyzer.Verdict.KNOWN_DANGER,
                "هشدار: این QR متعلق به کیف پول مشکوک/کلاهبرداری است!",
                "این آدرس کیف پول در فهرست عمومی MALVORA / Webamooz به‌عنوان آدرس مرتبط با فروش پنل بدافزار یا کلاهبرداری بانکی ثبت شده است.",
                "هیچ رمزارزی به این آدرس واریز نکن و از پرداخت صرف‌نظر کن.",
                null,
                null
            );
        }

        // 5. URL or text containing URL / Persian phishing cues -> full LinkAnalyzer + strictly redacted preview
        boolean looksLikeUrl = lower.startsWith("http://") || lower.startsWith("https://")
            || lower.startsWith("www.") || payload.contains("://") || payload.matches(".*\\.[a-z]{2,10}(/.*)?");
        LinkAnalyzer.Result lr = LinkAnalyzer.analyze(payload, "", threatList);
        PayloadType type = looksLikeUrl ? PayloadType.URL : PayloadType.PLAIN_TEXT;
        String safePreview = looksLikeUrl
            ? "میزبان غیرقابل‌کلیک: " + isolateLtr(extractSafeHostOnly(payload)) + " (مسیر و پارامترها برای حفظ حریم خصوصی پنهان شدند)"
            : "متن ساده (برای جلوگیری از افشای کدهای ورود یا اطلاعات خصوصی، متن خام نمایش داده نمی‌شود)";
        String headline;
        if (lr.verdict == LinkAnalyzer.Verdict.KNOWN_DANGER) {
            headline = "این لینک QR را باز نکن!";
        } else if (lr.verdict == LinkAnalyzer.Verdict.REVIEW_SIGNS) {
            headline = "نشانهٔ مشکوک در محتوای QR دیده شد";
        } else {
            headline = type == PayloadType.URL
                ? "نشانهٔ خطر شناخته‌شده‌ای در این QR دیده نشد"
                : "متن ساده داخل QR شناسایی شد";
        }
        return new QrResult(
            type,
            safePreview,
            lr.verdict,
            headline,
            lr.whatHappenedFa,
            lr.safeNextStepFa,
            lr,
            null
        );
    }

    /**
     * Strictly redacts any QR payload into a safe non-sensitive representation.
     * Handles escaped Wi-Fi delimiters (`\;`, `\\`, `\:`), URL userinfo/path/query/fragment,
     * VPN URIs, SMS/login tokens, OTPs, and 16-digit card numbers — NEVER leaks partial passwords!
     */
    public static String redactSensitivePayload(String rawPayload) {
        if (rawPayload == null || rawPayload.trim().isEmpty()) return "";
        String s = rawPayload.trim();
        String lower = s.toLowerCase(Locale.ROOT);

        // 1. Wi-Fi: parse with escape-aware state machine and reconstruct ONLY type + truncated SSID (NEVER P:)
        if (lower.startsWith("wifi:")) {
            WifiSummary w = parseWifiSafely(s);
            String sec = w.security.isEmpty() ? "نامشخص" : w.security;
            String ssid = truncateSsid(w.ssid);
            return "WIFI | نوع حفاظت: " + sec
                + (ssid.isEmpty() ? "" : " | نام شبکه: " + ssid)
                + " | رمز عبور: [پنهان]";
        }

        // 2. VPN config schemes: NEVER expose UUID, password, keys, or query params
        if (VpnConfigRules.isSupportedScheme(s)) {
            VpnConfigRules.Result vr = VpnConfigRules.analyze(s, OfflineThreatList.bundledDefault());
            return "کانفیگ " + vr.protocolName + " | میزبان: " + vr.safeHostDisplay + " | کلیدها و رمزها: [پنهان]";
        }

        // 3. SMS / login / otpauth schemes
        if (lower.startsWith("smsto:") || lower.startsWith("sms:")) {
            return "درخواست نوشتن پیامک (گیرنده و متن برای حفظ حریم خصوصی پنهان شدند)";
        }
        if (lower.startsWith("otpauth://") || lower.startsWith("otpauth-migration://")
            || lower.startsWith("tg://login") || lower.startsWith("whatsapp://")) {
            return "کد ورود/احراز هویت (برای حفظ امنیت، محتوای خام نمایش داده نمی‌شود)";
        }

        // 4. URLs: return ONLY defanged host (strip userinfo, path, query, fragment completely!)
        if (lower.startsWith("http://") || lower.startsWith("https://") || lower.startsWith("intent://")
            || lower.startsWith("market://") || lower.startsWith("www.")) {
            String host = extractSafeHostOnly(s);
            return host.isEmpty() ? "لینک (ساختار ناقص یا غیرقابل‌تحلیل)" : "میزبان: " + host + " (مسیر و پارامترها پنهان شدند)";
        }

        // 5. Tel/USSD: mask long digit sequences
        if (lower.startsWith("tel:") || lower.startsWith("callto:")) {
            return "تماس/کد: " + redactLongNumbers(s.substring(s.indexOf(':') + 1).trim());
        }

        // 6. Plain text: never echo sensitive keys, OTPs, card numbers, or long tokens
        return "متن ساده (محتوای خام برای جلوگیری از افشای اطلاعات خصوصی نمایش داده نمی‌شود)";
    }

    static final class WifiSummary {
        final String security;
        final String ssid;
        final boolean hasPassword;
        final boolean hidden;

        WifiSummary(String security, String ssid, boolean hasPassword, boolean hidden) {
            this.security = security == null ? "" : security;
            this.ssid = ssid == null ? "" : ssid;
            this.hasPassword = hasPassword;
            this.hidden = hidden;
        }
    }

    /**
     * Proper escape-aware parser for ZXing/MeCard `WIFI:T:...;S:...;P:...;H:...;;` payloads.
     * Correctly consumes `\;`, `\\`, `\:`, `\,` inside any field (especially `P:`) so an escaped
     * semicolon inside a password NEVER terminates the field early or leaks trailing password characters.
     */
    static WifiSummary parseWifiSafely(String payload) {
        String body = payload.length() >= 5 ? payload.substring(5) : "";
        String security = "";
        String ssid = "";
        boolean hasPassword = false;
        boolean hidden = false;

        int i = 0;
        int n = body.length();
        while (i < n) {
            while (i < n && body.charAt(i) == ';') i++;
            if (i >= n) break;

            int colon = body.indexOf(':', i);
            if (colon < 0) break;
            String key = body.substring(i, colon).trim().toUpperCase(Locale.ROOT);
            i = colon + 1;

            StringBuilder val = new StringBuilder();
            boolean escaped = false;
            while (i < n) {
                char c = body.charAt(i++);
                if (escaped) {
                    val.append(c);
                    escaped = false;
                } else if (c == '\\') {
                    escaped = true;
                } else if (c == ';') {
                    break;
                } else {
                    val.append(c);
                }
            }
            if ("T".equals(key)) {
                security = val.toString().trim();
            } else if ("S".equals(key)) {
                ssid = val.toString().trim();
            } else if ("P".equals(key)) {
                if (val.length() > 0) hasPassword = true;
                // Wipe temporary password buffer immediately
                val.setLength(0);
            } else if ("H".equals(key)) {
                hidden = "true".equalsIgnoreCase(val.toString().trim());
            }
        }
        return new WifiSummary(security, ssid, hasPassword, hidden);
    }

    private static String truncateSsid(String ssid) {
        if (ssid == null || ssid.isEmpty()) return "";
        String clean = ssid.replaceAll("[\\p{Cc}\\u202A-\\u202E\\u2066-\\u2069]", "").trim();
        if (clean.length() > 32) {
            return clean.substring(0, 32) + "…";
        }
        return clean;
    }

    public static String extractSafeHostOnly(String rawUrl) {
        if (rawUrl == null) return "";
        String s = rawUrl.trim();
        int schemeIdx = s.indexOf("://");
        if (schemeIdx >= 0) {
            s = s.substring(schemeIdx + 3);
        }
        int slash = s.indexOf('/');
        int q = s.indexOf('?');
        int hash = s.indexOf('#');
        int cut = s.length();
        if (slash >= 0 && slash < cut) cut = slash;
        if (q >= 0 && q < cut) cut = q;
        if (hash >= 0 && hash < cut) cut = hash;
        String authority = s.substring(0, cut);
        // Strip userinfo (user:pass@host) completely so credentials never leak!
        int at = authority.lastIndexOf('@');
        if (at >= 0) {
            authority = authority.substring(at + 1);
        }
        // Defang dots so host is never auto-linked/clickable
        String host = authority.replaceAll("[\\p{Cc}\\s\\u202A-\\u202E\\u2066-\\u2069]", "");
        if (host.length() > 80) host = host.substring(0, 80) + "…";
        return host.replace(".", "[.]");
    }

    private static String redactLongNumbers(String s) {
        if (s == null) return "";
        return s.replaceAll("\\d{6,}", "••••••");
    }

    /** Wraps LTR text (hostnames/codes) in Unicode FSI/PDI isolates for clean RTL Persian rendering. */
    public static String isolateLtr(String value) {
        if (value == null || value.isEmpty()) return "";
        return "\u2066" + value + "\u2069";
    }
}
