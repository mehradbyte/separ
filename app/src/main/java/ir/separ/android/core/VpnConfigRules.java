package ir.separ.android.core;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Pure-Java local offline structural analyzer for connection configs (Section 3.3).
 *
 * Scope & Strict Guarantees:
 * - Supported formats ONLY:
 *   1. `vless://` (XTLS/VLESS share URI)
 *   2. `vmess://` (v2rayN Base64 JSON share URI)
 *   3. `trojan://` (Trojan share URI)
 *   4. `ss://` (Shadowsocks SIP002 & legacy Base64 share URI)
 * - Explicitly does NOT support WireGuard, OpenVPN, or online subscription URLs (never fetches network).
 * - Strict size caps: MAX_RAW_LENGTH = 8192 chars, MAX_DECODED_BYTES = 16384 bytes.
 * - ZERO secret leakage: UUID, password, PSK, Reality keys/shortIds, userinfo, and full URIs are
 *   NEVER included in results, UI, TTS, history, or share summaries.
 * - Protocol-accurate verdicts: missing TLS, raw IP, unknown host, or protocol choice alone is NEVER
 *   reported as definite danger. Only explicit cert-validation disable (`allowInsecure`), contradictory
 *   settings, weak/none Shadowsocks cipher, or OfflineThreatList match raises warnings.
 */
public final class VpnConfigRules {

    public static final int MAX_RAW_LENGTH = 8192;
    public static final int MAX_DECODED_BYTES = 16384;

    public enum Verdict {
        HIGH_RISK("نشانهٔ پرخطر در تنظیمات"),
        CAUTION("نیازمند احتیاط و بررسی"),
        NO_SPECIFIC_SIGN("نشانهٔ مشخصی پیدا نشد"),
        UNSUPPORTED_OR_INCOMPLETE("قابل بررسی نبود / پشتیبانی‌نشده");

        public final String labelFa;

        Verdict(String labelFa) {
            this.labelFa = labelFa;
        }
    }

    public static final class Result {
        public final Verdict verdict;
        public final String protocolName;
        /** Defanged, non-clickable host ONLY (or "نامشخص") — NEVER contains userinfo/keys/UUID/password. */
        public final String safeHostDisplay;
        public final String whatWeSawFa;
        public final String whatWeCannotCheckFa;
        public final String whatToDoFa;
        public final List<String> findingsFa;

        Result(
            Verdict verdict,
            String protocolName,
            String safeHostDisplay,
            String whatWeSawFa,
            String whatWeCannotCheckFa,
            String whatToDoFa,
            List<String> findingsFa
        ) {
            this.verdict = verdict;
            this.protocolName = protocolName;
            this.safeHostDisplay = safeHostDisplay == null || safeHostDisplay.isEmpty() ? "نامشخص" : safeHostDisplay;
            this.whatWeSawFa = whatWeSawFa;
            this.whatWeCannotCheckFa = whatWeCannotCheckFa;
            this.whatToDoFa = whatToDoFa;
            this.findingsFa = Collections.unmodifiableList(
                findingsFa == null ? Collections.<String>emptyList() : new ArrayList<>(findingsFa)
            );
        }
    }

    private static final String STANDARD_CANNOT_CHECK_FA =
        "سپر به‌صورت ۱۰۰٪ آفلاین کار می‌کند؛ بنابراین هویت گردانندهٔ سرور، ثبت یا عدم ثبت لاگ، امنیت واقعی میزبان، وضعیت گواهی زندهٔ سرور و مسیر ترافیک بررسی نشده است.";

    private VpnConfigRules() {}

    public static boolean isSupportedScheme(String input) {
        if (input == null) return false;
        String lower = input.trim().toLowerCase(Locale.ROOT);
        return lower.startsWith("vless://")
            || lower.startsWith("vmess://")
            || lower.startsWith("trojan://")
            || lower.startsWith("ss://");
    }

    public static Result analyze(String rawInput, OfflineThreatList threatList) {
        if (rawInput == null || rawInput.trim().isEmpty()) {
            return unsupported("ورودی خالی است.", "نامشخص");
        }
        String trimmed = rawInput.trim();
        if (trimmed.length() > MAX_RAW_LENGTH) {
            return unsupported("طول ورودی بیش از سقف مجاز (" + MAX_RAW_LENGTH + " کاراکتر) است و برای حفظ امنیت بررسی نشد.", "نامشخص");
        }
        String lower = trimmed.toLowerCase(Locale.ROOT);

        // Explicitly handle online subscription links (never fetch!)
        if (lower.startsWith("http://") || lower.startsWith("https://")) {
            return unsupported(
                "این ورودی یک لینک اشتراک آنلاین (Subscription URL) است. سپر مجوز اینترنت ندارد و لینک‌های اشتراک آنلاین را دریافت نمی‌کند. برای بررسی، یکی از کانفیگ‌های تک‌خطی (vless/vmess/trojan/ss) را وارد کن.",
                "لینک اشتراک آنلاین"
            );
        }
        // Explicitly do NOT claim WireGuard or OpenVPN support
        if (lower.contains("[interface]") || lower.contains("[peer]") || lower.startsWith("wireguard://")) {
            return unsupported(
                "قالب WireGuard در این نسخه پشتیبانی نمی‌شود. فقط قالب‌های تک‌خطی vless://، vmess://، trojan:// و ss:// بررسی محلی می‌شوند.",
                "WireGuard (پشتیبانی‌نشده)"
            );
        }
        if (lower.contains("client") && (lower.contains("remote ") || lower.contains("<ca>") || lower.contains("dev tun"))) {
            return unsupported(
                "قالب OpenVPN در این نسخه پشتیبانی نمی‌شود. فقط قالب‌های تک‌خطی vless://، vmess://، trojan:// و ss:// بررسی محلی می‌شوند.",
                "OpenVPN (پشتیبانی‌نشده)"
            );
        }

        OfflineThreatList active = threatList != null ? threatList : OfflineThreatList.bundledDefault();
        if (lower.startsWith("vless://")) {
            return analyzeVless(trimmed, active);
        }
        if (lower.startsWith("trojan://")) {
            return analyzeTrojan(trimmed, active);
        }
        if (lower.startsWith("vmess://")) {
            return analyzeVmess(trimmed, active);
        }
        if (lower.startsWith("ss://")) {
            return analyzeShadowsocks(trimmed, active);
        }

        return unsupported(
            "قالب این تنظیمات اتصال پشتیبانی نمی‌شود. قالب‌های پشتیبانی‌شده: vless://، vmess://، trojan:// و ss://.",
            "قالب ناشناخته"
        );
    }

    private static Result analyzeVless(String uri, OfflineThreatList list) {
        ParsedUri u = parseGenericUri(uri.substring("vless://".length()));
        if (u == null || u.host.isEmpty()) {
            return unsupported("ساختار کانفیگ VLESS ناقص یا قابل تجزیه نبود.", "VLESS");
        }
        List<String> high = new ArrayList<>();
        List<String> caution = new ArrayList<>();
        String sec = u.query.getOrDefault("security", "").toLowerCase(Locale.ROOT);
        String sni = u.query.getOrDefault("sni", "");
        String pbk = u.query.getOrDefault("pbk", "");
        boolean allowInsecure = isTruthy(u.query.get("allowinsecure")) || isTruthy(u.query.get("insecure"));

        checkThreatListHost(u.host, sni, list, high);
        if (u.port <= 0 || u.port > 65535) {
            caution.add("شماره پورت نامعتبر یا نامشخص است.");
        }
        if (allowInsecure && ("tls".equals(sec) || "xtls".equals(sec) || "reality".equals(sec))) {
            high.add("اعتبارسنجی گواهی TLS به‌صراحت غیرفعال شده است (allowInsecure=1)؛ این تنظیم امکان شنود میانی (MitM) را باز می‌گذارد.");
        }
        if ("reality".equals(sec)) {
            if (pbk.isEmpty() || sni.isEmpty()) {
                caution.add("حالت Reality انتخاب شده اما پارامترهای ضروری آن (کلید عمومی یا SNI) ناقص به نظر می‌رسد.");
            }
        }
        if ("tls".equals(sec) && !sni.isEmpty() && sni.contains(" ")) {
            caution.add("مقدار SNI دارای فاصله یا ساختار غیرعادی است.");
        }

        return finalizeResult("VLESS", u.host, u.port, sec.isEmpty() ? "نامشخص" : sec, high, caution);
    }

    private static Result analyzeTrojan(String uri, OfflineThreatList list) {
        ParsedUri u = parseGenericUri(uri.substring("trojan://".length()));
        if (u == null || u.host.isEmpty()) {
            return unsupported("ساختار کانفیگ Trojan ناقص یا قابل تجزیه نبود.", "Trojan");
        }
        List<String> high = new ArrayList<>();
        List<String> caution = new ArrayList<>();
        String sec = u.query.getOrDefault("security", "tls").toLowerCase(Locale.ROOT);
        String sni = u.query.getOrDefault("sni", "");
        boolean allowInsecure = isTruthy(u.query.get("allowinsecure")) || isTruthy(u.query.get("insecure"));

        checkThreatListHost(u.host, sni, list, high);
        if (u.port <= 0 || u.port > 65535) {
            caution.add("شماره پورت نامعتبر یا نامشخص است.");
        }
        if ("none".equals(sec)) {
            caution.add("پروتکل Trojan معمولاً روی TLS اجرا می‌شود، اما در این کانفیگ security=none ثبت شده است.");
        } else if (allowInsecure) {
            high.add("اعتبارسنجی گواهی TLS در کانفیگ Trojan غیرفعال شده است (allowInsecure=1)؛ احتمال شنود میانی (MitM) بالا می‌رود.");
        }
        return finalizeResult("Trojan", u.host, u.port, sec, high, caution);
    }

    private static Result analyzeVmess(String uri, OfflineThreatList list) {
        String encoded = uri.substring("vmess://".length()).trim();
        // Strip optional fragment
        int hash = encoded.indexOf('#');
        if (hash >= 0) encoded = encoded.substring(0, hash);
        byte[] decoded = decodeBase64Flexible(encoded);
        if (decoded == null || decoded.length == 0 || decoded.length > MAX_DECODED_BYTES) {
            return unsupported("بخش Base64 کانفیگ VMess ناقص، نامعتبر یا بیش از حد بزرگ است.", "VMess");
        }
        String json = new String(decoded, StandardCharsets.UTF_8).trim();
        if (!json.startsWith("{") || !json.endsWith("}")) {
            return unsupported("ساختار JSON داخل کانفیگ VMess معتبر نیست.", "VMess");
        }

        String host = extractSimpleJsonField(json, "add");
        String portStr = extractSimpleJsonField(json, "port");
        String tls = extractSimpleJsonField(json, "tls").toLowerCase(Locale.ROOT);
        String sni = extractSimpleJsonField(json, "sni");
        String scy = extractSimpleJsonField(json, "scy").toLowerCase(Locale.ROOT);
        String allowInsecStr = extractSimpleJsonField(json, "allowInsecure");
        String skipCertStr = extractSimpleJsonField(json, "skip-cert-verify");

        if (host.isEmpty()) {
            return unsupported("میزبان (add) در ساختار JSON کانفیگ VMess یافت نشد.", "VMess");
        }
        int port = -1;
        try {
            port = Integer.parseInt(portStr);
        } catch (NumberFormatException ignored) {
            port = -1;
        }

        List<String> high = new ArrayList<>();
        List<String> caution = new ArrayList<>();
        checkThreatListHost(host, sni, list, high);
        if (port <= 0 || port > 65535) {
            caution.add("شماره پورت در کانفیگ VMess نامعتبر است.");
        }
        boolean tlsActive = "tls".equals(tls) || "reality".equals(tls);
        if (tlsActive && (isTruthy(allowInsecStr) || isTruthy(skipCertStr))) {
            high.add("اعتبارسنجی گواهی TLS در VMess غیرفعال شده است (allowInsecure)؛ خطر شنود میانی (MitM).");
        }
        if ("none".equals(scy) && !tlsActive) {
            caution.add("رمزنگاری VMess روی none و بدون لایهٔ TLS تنظیم شده است.");
        }
        return finalizeResult("VMess", host, port, tls.isEmpty() ? "بدون TLS" : tls, high, caution);
    }

    private static Result analyzeShadowsocks(String uri, OfflineThreatList list) {
        String body = uri.substring("ss://".length()).trim();
        int hash = body.indexOf('#');
        if (hash >= 0) body = body.substring(0, hash);
        int q = body.indexOf('?');
        String queryPart = q >= 0 ? body.substring(q + 1) : "";
        if (q >= 0) body = body.substring(0, q);

        String method = "";
        String host = "";
        int port = -1;

        int at = body.lastIndexOf('@');
        if (at > 0) {
            // SIP002: base64(method:pass)@host:port OR plain method:pass@host:port
            String userInfo = body.substring(0, at);
            String hostPort = body.substring(at + 1);
            String decodedInfo = userInfo;
            if (!userInfo.contains(":")) {
                byte[] b = decodeBase64Flexible(userInfo);
                if (b != null && b.length <= MAX_DECODED_BYTES) {
                    decodedInfo = new String(b, StandardCharsets.UTF_8);
                }
            }
            int colon = decodedInfo.indexOf(':');
            if (colon > 0) {
                method = decodedInfo.substring(0, colon).trim().toLowerCase(Locale.ROOT);
            }
            String[] hp = splitHostPort(hostPort);
            host = hp[0];
            port = parsePort(hp[1]);
        } else {
            // Legacy Base64(method:password@host:port)
            byte[] b = decodeBase64Flexible(body);
            if (b == null || b.length == 0 || b.length > MAX_DECODED_BYTES) {
                return unsupported("ساختار Base64 کانفیگ Shadowsocks قابل خواندن نبود.", "Shadowsocks");
            }
            String full = new String(b, StandardCharsets.UTF_8).trim();
            int innerAt = full.lastIndexOf('@');
            if (innerAt <= 0) {
                return unsupported("ساختار کانفیگ Shadowsocks ناقص است.", "Shadowsocks");
            }
            String creds = full.substring(0, innerAt);
            int colon = creds.indexOf(':');
            if (colon > 0) method = creds.substring(0, colon).trim().toLowerCase(Locale.ROOT);
            String[] hp = splitHostPort(full.substring(innerAt + 1));
            host = hp[0];
            port = parsePort(hp[1]);
        }

        if (host.isEmpty()) {
            return unsupported("آدرس میزبان در کانفیگ Shadowsocks یافت نشد.", "Shadowsocks");
        }

        List<String> high = new ArrayList<>();
        List<String> caution = new ArrayList<>();
        checkThreatListHost(host, "", list, high);
        if (port <= 0 || port > 65535) {
            caution.add("شماره پورت نامعتبر است.");
        }
        if ("none".equals(method) || "plain".equals(method) || "rc4".equals(method) || "rc4-md5".equals(method)) {
            high.add("الگوریتم رمزنگاری Shadowsocks بسیار ضعیف یا غیرفعال است (" + method + ").");
        } else if (method.isEmpty()) {
            caution.add("الگوریتم رمزنگاری در کانفیگ مشخص نیست.");
        }
        Map<String, String> qMap = parseQuery(queryPart);
        if (isTruthy(qMap.get("allowinsecure")) || isTruthy(qMap.get("insecure"))) {
            high.add("در پارامترهای پلاگین، اعتبارسنجی گواهی غیرفعال شده است.");
        }

        return finalizeResult("Shadowsocks", host, port, method.isEmpty() ? "نامشخص" : method, high, caution);
    }

    private static Result finalizeResult(
        String proto,
        String rawHost,
        int port,
        String transportSec,
        List<String> high,
        List<String> caution
    ) {
        String safeHost = defangHost(rawHost);
        List<String> allFindings = new ArrayList<>();
        allFindings.addAll(high);
        allFindings.addAll(caution);

        String baseSeen = "پروتکل: " + proto
            + " · میزبان (غیرقابل‌کلیک): " + QrPayloadRules.isolateLtr(safeHost)
            + (port > 0 ? " · پورت: " + port : "")
            + " · وضعیت لایهٔ امنیتی/رمزنگاری: " + transportSec
            + " (کلیدها، UUID و رمز عبور نمایش داده نمی‌شوند).";

        if (!high.isEmpty()) {
            return new Result(
                Verdict.HIGH_RISK,
                proto,
                safeHost,
                baseSeen + "\n• " + joinLines(allFindings),
                STANDARD_CANNOT_CHECK_FA,
                "از این تنظیمات برای کارهای بانکی یا ورود به حساب‌های مهم استفاده نکن و از منبع معتبر کانفیگ جایگزین بگیر.",
                allFindings
            );
        }
        if (!caution.isEmpty()) {
            return new Result(
                Verdict.CAUTION,
                proto,
                safeHost,
                baseSeen + "\n• " + joinLines(allFindings),
                STANDARD_CANNOT_CHECK_FA,
                "پیش از استفاده، تنظیمات ناقص یا غیرعادی را با ارائه‌دهندهٔ مورداعتماد خودت بررسی کن.",
                allFindings
            );
        }
        return new Result(
            Verdict.NO_SPECIFIC_SIGN,
            proto,
            safeHost,
            "در بخش‌های قابل بررسی نشانهٔ مشخصی پیدا نشد. هویت و رفتار سرور بررسی نشده است.\n" + baseSeen,
            STANDARD_CANNOT_CHECK_FA,
            "تنها از کانفیگ‌هایی استفاده کن که به ارائه‌دهندهٔ آن اعتماد داری و برای کارهای بانکی داخلی از اینترنت مستقیم استفاده کن.",
            Collections.<String>emptyList()
        );
    }

    private static Result unsupported(String reasonFa, String proto) {
        return new Result(
            Verdict.UNSUPPORTED_OR_INCOMPLETE,
            proto,
            "نامشخص",
            reasonFa,
            STANDARD_CANNOT_CHECK_FA,
            "در صورت نیاز، فقط کانفیگ تک‌خطی با یکی از قالب‌های vless://، vmess://، trojan:// یا ss:// وارد کن.",
            Collections.<String>emptyList()
        );
    }

    private static void checkThreatListHost(String host, String sni, OfflineThreatList list, List<String> high) {
        if (list == null) return;
        OfflineThreatList.Indicator hitHost = list.matchDomain(host);
        if (hitHost != null) {
            high.add("میزبان این کانفیگ در فهرست شاخص‌های خطر آفلاین ثبت شده است (" + hitHost.noteFa + ").");
        } else {
            String ipHit = MalvoraThreatFeed.matchMaliciousIp(host);
            if (ipHit != null) {
                high.add("میزبان IP این کانفیگ در فهرست سرورهای بدافزار MALVORA ثبت شده است (" + ipHit + ").");
            }
        }
        if (sni != null && !sni.trim().isEmpty() && !sni.equalsIgnoreCase(host)) {
            OfflineThreatList.Indicator hitSni = list.matchDomain(sni.trim());
            if (hitSni != null) {
                high.add("دامنهٔ SNI این کانفیگ در فهرست شاخص‌های خطر آفلاین ثبت شده است (" + hitSni.noteFa + ").");
            }
        }
    }

    private static final class ParsedUri {
        final String host;
        final int port;
        final Map<String, String> query;

        ParsedUri(String host, int port, Map<String, String> query) {
            this.host = host;
            this.port = port;
            this.query = query;
        }
    }

    private static ParsedUri parseGenericUri(String rest) {
        String s = rest.trim();
        int hash = s.indexOf('#');
        if (hash >= 0) s = s.substring(0, hash);
        int q = s.indexOf('?');
        String queryPart = q >= 0 ? s.substring(q + 1) : "";
        if (q >= 0) s = s.substring(0, q);
        int at = s.lastIndexOf('@');
        if (at < 0 || at >= s.length() - 1) return null;
        String hostPort = s.substring(at + 1);
        int slash = hostPort.indexOf('/');
        if (slash >= 0) hostPort = hostPort.substring(0, slash);
        String[] hp = splitHostPort(hostPort);
        return new ParsedUri(hp[0], parsePort(hp[1]), parseQuery(queryPart));
    }

    private static String[] splitHostPort(String hostPort) {
        String s = hostPort == null ? "" : hostPort.trim();
        if (s.startsWith("[")) {
            int close = s.indexOf(']');
            if (close > 1) {
                String h = s.substring(1, close);
                String p = (close + 2 <= s.length() && s.charAt(close + 1) == ':') ? s.substring(close + 2) : "";
                return new String[]{h, p};
            }
        }
        int colon = s.lastIndexOf(':');
        if (colon > 0) {
            return new String[]{s.substring(0, colon), s.substring(colon + 1)};
        }
        return new String[]{s, ""};
    }

    private static int parsePort(String s) {
        if (s == null || s.trim().isEmpty()) return -1;
        try {
            return Integer.parseInt(s.trim());
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    private static Map<String, String> parseQuery(String query) {
        Map<String, String> map = new HashMap<>();
        if (query == null || query.isEmpty()) return map;
        for (String pair : query.split("&")) {
            int eq = pair.indexOf('=');
            if (eq > 0) {
                String k = pair.substring(0, eq).trim().toLowerCase(Locale.ROOT);
                String v = pair.substring(eq + 1).trim();
                map.put(k, v);
            }
        }
        return map;
    }

    private static String extractSimpleJsonField(String json, String key) {
        String needle = "\"" + key + "\"";
        int idx = json.indexOf(needle);
        if (idx < 0) return "";
        int colon = json.indexOf(':', idx + needle.length());
        if (colon < 0) return "";
        int i = colon + 1;
        while (i < json.length() && Character.isWhitespace(json.charAt(i))) i++;
        if (i >= json.length()) return "";
        if (json.charAt(i) == '"') {
            i++;
            StringBuilder sb = new StringBuilder();
            boolean esc = false;
            while (i < json.length()) {
                char c = json.charAt(i++);
                if (esc) {
                    sb.append(c);
                    esc = false;
                } else if (c == '\\') {
                    esc = true;
                } else if (c == '"') {
                    break;
                } else {
                    sb.append(c);
                }
            }
            return sb.toString().trim();
        }
        int end = i;
        while (end < json.length() && json.charAt(end) != ',' && json.charAt(end) != '}') end++;
        return json.substring(i, end).trim();
    }

    private static byte[] decodeBase64Flexible(String input) {
        if (input == null) return null;
        String clean = input.replace('-', '+').replace('_', '/').replaceAll("\\s+", "");
        int mod = clean.length() % 4;
        if (mod == 2) clean = clean + "==";
        else if (mod == 3) clean = clean + "=";
        else if (mod == 1) return null;
        return SignedRulesVerifier.decodeBase64(clean);
    }

    private static boolean isTruthy(String val) {
        if (val == null) return false;
        String v = val.trim().toLowerCase(Locale.ROOT);
        return "1".equals(v) || "true".equals(v) || "yes".equals(v);
    }

    private static String defangHost(String host) {
        if (host == null) return "نامشخص";
        String clean = host.replaceAll("[\\p{Cc}\\s\\u202A-\\u202E\\u2066-\\u2069]", "");
        if (clean.length() > 70) clean = clean.substring(0, 70) + "…";
        return clean.replace(".", "[.]");
    }

    private static String joinLines(List<String> lines) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < lines.size(); i++) {
            if (i > 0) sb.append("\n• ");
            sb.append(lines.get(i));
        }
        return sb.toString();
    }
}
