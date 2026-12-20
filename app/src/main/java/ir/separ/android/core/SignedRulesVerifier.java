package ir.separ.android.core;

import java.nio.charset.StandardCharsets;
import java.security.InvalidKeyException;
import java.security.KeyFactory;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.security.Signature;
import java.security.SignatureException;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Cryptographic verifier and strict parser for Separ Offline Threat-Rules Update Bundles (.sepr).
 *
 * Security guarantees (P0.1):
 * - Verifies SHA256withECDSA (ECDSA P-256 / secp256r1) over the EXACT raw UTF-8 payload bytes
 *   against Separ's pinned X.509 SPKI public key before parsing a single indicator.
 * - Supports threat indicators (domain, package, cert, apk), verified banking references (bankcert),
 *   and explicit revocations (revoke_bankcert, revoke_domain, revoke_package, revoke_cert, revoke_apk)
 *   so merging with bundled defaults NEVER resurrects a revoked reference.
 * - Strict fail-closed validation: unknown types, malformed records, invalid package IDs, or invalid
 *   64-hex SHA-256 digests reject the ENTIRE bundle so the last valid active database stays intact.
 * - Strictly separates malicious `cert` indicators from trusted `bankcert` references.
 * - Distinguishes new update import (seq > currentActiveSeq) from restart reload (seq > bundledSeq).
 * - Zero Android SDK API >= 26 dependencies (built-in RFC-4648 Base64 decoder, safe on API 23+).
 */
public final class SignedRulesVerifier {

    /** Pinned ECDSA P-256 (secp256r1) X.509 SPKI public key matching private key held ONLY by publisher. */
    public static final String OFFICIAL_RULES_PUBLIC_KEY_SPKI_B64 =
        "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE2/Hb6yoHXNqXOQhjkzS1Aer2KnYOpltvMOwrXP/EwSGTZdunsn3USyKnX9UIOiQXPV7F7XDyx7oCfdOiVKc3sQ==";

    public static final int MAX_BUNDLE_BYTES = 256 * 1024;
    public static final int MAX_ENTRIES = 2000;
    public static final int MAX_LINE_LEN = 512;
    public static final int SUPPORTED_MAX_SCHEMA = 2;

    private static final String HEADER_LINE = "SEPAR-RULES-V1";
    private static final String SIG_PREFIX = "SIGNATURE:";
    private static final byte[] PAYLOAD_DELIM = "\n---PAYLOAD---\n".getBytes(StandardCharsets.UTF_8);

    private SignedRulesVerifier() {}

    public static final class VerificationResult {
        public final boolean ok;
        public final String errorFa;
        public final OfflineThreatList mergedList;
        public final int bundleSeq;
        public final int addedCount;
        public final int revokedCount;

        public VerificationResult(
            boolean ok,
            String errorFa,
            OfflineThreatList mergedList,
            int bundleSeq,
            int addedCount
        ) {
            this(ok, errorFa, mergedList, bundleSeq, addedCount, 0);
        }

        public VerificationResult(
            boolean ok,
            String errorFa,
            OfflineThreatList mergedList,
            int bundleSeq,
            int addedCount,
            int revokedCount
        ) {
            this.ok = ok;
            this.errorFa = errorFa;
            this.mergedList = mergedList;
            this.bundleSeq = bundleSeq;
            this.addedCount = addedCount;
            this.revokedCount = revokedCount;
        }

        public static VerificationResult fail(String msgFa) {
            return new VerificationResult(false, msgFa, null, 0, 0, 0);
        }
    }

    /**
     * Imports a newly supplied signed bundle (enforces seq > currentActiveSeq).
     */
    public static VerificationResult verifyAndMerge(
        byte[] rawBundleBytes,
        OfflineThreatList baseList,
        int minRequiredSeqExclusive
    ) {
        return verifyAndMerge(rawBundleBytes, OFFICIAL_RULES_PUBLIC_KEY_SPKI_B64, baseList, minRequiredSeqExclusive);
    }

    /**
     * Reloads an already-accepted persisted signed bundle after app restart (enforces seq > bundledSeq).
     */
    public static VerificationResult verifyForReload(
        byte[] rawBundleBytes,
        OfflineThreatList bundledBase
    ) {
        OfflineThreatList base = bundledBase != null ? bundledBase : OfflineThreatList.bundledDefault();
        return verifyAndMerge(rawBundleBytes, OFFICIAL_RULES_PUBLIC_KEY_SPKI_B64, base, base.sequenceNumber);
    }

    public static VerificationResult verifyForReload(
        byte[] rawBundleBytes,
        String spkiPublicKeyB64,
        OfflineThreatList bundledBase
    ) {
        OfflineThreatList base = bundledBase != null ? bundledBase : OfflineThreatList.bundledDefault();
        return verifyAndMerge(rawBundleBytes, spkiPublicKeyB64, base, base.sequenceNumber);
    }

    public static VerificationResult verifyAndMerge(
        byte[] rawBundleBytes,
        String spkiPublicKeyB64,
        OfflineThreatList baseList,
        int minRequiredSeqExclusive
    ) {
        if (rawBundleBytes == null || rawBundleBytes.length < 32) {
            return VerificationResult.fail("فایل انتخاب‌شده خالی یا خیلی کوتاه است.");
        }
        if (rawBundleBytes.length > MAX_BUNDLE_BYTES) {
            return VerificationResult.fail("حجم فایل قوانین بیش از حد مجاز (۲۵۶ کیلوبایت) است.");
        }

        int delimIdx = indexOf(rawBundleBytes, PAYLOAD_DELIM);
        if (delimIdx <= 0) {
            return VerificationResult.fail("ساختار فایل معتبر نیست (فرمت رسمی SEPAR-RULES-V1 دیده نشد).");
        }

        String headerPart = new String(rawBundleBytes, 0, delimIdx, StandardCharsets.UTF_8).replace("\r", "");
        String[] headerLines = headerPart.split("\n", -1);
        if (headerLines.length != 2 || !HEADER_LINE.equals(headerLines[0]) || !headerLines[1].startsWith(SIG_PREFIX)) {
            return VerificationResult.fail("سربرگ یا فرمت امضای فایل معتبر نیست.");
        }

        String sigB64 = headerLines[1].substring(SIG_PREFIX.length()).trim();
        byte[] sigBytes = decodeBase64(sigB64);
        byte[] pubBytes = decodeBase64(spkiPublicKeyB64 == null ? "" : spkiPublicKeyB64.trim());
        if (sigBytes == null || sigBytes.length < 16 || pubBytes == null || pubBytes.length < 32) {
            return VerificationResult.fail("دادهٔ امضای دیجیتال یا کلید عمومی معتبر نیست.");
        }

        int payloadStart = delimIdx + PAYLOAD_DELIM.length;
        if (payloadStart >= rawBundleBytes.length) {
            return VerificationResult.fail("محتوای قوانین درون فایل خالی است.");
        }
        byte[] exactPayloadBytes = Arrays.copyOfRange(rawBundleBytes, payloadStart, rawBundleBytes.length);

        try {
            KeyFactory kf = KeyFactory.getInstance("EC");
            PublicKey pubKey = kf.generatePublic(new X509EncodedKeySpec(pubBytes));
            Signature verifier = Signature.getInstance("SHA256withECDSA");
            verifier.initVerify(pubKey);
            verifier.update(exactPayloadBytes);
            if (!verifier.verify(sigBytes)) {
                return VerificationResult.fail("امضای دیجیتال (ECDSA) معتبر نیست! فایل جعلی یا دستکاری‌شده است.");
            }
        } catch (NoSuchAlgorithmException | InvalidKeySpecException | InvalidKeyException | SignatureException | RuntimeException e) {
            return VerificationResult.fail("خطا در تأیید امضای رمزنگاری فایل.");
        }

        // Signature verified cleanly — now parse and strictly validate every single record
        OfflineThreatList base = baseList != null ? baseList : OfflineThreatList.bundledDefault();
        String payloadText = new String(exactPayloadBytes, StandardCharsets.UTF_8);
        String[] lines = payloadText.split("\n");

        String version = null;
        int seq = -1;
        String date = null;
        int schemaVersion = 1;
        List<OfflineThreatList.Indicator> newIndicators = new ArrayList<>();
        List<Revocation> revocations = new ArrayList<>();

        for (int lineIdx = 0; lineIdx < lines.length; lineIdx++) {
            String line = lines[lineIdx].trim();
            if (line.isEmpty() || line.startsWith("#")) continue;
            if (line.length() > MAX_LINE_LEN) {
                return VerificationResult.fail("خط بیش از حد طولانی در فایل قوانین دیده شد (خط " + (lineIdx + 1) + ").");
            }

            if (line.startsWith("version=")) {
                version = line.substring("version=".length()).trim();
            } else if (line.startsWith("seq=")) {
                try {
                    seq = Integer.parseInt(line.substring("seq=".length()).trim());
                } catch (NumberFormatException e) {
                    return VerificationResult.fail("شمارهٔ توالی (seq) در فایل معتبر نیست.");
                }
            } else if (line.startsWith("date=")) {
                date = line.substring("date=".length()).trim();
            } else if (line.startsWith("schema=")) {
                try {
                    schemaVersion = Integer.parseInt(line.substring("schema=".length()).trim());
                } catch (NumberFormatException e) {
                    return VerificationResult.fail("نسخهٔ ساختار (schema) در فایل معتبر نیست.");
                }
                if (schemaVersion < 1 || schemaVersion > SUPPORTED_MAX_SCHEMA) {
                    return VerificationResult.fail("این فایل نیازمند نسخهٔ جدیدتر سپر است (schema=" + schemaVersion + ").");
                }
            } else if (line.contains("|")) {
                if (newIndicators.size() + revocations.size() >= MAX_ENTRIES) {
                    return VerificationResult.fail("تعداد رکوردها از سقف مجاز (" + MAX_ENTRIES + ") فراتر رفته است.");
                }
                ParseOutcome parsed = parseAndValidateRecord(line, lineIdx + 1);
                if (parsed.errorFa != null) {
                    // Fail-closed: reject entire bundle on any malformed/unknown/trust-violating record
                    return VerificationResult.fail(parsed.errorFa);
                }
                if (parsed.revocation != null) {
                    revocations.add(parsed.revocation);
                } else if (parsed.indicator != null) {
                    newIndicators.add(parsed.indicator);
                }
            } else {
                return VerificationResult.fail("دستور یا سطر ناشناخته در فایل قوانین دیده شد (خط " + (lineIdx + 1) + ").");
            }
        }

        if (version == null || version.isEmpty() || seq <= 0 || date == null || !isValidIsoDate(date)) {
            return VerificationResult.fail("فرادادهٔ نسخه (version/seq/date) در فایل کامل یا معتبر نیست.");
        }
        if (seq <= minRequiredSeqExclusive) {
            return VerificationResult.fail(
                "این فایل قدیمی‌تر یا هم‌نسخهٔ فهرست فعلی است (نسخهٔ " + seq + ") و برای جلوگیری از بازگشت به نسخهٔ قبلی رد شد."
            );
        }

        // Reject contradictory bundle where the exact same cert hash is both malicious `cert` and trusted `bankcert`
        Set<String> maliciousCerts = new HashSet<>();
        for (OfflineThreatList.Indicator item : newIndicators) {
            if ("cert".equals(item.type)) {
                maliciousCerts.add(item.value);
            }
        }
        for (OfflineThreatList.Indicator item : newIndicators) {
            if ("bankcert".equals(item.type)) {
                String sha = extractBankCertSha(item.value);
                if (maliciousCerts.contains(sha)) {
                    return VerificationResult.fail("تضاد امنیتی در فایل قوانین: یک گواهی هم‌زمان به‌عنوان بدافزار و مرجع بانکی ثبت شده است.");
                }
            }
        }

        Map<String, OfflineThreatList.Indicator> mergedMap = new LinkedHashMap<>();
        for (OfflineThreatList.Indicator item : base.entries()) {
            mergedMap.put(item.type + ":" + item.value, item);
        }

        // Apply revocations FIRST against base so revoked entries cannot survive merge
        int revoked = 0;
        for (Revocation rev : revocations) {
            revoked += applyRevocation(mergedMap, rev);
        }

        // Then apply new indicators (and re-apply revocations if a bundle revoked its own base entry)
        int added = 0;
        for (OfflineThreatList.Indicator item : newIndicators) {
            String key = item.type + ":" + item.value;
            if (!mergedMap.containsKey(key)) {
                added++;
            }
            mergedMap.put(key, item);
        }

        // Re-enforce revocations so a revoked bankcert or indicator is guaranteed absent after merge
        for (Revocation rev : revocations) {
            applyRevocation(mergedMap, rev);
        }

        OfflineThreatList merged = new OfflineThreatList(
            version,
            date,
            OfflineThreatList.SignatureStatus.SIGNED_UPDATE_VERIFIED,
            new ArrayList<>(mergedMap.values()),
            seq
        );
        return new VerificationResult(true, null, merged, seq, added, revoked);
    }

    private static int applyRevocation(Map<String, OfflineThreatList.Indicator> map, Revocation rev) {
        int removed = 0;
        if ("bankcert".equals(rev.targetType) && rev.value.endsWith(":*")) {
            String pkgPrefix = "bankcert:" + rev.value.substring(0, rev.value.length() - 1);
            List<String> toRemove = new ArrayList<>();
            for (String k : map.keySet()) {
                if (k.startsWith(pkgPrefix)) {
                    toRemove.add(k);
                }
            }
            for (String k : toRemove) {
                map.remove(k);
                removed++;
            }
            return removed;
        }
        String key = rev.targetType + ":" + rev.value;
        if (map.remove(key) != null) {
            removed++;
        }
        return removed;
    }

    private static final class Revocation {
        final String targetType;
        final String value;

        Revocation(String targetType, String value) {
            this.targetType = targetType;
            this.value = value;
        }
    }

    private static final class ParseOutcome {
        final OfflineThreatList.Indicator indicator;
        final Revocation revocation;
        final String errorFa;

        private ParseOutcome(OfflineThreatList.Indicator indicator, Revocation revocation, String errorFa) {
            this.indicator = indicator;
            this.revocation = revocation;
            this.errorFa = errorFa;
        }

        static ParseOutcome ok(OfflineThreatList.Indicator ind) { return new ParseOutcome(ind, null, null); }
        static ParseOutcome revoke(Revocation rev) { return new ParseOutcome(null, rev, null); }
        static ParseOutcome err(String msg) { return new ParseOutcome(null, null, msg); }
    }

    private static ParseOutcome parseAndValidateRecord(String line, int lineNum) {
        String[] parts = line.split("\\|", 5);
        if (parts.length < 5) {
            return ParseOutcome.err("ساختار رکورد ناقص است (خط " + lineNum + ").");
        }
        String type = parts[0].trim().toLowerCase(Locale.ROOT);
        String rawValue = parts[1].trim();
        String value = rawValue.toLowerCase(Locale.ROOT);
        String confidence = parts[2].trim().toLowerCase(Locale.ROOT);
        String source = parts[3].trim();
        String noteFa = parts[4].trim();

        if (value.isEmpty() || source.isEmpty() || noteFa.isEmpty()) {
            return ParseOutcome.err("فیلدهای الزامی رکورد خالی هستند (خط " + lineNum + ").");
        }
        if (!"high".equals(confidence) && !"medium".equals(confidence) && !"low".equals(confidence)) {
            return ParseOutcome.err("سطح اطمینان رکورد معتبر نیست (خط " + lineNum + ").");
        }

        if ("domain".equals(type)) {
            if (value.length() < 4 || !value.contains(".") || value.contains("*") || value.contains(" ")
                || value.contains("/") || VerifiedServices.findOwnerByHost(value) != null) {
                return ParseOutcome.err("دامنهٔ نامعتبر یا مغایر با سرویس رسمی در فایل قوانین (خط " + lineNum + ").");
            }
            return ParseOutcome.ok(new OfflineThreatList.Indicator("domain", value, source, confidence, noteFa));
        }

        if ("package".equals(type)) {
            if (!isValidPackageName(value) || "ir.separ.android".equals(value) || "ir.separ.android.play".equals(value)) {
                return ParseOutcome.err("شناسه بستهٔ نامعتبر در فایل قوانین (خط " + lineNum + ").");
            }
            return ParseOutcome.ok(new OfflineThreatList.Indicator("package", value, source, confidence, noteFa));
        }

        if ("cert".equals(type) || "apk".equals(type)) {
            String hex = ApkStructureRules.normalizeHex(value);
            if (!isHex64(hex)) {
                return ParseOutcome.err("اثرانگشت SHA-256 نامعتبر در رکورد " + type + " (خط " + lineNum + ").");
            }
            return ParseOutcome.ok(new OfflineThreatList.Indicator(type, hex, source, confidence, noteFa));
        }

        if ("bankcert".equals(type)) {
            String normalized = normalizeAndValidateBankCertValue(value, false);
            if (normalized == null) {
                return ParseOutcome.err("رکورد مرجع بانکی (bankcert) مخدوش یا نامعتبر است (خط " + lineNum + ").");
            }
            return ParseOutcome.ok(new OfflineThreatList.Indicator("bankcert", normalized, source, confidence, noteFa));
        }

        if ("revoke_bankcert".equals(type)) {
            String normalized = normalizeAndValidateBankCertValue(value, true);
            if (normalized == null) {
                return ParseOutcome.err("رکورد لغو مرجع بانکی (revoke_bankcert) نامعتبر است (خط " + lineNum + ").");
            }
            return ParseOutcome.revoke(new Revocation("bankcert", normalized));
        }

        if ("revoke_domain".equals(type)) {
            if (value.length() < 4 || !value.contains(".") || value.contains(" ") || value.contains("/")) {
                return ParseOutcome.err("رکورد لغو دامنه نامعتبر است (خط " + lineNum + ").");
            }
            return ParseOutcome.revoke(new Revocation("domain", value));
        }

        if ("revoke_package".equals(type)) {
            if (!isValidPackageName(value)) {
                return ParseOutcome.err("رکورد لغو بسته نامعتبر است (خط " + lineNum + ").");
            }
            return ParseOutcome.revoke(new Revocation("package", value));
        }

        if ("revoke_cert".equals(type) || "revoke_apk".equals(type)) {
            String hex = ApkStructureRules.normalizeHex(value);
            if (!isHex64(hex)) {
                return ParseOutcome.err("رکورد لغو هش نامعتبر است (خط " + lineNum + ").");
            }
            return ParseOutcome.revoke(new Revocation(type.substring("revoke_".length()), hex));
        }

        return ParseOutcome.err("نوع رکورد ناشناخته در فایل قوانین («" + type + "» در خط " + lineNum + ").");
    }

    /**
     * Validates `packageName:sha256` (where sha256 may contain colons/uppercase before normalization)
     * or `packageName:*` when allowWildcardForRevocation is true.
     */
    static String normalizeAndValidateBankCertValue(String raw, boolean allowWildcardForRevocation) {
        if (raw == null) return null;
        int firstColon = raw.indexOf(':');
        if (firstColon <= 0 || firstColon >= raw.length() - 1) return null;
        String pkg = raw.substring(0, firstColon).trim().toLowerCase(Locale.ROOT);
        String rest = raw.substring(firstColon + 1).trim();
        if (!isValidPackageName(pkg)) return null;
        if ("ir.separ.android".equals(pkg) || "ir.separ.android.play".equals(pkg)) return null;
        if (allowWildcardForRevocation && "*".equals(rest)) {
            return pkg + ":*";
        }
        String hex = ApkStructureRules.normalizeHex(rest);
        if (!isHex64(hex)) return null;
        return pkg + ":" + hex;
    }

    private static String extractBankCertSha(String normalizedBankCertValue) {
        int idx = normalizedBankCertValue.indexOf(':');
        return idx >= 0 ? normalizedBankCertValue.substring(idx + 1) : "";
    }

    private static boolean isValidPackageName(String pkg) {
        if (pkg == null || pkg.length() < 3 || pkg.length() > 160) return false;
        if (!pkg.contains(".") || pkg.startsWith(".") || pkg.endsWith(".") || pkg.contains("..")) return false;
        for (int i = 0; i < pkg.length(); i++) {
            char c = pkg.charAt(i);
            boolean ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_';
            if (!ok) return false;
        }
        return true;
    }

    private static boolean isValidIsoDate(String date) {
        if (date == null || !date.matches("\\d{4}-\\d{2}-\\d{2}")) return false;
        int year = Integer.parseInt(date.substring(0, 4));
        int month = Integer.parseInt(date.substring(5, 7));
        int day = Integer.parseInt(date.substring(8, 10));
        return year >= 2024 && year <= 2100 && month >= 1 && month <= 12 && day >= 1 && day <= 31;
    }

    private static boolean isHex64(String s) {
        if (s == null || s.length() != 64) return false;
        for (int i = 0; i < 64; i++) {
            char c = s.charAt(i);
            boolean hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
            if (!hex) return false;
        }
        return true;
    }

    private static int indexOf(byte[] haystack, byte[] needle) {
        outer:
        for (int i = 0; i <= haystack.length - needle.length; i++) {
            for (int j = 0; j < needle.length; j++) {
                if (haystack[i + j] != needle[j]) continue outer;
            }
            return i;
        }
        return -1;
    }

    /**
     * Built-in RFC-4648 Base64 decoder (ignores ASCII whitespace), compatible with Android API 23+.
     */
    static byte[] decodeBase64(String input) {
        if (input == null) return null;
        StringBuilder clean = new StringBuilder(input.length());
        for (int i = 0; i < input.length(); i++) {
            char c = input.charAt(i);
            if (!Character.isWhitespace(c)) {
                clean.append(c);
            }
        }
        int len = clean.length();
        if (len == 0 || (len % 4) != 0) return null;

        int pad = 0;
        if (clean.charAt(len - 1) == '=') pad++;
        if (clean.charAt(len - 2) == '=') pad++;
        byte[] out = new byte[(len * 3) / 4 - pad];

        int outIdx = 0;
        for (int i = 0; i < len; i += 4) {
            int c0 = b64Val(clean.charAt(i));
            int c1 = b64Val(clean.charAt(i + 1));
            int c2 = clean.charAt(i + 2) == '=' ? -2 : b64Val(clean.charAt(i + 2));
            int c3 = clean.charAt(i + 3) == '=' ? -2 : b64Val(clean.charAt(i + 3));
            if (c0 < 0 || c1 < 0 || c2 == -1 || c3 == -1) return null;

            int v0 = c0;
            int v1 = c1;
            int v2 = c2 == -2 ? 0 : c2;
            int v3 = c3 == -2 ? 0 : c3;
            int block = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;

            out[outIdx++] = (byte) ((block >> 16) & 0xFF);
            if (c2 != -2 && outIdx < out.length) {
                out[outIdx++] = (byte) ((block >> 8) & 0xFF);
            }
            if (c3 != -2 && outIdx < out.length) {
                out[outIdx++] = (byte) (block & 0xFF);
            }
        }
        return out;
    }

    private static int b64Val(char c) {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return c - 'a' + 26;
        if (c >= '0' && c <= '9') return c - '0' + 52;
        if (c == '+') return 62;
        if (c == '/') return 63;
        return -1;
    }
}
