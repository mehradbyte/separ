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
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Cryptographic verifier for Separ Offline Threat-Rules Update Bundles (.sepr).
 *
 * Security guarantees:
 * - Verifies SHA256withECDSA (ECDSA P-256 / secp256r1) over the EXACT raw UTF-8 payload bytes
 *   against Separ's pinned X.509 SPKI public key before parsing a single indicator.
 * - Forging or modifying even 1 byte requires breaking ECDSA P-256 (~2^128 security), which
 *   neither attackers nor AI tools can crack.
 * - Enforces monotonic sequence numbers (anti-rollback: seq > currentSeq) so old signed
 *   bundles cannot overwrite newer threat definitions.
 * - Strictly validates every indicator line (domain, package, cert, apk) and refuses
 *   to poison any domain belonging to VerifiedServices or official Separ package IDs.
 * - Zero Android SDK API >= 26 dependencies (built-in RFC-4648 Base64 decoder, safe on API 23+).
 */
public final class SignedRulesVerifier {

    /** Pinned ECDSA P-256 (secp256r1) X.509 SPKI public key matching private key held ONLY by publisher. */
    public static final String OFFICIAL_RULES_PUBLIC_KEY_SPKI_B64 =
        "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE2/Hb6yoHXNqXOQhjkzS1Aer2KnYOpltvMOwrXP/EwSGTZdunsn3USyKnX9UIOiQXPV7F7XDyx7oCfdOiVKc3sQ==";

    public static final int MAX_BUNDLE_BYTES = 256 * 1024;
    public static final int MAX_ENTRIES = 2000;
    public static final int MAX_LINE_LEN = 512;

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

        public VerificationResult(
            boolean ok,
            String errorFa,
            OfflineThreatList mergedList,
            int bundleSeq,
            int addedCount
        ) {
            this.ok = ok;
            this.errorFa = errorFa;
            this.mergedList = mergedList;
            this.bundleSeq = bundleSeq;
            this.addedCount = addedCount;
        }

        public static VerificationResult fail(String msgFa) {
            return new VerificationResult(false, msgFa, null, 0, 0);
        }
    }

    public static VerificationResult verifyAndMerge(
        byte[] rawBundleBytes,
        OfflineThreatList baseList,
        int minRequiredSeqExclusive
    ) {
        return verifyAndMerge(rawBundleBytes, OFFICIAL_RULES_PUBLIC_KEY_SPKI_B64, baseList, minRequiredSeqExclusive);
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

        // Signature verified cleanly — now parse and validate exact payload text
        OfflineThreatList base = baseList != null ? baseList : OfflineThreatList.bundledDefault();
        String payloadText = new String(exactPayloadBytes, StandardCharsets.UTF_8);
        String[] lines = payloadText.split("\n");

        String version = null;
        int seq = -1;
        String date = null;
        List<OfflineThreatList.Indicator> newIndicators = new ArrayList<>();

        for (String rawLine : lines) {
            String line = rawLine.trim();
            if (line.isEmpty() || line.startsWith("#")) continue;
            if (line.length() > MAX_LINE_LEN) {
                return VerificationResult.fail("خط بیش از حد طولانی در فایل قوانین دیده شد.");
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
            } else if (line.contains("|")) {
                if (newIndicators.size() >= MAX_ENTRIES) {
                    return VerificationResult.fail("تعداد شاخص‌ها از سقف مجاز فراتر رفته است.");
                }
                OfflineThreatList.Indicator parsed = parseAndValidateIndicator(line);
                if (parsed != null) {
                    newIndicators.add(parsed);
                }
            }
        }

        if (version == null || version.isEmpty() || seq <= 0 || date == null || !date.matches("\\d{4}-\\d{2}-\\d{2}")) {
            return VerificationResult.fail("فرادادهٔ نسخه (version/seq/date) در فایل کامل نیست.");
        }
        if (seq <= minRequiredSeqExclusive) {
            return VerificationResult.fail(
                "این فایل قدیمی‌تر یا هم‌نسخهٔ فهرست فعلی است (نسخهٔ " + seq + ") و برای جلوگیری از بازگشت به نسخهٔ قبلی رد شد."
            );
        }

        Map<String, OfflineThreatList.Indicator> mergedMap = new LinkedHashMap<>();
        for (OfflineThreatList.Indicator item : base.entries()) {
            mergedMap.put(item.type + ":" + item.value, item);
        }
        int added = 0;
        for (OfflineThreatList.Indicator item : newIndicators) {
            String key = item.type + ":" + item.value;
            if (!mergedMap.containsKey(key)) {
                added++;
            }
            mergedMap.put(key, item);
        }

        OfflineThreatList merged = new OfflineThreatList(
            version,
            date,
            OfflineThreatList.SignatureStatus.SIGNED_UPDATE_VERIFIED,
            new ArrayList<>(mergedMap.values()),
            seq
        );
        return new VerificationResult(true, null, merged, seq, added);
    }

    private static OfflineThreatList.Indicator parseAndValidateIndicator(String line) {
        String[] parts = line.split("\\|", 5);
        if (parts.length < 5) return null;
        String type = parts[0].trim().toLowerCase(Locale.ROOT);
        String value = parts[1].trim().toLowerCase(Locale.ROOT);
        String confidence = parts[2].trim().toLowerCase(Locale.ROOT);
        String source = parts[3].trim();
        String noteFa = parts[4].trim();
        if (value.isEmpty() || source.isEmpty() || noteFa.isEmpty()) return null;

        if ("domain".equals(type)) {
            if (value.length() < 4 || !value.contains(".") || value.contains("*") || value.contains(" ")
                || value.contains("/") || VerifiedServices.findOwnerByHost(value) != null) {
                return null;
            }
            return new OfflineThreatList.Indicator("domain", value, source, confidence, noteFa);
        }
        if ("package".equals(type)) {
            if (!value.contains(".") || value.contains(" ") || "ir.separ.android".equals(value)
                || "ir.separ.android.play".equals(value)) {
                return null;
            }
            return new OfflineThreatList.Indicator("package", value, source, confidence, noteFa);
        }
        if ("cert".equals(type) || "apk".equals(type)) {
            String hex = ApkStructureRules.normalizeHex(value);
            if (!isHex64(hex)) return null;
            return new OfflineThreatList.Indicator(type, hex, source, confidence, noteFa);
        }
        return null;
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
