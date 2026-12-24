package ir.separ.android.core;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.zip.DataFormatException;
import java.util.zip.Inflater;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Pure-Java static APK forensic & IOC inspection engine.
 * Compatible with Android API 23–35 and standard JDK 17 unit tests.
 *
 * Incorporates reverse-engineered Iranian Android malware heuristics & attribution:
 *   MALVORA / Webamooz — https://malvora.webamooz.com (CC BY 4.0 / MIT)
 *
 * Detects (100% offline, zero extra permissions):
 * 1. Known Iranian banking RAT package IDs, signing cert SHA-256s, APK SHA-256s, and native/DEX hashes.
 * 2. Custom non-standard AppComponentFactory (in-memory DEX packers like Velora/Vision).
 * 3. Fake ZIP encryption bit (0x0001) + raw-DEFLATE resilient reading that bypasses fake flags.
 * 4. ZIP overlapping local-header trick (anti-analysis tampering) & SignatureKiller / origin.apk.
 * 5. Embedded dropper payloads (assets/*.apk, res/raw/*.apk, assets/*.dex) & single-byte XOR'd DEX/APK.
 * 6. Stub-DEX (< 25 KB / < 65 KB) + native library (.so) + high-entropy encrypted assets (20 KB+ / 150 KB+).
 * 7. Offline AES-256-CTR decryption of Velora/Vision config assets (dd.txt, ddv.txt, data.txt).
 * 8. Plaintext malicious Firebase project ID scan inside resources.arsc (bypasses DEX packers!).
 * 9. Static family signatures: Velora/Vision, Zirex (Dolatyar), funytun, Lebeka (B4A), CatX, Spider RAT.
 * 10. Packer native libs (excluding benign Google Play libpairip*) and Velora libnova*.so stubs.
 * 11. Suspicious auto-generated packer X.509 signing certificates (O=np/OU=np/CN=np or >200-year validity).
 */
public final class ApkStructureRules {

    private static final int SIG_EOCD = 0x06054b50;
    private static final int SIG_CEN = 0x02014b50;
    private static final int SIG_LOC = 0x04034b50;
    private static final int FLAG_ENCRYPTED = 0x0001;
    private static final int MAX_EOCD_SCAN = 65535 + 22;
    private static final int ENTROPY_SAMPLE_BYTES = 32768;
    private static final int MAX_DEX_SCAN_BYTES = 512 * 1024;
    private static final int MAX_ARSC_SCAN_BYTES = 4 * 1024 * 1024;
    private static final int MAX_CONFIG_ASSET_BYTES = 64 * 1024;

    // Public family AES-256-CTR key/nonce documented by MALVORA / Webamooz (tools/velora_assets_decrypt.py, MIT)
    private static final byte[] VELORA_AES_KEY = decodeHexBytes(
        "5160766a1e9a59ec42be90d9c9f7aa7bca7245abb3d3716e9b0178acef6dd2ef"
    );
    private static final byte[] VELORA_CTR_IV = decodeHexBytes(
        "93b3a259ea9543950000000000000000"
    );

    private static byte[] decodeHexBytes(String hex) {
        if (hex == null || (hex.length() % 2) != 0) return null;
        byte[] out = new byte[hex.length() / 2];
        for (int i = 0; i < out.length; i++) {
            int hi = Character.digit(hex.charAt(i * 2), 16);
            int lo = Character.digit(hex.charAt(i * 2 + 1), 16);
            if (hi < 0 || lo < 0) return null;
            out[i] = (byte) ((hi << 4) | lo);
        }
        return out;
    }

    private static final Pattern VELORA_NOVA_LIB = Pattern.compile(
        "^libnova[0-9a-f]{4,12}\\.so$"
    );
    private static final Pattern ROOT_DEX_PATTERN = Pattern.compile("^classes\\d*\\.dex$");
    private static final String[] PERSIAN_TELEGRAM_STEALER_LURES = new String[]{
        "شماره کارت", "رمز دوم", "یارانه", "ابلاغیه", "کارت عروسی"
    };

    private static final String[] PACKER_LIB_PREFIXES = new String[]{
        "libjiagu", "libdexhelper", "libshell", "libapkprotect", "libyximg", "libsecexe",
        "libnesec", "libprotectclass", "libbaiduprotect", "libtup.so", "libmobisec",
        "libdexprotector", "libcms.so", "libstub", "libjni_encrypt", "libdexjni",
        "libtosprotection", "libsgmain", "libcovault", "libapp_protect", "liblegu",
        "libnqshield", "libkwscmm", "libijm", "libexec.so", "libappguard",
        "libdexload", "libvdog", "libfdog"
    };

    private static final Set<String> BENIGN_ASSET_EXTENSIONS = Collections.unmodifiableSet(new HashSet<>(Arrays.asList(
        ".ttf", ".otf", ".woff", ".woff2",
        ".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp", ".ico", ".svg",
        ".mp3", ".mp4", ".m4a", ".ogg", ".wav", ".aac", ".webm", ".mkv",
        ".pdf", ".zip", ".gz", ".br", ".xz", ".7z",
        ".so", ".wasm", ".tflite", ".onnx", ".db", ".sqlite", ".realm",
        ".html", ".htm", ".css", ".js", ".json", ".xml", ".txt", ".csv", ".md"
    )));

    private static final Set<String> STANDARD_COMPONENT_FACTORIES = Collections.unmodifiableSet(new HashSet<>(Arrays.asList(
        "androidx.core.app.CoreComponentFactory",
        "android.support.v4.app.CoreComponentFactory",
        "android.app.AppComponentFactory"
    )));

    private static final Map<String, String> KNOWN_MALWARE_PACKAGES;
    private static final Map<String, String> KNOWN_MALWARE_CERT_SHA256;
    private static final Map<String, String> KNOWN_MALWARE_APK_SHA256;
    private static final Map<String, String> KNOWN_MALWARE_COMPONENT_SHA256;

    static {
        Map<String, String> pkgs = new HashMap<>();
        pkgs.put("com.velora.cloud", "بدافزار بانکی شناخته‌شده (Velora / Vision)");
        pkgs.put("io.obsidianx", "بدافزار بانکی شناخته‌شده (Velora / ObsidianX)");
        pkgs.put("com.r800n8r0t2", "بدافزار بانکی شناخته‌شده (CatX Remote)");
        KNOWN_MALWARE_PACKAGES = Collections.unmodifiableMap(pkgs);

        Map<String, String> certs = new HashMap<>();
        certs.put(
            "492682f877607ee99df2ddd2bd5953fd727bdf6e19d397de9dbbafd582bcad75",
            "گواهی امضای بدافزار بانکی Velora/Vision (حتی اگر نام بسته تغییر کرده باشد)"
        );
        KNOWN_MALWARE_CERT_SHA256 = Collections.unmodifiableMap(certs);

        Map<String, String> apks = new HashMap<>();
        apks.put(
            "4e882acda2e3b92237f416d5a0ebd69d226e0988c500535f7371140aa5e7bfa9",
            "نمونهٔ شناخته‌شدهٔ بدافزار Velora/Vision (Vision-41738.apk)"
        );
        KNOWN_MALWARE_APK_SHA256 = Collections.unmodifiableMap(apks);

        Map<String, String> comps = new HashMap<>();
        comps.put(
            "a81a1f9a2d13666efcc675b75a7e5b356abf5bd5c35b8731038b5c5f1ec05e06",
            "کتابخانهٔ بومی پکر Velora/Vision (arm64 libnova3c70d1.so)"
        );
        comps.put(
            "348f1c3c6d720d5fc0d85708ae332c999326564c95f24929e4a185c29dc1a147",
            "کتابخانهٔ بومی پکر Velora/Vision (arm32 libnova3c70d1.so)"
        );
        comps.put(
            "2caf78bdbeb78e1e63dffcfb635d25d008f0e55c14d801b23566246c6be786d7",
            "پایلود رمزشدهٔ مرحلهٔ دوم Velora/Vision (state-filter.proto)"
        );
        comps.put(
            "98aa414086aad53045f5cb48e5d0e63aab6f65823bd3c77e679cb2d68124dcf9",
            "فایل classes.dex فریبندهٔ Velora/Vision"
        );
        KNOWN_MALWARE_COMPONENT_SHA256 = Collections.unmodifiableMap(comps);
    }

    private ApkStructureRules() {}

    public static String normalizeHex(String hex) {
        if (hex == null) return "";
        return hex.replace(":", "").replace(" ", "").trim().toLowerCase(Locale.ROOT);
    }

    public static String matchKnownMalwarePackage(String packageName) {
        if (packageName == null) return null;
        return KNOWN_MALWARE_PACKAGES.get(packageName.trim().toLowerCase(Locale.ROOT));
    }

    public static String matchKnownMalwareCertSha256(String certSha256Hex) {
        String norm = normalizeHex(certSha256Hex);
        if (norm.isEmpty()) return null;
        return KNOWN_MALWARE_CERT_SHA256.get(norm);
    }

    public static String matchKnownMalwareApkSha256(String apkSha256Hex) {
        String norm = normalizeHex(apkSha256Hex);
        if (norm.isEmpty()) return null;
        return KNOWN_MALWARE_APK_SHA256.get(norm);
    }

    public static String matchKnownMalwareComponentSha256(String componentSha256Hex) {
        String norm = normalizeHex(componentSha256Hex);
        if (norm.isEmpty()) return null;
        return KNOWN_MALWARE_COMPONENT_SHA256.get(norm);
    }

    public static boolean isSuspiciousAppComponentFactory(String factoryClassName) {
        if (factoryClassName == null) return false;
        String trimmed = factoryClassName.trim();
        if (trimmed.isEmpty()) return false;
        return !STANDARD_COMPONENT_FACTORIES.contains(trimmed);
    }

    public static boolean isSuspiciousPackerCertificate(String subjectDn, long validityYears) {
        if (subjectDn != null) {
            String lower = subjectDn.toLowerCase(Locale.ROOT).replace(" ", "");
            if (lower.contains("cn=np") && lower.contains("o=np") && lower.contains("ou=np")) {
                return true;
            }
        }
        return validityYears >= 200;
    }

    /**
     * Reads ZIP entry names directly from the raw Central Directory.
     * Succeeds even when fake encryption bits or overlapping headers break standard ZipFile parsers.
     */
    public static List<String> listEntryNamesRaw(File apkFile, int maxEntries) {
        if (apkFile == null || !apkFile.isFile() || !apkFile.canRead() || maxEntries <= 0) {
            return Collections.emptyList();
        }
        try (RandomAccessFile raf = new RandomAccessFile(apkFile, "r")) {
            byte[] cd = readCentralDirectoryBytes(raf);
            if (cd == null) return Collections.emptyList();
            List<String> names = new ArrayList<>();
            int pos = 0;
            while (pos + 46 <= cd.length && names.size() < maxEntries) {
                if (readIntLE(cd, pos) != SIG_CEN) break;
                int nameLen = readShortLE(cd, pos + 28);
                int extraLen = readShortLE(cd, pos + 30);
                int commentLen = readShortLE(cd, pos + 32);
                int next = pos + 46 + nameLen + extraLen + commentLen;
                if (next > cd.length) break;
                names.add(new String(cd, pos + 46, nameLen, StandardCharsets.UTF_8));
                pos = next;
            }
            return names;
        } catch (IOException | RuntimeException e) {
            return Collections.emptyList();
        }
    }

    private static byte[] readCentralDirectoryBytes(RandomAccessFile raf) throws IOException {
        long fileLen = raf.length();
        if (fileLen < 22) return null;
        int scanLen = (int) Math.min(fileLen, MAX_EOCD_SCAN);
        byte[] tail = new byte[scanLen];
        raf.seek(fileLen - scanLen);
        raf.readFully(tail);
        int eocdOffsetInTail = -1;
        for (int i = scanLen - 22; i >= 0; i--) {
            if (readIntLE(tail, i) == SIG_EOCD) {
                int commentLen = readShortLE(tail, i + 20);
                if (i + 22 + commentLen == scanLen) {
                    eocdOffsetInTail = i;
                    break;
                }
            }
        }
        if (eocdOffsetInTail < 0) return null;
        long cdSize = readUIntLE(tail, eocdOffsetInTail + 12);
        long cdOffset = readUIntLE(tail, eocdOffsetInTail + 16);
        if (cdOffset + cdSize > fileLen || cdSize <= 0 || cdSize > 16L * 1024L * 1024L) {
            return null;
        }
        byte[] cd = new byte[(int) cdSize];
        raf.seek(cdOffset);
        raf.readFully(cd);
        return cd;
    }

    public static final class ZipInspection {
        public final boolean parsed;
        public final boolean fakeZipEncryption;
        public final String encryptedEntrySample;
        public final long classesDexSize;
        public final int nativeSoCount;
        public final String largeProtoAsset;
        public final long largeProtoSize;
        public final double largeProtoEntropy;
        public final String embeddedDropperAsset;
        public final String disguisedHighEntropyAsset;
        public final long disguisedAssetSize;
        public final double disguisedAssetEntropy;
        public final String spoofedMediaPayloadAsset;
        public final String spoofedMediaDetail;
        public final String embeddedScrcpyAsset;

        // v1.5.0 MALVORA-hardened forensic fields
        public final boolean zipOverlapTrick;
        public final String zipOverlapSample;
        public final String signatureKillerEntry;
        public final String xorPayloadAsset;
        public final String xorPayloadDetail;
        public final String smallEncryptedAsset;
        public final double smallEncryptedEntropy;
        public final String packerNativeLib;
        public final boolean hasVeloraNovaLib;
        public final String veloraDecryptedC2;
        public final String veloraDecryptedVpnC2;
        public final String maliciousFirebaseProject;
        public final String malvoraFamilyMatch;
        public final String malvoraFamilyDetailFa;
        public final boolean hasDynamicDexLoading;
        public final boolean hasAntiAnalysisCues;

        public ZipInspection(
            boolean parsed,
            boolean fakeZipEncryption,
            String encryptedEntrySample,
            long classesDexSize,
            int nativeSoCount,
            String largeProtoAsset,
            long largeProtoSize,
            double largeProtoEntropy,
            String embeddedDropperAsset,
            String disguisedHighEntropyAsset,
            long disguisedAssetSize,
            double disguisedAssetEntropy,
            String spoofedMediaPayloadAsset,
            String spoofedMediaDetail
        ) {
            this(
                parsed, fakeZipEncryption, encryptedEntrySample, classesDexSize, nativeSoCount,
                largeProtoAsset, largeProtoSize, largeProtoEntropy, embeddedDropperAsset,
                disguisedHighEntropyAsset, disguisedAssetSize, disguisedAssetEntropy,
                spoofedMediaPayloadAsset, spoofedMediaDetail, null
            );
        }

        public ZipInspection(
            boolean parsed,
            boolean fakeZipEncryption,
            String encryptedEntrySample,
            long classesDexSize,
            int nativeSoCount,
            String largeProtoAsset,
            long largeProtoSize,
            double largeProtoEntropy,
            String embeddedDropperAsset,
            String disguisedHighEntropyAsset,
            long disguisedAssetSize,
            double disguisedAssetEntropy,
            String spoofedMediaPayloadAsset,
            String spoofedMediaDetail,
            String embeddedScrcpyAsset
        ) {
            this(
                parsed, fakeZipEncryption, encryptedEntrySample, classesDexSize, nativeSoCount,
                largeProtoAsset, largeProtoSize, largeProtoEntropy, embeddedDropperAsset,
                disguisedHighEntropyAsset, disguisedAssetSize, disguisedAssetEntropy,
                spoofedMediaPayloadAsset, spoofedMediaDetail, embeddedScrcpyAsset,
                false, null, null, null, null, null, -1.0, null, false, null, null, null, null, null
            );
        }

        public ZipInspection(
            boolean parsed,
            boolean fakeZipEncryption,
            String encryptedEntrySample,
            long classesDexSize,
            int nativeSoCount,
            String largeProtoAsset,
            long largeProtoSize,
            double largeProtoEntropy,
            String embeddedDropperAsset,
            String disguisedHighEntropyAsset,
            long disguisedAssetSize,
            double disguisedAssetEntropy,
            String spoofedMediaPayloadAsset,
            String spoofedMediaDetail,
            String embeddedScrcpyAsset,
            boolean zipOverlapTrick,
            String zipOverlapSample,
            String signatureKillerEntry,
            String xorPayloadAsset,
            String xorPayloadDetail,
            String smallEncryptedAsset,
            double smallEncryptedEntropy,
            String packerNativeLib,
            boolean hasVeloraNovaLib,
            String veloraDecryptedC2,
            String veloraDecryptedVpnC2,
            String maliciousFirebaseProject,
            String malvoraFamilyMatch,
            String malvoraFamilyDetailFa
        ) {
            this(
                parsed, fakeZipEncryption, encryptedEntrySample, classesDexSize, nativeSoCount,
                largeProtoAsset, largeProtoSize, largeProtoEntropy, embeddedDropperAsset,
                disguisedHighEntropyAsset, disguisedAssetSize, disguisedAssetEntropy,
                spoofedMediaPayloadAsset, spoofedMediaDetail, embeddedScrcpyAsset,
                zipOverlapTrick, zipOverlapSample, signatureKillerEntry, xorPayloadAsset,
                xorPayloadDetail, smallEncryptedAsset, smallEncryptedEntropy, packerNativeLib,
                hasVeloraNovaLib, veloraDecryptedC2, veloraDecryptedVpnC2, maliciousFirebaseProject,
                malvoraFamilyMatch, malvoraFamilyDetailFa, false, false
            );
        }

        public ZipInspection(
            boolean parsed,
            boolean fakeZipEncryption,
            String encryptedEntrySample,
            long classesDexSize,
            int nativeSoCount,
            String largeProtoAsset,
            long largeProtoSize,
            double largeProtoEntropy,
            String embeddedDropperAsset,
            String disguisedHighEntropyAsset,
            long disguisedAssetSize,
            double disguisedAssetEntropy,
            String spoofedMediaPayloadAsset,
            String spoofedMediaDetail,
            String embeddedScrcpyAsset,
            boolean zipOverlapTrick,
            String zipOverlapSample,
            String signatureKillerEntry,
            String xorPayloadAsset,
            String xorPayloadDetail,
            String smallEncryptedAsset,
            double smallEncryptedEntropy,
            String packerNativeLib,
            boolean hasVeloraNovaLib,
            String veloraDecryptedC2,
            String veloraDecryptedVpnC2,
            String maliciousFirebaseProject,
            String malvoraFamilyMatch,
            String malvoraFamilyDetailFa,
            boolean hasDynamicDexLoading,
            boolean hasAntiAnalysisCues
        ) {
            this.parsed = parsed;
            this.fakeZipEncryption = fakeZipEncryption;
            this.encryptedEntrySample = encryptedEntrySample;
            this.classesDexSize = classesDexSize;
            this.nativeSoCount = nativeSoCount;
            this.largeProtoAsset = largeProtoAsset;
            this.largeProtoSize = largeProtoSize;
            this.largeProtoEntropy = largeProtoEntropy;
            this.embeddedDropperAsset = embeddedDropperAsset;
            this.disguisedHighEntropyAsset = disguisedHighEntropyAsset;
            this.disguisedAssetSize = disguisedAssetSize;
            this.disguisedAssetEntropy = disguisedAssetEntropy;
            this.spoofedMediaPayloadAsset = spoofedMediaPayloadAsset;
            this.spoofedMediaDetail = spoofedMediaDetail;
            this.embeddedScrcpyAsset = embeddedScrcpyAsset;
            this.zipOverlapTrick = zipOverlapTrick;
            this.zipOverlapSample = zipOverlapSample;
            this.signatureKillerEntry = signatureKillerEntry;
            this.xorPayloadAsset = xorPayloadAsset;
            this.xorPayloadDetail = xorPayloadDetail;
            this.smallEncryptedAsset = smallEncryptedAsset;
            this.smallEncryptedEntropy = smallEncryptedEntropy;
            this.packerNativeLib = packerNativeLib;
            this.hasVeloraNovaLib = hasVeloraNovaLib;
            this.veloraDecryptedC2 = veloraDecryptedC2;
            this.veloraDecryptedVpnC2 = veloraDecryptedVpnC2;
            this.maliciousFirebaseProject = maliciousFirebaseProject;
            this.malvoraFamilyMatch = malvoraFamilyMatch;
            this.malvoraFamilyDetailFa = malvoraFamilyDetailFa;
            this.hasDynamicDexLoading = hasDynamicDexLoading;
            this.hasAntiAnalysisCues = hasAntiAnalysisCues;
        }

        public boolean hasTinyDexPacker() {
            return classesDexSize > 0 && classesDexSize < 25_000 && nativeSoCount > 0;
        }

        public boolean hasSmallStubDex() {
            return classesDexSize > 0 && classesDexSize < 65_000 && nativeSoCount > 0;
        }

        public boolean hasLargeEncryptedProto() {
            return largeProtoAsset != null && (largeProtoEntropy < 0 || largeProtoEntropy >= 7.5);
        }

        public boolean hasEmbeddedDropperPayload() {
            return embeddedDropperAsset != null;
        }

        public boolean hasDisguisedEncryptedAsset() {
            return disguisedHighEntropyAsset != null && disguisedAssetEntropy >= 7.75;
        }

        public boolean hasSpoofedMediaPayload() {
            return spoofedMediaPayloadAsset != null;
        }

        public boolean hasEmbeddedScrcpyTool() {
            return embeddedScrcpyAsset != null;
        }

        public boolean hasXorPayload() {
            return xorPayloadAsset != null;
        }

        public boolean hasVeloraDecryptedConfig() {
            return veloraDecryptedC2 != null || veloraDecryptedVpnC2 != null;
        }

        /**
         * High-confidence structural malware indicator suitable for elevating installed apps to Tier 2
         * WITHOUT false positives on benign packed apps (e.g., streaming apps using packers with zero SMS/Accessibility).
         */
        public boolean isHighRiskPackerOrTampering() {
            if (fakeZipEncryption) return true;
            if (zipOverlapTrick) return true;
            if (signatureKillerEntry != null) return true;
            if (hasEmbeddedDropperPayload()) return true;
            if (xorPayloadAsset != null) return true;
            if (hasSpoofedMediaPayload()) return true;
            if (hasEmbeddedScrcpyTool()) return true;
            if (hasVeloraNovaLib) return true;
            if (hasVeloraDecryptedConfig()) return true;
            if (maliciousFirebaseProject != null) return true;
            if (malvoraFamilyMatch != null) return true;
            if (hasSmallStubDex() && (largeProtoAsset != null || hasDisguisedEncryptedAsset() || smallEncryptedAsset != null)) {
                return true;
            }
            return largeProtoAsset != null && largeProtoEntropy >= 7.6 && nativeSoCount > 0;
        }

        /**
         * Weak/review-only packer cues (e.g. generic protector .so or standalone encrypted asset with full-size DEX).
         * Elevates to Tier 2 ONLY when paired with sensitive permissions (SMS / Accessibility / Admin / Overlay / Install).
         */
        public boolean hasReviewOnlyPackerCue() {
            return packerNativeLib != null || smallEncryptedAsset != null
                || (hasDynamicDexLoading && hasAntiAnalysisCues);
        }

        /**
         * Concise Persian summary of the strongest v1.5.0 forensic finding, or null if none.
         */
        public String buildForensicHighlightFa() {
            if (veloraDecryptedC2 != null || veloraDecryptedVpnC2 != null) {
                String host = veloraDecryptedC2 != null ? veloraDecryptedC2 : veloraDecryptedVpnC2;
                return "کانفیگ رمزگشایی‌شدهٔ بدافزار Velora/Vision (سرور مخفی: " + host + ")";
            }
            if (maliciousFirebaseProject != null) {
                return "پروژهٔ Firebase مخرب ثبت‌شده در MALVORA (" + maliciousFirebaseProject + ")";
            }
            if (malvoraFamilyMatch != null) {
                return malvoraFamilyDetailFa != null ? malvoraFamilyDetailFa
                    : ("شباهت ساختاری با خانوادهٔ بدافزار " + malvoraFamilyMatch);
            }
            if (signatureKillerEntry != null) {
                return "ترفند جعل امضا (SignatureKiller / " + signatureKillerEntry + ")";
            }
            if (zipOverlapTrick) {
                return "دستکاری هم‌پوشانی هدرهای ZIP (ترفند ضدآنالیز: " + zipOverlapSample + ")";
            }
            if (xorPayloadAsset != null) {
                return xorPayloadDetail != null ? xorPayloadDetail : ("فایل اجرایی XORشده در " + xorPayloadAsset);
            }
            if (hasVeloraNovaLib) {
                return "کتابخانهٔ بومی ضد-تحلیل Velora (libnova*.so)";
            }
            if (hasSpoofedMediaPayload()) {
                return spoofedMediaDetail;
            }
            if (hasEmbeddedScrcpyTool()) {
                return "ابزار ضبط مخفی صفحه (scrcpy/ADB): " + embeddedScrcpyAsset;
            }
            if (fakeZipEncryption) {
                return "دستکاری ضدآنالیز ZIP (بیت رمزنگاری جعلی روی " + encryptedEntrySample + ")";
            }
            if (hasEmbeddedDropperPayload()) {
                return "فایل نصبی یا کد اجرایی مخفی داخل بسته (" + embeddedDropperAsset + ")";
            }
            if (largeProtoAsset != null && (largeProtoEntropy < 0 || largeProtoEntropy >= 7.5)) {
                return "پایلود رمزنگاری‌شدهٔ مشکوک در بسته (" + largeProtoAsset + ")";
            }
            if (hasDisguisedEncryptedAsset()) {
                return "فایل باینری رمزنگاری‌شدهٔ ناشناس در بسته (" + disguisedHighEntropyAsset + ")";
            }
            return null;
        }

        public static ZipInspection empty() {
            return new ZipInspection(false, false, null, -1, 0, null, 0, -1.0, null, null, 0, -1.0, null, null, null);
        }
    }

    /**
     * Fast raw Central Directory + resilient raw-DEFLATE inspection of an APK file.
     * Works even when the APK sets fake ZIP encryption bits or overlapping headers that break ZipFile.
     */
    public static ZipInspection inspectApkZip(File apkFile, boolean computePayloadEntropy) {
        if (apkFile == null || !apkFile.isFile() || !apkFile.canRead()) {
            return ZipInspection.empty();
        }
        try (RandomAccessFile raf = new RandomAccessFile(apkFile, "r")) {
            byte[] cd = readCentralDirectoryBytes(raf);
            if (cd == null) return ZipInspection.empty();

            boolean fakeEncrypted = false;
            String encryptedSample = null;
            long classesDexSize = -1;
            long totalDexSize = 0;
            int nativeSoCount = 0;

            List<CdEntry> dexEntries = new ArrayList<>();
            List<CdEntry> nativeLibCandidates = new ArrayList<>();
            CdEntry arscEntry = null;
            CdEntry appConfigEntry = null;
            CdEntry ddEntry = null;
            CdEntry ddvEntry = null;
            CdEntry dataEntry = null;
            boolean hasAssetsUrlTxt = false;
            boolean hasAssetsPortTxt = false;
            boolean hasAnyAssetsProto = false;
            boolean hasFunytunPayload = false;

            String signatureKillerEntry = null;
            String packerNativeLib = null;
            boolean hasVeloraNovaLib = false;

            String largeProtoAsset = null;
            long largeProtoSize = 0;
            CdEntry largeProtoEntry = null;

            String embeddedDropperAsset = null;
            String sdkEmbeddedModule = null;
            String embeddedScrcpyAsset = null;

            String candidateAsset = null;
            long candidateAssetSize = 0;
            CdEntry candidateEntry = null;

            List<CdEntry> allEntries = new ArrayList<>();
            List<CdEntry> mediaCandidates = new ArrayList<>();
            List<CdEntry> xorAndSmallCandidates = new ArrayList<>();

            int pos = 0;
            int parsedEntries = 0;
            while (pos + 46 <= cd.length && parsedEntries < 65535) {
                if (readIntLE(cd, pos) != SIG_CEN) break;
                int gpFlag = readShortLE(cd, pos + 8);
                int method = readShortLE(cd, pos + 10);
                long compSize = readUIntLE(cd, pos + 20);
                long uncompSize = readUIntLE(cd, pos + 24);
                int nameLen = readShortLE(cd, pos + 28);
                int extraLen = readShortLE(cd, pos + 30);
                int commentLen = readShortLE(cd, pos + 32);
                long localHeaderOffset = readUIntLE(cd, pos + 42);

                int next = pos + 46 + nameLen + extraLen + commentLen;
                if (next > cd.length) break;

                String name = new String(cd, pos + 46, nameLen, StandardCharsets.UTF_8);
                String lowerName = name.toLowerCase(Locale.ROOT);
                CdEntry ce = new CdEntry(name, lowerName, method, localHeaderOffset, compSize, uncompSize, nameLen, extraLen);
                allEntries.add(ce);

                boolean inAssetsOrRaw = lowerName.startsWith("assets/") || lowerName.startsWith("res/raw/");

                if ((gpFlag & FLAG_ENCRYPTED) != 0) {
                    fakeEncrypted = true;
                    if (encryptedSample == null) encryptedSample = name;
                }

                if (signatureKillerEntry == null
                    && (lowerName.contains("signaturekiller")
                        || "assets/origin.apk".equals(lowerName)
                        || lowerName.endsWith("/origin.apk"))) {
                    signatureKillerEntry = name;
                }

                if (embeddedScrcpyAsset == null && isEmbeddedScrcpyEntry(lowerName)) {
                    embeddedScrcpyAsset = name;
                }

                if ("assets/url.txt".equals(lowerName)) hasAssetsUrlTxt = true;
                else if ("assets/port.txt".equals(lowerName)) hasAssetsPortTxt = true;
                else if ("assets/app_config.cfg".equals(lowerName)) appConfigEntry = ce;
                else if ("assets/dd.txt".equals(lowerName)) ddEntry = ce;
                else if ("assets/ddv.txt".equals(lowerName)) ddvEntry = ce;
                else if ("assets/data.txt".equals(lowerName)) dataEntry = ce;
                else if (lowerName.endsWith("zzconf_payload.bin")) hasFunytunPayload = true;
                if (lowerName.startsWith("assets/") && lowerName.endsWith(".proto")) hasAnyAssetsProto = true;

                if (ROOT_DEX_PATTERN.matcher(name).matches()) {
                    dexEntries.add(ce);
                    totalDexSize += uncompSize;
                } else if ("resources.arsc".equals(name)) {
                    arscEntry = ce;
                } else if (name.startsWith("lib/") && name.endsWith(".so")) {
                    nativeSoCount++;
                    if (uncompSize >= 8_000) {
                        nativeLibCandidates.add(ce);
                    }
                    int slash = lowerName.lastIndexOf('/');
                    String baseSo = slash >= 0 ? lowerName.substring(slash + 1) : lowerName;
                    if (VELORA_NOVA_LIB.matcher(baseSo).matches()) {
                        hasVeloraNovaLib = true;
                    } else if (packerNativeLib == null && isKnownPackerLib(baseSo)) {
                        packerNativeLib = baseSo;
                    }
                } else if ((lowerName.endsWith(".apk") || lowerName.endsWith(".dex")) && uncompSize >= 8_000) {
                    if (isKnownBenignSdkModule(lowerName)) {
                        if (sdkEmbeddedModule == null) {
                            sdkEmbeddedModule = name;
                        }
                    } else if (embeddedDropperAsset == null) {
                        embeddedDropperAsset = name;
                    }
                } else if (inAssetsOrRaw && lowerName.endsWith(".jar") && uncompSize >= 8_000) {
                    if (embeddedDropperAsset == null && !isEmbeddedScrcpyEntry(lowerName)) {
                        embeddedDropperAsset = name;
                    }
                } else if (inAssetsOrRaw && lowerName.endsWith(".proto") && uncompSize >= 100_000) {
                    if (uncompSize > largeProtoSize) {
                        largeProtoAsset = name;
                        largeProtoSize = uncompSize;
                        largeProtoEntry = ce;
                    }
                } else if (inAssetsOrRaw && uncompSize >= 150_000 && !isBenignAssetExtension(lowerName)) {
                    if (uncompSize > candidateAssetSize) {
                        candidateAsset = name;
                        candidateAssetSize = uncompSize;
                        candidateEntry = ce;
                    }
                } else if (inAssetsOrRaw && uncompSize >= 32_000 && isStrictMagicCheckedExtension(lowerName)) {
                    mediaCandidates.add(ce);
                }

                if (inAssetsOrRaw && uncompSize >= 8_000 && !isBenignAssetExtension(lowerName)) {
                    xorAndSmallCandidates.add(ce);
                }

                pos = next;
                parsedEntries++;
            }

            classesDexSize = dexEntries.isEmpty() ? -1 : totalDexSize;

            // Detect ZIP overlapping local headers (anti-analysis trick)
            boolean zipOverlapTrick = false;
            String zipOverlapSample = null;
            if (allEntries.size() >= 2) {
                List<CdEntry> byOffset = new ArrayList<>(allEntries);
                Collections.sort(byOffset, new Comparator<CdEntry>() {
                    @Override
                    public int compare(CdEntry a, CdEntry b) {
                        return Long.compare(a.localOffset, b.localOffset);
                    }
                });
                long prevEnd = -1;
                for (CdEntry cur : byOffset) {
                    if (cur.localOffset < prevEnd) {
                        zipOverlapTrick = true;
                        zipOverlapSample = cur.name;
                        break;
                    }
                    long localHeaderSize = readLocalHeaderTotalSize(raf, cur);
                    long entryEnd = cur.localOffset + localHeaderSize + cur.compSize;
                    if (entryEnd > prevEnd) {
                        prevEnd = entryEnd;
                    }
                }
            }

            double protoEntropy = -1.0;
            if (computePayloadEntropy && largeProtoEntry != null) {
                byte[] sample = readEntryBytesRaw(apkFile, raf, largeProtoEntry, ENTROPY_SAMPLE_BYTES);
                if (sample != null && sample.length > 0) {
                    protoEntropy = shannonEntropy(sample, sample.length);
                }
            }

            String disguisedAsset = null;
            long disguisedSize = 0;
            double disguisedEntropy = -1.0;
            if (computePayloadEntropy && candidateEntry != null) {
                byte[] sample = readEntryBytesRaw(apkFile, raf, candidateEntry, ENTROPY_SAMPLE_BYTES);
                if (sample != null && sample.length >= 1024 && !hasBenignFileMagic(sample)) {
                    double h = shannonEntropy(sample, sample.length);
                    if (h >= 7.75) {
                        disguisedAsset = candidateAsset;
                        disguisedSize = candidateAssetSize;
                        disguisedEntropy = h;
                    }
                }
            }

            // Single-byte XOR'd DEX/APK + small encrypted assets (20 KB – 150 KB, entropy >= 7.65)
            String xorPayloadAsset = null;
            String xorPayloadDetail = null;
            String smallEncryptedAsset = null;
            double smallEncryptedEntropy = -1.0;
            if (computePayloadEntropy && !xorAndSmallCandidates.isEmpty()) {
                Collections.sort(xorAndSmallCandidates, new Comparator<CdEntry>() {
                    @Override
                    public int compare(CdEntry a, CdEntry b) {
                        return Long.compare(b.uncompSize, a.uncompSize);
                    }
                });
                int limit = Math.min(xorAndSmallCandidates.size(), 16);
                for (int i = 0; i < limit; i++) {
                    CdEntry ce = xorAndSmallCandidates.get(i);
                    byte[] sample = readEntryBytesRaw(apkFile, raf, ce, ENTROPY_SAMPLE_BYTES);
                    if (sample == null || sample.length < 16) continue;
                    if (xorPayloadAsset == null) {
                        String xorHit = detectSingleByteXorExecutable(sample);
                        if (xorHit != null) {
                            xorPayloadAsset = ce.name;
                            xorPayloadDetail = "فایل «" + ce.name + "» حاوی " + xorHit + " است که با XOR تک‌بایتی پنهان شده!";
                        }
                    }
                    if (smallEncryptedAsset == null && ce.uncompSize >= 20_000 && ce.uncompSize < 150_000
                        && !hasBenignFileMagic(sample) && sample.length >= 1024) {
                        double h = shannonEntropy(sample, sample.length);
                        if (h >= 7.65) {
                            smallEncryptedAsset = ce.name;
                            smallEncryptedEntropy = h;
                        }
                    }
                }
            }

            // Extension-spoofing / polyglot check
            String spoofedMediaAsset = null;
            String spoofedMediaDetail = null;
            if (computePayloadEntropy && !mediaCandidates.isEmpty()) {
                Collections.sort(mediaCandidates, new Comparator<CdEntry>() {
                    @Override
                    public int compare(CdEntry a, CdEntry b) {
                        return Long.compare(b.uncompSize, a.uncompSize);
                    }
                });
                int limit = Math.min(mediaCandidates.size(), 12);
                for (int i = 0; i < limit; i++) {
                    CdEntry me = mediaCandidates.get(i);
                    byte[] sample = readEntryBytesRaw(apkFile, raf, me, ENTROPY_SAMPLE_BYTES);
                    if (sample == null || sample.length < 16) continue;
                    String execKind = detectExecutableMagic(sample);
                    if (execKind != null) {
                        spoofedMediaAsset = me.name;
                        spoofedMediaDetail = "فایل «" + me.name + "» با پسوند ظاهراً عادی، در واقع یک " + execKind + " مخفی است!";
                        break;
                    }
                    if (me.uncompSize >= 120_000 && !matchesExpectedMagic(me.lowerName, sample)) {
                        double h = shannonEntropy(sample, sample.length);
                        if (h >= 7.85) {
                            spoofedMediaAsset = me.name;
                            spoofedMediaDetail = String.format(
                                Locale.ROOT,
                                "فایل «%s» هدر معتبر پسوند خود را ندارد و حاوی دادهٔ رمزنگاری‌شده (انتروپی %.2f/8.0) است!",
                                me.name,
                                h
                            );
                            break;
                        }
                    }
                }
            }

            // Fake .so native library masquerading check (non-ELF payload hidden under lib/*/*.so)
            // Fast-path: read only 64 bytes first to confirm \x7fELF without heavy flash I/O
            if (computePayloadEntropy && !nativeLibCandidates.isEmpty()) {
                int libLimit = Math.min(nativeLibCandidates.size(), 16);
                for (int i = 0; i < libLimit; i++) {
                    CdEntry ne = nativeLibCandidates.get(i);
                    byte[] head = readEntryBytesRaw(apkFile, raf, ne, 64);
                    if (head == null || head.length < 4) continue;
                    if ((head[0] & 0xFF) == 0x7F && head[1] == 'E' && head[2] == 'L' && head[3] == 'F') {
                        continue;
                    }
                    byte[] sample = readEntryBytesRaw(apkFile, raf, ne, ENTROPY_SAMPLE_BYTES);
                    if (sample == null || sample.length < 16) continue;
                    String execKind = detectExecutableMagic(sample);
                    if (execKind != null) {
                        if (spoofedMediaAsset == null) {
                            spoofedMediaAsset = ne.name;
                            spoofedMediaDetail = "فایل کتابخانهٔ جعلی «" + ne.name + "» هدر ELF ندارد و در واقع یک " + execKind + " مخفی است!";
                        }
                        continue;
                    }
                    if (xorPayloadAsset == null) {
                        String xorHit = detectSingleByteXorExecutable(sample);
                        if (xorHit != null) {
                            xorPayloadAsset = ne.name;
                            xorPayloadDetail = "فایل کتابخانهٔ جعلی «" + ne.name + "» حاوی " + xorHit + " مخفی‌شده با XOR تک‌بایتی است!";
                            continue;
                        }
                    }
                    if (spoofedMediaAsset == null && ne.uncompSize >= 20_000 && !hasBenignFileMagic(sample) && sample.length >= 1024) {
                        double h = shannonEntropy(sample, sample.length);
                        if (h >= 7.75) {
                            spoofedMediaAsset = ne.name;
                            spoofedMediaDetail = String.format(
                                Locale.ROOT,
                                "فایل «%s» با پسوند .so هدر ELF ندارد و حاوی دادهٔ رمزنگاری‌شده (انتروپی %.2f/8.0) است!",
                                ne.name,
                                h
                            );
                        }
                    }
                }
            }

            // Offline Velora/Vision AES-256-CTR config decryption (works even on DEFLATED + fake-encrypted assets!)
            String veloraDecC2 = null;
            String veloraDecVpnC2 = null;
            boolean veloraDataOk = false;
            if (ddEntry != null && ddEntry.uncompSize > 0 && ddEntry.uncompSize <= MAX_CONFIG_ASSET_BYTES) {
                byte[] ddBytes = readEntryBytesRaw(apkFile, raf, ddEntry, MAX_CONFIG_ASSET_BYTES);
                String plain = decryptVeloraConfigAsset(ddBytes, false);
                if (plain != null) veloraDecC2 = defangConfigDomain(plain);
            }
            if (ddvEntry != null && ddvEntry.uncompSize > 0 && ddvEntry.uncompSize <= MAX_CONFIG_ASSET_BYTES) {
                byte[] ddvBytes = readEntryBytesRaw(apkFile, raf, ddvEntry, MAX_CONFIG_ASSET_BYTES);
                String plain = decryptVeloraConfigAsset(ddvBytes, false);
                if (plain != null) veloraDecVpnC2 = defangConfigDomain(plain);
            }
            if (dataEntry != null && dataEntry.uncompSize > 0 && dataEntry.uncompSize <= MAX_CONFIG_ASSET_BYTES) {
                byte[] dataBytes = readEntryBytesRaw(apkFile, raf, dataEntry, MAX_CONFIG_ASSET_BYTES);
                veloraDataOk = decryptVeloraConfigAsset(dataBytes, true) != null;
            }

            // Plaintext malicious Firebase project ID scan inside resources.arsc (bypasses DEX packers)
            String maliciousFirebase = null;
            if (computePayloadEntropy && arscEntry != null) {
                maliciousFirebase = scanMaliciousFirebaseInArsc(apkFile, raf, arscEntry);
            }

            // Static Iranian malware family signatures (MALVORA malvora.yar — CC BY 4.0)
            String appCfgText = null;
            if (appConfigEntry != null && appConfigEntry.uncompSize > 0 && appConfigEntry.uncompSize <= 8192) {
                byte[] cfgBytes = readEntryBytesRaw(apkFile, raf, appConfigEntry, 8192);
                if (cfgBytes != null) appCfgText = new String(cfgBytes, StandardCharsets.UTF_8);
            }
            String dexAscii = null;
            String dexUtf8 = null;
            if (computePayloadEntropy && !dexEntries.isEmpty()) {
                Collections.sort(dexEntries, new Comparator<CdEntry>() {
                    @Override
                    public int compare(CdEntry a, CdEntry b) {
                        int lenCmp = Integer.compare(a.name.length(), b.name.length());
                        return lenCmp != 0 ? lenCmp : a.name.compareTo(b.name);
                    }
                });
                ByteArrayOutputStream dexAll = new ByteArrayOutputStream();
                int dexLimit = Math.min(dexEntries.size(), 12);
                int remainingBudget = MAX_DEX_SCAN_BYTES;
                for (int i = 0; i < dexLimit && remainingBudget > 0; i++) {
                    CdEntry de = dexEntries.get(i);
                    if (de.uncompSize <= 0) continue;
                    int cap = Math.min(256 * 1024, remainingBudget);
                    byte[] dexBytes = readEntryBytesRaw(apkFile, raf, de, cap);
                    if (dexBytes != null && dexBytes.length > 0) {
                        int take = Math.min(dexBytes.length, remainingBudget);
                        dexAll.write(dexBytes, 0, take);
                        remainingBudget -= take;
                    }
                }
                if (dexAll.size() > 0) {
                    byte[] combined = dexAll.toByteArray();
                    dexAscii = new String(combined, StandardCharsets.ISO_8859_1);
                    dexUtf8 = new String(combined, StandardCharsets.UTF_8);
                }
            }

            boolean hasDynamicDexLoading = dexAscii != null
                && (dexAscii.contains("dalvik/system/DexClassLoader")
                    || dexAscii.contains("InMemoryDexClassLoader")
                    || dexAscii.contains("dalvik/system/DexFile"));
            boolean hasAntiAnalysisCues = dexAscii != null
                && countContains(
                    dexAscii,
                    "XposedBridge", "TracerPid", "isDebuggerConnected", "frida",
                    "ro.kernel.qemu", "vbox86", "genymotion", "/sbin/.magisk"
                ) >= 2;

            String[] famMatch = matchMalvoraFamily(
                veloraDecC2 != null || veloraDecVpnC2 != null || veloraDataOk,
                ddEntry != null && ddvEntry != null,
                appCfgText,
                hasAnyAssetsProto,
                hasVeloraNovaLib,
                hasFunytunPayload,
                hasAssetsUrlTxt && hasAssetsPortTxt,
                dexAscii,
                dexUtf8
            );

            if (embeddedDropperAsset == null && sdkEmbeddedModule != null) {
                boolean suspiciousContext = (classesDexSize > 0 && classesDexSize < 1_000_000)
                    || fakeEncrypted || zipOverlapTrick || hasVeloraNovaLib
                    || maliciousFirebase != null || famMatch != null;
                if (suspiciousContext) {
                    embeddedDropperAsset = sdkEmbeddedModule;
                }
            }

            return new ZipInspection(
                parsedEntries > 0,
                fakeEncrypted,
                encryptedSample,
                classesDexSize,
                nativeSoCount,
                largeProtoAsset,
                largeProtoSize,
                protoEntropy,
                embeddedDropperAsset,
                disguisedAsset,
                disguisedSize,
                disguisedEntropy,
                spoofedMediaAsset,
                spoofedMediaDetail,
                embeddedScrcpyAsset,
                zipOverlapTrick,
                zipOverlapSample,
                signatureKillerEntry,
                xorPayloadAsset,
                xorPayloadDetail,
                smallEncryptedAsset,
                smallEncryptedEntropy,
                packerNativeLib,
                hasVeloraNovaLib,
                veloraDecC2,
                veloraDecVpnC2,
                maliciousFirebase,
                famMatch != null ? famMatch[0] : null,
                famMatch != null ? famMatch[1] : null,
                hasDynamicDexLoading,
                hasAntiAnalysisCues
            );
        } catch (IOException | RuntimeException e) {
            return ZipInspection.empty();
        }
    }

    /**
     * Attempts to decrypt a Velora/Vision config asset (dd.txt, ddv.txt, data.txt) using the
     * family-wide AES-256-CTR key recovered by MALVORA / Webamooz. Returns null if not Velora-encrypted.
     */
    public static String decryptVeloraConfigAsset(byte[] fileBytes, boolean isJsonData) {
        if (fileBytes == null || fileBytes.length < 4 || VELORA_AES_KEY == null || VELORA_CTR_IV == null) {
            return null;
        }
        String asAscii = new String(fileBytes, StandardCharsets.US_ASCII).trim();
        byte[] cipherBytes = SignedRulesVerifier.decodeBase64(asAscii);
        if (cipherBytes == null || cipherBytes.length < 4) {
            cipherBytes = fileBytes;
        }
        try {
            Cipher cipher = Cipher.getInstance("AES/CTR/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(VELORA_AES_KEY, "AES"), new IvParameterSpec(VELORA_CTR_IV));
            byte[] plain = cipher.doFinal(cipherBytes);
            if (plain.length < 4 || plain.length > 512) return null;
            for (byte b : plain) {
                int v = b & 0xFF;
                boolean ok = (v >= 0x20 && v <= 0x7E) || v == '\r' || v == '\n' || v == '\t';
                if (!ok) return null;
            }
            String txt = new String(plain, StandardCharsets.UTF_8).trim();
            if (isJsonData) {
                return (txt.contains("{") || txt.contains("port_id")) ? txt : null;
            }
            return (txt.contains(".") && !txt.contains(" ")) ? txt : null;
        } catch (Exception ignored) {
            return null;
        }
    }

    private static String defangConfigDomain(String plain) {
        String s = plain.replace("https://", "").replace("http://", "").trim();
        int slash = s.indexOf('/');
        if (slash > 0) s = s.substring(0, slash);
        return s.replace(".", "[.]");
    }

    private static String detectSingleByteXorExecutable(byte[] b) {
        if (b == null || b.length < 16) return null;
        int first = b[0] & 0xFF;
        int kDex = first ^ 'd';
        if (kDex != 0
            && ((b[1] & 0xFF) ^ kDex) == 'e'
            && ((b[2] & 0xFF) ^ kDex) == 'x'
            && ((b[3] & 0xFF) ^ kDex) == '\n'
            && ((b[4] & 0xFF) ^ kDex) == '0'
            && ((b[5] & 0xFF) ^ kDex) == '3'
            && ((b[6] & 0xFF) ^ kDex) >= '0' && ((b[6] & 0xFF) ^ kDex) <= '9'
            && ((b[7] & 0xFF) ^ kDex) == 0) {
            return String.format(Locale.ROOT, "کد اجرایی DEX (کلید XOR=0x%02x)", kDex);
        }
        int kZip = first ^ 'P';
        if (kZip != 0
            && ((b[1] & 0xFF) ^ kZip) == 'K'
            && ((b[2] & 0xFF) ^ kZip) == 3
            && ((b[3] & 0xFF) ^ kZip) == 4
            && (((b[4] & 0xFF) ^ kZip) <= 63)
            && ((b[5] & 0xFF) ^ kZip) == 0) {
            return String.format(Locale.ROOT, "فایل ZIP/APK (کلید XOR=0x%02x)", kZip);
        }
        return null;
    }

    private static boolean isKnownPackerLib(String lowerBaseName) {
        for (String prefix : PACKER_LIB_PREFIXES) {
            if (lowerBaseName.startsWith(prefix)) {
                return true;
            }
        }
        return false;
    }

    private static String scanMaliciousFirebaseInArsc(File apkFile, RandomAccessFile raf, CdEntry arscEntry) {
        byte[] raw = readEntryBytesRaw(apkFile, raf, arscEntry, MAX_ARSC_SCAN_BYTES);
        if (raw == null || raw.length < 16) return null;
        // Scan in bounded windows with overlap so peak heap stays low even on multi-MB resources.arsc
        int chunk = 65536;
        int overlap = 128;
        int off = 0;
        while (off < raw.length) {
            int end = Math.min(raw.length, off + chunk);
            String slice = new String(raw, off, end - off, StandardCharsets.ISO_8859_1);
            String hit = MalvoraThreatFeed.matchFirebaseProject(slice);
            if (hit != null) return hit;
            if (end >= raw.length) break;
            off = Math.max(off + 1, end - overlap);
        }
        return null;
    }

    private static String[] matchMalvoraFamily(
        boolean veloraDecrypted,
        boolean hasDdAndDdv,
        String appCfgText,
        boolean hasAnyAssetsProto,
        boolean hasVeloraNovaLib,
        boolean hasFunytunPayload,
        boolean hasUrlAndPortTxt,
        String dexAscii,
        String dexUtf8
    ) {
        // 1. Velora / Vision
        boolean cfgVelora = appCfgText != null
            && (appCfgText.contains("runtime.fingerprint=") || appCfgText.contains("config.format=runtime-properties"))
            && (hasAnyAssetsProto || hasVeloraNovaLib);
        boolean dexVelora = false;
        if (dexAscii != null) {
            int pHits = countContains(dexAscii, "/GetSettings", "/SendData", "/UploadFile");
            int sHits = countContains(
                dexAscii, "offmode_phone", "offmode_pattern", "vpn_domain",
                "use_socket", "START_AUTO_SMS", "NEW_SMS_EVENT", "FETCH_DOMAIN"
            );
            boolean cryptoKeySig = dexAscii.contains("23456789ABCDEFGHJKLMNPQRSTUVWXYZ")
                && sHits >= 2
                && (dexAscii.contains("io.bitpin.app") || dexAscii.contains("market.nobitex"));
            dexVelora = (dexAscii.contains("com/velora/cloud/rpc") && dexAscii.contains("application/protobuf"))
                || (pHits >= 2 && sHits >= 2)
                || cryptoKeySig;
        }
        if (veloraDecrypted || cfgVelora || hasDdAndDdv || dexVelora) {
            return new String[]{
                "Velora/Vision",
                "نشانهٔ ساختاری بدافزار سرقت پیامک بانکی Velora / Vision (منبع الگوریتم: MALVORA / Webamooz)"
            };
        }

        // 2. funytun
        boolean dexFunytun = false;
        if (dexAscii != null) {
            int ipHits = countContains(dexAscii, "188.114.96.", "188.114.97.", "188.114.98.", "188.114.99.", "162.159.135.");
            dexFunytun = dexAscii.contains("com.money.funytun")
                || (dexAscii.contains("ipify.ir") && ipHits >= 3);
        }
        if (hasFunytunPayload || dexFunytun) {
            return new String[]{
                "funytun",
                "نشانهٔ ساختاری بدافزار سرقت پیامک funytun (منبع الگوریتم: MALVORA / Webamooz)"
            };
        }

        if (dexAscii == null) return null;
        String dexLower = dexAscii.toLowerCase(Locale.ROOT);
        String safeUtf8 = dexUtf8 == null ? "" : dexUtf8;

        // 3. Zirex (Dolatyar)
        int zcHits = countContains(dexAscii, "com/zirex/", "ZirexAppCore", "BackgroundCommandWorker", "HourlyWakeWorker");
        int zsHits = countContains(dexAscii, "cmd_router", "offmodeoff", "cardnumbers", "banksms", "changeicon", "emulator_score");
        if (zcHits >= 2 || zsHits >= 4 || (dexAscii.contains("ipnumberia.com/api/ip") && zsHits >= 2)) {
            return new String[]{
                "Zirex",
                "نشانهٔ ساختاری RAT بانکی Zirex / دولت‌یار (منبع الگوریتم: MALVORA / Webamooz)"
            };
        }

        // 4. CatX builder
        boolean hasB4a = dexAscii.contains("anywheresoftware.b4a");
        if (dexLower.contains("gallerycatx") || (hasB4a && dexLower.contains("catx") && dexAscii.contains("/Received.php"))) {
            return new String[]{
                "CatX",
                "نشانهٔ ساختاری بیلدر بدافزار CatX (منبع الگوریتم: MALVORA / Webamooz)"
            };
        }

        // 5. Lebeka (B4A)
        if (hasB4a && (hasUrlAndPortTxt || dexLower.contains("lebeka")
            || (dexAscii.contains("raw.githubusercontent.com") && safeUtf8.contains("ابلاغیه"))
            || (dexAscii.contains("github.io") && dexAscii.contains("dm.txt")))) {
            return new String[]{
                "Lebeka",
                "نشانهٔ ساختاری بدافزار ابلاغیه/پیامک Lebeka (B4A) (منبع الگوریتم: MALVORA / Webamooz)"
            };
        }

        // 6. Spider RAT
        if (dexAscii.contains("com.spider.legend") || dexLower.contains("spiderlegend")
            || (dexAscii.contains("/rat/") && dexAscii.contains("/data/") && dexAscii.contains("FirebaseMessaging")
                && (hasB4a || dexLower.contains("spider")))) {
            return new String[]{
                "Spider RAT",
                "نشانهٔ ساختاری بدافزار کنترل از راه دور Spider RAT (منبع الگوریتم: MALVORA / Webamooz)"
            };
        }

        // 7. Known MALVORA Telegram exfiltration bot IDs
        String tgBot = MalvoraThreatFeed.matchTelegramExfilBot(dexAscii);
        if (tgBot != null) {
            return new String[]{
                "Telegram-Exfil-Bot",
                "شناسهٔ ربات تلگرام سرقت اطلاعات ثبت‌شده در MALVORA (" + tgBot + ")"
            };
        }

        // 8. Generic Persian SMS stealer using Telegram Bot API (MALVORA_Persian_SMS_stealer_generic)
        if (dexAscii.contains("api.telegram.org/bot")
            && (dexAscii.contains("sendMessage") || dexAscii.contains("sendDocument"))
            && (dexAscii.contains("android.provider.Telephony.SMS_RECEIVED") || dexAscii.contains("RECEIVE_SMS"))
            && containsAnyPersianLure(safeUtf8)) {
            return new String[]{
                "Persian-Telegram-SMS-Stealer",
                "الگوی عمومی بدافزار سرقت پیامک فارسی با ارسال به ربات تلگرام (MALVORA YARA)"
            };
        }

        return null;
    }

    private static boolean containsAnyPersianLure(String utf8Text) {
        for (int i = 0; i < PERSIAN_TELEGRAM_STEALER_LURES.length; i++) {
            if (utf8Text.contains(PERSIAN_TELEGRAM_STEALER_LURES[i])) {
                return true;
            }
        }
        return false;
    }

    /**
     * Scans internal DEX, native .so, and .proto component SHA-256 digests directly through the raw
     * Central Directory + raw-DEFLATE reader so fake ZIP encryption bits (0x0001) cannot evade checks.
     */
    public static String scanInternalKnownMalwareComponentsRaw(File apkFile) {
        if (apkFile == null || !apkFile.isFile() || !apkFile.canRead()) return null;
        try (RandomAccessFile raf = new RandomAccessFile(apkFile, "r")) {
            byte[] cd = readCentralDirectoryBytes(raf);
            if (cd == null) return null;
            int pos = 0;
            int checked = 0;
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            while (pos + 46 <= cd.length && checked < 48) {
                if (readIntLE(cd, pos) != SIG_CEN) break;
                int method = readShortLE(cd, pos + 10);
                long compSize = readUIntLE(cd, pos + 20);
                long uncompSize = readUIntLE(cd, pos + 24);
                int nameLen = readShortLE(cd, pos + 28);
                int extraLen = readShortLE(cd, pos + 30);
                int commentLen = readShortLE(cd, pos + 32);
                long localOffset = readUIntLE(cd, pos + 42);
                int next = pos + 46 + nameLen + extraLen + commentLen;
                if (next > cd.length) break;

                String name = new String(cd, pos + 46, nameLen, StandardCharsets.UTF_8);
                boolean relevant = ROOT_DEX_PATTERN.matcher(name).matches()
                    || (name.startsWith("lib/") && name.endsWith(".so"))
                    || (name.startsWith("assets/") && name.endsWith(".proto"));
                if (relevant && uncompSize > 0 && uncompSize <= 2L * 1024L * 1024L) {
                    checked++;
                    CdEntry ce = new CdEntry(name, name.toLowerCase(Locale.ROOT), method, localOffset, compSize, uncompSize, nameLen, extraLen);
                    byte[] raw = readEntryBytesRaw(apkFile, raf, ce, 2 * 1024 * 1024);
                    if (raw != null && raw.length > 0) {
                        md.reset();
                        byte[] digest = md.digest(raw);
                        StringBuilder hex = new StringBuilder(digest.length * 2);
                        for (byte b : digest) {
                            hex.append(String.format(Locale.ROOT, "%02x", b & 0xff));
                        }
                        String hit = matchKnownMalwareComponentSha256(hex.toString());
                        if (hit != null) {
                            return hit + " (" + name + ")";
                        }
                    }
                }
                pos = next;
            }
        } catch (IOException | NoSuchAlgorithmException | RuntimeException ignored) {
            return null;
        }
        return null;
    }

    private static int countContains(String haystack, String... needles) {
        int c = 0;
        for (String n : needles) {
            if (haystack.contains(n)) c++;
        }
        return c;
    }

    private static long readLocalHeaderTotalSize(RandomAccessFile raf, CdEntry entry) {
        try {
            if (entry.localOffset >= 0 && entry.localOffset + 30 <= raf.length()) {
                byte[] loc = new byte[30];
                raf.seek(entry.localOffset);
                raf.readFully(loc);
                if (readIntLE(loc, 0) == SIG_LOC) {
                    int nLen = readShortLE(loc, 26);
                    int eLen = readShortLE(loc, 28);
                    return 30L + nLen + eLen;
                }
            }
        } catch (IOException ignored) {
            // Fall back to CD lengths
        }
        return 30L + entry.cdNameLen + entry.cdExtraLen;
    }

    private static boolean isEmbeddedScrcpyEntry(String lowerName) {
        int slash = lowerName.lastIndexOf('/');
        String base = slash >= 0 ? lowerName.substring(slash + 1) : lowerName;
        if (lowerName.startsWith("lib/")) {
            return "libscrcpy.so".equals(base) || "libadb.so".equals(base);
        }
        if (lowerName.startsWith("assets/") || lowerName.startsWith("res/raw/")) {
            return base.startsWith("scrcpy-server")
                || "scrcpy".equals(base)
                || "scrcpy.jar".equals(base)
                || "scrcpy.dex".equals(base);
        }
        return false;
    }

    private static boolean isKnownBenignSdkModule(String lowerName) {
        return "assets/audience_network/classes.dex".equals(lowerName)
            || (lowerName.startsWith("assets/chimera-modules/") && lowerName.endsWith(".apk"));
    }

    private static boolean isBenignAssetExtension(String lowerName) {
        if (lowerName.startsWith("assets/juspay/") && lowerName.endsWith(".jsa")) {
            return true;
        }
        int dot = lowerName.lastIndexOf('.');
        if (dot < 0) return false;
        return BENIGN_ASSET_EXTENSIONS.contains(lowerName.substring(dot));
    }

    private static boolean isStrictMagicCheckedExtension(String lowerName) {
        return lowerName.endsWith(".png") || lowerName.endsWith(".jpg") || lowerName.endsWith(".jpeg")
            || lowerName.endsWith(".webp") || lowerName.endsWith(".gif")
            || lowerName.endsWith(".ttf") || lowerName.endsWith(".otf") || lowerName.endsWith(".pdf");
    }

    private static String detectExecutableMagic(byte[] b) {
        if (b == null || b.length < 8) return null;
        if (b[0] == 'P' && b[1] == 'K' && (b[2] == 3 || b[2] == 5)) {
            return "فایل ZIP/APK";
        }
        if (b[0] == 'd' && b[1] == 'e' && b[2] == 'x' && b[3] == '\n') {
            return "کد اجرایی DEX";
        }
        if ((b[0] & 0xFF) == 0x7F && b[1] == 'E' && b[2] == 'L' && b[3] == 'F') {
            return "کتابخانهٔ بومی ELF (.so)";
        }
        return null;
    }

    private static boolean matchesExpectedMagic(String lowerName, byte[] b) {
        if (b == null || b.length < 12) return true;
        if (lowerName.endsWith(".png")) {
            return (b[0] & 0xFF) == 0x89 && b[1] == 'P' && b[2] == 'N' && b[3] == 'G';
        }
        if (lowerName.endsWith(".jpg") || lowerName.endsWith(".jpeg")) {
            return (b[0] & 0xFF) == 0xFF && (b[1] & 0xFF) == 0xD8 && (b[2] & 0xFF) == 0xFF;
        }
        if (lowerName.endsWith(".gif")) {
            return b[0] == 'G' && b[1] == 'I' && b[2] == 'F' && b[3] == '8';
        }
        if (lowerName.endsWith(".webp")) {
            return b[0] == 'R' && b[1] == 'I' && b[2] == 'F' && b[3] == 'F';
        }
        if (lowerName.endsWith(".pdf")) {
            return b[0] == '%' && b[1] == 'P' && b[2] == 'D' && b[3] == 'F';
        }
        if (lowerName.endsWith(".ttf") || lowerName.endsWith(".otf")) {
            boolean sfnt = (b[0] == 0x00 && b[1] == 0x01 && b[2] == 0x00 && b[3] == 0x00);
            boolean otto = (b[0] == 'O' && b[1] == 'T' && b[2] == 'T' && b[3] == 'O');
            boolean appleTrue = (b[0] == 't' && b[1] == 'r' && b[2] == 'u' && b[3] == 'e');
            boolean ttc = (b[0] == 't' && b[1] == 't' && b[2] == 'c' && b[3] == 'f');
            return sfnt || otto || appleTrue || ttc;
        }
        return true;
    }

    private static final class CdEntry {
        final String name;
        final String lowerName;
        final int method;
        final long localOffset;
        final long compSize;
        final long uncompSize;
        final int cdNameLen;
        final int cdExtraLen;

        CdEntry(String name, String lowerName, int method, long localOffset, long compSize, long uncompSize, int cdNameLen, int cdExtraLen) {
            this.name = name;
            this.lowerName = lowerName;
            this.method = method;
            this.localOffset = localOffset;
            this.compSize = compSize;
            this.uncompSize = uncompSize;
            this.cdNameLen = cdNameLen;
            this.cdExtraLen = cdExtraLen;
        }
    }

    private static boolean hasBenignFileMagic(byte[] b) {
        if (b == null || b.length < 12) return false;
        if (b[0] == 'P' && b[1] == 'K' && (b[2] == 3 || b[2] == 5)) return true;
        if ((b[0] & 0xFF) == 0x89 && b[1] == 'P' && b[2] == 'N' && b[3] == 'G') return true;
        if ((b[0] & 0xFF) == 0xFF && (b[1] & 0xFF) == 0xD8 && (b[2] & 0xFF) == 0xFF) return true;
        if (b[0] == '%' && b[1] == 'P' && b[2] == 'D' && b[3] == 'F') return true;
        if ((b[0] & 0xFF) == 0x1F && (b[1] & 0xFF) == 0x8B) return true;
        if (b[0] == 'R' && b[1] == 'I' && b[2] == 'F' && b[3] == 'F') return true;
        if (b[0] == 'O' && b[1] == 'g' && b[2] == 'g' && b[3] == 'S') return true;
        if (b[0] == 'S' && b[1] == 'Q' && b[2] == 'L' && b[3] == 'i' && b[4] == 't' && b[5] == 'e') return true;
        if ((b[0] & 0xFF) == 0x7F && b[1] == 'E' && b[2] == 'L' && b[3] == 'F') return true;
        if (b[0] == 0x00 && b[1] == 0x01 && b[2] == 0x00 && b[3] == 0x00) return true;
        if (b[0] == 'O' && b[1] == 'T' && b[2] == 'T' && b[3] == 'O') return true;
        // Android ART Baseline Profiles (pro\0 / prm\0)
        if (b[0] == 'p' && b[1] == 'r' && (b[2] == 'o' || b[2] == 'm') && b[3] == 0) return true;
        return false;
    }

    /**
     * Reads up to maxBytes from either STORED (method 0) OR DEFLATED (method 8) ZIP entries
     * straight from RandomAccessFile, bypassing fake 0x0001 encryption flags and overlapping headers.
     */
    private static byte[] readEntryBytesRaw(File apkFile, RandomAccessFile raf, CdEntry entry, int maxBytes) {
        if (entry == null || maxBytes <= 0) return null;
        if (entry.localOffset >= 0) {
            try {
                byte[] loc = new byte[30];
                raf.seek(entry.localOffset);
                raf.readFully(loc);
                if (readIntLE(loc, 0) == SIG_LOC) {
                    int nLen = readShortLE(loc, 26);
                    int eLen = readShortLE(loc, 28);
                    long dataPos = entry.localOffset + 30L + nLen + eLen;
                    long avail = raf.length() - dataPos;
                    if (avail > 0 && entry.compSize > 0) {
                        if (entry.method == 0) {
                            int toRead = (int) Math.min(Math.min(entry.compSize, avail), maxBytes);
                            if (toRead > 0) {
                                byte[] buf = new byte[toRead];
                                raf.seek(dataPos);
                                raf.readFully(buf);
                                return buf;
                            }
                        } else if (entry.method == 8) {
                            long maxComp = Math.min(
                                Math.min(entry.compSize, avail),
                                Math.min(4L * 1024L * 1024L, Math.max(64L * 1024L, (long) maxBytes * 4L))
                            );
                            if (maxComp > 0) {
                                raf.seek(dataPos);
                                Inflater inf = new Inflater(true);
                                try {
                                    ByteArrayOutputStream out = new ByteArrayOutputStream(Math.min(maxBytes, 8192));
                                    byte[] inBuf = new byte[16384];
                                    byte[] outBuf = new byte[Math.min(8192, Math.max(256, maxBytes))];
                                    long compRemaining = maxComp;
                                    while (!inf.finished() && out.size() < maxBytes) {
                                        if (inf.needsInput()) {
                                            if (compRemaining <= 0) break;
                                            int want = (int) Math.min(inBuf.length, compRemaining);
                                            int nRead = raf.read(inBuf, 0, want);
                                            if (nRead <= 0) break;
                                            compRemaining -= nRead;
                                            inf.setInput(inBuf, 0, nRead);
                                        }
                                        int allow = Math.min(outBuf.length, maxBytes - out.size());
                                        int got = inf.inflate(outBuf, 0, allow);
                                        if (got > 0) {
                                            out.write(outBuf, 0, got);
                                        } else if (inf.needsDictionary()) {
                                            break;
                                        } else if (!inf.needsInput() && !inf.finished()) {
                                            break;
                                        }
                                    }
                                    if (out.size() > 0) {
                                        return out.toByteArray();
                                    }
                                } catch (DataFormatException ignored) {
                                    // Fall through to ZipFile
                                } finally {
                                    inf.end();
                                }
                            }
                        }
                    }
                }
            } catch (IOException ignored) {
                // Fall through to ZipFile
            }
        }
        try (ZipFile zf = new ZipFile(apkFile)) {
            ZipEntry ze = zf.getEntry(entry.name);
            if (ze != null) {
                try (InputStream in = zf.getInputStream(ze)) {
                    byte[] buf = new byte[Math.min(maxBytes, 65536)];
                    java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
                    int r;
                    while (out.size() < maxBytes && (r = in.read(buf, 0, Math.min(buf.length, maxBytes - out.size()))) > 0) {
                        out.write(buf, 0, r);
                    }
                    if (out.size() > 0) return out.toByteArray();
                }
            }
        } catch (IOException | RuntimeException ignored) {
            // Encrypted bit may block ZipFile
        }
        return null;
    }

    public static double shannonEntropy(byte[] data, int len) {
        if (data == null || len <= 0) return 0.0;
        int n = Math.min(len, data.length);
        int[] freq = new int[256];
        for (int i = 0; i < n; i++) {
            freq[data[i] & 0xFF]++;
        }
        double entropy = 0.0;
        double invLog2 = 1.0 / Math.log(2.0);
        for (int count : freq) {
            if (count > 0) {
                double p = (double) count / n;
                entropy -= p * (Math.log(p) * invLog2);
            }
        }
        return entropy;
    }

    private static int readShortLE(byte[] b, int off) {
        return (b[off] & 0xFF) | ((b[off + 1] & 0xFF) << 8);
    }

    private static int readIntLE(byte[] b, int off) {
        return (b[off] & 0xFF)
            | ((b[off + 1] & 0xFF) << 8)
            | ((b[off + 2] & 0xFF) << 16)
            | ((b[off + 3] & 0xFF) << 24);
    }

    private static long readUIntLE(byte[] b, int off) {
        return readIntLE(b, off) & 0xFFFFFFFFL;
    }

    public static String formatKnownMalwareSummary(String packageName, String certSha256, String apkSha256) {
        String byPkg = matchKnownMalwarePackage(packageName);
        if (byPkg != null) return byPkg;
        String byCert = matchKnownMalwareCertSha256(certSha256);
        if (byCert != null) return byCert;
        return matchKnownMalwareApkSha256(apkSha256);
    }

    public static boolean containsPermission(String[] perms, String target) {
        if (perms == null || target == null) return false;
        return Arrays.asList(perms).contains(target);
    }
}
