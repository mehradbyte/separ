package ir.separ.android.core;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Pure-Java static APK forensic & IOC inspection engine.
 * Compatible with Android API 23–35 and standard JDK 17 unit tests.
 *
 * Detects (100% offline, zero extra permissions):
 * 1. Known Iranian banking RAT package IDs, signing cert SHA-256s, APK SHA-256s, and native/DEX hashes.
 * 2. Custom non-standard AppComponentFactory (primary indicator of in-memory DEX packers like Velora/Vision).
 * 3. Fake ZIP encryption bit (0x0001) anti-analysis tampering.
 * 4. Embedded dropper payloads (assets/*.apk, res/raw/*.apk, assets/*.dex — CatX Dropper Mode).
 * 5. Stub-DEX (< 25 KB) + native library (.so) packer patterns.
 * 6. High-entropy disguised payload assets (assets/*.proto >= 100 KB OR any non-media disguised asset >= 150 KB
 *    with Shannon entropy >= 7.75 and no standard benign file header).
 * 7. Suspicious auto-generated packer X.509 signing certificates (e.g., O=np/OU=np/CN=np or >200-year validity).
 */
public final class ApkStructureRules {

    private static final int SIG_EOCD = 0x06054b50;
    private static final int SIG_CEN = 0x02014b50;
    private static final int SIG_LOC = 0x04034b50;
    private static final int FLAG_ENCRYPTED = 0x0001;
    private static final int MAX_EOCD_SCAN = 65535 + 22;
    private static final int ENTROPY_SAMPLE_BYTES = 32768;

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

    /**
     * Returns true when an app registers a custom non-AndroidX AppComponentFactory.
     * In-memory DEX packers (Velora/Vision, DptBridge, etc.) rely on a custom AppComponentFactory
     * to instantiate hidden activities/receivers directly from native memory.
     */
    public static boolean isSuspiciousAppComponentFactory(String factoryClassName) {
        if (factoryClassName == null) return false;
        String trimmed = factoryClassName.trim();
        if (trimmed.isEmpty()) return false;
        return !STANDARD_COMPONENT_FACTORIES.contains(trimmed);
    }

    /**
     * Detects placeholder/auto-generated packer signing certificates observed in Velora/Vision
     * (e.g., O=np + OU=np + CN=np, or absurd >200-year validity like 999 years).
     */
    public static boolean isSuspiciousPackerCertificate(String subjectDn, long validityYears) {
        if (subjectDn != null) {
            String lower = subjectDn.toLowerCase(Locale.ROOT).replace(" ", "");
            if (lower.contains("cn=np") && lower.contains("o=np") && lower.contains("ou=np")) {
                return true;
            }
        }
        return validityYears >= 200;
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

        /**
         * High-confidence structural malware indicator suitable for elevating installed apps to Tier 2
         * without false positives on normal Play/Bazaar apps.
         */
        public boolean isHighRiskPackerOrTampering() {
            if (fakeZipEncryption) return true;
            if (hasEmbeddedDropperPayload()) return true;
            if (hasSpoofedMediaPayload()) return true;
            if (hasEmbeddedScrcpyTool()) return true;
            if (hasSmallStubDex() && (largeProtoAsset != null || hasDisguisedEncryptedAsset())) return true;
            return largeProtoAsset != null && largeProtoEntropy >= 7.6 && nativeSoCount > 0;
        }

        public static ZipInspection empty() {
            return new ZipInspection(false, false, null, -1, 0, null, 0, -1.0, null, null, 0, -1.0, null, null, null);
        }
    }

    /**
     * Fast raw Central Directory inspection of an APK file.
     * Works even when the APK sets fake ZIP encryption bits that break standard ZipFile parsers.
     */
    public static ZipInspection inspectApkZip(File apkFile, boolean computePayloadEntropy) {
        if (apkFile == null || !apkFile.isFile() || !apkFile.canRead()) {
            return ZipInspection.empty();
        }
        try (RandomAccessFile raf = new RandomAccessFile(apkFile, "r")) {
            long fileLen = raf.length();
            if (fileLen < 22) return ZipInspection.empty();

            int scanLen = (int) Math.min(fileLen, MAX_EOCD_SCAN);
            byte[] tail = new byte[scanLen];
            long tailStart = fileLen - scanLen;
            raf.seek(tailStart);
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
            if (eocdOffsetInTail < 0) {
                return ZipInspection.empty();
            }

            int totalEntries = readShortLE(tail, eocdOffsetInTail + 10);
            long cdSize = readUIntLE(tail, eocdOffsetInTail + 12);
            long cdOffset = readUIntLE(tail, eocdOffsetInTail + 16);
            if (cdOffset + cdSize > fileLen || cdSize > 16L * 1024L * 1024L) {
                return ZipInspection.empty();
            }

            byte[] cd = new byte[(int) cdSize];
            raf.seek(cdOffset);
            raf.readFully(cd);

            boolean fakeEncrypted = false;
            String encryptedSample = null;
            long classesDexSize = -1;
            int nativeSoCount = 0;

            String largeProtoAsset = null;
            long largeProtoSize = 0;
            int largeProtoMethod = -1;
            long largeProtoLocalOffset = -1;
            long largeProtoCompSize = 0;

            String embeddedDropperAsset = null;
            String embeddedScrcpyAsset = null;

            String candidateAsset = null;
            long candidateAssetSize = 0;
            int candidateMethod = -1;
            long candidateLocalOffset = -1;
            long candidateCompSize = 0;

            // Track up to 12 largest media/font assets (>= 32 KB) in assets/ or res/raw/ for extension-spoofing check
            java.util.List<MediaEntry> mediaCandidates = new java.util.ArrayList<>();

            int pos = 0;
            int parsedEntries = 0;
            while (pos + 46 <= cd.length && parsedEntries < Math.max(totalEntries, 65535)) {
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
                boolean inAssetsOrRaw = lowerName.startsWith("assets/") || lowerName.startsWith("res/raw/");

                if ((gpFlag & FLAG_ENCRYPTED) != 0) {
                    fakeEncrypted = true;
                    if (encryptedSample == null) encryptedSample = name;
                }

                if (embeddedScrcpyAsset == null && isEmbeddedScrcpyEntry(lowerName)) {
                    embeddedScrcpyAsset = name;
                }

                if ("classes.dex".equals(name)) {
                    classesDexSize = uncompSize;
                } else if (name.startsWith("lib/") && name.endsWith(".so")) {
                    nativeSoCount++;
                } else if (inAssetsOrRaw && lowerName.endsWith(".proto") && uncompSize >= 100_000) {
                    if (uncompSize > largeProtoSize) {
                        largeProtoAsset = name;
                        largeProtoSize = uncompSize;
                        largeProtoMethod = method;
                        largeProtoLocalOffset = localHeaderOffset;
                        largeProtoCompSize = compSize;
                    }
                } else if (inAssetsOrRaw
                    && (lowerName.endsWith(".apk") || lowerName.endsWith(".dex"))
                    && uncompSize >= 8_000) {
                    if (embeddedDropperAsset == null) {
                        embeddedDropperAsset = name;
                    }
                } else if (inAssetsOrRaw && uncompSize >= 150_000 && !isBenignAssetExtension(lowerName)) {
                    if (uncompSize > candidateAssetSize) {
                        candidateAsset = name;
                        candidateAssetSize = uncompSize;
                        candidateMethod = method;
                        candidateLocalOffset = localHeaderOffset;
                        candidateCompSize = compSize;
                    }
                } else if (inAssetsOrRaw && uncompSize >= 32_000 && isStrictMagicCheckedExtension(lowerName)) {
                    mediaCandidates.add(new MediaEntry(name, lowerName, uncompSize, method, localHeaderOffset, compSize));
                }

                pos = next;
                parsedEntries++;
            }

            double protoEntropy = -1.0;
            if (computePayloadEntropy && largeProtoAsset != null) {
                byte[] sample = readEntrySample(
                    apkFile, raf, largeProtoAsset, largeProtoMethod, largeProtoLocalOffset, largeProtoCompSize
                );
                if (sample != null && sample.length > 0) {
                    protoEntropy = shannonEntropy(sample, sample.length);
                }
            }

            String disguisedAsset = null;
            long disguisedSize = 0;
            double disguisedEntropy = -1.0;
            if (computePayloadEntropy && candidateAsset != null) {
                byte[] sample = readEntrySample(
                    apkFile, raf, candidateAsset, candidateMethod, candidateLocalOffset, candidateCompSize
                );
                if (sample != null && sample.length >= 1024 && !hasBenignFileMagic(sample)) {
                    double h = shannonEntropy(sample, sample.length);
                    if (h >= 7.75) {
                        disguisedAsset = candidateAsset;
                        disguisedSize = candidateAssetSize;
                        disguisedEntropy = h;
                    }
                }
            }

            // Extension-spoofing / polyglot check: detects .apk/.dex/.so or encrypted blobs renamed to .png/.jpg/.ttf/.pdf
            String spoofedMediaAsset = null;
            String spoofedMediaDetail = null;
            if (computePayloadEntropy && !mediaCandidates.isEmpty()) {
                Collections.sort(mediaCandidates, new java.util.Comparator<MediaEntry>() {
                    @Override
                    public int compare(MediaEntry a, MediaEntry b) {
                        return Long.compare(b.uncompSize, a.uncompSize);
                    }
                });
                int limit = Math.min(mediaCandidates.size(), 12);
                for (int i = 0; i < limit; i++) {
                    MediaEntry me = mediaCandidates.get(i);
                    byte[] sample = readEntrySample(
                        apkFile, raf, me.name, me.method, me.localOffset, me.compSize
                    );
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
                embeddedScrcpyAsset
            );
        } catch (IOException | RuntimeException e) {
            return ZipInspection.empty();
        }
    }

    /**
     * Detects embedded scrcpy / local-ADB screen-mirroring payloads observed in TZRat
     * (silent live screen capture without status-bar indicator).
     */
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

    private static boolean isBenignAssetExtension(String lowerName) {
        int dot = lowerName.lastIndexOf('.');
        if (dot < 0) return false;
        String ext = lowerName.substring(dot);
        return BENIGN_ASSET_EXTENSIONS.contains(ext);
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

    private static final class MediaEntry {
        final String name;
        final String lowerName;
        final long uncompSize;
        final int method;
        final long localOffset;
        final long compSize;

        MediaEntry(String name, String lowerName, long uncompSize, int method, long localOffset, long compSize) {
            this.name = name;
            this.lowerName = lowerName;
            this.uncompSize = uncompSize;
            this.method = method;
            this.localOffset = localOffset;
            this.compSize = compSize;
        }
    }

    private static boolean hasBenignFileMagic(byte[] b) {
        if (b == null || b.length < 12) return false;
        // ZIP / PK
        if (b[0] == 'P' && b[1] == 'K' && (b[2] == 3 || b[2] == 5)) return true;
        // PNG
        if ((b[0] & 0xFF) == 0x89 && b[1] == 'P' && b[2] == 'N' && b[3] == 'G') return true;
        // JPEG
        if ((b[0] & 0xFF) == 0xFF && (b[1] & 0xFF) == 0xD8 && (b[2] & 0xFF) == 0xFF) return true;
        // PDF
        if (b[0] == '%' && b[1] == 'P' && b[2] == 'D' && b[3] == 'F') return true;
        // GZIP
        if ((b[0] & 0xFF) == 0x1F && (b[1] & 0xFF) == 0x8B) return true;
        // RIFF / WEBP / WAV
        if (b[0] == 'R' && b[1] == 'I' && b[2] == 'F' && b[3] == 'F') return true;
        // OGG
        if (b[0] == 'O' && b[1] == 'g' && b[2] == 'g' && b[3] == 'S') return true;
        // SQLite
        if (b[0] == 'S' && b[1] == 'Q' && b[2] == 'L' && b[3] == 'i' && b[4] == 't' && b[5] == 'e') return true;
        // ELF
        if ((b[0] & 0xFF) == 0x7F && b[1] == 'E' && b[2] == 'L' && b[3] == 'F') return true;
        // TTF/OTF
        if (b[0] == 0x00 && b[1] == 0x01 && b[2] == 0x00 && b[3] == 0x00) return true;
        if (b[0] == 'O' && b[1] == 'T' && b[2] == 'T' && b[3] == 'O') return true;
        return false;
    }

    private static byte[] readEntrySample(
        File apkFile,
        RandomAccessFile raf,
        String entryName,
        int method,
        long localHeaderOffset,
        long compSize
    ) {
        if (method == 0 && localHeaderOffset >= 0) {
            try {
                byte[] loc = new byte[30];
                raf.seek(localHeaderOffset);
                raf.readFully(loc);
                if (readIntLE(loc, 0) == SIG_LOC) {
                    int nLen = readShortLE(loc, 26);
                    int eLen = readShortLE(loc, 28);
                    long dataPos = localHeaderOffset + 30L + nLen + eLen;
                    int toRead = (int) Math.min(compSize, ENTROPY_SAMPLE_BYTES);
                    if (toRead > 0 && dataPos + toRead <= raf.length()) {
                        byte[] buf = new byte[toRead];
                        raf.seek(dataPos);
                        raf.readFully(buf);
                        return buf;
                    }
                }
            } catch (IOException ignored) {
                // Fall through to ZipFile
            }
        }
        try (ZipFile zf = new ZipFile(apkFile)) {
            ZipEntry ze = zf.getEntry(entryName);
            if (ze != null) {
                try (InputStream in = zf.getInputStream(ze)) {
                    byte[] buf = new byte[ENTROPY_SAMPLE_BYTES];
                    int total = 0;
                    int r;
                    while (total < buf.length && (r = in.read(buf, total, buf.length - total)) > 0) {
                        total += r;
                    }
                    if (total > 0) {
                        return total == buf.length ? buf : Arrays.copyOf(buf, total);
                    }
                }
            }
        } catch (IOException | RuntimeException ignored) {
            // Encrypted bit may block ZipFile
        }
        return null;
    }

    /**
     * Computes Shannon entropy in bits per byte [0.0, 8.0].
     * Encrypted/compressed random payloads typically score >= 7.5 (Velora state-filter.proto = ~8.0).
     */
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
