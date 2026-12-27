package ir.separ.android.core;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.zip.CRC32;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

/**
 * Pure-Java unit test suite for Separ v1.1.0 core modules.
 * Runs directly on JDK 17+ with zero Android SDK or third-party dependencies.
 */
public final class SeparCoreTests {
    private static int passed = 0;

    public static void main(String[] args) throws Exception {
        testAuditRules();
        testApkStructureRules();
        testLinkAnalyzer();
        testProtectionSetupModel();
        testOemGuidance();
        testSignedRulesVerifier();
        testV111SpywareAndNewLures();
        testV112IntegrityOemStoresAndFalsePositiveFixes();
        testV113ScrcpyAndNewLures();
        testV120AdvancedAndroidDefenses();
        testV121GlobalPhishingDefenses();
        testV123Dec7IntelligenceAndSeasonalLures();
        testV130BankQrDiffAndFreshness();
        testV140P0AndFeatures();
        System.out.println("ALL " + passed + " SEPAR CORE TESTS PASSED.");
    }

    private static void testAuditRules() {
        String p = AuditRules.PREFIX;

        require(AuditRules.assess(Set.of(), false, false, false, false).tier == 0, "audit: no grants -> tier 0");
        require(AuditRules.assess(Set.of(p + "CAMERA"), false, false, false, false).tier == 1, "audit: camera alone -> tier 1 (not priority)");
        require(AuditRules.assess(Set.of(p + "RECEIVE_SMS"), true, false, false, false).tier == 2, "audit: SMS + accessibility -> tier 2");
        require(AuditRules.assess(Set.of(p + "SEND_SMS"), false, true, false, false).tier == 2, "audit: SMS + admin -> tier 2");
        require(AuditRules.assess(Set.of(), true, true, false, false).tier == 2, "audit: accessibility + admin -> tier 2");

        AuditRules.Assessment declared = AuditRules.assess(Set.of(), false, false, true, true);
        require(declared.tier == 1 && declared.observed.isEmpty() && declared.checks.size() == 2, "audit: overlay/installer declared only");

        require(
            AuditRules.assess(Set.of(p + "ACCESS_BACKGROUND_LOCATION"), false, false, false, false).observed.size() == 1,
            "audit: background location observed"
        );

        // Stealth RAT indicators (inspired by real CatX / Velora samples)
        require(AuditRules.hasSuspiciousHiddenNameChars("دعو\u200Cت نامه\u200C"), "audit: detects double/trailing ZWNJ");
        require(AuditRules.hasSuspiciousHiddenNameChars("App\u200BName"), "audit: detects ZWSP");
        require(AuditRules.hasSuspiciousHiddenNameChars("\u2800\u2800\u2800"), "audit: detects Braille blank (Velora/Vision)");
        require(AuditRules.hasSuspiciousHiddenNameChars("   "), "audit: detects blank label");
        require(AuditRules.isChromeImpersonation("chrome", "com.velora.cloud"), "audit: detects Chrome cloaking");
        require(!AuditRules.isChromeImpersonation("Chrome", "com.android.chrome"), "audit: real Chrome not flagged");
        require(!AuditRules.hasSuspiciousHiddenNameChars("می‌خواهم"), "audit: normal single Persian ZWNJ is NOT flagged");
        require(!AuditRules.hasSuspiciousHiddenNameChars("سپر"), "audit: normal Persian name is NOT flagged");

        AuditRules.Assessment stealthSms = AuditRules.assess(
            Set.of(p + "RECEIVE_SMS"), false, false, false, false, true, true
        );
        require(stealthSms.tier == 2 && stealthSms.reason != null, "audit: hidden launcher icon + SMS -> tier 2 priority");

        AuditRules.Assessment hiddenCamera = AuditRules.assess(
            Set.of(p + "CAMERA"), false, false, false, false, true, false
        );
        require(hiddenCamera.tier == 1, "audit: hidden icon + camera alone stays tier 1");

        // Anti-impersonation of Separ itself
        require(AuditRules.isSeparImpersonation("سپر", "com.evil.separ"), "audit: detects fake Separ app");
        require(AuditRules.isSeparImpersonation("سپر ضد فیشینگ", "com.rat.app"), "audit: detects fake Separ Persian variant");
        require(AuditRules.isSeparImpersonation("Separ Anti-Phishing", "org.fake.tool"), "audit: detects fake Separ English variant");
        require(!AuditRules.isSeparImpersonation("سپر", "ir.separ.android"), "audit: official direct Separ not flagged");
        require(!AuditRules.isSeparImpersonation("سپر", "ir.separ.android.play"), "audit: official play Separ not flagged");
        AuditRules.Assessment fakeSepar = AuditRules.assess(Set.of(), false, false, false, false, false, false, true);
        require(fakeSepar.tier == 2 && fakeSepar.reason != null && fakeSepar.reason.contains("رسمی نیست"),
            "audit: fake Separ elevated to tier 2 priority");

        // v1.0.3 audit rules: Chrome cloaking, known malware, packer/tampering, notification listener
        AuditRules.Assessment fakeChrome = AuditRules.assess(
            Set.of(), false, false, false, false, false, false, false, true, false, null, false, false, false
        );
        require(fakeChrome.tier == 2 && fakeChrome.reason != null && fakeChrome.reason.contains("کروم"),
            "audit: fake Chrome elevated to tier 2");

        AuditRules.Assessment knownMalware = AuditRules.assess(
            Set.of(), false, false, false, false, false, false, false, false, true, "Velora", false, false, false
        );
        require(knownMalware.tier == 2 && knownMalware.reason != null, "audit: known malware elevated to tier 2");

        AuditRules.Assessment packerHit = AuditRules.assess(
            Set.of(), false, false, false, false, false, false, false, false, false, null, true, false, false
        );
        require(packerHit.tier == 2 && packerHit.reason != null && packerHit.reason.contains("ZIP"),
            "audit: packer/ZIP tampering elevated to tier 2");

        AuditRules.Assessment smsAndNotif = AuditRules.assess(
            Set.of(p + "RECEIVE_SMS"), false, false, false, false, false, false, false, false, false, null, false, true, true
        );
        require(smsAndNotif.tier == 2 && smsAndNotif.hasAccessibilityOrAdmin,
            "audit: SMS + active notification listener -> tier 2");

        AuditRules.Assessment declaredNotifOnly = AuditRules.assess(
            Set.of(), false, false, false, false, false, false, false, false, false, null, false, false, true
        );
        require(declaredNotifOnly.tier == 1 && declaredNotifOnly.hasAccessibilityOrAdmin && declaredNotifOnly.checks.size() == 1,
            "audit: declared notification listener -> tier 1 check");

        // v1.0.4 audit rules: CatX Call Divert/USSD (SMS + CALL_PHONE) & AI Gallery Extract (SMS + Media)
        AuditRules.Assessment smsAndCall = AuditRules.assess(
            Set.of(p + "RECEIVE_SMS", p + "CALL_PHONE"), false, false, false, false
        );
        require(smsAndCall.tier == 2 && smsAndCall.hasCallsOrContacts && smsAndCall.reason != null && smsAndCall.reason.contains("دایورت"),
            "audit: SMS + CALL_PHONE -> tier 2 (CatX call divert/USSD)");

        AuditRules.Assessment smsAndGallery = AuditRules.assess(
            Set.of(p + "READ_SMS", p + "READ_MEDIA_IMAGES"), false, false, false, false
        );
        boolean sawGalleryWarning = false;
        for (String o : smsAndGallery.observed) {
            if (o.contains("گالری")) sawGalleryWarning = true;
        }
        require(sawGalleryWarning, "audit: SMS + gallery emits CatX AI extract warning");

        AuditRules.Assessment hiddenGallery = AuditRules.assess(
            Set.of(p + "READ_MEDIA_IMAGES"), false, false, false, false, true, false
        );
        require(hiddenGallery.tier == 2, "audit: hidden icon + gallery -> tier 2 stealth");

        // v1.0.6 Webamooz rules: Accessibility + Overlay / Installer (malicious VPNs & auto-clickers)
        AuditRules.Assessment accOverlay = AuditRules.assess(Set.of(), true, false, true, false);
        require(accOverlay.tier == 2 && accOverlay.reason != null && accOverlay.reason.contains("Overlay"),
            "audit: accessibility + overlay -> tier 2 (malicious VPN/auto-clicker)");

        AuditRules.Assessment accInstaller = AuditRules.assess(Set.of(), true, false, false, true);
        require(accInstaller.tier == 2 && accInstaller.reason != null && accInstaller.reason.contains("نصب"),
            "audit: accessibility + installer -> tier 2");

        // v1.0.8 red-team rules: system app impersonation & dormant declared accessibility
        require(AuditRules.isSystemAppImpersonation("Google Play Services", "com.evil.rat"),
            "audit: detects fake Google Play Services");
        require(!AuditRules.isSystemAppImpersonation("Google Play Services", "com.google.android.gms"),
            "audit: real Google Play Services NOT flagged");
        require(AuditRules.isSystemAppImpersonation("تنظیمات", "com.fake.settings"),
            "audit: detects fake Persian Settings app");
        AuditRules.Assessment fakeSystem = AuditRules.assess(
            Set.of(), false, false, false, false, false, false, false, false, false, null, false, false, false, true, false
        );
        require(fakeSystem.tier == 2, "audit: fake system app -> tier 2");
        AuditRules.Assessment dormantAccAndSms = AuditRules.assess(
            Set.of(p + "RECEIVE_SMS"), false, false, false, false, false, false, false, false, false, null, false, false, false, false, true
        );
        require(dormantAccAndSms.tier == 2 && dormantAccAndSms.hasAccessibilityOrAdmin,
            "audit: dormant declared accessibility + SMS -> tier 2");

        // v1.1.0 TZRat rules: active Accessibility + Camera / Mic / Location -> Tier 2
        AuditRules.Assessment accCam = AuditRules.assess(Set.of(p + "CAMERA"), true, false, false, false);
        require(accCam.tier == 2 && accCam.reason != null && accCam.reason.contains("TZRat"),
            "audit: accessibility + camera -> tier 2 (TZRat)");
        AuditRules.Assessment accMic = AuditRules.assess(Set.of(p + "RECORD_AUDIO"), true, false, false, false);
        require(accMic.tier == 2, "audit: accessibility + mic -> tier 2 (TZRat)");
        AuditRules.Assessment accLoc = AuditRules.assess(Set.of(p + "ACCESS_FINE_LOCATION"), true, false, false, false);
        require(accLoc.tier == 2, "audit: accessibility + location -> tier 2 (TZRat)");
    }

    private static void testApkStructureRules() throws Exception {
        require(ApkStructureRules.matchKnownMalwarePackage("com.velora.cloud") != null, "apk: detects com.velora.cloud");
        require(ApkStructureRules.matchKnownMalwarePackage("io.obsidianx") != null, "apk: detects io.obsidianx");
        require(ApkStructureRules.matchKnownMalwarePackage("com.r800n8r0t2") != null, "apk: detects com.r800n8r0t2");
        require(ApkStructureRules.matchKnownMalwarePackage("ir.separ.android") == null, "apk: official Separ not flagged");

        require(
            ApkStructureRules.matchKnownMalwareCertSha256(
                "49:26:82:F8:77:60:7E:E9:9D:F2:DD:D2:BD:59:53:FD:72:7B:DF:6E:19:D3:97:DE:9D:BB:AF:D5:82:BC:AD:75"
            ) != null,
            "apk: detects Velora signing cert (colon uppercase)"
        );
        require(
            ApkStructureRules.matchKnownMalwareCertSha256(
                "342abf24a80b81b55574d103250db0313f2846429bb486f131c07bb6220764aa"
            ) == null,
            "apk: official Separ cert not flagged"
        );
        require(
            ApkStructureRules.matchKnownMalwareApkSha256(
                "4e882acda2e3b92237f416d5a0ebd69d226e0988c500535f7371140aa5e7bfa9"
            ) != null,
            "apk: detects Vision-41738.apk SHA-256"
        );

        byte[] zeros = new byte[4096];
        require(ApkStructureRules.shannonEntropy(zeros, zeros.length) < 0.1, "apk: zero bytes have ~0 entropy");
        byte[] rnd = new byte[16384];
        new Random(42L).nextBytes(rnd);
        require(ApkStructureRules.shannonEntropy(rnd, rnd.length) >= 7.8, "apk: random bytes have >=7.8 entropy");

        // 1. Clean APK ZIP
        File cleanApk = File.createTempFile("separ_test_clean_", ".apk");
        try {
            try (ZipOutputStream zos = new ZipOutputStream(new FileOutputStream(cleanApk))) {
                writeStoredEntry(zos, "AndroidManifest.xml", new byte[1024]);
                writeStoredEntry(zos, "classes.dex", new byte[80_000]);
            }
            ApkStructureRules.ZipInspection clean = ApkStructureRules.inspectApkZip(cleanApk, true);
            require(clean.parsed && !clean.fakeZipEncryption && !clean.isHighRiskPackerOrTampering(),
                "apk: clean APK ZIP not flagged");
        } finally {
            //noinspection ResultOfMethodCallIgnored
            cleanApk.delete();
        }

        // 2. Velora-style packed APK ZIP (tiny classes.dex + .so + high-entropy assets/state-filter.proto)
        File veloraApk = File.createTempFile("separ_test_velora_", ".apk");
        try {
            byte[] encryptedProto = new byte[150_000];
            new Random(1337L).nextBytes(encryptedProto);
            try (ZipOutputStream zos = new ZipOutputStream(new FileOutputStream(veloraApk))) {
                writeStoredEntry(zos, "AndroidManifest.xml", new byte[1024]);
                writeStoredEntry(zos, "classes.dex", new byte[18_652]);
                writeStoredEntry(zos, "lib/arm64-v8a/libnova3c70d1.so", new byte[50_000]);
                writeStoredEntry(zos, "assets/state-filter.proto", encryptedProto);
            }
            ApkStructureRules.ZipInspection packed = ApkStructureRules.inspectApkZip(veloraApk, true);
            require(packed.parsed && packed.hasTinyDexPacker(), "apk: detects tiny classes.dex + .so");
            require(packed.hasLargeEncryptedProto() && packed.largeProtoEntropy >= 7.6,
                "apk: detects high-entropy assets/state-filter.proto");
            require(packed.isHighRiskPackerOrTampering(), "apk: flags Velora packer structure as high risk");

            // 3. Flip fake ZIP encryption bit (0x0001) on first Central Directory entry
            try (RandomAccessFile raf = new RandomAccessFile(veloraApk, "rw")) {
                byte[] all = new byte[(int) raf.length()];
                raf.readFully(all);
                int cenIdx = -1;
                for (int i = 0; i < all.length - 4; i++) {
                    if (all[i] == 0x50 && all[i + 1] == 0x4b && all[i + 2] == 0x01 && all[i + 3] == 0x02) {
                        cenIdx = i;
                        break;
                    }
                }
                require(cenIdx >= 0, "apk: found central directory entry in test zip");
                raf.seek(cenIdx + 8);
                int oldFlag = raf.readUnsignedByte();
                raf.seek(cenIdx + 8);
                raf.writeByte(oldFlag | 0x01);
            }
            ApkStructureRules.ZipInspection tampered = ApkStructureRules.inspectApkZip(veloraApk, true);
            require(tampered.parsed && tampered.fakeZipEncryption && tampered.isHighRiskPackerOrTampering(),
                "apk: detects fake ZIP encryption flag 0x0001");
        } finally {
            //noinspection ResultOfMethodCallIgnored
            veloraApk.delete();
        }

        // 4. CatX Dropper Mode APK (embedded assets/payload.apk)
        File dropperApk = File.createTempFile("separ_test_dropper_", ".apk");
        try {
            try (ZipOutputStream zos = new ZipOutputStream(new FileOutputStream(dropperApk))) {
                writeStoredEntry(zos, "AndroidManifest.xml", new byte[1024]);
                writeStoredEntry(zos, "classes.dex", new byte[50_000]);
                writeStoredEntry(zos, "assets/update_stage2.apk", new byte[24_000]);
            }
            ApkStructureRules.ZipInspection dropper = ApkStructureRules.inspectApkZip(dropperApk, true);
            require(dropper.parsed && dropper.hasEmbeddedDropperPayload() && dropper.isHighRiskPackerOrTampering(),
                "apk: detects embedded assets/*.apk dropper payload");
        } finally {
            //noinspection ResultOfMethodCallIgnored
            dropperApk.delete();
        }

        // 5. v1.0.5 Forensic checks: AppComponentFactory, renamed disguised high-entropy asset,
        //    known native library SHA-256, and X.509 packer cert (CN=np/O=np/OU=np or 999y validity)
        require(ApkStructureRules.isSuspiciousAppComponentFactory("bTRNvF82.HB8CsVif"),
            "apk: flags custom obfuscated AppComponentFactory");
        require(!ApkStructureRules.isSuspiciousAppComponentFactory("androidx.core.app.CoreComponentFactory"),
            "apk: standard AndroidX CoreComponentFactory NOT flagged");
        require(!ApkStructureRules.isSuspiciousAppComponentFactory(null),
            "apk: null AppComponentFactory NOT flagged");

        require(ApkStructureRules.matchKnownMalwareComponentSha256(
            "a81a1f9a2d13666efcc675b75a7e5b356abf5bd5c35b8731038b5c5f1ec05e06") != null,
            "apk: detects Velora arm64 libnova3c70d1.so SHA-256");
        require(ApkStructureRules.matchKnownMalwareComponentSha256(
            "348f1c3c6d720d5fc0d85708ae332c999326564c95f24929e4a185c29dc1a147") != null,
            "apk: detects Velora arm32 libnova3c70d1.so SHA-256");

        require(ApkStructureRules.isSuspiciousPackerCertificate("CN=np, OU=np, O=np, C=CN", 25),
            "apk: detects CN=np/OU=np/O=np placeholder packer cert");
        require(ApkStructureRules.isSuspiciousPackerCertificate("CN=Test", 999),
            "apk: detects 999-year packer cert validity");
        require(!ApkStructureRules.isSuspiciousPackerCertificate("CN=Separ, O=Separ, C=IR", 25),
            "apk: normal 25-year release cert NOT flagged");

        File renamedPayloadApk = File.createTempFile("separ_test_renamed_payload_", ".apk");
        try {
            byte[] encBlob = new byte[180_000];
            new Random(999L).nextBytes(encBlob);
            try (ZipOutputStream zos = new ZipOutputStream(new FileOutputStream(renamedPayloadApk))) {
                writeStoredEntry(zos, "AndroidManifest.xml", new byte[1024]);
                writeStoredEntry(zos, "classes.dex", new byte[19_000]);
                writeStoredEntry(zos, "lib/arm64-v8a/libcustom.so", new byte[60_000]);
                writeStoredEntry(zos, "assets/cache_index.dat", encBlob);
            }
            ApkStructureRules.ZipInspection renamed = ApkStructureRules.inspectApkZip(renamedPayloadApk, true);
            require(renamed.parsed && renamed.hasDisguisedEncryptedAsset() && renamed.isHighRiskPackerOrTampering(),
                "apk: detects renamed high-entropy disguised asset (.dat) + tiny DEX");
        } finally {
            //noinspection ResultOfMethodCallIgnored
            renamedPayloadApk.delete();
        }

        // Benign real TTF font (with valid SFNT magic header 00 01 00 00) must NOT be flagged
        File benignFontApk = File.createTempFile("separ_test_benign_font_", ".apk");
        try {
            byte[] realFont = new byte[200_000];
            new Random(77L).nextBytes(realFont);
            realFont[0] = 0x00; realFont[1] = 0x01; realFont[2] = 0x00; realFont[3] = 0x00;
            try (ZipOutputStream zos = new ZipOutputStream(new FileOutputStream(benignFontApk))) {
                writeStoredEntry(zos, "AndroidManifest.xml", new byte[1024]);
                writeStoredEntry(zos, "classes.dex", new byte[150_000]);
                writeStoredEntry(zos, "assets/fonts/Vazirmatn-Regular.ttf", realFont);
            }
            ApkStructureRules.ZipInspection benign = ApkStructureRules.inspectApkZip(benignFontApk, true);
            require(benign.parsed && !benign.hasDisguisedEncryptedAsset() && !benign.hasSpoofedMediaPayload()
                && !benign.isHighRiskPackerOrTampering(),
                "apk: real TTF font with valid SFNT header NOT flagged");
        } finally {
            //noinspection ResultOfMethodCallIgnored
            benignFontApk.delete();
        }

        // 6. v1.0.8 Red-Team: Hidden APK disguised as .png (PK magic header mismatch!)
        File fakePngApk = File.createTempFile("separ_test_fake_png_", ".apk");
        try {
            byte[] hiddenZip = new byte[48_000];
            hiddenZip[0] = 'P'; hiddenZip[1] = 'K'; hiddenZip[2] = 3; hiddenZip[3] = 4;
            try (ZipOutputStream zos = new ZipOutputStream(new FileOutputStream(fakePngApk))) {
                writeStoredEntry(zos, "AndroidManifest.xml", new byte[1024]);
                writeStoredEntry(zos, "classes.dex", new byte[120_000]);
                writeStoredEntry(zos, "assets/bg_header.png", hiddenZip);
            }
            ApkStructureRules.ZipInspection spoofedPng = ApkStructureRules.inspectApkZip(fakePngApk, true);
            require(spoofedPng.parsed && spoofedPng.hasSpoofedMediaPayload() && spoofedPng.isHighRiskPackerOrTampering(),
                "apk: detects hidden ZIP/APK disguised as assets/bg_header.png");
        } finally {
            //noinspection ResultOfMethodCallIgnored
            fakePngApk.delete();
        }

        // 7. v1.0.8 Red-Team: Encrypted high-entropy payload disguised as .ttf without TTF magic
        File fakeTtfApk = File.createTempFile("separ_test_fake_ttf_", ".apk");
        try {
            byte[] encBlob = new byte[160_000];
            new Random(2026L).nextBytes(encBlob);
            encBlob[0] = 0x42; encBlob[1] = 0x19; // NOT a valid TTF/OTF header
            try (ZipOutputStream zos = new ZipOutputStream(new FileOutputStream(fakeTtfApk))) {
                writeStoredEntry(zos, "AndroidManifest.xml", new byte[1024]);
                writeStoredEntry(zos, "classes.dex", new byte[120_000]);
                writeStoredEntry(zos, "res/raw/font_cache.ttf", encBlob);
            }
            ApkStructureRules.ZipInspection spoofedTtf = ApkStructureRules.inspectApkZip(fakeTtfApk, true);
            require(spoofedTtf.parsed && spoofedTtf.hasSpoofedMediaPayload() && spoofedTtf.isHighRiskPackerOrTampering(),
                "apk: detects encrypted blob disguised as res/raw/font_cache.ttf");
        } finally {
            //noinspection ResultOfMethodCallIgnored
            fakeTtfApk.delete();
        }
    }

    private static void writeStoredEntry(ZipOutputStream zos, String name, byte[] data) throws Exception {
        ZipEntry ze = new ZipEntry(name);
        ze.setMethod(ZipEntry.STORED);
        ze.setSize(data.length);
        ze.setCompressedSize(data.length);
        CRC32 crc = new CRC32();
        crc.update(data);
        ze.setCrc(crc.getValue());
        zos.putNextEntry(ze);
        zos.write(data);
        zos.closeEntry();
    }

    private static void testLinkAnalyzer() {
        OfflineThreatList list = OfflineThreatList.bundledDefault();

        LinkAnalyzer.Result r1 = LinkAnalyzer.analyze("سلام لینک: davatnames.shop", list);
        require(r1.verdict == LinkAnalyzer.Verdict.KNOWN_DANGER, "link: known bad domain -> KNOWN_DANGER");
        require(!r1.evidence.isEmpty() && r1.evidence.get(0).source.contains("Webamooz"), "link: known bad includes source");

        LinkAnalyzer.Result r2 = LinkAnalyzer.analyze("https://web.lokhtkon.site/panel", list);
        require(r2.verdict == LinkAnalyzer.Verdict.KNOWN_DANGER, "link: known bad subdomain -> KNOWN_DANGER");

        LinkAnalyzer.Result r3 = LinkAnalyzer.analyze(
            "بسته پستی شما در انتظار تایید است، برای پیگیری نصب کنید: https://track-parcel.xyz/post-app.apk",
            list
        );
        require(r3.verdict == LinkAnalyzer.Verdict.REVIEW_SIGNS, "link: APK + Post mismatch -> REVIEW_SIGNS");
        require(r3.officialService != null && "post".equals(r3.officialService.id), "link: identifies Post official service");
        require(r3.officialService.officialPackage == null, "link: unverified package stays null");

        LinkAnalyzer.Result r4 = LinkAnalyzer.analyze(
            "ابلاغیه جدید سامانه ثنا ثبت شد. برای مشاهده وارد شوید: https://eblagh-sana-iran.site/login",
            list
        );
        require(r4.verdict == LinkAnalyzer.Verdict.REVIEW_SIGNS, "link: SANA mismatch -> REVIEW_SIGNS");
        require(r4.officialService != null && "sana".equals(r4.officialService.id), "link: identifies SANA service");

        LinkAnalyzer.Result r5 = LinkAnalyzer.analyze(
            "برنده جایزه دیجی‌کالا شدید، اطلاعات کارت وارد کنید: https://digi-gift-free.shop/claim",
            list
        );
        require(r5.verdict == LinkAnalyzer.Verdict.REVIEW_SIGNS, "link: Digikala mismatch -> REVIEW_SIGNS");
        require(r5.officialService != null && "com.digikala".equals(r5.officialService.officialPackage), "link: verified Digikala package");

        LinkAnalyzer.Result r6 = LinkAnalyzer.analyze("برای دریافت یارانه رمز پویا را اینجا بزنید http://185.198.59.26/pay", list);
        require(r6.verdict == LinkAnalyzer.Verdict.REVIEW_SIGNS, "link: IP + HTTP + OTP -> REVIEW_SIGNS");

        LinkAnalyzer.Result r7 = LinkAnalyzer.analyze("https://shaparak.ir@evil-gateway.com/pay", list);
        require(r7.verdict == LinkAnalyzer.Verdict.REVIEW_SIGNS, "link: @ spoofing -> REVIEW_SIGNS");

        LinkAnalyzer.Result r8 = LinkAnalyzer.analyze("https://xn--shaparak-fake.com/login", list);
        require(r8.verdict == LinkAnalyzer.Verdict.REVIEW_SIGNS, "link: punycode -> REVIEW_SIGNS");

        LinkAnalyzer.Result r9 = LinkAnalyzer.analyze("لینک کوتاه: https://yun.ir/xyz999", list);
        require(r9.verdict == LinkAnalyzer.Verdict.REVIEW_SIGNS, "link: shortener -> REVIEW_SIGNS");

        LinkAnalyzer.Result r10 = LinkAnalyzer.analyze("https://example-bakery-tehran.ir/menu", list);
        require(r10.verdict == LinkAnalyzer.Verdict.UNVERIFIED, "link: unknown neutral link -> UNVERIFIED");
        require(r10.whatHappenedFa.contains("قابل تأیید نیست"), "link: unverified clearly says cannot be verified");
        require(r10.safeNextStepFa != null && !r10.safeNextStepFa.isEmpty(), "link: unverified provides safe next step");

        LinkAnalyzer.Result r11 = LinkAnalyzer.analyze("https://sana.adliran.ir/login", list);
        require(r11.verdict == LinkAnalyzer.Verdict.UNVERIFIED, "link: official domain offline -> UNVERIFIED (honest)");
        require(r11.officialService != null && "sana".equals(r11.officialService.id), "link: official domain matched SANA");

        LinkAnalyzer.Result r12 = LinkAnalyzer.analyze("   ", list);
        require(r12.verdict == LinkAnalyzer.Verdict.UNVERIFIED, "link: empty input -> UNVERIFIED");

        // Personal mobile sender phishing (English & Persian digits)
        require(LinkAnalyzer.isPersonalIranMobile("09123456789"), "sender: detects 0912 mobile");
        require(LinkAnalyzer.isPersonalIranMobile("+98 912-345-6789"), "sender: detects +98912 mobile");
        require(LinkAnalyzer.isPersonalIranMobile("۰۹۳۵۱۲۳۴۵۶۷"), "sender: detects Persian-digit mobile");
        require(!LinkAnalyzer.isPersonalIranMobile("ADLIRAN"), "sender: official shortcode not flagged");
        require(!LinkAnalyzer.isPersonalIranMobile("983000123"), "sender: service shortcode not flagged");

        LinkAnalyzer.Result r13 = LinkAnalyzer.analyze("ابلاغیه جدید ثنا برای شما ثبت شد", "۰۹۱۲۳۴۵۶۷۸۹", list);
        require(r13.verdict == LinkAnalyzer.Verdict.REVIEW_SIGNS, "link: SANA text from personal mobile -> REVIEW_SIGNS");

        // v1.0.3 link rules: brand-in-domain spoofing, official Shaparak PSP, fake PHP gateway, ZIP dropper, Telegram APK lure
        LinkAnalyzer.Result r14 = LinkAnalyzer.analyze("https://bpm-shaparak-pay.shop/checkout", list);
        require(r14.verdict == LinkAnalyzer.Verdict.REVIEW_SIGNS, "link: bare spoofed shaparak domain -> REVIEW_SIGNS");

        LinkAnalyzer.Result r15 = LinkAnalyzer.analyze("https://bpm.shaparak.ir/pgwchannel/startpay.mellat", list);
        require(r15.verdict == LinkAnalyzer.Verdict.UNVERIFIED && r15.evidence.isEmpty(),
            "link: official bpm.shaparak.ir has 0 warnings");
        require(r15.officialService != null && "shaparak".equals(r15.officialService.id),
            "link: official bpm.shaparak.ir matched shaparak");

        LinkAnalyzer.Result r16 = LinkAnalyzer.analyze("https://fast-pay-gateway.site/info.php", list);
        require(r16.verdict == LinkAnalyzer.Verdict.REVIEW_SIGNS, "link: fake gateway info.php -> REVIEW_SIGNS");

        LinkAnalyzer.Result r17 = LinkAnalyzer.analyze("https://dl-invite.xyz/davatname.zip", list);
        require(r17.verdict == LinkAnalyzer.Verdict.REVIEW_SIGNS, "link: suspicious ZIP on high-abuse TLD -> REVIEW_SIGNS");

        LinkAnalyzer.Result r18 = LinkAnalyzer.analyze("برای نصب برنامه دعوتنامه کلیک کنید https://t.me/fake_invite_bot", list);
        require(r18.verdict == LinkAnalyzer.Verdict.REVIEW_SIGNS, "link: Telegram link + install lure -> REVIEW_SIGNS");

        LinkAnalyzer.Result r19 = LinkAnalyzer.analyze("https://my.gov.ir/login", list);
        require(r19.verdict == LinkAnalyzer.Verdict.UNVERIFIED && r19.officialService != null
            && "mygov".equals(r19.officialService.id), "link: official my.gov.ir matched");

        // v1.0.4 link rules: telmebot.xyz, fake Myket, official Myket/Divar, Kalabarg/Tax phishing
        LinkAnalyzer.Result r20 = LinkAnalyzer.analyze("http://telmebot.xyz/clo9/", list);
        require(r20.verdict == LinkAnalyzer.Verdict.KNOWN_DANGER, "link: telmebot.xyz -> KNOWN_DANGER");

        LinkAnalyzer.Result r21 = LinkAnalyzer.analyze("https://myket-dl-app.sbs/download", list);
        require(r21.verdict == LinkAnalyzer.Verdict.REVIEW_SIGNS, "link: fake myket domain -> REVIEW_SIGNS");

        LinkAnalyzer.Result r22 = LinkAnalyzer.analyze("https://myket.ir/app/ir.separ.android", list);
        require(r22.verdict == LinkAnalyzer.Verdict.UNVERIFIED && r22.evidence.isEmpty()
            && r22.officialService != null && "ir.mservices.market".equals(r22.officialService.officialPackage),
            "link: official myket.ir matched with 0 warnings");

        LinkAnalyzer.Result r23 = LinkAnalyzer.analyze("https://divar.ir/v/sample", list);
        require(r23.verdict == LinkAnalyzer.Verdict.UNVERIFIED && r23.evidence.isEmpty()
            && r23.officialService != null && "ir.divar".equals(r23.officialService.officialPackage),
            "link: official divar.ir matched with 0 warnings");

        LinkAnalyzer.Result r24 = LinkAnalyzer.analyze("پرونده مالیاتی و توقیف حساب شما ثبت شد: https://tax-panel-ir.sbs/check", list);
        require(r24.verdict == LinkAnalyzer.Verdict.REVIEW_SIGNS && r24.officialService != null
            && "tax".equals(r24.officialService.id), "link: fake tax phishing -> REVIEW_SIGNS");

        LinkAnalyzer.Result r25 = LinkAnalyzer.analyze("واریز کالابرگ معیشتی دهک ۱ تا ۷: https://kalabarg-gift.shop/claim", list);
        require(r25.verdict == LinkAnalyzer.Verdict.REVIEW_SIGNS && r25.officialService != null
            && "kalabarg".equals(r25.officialService.id), "link: fake kalabarg phishing -> REVIEW_SIGNS");

        // v1.0.6 Webamooz IOCs & .store / instant loan lures
        LinkAnalyzer.Result r26 = LinkAnalyzer.analyze("ثبت نام آسان خودرو: https://asan-khodro.store/dl", list);
        require(r26.verdict == LinkAnalyzer.Verdict.KNOWN_DANGER, "link: asan-khodro.store -> KNOWN_DANGER");

        LinkAnalyzer.Result r27 = LinkAnalyzer.analyze("https://coinpadz.com/invest", list);
        require(r27.verdict == LinkAnalyzer.Verdict.KNOWN_DANGER, "link: coinpadz.com -> KNOWN_DANGER");

        LinkAnalyzer.Result r28 = LinkAnalyzer.analyze("دریافت وام فوری بدون ضامن: https://fast-loan-demo.store/apply", list);
        require(r28.verdict == LinkAnalyzer.Verdict.REVIEW_SIGNS, "link: instant loan + .store -> REVIEW_SIGNS");

        // v1.0.8 Red-Team link rules: fancy Unicode fonts, Kashida/diacritic SMS bypass, bare IPv4, spoofed URL path
        LinkAnalyzer.Result r29 = LinkAnalyzer.analyze("ابـلاغـیـه جدید ثَـنـا ثبت شد: https://evil-demo.site/view", list);
        require(r29.verdict == LinkAnalyzer.Verdict.REVIEW_SIGNS && r29.officialService != null
            && "sana".equals(r29.officialService.id), "link: Kashida + diacritic SANA lure still detected");
        require(LinkAnalyzer.hasTextFontObfuscation("ابـلاغـیـه ثـنـا"), "link: detects Kashida obfuscation");

        LinkAnalyzer.Result r30 = LinkAnalyzer.analyze("برای پرداخت وارد \uD835\uDC2C\uD835\uDC21\uD835\uDC1A\uD835\uDC29\uD835\uDC1A\uD835\uDC2B\uD835\uDC1A\uD835\uDC24-pay.site شوید", list);
        require(r30.verdict == LinkAnalyzer.Verdict.REVIEW_SIGNS && !r30.extractedUrls.isEmpty(),
            "link: fancy Unicode math-font URL extracted and flagged");

        LinkAnalyzer.Result r31 = LinkAnalyzer.analyze("فایل نصبی: 185.198.59.26/app.apk", list);
        require(r31.verdict == LinkAnalyzer.Verdict.REVIEW_SIGNS && !r31.extractedUrls.isEmpty(),
            "link: bare IPv4 link without http:// extracted and flagged");

        LinkAnalyzer.Result r32 = LinkAnalyzer.analyze("https://x92k-portal.sbs/shaparak/pay", list);
        require(r32.verdict == LinkAnalyzer.Verdict.REVIEW_SIGNS, "link: spoofed /shaparak path on unofficial domain -> REVIEW_SIGNS");

        // v1.0.9 audit fix #2: minimal defanged share summary (strips creds, port, path, query, fragment)
        String riskyUrl = "https://user:pass@example.invalid:8443/secret/path?token=998877#frag";
        require("example[.]invalid".equals(LinkAnalyzer.defangDomainOnly(riskyUrl)),
            "share: defangDomainOnly strips everything except defanged host");
        LinkAnalyzer.Result rShare = LinkAnalyzer.analyze("بررسی کنید: " + riskyUrl, list);
        String safeReport = LinkAnalyzer.buildSafeShareSummary(rShare);
        require(safeReport.contains("example[.]invalid")
            && !safeReport.contains("http")
            && !safeReport.contains("user")
            && !safeReport.contains("pass")
            && !safeReport.contains("secret")
            && !safeReport.contains("token")
            && !safeReport.contains("998877")
            && !safeReport.contains("frag"),
            "share: safe family summary exposes ONLY defanged domain (zero clickable URL or private tokens)");

        // v1.0.9 audit fix #1: signing certificate verification (3 states: valid, mismatch, missing ref cert)
        String refCert = "342abf24a80b81b55574d103250db0313f2846429bb486f131c07bb6220764aa";
        String wrongCert = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        VerifiedServices.Service withRef = new VerifiedServices.Service(
            "test_pinned", "اپ آزمایشی", Arrays.asList("example.com"), Arrays.asList("test"),
            "com.example.official", Arrays.asList(refCert)
        );
        VerifiedServices.Service withoutRef = new VerifiedServices.Service(
            "test_unpinned", "اپ بدون گواهی مرجع", Arrays.asList("example.com"), Arrays.asList("test"),
            "com.example.unpinned"
        );
        require(withRef.hasVerifiedSigningCerts() && withRef.matchesOfficialSigningCert(refCert.toUpperCase()),
            "cert: matching pinned certificate -> allowed");
        require(!withRef.matchesOfficialSigningCert(wrongCert),
            "cert: mismatched certificate -> blocked");
        require(!withoutRef.hasVerifiedSigningCerts() && !withoutRef.matchesOfficialSigningCert(refCert),
            "cert: missing reference certificate -> blocked");
        byte[] decoded = VerifiedServices.hexToBytes(refCert);
        require(decoded != null && decoded.length == 32 && (decoded[0] & 0xFF) == 0x34,
            "cert: hexToBytes converts 64-hex to 32 bytes");
    }

    private static void testProtectionSetupModel() {
        // Legacy Android 6-7 verified state
        require(
            ProtectionSetupModel.statusFromLegacyGlobalSetting(true) == ProtectionSetupModel.Status.VERIFIED,
            "setup: legacy API 23-25 OFF -> VERIFIED"
        );
        require(
            ProtectionSetupModel.statusFromLegacyGlobalSetting(false) == ProtectionSetupModel.Status.NEEDS_REVIEW,
            "setup: legacy API 23-25 ON -> NEEDS_REVIEW"
        );

        // Modern Android 8+ honest state
        require(
            ProtectionSetupModel.statusAfterOpeningSettingsOnly(ProtectionSetupModel.Status.NEEDS_REVIEW)
                == ProtectionSetupModel.Status.NEEDS_REVIEW,
            "setup: opening settings stays NEEDS_REVIEW"
        );
        require(
            ProtectionSetupModel.statusAfterUserConfirmation(true) == ProtectionSetupModel.Status.USER_CONFIRMED,
            "setup: user confirmation -> USER_CONFIRMED"
        );
        require(
            ProtectionSetupModel.statusAfterUserConfirmation(false) == ProtectionSetupModel.Status.NEEDS_REVIEW,
            "setup: user not confirmed -> NEEDS_REVIEW"
        );

        Map<String, ProtectionSetupModel.Status> map = new HashMap<>();
        map.put("com.android.chrome", ProtectionSetupModel.Status.USER_CONFIRMED);
        map.put("ir.eitaa.messenger", ProtectionSetupModel.Status.NEEDS_REVIEW);
        ProtectionSetupModel.Summary partial = ProtectionSetupModel.summarize(
            Arrays.asList("com.android.chrome", "ir.eitaa.messenger"), map
        );
        require(partial.overallStatus == ProtectionSetupModel.Status.NEEDS_REVIEW && partial.needsReviewCount == 1,
            "setup: partial confirmation -> NEEDS_REVIEW");

        map.put("ir.eitaa.messenger", ProtectionSetupModel.Status.USER_CONFIRMED);
        ProtectionSetupModel.Summary allConfirmed = ProtectionSetupModel.summarize(
            Arrays.asList("com.android.chrome", "ir.eitaa.messenger"), map
        );
        require(allConfirmed.overallStatus == ProtectionSetupModel.Status.USER_CONFIRMED && allConfirmed.userConfirmedCount == 2,
            "setup: all confirmed -> USER_CONFIRMED");

        String policy = ProtectionSetupModel.storePolicySummaryFa(
            new HashSet<>(Collections.singletonList("com.farsitel.bazaar")),
            true
        );
        require(policy.contains("Auto Blocker") && policy.contains("تضمین نمی‌کند"),
            "setup: store policy includes Auto Blocker warning and honest disclaimer");

        String selfUpdate = ProtectionSetupModel.safeSelfUpdateGuidanceFa(
            new HashSet<>(Collections.singletonList("com.farsitel.bazaar")),
            false
        );
        require(selfUpdate.contains("کافه‌بازار") && selfUpdate.contains("بلافاصله دوباره آن کلید را خاموش کن"),
            "setup: safe self-update guidance explains store & temporary toggle path");

        // v1.0.9 audit fix #3: MODE_DEFAULT indeterminate (null) clears stale VERIFIED, 3-state dashboard headlines
        require(
            ProtectionSetupModel.statusFromAppOpsProbe(Boolean.TRUE, ProtectionSetupModel.Status.NEEDS_REVIEW)
                == ProtectionSetupModel.Status.VERIFIED,
            "setup: OS disabled -> VERIFIED"
        );
        require(
            ProtectionSetupModel.statusFromAppOpsProbe(Boolean.FALSE, ProtectionSetupModel.Status.USER_CONFIRMED)
                == ProtectionSetupModel.Status.NEEDS_REVIEW,
            "setup: OS allowed overrides prior confirmation -> NEEDS_REVIEW"
        );
        require(
            ProtectionSetupModel.statusFromAppOpsProbe(null, ProtectionSetupModel.Status.VERIFIED)
                == ProtectionSetupModel.Status.NEEDS_REVIEW,
            "setup: null (MODE_DEFAULT) clears stale VERIFIED -> NEEDS_REVIEW"
        );
        require(
            ProtectionSetupModel.statusFromAppOpsProbe(null, ProtectionSetupModel.Status.USER_CONFIRMED)
                == ProtectionSetupModel.Status.USER_CONFIRMED,
            "setup: null preserves explicit USER_CONFIRMED"
        );

        Map<String, ProtectionSetupModel.Status> vMap = new HashMap<>();
        vMap.put("com.android.chrome", ProtectionSetupModel.Status.VERIFIED);
        vMap.put("ir.eitaa.messenger", ProtectionSetupModel.Status.VERIFIED);
        ProtectionSetupModel.Summary allVerified = ProtectionSetupModel.summarize(
            Arrays.asList("com.android.chrome", "ir.eitaa.messenger"), vMap
        );
        String verifiedHeadline = ProtectionSetupModel.dashboardHeadlineFa(allVerified);
        require(allVerified.overallStatus == ProtectionSetupModel.Status.VERIFIED
            && verifiedHeadline.contains("بسته طبق بررسی سیستم")
            && !verifiedHeadline.contains("نیاز به بررسی"),
            "setup: all VERIFIED headline never shows 'نیاز به بررسی'");

        vMap.put("ir.eitaa.messenger", ProtectionSetupModel.Status.USER_CONFIRMED);
        ProtectionSetupModel.Summary mixedSummary = ProtectionSetupModel.summarize(
            Arrays.asList("com.android.chrome", "ir.eitaa.messenger"), vMap
        );
        String mixedHeadline = ProtectionSetupModel.dashboardHeadlineFa(mixedSummary);
        require(mixedSummary.overallStatus == ProtectionSetupModel.Status.USER_CONFIRMED
            && mixedHeadline.contains("بررسی سیستم") && mixedHeadline.contains("طبق گفتهٔ شما"),
            "setup: mixed VERIFIED + USER_CONFIRMED headline distinguishes both sources");
    }

    private static void testOemGuidance() {
        // Legacy Android 6/7 (API 23-25)
        OemGuidance.Guide legacySamsung = OemGuidance.forDevice("samsung", "samsung", 23);
        require(legacySamsung.usesLegacyGlobalUnknownSources && !legacySamsung.mayHaveSamsungAutoBlocker,
            "oem: API 23 -> legacy global mode");

        // Modern Android 14 Samsung (API 34) -> uncompromised Auto Blocker + per-app mode
        OemGuidance.Guide samsungNew = OemGuidance.forDevice("samsung", "samsung", 34);
        require(!samsungNew.usesLegacyGlobalUnknownSources && samsungNew.mayHaveSamsungAutoBlocker,
            "oem: Samsung API 34 -> modern per-app + Auto Blocker");
        require(samsungNew.autoBlockerSummaryFa.contains("برعکس") && samsungNew.autoBlockerStoreWarningFa.contains("بازار"),
            "oem: Samsung guide explains inverted toggle & local store warning");

        OemGuidance.Guide samsungMid = OemGuidance.forDevice("samsung", "samsung", 30);
        require(samsungMid.vendor == OemGuidance.Vendor.SAMSUNG && !samsungMid.mayHaveSamsungAutoBlocker && !samsungMid.usesLegacyGlobalUnknownSources,
            "oem: Samsung API 30 -> modern per-app without Auto Blocker");

        OemGuidance.Guide xiaomi = OemGuidance.forDevice("Xiaomi", "Redmi", 30);
        require(xiaomi.vendor == OemGuidance.Vendor.XIAOMI, "oem: Xiaomi Redmi detected");

        OemGuidance.Guide huawei = OemGuidance.forDevice("HUAWEI", "HONOR", 31);
        require(huawei.vendor == OemGuidance.Vendor.HUAWEI_HONOR, "oem: Huawei/Honor detected");

        OemGuidance.Guide realme = OemGuidance.forDevice("realme", "OPPO", 33);
        require(realme.vendor == OemGuidance.Vendor.REALME_OPPO, "oem: Realme/OPPO detected");

        OemGuidance.Guide tecno = OemGuidance.forDevice("TECNO", "TECNO", 33);
        require(tecno.vendor == OemGuidance.Vendor.TECNO_INFINIX, "oem: Tecno/Infinix detected");

        OemGuidance.Guide generic = OemGuidance.forDevice("Google", "google", 35);
        require(generic.vendor == OemGuidance.Vendor.GENERIC, "oem: generic Android fallback");
    }

    private static void testSignedRulesVerifier() throws Exception {
        OfflineThreatList base = OfflineThreatList.bundledDefault();

        // Generate ECDSA P-256 test keypairs (valid publisher key vs attacker key)
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair validKp = kpg.generateKeyPair();
        KeyPair attackerKp = kpg.generateKeyPair();

        String validPubB64 = Base64.getEncoder().encodeToString(validKp.getPublic().getEncoded());

        String payload = ""
            + "version=2026.12.02-v10\n"
            + "seq=10\n"
            + "date=2026-12-02\n"
            + "domain|tzrat-c2-demo.shop|high|Separ Test|دامنه مخرب تست\n"
            + "package|com.tzrat.fakechrome|high|Separ Test|پکیج بدافزار تست\n"
            + "cert|aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa|high|Separ Test|گواهی بدافزار تست\n"
            + "apk|bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb|high|Separ Test|هش فایل تست\n";
        byte[] payloadBytes = payload.getBytes(StandardCharsets.UTF_8);

        byte[] signedBundle = buildSignedTestBundle(validKp, payloadBytes);

        // 1. Valid signature succeeds and merges 4 threat types
        SignedRulesVerifier.VerificationResult ok = SignedRulesVerifier.verifyAndMerge(
            signedBundle, validPubB64, base, base.sequenceNumber
        );
        require(ok.ok && ok.mergedList != null && ok.bundleSeq == 10, "rules: valid ECDSA bundle accepted");
        require(ok.mergedList.signatureStatus == OfflineThreatList.SignatureStatus.SIGNED_UPDATE_VERIFIED,
            "rules: merged status marked SIGNED_UPDATE_VERIFIED");
        require(ok.mergedList.matchDomain("tzrat-c2-demo.shop") != null, "rules: dynamic domain active");
        require(ok.mergedList.matchDomain("davatnames.shop") != null, "rules: base bundled domains preserved");
        require(ok.mergedList.matchPackage("com.tzrat.fakechrome") != null, "rules: dynamic package active");
        require(ok.mergedList.matchCertSha256("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") != null,
            "rules: dynamic cert SHA-256 active");
        require(ok.mergedList.matchApkSha256("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb") != null,
            "rules: dynamic apk SHA-256 active");

        // 1b. P0.1 fail-closed: attempting to poison an official domain rejects the ENTIRE bundle
        String poisonPayload = ""
            + "version=2026.12.02-v11\n"
            + "seq=11\n"
            + "date=2026-12-02\n"
            + "domain|shaparak.ir|high|Poison Attempt|تلاش مسموم‌سازی دامنه رسمی\n";
        SignedRulesVerifier.VerificationResult poisonRes = SignedRulesVerifier.verifyAndMerge(
            buildSignedTestBundle(validKp, poisonPayload.getBytes(StandardCharsets.UTF_8)),
            validPubB64, base, 10
        );
        require(!poisonRes.ok && poisonRes.mergedList == null, "rules: official domain poisoning rejects entire bundle (fail-closed)");

        // 2. Flipping a SINGLE byte in payload MUST fail ECDSA verification
        byte[] tampered = Arrays.copyOf(signedBundle, signedBundle.length);
        tampered[tampered.length - 5] ^= 0x01;
        SignedRulesVerifier.VerificationResult tamperRes = SignedRulesVerifier.verifyAndMerge(
            tampered, validPubB64, base, base.sequenceNumber
        );
        require(!tamperRes.ok && tamperRes.mergedList == null, "rules: 1-byte payload tamper rejected");

        // 3. Bundle signed with wrong/attacker private key MUST fail verification
        byte[] forgedBundle = buildSignedTestBundle(attackerKp, payloadBytes);
        SignedRulesVerifier.VerificationResult forgeRes = SignedRulesVerifier.verifyAndMerge(
            forgedBundle, validPubB64, base, base.sequenceNumber
        );
        require(!forgeRes.ok && forgeRes.mergedList == null, "rules: attacker key forgery rejected");

        // 4. Anti-rollback: older/same sequence number (seq=10 <= current=10) MUST be rejected even with valid signature
        SignedRulesVerifier.VerificationResult replayRes = SignedRulesVerifier.verifyAndMerge(
            signedBundle, validPubB64, base, 10
        );
        require(!replayRes.ok && replayRes.errorFa != null && replayRes.errorFa.contains("قدیمی‌تر"),
            "rules: rollback/replay attack (seq <= current) rejected");
    }

    private static void testV111SpywareAndNewLures() {
        String p = AuditRules.PREFIX;
        OfflineThreatList list = OfflineThreatList.bundledDefault();

        // 1. Prince of Persia / Infy non-Accessibility Android spyware combo: SMS + Mic + Location -> tier 2
        AuditRules.Assessment spyware1 = AuditRules.assess(
            Set.of(p + "READ_SMS", p + "RECORD_AUDIO", p + "ACCESS_FINE_LOCATION"),
            false, false, false, false
        );
        require(spyware1.tier == 2 && spyware1.reason != null && spyware1.reason.contains("جاسوسی"),
            "v1.1.1: SMS + Mic + Location -> tier 2 spyware combo");

        // 2. 24/7 Background Location + Mic + Contacts -> tier 2 spyware combo
        AuditRules.Assessment spyware2 = AuditRules.assess(
            Set.of(p + "ACCESS_BACKGROUND_LOCATION", p + "RECORD_AUDIO", p + "READ_CONTACTS"),
            false, false, false, false
        );
        require(spyware2.tier == 2 && spyware2.observed.toString().contains("Background Location"),
            "v1.1.1: Background Location + Mic + Contacts -> tier 2");

        // 3. False-positive guard: legitimate messenger (Mic + foreground Location + Contacts + Media, NO SMS, NO Background Location) -> tier 1
        AuditRules.Assessment legitMessenger = AuditRules.assess(
            Set.of(p + "RECORD_AUDIO", p + "ACCESS_FINE_LOCATION", p + "READ_CONTACTS", p + "READ_MEDIA_IMAGES"),
            false, false, false, false
        );
        require(legitMessenger.tier == 1, "v1.1.1: legit messenger (no SMS, no bg location) stays tier 1");

        // 4. Hidden launcher icon + RECORD_AUDIO -> tier 2 stealth spyware
        AuditRules.Assessment stealthMic = AuditRules.assess(
            Set.of(p + "RECORD_AUDIO"),
            false, false, false, false, true, false
        );
        require(stealthMic.tier == 2, "v1.1.1: hidden launcher + RECORD_AUDIO -> tier 2");

        // 5. Disguised video double-extension (.mp4.apk and .mp4.lnk) -> REVIEW_SIGNS with double-extension evidence
        LinkAnalyzer.Result fakeVidApk = LinkAnalyzer.analyze("ویدیو جدید: https://news-clip.sbs/protest.mp4.apk", list);
        require(fakeVidApk.verdict == LinkAnalyzer.Verdict.REVIEW_SIGNS
            && hasEvidenceTitle(fakeVidApk, "پسوند دوتایی"),
            "v1.1.1: .mp4.apk disguised video link flagged");

        LinkAnalyzer.Result fakeVidLnk = LinkAnalyzer.analyze("https://clip-iran.shop/video.mp4.lnk", list);
        require(fakeVidLnk.verdict == LinkAnalyzer.Verdict.REVIEW_SIGNS
            && hasEvidenceTitle(fakeVidLnk, "پسوند دوتایی"),
            "v1.1.1: .mp4.lnk disguised video shortcut flagged");

        // 6. Standalone .lnk link -> REVIEW_SIGNS
        LinkAnalyzer.Result standaloneLnk = LinkAnalyzer.analyze("https://files.example.org/watch.lnk", list);
        require(standaloneLnk.verdict == LinkAnalyzer.Verdict.REVIEW_SIGNS
            && hasEvidenceTitle(standaloneLnk, ".lnk"),
            "v1.1.1: standalone .lnk link flagged");

        // 7. Video lure + .zip archive -> REVIEW_SIGNS, whereas normal video URL stays clean
        LinkAnalyzer.Result videoZip = LinkAnalyzer.analyze("کلیپ کامل رو ببین: https://files.example.org/clip.zip", list);
        require(videoZip.verdict == LinkAnalyzer.Verdict.REVIEW_SIGNS,
            "v1.1.1: video lure + .zip archive flagged");

        LinkAnalyzer.Result normalVideo = LinkAnalyzer.analyze("ویدیو آموزشی: https://aparat.com/v/abc123", list);
        require(normalVideo.verdict == LinkAnalyzer.Verdict.UNVERIFIED && normalVideo.evidence.isEmpty(),
            "v1.1.1: normal video URL not falsely flagged");

        // 8. Real wepod.ir vs spoofed Wepod phishing & Tara BNPL phishing
        LinkAnalyzer.Result realWepod = LinkAnalyzer.analyze("ورود به ویپاد: https://wepod.ir", list);
        require(!hasEvidenceTitle(realWepod, "ناسازگاری دامنه"),
            "v1.1.1: real wepod.ir recognized as official Pasargad/Wepod domain");

        LinkAnalyzer.Result fakeWepod = LinkAnalyzer.analyze("تکمیل ثبت نام ویپاد: https://wepod-login.sbs/pay", list);
        require(fakeWepod.verdict == LinkAnalyzer.Verdict.REVIEW_SIGNS
            && hasEvidenceTitle(fakeWepod, "ناسازگاری دامنه"),
            "v1.1.1: fake Wepod domain flagged");

        LinkAnalyzer.Result fakeTara = LinkAnalyzer.analyze("فعال‌سازی اعتبار تارا: https://tara360-gift.shop/login", list);
        require(fakeTara.verdict == LinkAnalyzer.Verdict.REVIEW_SIGNS
            && hasEvidenceTitle(fakeTara, "ناسازگاری دامنه"),
            "v1.1.1: fake Tara BNPL domain flagged");

        // 9. Fake bank-support social engineering from personal mobile number
        LinkAnalyzer.Result fakeSupport = LinkAnalyzer.analyze(
            "سلام از پشتیبانی بانک پیام میدم مشخصات رو بفرست تا کارتت غیرفعال نشود",
            "09123456789",
            list
        );
        require(fakeSupport.verdict == LinkAnalyzer.Verdict.REVIEW_SIGNS,
            "v1.1.1: fake bank support from personal mobile flagged");
    }

    private static void testV112IntegrityOemStoresAndFalsePositiveFixes() {
        // 1. Persian ZWNJ false-positive fix (Xiaomi Clock & localized Persian apps)
        require(!AuditRules.hasSuspiciousHiddenNameChars("ساعت\u200Cجهانی و زنگ\u200Cها"),
            "v1.1.2: normal multi-word Persian ZWNJ NOT falsely flagged");
        require(!AuditRules.hasSuspiciousHiddenNameChars("به\u200Cروزرسانی برنامه\u200Cها"),
            "v1.1.2: normal Persian half-spaces in two words NOT falsely flagged");
        require(!AuditRules.hasHardHiddenNameChars(""),
            "v1.1.2: internal non-exported empty activity label NOT falsely flagged");
        require(!AuditRules.hasHardHiddenNameChars("   "),
            "v1.1.2: internal non-exported whitespace label NOT falsely flagged by hard check");

        // 2. Real RAT hidden-name evasion STILL 100% caught (zero bypass!)
        require(AuditRules.hasSuspiciousHiddenNameChars("   "),
            "v1.1.2: blank main app/exported label STILL flagged");
        require(AuditRules.hasSuspiciousHiddenNameChars("دعو\u200Cت نامه\u200C"),
            "v1.1.2: trailing ZWNJ STILL flagged");
        require(AuditRules.hasSuspiciousHiddenNameChars("دعو\u200Cت\u200Cنامه"),
            "v1.1.2: 2+ ZWNJs jammed inside short word STILL flagged");
        require(AuditRules.hasSuspiciousHiddenNameChars("Chro\u200Cme"),
            "v1.1.2: ZWNJ inside Latin brand name STILL flagged");
        require(AuditRules.hasHardHiddenNameChars("Clock\u200B"),
            "v1.1.2: ZWSP STILL caught even on internal activities");
        require(AuditRules.hasHardHiddenNameChars("\u2800"),
            "v1.1.2: Braille Blank STILL caught everywhere");

        // 3. Offline Device Integrity rules (4 checks)
        DeviceIntegrityRules.Assessment clean = DeviceIntegrityRules.assess(
            false, Collections.emptyList(), Collections.emptyList(),
            "green", "1", Collections.emptyList(),
            "2026-10-05", 2026, 12
        );
        require(clean.findings.isEmpty() && clean.criticalCount == 0 && clean.warningCount == 0,
            "v1.1.2: clean device produces 0 integrity findings");

        DeviceIntegrityRules.Assessment rooted = DeviceIntegrityRules.assess(
            true, Collections.singletonList("/system/xbin/su"), Collections.singletonList("com.topjohnwu.magisk"),
            "orange", "0", Collections.singletonList("MitM Proxy CA"),
            "2024-06-01", 2026, 12
        );
        require(rooted.criticalCount == 2 && rooted.warningCount == 2 && rooted.findings.size() == 4,
            "v1.1.2: root + user CA (2 critical) + unlocked bootloader + >12m patch (2 warnings)");
        require(rooted.patchAgeMonths == 30,
            "v1.1.2: security patch age months computed accurately");

        // 4. OEM official store detection per phone brand
        require(ProtectionSetupModel.oemStoresForVendor(OemGuidance.Vendor.SAMSUNG).size() == 1
            && "com.sec.android.app.samsungapps".equals(ProtectionSetupModel.oemStoresForVendor(OemGuidance.Vendor.SAMSUNG).get(0).packageName),
            "v1.1.2: Samsung -> Galaxy Store");
        require(ProtectionSetupModel.oemStoresForVendor(OemGuidance.Vendor.XIAOMI).size() == 2
            && "com.xiaomi.mipicks".equals(ProtectionSetupModel.oemStoresForVendor(OemGuidance.Vendor.XIAOMI).get(0).packageName),
            "v1.1.2: Xiaomi -> GetApps / Mi Market");
        require(ProtectionSetupModel.oemStoresForVendor(OemGuidance.Vendor.GENERIC).isEmpty(),
            "v1.1.2: Generic vendor has no OEM store");

        // 5. Anti-spam threat notification deduplication logic
        long dayMs = 24L * 60L * 60L * 1000L;
        long cooldown = 7L * dayMs;
        long t0 = 1_700_000_000_000L;
        require(!DeviceIntegrityRules.shouldSendThreatNotification("", "", 0L, t0, cooldown),
            "v1.1.2: clean device -> NO notification");
        require(DeviceIntegrityRules.shouldSendThreatNotification("app:com.evil.rat", "", 0L, t0, cooldown),
            "v1.1.2: existing threat seen first time -> notify");
        require(!DeviceIntegrityRules.shouldSendThreatNotification("app:com.evil.rat", "app:com.evil.rat", t0, t0 + dayMs, cooldown),
            "v1.1.2: same threat 1 day later -> NO spam");
        require(DeviceIntegrityRules.shouldSendThreatNotification("app:com.evil.rat,app:com.new.spy", "app:com.evil.rat", t0, t0 + 60_000L, cooldown),
            "v1.1.2: newly installed threat -> notify immediately");
        require(!DeviceIntegrityRules.shouldSendThreatNotification("app:com.evil.rat", "app:com.evil.rat,app:com.removed.spy", t0, t0 + 60_000L, cooldown),
            "v1.1.2: subset remaining after uninstall -> NO unnecessary notification");
        require(DeviceIntegrityRules.shouldSendThreatNotification("app:com.evil.rat", "app:com.evil.rat", t0, t0 + 8L * dayMs, cooldown),
            "v1.1.2: unresolved threat after 7d cooldown -> gentle reminder allowed");
    }

    private static void testV113ScrcpyAndNewLures() throws Exception {
        OfflineThreatList list = OfflineThreatList.bundledDefault();

        // 1. Embedded scrcpy-server in APK assets (TZRat) -> detected as high-risk
        File scrcpyApk = File.createTempFile("separ-tzrat-", ".apk");
        scrcpyApk.deleteOnExit();
        try (ZipOutputStream zos = new ZipOutputStream(new FileOutputStream(scrcpyApk))) {
            zos.putNextEntry(new ZipEntry("classes.dex"));
            zos.write(new byte[40_000]);
            zos.closeEntry();
            zos.putNextEntry(new ZipEntry("assets/scrcpy-server.jar"));
            zos.write(new byte[12_000]);
            zos.closeEntry();
        }
        ApkStructureRules.ZipInspection tzZip = ApkStructureRules.inspectApkZip(scrcpyApk, true);
        require(tzZip.parsed && tzZip.hasEmbeddedScrcpyTool() && tzZip.isHighRiskPackerOrTampering(),
            "v1.1.3: embedded assets/scrcpy-server.jar detected as high-risk TZRat payload");

        // 2. Embedded libadb.so in lib/ -> detected as high-risk
        File adbApk = File.createTempFile("separ-adb-", ".apk");
        adbApk.deleteOnExit();
        try (ZipOutputStream zos = new ZipOutputStream(new FileOutputStream(adbApk))) {
            zos.putNextEntry(new ZipEntry("classes.dex"));
            zos.write(new byte[40_000]);
            zos.closeEntry();
            zos.putNextEntry(new ZipEntry("lib/arm64-v8a/libadb.so"));
            zos.write(new byte[10_000]);
            zos.closeEntry();
        }
        ApkStructureRules.ZipInspection adbZip = ApkStructureRules.inspectApkZip(adbApk, true);
        require(adbZip.parsed && adbZip.hasEmbeddedScrcpyTool() && adbZip.isHighRiskPackerOrTampering(),
            "v1.1.3: embedded libadb.so detected as high-risk");

        // 3. SnappPay & Torob BNPL phishing vs real official domain
        LinkAnalyzer.Result realSnapp = LinkAnalyzer.analyze("ورود به اسنپ‌پی: https://snapppay.ir/panel", list);
        require(!hasEvidenceTitle(realSnapp, "ناسازگاری دامنه"),
            "v1.1.3: real snapppay.ir recognized as official");

        LinkAnalyzer.Result fakeSnapp = LinkAnalyzer.analyze("فعال‌سازی اعتبار اسنپ‌پی: https://snapppay-gift.sbs/login", list);
        require(fakeSnapp.verdict == LinkAnalyzer.Verdict.REVIEW_SIGNS
            && hasEvidenceTitle(fakeSnapp, "ناسازگاری دامنه"),
            "v1.1.3: fake SnappPay phishing domain flagged");

        LinkAnalyzer.Result fakeTorob = LinkAnalyzer.analyze("افزایش اعتبار ترب: https://torob-pay.shop/claim", list);
        require(fakeTorob.verdict == LinkAnalyzer.Verdict.REVIEW_SIGNS
            && hasEvidenceTitle(fakeTorob, "ناسازگاری دامنه"),
            "v1.1.3: fake Torob credit phishing domain flagged");

        // 4. Job recruitment & game-skin-link archive lures
        LinkAnalyzer.Result jobLure = LinkAnalyzer.analyze("فرم استخدامی رسمی: https://files.example.org/form.zip", list);
        require(jobLure.verdict == LinkAnalyzer.Verdict.REVIEW_SIGNS,
            "v1.1.3: job recruitment + .zip lure flagged");

        LinkAnalyzer.Result skinLure = LinkAnalyzer.analyze("فعالسازی اسکین لینکی رایگان: https://skins.example.org/pack.zip", list);
        require(skinLure.verdict == LinkAnalyzer.Verdict.REVIEW_SIGNS,
            "v1.1.3: game skin-link + .zip lure flagged");
    }

    private static void testV120AdvancedAndroidDefenses() {
        String p = AuditRules.PREFIX;
        OfflineThreatList list = OfflineThreatList.bundledDefault();

        // 1. Default SMS / Default Dialer / Autofill hijacking in DeviceIntegrityRules
        DeviceIntegrityRules.Assessment hijacked = DeviceIntegrityRules.assess(
            false, Collections.emptyList(), Collections.emptyList(),
            "green", "1", Collections.emptyList(),
            "2026-11-05", 2026, 12,
            "com.evil.sms", "پیامک جدید",
            "com.evil.dialer", "تلفن پلاس",
            "com.evil.autofill", "ذخیره‌ساز رمز"
        );
        require(hijacked.criticalCount == 2 && hijacked.warningCount == 1 && hijacked.findings.size() == 3,
            "v1.2.0: non-system Default SMS + Dialer (2 critical) + Autofill (1 warning)");

        // 2. Phishing WebAPK detection vs benign PWA (false-positive guard)
        require(AuditRules.isSuspiciousPhishingWebApk("همراه بانک ملت", "org.chromium.webapk.a1234567890"),
            "v1.2.0: banking phishing WebAPK detected");
        require(AuditRules.isSuspiciousPhishingWebApk("نوبیتکس", "org.chromium.webapk.b9876543210"),
            "v1.2.0: crypto phishing WebAPK detected");
        require(!AuditRules.isSuspiciousPhishingWebApk("ویکی‌پدیا", "org.chromium.webapk.c1111111111"),
            "v1.2.0: benign PWA NOT falsely flagged");
        require(!AuditRules.isSuspiciousPhishingWebApk("همراه بانک ملت", "com.behpardakht.mellat"),
            "v1.2.0: real native banking package NOT flagged as WebAPK");

        // 3. Local VPN blinding (VPN + SMS/Accessibility -> tier 2; legit VPN alone -> tier 0)
        AuditRules.Assessment maliciousVpn = AuditRules.assess(
            Set.of(p + "READ_SMS"), false, false, false, false,
            false, false, false, false, false, null, false, false, false, false, false,
            false, true, false
        );
        require(maliciousVpn.tier == 2 && maliciousVpn.reason != null && maliciousVpn.reason.contains("VPN"),
            "v1.2.0: VPN + SMS blinding elevated to tier 2");

        AuditRules.Assessment legitVpn = AuditRules.assess(
            Set.of(), false, false, false, false,
            false, false, false, false, false, null, false, false, false, false, false,
            false, true, false
        );
        require(legitVpn.tier == 0, "v1.2.0: legitimate VPN without SMS/Accessibility stays tier 0");

        // 4. NFC Relay (NFC + HCE + overlay/SMS -> tier 2; NFC + HCE alone -> tier 1)
        AuditRules.Assessment nfcRelay = AuditRules.assess(
            Set.of(p + "NFC"), false, false, true, false,
            false, false, false, false, false, null, false, false, false, false, false,
            false, false, true
        );
        require(nfcRelay.tier == 2 && nfcRelay.reason != null && nfcRelay.reason.contains("NFC"),
            "v1.2.0: NFC + HCE + Overlay elevated to tier 2");

        AuditRules.Assessment benignNfc = AuditRules.assess(
            Set.of(p + "NFC"), false, false, false, false,
            false, false, false, false, false, null, false, false, false, false, false,
            false, false, true
        );
        require(benignNfc.tier == 1, "v1.2.0: standalone NFC + HCE without sensitive/stealth cues stays tier 1");

        // 5. Iranian crypto exchanges (deVixor defense: Nobitex, Ramzinex, Tabdeal, Wallex, Exir)
        LinkAnalyzer.Result realNobitex = LinkAnalyzer.analyze("ورود به نوبیتکس: https://nobitex.ir/login", list);
        require(!hasEvidenceTitle(realNobitex, "ناسازگاری دامنه"),
            "v1.2.0: real nobitex.ir recognized as official");

        LinkAnalyzer.Result fakeNobitex = LinkAnalyzer.analyze("احراز هویت نوبیتکس: https://nobitex-auth.sbs/login", list);
        require(fakeNobitex.verdict == LinkAnalyzer.Verdict.REVIEW_SIGNS
            && hasEvidenceTitle(fakeNobitex, "ناسازگاری دامنه"),
            "v1.2.0: fake Nobitex phishing domain flagged");

        LinkAnalyzer.Result fakeRamzinex = LinkAnalyzer.analyze("برداشت رمزینکس: https://ramzinex-wallet.shop/verify", list);
        require(fakeRamzinex.verdict == LinkAnalyzer.Verdict.REVIEW_SIGNS
            && hasEvidenceTitle(fakeRamzinex, "ناسازگاری دامنه"),
            "v1.2.0: fake Ramzinex phishing domain flagged");
    }

    private static void testV121GlobalPhishingDefenses() {
        OfflineThreatList list = OfflineThreatList.bundledDefault();

        // 1. Free Cloud Hosting Abuse (banking/official lure -> flagged; benign personal site -> clean)
        LinkAnalyzer.Result cloudPhish = LinkAnalyzer.analyze(
            "تکمیل اطلاعات یارانه و کارت بانکی: https://yarane-check.pages.dev/form", list
        );
        require(cloudPhish.verdict == LinkAnalyzer.Verdict.REVIEW_SIGNS
            && hasEvidenceTitle(cloudPhish, "هاست رایگان"),
            "v1.2.1: banking/subsidy phishing on pages.dev flagged");

        LinkAnalyzer.Result googleFormPhish = LinkAnalyzer.analyze(
            "شماره کارت و رمز پویا را وارد کنید: https://docs.google.com/forms/d/e/12345/viewform", list
        );
        require(googleFormPhish.verdict == LinkAnalyzer.Verdict.REVIEW_SIGNS
            && hasEvidenceTitle(googleFormPhish, "هاست رایگان"),
            "v1.2.1: Google Form credential phishing flagged");

        LinkAnalyzer.Result tunnelPhish = LinkAnalyzer.analyze("https://my-demo.trycloudflare.com/login", list);
        require(tunnelPhish.verdict == LinkAnalyzer.Verdict.REVIEW_SIGNS
            && hasEvidenceTitle(tunnelPhish, "تونل موقت"),
            "v1.2.1: ephemeral trycloudflare tunnel flagged");

        LinkAnalyzer.Result benignGithubIo = LinkAnalyzer.analyze("وبلاگ من: https://mehrad.github.io/notes", list);
        require(benignGithubIo.verdict == LinkAnalyzer.Verdict.UNVERIFIED && benignGithubIo.evidence.isEmpty(),
            "v1.2.1: benign personal github.io blog NOT falsely flagged");

        // 2. Open Redirect Abuse (external target unwrapped & scanned; same-domain redirect stays clean)
        LinkAnalyzer.Result openRedir = LinkAnalyzer.analyze(
            "https://www.google.com/url?q=https%3A%2F%2Fdavatnames.shop%2Fapp.apk", list
        );
        require(openRedir.verdict == LinkAnalyzer.Verdict.KNOWN_DANGER
            && hasEvidenceTitle(openRedir, "ریدایرکت باز"),
            "v1.2.1: Open Redirect to known-danger domain unwrapped -> KNOWN_DANGER");

        LinkAnalyzer.Result sameDomainRedir = LinkAnalyzer.analyze(
            "https://www.digikala.com/users/login/?next=https%3A%2F%2Fwww.digikala.com%2Fcart", list
        );
        require(!hasEvidenceTitle(sameDomainRedir, "ریدایرکت باز"),
            "v1.2.1: same-domain redirect NOT falsely flagged");

        // 3. Telegram Mini App phishing vs normal channel link
        LinkAnalyzer.Result tmaPhish = LinkAnalyzer.analyze(
            "دریافت هدیه و استارز رایگان تلگرام: https://t.me/free_stars_bot?startapp=gift123", list
        );
        require(tmaPhish.verdict == LinkAnalyzer.Verdict.REVIEW_SIGNS
            && hasEvidenceTitle(tmaPhish, "مینی‌اپ تلگرام"),
            "v1.2.1: Telegram Mini App free-stars lure flagged");

        LinkAnalyzer.Result normalTg = LinkAnalyzer.analyze("کانال خبری: https://t.me/news_channel", list);
        require(normalTg.verdict == LinkAnalyzer.Verdict.UNVERIFIED && normalTg.evidence.isEmpty(),
            "v1.2.1: normal Telegram channel link NOT falsely flagged");

        // 4. Call-forwarding USSD (*21* / **62*) & Android intent:// deep links
        LinkAnalyzer.Result divertSms = LinkAnalyzer.analyze(
            "برای فعال‌سازی اینترنت رایگان کد *21*09123456789# را شماره‌گیری کنید", list
        );
        require(divertSms.verdict == LinkAnalyzer.Verdict.REVIEW_SIGNS
            && hasEvidenceTitle(divertSms, "کد دایورت"),
            "v1.2.1: call-forwarding *21* USSD code flagged");

        LinkAnalyzer.Result normalUssd = LinkAnalyzer.analyze("استعلام موجودی بسته با *141# انجام می‌شود", list);
        require(normalUssd.verdict == LinkAnalyzer.Verdict.UNVERIFIED && normalUssd.evidence.isEmpty(),
            "v1.2.1: normal *141# USSD code NOT falsely flagged");

        LinkAnalyzer.Result intentUri = LinkAnalyzer.analyze(
            "intent://pay.evil.site/#Intent;scheme=https;package=com.android.chrome;end", list
        );
        require(intentUri.verdict == LinkAnalyzer.Verdict.REVIEW_SIGNS
            && hasEvidenceTitle(intentUri, "intent://"),
            "v1.2.1: Android intent:// URI flagged");

        // 5. SVG & HTML smuggling vs normal HTML article
        LinkAnalyzer.Result svgPhish = LinkAnalyzer.analyze("فاکتور خرید: https://files.example.org/invoice.svg", list);
        require(svgPhish.verdict == LinkAnalyzer.Verdict.REVIEW_SIGNS
            && hasEvidenceTitle(svgPhish, "SVG"),
            "v1.2.1: .svg phishing link flagged");

        LinkAnalyzer.Result htmlSmuggle = LinkAnalyzer.analyze(
            "ابلاغیه جدید: https://sana-view.sbs/login.html", list
        );
        require(htmlSmuggle.verdict == LinkAnalyzer.Verdict.REVIEW_SIGNS
            && hasEvidenceTitle(htmlSmuggle, "HTML"),
            "v1.2.1: .html smuggling in suspicious context flagged");

        LinkAnalyzer.Result normalHtml = LinkAnalyzer.analyze("مقاله آموزشی: https://example.org/guide.html", list);
        require(normalHtml.verdict == LinkAnalyzer.Verdict.UNVERIFIED && normalHtml.evidence.isEmpty(),
            "v1.2.1: benign .html article NOT falsely flagged");
    }

    private static void testV123Dec7IntelligenceAndSeasonalLures() {
        OfflineThreatList list = OfflineThreatList.bundledDefault();

        // 1. Yalda 20M support package FATA warning lure
        LinkAnalyzer.Result yalda = LinkAnalyzer.analyze(
            "ثبت‌نام بسته حمایتی ۲۰ میلیون تومانی شب یلدا: https://yalda-gift-ir.com/register", list
        );
        require(yalda.verdict == LinkAnalyzer.Verdict.REVIEW_SIGNS,
            "v1.2.3: Yalda 20M support package phishing flagged");

        // 2. Fake tax warning stealing messenger OTP ("اخطار مالیاتی" + "کد ورود")
        LinkAnalyzer.Result taxOtp = LinkAnalyzer.analyze(
            "اخطار مالیاتی: برای جلوگیری از مسدودی حساب تجاری کد ورود را ثبت کنید https://tax-panel-ir.sbs/view", list
        );
        require(taxOtp.verdict == LinkAnalyzer.Verdict.REVIEW_SIGNS
            && hasEvidenceTitle(taxOtp, "ناسازگاری دامنه"),
            "v1.2.3: fake tax warning messenger OTP phishing flagged");

        // 3. New Divar -> Telegram RAT lures ("پت‌یار" / "واگذاری تراکتور")
        LinkAnalyzer.Result petYar = LinkAnalyzer.analyze(
            "واگذاری سگ به سرپرست مسئولیت‌پذیر، برنامه پت‌یار: https://t.me/petyar_bot", list
        );
        require(petYar.verdict == LinkAnalyzer.Verdict.REVIEW_SIGNS,
            "v1.2.3: Pet-Yar Divar->Telegram RAT lure flagged");

        // 4. Raw-IP /d/.../download pattern from real dolatman.html sample
        LinkAnalyzer.Result rawIpDl = LinkAnalyzer.analyze("http://191.101.157.223/d/8529549801/download", list);
        require(rawIpDl.verdict == LinkAnalyzer.Verdict.REVIEW_SIGNS
            && hasEvidenceTitle(rawIpDl, "دانلود مستقیم"),
            "v1.2.3: raw-IP /d/.../download dropper URL flagged");

        // 5. Newly captured real IOCs in OfflineThreatList v5
        LinkAnalyzer.Result asnkari = LinkAnalyzer.analyze("https://asnkari.xyz/download.php", list);
        require(asnkari.verdict == LinkAnalyzer.Verdict.KNOWN_DANGER,
            "v1.2.3: captured asnkari.xyz dropper domain -> KNOWN_DANGER");
        require(list.matchPackage("net.etebarami.smsgateway") != null,
            "v1.2.3: captured SMS gateway package matched");
        require(list.matchApkSha256("75d9d81e789c3f454e52e7ab0f78c38f02ad398f06b52e816f4c2100c7c4b0ca") != null,
            "v1.2.3: captured rasmi.apk dropper SHA-256 matched");

        // 6. Mehr QBank, Bank Shahr, TTBank official verification
        LinkAnalyzer.Result fakeQbank = LinkAnalyzer.analyze("بازیابی کیوبانک: https://qbank-mehr.sbs/login", list);
        require(fakeQbank.verdict == LinkAnalyzer.Verdict.REVIEW_SIGNS
            && hasEvidenceTitle(fakeQbank, "ناسازگاری دامنه"),
            "v1.2.3: fake QBank/Mehr phishing flagged");
    }

    private static void testV130BankQrDiffAndFreshness() {
        OfflineThreatList list = OfflineThreatList.bundledDefault();
        String p = AuditRules.PREFIX;
        String certA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        String certB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

        // 1. BankAppVerifier: Official Iranian banking app -> OFFICIAL_MATCH (zero false positive)
        BankAppVerifier.Result okMellat = BankAppVerifier.verify(
            "همراه بانک ملت", "com.pmb.mobile", certA, "CN=Behpardakht Mellat", false, "",
            Set.of(p + "CAMERA"), false, false, false
        );
        require(okMellat.status == BankAppVerifier.Status.OFFICIAL_MATCH && !okMellat.status.isHighRisk,
            "v1.3.0: official Mellat app -> OFFICIAL_MATCH");

        // 2. BankAppVerifier: Impersonating Iranian bank under fake package -> IMPERSONATION_FAKE_PACKAGE
        BankAppVerifier.Result fakeMellat = BankAppVerifier.verify(
            "همراه بانک ملت", "com.fake.mellat.phish", certA, "CN=Unknown", false, "",
            Set.of(), false, false, false
        );
        require(fakeMellat.status == BankAppVerifier.Status.IMPERSONATION_FAKE_PACKAGE && fakeMellat.status.isHighRisk,
            "v1.3.0: fake Mellat package -> IMPERSONATION_FAKE_PACKAGE");

        BankAppVerifier.Result fakeBlu = BankAppVerifier.verify(
            "بلوبانک", "org.stealer.blubank", certA, "CN=Unknown", false, "",
            Set.of(), false, false, false
        );
        require(fakeBlu.status == BankAppVerifier.Status.IMPERSONATION_FAKE_PACKAGE,
            "v1.3.0: fake BluBank package -> IMPERSONATION_FAKE_PACKAGE");

        // 3. BankAppVerifier: Debug / tampered cert -> TAMPERED_SIGNING_CERT
        BankAppVerifier.Result debugBam = BankAppVerifier.verify(
            "بام ملی", "ir.bmi.bam", certA, "CN=Android Debug, O=Android", false, "",
            Set.of(), false, false, false
        );
        require(debugBam.status == BankAppVerifier.Status.TAMPERED_SIGNING_CERT,
            "v1.3.0: Android Debug cert on Bam -> TAMPERED_SIGNING_CERT");

        // 4. BankAppVerifier: TOFU cert changed from previously pinned -> TAMPERED_SIGNING_CERT
        BankAppVerifier.Result changedCert = BankAppVerifier.verify(
            "بام ملی", "ir.bmi.bam", certB, "CN=Repackaged", false, certA,
            Set.of(), false, false, false
        );
        require(changedCert.status == BankAppVerifier.Status.TAMPERED_SIGNING_CERT,
            "v1.3.0: TOFU cert change on Bam -> TAMPERED_SIGNING_CERT");

        // 5. BankAppVerifier: Trojan permissions (Accessibility / SEND+READ SMS) -> SUSPICIOUS_BANK_PERMISSIONS
        BankAppVerifier.Result trojanBank = BankAppVerifier.verify(
            "همراه بانک صادرات", "ir.bsi.mobilebank", certA, "CN=BSI", false, "",
            Set.of(p + "READ_SMS", p + "SEND_SMS"), false, false, false
        );
        require(trojanBank.status == BankAppVerifier.Status.SUSPICIOUS_BANK_PERMISSIONS,
            "v1.3.0: bank app with SEND_SMS+READ_SMS -> SUSPICIOUS_BANK_PERMISSIONS");

        // 6. BankAppVerifier: Non-banking app untouched -> NOT_BANKING_APP
        BankAppVerifier.Result nonBank = BankAppVerifier.verify(
            "تلگرام", "org.telegram.messenger", certA, "CN=Telegram", false, "",
            Set.of(p + "CAMERA"), false, false, false
        );
        require(nonBank.status == BankAppVerifier.Status.NOT_BANKING_APP,
            "v1.3.0: non-banking app -> NOT_BANKING_APP");

        // 7. AuditRules integration with bankAlert -> Tier 2
        AuditRules.Assessment bankAudit = AuditRules.assess(
            Set.of(), false, false, false, false, false, false, false, false, false, null, false,
            false, false, false, false, false, false, false, fakeMellat
        );
        require(bankAudit.tier == 2 && bankAudit.hasBankAlert,
            "v1.3.0: AuditRules elevates fake banking app to Tier 2");

        // 8. QrPayloadRules: USSD call-forwarding hijack inside QR
        QrPayloadRules.QrResult qrUssd = QrPayloadRules.analyze("tel:*21*09123456789#", list);
        require(qrUssd.payloadType == QrPayloadRules.PayloadType.USSD_OR_CALL
            && qrUssd.verdict == LinkAnalyzer.Verdict.KNOWN_DANGER,
            "v1.3.0: QR USSD *21* call forwarding -> KNOWN_DANGER");

        // 9. QrPayloadRules: Direct APK download inside QR
        QrPayloadRules.QrResult qrApk = QrPayloadRules.analyze("https://example.xyz/sana.apk", list);
        require(qrApk.payloadType == QrPayloadRules.PayloadType.APP_INSTALL_OR_INTENT
            && qrApk.verdict == LinkAnalyzer.Verdict.KNOWN_DANGER,
            "v1.3.0: QR .apk link -> KNOWN_DANGER");

        // 10. QrPayloadRules: Known phishing domain inside QR
        QrPayloadRules.QrResult qrPhish = QrPayloadRules.analyze("https://davatnames.shop/invite", list);
        require(qrPhish.payloadType == QrPayloadRules.PayloadType.URL
            && qrPhish.verdict == LinkAnalyzer.Verdict.KNOWN_DANGER,
            "v1.3.0: QR known phishing domain -> KNOWN_DANGER");

        // 11. QrPayloadRules: SMS trigger inside QR
        QrPayloadRules.QrResult qrSms = QrPayloadRules.analyze("smsto:982000:YES", list);
        require(qrSms.payloadType == QrPayloadRules.PayloadType.SMS_TRIGGER
            && qrSms.verdict == LinkAnalyzer.Verdict.REVIEW_SIGNS,
            "v1.3.0: QR smsto trigger -> REVIEW_SIGNS");

        // 12. QrPayloadRules: Open Wi-Fi vs WPA Wi-Fi
        QrPayloadRules.QrResult qrOpenWifi = QrPayloadRules.analyze("WIFI:T:nopass;S:FreeAirportWifi;;", list);
        require(qrOpenWifi.payloadType == QrPayloadRules.PayloadType.WIFI_CONFIG
            && qrOpenWifi.verdict == LinkAnalyzer.Verdict.REVIEW_SIGNS
            && qrOpenWifi.explanationFa.contains("FreeAirportWifi"),
            "v1.3.0: QR open Wi-Fi -> REVIEW_SIGNS with SSID");

        QrPayloadRules.QrResult qrWpaWifi = QrPayloadRules.analyze("WIFI:T:WPA;S:HomeNet;P:secret123;;", list);
        require(qrWpaWifi.payloadType == QrPayloadRules.PayloadType.WIFI_CONFIG
            && qrWpaWifi.verdict == LinkAnalyzer.Verdict.UNVERIFIED,
            "v1.3.0: QR WPA Wi-Fi -> UNVERIFIED");

        // 13. AuditHistoryRules: Baseline, serialize/deserialize roundtrip, and diff
        java.util.List<AuditHistoryRules.AppRecord> snap1 = Arrays.asList(
            new AuditHistoryRules.AppRecord("com.safe.one", "برنامه امن", 0, 0),
            new AuditHistoryRules.AppRecord("com.chat.app", "پیام‌رسان", 1, AuditHistoryRules.FLAG_CAM_MIC_LOC),
            new AuditHistoryRules.AppRecord("com.old.removed", "قدیمی", 0, 0)
        );
        AuditHistoryRules.Diff firstDiff = AuditHistoryRules.diff(Collections.emptyList(), snap1);
        require(!firstDiff.hasBaseline, "v1.3.0: first audit has no baseline");

        String serialized = AuditHistoryRules.serialize(snap1);
        java.util.List<AuditHistoryRules.AppRecord> restored = AuditHistoryRules.deserialize(serialized);
        require(restored.size() == 3 && "پیام‌رسان".equals(restored.get(1).label),
            "v1.3.0: AuditHistoryRules serialize/deserialize roundtrip");

        java.util.List<AuditHistoryRules.AppRecord> snap2 = Arrays.asList(
            new AuditHistoryRules.AppRecord("com.safe.one", "برنامه امن", 0, 0),
            new AuditHistoryRules.AppRecord("com.chat.app", "پیام‌رسان", 2, AuditHistoryRules.FLAG_CAM_MIC_LOC | AuditHistoryRules.FLAG_SMS),
            new AuditHistoryRules.AppRecord("com.new.spy", "جاسوس جدید", 2, AuditHistoryRules.FLAG_SMS)
        );
        AuditHistoryRules.Diff diff2 = AuditHistoryRules.diff(restored, snap2);
        require(diff2.hasBaseline && diff2.hasAnyChanges() && diff2.hasRiskyChanges(),
            "v1.3.0: AuditHistoryRules detects risky changes");
        require(diff2.addedApps.size() == 1 && "com.new.spy".equals(diff2.addedApps.get(0).packageName),
            "v1.3.0: AuditHistoryRules detects newly added app");
        require(diff2.escalatedApps.size() == 1 && diff2.escalatedApps.get(0).summaryFa.contains("پیامک"),
            "v1.3.0: AuditHistoryRules detects newly added SMS permission");
        require(diff2.removedApps.size() == 1 && "com.old.removed".equals(diff2.removedApps.get(0).packageName),
            "v1.3.0: AuditHistoryRules detects removed app");

        // 14. OfflineThreatList freshness helpers
        java.util.Calendar cal = java.util.Calendar.getInstance(java.util.TimeZone.getTimeZone("UTC"));
        cal.clear();
        cal.set(2026, java.util.Calendar.DECEMBER, 19, 12, 0, 0);
        long dec19 = cal.getTimeInMillis();
        require(OfflineThreatList.daysSinceUpdate("2026-12-19", dec19) == 0,
            "v1.3.0: freshness same day = 0");
        require(!OfflineThreatList.isStale("2026-12-07", dec19),
            "v1.3.0: 12 days old is not stale");
        require(OfflineThreatList.isStale("2026-10-01", dec19),
            "v1.3.0: >30 days old is stale");
        require(OfflineThreatList.freshnessBadgeFa("2026-10-01", dec19).contains("قدیمی"),
            "v1.3.0: stale freshness badge warns user");

        // 15. QR privacy redaction & operator-safe call forwarding guidance
        String redWifi = QrPayloadRules.redactSensitivePayload("WIFI:T:WPA;S:MyHome;P:SuperSecret123;;");
        require(!redWifi.contains("SuperSecret123") && redWifi.contains("MyHome") && redWifi.contains("[پنهان]"),
            "v1.3.0: QR Wi-Fi password redacted");

        String redUrl = QrPayloadRules.redactSensitivePayload("https://example.ir/login?token=abc999xyz&user=ali&otp=445566");
        require(!redUrl.contains("abc999xyz") && !redUrl.contains("445566") && !redUrl.contains("user=ali") && redUrl.contains("example[.]ir"),
            "v1.3.0: QR URL query params and path stripped to safe host only");

        require(!qrUssd.nextStepFa.contains("#002#") && qrUssd.nextStepFa.contains("انتقال تماس"),
            "v1.3.0: QR USSD guidance uses carrier-safe Call Forwarding settings instead of hardcoded code");

        // 16. Signed .sepr bankcert pinning -> OFFICIAL_CERT_PINNED vs TAMPERED_SIGNING_CERT
        OfflineThreatList listWithBankPin = new OfflineThreatList(
            "2026.12.19-test",
            "2026-12-19",
            OfflineThreatList.SignatureStatus.SIGNED_UPDATE_VERIFIED,
            Collections.singletonList(new OfflineThreatList.Indicator(
                "bankcert", "com.pmb.mobile:" + certA, "Official Mellat cert", "high", "گواهی رسمی ملت"
            )),
            7
        );
        java.util.List<String> mellatPins = listWithBankPin.pinnedBankCertsFor("com.pmb.mobile");
        require(mellatPins.size() == 1 && mellatPins.get(0).equals(certA),
            "v1.3.0: OfflineThreatList parses signed bankcert pin");

        BankAppVerifier.Result pinnedOk = BankAppVerifier.verify(
            "همراه بانک ملت", "com.pmb.mobile", certA, "CN=Behpardakht", false, "", mellatPins,
            Set.of(), false, false, false
        );
        require(pinnedOk.status == BankAppVerifier.Status.OFFICIAL_CERT_PINNED,
            "v1.3.0: matching signed bankcert -> OFFICIAL_CERT_PINNED");

        BankAppVerifier.Result pinnedMismatch = BankAppVerifier.verify(
            "همراه بانک ملت", "com.pmb.mobile", certB, "CN=Attacker", false, "", mellatPins,
            Set.of(), false, false, false
        );
        require(pinnedMismatch.status == BankAppVerifier.Status.TAMPERED_SIGNING_CERT,
            "v1.3.0: mismatched signed bankcert -> TAMPERED_SIGNING_CERT");
    }

    private static void testV140P0AndFeatures() throws Exception {
        // ============================================================
        // P0.1: End-to-end signed bankcert import, reload, revocation,
        //       strict fail-closed rejection, multi-signer & rotation
        // ============================================================
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair testKp = kpg.generateKeyPair();
        String testPubB64 = Base64.getEncoder().encodeToString(testKp.getPublic().getEncoded());

        OfflineThreatList base = OfflineThreatList.bundledDefault();
        String cert1 = "1111111111111111111111111111111111111111111111111111111111111111";
        String cert2 = "2222222222222222222222222222222222222222222222222222222222222222";
        String certRogue = "9999999999999999999999999999999999999999999999999999999999999999";

        // 1. Valid signed bundle with bankcert (including colons/uppercase normalization)
        String payloadOk = "version=2026.12.26-test9\nseq=9\ndate=2026-12-26\nschema=2\n"
            + "bankcert|com.pmb.mobile:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11:11|high|SyntheticTest|گواهی آزمایشی ملت\n"
            + "domain|bad-synthetic.example.invalid|high|SyntheticTest|دامنه آزمایشی\n";
        byte[] signedOk = buildSignedTestBundle(testKp, payloadOk.getBytes(StandardCharsets.UTF_8));
        SignedRulesVerifier.VerificationResult resImport = SignedRulesVerifier.verifyAndMerge(signedOk, testPubB64, base, base.sequenceNumber);
        require(resImport.ok && resImport.mergedList != null, "P0.1: valid bankcert bundle accepted");
        require(resImport.mergedList.bankCertPackageCount() == 1
            && resImport.mergedList.pinnedBankCertsFor("com.pmb.mobile").contains(cert1),
            "P0.1: imported bankcert normalized and indexed for exact package");
        require(resImport.mergedList.matchCertSha256(cert1) == null,
            "P0.1: trusted bankcert is strictly separated from malicious cert map");

        // 2. Reload after restart using verifyForReload preserves bankcert
        SignedRulesVerifier.VerificationResult resReload = SignedRulesVerifier.verifyForReload(signedOk, testPubB64, base);
        require(resReload.ok && resReload.mergedList.pinnedBankCertsFor("com.pmb.mobile").contains(cert1),
            "P0.1: reload after restart preserves bankcert");

        // 3. Rollback protection: importing seq <= activeSeq fails
        SignedRulesVerifier.VerificationResult resRollback = SignedRulesVerifier.verifyAndMerge(signedOk, testPubB64, base, 9);
        require(!resRollback.ok, "P0.1: rollback seq=9 rejected when activeSeq=9");

        // 4. Revocation: revoke_bankcert removes previously pinned bankcert and does not resurrect on merge
        String payloadRevoke = "version=2026.12.26-test10\nseq=10\ndate=2026-12-26\nschema=2\n"
            + "revoke_bankcert|com.pmb.mobile:" + cert1 + "|high|SyntheticTest|لغو گواهی قدیمی\n";
        byte[] signedRevoke = buildSignedTestBundle(testKp, payloadRevoke.getBytes(StandardCharsets.UTF_8));
        SignedRulesVerifier.VerificationResult resRev = SignedRulesVerifier.verifyAndMerge(signedRevoke, testPubB64, resImport.mergedList, 9);
        require(resRev.ok && resRev.revokedCount == 1 && resRev.mergedList.pinnedBankCertsFor("com.pmb.mobile").isEmpty(),
            "P0.1: revoke_bankcert permanently removes revoked reference");

        // 5. Fail-closed validation: unknown type, malformed bankcert, or contradictory cert+bankcert REJECTS ENTIRE bundle
        String payloadBadType = "version=2026.12.26-bad\nseq=11\ndate=2026-12-26\n"
            + "weirdtype|foo|high|Test|note\n";
        require(!SignedRulesVerifier.verifyAndMerge(
            buildSignedTestBundle(testKp, payloadBadType.getBytes(StandardCharsets.UTF_8)), testPubB64, base, 8).ok,
            "P0.1: unknown record type rejects entire bundle");

        String payloadBadBank = "version=2026.12.26-bad\nseq=11\ndate=2026-12-26\n"
            + "bankcert|com.pmb.mobile:not64hex|high|Test|note\n";
        require(!SignedRulesVerifier.verifyAndMerge(
            buildSignedTestBundle(testKp, payloadBadBank.getBytes(StandardCharsets.UTF_8)), testPubB64, base, 8).ok,
            "P0.1: malformed bankcert hex rejects entire bundle");

        String payloadConflict = "version=2026.12.26-bad\nseq=11\ndate=2026-12-26\n"
            + "cert|" + cert1 + "|high|Test|malicious\n"
            + "bankcert|com.pmb.mobile:" + cert1 + "|high|Test|trusted\n";
        require(!SignedRulesVerifier.verifyAndMerge(
            buildSignedTestBundle(testKp, payloadConflict.getBytes(StandardCharsets.UTF_8)), testPubB64, base, 8).ok,
            "P0.1: contradictory cert + bankcert rejects entire bundle");

        // 6. BankAppVerifier: exact package only (NO prefix matching!), multi-signer, valid rotation, missing signature
        BankAppVerifier.Result prefixSpoof = BankAppVerifier.verify(
            "همراه بانک ملت", "com.pmb.evil.clone", cert1, "CN=Evil", false, "",
            Collections.singletonList(cert1), Set.of(), false, false, false
        );
        require(prefixSpoof.status == BankAppVerifier.Status.IMPERSONATION_FAKE_PACKAGE,
            "P0.1: package prefix spoofing (com.pmb.evil.clone) rejected as impersonation");

        // Multi-signer with 1 trusted + 1 rogue signer -> TAMPERED_SIGNING_CERT
        Set<String> multiBad = new HashSet<>(Arrays.asList(cert1, certRogue));
        BankAppVerifier.SigningEvidence evMultiBad = new BankAppVerifier.SigningEvidence(multiBad, multiBad, "CN=Multi", false, true, true);
        BankAppVerifier.Result resMultiBad = BankAppVerifier.verifyWithSigningEvidence(
            "همراه بانک ملت", "com.pmb.mobile", evMultiBad, "", Collections.singletonList(cert1), Set.of(), false, false, false
        );
        require(resMultiBad.status == BankAppVerifier.Status.TAMPERED_SIGNING_CERT,
            "P0.1: multi-signer APK with extra rogue signer rejected");

        // Valid Android API 28+ key rotation (current=cert2, history={cert1, cert2}, pinned=cert1) -> OFFICIAL_CERT_PINNED
        Set<String> rotHistory = new HashSet<>(Arrays.asList(cert1, cert2));
        BankAppVerifier.SigningEvidence evRotated = new BankAppVerifier.SigningEvidence(
            Collections.singleton(cert2), rotHistory, "CN=MellatNew", false, true, true
        );
        BankAppVerifier.Result resRotated = BankAppVerifier.verifyWithSigningEvidence(
            "همراه بانک ملت", "com.pmb.mobile", evRotated, "", Collections.singletonList(cert1), Set.of(), false, false, false
        );
        require(resRotated.status == BankAppVerifier.Status.OFFICIAL_CERT_PINNED && resRotated.rotatedSignerAccepted,
            "P0.1: valid SigningInfo key rotation accepted");

        // Missing/unreadable signature -> VERIFICATION_UNAVAILABLE (never positive!)
        BankAppVerifier.SigningEvidence evMissing = new BankAppVerifier.SigningEvidence(
            Collections.<String>emptySet(), Collections.<String>emptySet(), null, false, false, true
        );
        BankAppVerifier.Result resMissing = BankAppVerifier.verifyWithSigningEvidence(
            "همراه بانک ملت", "com.pmb.mobile", evMissing, "", Collections.singletonList(cert1), Set.of(), false, false, false
        );
        require(resMissing.status == BankAppVerifier.Status.VERIFICATION_UNAVAILABLE,
            "P0.1: unreadable signature returns VERIFICATION_UNAVAILABLE, never positive");

        // ============================================================
        // P0.2: Strict privacy redaction (escaped Wi-Fi semicolons,
        //       RTL/Persian passwords, URL credentials/queries, VPN keys)
        // ============================================================
        String canaryWifiPass = "CANARY_SECRET_987";
        String escapedWifiQr = "WIFI:T:WPA;S:Home_ایران;P:part1\\;" + canaryWifiPass + "\\:end;H:false;;";
        QrPayloadRules.QrResult wifiEscRes = QrPayloadRules.analyze(escapedWifiQr, base);
        String wifiRedacted = QrPayloadRules.redactSensitivePayload(escapedWifiQr);
        require(!wifiEscRes.safePreviewFa.contains(canaryWifiPass)
            && !wifiEscRes.explanationFa.contains(canaryWifiPass)
            && !wifiRedacted.contains(canaryWifiPass)
            && !wifiRedacted.contains("part1"),
            "P0.2: Wi-Fi password with escaped semicolon `\\;` NEVER leaks in safePreview, explanation, or redaction");

        String canaryToken = "TOPSECRET_JWT_4421";
        String urlWithCreds = "https://user:PASS_CANARY@shop.example.invalid/pay/card?token=" + canaryToken + "#frag_CANARY";
        QrPayloadRules.QrResult urlQrRes = QrPayloadRules.analyze(urlWithCreds, base);
        require(!urlQrRes.safePreviewFa.contains("PASS_CANARY")
            && !urlQrRes.safePreviewFa.contains(canaryToken)
            && !urlQrRes.safePreviewFa.contains("frag_CANARY")
            && urlQrRes.safePreviewFa.contains("shop[.]example[.]invalid"),
            "P0.2: URL userinfo, query token, and fragment completely stripped from QR safePreview");

        QrPayloadRules.QrResult smsQr = QrPayloadRules.analyze("smsto:09120001111:SECRET_OTP_88123", base);
        require(!smsQr.safePreviewFa.contains("SECRET_OTP_88123")
            && smsQr.payloadType.labelFa.contains("درخواست نوشتن پیامک"),
            "P0.2 + Section 4: SMS QR hides body secret and uses accurate 'درخواست نوشتن پیامک' wording");

        // ============================================================
        // Section 3.1: XAPK / APKS Archive classification, Zip Traversal,
        //              byte-cap boundaries, and cross-member consistency
        // ============================================================
        require(ArchiveInspectRules.classifyArchiveEntries(Arrays.asList("AndroidManifest.xml", "classes.dex"))
            == ArchiveInspectRules.ArchiveKind.SINGLE_APK, "3.1: classify SINGLE_APK");
        require(ArchiveInspectRules.classifyArchiveEntries(Arrays.asList("manifest.json", "com.demo.app.apk", "config.arm64_v8a.apk"))
            == ArchiveInspectRules.ArchiveKind.XAPK, "3.1: classify XAPK");
        require(ArchiveInspectRules.classifyArchiveEntries(Arrays.asList("toc.pb", "splits/base-master.apk", "splits/base-arm64_v8a.apk"))
            == ArchiveInspectRules.ArchiveKind.APKS, "3.1: classify APKS");
        require(ArchiveInspectRules.classifyArchiveEntries(Arrays.asList("readme.txt", "photo.jpg"))
            == ArchiveInspectRules.ArchiveKind.UNKNOWN_OR_INVALID, "3.1: classify non-APK archive as UNKNOWN");

        require(ArchiveInspectRules.isSafeArchiveEntryName("splits/base-master.apk"), "3.1: safe archive path accepted");
        require(!ArchiveInspectRules.isSafeArchiveEntryName("../evil.apk"), "3.1: Zip Path Traversal `..` rejected");
        require(!ArchiveInspectRules.isSafeArchiveEntryName("/etc/passwd"), "3.1: absolute archive path rejected");
        require(!ArchiveInspectRules.isSafeArchiveEntryName("splits\\evil.apk"), "3.1: backslash path rejected");

        // Boundary test: copyStreamCapped on BOTH sides of limit
        byte[] exact100 = new byte[100];
        ArchiveInspectRules.CopyResult okCap = ArchiveInspectRules.copyStreamCapped(
            new java.io.ByteArrayInputStream(exact100), new ByteArrayOutputStream(), 100, 100, new java.util.concurrent.atomic.AtomicBoolean(false)
        );
        require(okCap.ok() && okCap.bytesCopied == 100, "3.1: exact boundary (100/100 bytes) passes");

        byte[] over101 = new byte[101];
        ArchiveInspectRules.CopyResult hitSingle = ArchiveInspectRules.copyStreamCapped(
            new java.io.ByteArrayInputStream(over101), new ByteArrayOutputStream(), 100, 500, new java.util.concurrent.atomic.AtomicBoolean(false)
        );
        require(!hitSingle.ok() && hitSingle.hitSingleCap, "3.1: 101 > 100 single-member cap enforced");

        ArchiveInspectRules.CopyResult cancelledCopy = ArchiveInspectRules.copyStreamCapped(
            new java.io.ByteArrayInputStream(exact100), new ByteArrayOutputStream(), 500, 500, new java.util.concurrent.atomic.AtomicBoolean(true)
        );
        require(!cancelledCopy.ok() && cancelledCopy.cancelled, "3.1: cancellation flag stops streaming immediately");

        // Cross-member consistency: valid variants pass; mismatched signer flags warning
        java.util.List<ArchiveInspectRules.MemberSummary> validApks = Arrays.asList(
            new ArchiveInspectRules.MemberSummary("splits/base-master.apk", ArchiveInspectRules.MemberRole.BASE_APK, "com.demo.app", "1.0", cert1, true, null),
            new ArchiveInspectRules.MemberSummary("splits/base-arm64_v8a.apk", ArchiveInspectRules.MemberRole.SPLIT_APK, "com.demo.app", "1.0", cert1, true, null),
            new ArchiveInspectRules.MemberSummary("standalones/standalone-armeabi_v7a.apk", ArchiveInspectRules.MemberRole.VARIANT_APK, "com.demo.app", "1.0", cert1, true, null)
        );
        ArchiveInspectRules.ArchiveAssessment goodArc = ArchiveInspectRules.summarizeInstallSet(
            ArchiveInspectRules.ArchiveKind.APKS, validApks, 1, 0, null
        );
        require(goodArc.signatureConsistent && goodArc.archiveWarnings.isEmpty() && !goodArc.incomplete,
            "3.1: valid APKS with base + split + device variant has zero false warnings");

        java.util.List<ArchiveInspectRules.MemberSummary> mismatchedApks = Arrays.asList(
            new ArchiveInspectRules.MemberSummary("base.apk", ArchiveInspectRules.MemberRole.BASE_APK, "com.demo.app", "1.0", cert1, true, null),
            new ArchiveInspectRules.MemberSummary("config.arm64_v8a.apk", ArchiveInspectRules.MemberRole.SPLIT_APK, "com.demo.app", "1.0", certRogue, true, null)
        );
        ArchiveInspectRules.ArchiveAssessment badArc = ArchiveInspectRules.summarizeInstallSet(
            ArchiveInspectRules.ArchiveKind.XAPK, mismatchedApks, 1, 1, "عضو رمزدار"
        );
        require(!badArc.signatureConsistent && !badArc.archiveWarnings.isEmpty() && badArc.incomplete,
            "3.1: signer mismatch flagged even when archive scan is incomplete");

        // ============================================================
        // Section 3.3: Local VPN Config Analyzer (4 formats, zero leaks,
        //              non-alarmist neutral verdict, unsupported formats)
        // ============================================================
        String uuidCanary = "11112222-3333-4444-5555-666677778888";
        VpnConfigRules.Result vlessSafe = VpnConfigRules.analyze(
            "vless://" + uuidCanary + "@vpn.example.invalid:443?security=tls&sni=vpn.example.invalid#MyVPN", base
        );
        require(vlessSafe.verdict == VpnConfigRules.Verdict.NO_SPECIFIC_SIGN
            && !vlessSafe.whatWeSawFa.contains(uuidCanary)
            && vlessSafe.whatWeSawFa.contains("هویت و رفتار سرور بررسی نشده است"),
            "3.3: clean VLESS -> NO_SPECIFIC_SIGN and UUID never leaked");

        VpnConfigRules.Result vlessInsecure = VpnConfigRules.analyze(
            "vless://" + uuidCanary + "@198.51.100.10:443?security=tls&allowInsecure=1", base
        );
        require(vlessInsecure.verdict == VpnConfigRules.Verdict.HIGH_RISK
            && !vlessInsecure.whatWeSawFa.contains(uuidCanary),
            "3.3: VLESS with allowInsecure=1 -> HIGH_RISK and UUID hidden");

        String vmessJson = "{\"v\":\"2\",\"add\":\"node.example.invalid\",\"port\":\"443\",\"id\":\"" + uuidCanary + "\",\"tls\":\"tls\",\"allowInsecure\":true}";
        String vmessUri = "vmess://" + Base64.getEncoder().encodeToString(vmessJson.getBytes(StandardCharsets.UTF_8));
        VpnConfigRules.Result vmessRes = VpnConfigRules.analyze(vmessUri, base);
        require(vmessRes.verdict == VpnConfigRules.Verdict.HIGH_RISK && !vmessRes.whatWeSawFa.contains(uuidCanary),
            "3.3: VMess with allowInsecure=true -> HIGH_RISK and UUID hidden");

        VpnConfigRules.Result trojanSafe = VpnConfigRules.analyze(
            "trojan://PASS_CANARY_TROJAN@203.0.113.5:443?security=tls&sni=edge.example.invalid", base
        );
        require(trojanSafe.verdict == VpnConfigRules.Verdict.NO_SPECIFIC_SIGN
            && !trojanSafe.whatWeSawFa.contains("PASS_CANARY_TROJAN"),
            "3.3: Trojan with raw IP alone is NOT flagged as danger and password hidden");

        String ssCreds = Base64.getEncoder().encodeToString("none:SS_PASS_CANARY".getBytes(StandardCharsets.UTF_8));
        VpnConfigRules.Result ssWeak = VpnConfigRules.analyze("ss://" + ssCreds + "@node.example.invalid:8388", base);
        require(ssWeak.verdict == VpnConfigRules.Verdict.HIGH_RISK && !ssWeak.whatWeSawFa.contains("SS_PASS_CANARY"),
            "3.3: Shadowsocks method=none -> HIGH_RISK and password hidden");

        VpnConfigRules.Result wgUnsupported = VpnConfigRules.analyze("[Interface]\nPrivateKey=SECRET\n[Peer]\nEndpoint=1.2.3.4:51820", base);
        require(wgUnsupported.verdict == VpnConfigRules.Verdict.UNSUPPORTED_OR_INCOMPLETE
            && !wgUnsupported.whatWeSawFa.contains("SECRET"),
            "3.3: WireGuard explicitly reported unsupported without leaking key");

        VpnConfigRules.Result subLink = VpnConfigRules.analyze("https://sub.example.invalid/api/v1/client/subscribe?token=TOK", base);
        require(subLink.verdict == VpnConfigRules.Verdict.UNSUPPORTED_OR_INCOMPLETE
            && !subLink.whatWeSawFa.contains("TOK"),
            "3.3: online subscription URL never fetched and token not echoed");

        // ============================================================
        // Section 4: Opt-in Minimal History & Weekly Summary
        // ============================================================
        long now = 1_800_000_000_000L;
        long oldExpired = now - (35L * 24L * 60L * 60L * 1000L);
        String hRaw = CheckHistoryRules.appendAndSerialize("", new CheckHistoryRules.Record(oldExpired, "LINK", "HIGH", "OLD", "BLOCKED", "1.4.0"), now);
        hRaw = CheckHistoryRules.appendAndSerialize(hRaw, new CheckHistoryRules.Record(now - 3600_000L, "LINK", "HIGH", "APK_LURE", "BLOCKED", "1.4.0"), now);
        hRaw = CheckHistoryRules.appendAndSerialize(hRaw, new CheckHistoryRules.Record(now - 1800_000L, "QR", "MEDIUM", "WIFI", "REVIEW", "1.4.0"), now);
        java.util.List<CheckHistoryRules.Record> recs = CheckHistoryRules.deserialize(hRaw, now);
        require(recs.size() == 2, "Section 4: 35-day expired record auto-pruned, 2 recent kept");
        CheckHistoryRules.WeeklySummary ws = CheckHistoryRules.buildWeeklySummary(recs, now);
        require(ws.totalChecks == 2 && ws.highRiskCount == 1 && ws.mediumRiskCount == 1,
            "Section 4: weekly summary aggregates minimal non-PII records accurately");

        // ============================================================
        // Section 6: Synthetic Labeled Corpus (Persian/Arabic digits,
        //            ZWNJ, BiDi, multi-URL, benign vs phishing)
        // ============================================================
        String[] benignSamples = new String[]{
            "سلام مامان ساعت ۷ بیا خونه شام آماده‌ست",
            "کد رهگیری مرسوله شما از سامانه رسمی https://tracking.post.ir بررسی شد",
            "ابلاغیه خود را فقط از https://sana.adliran.ir ببینید",
            "گزارش جلسهٔ هفتگی در تاریخ ۱۴۰۵/۰۹/۲۸ ارسال شد",
            "صفحه رسمی بانک ملی: https://bmi.ir"
        };
        int benignFalsePositives = 0;
        for (String b : benignSamples) {
            LinkAnalyzer.Result r = LinkAnalyzer.analyze(b, "", base);
            if (r.verdict == LinkAnalyzer.Verdict.KNOWN_DANGER) benignFalsePositives++;
        }
        require(benignFalsePositives == 0, "Section 6 corpus: 0 false KNOWN_DANGER on benign Persian/ZWNJ/official samples");

        String[] phishingSamples = new String[]{
            "ابلاغیه ثنا ثبت شد جهت مشاهده کلیک کنید https://sana-adliran.example.invalid/view.apk",
            "بسته پستی معلق شد هزینه ۲٬۵۰۰ تومان پرداخت کنید https://post-track.example.invalid/pay",
            "سهام عدالت جدید واریز شد نصب برنامه https://saham.example.invalid/app.mp4.apk",
            "اخذ یارانه کالابرگ از شماره 09123456789: https://kalabarg-ir.example.invalid/login",
            "پیامک با اعداد عربی ٤٥٦٧ و دو لینک https://adliran.ir و https://fake-sana.example.invalid/x.apk"
        };
        int detectedPhish = 0;
        for (String ph : phishingSamples) {
            LinkAnalyzer.Result r = LinkAnalyzer.analyze(ph, "09123456789", base);
            if (r.verdict == LinkAnalyzer.Verdict.KNOWN_DANGER || r.verdict == LinkAnalyzer.Verdict.REVIEW_SIGNS) {
                detectedPhish++;
            }
        }
        require(detectedPhish == phishingSamples.length, "Section 6 corpus: all 5 synthetic phishing samples detected");

        // Regression lock for SettingsActivity built-in Self-Test synthetic link + clean official link
        LinkAnalyzer.Result selfTestRes = LinkAnalyzer.analyze(
            "ابلاغیه فوری ثنا و بسته پستی: https://post-eblagh.example.invalid/sana.apk",
            "09120000000",
            base
        );
        LinkAnalyzer.Result selfTestClean = LinkAnalyzer.analyze("https://adliran.ir", "", base);
        require((selfTestRes.verdict == LinkAnalyzer.Verdict.KNOWN_DANGER
                || selfTestRes.verdict == LinkAnalyzer.Verdict.REVIEW_SIGNS)
                && !selfTestRes.evidence.isEmpty()
                && selfTestClean.verdict == LinkAnalyzer.Verdict.UNVERIFIED
                && selfTestClean.evidence.isEmpty(),
            "v1.4.0: built-in self-test detects synthetic phishing and keeps official domain clean");

        // v1.5.1 MALVORA integration & threat-feed assertions (b3aeca01 sync)
        require(base.sequenceNumber == 8 && base.domainCount() >= 189 && MalvoraThreatFeed.packageCount() == 44 && base.packageCount() >= 44 && base.apkCount() >= 202,
            "v1.5.1: bundled threat list incorporates 2026-12-26 MALVORA feed (44 packages, 189 domains, 202 APKs)");
        require(MalvoraThreatFeed.firebaseCount() == 26 && MalvoraThreatFeed.fcmNumberCount() == 7
                && MalvoraThreatFeed.ipCount() == 15 && MalvoraThreatFeed.telegramBotCount() == 3
                && MalvoraThreatFeed.walletCount() >= 24,
            "v1.5.1: MALVORA Firebase (26), FCM numbers (7), IPv4s (15), TG bots (3), and wallets (24) loaded");
        require(LinkAnalyzer.analyze("https://remotenewspider.shop/data/6942175542/rat/9Ye602Uc/remote-panel/Received.php", "", base).verdict == LinkAnalyzer.Verdict.KNOWN_DANGER,
            "v1.5.1: Spider RAT panel remotenewspider.shop flagged KNOWN_DANGER");
        require(LinkAnalyzer.analyze("http://81.168.119.37/users/-1005832548690/ping", "", base).verdict == LinkAnalyzer.Verdict.KNOWN_DANGER,
            "v1.5.1: Netix C2 IP 81.168.119.37 flagged KNOWN_DANGER");
        require(base.matchPackage("com.drnull.v5") != null && base.matchPackage("com.sky.tools2") != null,
            "v1.5.1: new MALVORA builder packages detected");
        require(base.matchPackage("fox.com") == null && base.matchPackage("s.com") == null,
            "v1.5.1: generic packages fox.com and s.com strictly excluded");
        require(MalvoraThreatFeed.matchFirebaseProject("prefix velora-7f23e suffix").equals("velora-7f23e")
                && MalvoraThreatFeed.matchFirebaseProject("my-velora-7f23e-extra") == null
                && MalvoraThreatFeed.matchFirebaseProject("mrherodot-cd996").equals("mrherodot-cd996")
                && MalvoraThreatFeed.matchFirebaseProject("1:284874448559:android:f85773c8").equals("284874448559")
                && MalvoraThreatFeed.matchFirebaseProject("phone 284874448559") == null
                && MalvoraThreatFeed.matchFirebaseProject("gcm_defaultSenderId 284874448559").equals("284874448559"),
            "v1.5.0: Firebase matcher enforces exact token boundaries & numeric FCM context");
        require(MalvoraThreatFeed.matchMaliciousIp("103.77.224.22") != null
                && MalvoraThreatFeed.matchMaliciousIp("91.107.138.215:9987") != null
                && MalvoraThreatFeed.matchMaliciousIp("8.8.8.8") == null,
            "v1.5.0: curated MALVORA IPv4 matcher handles optional :port and spares clean IPs");
        require(MalvoraThreatFeed.matchTelegramExfilBot("https://api.telegram.org/bot6857468068:AAFake/sendMessage") != null
                && MalvoraThreatFeed.matchTelegramExfilBot("bot68574680689") == null,
            "v1.5.0: Telegram exfil bot matcher enforces non-digit boundary");
        require(MalvoraThreatFeed.matchCryptoWallet("pay TWehmuU4DZAmHWLYkK7QC2rFY999yiCU6j now") != null,
            "v1.5.0: MALVORA TRON wallet matched");
        require(VerifiedServices.findOwnerByHost("bitpin.ir") != null
                && VerifiedServices.findOwnerByHost("tetherland.com") != null
                && VerifiedServices.findOwnerByHost("excoino.com") != null
                && VerifiedServices.findOwnerByHost("baambank.ir") != null,
            "v1.5.0: Bitpin, Tetherland, Excoino, and baambank.ir added to VerifiedServices");
        require(LinkAnalyzer.analyze("https://baambank.ir/login", "", base).verdict == LinkAnalyzer.Verdict.UNVERIFIED
                && LinkAnalyzer.analyze("https://baambank.ir/login", "", base).evidence.isEmpty(),
            "v1.5.0: baambank.ir treated as official Bank Melli with zero false warnings");
        require(LinkAnalyzer.analyze("http://103.77.224.22/Received.php", "", base).verdict == LinkAnalyzer.Verdict.KNOWN_DANGER
                && VpnConfigRules.analyze("vless://00000000-0000-0000-0000-000000000000@159.223.209.173:443?security=tls", base).verdict == VpnConfigRules.Verdict.HIGH_RISK,
            "v1.5.0: malicious IPv4 C2 flagged in both LinkAnalyzer and VpnConfigRules");
        require(AuditRules.isPopularAppCloaking("YouTube", "com.evil.rat")
                && AuditRules.isPopularAppCloaking("تلگرام", "com.evil.rat")
                && !AuditRules.isPopularAppCloaking("YouTube", "com.google.android.youtube")
                && !AuditRules.isPopularAppCloaking("Telegram", "org.telegram.messenger"),
            "v1.5.0: popular app cloaking detects fakes and spares official packages");
        require(base.matchPackage("fox.com") == null && base.matchDomain("github.io") == null
                && base.matchDomain("trycloudflare.com") == null
                && base.matchPackage("com.mad.api") != null
                && base.matchPackage("com.marmolak") != null
                && base.matchPackage("com.nexo.pwqvt7lar6m") != null
                && base.matchPackage("com.temptation.lydia") != null,
            "v1.5.0: generic packages excluded & all 4 role-note builder packages included");
    }

    private static boolean hasEvidenceTitle(LinkAnalyzer.Result r, String needle) {
        for (LinkAnalyzer.Evidence ev : r.evidence) {
            if (ev.titleFa != null && ev.titleFa.contains(needle)) {
                return true;
            }
        }
        return false;
    }

    private static byte[] buildSignedTestBundle(KeyPair kp, byte[] payloadBytes) throws Exception {
        Signature s = Signature.getInstance("SHA256withECDSA");
        s.initSign(kp.getPrivate());
        s.update(payloadBytes);
        String sigB64 = Base64.getEncoder().encodeToString(s.sign());
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(("SEPAR-RULES-V1\nSIGNATURE:" + sigB64 + "\n---PAYLOAD---\n").getBytes(StandardCharsets.UTF_8));
        out.write(payloadBytes);
        return out.toByteArray();
    }

    private static void require(boolean condition, String name) {
        if (!condition) {
            throw new AssertionError("FAILED: " + name);
        }
        passed++;
    }
}
