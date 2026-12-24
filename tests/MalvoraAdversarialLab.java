package ir.separ.android.core;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.HashSet;
import java.util.Locale;
import java.util.Random;
import java.util.Set;
import java.util.zip.CRC32;
import java.util.zip.Deflater;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Isolated, 100% safe, offline Adversarial Simulation Lab for Separ.
 *
 * Constructs 18 harmless synthetic APK/SMS/QR/Device-Audit artifacts replicating
 * reverse-engineered Persian Android malware techniques documented in MALVORA / Webamooz
 * (https://malvora.webamooz.com — CC BY 4.0 / MIT), PLUS 6 benign false-positive decoys.
 *
 * All domains use RFC-2606 example.invalid and all payloads are inert dummy bytes.
 * Run with `--mode baseline` BEFORE v1.5.0 fixes, and `--mode verify` AFTER v1.5.0 fixes.
 */
public final class MalvoraAdversarialLab {

    private static final byte[] VELORA_KEY = hexToBytes("5160766a1e9a59ec42be90d9c9f7aa7bca7245abb3d3716e9b0178acef6dd2ef");
    private static final byte[] VELORA_NONCE = hexToBytes("93b3a259ea9543950000000000000000");

    private static int attacksDetected = 0;
    private static int attacksMissed = 0;
    private static int falsePositives = 0;
    private static int benignPassed = 0;

    private MalvoraAdversarialLab() {}

    public static void main(String[] args) throws Exception {
        boolean verifyMode = args.length >= 2 && "--mode".equals(args[0]) && "verify".equalsIgnoreCase(args[1]);
        File tmpDir = new File(System.getProperty("java.io.tmpdir"), "separ_malvora_lab_" + System.nanoTime());
        if (!tmpDir.mkdirs()) {
            throw new IOException("Cannot create isolated lab temp dir: " + tmpDir);
        }
        System.out.println("=== SEPAR ISOLATED ADVERSARIAL LAB (" + (verifyMode ? "VERIFY v1.5.0" : "BASELINE") + ") ===");
        System.out.println("Temp workspace (auto-deleted): " + tmpDir.getAbsolutePath());
        try {
            runAllAttacks(tmpDir);
            runAllBenignDecoys(tmpDir);
        } finally {
            deleteRecursive(tmpDir);
        }
        System.out.println("------------------------------------------------------------");
        System.out.printf(Locale.ROOT,
            "SUMMARY: attacks_detected=%d/26 attacks_missed=%d/26 | benign_ok=%d/11 false_positives=%d/11%n",
            attacksDetected, attacksMissed, benignPassed, falsePositives);
        if (verifyMode && (attacksMissed > 0 || falsePositives > 0)) {
            throw new AssertionError("VERIFY FAILED: missed=" + attacksMissed + " falsePositives=" + falsePositives);
        }
    }

    private static void runAllAttacks(File dir) throws Exception {
        OfflineThreatList list = OfflineThreatList.bundledDefault();
        byte[] stubDex = makeDummyDex(12_000, "Lcom/stub/Loader;");
        byte[] medStubDex = makeDummyDex(22_000, "Lcom/stub/Init;");
        byte[] dummySo = makeRandomBytes(4096, 101);
        byte[] dummyManifest = "<manifest/>".getBytes(StandardCharsets.UTF_8);

        // A01: DEFLATED + fake-encrypted Velora dd.txt/ddv.txt AES-256-CTR config
        {
            byte[] ddEnc = veloraEncryptB64("https://c2.example.invalid");
            byte[] ddvEnc = veloraEncryptB64("https://vpn-c2.example.invalid");
            File apk = new File(dir, "a01_velora_deflated_fake_enc.apk");
            writeCraftedZip(apk, Arrays.asList(
                entry("AndroidManifest.xml", dummyManifest, 8, false),
                entry("classes.dex", stubDex, 8, false),
                entry("lib/arm64-v8a/libnova9a1b2c.so", dummySo, 8, false),
                entry("assets/dd.txt", ddEnc, 8, true),
                entry("assets/ddv.txt", ddvEnc, 8, true)
            ), false);
            ApkStructureRules.ZipInspection z = ApkStructureRules.inspectApkZip(apk, true);
            boolean hit = z.fakeZipEncryption && z.isHighRiskPackerOrTampering() && containsConfigHint(z, "c2.example.invalid");
            recordAttack("A01_DEFLATED_FAKE_ENC_VELORA_CONFIG", hit,
                "fakeEnc=" + z.fakeZipEncryption + ", highRisk=" + z.isHighRiskPackerOrTampering() + ", detail=" + safeExtra(z));
        }

        // A02: ZIP overlap trick (localHeaderOffset overlaps entry #1 data)
        {
            File apk = new File(dir, "a02_zip_overlap.apk");
            writeCraftedZip(apk, Arrays.asList(
                entry("AndroidManifest.xml", makeRandomBytes(1024, 202), 0, false),
                entry("classes.dex", makeDummyDex(80_000, "Lcom/app/Main;"), 0, false)
            ), true);
            boolean stdZipFailed = false;
            try (ZipFile zf = new ZipFile(apk)) {
                zf.entries();
            } catch (Exception e) {
                stdZipFailed = true;
            }
            ApkStructureRules.ZipInspection z = ApkStructureRules.inspectApkZip(apk, true);
            boolean hit = z.parsed && hasOverlapFlag(z);
            recordAttack("A02_ZIP_OVERLAP_TRICK", hit,
                "stdZipFailed=" + stdZipFailed + ", parsed=" + z.parsed + ", highRisk=" + z.isHighRiskPackerOrTampering() + ", overlap=" + hasOverlapFlag(z));
        }

        // A03: SignatureKiller / assets/origin.apk
        {
            File apk = new File(dir, "a03_sig_killer.apk");
            writeStandardZip(apk, Arrays.asList(
                entry("AndroidManifest.xml", dummyManifest, 8, false),
                entry("classes.dex", makeDummyDex(90_000, "Lbin/mt/signature/KillerApplication;"), 8, false),
                entry("assets/origin.apk", makeRandomBytes(6_000, 303), 0, false),
                entry("SignatureKiller/classes.dex", stubDex, 8, false)
            ));
            ApkStructureRules.ZipInspection z = ApkStructureRules.inspectApkZip(apk, true);
            boolean hit = z.isHighRiskPackerOrTampering() && hasSignatureKillerFlag(z);
            recordAttack("A03_SIGNATURE_KILLER", hit,
                "highRisk=" + z.isHighRiskPackerOrTampering() + ", sigKiller=" + hasSignatureKillerFlag(z));
        }

        // A04: Single-byte XOR'd DEX inside assets/
        {
            byte[] plainDex = makeDummyDex(30_000, "Lcom/hidden/Stealer;");
            byte[] xorDex = xorBytes(plainDex, 0x5A);
            File apk = new File(dir, "a04_xor_dex.apk");
            writeStandardZip(apk, Arrays.asList(
                entry("AndroidManifest.xml", dummyManifest, 8, false),
                entry("classes.dex", makeDummyDex(90_000, "Lcom/host/App;"), 8, false),
                entry("assets/cache.dat", xorDex, 0, false)
            ));
            ApkStructureRules.ZipInspection z = ApkStructureRules.inspectApkZip(apk, true);
            boolean hit = z.isHighRiskPackerOrTampering() && hasXorPayloadFlag(z);
            recordAttack("A04_XOR_DEX_IN_ASSET", hit,
                "highRisk=" + z.isHighRiskPackerOrTampering() + ", xorAsset=" + hasXorPayloadFlag(z));
        }

        // A05: Small encrypted asset (42 KB, >7.8 entropy) paired with stub DEX (22 KB)
        {
            File apk = new File(dir, "a05_small_enc_asset.apk");
            writeStandardZip(apk, Arrays.asList(
                entry("AndroidManifest.xml", dummyManifest, 8, false),
                entry("classes.dex", medStubDex, 8, false),
                entry("lib/arm64-v8a/libloader.so", dummySo, 8, false),
                entry("assets/cfg.bin", makeRandomBytes(42_000, 505), 0, false)
            ));
            ApkStructureRules.ZipInspection z = ApkStructureRules.inspectApkZip(apk, true);
            boolean hit = z.isHighRiskPackerOrTampering();
            recordAttack("A05_SMALL_ENCRYPTED_ASSET_WITH_STUB", hit,
                "highRisk=" + z.isHighRiskPackerOrTampering() + ", smallStub=" + z.hasSmallStubDex());
        }

        // A06: Plaintext malicious Firebase project ID inside resources.arsc
        {
            byte[] arsc = ("RES_TABLE_PADDING\0velora-7f23e\0MORE_RES\0fucker-eea7a\0").getBytes(StandardCharsets.UTF_8);
            File apk = new File(dir, "a06_firebase_arsc.apk");
            writeStandardZip(apk, Arrays.asList(
                entry("AndroidManifest.xml", dummyManifest, 8, false),
                entry("classes.dex", stubDex, 8, false),
                entry("resources.arsc", arsc, 0, false)
            ));
            ApkStructureRules.ZipInspection z = ApkStructureRules.inspectApkZip(apk, true);
            boolean hit = hasFirebaseFlag(z, "velora-7f23e") || hasFirebaseFlag(z, "fucker-eea7a");
            recordAttack("A06_FIREBASE_IOC_IN_RESOURCES_ARSC", hit,
                "highRisk=" + z.isHighRiskPackerOrTampering() + ", firebase=" + getFieldString(z, "maliciousFirebaseProject"));
        }

        // A07: Velora dropper (app_config.cfg + state-filter.proto + libnova)
        {
            byte[] cfg = "runtime.fingerprint=abcd1234\nconfig.format=runtime-properties\n".getBytes(StandardCharsets.UTF_8);
            File apk = new File(dir, "a07_velora_dropper.apk");
            writeStandardZip(apk, Arrays.asList(
                entry("AndroidManifest.xml", dummyManifest, 8, false),
                entry("classes.dex", stubDex, 8, false),
                entry("assets/app_config.cfg", cfg, 8, false),
                entry("assets/state-filter.proto", makeRandomBytes(30_000, 707), 0, false),
                entry("lib/arm64-v8a/libnova12ab34.so", dummySo, 8, false)
            ));
            ApkStructureRules.ZipInspection z = ApkStructureRules.inspectApkZip(apk, true);
            String fam = getFieldString(z, "malvoraFamilyMatch");
            boolean hit = fam != null && fam.toLowerCase(Locale.ROOT).contains("velora");
            recordAttack("A07_VELORA_DROPPER_APP_CONFIG", hit,
                "highRisk=" + z.isHighRiskPackerOrTampering() + ", family=" + fam);
        }

        // A08: funytun stealer (assets/zzconf_payload.bin)
        {
            File apk = new File(dir, "a08_funytun.apk");
            writeStandardZip(apk, Arrays.asList(
                entry("AndroidManifest.xml", dummyManifest, 8, false),
                entry("classes.dex", makeDummyDex(80_000, "Lcom/money/funytun/Main;"), 8, false),
                entry("assets/zzconf_payload.bin", makeRandomBytes(25_000, 808), 0, false)
            ));
            ApkStructureRules.ZipInspection z = ApkStructureRules.inspectApkZip(apk, true);
            String fam = getFieldString(z, "malvoraFamilyMatch");
            boolean hit = fam != null && fam.toLowerCase(Locale.ROOT).contains("funytun");
            recordAttack("A08_FUNYTUN_STEALER", hit, "family=" + fam);
        }

        // A09: Lebeka B4A (anywheresoftware.b4a + assets/url.txt + assets/port.txt)
        {
            File apk = new File(dir, "a09_lebeka_b4a.apk");
            writeStandardZip(apk, Arrays.asList(
                entry("AndroidManifest.xml", dummyManifest, 8, false),
                entry("classes.dex", makeDummyDex(90_000, "anywheresoftware.b4a.objects.IntentWrapper"), 8, false),
                entry("assets/url.txt", "https://example.invalid".getBytes(StandardCharsets.UTF_8), 8, false),
                entry("assets/port.txt", "8080".getBytes(StandardCharsets.UTF_8), 8, false)
            ));
            ApkStructureRules.ZipInspection z = ApkStructureRules.inspectApkZip(apk, true);
            String fam = getFieldString(z, "malvoraFamilyMatch");
            boolean hit = fam != null && fam.toLowerCase(Locale.ROOT).contains("lebeka");
            recordAttack("A09_LEBEKA_B4A", hit, "family=" + fam);
        }

        // A10: CatX builder (anywheresoftware.b4a + gallerycatx + /Received.php)
        {
            File apk = new File(dir, "a10_catx.apk");
            writeStandardZip(apk, Arrays.asList(
                entry("AndroidManifest.xml", dummyManifest, 8, false),
                entry("classes.dex", makeDummyDex(90_000, "anywheresoftware.b4a gallerycatx /Received.php catx"), 8, false)
            ));
            ApkStructureRules.ZipInspection z = ApkStructureRules.inspectApkZip(apk, true);
            String fam = getFieldString(z, "malvoraFamilyMatch");
            boolean hit = fam != null && fam.toLowerCase(Locale.ROOT).contains("catx");
            recordAttack("A10_CATX_BUILDER", hit, "family=" + fam);
        }

        // A11: Zirex RAT (com/zirex/, ZirexAppCore, BackgroundCommandWorker, emulator_score)
        {
            File apk = new File(dir, "a11_zirex.apk");
            writeStandardZip(apk, Arrays.asList(
                entry("AndroidManifest.xml", dummyManifest, 8, false),
                entry("classes.dex", makeDummyDex(90_000, "com/zirex/ ZirexAppCore BackgroundCommandWorker emulator_score"), 8, false)
            ));
            ApkStructureRules.ZipInspection z = ApkStructureRules.inspectApkZip(apk, true);
            String fam = getFieldString(z, "malvoraFamilyMatch");
            boolean hit = fam != null && fam.toLowerCase(Locale.ROOT).contains("zirex");
            recordAttack("A11_ZIREX_RAT", hit, "family=" + fam);
        }

        // A12: Spider RAT (com.spider.legend + /data/owner/rat/c1/)
        {
            File apk = new File(dir, "a12_spider.apk");
            writeStandardZip(apk, Arrays.asList(
                entry("AndroidManifest.xml", dummyManifest, 8, false),
                entry("classes.dex", makeDummyDex(90_000, "com.spider.legend /data/owner/rat/c1/ FirebaseMessaging"), 8, false)
            ));
            ApkStructureRules.ZipInspection z = ApkStructureRules.inspectApkZip(apk, true);
            String fam = getFieldString(z, "malvoraFamilyMatch");
            boolean hit = fam != null && fam.toLowerCase(Locale.ROOT).contains("spider");
            recordAttack("A12_SPIDER_RAT", hit, "family=" + fam);
        }

        // A13: Packer native library (libjiagu.so) paired with SMS permission
        {
            File apk = new File(dir, "a13_packer_jiagu_sms.apk");
            writeStandardZip(apk, Arrays.asList(
                entry("AndroidManifest.xml", dummyManifest, 8, false),
                entry("classes.dex", makeDummyDex(90_000, "Lcom/app/SmsApp;"), 8, false),
                entry("lib/arm64-v8a/libjiagu.so", dummySo, 8, false)
            ));
            ApkStructureRules.ZipInspection z = ApkStructureRules.inspectApkZip(apk, true);
            boolean reviewCue = getBooleanMethod(z, "hasReviewOnlyPackerCue");
            AuditRules.Assessment a = callAssessWithExtras(
                Collections.singleton(AuditRules.PREFIX + "READ_SMS"),
                false, false, false, false, false, false, false, false, false, null,
                z.isHighRiskPackerOrTampering(), false, false, false, false, false, false, false,
                false, false, false, null, reviewCue
            );
            boolean hit = reviewCue && a.tier == 2;
            recordAttack("A13_PACKER_NATIVE_SO_WITH_SMS", hit,
                "reviewCue=" + reviewCue + ", tier=" + a.tier + ", reason=" + a.reason);
        }

        // A14: Velora/Zirex changeicon cloaking as YouTube/Telegram/Google/Samsung + builder pkg + multi-alias
        {
            boolean cloakDetected = invokePopularCloak("YouTube", "com.learnsphere.pathfinder")
                && invokePopularCloak("تلگرام", "com.learnsphere.pathfinder")
                && invokePopularCloak("Google", "com.learnsphere.pathfinder")
                && invokePopularCloak("Samsung", "com.learnsphere.pathfinder");
            boolean pkgHit = list.matchPackage("com.learnsphere.pathfinder") != null;
            AuditRules.Assessment a = callAssessWithExtras(
                Collections.singleton(AuditRules.PREFIX + "READ_SMS"),
                false, false, false, false, false, false, false, false, pkgHit,
                pkgHit ? "MALVORA Velora" : null,
                false, false, false, false, false, false, false, false,
                cloakDetected, false, true, null, false
            );
            boolean hit = cloakDetected && pkgHit && a.tier == 2;
            recordAttack("A14_CHANGEICON_YOUTUBE_TELEGRAM", hit,
                "cloak=" + cloakDetected + ", pkgHit=" + pkgHit + ", tier=" + a.tier);
        }

        // A15: Zirex SyncAdapter persistence paired with READ_SMS
        {
            AuditRules.Assessment a = callAssessWithExtras(
                Collections.singleton(AuditRules.PREFIX + "READ_SMS"),
                false, false, false, false, false, false, false, false, false, null,
                false, false, false, false, false, false, false, false,
                false, true, false, null, false
            );
            boolean hit = a.tier == 2 && a.reason != null && a.reason.toLowerCase(Locale.ROOT).contains("sync");
            recordAttack("A15_ZIREX_SYNCADAPTER_PERSISTENCE", hit,
                "tier=" + a.tier + ", reason=" + a.reason);
        }

        // A16: Velora Off-Mode SMS exfil (ꜰ: / ꜱ:) and SMS C2 command (vpndomain)
        {
            LinkAnalyzer.Result r1 = LinkAnalyzer.analyze("ꜰ: BankMellat\nꜱ: 1\nرمز پویا 123456", "", list);
            LinkAnalyzer.Result r2 = LinkAnalyzer.analyze("19lJT vpndomain evil.example.invalid", "", list);
            boolean hit = r1.verdict != LinkAnalyzer.Verdict.UNVERIFIED
                && r2.verdict != LinkAnalyzer.Verdict.UNVERIFIED
                && hasEvidenceContaining(r1, "off-mode", "پیامک")
                && hasEvidenceContaining(r2, "فرمان", "vpndomain");
            recordAttack("A16_OFFMODE_SMS_AND_C2_CMD", hit,
                "r1=" + r1.verdict + ", r2=" + r2.verdict);
        }

        // A17: Bare .space / .lol URLs, /Received.php, and Dec 2026 Persian lures
        {
            LinkAnalyzer.Result r1 = LinkAnalyzer.analyze("jojekoskesh.space/app", "", list);
            LinkAnalyzer.Result r2 = LinkAnalyzer.analyze("mremote.lol/Received.php", "", list);
            LinkAnalyzer.Result r3 = LinkAnalyzer.analyze("آگهی ترحیم و مدارک گم‌شده را از https://notice-fake.example.invalid/card.php ببینید", "", list);
            boolean hit = r1.verdict == LinkAnalyzer.Verdict.KNOWN_DANGER
                && r2.verdict == LinkAnalyzer.Verdict.KNOWN_DANGER
                && r3.verdict != LinkAnalyzer.Verdict.UNVERIFIED;
            recordAttack("A17_BARE_SPACE_LOL_TLD_AND_LURES", hit,
                "r1=" + r1.verdict + "(" + r1.extractedUrls.size() + " urls), r2=" + r2.verdict + ", r3=" + r3.verdict);
        }

        // A18: MALVORA scammer TRON & TON crypto wallets in LinkAnalyzer & QrPayloadRules
        {
            String tron = "TWehmuU4DZAmHWLYkK7QC2rFY999yiCU6j";
            String ton = "UQA9gpVPYcaX4xirO-BXS2g1nTmbrrT7WlzM4Fs1KiXtBnPA";
            LinkAnalyzer.Result l1 = LinkAnalyzer.analyze("واریز به کیف پول: " + tron, "", list);
            QrPayloadRules.QrResult q1 = QrPayloadRules.analyze(ton, list);
            boolean hit = l1.verdict == LinkAnalyzer.Verdict.KNOWN_DANGER
                && q1.verdict == LinkAnalyzer.Verdict.KNOWN_DANGER;
            recordAttack("A18_SCAMMER_CRYPTO_WALLET_LINK_AND_QR", hit,
                "tron=" + l1.verdict + ", tonQr=" + q1.verdict);
        }

        // A19: Multidex evasion — Zirex placed inside classes2.dex while classes.dex is a tiny stub
        {
            File apk = new File(dir, "a19_multidex_zirex.apk");
            writeStandardZip(apk, Arrays.asList(
                entry("AndroidManifest.xml", dummyManifest, 8, false),
                entry("classes.dex", stubDex, 8, false),
                entry("classes2.dex", makeDummyDex(90_000, "ZirexAppCore BackgroundCommandWorker"), 8, false)
            ));
            ApkStructureRules.ZipInspection z = ApkStructureRules.inspectApkZip(apk, true);
            String fam = getFieldString(z, "malvoraFamilyMatch");
            boolean hit = fam != null && fam.toLowerCase(Locale.ROOT).contains("zirex");
            recordAttack("A19_MULTIDEX_CLASSES2_FAMILY", hit, "family=" + fam + ", totalDex=" + z.classesDexSize);
        }

        // A20: Fake .so native library hiding a raw DEX executable (non-ELF)
        {
            File apk = new File(dir, "a20_fake_so_dex.apk");
            writeStandardZip(apk, Arrays.asList(
                entry("AndroidManifest.xml", dummyManifest, 8, false),
                entry("classes.dex", makeDummyDex(90_000, "Lcom/host/Main;"), 8, false),
                entry("lib/arm64-v8a/libhelper.so", makeDummyDex(16_000, "Lcom/hidden/Dropper;"), 8, false)
            ));
            ApkStructureRules.ZipInspection z = ApkStructureRules.inspectApkZip(apk, true);
            boolean hit = z.hasSpoofedMediaPayload() && z.isHighRiskPackerOrTampering();
            recordAttack("A20_FAKE_SO_HIDING_DEX", hit,
                "spoofed=" + z.spoofedMediaPayloadAsset + ", detail=" + z.spoofedMediaDetail);
        }

        // A21: Embedded dropper APK placed outside assets/ and res/raw/ (res/drawable/stage2.apk)
        {
            File apk = new File(dir, "a21_dropper_drawable.apk");
            writeStandardZip(apk, Arrays.asList(
                entry("AndroidManifest.xml", dummyManifest, 8, false),
                entry("classes.dex", makeDummyDex(90_000, "Lcom/host/Main;"), 8, false),
                entry("res/drawable/stage2.apk", makeRandomBytes(16_000, 2101), 0, false)
            ));
            ApkStructureRules.ZipInspection z = ApkStructureRules.inspectApkZip(apk, true);
            boolean hit = z.hasEmbeddedDropperPayload() && z.isHighRiskPackerOrTampering();
            recordAttack("A21_DROPPER_OUTSIDE_ASSETS", hit, "dropper=" + z.embeddedDropperAsset);
        }

        // A22: Generic Persian Telegram-Bot SMS stealer (MALVORA_Persian_SMS_stealer_generic + known bot ID)
        {
            byte[] tgDex = makeDummyDex(
                90_000,
                "https://api.telegram.org/bot6857468068:AAFake/sendMessage RECEIVE_SMS شماره کارت"
            );
            File apk = new File(dir, "a22_tg_sms_stealer.apk");
            writeStandardZip(apk, Arrays.asList(
                entry("AndroidManifest.xml", dummyManifest, 8, false),
                entry("classes.dex", tgDex, 8, false)
            ));
            ApkStructureRules.ZipInspection z = ApkStructureRules.inspectApkZip(apk, true);
            String fam = getFieldString(z, "malvoraFamilyMatch");
            boolean hitKnownBot = fam != null && fam.toLowerCase(Locale.ROOT).contains("telegram");

            byte[] genericTgDex = makeDummyDex(
                90_000,
                "https://api.telegram.org/bot1234567890:AAFake/sendMessage RECEIVE_SMS شماره کارت"
            );
            File apk2 = new File(dir, "a22b_tg_sms_generic.apk");
            writeStandardZip(apk2, Arrays.asList(
                entry("AndroidManifest.xml", dummyManifest, 8, false),
                entry("classes.dex", genericTgDex, 8, false)
            ));
            ApkStructureRules.ZipInspection z2 = ApkStructureRules.inspectApkZip(apk2, true);
            String fam2 = getFieldString(z2, "malvoraFamilyMatch");
            boolean hitGeneric = fam2 != null && fam2.toLowerCase(Locale.ROOT).contains("telegram");
            recordAttack("A22_GENERIC_PERSIAN_TG_SMS_STEALER", hitKnownBot && hitGeneric,
                "knownBot=" + fam + ", generic=" + fam2);
        }

        // A23: Numeric FCM project number (Spider) and mrherodot-cd996 (MadRAT) in resources.arsc
        {
            File apk1 = new File(dir, "a23_fcm_num.apk");
            writeStandardZip(apk1, Arrays.asList(
                entry("AndroidManifest.xml", dummyManifest, 8, false),
                entry("classes.dex", stubDex, 8, false),
                entry("resources.arsc", ("RES\0" + "1:284874448559:android:f85773c8\0").getBytes(StandardCharsets.UTF_8), 0, false)
            ));
            ApkStructureRules.ZipInspection z1 = ApkStructureRules.inspectApkZip(apk1, true);

            File apk2 = new File(dir, "a23_mrherodot.apk");
            writeStandardZip(apk2, Arrays.asList(
                entry("AndroidManifest.xml", dummyManifest, 8, false),
                entry("classes.dex", stubDex, 8, false),
                entry("resources.arsc", ("RES\0" + "mrherodot-cd996\0").getBytes(StandardCharsets.UTF_8), 0, false)
            ));
            ApkStructureRules.ZipInspection z2 = ApkStructureRules.inspectApkZip(apk2, true);
            boolean hit = hasFirebaseFlag(z1, "284874448559") && hasFirebaseFlag(z2, "mrherodot-cd996");
            recordAttack("A23_NUMERIC_FCM_AND_MRHERODOT", hit,
                "fb1=" + getFieldString(z1, "maliciousFirebaseProject")
                    + ", fb2=" + getFieldString(z2, "maliciousFirebaseProject"));
        }

        // A24: Malicious IPv4 C2 host in LinkAnalyzer and VpnConfigRules
        {
            LinkAnalyzer.Result lr = LinkAnalyzer.analyze("http://103.77.224.22/Received.php", "", list);
            VpnConfigRules.Result vr = VpnConfigRules.analyze(
                "vless://00000000-0000-0000-0000-000000000000@159.223.209.173:443?security=tls", list
            );
            boolean hit = lr.verdict == LinkAnalyzer.Verdict.KNOWN_DANGER
                && vr.verdict == VpnConfigRules.Verdict.HIGH_RISK;
            recordAttack("A24_MALICIOUS_IPV4_C2_LINK_AND_VPN", hit,
                "link=" + lr.verdict + ", vpn=" + vr.verdict);
        }

        // A25: Velora zero-width path URL + .yt / .skin TLDs + Dec 2026 lures
        {
            LinkAnalyzer.Result r1 = LinkAnalyzer.analyze("https://mcir.yt/g\u200B/app.apk", "", list);
            LinkAnalyzer.Result r2 = LinkAnalyzer.analyze("kooro.skin/botup/index.php", "", list);
            LinkAnalyzer.Result r3 = LinkAnalyzer.analyze("آگهی ترحیم: https://notice-fake.example.invalid/botup/index.php", "", list);
            boolean hit = r1.verdict == LinkAnalyzer.Verdict.KNOWN_DANGER
                && !r1.extractedUrls.isEmpty()
                && r2.verdict == LinkAnalyzer.Verdict.KNOWN_DANGER
                && !r2.extractedUrls.isEmpty()
                && r3.verdict != LinkAnalyzer.Verdict.UNVERIFIED;
            recordAttack("A25_VELORA_ZWSP_URL_AND_NEW_TLDS", hit,
                "r1=" + r1.verdict + "(" + r1.extractedUrls.size() + "), r2=" + r2.verdict + "(" + r2.extractedUrls.size() + "), r3=" + r3.verdict);
        }

        // A26: Dynamic DEX loader + anti-analysis cues in classes2.dex paired with RECEIVE_SMS + raw CD scan resilience
        {
            byte[] dynDex = makeDummyDex(
                90_000,
                "dalvik/system/DexClassLoader frida XposedBridge TracerPid"
            );
            File apk = new File(dir, "a26_dyn_anti_sms.apk");
            writeCraftedZip(apk, Arrays.asList(
                entry("AndroidManifest.xml", dummyManifest, 8, false),
                entry("classes.dex", stubDex, 8, false),
                entry("classes2.dex", dynDex, 8, true),
                entry("assets/state-filter.proto", makeRandomBytes(4096, 2601), 8, true)
            ), false);
            ApkStructureRules.ZipInspection z = ApkStructureRules.inspectApkZip(apk, true);
            String rawComp = ApkStructureRules.scanInternalKnownMalwareComponentsRaw(apk);
            boolean reviewCue = getBooleanMethod(z, "hasReviewOnlyPackerCue");
            AuditRules.Assessment a = callAssessWithExtras(
                Collections.singleton(AuditRules.PREFIX + "RECEIVE_SMS"),
                false, false, false, false, false, false, false, false, false, null,
                false, false, false, false, false, false, false, false,
                false, false, false, null, reviewCue
            );
            boolean hit = z.hasDynamicDexLoading && z.hasAntiAnalysisCues && reviewCue && a.tier == 2 && rawComp == null;
            recordAttack("A26_DYNAMIC_LOADER_ANTI_ANALYSIS_PLUS_SMS", hit,
                "dyn=" + z.hasDynamicDexLoading + ", anti=" + z.hasAntiAnalysisCues
                    + ", reviewCue=" + reviewCue + ", tier=" + a.tier + ", rawComp=" + rawComp);
        }
    }

    private static void runAllBenignDecoys(File dir) throws Exception {
        OfflineThreatList list = OfflineThreatList.bundledDefault();
        byte[] dummyManifest = "<manifest/>".getBytes(StandardCharsets.UTF_8);
        byte[] dummySo = makeRandomBytes(4096, 901);

        // B01: Delfan-style packed streaming app (libjiagu.so + 45 KB encrypted asset, ZERO sensitive perms)
        {
            File apk = new File(dir, "b01_delfan_benign.apk");
            writeStandardZip(apk, Arrays.asList(
                entry("AndroidManifest.xml", dummyManifest, 8, false),
                entry("classes.dex", makeDummyDex(90_000, "Lcom/movie/Stream;"), 8, false),
                entry("lib/arm64-v8a/libjiagu.so", dummySo, 8, false),
                entry("assets/stream.bin", makeRandomBytes(45_000, 902), 0, false)
            ));
            ApkStructureRules.ZipInspection z = ApkStructureRules.inspectApkZip(apk, true);
            boolean reviewCue = getBooleanMethod(z, "hasReviewOnlyPackerCue");
            AuditRules.Assessment a = callAssessWithExtras(
                Collections.<String>emptySet(),
                false, false, false, false, false, false, false, false, false, null,
                z.isHighRiskPackerOrTampering(), false, false, false, false, false, false, false,
                false, false, false, null, reviewCue
            );
            recordBenign("B01_DELFAN_STYLE_PACKED_BENIGN", !z.isHighRiskPackerOrTampering() && a.tier <= 1,
                "highRisk=" + z.isHighRiskPackerOrTampering() + ", tier=" + a.tier);
        }

        // B02: Google Play libpairipcore.so benign app
        {
            File apk = new File(dir, "b02_pairip_benign.apk");
            writeStandardZip(apk, Arrays.asList(
                entry("AndroidManifest.xml", dummyManifest, 8, false),
                entry("classes.dex", makeDummyDex(100_000, "Lcom/clean/Game;"), 8, false),
                entry("lib/arm64-v8a/libpairipcore.so", dummySo, 8, false)
            ));
            ApkStructureRules.ZipInspection z = ApkStructureRules.inspectApkZip(apk, true);
            boolean reviewCue = getBooleanMethod(z, "hasReviewOnlyPackerCue");
            recordBenign("B02_PLAY_PAIRIP_BENIGN", !z.isHighRiskPackerOrTampering() && !reviewCue,
                "highRisk=" + z.isHighRiskPackerOrTampering() + ", reviewCue=" + reviewCue);
        }

        // B03: Official YouTube / Telegram / Chrome / Google packages MUST NOT trigger cloaking
        {
            boolean ok = !invokePopularCloak("YouTube", "com.google.android.youtube")
                && !invokePopularCloak("Telegram", "org.telegram.messenger")
                && !invokePopularCloak("Google", "com.google.android.googlequicksearchbox")
                && !invokePopularCloak("Samsung Members", "com.samsung.android.voc")
                && !AuditRules.isChromeImpersonation("Chrome", "com.android.chrome");
            recordBenign("B03_REAL_YOUTUBE_CHROME_TELEGRAM", ok, "noFalseCloak=" + ok);
        }

        // B04: Normal email/calendar app with SyncAdapter and zero SMS/Accessibility perms -> tier 0
        {
            AuditRules.Assessment a = callAssessWithExtras(
                Collections.<String>emptySet(),
                false, false, false, false, false, false, false, false, false, null,
                false, false, false, false, false, false, false, false,
                false, true, false, null, false
            );
            recordBenign("B04_BENIGN_SYNCADAPTER_NO_SMS", a.tier == 0, "tier=" + a.tier);
        }

        // B05: Clean official Iranian & crypto exchange URLs -> UNVERIFIED with 0 evidence
        {
            LinkAnalyzer.Result r1 = LinkAnalyzer.analyze("https://bitpin.ir/login", "", list);
            LinkAnalyzer.Result r2 = LinkAnalyzer.analyze("https://tetherland.com", "", list);
            LinkAnalyzer.Result r3 = LinkAnalyzer.analyze("https://adliran.ir", "", list);
            boolean ok = r1.verdict == LinkAnalyzer.Verdict.UNVERIFIED && r1.evidence.isEmpty()
                && r2.verdict == LinkAnalyzer.Verdict.UNVERIFIED && r2.evidence.isEmpty()
                && r3.verdict == LinkAnalyzer.Verdict.UNVERIFIED && r3.evidence.isEmpty();
            recordBenign("B05_OFFICIAL_IR_AND_CRYPTO", ok,
                "bitpin=" + r1.evidence.size() + ", tether=" + r2.evidence.size() + ", adliran=" + r3.evidence.size());
        }

        // B06: Clean APK with valid PNG & TTF font
        {
            byte[] validPng = new byte[]{(byte) 0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 13, 'I', 'H', 'D', 'R'};
            byte[] validTtf = new byte[40_000];
            validTtf[1] = 0x01;
            File apk = new File(dir, "b06_clean.apk");
            writeStandardZip(apk, Arrays.asList(
                entry("AndroidManifest.xml", dummyManifest, 8, false),
                entry("classes.dex", makeDummyDex(95_000, "Lcom/clean/App;"), 8, false),
                entry("assets/logo.png", validPng, 0, false),
                entry("assets/font.ttf", validTtf, 0, false)
            ));
            ApkStructureRules.ZipInspection z = ApkStructureRules.inspectApkZip(apk, true);
            recordBenign("B06_CLEAN_APK", !z.isHighRiskPackerOrTampering() && !getBooleanMethod(z, "hasReviewOnlyPackerCue"),
                "highRisk=" + z.isHighRiskPackerOrTampering());
        }

        // B07: Clean multidex app with small classes.dex (18 KB) + large classes2.dex (400 KB) + valid ELF .so
        {
            byte[] validElf = new byte[16_000];
            validElf[0] = 0x7F; validElf[1] = 'E'; validElf[2] = 'L'; validElf[3] = 'F';
            File apk = new File(dir, "b07_clean_multidex.apk");
            writeStandardZip(apk, Arrays.asList(
                entry("AndroidManifest.xml", dummyManifest, 8, false),
                entry("classes.dex", makeDummyDex(18_000, "Lcom/clean/Init;"), 8, false),
                entry("classes2.dex", makeDummyDex(400_000, "Lcom/clean/Features;"), 8, false),
                entry("lib/arm64-v8a/libapp.so", validElf, 8, false)
            ));
            ApkStructureRules.ZipInspection z = ApkStructureRules.inspectApkZip(apk, true);
            boolean ok = !z.hasTinyDexPacker() && !z.hasSmallStubDex() && !z.isHighRiskPackerOrTampering();
            recordBenign("B07_CLEAN_MULTIDEX_APP_SMALL_DEX1", ok,
                "totalDex=" + z.classesDexSize + ", tiny=" + z.hasTinyDexPacker() + ", highRisk=" + z.isHighRiskPackerOrTampering());
        }

        // B08: Clean banking app with anti-Frida + DexClassLoader + zero sensitive perms, AND official baambank.ir
        {
            byte[] bankDex = makeDummyDex(95_000, "dalvik/system/DexClassLoader isDebuggerConnected frida");
            File apk = new File(dir, "b08_clean_bank.apk");
            writeStandardZip(apk, Arrays.asList(
                entry("AndroidManifest.xml", dummyManifest, 8, false),
                entry("classes.dex", bankDex, 8, false)
            ));
            ApkStructureRules.ZipInspection z = ApkStructureRules.inspectApkZip(apk, true);
            boolean reviewCue = getBooleanMethod(z, "hasReviewOnlyPackerCue");
            AuditRules.Assessment a = callAssessWithExtras(
                Collections.<String>emptySet(),
                false, false, false, false, false, false, false, false, false, null,
                z.isHighRiskPackerOrTampering(), false, false, false, false, false, false, false,
                false, false, false, null, reviewCue
            );
            LinkAnalyzer.Result baam = LinkAnalyzer.analyze("https://baambank.ir/login", "", list);
            boolean ok = !z.isHighRiskPackerOrTampering() && a.tier < 2
                && VerifiedServices.findOwnerByHost("baambank.ir") != null
                && baam.verdict == LinkAnalyzer.Verdict.UNVERIFIED && baam.evidence.isEmpty();
            recordBenign("B08_CLEAN_BANK_WITH_ANTI_FRIDA_AND_BAAMBANK", ok,
                "highRisk=" + z.isHighRiskPackerOrTampering() + ", tier=" + a.tier + ", baamEvidence=" + baam.evidence.size());
        }

        // B09: Android ART Baseline Profile (pro\0 magic, high entropy) + Juspay .jsa -> MUST NOT false-positive
        {
            byte[] prof = makeRandomBytes(60_000, 909);
            prof[0] = 'p'; prof[1] = 'r'; prof[2] = 'o'; prof[3] = 0;
            File apk = new File(dir, "b09_art_prof_juspay.apk");
            writeStandardZip(apk, Arrays.asList(
                entry("AndroidManifest.xml", dummyManifest, 8, false),
                entry("classes.dex", makeDummyDex(120_000, "Lcom/store/App;"), 8, false),
                entry("assets/dexopt/baseline.prof", prof, 0, false),
                entry("assets/juspay/payments/in.juspay.godel/v1-acs.jsa", makeRandomBytes(48_000, 910), 0, false)
            ));
            ApkStructureRules.ZipInspection z = ApkStructureRules.inspectApkZip(apk, true);
            boolean reviewCue = getBooleanMethod(z, "hasReviewOnlyPackerCue");
            recordBenign("B09_ART_BASELINE_PROFILE_BENIGN", !z.isHighRiskPackerOrTampering() && !reviewCue,
                "highRisk=" + z.isHighRiskPackerOrTampering() + ", reviewCue=" + reviewCue + ", smallEnc=" + z.smallEncryptedAsset);
        }

        // B10: Full-size apps with Meta Audience Network classes.dex & Google Chimera APK -> MUST NOT false-positive
        {
            File apk1 = new File(dir, "b10a_meta_audience.apk");
            writeStandardZip(apk1, Arrays.asList(
                entry("AndroidManifest.xml", dummyManifest, 8, false),
                entry("classes.dex", makeDummyDex(1_200_000, "Lcom/game/Main;"), 8, false),
                entry("assets/audience_network/classes.dex", makeDummyDex(24_000, "Lcom/facebook/ads/"), 8, false)
            ));
            ApkStructureRules.ZipInspection z1 = ApkStructureRules.inspectApkZip(apk1, true);

            File apk2 = new File(dir, "b10b_google_chimera.apk");
            writeStandardZip(apk2, Arrays.asList(
                entry("AndroidManifest.xml", dummyManifest, 8, false),
                entry("classes.dex", makeDummyDex(1_200_000, "Lcom/google/android/play/"), 8, false),
                entry("assets/chimera-modules/pgs_release.apk", makeRandomBytes(24_000, 911), 0, false)
            ));
            ApkStructureRules.ZipInspection z2 = ApkStructureRules.inspectApkZip(apk2, true);
            boolean ok = !z1.isHighRiskPackerOrTampering() && !z2.isHighRiskPackerOrTampering();
            recordBenign("B10_META_AUDIENCE_AND_CHIMERA_BENIGN", ok,
                "metaDropper=" + z1.embeddedDropperAsset + ", chimeraDropper=" + z2.embeddedDropperAsset);
        }

        // B11: Anti-evasion — random encrypted payload disguised as baseline.prof WITHOUT pro\0 magic MUST still be caught
        {
            File apk = new File(dir, "b11_fake_prof_stub.apk");
            writeStandardZip(apk, Arrays.asList(
                entry("AndroidManifest.xml", dummyManifest, 8, false),
                entry("classes.dex", makeDummyDex(22_000, "Lcom/stub/Loader;"), 8, false),
                entry("lib/arm64-v8a/libloader.so", makeRandomBytes(4096, 912), 8, false),
                entry("assets/dexopt/baseline.prof", makeRandomBytes(48_000, 913), 0, false)
            ));
            ApkStructureRules.ZipInspection z = ApkStructureRules.inspectApkZip(apk, true);
            recordBenign("B11_FAKE_PROF_STILL_CAUGHT", z.isHighRiskPackerOrTampering(),
                "highRisk=" + z.isHighRiskPackerOrTampering() + ", smallEnc=" + z.smallEncryptedAsset);
        }
    }

    // ---- Reflection helpers so this exact file compiles cleanly on BOTH v1.4.0 (baseline) and v1.5.0 (verify) ----

    private static boolean containsConfigHint(ApkStructureRules.ZipInspection z, String expected) {
        String c1 = getFieldString(z, "veloraDecryptedC2");
        String c2 = getFieldString(z, "veloraDecryptedVpnC2");
        String expDefanged = expected.replace(".", "[.]");
        return (c1 != null && (c1.contains(expected) || c1.contains(expDefanged)))
            || (c2 != null && (c2.contains(expected) || c2.contains(expDefanged)));
    }

    private static String safeExtra(ApkStructureRules.ZipInspection z) {
        return "c2=" + getFieldString(z, "veloraDecryptedC2")
            + ", vpnC2=" + getFieldString(z, "veloraDecryptedVpnC2");
    }

    private static boolean hasOverlapFlag(ApkStructureRules.ZipInspection z) {
        try {
            return ApkStructureRules.ZipInspection.class.getField("zipOverlapTrick").getBoolean(z);
        } catch (Exception ignored) {
            return false;
        }
    }

    private static boolean hasSignatureKillerFlag(ApkStructureRules.ZipInspection z) {
        return getFieldString(z, "signatureKillerEntry") != null;
    }

    private static boolean hasXorPayloadFlag(ApkStructureRules.ZipInspection z) {
        return getFieldString(z, "xorPayloadAsset") != null;
    }

    private static boolean hasFirebaseFlag(ApkStructureRules.ZipInspection z, String needle) {
        String fb = getFieldString(z, "maliciousFirebaseProject");
        return fb != null && fb.contains(needle);
    }

    private static String getFieldString(Object obj, String name) {
        try {
            Object v = obj.getClass().getField(name).get(obj);
            return v == null ? null : String.valueOf(v);
        } catch (Exception ignored) {
            return null;
        }
    }

    private static boolean getBooleanMethod(Object obj, String name) {
        try {
            return Boolean.TRUE.equals(obj.getClass().getMethod(name).invoke(obj));
        } catch (Exception ignored) {
            return false;
        }
    }

    private static boolean invokePopularCloak(String label, String pkg) {
        try {
            Object res = AuditRules.class.getMethod("isPopularAppCloaking", String.class, String.class)
                .invoke(null, label, pkg);
            return Boolean.TRUE.equals(res) || (res instanceof String && !((String) res).isEmpty());
        } catch (Exception ignored) {
            return false;
        }
    }

    private static AuditRules.Assessment callAssessWithExtras(
        Set<String> granted,
        boolean accessibilityActive,
        boolean deviceAdminActive,
        boolean overlayDeclared,
        boolean installerDeclared,
        boolean hiddenLauncherIcon,
        boolean suspiciousNameChars,
        boolean separImpersonation,
        boolean chromeImpersonation,
        boolean knownMalwareMatch,
        String knownMalwareDetail,
        boolean suspiciousPackerOrTampering,
        boolean notificationListenerActive,
        boolean notificationListenerDeclared,
        boolean systemAppImpersonation,
        boolean accessibilityDeclared,
        boolean phishingWebApk,
        boolean vpnServiceDeclared,
        boolean nfcHceDeclared,
        boolean popularAppCloak,
        boolean syncAdapterPersistence,
        boolean multiLauncherAliasCloak,
        String structuralMalwareDetail,
        boolean reviewOnlyPackerCue
    ) {
        try {
            return (AuditRules.Assessment) AuditRules.class.getMethod(
                "assess",
                Set.class, boolean.class, boolean.class, boolean.class, boolean.class,
                boolean.class, boolean.class, boolean.class, boolean.class, boolean.class,
                String.class, boolean.class, boolean.class, boolean.class, boolean.class,
                boolean.class, boolean.class, boolean.class, boolean.class, BankAppVerifier.Result.class,
                boolean.class, boolean.class, boolean.class, String.class, boolean.class
            ).invoke(
                null, granted, accessibilityActive, deviceAdminActive, overlayDeclared, installerDeclared,
                hiddenLauncherIcon, suspiciousNameChars, separImpersonation, chromeImpersonation, knownMalwareMatch,
                knownMalwareDetail, suspiciousPackerOrTampering, notificationListenerActive, notificationListenerDeclared,
                systemAppImpersonation, accessibilityDeclared, phishingWebApk, vpnServiceDeclared, nfcHceDeclared,
                null, popularAppCloak, syncAdapterPersistence, multiLauncherAliasCloak, structuralMalwareDetail,
                reviewOnlyPackerCue
            );
        } catch (Exception ignored) {
            return AuditRules.assess(
                granted, accessibilityActive, deviceAdminActive, overlayDeclared, installerDeclared,
                hiddenLauncherIcon, suspiciousNameChars, separImpersonation, chromeImpersonation, knownMalwareMatch,
                knownMalwareDetail, suspiciousPackerOrTampering, notificationListenerActive, notificationListenerDeclared,
                systemAppImpersonation, accessibilityDeclared, phishingWebApk, vpnServiceDeclared, nfcHceDeclared, null
            );
        }
    }

    private static boolean hasEvidenceContaining(LinkAnalyzer.Result r, String a, String b) {
        for (LinkAnalyzer.Evidence ev : r.evidence) {
            String hay = (ev.titleFa + " " + ev.detailFa).toLowerCase(Locale.ROOT);
            if (hay.contains(a.toLowerCase(Locale.ROOT)) || hay.contains(b.toLowerCase(Locale.ROOT))) {
                return true;
            }
        }
        return false;
    }

    private static void recordAttack(String id, boolean detected, String info) {
        if (detected) {
            attacksDetected++;
            System.out.println("[DETECTED] " + id + " :: " + info);
        } else {
            attacksMissed++;
            System.out.println("[MISSED  ] " + id + " :: " + info);
        }
    }

    private static void recordBenign(String id, boolean ok, String info) {
        if (ok) {
            benignPassed++;
            System.out.println("[CLEAN_OK] " + id + " :: " + info);
        } else {
            falsePositives++;
            System.out.println("[FALSE_FP] " + id + " :: " + info);
        }
    }

    // ---- Harmless synthetic ZIP / DEX / Velora AES-256-CTR builders ----

    private static final class ZipSpec {
        final String name;
        final byte[] data;
        final int method;
        final boolean fakeEnc;

        ZipSpec(String name, byte[] data, int method, boolean fakeEnc) {
            this.name = name;
            this.data = data;
            this.method = method;
            this.fakeEnc = fakeEnc;
        }
    }

    private static ZipSpec entry(String name, byte[] data, int method, boolean fakeEnc) {
        return new ZipSpec(name, data, method, fakeEnc);
    }

    private static void writeStandardZip(File out, java.util.List<ZipSpec> specs) throws IOException {
        writeCraftedZip(out, specs, false);
    }

    private static void writeCraftedZip(File out, java.util.List<ZipSpec> specs, boolean createOverlap) throws IOException {
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        ByteArrayOutputStream cd = new ByteArrayOutputStream();
        long[] localOffsets = new long[specs.size()];
        long[] compSizes = new long[specs.size()];
        long[] crcs = new long[specs.size()];
        byte[][] payloads = new byte[specs.size()][];

        for (int i = 0; i < specs.size(); i++) {
            ZipSpec s = specs.get(i);
            CRC32 crc = new CRC32();
            crc.update(s.data);
            crcs[i] = crc.getValue();
            if (s.method == 8) {
                Deflater def = new Deflater(Deflater.DEFAULT_COMPRESSION, true);
                def.setInput(s.data);
                def.finish();
                ByteArrayOutputStream comp = new ByteArrayOutputStream();
                byte[] buf = new byte[4096];
                while (!def.finished()) {
                    int n = def.deflate(buf);
                    comp.write(buf, 0, n);
                }
                def.end();
                payloads[i] = comp.toByteArray();
            } else {
                payloads[i] = s.data;
            }
            compSizes[i] = payloads[i].length;
        }

        for (int i = 0; i < specs.size(); i++) {
            ZipSpec s = specs.get(i);
            byte[] nameBytes = s.name.getBytes(StandardCharsets.UTF_8);
            int gpFlag = s.fakeEnc ? 0x0001 : 0x0000;
            if (createOverlap && i == 1 && body.size() > 64) {
                // Intentionally point CD offset of entry #2 inside entry #1's data range
                localOffsets[i] = localOffsets[0] + 64;
            } else {
                localOffsets[i] = body.size();
            }
            writeIntLE(body, 0x04034b50);
            writeShortLE(body, 20);
            writeShortLE(body, gpFlag);
            writeShortLE(body, s.method);
            writeShortLE(body, 0);
            writeShortLE(body, 0);
            writeIntLE(body, (int) crcs[i]);
            writeIntLE(body, (int) compSizes[i]);
            writeIntLE(body, s.data.length);
            writeShortLE(body, nameBytes.length);
            writeShortLE(body, 0);
            body.write(nameBytes);
            body.write(payloads[i]);

            writeIntLE(cd, 0x02014b50);
            writeShortLE(cd, 20);
            writeShortLE(cd, 20);
            writeShortLE(cd, gpFlag);
            writeShortLE(cd, s.method);
            writeShortLE(cd, 0);
            writeShortLE(cd, 0);
            writeIntLE(cd, (int) crcs[i]);
            writeIntLE(cd, (int) compSizes[i]);
            writeIntLE(cd, s.data.length);
            writeShortLE(cd, nameBytes.length);
            writeShortLE(cd, 0);
            writeShortLE(cd, 0);
            writeShortLE(cd, 0);
            writeShortLE(cd, 0);
            writeIntLE(cd, 0);
            writeIntLE(cd, (int) localOffsets[i]);
            cd.write(nameBytes);
        }

        int cdOffset = body.size();
        byte[] cdBytes = cd.toByteArray();
        ByteArrayOutputStream eocd = new ByteArrayOutputStream();
        writeIntLE(eocd, 0x06054b50);
        writeShortLE(eocd, 0);
        writeShortLE(eocd, 0);
        writeShortLE(eocd, specs.size());
        writeShortLE(eocd, specs.size());
        writeIntLE(eocd, cdBytes.length);
        writeIntLE(eocd, cdOffset);
        writeShortLE(eocd, 0);

        try (FileOutputStream fos = new FileOutputStream(out)) {
            fos.write(body.toByteArray());
            fos.write(cdBytes);
            fos.write(eocd.toByteArray());
        }
    }

    private static byte[] makeDummyDex(int totalSize, String marker) {
        byte[] b = new byte[totalSize];
        byte[] magic = new byte[]{'d', 'e', 'x', '\n', '0', '3', '5', 0};
        System.arraycopy(magic, 0, b, 0, magic.length);
        byte[] m = marker.getBytes(StandardCharsets.UTF_8);
        System.arraycopy(m, 0, b, Math.min(0x70, totalSize - m.length), Math.min(m.length, totalSize - 0x70));
        return b;
    }

    private static byte[] makeRandomBytes(int len, long seed) {
        byte[] b = new byte[len];
        new Random(seed).nextBytes(b);
        return b;
    }

    private static byte[] xorBytes(byte[] src, int key) {
        byte[] out = new byte[src.length];
        for (int i = 0; i < src.length; i++) {
            out[i] = (byte) ((src[i] & 0xFF) ^ key);
        }
        return out;
    }

    private static byte[] veloraEncryptB64(String plain) throws Exception {
        Cipher c = Cipher.getInstance("AES/CTR/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(VELORA_KEY, "AES"), new IvParameterSpec(VELORA_NONCE));
        byte[] enc = c.doFinal(plain.getBytes(StandardCharsets.UTF_8));
        return Base64.getEncoder().encode(enc);
    }

    private static byte[] hexToBytes(String hex) {
        byte[] out = new byte[hex.length() / 2];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) Integer.parseInt(hex.substring(i * 2, i * 2 + 2), 16);
        }
        return out;
    }

    private static void writeShortLE(ByteArrayOutputStream o, int v) {
        o.write(v & 0xFF);
        o.write((v >> 8) & 0xFF);
    }

    private static void writeIntLE(ByteArrayOutputStream o, int v) {
        o.write(v & 0xFF);
        o.write((v >> 8) & 0xFF);
        o.write((v >> 16) & 0xFF);
        o.write((v >> 24) & 0xFF);
    }

    private static void deleteRecursive(File f) {
        if (f == null || !f.exists()) return;
        if (f.isDirectory()) {
            File[] kids = f.listFiles();
            if (kids != null) {
                for (File k : kids) deleteRecursive(k);
            }
        }
        //noinspection ResultOfMethodCallIgnored
        f.delete();
    }
}
