package ir.separ.android.core;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Pure-Java Iranian Banking & Payment App Authenticity & Impersonation Verifier (P0.1).
 *
 * Strict Authenticity Policy:
 * 1. Separates cryptographic authenticity (`AuthStatus`) from behavioral risk (`behavioralAlerts`).
 * 2. `VERIFIED_PINNED` requires BOTH an EXACT official package match AND a verified signing certificate
 *    match against an independently curated reference (from registry or signed `.sepr` `bankcert`).
 *    Package prefixes, app name, icon, or store installer NEVER grant verified status.
 * 3. Supports full multi-signer verification (`currentSigners`) AND Android API 28+ key-rotation
 *    history (`signerHistory`) via `SigningInfo`, and explicitly reports API < 28 / unreadable cert limitations.
 * 4. Local first-seen certificate pinning (TOFU) is ONLY a local change baseline — on mismatch it flags
 *    `SIGNATURE_MISMATCH` and NEVER auto-overwrites the previous local baseline.
 */
public final class BankAppVerifier {

    public enum Status {
        NOT_BANKING_APP("غیربانکی", false),
        OFFICIAL_MATCH("مرجع امضای رسمی ثبت نشده (شناسه بسته شناخته‌شده · مقایسهٔ محلی فعال)", false),
        OFFICIAL_CERT_PINNED("اصالت امضای دیجیتال برنامهٔ بانکی تأیید شد", false),
        VERIFICATION_UNAVAILABLE("بررسی امضای دیجیتال کامل نشد", false),
        IMPERSONATION_FAKE_PACKAGE("نشانه‌های جعل مشاهده شد (شناسه بسته غیررسمی)", true),
        TAMPERED_SIGNING_CERT("ناهماهنگی یا دستکاری در امضای دیجیتال مشاهده شد", true),
        SUSPICIOUS_BANK_PERMISSIONS("خطر رفتاری: دسترسی‌های غیرعادی در برنامهٔ بانکی", true);

        public final String labelFa;
        public final boolean isHighRisk;

        Status(String labelFa, boolean isHighRisk) {
            this.labelFa = labelFa;
            this.isHighRisk = isHighRisk;
        }
    }

    public static final class SigningEvidence {
        /** Normalized 64-hex SHA-256 digests of ALL active APK content signers (never just sigs[0]). */
        public final Set<String> currentSigners;
        /** Normalized 64-hex SHA-256 digests from SigningInfo.getSigningCertificateHistory() on API 28+. */
        public final Set<String> signerHistory;
        public final String primarySubjectDn;
        public final boolean suspiciousPackerCert;
        public final boolean signatureAvailable;
        public final boolean rotationHistorySupported;

        public SigningEvidence(
            Set<String> currentSigners,
            Set<String> signerHistory,
            String primarySubjectDn,
            boolean suspiciousPackerCert,
            boolean signatureAvailable,
            boolean rotationHistorySupported
        ) {
            this.currentSigners = normalizeHexSet(currentSigners);
            this.signerHistory = normalizeHexSet(signerHistory);
            this.primarySubjectDn = primarySubjectDn;
            this.suspiciousPackerCert = suspiciousPackerCert;
            this.signatureAvailable = signatureAvailable && !this.currentSigners.isEmpty();
            this.rotationHistorySupported = rotationHistorySupported;
        }

        public String primarySha256() {
            return currentSigners.isEmpty() ? "" : currentSigners.iterator().next();
        }

        /** Canonical sorted comma-separated signer set for TOFU local baseline comparison. */
        public String canonicalSignerSet() {
            if (currentSigners.isEmpty()) return "";
            List<String> sorted = new ArrayList<>(currentSigners);
            Collections.sort(sorted);
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < sorted.size(); i++) {
                if (i > 0) sb.append(',');
                sb.append(sorted.get(i));
            }
            return sb.toString();
        }

        private static Set<String> normalizeHexSet(Set<String> raw) {
            Set<String> out = new LinkedHashSet<>();
            if (raw != null) {
                for (String s : raw) {
                    String h = ApkStructureRules.normalizeHex(s);
                    if (h.length() == 64) out.add(h);
                }
            }
            return Collections.unmodifiableSet(out);
        }
    }

    public static final class BankProfile {
        public final String id;
        public final String displayNameFa;
        public final List<String> labelTokens;
        public final List<String> officialPackages;
        public final List<String> pinnedCertSha256s;

        BankProfile(
            String id,
            String displayNameFa,
            List<String> labelTokens,
            List<String> officialPackages,
            List<String> pinnedCertSha256s
        ) {
            this.id = id;
            this.displayNameFa = displayNameFa;
            this.labelTokens = Collections.unmodifiableList(labelTokens);
            this.officialPackages = Collections.unmodifiableList(officialPackages);
            this.pinnedCertSha256s = Collections.unmodifiableList(pinnedCertSha256s);
        }

        /** Exact package match ONLY — package prefixes never confer authenticity. */
        boolean matchesExactOfficialPackage(String pkg) {
            if (pkg == null || pkg.isEmpty()) return false;
            String lower = pkg.toLowerCase(Locale.ROOT).trim();
            for (String exact : officialPackages) {
                if (lower.equals(exact)) return true;
            }
            return false;
        }
    }

    public static final class Result {
        public final Status status;
        public final BankProfile matchedBank;
        public final String detailFa;
        public final String certSha256;
        public final String canonicalSignerSet;
        public final List<String> behavioralWarnings;
        public final String coverageNoteFa;
        public final boolean rotatedSignerAccepted;

        Result(
            Status status,
            BankProfile matchedBank,
            String detailFa,
            String certSha256,
            String canonicalSignerSet,
            List<String> behavioralWarnings,
            String coverageNoteFa,
            boolean rotatedSignerAccepted
        ) {
            this.status = status;
            this.matchedBank = matchedBank;
            this.detailFa = detailFa;
            this.certSha256 = certSha256;
            this.canonicalSignerSet = canonicalSignerSet == null ? "" : canonicalSignerSet;
            this.behavioralWarnings = Collections.unmodifiableList(
                behavioralWarnings == null ? Collections.<String>emptyList() : new ArrayList<>(behavioralWarnings)
            );
            this.coverageNoteFa = coverageNoteFa;
            this.rotatedSignerAccepted = rotatedSignerAccepted;
        }

        public boolean hasBehavioralRisk() {
            return !behavioralWarnings.isEmpty();
        }
    }

    private static final List<BankProfile> PROFILES = Collections.unmodifiableList(Arrays.asList(
        new BankProfile(
            "bmi",
            "بانک ملی ایران (بام)",
            Arrays.asList("بانک ملی", "بام ملی", "همراه بانک ملی", "همراه بام", "bank melli", "bmi bam"),
            Arrays.asList("ir.bmi.bam", "ir.bmi.mobibank", "ir.sadad.bankmelli", "ir.bmi.bam.android", "com.bmi.mobilebank"),
            Collections.<String>emptyList()
        ),
        new BankProfile(
            "mellat",
            "بانک ملت",
            Arrays.asList("بانک ملت", "همراه بانک ملت", "همراه پلاس ملت", "پیشخوان ملت", "bank mellat", "mellat bank"),
            Arrays.asList("com.pmb.mobile", "com.bankmellat.mobilebank", "com.mellat.mobilebank", "ir.bankmellat.pishkhan", "com.behpardakht.mellat"),
            Collections.<String>emptyList()
        ),
        new BankProfile(
            "saderat",
            "بانک صادرات ایران (سپینو)",
            Arrays.asList("بانک صادرات", "همراه بانک صادرات", "سپینو", "bank saderat", "sepino"),
            Arrays.asList("com.saderat.mobilebank", "ir.bsi.mobilebank", "ir.bsi.sepino", "com.bsi.hamrahbank"),
            Collections.<String>emptyList()
        ),
        new BankProfile(
            "tejarat",
            "بانک تجارت (باجت)",
            Arrays.asList("بانک تجارت", "همراه بانک تجارت", "باجت", "tejarat bank", "bajet"),
            Arrays.asList("ir.tejaratbank.tata.mobile.android.tejarat", "ir.tejaratbank.mobilebank", "ir.tejaratbank.bajet"),
            Collections.<String>emptyList()
        ),
        new BankProfile(
            "sepah",
            "بانک سپه (امیدبانک)",
            Arrays.asList("بانک سپه", "همراه بانک سپه", "امیدبانک", "امید بانک", "bank sepah", "omidbank"),
            Arrays.asList("ir.banksepah.mobilebank", "com.banksepah.mobile", "ir.banksepah.omidbank", "ir.sepah.mobilebank"),
            Collections.<String>emptyList()
        ),
        new BankProfile(
            "blubank",
            "بلوبانک / بانک سامان",
            Arrays.asList("بلوبانک", "بلو بانک", "بلوجونیور", "بلو جونیور", "بانک سامان", "همراه بانک سامان", "blubank", "saman bank"),
            Arrays.asList("com.samanpr.blu", "com.samanpr.blujr", "com.samanbank.mobilebank", "ir.sb24.mobilebank", "com.sep.mobilebank"),
            Collections.<String>emptyList()
        ),
        new BankProfile(
            "pasargad",
            "بانک پاسارگاد / ویپاد",
            Arrays.asList("بانک پاسارگاد", "همراه بانک پاسارگاد", "ویپاد", "wepod", "pasargad bank"),
            Arrays.asList("com.bpi.mobilebank", "ir.bpi.wepod", "com.dotin.wepod", "ir.pasargad.mobilebank", "com.fanap.bpi"),
            Collections.<String>emptyList()
        ),
        new BankProfile(
            "parsian",
            "بانک پارسیان",
            Arrays.asList("بانک پارسیان", "همراه بانک پارسیان", "پارسیان من", "parsian bank"),
            Arrays.asList("com.parsian.mobilebank", "ir.parsian.mobilebank", "ir.pec.parsianman", "com.parsianbank.mobile"),
            Collections.<String>emptyList()
        ),
        new BankProfile(
            "keshavarzi",
            "بانک کشاورزی",
            Arrays.asList("بانک کشاورزی", "همراه بانک کشاورزی", "باران کشاورزی"),
            Arrays.asList("ir.bki.mobilebank", "com.bki.mobilebank"),
            Collections.<String>emptyList()
        ),
        new BankProfile(
            "maskan",
            "بانک مسکن",
            Arrays.asList("بانک مسکن", "همراه بانک مسکن"),
            Arrays.asList("ir.maskan.mobilebank", "com.bankmaskan.mobilebank", "ir.bankmaskan.mobilebank"),
            Collections.<String>emptyList()
        ),
        new BankProfile(
            "refah",
            "بانک رفاه کارگران",
            Arrays.asList("بانک رفاه", "همراه بانک رفاه", "فرارفاه"),
            Arrays.asList("ir.refahbank.mobilebank", "com.refah.mobilebank", "ir.refah.mobilebank"),
            Collections.<String>emptyList()
        ),
        new BankProfile(
            "shahr",
            "بانک شهر (همراه شهر)",
            Arrays.asList("بانک شهر", "همراه شهر", "همراه بانک شهر"),
            Arrays.asList("ir.shahrbank.mobilebank", "ir.shahr.hamrahshahr", "com.shahr.mobilebank"),
            Collections.<String>emptyList()
        ),
        new BankProfile(
            "mehreiran",
            "بانک قرض‌الحسنه مهر ایران",
            Arrays.asList("بانک مهر ایران", "مهر ایران", "همراه بانک مهر", "کیوبانک", "qbank"),
            Arrays.asList("ir.qmb.mobilebank", "ir.qmb.qbank", "com.qmb.mobilebank"),
            Collections.<String>emptyList()
        ),
        new BankProfile(
            "resalat",
            "بانک قرض‌الحسنه رسالت",
            Arrays.asList("بانک رسالت", "همراه بانک رسالت", "آی‌کاپ رسالت", "آی کاپ"),
            Arrays.asList("ir.rqbank.mobilebank", "ir.rqb.icap", "com.rqbank.mobile"),
            Collections.<String>emptyList()
        ),
        new BankProfile(
            "ayandeh",
            "بانک آینده (آبانک)",
            Arrays.asList("بانک آینده", "آبانک", "همراه بانک آینده", "کیلید آینده"),
            Arrays.asList("ir.ayandeh.mobilebank", "ir.ba24.abank", "ir.ayandeh.kilid"),
            Collections.<String>emptyList()
        ),
        new BankProfile(
            "enbank",
            "بانک اقتصاد نوین",
            Arrays.asList("اقتصاد نوین", "بانک اقتصاد نوین", "همراه نوین"),
            Arrays.asList("ir.enbank.mobilebank", "com.enbank.mobilebank"),
            Collections.<String>emptyList()
        ),
        new BankProfile(
            "sinabank",
            "بانک سینا",
            Arrays.asList("بانک سینا", "همراه بانک سینا"),
            Arrays.asList("ir.sinabank.mobilebank", "com.sinabank.mobile"),
            Collections.<String>emptyList()
        ),
        new BankProfile(
            "postbank",
            "پست بانک ایران",
            Arrays.asList("پست بانک", "همراه پست بانک"),
            Arrays.asList("ir.postbank.mobilebank", "com.postbank.mobile"),
            Collections.<String>emptyList()
        ),
        new BankProfile(
            "asanpardakht",
            "آپ (آسان پرداخت)",
            Arrays.asList("آسان پرداخت", "اپلیکیشن آپ", "asan pardakht"),
            Arrays.asList("com.sibche.aspardproject.app", "ir.asanpardakht.android"),
            Collections.<String>emptyList()
        ),
        new BankProfile(
            "digipay",
            "دیجی‌پی",
            Arrays.asList("دیجی‌پی", "دیجی پی", "digipay"),
            Arrays.asList("com.mydigipay.app", "com.digipay.app"),
            Collections.<String>emptyList()
        ),
        new BankProfile(
            "snapppay",
            "اسنپ‌پی",
            Arrays.asList("اسنپ‌پی", "اسنپ پی", "snapppay"),
            Arrays.asList("ir.snapppay.app", "cab.snapp.passenger"),
            Collections.<String>emptyList()
        )
    ));

    private BankAppVerifier() {}

    public static List<BankProfile> allProfiles() {
        return PROFILES;
    }

    public static boolean isDebugOrUntrustedCertSubject(String subjectDn) {
        if (subjectDn == null || subjectDn.trim().isEmpty()) return false;
        String lower = subjectDn.toLowerCase(Locale.ROOT);
        return lower.contains("android debug")
            || lower.contains("cn=testkey")
            || lower.contains("ou=testkey")
            || lower.contains("mt manager")
            || lower.contains("apk editor")
            || lower.contains("lucky patcher")
            || lower.contains("np manager");
    }

    /** Convenience overload for single-signer callers & legacy unit tests. */
    public static Result verify(
        String rawLabel,
        String packageName,
        String certSha256,
        String certSubjectDn,
        boolean suspiciousPackerCert,
        String previouslyPinnedCertSha256,
        Set<String> permissions,
        boolean hasAccessibility,
        boolean hasDeviceAdmin,
        boolean hasInstaller
    ) {
        return verify(
            rawLabel, packageName, certSha256, certSubjectDn, suspiciousPackerCert,
            previouslyPinnedCertSha256, Collections.<String>emptyList(),
            permissions, hasAccessibility, hasDeviceAdmin, hasInstaller
        );
    }

    public static Result verify(
        String rawLabel,
        String packageName,
        String certSha256,
        String certSubjectDn,
        boolean suspiciousPackerCert,
        String previouslyPinnedCertSha256,
        List<String> signedBundlePinnedCerts,
        Set<String> permissions,
        boolean hasAccessibility,
        boolean hasDeviceAdmin,
        boolean hasInstaller
    ) {
        String norm = ApkStructureRules.normalizeHex(certSha256);
        Set<String> single = norm.length() == 64 ? Collections.singleton(norm) : Collections.<String>emptySet();
        SigningEvidence ev = new SigningEvidence(single, single, certSubjectDn, suspiciousPackerCert, !single.isEmpty(), true);
        return verifyWithSigningEvidence(
            rawLabel, packageName, ev, previouslyPinnedCertSha256, signedBundlePinnedCerts,
            permissions, hasAccessibility, hasDeviceAdmin, hasInstaller
        );
    }

    /**
     * Full P0.1 verification using complete multi-signer set and API 28+ SigningInfo rotation history.
     * Both Installed Apps Auditor and APK Inspector call this exact same method so results match identically.
     */
    public static Result verifyWithSigningEvidence(
        String rawLabel,
        String packageName,
        SigningEvidence signing,
        String previouslyPinnedBaseline,
        List<String> signedBundlePinnedCerts,
        Set<String> permissions,
        boolean hasAccessibility,
        boolean hasDeviceAdmin,
        boolean hasInstaller
    ) {
        String pkg = packageName == null ? "" : packageName.trim();
        String normPrimary = signing == null ? "" : signing.primarySha256();
        String canonicalSet = signing == null ? "" : signing.canonicalSignerSet();

        BankProfile byPkg = matchByExactOfficialPackage(pkg);
        BankProfile byLabel = matchByLabel(rawLabel);

        if (byPkg == null && byLabel == null) {
            return new Result(Status.NOT_BANKING_APP, null, null, normPrimary, canonicalSet, null, null, false);
        }

        // Compute independent behavioral risk warnings first
        List<String> behavioral = collectBehavioralWarnings(permissions, hasAccessibility, hasDeviceAdmin, hasInstaller);
        String coverageNote = (signing != null && !signing.rotationHistorySupported)
            ? "در اندروید ۷ و پایین‌تر، بررسی سابقهٔ چرخش امضا (SigningInfo) توسط سیستم‌عامل پشتیبانی نمی‌شود."
            : null;

        // 1. Label claims a specific bank, but package name is NOT an exact official package
        if (byLabel != null && !byLabel.matchesExactOfficialPackage(pkg)) {
            return new Result(
                Status.IMPERSONATION_FAKE_PACKAGE,
                byLabel,
                "نام این برنامه به «" + byLabel.displayNameFa + "» اشاره دارد، اما شناسهٔ بستهٔ آن ("
                    + pkg + ") دقیقاً با شناسهٔ رسمی این بانک مطابقت ندارد.",
                normPrimary,
                canonicalSet,
                behavioral,
                coverageNote,
                false
            );
        }

        BankProfile bank = byPkg != null ? byPkg : byLabel;

        // 2. Signature unavailable / unreadable -> NEVER give a positive authenticity verdict!
        if (signing == null || !signing.signatureAvailable) {
            return new Result(
                Status.VERIFICATION_UNAVAILABLE,
                bank,
                "امضای دیجیتال «" + bank.displayNameFa + "» قابل خواندن یا احراز نبود؛ بنابراین اصالت آن تأیید نمی‌شود.",
                normPrimary,
                canonicalSet,
                behavioral,
                coverageNote,
                false
            );
        }

        // 3. Debug / testkey / APK-editor / packer certificate
        if (signing.suspiciousPackerCert || isDebugOrUntrustedCertSubject(signing.primarySubjectDn)) {
            return new Result(
                Status.TAMPERED_SIGNING_CERT,
                bank,
                "برنامهٔ بانکی «" + bank.displayNameFa + "» با گواهی آزمایشی، دست‌کاری‌شده یا ابزار پکر امضا شده است.",
                normPrimary,
                canonicalSet,
                behavioral,
                coverageNote,
                false
            );
        }

        // 4. Combine independently verified reference certs (built-in + signed .sepr `bankcert` for EXACT pkg)
        Set<String> effectivePinned = new LinkedHashSet<>();
        for (String hex : bank.pinnedCertSha256s) {
            String clean = ApkStructureRules.normalizeHex(hex);
            if (clean.length() == 64) effectivePinned.add(clean);
        }
        if (signedBundlePinnedCerts != null) {
            for (String hex : signedBundlePinnedCerts) {
                String clean = ApkStructureRules.normalizeHex(hex);
                if (clean.length() == 64) effectivePinned.add(clean);
            }
        }

        // 5. Evaluate against verified reference certs (handling multi-signer sets + valid API 28+ key rotation)
        if (!effectivePinned.isEmpty()) {
            // Every active signer must be trusted (prevents rogue extra signer on multi-signed APK)
            boolean allCurrentPinned = !signing.currentSigners.isEmpty();
            for (String s : signing.currentSigners) {
                if (!effectivePinned.contains(s)) {
                    allCurrentPinned = false;
                    break;
                }
            }
            if (allCurrentPinned) {
                if (!behavioral.isEmpty()) {
                    return new Result(
                        Status.SUSPICIOUS_BANK_PERMISSIONS,
                        bank,
                        "امضای دیجیتال با مرجع «" + bank.displayNameFa + "» تطابق دارد، اما دسترسی‌های غیرعادی مشاهده شد: " + joinFa(behavioral),
                        normPrimary,
                        canonicalSet,
                        behavioral,
                        coverageNote,
                        false
                    );
                }
                return new Result(
                    Status.OFFICIAL_CERT_PINNED,
                    bank,
                    "شناسه بسته و مجموعهٔ امضای دیجیتال دقیقاً با مرجع رسمی «" + bank.displayNameFa + "» تطابق دارد.",
                    normPrimary,
                    canonicalSet,
                    behavioral,
                    coverageNote,
                    false
                );
            }

            // Valid Android key rotation (API 28+ single current signer whose verified SigningInfo lineage contains pinned cert)
            if (signing.rotationHistorySupported && signing.currentSigners.size() == 1) {
                boolean lineageMatchesPinned = false;
                for (String hist : signing.signerHistory) {
                    if (effectivePinned.contains(hist)) {
                        lineageMatchesPinned = true;
                        break;
                    }
                }
                if (lineageMatchesPinned) {
                    if (!behavioral.isEmpty()) {
                        return new Result(
                            Status.SUSPICIOUS_BANK_PERMISSIONS,
                            bank,
                            "چرخش امضای مجاز در «" + bank.displayNameFa + "» دیده شد، اما دسترسی‌های غیرعادی وجود دارد: " + joinFa(behavioral),
                            normPrimary,
                            canonicalSet,
                            behavioral,
                            coverageNote,
                            true
                        );
                    }
                    return new Result(
                        Status.OFFICIAL_CERT_PINNED,
                        bank,
                        "اصالت «" + bank.displayNameFa + "» از طریق سابقهٔ معتبر چرخش امضای اندروید (SigningInfo) با مرجع رسمی تأیید شد.",
                        normPrimary,
                        canonicalSet,
                        behavioral,
                        coverageNote,
                        true
                    );
                }
            }

            // Mismatch against pinned reference cert!
            return new Result(
                Status.TAMPERED_SIGNING_CERT,
                bank,
                "امضای دیجیتال این نسخه با مرجع رسمی ثبت‌شده برای «" + bank.displayNameFa + "» هم‌خوانی ندارد؛ ممکن است دست‌کاری‌شده یا جعلی باشد.",
                normPrimary,
                canonicalSet,
                behavioral,
                coverageNote,
                false
            );
        }

        // 6. Local TOFU comparison when no external reference cert is available yet
        Set<String> prevBaseline = parseBaselineSet(previouslyPinnedBaseline);
        if (!prevBaseline.isEmpty()) {
            boolean exactBaselineMatch = prevBaseline.equals(signing.currentSigners);
            boolean rotatedFromBaseline = false;
            if (!exactBaselineMatch && signing.rotationHistorySupported && signing.currentSigners.size() == 1) {
                for (String prev : prevBaseline) {
                    if (signing.signerHistory.contains(prev)) {
                        rotatedFromBaseline = true;
                        break;
                    }
                }
            }
            if (!exactBaselineMatch && !rotatedFromBaseline) {
                return new Result(
                    Status.TAMPERED_SIGNING_CERT,
                    bank,
                    "امضای دیجیتال «" + bank.displayNameFa + "» نسبت به مبنای محلی قبلی روی این گوشی تغییر کرده است! مبنای قبلی حفظ شد؛ پیش از ورود اطلاعات بانکی، اصالت برنامه را بررسی کن.",
                    normPrimary,
                    canonicalSet,
                    behavioral,
                    coverageNote,
                    false
                );
            }
        }

        // 7. Behavioral risk (independent from missing reference cert)
        if (!behavioral.isEmpty()) {
            return new Result(
                Status.SUSPICIOUS_BANK_PERMISSIONS,
                bank,
                "این برنامه به نام «" + bank.displayNameFa + "» دسترسی‌های غیرعادی دارد (" + joinFa(behavioral)
                    + "). همراه بانک‌های رسمی به این دسترسی‌ها نیاز ندارند.",
                normPrimary,
                canonicalSet,
                behavioral,
                coverageNote,
                false
            );
        }

        return new Result(
            Status.OFFICIAL_MATCH,
            bank,
            "شناسه بسته با «" + bank.displayNameFa + "» هم‌خوانی دارد و خطر رفتاری دیده نشد، اما اثرانگشت مرجع مستقل برای تأیید امضای این بانک هنوز ثبت نشده است (مقایسهٔ محلی فعال است).",
            normPrimary,
            canonicalSet,
            behavioral,
            coverageNote,
            false
        );
    }

    private static List<String> collectBehavioralWarnings(
        Set<String> permissions,
        boolean hasAccessibility,
        boolean hasDeviceAdmin,
        boolean hasInstaller
    ) {
        List<String> bad = new ArrayList<>();
        boolean hasSendSms = permissions != null && permissions.contains(AuditRules.PREFIX + "SEND_SMS");
        boolean hasReadOrRecvSms = permissions != null && (
            permissions.contains(AuditRules.PREFIX + "READ_SMS")
                || permissions.contains(AuditRules.PREFIX + "RECEIVE_SMS")
        );
        if (hasAccessibility) bad.add("دسترس‌پذیری (Accessibility)");
        if (hasDeviceAdmin) bad.add("مدیر دستگاه (Device Admin)");
        if (hasInstaller) bad.add("نصب برنامهٔ جدید");
        if (hasSendSms && hasReadOrRecvSms) bad.add("خواندن و ارسال هم‌زمان پیامک");
        return bad;
    }

    private static Set<String> parseBaselineSet(String raw) {
        Set<String> out = new LinkedHashSet<>();
        if (raw == null || raw.trim().isEmpty()) return out;
        for (String part : raw.split(",")) {
            String h = ApkStructureRules.normalizeHex(part);
            if (h.length() == 64) out.add(h);
        }
        return out;
    }

    private static String joinFa(List<String> items) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < items.size(); i++) {
            if (i > 0) sb.append("، ");
            sb.append(items.get(i));
        }
        return sb.toString();
    }

    private static BankProfile matchByExactOfficialPackage(String pkg) {
        if (pkg == null || pkg.isEmpty()) return null;
        for (BankProfile p : PROFILES) {
            if (p.matchesExactOfficialPackage(pkg)) return p;
        }
        return null;
    }

    private static BankProfile matchByLabel(String rawLabel) {
        if (rawLabel == null || rawLabel.trim().isEmpty()) return null;
        String norm = normalizeLabel(rawLabel);
        if (norm.isEmpty()) return null;
        for (BankProfile p : PROFILES) {
            for (String token : p.labelTokens) {
                String normToken = normalizeLabel(token);
                if (!normToken.isEmpty() && norm.contains(normToken)) {
                    return p;
                }
            }
        }
        return null;
    }

    private static String normalizeLabel(String raw) {
        return raw
            .replace('\u064A', '\u06CC')
            .replace('\u0643', '\u06A9')
            .replace('\u200C', ' ')
            .replaceAll("[\\p{Cc}\\u0640\\u200B\\u200D\\u200E\\u200F\\uFEFF\\u2800\\u3164\\u202A-\\u202E\\u2066-\\u2069]", "")
            .replaceAll("\\s+", " ")
            .trim()
            .toLowerCase(Locale.ROOT);
    }
}
