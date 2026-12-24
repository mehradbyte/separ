package ir.separ.android;

import android.app.Activity;
import android.content.Intent;
import android.content.pm.ActivityInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.ServiceInfo;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.view.View;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;
import ir.separ.android.core.ApkStructureRules;
import ir.separ.android.core.ArchiveInspectRules;
import ir.separ.android.core.AuditRules;
import ir.separ.android.core.BankAppVerifier;
import ir.separ.android.core.CheckHistoryRules;
import ir.separ.android.core.OfflineThreatList;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Offline Pre-Install APK / XAPK / APKS Inspector (P0.1 + Section 3.1).
 *
 * Security & Resource Guarantees:
 * - Uses Android SAF (ACTION_OPEN_DOCUMENT) / Share Sheet: ZERO storage/network permissions.
 * - Detects APK vs XAPK vs APKS purely from archive structure (never trusting filename/MIME alone).
 * - Never executes or installs any file; uses random UUID temp files under private `cache/separ_scan_tmp/`
 *   (immune to Zip Path Traversal) and cleans up leftovers on start, cancel, exception, and completion.
 * - Enforces hard streaming limits from ArchiveInspectRules (entries, member bytes, total bytes,
 *   APK member count, 25s timeout, depth=1) and supports immediate user cancellation.
 * - Evaluates banking authenticity with the exact same `BankAppVerifier.verifyWithSigningEvidence`
 *   pipeline used by `DeviceAudit` — never gives positive authenticity if signature extraction failed.
 */
public final class ApkInspectActivity extends Activity {

    private static final int REQ_PICK_APK = 401;
    private static final String TEMP_DIR_NAME = "separ_scan_tmp";
    private static final String OFFICIAL_SEPAR_CERT_SHA256 =
        "342abf24a80b81b55574d103250db0313f2846429bb486f131c07bb6220764aa";
    private static final String PERM_BIND_ACCESSIBILITY = "android.permission.BIND_ACCESSIBILITY_SERVICE";
    private static final String PERM_BIND_DEVICE_ADMIN = "android.permission.BIND_DEVICE_ADMIN";
    private static final String PERM_BIND_NOTIF_LISTENER = "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE";

    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private final AtomicBoolean cancelled = new AtomicBoolean(false);
    private TextView statusView;
    private Button pickBtn;
    private Button cancelBtn;
    private LinearLayout resultContainer;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        cleanupTempWorkspace();

        LinearLayout root = UiKit.attachScrollRoot(this);
        UiKit.add(this, root, UiKit.subHeader(this, "بررسی فایل نصبی پیش از نصب", "APK، XAPK و APKS · آفلاین و بدون نصب"), 0);
        UiKit.add(
            this,
            root,
            UiKit.text(
                this,
                "فایل APK، XAPK یا APKS مشکوک را بدون نصب انتخاب کن تا سپر ساختار، مجوزها، امضای دیجیتال و نشانه‌های مخفی آن را کاملاً آفلاین بررسی کند.",
                14,
                UiKit.MUTED,
                false
            ),
            6
        );

        pickBtn = UiKit.primaryButton(this, "انتخاب فایل APK / XAPK / APKS (بدون نصب)");
        pickBtn.setOnClickListener(v -> launchPicker());
        UiKit.add(this, root, pickBtn, 14);

        cancelBtn = UiKit.softDangerButton(this, "لغو بررسی در حال اجرا");
        cancelBtn.setVisibility(View.GONE);
        cancelBtn.setOnClickListener(v -> {
            cancelled.set(true);
            statusView.setText("در حال لغو بررسی و پاک‌سازی فایل‌های موقت…");
        });
        UiKit.add(this, root, cancelBtn, 8);

        statusView = UiKit.text(this, "", 14, UiKit.MUTED, true);
        statusView.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        UiKit.add(this, root, statusView, 8);

        resultContainer = UiKit.column(this);
        UiKit.add(this, root, resultContainer, 10);

        Button backBtn = UiKit.secondaryButton(this, "بازگشت به صفحهٔ اصلی");
        backBtn.setOnClickListener(v -> finish());
        UiKit.add(this, root, backBtn, 18);

        if (savedInstanceState == null) {
            handleIncomingShare(getIntent());
        }
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        handleIncomingShare(intent);
    }

    @SuppressWarnings("deprecation")
    private void handleIncomingShare(Intent intent) {
        if (intent == null) return;
        if (Intent.ACTION_SEND.equals(intent.getAction())) {
            Uri uri = intent.getParcelableExtra(Intent.EXTRA_STREAM);
            if (uri != null) {
                inspectUri(uri);
            }
        }
    }

    @Override
    protected void onDestroy() {
        cancelled.set(true);
        worker.shutdownNow();
        cleanupTempWorkspace();
        super.onDestroy();
    }

    private void launchPicker() {
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("*/*");
        intent.putExtra(Intent.EXTRA_MIME_TYPES, new String[]{
            "application/vnd.android.package-archive",
            "application/zip",
            "application/octet-stream",
            "*/*"
        });
        try {
            startActivityForResult(intent, REQ_PICK_APK);
        } catch (RuntimeException e) {
            statusView.setText("انتخاب‌گر فایل روی این گوشی باز نشد.");
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_PICK_APK && resultCode == RESULT_OK && data != null && data.getData() != null) {
            inspectUri(data.getData());
        }
    }

    private void inspectUri(final Uri uri) {
        cancelled.set(false);
        pickBtn.setEnabled(false);
        cancelBtn.setVisibility(View.VISIBLE);
        statusView.setText("در حال بررسی ایستا و آفلاین ساختار فایل…");
        resultContainer.removeAllViews();

        worker.execute(() -> {
            final InspectionReport report = inspectAnyArchive(uri);
            cleanupTempWorkspace();
            runOnUiThread(() -> {
                if (!isDestroyed() && !isFinishing()) {
                    pickBtn.setEnabled(true);
                    cancelBtn.setVisibility(View.GONE);
                    renderReport(report);
                }
            });
        });
    }

    private File createPrivateTempFile(String suffix) throws IOException {
        File dir = new File(getCacheDir(), TEMP_DIR_NAME);
        if (!dir.exists()) {
            //noinspection ResultOfMethodCallIgnored
            dir.mkdirs();
        }
        return new File(dir, "scan_" + UUID.randomUUID().toString().replace("-", "") + suffix);
    }

    private void cleanupTempWorkspace() {
        try {
            File dir = new File(getCacheDir(), TEMP_DIR_NAME);
            if (dir.isDirectory()) {
                File[] children = dir.listFiles();
                if (children != null) {
                    for (File f : children) {
                        //noinspection ResultOfMethodCallIgnored
                        f.delete();
                    }
                }
            }
        } catch (RuntimeException ignored) {
            // Best-effort cleanup
        }
    }

    private InspectionReport inspectAnyArchive(Uri uri) {
        File topFile = null;
        long startMs = System.currentTimeMillis();
        try {
            topFile = createPrivateTempFile(".bin");
            MessageDigest sha = MessageDigest.getInstance("SHA-256");
            long totalBytes = 0;
            try (InputStream in = getContentResolver().openInputStream(uri);
                 FileOutputStream out = new FileOutputStream(topFile)) {
                if (in == null) {
                    return InspectionReport.error("فایل انتخاب‌شده قابل خواندن نبود.");
                }
                byte[] buf = new byte[16384];
                int n;
                while ((n = in.read(buf)) > 0) {
                    if (cancelled.get()) {
                        return InspectionReport.error("بررسی توسط شما لغو شد و فایل‌های موقت پاک شدند.");
                    }
                    totalBytes += n;
                    if (totalBytes > ArchiveInspectRules.MAX_TOTAL_UNCOMPRESSED_BYTES) {
                        return InspectionReport.error("اندازهٔ فایل از سقف مجاز ۱۲۸ مگابایت بیشتر است و برای حفظ منابع گوشی بررسی متوقف شد.");
                    }
                    sha.update(buf, 0, n);
                    out.write(buf, 0, n);
                }
            }
            String topSha = toHex(sha.digest());

            // Classify purely from ZIP structure (never trusting filename/MIME)
            List<String> entryNames = new ArrayList<>();
            boolean truncatedEntryList = false;
            try (ZipFile zf = new ZipFile(topFile)) {
                Enumeration<? extends ZipEntry> en = zf.entries();
                while (en.hasMoreElements()) {
                    if (cancelled.get()) {
                        return InspectionReport.error("بررسی توسط شما لغو شد.");
                    }
                    ZipEntry ze = en.nextElement();
                    if (entryNames.size() < ArchiveInspectRules.MAX_ARCHIVE_ENTRIES) {
                        entryNames.add(ze.getName());
                    } else {
                        truncatedEntryList = true;
                        break;
                    }
                }
            } catch (IOException | RuntimeException e) {
                // Hole #9 fix: fall back to raw Central Directory when fake encryption / overlapping headers break ZipFile
                List<String> rawEntries = ApkStructureRules.listEntryNamesRaw(topFile, ArchiveInspectRules.MAX_ARCHIVE_ENTRIES);
                if (rawEntries.isEmpty()) {
                    return InspectionReport.error("این فایل یک بستهٔ ZIP/APK/XAPK/APKS معتبر نیست یا ساختار آن خراب/رمزدار است.");
                }
                entryNames.addAll(rawEntries);
            }

            ArchiveInspectRules.ArchiveKind kind = ArchiveInspectRules.classifyArchiveEntries(entryNames);
            if (kind == ArchiveInspectRules.ArchiveKind.SINGLE_APK) {
                InspectionReport single = inspectSingleApkFile(topFile, topSha, totalBytes);
                recordMinimalHistory("APK", single);
                return single;
            }
            if (kind == ArchiveInspectRules.ArchiveKind.XAPK || kind == ArchiveInspectRules.ArchiveKind.APKS) {
                InspectionReport multi = inspectMultiApkArchive(topFile, topSha, totalBytes, kind, truncatedEntryList, startMs);
                recordMinimalHistory("ARCHIVE", multi);
                return multi;
            }
            return InspectionReport.error("ساختار این فایل به‌عنوان APK، XAPK یا APKS شناخته نشد (فایل‌های عمومی یا ناشناخته پشتیبانی نمی‌شوند).");
        } catch (IOException | NoSuchAlgorithmException | RuntimeException e) {
            return InspectionReport.error("خطا در خواندن فایل انتخاب‌شده.");
        } finally {
            if (topFile != null && topFile.exists()) {
                //noinspection ResultOfMethodCallIgnored
                topFile.delete();
            }
        }
    }

    private InspectionReport inspectMultiApkArchive(
        File archiveFile,
        String archiveSha,
        long archiveBytes,
        ArchiveInspectRules.ArchiveKind kind,
        boolean truncatedEntries,
        long startMs
    ) {
        List<ArchiveInspectRules.MemberSummary> members = new ArrayList<>();
        List<String> combinedWarnings = new ArrayList<>();
        int sidecarCount = 0;
        int uninspectedCount = 0;
        String incompleteReason = truncatedEntries
            ? "تعداد ورودی‌های آرشیو از سقف مجاز (" + ArchiveInspectRules.MAX_ARCHIVE_ENTRIES + ") بیشتر بود."
            : null;
        long remainingBudget = ArchiveInspectRules.MAX_TOTAL_UNCOMPRESSED_BYTES;
        Set<String> seenEntryNames = new HashSet<>();
        String primaryLabel = kind.labelFa;
        String primaryPkg = "چندبخشی";
        String primaryCertSha = null;
        BankAppVerifier.Result primaryBankRes = null;

        try (ZipFile zf = new ZipFile(archiveFile)) {
            Enumeration<? extends ZipEntry> entries = zf.entries();
            int entryIdx = 0;
            int apkMemberCount = 0;

            while (entries.hasMoreElements()) {
                if (cancelled.get()) {
                    incompleteReason = "بررسی توسط کاربر لغو شد؛ بخشی از اعضا بررسی نشده باقی ماندند.";
                    uninspectedCount++;
                    break;
                }
                if (System.currentTimeMillis() - startMs > ArchiveInspectRules.MAX_SCAN_TIME_MS) {
                    incompleteReason = "زمان بررسی از سقف مجاز (۲۵ ثانیه) گذشت؛ نتیجه ناقص است.";
                    uninspectedCount++;
                    break;
                }
                ZipEntry ze = entries.nextElement();
                entryIdx++;
                if (entryIdx > ArchiveInspectRules.MAX_ARCHIVE_ENTRIES) {
                    incompleteReason = "تعداد ورودی‌های آرشیو از سقف مجاز (" + ArchiveInspectRules.MAX_ARCHIVE_ENTRIES + ") فراتر رفت.";
                    uninspectedCount++;
                    break;
                }
                if (ze.isDirectory()) continue;
                String rawName = ze.getName();

                // Zip Path Traversal guard
                if (!ArchiveInspectRules.isSafeArchiveEntryName(rawName)) {
                    combinedWarnings.add("هشدار امنیتی ساختار آرشیو: نام ورودی غیرایمن (احتمال Path Traversal) مشاهده و رد شد.");
                    uninspectedCount++;
                    continue;
                }
                String normName = rawName.toLowerCase(Locale.ROOT);
                if (!seenEntryNames.add(normName)) {
                    combinedWarnings.add("ورودی تکراری مبهم در آرشیو مشاهده شد (" + sanitizeEntryLabel(rawName) + ").");
                    uninspectedCount++;
                    continue;
                }

                ArchiveInspectRules.MemberRole role = ArchiveInspectRules.classifyMember(rawName);
                if (role == ArchiveInspectRules.MemberRole.SIDECAR) {
                    sidecarCount++;
                    continue;
                }
                if (role == ArchiveInspectRules.MemberRole.OTHER) {
                    continue;
                }

                apkMemberCount++;
                if (apkMemberCount > ArchiveInspectRules.MAX_APK_MEMBERS) {
                    incompleteReason = "تعداد فایل‌های APK داخلی بیش از سقف مجاز (" + ArchiveInspectRules.MAX_APK_MEMBERS + ") است.";
                    uninspectedCount++;
                    continue;
                }

                File memberTemp = null;
                try {
                    memberTemp = createPrivateTempFile(".apk");
                    MessageDigest mSha = MessageDigest.getInstance("SHA-256");
                    ArchiveInspectRules.CopyResult cr;
                    try (InputStream zin = zf.getInputStream(ze);
                         FileOutputStream mout = new FileOutputStream(memberTemp)) {
                        cr = ArchiveInspectRules.copyStreamCapped(
                            zin,
                            new DigestOutputStreamWrapper(mout, mSha),
                            ArchiveInspectRules.MAX_SINGLE_MEMBER_BYTES,
                            remainingBudget,
                            cancelled
                        );
                    }
                    remainingBudget = Math.max(0L, remainingBudget - cr.bytesCopied);

                    if (!cr.ok()) {
                        uninspectedCount++;
                        if (cr.cancelled) {
                            incompleteReason = "بررسی توسط کاربر لغو شد.";
                            break;
                        } else if (cr.hitSingleCap) {
                            incompleteReason = "یکی از APKهای داخلی بیش از سقف ۴۸ مگابایت بود و بررسی نشد.";
                        } else if (cr.hitTotalCap) {
                            incompleteReason = "مجموع حجم بازشدهٔ آرشیو از سقف ۱۲۸ مگابایت گذشت.";
                            break;
                        }
                        continue;
                    }

                    String memberSha = toHex(mSha.digest());
                    InspectionReport mr = inspectSingleApkFile(memberTemp, memberSha, cr.bytesCopied);
                    if (mr.error != null) {
                        uninspectedCount++;
                        incompleteReason = "یکی از APKهای داخلی قابل خواندن یا معتبر نبود (" + sanitizeEntryLabel(rawName) + ").";
                        continue;
                    }

                    members.add(new ArchiveInspectRules.MemberSummary(
                        sanitizeEntryLabel(rawName),
                        role,
                        mr.packageName,
                        mr.versionName,
                        mr.canonicalSignerSet,
                        true,
                        mr.warnings
                    ));
                    if (role == ArchiveInspectRules.MemberRole.BASE_APK || primaryCertSha == null) {
                        primaryLabel = mr.label;
                        primaryPkg = mr.packageName;
                        primaryCertSha = mr.certSha256;
                        if (mr.bankResult != null) primaryBankRes = mr.bankResult;
                    }
                    for (String w : mr.warnings) {
                        combinedWarnings.add("[" + sanitizeEntryLabel(rawName) + "] " + w);
                    }
                } catch (IOException | NoSuchAlgorithmException | RuntimeException e) {
                    uninspectedCount++;
                    incompleteReason = "خطا یا رمزنگاری در خواندن عضو «" + sanitizeEntryLabel(rawName) + "».";
                } finally {
                    if (memberTemp != null && memberTemp.exists()) {
                        //noinspection ResultOfMethodCallIgnored
                        memberTemp.delete();
                    }
                }
            }
        } catch (IOException | RuntimeException e) {
            incompleteReason = "آرشیو ناقص یا آسیب‌دیده است و کامل خوانده نشد.";
        }

        ArchiveInspectRules.ArchiveAssessment summary = ArchiveInspectRules.summarizeInstallSet(
            kind, members, sidecarCount, uninspectedCount, incompleteReason
        );
        combinedWarnings.addAll(0, summary.archiveWarnings);

        return new InspectionReport(
            null,
            primaryLabel,
            primaryPkg,
            "",
            archiveSha,
            primaryCertSha,
            "",
            archiveBytes,
            false,
            primaryBankRes,
            combinedWarnings,
            summary
        );
    }

    private static final class DigestOutputStreamWrapper extends java.io.OutputStream {
        private final FileOutputStream delegate;
        private final MessageDigest md;

        DigestOutputStreamWrapper(FileOutputStream delegate, MessageDigest md) {
            this.delegate = delegate;
            this.md = md;
        }

        @Override
        public void write(int b) throws IOException {
            delegate.write(b);
            md.update((byte) b);
        }

        @Override
        public void write(byte[] b, int off, int len) throws IOException {
            delegate.write(b, off, len);
            md.update(b, off, len);
        }

        @Override
        public void flush() throws IOException {
            delegate.flush();
        }
    }

    @SuppressWarnings("deprecation")
    private InspectionReport inspectSingleApkFile(File temp, String shaHex, long total) {
        PackageManager pm = getPackageManager();
        int disabledFlag = Build.VERSION.SDK_INT >= 24
            ? PackageManager.MATCH_DISABLED_COMPONENTS
            : PackageManager.GET_DISABLED_COMPONENTS;
        int flags = PackageManager.GET_PERMISSIONS
            | PackageManager.GET_SERVICES
            | PackageManager.GET_RECEIVERS
            | PackageManager.GET_ACTIVITIES
            | disabledFlag
            | PackageManager.GET_SIGNATURES;
        if (Build.VERSION.SDK_INT >= 28) {
            flags |= PackageManager.GET_SIGNING_CERTIFICATES;
        }
        boolean sigFlagsSucceeded = true;
        PackageInfo info = pm.getPackageArchiveInfo(temp.getAbsolutePath(), flags);
        if (info == null) {
            sigFlagsSucceeded = false;
            info = pm.getPackageArchiveInfo(temp.getAbsolutePath(), PackageManager.GET_PERMISSIONS);
        }
        if (info == null) {
            return InspectionReport.error("این فایل یک بستهٔ APK معتبر اندروید نیست یا ساختار آن خراب است.");
        }

        String pkgName = info.packageName == null ? "نامشخص" : info.packageName;
        String verName = info.versionName == null ? "" : info.versionName;
        String rawLabel = pkgName;
        String customFactoryName = null;
        if (info.applicationInfo != null) {
            info.applicationInfo.sourceDir = temp.getAbsolutePath();
            info.applicationInfo.publicSourceDir = temp.getAbsolutePath();
            CharSequence cs = info.applicationInfo.loadLabel(pm);
            if (cs != null) rawLabel = cs.toString();
            if (Build.VERSION.SDK_INT >= 28
                && ApkStructureRules.isSuspiciousAppComponentFactory(info.applicationInfo.appComponentFactory)) {
                customFactoryName = info.applicationInfo.appComponentFactory;
            }
        }

        DeviceAudit.CertInfo certInfo = sigFlagsSucceeded ? DeviceAudit.extractCertInfo(info) : null;
        String certSha256 = certInfo == null ? null : certInfo.sha256;
        BankAppVerifier.SigningEvidence sigEvidence = certInfo == null
            ? new BankAppVerifier.SigningEvidence(
                Collections.<String>emptySet(),
                Collections.<String>emptySet(),
                null,
                false,
                false,
                Build.VERSION.SDK_INT >= 28
            )
            : certInfo.toSigningEvidence();

        List<String> warnings = new ArrayList<>();
        boolean hasSms = false;
        boolean hasSendSms = false;
        boolean hasCallControl = false;
        boolean hasMedia = false;
        boolean hasInstaller = false;
        boolean hasOverlay = false;
        boolean hasInternet = false;
        boolean hasBatteryIgnore = false;
        boolean hasAccessibilityService = false;
        boolean hasNotifListener = false;
        boolean hasDeviceAdmin = false;
        boolean hasExcludeFromRecents = false;
        boolean activityChromeCloak = false;
        boolean activitySeparCloak = false;
        boolean activityPopularCloak = false;
        boolean activityHiddenName = false;

        Set<String> declaredSet = new HashSet<>();
        if (info.requestedPermissions != null) {
            for (String perm : info.requestedPermissions) {
                if (perm == null) continue;
                declaredSet.add(perm);
                if (AuditRules.SMS.contains(perm)) hasSms = true;
                if ((AuditRules.PREFIX + "SEND_SMS").equals(perm)) hasSendSms = true;
                if (AuditRules.CALL_CONTROL.contains(perm)) hasCallControl = true;
                if (AuditRules.MEDIA.contains(perm)) hasMedia = true;
                if ((AuditRules.PREFIX + "REQUEST_INSTALL_PACKAGES").equals(perm)) hasInstaller = true;
                if ((AuditRules.PREFIX + "SYSTEM_ALERT_WINDOW").equals(perm)) hasOverlay = true;
                if ((AuditRules.PREFIX + "INTERNET").equals(perm)) hasInternet = true;
                if ((AuditRules.PREFIX + "REQUEST_IGNORE_BATTERY_OPTIMIZATIONS").equals(perm)) hasBatteryIgnore = true;
            }
        }
        if (info.services != null) {
            for (ServiceInfo svc : info.services) {
                if (svc == null) continue;
                if (PERM_BIND_ACCESSIBILITY.equals(svc.permission)) hasAccessibilityService = true;
                if (PERM_BIND_NOTIF_LISTENER.equals(svc.permission)) hasNotifListener = true;
            }
        }
        if (info.receivers != null) {
            for (ActivityInfo rec : info.receivers) {
                if (rec != null && PERM_BIND_DEVICE_ADMIN.equals(rec.permission)) {
                    hasDeviceAdmin = true;
                    break;
                }
            }
        }
        if (info.activities != null) {
            for (ActivityInfo act : info.activities) {
                if (act == null) continue;
                if ((act.flags & ActivityInfo.FLAG_EXCLUDE_FROM_RECENTS) != 0) {
                    hasExcludeFromRecents = true;
                }
                if (act.labelRes == 0 && act.nonLocalizedLabel == null) continue;
                try {
                    CharSequence actLabelCs = act.loadLabel(pm);
                    if (actLabelCs != null) {
                        String actLabel = actLabelCs.toString();
                        if (AuditRules.isChromeImpersonation(actLabel, pkgName)) activityChromeCloak = true;
                        if (AuditRules.isSeparImpersonation(actLabel, pkgName)) activitySeparCloak = true;
                        if (AuditRules.isPopularAppCloaking(actLabel, pkgName)) activityPopularCloak = true;
                        if (act.exported
                            ? AuditRules.hasSuspiciousHiddenNameChars(actLabel)
                            : AuditRules.hasHardHiddenNameChars(actLabel)) {
                            activityHiddenName = true;
                        }
                    }
                } catch (RuntimeException ignored) {
                    // Ignore malformed activity label resources
                }
            }
        }

        // 1. Known malware IOCs (bundled + signed-update dynamic list + structural IOCs)
        OfflineThreatList activeList = SignedRulesStore.loadActiveThreatList(this);
        String byApk = ApkStructureRules.matchKnownMalwareApkSha256(shaHex);
        if (byApk == null) {
            OfflineThreatList.Indicator dynApk = activeList.matchApkSha256(shaHex);
            if (dynApk != null) byApk = dynApk.noteFa + " (" + dynApk.source + ")";
        }
        if (byApk != null) {
            warnings.add("هشدار بحرانی (تطبیق کامل هش فایل): این فایل دقیقاً با نمونهٔ ثبت‌شدهٔ بدافزار یکسان است (" + byApk + ") — هرگز نصب نکن!");
        }
        String byInternalHash = ApkStructureRules.scanInternalKnownMalwareComponentsRaw(temp);
        if (byInternalHash != null) {
            warnings.add("هشدار بحرانی (تطبیق هش فایل داخلی): بخش داخلی این بسته با جزء ثبت‌شدهٔ بدافزار یکسان است (" + byInternalHash + ").");
        }
        for (String sigHex : sigEvidence.currentSigners) {
            String byCert = ApkStructureRules.matchKnownMalwareCertSha256(sigHex);
            if (byCert == null) {
                OfflineThreatList.Indicator dynCert = activeList.matchCertSha256(sigHex);
                if (dynCert != null) byCert = dynCert.noteFa + " (" + dynCert.source + ")";
            }
            if (byCert != null) {
                warnings.add("هشدار بحرانی (تطبیق گواهی امضا): گواهی امضای دیجیتال این فایل با گواهی یک نمونهٔ بدافزار یکسان است (" + byCert + ").");
                break;
            }
        }
        String byPkg = ApkStructureRules.matchKnownMalwarePackage(pkgName);
        if (byPkg == null) {
            OfflineThreatList.Indicator dynPkg = activeList.matchPackage(pkgName);
            if (dynPkg != null) byPkg = dynPkg.noteFa + " (" + dynPkg.source + ")";
        }
        if (byPkg != null) {
            warnings.add("هشدار جدی (تشابه شناسهٔ بسته): نام داخلی این برنامه («" + pkgName + "») با یک نمونهٔ گزارش‌شده یکسان است (" + byPkg + ").");
        }
        if (certInfo != null && certInfo.suspiciousPackerCert) {
            warnings.add("گواهی امضای مشکوک پکر خودساخته (اعتبار " + certInfo.validityYears + " سال یا مشخصات جعلی).");
        }
        if (!sigEvidence.signatureAvailable) {
            warnings.add("امضای دیجیتال این فایل قابل احراز نبود؛ از نصب فایل‌های بدون امضای معتبر خودداری کن.");
        }

        // 2. Brand / App impersonation & Official Separ APK Self-Verification
        boolean isOfficialSeparPkg = "ir.separ.android".equals(pkgName) || "ir.separ.android.play".equals(pkgName);
        boolean separImpersonation = AuditRules.isSeparImpersonation(rawLabel, pkgName) || activitySeparCloak;
        boolean claimsSepar = separImpersonation || isOfficialSeparPkg;
        boolean hasSensitiveForSepar = hasInternet || hasSms || hasInstaller || hasOverlay
            || hasAccessibilityService || hasDeviceAdmin || hasNotifListener || hasCallControl;
        boolean verifiedOfficialSepar = false;

        if (isOfficialSeparPkg) {
            boolean certMatchesOfficial = sigEvidence.signatureAvailable
                && sigEvidence.currentSigners.size() == 1
                && sigEvidence.currentSigners.contains(OFFICIAL_SEPAR_CERT_SHA256);
            if (!certMatchesOfficial) {
                warnings.add("هشدار بحرانی: امضای دیجیتال این فایل با کلید رسمی «سپر» مطابقت ندارد — این نسخه جعلی یا دستکاری‌شده است!");
            } else if (!hasSensitiveForSepar) {
                verifiedOfficialSepar = true;
            }
        }
        if (separImpersonation) {
            warnings.add("هشدار جعل نام سپر: این فایل به اسم «سپر» است اما شناسهٔ بستهٔ رسمی سپر نیست!");
        }
        if (claimsSepar && hasSensitiveForSepar) {
            warnings.add("هشدار نسخهٔ جعلی سپر: سپر رسمی هرگز دسترسی اینترنت، پیامک، نصب برنامه یا دسترس‌پذیری نمی‌خواهد!");
        }
        if (AuditRules.isChromeImpersonation(rawLabel, pkgName) || activityChromeCloak) {
            warnings.add("هشدار جعل نام کروم: این فایل نام «Chrome» را گذاشته اما مرورگر رسمی گوگل کروم نیست!");
        }
        if (AuditRules.isSystemAppImpersonation(rawLabel, pkgName)) {
            warnings.add("هشدار جعل برنامهٔ سیستمی: این فایل نام برنامهٔ سیستمی را روی خود گذاشته اما رسمی نیست!");
        }
        if (AuditRules.isPopularAppCloaking(rawLabel, pkgName) || activityPopularCloak) {
            warnings.add("هشدار استتار آیکون (تکنیک changeicon): این فایل نام یک اپ مشهور (YouTube، Telegram، Google یا Samsung) را دارد اما شناسهٔ بستهٔ رسمی آن نیست!");
        }

        // 2b. Unified P0.1 Iranian Banking Authenticity Check (identical to DeviceAudit!)
        SetupStateStore stateStore = new SetupStateStore(this);
        BankAppVerifier.Result bankRes = BankAppVerifier.verifyWithSigningEvidence(
            rawLabel,
            pkgName,
            sigEvidence,
            stateStore.getPinnedBankCert(pkgName),
            activeList.pinnedBankCertsFor(pkgName),
            declaredSet,
            hasAccessibilityService,
            hasDeviceAdmin,
            hasInstaller
        );
        if (bankRes.status.isHighRisk && bankRes.detailFa != null) {
            warnings.add("هشدار بحرانی (اصالت برنامهٔ بانکی): " + bankRes.detailFa);
        }

        // 3. Sensitive permissions & special services
        if (hasSms) warnings.add("درخواست دسترسی به پیامک‌ها (نشانهٔ اصلی بدافزارهای سرقت رمز پویا).");
        if (hasSendSms) warnings.add("درخواست مجوز ارسال پیامک از سیم‌کارت شما (SEND_SMS).");
        if (hasCallControl) warnings.add("درخواست شماره‌گیری خودکار یا کنترل تماس (CALL_PHONE).");
        if (hasSms && hasMedia) warnings.add("درخواست هم‌زمان پیامک و گالری عکس.");
        if (hasSms && hasBatteryIgnore) warnings.add("درخواست دور زدن بهینه‌سازی باتری در کنار پیامک.");
        if (hasAccessibilityService) warnings.add("تعریف سرویس دسترس‌پذیری (Accessibility Service).");
        if (hasNotifListener) warnings.add("تعریف سرویس خواندن اعلان‌ها (Notification Listener).");
        if (hasDeviceAdmin) warnings.add("تعریف مدیر دستگاه (Device Admin).");
        if (hasInstaller) warnings.add("درخواست مجوز نصب برنامه‌های دیگر (REQUEST_INSTALL_PACKAGES).");
        if (hasOverlay) warnings.add("درخواست نمایش روی سایر برنامه‌ها (Overlay).");

        // 4. Stealth & cloaking
        boolean hiddenName = AuditRules.hasSuspiciousHiddenNameChars(rawLabel) || activityHiddenName;
        if (hiddenName) warnings.add("نام برنامه دارای کاراکتر مخفی/نامرئی است.");
        if (hasExcludeFromRecents && (hasSms || hasCallControl || hasAccessibilityService || hasNotifListener || hasDeviceAdmin || hiddenName || activityChromeCloak)) {
            warnings.add("تنظیم پنهان‌شدن از لیست برنامه‌های اخیر در کنار دسترسی حساس.");
        }

        // 5. Byte-level ZIP structural inspection (v1.5.0 MALVORA-hardened)
        ApkStructureRules.ZipInspection zip = ApkStructureRules.inspectApkZip(temp, true);
        if (customFactoryName != null && (zip.hasSmallStubDex()
            || (zip.hasDisguisedEncryptedAsset() && (zip.classesDexSize < 1_000_000 || hasSms))
            || zip.hasLargeEncryptedProto() || zip.fakeZipEncryption || zip.hasSpoofedMediaPayload()
            || zip.zipOverlapTrick || zip.hasXorPayload() || zip.hasVeloraDecryptedConfig()
            || hasSms || zip.nativeSoCount > 0)) {
            warnings.add("استفاده از AppComponentFactory سفارشی در کنار نشانه‌های پکر.");
        }
        if (zip.hasVeloraDecryptedConfig()) {
            StringBuilder c2Msg = new StringBuilder("هشدار بحرانی (رمزگشایی آفلاین کانفیگ Velora/Vision): ");
            if (zip.veloraDecryptedC2 != null) {
                c2Msg.append("سرور اصلی ").append(zip.veloraDecryptedC2);
            }
            if (zip.veloraDecryptedVpnC2 != null) {
                if (zip.veloraDecryptedC2 != null) c2Msg.append(" · ");
                c2Msg.append("سرور جایگزین VPN: ").append(zip.veloraDecryptedVpnC2);
            }
            c2Msg.append(" (منبع کلید عمومی: MALVORA / Webamooz)");
            warnings.add(c2Msg.toString());
        }
        if (zip.maliciousFirebaseProject != null) {
            warnings.add("هشدار بحرانی (پروژهٔ Firebase مخرب در resources.arsc): "
                + zip.maliciousFirebaseProject + " — حتی در فایل‌های پک‌شده هم قابل شناسایی است (MALVORA / Webamooz).");
        }
        if (zip.malvoraFamilyMatch != null && !zip.hasVeloraDecryptedConfig()) {
            warnings.add("هشدار بحرانی (تشخیص خانوادهٔ بدافزار " + zip.malvoraFamilyMatch + "): "
                + (zip.malvoraFamilyDetailFa != null ? zip.malvoraFamilyDetailFa : ""));
        }
        if (zip.signatureKillerEntry != null) {
            warnings.add("هشدار بحرانی (ترفند جعل امضا — SignatureKiller): فایل «" + zip.signatureKillerEntry + "» شناسایی شد.");
        }
        if (zip.zipOverlapTrick) {
            warnings.add("هشدار بحرانی (دستکاری ضدآنالیز ZIP Overlap): هم‌پوشانی هدر روی «" + zip.zipOverlapSample + "».");
        }
        if (zip.fakeZipEncryption) {
            warnings.add("دستکاری ضدآنالیز ZIP (بیت رمزنگاری جعلی روی " + zip.encryptedEntrySample + ").");
        }
        if (zip.hasEmbeddedDropperPayload()) {
            warnings.add("فایل نصبی/کد مخفی‌شده داخل بسته (" + zip.embeddedDropperAsset + ") — نشانهٔ قوی دراپر!");
        }
        if (zip.hasXorPayload()) {
            warnings.add("هشدار بحرانی (کد اجرایی مخفی‌شده با XOR): " + zip.xorPayloadDetail);
        }
        if (zip.hasVeloraNovaLib) {
            warnings.add("هشدار بحرانی (کتابخانهٔ ضدتحلیل Velora): فایل بومی libnova*.so داخل بسته پیدا شد.");
        }
        if (zip.hasSpoofedMediaPayload()) {
            warnings.add("هشدار بحرانی (فریب پسوند فایل): " + zip.spoofedMediaDetail);
        }
        if (zip.hasEmbeddedScrcpyTool()) {
            warnings.add("هشدار بحرانی (ابزار ضبط مخفی صفحه — الگوی TZRat): " + zip.embeddedScrcpyAsset);
        }
        if (zip.hasTinyDexPacker()) {
            warnings.add("ساختار پکر مشکوک: فایل classes.dex بسیار کوچک در کنار کتابخانهٔ بومی.");
        }
        if (zip.largeProtoAsset != null) {
            warnings.add("پایلود رمزنگاری‌شدهٔ مشکوک در assets (" + zip.largeProtoAsset + ").");
        } else if (zip.hasDisguisedEncryptedAsset() && (zip.hasSmallStubDex() || customFactoryName != null || hasSms)) {
            warnings.add("فایل باینری رمزنگاری‌شدهٔ ناشناس در assets/raw (" + zip.disguisedHighEntropyAsset + ").");
        } else if (zip.smallEncryptedAsset != null && (zip.hasSmallStubDex() || customFactoryName != null || hasSms || hasAccessibilityService || hasDeviceAdmin || hasInstaller || hasOverlay)) {
            warnings.add("فایل باینری با آنتروپی بالا («" + zip.smallEncryptedAsset + "») در کنار دسترسی حساس یا stub DEX.");
        }
        if (zip.packerNativeLib != null) {
            warnings.add((hasSms || hasAccessibilityService || hasDeviceAdmin || hasInstaller || hasOverlay)
                ? "هشدار جدی (پکر " + zip.packerNativeLib + " در کنار دسترسی حساس): فایل محافظت/فشرده‌سازی‌شده درخواست دسترسی حساس دارد."
                : "نشانهٔ پکر/محافظت کد (" + zip.packerNativeLib + ") — به‌تنهایی دلیل قطعی بدافزار نیست اما نیاز به احتیاط دارد.");
        }
        if (zip.hasDynamicDexLoading && zip.hasAntiAnalysisCues
            && (hasSms || hasAccessibilityService || hasDeviceAdmin || hasInstaller || hasOverlay || zip.hasSmallStubDex())) {
            warnings.add("هشدار جدی (بارگذاری پویا DEX + ضدانالیز در کنار دسترسی حساس): فایل هم‌زمان کد اجرایی پویا (DexClassLoader) و ترفندهای ضدتحلیل دارد.");
        }

        String displayLabel = sanitizeDisplayLabel(rawLabel, pkgName);
        return new InspectionReport(
            null,
            displayLabel,
            pkgName,
            verName,
            shaHex,
            certSha256,
            sigEvidence.canonicalSignerSet(),
            total,
            verifiedOfficialSepar && warnings.isEmpty(),
            bankRes,
            warnings,
            null
        );
    }

    private void recordMinimalHistory(String category, InspectionReport report) {
        SetupStateStore st = new SetupStateStore(this);
        if (!st.isHistoryEnabled() || report == null) return;
        String risk = report.error != null ? "UNKNOWN"
            : (!report.warnings.isEmpty() ? "HIGH" : "LOW");
        String action = report.error != null ? "INCOMPLETE"
            : (report.archiveSummary != null && report.archiveSummary.incomplete ? "INCOMPLETE"
                : (!report.warnings.isEmpty() ? "BLOCKED" : "CLEAN"));
        long now = System.currentTimeMillis();
        OfflineThreatList list = SignedRulesStore.loadActiveThreatList(this);
        CheckHistoryRules.Record rec = new CheckHistoryRules.Record(now, category, risk, "FILE_SCAN", action, list.version);
        st.saveHistoryRaw(CheckHistoryRules.appendAndSerialize(st.getHistoryRaw(), rec, now));
    }

    private static String sanitizeEntryLabel(String raw) {
        if (raw == null) return "member";
        String s = raw.replaceAll("[\\p{Cc}]", "").trim();
        return s.length() > 60 ? s.substring(0, 60) + "…" : s;
    }

    private static String sanitizeDisplayLabel(String rawLabel, String fallbackPkg) {
        if (rawLabel == null) return fallbackPkg;
        String cleaned = rawLabel
            .replaceAll("[\\p{Cc}\\u200B\\u200D\\u200E\\u200F\\uFEFF\\u2800\\u3164\\u202A-\\u202E\\u2066-\\u2069]", "")
            .trim();
        return cleaned.isEmpty() ? "(نام خالی/نامرئی) — " + fallbackPkg : cleaned;
    }

    private void renderReport(InspectionReport report) {
        if (report.error != null) {
            statusView.setText(report.error);
            return;
        }
        boolean incompleteArchive = report.archiveSummary != null && report.archiveSummary.incomplete;
        statusView.setText(incompleteArchive
            ? "بررسی ناقص پایان یافت (فایل نصب نشده است)."
            : "بررسی ایستا کامل شد (فایل نصب نشده است).");

        boolean highRisk = !report.warnings.isEmpty();
        int cardBg = report.verifiedOfficialSepar ? UiKit.GREEN_SOFT
            : (highRisk ? UiKit.RED_SOFT : (incompleteArchive ? UiKit.AMBER_SOFT : UiKit.SLATE_SOFT));
        String badgeLabel = report.verifiedOfficialSepar
            ? "✓ اصالت نسخهٔ رسمی سپر تأیید شد"
            : (highRisk
                ? "هشدار / نشانه برای بررسی (" + report.warnings.size() + " مورد)"
                : (incompleteArchive
                    ? "بررسی ناقص (برخی اعضا بررسی نشدند)"
                    : "تأیید نشده (نشانهٔ خطر واضحی در ساختار دیده نشد)"));
        int badgeTextColor = report.verifiedOfficialSepar ? UiKit.GREEN
            : (highRisk ? UiKit.RED : (incompleteArchive ? UiKit.AMBER : UiKit.SLATE));

        LinearLayout card = UiKit.card(this, cardBg);
        UiKit.add(this, card, UiKit.badge(this, badgeLabel, badgeTextColor, UiKit.CARD), 0);

        if (report.archiveSummary != null) {
            ArchiveInspectRules.ArchiveAssessment as = report.archiveSummary;
            String arcInfo = "نوع فایل: " + as.kind.labelFa
                + "\n• اعضای APK بررسی‌شده: " + as.inspectedMembers
                + " · بررسی‌نشده: " + as.uninspectedMembers
                + " · فایل جانبی: " + as.sidecarCount
                + "\n• سازگاری امضا بین بخش‌ها: " + (as.signatureConsistent ? "سازگار" : "ناهماهنگ/نامشخص");
            if (as.incompleteReasonFa != null && !as.incompleteReasonFa.isEmpty()) {
                arcInfo += "\n• علت ناقص بودن: " + as.incompleteReasonFa;
            }
            UiKit.add(this, card, UiKit.text(this, arcInfo, 13, UiKit.INK, false), 8);
        }

        if (report.bankResult != null && report.bankResult.status != BankAppVerifier.Status.NOT_BANKING_APP) {
            boolean bBad = report.bankResult.status.isHighRisk;
            boolean bPin = report.bankResult.status == BankAppVerifier.Status.OFFICIAL_CERT_PINNED;
            boolean bUnavail = report.bankResult.status == BankAppVerifier.Status.VERIFICATION_UNAVAILABLE;
            String pfx = bBad ? "🔴 " : (bPin ? "🟢 " : (bUnavail ? "⚪ " : "🟡 "));
            int bColor = bBad ? UiKit.RED : (bPin ? UiKit.GREEN : (bUnavail ? UiKit.MUTED : UiKit.AMBER));
            UiKit.add(this, card, UiKit.badge(this, pfx + report.bankResult.status.labelFa, bColor, UiKit.CARD), 8);
        }

        UiKit.add(this, card, UiKit.text(this, "نام برنامه: " + report.label, 16, UiKit.INK, true), 10);
        TextView pkg = UiKit.text(this, "شناسه بسته: " + report.packageName, 13, UiKit.MUTED, false);
        pkg.setTextDirection(View.TEXT_DIRECTION_LTR);
        UiKit.add(this, card, pkg, 4);

        if (highRisk) {
            UiKit.add(this, card, UiKit.text(this, "نشانه‌های مشاهده‌شده:", 15, UiKit.RED, true), 10);
            for (String w : report.warnings) {
                UiKit.add(this, card, UiKit.text(this, "• " + w, 14, UiKit.INK, false), 4);
            }
            UiKit.add(this, card, UiKit.text(this, "توصیه: اگر این فایل از لینک یا پیام ناشناس آمده، آن را نصب نکن و پاک کن.", 14, UiKit.RED, true), 10);
        } else if (report.verifiedOfficialSepar) {
            UiKit.add(this, card, UiKit.text(this, "امضای دیجیتال این فایل با گواهی رسمی «سپر» مطابقت دارد و مجوز خطرناکی ندارد.", 14, UiKit.GREEN, true), 10);
        } else {
            UiKit.add(this, card, UiKit.text(this, "نبود نشانهٔ واضح در بررسی ایستا به معنی امن بودن قطعی نیست. برنامه‌ها را فقط از فروشگاه رسمی نصب کن.", 14, UiKit.INK, false), 10);
        }

        // Collapsible hashes
        final LinearLayout techBox = UiKit.card(this, UiKit.SLATE_SOFT);
        techBox.setVisibility(View.GONE);
        TextView hash = UiKit.text(this, "File SHA-256: " + report.sha256, 12, UiKit.MUTED, false);
        hash.setTextDirection(View.TEXT_DIRECTION_LTR);
        UiKit.add(this, techBox, hash, 0);
        if (report.certSha256 != null) {
            TextView cert = UiKit.text(this, "Cert SHA-256: " + report.certSha256, 12, UiKit.MUTED, false);
            cert.setTextDirection(View.TEXT_DIRECTION_LTR);
            UiKit.add(this, techBox, cert, 4);
        }
        final Button techToggle = UiKit.secondaryButton(this, "نمایش اثرانگشت‌های فنی (SHA-256) ▾");
        techToggle.setOnClickListener(v -> {
            boolean show = techBox.getVisibility() != View.VISIBLE;
            techBox.setVisibility(show ? View.VISIBLE : View.GONE);
            techToggle.setText(show ? "بستن اثرانگشت‌های فنی ▴" : "نمایش اثرانگشت‌های فنی (SHA-256) ▾");
        });
        UiKit.add(this, card, techToggle, 10);
        UiKit.add(this, card, techBox, 6);

        Button shareReportBtn = UiKit.secondaryButton(this, "ارسال گزارش برای فرد مورداعتماد (با پیش‌نمایش)");
        shareReportBtn.setOnClickListener(v -> {
            final String text = buildReportShareText(report);
            new android.app.AlertDialog.Builder(this)
                .setTitle("پیش‌نمایش گزارش پیش از ارسال")
                .setMessage(text)
                .setPositiveButton("ارسال", (d, w) -> UiKit.sharePlainText(this, "گزارش بررسی فایل سپر", text))
                .setNegativeButton("انصراف", null)
                .show();
        });
        UiKit.add(this, card, shareReportBtn, 10);

        UiKit.add(this, resultContainer, card, 0);
    }

    private String buildReportShareText(InspectionReport report) {
        StringBuilder sb = new StringBuilder();
        sb.append("گزارش بررسی فایل نصبی پیش از نصب (اپ سپر):\n");
        sb.append("• نام برنامه: ").append(report.label).append("\n");
        sb.append("• شناسه بسته: ").append(report.packageName).append("\n");
        if (report.archiveSummary != null) {
            sb.append("• نوع آرشیو: ").append(report.archiveSummary.kind.labelFa)
                .append(" (بررسی‌شده: ").append(report.archiveSummary.inspectedMembers)
                .append("، بررسی‌نشده: ").append(report.archiveSummary.uninspectedMembers).append(")\n");
        }
        sb.append("• File SHA-256: ").append(report.sha256).append("\n");
        if (report.certSha256 != null) {
            sb.append("• Cert SHA-256: ").append(report.certSha256).append("\n");
        }
        if (report.warnings.isEmpty()) {
            sb.append("• نشانهٔ خطر واضحی در ساختار دیده نشد (نبود نشانه به معنی امن بودن قطعی نیست).\n");
        } else {
            sb.append("• نشانه‌های هشدار مشاهده‌شده:\n");
            for (String w : report.warnings) {
                sb.append("  - ").append(w).append("\n");
            }
        }
        return sb.toString();
    }

    private static String toHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(String.format(Locale.ROOT, "%02x", b & 0xff));
        }
        return sb.toString();
    }

    private static final class InspectionReport {
        final String error;
        final String label;
        final String packageName;
        final String versionName;
        final String sha256;
        final String certSha256;
        final String canonicalSignerSet;
        final long sizeBytes;
        final boolean verifiedOfficialSepar;
        final BankAppVerifier.Result bankResult;
        final List<String> warnings;
        final ArchiveInspectRules.ArchiveAssessment archiveSummary;

        InspectionReport(
            String error,
            String label,
            String packageName,
            String versionName,
            String sha256,
            String certSha256,
            String canonicalSignerSet,
            long sizeBytes,
            boolean verifiedOfficialSepar,
            BankAppVerifier.Result bankResult,
            List<String> warnings,
            ArchiveInspectRules.ArchiveAssessment archiveSummary
        ) {
            this.error = error;
            this.label = label;
            this.packageName = packageName;
            this.versionName = versionName;
            this.sha256 = sha256;
            this.certSha256 = certSha256;
            this.canonicalSignerSet = canonicalSignerSet == null ? "" : canonicalSignerSet;
            this.sizeBytes = sizeBytes;
            this.verifiedOfficialSepar = verifiedOfficialSepar;
            this.bankResult = bankResult;
            this.warnings = warnings;
            this.archiveSummary = archiveSummary;
        }

        static InspectionReport error(String msg) {
            return new InspectionReport(msg, null, null, null, null, null, null, 0, false, null, Collections.<String>emptyList(), null);
        }
    }
}
