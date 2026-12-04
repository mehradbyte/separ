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
import ir.separ.android.core.AuditRules;
import ir.separ.android.core.OfflineThreatList;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Offline Pre-Install APK Inspector ("بررسی فایل نصبی پیش از نصب").
 * - Uses Android Storage Access Framework (ACTION_OPEN_DOCUMENT): ZERO storage permission needed (API 23–35).
 * - Never executes or installs the APK; deletes temporary cache copy immediately after static inspection.
 * - Inspects:
 *   1. Known malware package IDs, APK SHA-256 hashes, and Signing Certificate SHA-256 digests.
 *   2. Declared SMS, Accessibility, Device Admin, Notification Listener, Overlay, and Installer permissions.
 *   3. Hidden ZWNJ/ZWSP/Braille (U+2800) names, Fake Separ, Fake Chrome (both app & activity labels),
 *      and excludeFromRecents cloaking.
 *   4. Raw ZIP Central Directory inspection for fake ZIP encryption flags (0x0001), stub-DEX + .so packers,
 *      and high-entropy disguised .proto payloads (Velora/Vision).
 */
public final class ApkInspectActivity extends Activity {

    private static final int REQ_PICK_APK = 401;
    private static final long MAX_APK_BYTES = 64L * 1024L * 1024L;
    private static final String OFFICIAL_SEPAR_CERT_SHA256 =
        "342abf24a80b81b55574d103250db0313f2846429bb486f131c07bb6220764aa";
    private static final String PERM_BIND_ACCESSIBILITY = "android.permission.BIND_ACCESSIBILITY_SERVICE";
    private static final String PERM_BIND_DEVICE_ADMIN = "android.permission.BIND_DEVICE_ADMIN";
    private static final String PERM_BIND_NOTIF_LISTENER = "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE";

    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private TextView statusView;
    private LinearLayout resultContainer;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        LinearLayout root = UiKit.attachScrollRoot(this);
        UiKit.add(this, root, UiKit.subHeader(this, "بررسی فایل APK پیش از نصب", "کاملاً آفلاین · بدون نصب یا اجرا"), 0);
        UiKit.add(
            this,
            root,
            UiKit.text(
                this,
                "اگر فایلی (مثل دعوت‌نامه، ابلاغیه یا برنامهٔ ناشناس) در تلگرام، ایتا یا دانلودها داری، بدون نصب کردن آن را انتخاب کن تا سپر دسترسی‌ها، گواهی امضا و نشانه‌های مخفی‌اش را آفلاین بررسی کند.",
                15,
                UiKit.MUTED,
                false
            ),
            6
        );

        Button pickBtn = UiKit.primaryButton(this, "انتخاب فایل APK برای بررسی (بدون نصب)");
        pickBtn.setOnClickListener(v -> launchPicker());
        UiKit.add(this, root, pickBtn, 14);

        statusView = UiKit.text(this, "", 14, UiKit.MUTED, false);
        statusView.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        UiKit.add(this, root, statusView, 8);

        resultContainer = UiKit.column(this);
        UiKit.add(this, root, resultContainer, 10);

        Button backBtn = UiKit.secondaryButton(this, "بازگشت به صفحهٔ اصلی");
        backBtn.setOnClickListener(v -> finish());
        UiKit.add(this, root, backBtn, 18);

        handleIncomingShare(getIntent());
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
        worker.shutdownNow();
        super.onDestroy();
    }

    private void launchPicker() {
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("application/vnd.android.package-archive");
        intent.putExtra(Intent.EXTRA_MIME_TYPES, new String[]{
            "application/vnd.android.package-archive",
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
        statusView.setText("در حال بررسی ایستا و آفلاین فایل…");
        resultContainer.removeAllViews();
        worker.execute(() -> {
            final InspectionReport report = inspectStatic(uri);
            runOnUiThread(() -> {
                if (!isDestroyed() && !isFinishing()) {
                    renderReport(report);
                }
            });
        });
    }

    @SuppressWarnings("deprecation")
    private InspectionReport inspectStatic(Uri uri) {
        File temp = null;
        try {
            temp = File.createTempFile("separ_inspect_", ".apk", getCacheDir());
            MessageDigest sha = MessageDigest.getInstance("SHA-256");
            long total = 0;
            try (InputStream in = getContentResolver().openInputStream(uri);
                 FileOutputStream out = new FileOutputStream(temp)) {
                if (in == null) {
                    return InspectionReport.error("فایل انتخاب‌شده قابل خواندن نبود.");
                }
                byte[] buf = new byte[16384];
                int n;
                while ((n = in.read(buf)) > 0) {
                    total += n;
                    if (total > MAX_APK_BYTES) {
                        return InspectionReport.error("اندازهٔ فایل بیش از ۶۴ مگابایت است و برای بررسی سریع پشتیبانی نمی‌شود.");
                    }
                    sha.update(buf, 0, n);
                    out.write(buf, 0, n);
                }
            }

            String shaHex = toHex(sha.digest());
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
            PackageInfo info = pm.getPackageArchiveInfo(temp.getAbsolutePath(), flags);
            if (info == null) {
                // Retry with minimal flags in case signature/component flags fail on a tampered APK
                info = pm.getPackageArchiveInfo(temp.getAbsolutePath(), PackageManager.GET_PERMISSIONS);
            }
            if (info == null) {
                return InspectionReport.error("این فایل یک بستهٔ APK معتبر اندروید نیست یا ساختار آن خراب است.");
            }

            String pkgName = info.packageName == null ? "نامشخص" : info.packageName;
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

            DeviceAudit.CertInfo certInfo = DeviceAudit.extractCertInfo(info);
            String certSha256 = certInfo == null ? null : certInfo.sha256;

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
            boolean activitySystemCloak = false;
            boolean activityHiddenName = false;

            if (info.requestedPermissions != null) {
                for (String perm : info.requestedPermissions) {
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
                            if (AuditRules.isChromeImpersonation(actLabel, pkgName)) {
                                activityChromeCloak = true;
                            }
                            if (AuditRules.isSeparImpersonation(actLabel, pkgName)) {
                                activitySeparCloak = true;
                            }
                            if (AuditRules.isSystemAppImpersonation(actLabel, pkgName)) {
                                activitySystemCloak = true;
                            }
                            if (AuditRules.hasSuspiciousHiddenNameChars(actLabel)) {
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
            String byInternalHash = scanInternalKnownMalwareComponents(temp);
            if (byInternalHash != null) {
                warnings.add("هشدار بحرانی (تطبیق هش فایل داخلی): بخش داخلی این بسته دقیقاً با جزء ثبت‌شدهٔ بدافزار یکسان است (" + byInternalHash + ") — هرگز نصب نکن!");
            }
            String byCert = ApkStructureRules.matchKnownMalwareCertSha256(certSha256);
            if (byCert == null) {
                OfflineThreatList.Indicator dynCert = activeList.matchCertSha256(certSha256);
                if (dynCert != null) byCert = dynCert.noteFa + " (" + dynCert.source + ")";
            }
            if (byCert != null) {
                warnings.add("هشدار بحرانی (تطبیق گواهی امضا): گواهی امضای دیجیتال این فایل با گواهی یک نمونهٔ بدافزار ثبت‌شده یکسان است (" + byCert + ") — نصب نکن!");
            }
            String byPkg = ApkStructureRules.matchKnownMalwarePackage(pkgName);
            if (byPkg == null) {
                OfflineThreatList.Indicator dynPkg = activeList.matchPackage(pkgName);
                if (dynPkg != null) byPkg = dynPkg.noteFa + " (" + dynPkg.source + ")";
            }
            if (byPkg != null) {
                warnings.add("هشدار جدی (تشابه شناسهٔ بسته): نام داخلی این برنامه («" + pkgName + "») با یک نمونهٔ گزارش‌شده یکسان است (" + byPkg + ") — آن را نصب نکن.");
            }
            if (certInfo != null && certInfo.suspiciousPackerCert) {
                warnings.add("گواهی امضای مشکوک پکر خودساخته (اعتبار " + certInfo.validityYears + " سال یا مشخصات جعلی مثل CN=np/O=np — الگوی بدافزار Velora).");
            }

            // 2. Brand / App impersonation & Official Separ APK Self-Verification
            boolean isOfficialSeparPkg = "ir.separ.android".equals(pkgName) || "ir.separ.android.play".equals(pkgName);
            boolean separImpersonation = AuditRules.isSeparImpersonation(rawLabel, pkgName) || activitySeparCloak;
            boolean claimsSepar = separImpersonation || isOfficialSeparPkg;
            boolean hasSensitiveForSepar = hasInternet || hasSms || hasInstaller || hasOverlay
                || hasAccessibilityService || hasDeviceAdmin || hasNotifListener || hasCallControl;
            boolean verifiedOfficialSepar = false;

            if (isOfficialSeparPkg) {
                boolean certMatchesOfficial = OFFICIAL_SEPAR_CERT_SHA256.equalsIgnoreCase(certSha256);
                if (!certMatchesOfficial) {
                    warnings.add("هشدار بحرانی: امضای دیجیتال این فایل با کلید رسمی «سپر» مطابقت ندارد — این نسخه جعلی یا دستکاری‌شده است! هرگز نصب نکن!");
                } else if (!hasSensitiveForSepar) {
                    verifiedOfficialSepar = true;
                }
            }
            if (separImpersonation) {
                warnings.add("هشدار جعل نام سپر: این فایل به اسم «سپر» است اما شناسهٔ بستهٔ رسمی سپر نیست!");
            }
            if (claimsSepar && hasSensitiveForSepar) {
                warnings.add("هشدار نسخهٔ جعلی سپر: سپر رسمی هرگز دسترسی اینترنت، پیامک، نصب برنامه، دسترس‌پذیری یا اعلان نمی‌خواهد!");
            }
            if (AuditRules.isChromeImpersonation(rawLabel, pkgName) || activityChromeCloak) {
                warnings.add("هشدار جعل نام کروم: این فایل در نام برنامه یا اکتیویتی پنهان (حتی در حالت غیرفعال) نام «Chrome» را گذاشته اما مرورگر رسمی گوگل کروم نیست!");
            }
            if (AuditRules.isSystemAppImpersonation(rawLabel, pkgName) || activitySystemCloak) {
                warnings.add("هشدار جعل برنامهٔ سیستمی: این فایل نام «گوگل پلی»، «تنظیمات» یا «آپدیت سیستم» را روی خود گذاشته اما برنامهٔ رسمی سیستم نیست!");
            }

            // 3. Sensitive permissions & special services
            if (hasSms) {
                warnings.add("درخواست دسترسی به پیامک‌ها (خواندن/دریافت/ارسال پیامک) — نشانهٔ اصلی بدافزارهای سرقت رمز پویا.");
            }
            if (hasSendSms) {
                warnings.add("درخواست مجوز ارسال پیامک از سیم‌کارت شما (SEND_SMS) — برای پخش خودکار پیامک فیشینگ از خط قربانی.");
            }
            if (hasCallControl) {
                warnings.add("درخواست شماره‌گیری خودکار یا کنترل تماس (CALL_PHONE) — قابل سوءاستفاده برای دایورت تماس و اجرای کد دستوری USSD (الگوی CatX).");
            }
            if (hasSms && hasMedia) {
                warnings.add("درخواست هم‌زمان پیامک و گالری عکس — بدافزارهای جدید مثل CatX عکس کارت بانکی و اسکرین‌شات رمزها را از گالری استخراج می‌کنند.");
            }
            if (hasSms && hasBatteryIgnore) {
                warnings.add("درخواست دور زدن بهینه‌سازی باتری (Doze) در کنار پیامک — برای زنده ماندن دائمی بدافزار در پس‌زمینه.");
            }
            if (hasAccessibilityService) {
                warnings.add("تعریف سرویس دسترس‌پذیری (Accessibility Service) — قابلیت کنترل کامل صفحه و خواندن رمزها.");
            }
            if (hasNotifListener) {
                warnings.add("تعریف سرویس خواندن اعلان‌ها (Notification Listener) — روش رایج برای خواندن رمز پویا از نوتیفیکیشن پیامک.");
            }
            if (hasDeviceAdmin) {
                warnings.add("تعریف مدیر دستگاه (Device Admin) — می‌تواند حذف برنامه را سخت یا گوشی را قفل کند.");
            }
            if (hasInstaller) {
                warnings.add("درخواست مجوز نصب برنامه‌های دیگر (REQUEST_INSTALL_PACKAGES — شگرد دراپرها برای دور زدن محدودیت اندروید ۱۳ تا ۱۶).");
            }
            if (hasOverlay) {
                warnings.add("درخواست نمایش روی سایر برنامه‌ها (Overlay).");
            }

            // 4. Stealth & cloaking indicators
            boolean hiddenName = AuditRules.hasSuspiciousHiddenNameChars(rawLabel) || activityHiddenName;
            if (hiddenName) {
                warnings.add("نام برنامه یا یکی از اکتیویتی‌های پنهان آن دارای کاراکتر مخفی/نامرئی (مثل Braille U+2800 یا ZWNJ) است.");
            }
            if (hasExcludeFromRecents && (hasSms || hasCallControl || hasAccessibilityService || hasNotifListener || hasDeviceAdmin || hiddenName || activityChromeCloak)) {
                warnings.add("تنظیم پنهان‌شدن از لیست برنامه‌های اخیر (excludeFromRecents) در کنار دسترسی حساس.");
            }

            // 5. Byte-level ZIP structural inspection + custom AppComponentFactory check
            ApkStructureRules.ZipInspection zip = ApkStructureRules.inspectApkZip(temp, true);
            if (customFactoryName != null && (zip.hasSmallStubDex() || zip.hasDisguisedEncryptedAsset()
                || zip.hasLargeEncryptedProto() || zip.fakeZipEncryption || zip.hasSpoofedMediaPayload()
                || hasSms || zip.nativeSoCount > 0)) {
                warnings.add("استفاده از AppComponentFactory سفارشی (" + customFactoryName + ") — نشانهٔ اصلی پکرهای بارگذاری کد مخفی در حافظه (الگوی Velora/Vision).");
            }
            if (zip.fakeZipEncryption) {
                warnings.add("دستکاری ضدآنالیز ZIP (بیت رمزنگاری جعلی روی " + zip.encryptedEntrySample + ") — شگرد شناخته‌شدهٔ بدافزار Velora/Vision برای فریب ابزارهای بررسی.");
            }
            if (zip.hasEmbeddedDropperPayload()) {
                warnings.add("فایل نصبی/کد مخفی‌شده داخل بسته (" + zip.embeddedDropperAsset + ") — نشانهٔ قوی بدافزار دراپر (Dropper Mode) برای دور زدن محدودیت‌های اندروید ۱۳ تا ۱۶!");
            }
            if (zip.hasSpoofedMediaPayload()) {
                warnings.add("هشدار بحرانی (فریب پسوند فایل): " + zip.spoofedMediaDetail);
            }
            if (zip.hasEmbeddedScrcpyTool()) {
                warnings.add("هشدار بحرانی (ابزار ضبط مخفی صفحه — الگوی TZRat): فایل نهفتهٔ «" + zip.embeddedScrcpyAsset + "» (scrcpy/ADB) داخل این بسته دیده شد که می‌تواند بدون نمایش علامت ضبط، صفحهٔ گوشی را زنده سرقت کند!");
            }
            if (zip.hasTinyDexPacker()) {
                warnings.add("ساختار پکر مشکوک: فایل classes.dex بسیار کوچک (" + zip.classesDexSize + " بایت) در کنار کتابخانهٔ بومی (.so).");
            }
            if (zip.largeProtoAsset != null) {
                String entropyNote = zip.largeProtoEntropy >= 0
                    ? String.format(Locale.ROOT, "، انتروپی %.2f/8.0", zip.largeProtoEntropy)
                    : "";
                warnings.add("پایلود رمزنگاری‌شدهٔ مشکوک در assets (" + zip.largeProtoAsset + " با حجم " + (zip.largeProtoSize / 1024) + " کیلوبایت" + entropyNote + " — الگوی شناخته‌شدهٔ بدافزار Velora/Vision).");
            } else if (zip.hasDisguisedEncryptedAsset() && (zip.hasSmallStubDex() || customFactoryName != null || hasSms)) {
                warnings.add(String.format(
                    Locale.ROOT,
                    "فایل باینری رمزنگاری‌شدهٔ ناشناس در assets/raw (%s، %d کیلوبایت، انتروپی %.2f/8.0) — احتمال بالای پیلود مرحلهٔ دوم پکر.",
                    zip.disguisedHighEntropyAsset,
                    zip.disguisedAssetSize / 1024,
                    zip.disguisedAssetEntropy
                ));
            }

            String displayLabel = sanitizeDisplayLabel(rawLabel, pkgName);
            return new InspectionReport(null, displayLabel, pkgName, shaHex, certSha256, total, verifiedOfficialSepar && warnings.isEmpty(), warnings);
        } catch (IOException | NoSuchAlgorithmException | RuntimeException e) {
            return InspectionReport.error("خطا در خواندن فایل APK.");
        } finally {
            if (temp != null && temp.exists()) {
                //noinspection ResultOfMethodCallIgnored
                temp.delete();
            }
        }
    }

    private static String scanInternalKnownMalwareComponents(File apkFile) {
        try (ZipFile zf = new ZipFile(apkFile)) {
            Enumeration<? extends ZipEntry> entries = zf.entries();
            byte[] buf = new byte[16384];
            while (entries.hasMoreElements()) {
                ZipEntry ze = entries.nextElement();
                String name = ze.getName();
                long size = ze.getSize();
                boolean relevant = "classes.dex".equals(name)
                    || (name.startsWith("lib/") && name.endsWith(".so"))
                    || (name.startsWith("assets/") && name.endsWith(".proto"));
                if (!relevant || size <= 0 || size > 2L * 1024L * 1024L) continue;
                try (InputStream in = zf.getInputStream(ze)) {
                    MessageDigest md = MessageDigest.getInstance("SHA-256");
                    int n;
                    while ((n = in.read(buf)) > 0) {
                        md.update(buf, 0, n);
                    }
                    String hit = ApkStructureRules.matchKnownMalwareComponentSha256(toHex(md.digest()));
                    if (hit != null) return hit + " (" + name + ")";
                } catch (IOException | NoSuchAlgorithmException ignored) {
                    // Fake-encrypted entry may throw; continue scanning remaining entries
                }
            }
        } catch (IOException | RuntimeException ignored) {
            // Tampered ZIP handled by ApkStructureRules.inspectApkZip
        }
        return null;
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
        statusView.setText("بررسی ایستا کامل شد (فایل نصب نشده است).");

        boolean highRisk = !report.warnings.isEmpty();
        int cardBg = report.verifiedOfficialSepar ? UiKit.GREEN_SOFT : (highRisk ? UiKit.AMBER_SOFT : UiKit.SLATE_SOFT);
        String badgeLabel = report.verifiedOfficialSepar
            ? "✓ اصالت نسخهٔ رسمی سپر تأیید شد"
            : (highRisk ? "نشانه برای بررسی (" + report.warnings.size() + " مورد)" : "تأیید نشده (نشانهٔ خطر واضحی در Manifest دیده نشد)");
        int badgeTextColor = report.verifiedOfficialSepar ? UiKit.GREEN : (highRisk ? UiKit.AMBER : UiKit.SLATE);
        int badgeBgColor = report.verifiedOfficialSepar ? android.graphics.Color.WHITE : (highRisk ? UiKit.RED_SOFT : UiKit.SLATE_SOFT);

        LinearLayout card = UiKit.card(this, cardBg);
        UiKit.add(
            this,
            card,
            UiKit.badge(this, badgeLabel, badgeTextColor, badgeBgColor),
            0
        );

        UiKit.add(this, card, UiKit.text(this, "نام برنامه: " + report.label, 17, UiKit.INK, true), 10);
        TextView pkg = UiKit.text(this, "شناسه بسته: " + report.packageName, 13, UiKit.MUTED, false);
        pkg.setTextDirection(View.TEXT_DIRECTION_LTR);
        UiKit.add(this, card, pkg, 4);

        TextView hash = UiKit.text(this, "APK SHA-256: " + report.sha256, 12, UiKit.MUTED, false);
        hash.setTextDirection(View.TEXT_DIRECTION_LTR);
        UiKit.add(this, card, hash, 4);

        if (report.certSha256 != null) {
            TextView cert = UiKit.text(this, "Cert SHA-256: " + report.certSha256, 12, UiKit.MUTED, false);
            cert.setTextDirection(View.TEXT_DIRECTION_LTR);
            UiKit.add(this, card, cert, 4);
        }

        if (report.verifiedOfficialSepar) {
            UiKit.add(
                this,
                card,
                UiKit.text(
                    this,
                    "امضای دیجیتال این فایل دقیقاً با گواهی رسمی «سپر» مطابقت دارد و هیچ مجوز خطرناکی (اینترنت، پیامک یا نصب خودکار) نمی‌خواهد. نصب یا به‌روزرسانی امن است.",
                    14,
                    UiKit.GREEN,
                    true
                ),
                10
            );
        } else if (highRisk) {
            UiKit.add(this, card, UiKit.text(this, "نشانه‌های مشاهده‌شده:", 16, UiKit.RED, true), 10);
            for (String w : report.warnings) {
                UiKit.add(this, card, UiKit.text(this, "• " + w, 15, UiKit.INK, false), 4);
            }
            UiKit.add(
                this,
                card,
                UiKit.text(this, "توصیه: اگر این فایل از لینک یا پیام ناشناس آمده، آن را نصب نکن و پاک کن.", 15, UiKit.RED, true),
                10
            );
        } else {
            UiKit.add(
                this,
                card,
                UiKit.text(
                    this,
                    "نبود نشانهٔ واضح در بررسی ایستا به معنی امن بودن قطعی نیست. برنامه‌ها را فقط از فروشگاه منتخب (بازار، مایکت یا گوگل پلی) نصب کن.",
                    14,
                    UiKit.INK,
                    false
                ),
                10
            );
        }

        Button shareReportBtn = UiKit.secondaryButton(this, "ارسال گزارش این فایل برای فرد مورداعتماد");
        shareReportBtn.setOnClickListener(v -> UiKit.sharePlainText(
            this,
            "مشورت دربارهٔ فایل نصبی APK",
            buildReportShareText(report)
        ));
        UiKit.add(this, card, shareReportBtn, 12);

        UiKit.add(this, resultContainer, card, 0);
    }

    private String buildReportShareText(InspectionReport report) {
        StringBuilder sb = new StringBuilder();
        sb.append("گزارش بررسی فایل APK پیش از نصب (اپ سپر):\n");
        sb.append("• نام برنامه: ").append(report.label).append("\n");
        sb.append("• شناسه بسته: ").append(report.packageName).append("\n");
        sb.append("• APK SHA-256: ").append(report.sha256).append("\n");
        if (report.certSha256 != null) {
            sb.append("• Cert SHA-256: ").append(report.certSha256).append("\n");
        }
        if (report.warnings.isEmpty()) {
            sb.append("• نشانهٔ خطر واضحی در Manifest دیده نشد (نبود نشانه به معنی امن بودن قطعی نیست).\n");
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
        final String sha256;
        final String certSha256;
        final long sizeBytes;
        final boolean verifiedOfficialSepar;
        final List<String> warnings;

        InspectionReport(
            String error,
            String label,
            String packageName,
            String sha256,
            String certSha256,
            long sizeBytes,
            boolean verifiedOfficialSepar,
            List<String> warnings
        ) {
            this.error = error;
            this.label = label;
            this.packageName = packageName;
            this.sha256 = sha256;
            this.certSha256 = certSha256;
            this.sizeBytes = sizeBytes;
            this.verifiedOfficialSepar = verifiedOfficialSepar;
            this.warnings = warnings;
        }

        static InspectionReport error(String msg) {
            return new InspectionReport(msg, null, null, null, null, 0, false, new ArrayList<String>());
        }
    }
}
