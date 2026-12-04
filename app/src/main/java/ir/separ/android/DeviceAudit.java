package ir.separ.android;

import android.accessibilityservice.AccessibilityServiceInfo;
import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.pm.ActivityInfo;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.ServiceInfo;
import android.content.pm.Signature;
import android.content.pm.SigningInfo;
import android.os.Build;
import android.provider.Settings;
import android.view.accessibility.AccessibilityManager;
import ir.separ.android.core.ApkStructureRules;
import ir.separ.android.core.AuditRules;
import ir.separ.android.core.DeviceIntegrityRules;
import ir.separ.android.core.OfflineThreatList;
import java.io.ByteArrayInputStream;
import java.io.File;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.text.Collator;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.Date;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * On-demand device permissions, stealth-indicator, and forensic APK-structure audit.
 * Fully compatible with Android API 23–35 (explicit Comparator, zero extra permissions).
 * Detects:
 * - Granted sensitive permissions (SMS, SEND_SMS, CALL_PHONE, Media/Gallery), active Accessibility,
 *   active Device Admins, and active/declared Notification Listeners.
 * - Dormant/disabled backdoor activities (MATCH_DISABLED_COMPONENTS — catches Velora's hidden
 *   enabled="false" chrome & Braille-blank activities before FCM activation).
 * - Custom non-standard AppComponentFactory (API 28+) paired with stub-DEX/packer signals.
 * - Known malware package IDs, signing cert SHA-256s, and auto-generated packer X.509 certs.
 * - Fast (<1ms/app) raw ZIP inspection of installed user APKs for fake ZIP encryption flags,
 *   embedded dropper APKs/DEXs, and high-entropy disguised payloads.
 */
final class DeviceAudit {

    private static final long MAX_INSPECT_APK_BYTES = 64L * 1024L * 1024L;
    private static final String PERM_BIND_NOTIF_LISTENER = "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE";
    private static final String PERM_BIND_ACCESSIBILITY = "android.permission.BIND_ACCESSIBILITY_SERVICE";

    private DeviceAudit() {}

    static Scan scan(Context context, boolean includeSystem) {
        PackageManager pm = context.getPackageManager();
        Set<String> accessibility = new HashSet<>();
        Set<String> admins = new HashSet<>();
        Set<String> activeNotifListeners = readEnabledNotificationListeners(context);
        List<String> limitations = new ArrayList<>();

        if (!BuildConfig.HAS_BROAD_PACKAGE_VISIBILITY) {
            limitations.add(
                "این نسخه در حالت کم‌دسترسی (بدون QUERY_ALL_PACKAGES) است؛ بنابراین فقط برنامه‌هایی که سیستم اجازهٔ مشاهدهٔ آن‌ها را می‌دهد بررسی می‌شوند. برای بررسی کامل همهٔ برنامه‌های نصب‌شده، نسخهٔ مستقیم سپر را از صفحهٔ رسمی یا فروشگاه‌های منتخب دریافت کن."
            );
        }

        AccessibilityManager am = context.getSystemService(AccessibilityManager.class);
        try {
            if (am == null) throw new IllegalStateException();
            for (AccessibilityServiceInfo service : am.getEnabledAccessibilityServiceList(
                AccessibilityServiceInfo.FEEDBACK_ALL_MASK)) {
                if (service.getResolveInfo() != null && service.getResolveInfo().serviceInfo != null) {
                    accessibility.add(service.getResolveInfo().serviceInfo.packageName);
                }
            }
        } catch (RuntimeException e) {
            limitations.add("فهرست سرویس‌های فعال دسترس‌پذیری قابل خواندن نبود.");
        }

        OfflineThreatList activeList = SignedRulesStore.loadActiveThreatList(context);
        boolean usbDebuggingOn = readGlobalFlag(context, Settings.Global.ADB_ENABLED);
        boolean wirelessDebuggingOn = readGlobalFlag(context, "adb_wifi_enabled");
        boolean anyNonSystemAccessibilityActive = false;

        DevicePolicyManager dpm = context.getSystemService(DevicePolicyManager.class);
        try {
            if (dpm == null) throw new IllegalStateException();
            List<ComponentName> active = dpm.getActiveAdmins();
            if (active != null) {
                for (ComponentName item : active) {
                    admins.add(item.getPackageName());
                }
            }
        } catch (RuntimeException e) {
            limitations.add("فهرست مدیران فعال دستگاه قابل خواندن نبود.");
        }

        List<Entry> entries = new ArrayList<>();
        int inspected = 0;
        int skippedSystem = 0;
        int highCount = 0;
        int mediumCount = 0;
        int safeCount = 0;

        for (PackageInfo pkg : pm.getInstalledPackages(PackageManager.GET_PERMISSIONS)) {
            ApplicationInfo app = pkg.applicationInfo;
            if (app == null || context.getPackageName().equals(pkg.packageName)) continue;
            // Cryptographically unforgeable system/OEM check:
            // Android only sets FLAG_UPDATED_SYSTEM_APP when an update matches the read-only system partition's
            // private signing key, and checkSignatures("android", pkg) matches only the OS platform key.
            boolean system = isAuthenticSystemApp(pm, app, pkg.packageName);
            if (system && !includeSystem) {
                skippedSystem++;
                continue;
            }
            inspected++;

            Set<String> declared = new HashSet<>();
            Set<String> granted = new HashSet<>();
            String[] permissions = pkg.requestedPermissions;
            int[] flags = pkg.requestedPermissionsFlags;
            if (permissions != null) {
                for (int i = 0; i < permissions.length; i++) {
                    declared.add(permissions[i]);
                    if (flags != null && i < flags.length
                        && (flags[i] & PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0) {
                        granted.add(permissions[i]);
                    }
                }
            }

            CharSequence rawLabelCs = app.loadLabel(pm);
            String rawLabel = rawLabelCs == null ? "" : rawLabelCs.toString();
            boolean suspiciousName = !system && AuditRules.hasSuspiciousHiddenNameChars(rawLabel);
            boolean hiddenLauncherIcon = !system && pm.getLaunchIntentForPackage(pkg.packageName) == null;
            boolean separFake = !system && AuditRules.isSeparImpersonation(rawLabel, pkg.packageName);
            boolean chromeFake = !system && AuditRules.isChromeImpersonation(rawLabel, pkg.packageName);
            boolean systemFake = !system && AuditRules.isSystemAppImpersonation(rawLabel, pkg.packageName);
            boolean webApkFake = !system && AuditRules.isSuspiciousPhishingWebApk(rawLabel, pkg.packageName);

            String knownMalwareDetail = !system ? ApkStructureRules.matchKnownMalwarePackage(pkg.packageName) : null;
            if (!system && knownMalwareDetail == null) {
                OfflineThreatList.Indicator dynPkg = activeList.matchPackage(pkg.packageName);
                if (dynPkg != null) knownMalwareDetail = dynPkg.noteFa + " (" + dynPkg.source + ")";
            }
            if (!system && accessibility.contains(pkg.packageName)) {
                anyNonSystemAccessibilityActive = true;
            }
            boolean suspiciousPackerOrTampering = false;
            boolean notifListenerDeclared = false;
            boolean accessibilityDeclared = false;
            boolean vpnServiceDeclared = false;
            boolean nfcHceDeclared = false;

            if (!system) {
                boolean customFactory = Build.VERSION.SDK_INT >= 28
                    && ApkStructureRules.isSuspiciousAppComponentFactory(app.appComponentFactory);

                PerAppDetails details = inspectNonSystemPackage(pm, pkg.packageName);
                notifListenerDeclared = details.notifListenerDeclared;
                accessibilityDeclared = details.accessibilityDeclared;
                vpnServiceDeclared = details.vpnServiceDeclared;
                nfcHceDeclared = details.nfcHceDeclared;
                if (details.activityChromeCloak) chromeFake = true;
                if (details.activitySeparCloak) separFake = true;
                if (details.activitySystemCloak) systemFake = true;
                if (details.activityHiddenName) suspiciousName = true;

                if (knownMalwareDetail == null && details.cert != null && details.cert.sha256 != null) {
                    knownMalwareDetail = ApkStructureRules.matchKnownMalwareCertSha256(details.cert.sha256);
                    if (knownMalwareDetail == null) {
                        OfflineThreatList.Indicator dynCert = activeList.matchCertSha256(details.cert.sha256);
                        if (dynCert != null) knownMalwareDetail = dynCert.noteFa + " (" + dynCert.source + ")";
                    }
                }
                boolean hasSmsAny = !Collections.disjoint(granted, AuditRules.SMS)
                    || !Collections.disjoint(declared, AuditRules.SMS);

                if (app.sourceDir != null) {
                    File apkFile = new File(app.sourceDir);
                    if (apkFile.isFile() && apkFile.length() > 0 && apkFile.length() <= MAX_INSPECT_APK_BYTES) {
                        ApkStructureRules.ZipInspection zip = ApkStructureRules.inspectApkZip(apkFile, true);
                        if (zip.isHighRiskPackerOrTampering()) {
                            suspiciousPackerOrTampering = true;
                        } else if (customFactory && (zip.hasSmallStubDex() || zip.hasDisguisedEncryptedAsset()
                            || zip.hasLargeEncryptedProto() || (hasSmsAny && zip.nativeSoCount > 0))) {
                            suspiciousPackerOrTampering = true;
                        }
                    }
                }
                if (!suspiciousPackerOrTampering && details.cert != null && details.cert.suspiciousPackerCert
                    && (customFactory || hasSmsAny)) {
                    suspiciousPackerOrTampering = true;
                }
            }

            AuditRules.Assessment result = AuditRules.assess(
                granted,
                accessibility.contains(pkg.packageName),
                admins.contains(pkg.packageName),
                declared.contains(AuditRules.PREFIX + "SYSTEM_ALERT_WINDOW"),
                declared.contains(AuditRules.PREFIX + "REQUEST_INSTALL_PACKAGES"),
                hiddenLauncherIcon,
                suspiciousName,
                separFake,
                chromeFake,
                knownMalwareDetail != null,
                knownMalwareDetail,
                suspiciousPackerOrTampering,
                activeNotifListeners.contains(pkg.packageName),
                notifListenerDeclared,
                systemFake,
                accessibilityDeclared,
                webApkFake,
                vpnServiceDeclared,
                nfcHceDeclared
            );
            if (result.tier == 2) highCount++;
            else if (result.tier == 1) mediumCount++;
            else safeCount++;
            entries.add(new Entry(sanitizeLabel(rawLabel, pkg.packageName), pkg.packageName, result));
        }

        final Collator persian = Collator.getInstance(Locale.forLanguageTag("fa-IR"));
        Collections.sort(entries, new Comparator<Entry>() {
            @Override
            public int compare(Entry a, Entry b) {
                int tierCmp = Integer.compare(b.result.tier, a.result.tier);
                if (tierCmp != 0) return tierCmp;
                int labelCmp = persian.compare(a.label, b.label);
                if (labelCmp != 0) return labelCmp;
                return a.packageName.compareTo(b.packageName);
            }
        });
        DeviceIntegrityRules.Assessment integrity = DeviceIntegrity.inspect(context);

        return new Scan(
            entries,
            limitations,
            inspected,
            skippedSystem,
            highCount,
            mediumCount,
            safeCount,
            usbDebuggingOn,
            wirelessDebuggingOn,
            anyNonSystemAccessibilityActive,
            integrity
        );
    }

    /**
     * Cryptographically unforgeable check for authentic OS/OEM system apps (including system apps
     * legitimately updated via Google Play, Galaxy Store, GetApps, Bazaar, or Myket).
     * Never trusts package-name prefixes or installer strings alone.
     */
    static boolean isAuthenticSystemApp(PackageManager pm, ApplicationInfo app, String packageName) {
        if (app == null) return false;
        if ((app.flags & (ApplicationInfo.FLAG_SYSTEM | ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)) != 0) {
            return true;
        }
        try {
            return packageName != null
                && pm.checkSignatures("android", packageName) == PackageManager.SIGNATURE_MATCH;
        } catch (RuntimeException ignored) {
            return false;
        }
    }

    static boolean isAuthenticSystemPackage(PackageManager pm, String packageName) {
        if (pm == null || packageName == null || packageName.isEmpty()) return false;
        try {
            ApplicationInfo app = pm.getApplicationInfo(packageName, 0);
            return isAuthenticSystemApp(pm, app, packageName);
        } catch (PackageManager.NameNotFoundException | RuntimeException ignored) {
            return false;
        }
    }

    private static boolean readGlobalFlag(Context context, String settingName) {
        try {
            return Settings.Global.getInt(context.getContentResolver(), settingName, 0) == 1;
        } catch (RuntimeException e) {
            return false;
        }
    }

    private static Set<String> readEnabledNotificationListeners(Context context) {
        Set<String> result = new HashSet<>();
        try {
            String flat = Settings.Secure.getString(context.getContentResolver(), "enabled_notification_listeners");
            if (flat != null && !flat.isEmpty()) {
                for (String item : flat.split(":")) {
                    ComponentName cn = ComponentName.unflattenFromString(item);
                    if (cn != null && cn.getPackageName() != null) {
                        result.add(cn.getPackageName());
                    }
                }
            }
        } catch (RuntimeException ignored) {
            // Restricted on some Android 11+ devices; declared-service fallback still runs.
        }
        return result;
    }

    @SuppressWarnings("deprecation")
    private static PerAppDetails inspectNonSystemPackage(PackageManager pm, String packageName) {
        boolean notifDeclared = false;
        boolean accDeclared = false;
        boolean vpnDeclared = false;
        boolean nfcHceDeclared = false;
        boolean actChrome = false;
        boolean actSepar = false;
        boolean actSystem = false;
        boolean actHidden = false;
        CertInfo cert = null;
        try {
            int sigFlag = Build.VERSION.SDK_INT >= 28
                ? PackageManager.GET_SIGNING_CERTIFICATES
                : PackageManager.GET_SIGNATURES;
            int disabledFlag = Build.VERSION.SDK_INT >= 24
                ? PackageManager.MATCH_DISABLED_COMPONENTS
                : PackageManager.GET_DISABLED_COMPONENTS;
            PackageInfo detail = pm.getPackageInfo(
                packageName,
                PackageManager.GET_SERVICES | PackageManager.GET_ACTIVITIES | disabledFlag | sigFlag
            );
            if (detail != null) {
                if (detail.services != null) {
                    for (ServiceInfo svc : detail.services) {
                        if (svc == null) continue;
                        if (PERM_BIND_NOTIF_LISTENER.equals(svc.permission)) notifDeclared = true;
                        if (PERM_BIND_ACCESSIBILITY.equals(svc.permission)) accDeclared = true;
                        if ("android.permission.BIND_VPN_SERVICE".equals(svc.permission)) vpnDeclared = true;
                        if ("android.permission.BIND_NFC_SERVICE".equals(svc.permission)) nfcHceDeclared = true;
                    }
                }
                if (detail.activities != null) {
                    for (ActivityInfo act : detail.activities) {
                        if (act == null || (act.labelRes == 0 && act.nonLocalizedLabel == null)) continue;
                        try {
                            CharSequence cs = act.loadLabel(pm);
                            if (cs != null) {
                                String s = cs.toString();
                                if (AuditRules.isChromeImpersonation(s, packageName)) actChrome = true;
                                if (AuditRules.isSeparImpersonation(s, packageName)) actSepar = true;
                                if (AuditRules.isSystemAppImpersonation(s, packageName)) actSystem = true;
                                // Blank labels on internal non-exported dialog/splash activities are normal in Android;
                                // check blank labels ONLY on exported activities, while STILL checking hard invisible
                                // spoofing characters (ZWSP, Braille Blank, Bidi overrides, abused ZWNJ) on ALL activities!
                                boolean hiddenHit = act.exported
                                    ? AuditRules.hasSuspiciousHiddenNameChars(s)
                                    : AuditRules.hasHardHiddenNameChars(s);
                                if (hiddenHit) actHidden = true;
                            }
                        } catch (RuntimeException ignored) {
                            // Ignore malformed activity label resources
                        }
                    }
                }
                cert = extractCertInfo(detail);
            }
        } catch (PackageManager.NameNotFoundException | RuntimeException ignored) {
            // Best-effort enrichment; never fail scan for one package.
        }
        return new PerAppDetails(notifDeclared, accDeclared, vpnDeclared, nfcHceDeclared, actChrome, actSepar, actSystem, actHidden, cert);
    }

    @SuppressWarnings("deprecation")
    static CertInfo extractCertInfo(PackageInfo info) {
        if (info == null) return null;
        Signature[] sigs = null;
        if (Build.VERSION.SDK_INT >= 28 && info.signingInfo != null) {
            SigningInfo si = info.signingInfo;
            sigs = si.hasMultipleSigners() ? si.getApkContentsSigners() : si.getSigningCertificateHistory();
        }
        if ((sigs == null || sigs.length == 0) && info.signatures != null && info.signatures.length > 0) {
            sigs = info.signatures;
        }
        if (sigs == null || sigs.length == 0 || sigs[0] == null) return null;
        byte[] raw = sigs[0].toByteArray();
        String shaHex = null;
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(raw);
            StringBuilder sb = new StringBuilder(digest.length * 2);
            for (byte b : digest) {
                sb.append(String.format(Locale.ROOT, "%02x", b & 0xff));
            }
            shaHex = sb.toString();
        } catch (NoSuchAlgorithmException | RuntimeException ignored) {
            // Continue with X.509 metadata if possible
        }

        String subjectDn = null;
        long validityYears = 0;
        boolean suspiciousPacker = false;
        try {
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            X509Certificate cert = (X509Certificate) cf.generateCertificate(new ByteArrayInputStream(raw));
            if (cert != null) {
                subjectDn = cert.getSubjectX500Principal() != null
                    ? cert.getSubjectX500Principal().getName()
                    : null;
                Date nb = cert.getNotBefore();
                Date na = cert.getNotAfter();
                if (nb != null && na != null && na.after(nb)) {
                    long diffDays = (na.getTime() - nb.getTime()) / (1000L * 60L * 60L * 24L);
                    validityYears = diffDays / 365L;
                }
                suspiciousPacker = ApkStructureRules.isSuspiciousPackerCertificate(subjectDn, validityYears);
            }
        } catch (CertificateException | RuntimeException ignored) {
            // Non-standard cert encoding
        }
        return new CertInfo(shaHex, subjectDn, validityYears, suspiciousPacker);
    }

    private static String sanitizeLabel(String rawLabel, String fallbackPackage) {
        if (rawLabel == null) return fallbackPackage;
        String text = rawLabel
            .replaceAll("[\\p{Cc}\\u200B\\u200D\\u200E\\u200F\\uFEFF\\u2800\\u3164\\u202A-\\u202E\\u2066-\\u2069]", "")
            .trim();
        if (text.isEmpty()) return fallbackPackage;
        return text.length() > 100 ? text.substring(0, 100) : text;
    }

    static final class CertInfo {
        final String sha256;
        final String subjectDn;
        final long validityYears;
        final boolean suspiciousPackerCert;

        CertInfo(String sha256, String subjectDn, long validityYears, boolean suspiciousPackerCert) {
            this.sha256 = sha256;
            this.subjectDn = subjectDn;
            this.validityYears = validityYears;
            this.suspiciousPackerCert = suspiciousPackerCert;
        }
    }

    private static final class PerAppDetails {
        final boolean notifListenerDeclared;
        final boolean accessibilityDeclared;
        final boolean vpnServiceDeclared;
        final boolean nfcHceDeclared;
        final boolean activityChromeCloak;
        final boolean activitySeparCloak;
        final boolean activitySystemCloak;
        final boolean activityHiddenName;
        final CertInfo cert;

        PerAppDetails(
            boolean notifListenerDeclared,
            boolean accessibilityDeclared,
            boolean vpnServiceDeclared,
            boolean nfcHceDeclared,
            boolean activityChromeCloak,
            boolean activitySeparCloak,
            boolean activitySystemCloak,
            boolean activityHiddenName,
            CertInfo cert
        ) {
            this.notifListenerDeclared = notifListenerDeclared;
            this.accessibilityDeclared = accessibilityDeclared;
            this.vpnServiceDeclared = vpnServiceDeclared;
            this.nfcHceDeclared = nfcHceDeclared;
            this.activityChromeCloak = activityChromeCloak;
            this.activitySeparCloak = activitySeparCloak;
            this.activitySystemCloak = activitySystemCloak;
            this.activityHiddenName = activityHiddenName;
            this.cert = cert;
        }
    }

    static final class Entry {
        final String label;
        final String packageName;
        final AuditRules.Assessment result;

        Entry(String label, String packageName, AuditRules.Assessment result) {
            this.label = label;
            this.packageName = packageName;
            this.result = result;
        }
    }

    static final class Scan {
        final List<Entry> entries;
        final List<String> limitations;
        final int inspected;
        final int skippedSystem;
        final int highCount;
        final int mediumCount;
        final int safeCount;
        final boolean usbDebuggingOn;
        final boolean wirelessDebuggingOn;
        final boolean anyNonSystemAccessibilityActive;
        final DeviceIntegrityRules.Assessment integrity;

        Scan(
            List<Entry> entries,
            List<String> limitations,
            int inspected,
            int skippedSystem,
            int highCount,
            int mediumCount,
            int safeCount,
            boolean usbDebuggingOn,
            boolean wirelessDebuggingOn,
            boolean anyNonSystemAccessibilityActive,
            DeviceIntegrityRules.Assessment integrity
        ) {
            this.entries = entries;
            this.limitations = limitations;
            this.inspected = inspected;
            this.skippedSystem = skippedSystem;
            this.highCount = highCount;
            this.mediumCount = mediumCount;
            this.safeCount = safeCount;
            this.usbDebuggingOn = usbDebuggingOn;
            this.wirelessDebuggingOn = wirelessDebuggingOn;
            this.anyNonSystemAccessibilityActive = anyNonSystemAccessibilityActive;
            this.integrity = integrity;
        }
    }
}
