package ir.separ.android;

import android.accessibilityservice.AccessibilityServiceInfo;
import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ActivityInfo;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.content.pm.ServiceInfo;
import android.content.pm.Signature;
import android.content.pm.SigningInfo;
import android.os.Build;
import android.provider.Settings;
import android.view.accessibility.AccessibilityManager;
import ir.separ.android.core.ApkStructureRules;
import ir.separ.android.core.AuditHistoryRules;
import ir.separ.android.core.AuditRules;
import ir.separ.android.core.BankAppVerifier;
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
        return scan(context, includeSystem, false);
    }

    static Scan scan(Context context, boolean includeSystem, boolean recordHistory) {
        SetupStateStore stateStore = new SetupStateStore(context);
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
        long scanStartMs = System.currentTimeMillis();
        int visibleTotal = 0;
        int inspected = 0;
        int skippedSystem = 0;
        int errorCount = 0;
        int highCount = 0;
        int mediumCount = 0;
        int safeCount = 0;

        List<PackageInfo> installedList;
        try {
            installedList = pm.getInstalledPackages(PackageManager.GET_PERMISSIONS);
        } catch (RuntimeException e) {
            installedList = Collections.emptyList();
            limitations.add("فهرست برنامه‌های نصب‌شده از سیستم‌عامل قابل خواندن نبود.");
            errorCount++;
        }

        for (PackageInfo pkg : installedList) {
            ApplicationInfo app = pkg.applicationInfo;
            if (app == null || context.getPackageName().equals(pkg.packageName)) continue;
            visibleTotal++;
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
            boolean popularCloak = !system && AuditRules.isPopularAppCloaking(rawLabel, pkg.packageName);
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
            boolean reviewOnlyPackerCue = false;
            String structuralMalwareDetail = null;
            boolean notifListenerDeclared = false;
            boolean accessibilityDeclared = false;
            boolean vpnServiceDeclared = false;
            boolean nfcHceDeclared = false;
            boolean syncAdapterDeclared = false;
            boolean multiLauncherAliasCloak = false;
            BankAppVerifier.Result bankVerification = null;

            if (!system) {
                boolean customFactory = Build.VERSION.SDK_INT >= 28
                    && ApkStructureRules.isSuspiciousAppComponentFactory(app.appComponentFactory);

                PerAppDetails details = inspectNonSystemPackage(pm, pkg.packageName);
                if (details.inspectFailed) errorCount++;
                notifListenerDeclared = details.notifListenerDeclared;
                accessibilityDeclared = details.accessibilityDeclared;
                vpnServiceDeclared = details.vpnServiceDeclared;
                nfcHceDeclared = details.nfcHceDeclared;
                syncAdapterDeclared = details.syncAdapterDeclared;
                multiLauncherAliasCloak = details.multiLauncherAliasCloak;
                if (details.activityChromeCloak) chromeFake = true;
                if (details.activitySeparCloak) separFake = true;
                if (details.activitySystemCloak) systemFake = true;
                if (details.activityPopularCloak) popularCloak = true;
                if (details.activityHiddenName) suspiciousName = true;

                if (knownMalwareDetail == null && details.cert != null) {
                    for (String sigHex : details.cert.currentSigners) {
                        knownMalwareDetail = ApkStructureRules.matchKnownMalwareCertSha256(sigHex);
                        if (knownMalwareDetail == null) {
                            OfflineThreatList.Indicator dynCert = activeList.matchCertSha256(sigHex);
                            if (dynCert != null) knownMalwareDetail = dynCert.noteFa + " (" + dynCert.source + ")";
                        }
                        if (knownMalwareDetail != null) break;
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
                            structuralMalwareDetail = zip.buildForensicHighlightFa();
                        } else if (customFactory && (zip.hasSmallStubDex() || zip.hasLargeEncryptedProto()
                            || (zip.hasDisguisedEncryptedAsset() && (zip.classesDexSize < 1_000_000 || hasSmsAny))
                            || (hasSmsAny && zip.nativeSoCount > 0))) {
                            suspiciousPackerOrTampering = true;
                            structuralMalwareDetail = zip.buildForensicHighlightFa();
                        }
                        if (zip.hasReviewOnlyPackerCue()) {
                            reviewOnlyPackerCue = true;
                        }
                    }
                }
                if (!suspiciousPackerOrTampering && details.cert != null && details.cert.suspiciousPackerCert
                    && (customFactory || hasSmsAny)) {
                    suspiciousPackerOrTampering = true;
                }

                String prevPin = stateStore.getPinnedBankCert(pkg.packageName);
                BankAppVerifier.SigningEvidence sigEv = details.cert == null
                    ? new BankAppVerifier.SigningEvidence(
                        Collections.<String>emptySet(),
                        Collections.<String>emptySet(),
                        null,
                        false,
                        false,
                        Build.VERSION.SDK_INT >= 28
                    )
                    : details.cert.toSigningEvidence();

                bankVerification = BankAppVerifier.verifyWithSigningEvidence(
                    rawLabel,
                    pkg.packageName,
                    sigEv,
                    prevPin,
                    activeList.pinnedBankCertsFor(pkg.packageName),
                    granted,
                    accessibility.contains(pkg.packageName) || accessibilityDeclared,
                    admins.contains(pkg.packageName),
                    declared.contains(AuditRules.PREFIX + "REQUEST_INSTALL_PACKAGES")
                );
                // First-seen local baseline ONLY when no previous baseline exists; NEVER auto-overwrite on mismatch!
                if (recordHistory
                    && (bankVerification.status == BankAppVerifier.Status.OFFICIAL_MATCH
                        || bankVerification.status == BankAppVerifier.Status.OFFICIAL_CERT_PINNED)
                    && !bankVerification.canonicalSignerSet.isEmpty()
                    && prevPin.isEmpty()) {
                    stateStore.savePinnedBankCert(pkg.packageName, bankVerification.canonicalSignerSet);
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
                nfcHceDeclared,
                bankVerification,
                popularCloak,
                syncAdapterDeclared,
                multiLauncherAliasCloak,
                structuralMalwareDetail,
                reviewOnlyPackerCue
            );
            if (result.tier == 2) highCount++;
            else if (result.tier == 1) mediumCount++;
            else safeCount++;
            entries.add(new Entry(sanitizeLabel(rawLabel, pkg.packageName), pkg.packageName, result, bankVerification));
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

        List<AuditHistoryRules.AppRecord> currentSnapshot = new ArrayList<>();
        for (Entry e : entries) {
            int pFlags = 0;
            if (e.result.hasSms) pFlags |= AuditHistoryRules.FLAG_SMS;
            if (e.result.hasCallsOrContacts) pFlags |= AuditHistoryRules.FLAG_CALLS;
            if (e.result.hasAccessibilityOrAdmin) pFlags |= AuditHistoryRules.FLAG_ACCESSIBILITY_ADMIN;
            if (e.result.hasCameraMicLocation) pFlags |= AuditHistoryRules.FLAG_CAM_MIC_LOC;
            if (e.result.hasMedia) pFlags |= AuditHistoryRules.FLAG_MEDIA;
            if (e.result.hasBankAlert) pFlags |= AuditHistoryRules.FLAG_BANK_ALERT;
            currentSnapshot.add(new AuditHistoryRules.AppRecord(e.packageName, e.label, e.result.tier, pFlags));
        }
        List<AuditHistoryRules.AppRecord> previousSnapshot = AuditHistoryRules.deserialize(stateStore.getAuditSnapshotRaw());
        AuditHistoryRules.Diff changesDiff = AuditHistoryRules.diff(previousSnapshot, currentSnapshot);
        if (recordHistory && !includeSystem) {
            stateStore.saveAuditSnapshotRaw(AuditHistoryRules.serialize(currentSnapshot));
            stateStore.saveLastAuditMeta(System.currentTimeMillis(), highCount);
        } else if (recordHistory) {
            stateStore.saveLastAuditMeta(System.currentTimeMillis(), highCount);
        }

        long durationMs = Math.max(1L, System.currentTimeMillis() - scanStartMs);
        return new Scan(
            entries,
            limitations,
            visibleTotal,
            inspected,
            skippedSystem,
            errorCount,
            highCount,
            mediumCount,
            safeCount,
            usbDebuggingOn,
            wirelessDebuggingOn,
            anyNonSystemAccessibilityActive,
            integrity,
            changesDiff,
            durationMs,
            activeList.version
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
        boolean actPopular = false;
        boolean actHidden = false;
        boolean syncAdapterDeclared = false;
        boolean multiLauncherAliasCloak = false;
        boolean inspectFailed = false;
        CertInfo cert = null;
        try {
            int sigFlag = Build.VERSION.SDK_INT >= 28
                ? PackageManager.GET_SIGNING_CERTIFICATES
                : PackageManager.GET_SIGNATURES;
            int disabledFlag = Build.VERSION.SDK_INT >= 24
                ? PackageManager.MATCH_DISABLED_COMPONENTS
                : PackageManager.GET_DISABLED_COMPONENTS;
            Set<String> launcherActivityNames = new HashSet<>();
            try {
                List<ResolveInfo> syncSvcs = pm.queryIntentServices(
                    new Intent("android.content.SyncAdapter").setPackage(packageName), disabledFlag);
                List<ResolveInfo> authSvcs = pm.queryIntentServices(
                    new Intent("android.accounts.AccountAuthenticator").setPackage(packageName), disabledFlag);
                syncAdapterDeclared = (syncSvcs != null && !syncSvcs.isEmpty())
                    || (authSvcs != null && !authSvcs.isEmpty());
                List<ResolveInfo> launchers = pm.queryIntentActivities(
                    new Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER).setPackage(packageName),
                    disabledFlag);
                if (launchers != null) {
                    for (ResolveInfo ri : launchers) {
                        if (ri != null && ri.activityInfo != null && ri.activityInfo.name != null) {
                            launcherActivityNames.add(ri.activityInfo.name);
                        }
                    }
                }
                multiLauncherAliasCloak = launchers != null && launchers.size() >= 3;
            } catch (RuntimeException ignored) {
                // Non-fatal fallback
            }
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
                                // Keep Chrome/Separ/Popular-app cloaking checks across ALL activities (including disabled Velora aliases).
                                // Restrict generic system-name ("Settings"/"تنظیمات") and hidden-char checks to LAUNCHER activities
                                // so legitimate internal preferences/SDK screens never trigger false positives.
                                String s = cs.toString();
                                boolean isLauncher = act.name != null && launcherActivityNames.contains(act.name);
                                if (AuditRules.isChromeImpersonation(s, packageName)) actChrome = true;
                                if (AuditRules.isSeparImpersonation(s, packageName)) actSepar = true;
                                if (isLauncher && AuditRules.isSystemAppImpersonation(s, packageName)) actSystem = true;
                                if (AuditRules.isPopularAppCloaking(s, packageName)) actPopular = true;
                                if (isLauncher) {
                                    boolean hiddenHit = act.exported
                                        ? AuditRules.hasSuspiciousHiddenNameChars(s)
                                        : AuditRules.hasHardHiddenNameChars(s);
                                    if (hiddenHit) actHidden = true;
                                }
                            }
                        } catch (RuntimeException ignored) {
                            // Ignore malformed activity label resources
                        }
                    }
                }
                cert = extractCertInfo(detail);
            }
        } catch (PackageManager.NameNotFoundException | RuntimeException ignored) {
            inspectFailed = true;
        }
        return new PerAppDetails(notifDeclared, accDeclared, vpnDeclared, nfcHceDeclared, actChrome, actSepar, actSystem, actPopular, actHidden, syncAdapterDeclared, multiLauncherAliasCloak, inspectFailed, cert);
    }

    @SuppressWarnings("deprecation")
    static CertInfo extractCertInfo(PackageInfo info) {
        if (info == null) return null;
        java.util.Set<String> currentSet = new java.util.LinkedHashSet<>();
        java.util.Set<String> historySet = new java.util.LinkedHashSet<>();
        Signature primarySig = null;
        boolean rotationSupported = Build.VERSION.SDK_INT >= 28;

        if (Build.VERSION.SDK_INT >= 28 && info.signingInfo != null) {
            SigningInfo si = info.signingInfo;
            Signature[] apkSigners = si.getApkContentsSigners();
            if (apkSigners != null) {
                for (Signature s : apkSigners) {
                    if (s == null) continue;
                    if (primarySig == null) primarySig = s;
                    String h = sha256Hex(s.toByteArray());
                    if (h != null) currentSet.add(h);
                }
            }
            if (!si.hasMultipleSigners()) {
                Signature[] hist = si.getSigningCertificateHistory();
                if (hist != null) {
                    for (Signature s : hist) {
                        if (s == null) continue;
                        if (primarySig == null) primarySig = s;
                        String h = sha256Hex(s.toByteArray());
                        if (h != null) historySet.add(h);
                    }
                }
            }
            if (historySet.isEmpty()) {
                historySet.addAll(currentSet);
            }
        }
        if (currentSet.isEmpty() && info.signatures != null && info.signatures.length > 0) {
            for (Signature s : info.signatures) {
                if (s == null) continue;
                if (primarySig == null) primarySig = s;
                String h = sha256Hex(s.toByteArray());
                if (h != null) {
                    currentSet.add(h);
                    historySet.add(h);
                }
            }
        }
        if (currentSet.isEmpty() || primarySig == null) return null;

        String shaHex = currentSet.iterator().next();
        String subjectDn = null;
        long validityYears = 0;
        boolean suspiciousPacker = false;
        try {
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            X509Certificate cert = (X509Certificate) cf.generateCertificate(new ByteArrayInputStream(primarySig.toByteArray()));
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
        return new CertInfo(shaHex, currentSet, historySet, subjectDn, validityYears, suspiciousPacker, rotationSupported);
    }

    private static String sha256Hex(byte[] raw) {
        if (raw == null || raw.length == 0) return null;
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(raw);
            StringBuilder sb = new StringBuilder(digest.length * 2);
            for (byte b : digest) {
                sb.append(String.format(Locale.ROOT, "%02x", b & 0xff));
            }
            return sb.toString();
        } catch (NoSuchAlgorithmException | RuntimeException ignored) {
            return null;
        }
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
        final Set<String> currentSigners;
        final Set<String> signerHistory;
        final String subjectDn;
        final long validityYears;
        final boolean suspiciousPackerCert;
        final boolean rotationHistorySupported;

        CertInfo(
            String sha256,
            Set<String> currentSigners,
            Set<String> signerHistory,
            String subjectDn,
            long validityYears,
            boolean suspiciousPackerCert,
            boolean rotationHistorySupported
        ) {
            this.sha256 = sha256;
            this.currentSigners = Collections.unmodifiableSet(new java.util.LinkedHashSet<>(currentSigners));
            this.signerHistory = Collections.unmodifiableSet(new java.util.LinkedHashSet<>(signerHistory));
            this.subjectDn = subjectDn;
            this.validityYears = validityYears;
            this.suspiciousPackerCert = suspiciousPackerCert;
            this.rotationHistorySupported = rotationHistorySupported;
        }

        BankAppVerifier.SigningEvidence toSigningEvidence() {
            return new BankAppVerifier.SigningEvidence(
                currentSigners,
                signerHistory,
                subjectDn,
                suspiciousPackerCert,
                !currentSigners.isEmpty(),
                rotationHistorySupported
            );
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
        final boolean activityPopularCloak;
        final boolean activityHiddenName;
        final boolean syncAdapterDeclared;
        final boolean multiLauncherAliasCloak;
        final boolean inspectFailed;
        final CertInfo cert;

        PerAppDetails(
            boolean notifListenerDeclared,
            boolean accessibilityDeclared,
            boolean vpnServiceDeclared,
            boolean nfcHceDeclared,
            boolean activityChromeCloak,
            boolean activitySeparCloak,
            boolean activitySystemCloak,
            boolean activityPopularCloak,
            boolean activityHiddenName,
            boolean syncAdapterDeclared,
            boolean multiLauncherAliasCloak,
            boolean inspectFailed,
            CertInfo cert
        ) {
            this.notifListenerDeclared = notifListenerDeclared;
            this.accessibilityDeclared = accessibilityDeclared;
            this.vpnServiceDeclared = vpnServiceDeclared;
            this.nfcHceDeclared = nfcHceDeclared;
            this.activityChromeCloak = activityChromeCloak;
            this.activitySeparCloak = activitySeparCloak;
            this.activitySystemCloak = activitySystemCloak;
            this.activityPopularCloak = activityPopularCloak;
            this.activityHiddenName = activityHiddenName;
            this.syncAdapterDeclared = syncAdapterDeclared;
            this.multiLauncherAliasCloak = multiLauncherAliasCloak;
            this.inspectFailed = inspectFailed;
            this.cert = cert;
        }
    }

    static final class Entry {
        final String label;
        final String packageName;
        final AuditRules.Assessment result;
        final BankAppVerifier.Result bankVerification;

        Entry(String label, String packageName, AuditRules.Assessment result, BankAppVerifier.Result bankVerification) {
            this.label = label;
            this.packageName = packageName;
            this.result = result;
            this.bankVerification = bankVerification;
        }
    }

    static final class Scan {
        final List<Entry> entries;
        final List<String> limitations;
        final int visibleTotal;
        final int inspected;
        final int skippedSystem;
        final int errorCount;
        final int highCount;
        final int mediumCount;
        final int safeCount;
        final boolean usbDebuggingOn;
        final boolean wirelessDebuggingOn;
        final boolean anyNonSystemAccessibilityActive;
        final DeviceIntegrityRules.Assessment integrity;
        final AuditHistoryRules.Diff changesDiff;
        final long durationMs;
        final String rulesVersion;

        Scan(
            List<Entry> entries,
            List<String> limitations,
            int visibleTotal,
            int inspected,
            int skippedSystem,
            int errorCount,
            int highCount,
            int mediumCount,
            int safeCount,
            boolean usbDebuggingOn,
            boolean wirelessDebuggingOn,
            boolean anyNonSystemAccessibilityActive,
            DeviceIntegrityRules.Assessment integrity,
            AuditHistoryRules.Diff changesDiff,
            long durationMs,
            String rulesVersion
        ) {
            this.entries = entries;
            this.limitations = limitations;
            this.visibleTotal = visibleTotal;
            this.inspected = inspected;
            this.skippedSystem = skippedSystem;
            this.errorCount = errorCount;
            this.highCount = highCount;
            this.mediumCount = mediumCount;
            this.safeCount = safeCount;
            this.usbDebuggingOn = usbDebuggingOn;
            this.wirelessDebuggingOn = wirelessDebuggingOn;
            this.anyNonSystemAccessibilityActive = anyNonSystemAccessibilityActive;
            this.integrity = integrity;
            this.changesDiff = changesDiff;
            this.durationMs = durationMs;
            this.rulesVersion = rulesVersion;
        }
    }
}
