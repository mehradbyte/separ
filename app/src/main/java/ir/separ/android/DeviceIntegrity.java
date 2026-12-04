package ir.separ.android;

import android.annotation.SuppressLint;
import android.content.ComponentName;
import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.os.Build;
import android.provider.Settings;
import android.provider.Telephony;
import android.telecom.TelecomManager;
import ir.separ.android.core.DeviceIntegrityRules;
import java.io.File;
import java.lang.reflect.Method;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Calendar;
import java.util.Enumeration;
import java.util.List;

/**
 * 100% offline, zero-extra-permission basic Device Integrity collector:
 * 1. Root indicators (su/Magisk binary paths, known root manager packages, test-keys build tag).
 * 2. Verified Boot / Bootloader lock state (ro.boot.verifiedbootstate, ro.boot.flash.locked).
 * 3. User-installed CA certificates from AndroidCAStore ("user:" aliases — HTTPS MitM risk).
 * 4. Android security patch date age (Build.VERSION.SECURITY_PATCH, available on API 23+).
 *
 * Honest scope: user-space checks cannot defeat kernel-level root hiding, and Separ never claims to.
 */
final class DeviceIntegrity {

    private static final String[] ROOT_BINARY_PATHS = new String[]{
        "/system/bin/su",
        "/system/xbin/su",
        "/sbin/su",
        "/su/bin/su",
        "/system/sd/xbin/su",
        "/data/local/su",
        "/data/local/bin/su",
        "/data/local/xbin/su",
        "/vendor/bin/su",
        "/sbin/.magisk",
        "/data/adb/magisk",
        "/cache/.disable_magisk"
    };

    private static final String[] ROOT_MANAGER_PACKAGES = new String[]{
        "com.topjohnwu.magisk",
        "io.github.vvb2060.magisk",
        "me.weishu.kernelsu",
        "eu.chainfire.supersu",
        "com.koushikdutta.superuser",
        "com.noshufou.android.su",
        "com.thirdparty.superuser"
    };

    private DeviceIntegrity() {}

    static DeviceIntegrityRules.Assessment inspect(Context context) {
        boolean testKeys = Build.TAGS != null && Build.TAGS.contains("test-keys");

        List<String> foundPaths = new ArrayList<>();
        for (String path : ROOT_BINARY_PATHS) {
            try {
                if (new File(path).exists()) {
                    foundPaths.add(path);
                }
            } catch (SecurityException ignored) {
                // Restricted by SELinux — ignore cleanly
            }
        }

        List<String> foundRootPkgs = new ArrayList<>();
        PackageManager pm = context.getPackageManager();
        for (String pkg : ROOT_MANAGER_PACKAGES) {
            try {
                pm.getPackageInfo(pkg, 0);
                foundRootPkgs.add(pkg);
            } catch (PackageManager.NameNotFoundException | RuntimeException ignored) {
                // Not installed
            }
        }

        String verifiedBoot = readSystemProperty("ro.boot.verifiedbootstate");
        String flashLocked = readSystemProperty("ro.boot.flash.locked");

        List<String> userCaSubjects = readUserInstalledCaCertificates();

        String patchIso = Build.VERSION.SECURITY_PATCH;
        Calendar cal = Calendar.getInstance();
        int currentYear = cal.get(Calendar.YEAR);
        int currentMonth = cal.get(Calendar.MONTH) + 1;

        // 5. Default SMS app hijack check (zero extra permissions)
        String nonSysSmsPkg = null;
        String nonSysSmsLabel = null;
        try {
            String defSms = Telephony.Sms.getDefaultSmsPackage(context);
            if (defSms != null && !defSms.isEmpty()
                && !DeviceAudit.isAuthenticSystemPackage(pm, defSms)
                && !isPlayInstalledOfficialGoogleCommsApp(pm, defSms)) {
                nonSysSmsPkg = defSms;
                nonSysSmsLabel = resolveLabel(pm, defSms);
            }
        } catch (Throwable ignored) {
            // Unavailable on tablets without telephony
        }

        // 6. Default Dialer hijack check (API 23+, zero extra permissions)
        String nonSysDialerPkg = null;
        String nonSysDialerLabel = null;
        try {
            TelecomManager tm = (TelecomManager) context.getSystemService(Context.TELECOM_SERVICE);
            if (tm != null) {
                String defDialer = tm.getDefaultDialerPackage();
                if (defDialer != null && !defDialer.isEmpty()
                    && !DeviceAudit.isAuthenticSystemPackage(pm, defDialer)
                    && !isPlayInstalledOfficialGoogleCommsApp(pm, defDialer)) {
                    nonSysDialerPkg = defDialer;
                    nonSysDialerLabel = resolveLabel(pm, defDialer);
                }
            }
        } catch (Throwable ignored) {
            // Unavailable on non-telephony devices
        }

        // 7. Non-system Autofill Service check (zero extra permissions)
        String nonSysAutofillPkg = null;
        String nonSysAutofillLabel = null;
        try {
            String af = Settings.Secure.getString(context.getContentResolver(), "autofill_service");
            if (af != null && !af.isEmpty()) {
                ComponentName cn = ComponentName.unflattenFromString(af);
                String afPkg = cn != null ? cn.getPackageName() : null;
                if (afPkg != null && !afPkg.isEmpty()
                    && !"com.google.android.gms".equals(afPkg)
                    && !DeviceAudit.isAuthenticSystemPackage(pm, afPkg)) {
                    nonSysAutofillPkg = afPkg;
                    nonSysAutofillLabel = resolveLabel(pm, afPkg);
                }
            }
        } catch (Throwable ignored) {
            // Restricted on some ROMs
        }

        return DeviceIntegrityRules.assess(
            testKeys,
            foundPaths,
            foundRootPkgs,
            verifiedBoot,
            flashLocked,
            userCaSubjects,
            patchIso,
            currentYear,
            currentMonth,
            nonSysSmsPkg,
            nonSysSmsLabel,
            nonSysDialerPkg,
            nonSysDialerLabel,
            nonSysAutofillPkg,
            nonSysAutofillLabel
        );
    }

    /**
     * Prevents false positives on Samsung/Xiaomi devices where the user legitimately installed
     * Google Messages or Google Phone from Google Play (com.android.vending) as their default app.
     * Sideloaded apps spoofing these package names are still flagged.
     */
    @SuppressWarnings("deprecation")
    private static boolean isPlayInstalledOfficialGoogleCommsApp(PackageManager pm, String pkg) {
        if (!"com.google.android.apps.messaging".equals(pkg) && !"com.google.android.dialer".equals(pkg)) {
            return false;
        }
        try {
            String installer = Build.VERSION.SDK_INT >= 30
                ? pm.getInstallSourceInfo(pkg).getInstallingPackageName()
                : pm.getInstallerPackageName(pkg);
            return "com.android.vending".equals(installer);
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static String resolveLabel(PackageManager pm, String pkg) {
        try {
            ApplicationInfo ai = pm.getApplicationInfo(pkg, 0);
            CharSequence cs = ai.loadLabel(pm);
            if (cs != null && !cs.toString().trim().isEmpty()) {
                return cs.toString().trim();
            }
        } catch (Throwable ignored) {
            // Fallback to package name
        }
        return pkg;
    }

    @SuppressLint("PrivateApi")
    private static String readSystemProperty(String key) {
        try {
            Class<?> sp = Class.forName("android.os.SystemProperties");
            Method get = sp.getMethod("get", String.class, String.class);
            Object val = get.invoke(null, key, "");
            return val instanceof String ? ((String) val).trim() : "";
        } catch (Throwable ignored) {
            return "";
        }
    }

    private static List<String> readUserInstalledCaCertificates() {
        List<String> subjects = new ArrayList<>();
        try {
            KeyStore ks = KeyStore.getInstance("AndroidCAStore");
            ks.load(null, null);
            Enumeration<String> aliases = ks.aliases();
            while (aliases.hasMoreElements()) {
                String alias = aliases.nextElement();
                if (alias != null && alias.startsWith("user:")) {
                    String display = alias;
                    try {
                        Certificate cert = ks.getCertificate(alias);
                        if (cert instanceof X509Certificate) {
                            X509Certificate x509 = (X509Certificate) cert;
                            if (x509.getSubjectX500Principal() != null) {
                                String dn = x509.getSubjectX500Principal().getName();
                                if (dn != null && !dn.trim().isEmpty()) {
                                    display = extractReadableCn(dn);
                                }
                            }
                        }
                    } catch (Throwable ignored) {
                        // Fall back to alias
                    }
                    subjects.add(display);
                }
            }
        } catch (Throwable ignored) {
            // Unavailable on restricted ROM
        }
        return subjects;
    }

    private static String extractReadableCn(String dn) {
        for (String part : dn.split(",")) {
            String trimmed = part.trim();
            if (trimmed.startsWith("CN=") && trimmed.length() > 3) {
                return trimmed.substring(3).trim();
            }
        }
        return dn.length() > 60 ? dn.substring(0, 60) : dn;
    }
}
