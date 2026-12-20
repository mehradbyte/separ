package ir.separ.android;

import android.Manifest;
import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.os.Build;
import ir.separ.android.core.DeviceIntegrityRules;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Quiet, zero-spam threat notifier for Separ:
 * - Only posts a notification when a real Tier-2 high-risk app (old OR newly installed)
 *   or critical Device Integrity threat (Root / User-installed MitM CA cert) is detected.
 * - Deduplicates alerts via sorted fingerprint + 7-day repeat cooldown so users are NEVER nagged.
 * - Tapping the notification opens PermissionsAuditActivity with auto-scan to show a simple
 *   Persian explanation and 1-tap remediation steps.
 */
final class ThreatNotifier {

    static final String CHANNEL_ID = "separ_security_alerts";
    private static final int NOTIFICATION_ID = 1102;
    private static final long REPEAT_COOLDOWN_MS = 7L * 24L * 60L * 60L * 1000L; // 7 days

    enum NotificationState {
        READY("فعال و آمادهٔ هشدار (تأییدشده توسط سیستم)"),
        DISABLED_BY_USER("توسط شما خاموش شده است"),
        PERMISSION_DENIED("مجوز اعلان اندروید داده نشده است"),
        APP_NOTIFICATIONS_BLOCKED("اعلان‌های سپر از تنظیمات گوشی بسته است"),
        CHANNEL_BLOCKED("کانال «هشدارهای امنیتی سپر» در تنظیمات گوشی بی‌صدا یا مسدود است");

        final String labelFa;

        NotificationState(String labelFa) {
            this.labelFa = labelFa;
        }
    }

    private ThreatNotifier() {}

    static void ensureChannelExists(Context context) {
        if (Build.VERSION.SDK_INT < 26) return;
        NotificationManager nm = (NotificationManager) context.getApplicationContext()
            .getSystemService(Context.NOTIFICATION_SERVICE);
        if (nm == null) return;
        if (nm.getNotificationChannel(CHANNEL_ID) == null) {
            NotificationChannel ch = new NotificationChannel(
                CHANNEL_ID,
                "هشدارهای امنیتی سپر",
                NotificationManager.IMPORTANCE_HIGH
            );
            ch.setDescription("اعلان فقط در صورت شناسایی برنامهٔ پرریسک یا تهدید جدی روی گوشی");
            nm.createNotificationChannel(ch);
        }
    }

    /**
     * Checks not only runtime POST_NOTIFICATIONS (API 33+), but also the real system-level
     * NotificationManager.areNotificationsEnabled() (API 24+) and NotificationChannel importance (API 26+).
     */
    static NotificationState diagnose(Context context) {
        Context appCtx = context.getApplicationContext();
        SetupStateStore store = new SetupStateStore(appCtx);
        if (!store.isThreatAlertsEnabled()) {
            return NotificationState.DISABLED_BY_USER;
        }
        if (!hasNotificationPermission(appCtx)) {
            return NotificationState.PERMISSION_DENIED;
        }
        NotificationManager nm = (NotificationManager) appCtx.getSystemService(Context.NOTIFICATION_SERVICE);
        if (nm != null && Build.VERSION.SDK_INT >= 24 && !nm.areNotificationsEnabled()) {
            return NotificationState.APP_NOTIFICATIONS_BLOCKED;
        }
        if (nm != null && Build.VERSION.SDK_INT >= 26) {
            ensureChannelExists(appCtx);
            NotificationChannel ch = nm.getNotificationChannel(CHANNEL_ID);
            if (ch != null && ch.getImportance() == NotificationManager.IMPORTANCE_NONE) {
                return NotificationState.CHANNEL_BLOCKED;
            }
        }
        return NotificationState.READY;
    }

    static boolean isEffectivelyReady(Context context) {
        return diagnose(context) == NotificationState.READY;
    }

    static Intent buildNotificationSettingsIntent(Context context) {
        if (Build.VERSION.SDK_INT >= 26) {
            ensureChannelExists(context);
            Intent intent = new Intent(android.provider.Settings.ACTION_APP_NOTIFICATION_SETTINGS);
            intent.putExtra(android.provider.Settings.EXTRA_APP_PACKAGE, context.getPackageName());
            return intent;
        }
        Intent intent = new Intent(android.provider.Settings.ACTION_APPLICATION_DETAILS_SETTINGS);
        intent.setData(android.net.Uri.fromParts("package", context.getPackageName(), null));
        return intent;
    }

    static final class BackgroundScanOutcome {
        final boolean completedCleanly;
        final String errorFa;

        BackgroundScanOutcome(boolean completedCleanly, String errorFa) {
            this.completedCleanly = completedCleanly;
            this.errorFa = errorFa;
        }
    }

    static void scanAndNotifyIfNeeded(Context context) {
        scanAndNotifyWithOutcome(context);
    }

    static BackgroundScanOutcome scanAndNotifyWithOutcome(Context context) {
        Context appCtx = context.getApplicationContext();
        SetupStateStore store = new SetupStateStore(appCtx);
        NotificationState state = diagnose(appCtx);
        if (state != NotificationState.READY) {
            return new BackgroundScanOutcome(false, state.labelFa);
        }

        DeviceAudit.Scan report = DeviceAudit.scan(appCtx, false, false);
        if (report == null) {
            return new BackgroundScanOutcome(false, "نتیجهٔ بررسی پس‌زمینه در دسترس نبود.");
        }
        String fingerprint = buildThreatFingerprint(report);
        long now = System.currentTimeMillis();

        if (fingerprint.isEmpty()) {
            if (!store.getLastThreatAlertFingerprint().isEmpty()) {
                store.saveThreatAlertState("", 0L);
            }
            return new BackgroundScanOutcome(
                report.errorCount == 0,
                report.errorCount == 0 ? "" : "برخی بسته‌ها در اسکن پس‌زمینه قابل خواندن نبودند."
            );
        }

        boolean shouldNotify = DeviceIntegrityRules.shouldSendThreatNotification(
            fingerprint,
            store.getLastThreatAlertFingerprint(),
            store.getLastThreatAlertTimestamp(),
            now,
            REPEAT_COOLDOWN_MS
        );
        if (shouldNotify) {
            postAlertNotification(appCtx, report);
            store.saveThreatAlertState(fingerprint, now);
        }
        return new BackgroundScanOutcome(
            report.errorCount == 0,
            report.errorCount == 0 ? "" : "برخی بسته‌ها در اسکن پس‌زمینه قابل خواندن نبودند."
        );
    }

    /**
     * Posts a clearly labeled self-test notification without modifying real alert state or scan timestamps.
     */
    @SuppressWarnings("deprecation")
    static boolean postSelfTestNotification(Context context) {
        Context appCtx = context.getApplicationContext();
        if (diagnose(appCtx) != NotificationState.READY) return false;
        NotificationManager nm = (NotificationManager) appCtx.getSystemService(Context.NOTIFICATION_SERVICE);
        if (nm == null) return false;
        ensureChannelExists(appCtx);
        Notification.Builder builder = Build.VERSION.SDK_INT >= 26
            ? new Notification.Builder(appCtx, CHANNEL_ID)
            : new Notification.Builder(appCtx);
        builder.setSmallIcon(R.drawable.ic_shield_lock)
            .setContentTitle("🧪 اعلان آزمایشی سپر (خودآزمایی)")
            .setContentText("این یک اعلان آزمایشی بی‌خطر است؛ کانال هشدار سپر به‌درستی کار می‌کند.")
            .setAutoCancel(true);
        if (Build.VERSION.SDK_INT < 26) {
            builder.setPriority(Notification.PRIORITY_HIGH);
        }
        try {
            nm.notify(NOTIFICATION_ID + 1, builder.build());
            return true;
        } catch (SecurityException ignored) {
            return false;
        }
    }

    /**
     * Called when the user actively views a completed audit scan inside PermissionsAuditActivity,
     * preventing a redundant background notification for threats the user just saw.
     */
    static void recordUserViewedReport(Context context, DeviceAudit.Scan report) {
        if (report == null) return;
        SetupStateStore store = new SetupStateStore(context.getApplicationContext());
        String fp = buildThreatFingerprint(report);
        store.saveThreatAlertState(fp, fp.isEmpty() ? 0L : System.currentTimeMillis());
    }

    static boolean hasNotificationPermission(Context context) {
        if (Build.VERSION.SDK_INT < 33) {
            return true;
        }
        return context.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)
            == PackageManager.PERMISSION_GRANTED;
    }

    static String buildThreatFingerprint(DeviceAudit.Scan report) {
        if (report == null) return "";
        List<String> tokens = new ArrayList<>();
        if (report.entries != null) {
            for (DeviceAudit.Entry e : report.entries) {
                if (e != null && e.result != null && e.result.tier == 2 && e.packageName != null) {
                    tokens.add("app:" + e.packageName);
                }
            }
        }
        if (report.integrity != null && report.integrity.findings != null) {
            for (DeviceIntegrityRules.Finding f : report.integrity.findings) {
                if (f.severity == DeviceIntegrityRules.Severity.CRITICAL) {
                    tokens.add("int:" + f.id);
                }
            }
        }
        if (tokens.isEmpty()) return "";
        Collections.sort(tokens);
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < tokens.size(); i++) {
            if (i > 0) sb.append(",");
            sb.append(tokens.get(i));
        }
        return sb.toString();
    }

    @SuppressWarnings("deprecation")
    private static void postAlertNotification(Context context, DeviceAudit.Scan report) {
        NotificationManager nm = (NotificationManager) context.getSystemService(Context.NOTIFICATION_SERVICE);
        if (nm == null) return;

        if (Build.VERSION.SDK_INT >= 26) {
            NotificationChannel ch = new NotificationChannel(
                CHANNEL_ID,
                "هشدارهای امنیتی سپر",
                NotificationManager.IMPORTANCE_HIGH
            );
            ch.setDescription("اعلان فقط در صورت شناسایی برنامهٔ پرریسک یا تهدید جدی روی گوشی");
            nm.createNotificationChannel(ch);
        }

        String title = "⚠️ سپر: گوشی ممکن است در معرض خطر باشد";
        String body = buildHumanSummary(report);

        Intent openIntent = new Intent(context, PermissionsAuditActivity.class);
        openIntent.putExtra(PermissionsAuditActivity.EXTRA_AUTO_SCAN, true);
        openIntent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP);

        int piFlags = PendingIntent.FLAG_UPDATE_CURRENT;
        if (Build.VERSION.SDK_INT >= 23) {
            piFlags |= PendingIntent.FLAG_IMMUTABLE;
        }
        PendingIntent pi = PendingIntent.getActivity(context, NOTIFICATION_ID, openIntent, piFlags);

        Notification.Builder builder = Build.VERSION.SDK_INT >= 26
            ? new Notification.Builder(context, CHANNEL_ID)
            : new Notification.Builder(context);

        builder.setSmallIcon(R.drawable.ic_shield_lock)
            .setContentTitle(title)
            .setContentText(body)
            .setStyle(new Notification.BigTextStyle().bigText(body))
            .setAutoCancel(true)
            .setContentIntent(pi);

        if (Build.VERSION.SDK_INT < 26) {
            builder.setPriority(Notification.PRIORITY_HIGH);
        }

        try {
            nm.notify(NOTIFICATION_ID, builder.build());
        } catch (SecurityException ignored) {
            // User revoked notification permission concurrently
        }
    }

    private static String buildHumanSummary(DeviceAudit.Scan report) {
        String firstApp = null;
        if (report.entries != null) {
            for (DeviceAudit.Entry e : report.entries) {
                if (e.result.tier == 2) {
                    firstApp = e.label;
                    break;
                }
            }
        }
        boolean hasCriticalInt = report.integrity != null && report.integrity.hasCritical();

        if (report.highCount > 0 && hasCriticalInt) {
            return "بررسی سپر " + report.highCount + " برنامهٔ پرریسک (از جمله «" + firstApp
                + "») و یک نشانهٔ خطرناک در سلامت پایهٔ گوشی را شناسایی کرد. برای دیدن گزارش ساده و راه‌حل، سپر را باز کن.";
        }
        if (report.highCount == 1 && firstApp != null) {
            return "برنامهٔ «" + firstApp
                + "» نشانه‌های پرریسک (بدافزار یا جاسوس‌افزار) دارد. برای دیدن گزارش ساده و راهنمای حذف، سپر را باز کن.";
        }
        if (report.highCount > 1) {
            return report.highCount + " برنامهٔ پرریسک (از جمله «" + firstApp
                + "») روی گوشی شناسایی شد. برای دیدن گزارش ساده و راه‌حل، سپر را باز کن.";
        }
        return "در بررسی سلامت پایهٔ سیستم نشانهٔ مهمی (مانند Root یا گواهی امنیتی ناشناس) مشاهده شد. برای دیدن گزارش ساده و راه‌حل، سپر را باز کن.";
    }
}
