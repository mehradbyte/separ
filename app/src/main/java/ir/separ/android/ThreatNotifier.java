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

    private static final String CHANNEL_ID = "separ_security_alerts";
    private static final int NOTIFICATION_ID = 1102;
    private static final long REPEAT_COOLDOWN_MS = 7L * 24L * 60L * 60L * 1000L; // 7 days

    private ThreatNotifier() {}

    static void scanAndNotifyIfNeeded(Context context) {
        Context appCtx = context.getApplicationContext();
        SetupStateStore store = new SetupStateStore(appCtx);
        if (!store.isThreatAlertsEnabled()) return;
        if (!hasNotificationPermission(appCtx)) return;

        DeviceAudit.Scan report = DeviceAudit.scan(appCtx, false);
        String fingerprint = buildThreatFingerprint(report);
        long now = System.currentTimeMillis();

        if (fingerprint.isEmpty()) {
            // Device is clean: clear stale fingerprint silently so any future threat alerts immediately
            if (!store.getLastThreatAlertFingerprint().isEmpty()) {
                store.saveThreatAlertState("", 0L);
            }
            return;
        }

        boolean shouldNotify = DeviceIntegrityRules.shouldSendThreatNotification(
            fingerprint,
            store.getLastThreatAlertFingerprint(),
            store.getLastThreatAlertTimestamp(),
            now,
            REPEAT_COOLDOWN_MS
        );
        if (!shouldNotify) return;

        postAlertNotification(appCtx, report);
        store.saveThreatAlertState(fingerprint, now);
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
