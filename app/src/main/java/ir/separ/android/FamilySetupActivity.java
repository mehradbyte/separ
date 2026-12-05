package ir.separ.android;

import android.Manifest;
import android.app.Activity;
import android.content.ActivityNotFoundException;
import android.content.ComponentName;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.os.Build;
import android.os.Bundle;
import android.provider.Settings;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.LinearLayout;
import android.widget.Toast;

/**
 * 2-Minute Family & Parents Security Checklist ("ایمن‌سازی ۲ دقیقه‌ای گوشی خانواده").
 * Gives non-technical family members a calm 5-step checklist persisted locally via SetupStateStore,
 * updated with smart threat alerts, OEM store support, and full device integrity audit.
 */
public final class FamilySetupActivity extends Activity {

    private static final int REQ_FAMILY_NOTIF = 604;

    private SetupStateStore store;
    private UiKit.ProtectionMeter meter;
    private LinearLayout completionCard;

    private CheckBox cbUnknownSources;
    private CheckBox cbSmartAlerts;
    private CheckBox cbAudit;
    private CheckBox cbPlayProtect;
    private CheckBox cbAutoDownload;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        store = new SetupStateStore(this);
        LinearLayout root = UiKit.attachScrollRoot(this);
        UiKit.add(this, root, UiKit.subHeader(this, "ایمن‌سازی ۲ دقیقه‌ای خانواده", "چک‌لیست ۵ مرحله‌ای خیلی ساده برای پدر و مادر"), 0);
        UiKit.add(
            this,
            root,
            UiKit.text(
                this,
                "این ۵ کار ساده را یک بار روی گوشی خودت یا پدر و مادر انجام بده و تیک بزن تا خیال‌تان از لینک‌ها و برنامه‌های کلاهبرداری راحت شود.",
                14,
                UiKit.MUTED,
                false
            ),
            6
        );

        LinearLayout meterCard = UiKit.card(this);
        meter = new UiKit.ProtectionMeter(this);
        UiKit.add(this, meterCard, meter.container, 0);
        UiKit.add(this, root, meterCard, 12);

        completionCard = UiKit.card(this, UiKit.GREEN_SOFT);
        UiKit.add(
            this,
            completionCard,
            UiKit.text(this, "✓ این گوشی با موفقیت ایمن‌سازی شد!", 17, UiKit.GREEN, true),
            0
        );
        UiKit.add(
            this,
            completionCard,
            UiKit.text(
                this,
                "همهٔ ۵ مرحله انجام شدند. فقط این قانون طلایی یادت باشد: هرگز از لینک یا پیام‌رسان (حتی از طرف آشناها) برنامه نصب نکن و عکس کارت بانکی یا رمزها را در گالری نگه ندار.",
                14,
                UiKit.INK,
                false
            ),
            6
        );
        completionCard.setVisibility(android.view.View.GONE);
        UiKit.add(this, root, completionCard, 12);

        // Step 1: Close Unknown App Sources except Selected Store (+ OEM store)
        LinearLayout s1 = UiKit.card(this);
        UiKit.add(this, s1, UiKit.text(this, "۱. بستن نصب برنامه از لینک‌ها (حفظ بازار، مایکت و فروشگاه گوشی)", 16, UiKit.INK, true), 0);
        UiKit.add(
            this,
            s1,
            UiKit.text(this, "اجازهٔ نصب از مرورگرها، تلگرام، ایتا، روبیکا و واتساپ را ببند تا هیچ لینک جعلی نتواند برنامه‌ای نصب کند. فروشگاه‌های رسمی (بازار، مایکت، گوگل‌پلی و فروشگاه خود گوشی) همچنان باز می‌مانند.", 14, UiKit.MUTED, false),
            6
        );
        Button btnS1 = UiKit.primaryButton(this, "باز کردن بستن نصب از لینک‌ها");
        btnS1.setOnClickListener(v -> {
            Intent i = new Intent(this, ProtectionSetupActivity.class);
            i.putExtra(ProtectionSetupActivity.EXTRA_QUICK_LIST, true);
            startActivity(i);
        });
        UiKit.add(this, s1, btnS1, 10);
        cbUnknownSources = makeStepCheckBox("s1_unknown", "انجام دادم (نصب از لینک‌ها بسته شد)");
        UiKit.add(this, s1, cbUnknownSources, 8);
        UiKit.add(this, root, s1, 12);

        // Step 2: Enable quiet Smart Threat Alerts (zero spam)
        LinearLayout s2Alerts = UiKit.card(this);
        UiKit.add(this, s2Alerts, UiKit.text(this, "۲. روشن کردن «هشدار هوشمند خطر» (بدون مزاحمت)", 16, UiKit.INK, true), 0);
        UiKit.add(
            this,
            s2Alerts,
            UiKit.text(
                this,
                "اگر روزی برنامهٔ خطرناکی روی گوشی نصب شود یا تنظیمات پیامک/تلفن گوشی دست‌کاری شود، سپر یک بار خبر می‌دهد. وقتی گوشی سالم باشد هیچ اعلانی نمی‌فرستد.",
                14,
                UiKit.MUTED,
                false
            ),
            6
        );
        Button btnS2Alerts = UiKit.primaryButton(this, "روشن کردن هشدار هوشمند خطر");
        btnS2Alerts.setOnClickListener(v -> enableSmartAlertsFromFamily());
        UiKit.add(this, s2Alerts, btnS2Alerts, 10);
        cbSmartAlerts = makeStepCheckBox("s5_alerts", "روشن کردم (هشدار هوشمند فعال است)");
        if (store.isThreatAlertsEnabled() && ThreatNotifier.hasNotificationPermission(this)) {
            cbSmartAlerts.setChecked(true);
        }
        UiKit.add(this, s2Alerts, cbSmartAlerts, 8);
        UiKit.add(this, root, s2Alerts, 12);

        // Step 3: Run full phone security & integrity audit once (auto-scan!)
        LinearLayout s3Audit = UiKit.card(this);
        UiKit.add(this, s3Audit, UiKit.text(this, "۳. یک بار اجرای کامل «بررسی امنیت گوشی»", 16, UiKit.INK, true), 0);
        UiKit.add(
            this,
            s3Audit,
            UiKit.text(
                this,
                "با زدن دکمهٔ زیر، سپر خودکار همهٔ برنامه‌های پرریسک، برنامهٔ پیامک و تلفن پیش‌فرض و سلامت پایهٔ گوشی را چک می‌کند تا مطمئن شوی چیزی از قبل روی گوشی نمانده باشد.",
                14,
                UiKit.MUTED,
                false
            ),
            6
        );
        Button btnS3Audit = UiKit.primaryButton(this, "شروع خودکار بررسی امنیت گوشی");
        btnS3Audit.setOnClickListener(v -> {
            Intent i = new Intent(this, PermissionsAuditActivity.class);
            i.putExtra(PermissionsAuditActivity.EXTRA_AUTO_SCAN, true);
            startActivity(i);
        });
        UiKit.add(this, s3Audit, btnS3Audit, 10);
        cbAudit = makeStepCheckBox("s4_audit", "انجام دادم (مورد مشکوکی باقی نماند)");
        UiKit.add(this, s3Audit, cbAudit, 8);
        UiKit.add(this, root, s3Audit, 12);

        // Step 4: Check Google Play Protect
        LinearLayout s4Play = UiKit.card(this);
        UiKit.add(this, s4Play, UiKit.text(this, "۴. مطمئن شدن از روشن بودن Google Play Protect", 16, UiKit.INK, true), 0);
        UiKit.add(
            this,
            s4Play,
            UiKit.text(
                this,
                "سپر امنیتی خود گوگل روی اغلب گوشی‌ها جلوی بسیاری از بدافزارهای شناخته‌شده را می‌گیرد. در صفحهٔ بازشده مطمئن شو هر دو کلید Play Protect روشن هستند.",
                14,
                UiKit.MUTED,
                false
            ),
            6
        );
        Button btnS4Play = UiKit.secondaryButton(this, "باز کردن تنظیمات Play Protect / امنیت");
        btnS4Play.setOnClickListener(v -> openPlayProtect());
        UiKit.add(this, s4Play, btnS4Play, 10);
        cbPlayProtect = makeStepCheckBox("s2_play_protect", "بررسی کردم (Play Protect روشن است)");
        UiKit.add(this, s4Play, cbPlayProtect, 8);
        UiKit.add(this, root, s4Play, 12);

        // Step 5: Disable auto-download of files in messengers
        LinearLayout s5Dl = UiKit.card(this);
        UiKit.add(this, s5Dl, UiKit.text(this, "۵. خاموش کردن دانلود خودکار فایل در پیام‌رسان‌ها", 16, UiKit.INK, true), 0);
        UiKit.add(
            this,
            s5Dl,
            UiKit.text(
                this,
                "برای اینکه فایل‌های مشکوک اصلاً خودکار روی گوشی ذخیره نشوند:\n"
                    + "• در تلگرام، ایتا، روبیکا، شاد و واتساپ وارد «تنظیمات ← داده‌ها و ذخیره‌سازی (Data and Storage)» شو.\n"
                    + "• دانلود خودکار «فایل‌ها (Files)» را در حالت موبایل و وای‌فای خاموش کن.",
                14,
                UiKit.MUTED,
                false
            ),
            6
        );
        cbAutoDownload = makeStepCheckBox("s3_auto_dl", "انجام دادم (دانلود خودکار فایل خاموش شد)");
        UiKit.add(this, s5Dl, cbAutoDownload, 8);
        UiKit.add(this, root, s5Dl, 12);

        Button back = UiKit.secondaryButton(this, "بازگشت به صفحهٔ اصلی");
        back.setOnClickListener(v -> finish());
        UiKit.add(this, root, back, 16);

        refreshProgress();
    }

    private void enableSmartAlertsFromFamily() {
        store.setThreatAlertsEnabled(true);
        if (Build.VERSION.SDK_INT >= 33 && !ThreatNotifier.hasNotificationPermission(this)) {
            requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, REQ_FAMILY_NOTIF);
            return;
        }
        ThreatMonitorJobService.scheduleIfEnabled(this);
        cbSmartAlerts.setChecked(true);
        Toast.makeText(this, "هشدار هوشمند خطر فعال شد ✓", Toast.LENGTH_SHORT).show();
    }

    @Override
    public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        if (requestCode == REQ_FAMILY_NOTIF) {
            boolean granted = grantResults != null && grantResults.length > 0
                && grantResults[0] == PackageManager.PERMISSION_GRANTED;
            store.setThreatAlertsEnabled(granted);
            ThreatMonitorJobService.scheduleIfEnabled(this);
            cbSmartAlerts.setChecked(granted);
            Toast.makeText(
                this,
                granted ? "هشدار هوشمند خطر فعال شد ✓" : "اجازهٔ اعلان داده نشد؛ بررسی دستی همچنان کامل کار می‌کند.",
                Toast.LENGTH_LONG
            ).show();
        }
    }

    private CheckBox makeStepCheckBox(final String key, String label) {
        CheckBox cb = new CheckBox(this);
        cb.setText(label);
        cb.setTypeface(UiKit.font(this, true));
        cb.setTextColor(UiKit.INK);
        cb.setTextSize(14);
        cb.setChecked(store.getFamilyStepDone(key));
        cb.setOnCheckedChangeListener((buttonView, isChecked) -> {
            store.setFamilyStepDone(key, isChecked);
            refreshProgress();
        });
        return cb;
    }

    private void refreshProgress() {
        int done = 0;
        if (cbUnknownSources.isChecked()) done++;
        if (cbSmartAlerts.isChecked()) done++;
        if (cbAudit.isChecked()) done++;
        if (cbPlayProtect.isChecked()) done++;
        if (cbAutoDownload.isChecked()) done++;
        int pct = done * 20;

        if (done == 5) {
            meter.update(100, "پیشرفت ایمن‌سازی خانواده: ۱۰۰٪ (۵ از ۵ انجام شد)", UiKit.GREEN);
            completionCard.setVisibility(android.view.View.VISIBLE);
        } else {
            meter.update(
                pct,
                "پیشرفت ایمن‌سازی خانواده: " + pct + "٪ (" + done + " از ۵ مرحله)",
                pct >= 60 ? UiKit.GREEN_LIGHT : UiKit.AMBER
            );
            completionCard.setVisibility(android.view.View.GONE);
        }
    }

    private void openPlayProtect() {
        Intent verifyApps = new Intent();
        verifyApps.setComponent(new ComponentName(
            "com.google.android.gms",
            "com.google.android.gms.security.settings.VerifyAppsSettingsActivity"
        ));
        try {
            startActivity(verifyApps);
            return;
        } catch (ActivityNotFoundException | SecurityException ignored) {
            // Fall through to Security Settings
        }

        try {
            startActivity(new Intent(Settings.ACTION_SECURITY_SETTINGS));
        } catch (ActivityNotFoundException | SecurityException e) {
            try {
                startActivity(new Intent(Settings.ACTION_SETTINGS));
            } catch (ActivityNotFoundException | SecurityException unavailable) {
                Toast.makeText(
                    this,
                    "در فروشگاه Google Play روی عکس پروفایل ← Play Protect بزن.",
                    Toast.LENGTH_LONG
                ).show();
            }
        }
    }
}
