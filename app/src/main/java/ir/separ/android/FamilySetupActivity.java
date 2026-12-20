package ir.separ.android;

import android.Manifest;
import android.app.Activity;
import android.content.ActivityNotFoundException;
import android.content.ComponentName;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.os.Build;
import android.os.Bundle;
import android.provider.Settings;
import android.view.View;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;
import ir.separ.android.core.ProtectionSetupModel;
import java.util.ArrayList;
import java.util.List;

/**
 * Honest 3-State Family & Parents Security Checklist ("تنظیمات خانواده و ایمن‌سازی ۵ مرحله‌ای").
 * Clearly distinguishes:
 * - 🟢 تأییدشده توسط سیستم (system-verified via Android APIs)
 * - 🟡 تأییدشده توسط کاربر (user-confirmed manual steps)
 * - ⚪ نیازمند بررسی
 * Never claims "100% immune/secured", and provides 1-tap toggle for Parent/Senior Mode.
 */
public final class FamilySetupActivity extends Activity {

    private static final int REQ_FAMILY_NOTIF = 604;

    private enum StepState {
        SYSTEM_VERIFIED("🟢 تأییدشده توسط سیستم"),
        USER_CONFIRMED("🟡 تأییدشده توسط کاربر"),
        NEEDS_REVIEW("⚪ نیازمند بررسی");

        final String labelFa;

        StepState(String labelFa) {
            this.labelFa = labelFa;
        }
    }

    private SetupStateStore store;
    private UiKit.ProtectionMeter meter;
    private LinearLayout completionCard;
    private LinearLayout realThreatBanner;
    private TextView completionBody;

    private TextView stUnknownBadge;
    private TextView stAlertBadge;
    private TextView stAuditBadge;
    private TextView stPlayBadge;
    private TextView stDlBadge;
    private TextView stDnsBadge;

    private CheckBox cbUnknownSources;
    private CheckBox cbSmartAlerts;
    private CheckBox cbAudit;
    private CheckBox cbPlayProtect;
    private CheckBox cbAutoDownload;
    private CheckBox cbPrivateDns;
    private Button fixNotifSettingsBtn;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        store = new SetupStateStore(this);
        LinearLayout root = UiKit.attachScrollRoot(this);
        UiKit.add(this, root, UiKit.subHeader(this, "تنظیمات خانواده", "حالت پدر و مادر + ۵ مرحلهٔ پیشنهادی حفاظت"), 0);

        // Parent / Senior Mode Quick Toggle Card
        LinearLayout parentCard = UiKit.card(this, UiKit.GREEN_SOFT);
        UiKit.add(this, parentCard, UiKit.text(this, "👨‍👩‍👧 حالت سادهٔ پدر و مادر", 16, UiKit.GREEN, true), 0);
        UiKit.add(
            this,
            parentCard,
            UiKit.text(
                this,
                "با روشن کردن این حالت، صفحهٔ اصلی سپر فقط ۳ دکمهٔ بزرگ با نوشتهٔ درشت‌تر نمایش می‌دهد: «پیام مشکوک دارم»، «گوشیم رو بررسی کن» و «کمک! روی لینک زدم».",
                13,
                UiKit.INK,
                false
            ),
            6
        );
        CheckBox parentToggle = new CheckBox(this);
        parentToggle.setText("فعال کردن حالت سادهٔ پدر و مادر");
        parentToggle.setTypeface(UiKit.font(this, true));
        parentToggle.setTextColor(UiKit.INK);
        parentToggle.setTextSize(14);
        parentToggle.setChecked(store.isParentModeEnabled());
        parentToggle.setOnCheckedChangeListener((btn, checked) -> {
            if (!btn.isPressed()) return;
            store.setParentModeEnabled(checked);
            Toast.makeText(
                this,
                checked ? "حالت پدر و مادر روشن شد ✓" : "حالت کامل سپر فعال شد.",
                Toast.LENGTH_SHORT
            ).show();
        });
        UiKit.add(this, parentCard, parentToggle, 8);
        UiKit.add(this, root, parentCard, 6);

        // Honest progress meter
        LinearLayout meterCard = UiKit.card(this);
        meter = new UiKit.ProtectionMeter(this);
        UiKit.add(this, meterCard, meter.container, 0);
        UiKit.add(
            this,
            meterCard,
            UiKit.text(
                this,
                "راهنما: 🟢 تأییدشده توسط سیستم · 🟡 تأییدشده توسط کاربر · ⚪ نیازمند بررسی",
                12,
                UiKit.MUTED,
                false
            ),
            8
        );
        UiKit.add(this, root, meterCard, 12);

        completionCard = UiKit.card(this, UiKit.GREEN_SOFT);
        UiKit.add(
            this,
            completionCard,
            UiKit.text(this, "✓ ۵ مرحلهٔ پیشنهادی حفاظت تکمیل شد.", 16, UiKit.GREEN, true),
            0
        );
        completionBody = UiKit.text(this, "", 13, UiKit.INK, false);
        UiKit.add(this, completionCard, completionBody, 6);
        completionCard.setVisibility(View.GONE);
        UiKit.add(this, root, completionCard, 12);

        realThreatBanner = UiKit.card(this, UiKit.RED_SOFT);
        UiKit.add(this, realThreatBanner, UiKit.text(this, "⚠️ هشدار: در آخرین بررسی گوشی مورد پرریسک ثبت شده است", 15, UiKit.RED, true), 0);
        UiKit.add(
            this,
            realThreatBanner,
            UiKit.text(this, "تیک زدن مراحل چک‌لیست هرگز خطر واقعی را پنهان نمی‌کند. ابتدا وارد «بررسی گوشی» شو و مورد پرریسک را برطرف کن.", 13, UiKit.INK, false),
            4
        );
        realThreatBanner.setVisibility(View.GONE);
        UiKit.add(this, root, realThreatBanner, 10);

        // Step 1: Close Unknown App Sources
        LinearLayout s1 = UiKit.card(this);
        UiKit.add(this, s1, UiKit.text(this, "۱. بستن نصب برنامه از لینک‌ها و پیام‌رسان‌ها", 16, UiKit.INK, true), 0);
        stUnknownBadge = UiKit.badge(this, StepState.NEEDS_REVIEW.labelFa, UiKit.MUTED, UiKit.SLATE_SOFT);
        UiKit.add(this, s1, stUnknownBadge, 6);
        UiKit.add(
            this,
            s1,
            UiKit.text(
                this,
                "اجازهٔ نصب از مرورگرها و پیام‌رسان‌ها را ببند تا هیچ لینک جعلی نتواند بدافزار نصب کند؛ فروشگاه‌های منتخب شما همچنان باز می‌مانند.",
                14,
                UiKit.MUTED,
                false
            ),
            6
        );
        Button btnS1 = UiKit.primaryButton(this, "باز کردن بستن نصب از لینک‌ها");
        btnS1.setOnClickListener(v -> {
            Intent i = new Intent(this, ProtectionSetupActivity.class);
            i.putExtra(ProtectionSetupActivity.EXTRA_QUICK_LIST, true);
            startActivity(i);
        });
        UiKit.add(this, s1, btnS1, 10);
        cbUnknownSources = makeStepCheckBox("s1_unknown", "تأیید دستی: نصب از لینک‌ها را بستم");
        UiKit.add(this, s1, cbUnknownSources, 8);
        UiKit.add(this, root, s1, 12);

        // Step 2: Quiet Smart Threat Alerts (with real OS + channel check!)
        LinearLayout s2Alerts = UiKit.card(this);
        UiKit.add(this, s2Alerts, UiKit.text(this, "۲. روشن کردن «هشدار هوشمند خطر»", 16, UiKit.INK, true), 0);
        stAlertBadge = UiKit.badge(this, StepState.NEEDS_REVIEW.labelFa, UiKit.MUTED, UiKit.SLATE_SOFT);
        UiKit.add(this, s2Alerts, stAlertBadge, 6);
        UiKit.add(
            this,
            s2Alerts,
            UiKit.text(
                this,
                "سپر هر ۱۲ ساعت (و پس از ری‌استارت گوشی) بررسی دوره‌ای انجام می‌دهد و فقط در صورت کشف تهدید جدی یک بار خبر می‌دهد.",
                14,
                UiKit.MUTED,
                false
            ),
            6
        );
        Button btnS2Alerts = UiKit.primaryButton(this, "روشن کردن هشدار هوشمند خطر");
        btnS2Alerts.setOnClickListener(v -> enableSmartAlertsFromFamily());
        UiKit.add(this, s2Alerts, btnS2Alerts, 10);

        fixNotifSettingsBtn = UiKit.secondaryButton(this, "اعلان گوشی بسته است · باز کردن تنظیمات اعلان");
        fixNotifSettingsBtn.setVisibility(View.GONE);
        fixNotifSettingsBtn.setOnClickListener(v -> {
            try {
                startActivity(ThreatNotifier.buildNotificationSettingsIntent(this));
            } catch (RuntimeException ignored) {
                Toast.makeText(this, "تنظیمات اعلان‌ها باز نشد.", Toast.LENGTH_SHORT).show();
            }
        });
        UiKit.add(this, s2Alerts, fixNotifSettingsBtn, 8);

        cbSmartAlerts = makeStepCheckBox("s5_alerts", "تأیید دستی: هشدار هوشمند را فعال کردم");
        UiKit.add(this, s2Alerts, cbSmartAlerts, 8);
        UiKit.add(this, root, s2Alerts, 12);

        // Step 3: Run full phone security & banking audit once
        LinearLayout s3Audit = UiKit.card(this);
        UiKit.add(this, s3Audit, UiKit.text(this, "۳. یک بار اجرای کامل «بررسی گوشی»", 16, UiKit.INK, true), 0);
        stAuditBadge = UiKit.badge(this, StepState.NEEDS_REVIEW.labelFa, UiKit.MUTED, UiKit.SLATE_SOFT);
        UiKit.add(this, s3Audit, stAuditBadge, 6);
        UiKit.add(
            this,
            s3Audit,
            UiKit.text(
                this,
                "همهٔ برنامه‌های پرریسک، برنامه‌های بانکی جعلی و سلامت پایهٔ گوشی را بررسی می‌کند.",
                14,
                UiKit.MUTED,
                false
            ),
            6
        );
        Button btnS3Audit = UiKit.primaryButton(this, "شروع خودکار بررسی گوشی");
        btnS3Audit.setOnClickListener(v -> {
            Intent i = new Intent(this, PermissionsAuditActivity.class);
            i.putExtra(PermissionsAuditActivity.EXTRA_AUTO_SCAN, true);
            startActivity(i);
        });
        UiKit.add(this, s3Audit, btnS3Audit, 10);
        cbAudit = makeStepCheckBox("s4_audit", "تأیید دستی: بررسی گوشی را انجام دادم");
        UiKit.add(this, s3Audit, cbAudit, 8);
        UiKit.add(this, root, s3Audit, 12);

        // Step 4: Check Google Play Protect (user-confirmed only)
        LinearLayout s4Play = UiKit.card(this);
        UiKit.add(this, s4Play, UiKit.text(this, "۴. بررسی روشن بودن Play Protect", 16, UiKit.INK, true), 0);
        stPlayBadge = UiKit.badge(this, StepState.NEEDS_REVIEW.labelFa, UiKit.MUTED, UiKit.SLATE_SOFT);
        UiKit.add(this, s4Play, stPlayBadge, 6);
        UiKit.add(
            this,
            s4Play,
            UiKit.text(
                this,
                "در صفحهٔ بازشده مطمئن شو محافظت امنیتی نصب برنامه‌ها روشن است (این مورد از طریق سیستم قابل خواندن نیست و با تأیید خودت ثبت می‌شود).",
                14,
                UiKit.MUTED,
                false
            ),
            6
        );
        Button btnS4Play = UiKit.secondaryButton(this, "باز کردن تنظیمات امنیت گوشی");
        btnS4Play.setOnClickListener(v -> openPlayProtect());
        UiKit.add(this, s4Play, btnS4Play, 10);
        cbPlayProtect = makeStepCheckBox("s2_play_protect", "بررسی کردم و روشن است");
        UiKit.add(this, s4Play, cbPlayProtect, 8);
        UiKit.add(this, root, s4Play, 12);

        // Step 5: Disable auto-download of files in messengers (user-confirmed only)
        LinearLayout s5Dl = UiKit.card(this);
        UiKit.add(this, s5Dl, UiKit.text(this, "۵. خاموش کردن دانلود خودکار فایل در پیام‌رسان‌ها", 16, UiKit.INK, true), 0);
        stDlBadge = UiKit.badge(this, StepState.NEEDS_REVIEW.labelFa, UiKit.MUTED, UiKit.SLATE_SOFT);
        UiKit.add(this, s5Dl, stDlBadge, 6);
        UiKit.add(
            this,
            s5Dl,
            UiKit.text(
                this,
                "در تلگرام، ایتا، روبیکا، شاد و واتساپ وارد «تنظیمات ← داده‌ها و ذخیره‌سازی» شو و دانلود خودکار «فایل‌ها (Files)» را خاموش کن.",
                14,
                UiKit.MUTED,
                false
            ),
            6
        );
        cbAutoDownload = makeStepCheckBox("s3_auto_dl", "دانلود خودکار فایل را خاموش کردم");
        UiKit.add(this, s5Dl, cbAutoDownload, 8);
        UiKit.add(this, root, s5Dl, 12);

        // Optional Step 6: Private DNS Guide (Section 3.2 — API 28+ only, never auto-modified or forced)
        LinearLayout s6Dns = UiKit.card(this);
        UiKit.add(this, s6Dns, UiKit.text(this, "۶. راهنمای DNS خصوصی (اختیاری)", 16, UiKit.INK, true), 0);
        stDnsBadge = UiKit.badge(
            this,
            Build.VERSION.SDK_INT >= 28 ? StepState.NEEDS_REVIEW.labelFa : "⚪ در این نسخهٔ اندروید در دسترس نیست",
            UiKit.MUTED,
            UiKit.SLATE_SOFT
        );
        UiKit.add(this, s6Dns, stDnsBadge, 6);
        UiKit.add(
            this,
            s6Dns,
            UiKit.text(
                this,
                "\u200FDNS خصوصی می‌تواند درخواست‌های پیدا کردن نشانی سایت‌ها را محافظت کند. با روشن بودن آن هم ممکن است لینک جعلی دریافت کنید.",
                14,
                UiKit.INK,
                false
            ),
            6
        );
        if (Build.VERSION.SDK_INT >= 28) {
            UiKit.add(
                this,
                s6Dns,
                UiKit.text(
                    this,
                    "مسیر معمول: تنظیمات ← شبکه و اینترنت (یا اتصالات ← تنظیمات اتصال بیشتر در سامسونگ) ← DNS خصوصی (Private DNS).\n"
                        + "• سپر هیچ تنظیم شبکه‌ای را خودکار تغییر نمی‌دهد و هیچ ارائه‌دهنده‌ای را مطلقاً امن معرفی یا تحمیل نمی‌کند.\n"
                        + "• اگر پس از تغییر دچار اختلال اینترنت شدی، همان‌جا گزینه را به حالت «خودکار (Automatic)» یا «خاموش» برگردان.",
                    13,
                    UiKit.MUTED,
                    false
                ),
                6
            );
            Button btnDns = UiKit.secondaryButton(this, "باز کردن تنظیمات شبکه / DNS خصوصی");
            btnDns.setOnClickListener(v -> openPrivateDnsSettings());
            UiKit.add(this, s6Dns, btnDns, 10);
            cbPrivateDns = makeStepCheckBox("s6_private_dns", "تأیید دستی: تنظیمات DNS خصوصی را بررسی کردم");
            UiKit.add(this, s6Dns, cbPrivateDns, 8);
        } else {
            UiKit.add(
                this,
                s6Dns,
                UiKit.text(
                    this,
                    "در این نسخهٔ اندروید (اندروید ۶ تا ۸ / API " + Build.VERSION.SDK_INT + ") تنظیمات سیستمی Private DNS در دسترس نیست. سایر مراحل سپر کاملاً روی گوشی شما کار می‌کنند.",
                    13,
                    UiKit.MUTED,
                    false
                ),
                6
            );
        }
        UiKit.add(this, root, s6Dns, 12);

        Button back = UiKit.secondaryButton(this, "بازگشت به صفحهٔ اصلی");
        back.setOnClickListener(v -> finish());
        UiKit.add(this, root, back, 16);

        refreshProgress();
    }

    @Override
    protected void onResume() {
        super.onResume();
        refreshProgress();
    }

    private void enableSmartAlertsFromFamily() {
        store.setThreatAlertsEnabled(true);
        if (Build.VERSION.SDK_INT >= 33 && !ThreatNotifier.hasNotificationPermission(this)) {
            requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, REQ_FAMILY_NOTIF);
            return;
        }
        ThreatMonitorJobService.scheduleIfEnabled(this);
        ThreatNotifier.NotificationState st = ThreatNotifier.diagnose(this);
        if (st == ThreatNotifier.NotificationState.READY) {
            cbSmartAlerts.setChecked(true);
            Toast.makeText(this, "هشدار هوشمند خطر فعال و تأیید شد ✓", Toast.LENGTH_SHORT).show();
        } else {
            Toast.makeText(this, "توجه: " + st.labelFa, Toast.LENGTH_LONG).show();
        }
        refreshProgress();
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
            refreshProgress();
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

    private StepState evaluateStep1UnknownSources() {
        if (Build.VERSION.SDK_INT >= 26) {
            try {
                List<ProtectionSetupModel.TargetSource> sources = ProtectionSetupActivity.discoverAllInstallCapableSources(
                    this,
                    store.getAllExcludedPackages()
                );
                List<String> pkgs = new ArrayList<>();
                for (ProtectionSetupModel.TargetSource s : sources) pkgs.add(s.packageName);
                if (!pkgs.isEmpty()) {
                    java.util.Map<String, ProtectionSetupModel.Status> map =
                        ProtectionSetupActivity.resolveEffectiveStatuses(this, pkgs, store);
                    ProtectionSetupModel.Summary sum = ProtectionSetupModel.summarize(pkgs, map);
                    if (sum.overallStatus == ProtectionSetupModel.Status.VERIFIED) {
                        return StepState.SYSTEM_VERIFIED;
                    }
                    if (sum.overallStatus == ProtectionSetupModel.Status.USER_CONFIRMED) {
                        return StepState.USER_CONFIRMED;
                    }
                }
            } catch (RuntimeException ignored) {
                // Fall back to user confirmation
            }
        }
        return cbUnknownSources.isChecked() ? StepState.USER_CONFIRMED : StepState.NEEDS_REVIEW;
    }

    private StepState evaluateStep2Alerts() {
        ThreatNotifier.NotificationState diag = ThreatNotifier.diagnose(this);
        boolean osBlocked = diag == ThreatNotifier.NotificationState.APP_NOTIFICATIONS_BLOCKED
            || diag == ThreatNotifier.NotificationState.CHANNEL_BLOCKED;
        fixNotifSettingsBtn.setVisibility(osBlocked ? View.VISIBLE : View.GONE);
        if (diag == ThreatNotifier.NotificationState.READY) {
            return StepState.SYSTEM_VERIFIED;
        }
        return (!osBlocked && cbSmartAlerts.isChecked()) ? StepState.USER_CONFIRMED : StepState.NEEDS_REVIEW;
    }

    private StepState evaluateStep3Audit() {
        long lastTs = store.getLastAuditTimestampMs();
        int lastHigh = store.getLastAuditHighCount();
        if (lastTs > 0 && lastHigh == 0) {
            return StepState.SYSTEM_VERIFIED;
        }
        return cbAudit.isChecked() ? StepState.USER_CONFIRMED : StepState.NEEDS_REVIEW;
    }

    private void applyBadgeStyle(TextView badge, StepState state) {
        badge.setText(state.labelFa);
        if (state == StepState.SYSTEM_VERIFIED) {
            badge.setTextColor(UiKit.GREEN);
            badge.setBackground(UiKit.shape(this, UiKit.GREEN_SOFT, 99));
        } else if (state == StepState.USER_CONFIRMED) {
            badge.setTextColor(UiKit.AMBER);
            badge.setBackground(UiKit.shape(this, UiKit.AMBER_SOFT, 99));
        } else {
            badge.setTextColor(UiKit.MUTED);
            badge.setBackground(UiKit.shape(this, UiKit.SLATE_SOFT, 99));
        }
    }

    private void refreshProgress() {
        StepState s1 = evaluateStep1UnknownSources();
        StepState s2 = evaluateStep2Alerts();
        StepState s3 = evaluateStep3Audit();
        StepState s4 = cbPlayProtect.isChecked() ? StepState.USER_CONFIRMED : StepState.NEEDS_REVIEW;
        StepState s5 = cbAutoDownload.isChecked() ? StepState.USER_CONFIRMED : StepState.NEEDS_REVIEW;

        applyBadgeStyle(stUnknownBadge, s1);
        applyBadgeStyle(stAlertBadge, s2);
        applyBadgeStyle(stAuditBadge, s3);
        applyBadgeStyle(stPlayBadge, s4);
        applyBadgeStyle(stDlBadge, s5);
        if (cbPrivateDns != null && stDnsBadge != null) {
            applyBadgeStyle(stDnsBadge, cbPrivateDns.isChecked() ? StepState.USER_CONFIRMED : StepState.NEEDS_REVIEW);
        }

        boolean realThreatOpen = store.getLastAuditHighCount() > 0;
        if (realThreatBanner != null) {
            realThreatBanner.setVisibility(realThreatOpen ? View.VISIBLE : View.GONE);
        }

        StepState[] all = new StepState[]{s1, s2, s3, s4, s5};
        int sysCount = 0;
        int usrCount = 0;
        int unreviewed = 0;
        for (StepState st : all) {
            if (st == StepState.SYSTEM_VERIFIED) sysCount++;
            else if (st == StepState.USER_CONFIRMED) usrCount++;
            else unreviewed++;
        }
        int done = sysCount + usrCount;
        int pct = done * 20;

        // Never equate checklist percentage with "phone is X% safe"
        if (done == 5 && !realThreatOpen) {
            meter.update(100, "چک‌لیست: ۵ از ۵ (" + sysCount + " تأیید سیستم · " + usrCount + " تأیید دستی)", UiKit.GREEN);
            completionBody.setText(
                sysCount + " مورد توسط سیستم تأیید شده و " + usrCount + " مورد با تأیید دستی خودت ثبت شده است.\n"
                    + "قانون طلایی: تکمیل چک‌لیست به معنای مصونیت قطعی نیست؛ هرگز از لینک یا پیام‌رسان برنامه نصب نکن و رمز پویا را به هیچ‌کس نگو."
            );
            completionCard.setVisibility(View.VISIBLE);
        } else {
            meter.update(
                pct,
                "چک‌لیست: " + sysCount + " تأیید سیستم · " + usrCount + " تأیید دستی · " + unreviewed + " بررسی‌نشده",
                realThreatOpen ? UiKit.RED : (done >= 3 ? UiKit.GREEN_LIGHT : UiKit.AMBER)
            );
            completionCard.setVisibility(View.GONE);
        }
    }

    private void openPrivateDnsSettings() {
        Intent[] candidates = new Intent[]{
            new Intent(Settings.ACTION_WIRELESS_SETTINGS),
            new Intent(Settings.ACTION_SETTINGS)
        };
        for (Intent intent : candidates) {
            try {
                startActivity(intent);
                return;
            } catch (ActivityNotFoundException | SecurityException ignored) {
                // Try next fallback
            }
        }
        Toast.makeText(this, "وارد تنظیمات گوشی ← شبکه و اینترنت ← DNS خصوصی شو.", Toast.LENGTH_LONG).show();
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
                    "در تنظیمات امنیت گوشی، بخش بررسی برنامه‌ها را باز کن.",
                    Toast.LENGTH_LONG
                ).show();
            }
        }
    }
}
