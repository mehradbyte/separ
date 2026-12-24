package ir.separ.android;

import android.Manifest;
import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;
import ir.separ.android.core.CheckHistoryRules;
import ir.separ.android.core.LinkAnalyzer;
import ir.separ.android.core.OemGuidance;
import ir.separ.android.core.OfflineThreatList;
import ir.separ.android.core.ProtectionSetupModel;
import ir.separ.android.core.QrPayloadRules;
import ir.separ.android.core.SignedRulesVerifier;
import java.io.IOException;
import java.io.InputStream;
import java.security.MessageDigest;
import java.util.List;
import java.util.Locale;

/**
 * Settings, Advanced Tools, Self-Test, Opt-In Minimal History & Technical Transparency Hub.
 * - Parent / Senior Mode + Auto Dark Mode
 * - Real notification, channel & JobScheduler health diagnostics (separate from manual scan!)
 * - Offline Threat List (.sepr) transparency (counts per category, real bankcert count, last import/error)
 * - Advanced local VPN config analyzer (VLESS / VMess / Trojan / SS)
 * - Optional built-in Self-Test (never pollutes real audit timestamps or threat counters!)
 * - Opt-in minimal history (OFF by default, auto 30-day expiry, 1-tap wipe, optional weekly summary)
 */
public final class SettingsActivity extends Activity {

    private static final int REQ_PICK_RULES = 512;
    private static final int REQ_POST_NOTIF = 513;

    private SetupStateStore store;
    private LinearLayout root;
    private OfflineTtsHelper selfTestTts;
    private TextView selfTestOutput;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        store = new SetupStateStore(this);
        selfTestTts = new OfflineTtsHelper(this, null);
        buildUi();
    }

    @Override
    protected void onResume() {
        super.onResume();
        buildUi();
    }

    @Override
    protected void onDestroy() {
        if (selfTestTts != null) {
            selfTestTts.shutdown();
        }
        super.onDestroy();
    }

    private void buildUi() {
        root = UiKit.attachScrollRoot(this);
        UiKit.add(this, root, UiKit.subHeader(this, "تنظیمات و امکانات تخصصی", "حالت ساده، ظاهر تاریک، پایش، ابزارهای پیشرفته و شفافیت"), 0);

        // 1. Parent / Senior Mode + Theme Card
        LinearLayout uxCard = UiKit.card(this);
        UiKit.add(this, uxCard, UiKit.text(this, "راحتی استفاده و ظاهر برنامه", 16, UiKit.INK, true), 0);

        CheckBox parentCb = new CheckBox(this);
        parentCb.setText("حالت پدر و مادر (صفحهٔ اصلی خیلی ساده با ۳ دکمهٔ بزرگ و فونت درشت‌تر)");
        parentCb.setTypeface(UiKit.font(this, true));
        parentCb.setTextColor(UiKit.INK);
        parentCb.setTextSize(14);
        parentCb.setChecked(store.isParentModeEnabled());
        parentCb.setOnCheckedChangeListener((btn, checked) -> {
            if (!btn.isPressed()) return;
            store.setParentModeEnabled(checked);
            Toast.makeText(this, checked ? "حالت پدر و مادر روشن شد ✓" : "حالت کامل سپر فعال شد.", Toast.LENGTH_SHORT).show();
            buildUi();
        });
        UiKit.add(this, uxCard, parentCb, 10);

        UiKit.add(this, uxCard, UiKit.text(this, "ظاهر برنامه (حالت تاریک):", 14, UiKit.MUTED, true), 12);
        LinearLayout themeRow = new LinearLayout(this);
        themeRow.setOrientation(LinearLayout.HORIZONTAL);
        int mode = store.getThemeMode();
        addThemeChoice(themeRow, "خودکار", 0, mode == 0);
        addThemeChoice(themeRow, "روشن", 1, mode == 1);
        addThemeChoice(themeRow, "تاریک", 2, mode == 2);
        UiKit.add(this, uxCard, themeRow, 6);
        UiKit.add(this, root, uxCard, 10);

        // 2. Real Notification & JobScheduler Health Card
        ThreatNotifier.NotificationState notifState = ThreatNotifier.diagnose(this);
        ThreatMonitorJobService.JobHealth jobHealth = ThreatMonitorJobService.inspectJobHealth(this);
        boolean notifHealthy = notifState == ThreatNotifier.NotificationState.READY;
        boolean notifBlockedByOs = notifState == ThreatNotifier.NotificationState.APP_NOTIFICATIONS_BLOCKED
            || notifState == ThreatNotifier.NotificationState.CHANNEL_BLOCKED;

        LinearLayout alertCard = UiKit.card(this, notifBlockedByOs ? UiKit.AMBER_SOFT : UiKit.CARD);
        UiKit.add(this, alertCard, UiKit.text(this, "وضعیت واقعی هشدارها و پایش دوره‌ای", 16, UiKit.INK, true), 0);

        int badgeColor = notifHealthy ? UiKit.GREEN : (notifBlockedByOs ? UiKit.RED : UiKit.AMBER);
        int badgeBg = notifHealthy ? UiKit.GREEN_SOFT : (notifBlockedByOs ? UiKit.RED_SOFT : UiKit.AMBER_SOFT);
        UiKit.add(this, alertCard, UiKit.badge(this, "اعلان: " + notifState.labelFa, badgeColor, badgeBg), 8);

        String schedErr = store.getLastJobScheduleError();
        String autoErr = store.getLastAutoError();
        String autoStats = "• وضعیت ثبت زمان‌بندی (Job): " + jobHealth.labelFa
            + "\n• آخرین تلاش پس‌زمینه: " + formatTs(store.getLastAutoAttemptTs())
            + "\n• آخرین موفقیت پس‌زمینه: " + formatTs(store.getLastAutoSuccessTs())
            + (schedErr.isEmpty() ? "" : "\n• خطای ثبت زمان‌بندی: " + schedErr)
            + (autoErr.isEmpty() ? "" : "\n• آخرین خطای اجرا: " + autoErr);
        UiKit.add(this, alertCard, UiKit.text(this, autoStats, 12, UiKit.MUTED, false), 8);

        CheckBox alertsCb = new CheckBox(this);
        alertsCb.setText("فعال بودن پایش دوره‌ای (تقریبی هر ۱۲ ساعت · پایدار پس از ری‌استارت)");
        alertsCb.setTypeface(UiKit.font(this, true));
        alertsCb.setTextColor(UiKit.INK);
        alertsCb.setTextSize(14);
        alertsCb.setChecked(store.isThreatAlertsEnabled());
        alertsCb.setOnCheckedChangeListener((btn, checked) -> {
            if (!btn.isPressed()) return;
            store.setThreatAlertsEnabled(checked);
            if (checked && Build.VERSION.SDK_INT >= 33 && !ThreatNotifier.hasNotificationPermission(this)) {
                requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, REQ_POST_NOTIF);
                return;
            }
            ThreatMonitorJobService.scheduleIfEnabled(this);
            buildUi();
        });
        UiKit.add(this, alertCard, alertsCb, 10);

        if (notifBlockedByOs || notifState == ThreatNotifier.NotificationState.PERMISSION_DENIED) {
            Button openNotifSettings = UiKit.primaryButton(this, "باز کردن تنظیمات اعلان‌های سپر در گوشی");
            openNotifSettings.setOnClickListener(v -> {
                try {
                    startActivity(ThreatNotifier.buildNotificationSettingsIntent(this));
                } catch (RuntimeException e) {
                    Toast.makeText(this, "تنظیمات اعلان‌ها باز نشد.", Toast.LENGTH_SHORT).show();
                }
            });
            UiKit.add(this, alertCard, openNotifSettings, 8);
        }

        UiKit.add(
            this,
            alertCard,
            UiKit.text(
                this,
                "توجه صادقانه: زمان‌بندی ۱۲ساعته تقریبی است و اندروید ممکن است آن را برای صرفه‌جویی باتری به تعویق بیندازد. سپر پایش لحظه‌ای یا تشخیص قطعی بلافاصله پس از نصب وعده نمی‌دهد؛ بهترین راه، اجرای بررسی دستی پس از نصب برنامه‌های جدید است.",
                12,
                UiKit.MUTED,
                false
            ),
            8
        );
        UiKit.add(this, root, alertCard, 12);

        // 3. Offline Threat List (.sepr) Freshness, Category Counts & Signed Import Card
        OfflineThreatList list = SignedRulesStore.loadActiveThreatList(this);
        long now = System.currentTimeMillis();
        boolean stale = OfflineThreatList.isStale(list.updatedAtIso, now);
        LinearLayout rulesCard = UiKit.card(this, stale ? UiKit.AMBER_SOFT : UiKit.CARD);
        UiKit.add(this, rulesCard, UiKit.text(this, "بانک اطلاعات تهدیدات (آفلاین)", 16, UiKit.INK, true), 0);
        UiKit.add(
            this,
            rulesCard,
            UiKit.badge(
                this,
                OfflineThreatList.freshnessBadgeFa(list.updatedAtIso, now),
                stale ? UiKit.AMBER : UiKit.GREEN,
                stale ? UiKit.CARD : UiKit.GREEN_SOFT
            ),
            8
        );
        String importErr = store.getLastRulesImportError();
        UiKit.add(
            this,
            rulesCard,
            UiKit.text(
                this,
                "• نسخهٔ قواعد: " + list.version + " (توالی: " + list.sequenceNumber + " · تاریخ: " + list.updatedAtIso + ")\n"
                    + "• وضعیت امضا: " + list.signatureStatus.labelFa + "\n"
                    + "• تفکیک شاخص‌های فعال: دامنه " + list.domainCount()
                    + " · بسته " + list.packageCount()
                    + " · گواهی بدافزار " + list.certCount()
                    + " · هش APK " + list.apkCount() + "\n"
                    + "• بسته‌های بانکی دارای مرجع امضای تأییدشده (bankcert): " + list.bankCertPackageCount() + " بسته (" + list.totalBankCertPinCount() + " گواهی)\n"
                    + "• آخرین ورود موفق فایل .sepr: " + formatTs(store.getLastRulesImportTs())
                    + (importErr.isEmpty() ? "" : "\n• آخرین خطای ورود فایل: " + importErr),
                12,
                UiKit.MUTED,
                false
            ),
            8
        );
        Button pickRulesBtn = UiKit.primaryButton(this, "وارد کردن فایل به‌روزرسانی آفلاین (.sepr)");
        pickRulesBtn.setOnClickListener(v -> launchRulesPicker());
        UiKit.add(this, rulesCard, pickRulesBtn, 10);
        UiKit.add(this, root, rulesCard, 12);

        // 4. Advanced Tools & Learning Group (VPN Config Analyzer lives here, NOT on Parent Mode home!)
        LinearLayout toolsGroup = UiKit.groupedCard(this);
        toolsGroup.addView(UiKit.menuRow(
            this,
            R.drawable.ic_link_scan,
            UiKit.INDIGO_SOFT,
            "تحلیل محلی تنظیمات اتصال (تخصصی)",
            "بررسی آفلاین ساختار vless / vmess / trojan / ss بدون تماس با سرور",
            () -> startActivity(new Intent(this, VpnConfigActivity.class))
        ));
        toolsGroup.addView(UiKit.hairline(this));
        toolsGroup.addView(UiKit.menuRow(
            this,
            R.drawable.ic_shield_lock,
            UiKit.GREEN_SOFT,
            "بستن نصب از لینک‌ها و فهرست سریع",
            "مدیریت برنامه‌های مجاز به نصب و فروشگاه‌های منتخب",
            () -> startActivity(new Intent(this, ProtectionSetupActivity.class))
        ));
        toolsGroup.addView(UiKit.hairline(this));
        toolsGroup.addView(UiKit.menuRow(
            this,
            R.drawable.ic_scam_edu,
            UiKit.BLUE_SOFT,
            "تله‌های رایج در ایران و تمرین اولیه",
            "آموزش ۳۰ ثانیه‌ای + اجرای مجدد نمونهٔ آموزشی بی‌خطر",
            () -> startActivity(new Intent(this, ScamExamplesActivity.class))
        ));
        toolsGroup.addView(UiKit.hairline(this));
        toolsGroup.addView(UiKit.menuRow(
            this,
            R.drawable.ic_scam_edu,
            UiKit.GREEN_SOFT,
            "مشاهدهٔ مجدد راهنمای اولین اجرا",
            "تمرین کوتاه و بی‌خطر با دامنهٔ آموزشی example.invalid",
            () -> startActivity(new Intent(this, OnboardingActivity.class))
        ));
        toolsGroup.addView(UiKit.hairline(this));
        toolsGroup.addView(UiKit.menuRow(
            this,
            R.drawable.ic_telegram,
            UiKit.BLUE_SOFT,
            "پشتیبانی و دریافت فایل آپدیت رسمی در تلگرام",
            "@SeparSupport_bot · هرگز رمز بانکی ارسال نکن",
            () -> UiKit.openTelegramSupport(this)
        ));
        UiKit.add(this, root, toolsGroup, 12);

        // 5. Optional Built-in Self-Test Card (never pollutes real stats!)
        LinearLayout selfTestCard = UiKit.card(this);
        UiKit.add(this, selfTestCard, UiKit.text(this, "🧪 خودآزمایی عملکرد سپر (اختیاری)", 16, UiKit.INK, true), 0);
        UiKit.add(
            this,
            selfTestCard,
            UiKit.text(
                this,
                "با نمونه‌های کاملاً مصنوعی و بی‌خطر بررسی می‌کند که موتور تحلیل لینک و QR، دیتابیس آفلاین، صدای فارسی محلی، اعلان و ثبت زمان‌بندی درست کار می‌کنند (زمان آخرین بررسی واقعی و شمارندهٔ خطر تغییر نمی‌کند).",
                12,
                UiKit.MUTED,
                false
            ),
            6
        );
        Button runSelfTestBtn = UiKit.secondaryButton(this, "اجرای خودآزمایی سپر");
        runSelfTestBtn.setOnClickListener(v -> runSelfTest());
        UiKit.add(this, selfTestCard, runSelfTestBtn, 8);

        selfTestOutput = UiKit.text(this, "", 12, UiKit.INK, false);
        UiKit.add(this, selfTestCard, selfTestOutput, 6);
        UiKit.add(this, root, selfTestCard, 12);

        // 6. Opt-In Minimal History & Weekly Summary (OFF by default!)
        LinearLayout histCard = UiKit.card(this);
        UiKit.add(this, histCard, UiKit.text(this, "📊 تاریخچهٔ حداقلی و خلاصهٔ هفتگی (اختیاری)", 16, UiKit.INK, true), 0);
        CheckBox histCb = new CheckBox(this);
        histCb.setText("ذخیرهٔ تاریخچهٔ حداقلی بررسی‌ها روی گوشی (انقضای خودکار ۳۰ روزه)");
        histCb.setTypeface(UiKit.font(this, true));
        histCb.setTextColor(UiKit.INK);
        histCb.setTextSize(13);
        histCb.setChecked(store.isHistoryEnabled());
        histCb.setOnCheckedChangeListener((btn, checked) -> {
            if (!btn.isPressed()) return;
            store.setHistoryEnabled(checked);
            if (!checked) store.clearHistory();
            buildUi();
        });
        UiKit.add(this, histCard, histCb, 6);
        UiKit.add(
            this,
            histCard,
            UiKit.text(
                this,
                "در صورت فعال‌سازی، فقط زمان، دسته، سطح خطر، کد دلیل و نسخهٔ قواعد ذخیره می‌شود. هیچ متن پیامک، لینک، نام برنامهٔ شخصی، فایل یا شناسه‌ای هرگز ذخیره نمی‌شود.",
                12,
                UiKit.MUTED,
                false
            ),
            4
        );
        if (store.isHistoryEnabled()) {
            List<CheckHistoryRules.Record> records = CheckHistoryRules.deserialize(store.getHistoryRaw(), now);
            CheckHistoryRules.WeeklySummary ws = CheckHistoryRules.buildWeeklySummary(records, now);
            UiKit.add(this, histCard, UiKit.text(this, ws.summaryFa, 13, UiKit.GREEN, true), 8);
            Button wipeHistBtn = UiKit.softDangerButton(this, "حذف فوری کل تاریخچه (" + records.size() + " مورد)");
            wipeHistBtn.setOnClickListener(v -> {
                store.clearHistory();
                Toast.makeText(this, "تاریخچه به‌طور کامل پاک شد ✓", Toast.LENGTH_SHORT).show();
                buildUi();
            });
            UiKit.add(this, histCard, wipeHistBtn, 8);
        }
        UiKit.add(this, root, histCard, 12);

        // 7. Verifiable Privacy Statement, Signature Fingerprint & Offline Backup
        LinearLayout techCard = UiKit.card(this, UiKit.SLATE_SOFT);
        final String signingSha = readOwnSigningSha256();
        OemGuidance.Guide oem = OemGuidance.forDevice(Build.MANUFACTURER, Build.BRAND, Build.VERSION.SDK_INT);

        UiKit.add(this, techCard, UiKit.text(this, "حریم خصوصی قابل اثبات، اصالت و پشتیبان‌گیری", 15, UiKit.INK, true), 0);
        UiKit.add(
            this,
            techCard,
            UiKit.text(
                this,
                "بررسی اصلی روی گوشی انجام می‌شود. سپر مجوز اینترنت ندارد. ارسال گزارش برای فرد مورداعتماد یا انتقال اختیاری به برنامهٔ دیگر تنها با انتخاب صریح شما و پس از پیش‌نمایش انجام می‌شود. خوانش صوتی فقط در صورت وجود صدای فارسی محلی (آفلاین) فعال است.\n\n"
                    + "• نسخه: " + BuildConfig.VERSION_NAME + " (کد " + BuildConfig.VERSION_CODE + " · کانال: " + BuildConfig.DISTRIBUTION_CHANNEL + ")\n"
                    + "• پوشش مشاهدهٔ برنامه‌ها: " + (BuildConfig.HAS_BROAD_PACKAGE_VISIBILITY
                        ? "کامل (کانال Direct با QUERY_ALL_PACKAGES)"
                        : "محدود به <queries> تعریف‌شده (کانال Play بدون QUERY_ALL_PACKAGES)") + "\n"
                    + "• دستگاه: " + oem.vendor.displayNameFa + " (API " + Build.VERSION.SDK_INT + ")\n"
                    + "• مجوز اینترنت، پیامک، دوربین، گالری، دسترس‌پذیری، Overlay، شناسهٔ تلفن و VPN: ندارد ✓\n"
                    + "• منبع بخشی از شاخص‌های تهدید آفلاین: MALVORA / Webamooz (CC BY 4.0 / MIT)\n"
                    + "• اثرانگشت امضای دیجیتال (SHA-256):\n" + signingSha,
                12,
                UiKit.SLATE,
                false
            ),
            8
        );

        Button copyShaBtn = UiKit.secondaryButton(this, "کپی اثرانگشت SHA-256");
        copyShaBtn.setOnClickListener(v -> {
            ClipboardManager cm = getSystemService(ClipboardManager.class);
            if (cm != null) cm.setPrimaryClip(ClipData.newPlainText("Separ SHA-256", signingSha));
            Toast.makeText(this, "اثرانگشت امضا کپی شد.", Toast.LENGTH_SHORT).show();
        });
        UiKit.add(this, techCard, copyShaBtn, 10);

        Button exportBtn = UiKit.secondaryButton(this, "کپی کد پشتیبان تنظیمات (آفلاین)");
        exportBtn.setOnClickListener(v -> {
            ClipboardManager cm = getSystemService(ClipboardManager.class);
            if (cm != null) cm.setPrimaryClip(ClipData.newPlainText("Separ Backup", store.exportBackupText()));
            Toast.makeText(this, "کد پشتیبان در کلیپ‌بورد کپی شد.", Toast.LENGTH_SHORT).show();
        });
        UiKit.add(this, techCard, exportBtn, 8);

        Button importBtn = UiKit.secondaryButton(this, "بازیابی تنظیمات از کلیپ‌بورد");
        importBtn.setOnClickListener(v -> {
            ClipboardManager cm = getSystemService(ClipboardManager.class);
            if (cm == null || !cm.hasPrimaryClip() || cm.getPrimaryClip() == null || cm.getPrimaryClip().getItemCount() == 0) {
                Toast.makeText(this, "کد پشتیبانی در کلیپ‌بورد نیست.", Toast.LENGTH_LONG).show();
                return;
            }
            CharSequence cs = cm.getPrimaryClip().getItemAt(0).coerceToText(this);
            int count = store.importBackupText(cs == null ? "" : cs.toString());
            Toast.makeText(
                this,
                count >= 0 ? "تنظیمات بازیابی شد (" + count + " مورد)." : "متن کلیپ‌بورد کد پشتیبان معتبر سپر نیست.",
                Toast.LENGTH_LONG
            ).show();
        });
        UiKit.add(this, techCard, importBtn, 8);

        UiKit.add(
            this,
            techCard,
            UiKit.text(
                this,
                ProtectionSetupModel.safeSelfUpdateGuidanceFa(store.getSelectedStores(), oem.usesLegacyGlobalUnknownSources),
                12,
                UiKit.MUTED,
                false
            ),
            10
        );
        UiKit.add(this, root, techCard, 12);
    }

    private void runSelfTest() {
        OfflineThreatList list = SignedRulesStore.loadActiveThreatList(this);
        LinkAnalyzer.Result synLink = LinkAnalyzer.analyze(
            "ابلاغیه فوری ثنا و بسته پستی: https://post-eblagh.example.invalid/sana.apk",
            "09120000000",
            list
        );
        LinkAnalyzer.Result cleanLink = LinkAnalyzer.analyze("https://adliran.ir", "", list);
        QrPayloadRules.QrResult synQr = QrPayloadRules.analyze("WIFI:T:WPA;S:TestNet;P:ab\\;secret;;", list);
        boolean qrSafe = !synQr.safePreviewFa.contains("secret");
        boolean linkOk = (synLink.verdict == LinkAnalyzer.Verdict.KNOWN_DANGER
            || synLink.verdict == LinkAnalyzer.Verdict.REVIEW_SIGNS)
            && !synLink.evidence.isEmpty()
            && cleanLink.verdict == LinkAnalyzer.Verdict.UNVERIFIED
            && cleanLink.evidence.isEmpty();
        boolean dbOk = list != null && !list.entries().isEmpty();
        boolean ttsOk = selfTestTts != null && selfTestTts.isOfflineReady();
        ThreatMonitorJobService.JobHealth jh = ThreatMonitorJobService.inspectJobHealth(this);
        boolean notifSent = ThreatNotifier.postSelfTestNotification(this);

        String report = "نتیجهٔ خودآزمایی (بدون تغییر در آمار واقعی):\n"
            + "• تحلیل لینک مصنوعی (example.invalid): " + (linkOk ? "✓ موفق" : "✕ ناموفق") + "\n"
            + "• تحلیل QR مصنوعی و سانسور رمز: " + (qrSafe ? "✓ موفق" : "✕ ناموفق") + "\n"
            + "• خواندن دیتابیس آفلاین (" + (dbOk ? list.entries().size() : 0) + " مورد): " + (dbOk ? "✓ موفق" : "✕ ناموفق") + "\n"
            + "• صدای فارسی محلی (آفلاین): " + (ttsOk ? "✓ آماده" : "⚪ نصب نیست (متن کامل کار می‌کند)") + "\n"
            + "• اعلان آزمایشی: " + (notifSent ? "✓ ارسال شد" : "⚠️ ارسال نشد (" + ThreatNotifier.diagnose(this).labelFa + ")") + "\n"
            + "• وضعیت ثبت Job (توجه: ثبت job به معنای اجرای واقعی پس‌زمینه نیست): " + jh.labelFa;
        selfTestOutput.setText(report);
    }

    private static String formatTs(long tsMs) {
        if (tsMs <= 0) return "ثبت نشده";
        long diffMin = Math.max(0L, (System.currentTimeMillis() - tsMs) / 60000L);
        if (diffMin < 5) return "همین الان";
        if (diffMin < 60) return diffMin + " دقیقه پیش";
        long hrs = diffMin / 60L;
        if (hrs < 24) return hrs + " ساعت پیش";
        return (hrs / 24L) + " روز پیش";
    }

    private void addThemeChoice(LinearLayout row, String label, final int value, boolean selected) {
        Button b = selected ? UiKit.primaryButton(this, label) : UiKit.secondaryButton(this, label);
        b.setOnClickListener(v -> {
            store.setThemeMode(value);
            buildUi();
        });
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        lp.setMarginStart(UiKit.dp(this, 3));
        lp.setMarginEnd(UiKit.dp(this, 3));
        row.addView(b, lp);
    }

    private void launchRulesPicker() {
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("*/*");
        try {
            startActivityForResult(intent, REQ_PICK_RULES);
        } catch (RuntimeException e) {
            Toast.makeText(this, "انتخاب‌گر فایل روی این گوشی باز نشد.", Toast.LENGTH_LONG).show();
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_PICK_RULES && resultCode == RESULT_OK && data != null && data.getData() != null) {
            Uri uri = data.getData();
            try (InputStream in = getContentResolver().openInputStream(uri)) {
                SignedRulesVerifier.VerificationResult res = SignedRulesStore.importSignedBundle(this, in);
                if (res.ok && res.mergedList != null) {
                    buildUi();
                    Toast.makeText(
                        this,
                        "✓ فهرست خطر با امضای رسمی به‌روزرسانی شد (نسخهٔ " + res.mergedList.version
                            + " · +" + res.addedCount + " مورد جدید"
                            + (res.revokedCount > 0 ? " · لغو " + res.revokedCount : "") + ").",
                        Toast.LENGTH_LONG
                    ).show();
                } else {
                    buildUi();
                    Toast.makeText(this, "✕ " + (res.errorFa == null ? "فایل معتبر نبود." : res.errorFa), Toast.LENGTH_LONG).show();
                }
            } catch (IOException | RuntimeException e) {
                Toast.makeText(this, "خطا در خواندن فایل انتخاب‌شده.", Toast.LENGTH_LONG).show();
            }
        }
    }

    @Override
    public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        if (requestCode == REQ_POST_NOTIF) {
            boolean granted = grantResults != null && grantResults.length > 0
                && grantResults[0] == PackageManager.PERMISSION_GRANTED;
            store.setThreatAlertsEnabled(granted);
            ThreatMonitorJobService.scheduleIfEnabled(this);
            buildUi();
        }
    }

    @SuppressWarnings("deprecation")
    private String readOwnSigningSha256() {
        try {
            PackageManager pm = getPackageManager();
            android.content.pm.Signature[] sigs;
            if (Build.VERSION.SDK_INT >= 28) {
                android.content.pm.PackageInfo info = pm.getPackageInfo(
                    getPackageName(),
                    PackageManager.GET_SIGNING_CERTIFICATES
                );
                if (info.signingInfo == null) return "قابل خواندن نبود";
                sigs = info.signingInfo.hasMultipleSigners()
                    ? info.signingInfo.getApkContentsSigners()
                    : info.signingInfo.getSigningCertificateHistory();
            } else {
                android.content.pm.PackageInfo info = pm.getPackageInfo(
                    getPackageName(),
                    PackageManager.GET_SIGNATURES
                );
                sigs = info.signatures;
            }
            if (sigs == null || sigs.length == 0) return "قابل خواندن نبود";
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(sigs[0].toByteArray());
            StringBuilder sb = new StringBuilder(digest.length * 3);
            for (int i = 0; i < digest.length; i++) {
                if (i > 0) sb.append(':');
                sb.append(String.format(Locale.ROOT, "%02X", digest[i] & 0xff));
            }
            return sb.toString();
        } catch (Exception e) {
            return "قابل خواندن نبود";
        }
    }
}
