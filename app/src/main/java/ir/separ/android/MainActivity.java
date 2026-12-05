package ir.separ.android;

import android.Manifest;
import android.app.Activity;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.provider.Settings;
import android.view.View;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;
import ir.separ.android.core.OemGuidance;
import ir.separ.android.core.OfflineThreatList;
import ir.separ.android.core.ProtectionSetupModel;
import ir.separ.android.core.SignedRulesVerifier;
import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.List;

/**
 * Flagship Simple-Mode Dashboard for Separ ("سپر") v1.0.0.
 * Layout:
 * 1. Rich emerald Hero Security Dashboard with integrated frosted-glass Protection Meter.
 * 2. 2x2 Quick-Action Tile Grid for the 4 core tools.
 * 3. Unified grouped card for Quick List, 2-Minute Family Setup, and 30-Second Scam Education.
 * 4. High-contrast Emergency Panic banner.
 * 5. Unified Support & 5-category expandable Advanced/Privacy section.
 */
public final class MainActivity extends Activity {

    private static final int REQ_PICK_RULES = 502;
    private static final int REQ_POST_NOTIF = 503;

    private SetupStateStore store;
    private TextView setupStatusBadge;
    private TextView setupStatusNote;
    private UiKit.ProtectionMeter protectionMeter;
    private Button heroCtaButton;
    private CheckBox threatAlertsToggle;
    private LinearLayout advancedPanel;
    private Button advancedToggle;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        store = new SetupStateStore(this);
        LinearLayout root = UiKit.attachScrollRoot(this);

        // 1. Flagship Emerald Hero Security Dashboard
        LinearLayout hero = UiKit.heroBanner(
            this,
            "سپر",
            "محافظت ساده در برابر لینک‌ها و برنامه‌های جعلی",
            "✓ آفلاین",
            "✓ بدون پیامک",
            "✓ بدون VPN"
        );

        LinearLayout heroGlass = UiKit.heroGlassPanel(this);
        setupStatusBadge = UiKit.badge(this, "وضعیت حفاظت: نیاز به بررسی", UiKit.AMBER, Color.WHITE);
        setupStatusBadge.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        heroGlass.addView(setupStatusBadge);

        protectionMeter = new UiKit.ProtectionMeter(this, true);
        UiKit.add(this, heroGlass, protectionMeter.container, 10);

        setupStatusNote = UiKit.text(this, "", 12, Color.rgb(220, 252, 238), false);
        UiKit.add(this, heroGlass, setupStatusNote, 6);

        heroCtaButton = UiKit.heroActionButton(this, "شروع راه‌اندازی سادهٔ حفاظت");
        heroCtaButton.setOnClickListener(v -> startActivity(new Intent(this, ProtectionSetupActivity.class)));
        UiKit.add(this, heroGlass, heroCtaButton, 10);

        UiKit.add(this, hero, heroGlass, 14);
        UiKit.add(this, root, hero, 0);

        // 2. Core 2x2 Quick-Action Tile Grid
        UiKit.add(this, root, UiKit.sectionLabel(this, "امکانات اصلی"), 18);

        LinearLayout row1 = new LinearLayout(this);
        row1.setOrientation(LinearLayout.HORIZONTAL);
        LinearLayout tileSetup = UiKit.quickTile(
            this,
            R.drawable.ic_shield_lock,
            UiKit.GREEN_SOFT,
            "بستن نصب از لینک‌ها",
            "حفظ بازار، مایکت و فروشگاه گوشی",
            () -> startActivity(new Intent(this, ProtectionSetupActivity.class))
        );
        LinearLayout tileLink = UiKit.quickTile(
            this,
            R.drawable.ic_link_scan,
            UiKit.BLUE_SOFT,
            "بررسی لینک و پیام",
            "تشخیص فیشینگ و شماره شخصی",
            () -> startActivity(new Intent(this, LinkCheckActivity.class))
        );
        addTilePair(row1, tileSetup, tileLink);
        UiKit.add(this, root, row1, 10);

        LinearLayout row2 = new LinearLayout(this);
        row2.setOrientation(LinearLayout.HORIZONTAL);
        LinearLayout tileAudit = UiKit.quickTile(
            this,
            R.drawable.ic_phone_audit,
            UiKit.INDIGO_SOFT,
            "بررسی امنیت گوشی",
            "اپ‌های مخفی و پیامکی (قرمز/زرد)",
            () -> startActivity(new Intent(this, PermissionsAuditActivity.class))
        );
        LinearLayout tileApk = UiKit.quickTile(
            this,
            R.drawable.ic_apk_file,
            UiKit.AMBER_SOFT,
            "بررسی فایل APK",
            "چک فایل مشکوک پیش از نصب",
            () -> startActivity(new Intent(this, ApkInspectActivity.class))
        );
        addTilePair(row2, tileAudit, tileApk);
        UiKit.add(this, root, row2, 10);

        // 3. Unified Quick Access & Family Card
        UiKit.add(this, root, UiKit.sectionLabel(this, "راهنما، دسترسی سریع و خانواده"), 18);
        LinearLayout familyGroup = UiKit.groupedCard(this);
        familyGroup.addView(UiKit.menuRow(
            this,
            R.drawable.ic_scam_edu,
            UiKit.GREEN_SOFT,
            "راهنمای خیلی سادهٔ سپر (برای پدر و مادر)",
            "آموزش قدم‌به‌قدم نصب و استفاده بدون اصطلاح فنی",
            this::showSimpleParentGuideDialog
        ));
        familyGroup.addView(UiKit.hairline(this));
        familyGroup.addView(UiKit.menuRow(
            this,
            R.drawable.ic_family_shield,
            UiKit.GREEN_SOFT,
            "ایمن‌سازی ۲ دقیقه‌ای گوشی خانواده",
            "چک‌لیست ۵ مرحله‌ای ساده (بستن لینک‌ها، هشدار خطر و اسکن)",
            () -> startActivity(new Intent(this, FamilySetupActivity.class))
        ));
        familyGroup.addView(UiKit.hairline(this));
        familyGroup.addView(UiKit.menuRow(
            this,
            R.drawable.ic_shield_lock,
            UiKit.GREEN_SOFT,
            "فهرست سریع برنامه‌های مجاز به نصب",
            "بستن یکجای مرورگرها، شاد، زاپیا و فایل‌منیجرها",
            () -> {
                Intent i = new Intent(this, ProtectionSetupActivity.class);
                i.putExtra(ProtectionSetupActivity.EXTRA_QUICK_LIST, true);
                startActivity(i);
            }
        ));
        familyGroup.addView(UiKit.hairline(this));
        familyGroup.addView(UiKit.menuRow(
            this,
            R.drawable.ic_scam_edu,
            UiKit.BLUE_SOFT,
            "تله‌های رایج در ایران را بشناس",
            "آموزش ۳۰ ثانیه‌ای با تست زنده در سپر",
            () -> startActivity(new Intent(this, ScamExamplesActivity.class))
        ));
        UiKit.add(this, root, familyGroup, 8);

        // 4. High-Contrast Emergency Panic Card
        LinearLayout emergencyCard = UiKit.card(this, UiKit.RED_SOFT);
        UiKit.add(
            this,
            emergencyCard,
            UiKit.cardHeader(this, R.drawable.ic_emergency, Color.WHITE, "روی لینک زدی یا فایل مشکوک نصب شد؟", UiKit.RED),
            0
        );
        Button btnEmergency = UiKit.dangerButton(this, "اقدام فوری · راهنمای ۵ مرحله‌ای نجات");
        btnEmergency.setOnClickListener(v -> startActivity(new Intent(this, EmergencyHelpActivity.class)));
        UiKit.add(this, emergencyCard, btnEmergency, 12);
        UiKit.add(this, root, emergencyCard, 16);

        // 5. Support, Quiet Threat Alerts & Advanced Transparency
        UiKit.add(this, root, UiKit.sectionLabel(this, "پشتیبانی، هشدار هوشمند و تنظیمات"), 18);

        LinearLayout alertCard = UiKit.card(this);
        threatAlertsToggle = new CheckBox(this);
        threatAlertsToggle.setText("هشدار هوشمند خطر (فقط در صورت کشف تهدید واقعی)");
        threatAlertsToggle.setTypeface(UiKit.font(this, true));
        threatAlertsToggle.setTextColor(UiKit.INK);
        threatAlertsToggle.setTextSize(14);
        threatAlertsToggle.setChecked(store.isThreatAlertsEnabled() && ThreatNotifier.hasNotificationPermission(this));
        threatAlertsToggle.setOnCheckedChangeListener((btn, isChecked) -> {
            if (!btn.isPressed()) return;
            if (isChecked) {
                store.setThreatAlertsEnabled(true);
                if (Build.VERSION.SDK_INT >= 33 && !ThreatNotifier.hasNotificationPermission(this)) {
                    requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, REQ_POST_NOTIF);
                } else {
                    ThreatMonitorJobService.scheduleIfEnabled(this);
                    Toast.makeText(this, "هشدار هوشمند فعال شد؛ فقط هنگام کشف خطر واقعی اطلاع می‌دهد.", Toast.LENGTH_SHORT).show();
                }
            } else {
                store.setThreatAlertsEnabled(false);
                ThreatMonitorJobService.scheduleIfEnabled(this);
                Toast.makeText(this, "هشدارهای پس‌زمینه خاموش شد.", Toast.LENGTH_SHORT).show();
            }
        });
        UiKit.add(this, alertCard, threatAlertsToggle, 0);
        UiKit.add(
            this,
            alertCard,
            UiKit.text(
                this,
                "بدون تبلیغ و بدون مزاحمت: فقط اگر برنامهٔ پرریسک جدید یا قدیمی یا گواهی شنود/Root کشف شود، یک بار خبر می‌دهد تا گزارش ساده و راه‌حل را ببینی.",
                12,
                UiKit.MUTED,
                false
            ),
            4
        );
        UiKit.add(this, root, alertCard, 8);

        LinearLayout supportGroup = UiKit.groupedCard(this);
        supportGroup.addView(UiKit.menuRow(
            this,
            R.drawable.ic_telegram,
            UiKit.BLUE_SOFT,
            "مشکلت برطرف نشد؟ گفت‌وگو در تلگرام",
            "پشتیبانی و گزارش فیشینگ (@SeparSupport_bot) · هرگز رمز بانکی نفرست",
            () -> UiKit.openTelegramSupport(this)
        ));
        UiKit.add(this, root, supportGroup, 8);

        advancedToggle = UiKit.secondaryButton(this, "بخش پیشرفته، حریم خصوصی و پشتیبان‌گیری ▾");
        advancedToggle.setOnClickListener(v -> toggleAdvanced());
        UiKit.add(this, root, advancedToggle, 12);

        advancedPanel = UiKit.card(this, UiKit.SLATE_SOFT);
        advancedPanel.setVisibility(View.GONE);
        populateAdvancedPanel(advancedPanel);
        UiKit.add(this, root, advancedPanel, 10);
    }

    private void showSimpleParentGuideDialog() {
        String guide =
            "سلام! کار با «سپر» خیلی ساده است و فقط این ۴ نکته کافی است:\n\n"
            + "۱. راه‌اندازی اول (فقط یک بار):\n"
            + "بزن روی «ایمن‌سازی ۲ دقیقه‌ای گوشی خانواده» و آن ۵ مرحلهٔ ساده را یکی‌یکی انجام بده (بستن نصب از لینک‌ها، روشن کردن هشدار هوشمند خطر و یک بار بررسی گوشی).\n\n"
            + "۲. هر وقت پیامک یا لینک مشکوکی آمد:\n"
            + "روی لینک نزن! متن پیامک را کپی کن، بیا داخل سپر، بزن روی «بررسی لینک و پیام» و دکمهٔ «چسباندن» را بزن تا سپر بهت بگوید کلاهبرداری است یا نه.\n\n"
            + "۳. اگر فایلی در تلگرام یا پیام‌رسان فرستادند:\n"
            + "هرگز مستقیم نصب نکن. اگر شک داشتی اول با بخش «بررسی فایل APK» چکش کن.\n\n"
            + "۴. اگر اشتباهی روی لینک زدی یا فایلی نصب شد:\n"
            + "هول نشو! همان لحظه دکمهٔ قرمز «اقدام فوری» در صفحهٔ اصلی را بزن تا قدم‌به‌قدم کمکت کند.\n\n"
            + "💡 یادت بماند: هیچ بانک، ثنا، پست یا یارانه‌ای از شماره موبایل شخصی پیامک نمی‌دهد و نصب برنامه یا رمز پویا نمی‌خواهد!";

        new android.app.AlertDialog.Builder(this)
            .setTitle("📖 راهنمای خیلی سادهٔ سپر")
            .setMessage(guide)
            .setPositiveButton("شروع ایمن‌سازی ۲ دقیقه‌ای", (d, w) ->
                startActivity(new Intent(this, FamilySetupActivity.class))
            )
            .setNegativeButton("متوجه شدم", null)
            .show();
    }

    private void addTilePair(LinearLayout row, View first, View second) {
        LinearLayout.LayoutParams lp1 = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.MATCH_PARENT, 1f);
        lp1.setMarginEnd(UiKit.dp(this, 5));
        LinearLayout.LayoutParams lp2 = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.MATCH_PARENT, 1f);
        lp2.setMarginStart(UiKit.dp(this, 5));
        row.addView(first, lp1);
        row.addView(second, lp2);
    }

    @Override
    protected void onResume() {
        super.onResume();
        OemGuidance.Vendor vendor = OemGuidance.detectVendor(Build.MANUFACTURER, Build.BRAND);
        store.seedVerifiedOemStoresOnce(ProtectionSetupActivity.discoverVerifiedOemStorePackages(this, vendor));
        if (threatAlertsToggle != null) {
            threatAlertsToggle.setChecked(store.isThreatAlertsEnabled() && ThreatNotifier.hasNotificationPermission(this));
        }
        ThreatMonitorJobService.scheduleIfEnabled(this);
        refreshSetupStatus();
    }

    @Override
    public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        if (requestCode == REQ_POST_NOTIF) {
            boolean granted = grantResults != null && grantResults.length > 0
                && grantResults[0] == PackageManager.PERMISSION_GRANTED;
            store.setThreatAlertsEnabled(granted);
            if (threatAlertsToggle != null) {
                threatAlertsToggle.setChecked(granted);
            }
            ThreatMonitorJobService.scheduleIfEnabled(this);
            Toast.makeText(
                this,
                granted
                    ? "هشدار هوشمند خطر فعال شد (فقط در صورت کشف تهدید واقعی)."
                    : "اجازهٔ اعلان داده نشد؛ بررسی دستی داخل سپر همچنان کامل کار می‌کند.",
                Toast.LENGTH_LONG
            ).show();
        }
    }

    @SuppressWarnings("deprecation")
    private void refreshSetupStatus() {
        if (Build.VERSION.SDK_INT < 26) {
            boolean disabled = false;
            try {
                disabled = Settings.Secure.getInt(getContentResolver(), Settings.Secure.INSTALL_NON_MARKET_APPS, 0) == 0;
            } catch (RuntimeException ignored) {
                disabled = false;
            }
            ProtectionSetupModel.Status st = ProtectionSetupModel.statusFromLegacyGlobalSetting(disabled);
            if (st == ProtectionSetupModel.Status.VERIFIED) {
                setupStatusBadge.setText("وضعیت: تأیید شده (منابع ناشناس خاموش است)");
                setupStatusBadge.setTextColor(UiKit.GREEN);
                protectionMeter.update(100, "پیشرفت ایمن‌سازی: ۱۰۰٪ (تأیید مستقیم از سیستم)", UiKit.GREEN_MINT);
                setupStatusNote.setText("تأیید مستقیم از تنظیمات اندروید ۶/۷.");
                heroCtaButton.setText("مشاهدهٔ تنظیمات حفاظت");
            } else {
                setupStatusBadge.setText("وضعیت: نیاز به بررسی (منابع ناشناس روشن است)");
                setupStatusBadge.setTextColor(UiKit.AMBER);
                protectionMeter.update(0, "پیشرفت ایمن‌سازی: ۰٪ (کلید منابع ناشناس روشن است)", UiKit.AMBER_BRIGHT);
                setupStatusNote.setText("برای جلوگیری از نصب بدافزار، کلید منابع ناشناس را خاموش کن.");
                heroCtaButton.setText("شروع راه‌اندازی سادهٔ حفاظت");
            }
            return;
        }

        List<String> installedTargets = findInstalledTargetPackages();
        java.util.Map<String, ProtectionSetupModel.Status> effectiveStatuses =
            ProtectionSetupActivity.resolveEffectiveStatuses(this, installedTargets, store);
        ProtectionSetupModel.Summary summary = ProtectionSetupModel.summarize(
            installedTargets,
            effectiveStatuses
        );
        if (summary.totalTargets == 0) {
            setupStatusBadge.setText("وضعیت: نیاز به بررسی");
            setupStatusBadge.setTextColor(UiKit.AMBER);
            protectionMeter.update(0, "پیشرفت ایمن‌سازی: بررسی دستی", UiKit.AMBER_BRIGHT);
            setupStatusNote.setText("از داخل راهنمای گام‌به‌گام مسیر تنظیمات مدل گوشی خودت را ببین.");
            heroCtaButton.setText("شروع راه‌اندازی سادهٔ حفاظت");
            return;
        }
        int done = summary.verifiedCount + summary.userConfirmedCount;
        int pct = (int) Math.round((done * 100.0) / summary.totalTargets);
        setupStatusBadge.setText(ProtectionSetupModel.dashboardHeadlineFa(summary));
        if (summary.overallStatus == ProtectionSetupModel.Status.VERIFIED) {
            setupStatusBadge.setTextColor(UiKit.GREEN);
            protectionMeter.update(100, "پیشرفت ایمن‌سازی: ۱۰۰٪ (بسته طبق بررسی سیستم)", UiKit.GREEN_MINT);
            setupStatusNote.setText("همهٔ برنامه‌های دارای مجوز نصب (به‌جز فروشگاه منتخب) از طریق سیستم به‌عنوان بسته بررسی شدند.");
            heroCtaButton.setText("مشاهدهٔ تنظیمات حفاظت");
        } else if (summary.overallStatus == ProtectionSetupModel.Status.USER_CONFIRMED) {
            setupStatusBadge.setTextColor(UiKit.GREEN);
            String meterLabel = summary.verifiedCount > 0
                ? "پیشرفت ایمن‌سازی: ۱۰۰٪ (ترکیب بررسی سیستم و گفتهٔ شما)"
                : "پیشرفت ایمن‌سازی: ۱۰۰٪ (طبق گفتهٔ شما بسته است)";
            protectionMeter.update(100, meterLabel, UiKit.GREEN_MINT);
            setupStatusNote.setText("همهٔ برنامه‌های دارای مجوز نصب (به‌جز فروشگاه منتخب) بسته یا طبق گفتهٔ تو خاموش ثبت شده‌اند.");
            heroCtaButton.setText("بررسی یا مدیریت برنامه‌های مجاز به نصب");
        } else {
            setupStatusBadge.setTextColor(UiKit.AMBER);
            protectionMeter.update(
                pct,
                "پیشرفت ایمن‌سازی: " + pct + "٪ (" + done + " از " + summary.totalTargets + " برنامه)",
                pct >= 50 ? UiKit.GREEN_MINT : UiKit.AMBER_BRIGHT
            );
            setupStatusNote.setText("در کمتر از ۱ دقیقه نصب از مرورگرها و پیام‌رسان‌ها را ببند.");
            heroCtaButton.setText(done > 0 ? "تکمیل ایمن‌سازی گوشی" : "شروع راه‌اندازی سادهٔ حفاظت");
        }
    }

    private List<String> findInstalledTargetPackages() {
        List<ProtectionSetupModel.TargetSource> sources = ProtectionSetupActivity.discoverAllInstallCapableSources(
            this,
            store.getAllExcludedPackages()
        );
        List<String> installed = new ArrayList<>();
        for (ProtectionSetupModel.TargetSource src : sources) {
            installed.add(src.packageName);
        }
        return installed;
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
                    populateAdvancedPanel(advancedPanel);
                    Toast.makeText(
                        this,
                        "✓ فهرست خطر با امضای رسمی به‌روزرسانی شد (نسخهٔ " + res.mergedList.version
                            + " · +" + res.addedCount + " مورد جدید).",
                        Toast.LENGTH_LONG
                    ).show();
                } else {
                    Toast.makeText(this, "✕ " + (res.errorFa == null ? "فایل معتبر نبود." : res.errorFa), Toast.LENGTH_LONG).show();
                }
            } catch (IOException | RuntimeException e) {
                Toast.makeText(this, "خطا در خواندن فایل انتخاب‌شده.", Toast.LENGTH_LONG).show();
            }
        }
    }

    private void toggleAdvanced() {
        boolean show = advancedPanel.getVisibility() != View.VISIBLE;
        advancedPanel.setVisibility(show ? View.VISIBLE : View.GONE);
        advancedToggle.setText(show ? "بستن بخش پیشرفته و حریم خصوصی ▴" : "بخش پیشرفته، حریم خصوصی و پشتیبان‌گیری ▾");
    }

    private void populateAdvancedPanel(LinearLayout panel) {
        panel.removeAllViews();
        OfflineThreatList list = SignedRulesStore.loadActiveThreatList(this);
        OemGuidance.Guide oem = OemGuidance.forDevice(Build.MANUFACTURER, Build.BRAND, Build.VERSION.SDK_INT);
        final String signingSha = readOwnSigningSha256();

        UiKit.add(this, panel, UiKit.text(this, "بخش پیشرفته و شفافیت فنی", 16, UiKit.INK, true), 0);
        UiKit.add(this, panel, UiKit.text(this, "برای دیدن جزئیات هر بخش، روی دکمهٔ آن بزن:", 13, UiKit.MUTED, false), 4);

        addExpandableSection(
            panel,
            "۱. حریم خصوصی و دسترسی‌های سپر",
            "• دسترسی اینترنت: ندارد (هیچ داده‌ای از گوشی ارسال نمی‌شود)\n"
                + "• دسترسی پیامک (SMS): ندارد\n"
                + "• سرویس دسترس‌پذیری و VPN: ندارد\n"
                + "• دسترسی حافظه و نصب خودکار: ندارد\n"
                + "• حالت مشاهدهٔ برنامه‌ها: " + (BuildConfig.HAS_BROAD_PACKAGE_VISIBILITY
                    ? "کامل (دارای QUERY_ALL_PACKAGES برای بررسی همهٔ برنامه‌ها)"
                    : "کم‌دسترسی (بدون QUERY_ALL_PACKAGES؛ پوشش محدود به برنامه‌های تعریف‌شده)"),
            null,
            null
        );

        addExpandableSection(
            panel,
            "۲. اصالت نسخه و اثرانگشت امضا (SHA-256)",
            "• نسخهٔ برنامه: " + BuildConfig.VERSION_NAME + " (کد نسخه: " + BuildConfig.VERSION_CODE + " · کانال: " + BuildConfig.DISTRIBUTION_CHANNEL + ")\n"
                + "• اثرانگشت امضای دیجیتال این نسخه (SHA-256):\n" + signingSha + "\n\n"
                + "این کد را با صفحهٔ رسمی پروژه تطبیق بده تا مطمئن شوی نسخهٔ سپر جعلی یا دستکاری‌شده نیست.",
            "کپی اثرانگشت SHA-256",
            () -> {
                android.content.ClipboardManager cm = getSystemService(android.content.ClipboardManager.class);
                if (cm != null) {
                    cm.setPrimaryClip(android.content.ClipData.newPlainText("Separ SHA-256", signingSha));
                }
                android.widget.Toast.makeText(this, "اثرانگشت SHA-256 کپی شد.", android.widget.Toast.LENGTH_SHORT).show();
            }
        );

        addExpandableSection(
            panel,
            "۳. فهرست خطر آفلاین و به‌روزرسانی امضاشده",
            "• نسخهٔ فهرست خطر: " + list.version + " (شمارهٔ توالی: " + list.sequenceNumber + ")\n"
                + "• تاریخ آخرین به‌روزرسانی: " + list.updatedAtIso + "\n"
                + "• وضعیت امضا: " + list.signatureStatus.labelFa + "\n"
                + "• تعداد شاخص‌های شناخته‌شده: " + list.entries().size() + " مورد\n"
                + "• دستگاه شناسایی‌شده: " + oem.vendor.displayNameFa + " (اندروید API " + Build.VERSION.SDK_INT + ")\n\n"
                + "نکته: سپر فایل‌های به‌روزرسانی قواعد (.sepr) را فقط با امضای رمزنگاری ECDSA-P256 ناشر می‌پذیرد (کاملاً آفلاین و بدون نیاز به فروشگاه یا اینترنت).",
            "به‌روزرسانی آفلاین فهرست خطر (فایل .sepr)",
            () -> launchRulesPicker()
        );

        addExpandableSection(
            panel,
            "۴. راهنمای به‌روزرسانی امن خودِ سپر",
            ProtectionSetupModel.safeSelfUpdateGuidanceFa(store.getSelectedStores(), oem.usesLegacyGlobalUnknownSources),
            null,
            null
        );

        addExpandableSectionWithTwoActions(
            panel,
            "۵. پشتیبان‌گیری و انتقال تنظیمات به نسخهٔ جدید",
            "• اگر نسخهٔ جدید سپر را بدون حذف کردنِ نسخهٔ قبلی روی آن نصب کنی، همهٔ تنظیمات و تأییدهای قبلی‌ات خودکار حفظ می‌شوند.\n"
                + "• اگر مجبور شدی اپ را حذف و دوباره نصب کنی (یا به گوشی جدید ببری)، با دکمهٔ پایین کد پشتیبان را کپی کن و در نسخهٔ جدید بازیابی بزن (کاملاً آفلاین و بدون نیاز به حافظه).",
            "کپی کد پشتیبان تنظیمات",
            () -> {
                android.content.ClipboardManager cm = getSystemService(android.content.ClipboardManager.class);
                if (cm != null) {
                    cm.setPrimaryClip(android.content.ClipData.newPlainText("Separ Backup", store.exportBackupText()));
                }
                android.widget.Toast.makeText(this, "کد پشتیبان تنظیمات در کلیپ‌بورد کپی شد.", android.widget.Toast.LENGTH_SHORT).show();
            },
            "بازیابی تنظیمات از کلیپ‌بورد",
            () -> {
                android.content.ClipboardManager cm = getSystemService(android.content.ClipboardManager.class);
                if (cm == null || !cm.hasPrimaryClip() || cm.getPrimaryClip() == null || cm.getPrimaryClip().getItemCount() == 0) {
                    android.widget.Toast.makeText(this, "کد پشتیبانی در کلیپ‌بورد نیست.", android.widget.Toast.LENGTH_LONG).show();
                    return;
                }
                CharSequence cs = cm.getPrimaryClip().getItemAt(0).coerceToText(this);
                int count = store.importBackupText(cs == null ? "" : cs.toString());
                if (count >= 0) {
                    refreshSetupStatus();
                    android.widget.Toast.makeText(this, "تنظیمات با موفقیت بازیابی شد (" + count + " مورد).", android.widget.Toast.LENGTH_LONG).show();
                } else {
                    android.widget.Toast.makeText(this, "متن کلیپ‌بورد یک کد پشتیبان معتبر سپر نیست.", android.widget.Toast.LENGTH_LONG).show();
                }
            }
        );
    }

    private void addExpandableSection(
        LinearLayout parent,
        final String title,
        String bodyText,
        String actionTitle,
        final Runnable action
    ) {
        addExpandableSectionWithTwoActions(parent, title, bodyText, actionTitle, action, null, null);
    }

    private void addExpandableSectionWithTwoActions(
        LinearLayout parent,
        final String title,
        String bodyText,
        String actionTitle1,
        final Runnable action1,
        String actionTitle2,
        final Runnable action2
    ) {
        final Button headerBtn = UiKit.secondaryButton(this, title + " ▾");
        final LinearLayout contentBox = UiKit.card(this, Color.WHITE);
        contentBox.setVisibility(View.GONE);
        UiKit.add(this, contentBox, UiKit.text(this, bodyText, 13, UiKit.SLATE, false), 0);

        if (actionTitle1 != null && action1 != null) {
            Button actionBtn1 = UiKit.primaryButton(this, actionTitle1);
            actionBtn1.setOnClickListener(v -> action1.run());
            UiKit.add(this, contentBox, actionBtn1, 10);
        }

        if (actionTitle2 != null && action2 != null) {
            Button actionBtn2 = UiKit.secondaryButton(this, actionTitle2);
            actionBtn2.setOnClickListener(v -> action2.run());
            UiKit.add(this, contentBox, actionBtn2, 8);
        }

        headerBtn.setOnClickListener(v -> {
            boolean show = contentBox.getVisibility() != View.VISIBLE;
            contentBox.setVisibility(show ? View.VISIBLE : View.GONE);
            headerBtn.setText(show ? title + " ▴" : title + " ▾");
        });

        UiKit.add(this, parent, headerBtn, 10);
        UiKit.add(this, parent, contentBox, 6);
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
            java.security.MessageDigest md = java.security.MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(sigs[0].toByteArray());
            StringBuilder sb = new StringBuilder(digest.length * 3);
            for (int i = 0; i < digest.length; i++) {
                if (i > 0) sb.append(':');
                sb.append(String.format(java.util.Locale.ROOT, "%02X", digest[i] & 0xff));
            }
            return sb.toString();
        } catch (Exception e) {
            return "قابل خواندن نبود";
        }
    }
}
