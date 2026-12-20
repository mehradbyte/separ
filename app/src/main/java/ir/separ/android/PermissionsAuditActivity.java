package ir.separ.android;

import android.app.Activity;
import android.content.ActivityNotFoundException;
import android.content.Intent;
import android.graphics.Color;
import android.net.Uri;
import android.os.Bundle;
import android.provider.Settings;
import android.text.Editable;
import android.text.TextWatcher;
import android.view.View;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;
import ir.separ.android.core.AuditHistoryRules;
import ir.separ.android.core.BankAppVerifier;
import ir.separ.android.core.DeviceIntegrityRules;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * On-demand App Permissions & Basic Device Integrity Audit ("بررسی امنیت گوشی").
 * Features:
 * - Offline Device Integrity card (Root, Verified Boot, User-installed MitM CA certs, Security Patch age).
 * - 3-color risk sorting: Red (High / Priority) -> Amber (Medium) -> Green (Low / Safe).
 * - Multi-select filter checkboxes + instant search box + auto-scan when opened from threat alert notification.
 */
public final class PermissionsAuditActivity extends Activity {

    static final String EXTRA_AUTO_SCAN = "separ_auto_scan";

    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private Button scan;
    private CheckBox includeSystem;
    private TextView status;
    private LinearLayout filterPanel;
    private LinearLayout results;
    private boolean refreshAfterSettings;
    private DeviceAudit.Scan lastReport;

    // Risk-level filters
    private CheckBox cbHigh;
    private CheckBox cbMedium;
    private CheckBox cbSafe;

    // Permission category filters (when any is checked, filters to apps matching at least one checked category)
    private CheckBox cbSms;
    private CheckBox cbCalls;
    private CheckBox cbAccessAdmin;
    private CheckBox cbCamMicLoc;
    private CheckBox cbMedia;
    private EditText searchBox;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        LinearLayout column = UiKit.attachScrollRoot(this);
        UiKit.add(this, column, UiKit.subHeader(this, "بررسی امنیت گوشی", "دسترسی برنامه‌ها و تشخیص اپ‌های مخفی"), 0);
        UiKit.add(
            this,
            column,
            UiKit.text(
                this,
                "برنامه‌های پرریسک (قرمز) همیشه در بالاترین بخش نمایش داده می‌شوند. از فیلترهای زیر می‌توانی سریع فقط پیامک، تماس یا سطح خطر دلخواه را ببینی.",
                14,
                UiKit.MUTED,
                false
            ),
            6
        );

        scan = UiKit.primaryButton(this, "شروع بررسی گوشی");
        scan.setOnClickListener(view -> beginScan());
        UiKit.add(this, column, scan, 14);

        includeSystem = makeCheckBox("برنامه‌های سیستمی هم بررسی شوند", false);
        UiKit.add(this, column, includeSystem, 8);

        status = UiKit.text(this, "", 14, UiKit.MUTED, true);
        status.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        UiKit.add(this, column, status, 8);

        // Filter panel (shown after scan completes)
        filterPanel = UiKit.card(this);
        filterPanel.setVisibility(View.GONE);
        buildFilterPanel(filterPanel);
        UiKit.add(this, column, filterPanel, 10);

        results = UiKit.column(this);
        UiKit.add(this, column, results, 10);

        LinearLayout special = UiKit.card(this);
        UiKit.add(this, special, UiKit.text(this, "دسترسی به اعلان‌ها (Notification Listener)", 17, UiKit.INK, true), 0);
        UiKit.add(
            this,
            special,
            UiKit.text(this, "برای دیدن فهرست برنامه‌هایی که می‌توانند اعلان‌ها را بخوانند، صفحهٔ تنظیمات گوشی را باز کن.", 14, UiKit.MUTED, false),
            6
        );
        Button listeners = UiKit.secondaryButton(this, "باز کردن تنظیمات اعلان‌ها");
        listeners.setOnClickListener(view -> openSettings(new Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS)));
        UiKit.add(this, special, listeners, 10);
        UiKit.add(this, column, special, 16);

        Button back = UiKit.secondaryButton(this, "بازگشت به صفحهٔ اصلی");
        back.setOnClickListener(v -> finish());
        UiKit.add(this, column, back, 14);

        if (getIntent() != null && getIntent().getBooleanExtra(EXTRA_AUTO_SCAN, false)) {
            beginScan();
        }
    }

    private void buildFilterPanel(LinearLayout panel) {
        UiKit.add(this, panel, UiKit.text(this, "فیلتر و جست‌وجو", 16, UiKit.INK, true), 0);

        searchBox = new EditText(this);
        searchBox.setHint("جست‌وجوی نام برنامه یا پکیج…");
        searchBox.setTypeface(UiKit.font(this, false));
        searchBox.setTextColor(UiKit.INK);
        searchBox.setHintTextColor(UiKit.MUTED);
        searchBox.setTextSize(14);
        searchBox.setSingleLine(true);
        searchBox.setPadding(UiKit.dp(this, 12), UiKit.dp(this, 9), UiKit.dp(this, 12), UiKit.dp(this, 9));
        searchBox.setBackground(UiKit.shape(this, UiKit.SURFACE, 10, UiKit.BORDER, 1));
        searchBox.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int start, int count, int after) {}
            @Override public void onTextChanged(CharSequence s, int start, int before, int count) {}
            @Override public void afterTextChanged(Editable s) { renderFiltered(); }
        });
        UiKit.add(this, panel, searchBox, 8);

        UiKit.add(this, panel, UiKit.text(this, "سطح ریسک:", 14, UiKit.MUTED, true), 10);
        cbHigh = makeCheckBox("قرمز · پرریسک (اول بررسی کن)", true);
        cbMedium = makeCheckBox("زرد · ریسک متوسط", true);
        cbSafe = makeCheckBox("سبز · کم‌خطر (بدون دسترسی حساس)", false);
        UiKit.add(this, panel, cbHigh, 2);
        UiKit.add(this, panel, cbMedium, 2);
        UiKit.add(this, panel, cbSafe, 2);

        UiKit.add(this, panel, UiKit.text(this, "فیلتر بر اساس نوع دسترسی (اختیاری — تیک بزن تا فقط همان‌ها نمایش داده شوند):", 13, UiKit.MUTED, true), 10);
        cbSms = makeCheckBox("پیامک (SMS)", false);
        cbCalls = makeCheckBox("سابقهٔ تماس و مخاطبین", false);
        cbAccessAdmin = makeCheckBox("دسترس‌پذیری / مدیر دستگاه / اعلان‌ها", false);
        cbCamMicLoc = makeCheckBox("دوربین، میکروفون یا موقعیت مکانی", false);
        cbMedia = makeCheckBox("عکس، صدا و فایل‌ها", false);
        UiKit.add(this, panel, cbSms, 2);
        UiKit.add(this, panel, cbCalls, 2);
        UiKit.add(this, panel, cbAccessAdmin, 2);
        UiKit.add(this, panel, cbCamMicLoc, 2);
        UiKit.add(this, panel, cbMedia, 2);

        Button resetFilters = UiKit.secondaryButton(this, "نمایش همهٔ برنامه‌ها (قرمز + زرد + سبز)");
        resetFilters.setOnClickListener(v -> {
            cbHigh.setChecked(true);
            cbMedium.setChecked(true);
            cbSafe.setChecked(true);
            cbSms.setChecked(false);
            cbCalls.setChecked(false);
            cbAccessAdmin.setChecked(false);
            cbCamMicLoc.setChecked(false);
            cbMedia.setChecked(false);
            searchBox.setText("");
            renderFiltered();
        });
        UiKit.add(this, panel, resetFilters, 8);
    }

    private CheckBox makeCheckBox(String label, boolean checked) {
        CheckBox cb = new CheckBox(this);
        cb.setText(label);
        cb.setTypeface(UiKit.font(this, false));
        cb.setTextColor(UiKit.INK);
        cb.setTextSize(14);
        cb.setChecked(checked);
        cb.setOnCheckedChangeListener((btn, isChecked) -> {
            if (lastReport != null && btn != includeSystem) {
                renderFiltered();
            }
        });
        return cb;
    }

    private void beginScan() {
        scan.setEnabled(false);
        includeSystem.setEnabled(false);
        status.setText("در حال بررسی برنامه‌های گوشی…");
        results.removeAllViews();
        boolean include = includeSystem.isChecked();

        worker.execute(() -> {
            try {
                final DeviceAudit.Scan report = DeviceAudit.scan(getApplicationContext(), include, true);
                ThreatNotifier.recordUserViewedReport(getApplicationContext(), report);
                runOnUiThread(() -> {
                    if (!isDestroyed() && !isFinishing()) {
                        lastReport = report;
                        scan.setEnabled(true);
                        includeSystem.setEnabled(true);
                        filterPanel.setVisibility(View.VISIBLE);
                        renderFiltered();
                    }
                });
            } catch (RuntimeException e) {
                runOnUiThread(() -> {
                    if (isDestroyed() || isFinishing()) return;
                    status.setText("بررسی کامل نشد. دوباره امتحان کن.");
                    scan.setEnabled(true);
                    includeSystem.setEnabled(true);
                });
            }
        });
    }

    private void renderChangesDiffCard(AuditHistoryRules.Diff diff) {
        if (diff == null) return;
        if (!diff.hasBaseline) {
            LinearLayout baseCard = UiKit.card(this, UiKit.SLATE_SOFT);
            UiKit.add(this, baseCard, UiKit.text(this, "📋 گزارش تغییرات گوشی فعال شد", 14, UiKit.INK, true), 0);
            UiKit.add(
                this,
                baseCard,
                UiKit.text(
                    this,
                    "این اولین بررسی ثبت‌شده است. از بررسی بعدی، هر برنامهٔ تازه نصب‌شده یا دسترسی جدیدی که به برنامه‌ها اضافه شود همین‌جا جداگانه گزارش می‌شود.",
                    12,
                    UiKit.MUTED,
                    false
                ),
                4
            );
            UiKit.add(this, results, baseCard, 8);
            return;
        }
        if (!diff.hasAnyChanges()) {
            LinearLayout cleanCard = UiKit.card(this, UiKit.GREEN_SOFT);
            UiKit.add(this, cleanCard, UiKit.text(this, "✓ تغییرات از آخرین بررسی: بدون تغییر جدید", 14, UiKit.GREEN, true), 0);
            UiKit.add(
                this,
                cleanCard,
                UiKit.text(this, "هیچ برنامهٔ جدیدی نصب نشده و دسترسی حساس تازه‌ای به برنامه‌ها اضافه نشده است.", 12, UiKit.INK, false),
                4
            );
            UiKit.add(this, results, cleanCard, 8);
            return;
        }

        boolean risky = diff.hasRiskyChanges();
        LinearLayout diffCard = UiKit.card(this, risky ? UiKit.AMBER_SOFT : UiKit.CARD);
        UiKit.add(
            this,
            diffCard,
            UiKit.text(
                this,
                (risky ? "🔔 تغییرات مهم از آخرین بررسی" : "📋 تغییرات از آخرین بررسی"),
                15,
                risky ? UiKit.AMBER : UiKit.INK,
                true
            ),
            0
        );
        if (!diff.addedApps.isEmpty()) {
            UiKit.add(this, diffCard, UiKit.text(this, "برنامه‌های تازه نصب‌شده (" + diff.addedApps.size() + "):", 13, UiKit.INK, true), 6);
            int limit = Math.min(diff.addedApps.size(), 6);
            for (int i = 0; i < limit; i++) {
                AuditHistoryRules.AppRecord r = diff.addedApps.get(i);
                String tag = r.tier == 2 ? " [پرریسک]" : (r.tier == 1 ? " [متوسط]" : " [کم‌خطر]");
                UiKit.add(this, diffCard, UiKit.text(this, "• " + r.label + tag, 13, r.tier == 2 ? UiKit.RED : UiKit.INK, r.tier == 2), 2);
            }
        }
        if (!diff.escalatedApps.isEmpty()) {
            UiKit.add(this, diffCard, UiKit.text(this, "دسترسی‌های تازه‌اضافه‌شده (" + diff.escalatedApps.size() + "):", 13, UiKit.RED, true), 8);
            int limit = Math.min(diff.escalatedApps.size(), 6);
            for (int i = 0; i < limit; i++) {
                AuditHistoryRules.Escalation esc = diff.escalatedApps.get(i);
                UiKit.add(this, diffCard, UiKit.text(this, "• " + esc.current.label + " — " + esc.summaryFa, 13, UiKit.INK, false), 2);
            }
        }
        if (!diff.removedApps.isEmpty()) {
            UiKit.add(this, diffCard, UiKit.text(this, "برنامه‌های حذف‌شده از بررسی قبل: " + diff.removedApps.size() + " مورد", 12, UiKit.MUTED, false), 6);
        }
        UiKit.add(this, results, diffCard, 8);
    }

    private void renderDeviceIntegrityCard(DeviceIntegrityRules.Assessment integrity) {
        if (integrity == null) return;
        if (integrity.findings.isEmpty()) {
            LinearLayout okCard = UiKit.card(this, UiKit.GREEN_SOFT);
            String patchNote = (integrity.patchDateIso != null && !integrity.patchDateIso.isEmpty())
                ? " · پچ امنیتی: " + integrity.patchDateIso
                : "";
            UiKit.add(this, okCard, UiKit.text(this, "✓ سلامت پایهٔ سیستم (آفلاین): بدون نشانهٔ خطر", 15, UiKit.GREEN, true), 0);
            UiKit.add(
                this,
                okCard,
                UiKit.text(
                    this,
                    "نشانهٔ Root، باز بودن Bootloader یا گواهی امنیتی ناشناس (شنود HTTPS) مشاهده نشد" + patchNote + ".",
                    13,
                    UiKit.INK,
                    false
                ),
                4
            );
            UiKit.add(this, results, okCard, 8);
            return;
        }

        for (DeviceIntegrityRules.Finding f : integrity.findings) {
            boolean isCrit = f.severity == DeviceIntegrityRules.Severity.CRITICAL;
            LinearLayout card = UiKit.card(this, isCrit ? UiKit.RED_SOFT : UiKit.AMBER_SOFT);
            UiKit.add(
                this,
                card,
                UiKit.text(this, (isCrit ? "⚠️ " : "ℹ️ ") + f.titleFa, 15, isCrit ? UiKit.RED : UiKit.AMBER, true),
                0
            );
            UiKit.add(this, card, UiKit.text(this, f.detailFa, 13, UiKit.INK, false), 6);
            if (f.actionFa != null && !f.actionFa.isEmpty()) {
                UiKit.add(this, card, UiKit.text(this, "راه‌حل ساده: " + f.actionFa, 13, UiKit.SLATE, true), 6);
            }
            if ("user_ca".equals(f.id) || "patch_old".equals(f.id)
                || "default_sms".equals(f.id) || "default_dialer".equals(f.id) || "autofill".equals(f.id)) {
                String btnLabel;
                Intent targetIntent;
                if ("user_ca".equals(f.id)) {
                    btnLabel = "باز کردن تنظیمات امنیت و گواهی‌نامه‌ها";
                    targetIntent = new Intent(Settings.ACTION_SECURITY_SETTINGS);
                } else if ("default_sms".equals(f.id) || "default_dialer".equals(f.id) || "autofill".equals(f.id)) {
                    btnLabel = "باز کردن تنظیمات «برنامه‌های پیش‌فرض»";
                    targetIntent = android.os.Build.VERSION.SDK_INT >= 24
                        ? new Intent(Settings.ACTION_MANAGE_DEFAULT_APPS_SETTINGS)
                        : new Intent(Settings.ACTION_SETTINGS);
                } else {
                    btnLabel = "باز کردن تنظیمات سیستم";
                    targetIntent = new Intent(Settings.ACTION_SETTINGS);
                }
                Button secBtn = UiKit.secondaryButton(this, btnLabel);
                secBtn.setOnClickListener(v -> openSettings(targetIntent));
                UiKit.add(this, card, secBtn, 8);
            }
            UiKit.add(this, results, card, 8);
        }
    }

    private void renderFiltered() {
        if (lastReport == null) return;
        results.removeAllViews();

        status.setText(
            "بسته‌های قابل‌مشاهده: " + lastReport.visibleTotal
                + " · بررسی‌شده: " + lastReport.inspected
                + " · سیستمی ردشده: " + lastReport.skippedSystem
                + (lastReport.errorCount > 0 ? " · خطادار: " + lastReport.errorCount : "")
                + "\nپرریسک: " + lastReport.highCount
                + " · متوسط: " + lastReport.mediumCount
                + " · بدون دسترسی حساس: " + lastReport.safeCount
                + " · مدت: " + lastReport.durationMs + "ms · قواعد: " + lastReport.rulesVersion
        );

        for (String limitation : lastReport.limitations) {
            LinearLayout warn = UiKit.card(this, UiKit.AMBER_SOFT);
            UiKit.add(this, warn, UiKit.text(this, limitation, 14, UiKit.AMBER, false), 0);
            UiKit.add(this, results, warn, 6);
        }

        // Phone Changes Diff Card ("گزارش تغییرات گوشی از آخرین بررسی")
        renderChangesDiffCard(lastReport.changesDiff);

        // Offline Basic Device Integrity Card (Root, Verified Boot, User CA MitM, Security Patch age)
        renderDeviceIntegrityCard(lastReport.integrity);

        // Quiet TZRat defense: ONLY show debugging warning card when Wireless or USB Debugging is actually ON
        if (lastReport.wirelessDebuggingOn || lastReport.usbDebuggingOn) {
            boolean urgentDbg = lastReport.wirelessDebuggingOn
                || (lastReport.usbDebuggingOn && lastReport.anyNonSystemAccessibilityActive);
            LinearLayout dbgCard = UiKit.card(this, urgentDbg ? UiKit.RED_SOFT : UiKit.AMBER_SOFT);
            String dbgTitle = lastReport.wirelessDebuggingOn
                ? "هشدار: اشکال‌زدایی بی‌سیم (Wireless Debugging) روشن است"
                : "توجه: اشکال‌زدایی USB (USB Debugging) روشن است";
            String dbgBody = lastReport.wirelessDebuggingOn
                ? "بدافزارهای جدیدی مثل TZRat با ترکیب «دسترس‌پذیری» و «اشکال‌زدایی بی‌سیم» می‌توانند صفحه گوشی را مخفیانه و بدون علامت ضبط ببینند. اگر برنامه‌نویس نیستی و الان از آن استفاده نمی‌کنی، خاموشش کن."
                : (lastReport.anyNonSystemAccessibilityActive
                    ? "هم‌زمان یک برنامهٔ غیرسیستمی دسترسی «دسترس‌پذیری» دارد و USB Debugging هم روشن است. اگر خودت آن را روشن نکرده‌ای، خاموشش کن."
                    : "اگر برنامه‌نویس نیستی و کار خاصی با کامپیوتر انجام نمی‌دهی، خاموش کردن این گزینه در تنظیمات توسعه‌دهندگان امنیت گوشی را بالاتر می‌برد.");
            UiKit.add(this, dbgCard, UiKit.text(this, dbgTitle, 15, urgentDbg ? UiKit.RED : UiKit.AMBER, true), 0);
            UiKit.add(this, dbgCard, UiKit.text(this, dbgBody, 13, UiKit.INK, false), 6);
            Button devBtn = UiKit.secondaryButton(this, "باز کردن تنظیمات توسعه‌دهندگان");
            devBtn.setOnClickListener(v -> openSettings(new Intent(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS)));
            UiKit.add(this, dbgCard, devBtn, 8);
            UiKit.add(this, results, dbgCard, 8);
        }

        boolean anyCategoryFilter = cbSms.isChecked() || cbCalls.isChecked()
            || cbAccessAdmin.isChecked() || cbCamMicLoc.isChecked() || cbMedia.isChecked();
        String query = searchBox.getText() == null ? "" : searchBox.getText().toString().trim().toLowerCase(Locale.ROOT);

        int shown = 0;
        for (DeviceAudit.Entry item : lastReport.entries) {
            int tier = item.result.tier;
            if (tier == 2 && !cbHigh.isChecked()) continue;
            if (tier == 1 && !cbMedium.isChecked()) continue;
            if (tier == 0 && !cbSafe.isChecked()) continue;

            if (anyCategoryFilter) {
                boolean matchCat = (cbSms.isChecked() && item.result.hasSms)
                    || (cbCalls.isChecked() && item.result.hasCallsOrContacts)
                    || (cbAccessAdmin.isChecked() && item.result.hasAccessibilityOrAdmin)
                    || (cbCamMicLoc.isChecked() && item.result.hasCameraMicLocation)
                    || (cbMedia.isChecked() && item.result.hasMedia);
                if (!matchCat) continue;
            }

            if (!query.isEmpty()) {
                String hay = (item.label + " " + item.packageName).toLowerCase(Locale.ROOT);
                if (!hay.contains(query)) continue;
            }

            shown++;
            int cardBg;
            int badgeColor;
            int badgeBg;
            String summary;
            if (tier == 2) {
                cardBg = UiKit.RED_SOFT;
                badgeColor = UiKit.RED;
                badgeBg = Color.WHITE;
                summary = "پرریسک · اول بررسی کن";
            } else if (tier == 1) {
                cardBg = UiKit.AMBER_SOFT;
                badgeColor = UiKit.AMBER;
                badgeBg = Color.WHITE;
                summary = "ریسک متوسط · قابل بررسی";
            } else {
                cardBg = UiKit.GREEN_SOFT;
                badgeColor = UiKit.GREEN;
                badgeBg = Color.WHITE;
                summary = "کم‌خطر · بدون دسترسی حساس";
            }

            LinearLayout box = UiKit.card(this, cardBg);
            TextView name = UiKit.text(this, item.label, 17, UiKit.INK, true);
            name.setMaxLines(2);
            UiKit.add(this, box, name, 0);

            TextView id = UiKit.text(this, item.packageName, 12, UiKit.MUTED, false);
            id.setTextDirection(View.TEXT_DIRECTION_LTR);
            UiKit.add(this, box, id, 2);

            UiKit.add(this, box, UiKit.badge(this, summary, badgeColor, badgeBg), 8);

            if (item.bankVerification != null
                && item.bankVerification.status != BankAppVerifier.Status.NOT_BANKING_APP) {
                boolean bankBad = item.bankVerification.status.isHighRisk;
                boolean bankPinned = item.bankVerification.status == BankAppVerifier.Status.OFFICIAL_CERT_PINNED;
                boolean bankUnavail = item.bankVerification.status == BankAppVerifier.Status.VERIFICATION_UNAVAILABLE;
                String iconPrefix = bankBad ? "🔴 " : (bankPinned ? "🟢 " : (bankUnavail ? "⚪ " : "🟡 "));
                int bTextColor = bankBad ? UiKit.RED : (bankPinned ? UiKit.GREEN : (bankUnavail ? UiKit.MUTED : UiKit.AMBER));
                int bBgColor = bankBad ? UiKit.CARD : (bankPinned ? UiKit.GREEN_SOFT : (bankUnavail ? UiKit.SLATE_SOFT : UiKit.AMBER_SOFT));
                UiKit.add(
                    this,
                    box,
                    UiKit.badge(
                        this,
                        iconPrefix + item.bankVerification.status.labelFa,
                        bTextColor,
                        bBgColor
                    ),
                    6
                );
                if (item.bankVerification.coverageNoteFa != null) {
                    UiKit.add(this, box, UiKit.text(this, item.bankVerification.coverageNoteFa, 11, UiKit.MUTED, false), 4);
                }
                if (!bankBad && !bankUnavail && item.bankVerification.certSha256 != null && item.bankVerification.certSha256.length() >= 16) {
                    UiKit.add(
                        this,
                        box,
                        UiKit.text(
                            this,
                            (bankPinned ? "تطابق امضای رسمی تأیید شد" : "مقایسهٔ محلی فعال شد (مرجع مستقل هنوز ثبت نشده)")
                                + " · SHA-256: " + item.bankVerification.certSha256.substring(0, 16) + "…",
                            11,
                            UiKit.MUTED,
                            false
                        ),
                        4
                    );
                }
            }

            if (tier == 2 && item.result.reason != null) {
                UiKit.add(this, box, UiKit.text(this, item.result.reason, 14, UiKit.RED, true), 6);
            }
            if (tier == 0) {
                UiKit.add(this, box, UiKit.text(this, "• هیچ دسترسی حساسی (پیامک، تماس، دوربین، موقعیت و...) ثبت نشده است.", 13, UiKit.GREEN, false), 4);
            } else {
                for (String field : item.result.observed) {
                    UiKit.add(this, box, UiKit.text(this, "• " + field, 14, UiKit.INK, false), 4);
                }
                for (String field : item.result.checks) {
                    UiKit.add(this, box, UiKit.text(this, "• " + field + "؛ وضعیت فعال را در تنظیمات ببین.", 13, UiKit.MUTED, false), 4);
                }
            }

            Button open = UiKit.secondaryButton(this, "دیدن تنظیمات این برنامه");
            open.setOnClickListener(view -> openSettings(new Intent(
                Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                Uri.fromParts("package", item.packageName, null)
            )));
            UiKit.add(this, box, open, 10);

            if (tier >= 1) {
                final DeviceAudit.Entry shareItem = item;
                final String shareSummary = summary;
                Button shareApp = UiKit.secondaryButton(this, "ارسال مشخصات این برنامه برای فرد مورداعتماد");
                shareApp.setOnClickListener(v -> UiKit.sharePlainText(
                    this,
                    "مشورت دربارهٔ دسترسی برنامه",
                    buildAppShareText(shareItem, shareSummary)
                ));
                UiKit.add(this, box, shareApp, 8);
            }
            UiKit.add(this, results, box, 10);
        }

        if (shown == 0) {
            UiKit.add(
                this,
                results,
                UiKit.text(this, "با فیلترهای انتخاب‌شده موردی پیدا نشد. می‌توانی تیک‌های فیلتر را تغییر بدهی.", 15, UiKit.INK, true),
                10
            );
        }
    }

    private void openSettings(Intent intent) {
        try {
            startActivity(intent);
            refreshAfterSettings = true;
        } catch (ActivityNotFoundException | SecurityException e) {
            try {
                startActivity(new Intent(Settings.ACTION_SETTINGS));
                refreshAfterSettings = true;
            } catch (ActivityNotFoundException | SecurityException unavailable) {
                Toast.makeText(this, "تنظیمات باز نشد. از آیکون تنظیمات گوشی وارد شو.", Toast.LENGTH_LONG).show();
            }
        }
    }

    @Override
    protected void onResume() {
        super.onResume();
        if (refreshAfterSettings) {
            refreshAfterSettings = false;
            if (scan.isEnabled()) beginScan();
        }
    }

    @Override
    protected void onDestroy() {
        worker.shutdownNow();
        super.onDestroy();
    }

    private String buildAppShareText(DeviceAudit.Entry item, String riskSummary) {
        StringBuilder sb = new StringBuilder();
        sb.append("بررسی دسترسی برنامه در گوشی (اپ سپر):\n");
        sb.append("• نام برنامه: ").append(item.label).append("\n");
        sb.append("• شناسه بسته: ").append(item.packageName).append("\n");
        sb.append("• سطح بررسی: ").append(riskSummary).append("\n");
        if (item.result.reason != null) {
            sb.append("• دلیل اولویت: ").append(item.result.reason).append("\n");
        }
        for (String field : item.result.observed) {
            sb.append("  - ").append(field).append("\n");
        }
        for (String field : item.result.checks) {
            sb.append("  - ").append(field).append("\n");
        }
        sb.append("لطفاً نظرت را بگو که آیا این برنامه امن است یا حذفش کنم.");
        return sb.toString();
    }
}
