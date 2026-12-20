package ir.separ.android;

import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Intent;
import android.os.Bundle;
import android.text.InputType;
import android.view.Gravity;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.Toast;
import ir.separ.android.core.CheckHistoryRules;
import ir.separ.android.core.OfflineThreatList;
import ir.separ.android.core.VpnConfigRules;

/**
 * Advanced-only Local Offline Connection Config Analyzer (Section 3.3).
 * - Reachable from Settings -> Advanced Tools (and via QR scan), NOT on Parent Mode home screen.
 * - Supports ONLY single-line vless://, vmess://, trojan://, and ss:// configs.
 * - Strictly offline: ZERO network calls, ZERO DNS lookups, ZERO subscription fetches, ZERO app imports.
 * - NEVER displays or stores UUIDs, passwords, PSKs, Reality keys, or full raw URIs.
 */
public final class VpnConfigActivity extends Activity {

    private EditText inputBox;
    private LinearLayout resultContainer;
    private OfflineThreatList threatList;
    private SetupStateStore stateStore;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        stateStore = new SetupStateStore(this);
        threatList = SignedRulesStore.loadActiveThreatList(this);

        LinearLayout root = UiKit.attachScrollRoot(this);
        UiKit.add(this, root, UiKit.subHeader(this, "تحلیل محلی تنظیمات اتصال", "بخش پیشرفته · ۱۰۰٪ آفلاین بدون تماس با سرور"), 0);

        LinearLayout infoCard = UiKit.card(this);
        UiKit.add(
            this,
            infoCard,
            UiKit.text(
                this,
                "قالب‌های پشتیبانی‌شده: vless://، vmess://، trojan:// و ss://\n"
                    + "قالب‌های WireGuard، OpenVPN و لینک‌های اشتراک آنلاین در این نسخه پشتیبانی نمی‌شوند. هیچ کلید، UUID یا رمزی ذخیره یا نمایش داده نمی‌شود.",
                13,
                UiKit.MUTED,
                false
            ),
            0
        );

        inputBox = new EditText(this);
        inputBox.setHint("کانفیگ تک‌خطی را اینجا وارد کن یا بچسبان…");
        inputBox.setTypeface(UiKit.font(this, false));
        inputBox.setTextColor(UiKit.INK);
        inputBox.setHintTextColor(UiKit.MUTED);
        inputBox.setTextSize(14);
        inputBox.setMinLines(3);
        inputBox.setGravity(Gravity.TOP | Gravity.START);
        inputBox.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_MULTI_LINE);
        inputBox.setPadding(UiKit.dp(this, 12), UiKit.dp(this, 10), UiKit.dp(this, 12), UiKit.dp(this, 10));
        inputBox.setBackground(UiKit.shape(this, UiKit.SURFACE, 12, UiKit.BORDER, 1));
        UiKit.add(this, infoCard, inputBox, 10);

        LinearLayout btnRow = new LinearLayout(this);
        btnRow.setOrientation(LinearLayout.HORIZONTAL);
        Button pasteBtn = UiKit.secondaryButton(this, "چسباندن");
        pasteBtn.setOnClickListener(v -> pasteExplicitly());
        Button checkBtn = UiKit.primaryButton(this, "تحلیل محلی");
        checkBtn.setOnClickListener(v -> analyzeInput());
        LinearLayout.LayoutParams lp1 = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 0.9f);
        lp1.setMarginEnd(UiKit.dp(this, 4));
        LinearLayout.LayoutParams lp2 = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1.1f);
        lp2.setMarginStart(UiKit.dp(this, 4));
        btnRow.addView(pasteBtn, lp1);
        btnRow.addView(checkBtn, lp2);
        UiKit.add(this, infoCard, btnRow, 10);

        Button qrBtn = UiKit.secondaryButton(this, "📷 بررسی کانفیگ از تصویر QR");
        qrBtn.setOnClickListener(v -> startActivity(new Intent(this, QrScanActivity.class)));
        UiKit.add(this, infoCard, qrBtn, 8);

        UiKit.add(this, root, infoCard, 8);

        resultContainer = UiKit.column(this);
        UiKit.add(this, root, resultContainer, 10);
    }

    private void pasteExplicitly() {
        ClipboardManager cm = getSystemService(ClipboardManager.class);
        if (cm == null || !cm.hasPrimaryClip()) {
            Toast.makeText(this, "متنی در کلیپ‌بورد نیست.", Toast.LENGTH_SHORT).show();
            return;
        }
        ClipData clip = cm.getPrimaryClip();
        if (clip != null && clip.getItemCount() > 0) {
            CharSequence cs = clip.getItemAt(0).coerceToText(this);
            if (cs != null && cs.toString().trim().length() > 0) {
                inputBox.setText(cs.toString().trim());
                analyzeInput();
            }
        }
    }

    private void analyzeInput() {
        String raw = inputBox.getText() == null ? "" : inputBox.getText().toString();
        // Clear sensitive input box immediately after reading into memory so secrets aren't left on screen/recents
        VpnConfigRules.Result res = VpnConfigRules.analyze(raw, threatList);
        inputBox.setText("");

        resultContainer.removeAllViews();

        int bg;
        int ink;
        if (res.verdict == VpnConfigRules.Verdict.HIGH_RISK) {
            bg = UiKit.RED_SOFT;
            ink = UiKit.RED;
        } else if (res.verdict == VpnConfigRules.Verdict.CAUTION) {
            bg = UiKit.AMBER_SOFT;
            ink = UiKit.AMBER;
        } else if (res.verdict == VpnConfigRules.Verdict.NO_SPECIFIC_SIGN) {
            bg = UiKit.GREEN_SOFT;
            ink = UiKit.GREEN;
        } else {
            bg = UiKit.SLATE_SOFT;
            ink = UiKit.SLATE;
        }

        LinearLayout headerCard = UiKit.card(this, bg);
        UiKit.add(this, headerCard, UiKit.badge(this, res.verdict.labelFa, ink, UiKit.CARD), 0);
        UiKit.add(this, headerCard, UiKit.text(this, "پروتکل: " + res.protocolName, 15, UiKit.INK, true), 8);
        UiKit.add(this, resultContainer, headerCard, 0);

        // Required 3-part transparent output
        LinearLayout seenCard = UiKit.card(this);
        UiKit.add(this, seenCard, UiKit.text(this, "۱. چه چیزی دیدیم", 16, UiKit.INK, true), 0);
        UiKit.add(this, seenCard, UiKit.text(this, res.whatWeSawFa, 14, UiKit.INK, false), 6);
        UiKit.add(this, resultContainer, seenCard, 10);

        LinearLayout cantCard = UiKit.card(this, UiKit.SLATE_SOFT);
        UiKit.add(this, cantCard, UiKit.text(this, "۲. چه چیزی را نمی‌توانیم بررسی کنیم", 16, UiKit.INK, true), 0);
        UiKit.add(this, cantCard, UiKit.text(this, res.whatWeCannotCheckFa, 14, UiKit.MUTED, false), 6);
        UiKit.add(this, resultContainer, cantCard, 10);

        LinearLayout doCard = UiKit.card(this, UiKit.GREEN_SOFT);
        UiKit.add(this, doCard, UiKit.text(this, "۳. حالا چه کنم", 16, UiKit.GREEN, true), 0);
        UiKit.add(this, doCard, UiKit.text(this, res.whatToDoFa, 14, UiKit.INK, false), 6);
        UiKit.add(this, resultContainer, doCard, 10);

        if (stateStore.isHistoryEnabled()) {
            String risk = res.verdict == VpnConfigRules.Verdict.HIGH_RISK ? "HIGH"
                : (res.verdict == VpnConfigRules.Verdict.CAUTION ? "MEDIUM" : "UNKNOWN");
            long now = System.currentTimeMillis();
            CheckHistoryRules.Record rec = new CheckHistoryRules.Record(now, "VPN", risk, res.verdict.name(), "REVIEW", threatList.version);
            stateStore.saveHistoryRaw(CheckHistoryRules.appendAndSerialize(stateStore.getHistoryRaw(), rec, now));
        }
    }
}
