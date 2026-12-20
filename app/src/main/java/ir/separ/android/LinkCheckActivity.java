package ir.separ.android;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Intent;
import android.graphics.Color;
import android.os.Build;
import android.os.Bundle;
import android.text.InputType;
import android.view.Gravity;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;
import ir.separ.android.core.CheckHistoryRules;
import ir.separ.android.core.LinkAnalyzer;
import ir.separ.android.core.OfflineThreatList;
import ir.separ.android.core.QrPayloadRules;
import ir.separ.android.core.VerifiedServices;

/**
 * Redesigned "بررسی با سپر" — Offline link & message checker matching the clean mockup.
 * Supports:
 * - 1-tap Auto-Paste from Home / Widget (EXTRA_AUTO_PASTE)
 * - Android Share Sheet (ACTION_SEND, text/plain)
 * - Android Text Selection Toolbar (ACTION_PROCESS_TEXT — highlight any text anywhere -> "بررسی با سپر"!)
 * - Plain-Persian human-friendly verdict ("این لینک را باز نکن / چرا؟ / قدم بعدی / شنیدن نتیجه / قبلاً روی لینک زدم")
 *   with technical evidence tucked behind an expandable "نمایش جزئیات فنی" toggle.
 */
public final class LinkCheckActivity extends Activity {

    static final String EXTRA_PREFILL_TEXT = "separ_prefill_text";
    static final String EXTRA_PREFILL_SENDER = "separ_prefill_sender";
    static final String EXTRA_AUTO_PASTE = "separ_auto_paste";
    private static final String STATE_ANALYZED_TEXT = "separ_state_analyzed_text";
    private static final String STATE_ANALYZED_SENDER = "separ_state_analyzed_sender";

    private EditText inputBox;
    private EditText senderBox;
    private LinearLayout inputSection;
    private LinearLayout resultContainer;
    private OfflineThreatList threatList;
    private OfflineTtsHelper ttsHelper;
    private boolean pendingAutoPaste = false;
    private SetupStateStore stateStore;
    private Button activeSpeakBtn;
    private String lastAnalyzedText;
    private String lastAnalyzedSender;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        stateStore = new SetupStateStore(this);
        threatList = SignedRulesStore.loadActiveThreatList(this);
        ttsHelper = new OfflineTtsHelper(this, (ready, statusFa) -> runOnUiThread(() -> {
            if (activeSpeakBtn != null && !isFinishing() && !isDestroyed()) {
                activeSpeakBtn.setEnabled(ready);
                activeSpeakBtn.setAlpha(ready ? 1f : 0.55f);
                activeSpeakBtn.setText(ready ? "🔊 شنیدن نتیجه (آفلاین)" : "🔇 صدای فارسی آفلاین نصب نیست");
            }
        }));

        LinearLayout root = UiKit.attachScrollRoot(this);
        UiKit.add(this, root, UiKit.subHeader(this, "نتیجه بررسی", "تحلیل ۱۰۰٪ آفلاین پیام، لینک و شماره"), 0);

        resultContainer = UiKit.column(this);
        UiKit.add(this, root, resultContainer, 4);

        inputSection = UiKit.card(this);
        UiKit.add(this, inputSection, UiKit.text(this, "بررسی پیام یا لینک جدید", 15, UiKit.INK, true), 0);

        inputBox = new EditText(this);
        inputBox.setHint("لینک یا متن پیام را اینجا بنویس یا بچسبان…");
        inputBox.setTypeface(UiKit.font(this, false));
        inputBox.setTextColor(UiKit.INK);
        inputBox.setHintTextColor(UiKit.MUTED);
        inputBox.setTextSize(15);
        inputBox.setMinLines(3);
        inputBox.setGravity(Gravity.TOP | Gravity.START);
        inputBox.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_MULTI_LINE);
        inputBox.setPadding(UiKit.dp(this, 14), UiKit.dp(this, 12), UiKit.dp(this, 14), UiKit.dp(this, 12));
        inputBox.setBackground(UiKit.shape(this, UiKit.SURFACE, 14, UiKit.BORDER, 1));
        UiKit.add(this, inputSection, inputBox, 10);

        senderBox = new EditText(this);
        senderBox.setHint("شماره فرستندهٔ پیامک (اختیاری، مثلاً 0912...)");
        senderBox.setTypeface(UiKit.font(this, false));
        senderBox.setTextColor(UiKit.INK);
        senderBox.setHintTextColor(UiKit.MUTED);
        senderBox.setTextSize(14);
        senderBox.setSingleLine(true);
        senderBox.setInputType(InputType.TYPE_CLASS_PHONE);
        senderBox.setPadding(UiKit.dp(this, 14), UiKit.dp(this, 10), UiKit.dp(this, 14), UiKit.dp(this, 10));
        senderBox.setBackground(UiKit.shape(this, UiKit.SURFACE, 14, UiKit.BORDER, 1));
        UiKit.add(this, inputSection, senderBox, 8);

        LinearLayout actionRow = new LinearLayout(this);
        actionRow.setOrientation(LinearLayout.HORIZONTAL);
        Button pasteBtn = UiKit.secondaryButton(this, "چسباندن");
        pasteBtn.setOnClickListener(v -> pasteFromClipboard(true));
        Button analyzeBtn = UiKit.primaryButton(this, "بررسی کن");
        analyzeBtn.setOnClickListener(v -> runAnalysis(inputBox.getText().toString(), senderBox.getText().toString()));
        LinearLayout.LayoutParams lpP = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 0.9f);
        lpP.setMarginEnd(UiKit.dp(this, 5));
        LinearLayout.LayoutParams lpA = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1.1f);
        lpA.setMarginStart(UiKit.dp(this, 5));
        actionRow.addView(pasteBtn, lpP);
        actionRow.addView(analyzeBtn, lpA);
        UiKit.add(this, inputSection, actionRow, 10);

        Button qrBtn = UiKit.secondaryButton(this, "📷 بررسی QR Code از تصویر");
        qrBtn.setOnClickListener(v -> startActivity(new Intent(this, QrScanActivity.class)));
        UiKit.add(this, inputSection, qrBtn, 8);

        UiKit.add(this, root, inputSection, 12);

        // Only process incoming intent on fresh launch (never re-read clipboard on rotation!)
        if (savedInstanceState == null) {
            handleIncomingIntent(getIntent());
        } else {
            String restoredText = savedInstanceState.getString(STATE_ANALYZED_TEXT);
            String restoredSender = savedInstanceState.getString(STATE_ANALYZED_SENDER);
            if (restoredText != null && !restoredText.trim().isEmpty()) {
                inputBox.setText(restoredText);
                if (restoredSender != null) {
                    senderBox.setText(restoredSender);
                }
                runAnalysis(restoredText, restoredSender == null ? "" : restoredSender, false);
            }
        }
    }

    @Override
    protected void onSaveInstanceState(Bundle outState) {
        super.onSaveInstanceState(outState);
        if (lastAnalyzedText != null && !lastAnalyzedText.trim().isEmpty()) {
            outState.putString(STATE_ANALYZED_TEXT, lastAnalyzedText);
            outState.putString(STATE_ANALYZED_SENDER, lastAnalyzedSender == null ? "" : lastAnalyzedSender);
        }
    }

    @Override
    public void onWindowFocusChanged(boolean hasFocus) {
        super.onWindowFocusChanged(hasFocus);
        // Android 10+ requires window focus before reading system clipboard; trigger at most once per explicit action
        if (hasFocus && pendingAutoPaste) {
            pendingAutoPaste = false;
            Intent cur = getIntent();
            if (cur != null) cur.removeExtra(EXTRA_AUTO_PASTE);
            pasteFromClipboard(false);
        }
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        handleIncomingIntent(intent);
    }

    @Override
    protected void onDestroy() {
        if (ttsHelper != null) {
            ttsHelper.shutdown();
        }
        super.onDestroy();
    }

    private void speakSummary(LinkAnalyzer.Result result) {
        if (ttsHelper == null || !ttsHelper.isOfflineReady()) {
            Toast.makeText(
                this,
                ttsHelper == null ? "صدای فارسی محلی در دسترس نیست." : ttsHelper.getStatusFa(),
                Toast.LENGTH_LONG
            ).show();
            return;
        }
        // Speak ONLY safe public verdict & next-step summary — NEVER raw URLs, queries, or input text!
        String script = headlineFor(result) + ". " + subHeadlineFor(result) + ". " + result.safeNextStepFa;
        ttsHelper.speakSafe(script);
    }

    private void handleIncomingIntent(Intent intent) {
        if (intent == null) return;
        String prefillText = intent.getStringExtra(EXTRA_PREFILL_TEXT);
        String prefillSender = intent.getStringExtra(EXTRA_PREFILL_SENDER);
        if (prefillText != null && !prefillText.trim().isEmpty()) {
            inputBox.setText(prefillText.trim());
            if (prefillSender != null) {
                senderBox.setText(prefillSender.trim());
            }
            runAnalysis(prefillText.trim(), prefillSender == null ? "" : prefillSender.trim());
            return;
        }
        // Android Text-Selection Toolbar (ACTION_PROCESS_TEXT)
        if (Intent.ACTION_PROCESS_TEXT.equals(intent.getAction())) {
            CharSequence selected = intent.getCharSequenceExtra(Intent.EXTRA_PROCESS_TEXT);
            if (selected != null && selected.toString().trim().length() > 0) {
                String payload = selected.toString().trim();
                inputBox.setText(payload);
                runAnalysis(payload, "");
                return;
            }
        }
        if (Intent.ACTION_SEND.equals(intent.getAction()) && "text/plain".equals(intent.getType())) {
            String subject = intent.getStringExtra(Intent.EXTRA_SUBJECT);
            String text = intent.getStringExtra(Intent.EXTRA_TEXT);
            StringBuilder combined = new StringBuilder();
            if (subject != null && !subject.trim().isEmpty()) {
                combined.append(subject.trim()).append("\n");
            }
            if (text != null && !text.trim().isEmpty()) {
                combined.append(text.trim());
            }
            String payload = combined.toString().trim();
            if (!payload.isEmpty()) {
                inputBox.setText(payload);
                runAnalysis(payload, senderBox.getText().toString());
                return;
            }
        }
        if (intent.getBooleanExtra(EXTRA_AUTO_PASTE, false)) {
            pendingAutoPaste = true;
        }
    }

    private void pasteFromClipboard(boolean warnIfEmpty) {
        ClipboardManager cm = getSystemService(ClipboardManager.class);
        if (cm == null || !cm.hasPrimaryClip()) {
            if (warnIfEmpty) {
                Toast.makeText(this, "متنی در کلیپ‌بورد نیست؛ پیام را بنویس یا کپی کن.", Toast.LENGTH_SHORT).show();
            }
            return;
        }
        ClipData clip = cm.getPrimaryClip();
        if (clip != null && clip.getItemCount() > 0) {
            CharSequence text = clip.getItemAt(0).coerceToText(this);
            if (text != null && text.toString().trim().length() > 0) {
                String val = text.toString().trim();
                inputBox.setText(val);
                runAnalysis(val, senderBox.getText().toString());
            } else if (warnIfEmpty) {
                Toast.makeText(this, "متنی در کلیپ‌بورد نیست.", Toast.LENGTH_SHORT).show();
            }
        }
    }

    private static String headlineFor(LinkAnalyzer.Result result) {
        if (result.verdict == LinkAnalyzer.Verdict.KNOWN_DANGER) {
            return "این لینک را باز نکن";
        }
        if (result.verdict == LinkAnalyzer.Verdict.REVIEW_SIGNS) {
            return "با احتیاط بررسی کن";
        }
        return "نشانهٔ خطر شناخته‌شده‌ای دیده نشد";
    }

    private static String subHeadlineFor(LinkAnalyzer.Result result) {
        if (result.verdict == LinkAnalyzer.Verdict.KNOWN_DANGER) {
            return "احتمال کلاهبرداری بالاست";
        }
        if (result.verdict == LinkAnalyzer.Verdict.REVIEW_SIGNS) {
            return "برخی نشانه‌های مشکوک مشاهده شد";
        }
        return "اما همچنان از معتبر بودن فرستنده مطمئن شو";
    }

    private void runAnalysis(String text, String sender) {
        runAnalysis(text, sender, true);
    }

    private void runAnalysis(String text, String sender, boolean recordHistory) {
        if (text == null || text.trim().isEmpty()) {
            Toast.makeText(this, "ابتدا متن پیام یا لینک را وارد کن یا بچسبان.", Toast.LENGTH_SHORT).show();
            return;
        }
        lastAnalyzedText = text.trim();
        lastAnalyzedSender = sender == null ? "" : sender.trim();
        resultContainer.removeAllViews();
        final LinkAnalyzer.Result result = LinkAnalyzer.analyze(text, sender, threatList);
        if (recordHistory) {
            recordMinimalHistoryIfOptedIn(result);
        }

        int topBg;
        int topInk;
        if (result.verdict == LinkAnalyzer.Verdict.KNOWN_DANGER) {
            topBg = UiKit.RED_SOFT;
            topInk = UiKit.RED;
        } else if (result.verdict == LinkAnalyzer.Verdict.REVIEW_SIGNS) {
            topBg = UiKit.AMBER_SOFT;
            topInk = UiKit.AMBER;
        } else {
            topBg = UiKit.GREEN_SOFT;
            topInk = UiKit.GREEN;
        }

        // 1. Clean Hero Verdict Card (Mockup Left Screen)
        LinearLayout verdictCard = UiKit.card(this, topBg);
        verdictCard.setGravity(Gravity.CENTER_HORIZONTAL);

        if (result.verdict != LinkAnalyzer.Verdict.UNVERIFIED) {
            ImageView tri = new ImageView(this);
            tri.setImageResource(R.drawable.ic_alert_triangle);
            LinearLayout.LayoutParams triLp = new LinearLayout.LayoutParams(UiKit.dp(this, 44), UiKit.dp(this, 44));
            triLp.gravity = Gravity.CENTER_HORIZONTAL;
            verdictCard.addView(tri, triLp);
        }

        TextView headTv = UiKit.text(this, headlineFor(result), 22, topInk, true);
        headTv.setGravity(Gravity.CENTER_HORIZONTAL);
        headTv.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        UiKit.add(this, verdictCard, headTv, 6);

        TextView subTv = UiKit.text(this, subHeadlineFor(result), 14, UiKit.INK, false);
        subTv.setGravity(Gravity.CENTER_HORIZONTAL);
        UiKit.add(this, verdictCard, subTv, 4);
        UiKit.add(this, resultContainer, verdictCard, 0);

        // 2. Simple Human-Language "چرا؟" Card (no scary jargon)
        LinearLayout whyCard = UiKit.card(this);
        UiKit.add(this, whyCard, UiKit.text(this, "چرا؟", 17, UiKit.INK, true), 0);
        UiKit.add(this, whyCard, UiKit.text(this, simplifyForHumans(result.whatHappenedFa), 15, UiKit.INK, false), 6);
        int simpleShown = 0;
        for (LinkAnalyzer.Evidence ev : result.evidence) {
            if (simpleShown >= 3) break;
            if (simpleShown > 0) whyCard.addView(UiKit.hairline(this));
            UiKit.add(this, whyCard, UiKit.text(this, "• " + simplifyForHumans(ev.titleFa), 14, UiKit.MUTED, true), 8);
            simpleShown++;
        }
        UiKit.add(this, resultContainer, whyCard, 12);

        // 3. Calm Soft-Teal "قدم بعدی" Card
        LinearLayout nextCard = UiKit.card(this, UiKit.GREEN_SOFT);
        TextView nextTitle = UiKit.text(this, "قدم بعدی", 16, UiKit.GREEN, true);
        nextTitle.setGravity(Gravity.CENTER_HORIZONTAL);
        UiKit.add(this, nextCard, nextTitle, 0);

        TextView nextBody = UiKit.text(this, result.safeNextStepFa, 15, UiKit.INK, false);
        nextBody.setGravity(Gravity.CENTER_HORIZONTAL);
        UiKit.add(this, nextCard, nextBody, 4);

        Intent officialLaunch = resolveVerifiedOfficialApp(result.officialService);
        if (officialLaunch != null && result.officialService != null) {
            Button openOfficial = UiKit.primaryButton(
                this,
                "باز کردن برنامهٔ رسمی (" + result.officialService.displayNameFa + ")"
            );
            openOfficial.setOnClickListener(v -> {
                try {
                    startActivity(officialLaunch);
                    finish();
                } catch (RuntimeException e) {
                    Toast.makeText(this, "برنامهٔ رسمی باز نشد. از صفحهٔ اصلی گوشی بازش کن.", Toast.LENGTH_LONG).show();
                }
            });
            UiKit.add(this, nextCard, openOfficial, 10);
        }
        UiKit.add(this, resultContainer, nextCard, 12);

        // 4. Prominent Deep-Teal "شنیدن نتیجه" Offline-Only Voice Button
        boolean ttsOk = ttsHelper != null && ttsHelper.isOfflineReady();
        Button speakBtn = UiKit.primaryButton(this, ttsOk ? "🔊 شنیدن نتیجه (آفلاین)" : "🔇 صدای فارسی آفلاین نصب نیست");
        speakBtn.setEnabled(ttsOk);
        speakBtn.setAlpha(ttsOk ? 1f : 0.55f);
        speakBtn.setOnClickListener(v -> speakSummary(result));
        activeSpeakBtn = speakBtn;
        UiKit.add(this, resultContainer, speakBtn, 12);

        // 5. Soft-Red Outlined "قبلاً روی لینک زدم" Panic Button
        Button panicBtn = UiKit.softDangerButton(this, "قبلاً روی لینک زدم");
        panicBtn.setOnClickListener(v -> {
            startActivity(new Intent(this, EmergencyHelpActivity.class));
            finish();
        });
        UiKit.add(this, resultContainer, panicBtn, 8);

        // 6. Consult / Share Safe Summary
        Button shareBtn = UiKit.secondaryButton(this, "ارسال نتیجه برای مشورت با فرد مورداعتماد");
        shareBtn.setOnClickListener(v -> showSafeSharePreview(result));
        UiKit.add(this, resultContainer, shareBtn, 8);

        // 7. Collapsible Technical Details (keeps main screen super clean for parents!)
        if (!result.evidence.isEmpty()) {
            final LinearLayout techCard = UiKit.card(this, UiKit.SLATE_SOFT);
            techCard.setVisibility(View.GONE);
            UiKit.add(this, techCard, UiKit.text(this, "جزئیات فنی و شواهد (" + result.evidence.size() + ")", 15, UiKit.INK, true), 0);
            for (LinkAnalyzer.Evidence ev : result.evidence) {
                UiKit.add(this, techCard, UiKit.text(this, "• " + ev.titleFa, 13, UiKit.INK, true), 8);
                UiKit.add(this, techCard, UiKit.text(this, QrPayloadRules.isolateLtr(ev.detailFa) + "\nمنبع: " + ev.source, 12, UiKit.MUTED, false), 2);
            }
            UiKit.add(
                this,
                techCard,
                UiKit.text(
                    this,
                    "نسخهٔ فهرست خطر آفلاین: " + result.threatListVersion + " (" + result.threatListDate + ")",
                    12,
                    UiKit.MUTED,
                    false
                ),
                8
            );

            final Button techToggle = UiKit.secondaryButton(this, "نمایش جزئیات فنی ▾");
            techToggle.setOnClickListener(v -> {
                boolean show = techCard.getVisibility() != View.VISIBLE;
                techCard.setVisibility(show ? View.VISIBLE : View.GONE);
                techToggle.setText(show ? "بستن جزئیات فنی ▴" : "نمایش جزئیات فنی ▾");
            });
            UiKit.add(this, resultContainer, techToggle, 8);
            UiKit.add(this, resultContainer, techCard, 6);
        }
    }

    /**
     * Softens heavy technical abbreviations on the primary human-readable card while
     * preserving full technical detail inside the collapsible "جزئیات فنی" panel.
     */
    private static String simplifyForHumans(String raw) {
        if (raw == null) return "";
        return raw
            .replace("Punycode / IDN", "حروف شبیه‌سازی‌شده")
            .replace("Punycode", "حروف شبیه‌سازی‌شده")
            .replace("Open Redirect", "تغییر مسیر پنهان")
            .replace("Homograph", "شبیه‌سازی حروف");
    }

    @SuppressWarnings("deprecation")
    private Intent resolveVerifiedOfficialApp(VerifiedServices.Service service) {
        if (service == null || !service.hasVerifiedSigningCerts()) {
            return null;
        }
        try {
            android.content.pm.PackageManager pm = getPackageManager();
            boolean certVerified = false;
            if (Build.VERSION.SDK_INT >= 28) {
                for (String certHex : service.officialCertSha256s) {
                    byte[] digest = VerifiedServices.hexToBytes(certHex);
                    if (digest != null && pm.hasSigningCertificate(
                        service.officialPackage,
                        digest,
                        android.content.pm.PackageManager.CERT_INPUT_SHA256
                    )) {
                        certVerified = true;
                        break;
                    }
                }
            } else {
                android.content.pm.PackageInfo sigInfo = pm.getPackageInfo(
                    service.officialPackage,
                    android.content.pm.PackageManager.GET_SIGNATURES
                );
                DeviceAudit.CertInfo actual = DeviceAudit.extractCertInfo(sigInfo);
                certVerified = actual != null && service.matchesOfficialSigningCert(actual.sha256);
            }
            if (!certVerified) {
                return null;
            }

            android.content.pm.PackageInfo info = pm.getPackageInfo(
                service.officialPackage,
                android.content.pm.PackageManager.GET_PERMISSIONS
            );
            if (info != null && info.requestedPermissions != null) {
                for (String perm : info.requestedPermissions) {
                    if (ir.separ.android.core.AuditRules.SMS.contains(perm)) {
                        return null;
                    }
                }
            }
            return pm.getLaunchIntentForPackage(service.officialPackage);
        } catch (RuntimeException | android.content.pm.PackageManager.NameNotFoundException e) {
            return null;
        }
    }

    private void recordMinimalHistoryIfOptedIn(LinkAnalyzer.Result result) {
        if (stateStore == null || !stateStore.isHistoryEnabled() || result == null) return;
        String risk = result.verdict == LinkAnalyzer.Verdict.KNOWN_DANGER ? "HIGH"
            : (result.verdict == LinkAnalyzer.Verdict.REVIEW_SIGNS ? "MEDIUM" : "UNKNOWN");
        String action = result.verdict == LinkAnalyzer.Verdict.KNOWN_DANGER ? "BLOCKED"
            : (result.verdict == LinkAnalyzer.Verdict.REVIEW_SIGNS ? "REVIEW" : "CLEAN");
        String reasonCode = result.evidence.isEmpty() ? "NONE" : "EVIDENCE_" + result.evidence.size();
        long now = System.currentTimeMillis();
        CheckHistoryRules.Record rec = new CheckHistoryRules.Record(now, "LINK", risk, reasonCode, action, result.threatListVersion);
        stateStore.saveHistoryRaw(CheckHistoryRules.appendAndSerialize(stateStore.getHistoryRaw(), rec, now));
    }

    private void showSafeSharePreview(final LinkAnalyzer.Result result) {
        final String safeReport = LinkAnalyzer.buildSafeShareSummary(result);
        new AlertDialog.Builder(this)
            .setTitle("پیش‌نمایش گزارش پیش از ارسال")
            .setMessage(
                "برای حفظ امنیت و حریم خصوصی، لینک قابل کلیک و پارامترهای آدرس حذف شده‌اند:\n\n" + safeReport
            )
            .setPositiveButton("ارسال برای فرد مورداعتماد", (d, w) -> UiKit.sharePlainText(
                this,
                "ارسال نتیجهٔ بررسی سپر",
                safeReport
            ))
            .setNegativeButton("انصراف", null)
            .show();
    }
}
