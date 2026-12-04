package ir.separ.android;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Intent;
import android.graphics.Color;
import android.os.Build;
import android.os.Bundle;
import android.speech.tts.TextToSpeech;
import android.text.InputType;
import android.view.Gravity;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;
import ir.separ.android.core.LinkAnalyzer;
import ir.separ.android.core.OfflineThreatList;
import ir.separ.android.core.VerifiedServices;
import java.util.Locale;

/**
 * "بررسی با سپر" — Offline link & message checker.
 * Supports:
 * - Android Share Sheet (ACTION_SEND, text/plain) + manual entry & clipboard paste.
 * - Optional sender phone number field to catch personal mobile SMS phishing (09xx...).
 * - Optional offline Persian TextToSpeech read-aloud for elderly / low-vision users (zero permissions).
 */
public final class LinkCheckActivity extends Activity {

    static final String EXTRA_PREFILL_TEXT = "separ_prefill_text";
    static final String EXTRA_PREFILL_SENDER = "separ_prefill_sender";

    private EditText inputBox;
    private EditText senderBox;
    private LinearLayout resultContainer;
    private OfflineThreatList threatList;
    private TextToSpeech tts;
    private boolean ttsReady = false;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        threatList = SignedRulesStore.loadActiveThreatList(this);
        initTts();

        LinearLayout root = UiKit.attachScrollRoot(this);
        UiKit.add(this, root, UiKit.subHeader(this, "بررسی با سپر", "تحلیل آفلاین لینک، پیام و شماره فرستنده"), 0);
        UiKit.add(
            this,
            root,
            UiKit.text(
                this,
                "متن پیام یا لینک را اینجا بگذار تا به‌صورت آفلاین نشانه‌های خطر یا فیشینگ را بررسی کنیم. هیچ متنی به اینترنت ارسال نمی‌شود.",
                15,
                UiKit.MUTED,
                false
            ),
            6
        );

        inputBox = new EditText(this);
        inputBox.setHint("لینک یا متن پیام را اینجا بنویس یا بچسبان…");
        inputBox.setTypeface(UiKit.font(this, false));
        inputBox.setTextColor(UiKit.INK);
        inputBox.setHintTextColor(UiKit.MUTED);
        inputBox.setTextSize(16);
        inputBox.setMinLines(3);
        inputBox.setGravity(Gravity.TOP | Gravity.START);
        inputBox.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_MULTI_LINE);
        inputBox.setPadding(UiKit.dp(this, 14), UiKit.dp(this, 12), UiKit.dp(this, 14), UiKit.dp(this, 12));
        inputBox.setBackground(UiKit.shape(this, Color.WHITE, 12, UiKit.BORDER, 1));
        UiKit.add(this, root, inputBox, 12);

        senderBox = new EditText(this);
        senderBox.setHint("شماره فرستندهٔ پیامک (اختیاری، مثلاً 0912...)");
        senderBox.setTypeface(UiKit.font(this, false));
        senderBox.setTextColor(UiKit.INK);
        senderBox.setHintTextColor(UiKit.MUTED);
        senderBox.setTextSize(15);
        senderBox.setSingleLine(true);
        senderBox.setInputType(InputType.TYPE_CLASS_PHONE);
        senderBox.setPadding(UiKit.dp(this, 14), UiKit.dp(this, 10), UiKit.dp(this, 14), UiKit.dp(this, 10));
        senderBox.setBackground(UiKit.shape(this, Color.WHITE, 12, UiKit.BORDER, 1));
        UiKit.add(this, root, senderBox, 10);

        Button pasteBtn = UiKit.secondaryButton(this, "چسباندن از کلیپ‌بورد");
        pasteBtn.setOnClickListener(v -> pasteFromClipboard());
        UiKit.add(this, root, pasteBtn, 10);

        Button analyzeBtn = UiKit.primaryButton(this, "بررسی کن (آفلاین)");
        analyzeBtn.setOnClickListener(v -> runAnalysis(inputBox.getText().toString(), senderBox.getText().toString()));
        UiKit.add(this, root, analyzeBtn, 10);

        resultContainer = UiKit.column(this);
        UiKit.add(this, root, resultContainer, 14);

        Button backBtn = UiKit.secondaryButton(this, "بستن");
        backBtn.setOnClickListener(v -> finish());
        UiKit.add(this, root, backBtn, 18);

        handleIncomingShare(getIntent());
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        handleIncomingShare(intent);
    }

    @Override
    protected void onDestroy() {
        if (tts != null) {
            tts.stop();
            tts.shutdown();
        }
        super.onDestroy();
    }

    private void initTts() {
        try {
            tts = new TextToSpeech(getApplicationContext(), status -> {
                if (status == TextToSpeech.SUCCESS && tts != null) {
                    int lang = tts.setLanguage(Locale.forLanguageTag("fa-IR"));
                    ttsReady = (lang != TextToSpeech.LANG_MISSING_DATA && lang != TextToSpeech.LANG_NOT_SUPPORTED);
                }
            });
        } catch (RuntimeException ignored) {
            ttsReady = false;
        }
    }

    private void speakSummary(LinkAnalyzer.Result result) {
        if (!ttsReady || tts == null) {
            Toast.makeText(this, "موتور خوانش صوتی فارسی روی این گوشی نصب نیست.", Toast.LENGTH_LONG).show();
            return;
        }
        String script = "نتیجه: " + result.verdict.labelFa + ". "
            + result.whatHappenedFa + " " + result.safeNextStepFa;
        tts.speak(script, TextToSpeech.QUEUE_FLUSH, null, "separ_verdict");
    }

    private void handleIncomingShare(Intent intent) {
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
            }
        }
    }

    private void pasteFromClipboard() {
        ClipboardManager cm = getSystemService(ClipboardManager.class);
        if (cm == null || !cm.hasPrimaryClip()) {
            Toast.makeText(this, "متنی در کلیپ‌بورد نیست.", Toast.LENGTH_SHORT).show();
            return;
        }
        ClipData clip = cm.getPrimaryClip();
        if (clip != null && clip.getItemCount() > 0) {
            CharSequence text = clip.getItemAt(0).coerceToText(this);
            if (text != null && text.length() > 0) {
                inputBox.setText(text.toString());
                runAnalysis(text.toString(), senderBox.getText().toString());
            }
        }
    }

    private void runAnalysis(String text, String sender) {
        resultContainer.removeAllViews();
        final LinkAnalyzer.Result result = LinkAnalyzer.analyze(text, sender, threatList);

        int badgeColor;
        int badgeBg;
        int cardBg;
        if (result.verdict == LinkAnalyzer.Verdict.KNOWN_DANGER) {
            badgeColor = UiKit.RED;
            badgeBg = UiKit.RED_SOFT;
            cardBg = UiKit.RED_SOFT;
        } else if (result.verdict == LinkAnalyzer.Verdict.REVIEW_SIGNS) {
            badgeColor = UiKit.AMBER;
            badgeBg = UiKit.AMBER_SOFT;
            cardBg = UiKit.AMBER_SOFT;
        } else {
            badgeColor = UiKit.SLATE;
            badgeBg = UiKit.SLATE_SOFT;
            cardBg = Color.WHITE;
        }

        LinearLayout summaryCard = UiKit.card(this, cardBg);
        TextView verdictBadge = UiKit.badge(this, "نتیجه: " + result.verdict.labelFa, badgeColor, badgeBg);
        verdictBadge.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        UiKit.add(this, summaryCard, verdictBadge, 0);

        UiKit.add(this, summaryCard, UiKit.text(this, "چه اتفاقی افتاده؟", 16, UiKit.INK, true), 10);
        UiKit.add(this, summaryCard, UiKit.text(this, result.whatHappenedFa, 15, UiKit.INK, false), 4);

        UiKit.add(this, summaryCard, UiKit.text(this, "قدم امن بعدی", 16, UiKit.INK, true), 12);
        UiKit.add(this, summaryCard, UiKit.text(this, result.safeNextStepFa, 15, UiKit.INK, false), 4);

        Button speakBtn = UiKit.secondaryButton(this, "پخش صوتی نتیجه (اختیاری)");
        speakBtn.setOnClickListener(v -> speakSummary(result));
        UiKit.add(this, summaryCard, speakBtn, 12);

        Button shareBtn = UiKit.secondaryButton(this, "ارسال این نتیجه برای فرد مورداعتماد (مشورت)");
        shareBtn.setOnClickListener(v -> showSafeSharePreview(result));
        UiKit.add(this, summaryCard, shareBtn, 8);

        Intent officialLaunch = resolveVerifiedOfficialApp(result.officialService);
        if (officialLaunch != null && result.officialService != null) {
            Button openOfficial = UiKit.primaryButton(
                this,
                "بستن و باز کردن برنامهٔ اصلی (" + result.officialService.displayNameFa + ")"
            );
            openOfficial.setOnClickListener(v -> {
                try {
                    startActivity(officialLaunch);
                    finish();
                } catch (RuntimeException e) {
                    Toast.makeText(this, "برنامهٔ رسمی باز نشد. از صفحهٔ اصلی گوشی بازش کن.", Toast.LENGTH_LONG).show();
                }
            });
            UiKit.add(this, summaryCard, openOfficial, 10);
        }

        Button closeAndHelp = result.verdict == LinkAnalyzer.Verdict.KNOWN_DANGER
            ? UiKit.dangerButton(this, "بستن و کمک گرفتن")
            : UiKit.secondaryButton(this, "بستن و کمک گرفتن");
        closeAndHelp.setOnClickListener(v -> {
            startActivity(new Intent(this, EmergencyHelpActivity.class));
            finish();
        });
        UiKit.add(this, summaryCard, closeAndHelp, 10);

        UiKit.add(this, resultContainer, summaryCard, 0);

        if (!result.evidence.isEmpty()) {
            LinearLayout evCard = UiKit.card(this);
            UiKit.add(this, evCard, UiKit.text(this, "شواهد مشاهده‌شده (" + result.evidence.size() + ")", 17, UiKit.INK, true), 0);
            for (LinkAnalyzer.Evidence ev : result.evidence) {
                UiKit.add(this, evCard, UiKit.text(this, "• " + ev.titleFa, 15, UiKit.INK, true), 8);
                UiKit.add(this, evCard, UiKit.text(this, ev.detailFa + "\nمنبع: " + ev.source, 14, UiKit.MUTED, false), 2);
            }
            UiKit.add(this, resultContainer, evCard, 12);
        }

        UiKit.add(
            this,
            resultContainer,
            UiKit.text(
                this,
                "بررسی کاملاً آفلاین انجام شد · فهرست خطر نسخهٔ " + result.threatListVersion
                    + " (به‌روزرسانی: " + result.threatListDate + ")",
                13,
                UiKit.MUTED,
                false
            ),
            10
        );
    }

    @SuppressWarnings("deprecation")
    private Intent resolveVerifiedOfficialApp(VerifiedServices.Service service) {
        if (service == null || !service.hasVerifiedSigningCerts()) {
            // Never launch an unverified app shortcut when no reference signing certificate is pinned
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
