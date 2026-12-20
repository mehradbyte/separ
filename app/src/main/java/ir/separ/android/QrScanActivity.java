package ir.separ.android;

import android.app.Activity;
import android.content.Intent;
import android.graphics.Color;
import android.net.Uri;
import android.os.Bundle;
import android.view.Gravity;
import android.view.View;
import android.widget.Button;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;
import ir.separ.android.core.CheckHistoryRules;
import ir.separ.android.core.LinkAnalyzer;
import ir.separ.android.core.OfflineThreatList;
import ir.separ.android.core.QrPayloadRules;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * 100% offline QR Code Image Inspector ("بررسی QR Code از تصویر").
 * - Uses Android System Picker (ACTION_OPEN_DOCUMENT, image/*) or Android Share Sheet (ACTION_SEND, image/*).
 * - ZERO Camera permission, ZERO Storage/Gallery permission, ZERO Internet permission.
 * - Decodes QR via ZXing pure-Java core and routes the payload through QrPayloadRules + LinkAnalyzer.
 */
public final class QrScanActivity extends Activity {

    private static final int REQ_PICK_IMAGE = 701;

    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private OfflineThreatList threatList;
    private SetupStateStore stateStore;
    private TextView statusView;
    private LinearLayout resultContainer;
    private OfflineTtsHelper ttsHelper;
    private Button activeSpeakBtn;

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
        UiKit.add(this, root, UiKit.subHeader(this, "بررسی QR Code", "آفلاین از تصویر · بدون نیاز به مجوز دوربین یا گالری"), 0);

        LinearLayout introCard = UiKit.card(this);
        UiKit.add(
            this,
            introCard,
            UiKit.text(
                this,
                "عکس یا اسکرین‌شات بارکد (QR Code) را انتخاب کن تا سپر قبل از باز کردن، لینک یا دستور مخفی داخل آن را کاملاً آفلاین بررسی کند.",
                14,
                UiKit.MUTED,
                false
            ),
            0
        );
        Button pickBtn = UiKit.primaryButton(this, "انتخاب تصویر حاوی QR Code");
        pickBtn.setOnClickListener(v -> launchImagePicker());
        UiKit.add(this, introCard, pickBtn, 12);
        UiKit.add(this, root, introCard, 8);

        statusView = UiKit.text(this, "", 14, UiKit.MUTED, true);
        statusView.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        UiKit.add(this, root, statusView, 8);

        resultContainer = UiKit.column(this);
        UiKit.add(this, root, resultContainer, 8);

        if (savedInstanceState == null) {
            handleIncomingShare(getIntent());
        }
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        handleIncomingShare(intent);
    }

    @SuppressWarnings("deprecation")
    private void handleIncomingShare(Intent intent) {
        if (intent == null) return;
        if (Intent.ACTION_SEND.equals(intent.getAction()) && intent.getType() != null && intent.getType().startsWith("image/")) {
            Uri uri = intent.getParcelableExtra(Intent.EXTRA_STREAM);
            if (uri != null) {
                scanImageUri(uri);
            }
        }
    }

    private void launchImagePicker() {
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("image/*");
        try {
            startActivityForResult(intent, REQ_PICK_IMAGE);
        } catch (RuntimeException e) {
            Toast.makeText(this, "انتخاب‌گر تصویر روی این گوشی باز نشد.", Toast.LENGTH_LONG).show();
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_PICK_IMAGE && resultCode == RESULT_OK && data != null && data.getData() != null) {
            scanImageUri(data.getData());
        }
    }

    private void scanImageUri(final Uri uri) {
        statusView.setText("در حال خواندن و بررسی آفلاین کد QR…");
        resultContainer.removeAllViews();
        worker.execute(() -> {
            final String decoded = QrImageScanner.decodeQrFromUri(getApplicationContext(), uri);
            runOnUiThread(() -> {
                if (isDestroyed() || isFinishing()) return;
                if (decoded == null || decoded.trim().isEmpty()) {
                    statusView.setText("");
                    LinearLayout err = UiKit.card(this, UiKit.AMBER_SOFT);
                    UiKit.add(this, err, UiKit.text(this, "کد QR واضحی در این تصویر پیدا نشد", 16, UiKit.AMBER, true), 0);
                    UiKit.add(
                        this,
                        err,
                        UiKit.text(
                            this,
                            "مطمئن شو بارکد در تصویر واضح و کامل افتاده است، یا اسکرین‌شات نزدیک‌تری از آن انتخاب کن.",
                            14,
                            UiKit.INK,
                            false
                        ),
                        6
                    );
                    UiKit.add(this, resultContainer, err, 0);
                    return;
                }
                statusView.setText("");
                QrPayloadRules.QrResult res = QrPayloadRules.analyze(decoded, threatList);
                renderQrResult(res);
            });
        });
    }

    private void renderQrResult(final QrPayloadRules.QrResult res) {
        resultContainer.removeAllViews();

        int topBg;
        int topInk;
        String subHeadline;
        if (res.verdict == LinkAnalyzer.Verdict.KNOWN_DANGER) {
            topBg = UiKit.RED_SOFT;
            topInk = UiKit.RED;
            subHeadline = "احتمال کلاهبرداری یا خطر بالاست";
        } else if (res.verdict == LinkAnalyzer.Verdict.REVIEW_SIGNS) {
            topBg = UiKit.AMBER_SOFT;
            topInk = UiKit.AMBER;
            subHeadline = "پیش از اقدام، نشانه‌ها را بررسی کن";
        } else {
            topBg = UiKit.GREEN_SOFT;
            topInk = UiKit.GREEN;
            subHeadline = "نوع محتوا: " + res.payloadType.labelFa;
        }

        // Top Verdict Card (matching mockup left screen)
        LinearLayout verdictCard = UiKit.card(this, topBg);
        verdictCard.setGravity(Gravity.CENTER_HORIZONTAL);
        if (res.verdict != LinkAnalyzer.Verdict.UNVERIFIED) {
            ImageView tri = new ImageView(this);
            tri.setImageResource(R.drawable.ic_alert_triangle);
            LinearLayout.LayoutParams triLp = new LinearLayout.LayoutParams(UiKit.dp(this, 44), UiKit.dp(this, 44));
            triLp.gravity = Gravity.CENTER_HORIZONTAL;
            verdictCard.addView(tri, triLp);
        }
        TextView head = UiKit.text(this, res.headlineFa, 21, topInk, true);
        head.setGravity(Gravity.CENTER_HORIZONTAL);
        UiKit.add(this, verdictCard, head, 6);

        TextView sub = UiKit.text(this, subHeadline, 14, UiKit.INK, false);
        sub.setGravity(Gravity.CENTER_HORIZONTAL);
        UiKit.add(this, verdictCard, sub, 4);
        UiKit.add(this, resultContainer, verdictCard, 0);

        // Why card
        LinearLayout whyCard = UiKit.card(this);
        UiKit.add(this, whyCard, UiKit.text(this, "چرا؟", 17, UiKit.INK, true), 0);
        UiKit.add(this, whyCard, UiKit.text(this, res.explanationFa, 15, UiKit.INK, false), 6);
        if (res.linkResult != null && !res.linkResult.evidence.isEmpty()) {
            for (LinkAnalyzer.Evidence ev : res.linkResult.evidence) {
                UiKit.add(this, whyCard, UiKit.text(this, "• " + ev.titleFa, 14, UiKit.MUTED, true), 6);
            }
        }
        UiKit.add(this, resultContainer, whyCard, 12);

        // Next Step card
        LinearLayout nextCard = UiKit.card(this, UiKit.GREEN_SOFT);
        TextView nextTitle = UiKit.text(this, "قدم بعدی", 16, UiKit.GREEN, true);
        nextTitle.setGravity(Gravity.CENTER_HORIZONTAL);
        UiKit.add(this, nextCard, nextTitle, 0);
        TextView nextBody = UiKit.text(this, res.nextStepFa, 15, UiKit.INK, false);
        nextBody.setGravity(Gravity.CENTER_HORIZONTAL);
        UiKit.add(this, nextCard, nextBody, 4);
        UiKit.add(this, resultContainer, nextCard, 12);

        // Speak result button (strict offline Persian voice only)
        boolean ttsOk = ttsHelper != null && ttsHelper.isOfflineReady();
        Button speakBtn = UiKit.primaryButton(this, ttsOk ? "🔊 شنیدن نتیجه (آفلاین)" : "🔇 صدای فارسی آفلاین نصب نیست");
        speakBtn.setEnabled(ttsOk);
        speakBtn.setAlpha(ttsOk ? 1f : 0.55f);
        speakBtn.setOnClickListener(v -> speak(res));
        activeSpeakBtn = speakBtn;
        UiKit.add(this, resultContainer, speakBtn, 12);

        // Already clicked panic button
        Button panicBtn = UiKit.softDangerButton(this, "قبلاً روی لینک یا QR زدم");
        panicBtn.setOnClickListener(v -> startActivity(new Intent(this, EmergencyHelpActivity.class)));
        UiKit.add(this, resultContainer, panicBtn, 8);

        // Expandable strictly redacted preview (NEVER exposes Wi-Fi passwords, URL queries/tokens, or VPN secrets!)
        final LinearLayout techBox = UiKit.card(this, UiKit.SLATE_SOFT);
        techBox.setVisibility(View.GONE);
        UiKit.add(
            this,
            techBox,
            UiKit.text(
                this,
                "خلاصهٔ امن محتوای QR (اطلاعات حساس مانند رمز وای‌فای، پارامترهای آدرس و کلیدها نمایش داده نمی‌شوند و لینک قابل کلیک نیست):",
                12,
                UiKit.MUTED,
                true
            ),
            0
        );
        TextView safeView = UiKit.text(this, res.safePreviewFa, 13, UiKit.INK, false);
        UiKit.add(this, techBox, safeView, 6);

        final Button techToggle = UiKit.secondaryButton(this, "نمایش جزئیات محدود و امن ▾");
        techToggle.setOnClickListener(v -> {
            boolean show = techBox.getVisibility() != View.VISIBLE;
            techBox.setVisibility(show ? View.VISIBLE : View.GONE);
            techToggle.setText(show ? "بستن جزئیات فنی ▴" : "نمایش جزئیات محدود و امن ▾");
        });
        UiKit.add(this, resultContainer, techToggle, 10);
        UiKit.add(this, resultContainer, techBox, 6);

        if (stateStore != null && stateStore.isHistoryEnabled()) {
            String risk = res.verdict == LinkAnalyzer.Verdict.KNOWN_DANGER ? "HIGH"
                : (res.verdict == LinkAnalyzer.Verdict.REVIEW_SIGNS ? "MEDIUM" : "UNKNOWN");
            String action = res.verdict == LinkAnalyzer.Verdict.KNOWN_DANGER ? "BLOCKED" : "REVIEW";
            long now = System.currentTimeMillis();
            CheckHistoryRules.Record rec = new CheckHistoryRules.Record(now, "QR", risk, res.payloadType.name(), action, threatList.version);
            stateStore.saveHistoryRaw(CheckHistoryRules.appendAndSerialize(stateStore.getHistoryRaw(), rec, now));
        }
    }

    private void speak(QrPayloadRules.QrResult res) {
        if (ttsHelper == null || !ttsHelper.isOfflineReady()) {
            Toast.makeText(
                this,
                ttsHelper == null ? "صدای فارسی محلی در دسترس نیست." : ttsHelper.getStatusFa(),
                Toast.LENGTH_LONG
            ).show();
            return;
        }
        // Speak ONLY public verdict & recommended action (never raw QR payload or SSID/secrets!)
        String script = res.headlineFa + ". " + res.nextStepFa;
        ttsHelper.speakSafe(script);
    }

    @Override
    protected void onDestroy() {
        worker.shutdownNow();
        if (ttsHelper != null) {
            ttsHelper.shutdown();
        }
        super.onDestroy();
    }
}
