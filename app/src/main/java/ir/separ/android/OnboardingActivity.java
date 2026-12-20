package ir.separ.android;

import android.app.Activity;
import android.os.Bundle;
import android.view.Gravity;
import android.view.View;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;
import ir.separ.android.core.LinkAnalyzer;
import ir.separ.android.core.OfflineThreatList;

/**
 * Short, skippable First-Run Interactive Onboarding (Section 4).
 * Uses ONLY the RFC-2606 reserved synthetic domain `example.invalid` with an explicit
 * "نمونهٔ آموزشی" badge so users learn how Separ works without touching real data or alerts.
 */
public final class OnboardingActivity extends Activity {

    private static final String SAFE_TRAINING_SMS =
        "ابلاغیه فوری سهام عدالت و بسته پستی: برای دریافت وارد https://post-eblagh.example.invalid/sana.apk شوید.";

    private SetupStateStore store;
    private LinearLayout practiceResultBox;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        store = new SetupStateStore(this);

        LinearLayout root = UiKit.attachScrollRoot(this);
        UiKit.add(this, root, UiKit.badge(this, "آشنایی کوتاه با سپر (قابل رد کردن)", UiKit.GREEN, UiKit.GREEN_SOFT), 0);
        UiKit.add(this, root, UiKit.text(this, "خوش آمدی به سپر 🛡️", 23, UiKit.INK, true), 10);
        UiKit.add(
            this,
            root,
            UiKit.text(
                this,
                "بررسی اصلی روی گوشی انجام می‌شود. سپر مجوز اینترنت ندارد و هیچ پیام یا اطلاعاتی از گوشی شما خارج نمی‌شود. در ۱۰ ثانیه با یک نمونهٔ آموزشی بی‌خطر تمرین کن:",
                14,
                UiKit.MUTED,
                false
            ),
            6
        );

        LinearLayout sampleCard = UiKit.card(this);
        UiKit.add(this, sampleCard, UiKit.badge(this, "🧪 نمونهٔ آموزشی (کاملاً ساختگی و بی‌خطر)", UiKit.AMBER, UiKit.AMBER_SOFT), 0);
        UiKit.add(this, sampleCard, UiKit.text(this, SAFE_TRAINING_SMS, 14, UiKit.INK, false), 8);

        Button tryBtn = UiKit.primaryButton(this, "بررسی این نمونهٔ آموزشی");
        tryBtn.setOnClickListener(v -> runPractice());
        UiKit.add(this, sampleCard, tryBtn, 12);
        UiKit.add(this, root, sampleCard, 12);

        practiceResultBox = UiKit.column(this);
        practiceResultBox.setVisibility(View.GONE);
        UiKit.add(this, root, practiceResultBox, 10);

        Button startBtn = UiKit.primaryButton(this, "ورود به سپر");
        startBtn.setOnClickListener(v -> finishOnboarding());
        UiKit.add(this, root, startBtn, 14);

        Button skipBtn = UiKit.secondaryButton(this, "رد کردن آموزش");
        skipBtn.setOnClickListener(v -> finishOnboarding());
        UiKit.add(this, root, skipBtn, 8);
    }

    private void runPractice() {
        practiceResultBox.removeAllViews();
        practiceResultBox.setVisibility(View.VISIBLE);
        LinkAnalyzer.Result res = LinkAnalyzer.analyze(SAFE_TRAINING_SMS, "09120000000", OfflineThreatList.bundledDefault());

        LinearLayout resCard = UiKit.card(this, UiKit.RED_SOFT);
        UiKit.add(this, resCard, UiKit.badge(this, "🧪 نتیجهٔ نمونهٔ آموزشی (رویداد واقعی نیست)", UiKit.RED, UiKit.CARD), 0);
        TextView head = UiKit.text(this, "این لینک را باز نکن", 20, UiKit.RED, true);
        head.setGravity(Gravity.CENTER_HORIZONTAL);
        UiKit.add(this, resCard, head, 8);
        UiKit.add(this, resCard, UiKit.text(this, "چرا؟ " + res.whatHappenedFa, 14, UiKit.INK, false), 6);
        UiKit.add(this, resCard, UiKit.text(this, "قدم بعدی: " + res.safeNextStepFa, 14, UiKit.GREEN, true), 6);
        UiKit.add(this, practiceResultBox, resCard, 0);
    }

    private void finishOnboarding() {
        store.setOnboardingDone(true);
        finish();
    }
}
