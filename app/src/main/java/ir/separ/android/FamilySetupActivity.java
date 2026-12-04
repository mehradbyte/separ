package ir.separ.android;

import android.app.Activity;
import android.content.ActivityNotFoundException;
import android.content.ComponentName;
import android.content.Intent;
import android.graphics.Color;
import android.os.Bundle;
import android.provider.Settings;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.LinearLayout;
import android.widget.Toast;

/**
 * 2-Minute Family & Parents Security Checklist ("ایمن‌سازی ۲ دقیقه‌ای گوشی خانواده").
 * Gives non-technical family members a calm 4-step checklist persisted locally via SetupStateStore.
 */
public final class FamilySetupActivity extends Activity {

    private SetupStateStore store;
    private UiKit.ProtectionMeter meter;
    private LinearLayout completionCard;

    private CheckBox cbUnknownSources;
    private CheckBox cbPlayProtect;
    private CheckBox cbAutoDownload;
    private CheckBox cbAudit;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        store = new SetupStateStore(this);
        LinearLayout root = UiKit.attachScrollRoot(this);
        UiKit.add(this, root, UiKit.subHeader(this, "ایمن‌سازی ۲ دقیقه‌ای خانواده", "چک‌لیست ۴ مرحله‌ای برای پدر و مادر"), 0);
        UiKit.add(
            this,
            root,
            UiKit.text(
                this,
                "این ۴ کار ساده را یک بار روی گوشی خودت یا پدر و مادر انجام بده و تیک بزن تا خیال‌تان از نصب تصادفی بدافزار راحت شود.",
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
                "همهٔ ۴ مرحله انجام شدند. فقط یادت باشد: هرگز از لینک یا پیام‌رسان (حتی از طرف آشناها) برنامه نصب نکن و عکس کارت بانکی یا رمزها را در گالری گوشی نگه ندار.",
                14,
                UiKit.INK,
                false
            ),
            6
        );
        completionCard.setVisibility(android.view.View.GONE);
        UiKit.add(this, root, completionCard, 12);

        // Step 1: Close Unknown App Sources except Selected Store
        LinearLayout s1 = UiKit.card(this);
        UiKit.add(this, s1, UiKit.text(this, "۱. بستن نصب برنامه از لینک‌ها (همه به‌جز فروشگاه منتخب)", 16, UiKit.INK, true), 0);
        UiKit.add(
            this,
            s1,
            UiKit.text(this, "اجازهٔ نصب از مرورگرها، پیام‌رسان‌ها و مدیریت فایل‌ها را ببند تا لینک جعلی نتواند برنامه‌ای نصب کند.", 14, UiKit.MUTED, false),
            6
        );
        Button btnS1 = UiKit.primaryButton(this, "باز کردن راه‌اندازی حفاظت");
        btnS1.setOnClickListener(v -> {
            Intent i = new Intent(this, ProtectionSetupActivity.class);
            i.putExtra(ProtectionSetupActivity.EXTRA_QUICK_LIST, true);
            startActivity(i);
        });
        UiKit.add(this, s1, btnS1, 10);
        cbUnknownSources = makeStepCheckBox("s1_unknown", "انجام دادم (نصب از لینک‌ها بسته شد)");
        UiKit.add(this, s1, cbUnknownSources, 8);
        UiKit.add(this, root, s1, 12);

        // Step 2: Check Google Play Protect
        LinearLayout s2 = UiKit.card(this);
        UiKit.add(this, s2, UiKit.text(this, "۲. مطمئن شدن از روشن بودن Google Play Protect", 16, UiKit.INK, true), 0);
        UiKit.add(
            this,
            s2,
            UiKit.text(
                this,
                "سپر امنیتی خود گوگل روی اغلب گوشی‌ها جلوی بسیاری از بدافزارهای شناخته‌شده را می‌گیرد. در صفحهٔ بازشده مطمئن شو هر دو کلید Play Protect روشن هستند.",
                14,
                UiKit.MUTED,
                false
            ),
            6
        );
        Button btnS2 = UiKit.secondaryButton(this, "باز کردن تنظیمات Play Protect / امنیت");
        btnS2.setOnClickListener(v -> openPlayProtect());
        UiKit.add(this, s2, btnS2, 10);
        cbPlayProtect = makeStepCheckBox("s2_play_protect", "بررسی کردم (Play Protect روشن است)");
        UiKit.add(this, s2, cbPlayProtect, 8);
        UiKit.add(this, root, s2, 12);

        // Step 3: Disable auto-download of files in messengers
        LinearLayout s3 = UiKit.card(this);
        UiKit.add(this, s3, UiKit.text(this, "۳. خاموش کردن دانلود خودکار فایل در پیام‌رسان‌ها", 16, UiKit.INK, true), 0);
        UiKit.add(
            this,
            s3,
            UiKit.text(
                this,
                "برای اینکه فایل‌های `.apk` اصلاً خودکار روی گوشی ذخیره نشوند:\n"
                    + "• در تلگرام، ایتا، روبیکا، شاد و واتساپ وارد «تنظیمات ← داده‌ها و ذخیره‌سازی (Data and Storage)» شو.\n"
                    + "• دانلود خودکار «فایل‌ها (Files)» را در حالت موبایل و وای‌فای خاموش کن.",
                14,
                UiKit.MUTED,
                false
            ),
            6
        );
        cbAutoDownload = makeStepCheckBox("s3_auto_dl", "انجام دادم (دانلود خودکار فایل خاموش شد)");
        UiKit.add(this, s3, cbAutoDownload, 8);
        UiKit.add(this, root, s3, 12);

        // Step 4: Run phone permissions audit once
        LinearLayout s4 = UiKit.card(this);
        UiKit.add(this, s4, UiKit.text(this, "۴. یک بار اجرای بررسی امنیت گوشی", 16, UiKit.INK, true), 0);
        UiKit.add(
            this,
            s4,
            UiKit.text(
                this,
                "مطمئن شو هیچ برنامهٔ ناشناس یا پنهانی هم‌زمان دسترسی به پیامک، دسترس‌پذیری یا مدیریت دستگاه ندارد.",
                14,
                UiKit.MUTED,
                false
            ),
            6
        );
        Button btnS4 = UiKit.secondaryButton(this, "رفتن به بررسی امنیت گوشی");
        btnS4.setOnClickListener(v -> startActivity(new Intent(this, PermissionsAuditActivity.class)));
        UiKit.add(this, s4, btnS4, 10);
        cbAudit = makeStepCheckBox("s4_audit", "انجام دادم (مورد مشکوکی باقی نماند)");
        UiKit.add(this, s4, cbAudit, 8);
        UiKit.add(this, root, s4, 12);

        Button back = UiKit.secondaryButton(this, "بازگشت به صفحهٔ اصلی");
        back.setOnClickListener(v -> finish());
        UiKit.add(this, root, back, 16);

        refreshProgress();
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
        if (cbPlayProtect.isChecked()) done++;
        if (cbAutoDownload.isChecked()) done++;
        if (cbAudit.isChecked()) done++;
        int pct = done * 25;

        if (done == 4) {
            meter.update(100, "پیشرفت ایمن‌سازی خانواده: ۱۰۰٪ (۴ از ۴ انجام شد)", UiKit.GREEN);
            completionCard.setVisibility(android.view.View.VISIBLE);
        } else {
            meter.update(
                pct,
                "پیشرفت ایمن‌سازی خانواده: " + pct + "٪ (" + done + " از ۴ مرحله)",
                pct >= 50 ? UiKit.GREEN_LIGHT : UiKit.AMBER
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
