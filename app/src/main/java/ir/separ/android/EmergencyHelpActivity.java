package ir.separ.android;

import android.app.Activity;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.Bundle;
import android.provider.Settings;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.LinearLayout;
import ir.separ.android.core.AuditRules;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;

/**
 * Scenario-based Emergency First-Aid Checklist ("اقدام فوری").
 * Users can select one or more things that happened ("فقط لینک را باز کردم",
 * "اطلاعات کارت/رمز دادم", "فایل یا برنامه نصب کردم") and immediately receive ordered steps,
 * including recently installed non-system apps (last 72h) when a file was installed.
 */
public final class EmergencyHelpActivity extends Activity {

    private static final long RECENT_INSTALL_WINDOW_MS = 72L * 60L * 60L * 1000L;

    private CheckBox cbOpenedLink;
    private CheckBox cbEnteredInfo;
    private CheckBox cbInstalledApp;
    private LinearLayout stepsContainer;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        LinearLayout root = UiKit.attachScrollRoot(this);
        UiKit.add(this, root, UiKit.subHeader(this, "اقدام فوری (نجات سریع)", "بر اساس اتفاقی که افتاده، قدم‌های دقیق را ببین"), 0);

        // Scenario selector card (multi-select)
        LinearLayout selectorCard = UiKit.card(this);
        UiKit.add(this, selectorCard, UiKit.text(this, "دقیقاً چه اتفاقی افتاده؟ (هر تعداد لازم است تیک بزن)", 15, UiKit.INK, true), 0);

        cbOpenedLink = makeScenarioCheckBox("فقط لینک را باز کردم (بدون وارد کردن رمز یا نصب فایل)", true);
        cbEnteredInfo = makeScenarioCheckBox("اطلاعات کارت، رمز یا کد پیامکی وارد کردم", false);
        cbInstalledApp = makeScenarioCheckBox("فایل یا برنامه‌ای نصب کردم", false);

        UiKit.add(this, selectorCard, cbOpenedLink, 8);
        UiKit.add(this, selectorCard, cbEnteredInfo, 2);
        UiKit.add(this, selectorCard, cbInstalledApp, 2);
        UiKit.add(this, root, selectorCard, 8);

        stepsContainer = UiKit.column(this);
        UiKit.add(this, root, stepsContainer, 12);

        Button goAudit = UiKit.primaryButton(this, "رفتن به بررسی امنیت گوشی");
        goAudit.setOnClickListener(v -> {
            startActivity(new Intent(this, PermissionsAuditActivity.class));
            finish();
        });
        UiKit.add(this, root, goAudit, 10);

        Button contact = UiKit.secondaryButton(this, "نیاز به راهنمایی بیشتر؟ ربات پشتیبانی سپر (@SeparSupport_bot)");
        contact.setOnClickListener(v -> UiKit.openTelegramSupport(this));
        UiKit.add(this, root, contact, 10);

        Button back = UiKit.secondaryButton(this, "بازگشت به صفحهٔ اصلی");
        back.setOnClickListener(v -> finish());
        UiKit.add(this, root, back, 10);

        renderSteps();
    }

    private CheckBox makeScenarioCheckBox(String label, boolean checked) {
        CheckBox cb = new CheckBox(this);
        cb.setText(label);
        cb.setTypeface(UiKit.font(this, false));
        cb.setTextColor(UiKit.INK);
        cb.setTextSize(14);
        cb.setChecked(checked);
        cb.setOnCheckedChangeListener((buttonView, isChecked) -> renderSteps());
        return cb;
    }

    private void renderSteps() {
        stepsContainer.removeAllViews();
        boolean openedLink = cbOpenedLink.isChecked();
        boolean enteredInfo = cbEnteredInfo.isChecked();
        boolean installedApp = cbInstalledApp.isChecked();

        if (!openedLink && !enteredInfo && !installedApp) {
            LinearLayout prompt = UiKit.card(this, UiKit.AMBER_SOFT);
            UiKit.add(this, prompt, UiKit.text(this, "حداقل یکی از سه گزینهٔ بالا را تیک بزن تا راهنمای مناسب را نشان بدهیم.", 14, UiKit.INK, true), 0);
            UiKit.add(this, stepsContainer, prompt, 0);
            return;
        }

        int stepNum = 1;

        if (installedApp) {
            addStep(
                stepsContainer,
                "قدم " + (stepNum++) + ": همین الان «حالت هواپیما» را روشن کن (قطع وای‌فای تنها کافی نیست!)",
                "خیلی از بدافزارهای ایرانی (مثل Velora و Zirex) حتی بعد از قطع اینترنت/وای‌فای، وارد حالت Off-Mode می‌شوند و رمز پویا را از طریق پیامک عادی (SMS) برای هکر می‌فرستند! بنابراین حتماً حالت هواپیما (Airplane Mode) را روشن کن تا تا زمان حذف برنامه هیچ پیامکی ارسال نشود."
            );
            addStep(
                stepsContainer,
                "قدم " + (stepNum++) + ": صندوق پیامک‌های ارسالی (Sent) و صرافی‌های ارز دیجیتال را چک کن",
                "بررسی کن پیامک‌های مشکوکی با الگوی «ꜰ: / ꜱ:» یا پیام‌های تبلیغاتی/فیشینگ از خط تو برای دیگران ارسال نشده باشد. همچنین چون بدافزارهای جدید فهرست ۴۸ صرافی و کیف‌پول (نوبیتکس، بیت‌پین، والکس، تبدیل، TrustWallet، TronLink) را بررسی می‌کنند، در صورت نصب برنامهٔ ناشناس رمز صرافی‌ها و کیف‌پول‌ها را از یک دستگاه امن دیگر عوض کن."
            );
        }

        if (enteredInfo) {
            addStep(
                stepsContainer,
                "قدم " + (stepNum++) + ": فوراً با شمارهٔ رسمی پشت کارت (از یک گوشی دیگر) تماس بگیر و کارت را مسدود کن",
                "وقتی اطلاعات کارت یا رمز داده‌ای، مهم‌ترین کار مسدودسازی فوری کارت و تغییر رمز دوم و همراه بانک از دستگاه امن دیگر است. حتی اگر پیامک برداشت مبلغ خیلی کم (مثلاً به نام یک خیریه) دیدی، این نشانهٔ تست موجودی فیشرهاست؛ رمز دیجی‌پی، تارا و آپ را هم عوض کن."
            );
        }

        if (installedApp) {
            addRecentlyInstalledAppsStep(stepNum++);
        }

        if (!enteredInfo && !installedApp) {
            addStep(
                stepsContainer,
                "قدم ۱: صفحهٔ مرورگر را ببند و هیچ رمزی وارد نکن",
                "تا وقتی فایلی نصب نکرده باشی و اطلاعات کارت یا کدی وارد نکرده باشی، صرفاً باز کردن یک لینک معمولاً گوشی را آلوده نمی‌کند. تب مرورگر را ببند."
            );
            addStep(
                stepsContainer,
                "قدم ۲: پوشهٔ دانلودها را چک کن تا فایلی روی گوشی ذخیره نشده باشد",
                "اگر فایلی (به‌خصوص با پسوند .apk یا .zip) خودکار دانلود شده است، بدون زدن رویش آن را پاک کن."
            );
            addStep(
                stepsContainer,
                "قدم ۳: از پیام یا لینک اسکرین‌شات بگیر و از فرد مورداعتماد بپرس",
                "اگر مطمئن نیستی، از بخش «بررسی با سپر» لینک را چک کن و در صورت نیاز گزارشش را برای @SeparSupport_bot یا پلیس فتا بفرست."
            );
            return;
        }

        addStep(
            stepsContainer,
            "قدم " + (stepNum++) + ": نشست‌های فعال پیام‌رسان‌ها را ببند",
            "در تلگرام، ایتا، روبیکا، شاد، سروش و جیمیل وارد «دستگاه‌ها / نشست‌های فعال» شو و دستگاه‌های ناشناس را خارج کن تا از اکانت تو برای آشناهایت بدافزار نفرستند."
        );

        addStep(
            stepsContainer,
            "قدم " + stepNum + ": قبل از حذف یا ریست فکتوری، مدرک را حفظ کن",
            "اگر برداشت مالی انجام شده یا مزاحمت ایجاد شده، پیامک‌ها را پاک نکن؛ اول از پیامک، شمارهٔ فرستنده، لینک ارسالی و مشخصات برنامه اسکرین‌شات بگیر تا برای شکایت در پلیس فتا (cyberpolice.ir) مدرک داشته باشی."
        );
    }

    private void addRecentlyInstalledAppsStep(int stepNum) {
        LinearLayout card = UiKit.card(this, UiKit.RED_SOFT);
        UiKit.add(
            this,
            card,
            UiKit.text(
                this,
                "قدم " + stepNum + ": برنامهٔ تازه‌نصب‌شده را شناسایی و حذف کن",
                16,
                UiKit.RED,
                true
            ),
            0
        );

        List<RecentApp> recent = findRecentlyInstalledNonSystemApps();
        if (recent.isEmpty()) {
            UiKit.add(
                this,
                card,
                UiKit.text(
                    this,
                    "در ۷۲ ساعت گذشته برنامهٔ غیرسیستمی جدیدی در محدودهٔ قابل مشاهده دیده نشد. با دکمهٔ «بررسی امنیت گوشی» برنامه‌های دارای دسترسی پیامک یا مخفی را بررسی کن.",
                    14,
                    UiKit.INK,
                    false
                ),
                6
            );
        } else {
            UiKit.add(
                this,
                card,
                UiKit.text(
                    this,
                    "برنامه‌های غیرسیستمی نصب‌شده در ۷۲ ساعت اخیر (اگر یکی از این‌ها را نمی‌شناسی روی «تنظیمات/حذف» بزن):",
                    14,
                    UiKit.INK,
                    false
                ),
                6
            );
            for (final RecentApp app : recent) {
                LinearLayout row = UiKit.card(this);
                UiKit.add(this, row, UiKit.text(this, app.label, 15, UiKit.INK, true), 0);
                UiKit.add(this, row, UiKit.text(this, app.packageName + " · " + app.whenFa, 12, UiKit.MUTED, false), 2);
                UiKit.add(this, row, UiKit.text(this, "علت توجه: " + app.hintFa, 13, app.highAlert ? UiKit.RED : UiKit.AMBER, true), 4);
                Button openSettings = UiKit.secondaryButton(this, "تنظیمات / حذف این برنامه");
                openSettings.setMinHeight(UiKit.dp(this, 40));
                openSettings.setTextSize(13);
                openSettings.setOnClickListener(v -> {
                    try {
                        startActivity(new Intent(
                            Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                            Uri.fromParts("package", app.packageName, null)
                        ));
                    } catch (RuntimeException ignored) {
                        // Fallback handled gracefully
                    }
                });
                UiKit.add(this, row, openSettings, 6);
                UiKit.add(this, card, row, 8);
            }
        }
        UiKit.add(this, stepsContainer, card, 10);
    }

    private List<RecentApp> findRecentlyInstalledNonSystemApps() {
        List<RecentApp> list = new ArrayList<>();
        long cutoff = System.currentTimeMillis() - RECENT_INSTALL_WINDOW_MS;
        PackageManager pm = getPackageManager();
        try {
            List<PackageInfo> pkgs = pm.getInstalledPackages(PackageManager.GET_PERMISSIONS);
            for (PackageInfo pkg : pkgs) {
                if (pkg == null || pkg.applicationInfo == null) continue;
                if (getPackageName().equals(pkg.packageName)) continue;
                if ((pkg.applicationInfo.flags & ApplicationInfo.FLAG_SYSTEM) != 0) continue;
                if (pkg.firstInstallTime < cutoff) continue;

                CharSequence cs = pkg.applicationInfo.loadLabel(pm);
                String rawLabel = cs == null ? pkg.packageName : cs.toString();
                String cleanLabel = rawLabel
                    .replaceAll("[\\p{Cc}\\u200B\\u200D\\u200E\\u200F\\uFEFF\\u2800\\u3164\\u202A-\\u202E\\u2066-\\u2069]", "")
                    .trim();
                if (cleanLabel.isEmpty()) cleanLabel = pkg.packageName;

                boolean hasSms = false;
                boolean hasInstall = false;
                if (pkg.requestedPermissions != null) {
                    for (String perm : pkg.requestedPermissions) {
                        if (AuditRules.SMS.contains(perm)) hasSms = true;
                        if ((AuditRules.PREFIX + "REQUEST_INSTALL_PACKAGES").equals(perm)) hasInstall = true;
                    }
                }
                boolean noLauncher = pm.getLaunchIntentForPackage(pkg.packageName) == null;
                String hint;
                boolean highAlert = false;
                if (hasSms || noLauncher) {
                    highAlert = true;
                    hint = hasSms && noLauncher
                        ? "تازه‌نصب‌شده + دسترسی پیامک + بدون آیکون صفحهٔ اصلی"
                        : (hasSms ? "تازه‌نصب‌شده با دسترسی پیامک" : "تازه‌نصب‌شده بدون آیکون در صفحهٔ اصلی");
                } else if (hasInstall) {
                    hint = "تازه‌نصب‌شده با مجوز نصب برنامه";
                } else {
                    hint = "نصب‌شده در ۷۲ ساعت اخیر";
                }
                list.add(new RecentApp(cleanLabel, pkg.packageName, formatAgeFa(pkg.firstInstallTime), hint, highAlert, pkg.firstInstallTime));
            }
        } catch (RuntimeException ignored) {
            return list;
        }
        Collections.sort(list, new Comparator<RecentApp>() {
            @Override
            public int compare(RecentApp a, RecentApp b) {
                return Long.compare(b.installTime, a.installTime);
            }
        });
        return list.size() > 6 ? list.subList(0, 6) : list;
    }

    private static String formatAgeFa(long installTimeMs) {
        long diffMin = Math.max(1L, (System.currentTimeMillis() - installTimeMs) / 60_000L);
        if (diffMin < 60) return diffMin + " دقیقه پیش";
        long hours = diffMin / 60L;
        if (hours < 24) return hours + " ساعت پیش";
        return (hours / 24L) + " روز پیش";
    }

    private static final class RecentApp {
        final String label;
        final String packageName;
        final String whenFa;
        final String hintFa;
        final boolean highAlert;
        final long installTime;

        RecentApp(String label, String packageName, String whenFa, String hintFa, boolean highAlert, long installTime) {
            this.label = label;
            this.packageName = packageName;
            this.whenFa = whenFa;
            this.hintFa = hintFa;
            this.highAlert = highAlert;
            this.installTime = installTime;
        }
    }

    private void addStep(LinearLayout root, String title, String body) {
        LinearLayout card = UiKit.card(this);
        UiKit.add(this, card, UiKit.text(this, title, 16, UiKit.INK, true), 0);
        UiKit.add(this, card, UiKit.text(this, body, 14, UiKit.MUTED, false), 6);
        UiKit.add(this, root, card, 10);
    }
}
