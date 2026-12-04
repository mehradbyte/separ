package ir.separ.android;

import android.app.Activity;
import android.app.AlertDialog;
import android.app.AppOpsManager;
import android.content.ActivityNotFoundException;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.provider.Settings;
import android.view.Gravity;
import android.view.View;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;
import ir.separ.android.core.AuditRules;
import ir.separ.android.core.OemGuidance;
import ir.separ.android.core.ProtectionSetupModel;
import java.text.Collator;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Clean 2-Tab Protection Setup ("بستن نصب از لینک‌ها"):
 * - Tab 0 ("بستن برنامه‌ها"): uncluttered list of install-capable apps (browsers, messengers, Shad, Zapya,
 *   SHAREit, 3rd-party file managers) + real OS check first (API 23-25 Settings.Secure; API 26+ AppOps probe
 *   with honest fallback when Android enforces cross-app isolation).
 * - Tab 1 ("فروشگاه‌ها و استثناها"): 3 Separ-verified stores (Google Play, Cafe Bazaar, Myket) +
 *   ability for user to add a custom exception app with a mandatory prominent risk warning.
 */
public final class ProtectionSetupActivity extends Activity {

    static final String EXTRA_QUICK_LIST = "separ_quick_list";
    private static final String OPSTR_INSTALL_PACKAGES = "android:request_install_packages";

    private SetupStateStore store;
    private OemGuidance.Guide oemGuide;
    private List<ProtectionSetupModel.TargetSource> discoveredTargets;

    private LinearLayout contentContainer;
    private Button tabAppsBtn;
    private Button tabStoresBtn;
    private int activeTab = 0; // 0 = Close Apps, 1 = Stores & Custom Exceptions

    private String pendingConfirmationPkg = null;
    private String pendingConfirmationName = null;
    private boolean pendingFullListReturn = false;
    private boolean pendingAutoBlockerReturn = false;
    private boolean showFooterHelp = false;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        store = new SetupStateStore(this);
        oemGuide = OemGuidance.forDevice(Build.MANUFACTURER, Build.BRAND, Build.VERSION.SDK_INT);

        LinearLayout root = UiKit.attachScrollRoot(this);
        UiKit.add(
            this,
            root,
            UiKit.subHeader(
                this,
                "جلوگیری از نصب از لینک‌ها",
                oemGuide.vendor.displayNameFa + " · اندروید API " + Build.VERSION.SDK_INT
            ),
            0
        );

        // Clean Segmented 2-Tab Control
        LinearLayout tabBar = new LinearLayout(this);
        tabBar.setOrientation(LinearLayout.HORIZONTAL);
        tabBar.setPadding(UiKit.dp(this, 4), UiKit.dp(this, 4), UiKit.dp(this, 4), UiKit.dp(this, 4));
        tabBar.setBackground(UiKit.shape(this, UiKit.SLATE_SOFT, 16));

        tabAppsBtn = makeTabButton("۱. بستن برنامه‌ها");
        tabAppsBtn.setOnClickListener(v -> {
            activeTab = 0;
            renderTabs();
        });
        tabStoresBtn = makeTabButton("۲. فروشگاه‌ها و استثناها");
        tabStoresBtn.setOnClickListener(v -> {
            activeTab = 1;
            renderTabs();
        });

        LinearLayout.LayoutParams tp1 = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        tp1.setMarginEnd(UiKit.dp(this, 3));
        LinearLayout.LayoutParams tp2 = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        tp2.setMarginStart(UiKit.dp(this, 3));
        tabBar.addView(tabAppsBtn, tp1);
        tabBar.addView(tabStoresBtn, tp2);
        UiKit.add(this, root, tabBar, 6);

        contentContainer = UiKit.column(this);
        UiKit.add(this, root, contentContainer, 12);
    }

    @Override
    protected void onResume() {
        super.onResume();
        // Auto-include cryptographically verified official OEM store (e.g. Galaxy Store on Samsung, GetApps on Xiaomi) once
        store.seedVerifiedOemStoresOnce(discoverVerifiedOemStorePackages(this, oemGuide.vendor));
        discoveredTargets = discoverAllInstallCapableSources(this, store.getAllExcludedPackages());
        // If the OS/ROM allows real AppOps reading, sync verified states automatically!
        syncVerifiedOsStatesIfAvailable();
        renderTabs();
    }

    private Button makeTabButton(String title) {
        Button b = new Button(this);
        b.setText(title);
        b.setTypeface(UiKit.font(this, true));
        b.setTextSize(13);
        b.setMinHeight(UiKit.dp(this, 44));
        b.setPadding(UiKit.dp(this, 8), UiKit.dp(this, 8), UiKit.dp(this, 8), UiKit.dp(this, 8));
        b.setAllCaps(false);
        b.setStateListAnimator(null);
        return b;
    }

    private void styleTabButtons() {
        boolean onApps = (activeTab == 0);
        tabAppsBtn.setTextColor(onApps ? Color.WHITE : UiKit.SLATE);
        tabAppsBtn.setBackground(UiKit.shape(this, onApps ? UiKit.GREEN : Color.TRANSPARENT, 13));
        tabStoresBtn.setTextColor(!onApps ? Color.WHITE : UiKit.SLATE);
        tabStoresBtn.setBackground(UiKit.shape(this, !onApps ? UiKit.GREEN : Color.TRANSPARENT, 13));
    }

    private void renderTabs() {
        styleTabButtons();
        contentContainer.removeAllViews();
        if (activeTab == 0) {
            if (oemGuide.usesLegacyGlobalUnknownSources) {
                renderLegacyAndroid67Tab();
            } else {
                renderCloseAppsTab();
            }
        } else {
            renderStoresAndExceptionsTab();
        }
        renderCollapsibleHelpFooter();
    }

    private void renderLegacyAndroid67Tab() {
        boolean disabled = isLegacyUnknownSourcesDisabled();
        ProtectionSetupModel.Status status = ProtectionSetupModel.statusFromLegacyGlobalSetting(disabled);

        LinearLayout card = UiKit.card(this);
        UiKit.add(this, card, UiKit.text(this, "کلید سراسری «منابع ناشناس» (اندروید ۶ و ۷)", 17, UiKit.INK, true), 0);
        UiKit.add(
            this,
            card,
            UiKit.badge(
                this,
                status == ProtectionSetupModel.Status.VERIFIED
                    ? "تأیید واقعی از سیستم: خاموش است ✓"
                    : "تأیید واقعی از سیستم: هنوز روشن است!",
                status == ProtectionSetupModel.Status.VERIFIED ? UiKit.GREEN : UiKit.RED,
                status == ProtectionSetupModel.Status.VERIFIED ? UiKit.GREEN_SOFT : UiKit.RED_SOFT
            ),
            8
        );
        UiKit.add(this, card, UiKit.text(this, oemGuide.unknownSourcesStepHintFa, 13, UiKit.MUTED, false), 10);
        Button openSec = UiKit.primaryButton(this, "باز کردن تنظیمات امنیت گوشی");
        openSec.setOnClickListener(v -> openSettingsFallback(new Intent(Settings.ACTION_SECURITY_SETTINGS)));
        UiKit.add(this, card, openSec, 12);
        UiKit.add(this, contentContainer, card, 0);
    }

    private void renderCloseAppsTab() {
        renderPendingConfirmationIfAny();

        // Top clean summary + system-wide list button
        LinearLayout topCard = UiKit.card(this);
        int verifiedCount = 0;
        int userConfirmedCount = 0;
        for (ProtectionSetupModel.TargetSource src : discoveredTargets) {
            ProtectionSetupModel.Status st = effectiveStatusFor(src.packageName);
            if (st == ProtectionSetupModel.Status.VERIFIED) {
                verifiedCount++;
            } else if (st == ProtectionSetupModel.Status.USER_CONFIRMED) {
                userConfirmedCount++;
            }
        }
        int confirmedCount = verifiedCount + userConfirmedCount;

        UiKit.add(
            this,
            topCard,
            UiKit.text(
                this,
                "برنامه‌های دارای مجوز نصب (" + confirmedCount + " از " + discoveredTargets.size() + " بسته)",
                16,
                UiKit.INK,
                true
            ),
            0
        );
        String topSubText;
        if (verifiedCount == discoveredTargets.size() && !discoveredTargets.isEmpty()) {
            topSubText = "همهٔ کلیدها مستقیماً از سیستم‌عامل به‌عنوان «بسته» بررسی شدند.";
        } else if (verifiedCount > 0) {
            topSubText = verifiedCount + " مورد با بررسی سیستم و " + userConfirmedCount
                + " مورد طبق گفتهٔ شما بسته است. موارد باقی‌مانده را از فهرست سیستم ببند.";
        } else {
            topSubText = "به‌دلیل محدودیت امنیتی اندروید ۸ به بالا، اگر سیستم وضعیت کلید را برنگرداند (MODE_DEFAULT یا خطا)، سپر به‌جای حدس زدن از تو تأیید می‌پرسد یا فهرست کامل سیستم را باز می‌کند.";
        }
        UiKit.add(
            this,
            topCard,
            UiKit.text(
                this,
                topSubText,
                12,
                UiKit.MUTED,
                false
            ),
            6
        );

        Button openAllList = UiKit.primaryButton(this, "باز کردن فهرست کامل «نصب برنامه‌های ناشناس» در تنظیمات");
        openAllList.setOnClickListener(v -> openFullUnknownAppsListInSystem());
        UiKit.add(this, topCard, openAllList, 10);

        if (!discoveredTargets.isEmpty() && confirmedCount < discoveredTargets.size()) {
            Button bulkBtn = UiKit.secondaryButton(this, "همه را بررسی کردم و خاموش هستند (ثبت یکجا)");
            bulkBtn.setOnClickListener(v -> markAllDiscoveredConfirmed());
            UiKit.add(this, topCard, bulkBtn, 8);
        }
        UiKit.add(this, contentContainer, topCard, 0);

        // Clean unified grouped list of install-capable apps (no giant card bloat!)
        if (discoveredTargets.isEmpty()) {
            LinearLayout empty = UiKit.card(this, UiKit.GREEN_SOFT);
            UiKit.add(this, empty, UiKit.text(this, "✓ هیچ برنامهٔ پرریسکی خارج از فهرست مجاز شما پیدا نشد.", 14, UiKit.GREEN, true), 0);
            UiKit.add(this, contentContainer, empty, 12);
            return;
        }

        UiKit.add(
            this,
            contentContainer,
            UiKit.sectionLabel(this, "فهرست برنامه‌ها (فروشگاه‌های مجاز شما کنار گذاشته شده‌اند)"),
            14
        );

        LinearLayout listCard = UiKit.groupedCard(this);
        for (int i = 0; i < discoveredTargets.size(); i++) {
            final ProtectionSetupModel.TargetSource target = discoveredTargets.get(i);
            ProtectionSetupModel.Status st = effectiveStatusFor(target.packageName);
            boolean done = (st == ProtectionSetupModel.Status.VERIFIED || st == ProtectionSetupModel.Status.USER_CONFIRMED);

            LinearLayout row = UiKit.column(this);
            row.setPadding(UiKit.dp(this, 14), UiKit.dp(this, 12), UiKit.dp(this, 14), UiKit.dp(this, 12));

            // Title + Status pill on one clean horizontal row
            LinearLayout headerRow = new LinearLayout(this);
            headerRow.setOrientation(LinearLayout.HORIZONTAL);
            headerRow.setGravity(Gravity.CENTER_VERTICAL);

            LinearLayout nameCol = UiKit.column(this);
            nameCol.addView(UiKit.text(this, target.defaultNameFa, 15, UiKit.INK, true));
            nameCol.addView(UiKit.text(this, target.category.labelFa + " · " + target.packageName, 11, UiKit.MUTED, false));
            headerRow.addView(nameCol, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));

            String pillLabel;
            int pillColor;
            int pillBg;
            if (st == ProtectionSetupModel.Status.VERIFIED) {
                pillLabel = "بسته طبق بررسی سیستم ✓";
                pillColor = UiKit.GREEN;
                pillBg = UiKit.GREEN_SOFT;
            } else if (st == ProtectionSetupModel.Status.USER_CONFIRMED) {
                pillLabel = "طبق گفتهٔ شما بسته است";
                pillColor = UiKit.BLUE;
                pillBg = UiKit.BLUE_SOFT;
            } else {
                pillLabel = "نیاز به بررسی";
                pillColor = UiKit.AMBER;
                pillBg = UiKit.AMBER_SOFT;
            }
            TextView pill = UiKit.badge(this, pillLabel, pillColor, pillBg);
            headerRow.addView(pill);
            row.addView(headerRow);

            // Compact action buttons side-by-side
            LinearLayout btnRow = new LinearLayout(this);
            btnRow.setOrientation(LinearLayout.HORIZONTAL);
            Button openSettingsBtn = done
                ? UiKit.secondaryButton(this, "تنظیمات")
                : UiKit.primaryButton(this, "بستن در تنظیمات");
            openSettingsBtn.setMinHeight(UiKit.dp(this, 42));
            openSettingsBtn.setTextSize(13);
            openSettingsBtn.setOnClickListener(v -> openUnknownSourcesForApp(target));

            LinearLayout.LayoutParams b1Lp = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
            btnRow.addView(openSettingsBtn, b1Lp);

            if (!done) {
                Button markOffBtn = UiKit.secondaryButton(this, "خاموش است ✓");
                markOffBtn.setMinHeight(UiKit.dp(this, 42));
                markOffBtn.setTextSize(13);
                markOffBtn.setOnClickListener(v -> {
                    store.setSourceStatus(target.packageName, ProtectionSetupModel.statusAfterUserConfirmation(true));
                    renderTabs();
                });
                LinearLayout.LayoutParams b2Lp = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
                b2Lp.setMarginStart(UiKit.dp(this, 8));
                btnRow.addView(markOffBtn, b2Lp);
            }

            UiKit.add(this, row, btnRow, 8);
            listCard.addView(row);
            if (i < discoveredTargets.size() - 1) {
                listCard.addView(UiKit.hairline(this));
            }
        }
        UiKit.add(this, contentContainer, listCard, 8);
    }

    private void renderStoresAndExceptionsTab() {
        // Section A: 3 Separ-Verified Trusted Stores
        UiKit.add(this, contentContainer, UiKit.sectionLabel(this, "فروشگاه‌های معتبر مورد تأیید سپر"), 0);
        LinearLayout storesCard = UiKit.card(this);
        UiKit.add(
            this,
            storesCard,
            UiKit.text(
                this,
                "فروشگاه‌هایی را که انتخاب می‌کنی از فهرست بستن کنار گذاشته می‌شوند تا نصب و به‌روزرسانی برنامه‌ها راحت انجام شود.",
                13,
                UiKit.MUTED,
                false
            ),
            0
        );

        final Set<String> selected = store.getSelectedStores();
        List<ProtectionSetupModel.StoreOption> allTrustedStores = new ArrayList<>(ProtectionSetupModel.SELECTED_STORES);
        List<ProtectionSetupModel.StoreOption> verifiedOemStores = discoverVerifiedOemStoreOptions(this, oemGuide.vendor);
        allTrustedStores.addAll(verifiedOemStores);

        for (final ProtectionSetupModel.StoreOption option : allTrustedStores) {
            boolean isOemStore = verifiedOemStores.contains(option);
            String badgeTag = isOemStore
                ? " (فروشگاه رسمی گوشی شما · تأیید امضای سیستمی ✓)"
                : " (مورد تأیید سپر ✓)";
            CheckBox cb = new CheckBox(this);
            cb.setText(option.nameFa + badgeTag + "\n" + option.noteFa);
            cb.setTypeface(UiKit.font(this, false));
            cb.setTextColor(UiKit.INK);
            cb.setTextSize(14);
            cb.setChecked(selected.contains(option.packageName));
            cb.setPadding(UiKit.dp(this, 6), UiKit.dp(this, 8), UiKit.dp(this, 6), UiKit.dp(this, 8));
            cb.setOnCheckedChangeListener((btn, isChecked) -> {
                Set<String> updated = store.getSelectedStores();
                if (isChecked) updated.add(option.packageName);
                else updated.remove(option.packageName);
                store.setSelectedStores(updated);
                discoveredTargets = discoverAllInstallCapableSources(this, store.getAllExcludedPackages());
            });
            UiKit.add(this, storesCard, cb, 6);
        }
        UiKit.add(
            this,
            storesCard,
            UiKit.text(
                this,
                "🛡 نکته امنیتی: برنامه‌هایی که از هر فروشگاهی (بازار، مایکت، گوگل‌پلی یا فروشگاه سازندهٔ گوشی) نصب می‌شوند همچنان در بخش «بررسی امنیت گوشی» بررسی می‌شوند.",
                12,
                UiKit.GREEN,
                true
            ),
            8
        );
        UiKit.add(this, contentContainer, storesCard, 8);

        // Section B: Custom User Exception Apps (with mandatory risk warning!)
        UiKit.add(this, contentContainer, UiKit.sectionLabel(this, "برنامه‌های دلخواه شما (استثناها)"), 16);
        LinearLayout customCard = UiKit.card(this);
        UiKit.add(
            this,
            customCard,
            UiKit.text(
                this,
                "اگر فروشگاه یا برنامهٔ دیگری را می‌خواهی مجاز نگه داری می‌توانی اینجا اضافه کنی؛ اما توجه کن که برنامه‌های خارج از ۳ فروشگاه بالا مورد تأیید سپر نیستند.",
                13,
                UiKit.MUTED,
                false
            ),
            0
        );

        Set<String> customs = store.getCustomAllowedApps();
        PackageManager pm = getPackageManager();
        for (final String pkg : customs) {
            String appName = resolveAppLabel(pm, pkg);
            LinearLayout itemBox = UiKit.card(this, UiKit.AMBER_SOFT);
            UiKit.add(this, itemBox, UiKit.text(this, appName, 15, UiKit.INK, true), 0);
            UiKit.add(this, itemBox, UiKit.badge(this, "⚠️ مورد تأیید سپر نیست · استثنای شخصی", UiKit.AMBER, Color.WHITE), 6);
            Button removeBtn = UiKit.secondaryButton(this, "حذف از استثناها (توصیه‌شده)");
            removeBtn.setMinHeight(UiKit.dp(this, 42));
            removeBtn.setTextSize(13);
            removeBtn.setOnClickListener(v -> {
                store.removeCustomAllowedApp(pkg);
                discoveredTargets = discoverAllInstallCapableSources(this, store.getAllExcludedPackages());
                renderTabs();
            });
            UiKit.add(this, itemBox, removeBtn, 8);
            UiKit.add(this, customCard, itemBox, 10);
        }

        Button addCustomBtn = UiKit.secondaryButton(this, "+ افزودن برنامهٔ دلخواه به فهرست مجاز");
        addCustomBtn.setOnClickListener(v -> showAddCustomAppPicker());
        UiKit.add(this, customCard, addCustomBtn, 12);
        UiKit.add(this, contentContainer, customCard, 8);

        // Section C: Samsung Auto Blocker (if applicable)
        if (oemGuide.mayHaveSamsungAutoBlocker) {
            UiKit.add(this, contentContainer, UiKit.sectionLabel(this, "محافظ خودکار سامسونگ (Auto Blocker)"), 16);
            LinearLayout abCard = UiKit.card(this, UiKit.AMBER_SOFT);
            UiKit.add(this, abCard, UiKit.text(this, oemGuide.autoBlockerSummaryFa, 13, UiKit.INK, false), 0);
            UiKit.add(this, abCard, UiKit.text(this, oemGuide.autoBlockerStoreWarningFa, 12, UiKit.AMBER, true), 6);
            Button openSec = UiKit.primaryButton(this, "باز کردن تنظیمات امنیت سامسونگ");
            openSec.setOnClickListener(v -> {
                pendingAutoBlockerReturn = true;
                openSettingsFallback(new Intent(Settings.ACTION_SECURITY_SETTINGS));
            });
            UiKit.add(this, abCard, openSec, 10);

            if (pendingAutoBlockerReturn) {
                Button yesOn = UiKit.secondaryButton(this, "روشن کردم (ثبت طبق تأیید شما)");
                yesOn.setOnClickListener(v -> {
                    store.setAutoBlockerStatus(ProtectionSetupModel.Status.USER_CONFIRMED);
                    pendingAutoBlockerReturn = false;
                    renderTabs();
                });
                UiKit.add(this, abCard, yesOn, 8);
            }
            UiKit.add(this, contentContainer, abCard, 8);
        }
    }

    private void showAddCustomAppPicker() {
        PackageManager pm = getPackageManager();
        Set<String> alreadyExcluded = store.getAllExcludedPackages();
        alreadyExcluded.add(getPackageName());

        final List<String> labels = new ArrayList<>();
        final List<String> pkgs = new ArrayList<>();
        List<PackageInfo> installed = pm.getInstalledPackages(0);

        List<String[]> pairs = new ArrayList<>();
        for (PackageInfo pi : installed) {
            if (pi == null || pi.packageName == null || alreadyExcluded.contains(pi.packageName)) continue;
            ApplicationInfo ai = pi.applicationInfo;
            if (ai == null || (ai.flags & ApplicationInfo.FLAG_SYSTEM) != 0) continue;
            String label = resolveAppLabel(pm, pi.packageName);
            pairs.add(new String[]{label, pi.packageName});
        }

        final Collator fa = Collator.getInstance(Locale.forLanguageTag("fa-IR"));
        Collections.sort(pairs, new Comparator<String[]>() {
            @Override
            public int compare(String[] a, String[] b) {
                return fa.compare(a[0], b[0]);
            }
        });

        for (String[] pair : pairs) {
            labels.add(pair[0] + " (" + pair[1] + ")");
            pkgs.add(pair[1]);
        }

        if (pkgs.isEmpty()) {
            Toast.makeText(this, "برنامهٔ غیرسیستمی دیگری برای افزودن پیدا نشد.", Toast.LENGTH_LONG).show();
            return;
        }

        new AlertDialog.Builder(this)
            .setTitle("انتخاب برنامهٔ دلخواه")
            .setItems(labels.toArray(new String[0]), (dialog, which) -> {
                String chosenPkg = pkgs.get(which);
                String chosenName = pairs.get(which)[0];
                showCustomAppWarningDialog(chosenName, chosenPkg);
            })
            .setNegativeButton("انصراف", null)
            .show();
    }

    private void showCustomAppWarningDialog(final String appName, final String packageName) {
        new AlertDialog.Builder(this)
            .setTitle("⚠️ هشدار: مورد تأیید سپر نیست")
            .setMessage(
                "برنامهٔ «" + appName + "» جزو فروشگاه‌های معتبر مورد تأیید سپر نیست.\n\n"
                    + "دادن اجازهٔ نصب به برنامه‌های خارج از فروشگاه‌های رسمی (مثل بازار، مایکت یا گوگل پلی) یکی از راه‌های اصلی ورود بدافزارهای بانکی است و بهتر است به آن دسترسی نصب ندهی.\n\n"
                    + "آیا مطمئنی با مسئولیت خودت می‌خواهی آن را به فهرست استثناها اضافه کنی؟"
            )
            .setPositiveButton("بله، با مسئولیت خودم اضافه کن", (d, w) -> {
                store.addCustomAllowedApp(packageName);
                discoveredTargets = discoverAllInstallCapableSources(this, store.getAllExcludedPackages());
                Toast.makeText(this, "«" + appName + "» به‌عنوان استثنای تأییدنشده اضافه شد.", Toast.LENGTH_LONG).show();
                renderTabs();
            })
            .setNegativeButton("انصراف (توصیه‌شده)", null)
            .show();
    }

    private void renderPendingConfirmationIfAny() {
        if (pendingFullListReturn) {
            LinearLayout fullCard = UiKit.card(this, UiKit.AMBER_SOFT);
            UiKit.add(this, fullCard, UiKit.text(this, "برگشتی از فهرست کامل سیستم", 15, UiKit.INK, true), 0);
            UiKit.add(
                this,
                fullCard,
                UiKit.text(this, "آیا همهٔ برنامه‌های غیر از فروشگاه‌های مجاز خودت را خاموش کردی؟", 13, UiKit.INK, false),
                4
            );
            Button yesAll = UiKit.primaryButton(this, "بله، همه خاموش هستند (ثبت یکجا)");
            yesAll.setOnClickListener(v -> {
                pendingFullListReturn = false;
                markAllDiscoveredConfirmed();
            });
            UiKit.add(this, fullCard, yesAll, 8);
            Button notYet = UiKit.secondaryButton(this, "هنوز برخی باز هستند");
            notYet.setOnClickListener(v -> {
                pendingFullListReturn = false;
                renderTabs();
            });
            UiKit.add(this, fullCard, notYet, 6);
            UiKit.add(this, contentContainer, fullCard, 0);
        }

        if (pendingConfirmationPkg != null) {
            final String pkg = pendingConfirmationPkg;
            LinearLayout confirmCard = UiKit.card(this, UiKit.AMBER_SOFT);
            UiKit.add(this, confirmCard, UiKit.text(this, "برگشتی از تنظیمات «" + pendingConfirmationName + "»", 15, UiKit.INK, true), 0);
            UiKit.add(this, confirmCard, UiKit.text(this, "آیا کلید «اجازه از این منبع» را خاموش کردی؟", 13, UiKit.INK, false), 4);
            Button btnYes = UiKit.primaryButton(this, "بله، خاموش کردم ✓");
            btnYes.setOnClickListener(v -> {
                store.setSourceStatus(pkg, ProtectionSetupModel.statusAfterUserConfirmation(true));
                pendingConfirmationPkg = null;
                pendingConfirmationName = null;
                renderTabs();
            });
            UiKit.add(this, confirmCard, btnYes, 8);
            Button btnNo = UiKit.secondaryButton(this, "خاکستری بود / انجام ندادم");
            btnNo.setOnClickListener(v -> {
                store.setSourceStatus(pkg, ProtectionSetupModel.statusAfterUserConfirmation(false));
                pendingConfirmationPkg = null;
                pendingConfirmationName = null;
                showFooterHelp = true;
                renderTabs();
            });
            UiKit.add(this, confirmCard, btnNo, 6);
            UiKit.add(this, contentContainer, confirmCard, 8);
        }
    }

    private void renderCollapsibleHelpFooter() {
        Button helpToggle = UiKit.secondaryButton(
            this,
            showFooterHelp ? "بستن راهنمای مدل گوشی و به‌روزرسانی سپر ▴" : "راهنمای مدل گوشی، کلید خاکستری و به‌روزرسانی سپر ▾"
        );
        helpToggle.setOnClickListener(v -> {
            showFooterHelp = !showFooterHelp;
            renderTabs();
        });
        UiKit.add(this, contentContainer, helpToggle, 14);

        if (showFooterHelp) {
            LinearLayout helpCard = UiKit.card(this, UiKit.SLATE_SOFT);
            UiKit.add(this, helpCard, UiKit.text(this, "مسیر دستی روی " + oemGuide.vendor.displayNameFa, 15, UiKit.INK, true), 0);
            UiKit.add(this, helpCard, UiKit.text(this, oemGuide.unknownSourcesManualPathFa + "\n\n" + oemGuide.greyedOutHelpFa, 13, UiKit.SLATE, false), 6);
            UiKit.add(
                this,
                helpCard,
                UiKit.text(
                    this,
                    ProtectionSetupModel.safeSelfUpdateGuidanceFa(store.getSelectedStores(), oemGuide.usesLegacyGlobalUnknownSources),
                    13,
                    UiKit.SLATE,
                    false
                ),
                10
            );
            Button tgBtn = UiKit.secondaryButton(this, "هنوز حل نشد؟ ربات پشتیبانی سپر (@SeparSupport_bot)");
            tgBtn.setOnClickListener(v -> UiKit.openTelegramSupport(this));
            UiKit.add(this, helpCard, tgBtn, 10);
            UiKit.add(this, contentContainer, helpCard, 8);
        }
    }

    /**
     * Real OS-first check: attempts AppOpsManager.checkOpNoThrow for android:request_install_packages.
     * On standard Android 8–15, the OS blocks cross-app AppOps queries with SecurityException,
     * returning null here so we never falsify VERIFIED status. On ROMs/devices that allow it,
     * returns Boolean.FALSE (allowed) or Boolean.TRUE (blocked/disabled).
     */
    @SuppressWarnings("deprecation")
    /**
     * Queries OS for whether unknown-app-source installation is disabled for a package.
     * IMPORTANT: On Android 8+, AppOpsManager.MODE_DEFAULT means "not explicitly observed as ignored/errored";
     * treating MODE_DEFAULT as "disabled" is incorrect, so it returns null ("indeterminate / needs review").
     */
    static Boolean probeOsInstallDisabled(android.content.Context context, String packageName) {
        if (Build.VERSION.SDK_INT < 26) {
            return isLegacyUnknownSourcesDisabled(context);
        }
        try {
            ApplicationInfo ai = context.getPackageManager().getApplicationInfo(packageName, 0);
            AppOpsManager appOps = context.getSystemService(AppOpsManager.class);
            if (appOps == null) return null;
            int mode = appOps.checkOpNoThrow(OPSTR_INSTALL_PACKAGES, ai.uid, packageName);
            if (mode == AppOpsManager.MODE_ALLOWED) return Boolean.FALSE;
            if (mode == AppOpsManager.MODE_ERRORED || mode == AppOpsManager.MODE_IGNORED) {
                return Boolean.TRUE;
            }
            // MODE_DEFAULT or any unknown mode cannot prove installation is blocked
            return null;
        } catch (PackageManager.NameNotFoundException | RuntimeException e) {
            return null;
        }
    }

    static Map<String, ProtectionSetupModel.Status> resolveEffectiveStatuses(
        android.content.Context context,
        List<String> packages,
        SetupStateStore store
    ) {
        Map<String, ProtectionSetupModel.Status> out = new LinkedHashMap<>();
        if (packages == null) return out;
        for (String pkg : packages) {
            ProtectionSetupModel.Status stored = store.getSourceStatus(pkg);
            ProtectionSetupModel.Status effective = ProtectionSetupModel.statusFromAppOpsProbe(
                probeOsInstallDisabled(context, pkg),
                stored
            );
            if (effective != stored) {
                store.setSourceStatus(pkg, effective);
            }
            out.put(pkg, effective);
        }
        return out;
    }

    private void syncVerifiedOsStatesIfAvailable() {
        if (discoveredTargets == null) return;
        for (ProtectionSetupModel.TargetSource src : discoveredTargets) {
            ProtectionSetupModel.Status stored = store.getSourceStatus(src.packageName);
            ProtectionSetupModel.Status next = ProtectionSetupModel.statusFromAppOpsProbe(
                probeOsInstallDisabled(this, src.packageName),
                stored
            );
            if (next != stored) {
                store.setSourceStatus(src.packageName, next);
            }
        }
    }

    private ProtectionSetupModel.Status effectiveStatusFor(String packageName) {
        return ProtectionSetupModel.statusFromAppOpsProbe(
            probeOsInstallDisabled(this, packageName),
            store.getSourceStatus(packageName)
        );
    }

    private void markAllDiscoveredConfirmed() {
        List<String> pkgs = new ArrayList<>();
        for (ProtectionSetupModel.TargetSource target : discoveredTargets) {
            if (effectiveStatusFor(target.packageName) != ProtectionSetupModel.Status.VERIFIED) {
                pkgs.add(target.packageName);
            }
        }
        if (!pkgs.isEmpty()) {
            store.setAllSourceStatuses(pkgs, ProtectionSetupModel.statusAfterUserConfirmation(true));
        }
        Toast.makeText(this, "وضعیت " + pkgs.size() + " برنامه به‌عنوان «طبق گفتهٔ شما بسته است» ثبت شد.", Toast.LENGTH_LONG).show();
        renderTabs();
    }

    @SuppressWarnings("deprecation")
    private boolean isLegacyUnknownSourcesDisabled() {
        return isLegacyUnknownSourcesDisabled(this);
    }

    @SuppressWarnings("deprecation")
    private static boolean isLegacyUnknownSourcesDisabled(android.content.Context context) {
        try {
            return Settings.Secure.getInt(context.getContentResolver(), Settings.Secure.INSTALL_NON_MARKET_APPS, 0) == 0;
        } catch (RuntimeException e) {
            return false;
        }
    }

    private void openFullUnknownAppsListInSystem() {
        pendingFullListReturn = true;
        if (Build.VERSION.SDK_INT >= 26) {
            try {
                startActivity(new Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES));
                return;
            } catch (ActivityNotFoundException | SecurityException ignored) {
                // Fallback
            }
        }
        openSettingsFallback(new Intent(Settings.ACTION_SECURITY_SETTINGS));
    }

    private void openUnknownSourcesForApp(ProtectionSetupModel.TargetSource target) {
        pendingConfirmationPkg = target.packageName;
        pendingConfirmationName = target.defaultNameFa;
        store.setSourceStatus(
            target.packageName,
            ProtectionSetupModel.statusAfterOpeningSettingsOnly(store.getSourceStatus(target.packageName))
        );

        if (Build.VERSION.SDK_INT >= 26) {
            Intent direct = new Intent(
                Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                Uri.parse("package:" + target.packageName)
            );
            try {
                startActivity(direct);
                return;
            } catch (ActivityNotFoundException | SecurityException ignored) {
                showFooterHelp = true;
                Toast.makeText(this, "صفحهٔ مستقیم باز نشد؛ تنظیمات عمومی باز می‌شود.", Toast.LENGTH_LONG).show();
            }
        }
        openSettingsFallback(new Intent(Settings.ACTION_SECURITY_SETTINGS));
    }

    private void openSettingsFallback(Intent primary) {
        try {
            startActivity(primary);
        } catch (ActivityNotFoundException | SecurityException e) {
            try {
                startActivity(new Intent(Settings.ACTION_SETTINGS));
            } catch (ActivityNotFoundException | SecurityException unavailable) {
                Toast.makeText(this, "تنظیمات باز نشد. از آیکون تنظیمات گوشی وارد شو.", Toast.LENGTH_LONG).show();
            }
        }
    }

    private static String resolveAppLabel(PackageManager pm, String packageName) {
        try {
            ApplicationInfo ai = pm.getApplicationInfo(packageName, 0);
            CharSequence cs = ai.loadLabel(pm);
            if (cs != null && !cs.toString().trim().isEmpty()) {
                return cs.toString().trim();
            }
        } catch (PackageManager.NameNotFoundException ignored) {
            // Fallback to package name
        }
        return packageName;
    }

    static List<ProtectionSetupModel.TargetSource> discoverAllInstallCapableSources(
        Activity activity,
        Set<String> excludedPackages
    ) {
        PackageManager pm = activity.getPackageManager();
        Set<String> excluded = new HashSet<>();
        if (excludedPackages != null) excluded.addAll(excludedPackages);
        excluded.add(activity.getPackageName());

        Map<String, ProtectionSetupModel.TargetSource> map = new LinkedHashMap<>();

        for (ProtectionSetupModel.TargetSource src : ProtectionSetupModel.RISKY_INSTALL_SOURCES) {
            if (excluded.contains(src.packageName)) continue;
            try {
                pm.getPackageInfo(src.packageName, 0);
                map.put(src.packageName, src);
            } catch (PackageManager.NameNotFoundException ignored) {
                // Not installed or hidden
            }
        }

        try {
            String installPerm = AuditRules.PREFIX + "REQUEST_INSTALL_PACKAGES";
            for (PackageInfo pkg : pm.getInstalledPackages(PackageManager.GET_PERMISSIONS)) {
                if (pkg == null || pkg.packageName == null || excluded.contains(pkg.packageName) || map.containsKey(pkg.packageName)) {
                    continue;
                }
                ApplicationInfo app = pkg.applicationInfo;
                if (app == null) continue;
                boolean isSystem = DeviceAudit.isAuthenticSystemApp(pm, app, pkg.packageName);
                if (isSystem) continue;

                boolean declaresInstall = false;
                if (pkg.requestedPermissions != null) {
                    for (String perm : pkg.requestedPermissions) {
                        if (installPerm.equals(perm)) {
                            declaresInstall = true;
                            break;
                        }
                    }
                }
                if (declaresInstall) {
                    String name = resolveAppLabel(pm, pkg.packageName);
                    map.put(
                        pkg.packageName,
                        new ProtectionSetupModel.TargetSource(
                            pkg.packageName,
                            name,
                            ProtectionSetupModel.SourceCategory.OTHER_INSTALLER
                        )
                    );
                }
            }
        } catch (RuntimeException ignored) {
            // Low-permission flavor falls back to known sources found above
        }

        return new ArrayList<>(map.values());
    }

    /**
     * Discovers installed OEM official store options for the detected vendor AND verifies each one
     * is an authentic system/OEM-signed package (preventing attackers from spoofing OEM store IDs).
     */
    static List<ProtectionSetupModel.StoreOption> discoverVerifiedOemStoreOptions(
        android.content.Context context,
        OemGuidance.Vendor vendor
    ) {
        List<ProtectionSetupModel.StoreOption> verified = new ArrayList<>();
        PackageManager pm = context.getPackageManager();
        for (ProtectionSetupModel.StoreOption opt : ProtectionSetupModel.oemStoresForVendor(vendor)) {
            if (DeviceAudit.isAuthenticSystemPackage(pm, opt.packageName)) {
                verified.add(opt);
            }
        }
        return verified;
    }

    static Set<String> discoverVerifiedOemStorePackages(
        android.content.Context context,
        OemGuidance.Vendor vendor
    ) {
        Set<String> pkgs = new HashSet<>();
        for (ProtectionSetupModel.StoreOption opt : discoverVerifiedOemStoreOptions(context, vendor)) {
            pkgs.add(opt.packageName);
        }
        return pkgs;
    }
}
