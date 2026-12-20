package ir.separ.android;

import android.app.Activity;
import android.content.Intent;
import android.graphics.Color;
import android.graphics.drawable.GradientDrawable;
import android.os.Build;
import android.os.Bundle;
import android.view.Gravity;
import android.view.View;
import android.widget.Button;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.TextView;
import ir.separ.android.core.OemGuidance;
import ir.separ.android.core.OfflineThreatList;
import ir.separ.android.core.ProtectionSetupModel;
import java.util.ArrayList;
import java.util.List;

/**
 * Redesigned Flagship Home Screen for Separ ("سپر") v1.3.0.
 * - Normal Mode: Ultra-clean Petroleum-Teal + White + Soft-Red layout matching the new UX:
 *   1. Top bar: Shield + "سپر" + "بررسی آفلاین روی گوشی" + Settings gear icon.
 *   2. Compact offline threat-list freshness / notification-health banner (when action needed).
 *   3. Hero Teal Card: "بررسی پیام و لینک" with 1-tap "چسباندن و بررسی" + quick QR / manual actions.
 *   4. Two side-by-side cards: "بررسی گوشی" & "بررسی فایل".
 *   5. Clean rows for "تنظیمات خانواده" and "بستن نصب از لینک‌ها".
 *   6. Permanent soft-red emergency button: "روی لینک زدم، چه کنم؟".
 * - Parent / Senior Mode ("حالت پدر و مادر"): 3 giant, extra-large-font buttons for non-technical family members.
 */
public final class MainActivity extends Activity {

    private SetupStateStore store;
    private boolean lastRenderedDark;
    private boolean lastRenderedParent;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        store = new SetupStateStore(this);
        buildHomeUi();
        if (savedInstanceState == null && !store.isOnboardingDone()) {
            startActivity(new Intent(this, OnboardingActivity.class));
        }
    }

    @Override
    protected void onResume() {
        super.onResume();
        OemGuidance.Vendor vendor = OemGuidance.detectVendor(Build.MANUFACTURER, Build.BRAND);
        store.seedVerifiedOemStoresOnce(ProtectionSetupActivity.discoverVerifiedOemStorePackages(this, vendor));
        ThreatMonitorJobService.scheduleIfEnabled(this);

        boolean nowDark = UiKit.resolveDarkMode(this);
        boolean nowParent = store.isParentModeEnabled();
        if (nowDark != lastRenderedDark || nowParent != lastRenderedParent) {
            buildHomeUi();
        } else {
            // Refresh live badges (setup progress, freshness, notification health)
            buildHomeUi();
        }
    }

    private void buildHomeUi() {
        LinearLayout root = UiKit.attachScrollRoot(this);
        lastRenderedDark = UiKit.DARK_ACTIVE;
        lastRenderedParent = store.isParentModeEnabled();

        if (lastRenderedParent) {
            buildParentSeniorMode(root);
        } else {
            buildStandardMode(root);
        }
    }

    private void buildStandardMode(LinearLayout root) {
        // 1. Clean Top Header Bar (Right: Shield + سپر, Left: Settings gear)
        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);
        header.setPadding(UiKit.dp(this, 2), UiKit.dp(this, 4), UiKit.dp(this, 2), UiKit.dp(this, 6));

        LinearLayout brandCol = UiKit.column(this);
        LinearLayout brandRow = new LinearLayout(this);
        brandRow.setOrientation(LinearLayout.HORIZONTAL);
        brandRow.setGravity(Gravity.CENTER_VERTICAL);

        ImageView shield = new ImageView(this);
        shield.setImageResource(R.drawable.ic_separ_shield);
        shield.setContentDescription("نشان سپر");
        LinearLayout.LayoutParams shieldLp = new LinearLayout.LayoutParams(UiKit.dp(this, 36), UiKit.dp(this, 36));
        shieldLp.setMarginEnd(UiKit.dp(this, 8));
        brandRow.addView(shield, shieldLp);
        brandRow.addView(UiKit.text(this, "سپر", 26, UiKit.INK, true));
        brandCol.addView(brandRow);

        TextView offlineSub = UiKit.text(this, "🔒 بررسی آفلاین روی گوشی · بدون اینترنت", 12, UiKit.MUTED, false);
        UiKit.add(this, brandCol, offlineSub, 2);
        header.addView(brandCol, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));

        // Settings gear icon button on left (end in RTL)
        LinearLayout gearBtn = new LinearLayout(this);
        gearBtn.setGravity(Gravity.CENTER);
        gearBtn.setPadding(UiKit.dp(this, 10), UiKit.dp(this, 10), UiKit.dp(this, 10), UiKit.dp(this, 10));
        gearBtn.setBackground(UiKit.ripplePublic(this, UiKit.CARD, Color.argb(30, 11, 93, 86), 99, UiKit.BORDER, 1));
        gearBtn.setClickable(true);
        gearBtn.setFocusable(true);
        gearBtn.setContentDescription("تنظیمات و امکانات تخصصی");
        gearBtn.setOnClickListener(v -> startActivity(new Intent(this, SettingsActivity.class)));

        ImageView gearIcon = new ImageView(this);
        gearIcon.setImageResource(R.drawable.ic_settings_gear);
        if (UiKit.DARK_ACTIVE) {
            gearIcon.setColorFilter(UiKit.INK);
        }
        gearBtn.addView(gearIcon, new LinearLayout.LayoutParams(UiKit.dp(this, 24), UiKit.dp(this, 24)));
        header.addView(gearBtn, new LinearLayout.LayoutParams(UiKit.dp(this, 44), UiKit.dp(this, 44)));

        UiKit.add(this, root, header, 0);

        // 2. Hero Petroleum-Teal Card: "بررسی پیام و لینک" + "چسباندن و بررسی"
        LinearLayout heroCard = UiKit.column(this);
        GradientDrawable heroGrad = new GradientDrawable(
            GradientDrawable.Orientation.TL_BR,
            new int[]{Color.rgb(6, 74, 69), Color.rgb(11, 98, 91), Color.rgb(14, 118, 109)}
        );
        heroGrad.setCornerRadius(UiKit.dp(this, 24));
        heroCard.setBackground(heroGrad);
        heroCard.setElevation(UiKit.dp(this, 5));
        heroCard.setPadding(UiKit.dp(this, 20), UiKit.dp(this, 22), UiKit.dp(this, 20), UiKit.dp(this, 18));
        heroCard.setGravity(Gravity.CENTER_HORIZONTAL);

        ImageView heroIcon = new ImageView(this);
        heroIcon.setImageResource(R.drawable.ic_paste_chat);
        heroIcon.setContentDescription("بررسی پیام و لینک");
        LinearLayout.LayoutParams heroIconLp = new LinearLayout.LayoutParams(UiKit.dp(this, 54), UiKit.dp(this, 54));
        heroIconLp.gravity = Gravity.CENTER_HORIZONTAL;
        heroCard.addView(heroIcon, heroIconLp);

        TextView heroTitle = UiKit.text(this, "بررسی پیام و لینک", 22, Color.WHITE, true);
        heroTitle.setGravity(Gravity.CENTER_HORIZONTAL);
        UiKit.add(this, heroCard, heroTitle, 10);

        TextView heroDesc = UiKit.text(this, "پیامک مشکوک، لینک فیشینگ یا کد QR را پیش از باز کردن چک کن", 12, Color.rgb(212, 244, 239), false);
        heroDesc.setGravity(Gravity.CENTER_HORIZONTAL);
        UiKit.add(this, heroCard, heroDesc, 3);

        Button pasteCheckBtn = UiKit.heroPillButton(this, "چسباندن و بررسی");
        pasteCheckBtn.setOnClickListener(v -> {
            Intent i = new Intent(this, LinkCheckActivity.class);
            i.putExtra(LinkCheckActivity.EXTRA_AUTO_PASTE, true);
            startActivity(i);
        });
        UiKit.add(this, heroCard, pasteCheckBtn, 16);

        // Quick sub-actions row inside hero: Manual Write | QR Scan
        LinearLayout subRow = new LinearLayout(this);
        subRow.setOrientation(LinearLayout.HORIZONTAL);
        subRow.setGravity(Gravity.CENTER);

        Button manualBtn = makeHeroChipButton("نوشتن دستی پیام", () ->
            startActivity(new Intent(this, LinkCheckActivity.class))
        );
        Button qrBtn = makeHeroChipButton("بررسی QR از تصویر", () ->
            startActivity(new Intent(this, QrScanActivity.class))
        );
        LinearLayout.LayoutParams mLp = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        mLp.setMarginEnd(UiKit.dp(this, 4));
        LinearLayout.LayoutParams qLp = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        qLp.setMarginStart(UiKit.dp(this, 4));
        subRow.addView(manualBtn, mLp);
        subRow.addView(qrBtn, qLp);
        UiKit.add(this, heroCard, subRow, 10);

        UiKit.add(this, root, heroCard, 10);

        // 3. Two Side-by-Side Cards: "بررسی گوشی" | "بررسی فایل"
        LinearLayout pairRow = new LinearLayout(this);
        pairRow.setOrientation(LinearLayout.HORIZONTAL);

        LinearLayout tileAudit = makeCenteredSquareCard(
            R.drawable.ic_phone_audit,
            "بررسی گوشی",
            "بدافزار، بانکی جعلی و تغییرات",
            () -> {
                Intent i = new Intent(this, PermissionsAuditActivity.class);
                i.putExtra(PermissionsAuditActivity.EXTRA_AUTO_SCAN, true);
                startActivity(i);
            }
        );
        LinearLayout tileFile = makeCenteredSquareCard(
            R.drawable.ic_apk_file,
            "بررسی فایل",
            "چک APK، XAPK و APKS پیش از نصب",
            () -> startActivity(new Intent(this, ApkInspectActivity.class))
        );
        LinearLayout.LayoutParams lp1 = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.MATCH_PARENT, 1f);
        lp1.setMarginEnd(UiKit.dp(this, 6));
        LinearLayout.LayoutParams lp2 = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.MATCH_PARENT, 1f);
        lp2.setMarginStart(UiKit.dp(this, 6));
        pairRow.addView(tileAudit, lp1);
        pairRow.addView(tileFile, lp2);
        UiKit.add(this, root, pairRow, 12);

        // 4. Family Settings & Install Protection Clean Grouped Card
        LinearLayout midGroup = UiKit.groupedCard(this);
        midGroup.addView(UiKit.menuRow(
            this,
            R.drawable.ic_family_shield,
            UiKit.GREEN_SOFT,
            "تنظیمات خانواده",
            "ایمن‌سازی خانواده، DNS خصوصی + حالت پدر و مادر",
            () -> startActivity(new Intent(this, FamilySetupActivity.class))
        ));
        midGroup.addView(UiKit.hairline(this));
        midGroup.addView(UiKit.menuRow(
            this,
            R.drawable.ic_shield_lock,
            UiKit.GREEN_SOFT,
            "بستن نصب از لینک‌ها",
            buildCompactProtectionSubtitle(),
            () -> startActivity(new Intent(this, ProtectionSetupActivity.class))
        ));
        UiKit.add(this, root, midGroup, 12);

        // 5. Permanent Soft-Red Emergency Panic Card: "روی لینک زدم، چه کنم؟"
        LinearLayout emergencyBar = new LinearLayout(this);
        emergencyBar.setOrientation(LinearLayout.HORIZONTAL);
        emergencyBar.setGravity(Gravity.CENTER);
        emergencyBar.setPadding(UiKit.dp(this, 16), UiKit.dp(this, 16), UiKit.dp(this, 16), UiKit.dp(this, 16));
        emergencyBar.setBackground(UiKit.ripplePublic(
            this,
            UiKit.RED_SOFT,
            Color.argb(45, 198, 40, 40),
            20,
            Color.argb(70, 198, 40, 40),
            1
        ));
        emergencyBar.setClickable(true);
        emergencyBar.setFocusable(true);
        emergencyBar.setOnClickListener(v -> startActivity(new Intent(this, EmergencyHelpActivity.class)));

        ImageView buoy = new ImageView(this);
        buoy.setImageResource(R.drawable.ic_lifebuoy);
        LinearLayout.LayoutParams buoyLp = new LinearLayout.LayoutParams(UiKit.dp(this, 26), UiKit.dp(this, 26));
        buoyLp.setMarginEnd(UiKit.dp(this, 10));
        emergencyBar.addView(buoy, buoyLp);
        emergencyBar.addView(UiKit.text(this, "روی لینک زدم، چه کنم؟", 17, UiKit.RED, true));
        UiKit.add(this, root, emergencyBar, 12);

        // 6. Live Protection Status Card ("🛡️ وضعیت حفاظت گوشی") — separates manual vs periodic auto job health!
        OfflineThreatList list = SignedRulesStore.loadActiveThreatList(this);
        long now = System.currentTimeMillis();
        boolean stale = OfflineThreatList.isStale(list.updatedAtIso, now);
        ThreatNotifier.NotificationState notifState = ThreatNotifier.diagnose(this);
        ThreatMonitorJobService.JobHealth jobHealth = ThreatMonitorJobService.inspectJobHealth(this);
        boolean notifBlocked = notifState == ThreatNotifier.NotificationState.APP_NOTIFICATIONS_BLOCKED
            || notifState == ThreatNotifier.NotificationState.CHANNEL_BLOCKED
            || notifState == ThreatNotifier.NotificationState.PERMISSION_DENIED;
        boolean jobMissing = store.isThreatAlertsEnabled()
            && jobHealth != ThreatMonitorJobService.JobHealth.REGISTERED_PERSISTED;
        boolean notifReady = notifState == ThreatNotifier.NotificationState.READY;

        LinearLayout statusCard = UiKit.card(this, (stale || notifBlocked || jobMissing) ? UiKit.AMBER_SOFT : UiKit.CARD);
        UiKit.add(this, statusCard, UiKit.text(this, "🛡️ وضعیت حفاظت گوشی", 15, UiKit.INK, true), 0);

        String lastManualText = formatRelativeAuditTimeFa(store.getLastAuditTimestampMs(), now);
        long lastAutoOk = store.getLastAutoSuccessTs();
        String autoLine = !store.isThreatAlertsEnabled()
            ? "خاموش (طبق انتخاب شما)"
            : (jobHealth.labelFa + " · آخرین اجرای موفق: " + (lastAutoOk > 0 ? formatRelativeAuditTimeFa(lastAutoOk, now) : "هنوز اجرا نشده"));
        String alertText = notifReady ? "آمادهٔ هشدار" : notifState.labelFa;
        String dbText = stale
            ? "قدیمی (" + list.updatedAtIso + ") · آپدیت آفلاین توصیه می‌شود"
            : "به‌روز (" + list.updatedAtIso + ")";

        UiKit.add(this, statusCard, UiKit.text(this, "• آخرین بررسی دستی: " + lastManualText, 13, UiKit.INK, false), 6);
        UiKit.add(this, statusCard, UiKit.text(this, "• پایش دوره‌ای (تقریبی هر ۱۲ ساعت): " + autoLine, 12, jobMissing ? UiKit.AMBER : UiKit.MUTED, jobMissing), 3);
        UiKit.add(
            this,
            statusCard,
            UiKit.text(this, "• وضعیت اعلان‌ها: " + alertText, 12, notifReady ? UiKit.GREEN : (notifBlocked ? UiKit.RED : UiKit.AMBER), !notifReady),
            3
        );
        UiKit.add(
            this,
            statusCard,
            UiKit.text(this, "• بانک تهدیدات آفلاین: " + dbText, 12, stale ? UiKit.AMBER : UiKit.MUTED, stale),
            3
        );

        String lastAutoErr = store.getLastAutoError();
        if (lastAutoErr != null && !lastAutoErr.isEmpty()) {
            UiKit.add(this, statusCard, UiKit.text(this, "• آخرین خطای پس‌زمینه: " + lastAutoErr, 12, UiKit.RED, false), 3);
        }

        LinearLayout statusBtns = new LinearLayout(this);
        statusBtns.setOrientation(LinearLayout.HORIZONTAL);
        Button rescanBtn = UiKit.secondaryButton(this, "بررسی دستی گوشی");
        rescanBtn.setOnClickListener(v -> {
            Intent i = new Intent(this, PermissionsAuditActivity.class);
            i.putExtra(PermissionsAuditActivity.EXTRA_AUTO_SCAN, true);
            startActivity(i);
        });
        String rightBtnLabel = notifBlocked ? "اصلاح اعلان‌ها" : (jobMissing ? "ثبت مجدد پایش" : "تنظیمات و آپدیت");
        Button detailsBtn = UiKit.secondaryButton(this, rightBtnLabel);
        detailsBtn.setOnClickListener(v -> {
            if (notifBlocked && notifState != ThreatNotifier.NotificationState.PERMISSION_DENIED) {
                try {
                    startActivity(ThreatNotifier.buildNotificationSettingsIntent(this));
                    return;
                } catch (RuntimeException ignored) {
                    // Fall through to SettingsActivity
                }
            }
            if (jobMissing) {
                ThreatMonitorJobService.scheduleIfEnabled(this);
                buildHomeUi();
                return;
            }
            startActivity(new Intent(this, SettingsActivity.class));
        });
        LinearLayout.LayoutParams sb1 = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        sb1.setMarginEnd(UiKit.dp(this, 4));
        LinearLayout.LayoutParams sb2 = new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        sb2.setMarginStart(UiKit.dp(this, 4));
        statusBtns.addView(rescanBtn, sb1);
        statusBtns.addView(detailsBtn, sb2);
        UiKit.add(this, statusCard, statusBtns, 10);

        UiKit.add(this, root, statusCard, 12);
    }

    private static String formatRelativeAuditTimeFa(long lastTsMs, long nowMs) {
        if (lastTsMs <= 0) {
            return "هنوز انجام نشده";
        }
        long diffMs = Math.max(0L, nowMs - lastTsMs);
        long mins = diffMs / (60L * 1000L);
        if (mins < 5) return "همین الان";
        if (mins < 60) return mins + " دقیقه پیش";
        long hours = mins / 60L;
        if (hours < 24) return hours + " ساعت پیش";
        long days = hours / 24L;
        return days + " روز پیش";
    }

    /**
     * Dedicated Parent / Senior Mode ("حالت پدر و مادر"):
     * Ultra-clear, extra-large font, ONLY 3 giant buttons so even someone who doesn't know
     * how to copy a URL can safely check messages, scan their phone, or get instant help.
     */
    private void buildParentSeniorMode(LinearLayout root) {
        LinearLayout header = new LinearLayout(this);
        header.setOrientation(LinearLayout.HORIZONTAL);
        header.setGravity(Gravity.CENTER_VERTICAL);
        header.setPadding(0, UiKit.dp(this, 4), 0, UiKit.dp(this, 10));

        ImageView shield = new ImageView(this);
        shield.setImageResource(R.drawable.ic_separ_shield);
        LinearLayout.LayoutParams sLp = new LinearLayout.LayoutParams(UiKit.dp(this, 40), UiKit.dp(this, 40));
        sLp.setMarginEnd(UiKit.dp(this, 10));
        header.addView(shield, sLp);

        LinearLayout titleCol = UiKit.column(this);
        titleCol.addView(UiKit.text(this, "سپر (حالت ساده)", 24, UiKit.INK, true));
        titleCol.addView(UiKit.text(this, "🔒 کاملاً آفلاین · بدون اینترنت", 13, UiKit.MUTED, false));
        header.addView(titleCol, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        UiKit.add(this, root, header, 0);

        // Giant Button 1: Suspicious Message
        LinearLayout btn1 = makeGiantParentCard(
            Color.rgb(11, 93, 86),
            Color.WHITE,
            Color.rgb(214, 244, 238),
            "📩 پیام مشکوک دارم",
            "بزن تا پیامک یا لینک کپی‌شده را با صدای فارسی بررسی کنم",
            () -> {
                Intent i = new Intent(this, LinkCheckActivity.class);
                i.putExtra(LinkCheckActivity.EXTRA_AUTO_PASTE, true);
                startActivity(i);
            }
        );
        UiKit.add(this, root, btn1, 10);

        // Giant Button 2: Scan My Phone
        LinearLayout btn2 = makeGiantParentCard(
            UiKit.CARD,
            UiKit.INK,
            UiKit.MUTED,
            "📱 گوشیم رو بررسی کن",
            "بررسی برنامه‌های خطرناک و برنامه‌های بانکی جعلی",
            () -> {
                Intent i = new Intent(this, PermissionsAuditActivity.class);
                i.putExtra(PermissionsAuditActivity.EXTRA_AUTO_SCAN, true);
                startActivity(i);
            }
        );
        UiKit.add(this, root, btn2, 14);

        // Giant Button 3: Emergency Help
        LinearLayout btn3 = makeGiantParentCard(
            UiKit.RED_SOFT,
            UiKit.RED,
            UiKit.INK,
            "🆘 کمک! روی لینک زدم",
            "هول نشو؛ قدم‌به‌قدم کمکت می‌کنم",
            () -> startActivity(new Intent(this, EmergencyHelpActivity.class))
        );
        UiKit.add(this, root, btn3, 14);

        // Secondary simple helpers at bottom
        Button qrBtn = UiKit.secondaryButton(this, "📷 بررسی بارکد (QR) از عکس");
        qrBtn.setOnClickListener(v -> startActivity(new Intent(this, QrScanActivity.class)));
        UiKit.add(this, root, qrBtn, 16);

        Button exitParentBtn = UiKit.secondaryButton(this, "بازگشت به حالت کامل سپر / تنظیمات");
        exitParentBtn.setOnClickListener(v -> {
            store.setParentModeEnabled(false);
            buildHomeUi();
        });
        UiKit.add(this, root, exitParentBtn, 10);
    }

    private LinearLayout makeGiantParentCard(
        int bgColor,
        int titleColor,
        int subColor,
        String title,
        String sub,
        final Runnable onClick
    ) {
        LinearLayout card = UiKit.column(this);
        card.setPadding(UiKit.dp(this, 22), UiKit.dp(this, 24), UiKit.dp(this, 22), UiKit.dp(this, 24));
        card.setBackground(UiKit.ripplePublic(this, bgColor, Color.argb(40, 11, 93, 86), 24, UiKit.BORDER, 1));
        card.setElevation(UiKit.dp(this, 3));
        card.setClickable(true);
        card.setFocusable(true);
        card.setGravity(Gravity.CENTER_HORIZONTAL);
        card.setOnClickListener(v -> onClick.run());

        TextView tvTitle = UiKit.text(this, title, 21, titleColor, true);
        tvTitle.setGravity(Gravity.CENTER_HORIZONTAL);
        card.addView(tvTitle);

        TextView tvSub = UiKit.text(this, sub, 14, subColor, false);
        tvSub.setGravity(Gravity.CENTER_HORIZONTAL);
        UiKit.add(this, card, tvSub, 6);
        return card;
    }

    private Button makeHeroChipButton(String label, final Runnable onClick) {
        Button b = new Button(this);
        b.setText(label);
        b.setTextSize(12);
        b.setAllCaps(false);
        b.setStateListAnimator(null);
        b.setTypeface(UiKit.font(this, true));
        b.setTextColor(Color.WHITE);
        b.setMinHeight(UiKit.dp(this, 40));
        b.setPadding(UiKit.dp(this, 10), UiKit.dp(this, 6), UiKit.dp(this, 10), UiKit.dp(this, 6));
        b.setBackground(UiKit.ripplePublic(
            this,
            Color.argb(42, 255, 255, 255),
            Color.argb(70, 255, 255, 255),
            12,
            Color.argb(65, 255, 255, 255),
            1
        ));
        b.setOnClickListener(v -> onClick.run());
        return b;
    }

    private LinearLayout makeCenteredSquareCard(int iconResId, String title, String subtitle, final Runnable onClick) {
        LinearLayout card = UiKit.column(this);
        card.setGravity(Gravity.CENTER_HORIZONTAL);
        card.setPadding(UiKit.dp(this, 14), UiKit.dp(this, 20), UiKit.dp(this, 14), UiKit.dp(this, 18));
        card.setBackground(UiKit.ripplePublic(this, UiKit.CARD, Color.argb(28, 11, 93, 86), 22, UiKit.BORDER, 1));
        card.setElevation(UiKit.dp(this, 2));
        card.setClickable(true);
        card.setFocusable(true);
        card.setOnClickListener(v -> onClick.run());

        ImageView icon = new ImageView(this);
        icon.setImageResource(iconResId);
        icon.setPadding(UiKit.dp(this, 11), UiKit.dp(this, 11), UiKit.dp(this, 11), UiKit.dp(this, 11));
        icon.setBackground(UiKit.shape(this, UiKit.GREEN_SOFT, 16));
        LinearLayout.LayoutParams iconLp = new LinearLayout.LayoutParams(UiKit.dp(this, 50), UiKit.dp(this, 50));
        iconLp.gravity = Gravity.CENTER_HORIZONTAL;
        card.addView(icon, iconLp);

        TextView tvTitle = UiKit.text(this, title, 16, UiKit.INK, true);
        tvTitle.setGravity(Gravity.CENTER_HORIZONTAL);
        UiKit.add(this, card, tvTitle, 12);

        TextView tvSub = UiKit.text(this, subtitle, 12, UiKit.MUTED, false);
        tvSub.setGravity(Gravity.CENTER_HORIZONTAL);
        UiKit.add(this, card, tvSub, 3);
        return card;
    }

    private String buildCompactProtectionSubtitle() {
        if (Build.VERSION.SDK_INT < 26) {
            return "بستن نصب از منابع ناشناس (اندروید ۶ و ۷)";
        }
        try {
            List<ProtectionSetupModel.TargetSource> sources = ProtectionSetupActivity.discoverAllInstallCapableSources(
                this,
                store.getAllExcludedPackages()
            );
            List<String> pkgs = new ArrayList<>();
            for (ProtectionSetupModel.TargetSource s : sources) pkgs.add(s.packageName);
            if (pkgs.isEmpty()) return "مدیریت مرورگرها و پیام‌رسان‌های مجاز به نصب";
            java.util.Map<String, ProtectionSetupModel.Status> map =
                ProtectionSetupActivity.resolveEffectiveStatuses(this, pkgs, store);
            ProtectionSetupModel.Summary sum = ProtectionSetupModel.summarize(pkgs, map);
            int done = sum.verifiedCount + sum.userConfirmedCount;
            if (done == sum.totalTargets) {
                return "✓ " + done + " از " + sum.totalTargets + " مورد بررسی‌شده بسته است";
            }
            return done + " از " + sum.totalTargets + " مورد بسته شده · برای تکمیل لمس کن";
        } catch (RuntimeException e) {
            return "مدیریت مرورگرها و پیام‌رسان‌های مجاز به نصب";
        }
    }
}
