package ir.separ.android;

import android.app.Activity;
import android.content.ActivityNotFoundException;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Intent;
import android.content.res.ColorStateList;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.Drawable;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.net.Uri;
import android.os.Build;
import android.view.Gravity;
import android.view.View;
import android.view.WindowInsets;
import android.widget.Button;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

/**
 * Modern, ultra-lightweight RTL UI system for Separ ("سپر") v1.3.0.
 * Pure native Android SDK (API 23–35), bundled Vazirmatn fonts, VectorDrawables,
 * Petroleum-Teal/White/Coral-Red palette, Auto Dark Mode, and Senior font scaling.
 */
final class UiKit {
    static int INK = Color.rgb(15, 39, 41);
    static int MUTED = Color.rgb(82, 106, 105);
    static int SURFACE = Color.rgb(244, 248, 247);
    static int CARD = Color.WHITE;
    static int GREEN = Color.rgb(11, 93, 86);
    static int GREEN_LIGHT = Color.rgb(16, 140, 126);
    static int GREEN_MINT = Color.rgb(52, 211, 153);
    static int GREEN_SOFT = Color.rgb(214, 242, 236);
    static int AMBER = Color.rgb(161, 80, 10);
    static int AMBER_BRIGHT = Color.rgb(251, 191, 36);
    static int AMBER_SOFT = Color.rgb(254, 243, 224);
    static int RED = Color.rgb(198, 40, 40);
    static int RED_SOFT = Color.rgb(253, 235, 235);
    static int BLUE = Color.rgb(2, 132, 199);
    static int BLUE_SOFT = Color.rgb(224, 242, 254);
    static int INDIGO_SOFT = Color.rgb(224, 231, 255);
    static int SLATE = Color.rgb(51, 65, 85);
    static int SLATE_SOFT = Color.rgb(233, 240, 242);
    static int BORDER = Color.rgb(221, 233, 230);
    static int HAIRLINE = Color.rgb(231, 240, 238);
    static boolean DARK_ACTIVE = false;
    static boolean SENIOR_SCALE = false;

    static final String SUPPORT_TELEGRAM_USERNAME = "SeparSupport_bot";

    private static Typeface vazirRegular;
    private static Typeface vazirBold;

    private UiKit() {}

    static boolean resolveDarkMode(Activity activity) {
        int pref = new SetupStateStore(activity).getThemeMode();
        if (pref == 1) return false;
        if (pref == 2) return true;
        int nightFlags = activity.getResources().getConfiguration().uiMode
            & android.content.res.Configuration.UI_MODE_NIGHT_MASK;
        return nightFlags == android.content.res.Configuration.UI_MODE_NIGHT_YES;
    }

    @SuppressWarnings("deprecation")
    static void applyTheme(Activity activity) {
        boolean dark = resolveDarkMode(activity);
        DARK_ACTIVE = dark;
        SENIOR_SCALE = new SetupStateStore(activity).isParentModeEnabled();
        if (dark) {
            INK = Color.rgb(235, 245, 243);
            MUTED = Color.rgb(154, 180, 177);
            SURFACE = Color.rgb(13, 24, 25);
            CARD = Color.rgb(21, 37, 39);
            GREEN = Color.rgb(20, 150, 136);
            GREEN_LIGHT = Color.rgb(45, 212, 191);
            GREEN_MINT = Color.rgb(94, 234, 212);
            GREEN_SOFT = Color.rgb(18, 54, 50);
            AMBER = Color.rgb(251, 191, 36);
            AMBER_BRIGHT = Color.rgb(252, 211, 77);
            AMBER_SOFT = Color.rgb(50, 37, 16);
            RED = Color.rgb(248, 113, 113);
            RED_SOFT = Color.rgb(56, 24, 26);
            BLUE = Color.rgb(56, 189, 248);
            BLUE_SOFT = Color.rgb(18, 43, 59);
            INDIGO_SOFT = Color.rgb(30, 37, 64);
            SLATE = Color.rgb(203, 213, 225);
            SLATE_SOFT = Color.rgb(26, 44, 46);
            BORDER = Color.rgb(37, 62, 65);
            HAIRLINE = Color.rgb(32, 54, 57);
        } else {
            INK = Color.rgb(15, 39, 41);
            MUTED = Color.rgb(82, 106, 105);
            SURFACE = Color.rgb(244, 248, 247);
            CARD = Color.WHITE;
            GREEN = Color.rgb(11, 93, 86);
            GREEN_LIGHT = Color.rgb(16, 140, 126);
            GREEN_MINT = Color.rgb(52, 211, 153);
            GREEN_SOFT = Color.rgb(214, 242, 236);
            AMBER = Color.rgb(161, 80, 10);
            AMBER_BRIGHT = Color.rgb(251, 191, 36);
            AMBER_SOFT = Color.rgb(254, 243, 224);
            RED = Color.rgb(198, 40, 40);
            RED_SOFT = Color.rgb(253, 235, 235);
            BLUE = Color.rgb(2, 132, 199);
            BLUE_SOFT = Color.rgb(224, 242, 254);
            INDIGO_SOFT = Color.rgb(224, 231, 255);
            SLATE = Color.rgb(51, 65, 85);
            SLATE_SOFT = Color.rgb(233, 240, 242);
            BORDER = Color.rgb(221, 233, 230);
            HAIRLINE = Color.rgb(231, 240, 238);
        }
        try {
            android.view.Window window = activity.getWindow();
            if (window != null) {
                window.setStatusBarColor(SURFACE);
                window.setNavigationBarColor(SURFACE);
                View decor = window.getDecorView();
                if (decor != null) {
                    int flags = decor.getSystemUiVisibility();
                    if (dark) {
                        flags &= ~View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR;
                    } else {
                        flags |= View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR;
                    }
                    decor.setSystemUiVisibility(flags);
                }
            }
        } catch (RuntimeException ignored) {
            // Non-critical window tinting
        }
    }

    static Typeface font(Activity activity, boolean bold) {
        try {
            if (bold) {
                if (vazirBold == null) {
                    vazirBold = Typeface.createFromAsset(activity.getAssets(), "fonts/Vazirmatn-Bold.ttf");
                }
                return vazirBold;
            } else {
                if (vazirRegular == null) {
                    vazirRegular = Typeface.createFromAsset(activity.getAssets(), "fonts/Vazirmatn-Regular.ttf");
                }
                return vazirRegular;
            }
        } catch (RuntimeException ignored) {
            return bold ? Typeface.DEFAULT_BOLD : Typeface.DEFAULT;
        }
    }

    /**
     * Lightweight visual protection progress bar (supports light card and dark hero modes).
     */
    static final class ProtectionMeter {
        final LinearLayout container;
        private final View fillBar;
        private final TextView captionView;
        private final Activity activity;

        ProtectionMeter(Activity activity) {
            this(activity, false);
        }

        ProtectionMeter(Activity activity, boolean onDarkHero) {
            this.activity = activity;
            this.container = column(activity);

            captionView = text(
                activity,
                "پیشرفت ایمن‌سازی: ۰٪",
                13,
                onDarkHero ? Color.rgb(236, 253, 245) : MUTED,
                true
            );
            container.addView(captionView);

            LinearLayout track = new LinearLayout(activity);
            track.setOrientation(LinearLayout.HORIZONTAL);
            track.setBackground(shape(
                activity,
                onDarkHero ? Color.argb(55, 255, 255, 255) : SLATE_SOFT,
                99
            ));
            track.setPadding(dp(activity, 2), dp(activity, 2), dp(activity, 2), dp(activity, 2));
            LinearLayout.LayoutParams trackLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                dp(activity, 12)
            );
            trackLp.topMargin = dp(activity, 7);
            container.addView(track, trackLp);

            fillBar = new View(activity);
            fillBar.setBackground(shape(activity, onDarkHero ? AMBER_BRIGHT : AMBER, 99));
            track.addView(fillBar, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.MATCH_PARENT, 0.04f));

            View emptyBar = new View(activity);
            track.addView(emptyBar, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.MATCH_PARENT, 0.96f));
        }

        void update(int percent, String caption, int fillColor) {
            int clamped = Math.max(0, Math.min(100, percent));
            captionView.setText(caption);
            fillBar.setBackground(shape(activity, fillColor, 99));
            LinearLayout track = (LinearLayout) fillBar.getParent();
            if (track != null && track.getChildCount() == 2) {
                LinearLayout.LayoutParams fillLp = (LinearLayout.LayoutParams) fillBar.getLayoutParams();
                LinearLayout.LayoutParams emptyLp = (LinearLayout.LayoutParams) track.getChildAt(1).getLayoutParams();
                fillLp.weight = clamped == 0 ? 0.04f : (clamped / 100f);
                emptyLp.weight = Math.max(0f, 1f - fillLp.weight);
                fillBar.setLayoutParams(fillLp);
                track.getChildAt(1).setLayoutParams(emptyLp);
            }
        }
    }

    static LinearLayout attachScrollRoot(Activity activity) {
        applyTheme(activity);
        ScrollView scroll = new ScrollView(activity);
        scroll.setFillViewport(true);
        scroll.setBackgroundColor(SURFACE);
        scroll.setOverScrollMode(View.OVER_SCROLL_IF_CONTENT_SCROLLS);
        scroll.setOnApplyWindowInsetsListener((view, insets) -> {
            if (Build.VERSION.SDK_INT >= 30) {
                android.graphics.Insets bars = insets.getInsets(WindowInsets.Type.systemBars());
                view.setPadding(bars.left, bars.top, bars.right, bars.bottom);
            } else {
                @SuppressWarnings("deprecation")
                int left = insets.getSystemWindowInsetLeft();
                @SuppressWarnings("deprecation")
                int top = insets.getSystemWindowInsetTop();
                @SuppressWarnings("deprecation")
                int right = insets.getSystemWindowInsetRight();
                @SuppressWarnings("deprecation")
                int bottom = insets.getSystemWindowInsetBottom();
                view.setPadding(left, top, right, bottom);
            }
            return insets;
        });
        LinearLayout column = column(activity);
        column.setLayoutDirection(View.LAYOUT_DIRECTION_RTL);
        column.setPadding(dp(activity, 16), dp(activity, 14), dp(activity, 16), dp(activity, 28));
        scroll.addView(column);
        activity.setContentView(scroll);
        return column;
    }

    static LinearLayout column(Activity activity) {
        LinearLayout view = new LinearLayout(activity);
        view.setOrientation(LinearLayout.VERTICAL);
        return view;
    }

    /**
     * Clean top navigation bar for sub-screens with compact RTL back pill and title.
     */
    static LinearLayout subHeader(final Activity activity, String title, String subtitle) {
        LinearLayout bar = new LinearLayout(activity);
        bar.setOrientation(LinearLayout.HORIZONTAL);
        bar.setGravity(Gravity.CENTER_VERTICAL);
        bar.setPadding(0, dp(activity, 2), 0, dp(activity, 10));

        LinearLayout backPill = new LinearLayout(activity);
        backPill.setOrientation(LinearLayout.HORIZONTAL);
        backPill.setGravity(Gravity.CENTER_VERTICAL);
        backPill.setPadding(dp(activity, 10), dp(activity, 8), dp(activity, 12), dp(activity, 8));
        backPill.setBackground(ripple(activity, CARD, Color.argb(30, 11, 93, 86), 99, BORDER, 1));
        backPill.setElevation(dp(activity, 1));
        backPill.setClickable(true);
        backPill.setFocusable(true);
        backPill.setContentDescription("بازگشت");
        backPill.setOnClickListener(v -> activity.finish());

        ImageView arrow = new ImageView(activity);
        try {
            arrow.setImageResource(R.drawable.ic_arrow_back_rtl);
        } catch (Throwable ignored) {
            arrow.setVisibility(View.GONE);
        }
        LinearLayout.LayoutParams arrowLp = new LinearLayout.LayoutParams(dp(activity, 18), dp(activity, 18));
        arrowLp.setMarginEnd(dp(activity, 5));
        backPill.addView(arrow, arrowLp);
        backPill.addView(text(activity, "بازگشت", 13, GREEN, true));

        LinearLayout.LayoutParams pillLp = new LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.WRAP_CONTENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        );
        pillLp.setMarginEnd(dp(activity, 12));
        bar.addView(backPill, pillLp);

        LinearLayout titleCol = column(activity);
        titleCol.addView(text(activity, title, 18, INK, true));
        if (subtitle != null && !subtitle.isEmpty()) {
            titleCol.addView(text(activity, subtitle, 12, MUTED, false));
        }
        bar.addView(titleCol, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        return bar;
    }

    /**
     * Rich 3-stop emerald flagship hero banner with translucent trust chips.
     */
    static LinearLayout heroBanner(Activity activity, String title, String subtitle, String... trustChips) {
        LinearLayout banner = column(activity);
        GradientDrawable grad = new GradientDrawable(
            GradientDrawable.Orientation.TL_BR,
            new int[]{Color.rgb(6, 78, 59), Color.rgb(15, 118, 110), Color.rgb(16, 152, 120)}
        );
        grad.setCornerRadius(dp(activity, 24));
        banner.setBackground(grad);
        banner.setElevation(dp(activity, 5));
        banner.setPadding(dp(activity, 20), dp(activity, 20), dp(activity, 20), dp(activity, 18));

        LinearLayout topRow = new LinearLayout(activity);
        topRow.setOrientation(LinearLayout.HORIZONTAL);
        topRow.setGravity(Gravity.CENTER_VERTICAL);

        ImageView logo = new ImageView(activity);
        try {
            logo.setImageResource(R.drawable.ic_separ_shield);
        } catch (Throwable ignored) {
            logo.setImageResource(R.mipmap.ic_launcher);
        }
        logo.setContentDescription("نشان سپر");
        LinearLayout.LayoutParams logoParams = new LinearLayout.LayoutParams(dp(activity, 54), dp(activity, 54));
        logoParams.setMarginEnd(dp(activity, 14));
        topRow.addView(logo, logoParams);

        LinearLayout titleCol = column(activity);
        titleCol.addView(text(activity, title, 23, Color.WHITE, true));
        TextView sub = text(activity, subtitle, 13, Color.rgb(209, 250, 229), false);
        add(activity, titleCol, sub, 2);
        topRow.addView(titleCol, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        banner.addView(topRow);

        if (trustChips != null && trustChips.length > 0) {
            LinearLayout chipRow = new LinearLayout(activity);
            chipRow.setOrientation(LinearLayout.HORIZONTAL);
            chipRow.setGravity(Gravity.CENTER_VERTICAL);
            for (int i = 0; i < trustChips.length; i++) {
                TextView chip = text(activity, trustChips[i], 11, Color.rgb(236, 253, 245), true);
                chip.setPadding(dp(activity, 10), dp(activity, 5), dp(activity, 10), dp(activity, 5));
                chip.setBackground(shape(activity, Color.argb(45, 255, 255, 255), 99));
                LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT
                );
                if (i > 0) lp.setMarginStart(dp(activity, 6));
                chipRow.addView(chip, lp);
            }
            add(activity, banner, chipRow, 14);
        }

        return banner;
    }

    /**
     * Subtle translucent glass box placed inside the hero banner.
     */
    static LinearLayout heroGlassPanel(Activity activity) {
        LinearLayout box = column(activity);
        box.setPadding(dp(activity, 14), dp(activity, 12), dp(activity, 14), dp(activity, 12));
        box.setBackground(shape(activity, Color.argb(38, 255, 255, 255), 16, Color.argb(55, 255, 255, 255), 1));
        return box;
    }

    /**
     * Compact crisp white pill CTA button designed for dark emerald surfaces.
     */
    static Button heroActionButton(Activity activity, String title) {
        Button view = baseButton(activity, title, 14);
        view.setMinHeight(dp(activity, 46));
        view.setTextColor(GREEN);
        view.setTypeface(font(activity, true));
        view.setBackground(ripple(activity, Color.WHITE, Color.argb(35, 10, 102, 84), 13, Color.TRANSPARENT, 0));
        return view;
    }

    /**
     * Modern 2x2 Dashboard Quick-Action Tile with circular icon badge and tactile ripple.
     */
    static LinearLayout quickTile(
        Activity activity,
        int iconResId,
        int iconBgColor,
        String title,
        String subtitle,
        final Runnable onClick
    ) {
        LinearLayout tile = column(activity);
        tile.setPadding(dp(activity, 14), dp(activity, 16), dp(activity, 14), dp(activity, 14));
        tile.setBackground(ripple(activity, CARD, Color.argb(26, 11, 93, 86), 20, BORDER, 1));
        tile.setElevation(dp(activity, 2));
        tile.setClickable(true);
        tile.setFocusable(true);
        tile.setOnClickListener(v -> {
            if (onClick != null) onClick.run();
        });

        ImageView icon = new ImageView(activity);
        try {
            icon.setImageResource(iconResId);
        } catch (Throwable ignored) {
            icon.setVisibility(View.GONE);
        }
        icon.setPadding(dp(activity, 11), dp(activity, 11), dp(activity, 11), dp(activity, 11));
        icon.setBackground(shape(activity, iconBgColor, 99));
        LinearLayout.LayoutParams iconLp = new LinearLayout.LayoutParams(dp(activity, 46), dp(activity, 46));
        tile.addView(icon, iconLp);

        TextView tvTitle = text(activity, title, 15, INK, true);
        tvTitle.setMaxLines(2);
        add(activity, tile, tvTitle, 12);

        TextView tvSub = text(activity, subtitle, 12, MUTED, false);
        tvSub.setMaxLines(2);
        add(activity, tile, tvSub, 4);

        return tile;
    }

    /**
     * Sleek horizontal menu row inside a unified white card (with circular icon + RTL chevron).
     */
    static LinearLayout menuRow(
        Activity activity,
        int iconResId,
        int iconBgColor,
        String title,
        String subtitle,
        final Runnable onClick
    ) {
        LinearLayout row = new LinearLayout(activity);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(dp(activity, 14), dp(activity, 14), dp(activity, 14), dp(activity, 14));
        row.setBackground(ripple(activity, CARD, Color.argb(24, 11, 93, 86), 14, Color.TRANSPARENT, 0));
        row.setClickable(true);
        row.setFocusable(true);
        row.setOnClickListener(v -> {
            if (onClick != null) onClick.run();
        });

        ImageView icon = new ImageView(activity);
        try {
            icon.setImageResource(iconResId);
        } catch (Throwable ignored) {
            icon.setVisibility(View.GONE);
        }
        icon.setPadding(dp(activity, 9), dp(activity, 9), dp(activity, 9), dp(activity, 9));
        icon.setBackground(shape(activity, iconBgColor, 14));
        LinearLayout.LayoutParams iconLp = new LinearLayout.LayoutParams(dp(activity, 42), dp(activity, 42));
        iconLp.setMarginEnd(dp(activity, 12));
        row.addView(icon, iconLp);

        LinearLayout textCol = column(activity);
        textCol.addView(text(activity, title, 15, INK, true));
        if (subtitle != null && !subtitle.isEmpty()) {
            add(activity, textCol, text(activity, subtitle, 12, MUTED, false), 2);
        }
        row.addView(textCol, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));

        ImageView chevron = new ImageView(activity);
        try {
            chevron.setImageResource(R.drawable.ic_chevron_left);
        } catch (Throwable ignored) {
            chevron.setVisibility(View.GONE);
        }
        LinearLayout.LayoutParams chevLp = new LinearLayout.LayoutParams(dp(activity, 20), dp(activity, 20));
        chevLp.setMarginStart(dp(activity, 8));
        row.addView(chevron, chevLp);

        return row;
    }

    static View hairline(Activity activity) {
        View line = new View(activity);
        line.setBackgroundColor(HAIRLINE);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            Math.max(1, dp(activity, 1))
        );
        lp.setMarginStart(dp(activity, 14));
        lp.setMarginEnd(dp(activity, 14));
        line.setLayoutParams(lp);
        return line;
    }

    static TextView sectionLabel(Activity activity, String title) {
        TextView tv = text(activity, title, 14, MUTED, true);
        tv.setPadding(dp(activity, 4), 0, dp(activity, 4), 0);
        return tv;
    }

    /**
     * Icon + Title horizontal row inside a card.
     */
    static LinearLayout cardHeader(Activity activity, int iconResId, int iconBgColor, String title, int titleColor) {
        LinearLayout row = new LinearLayout(activity);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);

        ImageView icon = new ImageView(activity);
        try {
            icon.setImageResource(iconResId);
        } catch (Throwable ignored) {
            icon.setVisibility(View.GONE);
        }
        icon.setPadding(dp(activity, 9), dp(activity, 9), dp(activity, 9), dp(activity, 9));
        icon.setBackground(shape(activity, iconBgColor, 13));
        LinearLayout.LayoutParams iconLp = new LinearLayout.LayoutParams(dp(activity, 42), dp(activity, 42));
        iconLp.setMarginEnd(dp(activity, 12));
        row.addView(icon, iconLp);

        TextView tv = text(activity, title, 17, titleColor, true);
        row.addView(tv, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));
        return row;
    }

    static LinearLayout card(Activity activity) {
        return card(activity, CARD);
    }

    static LinearLayout card(Activity activity, int backgroundColor) {
        LinearLayout view = column(activity);
        view.setPadding(dp(activity, 18), dp(activity, 16), dp(activity, 18), dp(activity, 16));
        view.setBackground(shape(activity, backgroundColor, 20, BORDER, 1));
        view.setElevation(dp(activity, 2));
        return view;
    }

    /**
     * Compact-padding white card ideal for holding grouped menuRow items.
     */
    static LinearLayout groupedCard(Activity activity) {
        LinearLayout view = column(activity);
        view.setPadding(dp(activity, 4), dp(activity, 4), dp(activity, 4), dp(activity, 4));
        view.setBackground(shape(activity, CARD, 20, BORDER, 1));
        view.setElevation(dp(activity, 2));
        return view;
    }

    static GradientDrawable shape(Activity activity, int fillColor, int radiusDp) {
        return shape(activity, fillColor, radiusDp, Color.TRANSPARENT, 0);
    }

    static GradientDrawable shape(Activity activity, int fillColor, int radiusDp, int strokeColor, int strokeDp) {
        GradientDrawable drawable = new GradientDrawable();
        drawable.setColor(fillColor);
        drawable.setCornerRadius(dp(activity, radiusDp));
        if (strokeDp > 0) {
            drawable.setStroke(dp(activity, strokeDp), strokeColor);
        }
        return drawable;
    }

    private static Drawable ripple(Activity activity, int fillColor, int rippleColor, int radiusDp, int strokeColor, int strokeDp) {
        GradientDrawable content = shape(activity, fillColor, radiusDp, strokeColor, strokeDp);
        return new RippleDrawable(ColorStateList.valueOf(rippleColor), content, null);
    }

    static TextView text(Activity activity, String value, int sizeSp, int color, boolean bold) {
        TextView view = new TextView(activity);
        view.setText(value);
        view.setTextSize(SENIOR_SCALE ? sizeSp + 2 : sizeSp);
        view.setTextColor(color);
        view.setLineSpacing(dp(activity, 4), 1f);
        view.setTypeface(font(activity, bold));
        return view;
    }

    static TextView badge(Activity activity, String value, int textColor, int bgColor) {
        TextView view = text(activity, value, 13, textColor, true);
        view.setPadding(dp(activity, 12), dp(activity, 6), dp(activity, 12), dp(activity, 6));
        view.setBackground(shape(activity, bgColor, 99));
        return view;
    }

    static Button primaryButton(Activity activity, String title) {
        Button view = baseButton(activity, title, 15);
        view.setTextColor(Color.WHITE);
        view.setTypeface(font(activity, true));
        view.setBackground(ripple(activity, GREEN, Color.argb(60, 255, 255, 255), 14, Color.TRANSPARENT, 0));
        view.setElevation(dp(activity, 2));
        return view;
    }

    static Button secondaryButton(Activity activity, String title) {
        Button view = baseButton(activity, title, 14);
        view.setTextColor(INK);
        view.setTypeface(font(activity, true));
        view.setBackground(ripple(activity, CARD, Color.argb(28, 11, 93, 86), 14, BORDER, 1));
        return view;
    }

    static Button softDangerButton(Activity activity, String title) {
        Button view = baseButton(activity, title, 15);
        view.setTextColor(RED);
        view.setTypeface(font(activity, true));
        view.setBackground(ripple(activity, RED_SOFT, Color.argb(40, 198, 40, 40), 16, Color.argb(90, 198, 40, 40), 1));
        return view;
    }

    static Button heroPillButton(Activity activity, String title) {
        Button view = baseButton(activity, title, 16);
        view.setMinHeight(dp(activity, 52));
        view.setTextColor(Color.rgb(11, 93, 86));
        view.setTypeface(font(activity, true));
        view.setBackground(ripple(activity, Color.WHITE, Color.argb(35, 11, 93, 86), 16, Color.TRANSPARENT, 0));
        view.setElevation(dp(activity, 2));
        return view;
    }

    static Drawable ripplePublic(Activity activity, int fillColor, int rippleColor, int radiusDp, int strokeColor, int strokeDp) {
        return ripple(activity, fillColor, rippleColor, radiusDp, strokeColor, strokeDp);
    }

    static Button dangerButton(Activity activity, String title) {
        Button view = baseButton(activity, title, 15);
        view.setTextColor(Color.WHITE);
        view.setTypeface(font(activity, true));
        view.setBackground(ripple(activity, RED, Color.argb(60, 255, 255, 255), 14, Color.TRANSPARENT, 0));
        view.setElevation(dp(activity, 2));
        return view;
    }

    private static Button baseButton(Activity activity, String title, int sizeSp) {
        Button view = new Button(activity);
        view.setText(title);
        view.setTextSize(sizeSp);
        view.setMinHeight(dp(activity, 50));
        view.setPadding(dp(activity, 16), dp(activity, 11), dp(activity, 16), dp(activity, 11));
        view.setGravity(Gravity.CENTER);
        view.setAllCaps(false);
        view.setStateListAnimator(null);
        return view;
    }

    static void add(Activity activity, LinearLayout parent, View child, int topDp) {
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.MATCH_PARENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        );
        params.topMargin = dp(activity, topDp);
        parent.addView(child, params);
    }

    static int dp(Activity activity, int amount) {
        return Math.round(amount * activity.getResources().getDisplayMetrics().density);
    }

    static void sharePlainText(Activity activity, String chooserTitle, String text) {
        Intent sendIntent = new Intent(Intent.ACTION_SEND);
        sendIntent.setType("text/plain");
        sendIntent.putExtra(Intent.EXTRA_TEXT, text);
        try {
            activity.startActivity(Intent.createChooser(sendIntent, chooserTitle));
        } catch (ActivityNotFoundException | SecurityException e) {
            ClipboardManager cm = activity.getSystemService(ClipboardManager.class);
            if (cm != null) {
                cm.setPrimaryClip(ClipData.newPlainText(chooserTitle, text));
            }
            Toast.makeText(activity, "متن گزارش در کلیپ‌بورد کپی شد.", Toast.LENGTH_LONG).show();
        }
    }

    static void openTelegramSupport(Activity activity) {
        Intent tgIntent = new Intent(
            Intent.ACTION_VIEW,
            Uri.parse("tg://resolve?domain=" + SUPPORT_TELEGRAM_USERNAME)
        );
        try {
            activity.startActivity(tgIntent);
            return;
        } catch (ActivityNotFoundException | SecurityException ignored) {
            // Fall through to https://t.me/
        }

        Intent webIntent = new Intent(
            Intent.ACTION_VIEW,
            Uri.parse("https://t.me/" + SUPPORT_TELEGRAM_USERNAME)
        );
        try {
            activity.startActivity(webIntent);
        } catch (ActivityNotFoundException | SecurityException e) {
            ClipboardManager cm = activity.getSystemService(ClipboardManager.class);
            if (cm != null) {
                cm.setPrimaryClip(ClipData.newPlainText("Separ Support", "@" + SUPPORT_TELEGRAM_USERNAME));
            }
            Toast.makeText(
                activity,
                "تلگرام باز نشد. آیدی @" + SUPPORT_TELEGRAM_USERNAME + " در حافظه کپی شد.",
                Toast.LENGTH_LONG
            ).show();
        }
    }
}
