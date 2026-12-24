package ir.separ.android;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;
import android.widget.Button;
import android.widget.LinearLayout;

/**
 * 30-Second Visual Guide to Real Iranian Phishing & Malware Traps ("تله‌های رایج در ایران را بشناس").
 * Includes live one-tap demonstrations that open LinkCheckActivity with real-world patterns (offline).
 */
public final class ScamExamplesActivity extends Activity {

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        LinearLayout root = UiKit.attachScrollRoot(this);
        UiKit.add(this, root, UiKit.subHeader(this, "تله‌های رایج در ایران", "آموزش ۳۰ ثانیه‌ای با تست زنده"), 0);
        UiKit.add(
            this,
            root,
            UiKit.text(
                this,
                "کلاهبردارها هر روز بهانه و آدرس سایت را عوض می‌کنند، اما روش اصلی‌شان تقریباً همیشه یکی از این ۵ حالت است:",
                14,
                UiKit.MUTED,
                false
            ),
            6
        );

        // Example 1: APK lure & fake Myket page
        addExampleCard(
            root,
            "۱. فایل نصبی به اسم «دعوت‌نامه»، «کالابرگ» یا صفحهٔ جعلی شبیه مایکت",
            "گاهی حتی از اکانت هک‌شدهٔ آشنا و فامیل در تلگرام، روبیکا یا ایتا لینک می‌آید و صفحه‌ای شبیه مایکت یا کارت عروسی یک فایل `.apk` دانلود می‌کند. با نصب آن، بدافزار پیامک‌ها و حتی عکس کارت‌های داخل گالری را می‌دزدد.",
            "امتحان این نمونه با سپر",
            "برای مشاهده دعوت‌نامه و دریافت برنامه از مایکت کلیک کنید: https://myket-dl-demo.sbs/app.apk",
            null
        );

        // Example 2: Personal mobile SMS for SANA / Tax / Post
        addExampleCard(
            root,
            "۲. پیامک ثنا، پرونده مالیاتی (توقیف حساب) یا معیشتی از موبایل شخصی",
            "ابلاغیه‌های ثنا، مالیات، کالابرگ و پست هرگز از شماره موبایل شخصی نمی‌آیند. حتی اگر روی دامنهٔ جعلی پیامک واقعی عدل ایران برایت آمد، به آدرس سایت نگاه کن (فقط adliran.ir یا tax.gov.ir رسمی است).",
            "امتحان این نمونه با سپر",
            "ابلاغیه جدید سامانه ثنا و پرونده مالیاتی ثبت شد: https://eblagh-demo.site/view",
            "09120000000"
        );

        // Example 3: Fake Shaparak / Payment gateway + charity micro-deduction
        addExampleCard(
            root,
            "۳. درگاه پرداخت جعلی شاپرک و پیامک «برداشت ریز به نام خیریه»",
            "درگاه‌های جعلی (مخصوصاً شبیه بانک ملت) پس از گرفتن اطلاعات کارت، اول مبلغ خیلی کمی به نام یک خیریه کسر می‌کنند تا موجودی را بسنجند (کسر موج) و ثانیه‌هایی بعد کل حساب را خالی می‌کنند. درگاه واقعی فقط زیرمجموعهٔ shaparak.ir است.",
            "امتحان این نمونه با سپر",
            "برای پرداخت هزینه مرسوله پستی شماره کارت و رمز پویا را وارد کنید: https://bpm-shaparak-demo.shop/info.php",
            null
        );

        // Example 4: Ads inside trusted apps/VPNs, fake deposit SMS ("حباب بانکی"), WebAPK/TapTrap & leaked-data vishing
        LinearLayout c4 = UiKit.card(this, UiKit.AMBER_SOFT);
        UiKit.add(this, c4, UiKit.text(this, "۴. پنج نکتهٔ طلایی دیگر که کمتر کسی می‌داند", 16, UiKit.INK, true), 0);
        UiKit.add(
            this,
            c4,
            UiKit.text(
                this,
                "• پیامک واریز جعلی (حباب بانکی / تتر فلش): در خریدوفروش حضوری یا دیوار، هرگز فقط به «رسید» یا «پیامک واریز» اعتماد نکن! همیشه خودت وارد همراه بانک اصلی شو و افزایش موجودی واقعی را چک کن.\n• سایت‌های جعلی با ظاهر برنامه (WebAPK) و تلهٔ کلیک نامرئی (TapTrap): اگر سایتی خواست «به صفحهٔ اصلی اضافه شود» تا شبیه اپ بانک شود، یا وسط یک بازی/برنامه ناگهان پنجرهٔ اجازهٔ دسترسی باز شد، هرگز تأیید نکن.\n• حتی تبلیغ بنری داخل اپ‌های معتبر (مثل ثبت‌نام خودرو یا وام فوری در دیوار) یا فیلترشکن‌ها می‌تواند به دانلود بدافزار برود؛ فقط از فروشگاه رسمی نصب کن.\n• اگر فایلی بعد از نصب پیام «خطا / فایل خراب است» داد، نشانهٔ امن بودن نیست — ترفند بدافزار است.\n• دانستن کد ملی یا موجودی حساب در تماس/پیامک (به‌خاطر نشت اطلاعات) نشانهٔ رسمی بودن نیست، و عکس کارت بانکی را در گالری نگه ندار.",
                14,
                UiKit.INK,
                false
            ),
            6
        );
        UiKit.add(this, root, c4, 12);

        // Example 5: Dec 2026 MALVORA lures + Off-Mode SMS exfiltration
        addExampleCard(
            root,
            "۵. موج جدید آذر/دی ۱۴۰۵: آگهی ترحیم، مدارک گم‌شده، قبض گاز و سرقت پیامک بدون اینترنت!",
            "بدافزارهای فارسی جدید (مثل Velora و Zirex) با بهانه‌های عاطفی یا اداری مثل «آگهی ترحیم / اعلامیه دفن»، «مدارک گم‌شده»، «کارنامه ماهانه»، «قبض گاز»، «خدمات شاد» یا «رفع فیلتری روبیکا» پخش می‌شوند. حتی اگر اینترنت یا وای‌فای را خاموش کنی، در حالت Off-Mode پیامک رمز پویا را با SMS معمولی برای هکر می‌فرستند — پس در خطر حتماً «حالت هواپیما» را روشن کن! (منبع: MALVORA / Webamooz)",
            "امتحان این نمونه با سپر",
            "آگهی ترحیم و اعلامیه دفن منتشر شد، فایل را از این لینک ببینید: https://tarhim-demo.example.invalid/app.apk",
            null
        );

        Button back = UiKit.secondaryButton(this, "بازگشت به صفحهٔ اصلی");
        back.setOnClickListener(v -> finish());
        UiKit.add(this, root, back, 16);
    }

    private void addExampleCard(
        LinearLayout root,
        String title,
        String desc,
        String demoBtnTitle,
        final String sampleText,
        final String sampleSender
    ) {
        LinearLayout card = UiKit.card(this);
        UiKit.add(this, card, UiKit.text(this, title, 16, UiKit.INK, true), 0);
        UiKit.add(this, card, UiKit.text(this, desc, 14, UiKit.MUTED, false), 6);
        Button tryBtn = UiKit.secondaryButton(this, demoBtnTitle);
        tryBtn.setOnClickListener(v -> {
            Intent i = new Intent(this, LinkCheckActivity.class);
            i.putExtra(LinkCheckActivity.EXTRA_PREFILL_TEXT, sampleText);
            if (sampleSender != null) {
                i.putExtra(LinkCheckActivity.EXTRA_PREFILL_SENDER, sampleSender);
            }
            startActivity(i);
        });
        UiKit.add(this, card, tryBtn, 10);
        UiKit.add(this, root, card, 12);
    }
}
