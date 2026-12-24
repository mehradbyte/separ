package ir.separ.android.core;

import java.net.IDN;
import java.net.URI;
import java.net.URLDecoder;
import java.text.Normalizer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Pure-Java offline link and message analyzer ("بررسی با سپر").
 * Compatible with Android API 23+ (no Java 9+ / API 24+ stdlib requirements).
 *
 * Includes:
 * - Offline threat list matching with explicit source & date.
 * - Lure-agnostic behavioral rules (APK links, official service mismatch, raw IP, '@' spoofing,
 *   Punycode, URL shorteners, plain HTTP in sensitive context, high-abuse TLDs).
 * - Optional personal Iranian mobile sender check (09xx...) for messages claiming official services/banking.
 */
public final class LinkAnalyzer {

    public enum Verdict {
        KNOWN_DANGER("خطر شناخته‌شده"),
        REVIEW_SIGNS("نشانه برای بررسی"),
        UNVERIFIED("تأیید نشده");

        public final String labelFa;

        Verdict(String labelFa) {
            this.labelFa = labelFa;
        }
    }

    public static final class Evidence {
        public final String titleFa;
        public final String detailFa;
        public final int weight;
        public final String source;

        public Evidence(String titleFa, String detailFa, int weight, String source) {
            this.titleFa = titleFa;
            this.detailFa = detailFa;
            this.weight = weight;
            this.source = source;
        }
    }

    public static final class Result {
        public final Verdict verdict;
        public final List<String> extractedUrls;
        public final List<Evidence> evidence;
        public final String whatHappenedFa;
        public final String safeNextStepFa;
        public final VerifiedServices.Service officialService;
        public final String threatListVersion;
        public final String threatListDate;

        public Result(
            Verdict verdict,
            List<String> extractedUrls,
            List<Evidence> evidence,
            String whatHappenedFa,
            String safeNextStepFa,
            VerifiedServices.Service officialService,
            String threatListVersion,
            String threatListDate
        ) {
            this.verdict = verdict;
            this.extractedUrls = Collections.unmodifiableList(new ArrayList<>(extractedUrls));
            this.evidence = Collections.unmodifiableList(new ArrayList<>(evidence));
            this.whatHappenedFa = whatHappenedFa;
            this.safeNextStepFa = safeNextStepFa;
            this.officialService = officialService;
            this.threatListVersion = threatListVersion;
            this.threatListDate = threatListDate;
        }
    }

    private static final Pattern URL_PATTERN = Pattern.compile(
        "(?i)(?:https?://[^\\s<>\"'\\u200c\\u200f\\u202a-\\u202e]+|" +
        "(?:\\d{1,3}\\.){3}\\d{1,3}(?::\\d{2,5})?/[^\\s<>\"'\\u200c\\u200f]*|" +
        "(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+(?:ir|com|net|org|shop|site|click|online|xyz|top|info|app|dev|gle|co|io|me|link|tk|ml|ga|cf|gq|pro|vip|store|club|live|icu|cc|tv|in|ru|uk|de|fr|buzz|cfd|sbs|work|cam|pw|fun|rest|space|lol|cyou|forum|lifestyle|food|yachts|yt|tr|skin|lat|help|st|ca|my|ro)(?::\\d{2,5})?(?:/[^\\s<>\"'\\u200c\\u200f]*)?)"
    );

    private static final Pattern CALL_FORWARDING_CODE_PATTERN = Pattern.compile(
        "(?i)(?:tel:|\\b|(?<=\\s)|^)(?:\\*\\*?21\\*|\\*\\*?61\\*|\\*\\*?62\\*|\\*\\*?67\\*)[+0-9*#]{4,}"
    );

    private static final Pattern ANDROID_INTENT_URI_PATTERN = Pattern.compile(
        "(?i)\\bintent://[^\\s<>\"']+"
    );

    private static final Pattern REDIRECT_PARAM_PATTERN = Pattern.compile(
        "(?i)(?:^|[?&])(?:url|redirect|redirect_url|redirect_uri|next|target|continue|dest|destination|goto|q|to)=([^&#]+)"
    );

    private static final List<String> FREE_CLOUD_HOST_SUFFIXES = Arrays.asList(
        "pages.dev", "workers.dev", "vercel.app", "netlify.app", "web.app", "firebaseapp.com",
        "github.io", "onrender.com", "sites.google.com", "forms.gle", "storage.googleapis.com",
        "edgeone.dev", "freehost.io"
    );

    private static final List<String> EPHEMERAL_TUNNEL_SUFFIXES = Arrays.asList(
        "trycloudflare.com", "ngrok-free.app", "ngrok.io", "loca.lt"
    );

    private static final List<String> TELEGRAM_MINIAPP_LURE_KEYWORDS = Arrays.asList(
        "استارز", "پرمیوم", "پریمیوم", "گیفت", "هدیه", "ایردراپ", "رایگان", "تایید اکانت", "تأیید اکانت",
        "احراز هویت", "ورود به تلگرام", "stars", "premium", "gift", "airdrop", "verify"
    );

    private static final Pattern IPV4_PATTERN = Pattern.compile("^(?:\\d{1,3}\\.){3}\\d{1,3}$");

    private static final Pattern IRAN_PERSONAL_MOBILE = Pattern.compile(
        "^(?:\\+98|0098|0)?9\\d{9}$"
    );

    private static final Pattern DOUBLE_EXT_DISGUISED_PATTERN = Pattern.compile(
        "(?i)\\.(?:mp4|mov|mkv|avi|webm|3gp|jpg|jpeg|png|gif|pdf|doc|docx|xls|xlsx)\\.(?:apk|xapk|apks|lnk|exe|scr|msi|bat|cmd|ps1|vbs|js)(?:[?#]|$)"
    );

    private static final Pattern DANGEROUS_SHORTCUT_EXEC_PATTERN = Pattern.compile(
        "(?i)\\.(?:lnk|exe|scr|msi|bat|cmd|ps1)(?:[?#]|$)"
    );

    private static final List<String> VIDEO_LURE_KEYWORDS = Arrays.asList(
        "ویدیو", "ویدئو", "کلیپ", "فیلم"
    );

    private static final Set<String> URL_SHORTENERS = Collections.unmodifiableSet(new LinkedHashSet<>(Arrays.asList(
        "bit.ly", "tinyurl.com", "t.co", "goo.gl", "cutt.ly", "is.gd", "rb.gy", "shorturl.at",
        "yun.ir", "b2n.ir", "zil.ink", "zaya.io", "s.id", "rebrand.ly", "ow.ly",
        "plnk.ir", "rizy.ir", "opizo.com", "l1l.ir", "1da.ir", "t.ly", "tiny.cc", "v.gd", "kutt.it"
    )));

    private static final Pattern VELORA_OFFMODE_SMS_PATTERN = Pattern.compile(
        "(?s)(?:\\uA730:|\\bꜰ:).*?(?:\\uA731:|\\bꜱ:)"
    );

    private static final Pattern OPERATOR_SMS_CMD_PATTERN = Pattern.compile(
        "(?i)(?:^|\\s)(?:[2-9A-HJ-NP-Z]{5}\\s+)?(?:vpndomain\\s+[a-z0-9.-]+\\.[a-z]{2,}|offmodeoff|banksms\\b|cardnumbers\\b|offmode\\s+(?:on|off|\\+98|09))"
    );

    private static final List<String> SOCIAL_LURE_KEYWORDS = Arrays.asList(
        "آگهی ترحیم", "اگهی ترحیم", "اطلاعیه دفن", "تشییع جنازه", "اعلامیه دفن",
        "مجلس ختم", "مراسم سوگواری", "مراسم عزاداری", "کارنامه ماهانه", "کارت دعوت تولد",
        "دعوت شدگان عروسی", "مهمانان عروسی", "اوت نفوذ شاد", "استخدامی شرکت نفت",
        "استخدامی بانک", "گاز ملی",
        "مدارک گم‌شده", "مدارک گم شده", "کارت عروسی", "کارت پستال", "دعوتنامه", "دعوت نامه",
        "رفع فیلتری روبیکا", "خدمات شاد", "مداحی"
    );

    private static final List<String> INSTALL_CUE_KEYWORDS = Arrays.asList(
        "نصب", "دانلود", "اپلیکیشن", "برنامه را نصب", "فایل نصبی", "نسخه جدید", "بروزرسانی",
        "به‌روزرسانی", "apk", "install", "download", "دعوت نامه", "دعوتنامه", "کارت عروسی",
        "عکس یادگاری", "یادگاری", "آلبوم", "خاطرات", "دوستیابی", "صیغه", "فیلترشکن", "اتوکلیکر",
        "استخدامی", "فرم استخدام", "اسکین لینکی", "فعالسازی اسکین", "فعال‌سازی اسکین",
        "پت یار", "پت‌یار", "واگذاری سگ", "واگذاری گربه", "سرپرست مسئولیت", "واگذاری تراکتور",
        "ماشین آلات کشاورزی", "ماشین‌آلات کشاورزی",
        "آگهی ترحیم", "اگهی ترحیم", "اطلاعیه دفن", "تشییع جنازه", "اعلامیه دفن",
        "مجلس ختم", "مراسم سوگواری", "مراسم عزاداری", "کارنامه ماهانه", "کارت دعوت تولد",
        "دعوت شدگان عروسی", "مهمانان عروسی", "اوت نفوذ شاد", "استخدامی شرکت نفت",
        "استخدامی بانک", "گاز ملی",
        "مدارک گم‌شده", "مدارک گم شده", "کارت پستال", "مداحی",
        "رفع فیلتری روبیکا", "خدمات شاد", "بخشنامه", "مشاهده پرینت"
    );

    private static final List<String> CREDENTIAL_BANK_KEYWORDS = Arrays.asList(
        "رمز پویا", "رمز دوم", "کد پیامک", "کد تایید", "کد تأیید", "کد ورود", "شماره کارت", "cvv2",
        "تاریخ انقضا", "اطلاعات بانکی", "واریز", "پرداخت هزینه", "مسدود", "حساب بانکی", "حساب تجاری",
        "یارانه", "وام", "وام من", "وام فوری", "سهام عدالت", "جریمه", "استعلام", "ابلاغیه", "کسر موج",
        "کالابرگ", "معیشتی", "دهک", "توقیف حساب", "پرونده مالیاتی", "اخطار مالیاتی", "رسیدگی مالیاتی",
        "فیلترشکن را قطع", "اپ باران", "ثبت نام خودرو", "آسان خودرو", "ویپاد", "اعتبار تارا",
        "کیف پول تارا", "پشتیبانی بانک", "غیرفعال شدن کارت", "غیرفعال نشود", "غیر فعال شدن کارت",
        "غیر فعال نشود", "اسنپ‌پی", "اسنپ پی", "اعتبار اسنپ", "اعتبار ترب", "ترب‌پی", "ترب پی",
        "دیجی‌پی", "دیجی پی", "نوبیتکس", "رمزینکس", "والکس", "صرافی تبدیل", "کیف پول ارز", "تتر",
        "بسته حمایتی", "بسته معیشتی", "کمک هزینه", "کمک‌هزینه", "اینترنت رایگان", "قرعه کشی",
        "قرعه‌کشی", "جایزه نقدی", "شب یلدا", "هدیه یلدا", "عیدی", "کیوبانک", "بلو جونیور", "بلوجونیور",
        "قبض گاز", "گاز ملی", "بیت‌پین", "بیت پین", "تترلند", "اکسکوینو", "trustwallet", "tronlink"
    );

    private static final Set<String> HIGH_ABUSE_TLDS = Collections.unmodifiableSet(new LinkedHashSet<>(Arrays.asList(
        "shop", "site", "click", "xyz", "top", "online", "icu", "vip", "tk", "ml", "ga", "cf", "gq",
        "live", "pro", "buzz", "cfd", "sbs", "work", "cam", "pw", "fun", "rest", "store",
        "space", "lol", "cyou", "forum", "lifestyle", "food", "yachts",
        "cc", "yt", "skin", "lat", "help"
    )));

    /**
     * Brand tokens commonly spoofed inside unofficial Iranian phishing domains
     * (e.g., bpm-shaparak-pay.shop, myket-dl.sbs, sana-adliran.site, behpardakht-ir.xyz).
     */
    private static final List<String> SPOOFED_DOMAIN_BRAND_TOKENS = Arrays.asList(
        "shaparak", "behpardakht", "sadadpsp", "adliran", "eblagh", "bankmellat",
        "bankmelli", "banksepah", "tejaratbank", "saderat", "zarinpal", "blubank",
        "wepod", "tara360", "pasargad", "snapppay", "torob",
        "nobitex", "ramzinex", "tabdeal", "wallex",
        "rahvar120", "epolice", "digikala", "mygov", "sana-ir", "sana-", "-sana",
        "myket", "cafebazaar", "divar", "ikco", "kalabarg", "postbank", "mehreiran",
        "digipay", "asanpardakht"
    );

    /**
     * PHP phishing kit script paths observed in Iranian fake Shaparak / "کسر موج" panels.
     */
    private static final List<String> FAKE_GATEWAY_PATH_PATTERNS = Arrays.asList(
        "/info.php", "/shaparak.php", "/mellat.php", "/sadad.php", "/sep.php", "/pay.php", "/payment.php",
        "/bank.php", "/download.php", "/received.php", "/getsettings", "/gateway",
        "/recive.php", "/file2.php", "/botup/", "/s/form.php", "/mehr/rat.html",
        "/iran_khoodro/", "/seepah/", "/ports/", "/cmd_router", "/dm.txt"
    );

    private static final List<String> SPOOFED_PATH_BRAND_PATTERNS = Arrays.asList(
        "/shaparak", "/behpardakht", "/adliran", "/eblagh", "/kalabarg", "/sana/", "/myket", "/mellat", "/sadad"
    );

    private LinkAnalyzer() {}

    public static Result analyze(String rawInput, OfflineThreatList threatList) {
        return analyze(rawInput, null, threatList);
    }

    public static Result analyze(String rawInput, String optionalSenderNumber, OfflineThreatList threatList) {
        OfflineThreatList list = threatList != null ? threatList : OfflineThreatList.bundledDefault();
        String input = rawInput == null ? "" : rawInput.trim();

        if (input.isEmpty()) {
            return new Result(
                Verdict.UNVERIFIED,
                Collections.<String>emptyList(),
                Collections.<Evidence>emptyList(),
                "متن یا لینکی برای بررسی وارد نشده است.",
                "لینک یا متن پیام را وارد کن یا از منوی اشتراک‌گذاری گزینهٔ «بررسی با سپر» را بزن.",
                null,
                list.version,
                list.updatedAtIso
            );
        }

        String normalizedText = normalizePersian(input);
        List<String> urls = extractUrls(input);
        if (urls.isEmpty()) {
            // Also extract URLs after NFKC normalization in case the URL itself used fancy Unicode fonts
            urls = extractUrls(normalizedText);
        }
        List<Evidence> evidence = new ArrayList<>();
        boolean hasKnownDanger = false;
        int totalWeight = 0;

        VerifiedServices.Service mentionedService = VerifiedServices.findMentionedService(normalizedText);
        boolean hasCredentialCue = containsAny(normalizedText, CREDENTIAL_BANK_KEYWORDS);
        boolean hasSocialLureCue = containsAny(normalizedText, SOCIAL_LURE_KEYWORDS);
        boolean hasInstallCue = containsAny(normalizedText, INSTALL_CUE_KEYWORDS);
        boolean hasVideoLureCue = containsAny(normalizedText, VIDEO_LURE_KEYWORDS);
        boolean hasTelegramLureCue = containsAny(normalizedText, TELEGRAM_MINIAPP_LURE_KEYWORDS);
        boolean hasApkTextRef = normalizedText.toLowerCase(Locale.ROOT).contains(".apk");

        // 1. Call-forwarding USSD / tel:*21* hijacking check (works even without any web URL!)
        if (CALL_FORWARDING_CODE_PATTERN.matcher(normalizedText).find()) {
            totalWeight += 65;
            evidence.add(new Evidence(
                "کد دایورت (انتقال) تماس در پیام (*21* / **62*)",
                "این کد دستوری تماس‌های ورودی شما (از جمله تماس صوتی رمز پویا و کدهای امنیتی) را روی شمارهٔ فرد دیگری دایورت می‌کند. هرگز آن را شماره‌گیری نکن!",
                65,
                "قاعدهٔ رفتاری: کد دایورت تماس"
            ));
        }

        // 1b. Velora Off-Mode SMS exfiltration format (ꜰ: / ꜱ:) & operator SMS C2 commands
        if (VELORA_OFFMODE_SMS_PATTERN.matcher(input).find()) {
            totalWeight += 70;
            evidence.add(new Evidence(
                "الگوی سرقت پیامک در حالت آفلاین (Off-Mode SMS)",
                "ساختار «ꜰ: / ꜱ:» دقیقاً قالب فوروارد خودکار پیامک‌های بانکی در بدافزار Velora/Vision هنگام قطع اینترنت است! فوراً حالت هواپیما را روشن کن و پیامک‌های ارسالی و برنامه‌های تازه‌نصب‌شده را بررسی کن.",
                70,
                MalvoraThreatFeed.ATTRIBUTION
            ));
        }
        if (OPERATOR_SMS_CMD_PATTERN.matcher(normalizedText).find()) {
            totalWeight += 60;
            evidence.add(new Evidence(
                "الگوی فرمان پیامکی کنترل بدافزار (SMS C2 / vpndomain)",
                "این متن شبیه فرمان پیامکی هکر برای تغییر سرور یا کنترل از راه دور بدافزارهای Velora/Zirex است.",
                60,
                MalvoraThreatFeed.ATTRIBUTION
            ));
        }

        // 1c. Known scammer TRON/TON crypto wallet addresses (MALVORA / Webamooz)
        String walletHit = MalvoraThreatFeed.matchCryptoWallet(input);
        if (walletHit != null) {
            hasKnownDanger = true;
            totalWeight += 100;
            evidence.add(new Evidence(
                "کیف پول رمزارز ثبت‌شده در شبکهٔ کلاهبرداری (" + walletHit.substring(0, walletHit.indexOf(':')) + ")",
                "این آدرس کیف پول در فهرست آدرس‌های مرتبط با بات‌های فروش پنل بدافزار یا کلاهبرداری کارت بانکی ثبت شده است. هرگز وجهی واریز نکن.",
                100,
                MalvoraThreatFeed.ATTRIBUTION
            ));
        }

        // 2. Android intent:// deep-link URI check
        if (ANDROID_INTENT_URI_PATTERN.matcher(input).find()) {
            totalWeight += 50;
            evidence.add(new Evidence(
                "لینک مستقیم سیستمی اندروید (intent://)",
                "لینک‌های intent:// می‌توانند بدون هشدار عادی، صفحات پنهان یا برنامه‌های خاص را روی گوشی باز کنند و در فیشینگ موبایل سوءاستفاده می‌شوند.",
                50,
                "قاعدهٔ رفتاری: لینک سیستمی intent://"
            ));
        }

        // 3. Unwrap Open Redirect query parameters (?url=https://evil...) into the URL scan list
        Set<String> expandedUrls = new LinkedHashSet<>(urls);
        for (String u : urls) {
            ParsedUrl outer = parseUrl(u);
            if (outer == null || outer.host.isEmpty()) continue;
            List<String> nested = extractRedirectTargets(outer.pathAndQuery);
            for (String targetUrl : nested) {
                ParsedUrl inner = parseUrl(targetUrl);
                if (inner != null && !inner.host.isEmpty() && !sameRootDomain(outer.host, inner.host)) {
                    totalWeight += 35;
                    evidence.add(new Evidence(
                        "مقصد پنهان در ریدایرکت باز (" + outer.host + " ← " + inner.host + ")",
                        "این لینک ابتدا با دامنهٔ «" + outer.host + "» شروع می‌شود، اما در واقع شما را به دامنهٔ خارجی «"
                            + inner.host + "» هدایت می‌کند (ترفند Open Redirect).",
                        35,
                        "قاعدهٔ رفتاری: ریدایرکت باز (Open Redirect)"
                    ));
                    expandedUrls.add(targetUrl);
                }
            }
        }
        urls = new ArrayList<>(expandedUrls);

        // Dynamic SMS font/character obfuscation check (fancy Unicode fonts, Kashida stuffing, ZWSP)
        if (hasTextFontObfuscation(input) && (!urls.isEmpty() || mentionedService != null || hasCredentialCue || hasInstallCue)) {
            totalWeight += 35;
            evidence.add(new Evidence(
                "استفاده از فونت غیرعادی یا کاراکتر مخفی برای دور زدن فیلتر پیامک",
                "در متن این پیام از فونت‌های فانتزی، خط کشیده (ـ) یا کاراکترهای نامرئی استفاده شده است؛ ترفند رایج فیشرها برای عبور از فیلتر پیامک‌های کلاهبرداری.",
                35,
                "قاعدهٔ رفتاری: دستکاری فونت و نویسه در متن"
            ));
        }

        // Personal mobile number sender check (very common in Iranian SANA/Post/Bank SMS phishing)
        if (isPersonalIranMobile(optionalSenderNumber) && (mentionedService != null || hasCredentialCue || !urls.isEmpty())) {
            totalWeight += 45;
            evidence.add(new Evidence(
                "ارسال از شماره موبایل شخصی به‌جای سرشمارهٔ رسمی",
                "این پیام از یک شماره موبایل شخصی ارسال شده است. ابلاغیه‌های ثنا، پیامک‌های رسمی پست، بانک‌ها و نهادهای دولتی از شماره موبایل شخصی ارسال نمی‌شوند.",
                45,
                "قاعدهٔ رفتاری: بررسی شمارهٔ فرستنده"
            ));
        }

        boolean anyUrlMatchesMentionedService = false;
        boolean anyUrlMismatchesMentionedService = false;
        VerifiedServices.Service matchedOfficialOwner = null;

        for (String url : urls) {
            ParsedUrl parsed = parseUrl(url);
            if (parsed == null || parsed.host.isEmpty()) continue;

            OfflineThreatList.Indicator hit = list.matchDomain(parsed.host);
            if (hit != null) {
                hasKnownDanger = true;
                totalWeight += 100;
                evidence.add(new Evidence(
                    "تطبیق با فهرست خطر آفلاین (" + parsed.host + ")",
                    hit.noteFa,
                    100,
                    hit.source
                ));
            } else {
                String ipHit = MalvoraThreatFeed.matchMaliciousIp(parsed.host);
                if (ipHit != null) {
                    hasKnownDanger = true;
                    totalWeight += 100;
                    evidence.add(new Evidence(
                        "تطبیق آدرس IP با فهرست سرورهای بدافزار (" + parsed.host + ")",
                        ipHit,
                        100,
                        MalvoraThreatFeed.ATTRIBUTION
                    ));
                }
            }

            String lowerPath = parsed.pathAndQuery.toLowerCase(Locale.ROOT);
            if (DOUBLE_EXT_DISGUISED_PATTERN.matcher(lowerPath).find()) {
                totalWeight += 65;
                evidence.add(new Evidence(
                    "فایل خطرناک با ظاهر ویدیو یا سند (پسوند دوتایی فریبنده)",
                    "آدرس «" + parsed.host + "» ظاهراً شبیه ویدیو یا عکس/سند است، اما پسوند واقعی آن فایل اجرایی یا نصبی خطرناک (.apk / .lnk / .exe) است. این روش در کمپین‌های جاسوس‌افزاری با طعم ویدیوی خبری رایج است.",
                    65,
                    "قاعدهٔ رفتاری: جعل پسوند دوتایی ویدیو/سند"
                ));
            } else if (lowerPath.endsWith(".apk") || lowerPath.contains(".apk?") || lowerPath.contains("/apk/")
                || lowerPath.endsWith(".xapk") || lowerPath.endsWith(".apks")) {
                totalWeight += 60;
                evidence.add(new Evidence(
                    "لینک مستقیم فایل نصبی اندروید (APK)",
                    "آدرس «" + parsed.host + "» به فایل نصبی برنامه اشاره دارد. نصب برنامه از داخل پیام یا لینک یکی از رایج‌ترین راه‌های آلودگی گوشی است.",
                    60,
                    "قاعدهٔ رفتاری: فایل نصبی در لینک"
                ));
            } else if (DANGEROUS_SHORTCUT_EXEC_PATTERN.matcher(lowerPath).find()) {
                totalWeight += 55;
                evidence.add(new Evidence(
                    "لینک فایل میان‌بر یا اجرایی خطرناک (.lnk / .exe)",
                    "آدرس «" + parsed.host + "» به یک فایل اجرایی یا میان‌بر (مثل .lnk) اشاره دارد که مهاجمان برای پنهان کردن جاسوس‌افزار پشت ظاهر ویدیو استفاده می‌کنند.",
                    55,
                    "قاعدهٔ رفتاری: فایل اجرایی یا میان‌بر در لینک"
                ));
            } else if ((lowerPath.endsWith(".zip") || lowerPath.contains(".zip?")
                || lowerPath.endsWith(".rar") || lowerPath.contains(".rar?")
                || lowerPath.endsWith(".7z"))
                && (hasInstallCue || hasCredentialCue || hasVideoLureCue || HIGH_ABUSE_TLDS.contains(extractTld(parsed.host)))) {
                totalWeight += 45;
                evidence.add(new Evidence(
                    "لینک فایل فشرده مشکوک (ZIP / RAR)",
                    "مهاجمان گاهی بدافزار (APK یا فایل .lnk با ظاهر ویدیو) را داخل فایل فشرده قرار می‌دهند تا از فیلتر پیام‌رسان‌ها عبور کند.",
                    45,
                    "قاعدهٔ رفتاری: فایل فشرده در بافت مشکوک"
                ));
            } else if (lowerPath.endsWith(".svg") || lowerPath.contains(".svg?")) {
                totalWeight += 45;
                evidence.add(new Evidence(
                    "لینک فایل SVG مشکوک (فیشینگ با ظاهر تصویر)",
                    "فایل‌های SVG ظاهراً شبیه تصویر یا فاکتور هستند، اما می‌توانند کد جاوااسکریپت و صفحهٔ ورود جعلی در مرورگر اجرا کنند.",
                    45,
                    "قاعدهٔ رفتاری: فایل SVG در لینک"
                ));
            } else if ((lowerPath.endsWith(".html") || lowerPath.contains(".html?")
                || lowerPath.endsWith(".htm") || lowerPath.contains(".htm?"))
                && (hasCredentialCue || hasInstallCue || mentionedService != null
                    || HIGH_ABUSE_TLDS.contains(extractTld(parsed.host))
                    || isFreeCloudHost(parsed.host, lowerPath)
                    || isEphemeralTunnelHost(parsed.host))) {
                totalWeight += 40;
                evidence.add(new Evidence(
                    "فایل HTML در بافت مشکوک (HTML Smuggling)",
                    "فیشرها از فایل‌های HTML برای ساخت فرم‌های ورود جعلی و عبور از فیلترهای امنیتی استفاده می‌کنند.",
                    40,
                    "قاعدهٔ رفتاری: فایل HTML در بافت مشکوک"
                ));
            }

            if (parsed.hasUserInfo) {
                totalWeight += 50;
                evidence.add(new Evidence(
                    "نشانهٔ فریب در ساختار آدرس (@)",
                    "در این لینک از علامت @ برای پنهان کردن مقصد واقعی («" + parsed.host + "») استفاده شده است.",
                    50,
                    "قاعدهٔ رفتاری: ساختار فریبندهٔ آدرس"
                ));
            }

            if (IPV4_PATTERN.matcher(parsed.host).matches()) {
                totalWeight += 45;
                evidence.add(new Evidence(
                    "استفاده از آدرس عددی (IP) به‌جای دامنهٔ رسمی",
                    "سرویس‌های معتبر بانکی و دولتی به‌جای دامنهٔ رسمی از آدرس عددی مثل «" + parsed.host + "» استفاده نمی‌کنند.",
                    45,
                    "قاعدهٔ رفتاری: میزبان IP مستقیم"
                ));
                if (lowerPath.contains("/download") || lowerPath.startsWith("/d/")) {
                    totalWeight += 35;
                    evidence.add(new Evidence(
                        "مسیر دانلود مستقیم فایل روی آدرس عددی (IP)",
                        "الگوی شناخته‌شدهٔ صفحات فیشینگ (مانند دولت من جعلی) برای دانلود مستقیم بدافزار بدون نمایش پسوند .apk در آدرس.",
                        35,
                        "قاعدهٔ رفتاری: دانلود مستقیم روی IP خام"
                    ));
                }
            }

            if (parsed.host.contains("xn--") || parsed.hadNonAsciiHost) {
                totalWeight += 40;
                evidence.add(new Evidence(
                    "نویسه‌های غیرعادی یا شبیه‌سازی‌شده در نام دامنه",
                    "دامنه دارای نویسه‌های بین‌المللی/کدگذاری‌شده (Punycode) است که گاهی برای شبیه‌سازی آدرس‌های معتبر به کار می‌رود.",
                    40,
                    "قاعدهٔ رفتاری: بررسی نویسه‌های دامنه"
                ));
            }

            if (isShortener(parsed.host)) {
                totalWeight += 30;
                evidence.add(new Evidence(
                    "لینک کوتاه‌شده (" + parsed.host + ")",
                    "مقصد واقعی این لینک پنهان است و بدون باز کردن آن قابل مشاهده نیست.",
                    30,
                    "قاعدهٔ رفتاری: کوتاه‌کنندهٔ لینک"
                ));
            }

            VerifiedServices.Service owner = VerifiedServices.findOwnerByHost(parsed.host);
            if (owner != null) {
                matchedOfficialOwner = owner;
            }
            if (mentionedService != null) {
                if (mentionedService.matchesDomain(parsed.host)) {
                    anyUrlMatchesMentionedService = true;
                } else {
                    anyUrlMismatchesMentionedService = true;
                    totalWeight += 55;
                    evidence.add(new Evidence(
                        "ناسازگاری دامنه با سرویس ادعاشده (" + mentionedService.displayNameFa + ")",
                        "پیام به «" + mentionedService.displayNameFa + "» اشاره دارد، اما دامنهٔ لینک («" + parsed.host
                            + "») با دامنهٔ رسمی آن (" + joinDomains(mentionedService.officialDomains) + ") همخوانی ندارد.",
                        55,
                        "قاعدهٔ رفتاری: مقایسه با فهرست دامنه‌های رسمی"
                    ));
                }
            }

            if (owner == null && !anyUrlMismatchesMentionedService) {
                String spoofedBrand = findSpoofedBrandInHost(parsed.host);
                if (spoofedBrand != null) {
                    totalWeight += 55;
                    evidence.add(new Evidence(
                        "شبیه‌سازی نام سرویس رسمی در دامنهٔ غیررسمی (" + spoofedBrand + ")",
                        "نام دامنهٔ «" + parsed.host + "» شامل کلمهٔ «" + spoofedBrand
                            + "» است اما جزو دامنه‌های رسمی آن سرویس نیست. درگاه‌های پرداخت واقعی ایران فقط زیرمجموعهٔ «shaparak.ir» هستند.",
                        55,
                        "قاعدهٔ رفتاری: جعل برند در نام دامنه"
                    ));
                }
            }

            if (owner == null && (containsAny(lowerPath, FAKE_GATEWAY_PATH_PATTERNS)
                || (lowerPath.contains("/data/") && lowerPath.contains("/rat/")))) {
                totalWeight += 35;
                evidence.add(new Evidence(
                    "مسیر مشکوک درگاه پرداخت جعلی در آدرس",
                    "مسیر فایل PHP در دامنهٔ غیررسمی «" + parsed.host
                        + "» شبیه الگوی پنل‌های فیشینگ درگاه بانکی است. هرگز شماره کارت و رمز پویا وارد نکن.",
                    35,
                    "قاعدهٔ رفتاری: الگوی درگاه جعلی PHP"
                ));
            }

            if (owner == null && !anyUrlMismatchesMentionedService && containsAny(lowerPath, SPOOFED_PATH_BRAND_PATTERNS)) {
                totalWeight += 40;
                evidence.add(new Evidence(
                    "شبیه‌سازی مسیر سرویس رسمی روی دامنهٔ غیررسمی",
                    "مسیر این آدرس روی دامنهٔ غیررسمی «" + parsed.host
                        + "» از نام سرویس‌های بانکی یا دولتی (مثل شاپرک، ثنا یا کالابرگ) استفاده کرده است.",
                    40,
                    "قاعدهٔ رفتاری: جعل برند در مسیر آدرس"
                ));
            }

            if (("t.me".equals(parsed.host) || "telegram.me".equals(parsed.host)) && (hasInstallCue || hasApkTextRef)) {
                totalWeight += 30;
                evidence.add(new Evidence(
                    "دعوت به دریافت/نصب فایل از لینک تلگرام",
                    "بسیاری از بدافزارهای بانکی (دعوت‌نامه، ابلاغیه یا وام جعلی) از طریق کانال یا ربات تلگرام پخش می‌شوند. هرگز فایل APK داخل تلگرام را نصب نکن.",
                    30,
                    "قاعدهٔ رفتاری: لینک تلگرام + دعوت به نصب"
                ));
            }

            if (("t.me".equals(parsed.host) || "telegram.me".equals(parsed.host))
                && !lowerPath.contains("separsupport_bot")
                && (lowerPath.contains("startapp=") || lowerPath.contains("attach=") || lowerPath.endsWith("/app"))
                && (hasTelegramLureCue || hasCredentialCue)) {
                totalWeight += 45;
                evidence.add(new Evidence(
                    "فیشینگ احتمالی از طریق مینی‌اپ تلگرام (Telegram Mini App)",
                    "لینک‌های مینی‌اپ تلگرام با طعمهٔ هدیه، استارز، پرمیوم یا تأیید اکانت ممکن است صفحهٔ ورود جعلی نمایش دهند و کل اکانت تلگرام را بدزدند. هرگز کد ورود تلگرام یا اطلاعات بانکی را داخل مینی‌اپ وارد نکن.",
                    45,
                    "قاعدهٔ رفتاری: مینی‌اپ تلگرام + طعمه"
                ));
            }

            if (isEphemeralTunnelHost(parsed.host)) {
                totalWeight += 50;
                evidence.add(new Evidence(
                    "آدرس تونل موقت غیررسمی (" + parsed.host + ")",
                    "سرویس‌های تونل موقت (مثل ngrok یا trycloudflare) برای تست برنامه‌نویسان هستند و هیچ بانک یا نهاد رسمی از آن‌ها استفاده نمی‌کند.",
                    50,
                    "قاعدهٔ رفتاری: تونل موقت (Cloud Tunnel)"
                ));
            } else if (isFreeCloudHost(parsed.host, lowerPath)
                && (mentionedService != null || hasCredentialCue || hasInstallCue)) {
                totalWeight += 45;
                evidence.add(new Evidence(
                    "استفاده از هاست رایگان یا فرم گوگل برای امور مالی/رسمی (" + parsed.host + ")",
                    "فیشرها صفحات جعلی بانکی یا دولتی را روی هاست‌های رایگان (مثل pages.dev، vercel.app، firebaseapp یا Google Forms) قرار می‌دهند تا آدرس امن به نظر برسد. هیچ بانک یا نهاد رسمی از این سرویس‌ها استفاده نمی‌کند.",
                    45,
                    "قاعدهٔ رفتاری: سوءاستفاده از هاست ابری رایگان"
                ));
            }

            if ("http".equals(parsed.scheme) && (hasCredentialCue || hasInstallCue || mentionedService != null)) {
                totalWeight += 25;
                evidence.add(new Evidence(
                    "اتصال ناامن (HTTP بدون رمزنگاری)",
                    "این لینک از HTTPS استفاده نمی‌کند و برای ورود اطلاعات یا دریافت برنامه مناسب نیست.",
                    25,
                    "قاعدهٔ رفتاری: پروتکل ناامن"
                ));
            }

            if (hasCredentialCue && owner == null && !anyUrlMismatchesMentionedService) {
                totalWeight += 35;
                evidence.add(new Evidence(
                    "درخواست یا اشاره به موضوع مالی/بانکی روی دامنهٔ تأییدنشده",
                    "متن پیام به امور بانکی، پرداخت یا کد پیامکی اشاره دارد، اما دامنهٔ «" + parsed.host + "» جزو دامنه‌های رسمی ثبت‌شده در سپر نیست.",
                    35,
                    "قاعدهٔ رفتاری: موضوع مالی روی دامنهٔ غیررسمی"
                ));
            } else if (hasSocialLureCue && owner == null && !anyUrlMismatchesMentionedService) {
                totalWeight += 30;
                evidence.add(new Evidence(
                    "طعمهٔ رایج مهندسی اجتماعی/پخش بدافزار روی دامنهٔ ناشناس",
                    "عنوان‌هایی مثل کارت عروسی، آگهی ترحیم، مدارک گم‌شده، کارت پستال، خدمات شاد یا رفع فیلتری روبیکا از طعمه‌های اصلی پخش بدافزار در ایران هستند (MALVORA / Webamooz). پیش از باز کردن یا نصب هر فایلی از فرستنده مطمئن شو.",
                    30,
                    MalvoraThreatFeed.ATTRIBUTION
                ));
            }

            String tld = extractTld(parsed.host);
            if (HIGH_ABUSE_TLDS.contains(tld) && (hasInstallCue || hasCredentialCue)) {
                totalWeight += 20;
                evidence.add(new Evidence(
                    "پسوند دامنهٔ پرریسک در پیام نصبی یا مالی (." + tld + ")",
                    "ترکیب پسوند «." + tld + "» با دعوت به نصب برنامه یا اقدام مالی نیاز به احتیاط بیشتر دارد.",
                    20,
                    "قاعدهٔ رفتاری: پسوند دامنه + بافت پیام"
                ));
            }
        }

        if (urls.isEmpty()) {
            if (hasApkTextRef) {
                totalWeight += 40;
                evidence.add(new Evidence(
                    "اشاره به فایل نصبی APK در متن",
                    "پیام به فایل نصبی اندروید اشاره دارد. هرگز فایل نصبی ارسال‌شده در پیام‌رسان را نصب نکن.",
                    40,
                    "قاعدهٔ رفتاری: فایل نصبی در متن"
                ));
            }
            if (hasCredentialCue && hasInstallCue) {
                totalWeight += 35;
                evidence.add(new Evidence(
                    "ترکیب دعوت به نصب برنامه و موضوع مالی/کد پیامکی",
                    "درخواست هم‌زمان نصب برنامه و انجام کار بانکی یا وارد کردن کد پیامکی نشانهٔ رایج کلاهبرداری است.",
                    35,
                    "قاعدهٔ رفتاری: ترکیب نصب و موضوع مالی"
                ));
            }
        }

        Verdict verdict;
        String whatHappened;
        String safeNextStep;
        VerifiedServices.Service actionService = null;

        if (hasKnownDanger) {
            verdict = Verdict.KNOWN_DANGER;
            whatHappened = "این آدرس در فهرست خطر آفلاین سپر ثبت شده است و احتمال آلودگی گوشی یا سرقت اطلاعات بانکی بالاست.";
            if (mentionedService != null) {
                actionService = mentionedService;
                safeNextStep = "این پیام را ببند، هیچ فایلی نصب نکن و اگر با «" + mentionedService.displayNameFa
                    + "» کار داری، فقط از برنامهٔ رسمی یا آدرس اصلی (" + mentionedService.officialDomains.get(0) + ") وارد شو.";
            } else {
                safeNextStep = "این لینک را باز نکن و هیچ برنامه‌ای نصب نکن. اگر هیچ اطلاعاتی وارد نکرده‌ای پیام را پاک کن؛ اما اگر برداشتی انجام شده، قبل از پاک کردن برای شکایت در پلیس فتا از آن اسکرین‌شات بگیر.";
            }
        } else if (totalWeight >= 25 && !evidence.isEmpty()) {
            verdict = Verdict.REVIEW_SIGNS;
            whatHappened = "در این پیام یا لینک نشانه‌هایی دیده شد که با الگوهای فیشینگ یا نصب بدافزار شباهت دارد.";
            if (mentionedService != null && !anyUrlMatchesMentionedService) {
                actionService = mentionedService;
                safeNextStep = "روی این لینک نزن و هیچ کدی وارد نکن. برای پیگیری «" + mentionedService.displayNameFa
                    + "» فقط از مسیر رسمی (" + mentionedService.officialDomains.get(0) + ") یا برنامهٔ اصلی اقدام کن.";
            } else {
                safeNextStep = "تا زمانی که از فرستنده و مقصد مطمئن نشده‌ای، روی لینک نزن، هیچ برنامه‌ای نصب نکن و رمز پویا یا اطلاعات کارت بانکی وارد نکن.";
            }
        } else {
            verdict = Verdict.UNVERIFIED;
            if (matchedOfficialOwner != null && urls.size() == 1 && evidence.isEmpty()) {
                actionService = matchedOfficialOwner;
                whatHappened = "دامنهٔ این لینک با دامنهٔ رسمی «" + matchedOfficialOwner.displayNameFa
                    + "» همخوانی دارد، اما سپر به‌صورت آفلاین محتوای زندهٔ صفحه را بررسی نمی‌کند.";
                safeNextStep = "برای اطمینان بیشتر، به‌جای کلیک روی لینک پیام، مستقیماً برنامهٔ رسمی را باز کن یا آدرس را خودت در مرورگر بنویس.";
            } else if (urls.isEmpty()) {
                whatHappened = "لینک مشخصی در این متن پیدا نشد و سپر نمی‌تواند صحت کل پیام را تأیید کند.";
                safeNextStep = "اگر پیام از تو می‌خواهد فایلی نصب کنی یا رمز و کد پیامک بفرستی، آن را نادیده بگیر و از فرد مورداعتماد بپرس.";
            } else {
                whatHappened = "این لینک در فهرست خطر آفلاین سپر نیست، اما امن بودن آن هم قابل تأیید نیست.";
                safeNextStep = "از روی ظاهر پیام به لینک اعتماد نکن. اگر دربارهٔ بانک، بستهٔ پستی یا خدمات دولتی است، به‌جای این لینک مستقیماً از برنامه یا سایت رسمی آن سرویس استفاده کن و هرگز از این لینک برنامه نصب نکن.";
            }
        }

        return new Result(
            verdict,
            urls,
            evidence,
            whatHappened,
            safeNextStep,
            actionService,
            list.version,
            list.updatedAtIso
        );
    }

    public static boolean isPersonalIranMobile(String rawSender) {
        if (rawSender == null || rawSender.trim().isEmpty()) return false;
        String ascii = toAsciiDigits(rawSender).replaceAll("[\\s\\-()]", "");
        return IRAN_PERSONAL_MOBILE.matcher(ascii).matches();
    }

    private static String toAsciiDigits(String text) {
        StringBuilder sb = new StringBuilder(text.length());
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c >= '\u06F0' && c <= '\u06F9') {
                sb.append((char) ('0' + (c - '\u06F0')));
            } else if (c >= '\u0660' && c <= '\u0669') {
                sb.append((char) ('0' + (c - '\u0660')));
            } else {
                sb.append(c);
            }
        }
        return sb.toString();
    }

    public static List<String> extractUrls(String text) {
        if (text == null || text.isEmpty()) return Collections.emptyList();
        Set<String> found = new LinkedHashSet<>();
        Matcher matcher = URL_PATTERN.matcher(text);
        while (matcher.find()) {
            String candidate = matcher.group();
            while (!candidate.isEmpty() && ".,;:!?)،؛»\"".indexOf(candidate.charAt(candidate.length() - 1)) >= 0) {
                candidate = candidate.substring(0, candidate.length() - 1);
            }
            if (!candidate.isEmpty()) {
                found.add(candidate);
            }
        }
        return new ArrayList<>(found);
    }

    /**
     * Strips scheme, userinfo, port, path, query parameters, and fragment from a URL and returns
     * ONLY the defanged domain (e.g., "example[.]invalid") so shared family consultation reports
     * never leak private tokens or clickable phishing links.
     */
    public static String defangDomainOnly(String rawUrl) {
        if (rawUrl == null || rawUrl.trim().isEmpty()) return "";
        ParsedUrl parsed = parseUrl(rawUrl);
        if (parsed == null || parsed.host.isEmpty()) return "";
        return parsed.host.replace(".", "[.]");
    }

    /**
     * Builds a minimal, privacy-preserving, non-clickable family consultation report.
     */
    public static String buildSafeShareSummary(Result result) {
        StringBuilder sb = new StringBuilder();
        sb.append("گزارش بررسی لینک/پیام (اپ سپر):\n");
        sb.append("• نتیجه: ").append(result.verdict.labelFa).append("\n");
        if (!result.extractedUrls.isEmpty()) {
            Set<String> defangedHosts = new LinkedHashSet<>();
            for (String u : result.extractedUrls) {
                String defanged = defangDomainOnly(u);
                if (!defanged.isEmpty()) {
                    defangedHosts.add(defanged);
                }
            }
            if (!defangedHosts.isEmpty()) {
                sb.append("• دامنهٔ مشاهده‌شده (خنثی‌شده و غیرقابل کلیک):\n");
                for (String host : defangedHosts) {
                    sb.append("  - ").append(host).append("\n");
                }
            }
        }
        if (!result.evidence.isEmpty()) {
            sb.append("• نشانه‌های مشاهده‌شده:\n");
            for (Evidence ev : result.evidence) {
                sb.append("  - ").append(ev.titleFa).append("\n");
            }
        }
        sb.append("• اقدام پیشنهادی: ").append(result.safeNextStepFa).append("\n");
        sb.append("• فهرست آفلاین سپر: ").append(result.threatListVersion)
          .append(" (").append(result.threatListDate).append(")");
        return sb.toString();
    }

    private static String joinDomains(List<String> domains) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < domains.size(); i++) {
            if (i > 0) sb.append("، ");
            sb.append(domains.get(i));
        }
        return sb.toString();
    }

    private static boolean isShortener(String host) {
        String lower = host.toLowerCase(Locale.ROOT);
        for (String shortener : URL_SHORTENERS) {
            if (lower.equals(shortener) || lower.endsWith("." + shortener)) {
                return true;
            }
        }
        return false;
    }

    private static String findSpoofedBrandInHost(String host) {
        if (host == null || host.isEmpty()) return null;
        String lower = host.toLowerCase(Locale.ROOT);
        for (String token : SPOOFED_DOMAIN_BRAND_TOKENS) {
            if (lower.contains(token)) {
                return token;
            }
        }
        return null;
    }

    private static String extractTld(String host) {
        int dot = host.lastIndexOf('.');
        if (dot < 0 || dot == host.length() - 1) return "";
        return host.substring(dot + 1).toLowerCase(Locale.ROOT);
    }

    public static String normalizePersian(String text) {
        if (text == null || text.isEmpty()) return "";
        String nfkc = Normalizer.normalize(text, Normalizer.Form.NFKC);
        return nfkc
            .replace('\u064A', '\u06CC')
            .replace('\u0643', '\u06A9')
            // Strip Tatweel/Kashida (ـ), Arabic diacritics (harakat), and invisible obfuscators
            .replaceAll("[\\u0640\\u064B-\\u065F\\u0670\\u200B\\u200D\\u200E\\u200F\\uFEFF\\u2800\\u3164\\u202A-\\u202E\\u2066-\\u2069]", "")
            .replace("\u200C", " ");
    }

    /**
     * Detects deliberate SMS/spam font & character obfuscation used by dynamic phishing senders:
     * - Mathematical/fancy Unicode alphanumeric fonts (U+1D400..U+1D7FF) or Fullwidth ASCII (U+FF01..U+FF5E)
     * - Arabic Presentation Forms (U+FB50..U+FDFF, U+FE70..U+FEFF)
     * - Multiple Tatweel/Kashida characters (e.g., "ابـلاغـیـه ثـنـا")
     * - Zero-width spaces / Braille blanks / Bidi overrides injected inside message text
     */
    public static boolean hasTextFontObfuscation(String rawText) {
        if (rawText == null || rawText.isEmpty()) return false;
        int kashidaCount = 0;
        for (int i = 0; i < rawText.length(); ) {
            int cp = rawText.codePointAt(i);
            i += Character.charCount(cp);
            if ((cp >= 0x1D400 && cp <= 0x1D7FF)
                || (cp >= 0xFF01 && cp <= 0xFF5E)
                || (cp >= 0xFB50 && cp <= 0xFDFF)
                || (cp >= 0xFE70 && cp <= 0xFEFE)) {
                return true;
            }
            if (cp == 0x200B || cp == 0x2800 || cp == 0x3164
                || (cp >= 0x202A && cp <= 0x202E)
                || (cp >= 0x2066 && cp <= 0x2069)) {
                return true;
            }
            if (cp == 0x0640) {
                kashidaCount++;
                if (kashidaCount >= 2) return true;
            }
        }
        return false;
    }

    private static boolean containsAny(String normalizedText, List<String> keywords) {
        String lower = normalizedText.toLowerCase(Locale.ROOT);
        for (String kw : keywords) {
            if (lower.contains(kw.toLowerCase(Locale.ROOT))) {
                return true;
            }
        }
        return false;
    }

    private static final class ParsedUrl {
        final String scheme;
        final String host;
        final String pathAndQuery;
        final boolean hasUserInfo;
        final boolean hadNonAsciiHost;

        ParsedUrl(String scheme, String host, String pathAndQuery, boolean hasUserInfo, boolean hadNonAsciiHost) {
            this.scheme = scheme;
            this.host = host;
            this.pathAndQuery = pathAndQuery;
            this.hasUserInfo = hasUserInfo;
            this.hadNonAsciiHost = hadNonAsciiHost;
        }
    }

    private static ParsedUrl parseUrl(String rawUrl) {
        String candidate = rawUrl
            .replaceAll("[\\u200B\\u200C\\u200D\\u200E\\u200F\\uFEFF\\u2800\\u3164]", "")
            .trim();
        boolean hasExplicitScheme = candidate.toLowerCase(Locale.ROOT).startsWith("http://")
            || candidate.toLowerCase(Locale.ROOT).startsWith("https://");
        String withScheme = hasExplicitScheme ? candidate : "https://" + candidate;

        try {
            URI uri = URI.create(withScheme);
            String scheme = hasExplicitScheme && uri.getScheme() != null
                ? uri.getScheme().toLowerCase(Locale.ROOT)
                : "";
            String rawAuthority = uri.getRawAuthority();
            boolean hasUserInfo = rawAuthority != null && rawAuthority.contains("@");
            String host = uri.getHost();
            if (host == null && rawAuthority != null) {
                String afterAt = hasUserInfo ? rawAuthority.substring(rawAuthority.lastIndexOf('@') + 1) : rawAuthority;
                int colon = afterAt.indexOf(':');
                host = colon >= 0 ? afterAt.substring(0, colon) : afterAt;
            }
            if (host == null) return null;

            boolean nonAscii = false;
            for (int i = 0; i < host.length(); i++) {
                if (host.charAt(i) > 127) {
                    nonAscii = true;
                    break;
                }
            }
            String asciiHost = nonAscii ? IDN.toASCII(host) : host;
            String path = uri.getRawPath() == null ? "" : uri.getRawPath();
            String query = uri.getRawQuery() == null ? "" : "?" + uri.getRawQuery();
            return new ParsedUrl(scheme, asciiHost.toLowerCase(Locale.ROOT), path + query, hasUserInfo, nonAscii);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static List<String> extractRedirectTargets(String pathAndQuery) {
        if (pathAndQuery == null || pathAndQuery.indexOf('?') < 0) {
            return Collections.emptyList();
        }
        String query = pathAndQuery.substring(pathAndQuery.indexOf('?'));
        List<String> targets = new ArrayList<>();
        Matcher m = REDIRECT_PARAM_PATTERN.matcher(query);
        while (m.find()) {
            String rawVal = m.group(1);
            if (rawVal == null || rawVal.isEmpty()) continue;
            try {
                String decoded = URLDecoder.decode(rawVal, "UTF-8").trim();
                String lower = decoded.toLowerCase(Locale.ROOT);
                if (lower.startsWith("http://") || lower.startsWith("https://")) {
                    targets.add(decoded);
                }
            } catch (Exception ignored) {
                // Malformed percent encoding
            }
        }
        return targets;
    }

    private static boolean sameRootDomain(String hostA, String hostB) {
        if (hostA == null || hostB == null) return false;
        String a = hostA.toLowerCase(Locale.ROOT);
        String b = hostB.toLowerCase(Locale.ROOT);
        if (a.equals(b) || a.endsWith("." + b) || b.endsWith("." + a)) return true;
        String[] pa = a.split("\\.");
        String[] pb = b.split("\\.");
        if (pa.length >= 2 && pb.length >= 2) {
            return pa[pa.length - 1].equals(pb[pb.length - 1])
                && pa[pa.length - 2].equals(pb[pb.length - 2]);
        }
        return false;
    }

    private static boolean isEphemeralTunnelHost(String host) {
        if (host == null || host.isEmpty()) return false;
        for (String suffix : EPHEMERAL_TUNNEL_SUFFIXES) {
            if (host.equals(suffix) || host.endsWith("." + suffix)) return true;
        }
        return false;
    }

    private static boolean isFreeCloudHost(String host, String lowerPath) {
        if (host == null || host.isEmpty()) return false;
        if ("docs.google.com".equals(host) && lowerPath != null && lowerPath.startsWith("/forms")) {
            return true;
        }
        for (String suffix : FREE_CLOUD_HOST_SUFFIXES) {
            if (host.equals(suffix) || host.endsWith("." + suffix)) return true;
        }
        return false;
    }
}
