package ir.separ.android.core;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Locale;

/**
 * Registry of pre-verified official Iranian public services, payment gateways, and major apps.
 *
 * Strict Authenticity Policy:
 * - "بستن و باز کردن برنامهٔ اصلی" is ONLY offered when a service has:
 *   1. A non-null officialPackage, AND
 *   2. At least one independently verified official signing certificate SHA-256 digest in officialCertSha256s, AND
 *   3. The installed app on the device actually matches that signing certificate digest (hasSigningCertificate on API 28+
 *      or SHA-256 digest match on API 23–27).
 * - When officialCertSha256s is empty (no independently verified reference certificate yet), UI displays the verified
 *   official domain only and NEVER offers an unauthenticated app launch shortcut.
 */
public final class VerifiedServices {

    public static final class Service {
        public final String id;
        public final String displayNameFa;
        public final List<String> officialDomains;
        public final List<String> keywords;
        /** Nullable: set ONLY when the official Android package ID is explicitly known. */
        public final String officialPackage;
        /** Normalized lowercase 64-hex SHA-256 digests of verified official signing certificates. */
        public final List<String> officialCertSha256s;

        public Service(
            String id,
            String displayNameFa,
            List<String> officialDomains,
            List<String> keywords,
            String officialPackage
        ) {
            this(id, displayNameFa, officialDomains, keywords, officialPackage, Collections.<String>emptyList());
        }

        public Service(
            String id,
            String displayNameFa,
            List<String> officialDomains,
            List<String> keywords,
            String officialPackage,
            List<String> officialCertSha256s
        ) {
            this.id = id;
            this.displayNameFa = displayNameFa;
            this.officialDomains = Collections.unmodifiableList(officialDomains);
            this.keywords = Collections.unmodifiableList(keywords);
            this.officialPackage = officialPackage;
            List<String> normalized = new ArrayList<>();
            if (officialCertSha256s != null) {
                for (String hex : officialCertSha256s) {
                    String clean = ApkStructureRules.normalizeHex(hex);
                    if (clean.length() == 64) {
                        normalized.add(clean);
                    }
                }
            }
            this.officialCertSha256s = Collections.unmodifiableList(normalized);
        }

        public boolean matchesDomain(String host) {
            if (host == null || host.isEmpty()) return false;
            String normalized = host.toLowerCase(Locale.ROOT);
            for (String domain : officialDomains) {
                if (normalized.equals(domain) || normalized.endsWith("." + domain)) {
                    return true;
                }
            }
            return false;
        }

        public boolean hasVerifiedSigningCerts() {
            return officialPackage != null && !officialPackage.isEmpty() && !officialCertSha256s.isEmpty();
        }

        /**
         * Pure-Java certificate check: returns true ONLY when at least one reference signing cert
         * is registered AND matches the installed app's certificate SHA-256.
         */
        public boolean matchesOfficialSigningCert(String installedCertSha256Hex) {
            if (!hasVerifiedSigningCerts()) return false;
            String clean = ApkStructureRules.normalizeHex(installedCertSha256Hex);
            if (clean.length() != 64) return false;
            return officialCertSha256s.contains(clean);
        }
    }

    private static final List<Service> REGISTRY = Collections.unmodifiableList(Arrays.asList(
        new Service(
            "sana",
            "سامانه ثنا (قوه قضاییه)",
            Arrays.asList("adliran.ir", "sana.adliran.ir", "eblagh.adliran.ir"),
            Arrays.asList("ثنا", "ابلاغیه", "عدل ایران", "قوه قضاییه", "adliran", "sana"),
            null
        ),
        new Service(
            "post",
            "شرکت ملی پست",
            Arrays.asList("post.ir", "tracking.post.ir"),
            Arrays.asList("پست", "مرسوله", "بسته پستی", "کد رهگیری پستی", "tracking.post"),
            null
        ),
        new Service(
            "shaparak",
            "شبکه شاپرک",
            Arrays.asList("shaparak.ir"),
            Arrays.asList("شاپرک", "درگاه پرداخت", "shaparak"),
            null
        ),
        new Service(
            "bmi",
            "بانک ملی ایران",
            Arrays.asList("bmi.ir", "baambank.ir", "sadadpsp.ir"),
            Arrays.asList("بانک ملی", "بام ملی", "سداد", "bmi"),
            null
        ),
        new Service(
            "mellat",
            "بانک ملت",
            Arrays.asList("bankmellat.ir", "behpardakht.com"),
            Arrays.asList("بانک ملت", "همراه بانک ملت", "به پرداخت", "bankmellat"),
            null
        ),
        new Service(
            "saderat",
            "بانک صادرات ایران",
            Arrays.asList("bsi.ir"),
            Arrays.asList("بانک صادرات", "صادرات", "bsi.ir"),
            null
        ),
        new Service(
            "tejarat",
            "بانک تجارت",
            Arrays.asList("tejaratbank.ir"),
            Arrays.asList("بانک تجارت", "tejaratbank"),
            null
        ),
        new Service(
            "sepah",
            "بانک سپه",
            Arrays.asList("banksepah.ir"),
            Arrays.asList("بانک سپه", "banksepah"),
            null
        ),
        new Service(
            "saman",
            "بانک سامان / بلوبانک",
            Arrays.asList("sb24.ir", "sep.ir", "blubank.com"),
            Arrays.asList("بانک سامان", "بلوبانک", "بلو بانک", "بلو جونیور", "بلوجونیور", "sb24", "blubank"),
            null
        ),
        new Service(
            "pasargad",
            "بانک پاسارگاد / ویپاد",
            Arrays.asList("bpi.ir", "pep.co.ir", "wepod.ir"),
            Arrays.asList("بانک پاسارگاد", "ویپاد", "پاسارگاد", "wepod"),
            null
        ),
        new Service(
            "tara",
            "تارا (اعتبار خرید تارا)",
            Arrays.asList("tara360.ir"),
            Arrays.asList("اعتبار تارا", "کیف پول تارا", "اپ تارا", "tara360"),
            null
        ),
        new Service(
            "snapppay",
            "اسنپ‌پی (اعتبار اسنپ)",
            Arrays.asList("snapppay.ir", "snapp.ir"),
            Arrays.asList("اسنپ‌پی", "اسنپ پی", "اعتبار اسنپ", "snapppay"),
            null
        ),
        new Service(
            "torob",
            "ترب / اعتبار ترب",
            Arrays.asList("torob.com"),
            Arrays.asList("اعتبار ترب", "ترب‌پی", "ترب پی", "torob"),
            null
        ),
        new Service(
            "nobitex",
            "صرافی نوبیتکس",
            Arrays.asList("nobitex.ir"),
            Arrays.asList("نوبیتکس", "nobitex"),
            null
        ),
        new Service(
            "ramzinex",
            "صرافی رمزینکس",
            Arrays.asList("ramzinex.com"),
            Arrays.asList("رمزینکس", "ramzinex"),
            null
        ),
        new Service(
            "tabdeal",
            "صرافی تبدیل",
            Arrays.asList("tabdeal.org"),
            Arrays.asList("صرافی تبدیل", "اپ تبدیل", "حساب تبدیل", "tabdeal"),
            null
        ),
        new Service(
            "wallex",
            "صرافی والکس",
            Arrays.asList("wallex.ir"),
            Arrays.asList("والکس", "wallex"),
            null
        ),
        new Service(
            "exir",
            "صرافی اکسیر",
            Arrays.asList("exir.io"),
            Arrays.asList("صرافی اکسیر", "حساب اکسیر", "exir.io"),
            null
        ),
        new Service(
            "bitpin",
            "صرافی بیت‌پین",
            Arrays.asList("bitpin.ir"),
            Arrays.asList("بیت‌پین", "بیت پین", "bitpin"),
            null
        ),
        new Service(
            "tetherland",
            "صرافی تترلند",
            Arrays.asList("tetherland.com"),
            Arrays.asList("تترلند", "tetherland"),
            null
        ),
        new Service(
            "excoino",
            "صرافی اکسکوینو",
            Arrays.asList("excoino.com"),
            Arrays.asList("اکسکوینو", "excoino"),
            null
        ),
        new Service(
            "refah",
            "بانک رفاه کارگران",
            Arrays.asList("refah-bank.ir"),
            Arrays.asList("بانک رفاه", "رفاه کارگران"),
            null
        ),
        new Service(
            "keshavarzi",
            "بانک کشاورزی",
            Arrays.asList("bki.ir"),
            Arrays.asList("بانک کشاورزی"),
            null
        ),
        new Service(
            "maskan",
            "بانک مسکن",
            Arrays.asList("bank-maskan.ir"),
            Arrays.asList("بانک مسکن"),
            null
        ),
        new Service(
            "zarinpal",
            "زرین‌پال",
            Arrays.asList("zarinpal.com"),
            Arrays.asList("زرین‌پال", "زرین پال", "zarinpal"),
            null
        ),
        new Service(
            "rahvar",
            "پلیس راهور / سخا",
            Arrays.asList("rahvar120.ir", "epolice.ir"),
            Arrays.asList("راهور", "خلافی خودرو", "سخا", "پلیس +10", "پلیس راهور", "rahvar120", "epolice"),
            null
        ),
        new Service(
            "mygov",
            "پنجره ملی خدمات دولت هوشمند",
            Arrays.asList("my.gov.ir", "gov.ir"),
            Arrays.asList("دولت من", "دولت هوشمند", "پنجره ملی", "my.gov.ir"),
            null
        ),
        new Service(
            "tax",
            "سازمان امور مالیاتی کشور",
            Arrays.asList("tax.gov.ir", "my.tax.gov.ir"),
            Arrays.asList("پرونده مالیاتی", "امور مالیاتی", "توقیف حساب مالیاتی", "اخطار مالیاتی", "رسیدگی مالیاتی", "مالیات", "tax.gov.ir"),
            null
        ),
        new Service(
            "kalabarg",
            "سامانه حمایت معیشتی و کالابرگ",
            Arrays.asList("hemayat.mcls.gov.ir", "sfara.ir", "shoma.sfara.ir"),
            Arrays.asList("کالابرگ", "کمک معیشتی", "معیشتی", "دهک", "حمایت معیشتی", "sfara.ir"),
            null
        ),
        new Service(
            "postbank",
            "پست بانک ایران",
            Arrays.asList("postbank.ir"),
            Arrays.asList("پست بانک", "postbank"),
            null
        ),
        new Service(
            "mehreiran",
            "بانک قرض‌الحسنه مهر ایران",
            Arrays.asList("qmb.ir"),
            Arrays.asList("مهر ایران", "بانک مهر", "کیوبانک", "qbank", "qmb.ir"),
            null
        ),
        new Service(
            "shahr",
            "بانک شهر",
            Arrays.asList("shahr-bank.ir"),
            Arrays.asList("بانک شهر", "همراه شهر", "shahr-bank.ir"),
            null
        ),
        new Service(
            "ttbank",
            "بانک توسعه تعاون",
            Arrays.asList("ttbank.ir"),
            Arrays.asList("توسعه تعاون", "بانک توسعه تعاون", "ttbank.ir"),
            null
        ),
        new Service(
            "divar",
            "دیوار",
            Arrays.asList("divar.ir"),
            Arrays.asList("دیوار", "divar.ir"),
            "ir.divar"
        ),
        new Service(
            "ikco",
            "ایران‌خودرو",
            Arrays.asList("ikco.ir", "esale.ikco.ir"),
            Arrays.asList("ایران خودرو", "ایران‌خودرو", "فروش ایران خودرو", "ikco"),
            null
        ),
        new Service(
            "digipay",
            "دیجی‌پی",
            Arrays.asList("mydigipay.com", "digipay.ir"),
            Arrays.asList("دیجی‌پی", "دیجی پی", "digipay", "mydigipay"),
            null
        ),
        new Service(
            "asanpardakht",
            "آسان پرداخت (آپ)",
            Arrays.asList("asanpardakht.ir", "asanpardakht.net"),
            Arrays.asList("آسان پرداخت", "اپلیکیشن آپ", "کارت هدیه آپ", "asanpardakht"),
            null
        ),
        new Service(
            "myket",
            "فروشگاه مایکت",
            Arrays.asList("myket.ir"),
            Arrays.asList("مایکت", "myket"),
            "ir.mservices.market"
        ),
        new Service(
            "bazaar",
            "فروشگاه کافه‌بازار",
            Arrays.asList("cafebazaar.ir"),
            Arrays.asList("کافه‌بازار", "کافه بازار", "cafebazaar"),
            "com.farsitel.bazaar"
        ),
        new Service(
            "digikala",
            "دیجی‌کالا",
            Arrays.asList("digikala.com"),
            Arrays.asList("دیجی‌کالا", "دیجی کالا", "دیجیکالا", "digikala"),
            "com.digikala"
        ),
        new Service(
            "tara",
            "تارا",
            Arrays.asList("tara360.ir"),
            Arrays.asList("تارا", "tara360"),
            "ir.tara360.app"
        )
    ));

    private VerifiedServices() {}

    public static List<Service> all() {
        return REGISTRY;
    }

    public static Service findMentionedService(String normalizedText) {
        if (normalizedText == null || normalizedText.isEmpty()) return null;
        String lower = normalizedText.toLowerCase(Locale.ROOT);
        for (Service service : REGISTRY) {
            for (String keyword : service.keywords) {
                if (lower.contains(keyword.toLowerCase(Locale.ROOT))) {
                    return service;
                }
            }
        }
        return null;
    }

    public static Service findOwnerByHost(String host) {
        if (host == null || host.isEmpty()) return null;
        for (Service service : REGISTRY) {
            if (service.matchesDomain(host)) {
                return service;
            }
        }
        return null;
    }

    /**
     * Converts a 64-character hex SHA-256 string to a 32-byte array for PackageManager.hasSigningCertificate.
     */
    public static byte[] hexToBytes(String hex) {
        String clean = ApkStructureRules.normalizeHex(hex);
        if (clean.length() != 64) return null;
        byte[] out = new byte[32];
        for (int i = 0; i < 32; i++) {
            int hi = Character.digit(clean.charAt(i * 2), 16);
            int lo = Character.digit(clean.charAt(i * 2 + 1), 16);
            if (hi < 0 || lo < 0) return null;
            out[i] = (byte) ((hi << 4) | lo);
        }
        return out;
    }
}
