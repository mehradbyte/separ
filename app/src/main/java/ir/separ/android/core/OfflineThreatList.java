package ir.separ.android.core;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Offline bundled + cryptographically-signed threat indicator list with explicit provenance and metadata.
 *
 * Design notes:
 * - Zero network calls. Either bundled inside the signed APK or loaded from a local ECDSA-P256 verified bundle.
 * - Tracks monotonic sequenceNumber to prevent rollback/downgrade attacks.
 * - Absence from this list NEVER implies safety (returns UNVERIFIED, not SAFE).
 */
public final class OfflineThreatList {

    public enum SignatureStatus {
        BUNDLED_IN_APK("همراه نسخهٔ نصب‌شدهٔ سپر (آفلاین)"),
        SIGNED_UPDATE_VERIFIED("به‌روزرسانی آفلاین با امضای ECDSA تأییدشده"),
        UNSIGNED_LOCAL_ONLY("فهرست محلی بدون امضا");

        public final String labelFa;

        SignatureStatus(String labelFa) {
            this.labelFa = labelFa;
        }
    }

    public static final class Indicator {
        public final String type;       // "domain", "package", "cert", "apk"
        public final String value;      // lowercase normalized
        public final String source;     // public attribution
        public final String confidence; // "high", "medium", "low"
        public final String noteFa;

        public Indicator(String type, String value, String source, String confidence, String noteFa) {
            this.type = type == null ? "" : type.toLowerCase(Locale.ROOT).trim();
            this.value = value == null ? "" : value.toLowerCase(Locale.ROOT).trim();
            this.source = source == null ? "" : source.trim();
            this.confidence = confidence == null ? "medium" : confidence.trim();
            this.noteFa = noteFa == null ? "" : noteFa.trim();
        }
    }

    public final String version;
    public final String updatedAtIso;
    public final SignatureStatus signatureStatus;
    public final int sequenceNumber;
    private final Map<String, Indicator> domainMap;
    private final Map<String, Indicator> packageMap;
    private final Map<String, Indicator> certMap;
    private final Map<String, Indicator> apkMap;
    private final List<Indicator> entries;

    public OfflineThreatList(
        String version,
        String updatedAtIso,
        SignatureStatus signatureStatus,
        List<Indicator> entries
    ) {
        this(version, updatedAtIso, signatureStatus, entries, 4);
    }

    public OfflineThreatList(
        String version,
        String updatedAtIso,
        SignatureStatus signatureStatus,
        List<Indicator> entries,
        int sequenceNumber
    ) {
        this.version = version;
        this.updatedAtIso = updatedAtIso;
        this.signatureStatus = signatureStatus;
        this.sequenceNumber = sequenceNumber;
        this.entries = Collections.unmodifiableList(new ArrayList<>(entries));
        Map<String, Indicator> domains = new HashMap<>();
        Map<String, Indicator> packages = new HashMap<>();
        Map<String, Indicator> certs = new HashMap<>();
        Map<String, Indicator> apks = new HashMap<>();
        for (Indicator item : entries) {
            if ("domain".equals(item.type)) {
                domains.put(item.value, item);
            } else if ("package".equals(item.type)) {
                packages.put(item.value, item);
            } else if ("cert".equals(item.type)) {
                certs.put(ApkStructureRules.normalizeHex(item.value), item);
            } else if ("apk".equals(item.type)) {
                apks.put(ApkStructureRules.normalizeHex(item.value), item);
            }
        }
        this.domainMap = Collections.unmodifiableMap(domains);
        this.packageMap = Collections.unmodifiableMap(packages);
        this.certMap = Collections.unmodifiableMap(certs);
        this.apkMap = Collections.unmodifiableMap(apks);
    }

    public List<Indicator> entries() {
        return entries;
    }

    /**
     * Exact or parent-domain match against the offline threat list.
     */
    public Indicator matchDomain(String host) {
        if (host == null || host.isEmpty()) return null;
        String current = host.toLowerCase(Locale.ROOT).trim();
        while (current.startsWith(".")) current = current.substring(1);
        while (current.endsWith(".")) current = current.substring(0, current.length() - 1);

        while (!current.isEmpty()) {
            Indicator found = domainMap.get(current);
            if (found != null) return found;
            int dot = current.indexOf('.');
            if (dot < 0) break;
            current = current.substring(dot + 1);
        }
        return null;
    }

    public Indicator matchPackage(String packageName) {
        if (packageName == null || packageName.isEmpty()) return null;
        return packageMap.get(packageName.trim().toLowerCase(Locale.ROOT));
    }

    public Indicator matchCertSha256(String certHex) {
        String norm = ApkStructureRules.normalizeHex(certHex);
        if (norm.length() != 64) return null;
        return certMap.get(norm);
    }

    public Indicator matchApkSha256(String apkHex) {
        String norm = ApkStructureRules.normalizeHex(apkHex);
        if (norm.length() != 64) return null;
        return apkMap.get(norm);
    }

    /**
     * Default bundled offline list for v1.1.0 (sequenceNumber = 4).
     * Contains only publicly documented phishing/banking-trojan indicators with explicit sources.
     */
    public static OfflineThreatList bundledDefault() {
        List<Indicator> items = new ArrayList<>();
        items.add(new Indicator(
            "domain",
            "davatnames.shop",
            "Webamooz public report (1405/09/08) & public forensic disclosure",
            "high",
            "دامنهٔ شناخته‌شدهٔ توزیع بدافزار بانکی اندروید (پخش APK جعلی)."
        ));
        items.add(new Indicator(
            "domain",
            "lokhtkon.site",
            "Public forensic disclosure (CatX Remote C2)",
            "high",
            "دامنهٔ شناخته‌شدهٔ کنترل از راه دور بدافزار بانکی."
        ));
        items.add(new Indicator(
            "domain",
            "nothingelses.click",
            "Webamooz public report (Velora SMS Banker)",
            "high",
            "دامنهٔ شناخته‌شدهٔ بدافزار سرقت پیامک بانکی."
        ));
        items.add(new Indicator(
            "domain",
            "jaliliwebsites.click",
            "Webamooz public report (Velora SMS Banker)",
            "high",
            "دامنهٔ شناخته‌شدهٔ بدافزار سرقت پیامک بانکی."
        ));
        items.add(new Indicator(
            "domain",
            "pro-net.online",
            "Webamooz public report (Velora SMS Banker)",
            "high",
            "دامنهٔ شناخته‌شدهٔ مرتبط با کمپین بدافزار بانکی."
        ));
        items.add(new Indicator(
            "domain",
            "vammeli.site",
            "Webamooz public report (Velora SMS Banker)",
            "high",
            "دامنهٔ شناخته‌شدهٔ مرتبط با کمپین بدافزار بانکی."
        ));
        items.add(new Indicator(
            "domain",
            "telmebot.xyz",
            "Public Iranian phishing intelligence (Lord_kasr charity API broker)",
            "high",
            "دامنهٔ شناخته‌شدهٔ مرتبط با سرویس کسر موجودی و درگاه‌های فیشینگ بانکی."
        ));
        items.add(new Indicator(
            "domain",
            "asan-khodro.store",
            "Webamooz public report (#19464, Divar/Yektanet ad-delivered SMS stealer)",
            "high",
            "دامنهٔ شناخته‌شدهٔ پخش بدافزار سرقت پیامک از طریق تبلیغات خودرو."
        ));
        items.add(new Indicator(
            "domain",
            "coinpadz.com",
            "Webamooz public report (#20213, linked to io.obsidianx network)",
            "high",
            "دامنهٔ کلاهبرداری مرتبط با شبکهٔ بدافزار بانکی io.obsidianx."
        ));
        items.add(new Indicator(
            "domain",
            "equity-gain.com",
            "Webamooz public report (#20213, linked to io.obsidianx network)",
            "high",
            "دامنهٔ کلاهبرداری مرتبط با شبکهٔ بدافزار بانکی io.obsidianx."
        ));
        items.add(new Indicator(
            "package",
            "com.velora.cloud",
            "Public Velora/Vision v4.5.2 malware analysis report",
            "high",
            "شناسه بستهٔ بدافزار بانکی Velora/Vision."
        ));
        items.add(new Indicator(
            "package",
            "io.obsidianx",
            "Public forensic disclosure (Velora/ObsidianX sample)",
            "high",
            "شناسه بستهٔ بدافزار بانکی Velora/ObsidianX."
        ));
        items.add(new Indicator(
            "package",
            "com.r800n8r0t2",
            "Public forensic disclosure (CatX Remote sample)",
            "high",
            "شناسه بستهٔ بدافزار بانکی CatX Remote."
        ));
        items.add(new Indicator(
            "domain",
            "asnkari.xyz",
            "Separ field intelligence (Dec 2026 Iranian APK dropper panel)",
            "high",
            "دامنهٔ شناخته‌شدهٔ پخش بدافزار اندرویدی (فایل نصبی جعلی)."
        ));
        items.add(new Indicator(
            "package",
            "net.etebarami.smsgateway",
            "Separ field intelligence (Dec 2026 Iranian SMS gateway/stealer)",
            "high",
            "شناسه بستهٔ بدافزار سرقت و ارسال خودکار پیامک (SMS Gateway)."
        ));
        items.add(new Indicator(
            "apk",
            "75d9d81e789c3f454e52e7ab0f78c38f02ad398f06b52e816f4c2100c7c4b0ca",
            "Separ field intelligence (Dec 2026 fake-encrypted dropper with assets/payload.apk)",
            "high",
            "فایل بدافزار دراپر شناخته‌شده (دارای رمزنگاری جعلی ZIP و فایل مخفی assets/payload.apk)."
        ));
        return new OfflineThreatList(
            "2026.12.07-v5",
            "2026-12-07",
            SignatureStatus.BUNDLED_IN_APK,
            items,
            5
        );
    }
}
