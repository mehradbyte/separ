package ir.separ.android.core;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Pure-Java structural classification, safety limits, Zip-Path-Traversal guard, and multi-member
 * consistency rules for APK / XAPK / APKS archives (Section 3.1).
 *
 * Documented Hard Limits (enforced on actual streamed bytes, never trusting ZipEntry.getSize()):
 * - MAX_ARCHIVE_ENTRIES           = 256
 * - MAX_APK_MEMBERS               = 24
 * - MAX_SINGLE_MEMBER_BYTES       = 48 MiB (50,331,648 bytes)
 * - MAX_TOTAL_UNCOMPRESSED_BYTES  = 128 MiB (134,217,728 bytes)
 * - MAX_SCAN_TIME_MS              = 25,000 ms (25 seconds)
 * - MAX_NESTING_DEPTH             = 1 (no nested archive recursion beyond top-level XAPK/APKS)
 */
public final class ArchiveInspectRules {

    public static final int MAX_ARCHIVE_ENTRIES = 256;
    public static final int MAX_APK_MEMBERS = 24;
    public static final long MAX_SINGLE_MEMBER_BYTES = 48L * 1024L * 1024L;
    public static final long MAX_TOTAL_UNCOMPRESSED_BYTES = 128L * 1024L * 1024L;
    public static final long MAX_SCAN_TIME_MS = 25_000L;
    public static final int MAX_NESTING_DEPTH = 1;

    public enum ArchiveKind {
        SINGLE_APK("فایل نصبی تکی (APK)"),
        XAPK("آرشیو چندبخشی XAPK"),
        APKS("آرشیو چندبخشی APKS (App Bundle)"),
        UNKNOWN_OR_INVALID("ساختار ناشناخته یا نامعتبر");

        public final String labelFa;

        ArchiveKind(String labelFa) {
            this.labelFa = labelFa;
        }
    }

    public enum MemberRole {
        BASE_APK("بستهٔ اصلی (Base APK)"),
        SPLIT_APK("بخش تکمیلی (Split APK)"),
        VARIANT_APK("نسخهٔ جایگزین دستگاه (Variant)"),
        SIDECAR("فایل جانبی (OBB / Metadata)"),
        OTHER("فایل دیگر");

        public final String labelFa;

        MemberRole(String labelFa) {
            this.labelFa = labelFa;
        }
    }

    public static final class MemberSummary {
        public final String safeEntryLabel;
        public final MemberRole role;
        public final String packageName;
        public final String versionName;
        public final String canonicalSignerSet;
        public final boolean inspected;
        public final List<String> warnings;

        public MemberSummary(
            String safeEntryLabel,
            MemberRole role,
            String packageName,
            String versionName,
            String canonicalSignerSet,
            boolean inspected,
            List<String> warnings
        ) {
            this.safeEntryLabel = safeEntryLabel;
            this.role = role;
            this.packageName = packageName == null ? "" : packageName;
            this.versionName = versionName == null ? "" : versionName;
            this.canonicalSignerSet = canonicalSignerSet == null ? "" : canonicalSignerSet;
            this.inspected = inspected;
            this.warnings = Collections.unmodifiableList(
                warnings == null ? Collections.<String>emptyList() : new ArrayList<>(warnings)
            );
        }
    }

    public static final class ArchiveAssessment {
        public final ArchiveKind kind;
        public final int inspectedMembers;
        public final int uninspectedMembers;
        public final int sidecarCount;
        public final boolean incomplete;
        public final String incompleteReasonFa;
        public final boolean signatureConsistent;
        public final List<String> archiveWarnings;
        public final Set<String> packageIdentities;

        ArchiveAssessment(
            ArchiveKind kind,
            int inspectedMembers,
            int uninspectedMembers,
            int sidecarCount,
            boolean incomplete,
            String incompleteReasonFa,
            boolean signatureConsistent,
            List<String> archiveWarnings,
            Set<String> packageIdentities
        ) {
            this.kind = kind;
            this.inspectedMembers = inspectedMembers;
            this.uninspectedMembers = uninspectedMembers;
            this.sidecarCount = sidecarCount;
            this.incomplete = incomplete;
            this.incompleteReasonFa = incompleteReasonFa;
            this.signatureConsistent = signatureConsistent;
            this.archiveWarnings = Collections.unmodifiableList(archiveWarnings);
            this.packageIdentities = Collections.unmodifiableSet(packageIdentities);
        }
    }

    private ArchiveInspectRules() {}

    /**
     * Classifies archive structure purely from ZIP member names (never trusting file extension or MIME).
     */
    public static ArchiveKind classifyArchiveEntries(List<String> entryNames) {
        if (entryNames == null || entryNames.isEmpty()) {
            return ArchiveKind.UNKNOWN_OR_INVALID;
        }
        boolean hasRootManifest = false;
        boolean hasXapkManifestJson = false;
        boolean hasTocPb = false;
        boolean hasSplitsDir = false;
        boolean hasStandalonesDir = false;
        int apkCount = 0;

        for (String raw : entryNames) {
            if (raw == null) continue;
            String lower = raw.toLowerCase(Locale.ROOT);
            if ("androidmanifest.xml".equals(lower)) {
                hasRootManifest = true;
            }
            if ("manifest.json".equals(lower)) {
                hasXapkManifestJson = true;
            }
            if ("toc.pb".equals(lower)) {
                hasTocPb = true;
            }
            if (lower.startsWith("splits/") && lower.endsWith(".apk")) {
                hasSplitsDir = true;
            }
            if (lower.startsWith("standalones/") && lower.endsWith(".apk")) {
                hasStandalonesDir = true;
            }
            if (lower.endsWith(".apk") && !lower.startsWith("assets/")) {
                apkCount++;
            }
        }

        if (hasRootManifest) {
            return ArchiveKind.SINGLE_APK;
        }
        if (hasTocPb || hasSplitsDir || hasStandalonesDir) {
            return ArchiveKind.APKS;
        }
        if (hasXapkManifestJson && apkCount > 0) {
            return ArchiveKind.XAPK;
        }
        if (apkCount > 0) {
            return ArchiveKind.APKS;
        }
        return ArchiveKind.UNKNOWN_OR_INVALID;
    }

    /**
     * Rejects Zip Path Traversal (`..`), absolute paths, Windows drive prefixes, backslashes, and NUL bytes.
     */
    public static boolean isSafeArchiveEntryName(String entryName) {
        if (entryName == null || entryName.isEmpty() || entryName.length() > 240) return false;
        if (entryName.indexOf('\0') >= 0 || entryName.contains("\\")) return false;
        if (entryName.startsWith("/") || entryName.startsWith("~")) return false;
        if (entryName.length() >= 2 && entryName.charAt(1) == ':') return false;
        String[] segments = entryName.split("/");
        for (String seg : segments) {
            if ("..".equals(seg)) return false;
        }
        return true;
    }

    public static MemberRole classifyMember(String entryName) {
        if (entryName == null) return MemberRole.OTHER;
        String lower = entryName.toLowerCase(Locale.ROOT);
        if (lower.endsWith(".obb") || "manifest.json".equals(lower) || "toc.pb".equals(lower)
            || lower.endsWith(".png") || lower.endsWith(".webp")) {
            return MemberRole.SIDECAR;
        }
        if (!lower.endsWith(".apk")) {
            return MemberRole.OTHER;
        }
        String fileName = lower;
        int slash = lower.lastIndexOf('/');
        if (slash >= 0) fileName = lower.substring(slash + 1);

        if (lower.startsWith("standalones/")) {
            return MemberRole.VARIANT_APK;
        }
        if ("base.apk".equals(fileName) || "base-master.apk".equals(fileName)) {
            return MemberRole.BASE_APK;
        }
        if (fileName.startsWith("config.") || fileName.startsWith("split_config.")
            || fileName.startsWith("base-") || fileName.contains("-arm")
            || fileName.contains("-x86") || fileName.contains("dpi.apk")
            || lower.startsWith("splits/")) {
            return MemberRole.SPLIT_APK;
        }
        // In XAPK, root `<package>.apk` is typically the base APK
        if (slash < 0 && fileName.contains(".")) {
            return MemberRole.BASE_APK;
        }
        return MemberRole.SPLIT_APK;
    }

    public static final class CopyResult {
        public final long bytesCopied;
        public final boolean hitSingleCap;
        public final boolean hitTotalCap;
        public final boolean cancelled;

        CopyResult(long bytesCopied, boolean hitSingleCap, boolean hitTotalCap, boolean cancelled) {
            this.bytesCopied = bytesCopied;
            this.hitSingleCap = hitSingleCap;
            this.hitTotalCap = hitTotalCap;
            this.cancelled = cancelled;
        }

        public boolean ok() {
            return !hitSingleCap && !hitTotalCap && !cancelled;
        }
    }

    /**
     * Streams bytes with real-time enforcement of single-member cap, total uncompressed cap, and cancellation.
     * Never relies on untrusted ZipEntry.getSize() metadata.
     */
    public static CopyResult copyStreamCapped(
        InputStream in,
        OutputStream out,
        long maxSingleBytes,
        long remainingTotalBytes,
        AtomicBoolean cancelled
    ) throws IOException {
        byte[] buf = new byte[16384];
        long copied = 0;
        int n;
        while ((n = in.read(buf)) > 0) {
            if (cancelled != null && cancelled.get()) {
                return new CopyResult(copied, false, false, true);
            }
            copied += n;
            if (copied > maxSingleBytes) {
                return new CopyResult(copied, true, false, false);
            }
            if (copied > remainingTotalBytes) {
                return new CopyResult(copied, false, true, false);
            }
            out.write(buf, 0, n);
        }
        out.flush();
        return new CopyResult(copied, false, false, false);
    }

    /**
     * Evaluates cross-member consistency across all inspected APK members of an XAPK/APKS archive.
     * - Distinguishes valid device variants (APKS) from mismatched signing certs or rogue packages.
     * - Preserves critical findings even when the overall archive scan was incomplete.
     */
    public static ArchiveAssessment summarizeInstallSet(
        ArchiveKind kind,
        List<MemberSummary> members,
        int sidecarCount,
        int uninspectedCount,
        String incompleteReasonFa
    ) {
        List<String> warnings = new ArrayList<>();
        Set<String> packages = new HashSet<>();
        Map<String, String> pkgToSigners = new HashMap<>();
        int inspected = 0;
        boolean sigConsistent = true;
        boolean hasBase = false;

        if (members != null) {
            for (MemberSummary m : members) {
                if (m == null) continue;
                if (!m.inspected) continue;
                inspected++;
                if (m.role == MemberRole.BASE_APK || m.role == MemberRole.VARIANT_APK) {
                    hasBase = true;
                }
                if (!m.packageName.isEmpty()) {
                    packages.add(m.packageName);
                    if (!m.canonicalSignerSet.isEmpty()) {
                        String existing = pkgToSigners.get(m.packageName);
                        if (existing == null) {
                            pkgToSigners.put(m.packageName, m.canonicalSignerSet);
                        } else if (!existing.equals(m.canonicalSignerSet)) {
                            sigConsistent = false;
                            warnings.add("ناهماهنگی امضای دیجیتال بین اعضای بستهٔ «" + m.packageName + "» (بخش «" + m.safeEntryLabel + "» امضای متفاوت دارد!).");
                        }
                    } else {
                        sigConsistent = false;
                        warnings.add("امضای دیجیتال عضو «" + m.safeEntryLabel + "» قابل احراز نبود.");
                    }
                }
            }
        }

        if (packages.size() > 1) {
            warnings.add("بیش از یک شناسه بستهٔ متفاوت داخل یک آرشیو نصب دیده شد (" + packages.size() + " بسته) — نشانهٔ احتمالی باندل یا دراپر مخفی.");
        }
        if ((kind == ArchiveKind.XAPK || kind == ArchiveKind.APKS) && inspected > 0 && !hasBase) {
            warnings.add("بستهٔ اصلی (Base APK) در میان اعضای بررسی‌شده دیده نشد؛ ممکن است آرشیو ناقص باشد.");
        }

        boolean incomplete = uninspectedCount > 0 || (incompleteReasonFa != null && !incompleteReasonFa.isEmpty());
        return new ArchiveAssessment(
            kind,
            inspected,
            uninspectedCount,
            sidecarCount,
            incomplete,
            incompleteReasonFa,
            sigConsistent,
            warnings,
            packages
        );
    }
}
