package ir.separ.android.core;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Privacy-first opt-in minimal check history & weekly summary (Section 4).
 *
 * Strict Privacy Guarantees:
 * - OFF by default (user must opt in).
 * - Stores ONLY: timestampMs | category | riskLevel | reasonCode | actionCode | rulesVersion.
 * - NEVER stores free text, URLs, hostnames, phone numbers, app names, filenames, or user IDs.
 * - Automatic 30-day expiry + max 200 records + 1-tap instant wipe.
 */
public final class CheckHistoryRules {

    public static final long RETENTION_MS = 30L * 24L * 60L * 60L * 1000L;
    public static final long WEEK_MS = 7L * 24L * 60L * 60L * 1000L;
    public static final int MAX_RECORDS = 200;

    public static final class Record {
        public final long timestampMs;
        public final String category;    // LINK, QR, APK, ARCHIVE, VPN, AUDIT
        public final String riskLevel;   // HIGH, MEDIUM, LOW, UNKNOWN
        public final String reasonCode;  // short non-PII enum code
        public final String actionCode;  // BLOCKED, REVIEW, CLEAN, INCOMPLETE
        public final String rulesVersion;

        public Record(
            long timestampMs,
            String category,
            String riskLevel,
            String reasonCode,
            String actionCode,
            String rulesVersion
        ) {
            this.timestampMs = timestampMs;
            this.category = cleanToken(category);
            this.riskLevel = cleanToken(riskLevel);
            this.reasonCode = cleanToken(reasonCode);
            this.actionCode = cleanToken(actionCode);
            this.rulesVersion = cleanToken(rulesVersion);
        }
    }

    public static final class WeeklySummary {
        public final int totalChecks;
        public final int highRiskCount;
        public final int mediumRiskCount;
        public final int cleanOrUnknownCount;
        public final String summaryFa;

        WeeklySummary(int totalChecks, int highRiskCount, int mediumRiskCount, int cleanOrUnknownCount, String summaryFa) {
            this.totalChecks = totalChecks;
            this.highRiskCount = highRiskCount;
            this.mediumRiskCount = mediumRiskCount;
            this.cleanOrUnknownCount = cleanOrUnknownCount;
            this.summaryFa = summaryFa;
        }
    }

    private CheckHistoryRules() {}

    public static List<Record> pruneExpired(List<Record> records, long nowMs) {
        if (records == null || records.isEmpty()) return Collections.emptyList();
        List<Record> kept = new ArrayList<>();
        long cutoff = nowMs - RETENTION_MS;
        for (Record r : records) {
            if (r != null && r.timestampMs >= cutoff && r.timestampMs <= nowMs + 86_400_000L) {
                kept.add(r);
            }
        }
        if (kept.size() > MAX_RECORDS) {
            kept = kept.subList(kept.size() - MAX_RECORDS, kept.size());
        }
        return kept;
    }

    public static String appendAndSerialize(String existingRaw, Record newRecord, long nowMs) {
        List<Record> list = new ArrayList<>(deserialize(existingRaw, nowMs));
        if (newRecord != null) {
            list.add(newRecord);
        }
        list = pruneExpired(list, nowMs);
        StringBuilder sb = new StringBuilder();
        for (Record r : list) {
            sb.append(r.timestampMs).append('|')
                .append(r.category).append('|')
                .append(r.riskLevel).append('|')
                .append(r.reasonCode).append('|')
                .append(r.actionCode).append('|')
                .append(r.rulesVersion).append('\n');
        }
        return sb.toString();
    }

    public static List<Record> deserialize(String raw, long nowMs) {
        if (raw == null || raw.trim().isEmpty()) return Collections.emptyList();
        List<Record> out = new ArrayList<>();
        for (String line : raw.split("\\r?\\n")) {
            if (line == null || line.trim().isEmpty()) continue;
            String[] p = line.split("\\|", 6);
            if (p.length < 6) continue;
            try {
                long ts = Long.parseLong(p[0].trim());
                out.add(new Record(ts, p[1], p[2], p[3], p[4], p[5]));
            } catch (NumberFormatException ignored) {
                // Skip corrupt line
            }
        }
        return pruneExpired(out, nowMs);
    }

    public static WeeklySummary buildWeeklySummary(List<Record> records, long nowMs) {
        int total = 0;
        int high = 0;
        int med = 0;
        int other = 0;
        long cutoff = nowMs - WEEK_MS;
        if (records != null) {
            for (Record r : records) {
                if (r == null || r.timestampMs < cutoff) continue;
                total++;
                if ("HIGH".equals(r.riskLevel)) high++;
                else if ("MEDIUM".equals(r.riskLevel)) med++;
                else other++;
            }
        }
        String text = total == 0
            ? "در ۷ روز گذشته هیچ بررسی ثبت‌شده‌ای در تاریخچه وجود ندارد."
            : "خلاصهٔ ۷ روز اخیر: " + total + " بررسی انجام شده · پرخطر: " + high
                + " · نیازمند احتیاط: " + med + " · بدون نشانهٔ مشخص/دیگر: " + other
                + " (هیچ متن یا لینک خصوصی ذخیره نشده است).";
        return new WeeklySummary(total, high, med, other, text);
    }

    private static String cleanToken(String s) {
        if (s == null) return "";
        String cleaned = s.replaceAll("[^A-Za-z0-9._-]", "");
        return cleaned.length() > 32 ? cleaned.substring(0, 32) : cleaned;
    }
}
