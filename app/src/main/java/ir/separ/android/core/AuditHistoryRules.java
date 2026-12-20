package ir.separ.android.core;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Pure-Java offline snapshot serializer & diff calculator for "گزارش تغییرات گوشی".
 * Compares the current device audit against the previous scan to surface:
 * - Newly installed apps (especially high/medium-risk ones)
 * - Existing apps whose risk tier escalated or gained new sensitive permissions
 * - Uninstalled apps
 */
public final class AuditHistoryRules {

    public static final int FLAG_SMS = 1;
    public static final int FLAG_CALLS = 1 << 1;
    public static final int FLAG_ACCESSIBILITY_ADMIN = 1 << 2;
    public static final int FLAG_CAM_MIC_LOC = 1 << 3;
    public static final int FLAG_MEDIA = 1 << 4;
    public static final int FLAG_BANK_ALERT = 1 << 5;

    public static final class AppRecord {
        public final String packageName;
        public final String label;
        public final int tier;
        public final int permFlags;

        public AppRecord(String packageName, String label, int tier, int permFlags) {
            this.packageName = sanitize(packageName);
            this.label = sanitize(label);
            this.tier = tier;
            this.permFlags = permFlags;
        }
    }

    public static final class Escalation {
        public final AppRecord previous;
        public final AppRecord current;
        public final String summaryFa;

        Escalation(AppRecord previous, AppRecord current, String summaryFa) {
            this.previous = previous;
            this.current = current;
            this.summaryFa = summaryFa;
        }
    }

    public static final class Diff {
        public final boolean hasBaseline;
        public final List<AppRecord> addedApps;
        public final List<Escalation> escalatedApps;
        public final List<AppRecord> removedApps;

        Diff(
            boolean hasBaseline,
            List<AppRecord> addedApps,
            List<Escalation> escalatedApps,
            List<AppRecord> removedApps
        ) {
            this.hasBaseline = hasBaseline;
            this.addedApps = Collections.unmodifiableList(addedApps);
            this.escalatedApps = Collections.unmodifiableList(escalatedApps);
            this.removedApps = Collections.unmodifiableList(removedApps);
        }

        public boolean hasAnyChanges() {
            return !addedApps.isEmpty() || !escalatedApps.isEmpty() || !removedApps.isEmpty();
        }

        public boolean hasRiskyChanges() {
            if (!escalatedApps.isEmpty()) return true;
            for (AppRecord r : addedApps) {
                if (r.tier >= 1) return true;
            }
            return false;
        }
    }

    private AuditHistoryRules() {}

    public static String serialize(List<AppRecord> records) {
        if (records == null || records.isEmpty()) return "";
        StringBuilder sb = new StringBuilder();
        for (AppRecord r : records) {
            if (r == null || r.packageName.isEmpty()) continue;
            sb.append(r.packageName).append('|')
                .append(r.tier).append('|')
                .append(r.permFlags).append('|')
                .append(r.label).append('\n');
        }
        return sb.toString();
    }

    public static List<AppRecord> deserialize(String raw) {
        if (raw == null || raw.trim().isEmpty()) return Collections.emptyList();
        List<AppRecord> out = new ArrayList<>();
        String[] lines = raw.split("\\r?\\n");
        for (String line : lines) {
            if (line == null || line.trim().isEmpty()) continue;
            String[] parts = line.split("\\|", 4);
            if (parts.length < 3) continue;
            try {
                String pkg = parts[0].trim();
                int tier = Integer.parseInt(parts[1].trim());
                int flags = Integer.parseInt(parts[2].trim());
                String label = parts.length >= 4 ? parts[3].trim() : pkg;
                if (!pkg.isEmpty()) {
                    out.add(new AppRecord(pkg, label, tier, flags));
                }
            } catch (NumberFormatException ignored) {
                // Skip corrupt line gracefully
            }
        }
        return out;
    }

    public static Diff diff(List<AppRecord> previous, List<AppRecord> current) {
        if (previous == null || previous.isEmpty()) {
            return new Diff(false, Collections.<AppRecord>emptyList(), Collections.<Escalation>emptyList(), Collections.<AppRecord>emptyList());
        }
        Map<String, AppRecord> prevMap = new HashMap<>();
        for (AppRecord r : previous) {
            prevMap.put(r.packageName, r);
        }
        Map<String, AppRecord> currMap = new HashMap<>();
        List<AppRecord> added = new ArrayList<>();
        List<Escalation> escalated = new ArrayList<>();

        if (current != null) {
            for (AppRecord cur : current) {
                currMap.put(cur.packageName, cur);
                AppRecord prev = prevMap.get(cur.packageName);
                if (prev == null) {
                    added.add(cur);
                } else {
                    int newFlags = cur.permFlags & (~prev.permFlags);
                    if (cur.tier > prev.tier || newFlags != 0) {
                        escalated.add(new Escalation(prev, cur, describeEscalation(prev, cur, newFlags)));
                    }
                }
            }
        }

        List<AppRecord> removed = new ArrayList<>();
        for (AppRecord prev : previous) {
            if (!currMap.containsKey(prev.packageName)) {
                removed.add(prev);
            }
        }

        // Put high-risk newly installed apps first
        Collections.sort(added, (a, b) -> Integer.compare(b.tier, a.tier));
        Collections.sort(escalated, (a, b) -> Integer.compare(b.current.tier, a.current.tier));
        return new Diff(true, added, escalated, removed);
    }

    private static String describeEscalation(AppRecord prev, AppRecord cur, int newFlags) {
        List<String> parts = new ArrayList<>();
        if ((newFlags & FLAG_SMS) != 0) parts.add("پیامک (SMS)");
        if ((newFlags & FLAG_ACCESSIBILITY_ADMIN) != 0) parts.add("دسترس‌پذیری/مدیر دستگاه");
        if ((newFlags & FLAG_BANK_ALERT) != 0) parts.add("هشدار اصالت بانکی");
        if ((newFlags & FLAG_CALLS) != 0) parts.add("تماس/مخاطبین");
        if ((newFlags & FLAG_CAM_MIC_LOC) != 0) parts.add("دوربین/میکروفون/موقعیت");
        if ((newFlags & FLAG_MEDIA) != 0) parts.add("فایل‌ها و گالری");

        if (!parts.isEmpty()) {
            StringBuilder sb = new StringBuilder("دسترسی جدید اضافه شد: ");
            for (int i = 0; i < parts.size(); i++) {
                if (i > 0) sb.append("، ");
                sb.append(parts.get(i));
            }
            return sb.toString();
        }
        return "سطح ریسک برنامه نسبت به بررسی قبلی افزایش یافت.";
    }

    private static String sanitize(String s) {
        if (s == null) return "";
        return s.replace('|', ' ').replace('\n', ' ').replace('\r', ' ').trim();
    }
}
