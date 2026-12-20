package ir.separ.android;

import android.content.Context;
import android.content.SharedPreferences;
import ir.separ.android.core.ProtectionSetupModel;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Local-only SharedPreferences store for selected stores and honest per-app setup confirmations.
 * - Preserves all data automatically across in-place APK updates (same applicationId & signing key).
 * - Uses forward-compatible schema versioning (never wipes older versions' keys).
 * - Supports offline clipboard backup/restore text so users can carry settings across reinstalls
 *   or debug-to-release migrations with zero storage or internet permissions.
 */
final class SetupStateStore {
    private static final String PREFS = "separ_setup_state";
    private static final String KEY_SCHEMA_VERSION = "schema_version";
    private static final int CURRENT_SCHEMA_VERSION = 4;

    private static final String KEY_STORES = "selected_stores";
    private static final String KEY_OEM_STORES_SEEDED = "oem_stores_seeded_v1";
    private static final String KEY_CUSTOM_ALLOWED = "custom_allowed_installers";
    private static final String KEY_STATUS_PREFIX = "status_";
    private static final String KEY_AUTOBLOCKER = "samsung_autoblocker_status";
    private static final String KEY_FAMILY_PREFIX = "family_step_";
    private static final String KEY_ALERTS_ENABLED = "threat_alerts_enabled";
    private static final String KEY_LAST_ALERT_FP = "last_threat_alert_fp";
    private static final String KEY_LAST_ALERT_TS = "last_threat_alert_ts";
    private static final String KEY_PARENT_MODE = "parent_senior_mode";
    private static final String KEY_THEME_MODE = "theme_mode"; // 0=auto, 1=light, 2=dark
    private static final String KEY_LAST_AUDIT_TS = "last_audit_ts";
    private static final String KEY_LAST_AUDIT_HIGH = "last_audit_high";
    private static final String KEY_LAST_AUTO_ATTEMPT_TS = "last_auto_attempt_ts";
    private static final String KEY_LAST_AUTO_SUCCESS_TS = "last_auto_success_ts";
    private static final String KEY_LAST_AUTO_ERROR = "last_auto_error";
    private static final String KEY_LAST_JOB_SCHED_ERROR = "last_job_sched_error";
    private static final String KEY_LAST_RULES_IMPORT_TS = "last_rules_import_ts";
    private static final String KEY_LAST_RULES_IMPORT_ERR = "last_rules_import_err";
    private static final String KEY_ONBOARDING_DONE = "onboarding_done_v1";
    private static final String KEY_HISTORY_ENABLED = "opt_in_history_enabled";
    private static final String KEY_HISTORY_RAW = "opt_in_history_raw";
    private static final String KEY_AUDIT_SNAPSHOT = "audit_snapshot_v1";
    private static final String KEY_BANK_PIN_PREFIX = "bank_cert_pin_";

    private final SharedPreferences prefs;

    SetupStateStore(Context context) {
        this.prefs = context.getApplicationContext().getSharedPreferences(PREFS, Context.MODE_PRIVATE);
        migrateIfNeeded();
    }

    private void migrateIfNeeded() {
        int savedVersion = prefs.getInt(KEY_SCHEMA_VERSION, 1);
        if (savedVersion < CURRENT_SCHEMA_VERSION) {
            prefs.edit().putInt(KEY_SCHEMA_VERSION, CURRENT_SCHEMA_VERSION).apply();
        }
    }

    Set<String> getSelectedStores() {
        Set<String> saved = prefs.getStringSet(KEY_STORES, null);
        if (saved == null) {
            Set<String> defaults = new HashSet<>();
            defaults.add("com.android.vending");
            return defaults;
        }
        return new HashSet<>(saved);
    }

    void setSelectedStores(Set<String> stores) {
        prefs.edit().putStringSet(KEY_STORES, new HashSet<>(stores)).apply();
    }

    /**
     * One-time auto-inclusion of cryptographically verified OEM stores (e.g., Galaxy Store on Samsung,
     * GetApps on Xiaomi) so users don't get nagged to disable their own phone's official store,
     * while still allowing them to uncheck it at any time.
     */
    void seedVerifiedOemStoresOnce(Set<String> verifiedOemStorePkgs) {
        if (verifiedOemStorePkgs == null || verifiedOemStorePkgs.isEmpty()) return;
        if (prefs.getBoolean(KEY_OEM_STORES_SEEDED, false)) return;
        Set<String> current = getSelectedStores();
        current.addAll(verifiedOemStorePkgs);
        prefs.edit()
            .putStringSet(KEY_STORES, current)
            .putBoolean(KEY_OEM_STORES_SEEDED, true)
            .apply();
    }

    boolean isThreatAlertsEnabled() {
        return prefs.getBoolean(KEY_ALERTS_ENABLED, true);
    }

    void setThreatAlertsEnabled(boolean enabled) {
        prefs.edit().putBoolean(KEY_ALERTS_ENABLED, enabled).apply();
    }

    String getLastThreatAlertFingerprint() {
        return prefs.getString(KEY_LAST_ALERT_FP, "");
    }

    long getLastThreatAlertTimestamp() {
        return prefs.getLong(KEY_LAST_ALERT_TS, 0L);
    }

    void saveThreatAlertState(String fingerprint, long timestampMs) {
        prefs.edit()
            .putString(KEY_LAST_ALERT_FP, fingerprint == null ? "" : fingerprint)
            .putLong(KEY_LAST_ALERT_TS, timestampMs)
            .apply();
    }

    /**
     * User-added custom exception apps (explicitly NOT endorsed by Separ).
     */
    Set<String> getCustomAllowedApps() {
        Set<String> saved = prefs.getStringSet(KEY_CUSTOM_ALLOWED, null);
        return saved == null ? new HashSet<String>() : new HashSet<>(saved);
    }

    void addCustomAllowedApp(String packageName) {
        if (packageName == null || packageName.trim().isEmpty()) return;
        Set<String> current = getCustomAllowedApps();
        current.add(packageName.trim());
        prefs.edit().putStringSet(KEY_CUSTOM_ALLOWED, current).apply();
    }

    void removeCustomAllowedApp(String packageName) {
        Set<String> current = getCustomAllowedApps();
        if (current.remove(packageName)) {
            prefs.edit().putStringSet(KEY_CUSTOM_ALLOWED, current).apply();
        }
    }

    /**
     * Combined set of selected trusted stores + user-added custom exceptions.
     */
    Set<String> getAllExcludedPackages() {
        Set<String> all = getSelectedStores();
        all.addAll(getCustomAllowedApps());
        return all;
    }

    ProtectionSetupModel.Status getSourceStatus(String packageName) {
        String raw = prefs.getString(KEY_STATUS_PREFIX + packageName, null);
        return parseStatus(raw);
    }

    void setSourceStatus(String packageName, ProtectionSetupModel.Status status) {
        prefs.edit().putString(KEY_STATUS_PREFIX + packageName, status.name()).apply();
    }

    void setAllSourceStatuses(List<String> packageNames, ProtectionSetupModel.Status status) {
        if (packageNames == null || packageNames.isEmpty()) return;
        SharedPreferences.Editor editor = prefs.edit();
        for (String pkg : packageNames) {
            editor.putString(KEY_STATUS_PREFIX + pkg, status.name());
        }
        editor.apply();
    }

    Map<String, ProtectionSetupModel.Status> getAllSourceStatuses() {
        Map<String, ProtectionSetupModel.Status> result = new HashMap<>();
        for (Map.Entry<String, ?> entry : prefs.getAll().entrySet()) {
            String key = entry.getKey();
            if (key != null && key.startsWith(KEY_STATUS_PREFIX) && entry.getValue() instanceof String) {
                String pkg = key.substring(KEY_STATUS_PREFIX.length());
                result.put(pkg, parseStatus((String) entry.getValue()));
            }
        }
        return result;
    }

    ProtectionSetupModel.Status getAutoBlockerStatus() {
        return parseStatus(prefs.getString(KEY_AUTOBLOCKER, null));
    }

    void setAutoBlockerStatus(ProtectionSetupModel.Status status) {
        prefs.edit().putString(KEY_AUTOBLOCKER, status.name()).apply();
    }

    boolean getFamilyStepDone(String stepKey) {
        return prefs.getBoolean(KEY_FAMILY_PREFIX + stepKey, false);
    }

    void setFamilyStepDone(String stepKey, boolean done) {
        prefs.edit().putBoolean(KEY_FAMILY_PREFIX + stepKey, done).apply();
    }

    boolean isParentModeEnabled() {
        return prefs.getBoolean(KEY_PARENT_MODE, false);
    }

    void setParentModeEnabled(boolean enabled) {
        prefs.edit().putBoolean(KEY_PARENT_MODE, enabled).apply();
    }

    /** 0 = Auto (follow system dark mode), 1 = Light, 2 = Dark */
    int getThemeMode() {
        return prefs.getInt(KEY_THEME_MODE, 0);
    }

    void setThemeMode(int mode) {
        prefs.edit().putInt(KEY_THEME_MODE, Math.max(0, Math.min(2, mode))).apply();
    }

    long getLastAuditTimestampMs() {
        return prefs.getLong(KEY_LAST_AUDIT_TS, 0L);
    }

    int getLastAuditHighCount() {
        return prefs.getInt(KEY_LAST_AUDIT_HIGH, -1);
    }

    void saveLastAuditMeta(long timestampMs, int highCount) {
        prefs.edit()
            .putLong(KEY_LAST_AUDIT_TS, timestampMs)
            .putInt(KEY_LAST_AUDIT_HIGH, highCount)
            .apply();
    }

    String getAuditSnapshotRaw() {
        return prefs.getString(KEY_AUDIT_SNAPSHOT, "");
    }

    void saveAuditSnapshotRaw(String serialized) {
        prefs.edit().putString(KEY_AUDIT_SNAPSHOT, serialized == null ? "" : serialized).apply();
    }

    String getPinnedBankCert(String packageName) {
        if (packageName == null || packageName.isEmpty()) return "";
        return prefs.getString(KEY_BANK_PIN_PREFIX + packageName, "");
    }

    void savePinnedBankCert(String packageName, String certSha256) {
        if (packageName == null || packageName.isEmpty() || certSha256 == null || certSha256.isEmpty()) return;
        prefs.edit().putString(KEY_BANK_PIN_PREFIX + packageName, certSha256).apply();
    }

    long getLastAutoAttemptTs() { return prefs.getLong(KEY_LAST_AUTO_ATTEMPT_TS, 0L); }
    long getLastAutoSuccessTs() { return prefs.getLong(KEY_LAST_AUTO_SUCCESS_TS, 0L); }
    String getLastAutoError() { return prefs.getString(KEY_LAST_AUTO_ERROR, ""); }
    String getLastJobScheduleError() { return prefs.getString(KEY_LAST_JOB_SCHED_ERROR, ""); }

    void recordAutoAuditAttempt(long ts) {
        prefs.edit().putLong(KEY_LAST_AUTO_ATTEMPT_TS, ts).apply();
    }

    void recordAutoAuditSuccess(long ts) {
        prefs.edit().putLong(KEY_LAST_AUTO_SUCCESS_TS, ts).putString(KEY_LAST_AUTO_ERROR, "").apply();
    }

    void recordAutoAuditError(long ts, String errFa) {
        prefs.edit()
            .putLong(KEY_LAST_AUTO_ATTEMPT_TS, ts)
            .putString(KEY_LAST_AUTO_ERROR, errFa == null ? "" : errFa)
            .apply();
    }

    void saveLastJobScheduleError(String errFa) {
        prefs.edit().putString(KEY_LAST_JOB_SCHED_ERROR, errFa == null ? "" : errFa).apply();
    }

    long getLastRulesImportTs() { return prefs.getLong(KEY_LAST_RULES_IMPORT_TS, 0L); }
    String getLastRulesImportError() { return prefs.getString(KEY_LAST_RULES_IMPORT_ERR, ""); }

    void saveLastRulesImportSuccess(long ts) {
        prefs.edit().putLong(KEY_LAST_RULES_IMPORT_TS, ts).putString(KEY_LAST_RULES_IMPORT_ERR, "").apply();
    }

    void saveLastRulesImportError(String errFa) {
        prefs.edit().putString(KEY_LAST_RULES_IMPORT_ERR, errFa == null ? "" : errFa).apply();
    }

    boolean isOnboardingDone() { return prefs.getBoolean(KEY_ONBOARDING_DONE, false); }
    void setOnboardingDone(boolean done) { prefs.edit().putBoolean(KEY_ONBOARDING_DONE, done).apply(); }

    boolean isHistoryEnabled() { return prefs.getBoolean(KEY_HISTORY_ENABLED, false); }
    void setHistoryEnabled(boolean enabled) { prefs.edit().putBoolean(KEY_HISTORY_ENABLED, enabled).apply(); }
    String getHistoryRaw() { return prefs.getString(KEY_HISTORY_RAW, ""); }
    void saveHistoryRaw(String raw) { prefs.edit().putString(KEY_HISTORY_RAW, raw == null ? "" : raw).apply(); }
    void clearHistory() { prefs.edit().remove(KEY_HISTORY_RAW).apply(); }

    /**
     * Exports local setup state as a compact offline text snippet for clipboard backup.
     */
    String exportBackupText() {
        StringBuilder sb = new StringBuilder();
        sb.append("SEPAR_BACKUP_V1\n");
        sb.append("STORES=");
        boolean first = true;
        for (String s : getSelectedStores()) {
            if (!first) sb.append(",");
            sb.append(s);
            first = false;
        }
        sb.append("\nAUTOBLOCKER=").append(getAutoBlockerStatus().name()).append("\n");
        for (String custom : getCustomAllowedApps()) {
            sb.append("CUSTOM=").append(custom).append("\n");
        }
        for (Map.Entry<String, ProtectionSetupModel.Status> e : getAllSourceStatuses().entrySet()) {
            if (e.getValue() == ProtectionSetupModel.Status.USER_CONFIRMED) {
                sb.append("CONFIRMED=").append(e.getKey()).append("\n");
            }
        }
        return sb.toString();
    }

    /**
     * Imports a previously exported offline backup snippet. Returns count of restored items, or -1 if invalid.
     */
    int importBackupText(String text) {
        if (text == null || !text.trim().startsWith("SEPAR_BACKUP_V1")) {
            return -1;
        }
        SharedPreferences.Editor editor = prefs.edit();
        int restored = 0;
        String[] lines = text.split("\\r?\\n");
        for (String raw : lines) {
            String line = raw.trim();
            if (line.startsWith("STORES=")) {
                String val = line.substring("STORES=".length()).trim();
                Set<String> stores = new HashSet<>();
                if (!val.isEmpty()) {
                    for (String part : val.split(",")) {
                        String p = part.trim();
                        if (!p.isEmpty()) stores.add(p);
                    }
                }
                editor.putStringSet(KEY_STORES, stores);
                restored++;
            } else if (line.startsWith("AUTOBLOCKER=")) {
                ProtectionSetupModel.Status st = parseStatus(line.substring("AUTOBLOCKER=".length()).trim());
                editor.putString(KEY_AUTOBLOCKER, st.name());
                restored++;
            } else if (line.startsWith("CUSTOM=")) {
                String pkg = line.substring("CUSTOM=".length()).trim();
                if (!pkg.isEmpty()) {
                    Set<String> custom = getCustomAllowedApps();
                    custom.add(pkg);
                    editor.putStringSet(KEY_CUSTOM_ALLOWED, custom);
                    restored++;
                }
            } else if (line.startsWith("CONFIRMED=")) {
                String pkg = line.substring("CONFIRMED=".length()).trim();
                if (!pkg.isEmpty()) {
                    editor.putString(KEY_STATUS_PREFIX + pkg, ProtectionSetupModel.Status.USER_CONFIRMED.name());
                    restored++;
                }
            }
        }
        editor.putInt(KEY_SCHEMA_VERSION, CURRENT_SCHEMA_VERSION);
        editor.apply();
        return restored;
    }

    private static ProtectionSetupModel.Status parseStatus(String raw) {
        if (raw == null) return ProtectionSetupModel.Status.NEEDS_REVIEW;
        try {
            return ProtectionSetupModel.Status.valueOf(raw);
        } catch (IllegalArgumentException e) {
            return ProtectionSetupModel.Status.NEEDS_REVIEW;
        }
    }
}
