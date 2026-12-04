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
    private static final int CURRENT_SCHEMA_VERSION = 2;

    private static final String KEY_STORES = "selected_stores";
    private static final String KEY_OEM_STORES_SEEDED = "oem_stores_seeded_v1";
    private static final String KEY_CUSTOM_ALLOWED = "custom_allowed_installers";
    private static final String KEY_STATUS_PREFIX = "status_";
    private static final String KEY_AUTOBLOCKER = "samsung_autoblocker_status";
    private static final String KEY_FAMILY_PREFIX = "family_step_";
    private static final String KEY_ALERTS_ENABLED = "threat_alerts_enabled";
    private static final String KEY_LAST_ALERT_FP = "last_threat_alert_fp";
    private static final String KEY_LAST_ALERT_TS = "last_threat_alert_ts";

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
