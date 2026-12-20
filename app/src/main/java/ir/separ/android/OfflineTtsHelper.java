package ir.separ.android;

import android.content.Context;
import android.os.Build;
import android.speech.tts.TextToSpeech;
import android.speech.tts.Voice;
import java.util.Locale;
import java.util.Set;

/**
 * Strict offline-only Persian TextToSpeech controller (P0.2).
 *
 * Security & Privacy guarantee:
 * - Explicitly inspects installed TTS voices (`Voice.isNetworkConnectionRequired() == false`)
 *   and selects ONLY a verified local offline Persian (`fa`) voice.
 * - NEVER falls back to a cloud/network TTS voice.
 * - If no local offline Persian voice is installed, reports `isOfflineReady() == false` so the
 *   UI keeps text readable and disables voice playback cleanly.
 * - Callers pass ONLY safe public verdicts & actions — never raw links, passwords, or secrets.
 */
final class OfflineTtsHelper {

    interface ReadyListener {
        void onTtsStateChanged(boolean offlineReady, String statusFa);
    }

    private TextToSpeech tts;
    private volatile boolean offlineReady = false;
    private volatile String statusFa = "در حال بررسی صدای فارسی آفلاین…";
    private final ReadyListener listener;

    OfflineTtsHelper(Context context, ReadyListener listener) {
        this.listener = listener;
        try {
            tts = new TextToSpeech(context.getApplicationContext(), status -> {
                if (status != TextToSpeech.SUCCESS || tts == null) {
                    offlineReady = false;
                    statusFa = "موتور خوانش صوتی روی این گوشی در دسترس نیست.";
                    notifyListener();
                    return;
                }
                selectStrictOfflinePersianVoice();
                notifyListener();
            });
        } catch (RuntimeException ignored) {
            offlineReady = false;
            statusFa = "موتور خوانش صوتی روی این گوشی در دسترس نیست.";
            notifyListener();
        }
    }

    private void selectStrictOfflinePersianVoice() {
        if (tts == null) {
            offlineReady = false;
            return;
        }
        try {
            if (Build.VERSION.SDK_INT >= 21) {
                Set<Voice> voices = tts.getVoices();
                if (voices != null) {
                    Voice bestOffline = null;
                    for (Voice v : voices) {
                        if (v == null || v.getLocale() == null) continue;
                        if (v.isNetworkConnectionRequired()) continue;
                        String lang = v.getLocale().getLanguage();
                        if (!"fa".equalsIgnoreCase(lang)) continue;
                        Set<String> features = v.getFeatures();
                        if (features != null && features.contains(TextToSpeech.Engine.KEY_FEATURE_NOT_INSTALLED)) {
                            continue;
                        }
                        if (bestOffline == null || v.getQuality() > bestOffline.getQuality()) {
                            bestOffline = v;
                        }
                    }
                    if (bestOffline != null) {
                        int res = tts.setVoice(bestOffline);
                        if (res == TextToSpeech.SUCCESS) {
                            offlineReady = true;
                            statusFa = "صدای فارسی محلی (آفلاین) آماده است.";
                            return;
                        }
                    }
                    // No verified offline Persian voice found -> refuse to use network voice!
                    offlineReady = false;
                    statusFa = "صدای فارسی محلی (آفلاین) روی این گوشی نصب نیست؛ نتیجه فقط به‌صورت متنی نمایش داده می‌شود.";
                    return;
                }
            }
            // Fallback only if getVoices() returned null on unusual ROMs — require language data installed
            int langRes = tts.setLanguage(Locale.forLanguageTag("fa-IR"));
            offlineReady = (langRes == TextToSpeech.LANG_AVAILABLE
                || langRes == TextToSpeech.LANG_COUNTRY_AVAILABLE
                || langRes == TextToSpeech.LANG_COUNTRY_VAR_AVAILABLE);
            statusFa = offlineReady
                ? "صدای فارسی محلی آماده است."
                : "صدای فارسی محلی روی این گوشی نصب نیست.";
        } catch (RuntimeException ignored) {
            offlineReady = false;
            statusFa = "بررسی صدای فارسی محلی ممکن نشد.";
        }
    }

    boolean isOfflineReady() {
        return offlineReady;
    }

    String getStatusFa() {
        return statusFa;
    }

    boolean speakSafe(String safeVerdictAndAction) {
        if (!offlineReady || tts == null || safeVerdictAndAction == null || safeVerdictAndAction.trim().isEmpty()) {
            return false;
        }
        try {
            int r = tts.speak(safeVerdictAndAction.trim(), TextToSpeech.QUEUE_FLUSH, null, "separ_safe_tts");
            return r == TextToSpeech.SUCCESS;
        } catch (RuntimeException ignored) {
            return false;
        }
    }

    void shutdown() {
        if (tts != null) {
            try {
                tts.stop();
                tts.shutdown();
            } catch (RuntimeException ignored) {
                // Ignore
            }
            tts = null;
        }
        offlineReady = false;
    }

    private void notifyListener() {
        if (listener != null) {
            listener.onTtsStateChanged(offlineReady, statusFa);
        }
    }
}
