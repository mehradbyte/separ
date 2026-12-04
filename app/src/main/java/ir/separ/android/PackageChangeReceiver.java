package ir.separ.android;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import java.util.concurrent.Executors;

/**
 * Lightweight receiver triggered on app install/update events (where permitted by OS)
 * to run an immediate offline check and alert only if a high-risk threat is detected.
 */
public final class PackageChangeReceiver extends BroadcastReceiver {

    @Override
    public void onReceive(final Context context, Intent intent) {
        if (context == null || intent == null) return;
        String action = intent.getAction();
        if (!Intent.ACTION_PACKAGE_ADDED.equals(action) && !Intent.ACTION_PACKAGE_REPLACED.equals(action)) {
            return;
        }
        final PendingResult pr = goAsync();
        final Context appCtx = context.getApplicationContext();
        final java.util.concurrent.ExecutorService exec = Executors.newSingleThreadExecutor();
        exec.execute(() -> {
            try {
                ThreatNotifier.scanAndNotifyIfNeeded(appCtx);
            } catch (Throwable ignored) {
                // Non-fatal
            } finally {
                try {
                    pr.finish();
                } catch (Throwable ignored) {
                    // Already finished
                }
                exec.shutdown();
            }
        });
    }
}
