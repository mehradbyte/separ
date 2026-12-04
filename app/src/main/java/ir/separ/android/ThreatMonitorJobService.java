package ir.separ.android;

import android.app.job.JobInfo;
import android.app.job.JobParameters;
import android.app.job.JobScheduler;
import android.app.job.JobService;
import android.content.ComponentName;
import android.content.Context;
import android.os.Build;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Lightweight, battery-friendly periodic background audit (every 12 hours, battery-not-low on API 26+)
 * using Android's built-in JobScheduler (zero extra permissions, zero third-party deps).
 */
public final class ThreatMonitorJobService extends JobService {

    private static final int JOB_ID = 7021;
    private static final long PERIOD_MS = 12L * 60L * 60L * 1000L; // 12 hours
    private final ExecutorService worker = Executors.newSingleThreadExecutor();

    static void scheduleIfEnabled(Context context) {
        Context appCtx = context.getApplicationContext();
        SetupStateStore store = new SetupStateStore(appCtx);
        JobScheduler scheduler = (JobScheduler) appCtx.getSystemService(Context.JOB_SCHEDULER_SERVICE);
        if (scheduler == null) return;

        if (!store.isThreatAlertsEnabled()) {
            scheduler.cancel(JOB_ID);
            return;
        }

        // Avoid rescheduling if already pending
        if (Build.VERSION.SDK_INT >= 24 && scheduler.getPendingJob(JOB_ID) != null) {
            return;
        }

        JobInfo.Builder builder = new JobInfo.Builder(
            JOB_ID,
            new ComponentName(appCtx, ThreatMonitorJobService.class)
        ).setPeriodic(PERIOD_MS);

        if (Build.VERSION.SDK_INT >= 26) {
            builder.setRequiresBatteryNotLow(true);
        }

        try {
            scheduler.schedule(builder.build());
        } catch (RuntimeException ignored) {
            // Restricted by vendor power manager
        }
    }

    @Override
    public boolean onStartJob(final JobParameters params) {
        worker.execute(() -> {
            try {
                ThreatNotifier.scanAndNotifyIfNeeded(getApplicationContext());
            } catch (Throwable ignored) {
                // Never crash background job
            } finally {
                jobFinished(params, false);
            }
        });
        return true;
    }

    @Override
    public boolean onStopJob(JobParameters params) {
        return true;
    }

    @Override
    public void onDestroy() {
        worker.shutdownNow();
        super.onDestroy();
    }
}
