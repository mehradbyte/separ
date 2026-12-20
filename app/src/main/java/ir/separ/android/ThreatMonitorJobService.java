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
 * Lightweight, battery-friendly periodic background audit (~12h approximate interval,
 * persisted across reboots via setPersisted(true) + RECEIVE_BOOT_COMPLETED).
 *
 * Reliability guarantees (Section 4):
 * - Checks `isPersisted()` on existing jobs so users upgrading from v1.2.3 automatically
 *   migrate from non-persisted to persisted jobs without needlessly rescheduling healthy jobs.
 * - Preserves user OFF preference across upgrades and restarts.
 * - Records real attempt, success, and error timestamps separately from manual scans.
 */
public final class ThreatMonitorJobService extends JobService {

    static final int JOB_ID = 7021;
    private static final long PERIOD_MS = 12L * 60L * 60L * 1000L; // ~12 hours (OS may defer)
    private final ExecutorService worker = Executors.newSingleThreadExecutor();

    enum JobHealth {
        DISABLED("خاموش (طبق انتخاب شما)"),
        REGISTERED_PERSISTED("ثبت‌شده و پایدار پس از ری‌استارت"),
        REGISTERED_NOT_PERSISTED("ثبت‌شده اما بدون ماندگاری پس از ری‌استارت"),
        NOT_REGISTERED("ثبت نشده است");

        final String labelFa;

        JobHealth(String labelFa) {
            this.labelFa = labelFa;
        }
    }

    static JobHealth inspectJobHealth(Context context) {
        Context appCtx = context.getApplicationContext();
        SetupStateStore store = new SetupStateStore(appCtx);
        if (!store.isThreatAlertsEnabled()) {
            return JobHealth.DISABLED;
        }
        JobScheduler scheduler = (JobScheduler) appCtx.getSystemService(Context.JOB_SCHEDULER_SERVICE);
        if (scheduler == null) return JobHealth.NOT_REGISTERED;
        JobInfo existing = findPendingJob(scheduler);
        if (existing == null) return JobHealth.NOT_REGISTERED;
        return existing.isPersisted() ? JobHealth.REGISTERED_PERSISTED : JobHealth.REGISTERED_NOT_PERSISTED;
    }

    private static JobInfo findPendingJob(JobScheduler scheduler) {
        if (Build.VERSION.SDK_INT >= 24) {
            return scheduler.getPendingJob(JOB_ID);
        }
        for (JobInfo j : scheduler.getAllPendingJobs()) {
            if (j != null && j.getId() == JOB_ID) return j;
        }
        return null;
    }

    static void scheduleIfEnabled(Context context) {
        Context appCtx = context.getApplicationContext();
        SetupStateStore store = new SetupStateStore(appCtx);
        JobScheduler scheduler = (JobScheduler) appCtx.getSystemService(Context.JOB_SCHEDULER_SERVICE);
        if (scheduler == null) {
            store.saveLastJobScheduleError("سرویس زمان‌بندی سیستم‌عامل (JobScheduler) در دسترس نیست.");
            return;
        }

        if (!store.isThreatAlertsEnabled()) {
            scheduler.cancel(JOB_ID);
            store.saveLastJobScheduleError("");
            return;
        }

        // Do NOT recreate a healthy persisted job on every app launch; DO migrate old non-persisted jobs.
        JobInfo existing = findPendingJob(scheduler);
        if (existing != null && existing.isPersisted()) {
            store.saveLastJobScheduleError("");
            return;
        }
        if (existing != null) {
            scheduler.cancel(JOB_ID);
        }

        JobInfo.Builder builder = new JobInfo.Builder(
            JOB_ID,
            new ComponentName(appCtx, ThreatMonitorJobService.class)
        )
            .setPeriodic(PERIOD_MS)
            .setPersisted(true);

        if (Build.VERSION.SDK_INT >= 26) {
            builder.setRequiresBatteryNotLow(true);
        }

        try {
            int rc = scheduler.schedule(builder.build());
            if (rc == JobScheduler.RESULT_SUCCESS) {
                store.saveLastJobScheduleError("");
                return;
            }
            store.saveLastJobScheduleError("ثبت زمان‌بندی پس‌زمینه توسط سیستم‌عامل رد شد.");
        } catch (RuntimeException e) {
            // Fallback without setPersisted if ROM blocks boot-persisted jobs
            try {
                JobInfo.Builder fallback = new JobInfo.Builder(
                    JOB_ID,
                    new ComponentName(appCtx, ThreatMonitorJobService.class)
                ).setPeriodic(PERIOD_MS);
                if (Build.VERSION.SDK_INT >= 26) {
                    fallback.setRequiresBatteryNotLow(true);
                }
                int rc2 = scheduler.schedule(fallback.build());
                store.saveLastJobScheduleError(
                    rc2 == JobScheduler.RESULT_SUCCESS
                        ? "ثبت شد اما سیستم‌عامل ماندگاری پس از ری‌استارت را محدود کرده است."
                        : "ثبت زمان‌بندی پس‌زمینه ناموفق بود."
                );
            } catch (RuntimeException ignoredAgain) {
                store.saveLastJobScheduleError("محدودیت مدیریت باتری گوشی مانع ثبت بررسی دوره‌ای شد.");
            }
        }
    }

    @Override
    public boolean onStartJob(final JobParameters params) {
        final Context appCtx = getApplicationContext();
        final SetupStateStore store = new SetupStateStore(appCtx);
        final long attemptTs = System.currentTimeMillis();
        store.recordAutoAuditAttempt(attemptTs);
        worker.execute(() -> {
            try {
                ThreatNotifier.BackgroundScanOutcome outcome = ThreatNotifier.scanAndNotifyWithOutcome(appCtx);
                if (outcome.completedCleanly) {
                    store.recordAutoAuditSuccess(System.currentTimeMillis());
                } else {
                    store.recordAutoAuditError(attemptTs, outcome.errorFa);
                }
            } catch (Throwable t) {
                store.recordAutoAuditError(attemptTs, "خطا در اجرای بررسی دوره‌ای پس‌زمینه.");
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
