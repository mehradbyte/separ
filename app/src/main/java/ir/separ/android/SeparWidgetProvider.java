package ir.separ.android;

import android.app.PendingIntent;
import android.appwidget.AppWidgetManager;
import android.appwidget.AppWidgetProvider;
import android.content.Context;
import android.content.Intent;
import android.os.Build;
import android.widget.RemoteViews;

/**
 * 1-Tap Home Screen Widget ("ویجت صفحه اصلی سپر").
 * Lets users (and parents) paste & check any copied SMS/link or start a phone scan in a single tap.
 */
public final class SeparWidgetProvider extends AppWidgetProvider {

    @Override
    public void onUpdate(Context context, AppWidgetManager appWidgetManager, int[] appWidgetIds) {
        if (appWidgetIds == null) return;
        for (int widgetId : appWidgetIds) {
            RemoteViews views = new RemoteViews(context.getPackageName(), R.layout.widget_separ);

            Intent pasteIntent = new Intent(context, LinkCheckActivity.class);
            pasteIntent.putExtra(LinkCheckActivity.EXTRA_AUTO_PASTE, true);
            pasteIntent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP);
            views.setOnClickPendingIntent(
                R.id.widget_btn_paste,
                pendingActivity(context, 901, pasteIntent)
            );

            Intent auditIntent = new Intent(context, PermissionsAuditActivity.class);
            auditIntent.putExtra(PermissionsAuditActivity.EXTRA_AUTO_SCAN, true);
            auditIntent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP);
            views.setOnClickPendingIntent(
                R.id.widget_btn_audit,
                pendingActivity(context, 902, auditIntent)
            );

            Intent homeIntent = new Intent(context, MainActivity.class);
            homeIntent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP);
            views.setOnClickPendingIntent(
                R.id.widget_root_title,
                pendingActivity(context, 903, homeIntent)
            );

            appWidgetManager.updateAppWidget(widgetId, views);
        }
    }

    private static PendingIntent pendingActivity(Context context, int requestCode, Intent intent) {
        int flags = PendingIntent.FLAG_UPDATE_CURRENT;
        if (Build.VERSION.SDK_INT >= 23) {
            flags |= PendingIntent.FLAG_IMMUTABLE;
        }
        return PendingIntent.getActivity(context, requestCode, intent, flags);
    }
}
