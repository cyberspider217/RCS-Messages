// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 oddbyte
package dev.oddbyte.jivingjibe;

import android.app.AlarmManager;
import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import java.util.Calendar;
import java.util.List;

/**
 * A daily reminder of the saved contacts whose birthday is today, w/ one morning alarm.
 */
final class Bday {
    static final String FIRE = "dev.oddbyte.jivingjibe.action.BDAY";

    /**
     * Not instantiable.
     */
    private Bday() {
    }

    /**
     * Arms the next 9 am alarm, replacing any one still pending.
     * @param cx any context
     */
    static void schedule(Context cx) {
        Calendar c4 = Calendar.getInstance();
        c4.set(Calendar.HOUR_OF_DAY, 9);
        c4.set(Calendar.MINUTE, 0);
        c4.set(Calendar.SECOND, 0);
        c4.set(Calendar.MILLISECOND, 0);
        if (c4.getTimeInMillis() <= System.currentTimeMillis()) c4.add(Calendar.DAY_OF_MONTH, 1);
        try {
            cx.getSystemService(AlarmManager.class)
                    .setExactAndAllowWhileIdle(AlarmManager.RTC_WAKEUP, c4.getTimeInMillis(), pending(cx));
        } catch (SecurityException ex) {
            RcsClient.err("arming the birthday reminder", ex);
        }
    }

    /**
     * Builds the alarm intent.
     * @param cx any context
     * @return an immutable broadcast to the receiver
     */
    private static PendingIntent pending(Context cx) {
        return PendingIntent.getBroadcast(cx, 0, new Intent(cx, Rx.class).setAction(FIRE),
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
    }

    /** Posts the morning reminder, and arms the alarm again after a boot or an update. */
    public static final class Rx extends BroadcastReceiver {
        /**
         * Arms the next alarm, then posts a reminder when a saved contact has a birthday today.
         * @param cx the receiver context
         * @param in the broadcast intent
         */
        @Override
        public void onReceive(Context cx, Intent in) {
            Context ap = cx.getApplicationContext();
            schedule(ap);
            if (!FIRE.equals(in.getAction())) return;
            if (ap.checkSelfPermission(android.Manifest.permission.READ_CONTACTS)
                    != PackageManager.PERMISSION_GRANTED) {
                return;
            }
            PendingResult pr = goAsync();
            Chat.WORK.execute(() -> {
                try {
                    List<String> ns = Contacts.bdaysToday(ap);
                    if (!ns.isEmpty()) Notify.bday(ap, ns);
                } catch (SecurityException | IllegalStateException ex) {
                    RcsClient.err("reading the birthdays of today", ex);
                } finally {
                    pr.finish();
                }
            });
        }
    }
}
