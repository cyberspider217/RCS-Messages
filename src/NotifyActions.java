// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 oddbyte
package dev.oddbyte.jivingjibe;

import android.app.RemoteInput;
import android.content.BroadcastReceiver;
import android.content.ClipData;
import android.content.ClipDescription;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.os.Bundle;
import android.os.PersistableBundle;

/**
 * Handles the Reply, Mark as read and Copy actions of the message notifications.
 * Declare it in the manifest with exported false and no intent filter.
 */
public final class NotifyActions extends BroadcastReceiver {
    static final String REPLY = "dev.oddbyte.jivingjibe.action.REPLY";
    static final String READ = "dev.oddbyte.jivingjibe.action.READ";
    static final String COPY = "dev.oddbyte.jivingjibe.action.COPY";
    static final String KEY_REPLY = "reply";
    static final String EXTRA_CODE = "code";

    /**
     * Runs one notification action.
     * @param cx the receiver context
     * @param it the action intent, which carries the thread id and, for Copy, the code
     * @throws IllegalStateException when a Reply intent holds no remote input result
     * @throws IllegalArgumentException when the intent action is not one of the three
     */
    @Override
    public void onReceive(Context cx, Intent it) {
        long th = it.getLongExtra(Notify.EXTRA_THREAD, -1L);
        switch (it.getAction()) {
            case COPY:
                copy(cx, it.getStringExtra(EXTRA_CODE));
                break;
            case READ:
                read(cx, th, goAsync());
                break;
            case REPLY:
                reply(cx, it, th);
                break;
            default:
                throw new IllegalArgumentException("unknown notification action " + it.getAction());
        }
    }

    /**
     * Puts a code on the clipboard and marks the clip as sensitive. It posts no notice.
     * @param cx any context
     * @param code the code text
     */
    private static void copy(Context cx, String code) {
        ClipData cd = ClipData.newPlainText("Code", code);
        PersistableBundle pb = new PersistableBundle();
        pb.putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true);
        cd.getDescription().setExtras(pb);
        cx.getSystemService(ClipboardManager.class).setPrimaryClip(cd);
    }

    /**
     * Marks a thread as read, removes its notification, and sends the read receipts on a worker thread.
     * @param cx any context
     * @param th the system thread id
     * @param pr the pending result of this broadcast, finished when the worker ends
     */
    private static void read(Context cx, long th, PendingResult pr) {
        new Thread(() -> {
            try {
                Db db = Db.one(cx);
                db.markRead(th);
                String ad = RcsClient.rdto(cx, db, th);
                Notify.clear(cx, th);
                if (ad != null) RcsClient.p("read receipt " + ad + ": " + RcsClient.act(cx, "rdnow", ad, db.sbi(th)));
            } finally {
                pr.finish();
            }
        }, "jj-read").start();
    }

    /**
     * Sends the typed reply on a worker thread and reposts the notification with the result (an empty reply does nothing).
     * @param cx any context
     * @param it the Reply intent
     * @param th the system thread id
     * @throws IllegalStateException when the intent holds no remote input result
     */
    private void reply(Context cx, Intent it, long th) {
        Bundle rs = RemoteInput.getResultsFromIntent(it);
        if (rs == null) {
            throw new IllegalStateException("the reply intent holds no remote input result");
        }
        CharSequence cs = rs.getCharSequence(KEY_REPLY);
        if (cs == null || cs.length() == 0) return;
        String tx = cs.toString();
        PendingResult pr = goAsync();
        new Thread(() -> {
            try {
                String r4;
                try {
                    r4 = RcsClient.send(cx, Db.one(cx), th, tx, null, "", "");
                } catch (RuntimeException e4) {
                    Notify.failed(cx, th, e4.toString());
                    throw e4;
                }
                if (Later.sent(r4)) {
                    Notify.sent(cx, th, tx, System.currentTimeMillis());
                } else {
                    Notify.failed(cx, th, r4);
                }
            } finally {
                pr.finish();
            }
        }, "jj-reply").start();
    }
}
