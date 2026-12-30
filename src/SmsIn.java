// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 oddbyte
package dev.oddbyte.jivingjibe;

import android.content.Context;
import android.content.Intent;
import android.provider.Telephony;
import android.telephony.SmsMessage;
import android.telephony.SubscriptionManager;

/**
 * Handles an incoming SMS_DELIVER broadcast for the default SMS app.
 * Main.SmsRx calls receive and nothing else.
 */
final class SmsIn {
    /**
     * Not instantiable.
     */
    private SmsIn() {
    }

    /**
     * Stores an incoming SMS in the system provider, hands it to the RCS keeper and posts
     * its notification (skipped for RCS verification codes, which tag the chat as a code chat).
     * @param cx the receiver context
     * @param it the SMS_DELIVER intent
     * @throws IllegalStateException when the provider refuses the insert
     */
    static void receive(Context cx, Intent it) {
        SmsMessage[] m4 = Telephony.Sms.Intents.getMessagesFromIntent(it);
        if (m4 == null) {
            RcsClient.p("sms_deliver received with no pdus");
            return;
        }
        StringBuilder sb = new StringBuilder();
        String ad = "?";
        long sn = 0L;
        boolean got = false;
        for (SmsMessage s4 : m4) {
            if (s4 == null) {
                continue;
            }
            if (sn == 0L) {
                sn = s4.getTimestampMillis();
            }
            RcsClient.p("sms_deliver from " + s4.getOriginatingAddress()
                    + " at " + s4.getTimestampMillis());
            if (s4.getMessageBody() != null) {
                sb.append(s4.getMessageBody());
            }
            if (!got && s4.getOriginatingAddress() != null) {
                ad = s4.getOriginatingAddress();
                got = true;
            }
        }
        String bd = sb.toString();
        RcsClient.p("sms_deliver body " + bd.length() + " chars"); // Messages (fork): never log message text
        long ts = System.currentTimeMillis();
        Db d4 = Db.one(cx);
        long th = d4.tid(ad, 0);
        int sn4 = it.getIntExtra(SubscriptionManager.EXTRA_SUBSCRIPTION_INDEX,
                SubscriptionManager.INVALID_SUBSCRIPTION_ID);
        if (sn4 >= 0) {
            d4.ssb(th, sn4);
        }
        String id = d4.add(th, 0, bd, ts, Db.WSMS, 0, null, null, null,
                android.provider.Telephony.Sms.MESSAGE_TYPE_INBOX, sn == 0L ? ts : sn);
        String[] rx = Tgm.smsReaction(bd);
        if (rx != null) d4.reactText(th, id, ad, rx[0], rx[1], "1".equals(rx[2]), ts);
        boolean kp = RcsKeep.onSms(cx, ad, bd, sn4);
        if (kp) d4.sv("vc:" + th, "1");
        // Messages (fork): only the sign-in code itself goes without a notification; a chat is never muted for
        // good just because a code once arrived in it
        if (!kp) Notify.message(cx, th, ad, bd, ts, id);
    }

    /**
     * Takes the provider change broadcasts that the default SMS app gets.
     */
    public static final class Prv extends android.content.BroadcastReceiver {
        /**
         * Logs the change and wakes the store listener, so a live screen draws the provider again.
         * @param cx the context
         * @param it the broadcast intent
         */
        @Override
        public void onReceive(Context cx, Intent it) {
            // Messages (fork): any app can send this broadcast, so it only ever triggers a redraw (which reads
            // the real provider) and nothing from the intent goes into the log
            String action = it.getAction();
            if (!Telephony.Sms.Intents.ACTION_EXTERNAL_PROVIDER_CHANGE.equals(action)
                    && !"android.intent.action.CONTENT_CHANGED".equals(action)) return;
            Db.fire();
        }
    }

    /**
     * Takes the SIM storage full broadcast.
     */
    public static final class Full extends android.content.BroadcastReceiver {
        /**
         * Logs the SIM storage state and tells the user that the SIM holds no more messages.
         * @param cx the context
         * @param it the broadcast intent
         */
        @Override
        public void onReceive(Context cx, Intent it) {
            RcsClient.p("sim storage full on sub " + it.getIntExtra(SubscriptionManager.EXTRA_SUBSCRIPTION_INDEX,
                    SubscriptionManager.INVALID_SUBSCRIPTION_ID) + ", the radio stores no more class 2 messages");
            Notify.simFull(cx, it.getIntExtra(SubscriptionManager.EXTRA_SUBSCRIPTION_INDEX,
                    SubscriptionManager.INVALID_SUBSCRIPTION_ID));
        }
    }

    /**
     * Logs every SMS_RECEIVED and DATA_SMS_RECEIVED broadcast (any port), and hands SMS_RECEIVED text to the RCS keeper and to a Constellation MT check.
     */
    public static final class Raw extends android.content.BroadcastReceiver {
        /**
         * Writes the action, the port, the sender, and the text / data of each part to the app log, then passes SMS_RECEIVED text to {@code Cns.mtin} (per part) and {@code RcsKeep.onSms}.
         * @param cx the context
         * @param it the broadcast intent
         */
        @Override
        public void onReceive(Context cx, Intent it) {
            SmsMessage[] m4 = Telephony.Sms.Intents.getMessagesFromIntent(it);
            RcsClient.p("sms raw: " + it.getAction() + " data " + it.getDataString() + " sub "
                    + it.getIntExtra(SubscriptionManager.EXTRA_SUBSCRIPTION_INDEX, SubscriptionManager.INVALID_SUBSCRIPTION_ID)
                    + ", " + (m4 == null ? 0 : m4.length) + " parts");
            if (m4 == null) {
                return;
            }
            boolean rcv = Telephony.Sms.Intents.SMS_RECEIVED_ACTION.equals(it.getAction());
            int sn4 = it.getIntExtra(SubscriptionManager.EXTRA_SUBSCRIPTION_INDEX, SubscriptionManager.INVALID_SUBSCRIPTION_ID);
            if (sn4 == SubscriptionManager.INVALID_SUBSCRIPTION_ID) sn4 = it.getIntExtra("subscription", sn4);
            StringBuilder sb = new StringBuilder();
            String ad = null;
            for (SmsMessage s4 : m4) {
                if (s4 == null) {
                    RcsClient.p("sms raw: part that doesn't decode");
                    continue;
                }
                // Messages (fork): never log message text or its raw bytes, only their sizes
                RcsClient.p("sms raw: from " + s4.getOriginatingAddress() + " at " + s4.getTimestampMillis()
                        + " body " + (s4.getMessageBody() == null ? "none" : s4.getMessageBody().length() + " chars")
                        + " data " + (s4.getUserData() == null ? "none" : s4.getUserData().length + " bytes"));
                if (rcv && s4.getMessageBody() != null) {
                    Cns.mtin(sn4, s4.getOriginatingAddress(), s4.getMessageBody());
                }
                if (s4.getMessageBody() != null) {
                    sb.append(s4.getMessageBody());
                }
                if (ad == null) {
                    ad = s4.getOriginatingAddress();
                }
            }
            if (rcv) {
                RcsKeep.onSms(cx, ad, sb.toString(), it.getIntExtra(SubscriptionManager.EXTRA_SUBSCRIPTION_INDEX,
                        SubscriptionManager.INVALID_SUBSCRIPTION_ID));
            }
        }
    }

    /** Posts a quiet notice for a normal cell broadcast (the system handles emergency alerts). */
    public static final class Cb extends android.content.BroadcastReceiver {
        /**
         * Posts a quiet area notice for a non-emergency cell broadcast, read by reflection because {@code SmsCbMessage} is a system api.
         * @param cx the context
         * @param it the broadcast intent, with the cell broadcast message in the {@code "message"} extra
         */
        @Override
        public void onReceive(Context cx, Intent it) {
            android.os.Parcelable p4 = it.getParcelableExtra("message");
            if (p4 == null) {
                RcsClient.p("cell broadcast received with no message extra");
                return;
            }
            try {
                Class<?> c4 = p4.getClass();
                boolean em = (Boolean) c4.getMethod("isEmergencyMessage").invoke(p4);
                int sn = (Integer) c4.getMethod("getSerialNumber").invoke(p4);
                int sc = (Integer) c4.getMethod("getServiceCategory").invoke(p4);
                String bd = (String) c4.getMethod("getMessageBody").invoke(p4);
                RcsClient.p("cell broadcast serial " + sn + " category " + sc + " emergency " + em);
                if (em || bd == null || bd.isEmpty()) return;
                Notify.area(cx, sn, bd);
            } catch (ReflectiveOperationException | ClassCastException e4) {
                RcsClient.err("error reading the cell broadcast message", e4);
            }
        }
    }
}
