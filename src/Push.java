// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 oddbyte
package dev.oddbyte.jivingjibe;

import android.app.AlarmManager;
import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.ContentProvider;
import android.content.ContentProviderClient;
import android.content.ContentValues;
import android.content.Context;
import android.content.Intent;
import android.database.Cursor;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.Uri;
import android.os.Bundle;
import android.os.PowerManager;
import android.os.RemoteException;
import android.os.SystemClock;
import android.service.carrier.CarrierMessagingClientService;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;

/**
 * Keeps one ReceiveMessages stream open for each RCS line, so a message lands the moment the
 * server sends it.
 * The system binds Svc while this app holds the SMS role, so the :rx process stays alive with no
 * notification. That process just holds sockets. Every token read, message store and ack runs
 * in the main process through Hub, because the RcsClient and Tgm state lives there.
 */
final class Push {
    static final String AUTH = "dev.oddbyte.jivingjibe.hub";
    static final String POKE = "dev.oddbyte.jivingjibe.POKE";
    static final String WATCH = "dev.oddbyte.jivingjibe.WATCH";
    static final String WTAG = "messages:push";
    static final long GAP = 40000L;
    static final long HOLD = 15000L;
    static final long WAKE = 30000L;
    static final long RTRY = 30000L;
    static final long PING = 30000L;
    static final int CTMO = 20000;
    static final Map<String, Line> LN = new ConcurrentHashMap<>();
    static final ScheduledExecutorService EX = Executors.newSingleThreadScheduledExecutor();
    static volatile boolean LIVE;
    static volatile boolean REG;
    static volatile Network NW;

    /** Reacts to a new default network: a changed network reopens every stream at once. */
    static final ConnectivityManager.NetworkCallback NCB = new ConnectivityManager.NetworkCallback() {
        /**
         * Reopens each stream when the default network changed, or ends each retry wait when
         * the same network came back.
         * @param nw the network that came up
         */
        @Override
        public void onAvailable(Network nw) {
            boolean ch = NW != null && !nw.equals(NW);
            NW = nw;
            for (Line l4 : LN.values()) {
                l4.kick(ch);
            }
        }
    };

    /**
     * Not instantiable.
     */
    private Push() {}

    /**
     * Writes one line to the rcsc log while the debug log switch is on.
     * @param s4 the text, which must hold no token
     */
    static void p(String s4) {
        RcsClient.p("push: " + s4);
    }

    /**
     * Calls one Hub method in the main process.
     * It holds an unstable client, so a crash of the main process ends the call with an error
     * and leaves :rx alive.
     * @param cx any context
     * @param m4 the method name: lines, open, item or bad
     * @param a4 the sub id of the line, or null
     * @param x4 the extra values, or null
     * @return the Bundle that Hub returned
     * @throws IOException when the provider is absent, its process died, or Hub threw. The
     *     text of a Hub failure arrives as the message of the wrapped exception
     */
    static Bundle hub(Context cx, String m4, String a4, Bundle x4) throws IOException {
        try (ContentProviderClient c4 = cx.getContentResolver().acquireUnstableContentProviderClient(AUTH)) {
            if (c4 == null) {
                throw new IOException("no provider answers to " + AUTH);
            }
            return c4.call(m4, a4, x4);
        } catch (RemoteException | RuntimeException e4) {
            throw new IOException("hub " + m4 + " failed: " + e4.getMessage(), e4);
        }
    }

    /**
     * Asks :rx to read the line list and the debug log switch again, and to reopen every
     * stream that waits.
     * The keep pass sends this when it ends, so a stream that waited for a token reads the new
     * one. A stopped :rx process starts for the broadcast and drops it while Svc is not bound.
     * @param cx any context
     */
    static void poke(Context cx) {
        cx.sendBroadcast(new Intent(POKE).setClass(cx, Rx.class));
    }

    /**
     * Starts the stream work of :rx: the network callback and one line list read.
     * @param cx the bound service
     * @throws IllegalArgumentException when the callback is still registered, which just a
     *     second Svc instance in the same process causes
     */
    static void on(Context cx) {
        Context ap = cx.getApplicationContext();
        LIVE = true;
        ap.getSystemService(ConnectivityManager.class).registerDefaultNetworkCallback(NCB);
        REG = true;
        EX.execute(() -> sync(ap));
    }

    /**
     * Stops every stream of :rx and removes the network callback.
     * @param cx the service that the system unbinds
     */
    static void off(Context cx) {
        LIVE = false;
        if (REG) {
            cx.getApplicationContext().getSystemService(ConnectivityManager.class).unregisterNetworkCallback(NCB);
            REG = false;
        }
        NW = null;
        EX.execute(() -> {
            for (Line l4 : LN.values()) {
                l4.halt();
            }
            LN.clear();
        });
    }

    /**
     * Matches the running streams to the line list of the main process.
     * It copies the debug log switch of the main process, starts a stream for each new line,
     * stops the stream of each line that left, and wakes each stream that waits. A failed
     * read tries again in 30 seconds. It runs on EX alone.
     * @param cx the app context
     */
    static void sync(Context cx) {
        if (!LIVE) {
            return;
        }
        Bundle b4;
        try {
            b4 = hub(cx, "lines", null, null);
        } catch (IOException e4) {
            p("line list read failed, next try in " + RTRY / 1000L + " s: " + e4.getMessage());
            EX.schedule(() -> sync(cx), RTRY, TimeUnit.MILLISECONDS);
            return;
        }
        ArrayList<String> sb = b4.getStringArrayList("sb");
        ArrayList<String> ms = b4.getStringArrayList("ms");
        for (Iterator<Map.Entry<String, Line>> it = LN.entrySet().iterator(); it.hasNext(); ) {
            Map.Entry<String, Line> e4 = it.next();
            if (!sb.contains(e4.getKey())) {
                p(e4.getValue().ms + " (line " + e4.getKey() + ") left the line list, stream stops");
                e4.getValue().halt();
                it.remove();
            }
        }
        for (int k4 = 0; k4 < sb.size(); k4++) {
            Line l4 = LN.get(sb.get(k4));
            if (l4 == null) {
                l4 = new Line(cx, sb.get(k4), ms.get(k4));
                LN.put(sb.get(k4), l4);
                l4.start();
            } else {
                l4.poke();
            }
        }
    }

    /**
     * Reads the gRPC status out of the trailers of a stream.
     * @param r4 the answer of the stream
     * @return the status number, or -1 when the trailers carry none
     * @throws NumberFormatException when the grpc-status value holds no number
     */
    static int gs(Http.Rsp r4) {
        String s4 = r4.hd("grpc-status");
        return s4 == null ? -1 : Integer.parseInt(s4.trim());
    }

    /**
     * Holds the ReceiveMessages stream of one line on a separate thread.
     * Status 0 or 4 after a live stream reopens on the same connection. Status 16 asks the main
     * process for a keep pass once, then waits for the next POKE. Any other end closes the
     * connection and waits 1, 2, 4, then 8 seconds, each cut by a random amount up to half
     * (Bugle's bind retry). An exact alarm 40 seconds past the last frame reopens a stream that
     * went silent while the phone slept.
     */
    static final class Line extends Thread {
        final Context cx;
        final String sb;
        volatile String ms;
        volatile boolean on = true;
        volatile int n;
        boolean got;
        boolean bad;
        H2.Conn cn;
        boolean kick;
        boolean pk;
        boolean tp;

        /**
         * Makes the stream thread of one line. Call start to run it.
         * @param cx the app context
         * @param sb the sub id of the line
         * @param ms the msisdn of the line, for the log
         */
        Line(Context cx, String sb, String ms) {
            super("push " + sb);
            this.cx = cx;
            this.sb = sb;
            this.ms = ms;
            setDaemon(true);
        }

        /** Opens, reads and reopens the stream until halt. */
        @Override
        public void run() {
            while (on) {
                try {
                    Bundle o4 = hub(cx, "open", sb, null);
                    byte[] bd = o4.getByteArray("body");
                    if (bd == null) {
                        p(ms + " has no usable token or RCS is off, waiting for a keep pass");
                        park(0L);
                        continue;
                    }
                    ms = o4.getString("ms");
                    String[] hk = o4.getStringArray("hk");
                    String[] hv = o4.getStringArray("hv");
                    LinkedHashMap<String, String> hd = new LinkedHashMap<>();
                    for (int k4 = 0; k4 < hk.length; k4++) {
                        hd.put(hk[k4], hv[k4]);
                    }
                    H2.Conn c4;
                    synchronized (this) {
                        c4 = cn;
                    }
                    if (c4 == null) {
                        c4 = new H2.Conn(o4.getString("host"), 443, CTMO);
                        synchronized (this) {
                            if (!on) {
                                c4.close();
                                break;
                            }
                            cn = c4;
                        }
                        H2.Conn nc = c4;
                        nc.pong = () -> arm(GAP);
                        EX.schedule(() -> png(nc), PING, TimeUnit.MILLISECONDS);
                        p(ms + " connected");
                    }
                    c4.tmo((int) GAP);
                    got = false;
                    arm(GAP);
                    Http.Rsp r4 = c4.call(o4.getString("path"), hd, bd, "application/grpc",
                            "grpc-java/1.62.2", this::msg);
                    int gs = gs(r4);
                    if (got && (gs == 0 || gs == 4)) {
                        continue;
                    }
                    if (gs == 16) {
                        p(ms + " stream answered UNAUTHENTICATED");
                        shut();
                        if (!bad) {
                            bad = true;
                            hub(cx, "bad", sb, null);
                        }
                        park(0L);
                        continue;
                    }
                    throw new IOException("ReceiveMessages answered HTTP " + r4.code + ", " + r4.why);
                } catch (IOException | RuntimeException e4) {
                    shut();
                    if (!on) {
                        break;
                    }
                    if (take()) {
                        p(ms + " reopens now: " + e4.getMessage());
                        continue;
                    }
                    int w4 = 1000 << Math.min(n, 3);
                    w4 -= ThreadLocalRandom.current().nextInt(w4 / 2);
                    n++;
                    p(ms + " stream failed, try " + n + ", next try in " + w4 + " ms: " + e4);
                    park(w4);
                }
            }
            unarm();
        }

        /**
         * Handles one gRPC message of the stream under a short wake lock.
         * Field 2 holds an InboxMessage, which goes to Hub for the store and the ack. An item
         * that errors out gets logged and stays on the server w/o an ack, and the stream stays
         * open. Every other field (start of batch, end of batch, pong) just moves the watchdog.
         * @param m4 the ReceiveMessagesResponse bytes
         * @throws IOException when the message doesn't decode
         */
        void msg(byte[] m4) throws IOException {
            PowerManager.WakeLock wl = cx.getSystemService(PowerManager.class)
                    .newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, WTAG);
            wl.acquire(HOLD);
            try {
                got = true;
                bad = false;
                arm(GAP);
                Pbr r5 = new Pbr(m4);
                while (r5.more()) {
                    r5.next();
                    if (r5.fld == 2 && r5.wt == 2) {
                        Bundle x4 = new Bundle();
                        x4.putByteArray("b", r5.blob());
                        try {
                            hub(cx, "item", sb, x4);
                        } catch (IOException e4) {
                            p(ms + " item left on the server w/o an ack, the stream stays open: " + e4.getMessage());
                        }
                    } else {
                        r5.skip();
                    }
                }
            } finally {
                wl.release();
            }
        }

        /**
         * Sends a PING on a connection, then schedules the next one while the connection stays live.
         * @param c4 the connection
         */
        void png(H2.Conn c4) {
            synchronized (this) {
                if (!on || cn != c4) {
                    return;
                }
            }
            try {
                c4.ping();
            } catch (IOException e4) {
                p(ms + " ping failed, connection closes: " + e4);
                close(c4);
                return;
            }
            EX.schedule(() -> png(c4), PING, TimeUnit.MILLISECONDS);
        }

        /**
         * Waits for a POKE, a timeout, a kick or halt.
         * A wait with a timeout sets the alarm for its end, because a sleeping phone does not
         * count the wait time. A wait for POKE alone clears the alarm.
         * @param w4 the wait in milliseconds, or 0 to wait for POKE alone
         */
        synchronized void park(long w4) {
            if (w4 > 0L) {
                arm(w4);
            } else {
                unarm();
            }
            long end = SystemClock.elapsedRealtime() + w4;
            pk = false;
            tp = w4 > 0L;
            try {
                while (on && !pk && !(tp && kick)) {
                    long lf = end - SystemClock.elapsedRealtime();
                    if (tp && lf <= 0L) {
                        break;
                    }
                    wait(tp ? lf : 0L);
                }
            } catch (InterruptedException e4) {
                p(ms + " wait ended by halt");
            } finally {
                tp = false;
                pk = false;
                kick = false;
            }
        }

        /** Ends a wait for POKE or a retry wait. A live stream ignores it. */
        synchronized void poke() {
            pk = true;
            notifyAll();
        }

        /**
         * Reopens the stream now.
         * A hard kick closes the live connection too: the watchdog alarm and a new default
         * network send it. A soft kick ends a retry wait alone: the return of the same network
         * sends it.
         * @param hard true to close the live connection
         */
        void kick(boolean hard) {
            H2.Conn c4 = null;
            synchronized (this) {
                if (!hard && !tp) {
                    return;
                }
                kick = true;
                if (cn != null) n = 0;
                if (hard) {
                    c4 = cn;
                    cn = null;
                }
                notifyAll();
            }
            if (c4 != null) {
                close(c4);
            }
        }

        /**
         * Reads and clears the kick flag.
         * @return true when a kick closed the connection, so the stream reopens with no wait
         */
        synchronized boolean take() {
            boolean k4 = kick;
            kick = false;
            return k4;
        }

        /** Stops the thread and closes its connection. */
        void halt() {
            on = false;
            interrupt();
            shut();
        }

        /** Closes the connection of this line, when one is open. */
        void shut() {
            H2.Conn c4;
            synchronized (this) {
                c4 = cn;
                cn = null;
            }
            if (c4 != null) {
                close(c4);
            }
        }

        /**
         * Closes one connection and logs a failed close.
         * @param c4 the connection
         */
        void close(H2.Conn c4) {
            try {
                c4.close();
            } catch (IOException e4) {
                p(ms + " connection close failed: " + e4);
            }
        }

        /**
         * Builds the watchdog alarm target of this line.
         * @return the broadcast that reaches Rx with the watch action and the sub id
         */
        PendingIntent pin() {
            return PendingIntent.getBroadcast(cx, 0,
                    new Intent(WATCH).setClass(cx, Rx.class).setData(Uri.fromParts("push", sb, null)),
                    PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        }

        /**
         * Sets the exact watchdog alarm, which also fires while the phone sleeps.
         * @param w4 the delay from now, in milliseconds
         */
        void arm(long w4) {
            cx.getSystemService(AlarmManager.class).setExactAndAllowWhileIdle(
                    AlarmManager.ELAPSED_REALTIME_WAKEUP, SystemClock.elapsedRealtime() + w4, pin());
        }

        /** Clears the watchdog alarm of this line. */
        void unarm() {
            cx.getSystemService(AlarmManager.class).cancel(pin());
        }
    }

    /**
     * The service that the system binds for the default SMS app, which keeps :rx alive.
     * CarrierMessagingClientService makes onBind final, so this class just starts and stops
     * the streams.
     */
    public static final class Svc extends CarrierMessagingClientService {
        /** Starts the streams when the system binds the service. */
        @Override
        public void onCreate() {
            super.onCreate();
            p("service bound, streams start");
            on(this);
        }

        /** Stops the streams when the system unbinds the service. */
        @Override
        public void onDestroy() {
            p("service unbound, streams stop");
            off(this);
            super.onDestroy();
        }
    }

    /**
     * Takes POKE from the main process and the watchdog alarm, in :rx.
     * Both do nothing while Svc is not bound.
     */
    public static final class Rx extends BroadcastReceiver {
        /**
         * Reads the line list again on POKE. On the watchdog alarm it holds the CPU for 30
         * seconds and reopens the stream of that line.
         * @param cx the receiver context
         * @param it the broadcast
         */
        @Override
        public void onReceive(Context cx, Intent it) {
            if (!LIVE) {
                return;
            }
            if (POKE.equals(it.getAction())) {
                Context ap = cx.getApplicationContext();
                EX.execute(() -> sync(ap));
                return;
            }
            if (WATCH.equals(it.getAction())) {
                Line l4 = LN.get(it.getData().getSchemeSpecificPart());
                if (l4 == null) {
                    return;
                }
                cx.getSystemService(PowerManager.class)
                        .newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, WTAG).acquire(WAKE);
                p(l4.ms + " watchdog fired, stream reopens");
                l4.kick(true);
            }
        }
    }

    /**
     * Serves :rx in the main process, where the RcsClient state, the token store and the
     * message store live. The manifest keeps it unexported, so no other app reaches it.
     */
    public static final class Hub extends ContentProvider {
        static final String[] HK = {"X-Goog-Api-Key", "X-Android-Package", "X-Android-Cert", "Origin",
                "Sec-X-Google-Grpc", "te", "grpc-encoding", "grpc-accept-encoding", "grpc-timeout"};
        static final String[] HV = {RcsClient.TGKEY, Tgm.PKG, Tgm.ACERT, "android-app://" + Tgm.PKG,
                "1", "trailers", "identity", "identity", "900S"};
        static final Map<String, Tel> LB = new ConcurrentHashMap<>();

        /**
         * Accepts the provider start.
         * @return true
         */
        @Override
        public boolean onCreate() {
            return true;
        }

        /**
         * Runs one method for :rx.
         * @param m4 lines, open, item or bad
         * @param a4 the sub id of the line, or null for lines
         * @param x4 for item, the InboxMessage bytes under key b
         * @return for lines, keys ms and sb. For open, the stream request, or an empty
         *     Bundle when no stream may run. Null for item and bad
         * @throws IllegalStateException    when a token read, a store or an ack fails, with the
         *     cause text, which reaches :rx
         * @throws IllegalArgumentException when the method name is unknown
         */
        @Override
        public Bundle call(String m4, String a4, Bundle x4) {
            Context cx = getContext();
            try {
                switch (m4) {
                    case "lines":
                        return lines(cx);
                    case "open":
                        return open(cx, a4);
                    case "item":
                        item(cx, a4, x4.getByteArray("b"));
                        return null;
                    case "bad":
                        RcsClient.p("push: line " + a4 + " stream answered UNAUTHENTICATED, keep pass requested");
                        RcsKeep.wake(cx);
                        return null;
                    default:
                        throw new IllegalArgumentException("unknown hub method " + m4);
                }
            } catch (IOException e4) {
                RcsClient.err("push: hub " + m4 + " failed for " + a4, e4);
                throw new IllegalStateException(String.valueOf(e4), e4);
            }
        }

        /**
         * Lists the msisdn and the sub id of each active line, or none while RCS is off.
         * @param cx the app context
         * @return key ms with the msisdns, key sb with their sub ids in the same order
         * @throws IllegalStateException when the platform carries no telephony service
         */
        static Bundle lines(Context cx) {
            ArrayList<String> o4 = new ArrayList<>();
            ArrayList<String> s4 = new ArrayList<>();
            if (!RcsKeep.off(cx)) {
                for (Tel t4 : RcsClient.lns(cx)) {
                    if (!t4.msis.isEmpty()) {
                        o4.add(t4.msis);
                        s4.add(Integer.toString(t4.sid));
                    }
                }
            }
            Bundle b4 = new Bundle();
            b4.putStringArrayList("ms", o4);
            b4.putStringArrayList("sb", s4);
            return b4;
        }

        /**
         * Builds the ReceiveMessages request of one line.
         * The body is the PullMessages body under app RCS, which the live probe on 2026-11-22
         * used. The same gates as a keep pass apply: RCS on, SIM check access when the line needs it,
         * dynamic code loading allowed.
         * @param cx the app context
         * @param sb the sub id of the line, which gets bound to the msisdn it reads now (Bugle
         *     binds each stream to its registration, bs6/dgzp.smali 474)
         * @return keys ms, host, path, body, hk and hv, or an empty Bundle when a gate stops the
         *     stream / the line has no client yet / the line has no live stored token (a keep pass signs it in)
         * @throws IOException when no active line has that sub id / the client build fails
         */
        static Bundle open(Context cx, String sb) throws IOException {
            Bundle o4 = new Bundle();
            if (RcsKeep.off(cx) || Dcl.blocked(cx)) {
                return o4;
            }
            Tel t4 = line(cx, sb);
            String ms = t4.msis;
            if (RcsKeep.blk(cx, ms)) {
                return o4;
            }
            synchronized (RcsClient.class) {
                if (!RcsClient.tgh(ms)) {
                    RcsClient.p("push: " + ms + " has no client yet, waiting for a keep pass");
                    return o4;
                }
                String oa = Tgm.RAP;
                String oi = Tgm.RIP;
                try {
                    Tgm g4 = cli(cx, t4);
                    byte[] tk = tok(cx, ms);
                    if (tk == null) {
                        return o4;
                    }
                    o4.putString("ms", ms);
                    o4.putString("host", RcsClient.rhst(cx));
                    o4.putString("path", "/" + Tgm.MSG + "/ReceiveMessages");
                    o4.putByteArray("body", Tgm.fr5(g4.pullBody(tk)));
                    o4.putStringArray("hk", HK);
                    o4.putStringArray("hv", HV);
                } finally {
                    Tgm.RAP = oa;
                    Tgm.RIP = oi;
                }
            }
            LB.put(sb, t4);
            RcsClient.p("push: line " + sb + " stream request ready, bound to " + ms);
            return o4;
        }

        /**
         * Stores one InboxMessage of the stream and acks it.
         * It skips the ack of an EPHEMERAL message (field 5 equal to 2), because Bugle never
         * acks one. inb returns null for a message held for framing or authentication, which
         * also gets no ack, the same as a pull. A message that won't store gets no ack either until
         * a resend of it lands, so the server keeps it and sends it again.
         * @param cx the app context
         * @param sb the sub id of the line
         * @param b4 the InboxMessage bytes
         * @throws IOException when the message does not decode, no active line has that sub id,
         *     the line holds no token, or the ack fails on the wire or answers a status other than 0
         */
        static void item(Context cx, String sb, byte[] b4) throws IOException {
            boolean ep = eph(b4);
            synchronized (RcsClient.class) {
                String oa = Tgm.RAP;
                String oi = Tgm.RIP;
                try {
                    item1(cx, sb, b4, ep);
                } finally {
                    Tgm.RAP = oa;
                    Tgm.RIP = oi;
                }
            }
        }

        /**
         * Stores and acks an InboxMessage in app RCS on the line its stream got bound to. The
         * caller holds the RcsClient monitor.
         * @param cx the app context
         * @param sb the sub id of the line
         * @param b4 the InboxMessage bytes
         * @param ep true for an EPHEMERAL message
         * @throws IOException when no active line has that sub id / the line holds no token / the
         *     ack fails
         */
        static void item1(Context cx, String sb, byte[] b4, boolean ep) throws IOException {
            Tel t4 = LB.get(sb);
            if (t4 == null) {
                t4 = line(cx, sb);
                LB.put(sb, t4);
                RcsClient.p("push: line " + sb + " had no bound number in this process, bound to " + t4.msis);
            }
            String ms = t4.msis;
            Tgm g4 = cli(cx, t4);
            byte[] tk = tok(cx, ms);
            if (tk == null) {
                throw new IOException("no usable token for " + ms + ", message left on the server");
            }
            Tgm.WIRE = 2;
            Db db = new Db(cx);
            String id;
            try {
                try {
                    id = RcsClient.inb(cx, db, g4, tk, b4, t4.sid);
                } catch (IOException | RuntimeException e4) {
                    id = RcsClient.pfl(cx, db, g4, tk, b4, e4);
                }
            } finally {
                db.close();
            }
            if (id == null || ep) {
                RcsClient.p("push: " + ms + " message " + (ep ? "is ephemeral" : "held") + ", no ack");
                return;
            }
            int gs = Tgm.gst(g4.ackMsg(tk, Collections.singletonList(id)));
            if (gs != 0) {
                throw new IOException("ack of " + id + " answered grpc-status " + gs);
            }
            RcsClient.p("push: " + ms + " stored and acked " + id);
        }

        /**
         * States whether an InboxMessage is EPHEMERAL.
         * @param b4 the InboxMessage bytes
         * @return true when field 5 holds 2
         * @throws IOException when the bytes do not decode
         */
        static boolean eph(byte[] b4) throws IOException {
            Pbr r4 = new Pbr(b4);
            boolean ep = false;
            while (r4.more()) {
                r4.next();
                if (r4.fld == 5 && r4.wt == 0) {
                    ep = r4.vi() == 2L;
                } else {
                    r4.skip();
                }
            }
            return ep;
        }

        /**
         * Finds the active line with a sub id.
         * @param cx the app context
         * @param sb the sub id
         * @return the line
         * @throws IOException when no active line has that sub id
         */
        static Tel line(Context cx, String sb) throws IOException {
            for (Tel t4 : RcsClient.lns(cx)) {
                if (Integer.toString(t4.sid).equals(sb)) {
                    return t4;
                }
            }
            throw new IOException("no active line has sub id " + sb);
        }

        /**
         * Selects app RCS and the client of one line. The caller holds the RcsClient monitor.
         * @param cx the app context
         * @param t4 the line
         * @return the client of the line
         * @throws IOException when the first build of the client fails
         */
        static Tgm cli(Context cx, Tel t4) throws IOException {
            RcsClient.up(cx);
            RcsClient.mrc();
            return RcsClient.tg(cx, t4);
        }

        /**
         * Reads the stored RCS-scope credential of a line, w/ no network call (a keep pass signs the line in).
         * @param cx the app context
         * @param ms the msisdn
         * @return the credential bytes for the header field 6, or null when the line has no live token
         */
        static byte[] tok(Context cx, String ms) {
            return RcsClient.areg(cx.getSharedPreferences(Cid.PRF, 0), ms);
        }

        /**
         * Refuses a query, because Hub serves call alone.
         * @param u4 the uri
         * @param pj the projection
         * @param sl the selection
         * @param sa the selection args
         * @param so the sort order
         * @return nothing, the call always throws
         * @throws UnsupportedOperationException always
         */
        @Override
        public Cursor query(Uri u4, String[] pj, String sl, String[] sa, String so) {
            throw new UnsupportedOperationException("hub serves call alone");
        }

        /**
         * Refuses a type read, because Hub serves call alone.
         * @param u4 the uri
         * @return nothing, the call always throws
         * @throws UnsupportedOperationException always
         */
        @Override
        public String getType(Uri u4) {
            throw new UnsupportedOperationException("hub serves call alone");
        }

        /**
         * Refuses an insert, because Hub serves call alone.
         * @param u4 the uri
         * @param cv the values
         * @return nothing, the call always throws
         * @throws UnsupportedOperationException always
         */
        @Override
        public Uri insert(Uri u4, ContentValues cv) {
            throw new UnsupportedOperationException("hub serves call alone");
        }

        /**
         * Refuses a delete, because Hub serves call alone.
         * @param u4 the uri
         * @param sl the selection
         * @param sa the selection args
         * @return nothing, the call always throws
         * @throws UnsupportedOperationException always
         */
        @Override
        public int delete(Uri u4, String sl, String[] sa) {
            throw new UnsupportedOperationException("hub serves call alone");
        }

        /**
         * Refuses an update, because Hub serves call alone.
         * @param u4 the uri
         * @param cv the values
         * @param sl the selection
         * @param sa the selection args
         * @return nothing, the call always throws
         * @throws UnsupportedOperationException always
         */
        @Override
        public int update(Uri u4, ContentValues cv, String sl, String[] sa) {
            throw new UnsupportedOperationException("hub serves call alone");
        }
    }
}
