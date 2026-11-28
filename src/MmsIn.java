// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 oddbyte
package dev.oddbyte.jivingjibe;

import android.app.Activity;
import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import android.provider.Telephony;
import android.telephony.PhoneNumberUtils;
import android.telephony.SmsManager;
import android.telephony.SubscriptionManager;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.security.SecureRandom;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Set;

/**
 * Carrier MMS receive path: the WAP push notification, the SmsManager download, and the download result (the raw push stays in files/mmsin/token.ind until the message is stored).
 */
final class MmsIn {
    static final String ACT = "dev.oddbyte.jivingjibe.MMS_DOWNLOADED";
    static final String SUB = "mms_sub_id";
    private static final SecureRandom RNG = new SecureRandom();

    /**
     * Not instantiable.
     */
    private MmsIn() {}

    /**
     * Handles a WAP_PUSH_DELIVER broadcast of type application/vnd.wap.mms-message.
     *
     * @param cx the receiver context
     * @param it the WAP_PUSH_DELIVER intent with the data and subscription extras
     * @throws IllegalStateException when the intent has no data extra
     * @throws UncheckedIOException  when the raw push file fails to write
     */
    static void receive(Context cx, Intent it) {
        byte[] raw = it.getByteArrayExtra("data");
        if (raw == null) throw new IllegalStateException("WAP push holds no data extra");
        int sb = it.getIntExtra(SubscriptionManager.EXTRA_SUBSCRIPTION_INDEX,
                SubscriptionManager.INVALID_SUBSCRIPTION_ID);
        if (sb < 0) {
            int ds = SubscriptionManager.getDefaultSmsSubscriptionId();
            RcsClient.p("mms push subscription " + sb + " is invalid, default SMS subscription " + ds);
            sb = ds;
        }
        String tk = tok();
        File pf = indFile(cx, tk);
        try {
            save(pf, raw);
        } catch (IOException ex) {
            throw new UncheckedIOException("cannot save MMS push " + Sip.hex(raw), ex);
        }
        Mms.Pdu m4;
        try {
            m4 = Mms.ind(raw);
        } catch (IOException | RuntimeException ex) {
            RcsClient.err("mms push decode failed, kept " + pf + " " + Sip.hex(raw), ex);
            return;
        }
        if (m4.ty == Mms.DLV || m4.ty == Mms.RRC || m4.ty == Mms.ROR) {
            RcsClient.p("mms report type=0x" + Integer.toHexString(m4.ty) + " mid=" + m4.mid
                    + " status=0x" + Integer.toHexString(m4.ss) + " to=" + m4.to + " from=" + m4.fr
                    + " date=" + m4.dt + ", no download");
            MmsPduProvider.drop(pf);
            return;
        }
        if (m4.ty != Mms.NTF) {
            RcsClient.p("mms push type 0x" + Integer.toHexString(m4.ty) + " has no handler, kept " + pf);
            return;
        }
        RcsClient.p("mms notification tid=" + m4.tid + " from=" + m4.fr + " size=" + m4.sz
                + " sub=" + sb + " location=" + m4.cl);
        File df = MmsPduProvider.dlFile(cx, tk);
        Uri pu = MmsPduProvider.uri(tk);
        boolean gr = false;
        try {
            SmsManager mgr = cx.getSystemService(SmsManager.class);
            if (mgr == null) throw new IOException("No SmsManager service");
            SmsManager sm = mgr.createForSubscriptionId(sb);
            File dir = df.getParentFile();
            if (!dir.isDirectory() && !dir.mkdirs()) {
                throw new IOException("cannot create MMS download directory: " + dir);
            }
            if (!df.createNewFile()) throw new IOException("MMS download file exists: " + df);
            cx.grantUriPermission("com.android.phone", pu, Intent.FLAG_GRANT_WRITE_URI_PERMISSION);
            gr = true;
            Intent ri = new Intent(cx, Rx.class)
                    .setAction(ACT)
                    .setData(MmsPduProvider.resultUri(tk))
                    .putExtra(SUB, sb);
            PendingIntent pi = PendingIntent.getBroadcast(cx, tk.hashCode(), ri,
                    PendingIntent.FLAG_ONE_SHOT | PendingIntent.FLAG_IMMUTABLE);
            sm.downloadMultimediaMessage(cx, m4.cl, pu, null, pi);
        } catch (IOException | RuntimeException ex) {
            if (gr) cx.revokeUriPermission(pu, Intent.FLAG_GRANT_WRITE_URI_PERMISSION);
            MmsPduProvider.drop(df);
            RcsClient.err("mms download start failed, kept " + pf, ex);
        }
    }

    /**
     * Stores a download result (a code other than RESULT_OK gets logged and keeps the push file).
     *
     * @param cx app context
     * @param tk the download token
     * @param rc the raw result code from SmsManager
     * @param sb the subscription id of the download
     * @throws IOException           when the file read / the decode / a provider write fails (the push file stays)
     * @throws IllegalStateException when a temporary file stays after deletion
     */
    static void done(Context cx, String tk, int rc, int sb) throws IOException {
        File df = MmsPduProvider.dlFile(cx, tk);
        File pf = indFile(cx, tk);
        try {
            if (rc != Activity.RESULT_OK) {
                RcsClient.p("mms download failed, result code " + rc + ", kept " + pf);
                return;
            }
            byte[] pdu = Files.readAllBytes(df.toPath());
            if (pdu.length == 0) throw new IOException("MMS download wrote no bytes");
            Mms.Pdu m4 = Mms.dec(pdu);
            if (m4.ty != Mms.RETR) {
                throw new IOException("download type 0x" + Integer.toHexString(m4.ty) + " is not M-Retrieve.conf");
            }
            if (m4.fr == null) throw new IOException("M-Retrieve.conf holds no From address");
            m4.sbi = sb;
            if (m4.dt == 0) m4.dt = System.currentTimeMillis() / 1000L;
            Set<String> pe = peers(cx, m4, sb);
            long th = Telephony.Threads.getOrCreateThreadId(cx, pe);
            long row = Mms.wr(cx, m4, Telephony.Mms.MESSAGE_BOX_INBOX, 0, pe);
            Db db = new Db(cx);
            try {
                if (sb >= 0) db.ssb(th, sb);
                if (pe.size() > 1) {
                    db.sv("gp:" + th, "1");
                } else {
                    db.sv("ad:" + th, pe.iterator().next());
                }
            } finally {
                db.close();
            }
            Notify.message(cx, th, m4.fr, body(m4), m4.dt * 1000L, "n:" + row);
            MmsPduProvider.drop(pf);
        } finally {
            cx.revokeUriPermission(MmsPduProvider.uri(tk), Intent.FLAG_GRANT_WRITE_URI_PERMISSION);
            MmsPduProvider.drop(df);
        }
    }

    /**
     * Builds the thread recipients like Mms.wr does: From, To, and Cc, minus this line's number.
     *
     * @param cx app context
     * @param m4 the decoded message with a From address
     * @param sb the subscription id / a negative value for none
     * @return the recipients in PDU order, never empty (From stays when the filter removes all)
     */
    static Set<String> peers(Context cx, Mms.Pdu m4, int sb) {
        String me = sb >= 0 ? new Tel(cx, sb).msis : "";
        if (me.isEmpty()) RcsClient.p("mms own number unknown, sub " + sb + ", thread keeps every address");
        Set<String> all = new LinkedHashSet<>();
        all.add(m4.fr);
        all.addAll(m4.to);
        all.addAll(m4.cc);
        Set<String> pe = new LinkedHashSet<>();
        for (String a4 : all) {
            if (me.isEmpty() || !PhoneNumberUtils.compare(cx, a4, me)) pe.add(a4);
        }
        if (pe.isEmpty()) pe.add(m4.fr);
        return pe;
    }

    /**
     * Builds the notification text: the text/plain parts, or the label of the first non-text non-SMIL part (Photo, Video, Audio, File).
     *
     * @param m4 the decoded message
     * @return the text / one of the four labels
     * @throws IOException when a text part has a charset with no mapping
     */
    static String body(Mms.Pdu m4) throws IOException {
        StringBuilder sb = new StringBuilder();
        String fm = null;
        for (Mms.Pt q4 : m4.ps) {
            String ct = q4.ct == null ? "" : q4.ct.toLowerCase(Locale.ROOT);
            if ("text/plain".equals(ct)) {
                if (sb.length() > 0) sb.append('\n');
                sb.append(new String(q4.d, Mms.chs(q4.cs)));
            } else if (fm == null && !ct.startsWith("text/") && !"application/smil".equals(ct)) {
                fm = ct;
            }
        }
        if (sb.length() > 0) return sb.toString();
        if (fm == null) return "File";
        if (fm.startsWith("image/")) return "Photo";
        if (fm.startsWith("video/")) return "Video";
        if (fm.startsWith("audio/")) return "Audio";
        return "File";
    }

    /**
     * Returns the file that keeps the raw push for a token.
     *
     * @param cx app context
     * @param tk the 256-bit lowercase hexadecimal token
     * @return a file below the app files directory
     */
    static File indFile(Context cx, String tk) {
        return new File(new File(cx.getFilesDir(), "mmsin"), tk + ".ind");
    }

    /**
     * Writes bytes to a new file and syncs it.
     *
     * @param pf the target file, its directory gets created when absent
     * @param b  the bytes to write
     * @throws IOException when the directory / the write fails
     */
    private static void save(File pf, byte[] b) throws IOException {
        File dir = pf.getParentFile();
        if (!dir.isDirectory() && !dir.mkdirs()) throw new IOException("cannot create MMS push directory: " + dir);
        try (FileOutputStream os = new FileOutputStream(pf)) {
            os.write(b);
            os.getFD().sync();
        }
    }

    /**
     * Creates a random 256-bit URI token.
     *
     * @return the lowercase hexadecimal token
     */
    private static String tok() {
        byte[] b = new byte[32];
        RNG.nextBytes(b);
        char[] hx = "0123456789abcdef".toCharArray();
        char[] out = new char[b.length * 2];
        for (int n = 0; n < b.length; n++) {
            int v = b[n] & 255;
            out[n * 2] = hx[v >>> 4];
            out[n * 2 + 1] = hx[v & 15];
        }
        return new String(out);
    }

    /** Receives the download result tied to an immutable, explicit PendingIntent. */
    public static final class Rx extends BroadcastReceiver {
        /**
         * Reads the token and result code, then stores the message on a worker thread.
         *
         * @param cx receiver context
         * @param in the result intent, with the jjmms result URI as data and the subscription extra
         * @throws IllegalArgumentException when the data URI isn't a valid result URI
         */
        @Override
        public void onReceive(Context cx, Intent in) {
            if (!ACT.equals(in.getAction())) {
                RcsClient.p("mms download result with action " + in.getAction() + " ignored");
                return;
            }
            String tk = MmsPduProvider.token(in.getData(), MmsPduProvider.SCHEME);
            int rc = getResultCode();
            int sb = in.getIntExtra(SUB, SubscriptionManager.INVALID_SUBSCRIPTION_ID);
            Context ac = cx.getApplicationContext();
            PendingResult pr = goAsync();
            new Thread(() -> {
                try {
                    done(ac, tk, rc, sb);
                } catch (IOException | RuntimeException ex) {
                    RcsClient.err("mms store failed, result code " + rc + ", kept " + indFile(ac, tk), ex);
                } finally {
                    pr.finish();
                }
            }, "mmsin").start();
        }
    }
}
