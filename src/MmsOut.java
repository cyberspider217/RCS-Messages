// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 oddbyte
package dev.oddbyte.jivingjibe;

import android.app.PendingIntent;
import android.content.ContentResolver;
import android.content.Context;
import android.content.Intent;
import android.database.Cursor;
import android.net.Uri;
import android.provider.Telephony;
import android.telephony.SmsManager;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.security.SecureRandom;
import java.util.LinkedHashSet;
import java.util.Set;

/** Carrier MMS request builder and SmsManager dispatcher. */
final class MmsOut {
    private static final SecureRandom RNG = new SecureRandom();

    /**
     * Not instantiable.
     */
    private MmsOut() {}

    /**
     * Builds and queues one carrier MMS for the supplied recipients.
     * @param cx         app context used for files, provider access and telephony services
     * @param db         store used to map the service thread to a Telephony thread
     * @param th         service thread id, or an existing Telephony thread id
     * @param line       selected subscription identity
     * @param recipients every recipient address
     * @param text       message text, or empty when just a file goes out
     * @param attachment readable content URI, or null
     * @return an MMS queued receipt after SmsManager accepts the request, or a raw error
     */
    static String send(Context cx, Db db, long th, Tel line, String[] recipients,
            String text, String attachment) {
        String tk = token();
        File pf = MmsPduProvider.file(cx, tk);
        Uri pu = MmsPduProvider.uri(tk);
        long mid = 0L;
        boolean gr = false;
        try {
            Set<String> pe = peers(recipients);
            long tid = db.proxy(th, recipients);
            if (tid <= 0L) throw new IOException("Telephony thread id is invalid: " + tid);
            if (line.sid < 0) throw new IOException("No MMS service for the chosen line.");
            SmsManager sm = Tel.smgr(cx, line.sid);
            android.os.Bundle cfg = sm.getCarrierConfigValues();
            int lim = cfg == null ? 0 : cfg.getInt(SmsManager.MMS_CONFIG_MAX_MESSAGE_SIZE,0);
            if (lim <= 0) throw new IOException("The carrier did not supply its MMS size limit.");
            Mms.Pdu pdu = pdu(recipients, text, cx, attachment, lim);
            pdu.sbi = line.sid;
            byte[] raw = Mms.enc(pdu);
            if (raw.length > lim) throw new IOException("MMS exceeds the carrier limit of " + lim + " bytes.");
            File parent = pf.getParentFile();
            if (!parent.isDirectory() && !parent.mkdirs()) {
                throw new IOException("cannot create MMS cache directory: " + parent);
            }
            try (FileOutputStream os = new FileOutputStream(pf)) {
                os.write(raw);
                os.getFD().sync();
            }
            mid = Mms.wr(cx, pdu, Telephony.Mms.MESSAGE_BOX_OUTBOX, 1, pe);
            checkThread(cx.getContentResolver(), mid, tid);
            cx.grantUriPermission("com.android.phone", pu, Intent.FLAG_GRANT_READ_URI_PERMISSION);
            gr = true;
            Intent ri = new Intent(cx, MmsPduProvider.Rx.class)
                    .setAction(MmsPduProvider.ACT)
                    .setData(MmsPduProvider.resultUri(tk))
                    .putExtra(MmsPduProvider.MID, mid)
                    .putExtra(MmsPduProvider.THR, th);
            PendingIntent pi = PendingIntent.getBroadcast(cx, tk.hashCode(), ri,
                    PendingIntent.FLAG_UPDATE_CURRENT
                    | (android.os.Build.VERSION.SDK_INT >= 31 ? PendingIntent.FLAG_MUTABLE : 0));
            sm.sendMultimediaMessage(cx, pu, null, null, pi);
            return "MMS queued: " + mid;
        } catch (IOException | RuntimeException ex) {
            if (gr) cx.revokeUriPermission(pu, Intent.FLAG_GRANT_READ_URI_PERMISSION);
            MmsPduProvider.drop(pf);
            if (mid > 0L) {
                cx.getContentResolver().delete(Uri.withAppendedPath(Telephony.Mms.CONTENT_URI,
                        Long.toString(mid)), null, null);
            }
            String msg = ex.getMessage();
            return "MMS not queued: " + (msg == null ? ex.getClass().getName() : msg);
        }
    }

    /**
     * Builds a PDU from a readable attachment URI.
     * @param rc  content resolver for the attachment
     * @param ur  attachment URI
     * @param lim the largest allowed size in bytes
     * @return a file part with the URI media type, name and bytes
     * @throws IOException when the resolver has no stream or a read fails
     */
    private static Mms.Pt part(ContentResolver rc, Uri ur, int lim) throws IOException {
        String mt = rc.getType(ur);
        if (mt == null || mt.isEmpty()) mt = "application/octet-stream";
        String nm = ur.getLastPathSegment();
        if (nm == null || nm.isEmpty()) nm = "attachment";
        try (InputStream is = rc.openInputStream(ur);
                ByteArrayOutputStream os = new ByteArrayOutputStream()) {
            if (is == null) throw new IOException("no input stream for " + ur);
            byte[] buf = new byte[8192];
            int n;
            while ((n = is.read(buf)) != -1) {
                if (n > lim - os.size()) throw new IOException("File exceeds the carrier limit of " + lim + " bytes.");
                os.write(buf, 0, n);
            }
            return Mms.fil(mt, nm, os.toByteArray(), 1);
        }
    }

    /**
     * Builds the message headers and text part.
     * @param recipients every recipient address
     * @param text       text body, or empty for no text part
     * @return a send request with every recipient
     * @throws IOException when the recipient list or content is invalid
     */
    private static Mms.Pdu base(String[] recipients, String text) throws IOException {
        Set<String> pe = peers(recipients);
        if (pe.isEmpty()) throw new IOException("MMS needs a recipient");
        Mms.Pdu pdu = new Mms.Pdu();
        pdu.ty = Mms.SEND;
        pdu.tid = token();
        pdu.dt = System.currentTimeMillis() / 1000L;
        pdu.to.addAll(pe);
        if (text != null && !text.isEmpty()) pdu.ps.add(Mms.txt(text, 0));
        return pdu;
    }

    /**
     * Builds the PDU and reads an optional attachment without using external storage.
     * @param recipients every recipient address
     * @param text       text body, or empty for no text part
     * @param cx         app context used to open the attachment URI
     * @param attachment readable content URI string, or null
     * @param lim        the largest allowed size in bytes
     * @return the send request
     * @throws IOException when the message has no content or a file cannot be read
     */
    private static Mms.Pdu pdu(String[] recipients, String text, Context cx, String attachment, int lim)
            throws IOException {
        Mms.Pdu pdu = base(recipients, text);
        if (attachment != null) pdu.ps.add(part(cx.getContentResolver(), Uri.parse(attachment), lim));
        if (pdu.ps.isEmpty()) throw new IOException("MMS needs text or an attachment");
        return pdu;
    }

    /**
     * Validates and de-duplicates recipients while retaining their order.
     * @param recipients input addresses
     * @return unique nonblank addresses
     * @throws IOException when an address is null or blank
     */
    private static Set<String> peers(String[] recipients) throws IOException {
        if (recipients == null) throw new IOException("MMS recipients are absent");
        Set<String> out = new LinkedHashSet<>();
        for (String recipient : recipients) {
            if (recipient == null || recipient.trim().isEmpty()) {
                throw new IOException("MMS recipient is blank");
            }
            out.add(recipient.trim());
        }
        if (out.isEmpty()) throw new IOException("MMS needs a recipient");
        return out;
    }

    /**
     * Checks that the MMS provider row uses the proxy thread id.
     * @param cr  provider resolver
     * @param mid MMS row id
     * @param tid expected Telephony thread id
     * @throws IOException when the row is missing or has another thread id
     */
    private static void checkThread(ContentResolver cr, long mid, long tid) throws IOException {
        Uri mu = Uri.withAppendedPath(Telephony.Mms.CONTENT_URI, Long.toString(mid));
        try (Cursor c = cr.query(mu, new String[]{"thread_id"}, null, null, null)) {
            if (c == null || !c.moveToFirst()) throw new IOException("MMS row is missing: " + mid);
            if (c.getLong(0) != tid) throw new IOException("MMS row thread does not match: " + mid);
        }
    }

    /**
     * Creates a cryptographically random 256-bit URI token.
     * @return lowercase hexadecimal token
     */
    private static String token() {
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
}
