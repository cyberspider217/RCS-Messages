// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 oddbyte
package dev.oddbyte.jivingjibe;

import android.app.Activity;
import android.content.BroadcastReceiver;
import android.content.ContentProvider;
import android.content.ContentValues;
import android.content.Context;
import android.content.Intent;
import android.database.Cursor;
import android.database.MatrixCursor;
import android.net.Uri;
import android.os.ParcelFileDescriptor;
import android.provider.OpenableColumns;
import android.provider.Telephony;
import android.telephony.SmsManager;
import java.io.File;
import java.io.FileNotFoundException;
import java.io.IOException;

/**
 * Provides MMS PDU reads for sends, PDU writes for downloads, and send-result handling (reads serve cache/mmsout/token.pdu, writes fill cache/mmsin/token.pdu).
 */
public final class MmsPduProvider extends ContentProvider {
    static final String AUTH = "dev.oddbyte.jivingjibe.mmsout";
    static final String ACT = "dev.oddbyte.jivingjibe.MMS_SENT";
    static final String MID = "mms_row_id";
    static final String THR = "mms_thread";
    static final String SCHEME = "jjmms";

    /**
     * Creates the provider URI for a random token.
     *
     * @param tk the 256-bit lowercase hexadecimal token
     * @return a private content URI
     */
    static Uri uri(String tk) {
        return Uri.parse("content://" + AUTH + "/" + tk);
    }

    /**
     * Creates the result URI for a random token.
     *
     * @param tk the 256-bit lowercase hexadecimal token
     * @return an intent identity URI
     */
    static Uri resultUri(String tk) {
        return Uri.parse(SCHEME + "://" + AUTH + "/" + tk);
    }

    /**
     * Returns the PDU path for a token.
     *
     * @param cx app context
     * @param tk the 256-bit lowercase hexadecimal token
     * @return a file below the app cache directory
     */
    static File file(Context cx, String tk) {
        return new File(new File(cx.getCacheDir(), "mmsout"), tk + ".pdu");
    }

    /**
     * Returns the download PDU path for a token.
     *
     * @param cx app context
     * @param tk the 256-bit lowercase hexadecimal token
     * @return a file below the app cache directory
     */
    static File dlFile(Context cx, String tk) {
        return new File(new File(cx.getCacheDir(), "mmsin"), tk + ".pdu");
    }

    /**
     * Deletes a temporary PDU file.
     *
     * @param pf the file to delete
     * @throws IllegalStateException when the file remains after deletion
     */
    static void drop(File pf) {
        if (pf.exists() && !pf.delete()) {
            throw new IllegalStateException("cannot delete MMS PDU file: " + pf);
        }
    }

    /**
     * Reads a token from a provider / result URI.
     *
     * @param ur the requested URI
     * @param sc the expected scheme
     * @return the token
     * @throws IllegalArgumentException when the URI doesn't match this provider / the token is invalid
     */
    static String token(Uri ur, String sc) {
        if (ur == null || !sc.equals(ur.getScheme()) || !AUTH.equals(ur.getAuthority())
                || ur.getPathSegments().size() != 1) {
            throw new IllegalArgumentException("invalid MMS PDU URI");
        }
        String tk = ur.getPathSegments().get(0);
        if (!tk.matches("[0-9a-f]{64}")) throw new IllegalArgumentException("invalid MMS token");
        return tk;
    }

    /** Opens the provider for private PDU reads. */
    @Override
    public boolean onCreate() {
        return true;
    }

    /**
     * Reads the PDU metadata the radio service requests.
     *
     * @param ur the provider URI
     * @param projection the requested columns / null for all supported columns
     * @param selection unused selection
     * @param args unused selection arguments
     * @param sort unused sort order
     * @return a metadata row / null when the token has no file
     */
    @Override
    public Cursor query(Uri ur, String[] projection, String selection, String[] args, String sort) {
        File pf = file(getContext(), token(ur, "content"));
        if (!pf.isFile()) return null;
        String[] cols = projection == null
                ? new String[]{OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE} : projection;
        MatrixCursor cur = new MatrixCursor(cols);
        Object[] row = new Object[cols.length];
        for (int n = 0; n < cols.length; n++) {
            if (OpenableColumns.DISPLAY_NAME.equals(cols[n])) row[n] = "message.pdu";
            if (OpenableColumns.SIZE.equals(cols[n])) row[n] = Long.valueOf(pf.length());
        }
        cur.addRow(row);
        return cur;
    }

    /**
     * Returns the MMS PDU media type for a valid token.
     *
     * @param ur the provider URI
     * @return the MMS PDU media type
     */
    @Override
    public String getType(Uri ur) {
        token(ur, "content");
        return "application/vnd.wap.mms-message";
    }

    /**
     * Opens a PDU file: r reads a send PDU, w / wt truncates and writes the download PDU of a token MmsIn created.
     *
     * @param ur the provider URI
     * @param mode the requested mode: r, w, or wt
     * @return a read / write descriptor
     * @throws FileNotFoundException when the URI, mode, / file is invalid
     */
    @Override
    public ParcelFileDescriptor openFile(Uri ur, String mode) throws FileNotFoundException {
        boolean wr = "w".equals(mode) || "wt".equals(mode);
        if (!wr && !"r".equals(mode)) throw new FileNotFoundException("MMS PDU mode " + mode + " is invalid");
        String tk;
        try {
            tk = token(ur, "content");
        } catch (IllegalArgumentException ex) {
            throw new FileNotFoundException(ex.getMessage());
        }
        File pf = wr ? dlFile(getContext(), tk) : file(getContext(), tk);
        if (!pf.isFile()) throw new FileNotFoundException("MMS PDU file is missing");
        return ParcelFileDescriptor.open(pf, wr
                ? ParcelFileDescriptor.MODE_WRITE_ONLY | ParcelFileDescriptor.MODE_TRUNCATE
                : ParcelFileDescriptor.MODE_READ_ONLY);
    }

    /**
     * Rejects inserts.
     *
     * @param ur the provider URI
     * @param vals the values to insert
     * @return never returns
     */
    @Override
    public Uri insert(Uri ur, ContentValues vals) {
        throw new UnsupportedOperationException("MMS PDU provider accepts reads only");
    }

    /**
     * Rejects deletes.
     *
     * @param ur the provider URI
     * @param sel unused selection
     * @param args unused selection arguments
     * @return never returns
     */
    @Override
    public int delete(Uri ur, String sel, String[] args) {
        throw new UnsupportedOperationException("MMS PDU provider accepts reads only");
    }

    /**
     * Rejects updates.
     *
     * @param ur the provider URI
     * @param vals the values to update
     * @param sel unused selection
     * @param args unused selection arguments
     * @return never returns
     */
    @Override
    public int update(Uri ur, ContentValues vals, String sel, String[] args) {
        throw new UnsupportedOperationException("MMS PDU provider accepts reads only");
    }

    /** Receives the send result from an explicit PendingIntent and writes it to the MMS row. */
    public static final class Rx extends BroadcastReceiver {
        /**
         * Writes the send result, the M-Send.conf resp_st, and m_id to the MMS row, then drops the URI grant and the PDU file (an M-NotifyResp.ind result just gets logged).
         * @param cx receiver context
         * @param in the result intent, w/ the M-Send.conf in {@code SmsManager.EXTRA_MMS_DATA}
         * @throws IllegalStateException when the provider updates no row / more than one
         */
        @Override
        public void onReceive(Context cx, Intent in) {
            if (in == null || !ACT.equals(in.getAction())) return;
            String tk;
            try {
                tk = token(in.getData(), SCHEME);
            } catch (IllegalArgumentException ex) {
                RcsClient.p("mms sent result with uri " + in.getData() + " ignored: " + ex.getMessage());
                return;
            }
            long mid = in.getLongExtra(MID, -1L);
            if (!file(cx, tk).isFile()) {
                RcsClient.p("mms sent result for row " + mid + " ignored, no pending send");
                return;
            }
            Uri pu = uri(tk);
            int rc = getResultCode();
            int hs = in.getIntExtra(SmsManager.EXTRA_MMS_HTTP_STATUS, 0);
            if (mid <= 0L) {
                RcsClient.p("mms M-NotifyResp.ind sent result " + rc + ", http " + hs);
                cx.revokeUriPermission(pu, Intent.FLAG_GRANT_READ_URI_PERMISSION);
                drop(file(cx, tk));
                return;
            }
            byte[] cf = in.getByteArrayExtra(SmsManager.EXTRA_MMS_DATA);
            long th = in.getLongExtra(THR, -1L);
            Mms.Pdu sc = null;
            if (cf != null && cf.length > 0) {
                try {
                    sc = Mms.ind(cf);
                } catch (IOException ex) {
                    RcsClient.err("parsing the M-Send.conf of mms row " + mid, ex);
                }
            }
            if (sc != null && sc.ty != 0x81) {
                RcsClient.p("mms row " + mid + " got pdu type 0x" + Integer.toHexString(sc.ty) + " as its send response");
                sc = null;
            }
            boolean ok = rc == Activity.RESULT_OK && sc != null && sc.rs == 0x80;
            RcsClient.p("mms row " + mid + " sent result " + rc + ", http " + hs + ", "
                    + (sc == null ? "no M-Send.conf" : "resp_st 0x" + Integer.toHexString(sc.rs) + ", m_id " + sc.mid)
                    + (ok ? ", sent" : ", failed"));
            try {
                ContentValues vals = new ContentValues();
                vals.put("msg_box", Integer.valueOf(ok ? Telephony.Mms.MESSAGE_BOX_SENT : Telephony.Mms.MESSAGE_BOX_FAILED));
                vals.put("date_sent", Long.valueOf(System.currentTimeMillis() / 1000L));
                if (sc != null) {
                    vals.put("resp_st", Integer.valueOf(sc.rs));
                    if (sc.mid != null && !sc.mid.isEmpty()) vals.put("m_id", sc.mid);
                }
                int changed = cx.getContentResolver().update(Telephony.Mms.CONTENT_URI, vals,
                        "_id=?", new String[]{Long.toString(mid)});
                if (changed != 1) throw new IllegalStateException("MMS result row is missing: " + mid);
            } finally {
                cx.revokeUriPermission(pu, Intent.FLAG_GRANT_READ_URI_PERMISSION);
                drop(file(cx, tk));
            }
            if (!ok && th > 0L) {
                Notify.failed(cx, th, "error sending MMS: result code " + rc + ", http status " + hs
                        + (sc == null ? "" : ", resp_st 0x" + Integer.toHexString(sc.rs)));
            }
        }
    }
}
