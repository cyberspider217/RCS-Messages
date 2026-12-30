// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 oddbyte
package dev.oddbyte.jivingjibe;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.content.Context;
import android.database.Cursor;
import android.database.MatrixCursor;
import android.net.Uri;
import android.os.ParcelFileDescriptor;
import android.provider.OpenableColumns;
import android.webkit.MimeTypeMap;
import java.io.File;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.util.List;
import java.util.Locale;
import java.util.UUID;

/**
 * Serves the files under files/shared to other apps through per uri grants (read access for all, write access for files directly under files/shared/camera).
 */
public final class Shared extends ContentProvider {

    /**
     * Gives the authority of this provider.
     *
     * @param cx any context of the app
     * @return the package name plus ".shared"
     */
    static String authority(Context cx) {
        return cx.getPackageName() + ".shared";
    }

    /**
     * Gives the shared folder.
     *
     * @param cx any context of the app
     * @return files/shared, which may not exist yet
     */
    static File dir(Context cx) {
        return new File(cx.getFilesDir(), "shared");
    }

    /**
     * Names a new file in a sub folder of the shared folder, and makes the folder.
     *
     * @param cx any context of the app
     * @param sub the sub folder, such as camera / voice
     * @param ext the file extension, without the dot
     * @return the new file, not yet created
     * @throws IOException when the folder can't be made
     */
    static File make(Context cx, String sub, String ext) throws IOException {
        File d = new File(dir(cx), sub);
        if (!d.isDirectory() && !d.mkdirs()) throw new IOException("Folder not made: " + d);
        return new File(d, UUID.randomUUID() + "." + ext);
    }

    /**
     * Messages (fork): deletes the app's own copy of a file (a received or decrypted picture, a recording...) when
     * a uri points under the shared folder. Other uris are left alone.
     * @param cx any context of the app
     * @param ur the uri text, or null
     * @return true when a file was deleted
     */
    static boolean drop(Context cx, String ur) {
        if (ur == null || ur.isEmpty()) return false;
        Uri u = Uri.parse(ur);
        if (!"content".equals(u.getScheme()) || !authority(cx).equals(u.getAuthority())) return false;
        try {
            File f = dir(cx);
            for (String sg : u.getPathSegments()) f = new File(f, sg);
            String rt = dir(cx).getCanonicalPath() + File.separator;
            if (!f.getCanonicalPath().startsWith(rt)) return false;
            return f.isFile() && f.delete();
        } catch (IOException ex) {
            return false;
        }
    }

    /**
     * Builds the content uri of a file under the shared folder.
     *
     * @param cx any context of the app
     * @param f the file
     * @return the content uri
     * @throws IOException when the canonical path can't be read
     * @throws IllegalArgumentException when the file is outside the shared folder
     */
    static Uri uri(Context cx, File f) throws IOException {
        String rt = dir(cx).getCanonicalPath() + File.separator;
        String fp = f.getCanonicalPath();
        if (!fp.startsWith(rt)) throw new IllegalArgumentException("Not under " + rt + ": " + fp);
        Uri.Builder ub = new Uri.Builder().scheme("content").authority(authority(cx));
        for (String sg : fp.substring(rt.length()).split("/")) ub.appendPath(sg);
        return ub.build();
    }

    /**
     * Gives the media type for a file name from its extension.
     *
     * @param name the file name
     * @return the media type / application/octet-stream for an unknown extension
     */
    static String type(String name) {
        String ext = name.substring(name.lastIndexOf('.') + 1).toLowerCase(Locale.ROOT);
        switch (ext) {
            case "m4a":
                return "audio/mp4";
            case "tgs":
                return "application/x-tgsticker";
            case "vcf":
                return "text/x-vcard";
            default:
                String mt = MimeTypeMap.getSingleton().getMimeTypeFromExtension(ext);
                return mt == null ? "application/octet-stream" : mt;
        }
    }

    /**
     * Reads the display name of a content uri.
     *
     * @param cx any context
     * @param ur the uri
     * @return the display name / the last path segment when the provider gives none
     * @throws SecurityException when the app has no grant for the uri
     */
    static String displayName(Context cx, Uri ur) {
        boolean mm = "mms".equals(ur.getAuthority());
        try (Cursor cr = cx.getContentResolver().query(ur, mm ? new String[]{"name", "cl"}
                : new String[]{OpenableColumns.DISPLAY_NAME}, null, null, null)) {
            if (cr != null && cr.moveToFirst()) {
                for (int n4 = 0; n4 < cr.getColumnCount(); n4++) {
                    if (!cr.isNull(n4) && !cr.getString(n4).isEmpty()) return cr.getString(n4);
                }
            }
        }
        String ls = ur.getLastPathSegment();
        return ls == null ? ur.toString() : ls;
    }

    /**
     * Maps a uri of this provider to its file, and checks the file sits under the shared folder after links resolve.
     *
     * @param ur the uri
     * @return the file
     * @throws FileNotFoundException when the uri is malformed / points outside the folder
     */
    private File file(Uri ur) throws FileNotFoundException {
        Context cx = getContext();
        if (!authority(cx).equals(ur.getAuthority())) throw new FileNotFoundException("Wrong authority: " + ur);
        List<String> sg = ur.getPathSegments();
        if (sg.isEmpty()) throw new FileNotFoundException("No path: " + ur);
        File f = dir(cx);
        for (String s4 : sg) {
            if (s4.isEmpty() || s4.equals(".") || s4.equals("..") || s4.indexOf('/') >= 0) {
                throw new FileNotFoundException("Bad path: " + ur);
            }
            f = new File(f, s4);
        }
        String rt, fp;
        try {
            rt = dir(cx).getCanonicalPath() + File.separator;
            fp = f.getCanonicalPath();
        } catch (IOException ex) {
            throw new FileNotFoundException(ex.toString());
        }
        if (!fp.startsWith(rt)) throw new FileNotFoundException("Outside the shared folder: " + ur);
        return f;
    }

    /**
     * Opens the provider.
     *
     * @return true
     */
    @Override
    public boolean onCreate() {
        return true;
    }

    /**
     * Gives the display name and size of a file.
     *
     * @param ur the uri
     * @param projection the columns / null for both
     * @param selection unused
     * @param args unused
     * @param sort unused
     * @return a row / no row when the file is missing
     * @throws IllegalArgumentException when the uri is malformed
     */
    @Override
    public Cursor query(Uri ur, String[] projection, String selection, String[] args, String sort) {
        File f;
        try {
            f = file(ur);
        } catch (FileNotFoundException ex) {
            throw new IllegalArgumentException(ex.getMessage());
        }
        String[] cl = projection == null ? new String[]{OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE} : projection;
        MatrixCursor mc = new MatrixCursor(cl);
        if (!f.isFile()) return mc;
        Object[] rw = new Object[cl.length];
        for (int n = 0; n < cl.length; n++) {
            if (OpenableColumns.DISPLAY_NAME.equals(cl[n])) rw[n] = f.getName();
            if (OpenableColumns.SIZE.equals(cl[n])) rw[n] = f.length();
        }
        mc.addRow(rw);
        return mc;
    }

    /**
     * Gives the media type of a file from its extension.
     *
     * @param ur the uri
     * @return the media type
     */
    @Override
    public String getType(Uri ur) {
        return type(ur.getLastPathSegment() == null ? "" : ur.getLastPathSegment());
    }

    /**
     * Opens a file (write modes work for files directly under camera).
     *
     * @param ur the uri
     * @param mode the mode, such as r, w / rwt
     * @return the descriptor
     * @throws FileNotFoundException when the uri is invalid / the file is missing / the mode is refused
     */
    @Override
    public ParcelFileDescriptor openFile(Uri ur, String mode) throws FileNotFoundException {
        File f = file(ur);
        if (!"r".equals(mode)) {
            List<String> sg = ur.getPathSegments();
            if (sg.size() != 2 || !"camera".equals(sg.get(0))) {
                throw new FileNotFoundException("Mode " + mode + " is refused outside camera: " + ur);
            }
        }
        return ParcelFileDescriptor.open(f, ParcelFileDescriptor.parseMode(mode));
    }

    /**
     * Refuses inserts.
     *
     * @param ur the uri
     * @param vals the values
     * @return never returns
     */
    @Override
    public Uri insert(Uri ur, ContentValues vals) {
        throw new UnsupportedOperationException("Shared files take no inserts");
    }

    /**
     * Refuses deletes.
     *
     * @param ur the uri
     * @param sel unused
     * @param args unused
     * @return never returns
     */
    @Override
    public int delete(Uri ur, String sel, String[] args) {
        throw new UnsupportedOperationException("Shared files take no deletes");
    }

    /**
     * Refuses updates.
     *
     * @param ur the uri
     * @param vals the values
     * @param sel unused
     * @param args unused
     * @return never returns
     */
    @Override
    public int update(Uri ur, ContentValues vals, String sel, String[] args) {
        throw new UnsupportedOperationException("Shared files take no updates");
    }
}
