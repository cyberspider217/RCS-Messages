// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 oddbyte
package dev.oddbyte.jivingjibe;

import android.app.Activity;
import android.content.ActivityNotFoundException;
import android.content.ContentResolver;
import android.content.Context;
import android.content.Intent;
import android.graphics.Bitmap;
import android.net.Uri;
import android.view.Gravity;
import android.view.View;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.TextView;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

/**
 * Sticker packs: a folder under files/shared/stickers with a .title file and the sticker files.
 */
final class Stickers {
    private static final List<String> EXT = Arrays.asList("png", "webp", "gif", "tgs", "webm");
    private static Screen live;

    /**
     * Not instantiable.
     */
    private Stickers() {
    }

    /**
     * Tells if a media type can become a sticker / a pack.
     *
     * @param mime the media type / null
     * @return true for webp, png, gif, zip, tgs, and webm
     */
    static boolean accepts(String mime) {
        if (mime == null) return false;
        switch (mime) {
            case "image/webp":
            case "image/png":
            case "image/gif":
            case "application/zip":
            case "application/x-zip-compressed":
            case "application/x-tgsticker":
            case "video/webm":
                return true;
            default:
                return false;
        }
    }

    /**
     * Adds a file (a zip becomes a pack named after it, a single image / .tgs / .webm joins the Shared stickers pack). Blocking, worker thread.
     *
     * @param cx   any context of the app
     * @param uri  the file, readable by the app
     * @param mime the media type / null to ask the provider
     * @return the pack name
     * @throws IOException when the type isn't a sticker type / the file doesn't read / a zip has no sticker files
     */
    static String add(Context cx, Uri uri, String mime) throws IOException {
        ContentResolver cr = cx.getContentResolver();
        String nm = Shared.displayName(cx, uri);
        String gv = mime == null ? cr.getType(uri) : mime, mt = accepts(gv) ? gv : Shared.type(nm);
        if (!accepts(mt)) {
            throw new IOException("Not a sticker file: " + nm + ", type " + gv
                    + ". Pick a png, webp or gif image, a zip of them, or a .tgs or .webm file.");
        }
        if (mt.contains("zip")) return zip(cx, uri, nm);
        File fl = null;
        try (InputStream in = open(cr, uri)) {
            File pk = pack(cx, "shared", "Shared stickers");
            long ms = System.currentTimeMillis();
            while ((fl = new File(pk, String.format(Locale.ROOT, "%013d.%s", ms, ext(mt)))).exists()) ms++;
            Files.copy(in, fl.toPath());
        } catch (IOException ex) {
            if (fl != null && fl.exists() && !fl.delete()) ex.addSuppressed(new IOException("Part file not deleted: " + fl));
            throw ex;
        }
        return "Shared stickers";
    }

    /**
     * Unpacks a zip into a new pack (the base name of each entry counts, hidden entries and other types stay out).
     *
     * @param cx  any context of the app
     * @param uri the zip
     * @param nm  the zip display name
     * @return the pack name
     * @throws IOException when the zip doesn't read / has no sticker files
     */
    private static String zip(Context cx, Uri uri, String nm) throws IOException {
        String tt = nm.toLowerCase(Locale.ROOT).endsWith(".zip") ? nm.substring(0, nm.length() - 4) : nm;
        if (tt.trim().isEmpty()) tt = "Sticker pack";
        long ms = System.currentTimeMillis();
        while (new File(root(cx), "p" + ms).exists()) ms++;
        File pk = pack(cx, "p" + ms, tt);
        String rt = pk.getCanonicalPath() + File.separator;
        int n = 0;
        try (ZipInputStream zs = new ZipInputStream(open(cx.getContentResolver(), uri))) {
            for (ZipEntry ze = zs.getNextEntry(); ze != null; ze = zs.getNextEntry()) {
                String en = ze.getName();
                String bn = en.substring(Math.max(en.lastIndexOf('/'), en.lastIndexOf('\\')) + 1);
                if (ze.isDirectory() || bn.startsWith(".") || !EXT.contains(ext(bn))) continue;
                File fl = new File(pk, String.format(Locale.ROOT, "%04d_%s", n++, bn.replaceAll("[^A-Za-z0-9._-]", "_")));
                if (!fl.getCanonicalPath().startsWith(rt)) throw new IOException("Zip entry outside the pack: " + en);
                Files.copy(zs, fl.toPath());
            }
            if (n == 0) throw new IOException("No stickers in " + nm + ". A pack zip holds png, webp, gif, tgs or webm files.");
        } catch (IOException | RuntimeException ex) {
            String er = wipe(pk);
            if (er != null) ex.addSuppressed(new IOException(er));
            throw ex;
        }
        return tt;
    }

    /**
     * Gives a pack folder and writes its title once.
     *
     * @param cx any context of the app
     * @param id the folder name
     * @param tt the pack title
     * @return the folder
     * @throws IOException when the folder / the title doesn't save
     */
    private static File pack(Context cx, String id, String tt) throws IOException {
        File dd = new File(root(cx), id);
        if (!dd.isDirectory() && !dd.mkdirs()) throw new IOException("Folder not made: " + dd);
        File tf = new File(dd, ".title");
        if (!tf.isFile()) Files.write(tf.toPath(), tt.getBytes(StandardCharsets.UTF_8));
        return dd;
    }

    /**
     * Opens a stream on a uri.
     *
     * @param cr  the resolver
     * @param uri the uri
     * @return the stream
     * @throws IOException when the provider gives no stream
     */
    private static InputStream open(ContentResolver cr, Uri uri) throws IOException {
        InputStream in = cr.openInputStream(uri);
        if (in == null) throw new IOException("The provider gave no stream for " + uri);
        return in;
    }

    /**
     * Gives the file extension of a sticker type / a file name.
     *
     * @param s a media type / a file name
     * @return the extension in lower case
     */
    private static String ext(String s) {
        switch (s) {
            case "image/webp":
                return "webp";
            case "image/png":
                return "png";
            case "image/gif":
                return "gif";
            case "application/x-tgsticker":
                return "tgs";
            case "video/webm":
                return "webm";
            default:
                return s.substring(s.lastIndexOf('.') + 1).toLowerCase(Locale.ROOT);
        }
    }

    /**
     * Deletes a pack folder and its files.
     *
     * @param pk the pack folder
     * @return null when all went, else the paths that stay
     */
    private static String wipe(File pk) {
        StringBuilder sb = new StringBuilder();
        File[] fs = pk.listFiles();
        if (fs != null) for (File fl : fs) if (!fl.delete()) sb.append(' ').append(fl);
        if (!pk.delete()) sb.append(' ').append(pk);
        return sb.length() == 0 ? null : "Not deleted:" + sb;
    }

    /**
     * Gives the folder that holds the packs.
     *
     * @param cx any context of the app
     * @return files/shared/stickers
     */
    private static File root(Context cx) {
        return new File(Shared.dir(cx), "stickers");
    }

    /**
     * Lists the packs, oldest first.
     *
     * @param cx any context of the app
     * @return the pack folders
     * @throws IllegalStateException when the folder doesn't list
     */
    static List<File> packs(Context cx) {
        List<File> ls = new ArrayList<>();
        File rt = root(cx);
        if (!rt.isDirectory()) return ls;
        File[] fs = rt.listFiles(fl -> new File(fl, ".title").isFile());
        if (fs == null) throw new IllegalStateException("Folder not listed: " + rt);
        ls.addAll(Arrays.asList(fs));
        ls.sort((a, b) -> Long.compare(new File(a, ".title").lastModified(), new File(b, ".title").lastModified()));
        return ls;
    }

    /**
     * Lists the sticker files of a pack in name order.
     *
     * @param pk the pack folder
     * @return the files
     * @throws IllegalStateException when the folder doesn't list
     */
    static List<File> items(File pk) {
        File[] fs = pk.listFiles(fl -> fl.isFile() && !fl.getName().startsWith(".") && EXT.contains(ext(fl.getName())));
        if (fs == null) throw new IllegalStateException("Folder not listed: " + pk);
        List<File> ls = new ArrayList<>(Arrays.asList(fs));
        ls.sort((a, b) -> a.getName().compareTo(b.getName()));
        return ls;
    }

    /**
     * Reads the title of a pack.
     *
     * @param pk the pack folder
     * @return the title / a line with the raw error when it doesn't read
     */
    static String title(File pk) {
        try {
            return new String(Files.readAllBytes(new File(pk, ".title").toPath()), StandardCharsets.UTF_8).trim();
        } catch (IOException ex) {
            return "Title not read: " + ex;
        }
    }

    /**
     * Builds the Sticker packs screen.
     *
     * @param ac   the activity
     * @param back closes the screen
     * @return the screen view
     */
    static View screen(Activity ac, Runnable back) {
        Screen sc = new Screen(ac, back);
        live = sc;
        return sc.root;
    }

    /**
     * Takes the result of the Add pack from file picker (request 48), copies the file on a worker, and shows an error as a notice.
     *
     * @param ac   the activity
     * @param code the result code
     * @param data the result data
     */
    static void result(Activity ac, int code, Intent data) {
        if (code != Activity.RESULT_OK || data == null || data.getData() == null) return;
        Uri ur = data.getData();
        Screen sc = live;
        if (sc != null) UiHelper.swap(sc.add, "clock");
        Chat.WORK.execute(() -> {
            String er = null;
            try {
                add(ac, ur, null);
            } catch (IOException | RuntimeException ex) {
                er = ex.toString();
            }
            String e2 = er;
            ac.runOnUiThread(() -> {
                Screen s2 = live;
                if (sc != null) UiHelper.swap(sc.add, "file");
                if (s2 != null) s2.fill();
                if (e2 != null) UiHelper.notice(s2 != null ? s2.notes : frame(ac), "Pack not added: " + e2, null, null, "Close");
            });
        });
    }

    /**
     * Gives a notice frame at the top right of the activity content, for a result that comes back after the screen closed.
     *
     * @param ac the activity
     * @return the frame
     */
    private static FrameLayout frame(Activity ac) {
        FrameLayout ct = ac.findViewById(android.R.id.content);
        View vw = ct.findViewWithTag("stickers.notes");
        if (vw instanceof FrameLayout) return (FrameLayout) vw;
        FrameLayout fr = new FrameLayout(ac);
        fr.setTag("stickers.notes");
        ct.addView(fr, new FrameLayout.LayoutParams(-1, -2, Gravity.TOP | Gravity.END));
        return fr;
    }

    /** The open Sticker packs screen. */
    private static final class Screen {
        final Activity ac;
        final FrameLayout root, notes;
        final LinearLayout list;
        final UiHelper.Press add;
        final Set<String> gone = new HashSet<>();
        final int u;

        /**
         * Builds the screen: the bar, the Add pack from file button, and the pack list.
         *
         * @param ac   the activity
         * @param back closes the screen
         */
        Screen(Activity ac, Runnable back) {
            this.ac = ac;
            u = UiHelper.unit(ac);
            root = new FrameLayout(ac);
            root.setBackgroundColor(UiHelper.DEEP);
            root.setClickable(true);
            add = UiHelper.button(ac, "Add pack from file", "file", UiHelper.PRIMARY, UiHelper.LINK, this::pick);
            list = UiHelper.column(ac);
            LinearLayout bd = UiHelper.column(ac);
            LinearLayout.LayoutParams ap = new LinearLayout.LayoutParams(-2, -2);
            ap.setMarginStart(16 * u);
            ap.topMargin = 16 * u;
            bd.addView(add, ap);
            bd.addView(UiHelper.header(ac, "Your packs"));
            bd.addView(list, new LinearLayout.LayoutParams(-1, -2));
            LinearLayout cl = UiHelper.column(ac, UiHelper.bar(ac, back, "Back", null, "Sticker packs"));
            cl.addView(UiHelper.scroll(ac, bd), new LinearLayout.LayoutParams(-1, 0, 1f));
            root.addView(cl, new FrameLayout.LayoutParams(-1, -1));
            notes = new FrameLayout(ac);
            root.addView(notes, new FrameLayout.LayoutParams(-1, -2, Gravity.TOP | Gravity.END));
            root.addOnAttachStateChangeListener(new View.OnAttachStateChangeListener() {
                /**
                 * Does nothing.
                 * @param vw the attached view
                 */
                @Override
                public void onViewAttachedToWindow(View vw) {
                }

                /**
                 * Drops the live screen reference when its view leaves the window.
                 * @param vw the detached view
                 */
                @Override
                public void onViewDetachedFromWindow(View vw) {
                    if (live == Screen.this) live = null;
                }
            });
            fill();
        }

        /** Draws the pack list again. */
        void fill() {
            list.removeAllViews();
            for (File pk : packs(ac)) if (!gone.contains(pk.getName())) list.addView(row(pk));
            if (list.getChildCount() > 0) return;
            TextView tv = UiHelper.text(ac, "Add a png, webp or gif image, a zip of them, or a .tgs or .webm file. "
                    + "Each zip becomes its own pack.", UiHelper.DIM, false);
            tv.setPadding(16 * u, 4 * u, 16 * u, 0);
            list.addView(tv);
        }

        /**
         * Builds a pack row: the first sticker, the name, the count, and Delete.
         *
         * @param pk the pack folder
         * @return the row
         */
        View row(File pk) {
            List<File> its = items(pk);
            String tt = title(pk);
            LinearLayout rw = UiHelper.across(ac);
            rw.setMinimumHeight(52 * u);
            rw.setPadding(16 * u, 0, 4 * u, 0);
            FrameLayout th = new FrameLayout(ac);
            th.setBackground(new UiHelper.Box(ac, UiHelper.RAISED, UiHelper.DIVIDER, UiHelper.GROUND, false));
            rw.addView(th, new LinearLayout.LayoutParams(40 * u, 40 * u));
            if (!its.isEmpty()) thumb(th, its.get(0));
            TextView ct = UiHelper.line(ac, its.size() + (its.size() == 1 ? " sticker" : " stickers"), UiHelper.DIM, false);
            ct.setFontFeatureSettings("tnum");
            LinearLayout.LayoutParams tp = new LinearLayout.LayoutParams(0, -2, 1f);
            tp.setMarginStart(12 * u);
            rw.addView(UiHelper.column(ac, UiHelper.line(ac, tt, UiHelper.TEXT, false), ct), tp);
            rw.addView(UiHelper.iconButton(ac, "close", "Delete pack", 0, UiHelper.DIM, () -> drop(pk, tt)));
            return rw;
        }

        /**
         * Shows the first sticker of a pack in its tile (a .tgs / .webm file shows the file glyph, a file that doesn't load shows it in the error color with the raw error as its tooltip).
         *
         * @param th the tile
         * @param fl the sticker file
         */
        void thumb(FrameLayout th, File fl) {
            String ex = ext(fl.getName());
            if (ex.equals("tgs") || ex.equals("webm")) {
                View gv = UiHelper.glyphView(ac, "file", UiHelper.TEXT, 1);
                th.addView(gv, new FrameLayout.LayoutParams(gv.getLayoutParams().width, gv.getLayoutParams().height,
                        Gravity.CENTER));
                return;
            }
            Chat.WORK.execute(() -> {
                Bitmap bm = null;
                String er = null;
                try {
                    bm = Chat.decode(ac, Shared.uri(ac, fl), 32);
                } catch (IOException | RuntimeException e4) {
                    er = e4.toString();
                }
                Bitmap b2 = bm;
                String e2 = er;
                ac.runOnUiThread(() -> {
                    View vw = b2 != null ? Chat.sharp(ac, b2, 32) : UiHelper.glyphView(ac, "file", UiHelper.ERROR, 1);
                    th.addView(vw, new FrameLayout.LayoutParams(vw.getLayoutParams().width, vw.getLayoutParams().height,
                            Gravity.CENTER));
                    if (e2 != null) th.setTooltipText("Not loaded: " + e2);
                });
            });
        }

        /** Opens the system file picker for a pack file, request 48. */
        void pick() {
            try {
                ac.startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE)
                        .setType("*/*"), 48);
            } catch (ActivityNotFoundException ex) {
                UiHelper.notice(notes, ex.toString(), null, null, "Close");
            }
        }

        /**
         * Hides a pack and offers Undo (with no Undo, the folder goes on a worker).
         *
         * @param pk the pack folder
         * @param tt the pack title
         */
        void drop(File pk, String tt) {
            gone.add(pk.getName());
            fill();
            Chat.undo(notes, "Pack " + tt + " deleted.", () -> {
                gone.remove(pk.getName());
                fill();
            }, () -> Chat.WORK.execute(() -> {
                String er = wipe(pk);
                ac.runOnUiThread(() -> {
                    gone.remove(pk.getName());
                    if (er != null) UiHelper.notice(notes, er, null, null, "Close");
                    if (live == this) fill();
                });
            }));
        }
    }
}
