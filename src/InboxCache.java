// SPDX-License-Identifier: GPL-2.0-or-later
// Messages (fork): makes the chat list show fast at app start. The avatar route badges (RCS / encrypted) and the
// contact photos are slow to work out, so the list first shows what's remembered from last time, then fills in.
package dev.oddbyte.jivingjibe;

import android.content.Context;
import android.content.SharedPreferences;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/** Remembered chat list details: each chat's route badge (in the prefs) and small decoded contact photos (in the cache dir). */
final class InboxCache {
    private static final String ROUTES = "inbox_routes";
    /** Route badges remembered from the last run, by thread id; loaded once per process. */
    private static final Map<Long, Integer> remembered = new ConcurrentHashMap<>();
    private static volatile boolean loaded;

    private InboxCache() {
    }

    /** The route badge a chat had last time, or {@link Main#ROUTE_TEXT} (no badge) when unknown. */
    static int rememberedRoute(Context cx, long thread) {
        if (!loaded) load(cx);
        Integer r = remembered.get(thread);
        return r == null ? Main.ROUTE_TEXT : r;
    }

    private static synchronized void load(Context cx) {
        if (loaded) return;
        String saved = cx.getSharedPreferences(Cid.PRF, 0).getString(ROUTES, "");
        for (String item : saved.split(",")) {
            int colon = item.indexOf(':');
            if (colon <= 0) continue;
            try {
                remembered.put(Long.parseLong(item.substring(0, colon)), Integer.parseInt(item.substring(colon + 1)));
            } catch (NumberFormatException ignored) {
                // a damaged entry is just forgotten
            }
        }
        loaded = true;
    }

    /** Remembers the route badges of the chats now in the list, for the next app start. */
    static void rememberRoutes(Context cx, Map<Long, Integer> now) {
        if (!loaded) load(cx);
        remembered.clear();
        remembered.putAll(now);
        StringBuilder sb = new StringBuilder();
        for (Map.Entry<Long, Integer> en : now.entrySet()) {
            if (sb.length() > 0) sb.append(',');
            sb.append(en.getKey()).append(':').append(en.getValue());
        }
        SharedPreferences sp = cx.getSharedPreferences(Cid.PRF, 0);
        if (!sb.toString().equals(sp.getString(ROUTES, ""))) sp.edit().putString(ROUTES, sb.toString()).apply();
    }

    // ------------------------------------------------------------------ contact photos

    private static File avatarFile(Context cx, String photoUri, int side) {
        File dir = new File(cx.getCacheDir(), "avatars");
        return new File(dir, Integer.toHexString(photoUri.hashCode()) + "-" + photoUri.length() + "-" + side + ".png");
    }

    /** A contact photo decoded earlier at this size, or null. */
    static Bitmap cachedAvatar(Context cx, String photoUri, int side) {
        File f = avatarFile(cx, photoUri, side);
        if (!f.isFile()) return null;
        return BitmapFactory.decodeFile(f.getPath());
    }

    /** Keeps a decoded contact photo for the next app start. */
    static void keepAvatar(Context cx, String photoUri, int side, Bitmap bm) {
        File f = avatarFile(cx, photoUri, side);
        File dir = f.getParentFile();
        if (dir != null && !dir.isDirectory() && !dir.mkdirs()) return;
        try (FileOutputStream out = new FileOutputStream(f)) {
            bm.compress(Bitmap.CompressFormat.PNG, 100, out);
        } catch (IOException ex) {
            RcsClient.p("inbox: contact photo not cached: " + ex);
        }
    }

    /** Forgets the cached photos, e.g. when a contact changes. */
    static void forgetAvatars(Context cx) {
        File[] files = new File(cx.getCacheDir(), "avatars").listFiles();
        if (files == null) return;
        for (File f : files) {
            if (!f.delete()) RcsClient.p("inbox: old contact photo not deleted: " + f.getName());
        }
    }
}
