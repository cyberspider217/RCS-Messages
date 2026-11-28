// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 oddbyte
package dev.oddbyte.jivingjibe;

import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import dalvik.system.DexClassLoader;
import dalvik.system.InMemoryDexClassLoader;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.ByteBuffer;

/**
 * Probes the GrapheneOS "DCL via memory" and "DCL via storage" switches, and builds the intents that open their pages.
 */
final class Dcl {
    static final String MEMORY = "android.settings.OPEN_APP_MEMORY_DYN_CODE_LOADING_SETTINGS";
    static final String STORAGE = "android.settings.OPEN_APP_STORAGE_DYN_CODE_LOADING_SETTINGS";
    private static final byte[] PROBE = {100, 101, 120, 10};
    private static Boolean memoryOk;
    private static Boolean storageOk;

    /**
     * Not instantiable.
     */
    private Dcl() {
    }

    /**
     * Tells if the app can load dex code from memory.
     *
     * @param cx any context of the app
     * @return true when allowed / false when GrapheneOS throws its bare SecurityException
     */
    static synchronized boolean memoryAllowed(Context cx) {
        if (memoryOk == null) {
            try {
                new InMemoryDexClassLoader(ByteBuffer.wrap(PROBE), cx.getClassLoader());
                memoryOk = true;
            } catch (SecurityException e) {
                memoryOk = false;
            }
        }
        return memoryOk;
    }

    /**
     * Tells if the app can load dex code from a file in its data folder.
     *
     * @param cx any context of the app
     * @return true when allowed / false when GrapheneOS throws "DCL via storage"
     * @throws UncheckedIOException when the probe file can't be written
     * @throws SecurityException    any other SecurityException, unchanged
     */
    static synchronized boolean storageAllowed(Context cx) {
        if (storageOk == null) {
            File f = new File(cx.getCacheDir(), "dclprobe.jar");
            f.delete();
            try (FileOutputStream o = new FileOutputStream(f)) {
                o.write(PROBE);
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
            f.setReadOnly();
            try {
                new DexClassLoader(f.getAbsolutePath(), null, null, cx.getClassLoader());
                storageOk = true;
            } catch (SecurityException e) {
                String m = e.getMessage();
                if (m == null || !m.startsWith("DCL via storage")) {
                    throw e;
                }
                storageOk = false;
            } finally {
                f.delete();
            }
        }
        return storageOk;
    }

    /**
     * Tells if a switch blocks the Droidguard sandbox.
     *
     * @param cx any context of the app
     * @return true when a switch stops memory / storage loading
     */
    static boolean blocked(Context cx) {
        return !memoryAllowed(cx) || !storageAllowed(cx);
    }

    /**
     * Builds the intent that opens a switch page for this app.
     *
     * @param cx     any context of the app
     * @param action {@link #MEMORY} or {@link #STORAGE}
     * @return the intent, not yet started
     */
    static Intent page(Context cx, String action) {
        return new Intent(action, Uri.parse("package:" + cx.getPackageName()));
    }
}
