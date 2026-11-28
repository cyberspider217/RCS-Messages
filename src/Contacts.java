// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 oddbyte
package dev.oddbyte.jivingjibe;

import android.content.Context;
import android.database.ContentObserver;
import android.database.Cursor;
import android.net.Uri;
import android.os.Handler;
import android.os.Looper;
import android.provider.ContactsContract;
import android.telephony.PhoneNumberUtils;
import android.util.LruCache;
import java.util.Locale;

/**
 * Resolves a phone number to a contact name and photo.
 */
final class Contacts {
    private static final LruCache<String, String[]> CACHE = new LruCache<>(512);
    private static final String[] MISS = new String[0];
    private static boolean watching;

    /**
     * Not instantiable.
     */
    private Contacts() {
    }

    /**
     * Reads the display name of the contact that holds a number.
     *
     * @param cx     any context
     * @param number the raw sender address
     * @return the display name / null when no contact matches
     * @throws SecurityException     when READ_CONTACTS isn't granted
     * @throws IllegalStateException when the contacts provider returns no cursor
     */
    static String name(Context cx, String number) {
        String[] r4 = find(cx, number);
        return r4.length == 0 ? null : r4[0];
    }

    /**
     * Formats a number for display in the user's locale.
     *
     * @param n the raw address
     * @return the national format when the number is in the locale's country, the international
     *         format for other countries, and {@code n} as-is for short codes and non-numbers
     */
    static String fmt(String n) {
        if (n == null || !n.matches("\\+?[0-9()\\- .]+") || n.replaceAll("\\D", "").length() < 6) return n;
        String iso = Locale.getDefault().getCountry().toUpperCase(Locale.ROOT);
        String e = PhoneNumberUtils.formatNumberToE164(n, iso);
        if (e != null) {
            for (int k = 1; k <= 3 && k + 1 < e.length(); k++) {
                String r = e.substring(k + 1);
                for (String p : new String[]{"0", ""}) {
                    if (e.equals(PhoneNumberUtils.formatNumberToE164(p + r, iso))) {
                        String f = PhoneNumberUtils.formatNumber(p + r, iso);
                        return f == null ? n : f;
                    }
                }
            }
        }
        String f = PhoneNumberUtils.formatNumber(e == null ? n : e, iso);
        return f == null ? n : f;
    }

    /**
     * Reads the thumbnail uri of the contact that holds a number.
     *
     * @param cx     any context
     * @param number the raw sender address
     * @return the thumbnail uri / null when no contact matches or the contact has no photo
     * @throws SecurityException     when READ_CONTACTS isn't granted
     * @throws IllegalStateException when the contacts provider returns no cursor
     */
    static Uri photo(Context cx, String number) {
        String[] r4 = find(cx, number);
        return r4.length < 2 || r4[1] == null ? null : Uri.parse(r4[1]);
    }

    /**
     * Looks a number up in the cache, then in the provider.
     *
     * @param cx     any context
     * @param number the raw sender address
     * @return a two entry array of name and photo uri string / an empty array for a miss
     * @throws SecurityException     when READ_CONTACTS isn't granted
     * @throws IllegalStateException when the contacts provider returns no cursor
     */
    private static String[] find(Context cx, String number) {
        String[] h4 = CACHE.get(number);
        if (h4 != null) {
            return h4;
        }
        Uri u4 = Uri.withAppendedPath(ContactsContract.PhoneLookup.CONTENT_FILTER_URI,
                Uri.encode(number));
        Cursor c4 = cx.getContentResolver().query(u4, new String[]{
                ContactsContract.PhoneLookup.DISPLAY_NAME,
                ContactsContract.PhoneLookup.PHOTO_THUMBNAIL_URI}, null, null, null);
        if (c4 == null) {
            throw new IllegalStateException("the contacts provider returned no cursor");
        }
        String[] r4;
        try {
            r4 = c4.moveToFirst() ? new String[]{c4.getString(0), c4.getString(1)} : MISS;
        } finally {
            c4.close();
        }
        watch(cx);
        CACHE.put(number, r4);
        return r4;
    }

    /**
     * Registers a content observer that clears the cache when a contact changes.
     *
     * @param cx any context
     */
    private static synchronized void watch(Context cx) {
        if (watching) {
            return;
        }
        cx.getApplicationContext().getContentResolver().registerContentObserver(
                ContactsContract.Contacts.CONTENT_URI, true,
                new ContentObserver(new Handler(Looper.getMainLooper())) {
                    /**
                     * Clears the cache when a contact changes.
                     * @param self the flag the framework passes (unused)
                     */
                    @Override
                    public void onChange(boolean self) {
                        CACHE.evictAll();
                    }
                });
        watching = true;
    }
}
