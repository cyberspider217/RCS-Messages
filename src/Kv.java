// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 oddbyte
package dev.oddbyte.jivingjibe;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Builds the Key Verifier numbers, same as NumbersEncoder v1 in google/android-system-key-verifier.
 */
final class Kv {
    static final String PKG = "com.google.android.apps.messaging";
    static final String MDV = "google_messages_v2";

    /**
     * Not instantiable.
     */
    private Kv() {
    }

    /** A key the way Key Verifier stores it. */
    static final class Key {
        final String acct;
        final String dev;
        final byte[] val;

        /**
         * Wraps a key.
         * @param acct the account id (the E.164 number)
         * @param dev  the device id
         * @param val  the public key bytes
         */
        Key(String acct, String dev, byte[] val) {
            this.acct = acct;
            this.dev = dev;
            this.val = val;
        }

        /**
         * Tells if the key has the Signal shape.
         * @return true for 33 bytes w/ a 0x05 first byte
         */
        boolean sig() {
            return val.length == 33 && val[0] == 5;
        }
    }

    /**
     * Builds the 60 digit code for a self key set and a contact key set.
     * @param me the keys of this line
     * @param th the keys of the contact
     * @return 60 digits, in 12 groups of 5 separated by a space
     * @throws IOException when a side has no keys / both sides hold a single Signal key / SHA-256 is absent
     */
    static String code(List<Key> me, List<Key> th) throws IOException {
        if (me.isEmpty()) throw new IOException("the server lists no keys for this line");
        if (th.isEmpty()) throw new IOException("the server lists no keys for this contact");
        List<Key> sk = fsk(me, th);
        if (sk.size() == 1 && th.size() == 1 && sk.get(0).sig() && th.get(0).sig()) {
            throw new IOException("this contact has just a Signal key, and Key Verifier codes that w/ a formula JJ doesn't have");
        }
        try {
            byte[][] hs = {side(sk), side(th)};
            Arrays.sort(hs, Kv::cmp);
            ByteArrayOutputStream bo = new ByteArrayOutputStream();
            bo.write(1);
            bo.write(hs[0], 0, hs[0].length);
            bo.write('|');
            bo.write('|');
            bo.write(hs[1], 0, hs[1].length);
            byte[] fn = sha(bo.toByteArray());
            byte[] pf = new byte[fn.length + 1];
            pf[0] = 1;
            System.arraycopy(fn, 0, pf, 1, fn.length);
            String dg = new BigInteger(1, pf).toString(10);
            StringBuilder sb = new StringBuilder();
            for (int gp = 0; gp < 60; gp += 5) sb.append(gp == 0 ? "" : " ").append(dg, gp, gp + 5);
            return sb.toString();
        } catch (NoSuchAlgorithmException ex) {
            throw new IOException("error building the safety code: " + ex, ex);
        }
    }

    /**
     * Picks the self keys that go into the code.
     * @param me the keys of this line
     * @param th the keys of the contact
     * @return {@code me}, or its Signal keys when every contact key is a Signal key
     */
    static List<Key> fsk(List<Key> me, List<Key> th) {
        for (Key k4 : th) if (!k4.sig()) return me;
        List<Key> ls = new ArrayList<>();
        for (Key k4 : me) if (k4.sig()) ls.add(k4);
        return ls.isEmpty() ? me : ls;
    }

    /**
     * Hashes a side of the code.
     * @param ks the keys of the side
     * @return the 32 byte side hash
     * @throws NoSuchAlgorithmException when SHA-256 is absent
     */
    static byte[] side(List<Key> ks) throws NoSuchAlgorithmException {
        byte[][] hs = new byte[ks.size()][];
        for (int ix = 0; ix < hs.length; ix++) hs[ix] = kh(ks.get(ix));
        Arrays.sort(hs, Kv::cmp);
        ByteArrayOutputStream bo = new ByteArrayOutputStream();
        for (byte[] h4 : hs) bo.write(h4, 0, h4.length);
        return sha(bo.toByteArray());
    }

    /**
     * Hashes a key w/ its account, device and package.
     * @param k4 the key
     * @return the 128 byte key hash
     * @throws NoSuchAlgorithmException when SHA-256 is absent
     */
    static byte[] kh(Key k4) throws NoSuchAlgorithmException {
        ByteArrayOutputStream bo = new ByteArrayOutputStream();
        for (byte[] p4 : new byte[][]{k4.acct.getBytes(StandardCharsets.UTF_8), k4.dev.getBytes(StandardCharsets.UTF_8),
                PKG.getBytes(StandardCharsets.UTF_8), k4.val}) {
            byte[] h4 = sha(p4);
            bo.write(h4, 0, h4.length);
        }
        return bo.toByteArray();
    }

    /**
     * Hashes bytes w/ SHA-256.
     * @param b4 the input
     * @return the digest
     * @throws NoSuchAlgorithmException when SHA-256 is absent
     */
    static byte[] sha(byte[] b4) throws NoSuchAlgorithmException {
        return MessageDigest.getInstance("SHA-256").digest(b4);
    }

    /**
     * Orders two hashes the way Key Verifier does (signed bytes, larger first).
     * @param a4 the first hash
     * @param b4 the second hash
     * @return a value below, at or above zero, as {@code a4} sorts before, with or after {@code b4}
     */
    static int cmp(byte[] a4, byte[] b4) {
        int n4 = Math.min(a4.length, b4.length);
        for (int ix = 0; ix < n4; ix++) if (a4[ix] != b4[ix]) return a4[ix] < b4[ix] ? 1 : -1;
        return a4.length - b4.length;
    }
}
