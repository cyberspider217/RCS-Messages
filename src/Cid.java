// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 oddbyte
package dev.oddbyte.jivingjibe;

import android.content.Context;
import android.content.SharedPreferences;
import android.os.Build;
import android.telephony.TelephonyManager;
import android.util.Base64;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InterruptedIOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Random;
import java.util.TimeZone;
import java.util.zip.GZIPInputStream;
import java.util.zip.GZIPOutputStream;

/**
 * Registers this install with GMS checkin / register3 and holds the device identity, keys, and tokens.
 */
final class Cid {
    static final String CKU = "https://android.clients.google.com/checkin";
    static final String CLIV = "iid-12451000";
    static final String GMSL = "264032035";
    static final String GMSS = "26.40.32 (260400-995630914)";
    static final int GMSV = 264032;
    static final String GPKG = "com.google.android.gms";
    static final String OTAC = "71Q6Rn2DDZl1zPDVaaeEHItd";
    static final String PRF = "rcsc";
    static final String R3U = "https://android.clients.google.com/c2dm/register3";
    static final String SND = "466216207879";
    static final String GCRT = "38918A453D07199354F8B19AF05EC6562CED5788";
    static final String TPKG = "com.google.android.apps.messaging";
    static final String TCRT = "0980A12BE993528C19107BC21AD811478C63CEFC";
    static final String TSND = "357317899610";
    static final String RSND = "466216207879";
    static final String ASND = "496232013492";
    long aid;
    private final Context ctx;
    String iid;
    String inst;
    private PrivateKey prv;
    private final SharedPreferences sp;
    private PrivateKey cp1;
    byte[] cs1;
    byte[] spki;
    byte[] xpub;
    long stk;
    private Tel tel;

    /**
     * Creates a checkin / register3 identity holder.
     * @param context the context
     */
    Cid(Context context) {
        this.ctx = context;
        this.sp = context.getSharedPreferences(PRF, 0);
    }

    /**
     * Reads an android.os.Build value through the msisdn's profile.
     *
     * @param nm the android.os.Build field name
     * @param rv the real value from the platform
     * @return the real value / the spoofed value when a profile is on
     */
    private String fv(String nm, String rv) {
        return Tel.rd(this.tel, nm, rv);
    }

    /**
     * Prepares the device identity for a msisdn's spoof profile.
     *
     * @param http the http client
     * @param tel  the msisdn's profile / null for the real device values
     * @throws IOException when a key, checkin, or register3 step fails
     */
    void ready(Http http, Tel tel) throws IOException {
        this.tel = tel;
        ready(http);
    }

    /**
     * Prepares the device identity with the real device values.
     * @param http the http client
     * @throws IOException when a key, checkin, or register3 step fails
     */
    void ready(Http http) throws IOException {
        keys();
        xkeys();
        ckey();
        this.aid = this.sp.getLong("aid", 0L);
        this.stk = this.sp.getLong("stk", 0L);
        if (this.aid == 0 || this.stk == 0) {
            ckin(http);
            this.sp.edit().putLong("aid", this.aid).putLong("stk", this.stk).commit();
            RcsClient.p("checkin: android id " + this.aid);
        } else {
            RcsClient.p("checkin: reusing stored android id " + this.aid);
        }
        if (!this.sp.getBoolean("confirmed", false)) {
            ckin(http);
            this.sp.edit().putLong("aid", this.aid).putLong("stk", this.stk).putBoolean("confirmed", true).commit();
            RcsClient.p("checkin: confirmed with a second checkin");
        }
        this.iid = this.sp.getString("iid", null);
        if (this.iid == null || this.iid.isEmpty()) {
            if (RcsClient.NOIID) {
                this.iid = "";
                RcsClient.p("register3: noiid set, skipping the gms instance id mint");
                return;
            }
            this.iid = regr(http, SND, GPKG, GCRT, "GCM");
            this.sp.edit().putString("iid", this.iid).commit();
            RcsClient.p("register3: minted a " + this.iid.length() + " char token");
            return;
        }
        RcsClient.p("register3: reusing a stored " + this.iid.length() + " char token");
    }

    /**
     * Loads the stored device key pair, or generates and stores a new one.
     * @throws IOException when the stored key doesn't decode / generation fails
     */
    private void keys() throws IOException {
        String string = this.sp.getString("pub", null);
        String string2 = secret("prv");
        if (string != null && string2 != null) {
            try {
                this.spki = Base64.decode(string, 2);
                this.prv = KeyFactory.getInstance("EC").generatePrivate(new PKCS8EncodedKeySpec(Base64.decode(string2, 2)));
                this.inst = iid(this.spki);
                return;
            } catch (GeneralSecurityException e) {
                throw new IOException("stored device key no longer decodes: " + String.valueOf(e), e);
            }
        }
        try {
            KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("EC");
            keyPairGenerator.initialize(new ECGenParameterSpec("secp256r1"));
            KeyPair keyPairGenerateKeyPair = keyPairGenerator.generateKeyPair();
            this.spki = keyPairGenerateKeyPair.getPublic().getEncoded();
            this.prv = keyPairGenerateKeyPair.getPrivate();
            this.inst = iid(this.spki);
            this.sp.edit().putString("pub", Base64.encodeToString(this.spki, 2)).putString("prv", KeyWrap.wrap(this.prv.getEncoded())).remove("iid").commit();
            RcsClient.p("device key: generated a P-256 pair, instance id " + this.inst);
        } catch (GeneralSecurityException e2) {
            throw new IOException("EC P-256 generation failed: " + String.valueOf(e2), e2);
        }
    }

    /**
     * Loads the stored X25519 identity public key, or generates and stores a new pair.
     * @throws IOException when the key can't be generated
     */
    private void xkeys() throws IOException {
        String s4 = this.sp.getString("xpub", null);
        if (s4 != null) {
            this.xpub = Base64.decode(s4, 2);
            return;
        }
        try {
            KeyPair k4 = x25();
            byte[] d4 = k4.getPublic().getEncoded();
            byte[] r4 = Arrays.copyOfRange(d4, d4.length - 32, d4.length);
            byte[] x4 = new byte[33];
            x4[0] = 5;
            System.arraycopy(r4, 0, x4, 1, 32);
            this.xpub = x4;
            this.sp.edit().putString("xpub", Base64.encodeToString(x4, 2)).putString("xprv", KeyWrap.wrap(k4.getPrivate().getEncoded())).commit();
            RcsClient.p("identity key: generated an X25519 pair, 33 byte public key");
        } catch (GeneralSecurityException e2) {
            throw new IOException("X25519 identity key generation failed: " + String.valueOf(e2), e2);
        }
    }

    /**
     * Loads the stored participant certificate key pair, or generates and stores a new one.
     * @throws IOException when the stored key doesn't decode / generation fails
     */
    private void ckey() throws IOException {
        String a1 = this.sp.getString("cpub1", null);
        String b1 = secret("cprv1");
        if (a1 != null && b1 != null) {
            try {
                this.cs1 = Base64.decode(a1, 2);
                this.cp1 = KeyFactory.getInstance("EC").generatePrivate(new PKCS8EncodedKeySpec(Base64.decode(b1, 2)));
                return;
            } catch (GeneralSecurityException e) {
                throw new IOException("stored certificate key no longer decodes: " + String.valueOf(e), e);
            }
        }
        try {
            KeyPair k1 = p256();
            this.cs1 = k1.getPublic().getEncoded();
            this.cp1 = k1.getPrivate();
            this.sp.edit()
                    .putString("cpub1", Base64.encodeToString(this.cs1, 2))
                    .putString("cprv1", KeyWrap.wrap(this.cp1.getEncoded()))
                    .commit();
            RcsClient.p("certificate keys: generated a P-256 participant pair, " + this.cs1.length + " byte public key");
        } catch (GeneralSecurityException e2) {
            throw new IOException("certificate EC P-256 generation failed: " + String.valueOf(e2), e2);
        }
    }

    /**
     * Generates a P-256 key pair.
     * @return the new key pair
     * @throws GeneralSecurityException when the JCA has no EC generator
     */
    private static KeyPair p256() throws GeneralSecurityException {
        KeyPairGenerator g4 = KeyPairGenerator.getInstance("EC");
        g4.initialize(new ECGenParameterSpec("secp256r1"));
        return g4.generateKeyPair();
    }

    /**
     * Gets the MLS device public key for a msisdn, generating and storing a pair when there is none.
     * @param ms the msisdn
     * @return the encoded public key
     * @throws IOException when the pair can't be generated / stored
     */
    byte[] mkey(String ms) throws IOException {
        String a4 = sp.getString("mpub:" + ms, "");
        if (!a4.isEmpty()) {
            return Base64.decode(a4, 2);
        }
        try {
            KeyPair k4 = p256();
            byte[] pb = k4.getPublic().getEncoded();
            if (!sp.edit().putString("mpub:" + ms, Base64.encodeToString(pb, 2))
                    .putString("mprv:" + ms, KeyWrap.wrap(k4.getPrivate().getEncoded())).commit()) {
                throw new IOException("error storing the MLS device key of " + ms);
            }
            RcsClient.p("certificate keys: generated a P-256 device pair for " + ms);
            return pb;
        } catch (GeneralSecurityException e4) {
            throw new IOException("error generating the MLS device key of " + ms + ": " + e4, e4);
        }
    }

    /**
     * Gets the stored MLS device public key for a msisdn.
     * @param ms the msisdn
     * @return the encoded public key
     * @throws IOException when no key is stored for {@code ms}
     */
    byte[] mpk(String ms) throws IOException {
        String a4 = sp.getString("mpub:" + ms, "");
        if (a4.isEmpty()) {
            throw new IOException("No MLS device key for " + ms);
        }
        return Base64.decode(a4, 2);
    }

    /**
     * Gets the stored MLS device private key for a msisdn.
     * @param ms the msisdn
     * @return the private key
     * @throws IOException              when no key is stored for {@code ms}
     * @throws GeneralSecurityException when the stored key doesn't decode
     */
    PrivateKey msk(String ms) throws IOException, GeneralSecurityException {
        String sk = sp.getString("mprv:" + ms, "");
        if (sk.isEmpty()) {
            throw new IOException("No MLS device key for " + ms);
        }
        // Messages (fork): the key is kept encrypted with an Android Keystore key; an older plain copy is
        // encrypted the first time it's read
        byte[] der = KeyWrap.unwrap(sk);
        if (!KeyWrap.isWrapped(sk) && !sp.edit().putString("mprv:" + ms, KeyWrap.wrap(der)).commit()) {
            RcsClient.p("certificate keys: couldn't re-store the MLS device key of " + ms + " encrypted");
        }
        return KeyFactory.getInstance("EC").generatePrivate(new PKCS8EncodedKeySpec(der));
    }

    /**
     * Signs data with the MLS device key of a msisdn.
     * @param ms the msisdn
     * @param d4 the data to sign
     * @return the ECDSA signature
     * @throws IOException              when no key is stored for {@code ms}
     * @throws GeneralSecurityException when signing fails
     */
    byte[] lsg(String ms, byte[] d4) throws IOException, GeneralSecurityException {
        return sign(msk(ms), d4);
    }

    /**
     * Gets the participant certificate public key, generating a pair when there is none.
     * @return the encoded public key
     * @throws IOException when the pair can't be loaded / generated
     */
    byte[] cpk() throws IOException {
        if (this.cs1 == null) {
            ckey();
        }
        return this.cs1;
    }

    /**
     * Signs data with the participant certificate key.
     * @param d4 the data to sign
     * @return the ECDSA signature
     * @throws IOException when the key can't be loaded / signing fails
     */
    byte[] csg(byte[] d4) throws IOException {
        if (this.cp1 == null) {
            ckey();
        }
        try {
            return sign(this.cp1, d4);
        } catch (GeneralSecurityException e) {
            throw new IOException("participant key signature failed: " + String.valueOf(e), e);
        }
    }

    /**
     * Signs data with SHA256withECDSA.
     * @param k4 the private key
     * @param d4 the data to sign
     * @return the signature
     * @throws GeneralSecurityException when signing fails
     */
    private static byte[] sign(PrivateKey k4, byte[] d4) throws GeneralSecurityException {
        Signature s4 = Signature.getInstance("SHA256withECDSA");
        s4.initSign(k4);
        s4.update(d4);
        return s4.sign();
    }

    /**
     * Generates an X25519 key pair, falling back to the XDH name on older JCA.
     * @return the new key pair
     * @throws GeneralSecurityException when neither algorithm name exists
     */
    private static KeyPair x25() throws GeneralSecurityException {
        try {
            return KeyPairGenerator.getInstance("X25519").generateKeyPair();
        } catch (NoSuchAlgorithmException e) {
            return KeyPairGenerator.getInstance("XDH").generateKeyPair();
        }
    }

    /**
     * Derives an instance id from a public key.
     * @param bArr the encoded public key
     * @return the instance id
     * @throws IOException when SHA-1 is missing
     */
    static String iid(byte[] bArr) throws IOException {
        try {
            byte[] bArrDigest = MessageDigest.getInstance("SHA-1").digest(bArr);
            bArrDigest[0] = (byte) (((bArrDigest[0] & 15) + 112) & 255);
            return Base64.encodeToString(bArrDigest, 0, 8, 11);
        } catch (NoSuchAlgorithmException e) {
            throw new IOException("no SHA-1: " + String.valueOf(e), e);
        }
    }

    /**
     * Gets the FCM token for the Messages sender, minting and storing one when there is none.
     * @param http the http client
     * @return the token
     * @throws IOException when register3 fails
     */
    String fcm(Http http) throws IOException {
        String k4 = "iid_" + TSND;
        String s4 = this.sp.getString(k4, null);
        if (s4 != null && !s4.isEmpty()) {
            RcsClient.p("register3: reusing a stored " + s4.length() + " char token for sender " + TSND);
            return s4;
        }
        String t4 = regr(http, TSND, TPKG, TCRT, "GCM");
        this.sp.edit().putString(k4, t4).commit();
        RcsClient.p("register3: minted a " + t4.length() + " char token for sender " + TSND);
        return t4;
    }

    /**
     * Gets the ACS token, minting and storing one when there is none.
     * @param http the http client
     * @return the token
     * @throws IOException when register3 fails
     */
    String aiid(Http http) throws IOException {
        String k4 = "iid_" + ASND;
        String s4 = this.sp.getString(k4, null);
        if (s4 != null && !s4.isEmpty()) {
            RcsClient.p("register3: reusing a stored " + s4.length() + " char acs token for sender " + ASND);
            return s4;
        }
        if (this.aid == 0) {
            this.aid = this.sp.getLong("aid", 0L);
            this.stk = this.sp.getLong("stk", 0L);
        }
        if (this.inst == null) {
            keys();
        }
        String t4 = regr(http, ASND, TPKG, TCRT, "GCM");
        this.sp.edit().putString(k4, t4).commit();
        RcsClient.p("register3: minted a " + t4.length() + " char acs token for sender " + ASND);
        return t4;
    }

    /**
     * Clears the stored device identity, keys, and tokens.
     * @param ctx the context
     * @return the number of entries that were stored and got removed
     */
    static int wipe(Context ctx) {
        SharedPreferences sp = ctx.getSharedPreferences(PRF, 0);
        java.util.ArrayList<String> ks = new java.util.ArrayList<>(Arrays.asList("aid", "stk", "iid", "pub", "prv", "xpub", "xprv", "cpub1", "cprv1", "iid_" + TSND, "iid_" + RSND, "iid_" + ASND, "vimsi", "vmsis", "confirmed"));
        for (String s4 : sp.getAll().keySet()) {
            if (s4.startsWith("mpub:") || s4.startsWith("mprv:") || s4.startsWith("vimsi:") || s4.startsWith("vmsis:") || s4.startsWith("vsid:")) {
                ks.add(s4);
            }
        }
        SharedPreferences.Editor ed = sp.edit();
        int n4 = 0;
        for (String s4 : ks) {
            if (sp.contains(s4)) {
                n4++;
                RcsClient.p("wipe: clearing " + s4);
            }
            ed.remove(s4);
        }
        ed.commit();
        return n4;
    }

    /**
     * Reads a stored string.
     * @param str the key
     * @return the value, or null when there is none
     */
    String get(String str) {
        return this.sp.getString(str, null);
    }

    /**
     * Messages (fork): reads a stored private key as plain Base64. Keys are kept encrypted with an Android
     * Keystore key (KeyWrap); an older plain copy is encrypted the first time it's read.
     * @param name the preference name
     * @return the key as Base64, or null when none is stored
     * @throws IOException when the stored key doesn't decrypt
     */
    String secret(String name) throws IOException {
        String stored = this.sp.getString(name, null);
        if (stored == null || stored.isEmpty()) return stored;
        try {
            byte[] raw = KeyWrap.unwrap(stored);
            if (!KeyWrap.isWrapped(stored) && !this.sp.edit().putString(name, KeyWrap.wrap(raw)).commit()) {
                RcsClient.p("keys: couldn't re-store " + name + " encrypted");
            }
            return Base64.encodeToString(raw, 2);
        } catch (GeneralSecurityException ex) {
            throw new IOException("the stored key " + name + " doesn't decrypt: " + ex, ex);
        }
    }

    /**
     * Stores a string.
     * @param str  the key
     * @param str2 the value
     */
    void put(String str, String str2) {
        this.sp.edit().putString(str, str2).commit();
    }

    private static final BigInteger EP = BigInteger.ONE.shiftLeft(255).subtract(BigInteger.valueOf(19));
    private static final BigInteger EQ = BigInteger.ONE.shiftLeft(252)
            .add(new BigInteger("27742317777372353535851937790883648493"));
    private static final BigInteger ED = BigInteger.valueOf(-121665)
            .multiply(BigInteger.valueOf(121666).modInverse(EP)).mod(EP).shiftLeft(1).mod(EP);
    private static final BigInteger EBX = new BigInteger(
            "15112221349535400772501151409588531511454012693041857206046113283949847762202");
    private static final BigInteger EBY = new BigInteger(
            "46316835694926478169428394003475163141307993866256225615783033603165251855960");

    /**
     * Adds two Ed25519 points in extended coordinates.
     * @param u4 the first point
     * @param v4 the second point
     * @return the sum
     */
    static BigInteger[] padd(BigInteger[] u4, BigInteger[] v4) {
        BigInteger a4 = u4[1].subtract(u4[0]).multiply(v4[1].subtract(v4[0])).mod(EP);
        BigInteger b4 = u4[1].add(u4[0]).multiply(v4[1].add(v4[0])).mod(EP);
        BigInteger c4 = u4[3].multiply(v4[3]).multiply(ED).mod(EP);
        BigInteger d4 = u4[2].multiply(v4[2]).shiftLeft(1).mod(EP);
        BigInteger e4 = b4.subtract(a4);
        BigInteger f4 = d4.subtract(c4);
        BigInteger g4 = d4.add(c4);
        BigInteger h4 = b4.add(a4);
        return new BigInteger[]{e4.multiply(f4).mod(EP), g4.multiply(h4).mod(EP),
                f4.multiply(g4).mod(EP), e4.multiply(h4).mod(EP)};
    }

    /**
     * Multiplies the Ed25519 base point by a scalar.
     * @param k4 the scalar
     * @return the point in extended coordinates
     */
    static BigInteger[] gsb(BigInteger k4) {
        BigInteger[] r4 = {BigInteger.ZERO, BigInteger.ONE, BigInteger.ONE, BigInteger.ZERO};
        BigInteger[] b4 = {EBX, EBY, BigInteger.ONE, EBX.multiply(EBY).mod(EP)};
        for (int n4 = k4.bitLength() - 1; n4 >= 0; n4--) {
            r4 = padd(r4, r4);
            if (k4.testBit(n4)) {
                r4 = padd(r4, b4);
            }
        }
        return r4;
    }

    /**
     * Encodes a number as 32 little-endian bytes.
     * @param v4 the number
     * @return the encoded bytes
     */
    static byte[] le32(BigInteger v4) {
        byte[] b4 = v4.toByteArray();
        byte[] o4 = new byte[32];
        for (int k4 = 0; k4 < b4.length && k4 < 32; k4++) {
            o4[k4] = b4[b4.length - 1 - k4];
        }
        return o4;
    }

    /**
     * Encodes an Ed25519 point to its 32 byte compressed form.
     * @param p4 the point in extended coordinates
     * @return the compressed point
     */
    static byte[] p3b(BigInteger[] p4) {
        BigInteger zi = p4[2].modInverse(EP);
        byte[] o4 = le32(p4[1].multiply(zi).mod(EP));
        if (p4[0].multiply(zi).mod(EP).testBit(0)) {
            o4[31] |= (byte) 0x80;
        }
        return o4;
    }

    /**
     * Decodes little-endian bytes to a positive number.
     * @param b4 the little-endian bytes
     * @return the number
     */
    static BigInteger sle(byte[] b4) {
        byte[] r4 = new byte[b4.length];
        for (int k4 = 0; k4 < b4.length; k4++) {
            r4[k4] = b4[b4.length - 1 - k4];
        }
        return new BigInteger(1, r4);
    }

    /**
     * Gets the clamped X25519 private scalar from the stored identity key.
     * @return the 32 byte scalar
     * @throws IOException when no usable private key is stored
     */
    byte[] scal() throws IOException {
        String s4 = secret("xprv");
        if (s4 == null || s4.isEmpty()) {
            throw new IOException("no stored x25519 private key");
        }
        byte[] d4 = Base64.decode(s4, 2);
        if (d4.length < 32) {
            throw new IOException("stored x25519 private key is " + d4.length + " bytes");
        }
        byte[] k4 = Arrays.copyOfRange(d4, d4.length - 32, d4.length);
        k4[0] &= (byte) 248;
        k4[31] &= (byte) 127;
        k4[31] |= (byte) 64;
        return k4;
    }

    /**
     * Signs a message with XEdDSA using the X25519 identity key.
     * @param msg the message
     * @return the 64 byte signature
     * @throws IOException when no private key is stored / SHA-512 is missing
     */
    byte[] xsig(byte[] msg) throws IOException {
        byte[] k4 = scal();
        BigInteger a4 = sle(k4);
        byte[] ed = p3b(gsb(a4));
        int sb = ed[31] & 0x80;
        byte[] rz = new byte[64];
        new java.security.SecureRandom().nextBytes(rz);
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-512");
            byte[] pf = new byte[32];
            pf[0] = (byte) 0xfe;
            for (int n4 = 1; n4 < 32; n4++) {
                pf[n4] = (byte) 0xff;
            }
            md.update(pf);
            md.update(k4);
            md.update(msg);
            md.update(rz);
            BigInteger r4 = sle(md.digest()).mod(EQ);
            byte[] rp = p3b(gsb(r4));
            md.reset();
            md.update(rp);
            md.update(ed);
            md.update(msg);
            BigInteger h4 = sle(md.digest()).mod(EQ);
            byte[] o4 = new byte[64];
            System.arraycopy(rp, 0, o4, 0, 32);
            System.arraycopy(le32(h4.multiply(a4).add(r4).mod(EQ)), 0, o4, 32, 32);
            o4[63] |= (byte) sb;
            RcsClient.p("xeddsa: signed " + msg.length + " bytes, sign bit " + (sb == 0 ? 0 : 1));
            return o4;
        } catch (NoSuchAlgorithmException e4) {
            throw new IOException("no SHA-512: " + String.valueOf(e4), e4);
        }
    }

    /**
     * Signs a string with the device key.
     * @param str the string to sign
     * @return the ECDSA signature
     * @throws IOException when signing fails
     */
    byte[] sign(String str) throws IOException {
        try {
            Signature signature = Signature.getInstance("SHA256withECDSA");
            signature.initSign(this.prv);
            signature.update(str.getBytes(StandardCharsets.UTF_8));
            return signature.sign();
        } catch (GeneralSecurityException e) {
            throw new IOException("device key signature failed: " + String.valueOf(e), e);
        }
    }

    /**
     * Runs a GMS checkin and stores the android id and security token.
     * @param http the http client
     * @throws IOException when the checkin fails / answers with no android id
     */
    private void ckin(Http http) throws IOException {
        Pbw pbw = new Pbw();
        pbw.str(1, nz(fv("FINGERPRINT", Build.FINGERPRINT)));
        pbw.str(2, nz(fv("HARDWARE", Build.HARDWARE)));
        pbw.str(3, nz(fv("BRAND", Build.BRAND)));
        pbw.str(4, "");
        pbw.str(5, nz(fv("BOOTLOADER", Build.BOOTLOADER)));
        pbw.str(6, "android-google");
        pbw.num(7, Long.parseLong(fv("TIME", String.valueOf(Build.TIME / 1000))));
        pbw.str(9, nz(fv("DEVICE", Build.DEVICE)));
        pbw.num(10, Integer.parseInt(fv("VERSION.SDK_INT", String.valueOf(Build.VERSION.SDK_INT))));
        pbw.str(11, nz(fv("MODEL", Build.MODEL)));
        pbw.str(12, nz(fv("MANUFACTURER", Build.MANUFACTURER)));
        pbw.str(13, nz(fv("PRODUCT", Build.PRODUCT)));
        pbw.bit(14, false);
        TelephonyManager telephonyManager = (TelephonyManager) this.ctx.getSystemService(TelephonyManager.class);
        if (telephonyManager != null && this.tel != null && this.tel.sid >= 0) {
            telephonyManager = telephonyManager.createForSubscriptionId(this.tel.sid);
        }
        String strNz = telephonyManager == null ? "" : nz(telephonyManager.getNetworkOperator());
        String strNz2 = telephonyManager == null ? "" : nz(telephonyManager.getSimOperator());
        Pbw pbw2 = new Pbw();
        pbw2.str(1, this.aid == 0 ? "event_log_start" : "system_update");
        pbw2.num(3, System.currentTimeMillis());
        Pbw pbw3 = new Pbw();
        pbw3.sub(1, pbw);
        pbw3.num(2, 0L);
        pbw3.sub(3, pbw2);
        if (!strNz.isEmpty()) {
            pbw3.str(6, strNz);
        }
        if (!strNz2.isEmpty()) {
            pbw3.str(7, strNz2);
        }
        pbw3.str(8, "mobile-notroaming");
        pbw3.num(9, 0L);
        Pbw pbw4 = new Pbw();
        pbw4.num(2, this.aid);
        pbw4.str(3, "");
        pbw4.sub(4, pbw3);
        pbw4.str(6, loc());
        pbw4.num(7, new Random().nextLong() & Long.MAX_VALUE);
        pbw4.str(11, "");
        pbw4.str(12, TimeZone.getDefault().getID());
        if (this.aid != 0) {
            pbw4.f64(13, this.stk);
        }
        pbw4.num(14, 3L);
        pbw4.str(15, OTAC);
        pbw4.num(20, this.aid == 0 ? 0L : 1L);
        pbw4.num(22, 0L);
        LinkedHashMap<String, String> linkedHashMap = new LinkedHashMap<>();
        linkedHashMap.put("User-Agent", "Android-Checkin/2.0 (" + fv("DEVICE", Build.DEVICE) + " " + fv("ID", Build.ID) + "); gzip");
        linkedHashMap.put("Content-Encoding", "gzip");
        linkedHashMap.put("Accept-Encoding", "gzip");
        Http.Rsp rspPost = http.post(CKU, linkedHashMap, gz(pbw4.out()), "application/x-protobuffer");
        byte[] bArrGun = gun(rspPost.body);
        if (rspPost.code != 200) {
            throw new IOException("checkin answered " + rspPost.code + " " + rspPost.why + ": " + new String(bArrGun, StandardCharsets.UTF_8));
        }
        Pbr pbr = new Pbr(bArrGun);
        while (pbr.more()) {
            pbr.next();
            if (pbr.fld == 7 && pbr.wt == 1) {
                this.aid = pbr.f64();
            } else if (pbr.fld == 8 && pbr.wt == 1) {
                this.stk = pbr.f64();
            } else {
                pbr.skip();
            }
        }
        if (this.aid == 0) {
            throw new IOException("checkin answered " + bArrGun.length + " bytes with no android id");
        }
    }

    /**
     * Calls register3 with retries.
     * @param http  the http client
     * @param snd   the sender id
     * @param app   the package name
     * @param crt   the signing cert sha1
     * @param scope the token scope
     * @return the token
     * @throws IOException when every attempt fails / the server answers 4xx / the wait gets interrupted
     */
    String regr(Http http, String snd, String app, String crt, String scope) throws IOException {
        IOException e = null;
        for (int n4 = 0; n4 < 6; n4++) {
            if (n4 > 0) {
                RcsClient.p("register3: attempt " + (n4 + 1) + " after a " + (n4 * 5) + "s wait");
                try {
                    Thread.sleep(((long) n4) * 5000);
                } catch (InterruptedException x4) {
                    Thread.currentThread().interrupt();
                    InterruptedIOException i5 = new InterruptedIOException("error waiting for register3: interrupted");
                    i5.initCause(x4);
                    throw i5;
                }
            }
            try {
                return reg(http, snd, app, crt, scope);
            } catch (IOException e2) {
                e = e2;
                String msg = e2.getMessage();
                if (msg != null && msg.startsWith("register3 answered 4")) {
                    throw e2;
                }
            }
        }
        throw e;
    }

    /**
     * Calls register3 once.
     * @param http  the http client
     * @param snd   the sender id
     * @param app   the package name
     * @param crt   the signing cert sha1
     * @param scope the token scope
     * @return the token
     * @throws IOException when the server answers non-200 / with no token
     */
    private String reg(Http http, String snd, String app, String crt, String scope) throws IOException {
        LinkedHashMap linkedHashMap = new LinkedHashMap();
        linkedHashMap.put("app", app);
        linkedHashMap.put("sender", snd);
        linkedHashMap.put("scope", scope);
        linkedHashMap.put("subtype", snd);
        linkedHashMap.put("subscription", snd);
        linkedHashMap.put("X-scope", scope);
        linkedHashMap.put("X-subtype", snd);
        linkedHashMap.put("X-subscription", snd);
        linkedHashMap.put("X-appid", this.inst);
        linkedHashMap.put("X-app_ver", GMSL);
        String osv = fv("VERSION.SDK_INT", String.valueOf(Build.VERSION.SDK_INT));
        linkedHashMap.put("X-osv", osv);
        linkedHashMap.put("X-cliv", CLIV);
        linkedHashMap.put("X-gmsv", GMSL);
        linkedHashMap.put("X-pub2", Base64.encodeToString(this.spki, 11));
        linkedHashMap.put("X-gmp_app_id", "");
        linkedHashMap.put("device", String.valueOf(this.aid));
        linkedHashMap.put("app_ver", GMSL);
        linkedHashMap.put("gmsv", GMSL);
        linkedHashMap.put("osv", osv);
        linkedHashMap.put("cert", crt.toLowerCase(Locale.US));
        linkedHashMap.put("info", "");
        LinkedHashMap<String, String> linkedHashMap2 = new LinkedHashMap<>();
        linkedHashMap2.put("Authorization", "AidLogin " + this.aid + ":" + this.stk);
        linkedHashMap2.put("User-Agent", "Android-GCM/1.5 (" + fv("DEVICE", Build.DEVICE) + " " + fv("ID", Build.ID) + ")");
        linkedHashMap2.put("app", app);
        Http.Rsp rspPost = http.post(R3U, linkedHashMap2, Http.qs(linkedHashMap).getBytes(StandardCharsets.UTF_8), "application/x-www-form-urlencoded");
        String strTrim = rspPost.text().trim();
        if (rspPost.code != 200) {
            RcsClient.p("register3: response headers follow");
            for (String k4 : rspPost.h.keySet()) {
                RcsClient.p("  " + k4 + ": " + rspPost.h.get(k4));
            }
            throw new IOException("register3 answered " + rspPost.code + " " + rspPost.why + ": " + strTrim);
        }
        int iIndexOf = strTrim.indexOf("token=");
        if (iIndexOf < 0) {
            throw new IOException("register3 answered 200 without a token: " + strTrim);
        }
        String strTrim2 = strTrim.substring(iIndexOf + 6).trim();
        int iIndexOf2 = strTrim2.indexOf(32);
        return iIndexOf2 < 0 ? strTrim2 : strTrim2.substring(0, iIndexOf2);
    }

    /**
     * Gets the default locale as language_COUNTRY.
     * @return the locale string
     */
    static String loc() {
        Locale locale = Locale.getDefault();
        String country = locale.getCountry();
        return locale.getLanguage() + (country.isEmpty() ? "" : "_" + country);
    }

    /**
     * Maps null to an empty string.
     * @param str the string, or null
     * @return {@code str}, or an empty string when null
     */
    static String nz(String str) {
        return str == null ? "" : str;
    }

    /**
     * Gzips bytes.
     * @param bArr the data
     * @return the gzipped data
     * @throws IOException when compression fails
     */
    static byte[] gz(byte[] bArr) throws IOException {
        ByteArrayOutputStream byteArrayOutputStream = new ByteArrayOutputStream();
        GZIPOutputStream gZIPOutputStream = new GZIPOutputStream(byteArrayOutputStream);
        gZIPOutputStream.write(bArr);
        gZIPOutputStream.finish();
        gZIPOutputStream.close();
        return byteArrayOutputStream.toByteArray();
    }

    /**
     * Gunzips bytes when they carry a gzip header.
     * @param bArr the data
     * @return the unzipped data, or {@code bArr} when it isn't gzip
     * @throws IOException when decompression fails
     */
    static byte[] gun(byte[] bArr) throws IOException {
        if (bArr.length < 2 || (bArr[0] & 255) != 31 || (bArr[1] & 255) != 139) {
            return bArr;
        }
        GZIPInputStream gZIPInputStream = new GZIPInputStream(new ByteArrayInputStream(bArr));
        try {
            return Http.rest(gZIPInputStream);
        } finally {
            gZIPInputStream.close();
        }
    }
}
