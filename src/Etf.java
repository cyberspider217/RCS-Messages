// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 oddbyte
package dev.oddbyte.jivingjibe;

import android.util.Base64;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Etouffee end to end encryption: X3DH, then a Double Ratchet, over X25519, HKDF-SHA256, and AES-256-GCM.
 * Wire shapes follow the Scytale Java bridge in the Bugle smali: Prekey (id, key, signature), PrekeySet (version, prekeys, signedPrekey), PrekeyBundle (version, userId, deviceId, prekey, signedPrekey, identityKey).
 * The PrekeySet layout is inferred from the Scytale constructor order (Bugle's Lgqwc parses zero fields in this build).
 */
final class Etf {
    static final byte[] XPUB = {48, 42, 48, 5, 6, 3, 43, 101, 110, 3, 33, 0};
    static final String MT = "application/vnd.google.rcs.encrypted";
    static final int VER = 3;
    static final int OPKN = 100;

    private final Db db;
    private final Cid cd;

    /**
     * Binds the crypto to a local store and an identity.
     *
     * @param d4 the store that holds the prekey and session state
     * @param c4 the identity, already through ready, for its X25519 pair
     */
    Etf(Db d4, Cid c4) {
        this.db = d4;
        this.cd = c4;
    }

    /**
     * Wraps a raw X25519 public value in a SubjectPublicKeyInfo and decodes it.
     *
     * @param r4 the 32 raw bytes / 33 with a leading 0x05 prefix
     * @return the decoded public key
     * @throws IOException when the length is wrong / the decoder refuses the bytes
     */
    static PublicKey pub(byte[] r4) throws IOException {
        byte[] k4 = r4.length == 33 ? Arrays.copyOfRange(r4, 1, 33) : r4;
        if (k4.length != 32) {
            throw new IOException("x25519 public key is " + k4.length + " bytes");
        }
        byte[] d4 = new byte[XPUB.length + 32];
        System.arraycopy(XPUB, 0, d4, 0, XPUB.length);
        System.arraycopy(k4, 0, d4, XPUB.length, 32);
        try {
            return kf().generatePublic(new X509EncodedKeySpec(d4));
        } catch (GeneralSecurityException e4) {
            throw new IOException("x25519 public key decode failed: " + e4, e4);
        }
    }

    /**
     * Decodes a stored PKCS8 X25519 private key.
     *
     * @param d4 the PKCS8 encoding as PrivateKey.getEncoded produces it
     * @return the decoded private key
     * @throws IOException when the decoder refuses the bytes
     */
    static PrivateKey prv(byte[] d4) throws IOException {
        try {
            return kf().generatePrivate(new PKCS8EncodedKeySpec(d4));
        } catch (GeneralSecurityException e4) {
            throw new IOException("x25519 private key decode failed: " + e4, e4);
        }
    }

    /**
     * Picks the X25519 key factory.
     *
     * @return the key factory
     * @throws NoSuchAlgorithmException when neither the X25519 nor the XDH name resolves
     */
    static KeyFactory kf() throws NoSuchAlgorithmException {
        try {
            return KeyFactory.getInstance("X25519");
        } catch (NoSuchAlgorithmException e4) {
            return KeyFactory.getInstance("XDH");
        }
    }

    /**
     * Generates an X25519 pair.
     *
     * @return the pair, whose encodings the caller keeps
     * @throws IOException when no X25519 provider exists
     */
    static KeyPair gkp() throws IOException {
        try {
            try {
                return KeyPairGenerator.getInstance("X25519").generateKeyPair();
            } catch (NoSuchAlgorithmException e4) {
                return KeyPairGenerator.getInstance("XDH").generateKeyPair();
            }
        } catch (GeneralSecurityException e4) {
            throw new IOException("x25519 generation failed: " + e4, e4);
        }
    }

    /**
     * Reads the raw 32 byte public value from an X.509 encoding.
     *
     * @param k4 the public key
     * @return the last 32 bytes of its encoding
     */
    static byte[] raw(PublicKey k4) {
        byte[] e4 = k4.getEncoded();
        return Arrays.copyOfRange(e4, e4.length - 32, e4.length);
    }

    /**
     * Prefixes a raw 32 byte X25519 public value with the 0x05 type byte (GetPreKeyBatch answers carry every key this way).
     *
     * @param r4 the raw 32 bytes
     * @return the 33 byte prefixed form
     */
    static byte[] pfx(byte[] r4) {
        byte[] o4 = new byte[33];
        o4[0] = 5;
        System.arraycopy(r4, 0, o4, 1, 32);
        return o4;
    }

    /**
     * Runs an X25519 Diffie Hellman.
     *
     * @param a4 our private key
     * @param b4 the peer public key
     * @return the 32 byte shared secret
     * @throws IOException when the agreement fails
     */
    static byte[] dh(PrivateKey a4, PublicKey b4) throws IOException {
        try {
            KeyAgreement g4;
            try {
                g4 = KeyAgreement.getInstance("X25519");
            } catch (NoSuchAlgorithmException e4) {
                g4 = KeyAgreement.getInstance("XDH");
            }
            g4.init(a4);
            g4.doPhase(b4, true);
            return g4.generateSecret();
        } catch (GeneralSecurityException e4) {
            throw new IOException("x25519 agreement failed: " + e4, e4);
        }
    }

    /**
     * HMAC-SHA256.
     *
     * @param k4 the key
     * @param m4 the message
     * @return the 32 byte tag
     * @throws IOException when the mac is absent / the key doesn't fit it
     */
    static byte[] hm(byte[] k4, byte[] m4) throws IOException {
        try {
            Mac c4 = Mac.getInstance("HmacSHA256");
            c4.init(new SecretKeySpec(k4, "HmacSHA256"));
            return c4.doFinal(m4);
        } catch (GeneralSecurityException e4) {
            throw new IOException("hmac failed: " + e4, e4);
        }
    }

    /**
     * HKDF-SHA256 extract then expand.
     *
     * @param s4 the salt, or null for a zero salt
     * @param i4 the input key material
     * @param f4 the info label
     * @param n4 how many output bytes to produce
     * @return exactly n4 bytes
     * @throws IOException when the mac fails / n4 needs more than 255 blocks
     */
    static byte[] hkdf(byte[] s4, byte[] i4, byte[] f4, int n4) throws IOException {
        byte[] pr = hm(s4 == null ? new byte[32] : s4, i4);
        byte[] o4 = new byte[n4];
        byte[] t4 = new byte[0];
        int at = 0;
        for (int c4 = 1; at < n4; c4++) {
            if (c4 > 255) {
                throw new IOException("hkdf wants " + n4 + " bytes, over the block limit");
            }
            byte[] in = new byte[t4.length + f4.length + 1];
            System.arraycopy(t4, 0, in, 0, t4.length);
            System.arraycopy(f4, 0, in, t4.length, f4.length);
            in[in.length - 1] = (byte) c4;
            t4 = hm(pr, in);
            int cp = Math.min(t4.length, n4 - at);
            System.arraycopy(t4, 0, o4, at, cp);
            at += cp;
        }
        return o4;
    }

    /**
     * Encrypts with AES-256-GCM (128 bit tag).
     *
     * @param k4 the 32 byte key
     * @param iv the 12 byte nonce
     * @param pt the plaintext
     * @param ad the additional authenticated data, or null
     * @return the ciphertext with the tag appended
     * @throws IOException when the cipher refuses the key / the nonce
     */
    static byte[] seal(byte[] k4, byte[] iv, byte[] pt, byte[] ad) throws IOException {
        try {
            Cipher c4 = Cipher.getInstance("AES/GCM/NoPadding");
            c4.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(k4, "AES"), new GCMParameterSpec(128, iv));
            if (ad != null) {
                c4.updateAAD(ad);
            }
            return c4.doFinal(pt);
        } catch (GeneralSecurityException e4) {
            throw new IOException("gcm encrypt failed: " + e4, e4);
        }
    }

    /**
     * Decrypts with AES-256-GCM.
     *
     * @param k4 the 32 byte key
     * @param iv the 12 byte nonce
     * @param ct the ciphertext with its tag
     * @param ad the additional authenticated data, or null
     * @return the plaintext
     * @throws IOException when the tag doesn't match (wrong key / tampering)
     */
    static byte[] open(byte[] k4, byte[] iv, byte[] ct, byte[] ad) throws IOException {
        try {
            Cipher c4 = Cipher.getInstance("AES/GCM/NoPadding");
            c4.init(Cipher.DECRYPT_MODE, new SecretKeySpec(k4, "AES"), new GCMParameterSpec(128, iv));
            if (ad != null) {
                c4.updateAAD(ad);
            }
            return c4.doFinal(ct);
        } catch (GeneralSecurityException e4) {
            throw new IOException("gcm decrypt failed, the tag did not match: " + e4, e4);
        }
    }

    /**
     * Generates a batch of one time prekeys and a signed prekey, w/ ids after the highest id it handed out so far.
     *
     * @return how many one time prekeys it generated
     * @throws IOException when key generation / the XEdDSA signature fails
     */
    int gen() throws IOException {
        KeyPair sp = gkp();
        byte[] spp = pfx(raw(sp.getPublic()));
        byte[] sig = this.cd.xsig(spp);
        long st = num(this.db.gv("etf.pk.max")) + 1;
        long id = st + OPKN;
        this.db.sb("etf.spk.prv", sp.getPrivate().getEncoded());
        this.db.sb("etf.spk.pub", spp);
        this.db.sb("etf.spk.sig", sig);
        this.db.sv("etf.spk.id", Long.toString(id));
        this.db.sv("etf.pk.max", Long.toString(id));
        StringBuilder ids = new StringBuilder();
        for (int n4 = 0; n4 < OPKN; n4++) {
            KeyPair op = gkp();
            long oi = st + n4;
            this.db.sb("etf.opk." + oi + ".prv", op.getPrivate().getEncoded());
            this.db.sb("etf.opk." + oi + ".pub", pfx(raw(op.getPublic())));
            ids.append(ids.length() == 0 ? "" : ",").append(oi);
        }
        this.db.sv("etf.opk.ids", ids.toString());
        RcsClient.p("etouffee: generated a signed prekey id " + id + " and " + OPKN + " one time prekeys");
        return OPKN;
    }

    /**
     * Builds the PublicPreKeySets payload that SetPreKeys carries at field 3 (the inner set order is inferred from the Scytale PrekeySet constructor).
     *
     * @return the serialized message
     * @throws IOException when no prekey batch exists yet
     */
    byte[] pkst() throws IOException {
        byte[] spp = this.db.gb("etf.spk.pub");
        byte[] sig = this.db.gb("etf.spk.sig");
        String si = this.db.gv("etf.spk.id");
        String oi = this.db.gv("etf.opk.ids");
        if (spp == null || sig == null || si == null || oi == null) {
            throw new IOException("no prekey batch stored, call gen first");
        }
        Pbw st = new Pbw();
        st.num(1, VER);
        for (String s4 : oi.split(",")) {
            byte[] op = this.db.gb("etf.opk." + s4 + ".pub");
            if (op == null) {
                continue;
            }
            Pbw pk = new Pbw();
            pk.num(1, Long.parseLong(s4));
            pk.raw(2, op);
            st.raw(2, pk.out());
        }
        Pbw sp = new Pbw();
        sp.num(1, Long.parseLong(si));
        sp.raw(2, spp);
        sp.raw(3, sig);
        st.raw(3, sp.out());
        Pbw ps = new Pbw();
        ps.raw(1, st.out());
        return ps.out();
    }

    /**
     * Builds the SetPreKeys request body (Lgreg field 1 header, field 3 prekey sets).
     *
     * @param g4 the shared client, for its header builder
     * @param tk the verified auth token
     * @return the serialized request
     * @throws IOException when no prekey batch exists yet
     */
    byte[] sreq(Tgm g4, byte[] tk) throws IOException {
        Pbw p4 = new Pbw();
        p4.raw(1, g4.ahdr(java.util.UUID.randomUUID().toString(), tk));
        p4.raw(3, pkst());
        return p4.out();
    }

    /**
     * Builds the GetPreKeyBatch request body for a peer, mirroring Lcvbw (fields 3 and 4 are 3, field 5 is false).
     *
     * @param g4 the shared client, for its header builder
     * @param tk the verified auth token
     * @param ad the peer address
     * @param dv the peer device ids / an empty array for every device
     * @return the serialized request
     */
    byte[] greq(Tgm g4, byte[] tk, String ad, String[] dv) {
        Pbw id = new Pbw();
        id.num(1, Tgm.PHONE);
        id.str(2, ad);
        id.str(3, Tgm.APP);
        Pbw qa = new Pbw();
        qa.raw(1, id.out());
        for (String s4 : dv) {
            qa.str(2, s4);
        }
        Pbw p4 = new Pbw();
        p4.raw(1, g4.ahdr(java.util.UUID.randomUUID().toString(), tk));
        p4.raw(2, qa.out());
        p4.num(3, 3L);
        p4.num(4, 3L);
        p4.bit(5, false);
        return p4.out();
    }

    /**
     * Pulls the prekey bundles from a GetPreKeyBatch response (each entry is Lgrdg: version, deviceId, identityKey, prekey, signedPrekey).
     *
     * @param b4 the response body with the grpc frame already removed
     * @return a byte array per bundle, each still serialized
     * @throws IOException when the body doesn't decode as protobuf
     */
    static ArrayList<byte[]> bndl(byte[] b4) throws IOException {
        ArrayList<byte[]> o4 = new ArrayList<>();
        Pbr r4 = new Pbr(b4);
        while (r4.more()) {
            r4.next();
            if (r4.fld != 2 || r4.wt != 2) {
                r4.skip();
                continue;
            }
            Pbr h4 = new Pbr(r4.blob());
            while (h4.more()) {
                h4.next();
                if (h4.fld == 2 && h4.wt == 2) {
                    o4.add(h4.blob());
                } else {
                    h4.skip();
                }
            }
        }
        return o4;
    }

    /**
     * Messages (fork): reads the signature (field 3) of an Lgqvu prekey.
     * @param p4 the prekey bytes
     * @return the signature, or null when absent
     * @throws IOException when the framing is invalid
     */
    static byte[] ksig(byte[] p4) throws IOException {
        Pbr r4 = new Pbr(p4);
        while (r4.more()) {
            r4.next();
            if (r4.fld == 3 && r4.wt == 2) return r4.blob();
            r4.skip();
        }
        return null;
    }

    /**
     * Reads the key bytes from an Lgqvu prekey (id, key, signature).
     *
     * @param p4 the serialized prekey
     * @return the field 2 key bytes / null when the prekey has none
     * @throws IOException when the bytes don't decode as protobuf
     */
    static byte[] kby(byte[] p4) throws IOException {
        Pbr r4 = new Pbr(p4);
        while (r4.more()) {
            r4.next();
            if (r4.fld == 2 && r4.wt == 2) {
                return r4.blob();
            }
            r4.skip();
        }
        return null;
    }

    /**
     * Runs X3DH as the initiator and keeps the session.
     *
     * @param ad the peer address, which keys the stored session
     * @param bd a serialized Lgrdg bundle from bndl
     * @return the ephemeral public key the first message must carry
     * @throws IOException when the bundle lacks a key / a crypto step fails
     */
    byte[] x3dh(String ad, byte[] bd) throws IOException {
        byte[] ik = null;
        byte[] spp = null;
        byte[] sps = null;
        byte[] opp = null;
        Pbr r4 = new Pbr(bd);
        while (r4.more()) {
            r4.next();
            if (r4.fld == 3 && r4.wt == 2) {
                ik = r4.blob();
            } else if (r4.fld == 4 && r4.wt == 2) {
                opp = kby(r4.blob());
            } else if (r4.fld == 5 && r4.wt == 2) {
                byte[] sk = r4.blob();
                spp = kby(sk);
                sps = ksig(sk);
            } else {
                r4.skip();
            }
        }
        if (ik == null || spp == null) {
            throw new IOException("prekey bundle carries no identity key or no signed prekey");
        }
        // Messages (fork): the signed prekey must carry a valid XEdDSA signature from the identity key
        if (sps == null || !MlsNative.xver(ik, spp, sps)) {
            throw new IOException("the other phone's signed prekey isn't signed by its identity key, so no legacy session was set up");
        }
        String xp = this.cd.secret("xprv"); // Messages (fork): stored encrypted
        if (xp == null || xp.isEmpty()) {
            throw new IOException("no stored x25519 private key");
        }
        PrivateKey ia = prv(Base64.decode(xp, Base64.NO_WRAP));
        KeyPair ek = gkp();
        byte[] d1 = dh(ia, pub(spp));
        byte[] d2 = dh(ek.getPrivate(), pub(ik));
        byte[] d3 = dh(ek.getPrivate(), pub(spp));
        byte[] d4 = opp == null ? new byte[0] : dh(ek.getPrivate(), pub(opp));
        byte[] cat = new byte[32 + d1.length + d2.length + d3.length + d4.length];
        Arrays.fill(cat, 0, 32, (byte) 0xff);
        int at = 32;
        for (byte[] p4 : new byte[][]{d1, d2, d3, d4}) {
            System.arraycopy(p4, 0, cat, at, p4.length);
            at += p4.length;
        }
        byte[] rk = hkdf(null, cat, "EtouffeeX3DH".getBytes(StandardCharsets.UTF_8), 32);
        KeyPair rt = gkp();
        byte[] ss = dh(rt.getPrivate(), pub(spp));
        byte[] kk = hkdf(rk, ss, "EtouffeeRatchet".getBytes(StandardCharsets.UTF_8), 64);
        this.db.sb("etf." + ad + ".rk", Arrays.copyOfRange(kk, 0, 32));
        this.db.sb("etf." + ad + ".cks", Arrays.copyOfRange(kk, 32, 64));
        this.db.sb("etf." + ad + ".dhs", rt.getPrivate().getEncoded());
        this.db.sb("etf." + ad + ".dhp", raw(rt.getPublic()));
        this.db.sb("etf." + ad + ".dhr", spp);
        this.db.sb("etf." + ad + ".ik", ik);
        this.db.sv("etf." + ad + ".ns", "0");
        this.db.sv("etf." + ad + ".nr", "0");
        RcsClient.p("etouffee: x3dh with " + ad + " done, one time prekey "
                + (opp == null ? "absent" : "used"));
        return raw(ek.getPublic());
    }

    /**
     * Steps the sending chain and encrypts a message (ratchet public key, previous chain length, message number, ciphertext, with the 40 byte header as the additional data).
     *
     * @param ad the peer address, which keys the stored session
     * @param pt the plaintext
     * @return the wire payload, which belongs in the SecureMessage cipherText slot
     * @throws IOException when no session exists for the address / a crypto step fails
     */
    byte[] enc(String ad, byte[] pt) throws IOException {
        byte[] ck = this.db.gb("etf." + ad + ".cks");
        byte[] dp = this.db.gb("etf." + ad + ".dhp");
        if (ck == null || dp == null) {
            throw new IOException("no etouffee session for " + ad);
        }
        int ns = num(this.db.gv("etf." + ad + ".ns"));
        byte[] mk = hm(ck, new byte[]{1});
        this.db.sb("etf." + ad + ".cks", hm(ck, new byte[]{2}));
        this.db.sv("etf." + ad + ".ns", Integer.toString(ns + 1));
        byte[] ki = hkdf(null, mk, "EtouffeeMsg".getBytes(StandardCharsets.UTF_8), 44);
        byte[] hd = new byte[40];
        System.arraycopy(dp, 0, hd, 0, 32);
        wi(hd, 32, 0);
        wi(hd, 36, ns);
        byte[] ct = seal(Arrays.copyOfRange(ki, 0, 32), Arrays.copyOfRange(ki, 32, 44), pt, hd);
        byte[] o4 = new byte[hd.length + ct.length];
        System.arraycopy(hd, 0, o4, 0, hd.length);
        System.arraycopy(ct, 0, o4, hd.length, ct.length);
        return o4;
    }

    /**
     * Decrypts a message, running a DH ratchet when the sender's ratchet key changed.
     *
     * @param ad the peer address, which keys the stored session
     * @param w4 the wire payload from enc
     * @return the plaintext
     * @throws IOException when no session exists / the payload is short / the tag fails
     */
    byte[] dec(String ad, byte[] w4) throws IOException {
        if (w4.length < 41) {
            throw new IOException("etouffee payload is " + w4.length + " bytes");
        }
        byte[] hd = Arrays.copyOfRange(w4, 0, 40);
        byte[] ct = Arrays.copyOfRange(w4, 40, w4.length);
        byte[] rp = Arrays.copyOfRange(hd, 0, 32);
        byte[] cr = this.db.gb("etf." + ad + ".ckr");
        byte[] dr = this.db.gb("etf." + ad + ".dhr");
        // Messages (fork): work out the new ratchet state first and save it only after the message's tag checks
        // out, so a forged or broken message can't knock the session out of step
        byte[] newRoot = null;
        boolean stepped = false;
        if (dr == null || !Arrays.equals(dr, rp)) {
            byte[] rk = this.db.gb("etf." + ad + ".rk");
            byte[] ds = this.db.gb("etf." + ad + ".dhs");
            if (rk == null || ds == null) {
                throw new IOException("no etouffee session for " + ad);
            }
            byte[] kk = hkdf(rk, dh(prv(ds), pub(rp)),
                    "EtouffeeRatchet".getBytes(StandardCharsets.UTF_8), 64);
            newRoot = Arrays.copyOfRange(kk, 0, 32);
            cr = Arrays.copyOfRange(kk, 32, 64);
            stepped = true;
        }
        if (cr == null) {
            throw new IOException("no receiving chain for " + ad);
        }
        byte[] mk = hm(cr, new byte[]{1});
        byte[] ki = hkdf(null, mk, "EtouffeeMsg".getBytes(StandardCharsets.UTF_8), 44);
        byte[] plain = open(Arrays.copyOfRange(ki, 0, 32), Arrays.copyOfRange(ki, 32, 44), ct, hd);
        if (stepped) {
            this.db.sb("etf." + ad + ".rk", newRoot);
            this.db.sb("etf." + ad + ".dhr", rp);
            this.db.sv("etf." + ad + ".nr", "0");
            RcsClient.p("etouffee: dh ratchet stepped for " + ad);
        }
        this.db.sb("etf." + ad + ".ckr", hm(cr, new byte[]{2}));
        return plain;
    }

    /**
     * Reads a stored counter.
     *
     * @param s4 the stored text / null when the key is absent
     * @return the number / 0 when the text is absent / empty
     */
    static int num(String s4) {
        return s4 == null || s4.isEmpty() ? 0 : Integer.parseInt(s4);
    }

    /**
     * Writes a big endian int into a buffer.
     *
     * @param b4 the buffer
     * @param at the offset
     * @param v4 the value
     */
    static void wi(byte[] b4, int at, int v4) {
        b4[at] = (byte) (v4 >>> 24);
        b4[at + 1] = (byte) (v4 >>> 16);
        b4[at + 2] = (byte) (v4 >>> 8);
        b4[at + 3] = (byte) v4;
    }

    /**
     * Wraps a plaintext body as the envelope inside the ciphertext (field 1 the sending instance, field 2 the content type, field 3 the body).
     *
     * @param ri the sending instance id
     * @param mt the content type of the body
     * @param pt the body bytes
     * @return the serialized envelope, which belongs in enc
     */
    static byte[] env(String ri, String mt, byte[] pt) {
        Pbw p4 = new Pbw();
        p4.str(1, ri);
        p4.str(2, mt);
        p4.raw(3, pt);
        return p4.out();
    }

    /**
     * Tells if a session exists for a peer address.
     *
     * @param ad the peer address
     * @return true when the store holds a sending chain for it
     */
    boolean has(String ad) {
        return this.db.gb("etf." + ad + ".cks") != null;
    }

    /**
     * Builds a short report of the local Etouffee state for the advanced page.
     *
     * @return a multi line report, a value per line
     */
    String dump() {
        StringBuilder sb = new StringBuilder();
        byte[] sp = this.db.gb("etf.spk.pub");
        sb.append("  signed prekey  ").append(sp == null ? "none"
                : Sip.hex(sp).substring(0, 16) + " ... id " + Cid.nz(this.db.gv("etf.spk.id"))).append('\n');
        String oi = Cid.nz(this.db.gv("etf.opk.ids"));
        sb.append("  one time keys  ").append(oi.isEmpty() ? 0 : oi.split(",").length).append('\n');
        return sb.toString();
    }

    /**
     * Generates secure random bytes.
     *
     * @param n4 how many bytes
     * @return the bytes
     */
    static byte[] rnd(int n4) {
        byte[] b4 = new byte[n4];
        new SecureRandom().nextBytes(b4);
        return b4;
    }
}
