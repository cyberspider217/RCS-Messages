// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 oddbyte
package dev.oddbyte.jivingjibe;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.KeyFactory;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.ECFieldFp;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPrivateKeySpec;
import java.security.spec.ECPublicKeySpec;
import java.security.spec.EllipticCurve;
import java.text.SimpleDateFormat;
import java.util.Arrays;
import java.util.Date;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.TimeZone;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPublicKey;
import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * MLS from RFC 9420 for a group of exactly two members, with ciphersuite 0x0002.
 * The suite is MLS_128_DHKEMP256_AES128GCM_SHA256_P256.
 * Full TreeKEM is out of scope. A group never holds more than two leaves.
 * The creator adds the joiner with one Commit that holds an Add proposal and an UpdatePath.
 * The Welcome carries the ratchet tree in a GroupInfo extension.
 * The group experiment has no Remove, Update, PSK, external commit or incoming Commit.
 * ckp builds a certificate-backed KeyPackage but does not check peer trust.
 * P-256 point arithmetic runs on BigInteger, because JCA cannot derive a public point from a scalar.
 * That code is not constant time. ECDH and ECDSA come from JCA.
 * The inner class Gs holds the group state.
 * A static map holds the KeyPackage private keys by KeyPackageRef. Every entry point locks the class.
 */
final class Mls {
    static final SecureRandom RNG = new SecureRandom();
    static final Map<String, byte[]> KS = new HashMap<>();
    static final byte[] E0 = new byte[0];
    static final long[] BEXT = typs(new long[]{0xF001, 0xF002, 0xF003, 0xF004, 0xF005, 0xF006, 0xF007, 0xE000}, 0xF010, 0xF030);
    static final long[] BPRP = typs(new long[]{0xF001, 0xF003, 0xF004}, 0xF010, 0xF018);

    /**
     * Builds a capability type list: fixed values, then one closed range.
     * BEXT and BPRP copy the extension and proposal lists of a live Bugle leaf that KDS served
     * on 2026-11-24.
     * @param a the leading values
     * @param lo the first value of the range
     * @param hi the last value of the range, inclusive
     * @return a then lo through hi, in order
     */
    static long[] typs(long[] a, int lo, int hi) {
        long[] o = Arrays.copyOf(a, a.length + hi - lo + 1);
        for (int x = lo; x <= hi; x++) o[a.length + x - lo] = x;
        return o;
    }
    static final BigInteger PP = new BigInteger("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff", 16);
    static final BigInteger PB = new BigInteger("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b", 16);
    static final BigInteger PN = new BigInteger("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16);
    static final BigInteger[] PG = {new BigInteger("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296", 16),
            new BigInteger("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5", 16)};
    static final ECParameterSpec EP = new ECParameterSpec(
            new EllipticCurve(new ECFieldFp(PP), PP.subtract(BigInteger.valueOf(3)), PB), new ECPoint(PG[0], PG[1]), PN, 1);
    static final byte[] SK = {'K', 'E', 'M', 0, 0x10};
    static final byte[] SH = {'H', 'P', 'K', 'E', 0, 0x10, 0, 1, 0, 1};
    static final String[] LB = {"sender data", "encryption", "exporter", "confirm", "membership", "init"};

    /**
     * Builds a BasicCredential KeyPackage for tests and keeps its private keys in the key store.
     * Call exp after this method to persist the new keys.
     * @param idn the identity for the BasicCredential
     * @return an MLSMessage with wire format mls_key_package
     * @throws GeneralSecurityException when a JCA algorithm is missing, and the key store stays unchanged
     */
    static synchronized byte[] kp(byte[] idn) throws GeneralSecurityException {
        Kp k = kpn(idn);
        KS.put(key(kpr(k.raw)), new Wr().v(k.raw).v(k.isk).v(k.ssk).b());
        return new Wr().u16(1).u16(5).raw(k.raw).b();
    }

    /**
     * Creates a group with one member at epoch 0.
     * The group id and the first epoch secret come from 32 random bytes each.
     * @param idn the identity of the creator
     * @return the new group state
     * @throws GeneralSecurityException when a JCA algorithm is missing
     */
    static synchronized Gs grp(byte[] idn) throws GeneralSecurityException {
        byte[] ssk = dkp(rnd(32));
        Ln l = lnn(idn, xpk(dkp(rnd(32))), ssk, 1, null, null, 0);
        Gs s = new Gs(rnd(32), E0, 0, ssk);
        s.eps(0, thl(0, l), E0, new Ln[]{l}, rnd(32));
        return s;
    }

    /**
     * Adds a second member with a Commit that holds one Add proposal and an UpdatePath.
     * The Commit stays local, because no other member exists to receive it.
     * On any error the state stays at the old epoch.
     * @param s the state of a group with one member, which moves to the next epoch
     * @param km an MLSMessage with wire format mls_key_package
     * @return an MLSMessage with wire format mls_welcome for the new member
     * @throws IOException when the KeyPackage does not parse
     * @throws GeneralSecurityException when a KeyPackage signature or key is invalid
     * @throws IllegalStateException when the group has two members or the KeyPackage fails a check
     */
    static synchronized byte[] add(Gs s, byte[] km) throws IOException, GeneralSecurityException {
        if (s.lv.length != 1) throw new IllegalStateException("group already holds two members");
        Rd r = new Rd(km);
        hdr(r, 5, "key package message");
        Kp k = pkp(r.rest());
        vkp(k);
        Ln a0 = s.lv[0];
        if (Arrays.equals(a0.vk, k.ln.vk) || Arrays.equals(a0.ek, k.ln.ek)) throw new IllegalStateException("key package repeats a member key");
        byte[] ps = rnd(32), rpk = xpk(dkp(dsc(ps, "node"))), h1 = thl(1, k.ln);
        Ln a1 = lnn(a0.id, xpk(dkp(rnd(32))), s.ssk, 3, sha(new Wr().v(rpk).v(E0).v(h1).b()), s.gid, s.me);
        byte[] pn = new Wr().v(rpk).v(E0).v(E0).b();
        Ln[] lv = {a1, k.ln};
        byte[] th = tht(lv, pn);
        byte[] upd = new Wr().raw(lnb(a1, false, null, 0)).v(new Wr().v(rpk).v(E0).b()).b();
        byte[] fc = new Wr().v(s.gid).u64(s.ep).u8(1).u32(s.me).v(E0).u8(3)
                .v(new Wr().u8(1).u16(1).raw(k.raw).b()).u8(1).raw(upd).b();
        byte[] sg = swl(s.ssk, "FramedContentTBS", new Wr().u16(1).u16(1).raw(fc).raw(s.gc()).b());
        byte[] cth = sha(new Wr().raw(s.ith).u16(1).raw(fc).v(sg).b());
        long ep = s.ep + 1;
        byte[] gc = gcx(s.gid, ep, th, cth, s.gce);
        byte[] js = xwl(hkx(s.ks[5], dsc(ps, "path")), "joiner", gc, 32);
        byte[] ms = hkx(js, new byte[32]), ws = dsc(ms, "welcome"), es = xwl(ms, "epoch", gc, 32);
        byte[] rt = new Wr().v(new Wr().u8(1).u8(1).raw(lnb(a1, false, null, 0)).u8(1).u8(2).raw(pn)
                .u8(1).u8(1).raw(lnb(k.ln, false, null, 0)).b()).b();
        byte[] tbs = new Wr().raw(gc).v(new Wr().u16(2).v(rt).b()).v(mac(dsc(es, "confirm"), cth)).u32(s.me).b();
        byte[] egi = gcm(Cipher.ENCRYPT_MODE, xwl(ws, "key", E0, 16), xwl(ws, "nonce", E0, 12), E0,
                new Wr().raw(tbs).v(swl(s.ssk, "GroupInfoTBS", tbs)).b(), "group info");
        byte[][] eg = ewl(k.ik, "Welcome", egi, new Wr().v(js).u8(1).v(ps).v(E0).b());
        byte[] wel = new Wr().u16(1).u16(3).u16(2).v(new Wr().v(kpr(k.raw)).v(eg[0]).v(eg[1]).b()).v(egi).b();
        s.eps(ep, th, cth, lv, es);
        return wel;
    }

    /**
     * Joins a group from a Welcome and removes the used KeyPackage keys from the key store.
     * It checks the tree hash, the parent hash, each leaf, the GroupInfo signature and the confirmation_tag.
     * On any error the key store keeps the entry.
     * Call exp after this method to persist the removal.
     * @param idn the identity that the KeyPackage must carry
     * @param wel an MLSMessage with wire format mls_welcome
     * @return the group state of the joiner
     * @throws IOException when the Welcome, the GroupSecrets or the GroupInfo does not parse
     * @throws GeneralSecurityException when a decryption or a signature check fails
     * @throws IllegalStateException when no stored KeyPackage matches or a group check fails
     */
    static synchronized Gs join(byte[] idn, byte[] wel) throws IOException, GeneralSecurityException {
        Rd r = new Rd(wel);
        hdr(r, 3, "welcome");
        int cs = r.u16();
        if (cs != 2) throw new IOException("welcome cipher suite " + cs + " is not 0x0002");
        Rd sc = r.sub();
        byte[] egi = r.v();
        r.fin("welcome");
        String kr = null;
        byte[] ko = null, ct = null;
        while (!sc.end()) {
            String x = key(sc.v());
            byte[] a = sc.v(), b = sc.v();
            if (kr == null && KS.containsKey(x)) {
                kr = x;
                ko = a;
                ct = b;
            }
        }
        if (kr == null) throw new IllegalStateException("welcome names no stored key package");
        Rd e = new Rd(KS.get(kr));
        Kp k = pkp(e.v());
        byte[] isk = e.v(), ssk = e.v();
        e.fin("key store entry");
        if (!Arrays.equals(k.ln.id, idn)) throw new IllegalStateException("welcome key package belongs to another identity");
        Rd g = new Rd(dwl(isk, "Welcome", egi, ko, ct));
        byte[] js = g.v(), ps = g.opt("path secret") ? g.v() : null;
        if (g.v().length != 0) throw new IllegalStateException("welcome PSK list is not empty");
        g.fin("group secrets");
        byte[] ms = hkx(js, new byte[32]), ws = dsc(ms, "welcome");
        byte[] gi = gcm(Cipher.DECRYPT_MODE, xwl(ws, "key", E0, 16), xwl(ws, "nonce", E0, 12), E0, egi, "group info");
        Rd q = new Rd(gi);
        int gv = q.u16(), gs = q.u16();
        if (gv != 1 || gs != 2) throw new IOException("group context version " + gv + " suite " + gs + " is not mls10 and 0x0002");
        byte[] gid = q.v();
        long ep = q.u64();
        byte[] th = q.v(), cth = q.v(), gce = q.v();
        Rd ex = q.sub();
        byte[] tag = q.v();
        long sgn = q.u32();
        byte[] tbs = Arrays.copyOf(gi, q.p), sig = q.v();
        q.fin("group info");
        byte[] rt = null;
        while (!ex.end()) {
            int t = ex.u16();
            byte[] d = ex.v();
            if (t == 2) rt = d;
        }
        if (rt == null) throw new IllegalStateException("group info has no ratchet_tree extension");
        Rd tr = new Rd(rt);
        Rd nd = tr.sub();
        tr.fin("ratchet_tree extension");
        Ln[] lv = new Ln[2];
        byte[] rek = null, rph = null, pn = null;
        long[] un = new long[0];
        int nn = 0;
        while (!nd.end()) {
            if (nn > 2) throw new IllegalStateException("ratchet tree holds more than two leaves");
            if (nd.opt("tree node " + nn)) {
                int ty = nd.u8();
                if (ty != (nn == 1 ? 2 : 1)) throw new IOException("tree node " + nn + " has node type " + ty);
                if (nn == 1) {
                    int p0 = nd.p;
                    rek = nd.v();
                    rph = nd.v();
                    un = nd.ls(4);
                    pn = Arrays.copyOfRange(nd.b, p0, nd.p);
                } else {
                    lv[nn / 2] = pln(nd);
                }
            }
            nn++;
        }
        if (nn != 3 || lv[0] == null || lv[1] == null) throw new IllegalStateException("ratchet tree is not a full two-member tree");
        byte[] mine = lnb(k.ln, false, null, 0);
        int me = Arrays.equals(lnb(lv[0], false, null, 0), mine) ? 0 : Arrays.equals(lnb(lv[1], false, null, 0), mine) ? 1 : -1;
        if (me < 0) throw new IllegalStateException("ratchet tree lacks the key package leaf");
        if (sgn != 1 - me) throw new IllegalStateException("group info signer " + sgn + " is not the other leaf");
        vwl(lv[1 - me].vk, "GroupInfoTBS", tbs, sig, "group info");
        byte[] ch = tht(lv, pn);
        if (!Arrays.equals(ch, th)) throw new IllegalStateException("tree hash mismatch, group info " + hx(th) + ", computed " + hx(ch));
        for (int x = 0; x < 2; x++) vln(lv[x], gid, x, "leaf " + x);
        if (Arrays.equals(lv[0].vk, lv[1].vk) || Arrays.equals(lv[0].ek, lv[1].ek)) throw new IllegalStateException("ratchet tree leaves share a key");
        for (long u : un) if (u > 1) throw new IllegalStateException("unmerged leaf " + u + " is outside the tree");
        if (rek != null) {
            if (Arrays.equals(rek, lv[0].ek) || Arrays.equals(rek, lv[1].ek)) throw new IllegalStateException("root key repeats a leaf key");
            boolean ok = false;
            for (int x = 0; x < 2; x++) {
                int y = 1 - x;
                byte[] ph = sha(new Wr().v(rek).v(rph).v(thl(y, in(un, y) ? null : lv[y])).b());
                if (lv[x].src == 3 && !in(un, x) && Arrays.equals(lv[x].ph, ph)) ok = true;
            }
            if (!ok) throw new IllegalStateException("root node is not parent-hash valid");
        }
        if (ps != null) {
            if (rek == null) throw new IllegalStateException("welcome path secret targets a blank root");
            if (!Arrays.equals(xpk(dkp(dsc(ps, "node"))), rek)) throw new IllegalStateException("welcome path secret does not match the root key");
        }
        Gs s = new Gs(gid, gce, me, ssk);
        s.eps(ep, th, cth, lv, xwl(ms, "epoch", gcx(gid, ep, th, cth, gce), 32));
        if (!MessageDigest.isEqual(s.tag, tag)) throw new IllegalStateException("confirmation_tag mismatch, group info " + hx(tag) + ", computed " + hx(s.tag));
        KS.remove(kr);
        return s;
    }

    /**
     * Encrypts one application message as a PrivateMessage and moves our ratchet one step.
     * @param s the group state
     * @param pt the plaintext
     * @return an MLSMessage with wire format mls_private_message
     * @throws GeneralSecurityException when a JCA algorithm is missing, and the ratchet stays unchanged
     */
    static synchronized byte[] sl(Gs s, byte[] pt) throws GeneralSecurityException {
        byte[] sg = swl(s.ssk, "FramedContentTBS", new Wr().u16(1).u16(2).raw(fct(s, s.me, E0, pt)).raw(s.gc()).b());
        long g = s.rg[s.me];
        byte[][] kn = rkn(s.rs[s.me], g);
        byte[] gd = rnd(4);
        for (int x = 0; x < 4; x++) kn[1][x] ^= gd[x];
        byte[] cx = gcm(Cipher.ENCRYPT_MODE, kn[0], kn[1], pca(s, E0), new Wr().v(pt).v(sg).b(), "content");
        byte[] es = sdc(s, Cipher.ENCRYPT_MODE, cx, new Wr().u32(s.me).u32(g).raw(gd).b());
        s.rs[s.me] = xwl(s.rs[s.me], "secret", u32b(g), 32);
        s.rg[s.me] = g + 1;
        return new Wr().u16(1).u16(2).v(s.gid).u64(s.ep).u8(1).v(E0).v(es).v(cx).b();
    }

    /**
     * Decrypts one application PrivateMessage and checks the sender signature.
     * The ratchet moves after every check passes.
     * Skipped generations keep their keys, with no limit on the gap.
     * @param s the group state
     * @param m an MLSMessage with wire format mls_private_message
     * @return the plaintext
     * @throws IOException when the message, the sender data or the content does not parse
     * @throws GeneralSecurityException when an AEAD tag check or the signature check fails
     * @throws IllegalStateException when the group, epoch, content type, leaf or generation does not fit
     */
    static synchronized byte[] op(Gs s, byte[] m) throws IOException, GeneralSecurityException {
        Rd r = new Rd(m);
        hdr(r, 2, "private message");
        byte[] gid = r.v();
        long ep = r.u64();
        int ct = r.u8();
        byte[] ad = r.v(), es = r.v(), cx = r.v();
        r.fin("private message");
        if (!Arrays.equals(gid, s.gid)) throw new IllegalStateException("private message group id " + hx(gid) + " is not " + hx(s.gid));
        if (ep != s.ep) throw new IllegalStateException("private message epoch " + ep + " is not group epoch " + s.ep);
        if (ct != 1) throw new IllegalStateException("private message content type " + ct + " is not application");
        Rd d = new Rd(sdc(s, Cipher.DECRYPT_MODE, cx, es));
        long li = d.u32(), g = d.u32();
        byte[] gd = d.raw(4);
        d.fin("sender data");
        if (li >= s.lv.length) throw new IllegalStateException("sender leaf " + li + " is not in the group");
        int lf = (int) li;
        String kk = lf + ":" + g;
        Map<String, byte[][]> tk = new HashMap<>();
        byte[][] kn;
        byte[] nx = null;
        if (g < s.rg[lf]) {
            kn = s.skp.get(kk);
            if (kn == null) throw new IllegalStateException("generation " + g + " of leaf " + lf + " has no stored key");
        } else {
            byte[] cs = s.rs[lf];
            for (long h = s.rg[lf]; h < g; h++) {
                tk.put(lf + ":" + h, rkn(cs, h));
                cs = xwl(cs, "secret", u32b(h), 32);
            }
            kn = rkn(cs, g);
            nx = xwl(cs, "secret", u32b(g), 32);
        }
        byte[] nc = kn[1].clone();
        for (int x = 0; x < 4; x++) nc[x] ^= gd[x];
        Rd c = new Rd(gcm(Cipher.DECRYPT_MODE, kn[0], nc, pca(s, ad), cx, "content"));
        byte[] pt = c.v(), sg = c.v();
        while (!c.end()) {
            if (c.u8() != 0) throw new IOException("private message padding holds a nonzero byte");
        }
        vwl(s.lv[lf].vk, "FramedContentTBS", new Wr().u16(1).u16(2).raw(fct(s, lf, ad, pt)).raw(s.gc()).b(), sg, "private message");
        if (nx == null) {
            s.skp.remove(kk);
        } else {
            s.skp.putAll(tk);
            s.rs[lf] = nx;
            s.rg[lf] = g + 1;
        }
        return pt;
    }

    /**
     * Serializes the key store as a u32 count, then each KeyPackageRef and its key blob as vectors.
     * @return the blob, or an empty array when the key store is empty
     */
    static synchronized byte[] exp() {
        if (KS.isEmpty()) return new byte[0];
        Wr w = new Wr().u32(KS.size());
        for (Map.Entry<String, byte[]> e : KS.entrySet()) w.v(e.getKey().getBytes(StandardCharsets.ISO_8859_1)).v(e.getValue());
        return w.b();
    }

    /**
     * Adds the key store entries from a blob that exp wrote. An empty array adds nothing.
     * No entry goes in unless the whole blob passes every check.
     * @param b the blob
     * @throws GeneralSecurityException when SHA-256 is missing
     * @throws IllegalStateException when the blob does not parse or a ref does not match its KeyPackage
     */
    static synchronized void imp(byte[] b) throws GeneralSecurityException {
        if (b.length == 0) return;
        Map<String, byte[]> t = new HashMap<>();
        try {
            Rd r = new Rd(b);
            for (long n = r.u32(); n > 0; n--) {
                byte[] rf = r.v(), bl = r.v();
                Rd q = new Rd(bl);
                byte[] kr = q.v(), isk = q.v(), ssk = q.v();
                q.fin("key store entry");
                pkp(kr);
                if (isk.length != 32 || ssk.length != 32) throw new IllegalStateException("key store private key length is not 32");
                if (!Arrays.equals(rf, kpr(kr))) throw new IllegalStateException("key store ref " + hx(rf) + " does not match its key package");
                t.put(key(rf), bl);
            }
            r.fin("key store");
        } catch (IOException e) {
            throw new IllegalStateException("key store blob does not parse", e);
        }
        KS.putAll(t);
    }

    /**
     * Runs the self test with no network and no Context.
     * It checks RFC 9180 A.1, RFC 8032 test 1, a KeyPackage roundtrip and a two-member exchange.
     * @return the report, which starts with 69616D6E657264 and has one line per check
     * @throws IOException when a test message does not parse
     * @throws GeneralSecurityException when a crypto step fails
     * @throws IllegalStateException when a value mismatches, with both hex strings in the message
     */
    public static String st() throws IOException, GeneralSecurityException {
        String rpk = "04fe8c19ce0905191ebc298a9245792531f26f0cece2460639e8bc39cb7f706a826a779b4cf969b8a0e539c7f62fb3d30ad6aa8f80e30f1d128aafd68a2ce72ea0";
        byte[] rsk = hb("f3ce7fdae57e1a310d87f1ebbde6f328be0a99cdbcadf4d6589cf29de4b8ffd2");
        byte[] inf = hb("4f6465206f6e2061204772656369616e2055726e");
        eq("p-256 derive key pair", hx(rsk), hx(dkp(hb("668b37171f1072f3cf12ea8a236a45df23fc13b82af3609ad1e354f6ef817550"))));
        eq("p-256 public key", rpk, hx(xpk(rsk)));
        byte[][] hc = sbs(hb(rpk), inf, hb("4270e54ffd08d79d5928020af4686d8f6b7d35dbe470265f1f5aa22816ce860e"));
        eq("hpke enc", "04a92719c6195d5085104f469a8b9814d5838ff72b60501e2c4466e5e67b325ac98536d7b61a1af4b78e5b7f951c0900be863c403ce65c9bfcb9382657222d18c4", hx(hc[0]));
        eq("hpke shared_secret", "c0d26aeab536609a572b07695d933b589dcf363ff9d93c93adea537aeabb8cb8", hx(hc[1]));
        eq("hpke key", "868c066ef58aae6dc589b6cfdd18f97e", hx(hc[2]));
        eq("hpke base_nonce", "4e0bc5018beba4bf004cca59", hx(hc[3]));
        eq("hpke ct 0", "5ad590bb8baa577f8619db35a36311226a896e7342a6d836d8b7bcd2f20b6c7f9076ac232e3ab2523f39513434",
                hx(sel(hc, hb("436f756e742d30"), hb("4265617574792069732074727574682c20747275746820626561757479"))));
        eq("hpke decap", hx(hc[1]), hx(sbr(hc[0], rsk, inf)[1]));
        byte[] msg = u("69616D6E657264");
        edv(xpk(rsk), msg, eds(rsk, msg), "p-256 ecdsa");
        Kp k = kpn(u("alice"));
        Rd r = new Rd(new Wr().u16(1).u16(5).raw(k.raw).b());
        hdr(r, 5, "key package message");
        Kp p = pkp(r.rest());
        vkp(p);
        eq("key package init_key", hx(xpk(k.isk)), hx(p.ik));
        eq("leaf encryption_key", hx(k.ln.ek), hx(p.ln.ek));
        eq("leaf signature_key", hx(xpk(k.ssk)), hx(p.ln.vk));
        eq("leaf identity", hx(u("alice")), hx(p.ln.id));
        eq("leaf capabilities", Arrays.deepToString(k.ln.cap), Arrays.deepToString(p.ln.cap));
        eq("leaf source", String.valueOf(k.ln.src), String.valueOf(p.ln.src));
        eq("leaf lifetime", k.ln.nb + " " + k.ln.na, p.ln.nb + " " + p.ln.na);
        eq("leaf extensions", hx(k.ln.ext), hx(p.ln.ext));
        eq("leaf signature", hx(k.ln.sg), hx(p.ln.sg));
        eq("key package extensions", hx(k.ext), hx(p.ext));
        eq("key package signature", hx(k.sg), hx(p.sg));
        eq("key package bytes", hx(k.raw), hx(kpb(p, false)));
        Gs a = grp(u("alice"));
        Gs b = join(u("bob"), add(a, kp(u("bob"))));
        eq("message to joiner", hx(u("hello bob")), hx(op(b, sl(a, u("hello bob")))));
        eq("message to creator", hx(u("hello alice")), hx(op(a, sl(b, u("hello alice")))));
        return "69616D6E657264\nhpke rfc9180 a.3 ok\nkey package roundtrip ok\ntwo-member join and messages ok\n";
    }

    /**
     * Builds a BasicCredential KeyPackage for tests with fresh keys.
     * @param idn the identity for the basic credential
     * @return the KeyPackage with its init, encryption and signature private keys
     * @throws GeneralSecurityException when a JCA algorithm is missing
     */
    static Kp kpn(byte[] idn) throws GeneralSecurityException {
        Kp k = new Kp();
        k.isk = dkp(rnd(32));
        k.esk = dkp(rnd(32));
        k.ssk = dkp(rnd(32));
        k.ik = xpk(k.isk);
        k.ln = lnn(idn, xpk(k.esk), k.ssk, 1, null, null, 0);
        k.ext = E0;
        k.sg = swl(k.ssk, "KeyPackageTBS", kpb(k, true));
        k.raw = kpb(k, false);
        return k;
    }

    /**
     * Parses an exact DER certificate chain and checks its current validity and signer.
     * It does not check the chain's trust.
     * @param ch the chain, leaf first
     * @param signer the private key that must match the leaf public key
     * @return the leaf certificate
     * @throws GeneralSecurityException when parsing, validity, curve or signer checks fail
     */
    static X509Certificate cred(byte[][] ch, PrivateKey signer) throws GeneralSecurityException {
        if (ch == null || ch.length == 0) throw new GeneralSecurityException("x509 certificate chain is empty");
        if (signer == null) throw new GeneralSecurityException("x509 signing key is missing");
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        X509Certificate[] cs = new X509Certificate[ch.length];
        for (int x = 0; x < ch.length; x++) {
            if (ch[x] == null || ch[x].length == 0) throw new GeneralSecurityException("x509 certificate " + x + " is empty");
            ByteArrayInputStream in = new ByteArrayInputStream(ch[x]);
            Certificate c = cf.generateCertificate(in);
            if (!(c instanceof X509Certificate) || in.available() != 0 || !Arrays.equals(ch[x], c.getEncoded())) {
                throw new GeneralSecurityException("x509 certificate " + x + " is not one exact DER certificate");
            }
            cs[x] = (X509Certificate) c;
            cs[x].checkValidity();
        }
        PublicKey pub = cs[0].getPublicKey();
        if (!(pub instanceof ECPublicKey)) throw new GeneralSecurityException("x509 leaf public key is not EC");
        ECPublicKey ec = (ECPublicKey) pub;
        ECParameterSpec ep = ec.getParams();
        if (!(ep.getCurve().getField() instanceof ECFieldFp)
                || !((ECFieldFp) ep.getCurve().getField()).getP().equals(PP)
                || !ep.getCurve().getA().equals(PP.subtract(BigInteger.valueOf(3)))
                || !ep.getCurve().getB().equals(PB) || !ep.getOrder().equals(PN)
                || ep.getCofactor() != 1 || !ep.getGenerator().equals(new ECPoint(PG[0], PG[1]))) {
            throw new GeneralSecurityException("x509 leaf public key is not P-256");
        }
        pdc(pun(new BigInteger[]{ec.getW().getAffineX(), ec.getW().getAffineY()}), "x509 leaf public key");
        Signature sg = Signature.getInstance("SHA256withECDSA");
        byte[] challenge = rnd(32);
        sg.initSign(signer);
        sg.update(challenge);
        byte[] proof = sg.sign();
        sg.initVerify(pub);
        sg.update(challenge);
        if (!sg.verify(proof)) throw new GeneralSecurityException("x509 signing key does not match leaf certificate");
        return cs[0];
    }

    /**
     * Builds an X.509 KeyPackage signed by the supplied certificate key.
     * @param ch the exact DER chain, leaf first
     * @param signer the private key matching the leaf certificate
     * @param lr true for the last resort package, which carries the empty LastResort extension 0x000A
     * @return the raw KeyPackage and its init and leaf encryption private keys
     * @throws GeneralSecurityException when the chain or a signing step fails
     */
    static Kp ckp(byte[][] ch, PrivateKey signer, boolean lr) throws GeneralSecurityException {
        X509Certificate leaf = cred(ch, signer);
        ECPublicKey ec = (ECPublicKey) leaf.getPublicKey();
        byte[] vk = pun(new BigInteger[]{ec.getW().getAffineX(), ec.getW().getAffineY()});
        long nb = leaf.getNotBefore().getTime() / 1000;
        long na = leaf.getNotAfter().getTime() / 1000;
        if (nb * 1000 != leaf.getNotBefore().getTime() || na * 1000 != leaf.getNotAfter().getTime()) {
            throw new GeneralSecurityException("x509 leaf lifetime is not representable in MLS seconds");
        }
        Kp k = new Kp();
        k.isk = dkp(rnd(32));
        k.esk = dkp(rnd(32));
        k.ik = xpk(k.isk);
        Ln l = new Ln();
        l.ek = xpk(k.esk);
        l.vk = vk;
        l.id = ch[0].clone();
        l.crt = new byte[ch.length][];
        for (int x = 0; x < ch.length; x++) l.crt[x] = ch[x].clone();
        l.cap = new long[][]{{1}, {2}, BEXT, BPRP, {2}};
        l.src = 1;
        l.nb = nb;
        l.na = na;
        l.ph = E0;
        l.ext = E0;
        l.sg = swp(signer, "LeafNodeTBS", lnb(l, true, null, 0));
        k.ln = l;
        k.ext = lr ? new Wr().u16(0x000A).v(E0).b() : E0;
        k.sg = swp(signer, "KeyPackageTBS", kpb(k, true));
        k.raw = kpb(k, false);
        return k;
    }

    /**
     * Serializes a KeyPackage or its KeyPackageTBS.
     * @param k the KeyPackage
     * @param tbs true for the KeyPackageTBS, false for the full KeyPackage
     * @return the encoded bytes
     */
    static byte[] kpb(Kp k, boolean tbs) {
        Wr w = new Wr().u16(1).u16(2).v(k.ik).raw(lnb(k.ln, false, null, 0)).v(k.ext);
        return tbs ? w.b() : w.v(k.sg).b();
    }

    /**
     * Parses a KeyPackage with version mls10 and suite 0x0002.
     * @param b the encoded KeyPackage
     * @return the KeyPackage, with b as its raw bytes
     * @throws IOException when the bytes do not parse, carry another version or suite, or have trailing bytes
     */
    static Kp pkp(byte[] b) throws IOException {
        Rd r = new Rd(b);
        int v = r.u16(), c = r.u16();
        if (v != 1 || c != 2) throw new IOException("key package version " + v + " suite " + c + " is not mls10 and 0x0002");
        Kp k = new Kp();
        k.ik = r.v();
        k.ln = pln(r);
        k.ext = r.v();
        k.sg = r.v();
        r.fin("key package");
        k.raw = b;
        return k;
    }

    /**
     * Checks a received KeyPackage as RFC 9420 section 10.1 describes.
     * @param k the KeyPackage
     * @throws IOException when the leaf extension list does not parse
     * @throws GeneralSecurityException when a signature is invalid
     * @throws IllegalStateException when the source, capabilities, lifetime or init_key fails a check
     */
    static void vkp(Kp k) throws IOException, GeneralSecurityException {
        if (k.ln.src != 1) throw new IllegalStateException("key package leaf source is " + k.ln.src + ", not key_package");
        vln(k.ln, null, 0, "key package leaf");
        vwl(k.ln.vk, "KeyPackageTBS", kpb(k, true), k.sg, "key package");
        if (Arrays.equals(k.ik, k.ln.ek)) throw new IllegalStateException("key package init_key equals its encryption_key");
    }

    /**
     * Builds and signs a basic-credential LeafNode with the default capabilities.
     * A key_package leaf gets a lifetime from one hour ago to twelve weeks ahead.
     * @param id the identity
     * @param ek the HPKE encryption public key
     * @param ssk the P-256 private key that signs the leaf
     * @param src the leaf_node_source, 1 for key_package or 3 for commit
     * @param ph the parent hash for a commit leaf, else null
     * @param gid the group id for a commit leaf, else null
     * @param li the leaf index for a commit leaf
     * @return the signed LeafNode
     * @throws GeneralSecurityException when a JCA algorithm is missing
     */
    static Ln lnn(byte[] id, byte[] ek, byte[] ssk, int src, byte[] ph, byte[] gid, long li) throws GeneralSecurityException {
        Ln l = new Ln();
        l.ek = ek;
        l.vk = xpk(ssk);
        l.id = id;
        l.cap = new long[][]{{1}, {2}, {}, {}, {1}};
        l.src = src;
        if (src == 1) {
            long now = System.currentTimeMillis() / 1000;
            l.nb = now - 3600;
            l.na = now + 7257600;
        }
        l.ph = ph;
        l.ext = E0;
        l.sg = swl(ssk, "LeafNodeTBS", lnb(l, true, gid, li));
        return l;
    }

    /**
     * Serializes a LeafNode or its LeafNodeTBS.
     * A LeafNodeTBS with source update or commit adds the group id and the leaf index.
     * @param l the leaf
     * @param tbs true for the LeafNodeTBS, false for the full LeafNode
     * @param gid the group id, read just for a LeafNodeTBS with source update or commit
     * @param li the leaf index, read together with gid
     * @return the encoded bytes
     */
    static byte[] lnb(Ln l, boolean tbs, byte[] gid, long li) {
        Wr w = new Wr().v(l.ek).v(l.vk);
        if (l.crt == null) {
            w.u16(1).v(l.id);
        } else {
            Wr c = new Wr();
            for (byte[] x : l.crt) c.v(x);
            w.u16(2).v(c.b());
        }
        for (long[] c : l.cap) {
            Wr x = new Wr();
            for (long t : c) x.u16((int) t);
            w.v(x.b());
        }
        w.u8(l.src);
        if (l.src == 1) w.u64(l.nb).u64(l.na);
        if (l.src == 3) w.v(l.ph);
        w.v(l.ext);
        if (!tbs) return w.v(l.sg).b();
        return l.src == 1 ? w.b() : w.v(gid).u32(li).b();
    }

    /**
     * Parses a LeafNode with a basic or an x509 credential.
     * An x509 leaf keeps its chain in crt and its leaf certificate bytes in id.
     * @param r the reader at the start of the LeafNode
     * @return the leaf
     * @throws IOException when the bytes do not parse, or the credential type or the leaf source is unknown
     */
    static Ln pln(Rd r) throws IOException {
        Ln l = new Ln();
        l.ek = r.v();
        l.vk = r.v();
        int ct = r.u16();
        if (ct == 1) {
            l.id = r.v();
        } else if (ct == 2) {
            Rd c = new Rd(r.v());
            java.util.ArrayList<byte[]> cl = new java.util.ArrayList<>();
            while (!c.end()) cl.add(c.v());
            l.crt = cl.toArray(new byte[0][]);
            l.id = l.crt.length == 0 ? E0 : l.crt[0];
        } else {
            throw new IOException("credential type " + ct + " is not basic or x509");
        }
        l.cap = new long[5][];
        for (int x = 0; x < 5; x++) l.cap[x] = r.ls(2);
        l.src = r.u8();
        if (l.src == 1) {
            l.nb = r.u64();
            l.na = r.u64();
        } else if (l.src == 3) {
            l.ph = r.v();
        } else if (l.src != 2) {
            throw new IOException("leaf node source " + l.src + " is unknown");
        }
        l.ext = r.v();
        l.sg = r.v();
        return l;
    }

    /**
     * Checks a LeafNode as RFC 9420 section 7.3 describes.
     * @param l the leaf
     * @param gid the group id for the signature context
     * @param li the leaf index for the signature context
     * @param nm the name of the leaf for error messages
     * @throws IOException when the extension list does not parse
     * @throws GeneralSecurityException when the leaf signature is invalid
     * @throws IllegalStateException when the capabilities, an extension or the lifetime fails a check
     */
    static void vln(Ln l, byte[] gid, long li, String nm) throws IOException, GeneralSecurityException {
        vwl(l.vk, "LeafNodeTBS", lnb(l, true, gid, li), l.sg, nm);
        if (!in(l.cap[0], 1)) throw new IllegalStateException(nm + " does not list version mls10");
        if (!in(l.cap[1], 2)) throw new IllegalStateException(nm + " does not list cipher suite 0x0002");
        if (!in(l.cap[4], l.crt == null ? 1 : 2)) throw new IllegalStateException(nm + " does not list its own credential type");
        Rd x = new Rd(l.ext);
        while (!x.end()) {
            int t = x.u16();
            x.v();
            if (!in(l.cap[2], t)) throw new IllegalStateException(nm + " carries extension " + t + " outside its capabilities");
        }
        long now = System.currentTimeMillis() / 1000;
        if (l.src == 1 && (Long.compareUnsigned(now, l.nb) < 0 || Long.compareUnsigned(now, l.na) > 0)) {
            throw new IllegalStateException(nm + " lifetime " + Long.toUnsignedString(l.nb) + " to " + Long.toUnsignedString(l.na) + " excludes " + now);
        }
    }

    /**
     * Computes the tree hash of one leaf position.
     * @param li the leaf index
     * @param l the leaf, or null for a blank leaf
     * @return the SHA-256 hash of the leaf TreeHashInput
     * @throws GeneralSecurityException when SHA-256 is missing
     */
    static byte[] thl(long li, Ln l) throws GeneralSecurityException {
        Wr w = new Wr().u8(1).u32(li);
        return sha(l == null ? w.u8(0).b() : w.u8(1).raw(lnb(l, false, null, 0)).b());
    }

    /**
     * Computes the tree hash of a two-leaf tree.
     * @param lv the two leaves
     * @param pn the encoded root ParentNode, or null for a blank root
     * @return the SHA-256 hash of the root TreeHashInput
     * @throws GeneralSecurityException when SHA-256 is missing
     */
    static byte[] tht(Ln[] lv, byte[] pn) throws GeneralSecurityException {
        Wr w = new Wr().u8(2);
        if (pn == null) w.u8(0);
        else w.u8(1).raw(pn);
        return sha(w.v(thl(0, lv[0])).v(thl(1, lv[1])).b());
    }

    /**
     * Serializes a GroupContext with version mls10 and suite 0x0002.
     * @param gid the group id
     * @param ep the epoch
     * @param th the tree hash
     * @param cth the confirmed_transcript_hash
     * @param gce the content of the extension list
     * @return the encoded GroupContext
     */
    static byte[] gcx(byte[] gid, long ep, byte[] th, byte[] cth, byte[] gce) {
        return new Wr().u16(1).u16(2).v(gid).u64(ep).v(th).v(cth).v(gce).b();
    }

    /**
     * Serializes the FramedContent of an application message from a member.
     * @param s the group state
     * @param li the sender leaf index
     * @param ad the authenticated_data
     * @param app the application_data
     * @return the encoded FramedContent
     */
    static byte[] fct(Gs s, long li, byte[] ad, byte[] app) {
        return new Wr().v(s.gid).u64(s.ep).u8(1).u32(li).v(ad).u8(1).v(app).b();
    }

    /**
     * Serializes the PrivateContentAAD of an application message.
     * @param s the group state
     * @param ad the authenticated_data
     * @return the encoded AAD
     */
    static byte[] pca(Gs s, byte[] ad) {
        return new Wr().v(s.gid).u64(s.ep).u8(1).v(ad).b();
    }

    /**
     * Encrypts or decrypts SenderData with a key and a nonce from the ciphertext sample.
     * @param s the group state
     * @param md Cipher.ENCRYPT_MODE or Cipher.DECRYPT_MODE
     * @param cx the content ciphertext, whose first 32 bytes are the sample
     * @param d the SenderData or the encrypted_sender_data
     * @return the AEAD output
     * @throws GeneralSecurityException when the AEAD tag check fails
     */
    static byte[] sdc(Gs s, int md, byte[] cx, byte[] d) throws GeneralSecurityException {
        byte[] sm = Arrays.copyOf(cx, Math.min(32, cx.length));
        byte[] aad = new Wr().v(s.gid).u64(s.ep).u8(1).b();
        return gcm(md, xwl(s.ks[0], "key", sm, 16), xwl(s.ks[0], "nonce", sm, 12), aad, d, "sender data");
    }

    /**
     * Reads the MLSMessage version and wire format and checks them.
     * @param r the reader at the start of the MLSMessage
     * @param wf the wire format that the caller expects
     * @param nm the name of the message for error messages
     * @throws IOException when the version is not mls10 or the wire format differs
     */
    static void hdr(Rd r, int wf, String nm) throws IOException {
        int v = r.u16(), w = r.u16();
        if (v != 1 || w != wf) throw new IOException(nm + " has version " + v + " and wire format " + w + ", expected 1 and " + wf);
    }

    /**
     * Derives the content key and the nonce of one ratchet generation.
     * @param sec the ratchet secret at this generation
     * @param g the generation
     * @return the 16 byte key and the 12 byte nonce
     * @throws GeneralSecurityException when HMAC-SHA256 is missing
     */
    static byte[][] rkn(byte[] sec, long g) throws GeneralSecurityException {
        byte[] c = u32b(g);
        return new byte[][]{xwl(sec, "key", c, 16), xwl(sec, "nonce", c, 12)};
    }

    /**
     * Computes ExpandWithLabel from RFC 9420 section 8.
     * @param sec the secret
     * @param lbl the label without the "MLS 1.0 " prefix
     * @param cx the context
     * @param n the output length
     * @return n bytes
     * @throws GeneralSecurityException when HMAC-SHA256 is missing
     */
    static byte[] xwl(byte[] sec, String lbl, byte[] cx, int n) throws GeneralSecurityException {
        return hke(sec, new Wr().u16(n).v(u("MLS 1.0 " + lbl)).v(cx).b(), n);
    }

    /**
     * Computes DeriveSecret, which is ExpandWithLabel with an empty context and 32 bytes.
     * @param sec the secret
     * @param lbl the label without the "MLS 1.0 " prefix
     * @return 32 bytes
     * @throws GeneralSecurityException when HMAC-SHA256 is missing
     */
    static byte[] dsc(byte[] sec, String lbl) throws GeneralSecurityException {
        return xwl(sec, lbl, E0, 32);
    }

    /**
     * Computes the KeyPackageRef, a RefHash with the label "MLS 1.0 KeyPackage Reference".
     * @param raw the encoded KeyPackage
     * @return the 32 byte reference
     * @throws GeneralSecurityException when SHA-256 is missing
     */
    static byte[] kpr(byte[] raw) throws GeneralSecurityException {
        return sha(new Wr().v(u("MLS 1.0 KeyPackage Reference")).v(raw).b());
    }

    /**
     * Computes SignWithLabel with ECDSA on P-256.
     * @param sk the P-256 private key
     * @param lbl the label without the "MLS 1.0 " prefix
     * @param cn the content
     * @return the DER signature
     * @throws GeneralSecurityException when the key is invalid or a JCA algorithm is missing
     */
    static byte[] swl(byte[] sk, String lbl, byte[] cn) throws GeneralSecurityException {
        return eds(sk, new Wr().v(u("MLS 1.0 " + lbl)).v(cn).b());
    }

    /**
     * Signs one MLS labeled value with a JCA private key.
     * @param sk the signing key
     * @param lbl the label without the MLS prefix
     * @param cn the signed content
     * @return the DER ECDSA signature
     * @throws GeneralSecurityException when the key or signature algorithm fails
     */
    static byte[] swp(PrivateKey sk, String lbl, byte[] cn) throws GeneralSecurityException {
        Signature sg = Signature.getInstance("SHA256withECDSA");
        sg.initSign(sk);
        sg.update(new Wr().v(u("MLS 1.0 " + lbl)).v(cn).b());
        return sg.sign();
    }

    /**
     * Computes VerifyWithLabel with ECDSA on P-256.
     * @param pk the 65 byte P-256 public key
     * @param lbl the label without the "MLS 1.0 " prefix
     * @param cn the content
     * @param sg the signature
     * @param nm the name of the signed object for error messages
     * @throws GeneralSecurityException when the signature is invalid
     */
    static void vwl(byte[] pk, String lbl, byte[] cn, byte[] sg, String nm) throws GeneralSecurityException {
        edv(pk, new Wr().v(u("MLS 1.0 " + lbl)).v(cn).b(), sg, nm);
    }

    /**
     * Computes EncryptWithLabel with HPKE base mode and an empty AAD.
     * @param pk the 65 byte P-256 public key of the receiver
     * @param lbl the label without the "MLS 1.0 " prefix
     * @param cx the context
     * @param pt the plaintext
     * @return the kem_output and the ciphertext
     * @throws GeneralSecurityException when the public key is invalid or a JCA algorithm is missing
     */
    static byte[][] ewl(byte[] pk, String lbl, byte[] cx, byte[] pt) throws GeneralSecurityException {
        byte[][] c = sbs(pk, new Wr().v(u("MLS 1.0 " + lbl)).v(cx).b(), rnd(32));
        return new byte[][]{c[0], sel(c, E0, pt)};
    }

    /**
     * Computes DecryptWithLabel with HPKE base mode and an empty AAD.
     * @param sk the P-256 private key of the receiver
     * @param lbl the label without the "MLS 1.0 " prefix
     * @param cx the context
     * @param ko the kem_output
     * @param ct the ciphertext
     * @return the plaintext
     * @throws GeneralSecurityException when the kem_output is invalid or the AEAD tag check fails
     */
    static byte[] dwl(byte[] sk, String lbl, byte[] cx, byte[] ko, byte[] ct) throws GeneralSecurityException {
        return opn(sbr(ko, sk, new Wr().v(u("MLS 1.0 " + lbl)).v(cx).b()), E0, ct);
    }

    /**
     * Computes LabeledExtract from RFC 9180 section 4.
     * @param sid the suite_id
     * @param salt the salt
     * @param lbl the label
     * @param ikm the input keying material
     * @return the 32 byte pseudorandom key
     * @throws GeneralSecurityException when HMAC-SHA256 is missing
     */
    static byte[] lex(byte[] sid, byte[] salt, String lbl, byte[] ikm) throws GeneralSecurityException {
        return hkx(salt, cat(u("HPKE-v1"), sid, u(lbl), ikm));
    }

    /**
     * Computes LabeledExpand from RFC 9180 section 4.
     * @param sid the suite_id
     * @param prk the pseudorandom key
     * @param lbl the label
     * @param info the info
     * @param n the output length
     * @return n bytes
     * @throws GeneralSecurityException when HMAC-SHA256 is missing
     */
    static byte[] lxp(byte[] sid, byte[] prk, String lbl, byte[] info, int n) throws GeneralSecurityException {
        return hke(prk, cat(new byte[]{(byte) (n >>> 8), (byte) n}, u("HPKE-v1"), sid, u(lbl), info), n);
    }

    /**
     * Computes DeriveKeyPair of DHKEM(P-256, HKDF-SHA256) and returns the private key.
     * The rejection loop of RFC 9180 section 7.1.3 rejects a candidate outside [1, n).
     * @param ikm the input keying material
     * @return the 32 byte P-256 private key
     * @throws GeneralSecurityException when no candidate lies in range
     */
    static byte[] dkp(byte[] ikm) throws GeneralSecurityException {
        byte[] prk = lex(SK, E0, "dkp_prk", ikm);
        for (int c = 0; c < 256; c++) {
            byte[] k = lxp(SK, prk, "candidate", new byte[]{(byte) c}, 32);
            BigInteger d = new BigInteger(1, k);
            if (d.signum() != 0 && d.compareTo(PN) < 0) return k;
        }
        throw new GeneralSecurityException("p-256 derive key pair found no candidate in 256 tries");
    }

    /**
     * Computes ExtractAndExpand of the DHKEM.
     * @param dh the P-256 shared secret
     * @param kc the kem_context, which is enc followed by the receiver public key
     * @return the 32 byte KEM shared_secret
     * @throws GeneralSecurityException when HMAC-SHA256 is missing
     */
    static byte[] eae(byte[] dh, byte[] kc) throws GeneralSecurityException {
        return lxp(SK, lex(SK, E0, "eae_prk", dh), "shared_secret", kc, 32);
    }

    /**
     * Computes the HPKE base mode key schedule with an empty PSK.
     * @param enc the encapsulated key
     * @param ss the KEM shared_secret
     * @param info the info
     * @return enc, the shared_secret, the 16 byte key and the 12 byte base_nonce
     * @throws GeneralSecurityException when HMAC-SHA256 is missing
     */
    static byte[][] ksc(byte[] enc, byte[] ss, byte[] info) throws GeneralSecurityException {
        byte[] kc = cat(new byte[1], lex(SH, E0, "psk_id_hash", E0), lex(SH, E0, "info_hash", info));
        byte[] sec = lex(SH, ss, "secret", E0);
        return new byte[][]{enc, ss, lxp(SH, sec, "key", kc, 16), lxp(SH, sec, "base_nonce", kc, 12)};
    }

    /**
     * Computes SetupBaseS. The ephemeral key comes from DeriveKeyPair of ikm.
     * @param pkr the 65 byte P-256 public key of the receiver
     * @param info the info
     * @param ikm the ephemeral input keying material, 32 random bytes outside tests
     * @return the context from ksc
     * @throws GeneralSecurityException when pkr is invalid or the product is the point at infinity
     */
    static byte[][] sbs(byte[] pkr, byte[] info, byte[] ikm) throws GeneralSecurityException {
        byte[] ske = dkp(ikm), enc = xpk(ske);
        return ksc(enc, eae(xdh(ske, pkr), cat(enc, pkr)), info);
    }

    /**
     * Computes SetupBaseR.
     * @param enc the encapsulated key
     * @param skr the P-256 private key of the receiver
     * @param info the info
     * @return the context from ksc
     * @throws GeneralSecurityException when enc is invalid or the product is the point at infinity
     */
    static byte[][] sbr(byte[] enc, byte[] skr, byte[] info) throws GeneralSecurityException {
        return ksc(enc, eae(xdh(skr, enc), cat(enc, xpk(skr))), info);
    }

    /**
     * Seals with an HPKE context at sequence number 0, so the nonce is base_nonce.
     * @param cx the context from sbs
     * @param aad the AAD
     * @param pt the plaintext
     * @return the ciphertext with the tag
     * @throws GeneralSecurityException when AES-GCM is missing
     */
    static byte[] sel(byte[][] cx, byte[] aad, byte[] pt) throws GeneralSecurityException {
        return gcm(Cipher.ENCRYPT_MODE, cx[2], cx[3], aad, pt, "hpke seal");
    }

    /**
     * Opens with an HPKE context at sequence number 0.
     * @param cx the context from sbr
     * @param aad the AAD
     * @param ct the ciphertext with the tag
     * @return the plaintext
     * @throws GeneralSecurityException when the AEAD tag check fails
     */
    static byte[] opn(byte[][] cx, byte[] aad, byte[] ct) throws GeneralSecurityException {
        return gcm(Cipher.DECRYPT_MODE, cx[2], cx[3], aad, ct, "hpke open");
    }

    /**
     * Computes HKDF-Extract with SHA-256. An empty salt becomes 32 zero bytes, as RFC 5869 says.
     * @param salt the salt
     * @param ikm the input keying material
     * @return the 32 byte pseudorandom key
     * @throws GeneralSecurityException when HMAC-SHA256 is missing
     */
    static byte[] hkx(byte[] salt, byte[] ikm) throws GeneralSecurityException {
        return mac(salt.length == 0 ? new byte[32] : salt, ikm);
    }

    /**
     * Computes HKDF-Expand with SHA-256.
     * @param prk the pseudorandom key
     * @param info the info
     * @param n the output length
     * @return n bytes
     * @throws GeneralSecurityException when HMAC-SHA256 is missing
     */
    static byte[] hke(byte[] prk, byte[] info, int n) throws GeneralSecurityException {
        byte[] o = new byte[n], t = E0;
        for (int c = 1, p = 0; p < n; c++, p += 32) {
            t = mac(prk, cat(t, info, new byte[]{(byte) c}));
            System.arraycopy(t, 0, o, p, Math.min(32, n - p));
        }
        return o;
    }

    /**
     * Computes HMAC-SHA256.
     * @param k the key, which must not be empty
     * @param d the data
     * @return the 32 byte tag
     * @throws GeneralSecurityException when HMAC-SHA256 is missing
     */
    static byte[] mac(byte[] k, byte[] d) throws GeneralSecurityException {
        Mac m = Mac.getInstance("HmacSHA256");
        m.init(new SecretKeySpec(k, "HmacSHA256"));
        return m.doFinal(d);
    }

    /**
     * Computes SHA-256.
     * @param d the data
     * @return the 32 byte hash
     * @throws GeneralSecurityException when SHA-256 is missing
     */
    static byte[] sha(byte[] d) throws GeneralSecurityException {
        return MessageDigest.getInstance("SHA-256").digest(d);
    }

    /**
     * Runs AES-128-GCM with a 16 byte tag in one call.
     * @param md Cipher.ENCRYPT_MODE or Cipher.DECRYPT_MODE
     * @param k the 16 byte key
     * @param n the 12 byte nonce
     * @param aad the AAD
     * @param d the plaintext or the ciphertext with the tag
     * @param nm the name of the protected value for error messages
     * @return the ciphertext with the tag, or the plaintext
     * @throws GeneralSecurityException when the tag check fails, with nm in the message
     */
    static byte[] gcm(int md, byte[] k, byte[] n, byte[] aad, byte[] d, String nm) throws GeneralSecurityException {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(md, new SecretKeySpec(k, "AES"), new GCMParameterSpec(128, n));
        c.updateAAD(aad);
        try {
            return c.doFinal(d);
        } catch (AEADBadTagException e) {
            throw new GeneralSecurityException(nm + " AEAD tag check failed", e);
        }
    }

    /**
     * Returns fresh random bytes from SecureRandom.
     * @param n the count
     * @return n random bytes
     */
    static byte[] rnd(int n) {
        byte[] o = new byte[n];
        RNG.nextBytes(o);
        return o;
    }

    /**
     * Joins byte arrays in order.
     * @param a the arrays
     * @return the joined bytes
     */
    static byte[] cat(byte[]... a) {
        Wr w = new Wr();
        for (byte[] x : a) w.raw(x);
        return w.b();
    }

    /**
     * Encodes a string as UTF-8.
     * @param s the string
     * @return the bytes
     */
    static byte[] u(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

    /**
     * Encodes a value as a big-endian uint32.
     * @param v the value, where just the low 32 bits count
     * @return 4 bytes
     */
    static byte[] u32b(long v) {
        return new Wr().u32(v).b();
    }

    /**
     * Tells if a list holds a value.
     * @param a the list
     * @param v the value
     * @return true when a holds v
     */
    static boolean in(long[] a, long v) {
        for (long x : a) if (x == v) return true;
        return false;
    }

    /**
     * Converts a KeyPackageRef to the key of the key store map.
     * @param rf the reference
     * @return the ISO-8859-1 string with one char per byte
     */
    static String key(byte[] rf) {
        return new String(rf, StandardCharsets.ISO_8859_1);
    }

    /**
     * Doubles a point on P-256 in affine coordinates.
     * @param p the point, or null for the point at infinity
     * @return the doubled point, or null for the point at infinity
     */
    static BigInteger[] pdb(BigInteger[] p) {
        if (p == null || p[1].signum() == 0) return null;
        BigInteger s = p[0].multiply(p[0]).subtract(BigInteger.ONE).multiply(BigInteger.valueOf(3))
                .multiply(p[1].shiftLeft(1).modInverse(PP)).mod(PP);
        BigInteger x = s.multiply(s).subtract(p[0].shiftLeft(1)).mod(PP);
        return new BigInteger[]{x, s.multiply(p[0].subtract(x)).subtract(p[1]).mod(PP)};
    }

    /**
     * Adds two points on P-256 in affine coordinates.
     * @param p the first point, or null for the point at infinity
     * @param q the second point, or null for the point at infinity
     * @return the sum, or null for the point at infinity
     */
    static BigInteger[] pad(BigInteger[] p, BigInteger[] q) {
        if (p == null) return q;
        if (q == null) return p;
        if (p[0].equals(q[0])) return p[1].add(q[1]).mod(PP).signum() == 0 ? null : pdb(p);
        BigInteger s = q[1].subtract(p[1]).multiply(q[0].subtract(p[0]).modInverse(PP)).mod(PP);
        BigInteger x = s.multiply(s).subtract(p[0]).subtract(q[0]).mod(PP);
        return new BigInteger[]{x, s.multiply(p[0].subtract(x)).subtract(p[1]).mod(PP)};
    }

    /**
     * Multiplies a P-256 point by a scalar with double and add. This code is not constant time.
     * @param k the scalar
     * @param g the point
     * @return the product, or null for the point at infinity
     */
    static BigInteger[] pml(BigInteger k, BigInteger[] g) {
        BigInteger[] r = null;
        for (int t = k.bitLength() - 1; t >= 0; t--) {
            r = pdb(r);
            if (k.testBit(t)) r = pad(r, g);
        }
        return r;
    }

    /**
     * Writes a nonnegative integer as 32 big-endian bytes.
     * @param v the value, which must fit in 32 bytes
     * @return 32 bytes
     */
    static byte[] b32(BigInteger v) {
        byte[] b = v.toByteArray(), o = new byte[32];
        int n = Math.min(32, b.length);
        System.arraycopy(b, b.length - n, o, 32 - n, n);
        return o;
    }

    /**
     * Encodes a P-256 point in the 65 byte uncompressed form of SEC 1.
     * @param p the point, which must not be the point at infinity
     * @return 65 bytes starting with 0x04
     */
    static byte[] pun(BigInteger[] p) {
        byte[] o = new byte[65];
        o[0] = 4;
        System.arraycopy(b32(p[0]), 0, o, 1, 32);
        System.arraycopy(b32(p[1]), 0, o, 33, 32);
        return o;
    }

    /**
     * Decodes a 65 byte uncompressed P-256 point and checks that it lies on the curve.
     * @param b the encoded point
     * @param nm the name of the key for error messages
     * @return the affine coordinates
     * @throws GeneralSecurityException when the length, the prefix, a coordinate or the curve equation fails
     */
    static BigInteger[] pdc(byte[] b, String nm) throws GeneralSecurityException {
        if (b.length != 65 || b[0] != 4) throw new GeneralSecurityException(nm + " is not a 65 byte uncompressed p-256 point");
        BigInteger x = new BigInteger(1, Arrays.copyOfRange(b, 1, 33)), y = new BigInteger(1, Arrays.copyOfRange(b, 33, 65));
        if (x.compareTo(PP) >= 0 || y.compareTo(PP) >= 0) throw new GeneralSecurityException(nm + " has a coordinate out of range");
        if (y.multiply(y).subtract(x.multiply(x).multiply(x)).add(x.multiply(BigInteger.valueOf(3))).subtract(PB).mod(PP).signum() != 0) {
            throw new GeneralSecurityException(nm + " is not on p-256");
        }
        return new BigInteger[]{x, y};
    }

    /**
     * Reads a 32 byte private key as a scalar and checks that it lies in [1, n).
     * @param sk the 32 byte private key
     * @param nm the name of the key for error messages
     * @return the scalar
     * @throws GeneralSecurityException when the scalar is zero or at least the group order
     */
    static BigInteger psc(byte[] sk, String nm) throws GeneralSecurityException {
        BigInteger d = new BigInteger(1, sk);
        if (d.signum() == 0 || d.compareTo(PN) >= 0) throw new GeneralSecurityException(nm + " scalar is out of range");
        return d;
    }

    /**
     * Computes the P-256 public key of a private key.
     * @param sk the 32 byte private key
     * @return the 65 byte uncompressed public key
     * @throws GeneralSecurityException when the scalar is out of range
     */
    static byte[] xpk(byte[] sk) throws GeneralSecurityException {
        return pun(pml(psc(sk, "p-256 private key"), PG));
    }

    /**
     * Computes the DH of DHKEM(P-256, HKDF-SHA256), which is the x coordinate of the product.
     * @param sk the 32 byte private key
     * @param pk the 65 byte peer public key
     * @return the 32 byte shared secret
     * @throws GeneralSecurityException when a key is invalid or the product is the point at infinity
     */
    static byte[] xdh(byte[] sk, byte[] pk) throws GeneralSecurityException {
        BigInteger[] r = pml(psc(sk, "p-256 private key"), pdc(pk, "p-256 peer key"));
        if (r == null) throw new GeneralSecurityException("p-256 shared secret is the point at infinity");
        return b32(r[0]);
    }

    /**
     * Signs a message with ECDSA on P-256 and SHA-256. The signature carries the DER form.
     * @param sk the 32 byte private key
     * @param m the message
     * @return the DER signature
     * @throws GeneralSecurityException when the scalar is out of range or a JCA algorithm is missing
     */
    static byte[] eds(byte[] sk, byte[] m) throws GeneralSecurityException {
        Signature s = Signature.getInstance("SHA256withECDSA");
        s.initSign(KeyFactory.getInstance("EC").generatePrivate(new ECPrivateKeySpec(psc(sk, "p-256 signing key"), EP)));
        s.update(m);
        return s.sign();
    }

    /**
     * Checks an ECDSA signature on P-256 and SHA-256.
     * @param pk the 65 byte public key
     * @param m the message
     * @param sg the DER signature
     * @param nm the name of the signed object for error messages
     * @throws GeneralSecurityException when the key is invalid, the signature does not parse or it does not match
     */
    static void edv(byte[] pk, byte[] m, byte[] sg, String nm) throws GeneralSecurityException {
        BigInteger[] q = pdc(pk, nm + " key");
        Signature s = Signature.getInstance("SHA256withECDSA");
        s.initVerify(KeyFactory.getInstance("EC").generatePublic(new ECPublicKeySpec(new ECPoint(q[0], q[1]), EP)));
        s.update(m);
        if (!s.verify(sg)) throw new GeneralSecurityException(nm + " signature is invalid");
    }

    /**
     * Encodes bytes as lowercase hex.
     * @param b the bytes
     * @return the hex string
     */
    static String hx(byte[] b) {
        StringBuilder o = new StringBuilder();
        for (byte x : b) o.append(Character.forDigit((x >> 4) & 15, 16)).append(Character.forDigit(x & 15, 16));
        return o.toString();
    }

    /**
     * Decodes a hex string.
     * @param s the hex string with an even length
     * @return the bytes
     * @throws NumberFormatException when s has an odd length or holds a non-hex char
     */
    static byte[] hb(String s) {
        if ((s.length() & 1) != 0) throw new NumberFormatException("hex string length " + s.length() + " is odd");
        byte[] o = new byte[s.length() / 2];
        for (int x = 0; x < o.length; x++) o[x] = (byte) Integer.parseInt(s.substring(2 * x, 2 * x + 2), 16);
        return o;
    }

    /**
     * Compares an expected value with a computed value for the self test.
     * @param nm the name of the value
     * @param x the expected value
     * @param y the computed value
     * @throws IllegalStateException when the values differ, with both values in the message
     */
    static void eq(String nm, String x, String y) {
        if (!x.equals(y)) throw new IllegalStateException(nm + " mismatch, expected " + x + ", got " + y);
    }

    /**
     * Writes one ASN.1 DER value as a tag, a minimal length and the body.
     * @param t the tag byte
     * @param b the body bytes
     * @return the encoded value
     * @throws IllegalStateException when the body holds 2^24 bytes or more
     */
    static byte[] der(int t, byte[] b) {
        Wr w = new Wr().u8(t);
        int n = b.length;
        if (n < 0x80) w.u8(n);
        else if (n < 0x100) w.u8(0x81).u8(n);
        else if (n < 0x10000) w.u8(0x82).u16(n);
        else if (n < 0x1000000) w.u8(0x83).u8(n >>> 16).u16(n);
        else throw new IllegalStateException("DER body of " + n + " bytes exceeds the length range");
        return w.raw(b).b();
    }

    /**
     * Writes an ASN.1 DER SEQUENCE over the parts in order.
     * @param p the members, each already encoded
     * @return the encoded SEQUENCE
     */
    static byte[] dsq(byte[]... p) {
        Wr w = new Wr();
        for (byte[] x : p) w.raw(x);
        return der(0x30, w.b());
    }

    /**
     * Writes an ASN.1 DER INTEGER.
     * @param v the value
     * @return the encoded INTEGER in minimal two's complement form
     */
    static byte[] din(long v) {
        return der(0x02, BigInteger.valueOf(v).toByteArray());
    }

    /**
     * Writes an ASN.1 DER UTCTime in the YYMMDDHHMMSSZ form.
     * UTCTime holds two year digits, so the caller keeps the year inside 1950 to 2049.
     * @param s the time in seconds since the epoch
     * @return the encoded UTCTime
     */
    static byte[] dtm(long s) {
        SimpleDateFormat f = new SimpleDateFormat("yyMMddHHmmss", Locale.US);
        f.setTimeZone(TimeZone.getTimeZone("UTC"));
        return der(0x17, u(f.format(new Date(s * 1000)) + "Z"));
    }

    /**
     * Writes an X.500 Name holding one relative distinguished name with a common name.
     * The attribute type is id-at-commonName, OID 2.5.4.3, and the value is a PrintableString.
     * @param cn the common name
     * @return the encoded Name
     */
    static byte[] x5n(String cn) {
        return dsq(der(0x31, dsq(der(0x06, new byte[]{0x55, 0x04, 0x03}), der(0x13, u(cn)))));
    }

    /**
     * Writes a GeneralNames holding one uniformResourceIdentifier.
     * That choice is context tag 6, so the member reads 0x86 with the URI as its body.
     * @param uri the URI
     * @return the encoded GeneralNames
     */
    static byte[] gnm(String uri) {
        return dsq(der(0x86, u(uri)));
    }

    /**
     * Builds the TbsParticipantInfo the KdsCertificate service signs over.
     * The five members run in the order bs3/ddrb.smali method g adds them.
     * @param rid the local registration id, which becomes the subject common name
     * @param vid the vendor id
     * @param nb the not_before time in seconds since the epoch
     * @param na the not_after time in seconds since the epoch
     * @param spk the X.509 SubjectPublicKeyInfo of the key being certified
     * @param tel the msisdn, which becomes a tel URI in the subject alternative name
     * @return the encoded TbsParticipantInfo
     */
    static byte[] tpi(String rid, long vid, long nb, long na, byte[] spk, String tel) {
        return dsq(x5n(rid), din(vid), dsq(dtm(nb), dtm(na)), spk, gnm("tel:" + tel));
    }

    /**
     * Writes the TLS presentation language with the RFC 9420 varint vector prefix.
     */
    static final class Wr {
        final ByteArrayOutputStream bo = new ByteArrayOutputStream();

        /**
         * Writes one byte.
         * @param v the value, where just the low 8 bits count
         * @return this writer
         */
        Wr u8(int v) {
            bo.write(v);
            return this;
        }

        /**
         * Writes a big-endian uint16.
         * @param v the value, where just the low 16 bits count
         * @return this writer
         */
        Wr u16(int v) {
            return u8(v >>> 8).u8(v);
        }

        /**
         * Writes a big-endian uint32.
         * @param v the value, where just the low 32 bits count
         * @return this writer
         */
        Wr u32(long v) {
            return u16((int) (v >>> 16)).u16((int) v);
        }

        /**
         * Writes a big-endian uint64.
         * @param v the value
         * @return this writer
         */
        Wr u64(long v) {
            return u32(v >>> 32).u32(v);
        }

        /**
         * Writes bytes with no prefix.
         * @param d the bytes
         * @return this writer
         */
        Wr raw(byte[] d) {
            bo.write(d, 0, d.length);
            return this;
        }

        /**
         * Writes an opaque vector with a minimal 1, 2 or 4 byte varint length.
         * @param d the bytes
         * @return this writer
         * @throws IllegalStateException when d holds 2^30 bytes or more
         */
        Wr v(byte[] d) {
            int n = d.length;
            if (n < 0x40) u8(n);
            else if (n < 0x4000) u16(0x4000 | n);
            else if (n < 0x40000000) u32(0x80000000L | n);
            else throw new IllegalStateException("vector of " + n + " bytes exceeds the varint range");
            return raw(d);
        }

        /**
         * Returns the bytes written so far.
         * @return a copy of the buffer
         */
        byte[] b() {
            return bo.toByteArray();
        }
    }

    /**
     * Reads the TLS presentation language with the RFC 9420 varint vector prefix.
     */
    static final class Rd {
        final byte[] b;
        int p;

        /**
         * Starts a reader at the first byte.
         * @param b the input
         */
        Rd(byte[] b) {
            this.b = b;
        }

        /**
         * Reads bytes with no prefix.
         * @param n the count
         * @return n bytes
         * @throws IOException when fewer than n bytes remain
         */
        byte[] raw(int n) throws IOException {
            if (n > b.length - p) throw new IOException("input truncated at byte " + p + ", need " + n);
            byte[] o = Arrays.copyOfRange(b, p, p + n);
            p += n;
            return o;
        }

        /**
         * Reads one byte.
         * @return the value
         * @throws IOException when the input ends
         */
        int u8() throws IOException {
            return raw(1)[0] & 0xff;
        }

        /**
         * Reads a big-endian uint16.
         * @return the value
         * @throws IOException when the input ends
         */
        int u16() throws IOException {
            return u8() << 8 | u8();
        }

        /**
         * Reads a big-endian uint32.
         * @return the value
         * @throws IOException when the input ends
         */
        long u32() throws IOException {
            return (long) u16() << 16 | u16();
        }

        /**
         * Reads a big-endian uint64.
         * @return the value, which a caller must treat as unsigned
         * @throws IOException when the input ends
         */
        long u64() throws IOException {
            return u32() << 32 | u32();
        }

        /**
         * Reads a varint vector length.
         * @return the length
         * @throws IOException when the prefix is 0b11 or the encoding is not minimal
         */
        int vl() throws IOException {
            int f = u8(), pf = f >>> 6, n = f & 0x3f;
            if (pf == 3) throw new IOException("varint prefix 0b11 at byte " + (p - 1) + " is invalid");
            for (int x = 1; x < 1 << pf; x++) n = n << 8 | u8();
            if (pf > 0 && n < (pf == 1 ? 0x40 : 0x4000)) throw new IOException("varint " + n + " at byte " + p + " is not minimal");
            return n;
        }

        /**
         * Reads an opaque vector.
         * @return the content
         * @throws IOException when the length is invalid or overruns the input
         */
        byte[] v() throws IOException {
            return raw(vl());
        }

        /**
         * Reads a vector and returns a reader over its content.
         * @return the reader
         * @throws IOException when the length is invalid or overruns the input
         */
        Rd sub() throws IOException {
            return new Rd(v());
        }

        /**
         * Reads a vector of unsigned integers.
         * @param w the width of each integer, 2 or 4
         * @return the values
         * @throws IOException when the vector does not parse or its length is not a multiple of w
         */
        long[] ls(int w) throws IOException {
            Rd c = sub();
            long[] o = new long[c.b.length / w];
            for (int x = 0; x < o.length; x++) o[x] = w == 2 ? c.u16() : c.u32();
            c.fin("integer list");
            return o;
        }

        /**
         * Reads the presence byte of an optional value.
         * @param nm the name of the value for error messages
         * @return true when the value follows
         * @throws IOException when the byte is not 0 or 1
         */
        boolean opt(String nm) throws IOException {
            int f = u8();
            if (f > 1) throw new IOException(nm + " optional flag " + f + " is invalid");
            return f == 1;
        }

        /**
         * Tells if the reader is at the end.
         * @return true when no bytes remain
         */
        boolean end() {
            return p == b.length;
        }

        /**
         * Reads all remaining bytes.
         * @return the bytes
         */
        byte[] rest() {
            byte[] o = Arrays.copyOfRange(b, p, b.length);
            p = b.length;
            return o;
        }

        /**
         * Checks that the reader is at the end.
         * @param nm the name of the structure for error messages
         * @throws IOException when bytes remain
         */
        void fin(String nm) throws IOException {
            if (p != b.length) throw new IOException(nm + " has " + (b.length - p) + " trailing bytes");
        }
    }

    /**
     * A LeafNode. crt holds the x509 chain, or null for a basic credential.
     * cap holds versions, suites, extensions, proposals and credentials.
     */
    static final class Ln {
        byte[] ek;
        byte[] vk;
        byte[] id;
        byte[][] crt;
        long[][] cap;
        int src;
        long nb;
        long na;
        byte[] ph;
        byte[] ext;
        byte[] sg;
    }

    /**
     * A KeyPackage, with its raw bytes and, for our package, its private keys.
     */
    static final class Kp {
        byte[] ik;
        Ln ln;
        byte[] ext;
        byte[] sg;
        byte[] raw;
        byte[] isk;
        byte[] esk;
        byte[] ssk;
        boolean last;
    }

    /**
     * The state of one member in a two-member group.
     * ks holds the six epoch secrets in the order of LB.
     * rs and rg hold the application ratchet secret and the next generation of each leaf.
     * skp holds the keys of skipped generations.
     */
    static final class Gs {
        final byte[] gid;
        final byte[] gce;
        final int me;
        final byte[] ssk;
        long ep;
        byte[] th;
        byte[] cth;
        Ln[] lv;
        byte[][] ks;
        byte[] tag;
        byte[] ith;
        byte[][] rs;
        long[] rg;
        Map<String, byte[][]> skp;

        /**
         * Holds the values that stay the same across epochs.
         * @param gid the group id
         * @param gce the content of the GroupContext extension list
         * @param me our leaf index
         * @param ssk our P-256 private key
         */
        Gs(byte[] gid, byte[] gce, int me, byte[] ssk) {
            this.gid = gid;
            this.gce = gce;
            this.me = me;
            this.ssk = ssk;
        }

        /**
         * Enters an epoch and derives its secrets, the confirmation_tag, the interim_transcript_hash and the ratchets.
         * @param ep the epoch
         * @param th the tree hash
         * @param cth the confirmed_transcript_hash
         * @param lv the leaves, one or two
         * @param es the epoch secret
         * @throws GeneralSecurityException when HMAC-SHA256 or SHA-256 is missing
         */
        void eps(long ep, byte[] th, byte[] cth, Ln[] lv, byte[] es) throws GeneralSecurityException {
            byte[][] k = new byte[LB.length][];
            for (int x = 0; x < k.length; x++) k[x] = dsc(es, LB[x]);
            byte[] t = mac(k[3], cth);
            byte[] h = sha(new Wr().raw(cth).v(t).b());
            byte[][] r = new byte[lv.length][];
            for (int x = 0; x < lv.length; x++) {
                byte[] n = lv.length == 1 ? k[1] : xwl(k[1], "tree", u(x == 0 ? "left" : "right"), 32);
                r[x] = xwl(n, "application", E0, 32);
            }
            this.ep = ep;
            this.th = th;
            this.cth = cth;
            this.lv = lv;
            ks = k;
            tag = t;
            ith = h;
            rs = r;
            rg = new long[lv.length];
            skp = new HashMap<>();
        }

        /**
         * Serializes the GroupContext of the current epoch.
         * @return the encoded GroupContext
         */
        byte[] gc() {
            return gcx(gid, ep, th, cth, gce);
        }
    }
}
