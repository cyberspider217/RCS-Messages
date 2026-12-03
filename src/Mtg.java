// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 oddbyte
package dev.oddbyte.jivingjibe;

import android.content.Context;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.UUID;

/**
 * Starts a 1:1 MLS group from this line and sends message/mls into it in the form Bugle uses.
 * Target: new file Mtg.java beside MlsIn.java. The group state lives in the MlsIn.CHAT row of
 * the line, so MlsIn.ctl and MlsIn.app read the answers of the peer with no change.
 */
final class Mtg {
    private static final int GINF = 10, TADD = 11, MADD = 13;

    /** Holds one new group: the state after the accept and the CreateMlsConversation fields. */
    static final class Plan {
        final byte[] stat, gpid, wlcm, ginf, tree, eaut;

        /**
         * Holds the values.
         * @param stat the line state after op 4 and op 10, with the group at epoch 1
         * @param gpid the group id, UUID text in UTF-8
         * @param wlcm the Welcome MLSMessage
         * @param ginf the GroupInfo MLSMessage of epoch 1
         * @param tree the ratchet tree of epoch 1
         * @param eaut the epoch authenticator of epoch 1
         */
        Plan(byte[] stat, byte[] gpid, byte[] wlcm, byte[] ginf, byte[] tree, byte[] eaut) {
            this.stat = stat;
            this.gpid = gpid;
            this.wlcm = wlcm;
            this.ginf = ginf;
            this.tree = tree;
            this.eaut = eaut;
        }
    }

    /** Holds one sealed message/mls send: the entry id, the content part and the request body. */
    static final class Snd {
        final String msid;
        final byte[] part, body;

        /**
         * Holds the values.
         * @param msid the entry id, which the AAD also names
         * @param part the Lgrcd content part of entry field 12
         * @param body the SendMessage request
         */
        Snd(String msid, byte[] part, byte[] body) {
            this.msid = msid;
            this.part = part;
            this.body = body;
        }
    }

    /**
     * Builds a new group with the peer at the given Era-ID and group id.
     * @param lin  the line inputs
     * @param stat the current line state
     * @param peer the peer number in E.164
     * @param kpms the claimed KeyPackage MLSMessages of the peer, in KDS order
     * @param era  the Era-ID
     * @param gtxt the group id, UUID text in UTF-8
     * @return the plan, with the state after the accept
     * @throws IOException              when no package came, an output has the wrong framing, or the roster check fails
     * @throws GeneralSecurityException when a roster certificate does not parse
     * @throws IllegalStateException    when the native engine refuses an input, with its text
     */
    static Plan make(MlsIn.Lin lin, byte[] stat, String[] peers, List<byte[]> kpms, long era, byte[] gtxt) throws IOException, GeneralSecurityException {
        if (kpms.isEmpty()) throw new IOException("KDS gave no KeyPackage for " + String.join(", ", peers));
        byte[][] grp = MlsNative.exe(MlsNative.GRP, inpt(lin, stat, Mls.u32b(era), gtxt));
        if (grp.length != 4) throw new IOException("MLS create output framing is invalid");
        byte[] gpid = grp[1];
        boolean one = kpms.size() == 1;
        byte[][] add = one
                ? MlsNative.exe(TADD, inpt(lin, grp[0], gpid, kpms.get(0), new byte[0]))
                : MlsNative.exe(MADD, inpt(lin, grp[0], gpid, MlsNative.pack(kpms.toArray(new byte[0][])), new byte[0]));
        if (add.length != (one ? 7 : 6)) throw new IOException("MLS add output framing is invalid");
        byte[][] wels = MlsNative.unpack(add[2]);
        if (wels.length != 1) throw new IOException("MLS add gave " + wels.length + " Welcome messages");
        byte[][] acc = MlsNative.exe(MlsNative.ACC, inpt(lin, add[0], gpid));
        if (acc.length != 4) throw new IOException("MLS accept output framing is invalid");
        check(lin, acc[3], peers, kpms.size());
        byte[][] info = MlsNative.exe(GINF, inpt(lin, acc[0], gpid));
        if (info.length != 5) throw new IOException("MLS GroupInfo output framing is invalid");
        return new Plan(info[0], gpid, wels[0], info[1], add[3], acc[2]);
    }

    /**
     * Makes a fresh 1:1 group id.
     * @return a random dashed UUID as UTF-8 text
     */
    static byte[] ngid() {
        return UUID.randomUUID().toString().getBytes(StandardCharsets.UTF_8);
    }

    /**
     * Reads the group id from a GetMlsGroupInfo answer.
     * @param gres the unframed Lgqeq answer
     * @return the group id from the GroupContext of the GroupInfo in Lgqeq f4 Lgqes f1
     * @throws IOException when the answer has no GroupInfo / the GroupInfo isn't an mls10 group_info MLSMessage
     */
    private static byte[] gtid(byte[] gres) throws IOException {
        byte[] gqes = Tgm.fld(gres, 4);
        byte[] ginf = gqes == null ? null : Tgm.fld(gqes, 1);
        if (ginf == null) throw new IOException("answer from GetMlsGroupInfo has no GroupInfo");
        Mls.Rd rdr = new Mls.Rd(ginf);
        if (rdr.u16() != 1 || rdr.u16() != 4) throw new IOException("answer from GetMlsGroupInfo has an invalid GroupInfo");
        rdr.u16();
        rdr.u16();
        return rdr.v();
    }

    /**
     * Builds the CreateMlsConversation request of bs6/dbyq.smali 213-743: the peer phone Lgqvh,
     * and Lgqdy {1 id, 2 Lgqea {2 Lgqfb {2 Welcome, 3 GroupInfo, 4 epoch authenticator, 5 tree}}}
     * with no commit in Lgqfb field 1.
     * @param kdsc the KDS client of the line, for the RCS header
     * @param tokn the RCS-scope token
     * @param peer the peer number in E.164
     * @param msid the Lgqdy id, made by RcsMls.mxid
     * @param plan the plan from make
     * @return the Lgqeg bytes
     */
    static byte[] body(Tgm kdsc, byte[] tokn, String to, String msid, Plan plan) {
        return kdsc.cmc(tokn, to, msid, Tgm.gfb(new byte[0], plan.wlcm, plan.ginf, plan.eaut, plan.tree));
    }

    /**
     * Builds the content part of a message/mls entry in the order Bugle sends it: the part, then
     * the Epoch-Authenticator header, then the Era-ID header. It carries no IMDN header.
     * @param ctxt the PrivateMessage MLSMessage
     * @param era the Era-ID
     * @param eaut the epoch authenticator of the epoch that encrypts
     * @return the Lgrcd bytes for entry field 12
     */
    static byte[] part(byte[] ctxt, long era, byte[] eaut) {
        return Tgm.grch(Tgm.grcc(MlsWire.MT, ctxt),
                Tgm.grca(MlsWire.NS, "Epoch-Authenticator", Base64.getEncoder().encodeToString(eaut)),
                Tgm.grca(MlsWire.NS, "Era-ID", Long.toString(era)));
    }

    /**
     * Reads the cached mls-kds tag value of each peer, the KDS hint Bugle puts in a claim (bs6/ddlr.smali L1700).
     * @param dbh   app database
     * @param peers the peer numbers in E.164
     * @return the hint of each peer, in the order of {@code peers}
     * @throws IOException when a peer has no cached hint / a hint that isn't a number
     */
    static int[] khs(Db dbh, String[] peers) throws IOException {
        int[] o4 = new int[peers.length];
        for (int n4 = 0; n4 < peers.length; n4++) {
            String h4 = dbh.gv("kh:" + Db.ckey(peers[n4]));
            if (!h4.matches("[0-9]{1,9}")) throw new IOException(peers[n4] + " has an invalid mls-kds tag: '" + h4 + "'");
            o4[n4] = Integer.parseInt(h4);
        }
        return o4;
    }

    /**
     * Makes a 1:1 MLS group with the peer and posts CreateMlsConversation for it to the Mls service on {@code host}.
     * @param lin  the line inputs
     * @param dbh  app database
     * @param kdsc the KDS client of the line, with its API key
     * @param tokn the RCS-scope token
     * @param peer the peer number in E.164
     * @param host the Tachyon host of the line
     * @return the plan of the new group
     * @throws IOException              when a call fails, a check fails, or the store write fails
     * @throws GeneralSecurityException when a certificate or the store fails
     * @throws IllegalStateException    when the native engine refuses an input
     */
    static Plan start(MlsIn.Lin lin, Db dbh, Tgm kdsc, byte[] tokn, String to, String[] peers, String host) throws IOException, GeneralSecurityException {
        Http.Rsp gmir = Tgm.hpost(host, Tgm.MLS, "GetMlsGroupInfo", kdsc.gmib(tokn, to));
        long era;
        byte[] gtxt;
        if (gmir.code == 200 && Tgm.gst(gmir) == 5) {
            era = 1;
            gtxt = to.matches("[0-9a-f]{32}") ? to.getBytes(StandardCharsets.UTF_8) : ngid();
        } else {
            byte[] gres = Tgm.pay(gmir, "GetMlsGroupInfo");
            era = Tgm.gera(gres) + 1;
            gtxt = gtid(gres);
        }
        List<byte[]> kpms = Tgm.ckps(kdsc.krpc("ClaimKeyPackages", kdsc.ckp(tokn, khs(dbh, peers), peers)));
        String msid = RcsMls.mxid(UUID.randomUUID());
        synchronized (MlsIn.lk(lin.line)) {
            MlsChatStore.Snapshot snap = lin.stor.load(lin.line, MlsIn.CHAT);
            Plan plan = make(lin, snap.state(), peers, kpms, era, gtxt);
            Tgm.pay(Tgm.hpost(host, Tgm.MLS, "CreateMlsConversation", body(kdsc, tokn, to, msid, plan)), "CreateMlsConversation");
            lin.stor.advance(lin.line, MlsIn.CHAT, snap.revision(), plan.stat);
            dbh.sv("mx:" + lin.line + ":c:" + msid, "1");
            return plan;
        }
    }

    /**
     * Encrypts one text for a group and commits the new state with the part to the outbox.
     * The AAD is the Bugle form of RcsMls.encodeAad with the entry id and the Era-ID of the group.
     * @param lin the line inputs
     * @param tokn the RCS-scope token
     * @param peer the peer number in E.164
     * @param gpid the group id
     * @param text the text
     * @return the sealed send
     * @throws IOException when an output has the wrong framing, the group has no Era-ID, or the store write fails
     * @throws GeneralSecurityException when the store fails
     * @throws IllegalStateException when the native engine refuses an input
     */
    static Snd seal(MlsIn.Lin lin, byte[] tokn, String peer, byte[] gpid, String text) throws IOException, GeneralSecurityException {
        String msid = RcsMls.mxid(UUID.randomUUID());
        synchronized (MlsIn.lk(lin.line)) {
            MlsChatStore.Snapshot snap = lin.stor.load(lin.line, MlsIn.CHAT);
            byte[][] stas = MlsNative.exe(MlsNative.STA, inpt(lin, snap.state(), gpid));
            if (stas.length != 5) throw new IOException("MLS status output framing is invalid");
            byte[][] ctls = MlsNative.exe(MlsNative.GCT, inpt(lin, stas[0], gpid));
            if (ctls.length != 3 || ctls[1].length != 4) throw new IOException("MLS group lacks its Era-ID extension");
            long era = rdu32(ctls[1]);
            byte[][] encs = MlsNative.exe(MlsNative.ENC, inpt(lin, ctls[0], gpid, RcsMls.encodeAad(msid, era),
                    RcsMls.encodeApp(rdu32(stas[3]), text)));
            if (encs.length != 6 || !Arrays.equals(encs[3], stas[3])) throw new IOException("MLS key generation differs from the status");
            byte[] part = part(encs[1], era, encs[5]);
            byte[] body = new Tgm(Tgm.jms(lin.line), "", lin.line, true).mbody(peer, msid, part, tokn);
            lin.stor.send(lin.line, MlsIn.CHAT, snap.revision(), encs[0], msid.getBytes(StandardCharsets.UTF_8), part);
            return new Snd(msid, part, body);
        }
    }

    /**
     * Checks whether a group carries the end_mls extension.
     * @param lin  the line inputs
     * @param gpid the group id
     * @return true when the group ended MLS
     * @throws IOException              when the native output framing is invalid
     * @throws GeneralSecurityException when the store fails
     * @throws IllegalStateException    when the native engine refuses an input
     */
    static boolean over(MlsIn.Lin lin, byte[] gpid) throws IOException, GeneralSecurityException {
        synchronized (MlsIn.lk(lin.line)) {
            byte[][] ctls = MlsNative.exe(MlsNative.GCT, inpt(lin, lin.stor.load(lin.line, MlsIn.CHAT).state(), gpid));
            if (ctls.length != 3 || ctls[2].length != 1) throw new IOException("MLS group controls framing is invalid");
            return ctls[2][0] != 0;
        }
    }

    /**
     * Marks one sent message as acknowledged in the outbox.
     * @param lin the line inputs
     * @param msid the entry id
     * @throws IOException when the id is not pending, or the store write fails
     * @throws GeneralSecurityException when the store fails
     */
    static void done(MlsIn.Lin lin, String msid) throws IOException, GeneralSecurityException {
        synchronized (MlsIn.lk(lin.line)) {
            lin.stor.ack(lin.line, MlsIn.CHAT, lin.stor.load(lin.line, MlsIn.CHAT).revision(), msid.getBytes(StandardCharsets.UTF_8));
        }
    }

    /**
     * Seals one text, posts SendMessage to the Tachygram host of the line and marks the send done after gRPC status 0.
     * A failed post leaves the part in the outbox.
     * @param lin the line inputs
     * @param tokn the RCS-scope token
     * @param peer the peer number in E.164
     * @param gpid the group id
     * @param text the text
     * @return the entry id
     * @throws IOException when the seal, the post or the ack fails, with the server text
     * @throws GeneralSecurityException when the store fails
     * @throws IllegalStateException when the native engine refuses an input
     */
    static String send(MlsIn.Lin lin, byte[] tokn, String peer, byte[] gpid, String text) throws IOException, GeneralSecurityException {
        Snd snd = seal(lin, tokn, peer, gpid, text);
        Tgm.pay(Tgm.jpost(lin.line, Tgm.MSG, "SendMessage", snd.body), "SendMessage");
        done(lin, snd.msid);
        return snd.msid;
    }

    /**
     * Runs the Advanced screen action mlsgo: makes a group with the peer when Db holds none for
     * the pair, then sends the check text 69616D6E657264 into it. Db key "mg:" + line + ":" + peer
     * holds the group id text.
     * @param cntx app context
     * @param kdsc the KDS client of the line, with its API key
     * @param tokn the RCS-scope token
     * @param line the line in E.164
     * @param peer the peer number in E.164
     * @return one line for the result box
     * @throws IOException when a step fails, with its text
     * @throws GeneralSecurityException when a key or the store fails
     * @throws IllegalStateException when the native engine refuses an input
     */
    static String trial(Context cntx, Tgm kdsc, byte[] tokn, String line, String peer) throws IOException, GeneralSecurityException {
        Db dbh = new Db(cntx);
        try {
            boolean had = !dbh.gv("mg:" + line + ":" + peer).isEmpty();
            String gtxt = grp(cntx, dbh, kdsc, tokn, line, peer, new String[]{peer});
            String made = had ? "" : "Made MLS group " + gtxt + ". ";
            return made + "Sent message/mls " + send(MlsIn.open(cntx, line), tokn, peer, gtxt.getBytes(StandardCharsets.UTF_8), "69616D6E657264");
        } finally {
            dbh.close();
        }
    }

    /**
     * Gets the 1:1 MLS group id for a line and a peer, making the group when Db holds none for the pair.
     * @param cntx app context
     * @param dbh  app database
     * @param kdsc the KDS client of the line, with its API key
     * @param tokn the RCS-scope token
     * @param line the line in E.164
     * @param peer the peer number in E.164
     * @return the group id text
     * @throws IOException              when the line has no MLS cert, a call fails, or a check fails
     * @throws GeneralSecurityException when a key or the store fails
     * @throws IllegalStateException    when the native engine refuses an input
     */
    static String grp(Context cntx, Db dbh, Tgm kdsc, byte[] tokn, String line, String to, String[] peers) throws IOException, GeneralSecurityException {
        String gkey = "mg:" + line + ":" + to;
        String gtxt = dbh.gv(gkey);
        if (!gtxt.isEmpty()) return gtxt;
        String host = Tgm.bare(cntx.getSharedPreferences(Cid.PRF, 0).getString("acs_imh_" + line, RcsClient.RGD));
        gtxt = new String(start(MlsIn.open(cntx, line), dbh, kdsc, tokn, to, peers, host).gpid, StandardCharsets.UTF_8);
        dbh.sv(gkey, gtxt);
        return gtxt;
    }

    /**
     * Checks the roster after the accept: this line once, and each other member with a leaf that
     * names tel: and the peer number, with the roster key equal to the leaf key.
     * @param lin the line inputs
     * @param rost the packed roster from op 4
     * @param peer the peer number in E.164
     * @param devs the count of added KeyPackages
     * @throws IOException when the count, the framing, a key or a number differs
     * @throws GeneralSecurityException when a certificate does not parse
     */
    private static void check(MlsIn.Lin lin, byte[] rost, String[] peers, int devs) throws IOException, GeneralSecurityException {
        byte[][] rows = MlsNative.unpack(rost);
        if (rows.length != devs + 1) throw new IOException("MLS group holds " + rows.length + " members, not " + (devs + 1));
        int self = 0;
        int[] hits = new int[peers.length];
        for (byte[] row : rows) {
            byte[][] flds = MlsNative.unpack(row);
            if (flds.length != 3 || flds[0].length != 4) throw new IOException("MLS roster member framing is invalid");
            byte[][] chan = MlsNative.unpack(flds[1]);
            if (chan.length == 0) throw new IOException("MLS roster member has no certificate chain");
            X509Certificate leaf = (X509Certificate) CertificateFactory.getInstance("X.509")
                    .generateCertificate(new ByteArrayInputStream(chan[0]));
            if (!Arrays.equals(leaf.getPublicKey().getEncoded(), flds[2])) throw new IOException("MLS roster key differs from its certificate");
            if (Arrays.equals(chan[0], lin.chain[0])) {
                self++;
                continue;
            }
            int at = -1;
            for (int n4 = 0; n4 < peers.length && at < 0; n4++) if (MlsIn.tels(leaf, peers[n4])) at = n4;
            if (at < 0) throw new IOException("MLS KeyPackage certificate does not name tel:" + String.join(" or tel:", peers));
            hits[at]++;
        }
        if (self != 1) throw new IOException("MLS group holds this line " + self + " times");
        for (int n4 = 0; n4 < peers.length; n4++) if (hits[n4] == 0) throw new IOException("KDS gave no KeyPackage for " + peers[n4]);
    }

    /**
     * Builds the native input: the five common fields, then the operation fields.
     * @param lin the line inputs
     * @param stat the state
     * @param tail the operation fields
     * @return the input fields
     * @throws IOException when a field does not pack
     */
    private static byte[][] inpt(MlsIn.Lin lin, byte[] stat, byte[]... tail) throws IOException {
        byte[][] head = {stat, MlsNative.pack(lin.chain), lin.skey, MlsNative.pack(lin.roots),
                MlsNative.u64(System.currentTimeMillis() / 1000)};
        byte[][] outs = Arrays.copyOf(head, head.length + tail.length);
        System.arraycopy(tail, 0, outs, head.length, tail.length);
        return outs;
    }

    /**
     * Reads one exact big-endian u32.
     * @param data four bytes
     * @return the value
     * @throws IOException when the length is not four
     */
    private static long rdu32(byte[] data) throws IOException {
        Mls.Rd rdr = new Mls.Rd(data);
        long val = rdr.u32();
        rdr.fin("MLS u32 field");
        return val;
    }
}
