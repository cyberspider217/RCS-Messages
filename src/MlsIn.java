// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 oddbyte
package dev.oddbyte.jivingjibe;

import android.content.Context;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.cert.CertificateFactory;
import java.security.cert.CertificateParsingException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collection;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Receives the MLS traffic of Google Messages for one line. A type 47 control message of kind 2
 * joins a group from its Welcome or applies its commit. A message/mls part decrypts to one text
 * row. All groups of a line share one native state in MlsChatStore under the chat key CHAT.
 */
final class MlsIn {
    static final String CHAT = "tachyon";
    static final String GONE = "MLS package reference is not stored for this line";
    private static final ConcurrentHashMap<String, Object> LK = new ConcurrentHashMap<>();

    /**
     * Gets the lock for the MLS state of a line.
     * @param line the line in E.164
     * @return the lock object, the same for every call with that line
     */
    static Object lk(String line) {
        return LK.computeIfAbsent(line, k4 -> new Object());
    }

    /** Blocks construction. */
    private MlsIn() {}

    /** Finds a stored KeyPackage of one line by its KeyPackageRef. */
    interface Kps {
        /**
         * Loads one KeyPackage with its private keys.
         * @param kref the KeyPackageRef
         * @return the KeyPackage, with its parsed leaf node
         * @throws IOException when the stored bytes do not parse
         * @throws GeneralSecurityException when decryption or a package check fails
         * @throws IllegalStateException with the text GONE when the line holds no such package
         */
        Mls.Kp get(byte[] kref) throws IOException, GeneralSecurityException;
    }

    /** Takes the key values and the rows that a receive writes. The methods match Db. */
    interface Snk {
        /**
         * Reads one key value.
         * @param kvid the key
         * @return the value, or an empty string when the key is absent
         */
        String gv(String kvid);

        /**
         * Writes one key value and replaces an earlier value.
         * @param kvid the key
         * @param kval the value
         */
        void sv(String kvid, String kval);

        /**
         * Finds or makes one thread.
         * @param addr a number in E.164 for a one to one thread, or a group id
         * @param isgp 1 for a group thread, else 0
         * @return the thread id
         */
        long tid(String addr, int isgp);

        /**
         * Stores one inbound MLS row once.
         * @param thid the thread id
         * @param line the line in E.164
         * @param msid the CPIM Message-ID
         * @param from the sender in E.164
         * @param text the message text
         * @throws IllegalStateException when the id names a stored row with other content
         */
        void mrow(long thid, String line, String msid, String from, String text);
    }

    /** Sends the sink calls to the app database. */
    private static final class Dbs implements Snk {
        private final Context cx;
        private final Db dbh;
        private final int sb;

        /**
         * Wraps the database.
         * @param cx  app context, for the notification
         * @param dbh the open app database
         * @param sb  the subscription that got the message, or a value below zero when none is known
         */
        Dbs(Context cx, Db dbh, int sb) {
            this.cx = cx;
            this.dbh = dbh;
            this.sb = sb;
        }

        /**
         * Reads one key value from Db.
         * @param kvid the key
         * @return the value, or an empty string when the key is absent
         */
        @Override
        public String gv(String kvid) {
            return dbh.gv(kvid);
        }

        /**
         * Writes one key value to Db.
         * @param kvid the key
         * @param kval the value
         */
        @Override
        public void sv(String kvid, String kval) {
            dbh.sv(kvid, kval);
        }

        /**
         * Finds or makes a provider thread in Db.
         * @param addr a number in E.164 or a group id
         * @param isgp 1 for a group thread, else 0
         * @return the provider thread id
         */
        @Override
        public long tid(String addr, int isgp) {
            return dbh.tid(addr, isgp);
        }

        /**
         * Lands an inbound MLS row in the telephony provider and posts its notification.
         * @param thid the provider thread id
         * @param line the line in E.164
         * @param msid the CPIM Message-ID
         * @param from the sender in E.164
         * @param text the message text
         * @throws IllegalStateException when the provider refuses the row
         * @throws SecurityException     when READ_CONTACTS isn't granted
         */
        @Override
        public void mrow(long thid, String line, String msid, String from, String text) {
            if (!dbh.gv("x:" + msid).isEmpty()) return;
            if (dbh.grp(thid) && RcsClient.own(cx, from)) {
                RcsClient.p("mls in: " + msid + " in thread " + thid + " from own line " + from + ", not stored");
                return;
            }
            text = RcsClient.utx(text.getBytes(StandardCharsets.UTF_8), "mls " + msid);
            String gi = RcsClient.gidt(dbh, thid);
            if (!gi.isEmpty()) dbh.gadd(gi, false, from, line);
            long ts = System.currentTimeMillis();
            if (sb >= 0) dbh.ssb(thid, sb);
            dbh.lnk(msid, dbh.add(thid, 0, text, ts, Db.WMLS, 0, null, null, from));
            Notify.message(cx, thid, from, text.isEmpty() ? Chat.NOSHOW : text, ts, msid);
        }
    }

    /** Holds the MLS inputs of one line. */
    static final class Lin {
        final String line;
        final MlsChatStore stor;
        final byte[][] chain;
        final byte[] skey;
        final byte[][] roots;
        final Kps kpst;

        /**
         * Holds the inputs.
         * @param line the line in E.164
         * @param stor the encrypted chat store
         * @param chain the leaf-first X.509 chain of the line
         * @param skey the PKCS8 leaf signing key
         * @param roots the trusted root certificates
         * @param kpst the KeyPackage lookup of the line
         */
        Lin(String line, MlsChatStore stor, byte[][] chain, byte[] skey, byte[][] roots, Kps kpst) {
            this.line = line;
            this.stor = stor;
            this.chain = chain;
            this.skey = skey;
            this.roots = roots;
            this.kpst = kpst;
        }
    }

    /**
     * Reads the line inputs from the app stores.
     * @param cx app context
     * @param line the line in E.164
     * @return the line inputs
     * @throws IOException when the line has no cached chain, or the store directory fails
     * @throws GeneralSecurityException when the signing key or the store key fails
     * @throws IllegalArgumentException when a chain line is not Base64
     */
    static Lin open(Context cx, String line) throws IOException, GeneralSecurityException {
        String text = cx.getSharedPreferences(Cid.PRF, 0).getString(Tgm.ck("mls_chain", line, Tgm.APP), "").trim();
        if (text.isEmpty()) throw new IOException("No cached MLS certificate for line " + line);
        String[] rows = text.split("\n");
        byte[][] chain = new byte[rows.length][];
        for (int n4 = 0; n4 < rows.length; n4++) chain[n4] = Base64.getDecoder().decode(rows[n4]);
        return new Lin(line, MlsChatStore.open(cx), chain, new Cid(cx).msk(line).getEncoded(), RcsRoots.der(),
                kref -> MlsStore.load(cx, line, kref));
    }

    /**
     * Handles one type 47 control message for the line of g4. A set drop reason gets an ack, as
     * Bugle drops it. A kind other than 2 stays on the server. A failure logs and stays on the server.
     * @param cx app context
     * @param db app database
     * @param g4 the Tachyon client of the line
     * @param smsg the parsed control message
     * @param sb   the subscription that got the message, or a value below zero when none is known
     * @return the inbox id to ack, or null to leave the message on the server
     */
    static String ctl(Context cx, Db db, Tgm g4, Smc smsg, int sb) {
        synchronized (lk(g4.msis())) {
            return ctl0(cx, db, g4, smsg, sb);
        }
    }

    /**
     * Handles a type 47 control message while the caller holds the line lock.
     * @param cx app context
     * @param db app database
     * @param g4 the Tachyon client of the line
     * @param smsg the parsed control message
     * @param sb   the subscription that got the message, or a value below zero when none is known
     * @return the inbox id to ack, or null to leave the message on the server
     */
    private static String ctl0(Context cx, Db db, Tgm g4, Smc smsg, int sb) {
        try {
            if (smsg.drop != null) {
                RcsClient.p("mls in: control " + smsg.id + " dropped, " + smsg.drop);
                return smsg.id;
            }
            MlsControl.Server srvm = MlsControl.parseServer(smsg.srv);
            if (srvm.kind == MlsControl.SERVER_ACCEPTED) {
                RcsClient.p("mls in: control " + smsg.id + " accepted " + srvm.messageId);
                return smsg.id;
            }
            if (srvm.kind != MlsControl.SERVER_COMMIT) {
                RcsClient.p("mls in: control " + smsg.id + " kind " + srvm.kind + ", " + smsg.srv.length + " bytes, held");
                return null;
            }
            return ctl(open(cx, g4.msis()), new Dbs(cx, db, sb), smsg, srvm);
        } catch (IOException | GeneralSecurityException | RuntimeException ex) {
            RcsClient.err("mls in: control " + smsg.id + " failed, held", ex);
            return null;
        }
    }

    /**
     * Applies one kind 2 control message to the line state. A Welcome that names a stored
     * KeyPackage joins its group with the tree. Else the commit advances a group that the line holds.
     * The state and the replay id commit in one store write, then flush marks the inbox id as landed.
     * @param lctx the line inputs
     * @param sink the database sink
     * @param smsg the control message, with no drop reason
     * @param srvm its ServerMlsRcsMessage of kind 2
     * @return the inbox id to ack
     * @throws IOException when a framing, epoch authenticator or Era-ID check fails
     * @throws GeneralSecurityException when the store or a KeyPackage check fails
     * @throws IllegalStateException when the native engine refuses an input
     */
    static String ctl(Lin lctx, Snk sink, Smc smsg, MlsControl.Server srvm) throws IOException, GeneralSecurityException {
        String rpid = "c:" + smsg.id;
        flush(lctx, sink);
        if (!sink.gv(kvid("mx:", lctx, rpid)).isEmpty()) return smsg.id;
        MlsChatStore.Snapshot snap = lctx.stor.load(lctx.line, CHAT);
        byte[][] jn = srvm.welcome.length > 0 ? join(lctx, snap.state(), smsg, srvm) : null;
        byte[] next = jn == null ? cmit(lctx, snap.state(), smsg, srvm) : jn[0];
        if (srvm.privateMessage.length > 0)
            RcsClient.p("mls in: control " + smsg.id + " carries a " + srvm.privateMessage.length + " byte PrivateMessage, not read");
        lctx.stor.receive(lctx.line, CHAT, snap.revision(), next, utf8(rpid), new byte[0], "");
        if (jn != null) {
            String gt = new String(jn[1], StandardCharsets.UTF_8);
            String pk = gt.matches("[0-9a-f]{32}") ? gt : smsg.grp.isEmpty() && smsg.from.startsWith("+") ? smsg.from : "";
            if (!pk.isEmpty()) sink.sv("mg:" + lctx.line + ":" + pk, gt);
        }
        flush(lctx, sink);
        return smsg.id;
    }

    /**
     * Joins the group of a Welcome with the first stored KeyPackage that it names. Native op 16
     * imports the package, then native op 12 joins with the separate ratchet tree.
     * @param lctx the line inputs
     * @param stat the line state
     * @param smsg the control message, for its epoch authenticator and Era-ID
     * @param srvm the bundle with the Welcome and the tree
     * @return the state after the join and the group id, or null when the line holds no package that the Welcome names
     * @throws IOException when a check fails
     * @throws GeneralSecurityException when the KeyPackage store fails
     * @throws IllegalStateException when the native engine refuses an input
     */
    private static byte[][] join(Lin lctx, byte[] stat, Smc smsg, MlsControl.Server srvm)
            throws IOException, GeneralSecurityException {
        Mls.Kp kpkg = null;
        byte[] kref = null;
        for (byte[] cand : refs(srvm.welcome)) {
            try {
                kpkg = lctx.kpst.get(cand);
                kref = cand;
                break;
            } catch (IllegalStateException ex) {
                if (!GONE.equals(ex.getMessage())) throw ex;
            }
        }
        if (kpkg == null) {
            RcsClient.p("mls in: Welcome " + smsg.id + " names no KeyPackage of line " + lctx.line + ", reading its commit");
            return null;
        }
        byte[][] impt = MlsNative.exe(MlsNative.KIM, comn(lctx, stat, kpkg.raw, kpkg.isk, kpkg.esk, MlsNative.u64(kpkg.ln.na)));
        if (impt.length != 2 || !Arrays.equals(impt[1], kref)) throw new IOException("MLS import gave another KeyPackageRef");
        byte[][] jout = MlsNative.exe(MlsNative.TJN, comn(lctx, impt[0], srvm.welcome, srvm.tree));
        if (jout.length != 5) throw new IOException("MLS join output framing is invalid");
        epch(lctx, jout[0], jout[1], jout[3], smsg);
        return new byte[][]{jout[0], jout[1]};
    }

    /**
     * Applies the commit of a control message with no Welcome to the group that it names.
     * @param lctx the line inputs
     * @param stat the line state
     * @param smsg the control message, for its epoch authenticator and Era-ID
     * @param srvm the bundle with one MLSMessage commit
     * @return the state after the commit
     * @throws IOException when the bundle has no commit, the message is not a commit, or a check fails
     * @throws IllegalStateException when the native engine refuses an input
     */
    private static byte[] cmit(Lin lctx, byte[] stat, Smc smsg, MlsControl.Server srvm) throws IOException {
        if (srvm.commits.length == 0) throw new IOException("MLS control " + smsg.id + " holds no commit, and its Welcome names no KeyPackage of this line");
        byte[][] outs = MlsNative.exe(MlsNative.RCV, comn(lctx, stat, new byte[0], srvm.commits));
        if (outs.length != 12 || !"commit".equals(new String(outs[1], StandardCharsets.US_ASCII)))
            throw new IOException("MLS control " + smsg.id + " holds no commit");
        byte[][] stas = MlsNative.exe(MlsNative.STA, comn(lctx, outs[0], outs[11]));
        if (stas.length != 5) throw new IOException("MLS status output framing is invalid");
        epch(lctx, outs[0], outs[11], stas[2], smsg);
        return outs[0];
    }

    /**
     * Compares the new epoch with the Lgqew epoch authenticator and Era-ID.
     * @param lctx the line inputs
     * @param stat the state after the change
     * @param gpid the MLS group id
     * @param auth the epoch authenticator of the new epoch
     * @param smsg the control message
     * @throws IOException when a value differs, or the group has no Era-ID extension
     * @throws IllegalStateException when the native engine refuses an input
     */
    private static void epch(Lin lctx, byte[] stat, byte[] gpid, byte[] auth, Smc smsg) throws IOException {
        if (!Arrays.equals(auth, smsg.ea)) throw new IOException("MLS epoch authenticator differs from control " + smsg.id);
        if (gera(lctx, stat, gpid) != smsg.era) throw new IOException("MLS group Era-ID differs from control " + smsg.id);
    }

    /**
     * Handles one message/mls part for the line of g4. A failure logs and stays on the server.
     * @param cx app context
     * @param db app database
     * @param g4 the Tachyon client of the line
     * @param tk the verified auth token
     * @param inid the inbox id
     * @param addr the sender in E.164 from inbox field 8
     * @param grid the group id from inbox field 10, or an empty string
     * @param wire the parsed part
     * @param sb the subscription that got the message, or a value below zero when none is known
     * @return the inbox id to ack, or null to leave the message on the server
     */
    static String app(Context cx, Db db, Tgm g4, byte[] tk, String inid, String addr, String grid, MlsWire wire, int sb) {
        synchronized (lk(g4.msis())) {
            return app0(cx, db, g4, tk, inid, addr, grid, wire, sb);
        }
    }

    /**
     * Handles a message/mls part while the caller holds the line lock.
     * @param cx app context
     * @param db app database
     * @param g4 the Tachyon client of the line
     * @param tk the verified auth token
     * @param inid the inbox id
     * @param addr the sender in E.164 from inbox field 8
     * @param grid the group id from inbox field 10, or an empty string
     * @param wire the parsed part
     * @param sb the subscription that got the message, or a value below zero when none is known
     * @return the inbox id to ack, or null to leave the message on the server
     */
    private static String app0(Context cx, Db db, Tgm g4, byte[] tk, String inid, String addr, String grid, MlsWire wire, int sb) {
        try {
            Lin lctx = open(cx, g4.msis());
            Dbs sink = new Dbs(cx, db, sb);
            String msid = wire.id != null ? wire.id : inid;
            String ack = app(lctx, sink, inid, addr, grid, wire);
            String rto = grid.isEmpty() ? addr : grid;
            if (!Tgm.rcon(cx, Db.RDLV, rto)) RcsClient.p("receipt: delivered is off for " + rto);
            else dlv(g4, tk, lctx, rto, msid, wire);
            return ack;
        } catch (IllegalStateException ex) {
            if (String.valueOf(ex.getMessage()).contains("epoch history is unavailable")) {
                RcsClient.err("mls in: message " + inid + " from " + addr + " names an epoch this line holds no keys for, era " + era(wire) + ", group " + (grid.isEmpty() ? "1:1" : grid) + ", held", ex);
            } else {
                RcsClient.err("mls in: message " + inid + " from " + addr + " failed, held", ex);
            }
            return null;
        } catch (IOException | GeneralSecurityException | RuntimeException ex) {
            RcsClient.err("mls in: message " + inid + " from " + addr + " failed, held", ex);
            return null;
        }
    }

    /**
     * Reads the Era-ID of a part for a log line.
     * @param wire the parsed part
     * @return the Era-ID, or the read error text
     */
    private static String era(MlsWire wire) {
        try {
            return Long.toString(wire.era());
        } catch (IOException ex) {
            return "unreadable (" + ex.getMessage() + ")";
        }
    }

    /**
     * Decrypts one message/mls part and lands its text as an MLS row. The checks run before the
     * state commits: an application message, the CPIM epoch authenticator, a sender certificate
     * that names tel:addr, the group Era-ID, the AuthenticatedData and the generation.
     * A part with no CPIM Message-ID takes the inbox id, as Bugle sends it. The AuthenticatedData
     * check then binds that id to the ciphertext.
     * @param lctx the line inputs
     * @param sink the database sink
     * @param inid the inbox id
     * @param addr the sender in E.164
     * @param grid the group id for the thread, or an empty string for a one to one thread
     * @param wire the parsed part
     * @return the inbox id to ack
     * @throws IOException when a header, the framing or a check fails
     * @throws GeneralSecurityException when the store or a certificate parse fails
     * @throws IllegalStateException when the native engine refuses the message
     */
    static String app(Lin lctx, Snk sink, String inid, String addr, String grid, MlsWire wire)
            throws IOException, GeneralSecurityException {
        String msid = wire.id != null ? wire.id : inid;
        String rpid = "a:" + msid;
        flush(lctx, sink);
        if (!sink.gv(kvid("mx:", lctx, rpid)).isEmpty()) return inid;
        if (!addr.startsWith("+")) throw new IOException("message/mls sender " + addr + " is not an E.164 number");
        long erid = wire.era();
        byte[] auth = wire.auth();
        MlsChatStore.Snapshot snap = lctx.stor.load(lctx.line, CHAT);
        byte[][] outs = MlsNative.exe(MlsNative.RCV, comn(lctx, snap.state(), new byte[0], wire.body));
        if (outs.length != 12 || !"application".equals(new String(outs[1], StandardCharsets.US_ASCII)))
            throw new IOException("message/mls part " + inid + " is not an MLS application message");
        if (!Arrays.equals(outs[8], auth)) throw new IOException("MLS epoch authenticator differs from the CPIM header");
        if (!tels(cert(outs[5]), addr)) throw new IOException("MLS sender certificate does not name tel:" + addr);
        if (gera(lctx, outs[0], outs[11]) != erid) throw new IOException("MLS group Era-ID differs from the CPIM header");
        RcsMls.App appm = RcsMls.decodeApp(outs[2], outs[3], msid, erid);
        if (appm.generation != rdu32(outs[6])) throw new IOException("MLS application generation differs from the verified message");
        sink.sv(kvid("mt:", lctx, rpid), Long.toString(grid.isEmpty() ? sink.tid(addr, 0) : sink.tid(grid, 1)));
        lctx.stor.receive(lctx.line, CHAT, snap.revision(), outs[0], utf8(rpid), appm.text.getBytes(StandardCharsets.UTF_8), addr);
        flush(lctx, sink);
        return inid;
    }

    /**
     * Signs and sends a delivered receipt for a landed MLS message (RCC.16 7.6).
     * @param g4 the Tachyon client of the line
     * @param tk the verified auth token
     * @param lctx the line inputs
     * @param addr the sender in E.164, or the group id for a group message
     * @param msid the id of the landed message
     * @param wire the parsed part
     */
    private static void dlv(Tgm g4, byte[] tk, Lin lctx, String addr, String msid, MlsWire wire) {
        try {
            String rid = RcsMls.mxid(UUID.randomUUID());
            long erid = wire.era();
            Mls.Rd rdr = new Mls.Rd(wire.body);
            rdr.u16();
            rdr.u16();
            byte[] gpid = rdr.v();
            byte[][] outs = MlsNative.exe(MlsNative.SGN, comn(lctx, lctx.stor.load(lctx.line, CHAT).state(), gpid,
                    new byte[]{(byte) 0xF0, 2}, new byte[0], RcsMls.encodeDlv(rid, erid, msid)));
            if (outs.length != 4) throw new IOException("MLS sign has an invalid output");
            Http.Rsp rsp = g4.mrcpt(addr, rid, msid, outs[1], outs[3], erid, tk);
            RcsClient.p("receipt: signed delivered " + rid + " for " + msid + " grpc-status " + Tgm.gst(rsp));
        } catch (IOException | GeneralSecurityException | RuntimeException ex) {
            RcsClient.err("error sending signed delivered receipt for " + msid + ": ", ex);
        }
    }

    /**
     * Hands each pending receive record of the line to the sink. An application record lands
     * one row in its stored thread. Each record then gets its landed mark and completes.
     * @param lctx the line inputs
     * @param sink the database sink
     * @throws IOException when a record has no stored thread or an unknown replay id form
     * @throws GeneralSecurityException when the store fails
     * @throws IllegalStateException when the sink holds a row with the same id and other content
     */
    static void flush(Lin lctx, Snk sink) throws IOException, GeneralSecurityException {
        for (MlsChatStore.ReceiveRecord recd : lctx.stor.pendingReceive(lctx.line, CHAT)) {
            String rpid = new String(recd.replayId(), StandardCharsets.UTF_8);
            if (rpid.startsWith("a:")) {
                String thid = sink.gv(kvid("mt:", lctx, rpid));
                if (thid.isEmpty()) throw new IOException("MLS receive " + rpid + " has no stored thread");
                sink.mrow(Long.parseLong(thid), lctx.line, rpid.substring(2), recd.from,
                        new String(recd.plaintext(), StandardCharsets.UTF_8));
            } else if (!rpid.startsWith("c:")) {
                throw new IOException("MLS receive " + rpid + " has an unknown replay id form");
            }
            sink.sv(kvid("mx:", lctx, rpid), "1");
            lctx.stor.completeReceive(lctx.line, CHAT, lctx.stor.load(lctx.line, CHAT).revision(), recd.replayId());
        }
    }

    /**
     * Reads the KeyPackageRefs that a Welcome names, in wire order.
     * @param wlcm an MLSMessage that holds a Welcome
     * @return the new_member refs
     * @throws IOException when the bytes are not an mls10 Welcome of suite 0x0002, or bytes trail
     */
    static List<byte[]> refs(byte[] wlcm) throws IOException {
        Mls.Rd rdr = new Mls.Rd(wlcm);
        if (rdr.u16() != 1 || rdr.u16() != 3) throw new IOException("MLS Welcome is not an mls10 welcome MLSMessage");
        if (rdr.u16() != 2) throw new IOException("MLS Welcome cipher suite is not 0x0002");
        Mls.Rd secs = rdr.sub();
        List<byte[]> outs = new ArrayList<>();
        while (!secs.end()) {
            outs.add(secs.v());
            secs.v();
            secs.v();
        }
        rdr.v();
        rdr.fin("MLS Welcome");
        return outs;
    }

    /**
     * Reads the leaf certificate of one native roster entry and checks it against the entry key.
     * @param ent the entry: index u32, packed chain, SubjectPublicKeyInfo
     * @return the leaf certificate
     * @throws IOException when the framing is invalid, or the keys differ
     * @throws GeneralSecurityException when the certificate does not parse
     */
    private static X509Certificate cert(byte[] ent) throws IOException, GeneralSecurityException {
        byte[][] flds = MlsNative.unpack(ent);
        if (flds.length != 3 || flds[0].length != 4) throw new IOException("MLS sender entry framing is invalid");
        byte[][] chain = MlsNative.unpack(flds[1]);
        if (chain.length == 0) throw new IOException("MLS sender has no certificate chain");
        X509Certificate leaf = (X509Certificate) CertificateFactory.getInstance("X.509")
                .generateCertificate(new ByteArrayInputStream(chain[0]));
        if (!Arrays.equals(leaf.getPublicKey().getEncoded(), flds[2])) throw new IOException("MLS sender key differs from its certificate");
        return leaf;
    }

    /**
     * Tells whether a certificate names a number as a tel URI in its subjectAltName.
     * @param leaf the certificate
     * @param addr the number in E.164
     * @return true when one URI entry equals tel: and the number
     * @throws CertificateParsingException when the extension does not parse
     */
    static boolean tels(X509Certificate leaf, String addr) throws CertificateParsingException {
        Collection<List<?>> sans = leaf.getSubjectAlternativeNames();
        if (sans == null) return false;
        for (List<?> name : sans) {
            if (Integer.valueOf(6).equals(name.get(0)) && ("tel:" + addr).equals(name.get(1))) return true;
        }
        return false;
    }

    /**
     * Reads the Era-ID of a group with native op 15.
     * @param lctx the line inputs
     * @param stat a state that holds the group
     * @param gpid the MLS group id
     * @return the Era-ID
     * @throws IOException when the group has no Era-ID extension
     * @throws IllegalStateException when the native engine refuses an input
     */
    private static long gera(Lin lctx, byte[] stat, byte[] gpid) throws IOException {
        byte[][] outs = MlsNative.exe(MlsNative.GCT, comn(lctx, stat, gpid));
        if (outs.length != 3 || outs[1].length != 4) throw new IOException("MLS group lacks its Era-ID extension");
        return rdu32(outs[1]);
    }

    /**
     * Builds the native input: the five common fields, then the operation fields.
     * @param lctx the line inputs
     * @param stat the state
     * @param tail the operation fields
     * @return the input fields
     * @throws IOException when a field does not pack
     */
    private static byte[][] comn(Lin lctx, byte[] stat, byte[]... tail) throws IOException {
        byte[][] head = {stat, MlsNative.pack(lctx.chain), lctx.skey, MlsNative.pack(lctx.roots),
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

    /**
     * Builds a Db key value name for one receive of the line.
     * @param pref "mx:" for the landed mark, or "mt:" for the thread id
     * @param lctx the line inputs
     * @param rpid the replay id
     * @return the key
     */
    private static String kvid(String pref, Lin lctx, String rpid) {
        return pref + lctx.line + ":" + rpid;
    }

    /**
     * Encodes text as UTF-8.
     * @param text the text
     * @return the bytes
     */
    private static byte[] utf8(String text) {
        return text.getBytes(StandardCharsets.UTF_8);
    }
}
