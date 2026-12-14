// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 oddbyte
package dev.oddbyte.jivingjibe;

import android.content.Context;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import static java.nio.charset.StandardCharsets.UTF_8;

/** Keeps negotiated channels separate by thread and sending line. */
final class MlsLink {
    private static final Map<Long,MlsLink> LIVE = new HashMap<>();
    private final String line, chat, dst;
    private final long th;
    private final int sub;
    private final MlsChat.Session ses;
    private final Pipe pipe;

    /** Sends a complete CPIM entity and returns after the matching MSRP transaction succeeds. */
    interface Pipe { void send(String id, byte[] cpim) throws IOException; }

    /** Holds the live route for the duration of the authenticated dialog. */
    private MlsLink(long th, int sub, String line, String chat, String dst, MlsChat.Session ses, Pipe pipe) {
        this.th = th; this.sub = sub; this.line = line; this.chat = chat; this.dst = dst; this.ses = ses; this.pipe = pipe;
    }

    /** Binds a session to the intended recipients after focus acceptance. */
    static MlsLink bind(Db db, long th, String dst, MlsFocus.Proof pf, MlsChat.Session ses, Pipe pipe)
            throws IOException, GeneralSecurityException {
        synchronized (RcsAuto.gate(th)) { return bind0(db,th,dst,pf,ses,pipe); }
    }

    private static synchronized MlsLink bind0(Db db, long th, String dst, MlsFocus.Proof pf, MlsChat.Session ses, Pipe pipe)
            throws IOException, GeneralSecurityException {
        if (pipe == null || pf == null || !chat(th).equals(pf.chat) || db.sbi(th) < 0) throw new IOException("No accepted chat channel for the sending line");
        if (pf.media != pipe) throw new IOException("MSRP channel differs from the accepted dialog");
        String[] pe = db.rec(th);
        if (pe.length == 0) throw new IOException("Missing conversation participants");
        MlsChat.bind(ses,pf.line,pf.chat,pf.gid(),pf.era,pf.ea(),pe);
        MlsLink l = new MlsLink(th,db.sbi(th),pf.line,pf.chat,dst,ses,pipe);
        db.seal(th);
        LIVE.put(th,l);
        return l;
    }

    /** Returns the stable MLS store scope for a local thread. */
    static String chat(long th) { return "thread:" + th; }

    /**
     * Builds the safety code of the bound session.
     * @return 60 digits, in 12 groups of 5 separated by a space
     * @throws IOException when a member identity doesn't unpack
     */
    synchronized String code() throws IOException { return MlsChat.code(ses); }

    /** Checks whether inbound bytes came from the accepted channel. */
    boolean owns(Pipe p) { return p == pipe; }

    /** Ends routing before a membership change or channel closure. */
    synchronized void close() { synchronized (MlsLink.class) { LIVE.remove(th, this); } }

    /** Returns a link just for the same live line, subscription and conversation. */
    static synchronized MlsLink get(Db db, long th, String line) {
        MlsLink l = LIVE.get(th);
        return l != null && l.line.equals(line) && l.sub == db.sbi(th) ? l : null;
    }

    /** Retries the saved ciphertext or commits a new text before writing to the channel. */
    synchronized String send(Context cx, Db db, String tx) throws IOException, GeneralSecurityException {
        if (get(db, th, line) != this) throw new IOException("The encrypted channel closed");
        List<MlsChat.Out> rows = MlsChat.pending(cx,line,chat);
        MlsChat.Out out;
        if (!rows.isEmpty()) {
            out = rows.get(0);
            if (!tx.equals(out.draft())) throw new IOException("Another message awaits retry in this chat");
            MlsCpim m = MlsCpim.read(out.cpim());
            MlsChat.current(ses,m.era,m.auth);
            if (!dst.equals(m.dst) || !m.src.equals("tel:" + line)) throw new IOException("Saved message addresses differ from the chat");
        } else out = MlsChat.send(ses,tx,dst);
        pipe.send(out.id(),out.cpim());
        db.mrow(th,line,out.id(),line,tx,true);
        MlsChat.ack(cx,line,chat,out.id());
        return "MLS sent: " + out.id();
    }

    /** Reads the sender from the received CPIM after checking the dialog destination. */
    synchronized void land(Context cx, Db db, byte[] cpim) throws IOException, GeneralSecurityException {
        MlsCpim m = MlsCpim.read(cpim);
        if (!dst.equals(m.dst) && !("tel:" + line).equals(m.dst)) throw new IOException("CPIM recipient differs from the dialog");
        java.net.URI u = java.net.URI.create(m.src);
        String src = u.getSchemeSpecificPart();
        if (!"tel".equals(u.getScheme())) {
            int pos = src.indexOf('@');
            if (pos < 1) throw new IOException("CPIM sender lacks a SIP user");
            src = src.substring(0,pos);
        }
        if (!src.matches("\\+[1-9][0-9]{1,14}")) throw new IOException("CPIM sender lacks a participant number");
        land(cx,db,src,m.id,m.era,m.auth,m.ct);
    }

    /** Restores authenticated messages that await a database write after restart. */
    synchronized void flush(Context cx, Db db) throws IOException, GeneralSecurityException {
        MlsChatStore st = MlsChatStore.open(cx);
        List<MlsChatStore.ReceiveRecord> rs = st.pendingReceive(line,chat);
        if (rs.isEmpty()) return;
        long rv = st.load(line,chat).revision();
        for (MlsChatStore.ReceiveRecord row : rs) {
            if (row.from.isEmpty()) throw new IOException("Stored MLS message lacks its sender");
            db.mrow(th,line,new String(row.replayId(),java.nio.charset.StandardCharsets.US_ASCII),row.from,new String(row.plaintext(),UTF_8),false);
            rv = st.completeReceive(line,chat,rv,row.replayId());
        }
    }

    /** Commits a verified message to the thread after native decryption. */
    synchronized void land(Context cx, Db db, String from, String id, long era, byte[] auth, byte[] ct)
            throws IOException, GeneralSecurityException {
        if (get(db,th,line) != this) throw new IOException("No matching encrypted channel");
        flush(cx,db);
        MlsChat.receive(MlsChat.sender(ses,from),id,era,auth,ct);
        flush(cx,db);
    }
}
