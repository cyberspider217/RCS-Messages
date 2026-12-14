// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 oddbyte
package dev.oddbyte.jivingjibe;

import android.content.Context;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.UUID;

/** Holds trusted MLS sessions and durable RCS application messages. */
final class MlsChat {
    /**
     * Not instantiable.
     */
    private MlsChat() {}

    /**
     * Parses a frozen CPIM part.
     *
     * @param id   message ID
     * @param cpim complete CPIM bytes
     * @return the transport record
     * @throws IOException when the ID / CPIM fields don't match
     */
    static Out out(String id, byte[] cpim) throws IOException { return new Out(id, cpim); }

    /** Holds the transport fields parsed from saved CPIM bytes. */
    static final class Out {
        private final String id;
        private final byte[] cpim;
        private final byte[] ct;
        private final byte[] auth;
        private final long era;
        private byte[] memo;

        /**
         * Parses a saved outbox record.
         * @param id   the message ID
         * @param cpim the saved bytes, either complete CPIM or a packed CPIM and draft pair
         * @throws IOException when the record is invalid / its ID doesn't match the CPIM
         */
        private Out(String id, byte[] cpim) throws IOException {
            if (cpim.length >= 4 && cpim[0] == 0 && cpim[1] == 0 && cpim[2] == 0 && cpim[3] == 2) {
                byte[][] rec = MlsNative.unpack(cpim);
                if (rec.length != 2) throw new IOException("Invalid MLS outbox record");
                MlsCpim m = MlsCpim.read(rec[0]);
                if (!id.equals(m.id)) throw new IOException("Saved MLS message ID differs from CPIM");
                this.cpim = rec[0]; this.ct = m.ct; this.era = m.era; this.auth = m.auth; this.id = id;
                this.memo = rec[1];
                return;
            }
            MlsWire m = MlsWire.read(cpim);
            if (m == null || m.id == null || !m.id.equals(id)) throw new IOException("Saved MLS message ID does not match CPIM");
            this.id = id;
            this.cpim = cpim.clone();
            this.ct = m.body.clone();
            this.auth = m.auth();
            this.era = m.era();
        }

        /**
         * Returns the saved draft for a negotiated MSRP send, or null for a part-based transport.
         * @return the draft text / null
         */
        String draft() { return memo == null ? null : new String(memo, StandardCharsets.UTF_8); }

        /** @return message ID for the transport. */
        String id() { return id; }
        /** @return complete CPIM bytes for exact retry. */
        byte[] cpim() { return cpim.clone(); }
        /** @return MLS ciphertext bytes. */
        byte[] ciphertext() { return ct.clone(); }
        /** @return RCS MLS Era-ID. */
        long era() { return era; }
        /** @return MLS epoch authenticator. */
        byte[] auth() { return auth.clone(); }
    }

    /**
     * Builds a session from an accepted MLS group and its local trust inputs.
     *
     * @param store  the encrypted chat store
     * @param line   the account line
     * @param peer   the conversation identifier
     * @param from   the expected sender line for received messages
     * @param group  the MLS group ID
     * @param chain  the local signer chain, leaf first
     * @param key    the local signer PKCS#8 key
     * @param roots  the trusted issuer roots for the native MLS engine
     * @param era    the trusted service Era-ID
     * @param roster the authenticated MLS member identities
     * @param expect the participants and their allowed device keys
     * @param pv     the local RCS revocation data
     * @return the checked session
     * @throws IOException              when the roster / state / identity checks fail
     * @throws GeneralSecurityException when encrypted storage fails
     */
    static Session sess(MlsChatStore store, String line, String peer, String from, byte[] group,
            byte[][] chain, byte[] key, byte[][] roots, long era, byte[] roster,
            Set<RcsTrust.Peer> expect, RcsTrust.Provision pv) throws IOException, GeneralSecurityException {
        return new Session(store, line, peer, from, group, chain, key, roots, era, roster, expect, pv);
    }

    /** Holds a roster-bound group session and the local signer data. */
    static final class Session {
        private final MlsChatStore store;
        private final String line;
        private final String peer;
        private final String from;
        private final byte[] group;
        private final byte[] chain;
        private final byte[] key;
        private final byte[][] roots;
        private final byte[] roster;
        private final byte[][] members;
        private final List<RcsTrust.Proof> proofs;
        private final Set<RcsTrust.Peer> expect;
        private final byte[][] crls;
        private final long era;

        private Session(MlsChatStore store, String line, String peer, String from, byte[] group,
                byte[][] chain, byte[] key, byte[][] roots, long era, byte[] roster,
                Set<RcsTrust.Peer> expect, RcsTrust.Provision pv) throws IOException, GeneralSecurityException {
            if (store == null || empty(line) || empty(peer) || empty(from) || group == null || group.length == 0
                    || chain == null || chain.length == 0 || key == null || key.length == 0 || roots == null
                    || roots.length == 0 || era < 0 || era > 0xffffffffL || roster == null || expect == null || pv == null)
                throw new IllegalArgumentException("MLS session inputs are incomplete");
            this.store = store;
            this.line = line;
            this.peer = peer;
            this.from = from;
            this.group = group.clone();
            this.chain = MlsNative.pack(chain);
            this.key = key.clone();
            this.roots = cp(roots);
            if (!Arrays.deepEquals(this.roots, pv.roots)) throw new IOException("MLS engine roots differ from the locally trusted roots");
            this.roster = roster.clone();
            this.members = MlsNative.unpack(roster);
            this.expect = peers(expect);
            this.crls = cp(pv.crls);
            this.era = era;
            this.proofs = proof(this.members);
            trust(this, System.currentTimeMillis() / 1000);
            if (!local(this.members, this.chain, line, this.expect) ) throw new IOException("Local signer chain is not bound to the selected account line");
            MlsChatStore.Snapshot snap = store.load(line, peer);
            if (snap.state().length == 0) throw new IOException("MLS group state is not committed");
            byte[][] stat = status(this, snap.state(), System.currentTimeMillis() / 1000);
            if (!Arrays.equals(snap.state(), stat[0]) || !Arrays.equals(this.roster, stat[4]))
                throw new IOException("MLS committed group state differs from its trusted roster");
        }
    }

    /**
     * Builds the safety code of a session, over the identity keys of its members.
     *
     * @param ses the checked local MLS session
     * @return 60 digits, in 12 groups of 5 separated by a space
     * @throws IOException when a member identity doesn't unpack / the digest is absent
     */
    static String code(Session ses) throws IOException {
        byte[][] ks = new byte[ses.members.length][];
        for (int ix = 0; ix < ks.length; ix++) {
            byte[][] fd = MlsNative.unpack(ses.members[ix]);
            if (fd.length != 3 || fd[2].length == 0) throw new IOException("MLS member identity framing is invalid");
            ks[ix] = fd[2];
        }
        Arrays.sort(ks, MlsChat::ucmp);
        ByteArrayOutputStream bo = new ByteArrayOutputStream();
        for (byte[] k4 : ks) {
            bo.write(k4.length >>> 24);
            bo.write(k4.length >>> 16);
            bo.write(k4.length >>> 8);
            bo.write(k4.length);
            bo.write(k4, 0, k4.length);
        }
        byte[] base = bo.toByteArray();
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-512");
            md.update("JJ safety code v1".getBytes(StandardCharsets.UTF_8));
            byte[] h4 = md.digest(base);
            for (int rd = 0; rd < 5200; rd++) {
                md.update(h4);
                h4 = md.digest(base);
            }
            StringBuilder sb = new StringBuilder();
            for (int gp = 0; gp < 12; gp++) {
                long v4 = 0;
                for (int by = 0; by < 5; by++) v4 = v4 << 8 | h4[gp * 5 + by] & 0xff;
                if (gp > 0) sb.append(' ');
                sb.append(String.format(Locale.ROOT, "%05d", v4 % 100000));
            }
            return sb.toString();
        } catch (NoSuchAlgorithmException ex) {
            throw new IOException("error building the safety code: " + ex, ex);
        }
    }

    /**
     * Compares two keys as unsigned bytes.
     *
     * @param a4 the first key
     * @param b4 the second key
     * @return a value below, at or above zero, as the first key sorts before, with or after the second
     */
    private static int ucmp(byte[] a4, byte[] b4) {
        int n4 = Math.min(a4.length, b4.length);
        for (int ix = 0; ix < n4; ix++) {
            int d4 = (a4[ix] & 0xff) - (b4[ix] & 0xff);
            if (d4 != 0) return d4;
        }
        return a4.length - b4.length;
    }

    /**
     * Encrypts and stores an application message before transport.
     *
     * @param cx   app context
     * @param line the account line
     * @param peer the conversation identifier
     * @param text the application text
     * @param ses  the checked local MLS session
     * @return the frozen transport record
     * @throws IOException              when input / trust / metadata / storage framing fails
     * @throws GeneralSecurityException when encrypted storage fails
     */
    static Out send(Context cx, String line, String peer, String text, Session ses)
            throws IOException, GeneralSecurityException {
        scope(ses, line, peer);
        return send(ses, text);
    }

    /**
     * Encrypts and atomically stores an application message.
     *
     * @param ses  the checked local MLS session
     * @param text the application text
     * @return the frozen transport record
     * @throws IOException              when input / trust / metadata / storage framing fails
     * @throws GeneralSecurityException when encrypted storage fails
     */
    static Out send(Session ses, String text) throws IOException, GeneralSecurityException {
        return send(ses, text, null);
    }

    /**
     * Freezes the RFC 3862 entity and local text in an encrypted outbox entry.
     * @param ses  the checked local MLS session
     * @param text the application text
     * @param dst  the destination for a negotiated MSRP send, or null
     * @return the frozen transport record
     * @throws IOException              when trust / metadata / storage framing fails
     * @throws GeneralSecurityException when encrypted storage fails
     */
    static Out send(Session ses, String text, String dst) throws IOException, GeneralSecurityException {
        if (ses == null) throw new IllegalArgumentException("MLS checked session is absent");
        synchronized (ses) {
            long now = System.currentTimeMillis() / 1000;
            trust(ses, now);
            MlsChatStore.Snapshot snap = ses.store.load(ses.line, ses.peer);
            byte[][] stat = status(ses, snap.state(), now);
            long gen = uint(stat[3]);
            String id = UUID.randomUUID().toString().replace("-", "");
            byte[] aad = RcsMls.encodeAad(id, ses.era);
            byte[][] enc = MlsNative.exe(MlsNative.ENC,
                    append(common(ses, snap.state(), now), ses.group, aad, RcsMls.encodeApp(gen, text)));
            if (enc.length != 6 || enc[3].length != 4 || enc[5].length != 32
                    || !Arrays.equals(aad, enc[2]) || gen != uint(enc[3])
                    || !Arrays.equals(stat[1], enc[4]) || !Arrays.equals(stat[2], enc[5]))
                throw new IOException("MLS send output differs from committed group status");
            byte[] cpim = dst == null ? MlsWire.part(id, ses.era, enc[5], enc[1]) : MlsNative.pack(
                    MlsCpim.pack("tel:" + ses.line, dst, Instant.now(), id, ses.era, enc[5], enc[1]), text.getBytes(StandardCharsets.UTF_8));
            byte[] mid = id.getBytes(StandardCharsets.US_ASCII);
            MlsChatStore.SendResult res = ses.store.send(ses.line, ses.peer,
                    snap.revision(), enc[0], mid, cpim);
            return out(id, res.item().wire());
        }
    }

    /**
     * Decrypts a message and stores its plaintext handoff atomically with the MLS state.
     *
     * @param cx   app context
     * @param line the account line
     * @param peer the conversation identifier
     * @param id   the outer message ID
     * @param era  the outer service Era-ID
     * @param auth the outer epoch authenticator bytes
     * @param wire the MLS PrivateMessage bytes
     * @param ses  the checked local MLS session
     * @return the plaintext handoff record
     * @throws IOException              when trust / sender / metadata / storage checks fail
     * @throws GeneralSecurityException when encrypted storage fails
     */
    static MlsChatStore.ReceiveRecord receive(Context cx, String line, String peer, String id,
            long era, byte[] auth, byte[] wire, Session ses) throws IOException, GeneralSecurityException {
        scope(ses, line, peer);
        return receive(ses, id, era, auth, wire);
    }

    /**
     * Authenticates and decrypts an application message.
     *
     * @param ses  the checked local MLS session
     * @param id   the outer message ID
     * @param era  the outer service Era-ID
     * @param auth the outer epoch authenticator bytes
     * @param wire the MLS PrivateMessage bytes
     * @return the plaintext handoff record
     * @throws IOException              when trust / sender / metadata / storage checks fail
     * @throws GeneralSecurityException when encrypted storage fails
     */
    static MlsChatStore.ReceiveRecord receive(Session ses, String id, long era, byte[] auth, byte[] wire)
            throws IOException, GeneralSecurityException {
        if (ses == null) throw new IllegalArgumentException("MLS checked session is absent");
        RcsMls.encodeAad(id, era);
        if (era != ses.era || auth == null || auth.length != 32 || wire == null || wire.length == 0)
            throw new IOException("MLS outer fields do not match the trusted service context");
        synchronized (ses) {
            long now = System.currentTimeMillis() / 1000;
            trust(ses, now);
            MlsChatStore.Snapshot snap = ses.store.load(ses.line, ses.peer);
            byte[][] stat = status(ses, snap.state(), now);
            byte[][] got = MlsNative.exe(MlsNative.RCV,
                    append(common(ses, snap.state(), now), ses.group, wire));
            if (got.length != 11 || !same(got[1], "application")
                    || !Arrays.equals(got[9], stat[1]) || !Arrays.equals(auth, got[8]) || !Arrays.equals(got[10], ses.roster)
                    || !sender(ses.members, got[5], ses.from, ses.expect))
                throw new IOException("MLS receive does not match the trusted sender and group state");
            RcsMls.App app = RcsMls.decodeApp(got[2], got[3], id, era);
            long gen = uint(got[6]);
            if (app.generation != gen) throw new IOException("MLS application generation differs from the verified message");
            byte[] mid = id.getBytes(StandardCharsets.US_ASCII);
            long rev = ses.store.receive(ses.line, ses.peer, snap.revision(),
                    got[0], mid, app.text.getBytes(StandardCharsets.UTF_8), ses.from);
            for (MlsChatStore.ReceiveRecord row : ses.store.pendingReceive(ses.line, ses.peer))
                if (Arrays.equals(mid, row.replayId())) return row;
            throw new IOException("MLS receive handoff was not stored at revision " + rev);
        }
    }

    /**
     * Reads the frozen sends that await a network ack.
     *
     * @param cx   app context
     * @param line the account line
     * @param peer the conversation identifier
     * @return the pending sends
     * @throws IOException              when stored bytes fail parsing
     * @throws GeneralSecurityException when store authentication fails
     */
    static List<Out> pending(Context cx, String line, String peer) throws IOException, GeneralSecurityException {
        List<MlsChatStore.Outbox> rows = MlsChatStore.open(cx).pending(line, peer);
        List<Out> out = new ArrayList<>(rows.size());
        for (MlsChatStore.Outbox row : rows)
            out.add(out(new String(row.messageId(), StandardCharsets.US_ASCII), row.wire()));
        return Collections.unmodifiableList(out);
    }

    /**
     * Returns a pending send with its original CPIM bytes.
     *
     * @param cx   app context
     * @param line the account line
     * @param peer the conversation identifier
     * @param id   the message ID to retry
     * @return the frozen transport record
     * @throws IOException              when the ID isn't pending / saved bytes fail parsing
     * @throws GeneralSecurityException when store authentication fails
     */
    static Out retry(Context cx, String line, String peer, String id) throws IOException, GeneralSecurityException {
        byte[] want = id.getBytes(StandardCharsets.US_ASCII);
        for (Out row : pending(cx, line, peer))
            if (Arrays.equals(want, row.id().getBytes(StandardCharsets.US_ASCII))) return row;
        throw new IOException("MLS retry ID is not pending");
    }

    /**
     * Commits a network ack.
     *
     * @param cx   app context
     * @param line the account line
     * @param peer the conversation identifier
     * @param id   the acknowledged message ID
     * @return the store revision after the ack
     * @throws IOException              when the ID isn't pending
     * @throws GeneralSecurityException when store authentication fails
     */
    static long ack(Context cx, String line, String peer, String id) throws IOException, GeneralSecurityException {
        byte[] msg = id.getBytes(StandardCharsets.US_ASCII);
        MlsChatStore st = MlsChatStore.open(cx);
        for (MlsChatStore.Outbox row : st.pending(line, peer)) if (Arrays.equals(msg, row.messageId()))
            return st.ack(line, peer, st.load(line, peer).revision(), msg);
        throw new IOException("MLS acknowledged ID is not pending");
    }

    /**
     * Reads the status and the roster from the committed state and group ID.
     * @param ses   the checked session
     * @param state the committed MLS state
     * @param now   the operation time
     * @return the native status fields and the current roster
     * @throws IOException when the state is empty / the roster differs
     */
    private static byte[][] status(Session ses, byte[] state, long now) throws IOException {
        if (state == null || state.length == 0) throw new IOException("MLS group state is not committed");
        byte[][] stat = MlsNative.exe(MlsNative.STA, append(common(ses, state, now), ses.group));
        if (stat.length != 5 || stat[2].length != 32 || stat[3].length != 4
                || !Arrays.equals(ses.roster, stat[4])) throw new IOException("MLS status roster differs from the checked roster");
        return stat;
    }

    /**
     * Rechecks the A.4.1 identity and revocation data at the operation time.
     *
     * @param ses the checked session
     * @param now the current Unix time
     * @throws IOException when an expected participant / device fails trust
     */
    private static void trust(Session ses, long now) throws IOException {
        RcsTrust.Result res = RcsTrust.check(ses.expect, ses.proofs,
                new RcsTrust.Provision(cp(ses.crls), Instant.ofEpochSecond(now)));
        if (!res.trusted) throw new IOException("MLS roster trust failed: " + res.code + ": " + res.detail);
    }

    /**
     * Parses roster entries and checks their certificate keys.
     * @param rows the packed MLS roster entries
     * @return the certificate proofs in roster order
     * @throws IOException              when a member record doesn't match its certificate
     * @throws GeneralSecurityException when a certificate fails to parse
     */
    private static List<RcsTrust.Proof> proof(byte[][] rows) throws IOException, GeneralSecurityException {
        List<RcsTrust.Proof> out = new ArrayList<>(rows.length);
        for (byte[] row : rows) {
            byte[][] fields = MlsNative.unpack(row);
            if (fields.length != 3 || fields[0].length != 4 || fields[2].length == 0) throw new IOException("MLS roster member framing is invalid");
            byte[][] chain = MlsNative.unpack(fields[1]);
            if (chain.length == 0) throw new IOException("MLS roster member has no certificate chain");
            X509Certificate leaf = (X509Certificate) CertificateFactory.getInstance("X.509")
                    .generateCertificate(new ByteArrayInputStream(chain[0]));
            if (!Arrays.equals(leaf.getPublicKey().getEncoded(), fields[2])) throw new IOException("MLS roster key differs from its leaf certificate");
            out.add(new RcsTrust.Proof(chain));
        }
        return out;
    }

    /**
     * Checks the local signer chain against a roster entry.
     * @param rows   the packed MLS roster entries
     * @param packed the packed local leaf-first chain
     * @param number the local line
     * @param expect the expected participants and devices
     * @return true when a roster chain equals the local chain
     * @throws IOException when roster framing fails
     */
    private static boolean local(byte[][] rows, byte[] packed, String number, Set<RcsTrust.Peer> expect) throws IOException {
        for (byte[] row : rows) {
            byte[][] fields = MlsNative.unpack(row);
            if (fields.length != 3 || !Arrays.equals(fields[1], packed)) continue;
            for (RcsTrust.Peer peer : expect) if (peer.number.equals(number))
                return peer.devices.contains(Base64.getEncoder().encodeToString(fields[2]));
        }
        return false;
    }

    /**
     * Checks a verified sender against the expected participant line and device keys.
     * @param rows     the packed roster entries
     * @param identity the packed native sender identity
     * @param from     the expected sender line
     * @param expect   the expected participant and devices
     * @return true when the sender key belongs to that line
     * @throws IOException when identity framing fails
     */
    private static boolean sender(byte[][] rows, byte[] identity, String from, Set<RcsTrust.Peer> expect) throws IOException {
        boolean listed = false;
        for (byte[] row : rows) if (Arrays.equals(row, identity)) listed = true;
        if (!listed) return false;
        byte[][] fields = MlsNative.unpack(identity);
        if (fields.length != 3 || fields[2].length == 0) throw new IOException("MLS sender identity framing is invalid");
        for (RcsTrust.Peer peer : expect) if (peer.number.equals(from))
            return peer.devices.contains(Base64.getEncoder().encodeToString(fields[2]));
        return false;
    }

    /**
     * Copies the expected participants and device keys into session objects.
     *
     * @param peers the expected participant set
     * @return the independent participant set
     */
    private static Set<RcsTrust.Peer> peers(Set<RcsTrust.Peer> peers) {
        Set<RcsTrust.Peer> out = new HashSet<>();
        for (RcsTrust.Peer peer : peers) {
            if (peer == null) throw new IllegalArgumentException("MLS expected peer is absent");
            byte[][] dev = new byte[peer.devices.size()][];
            int n = 0;
            for (String key : peer.devices) dev[n++] = Base64.getDecoder().decode(key);
            out.add(new RcsTrust.Peer(peer.number, peer.key, dev));
        }
        return Collections.unmodifiableSet(out);
    }

    /**
     * Packs the local native fields with an opaque serialized state.
     *
     * @param ses   the checked session
     * @param state the committed MLS state
     * @param now   the operation time
     * @return the native common fields
     * @throws IOException when packing fails
     */
    private static byte[][] common(Session ses, byte[] state, long now) throws IOException {
        return new byte[][]{state, ses.chain, ses.key, MlsNative.pack(ses.roots), MlsNative.u64(now)};
    }

    /**
     * Appends the native operation fields in order.
     *
     * @param head the common fields
     * @param tail the operation-specific fields
     * @return the combined field list
     */
    private static byte[][] append(byte[][] head, byte[]... tail) {
        byte[][] out = Arrays.copyOf(head, head.length + tail.length);
        System.arraycopy(tail, 0, out, head.length, tail.length);
        return out;
    }

    /**
     * Checks that the accepted group covers every recipient selected in the composer.
     * @param s          the checked session
     * @param line       the account line
     * @param chat       the conversation identifier
     * @param gid        the accepted group ID
     * @param era        the service Era-ID
     * @param auth       the epoch authenticator
     * @param recipients the recipient lines picked in the composer
     * @throws IOException              when the membership differs / no era is active
     * @throws GeneralSecurityException when the store fails
     */
    static void bind(Session s, String line, String chat, byte[] gid, long era, byte[] auth, String[] recipients)
            throws IOException, GeneralSecurityException {
        scope(s,line,chat);
        Set<String> chosen = new HashSet<>(Arrays.asList(recipients));
        chosen.add(line);
        Set<String> actual = new HashSet<>();
        for (RcsTrust.Peer p : s.expect) actual.add(p.number);
        if (!chosen.equals(actual) || !Arrays.equals(gid,s.group)) throw new IOException("Accepted membership differs from this conversation");
        current(s,era,auth);
        long now = System.currentTimeMillis() / 1000;
        byte[][] ctl = MlsNative.exe(15,append(common(s,s.store.load(line,chat).state(),now),s.group));
        if (ctl.length != 3 || ctl[1].length != 4 || java.nio.ByteBuffer.wrap(ctl[1]).getInt() != (int) era
                || !Arrays.equals(ctl[2],new byte[]{0})) throw new IOException("No active RCS MLS era for this conversation");
    }

    /**
     * Rejects old ciphertext on a new membership epoch.
     * @param s    the checked session
     * @param era  the service Era-ID
     * @param auth the epoch authenticator
     * @throws IOException              when the group changed
     * @throws GeneralSecurityException when the store fails
     */
    static void current(Session s, long era, byte[] auth) throws IOException, GeneralSecurityException {
        long now = System.currentTimeMillis() / 1000;
        trust(s,now);
        byte[][] stat = status(s,s.store.load(s.line,s.peer).state(),now);
        if (s.era != era || !Arrays.equals(auth,stat[2])) throw new IOException("The MLS group changed before delivery");
    }

    /**
     * Reopens the accepted roster with the sender identity for an inbound event.
     * @param s    the checked session
     * @param from the inbound sender line
     * @return the session bound to that sender
     * @throws IOException              when the sender isn't in the conversation
     * @throws GeneralSecurityException when the store fails
     */
    static Session sender(Session s, String from) throws IOException, GeneralSecurityException {
        for (RcsTrust.Peer p : s.expect) {
            if (p.number.equals(from)) {
                return sess(s.store,s.line,s.peer,from,s.group,MlsNative.unpack(s.chain),s.key,s.roots,
                        s.era,s.roster,s.expect,new RcsTrust.Provision(s.crls,Instant.now()));
            }
        }
        throw new IOException("Sender is absent from this conversation");
    }

    /**
     * Checks that a call uses the line and conversation bound to the session.
     *
     * @param ses  the checked session
     * @param line the account line
     * @param peer the conversation identifier
     */
    private static void scope(Session ses, String line, String peer) {
        if (ses == null || !ses.line.equals(line) || !ses.peer.equals(peer)) throw new IllegalArgumentException("MLS session does not match the selected conversation");
    }

    /**
     * Checks if a byte array holds an exact string value.
     *
     * @param data the bytes to check
     * @param text the expected UTF-8 string
     * @return true when the bytes match
     */
    private static boolean same(byte[] data, String text) {
        return Arrays.equals(data, text.getBytes(StandardCharsets.UTF_8));
    }

    /**
     * Reads an unsigned 32-bit field.
     *
     * @param data the encoded integer
     * @return the unsigned value
     * @throws IOException when the field length differs
     */
    private static long uint(byte[] data) throws IOException {
        if (data == null || data.length != 4) throw new IOException("MLS uint32 field length is invalid");
        return (long)(data[0] & 255) << 24 | (long)(data[1] & 255) << 16 | (long)(data[2] & 255) << 8 | data[3] & 255L;
    }

    /**
     * Checks if a string is absent / empty.
     *
     * @param text the input string
     * @return true when it has no value
     */
    private static boolean empty(String text) { return text == null || text.isEmpty(); }

    /**
     * Deep-copies the certificate and device arrays.
     *
     * @param rows the source byte arrays
     * @return the independent arrays
     */
    private static byte[][] cp(byte[][] rows) {
        if (rows == null) return null;
        byte[][] out = new byte[rows.length][];
        for (int n = 0; n < rows.length; n++) out[n] = rows[n] == null ? null : rows[n].clone();
        return out;
    }
}
