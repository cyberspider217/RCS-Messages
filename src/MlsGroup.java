// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 oddbyte
package dev.oddbyte.jivingjibe;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;

/** Prepares trusted MLS groups and commits them after Focus acceptance. */
final class MlsGroup {
    private static final int ADD_MANY = 13;
    private static final int REMOVE = 14;
    private static final int ACCEPT = 4;
    private static final String NS = "@mls-group-pending-v1:";

    /** Blocks construction of the static coordinator. */
    private MlsGroup() {}

    /** Creates a new group and stages every selected remote device package. */
    static Staged create(MlsChatStore store, String line, String chat, byte[][] chain, byte[] signer,
            byte[][] roots, long era, Set<RcsTrust.Peer> peers, RcsTrust.Provision pv,
            byte[][] packages, byte[] aad) throws IOException, GeneralSecurityException {
        common(store, line, chat, chain, signer, roots, peers, pv, packages, aad);
        if (era < 0 || era > 0xffffffffL) throw new IllegalArgumentException("MLS Era-ID is outside uint32");
        byte[][] base = fields(new byte[0], chain, signer, roots);
        byte[][] made = MlsNative.exe(2, append(base, u32(era)));
        byte[][] out = MlsNative.exe(ADD_MANY, append(fields(made[0], chain, signer, roots), made[1], MlsNative.pack(packages), aad));
        return stage(store, line, chat, new byte[0], made[1], 0, chain, signer, roots,
                peers, pv, out, era, true, 0);
    }

    /** Stages a membership addition from the committed group state. */
    static Staged add(MlsChatStore store, String line, String chat, byte[][] chain, byte[] signer,
            byte[][] roots, byte[] gid, Set<RcsTrust.Peer> peers, RcsTrust.Provision pv,
            byte[][] packages, byte[] aad) throws IOException, GeneralSecurityException {
        common(store, line, chat, chain, signer, roots, peers, pv, packages, aad);
        if (gid == null || gid.length == 0) throw new IllegalArgumentException("MLS group identifier is absent");
        MlsChatStore.Snapshot snap = store.load(line, chat);
        if (snap.state().length == 0) throw new IOException("MLS group state is not committed");
        byte[][] stat = MlsNative.exe(8, append(fields(snap.state(), chain, signer, roots), gid));
        byte[][] out = MlsNative.exe(ADD_MANY, append(fields(snap.state(), chain, signer, roots), gid, MlsNative.pack(packages), aad));
        long era = era(snap.state(), chain, signer, roots, gid);
        return stage(store, line, chat, snap.state(), gid, snap.revision(), chain, signer, roots,
                peers, pv, out, era, false, u64(stat[1]));
    }

    /** Stages removal of one member from a committed group. */
    static Staged remove(MlsChatStore store, String line, String chat, byte[][] chain, byte[] signer,
            byte[][] roots, Set<RcsTrust.Peer> peers, RcsTrust.Provision pv,
            byte[] group, int member, byte[] aad) throws IOException, GeneralSecurityException {
        common(store, line, chat, chain, signer, roots, peers, pv, new byte[0][], aad);
        if (group == null || group.length == 0 || member < 0) throw new IllegalArgumentException("MLS removal inputs are invalid");
        MlsChatStore.Snapshot snap = store.load(line, chat);
        if (snap.state().length == 0) throw new IOException("MLS group state is not committed");
        byte[][] pending = MlsNative.exe(REMOVE, append(fields(snap.state(), chain, signer, roots), group, u32(member), aad));
        long era = era(snap.state(), chain, signer, roots, group);
        return stage(store, line, chat, snap.state(), group, snap.revision(), chain, signer, roots,
                peers, pv, pending, era, false, u64(pending[2]));
    }

    /** Restores encrypted staged data after a process restart. */
    static Staged resume(MlsChatStore store, String line, String id)
            throws IOException, GeneralSecurityException {
        String key = ns(id);
        byte[] raw = store.load(line, key).state();
        if (raw.length == 0) throw new IOException("MLS staged group is absent");
        return new Staged(store, decode(raw));
    }

    /** Holds wire parts that passed complete roster and certificate checks. */
    static final class Staged {
        private final MlsChatStore store;
        private final Rec rec;

        /** Creates a staged wrapper from an authenticated store record. */
        private Staged(MlsChatStore store, Rec rec) { this.store = store; this.rec = rec; }

        /** Returns the local restart handle. */
        String id() { return rec.id; }
        /** Returns a copy of the group identifier. */
        byte[] groupId() { return cp(rec.gid); }
        /** Returns the MLS commit wire bytes after trust validation. */
        byte[] commit() { return cp(rec.commit); }
        /** Returns the packed Welcome messages after trust validation. */
        byte[] welcomes() { return cp(rec.welcomes); }
        /** Returns the detached ratchet tree, or an empty value for removal. */
        byte[] tree() { return cp(rec.tree); }
        /** Returns the MLS epoch before this change. */
        long priorEpoch() { return rec.pre; }
        /** Returns the MLS epoch after this change. */
        long nextEpoch() { return rec.post; }

        /** Accepts checked Focus proof, then commits with the captured revision. */
        synchronized Accepted accept(MlsFocus.Proof proof) throws IOException, GeneralSecurityException {
            if (proof == null || !proof.line.equals(rec.line) || !proof.chat.equals(rec.chat)
                    || proof.era != rec.era || proof.epoch != rec.post || !Arrays.equals(proof.gid(), rec.gid)
                    || !Arrays.equals(proof.ea(), rec.auth))
                throw new IOException("Focus acceptance does not match the staged group");
            if (proof.msg == null || !proof.msg.equals(rec.id)) throw new IOException("Focus acceptance message ID differs from staged operation ID");
            byte[][] out = MlsNative.exe(ACCEPT, append(fields(rec.pending, MlsNative.unpack(rec.chain), rec.signer, MlsNative.unpack(rec.roots)), rec.gid));
            if (out.length != 4 || !Arrays.equals(out[0], rec.postState)
                    || !Arrays.equals(out[1], MlsNative.u64(rec.post))
                    || !Arrays.equals(out[2], rec.auth) || !Arrays.equals(out[3], rec.roster))
                throw new IOException("MLS accepted state differs from the checked staged roster");
            MlsChatStore.Snapshot snap = store.load(rec.line, rec.chat);
            if (snap.revision() == rec.rev) {
                if (!Arrays.equals(snap.state(), rec.base)) throw new IOException("MLS group changed before accepted commit");
                store.advance(rec.line, rec.chat, rec.rev, rec.postState);
            } else if (snap.revision() != rec.rev + 1 || !Arrays.equals(snap.state(), rec.postState)) {
                throw new IOException("MLS accepted group revision is stale");
            }
            byte[] done = enc(rec, true);
            store.advance(rec.line, ns(rec.id), store.load(rec.line, ns(rec.id)).revision(), done);
            return new Accepted(store, rec, proof);
        }
    }

    /** Holds the checked accepted state and opens sender-bound chat sessions. */
    static final class Accepted {
        private final MlsChatStore store;
        private final Rec rec;
        private final MlsFocus.Proof proof;

        /** Creates a routing handle after the accepted state commits. */
        private Accepted(MlsChatStore store, Rec rec, MlsFocus.Proof proof) {
            this.store = store; this.rec = rec; this.proof = proof;
        }

        /** Returns the checked Focus proof for existing channel binding. */
        MlsFocus.Proof proof() { return proof; }

        /** Opens the accepted group for one sender on the same line and conversation. */
        MlsChat.Session open(String from) throws IOException, GeneralSecurityException {
            return MlsChat.sess(store, rec.line, rec.chat, from, rec.gid,
                    MlsNative.unpack(rec.chain), rec.signer, MlsNative.unpack(rec.roots),
                    rec.era, rec.roster, rec.peers, rec.pv);
        }

        /** Binds the checked session to a negotiated MSRP route. */
        MlsLink bind(Db db, long thread, String dst, MlsLink.Pipe pipe)
                throws IOException, GeneralSecurityException {
            return MlsLink.bind(db, thread, dst, proof, open(rec.line), pipe);
        }
    }

    /** Runs local state checks and peer trust before saving wire parts. */
    private static Staged stage(MlsChatStore store, String line, String chat, byte[] state,
            byte[] gid, long rev, byte[][] chain, byte[] signer, byte[][] roots,
            Set<RcsTrust.Peer> peers, RcsTrust.Provision pv, byte[][] out,
            long era, boolean initial, long pre)
            throws IOException, GeneralSecurityException {
        if (out.length != 6 && out.length != 4) throw new IOException("MLS staged operation output is invalid");
        byte[][] accepted = MlsNative.exe(ACCEPT, append(fields(out[0], chain, signer, roots), gid));
        if (accepted.length != 4) throw new IOException("MLS local acceptance output is malformed");
        long prior = out.length == 6 ? u64(out[4]) : u64(out[2]);
        long post = out.length == 6 ? u64(out[5]) : u64(out[3]);
        if (prior != pre) throw new IOException("MLS staged prior epoch differs from the committed group");
        if (u64(accepted[1]) != post) throw new IOException("MLS staged post-epoch differs from the candidate state");
        List<RcsTrust.Proof> pr = proofs(MlsNative.unpack(accepted[3]));
        RcsTrust.Result trust = RcsTrust.checkForAdd(peers, pr, pv);
        if (!trust.trusted) throw new IOException("MLS selected roster trust failed: " + trust.code + ": " + trust.detail);
        if (!initial) era = era(state, chain, signer, roots, gid);
        Rec rec = new Rec();
        rec.id = UUID.randomUUID().toString(); rec.line = line; rec.chat = chat; rec.rev = rev;
        rec.base = cp(state); rec.pending = cp(out[0]); rec.postState = cp(accepted[0]);
        rec.gid = cp(gid); rec.commit = cp(out[1]);
        rec.welcomes = out.length == 6 ? cp(out[2]) : MlsNative.pack();
        rec.tree = out.length == 6 ? cp(out[3]) : new byte[0];
        rec.pre = pre; rec.post = post; rec.era = era;
        rec.auth = cp(accepted[2]); rec.roster = cp(accepted[3]); rec.chain = MlsNative.pack(chain);
        rec.signer = cp(signer); rec.roots = MlsNative.pack(roots); rec.crls = MlsNative.pack(pv.crls);
        rec.peers = peers(peers); rec.pv = new RcsTrust.Provision(pv.crls, pv.now);
        String key = ns(rec.id);
        store.advance(line, key, store.load(line, key).revision(), enc(rec, false));
        return new Staged(store, rec);
    }
    private static void common(MlsChatStore store, String line, String chat, byte[][] chain,
            byte[] signer, byte[][] roots, Set<RcsTrust.Peer> peers,
            RcsTrust.Provision pv, byte[][] packages, byte[] aad) {
        if (store == null || empty(line) || empty(chat) || chain == null || chain.length == 0
                || signer == null || signer.length == 0 || roots == null || roots.length == 0
                || peers == null || peers.isEmpty() || pv == null || packages == null || aad == null)
            throw new IllegalArgumentException("MLS group inputs are incomplete");
    }

    /** Parses and checks every native roster identity as a certificate proof. */
    private static List<RcsTrust.Proof> proofs(byte[][] rows) throws IOException, GeneralSecurityException {
        List<RcsTrust.Proof> out = new ArrayList<>();
        for (byte[] row : rows) {
            byte[][] f = MlsNative.unpack(row);
            if (f.length != 3 || f[0].length != 4 || f[2].length == 0) throw new IOException("MLS roster member framing is invalid");
            byte[][] ch = MlsNative.unpack(f[1]);
            if (ch.length == 0) throw new IOException("MLS roster member has no certificate chain");
            X509Certificate leaf = (X509Certificate) CertificateFactory.getInstance("X.509")
                    .generateCertificate(new ByteArrayInputStream(ch[0]));
            if (!Arrays.equals(leaf.getPublicKey().getEncoded(), f[2])) throw new IOException("MLS roster key differs from its certificate");
            out.add(new RcsTrust.Proof(ch));
        }
        return out;
    }

    /** Copies peers and their complete allowed device sets. */
    private static Set<RcsTrust.Peer> peers(Set<RcsTrust.Peer> src) throws IOException {
        Set<RcsTrust.Peer> out = new HashSet<>();
        for (RcsTrust.Peer p : src) {
            byte[][] dev = new byte[p.devices.size()][]; int n = 0;
            for (String x : p.devices) dev[n++] = Base64.getDecoder().decode(x);
            out.add(new RcsTrust.Peer(p.number, p.key, dev));
        }
        return Collections.unmodifiableSet(out);
    }

    /** Packs common native inputs. */
    private static byte[][] fields(byte[] state, byte[][] chain, byte[] signer, byte[][] roots) throws IOException {
        return new byte[][]{state, MlsNative.pack(chain), signer, MlsNative.pack(roots), MlsNative.u64(System.currentTimeMillis() / 1000)};
    }

    /** Reads the required Era-ID from committed native group controls. */
    private static long era(byte[] state, byte[][] chain, byte[] signer, byte[][] roots, byte[] gid)
            throws IOException {
        byte[][] out = MlsNative.exe(15, append(fields(state, chain, signer, roots), gid));
        if (out.length != 3 || out[1].length != 4) throw new IOException("MLS group lacks its Era-ID authority extension");
        return u32(out[1]);
    }

    /** Appends operation-specific native fields. */
    private static byte[][] append(byte[][] head, byte[]... tail) {
        byte[][] out = Arrays.copyOf(head, head.length + tail.length);
        System.arraycopy(tail, 0, out, head.length, tail.length);
        return out;
    }

    /** Encodes one unsigned 32-bit value. */
    private static byte[] u32(long n) { return new byte[]{(byte)(n >>> 24),(byte)(n >>> 16),(byte)(n >>> 8),(byte)n}; }

    /** Reads one unsigned big-endian epoch value. */
    private static long u64(byte[] b) throws IOException {
        if (b == null || b.length != 8) throw new IOException("MLS epoch field is invalid");
        long n = 0; for (byte x : b) n = n << 8 | x & 255L; return n;
    }

    /** Reads one unsigned big-endian Era-ID. */
    private static long u32(byte[] b) throws IOException {
        if (b == null || b.length != 4) throw new IOException("MLS Era-ID field is invalid");
        return (long)(b[0] & 255) << 24 | (long)(b[1] & 255) << 16 | (long)(b[2] & 255) << 8 | b[3] & 255L;
    }

    /** Maps one pending transaction ID to its encrypted store namespace. */
    private static String ns(String id) {
        if (empty(id) || !id.matches("[0-9a-fA-F-]{36}")) throw new IllegalArgumentException("MLS staged ID is invalid");
        return NS + id;
    }

    /** Encodes staged records in the encrypted MlsChatStore state field. */
    private static byte[] enc(Rec r, boolean done) throws IOException {
        List<byte[]> vals = new ArrayList<>();
        vals.add(new byte[]{1}); vals.add(r.id.getBytes(StandardCharsets.UTF_8)); vals.add(r.line.getBytes(StandardCharsets.UTF_8));
        vals.add(r.chat.getBytes(StandardCharsets.UTF_8)); vals.add(MlsNative.u64(r.rev)); vals.add(r.base); vals.add(r.pending);
        vals.add(r.postState); vals.add(r.gid); vals.add(r.commit); vals.add(r.welcomes); vals.add(r.tree);
        vals.add(MlsNative.u64(r.pre)); vals.add(MlsNative.u64(r.post)); vals.add(u32(r.era)); vals.add(r.auth);
        vals.add(r.roster); vals.add(r.chain); vals.add(r.signer); vals.add(r.roots); vals.add(r.crls);
        vals.add(peerPack(r.peers)); vals.add(new byte[]{(byte)(done ? 1 : 0)});
        return MlsNative.pack(vals.toArray(new byte[0][]));
    }

    /** Decodes one staged record from authenticated store bytes. */
    private static Rec decode(byte[] raw) throws IOException {
        byte[][] f = MlsNative.unpack(raw);
        if (f.length != 23 || f[0].length != 1 || f[0][0] != 1 || f[22].length != 1)
            throw new IOException("MLS staged record framing is invalid");
        Rec r = new Rec(); int n = 0;
        r.id = text(f[n++]); r.line = text(f[n++]); r.chat = text(f[n++]); r.rev = u64(f[n++]);
        r.base = f[n++]; r.pending = f[n++]; r.postState = f[n++]; r.gid = f[n++];
        r.commit = f[n++]; r.welcomes = f[n++]; r.tree = f[n++]; r.pre = u64(f[n++]); r.post = u64(f[n++]);
        r.era = u32(f[n++]); r.auth = f[n++]; r.roster = f[n++]; r.chain = f[n++]; r.signer = f[n++];
        r.roots = f[n++]; r.crls = f[n++]; r.peers = peerRead(f[n++]);
        if (f[22][0] != 0) throw new IOException("MLS staged group was already accepted");
        r.pv = new RcsTrust.Provision(MlsNative.unpack(r.crls), Instant.now());
        return r;
    }

    /** Packs directory peer identities and device public keys. */
    private static byte[] peerPack(Set<RcsTrust.Peer> peers) throws IOException {
        List<byte[]> rows = new ArrayList<>();
        for (RcsTrust.Peer p : peers) {
            List<byte[]> dev = new ArrayList<>();
            for (String d : p.devices) dev.add(Base64.getDecoder().decode(d));
            rows.add(MlsNative.pack(p.number.getBytes(StandardCharsets.UTF_8), p.key, MlsNative.pack(dev.toArray(new byte[0][]))));
        }
        return MlsNative.pack(rows.toArray(new byte[0][]));
    }

    /** Restores directory peers from their exact checked identities. */
    private static Set<RcsTrust.Peer> peerRead(byte[] raw) throws IOException {
        Set<RcsTrust.Peer> out = new HashSet<>();
        for (byte[] row : MlsNative.unpack(raw)) {
            byte[][] f = MlsNative.unpack(row);
            if (f.length != 3) throw new IOException("MLS staged peer record is invalid");
            out.add(new RcsTrust.Peer(text(f[0]), f[1], MlsNative.unpack(f[2])));
        }
        return Collections.unmodifiableSet(out);
    }

    /** Reads one UTF-8 text field from a staged record. */
    private static String text(byte[] b) throws IOException {
        try { return StandardCharsets.UTF_8.newDecoder().decode(java.nio.ByteBuffer.wrap(b)).toString(); }
        catch (java.nio.charset.CharacterCodingException ex) { throw new IOException("MLS staged text is invalid", ex); }
    }

    /** Copies one byte array. */
    private static byte[] cp(byte[] b) { return b.clone(); }

    /** Checks whether one string is absent. */
    private static boolean empty(String s) { return s == null || s.isEmpty(); }

    /** Holds encrypted staged metadata in memory after decoding. */
    private static final class Rec {
        String id, line, chat;
        long rev, pre, post, era;
        byte[] base, pending, postState, gid, commit, welcomes, tree, auth, roster, chain, signer, roots, crls;
        Set<RcsTrust.Peer> peers;
        RcsTrust.Provision pv;
    }
}
