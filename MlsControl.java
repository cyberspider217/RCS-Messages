// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 oddbyte
package dev.oddbyte.jivingjibe;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/** Implements RCC.16 v4.0 MLS control wire encoding. */
final class MlsControl {
    static final String CLIENT_MIME = "message/mls-rcs-client";
    static final String SERVER_MIME = "message/mls-rcs-server";
    static final int CLIENT_WELCOME = 2;
    static final int CLIENT_COMMIT = 3;
    static final int SERVER_PROPOSALS = 1;
    static final int SERVER_COMMIT = 2;
    static final int SERVER_GROUP = 3;
    static final int SERVER_ACCEPTED = 4;

    /**
     * Not instantiable.
     */
    private MlsControl() { throw new AssertionError(); }

    /**
     * Encodes a client WelcomeCommitBundle with its separate tree field.
     * @param commits   the commit list
     * @param welcome   the Welcome
     * @param groupInfo the group info
     * @param auth      the epoch authenticator
     * @param tree      the ratchet tree, empty to leave it out
     * @return the encoded message
     * @throws IOException when a required field is empty / the tree is null
     */
    static byte[] clientWelcome(byte[] commits, byte[] welcome, byte[] groupInfo, byte[] auth, byte[] tree) throws IOException {
        req(commits, "commit list");
        req(welcome, "welcome");
        req(groupInfo, "group info");
        req(auth, "epoch authenticator");
        if (tree == null) throw new IOException("ratchet tree is null");
        W b = new W().bytes(1, commits).bytes(2, welcome).bytes(3, groupInfo).bytes(4, auth);
        if (tree.length != 0) b.bytes(5, tree);
        return new W().bytes(2, b.out()).out();
    }

    /**
     * Encodes a client CommitBundle with an optional bundled PrivateMessage.
     * @param commits        the commit list
     * @param privateMessage the bundled PrivateMessage, or null
     * @param groupInfo      the group info
     * @param auth           the epoch authenticator
     * @return the encoded message
     * @throws IOException when a required field is empty
     */
    static byte[] clientCommit(byte[] commits, byte[] privateMessage, byte[] groupInfo, byte[] auth) throws IOException {
        req(commits, "commit list");
        req(groupInfo, "group info");
        req(auth, "epoch authenticator");
        W b = new W().bytes(1, commits);
        if (privateMessage != null && privateMessage.length != 0) b.bytes(2, privateMessage);
        b.bytes(3, groupInfo).bytes(4, auth);
        return new W().bytes(3, b.out()).out();
    }

    /**
     * Parses a ClientMlsRcsMessage and checks its oneof and bundle fields.
     * @param data the encoded message
     * @return the decoded message
     * @throws IOException when the payload is missing / repeats / has an invalid field
     */
    static Client parseClient(byte[] data) throws IOException {
        P r = new P(data);
        Client out = new Client();
        boolean seen = false;
        while (r.more()) {
            r.next();
            if (r.field >= 1 && r.field <= 3) {
                if (r.wire != 2 || seen) throw new IOException("client payload repeats or uses the wrong wire type");
                seen = true;
                out.kind = r.field;
                byte[] val = r.bytes();
                if (r.field == 1) out.proposals = val;
                else if (r.field == 2) readWelcome(val, out);
                else readCommit(val, out);
            } else r.skip();
        }
        if (!seen) throw new IOException("client control payload is missing");
        return out;
    }

    /**
     * Parses a ServerMlsRcsMessage and checks its control payload.
     * @param data the encoded message
     * @return the decoded message
     * @throws IOException when the payload is missing / repeats / has an invalid field
     */
    static Server parseServer(byte[] data) throws IOException {
        P r = new P(data);
        Server out = new Server();
        boolean seen = false;
        while (r.more()) {
            r.next();
            if (r.field >= 1 && r.field <= 4) {
                if (r.wire != 2 || seen) throw new IOException("server payload repeats or uses the wrong wire type");
                seen = true;
                out.kind = r.field;
                byte[] val = r.bytes();
                if (r.field == SERVER_PROPOSALS) out.proposals = val;
                else if (r.field == SERVER_COMMIT) readServerCommit(val, out);
                else if (r.field == SERVER_GROUP) readGroup(val, out);
                else readAccepted(val, out);
            } else r.skip();
        }
        if (!seen) throw new IOException("server control payload is missing");
        return out;
    }

    /**
     * Reads each required field from a client WelcomeCommitBundle.
     * @param data the encoded bundle
     * @param out  the message to fill
     * @throws IOException when a required field is missing / empty
     */
    private static void readWelcome(byte[] data, Client out) throws IOException {
        P r = new P(data);
        boolean[] seen = new boolean[6];
        while (r.more()) {
            r.next();
            if (r.field >= 1 && r.field <= 5) {
                once(r, seen);
                byte[] b = r.bytes();
                if (r.field == 1) out.commits = b;
                else if (r.field == 2) out.welcome = b;
                else if (r.field == 3) out.groupInfo = b;
                else if (r.field == 4) out.auth = b;
                else out.tree = b;
            } else r.skip();
        }
        for (int f = 1; f <= 4; f++) if (!seen[f]) throw new IOException("client WelcomeCommitBundle misses a required field");
        if (out.commits.length == 0 || out.welcome.length == 0 || out.groupInfo.length == 0 || out.auth.length == 0)
            throw new IOException("client WelcomeCommitBundle has an empty required field");
    }

    /**
     * Reads each required field from a client CommitBundle.
     * @param data the encoded bundle
     * @param out  the message to fill
     * @throws IOException when a required field is missing / empty
     */
    private static void readCommit(byte[] data, Client out) throws IOException {
        P r = new P(data);
        boolean[] seen = new boolean[5];
        while (r.more()) {
            r.next();
            if (r.field >= 1 && r.field <= 4) {
                once(r, seen);
                byte[] b = r.bytes();
                if (r.field == 1) out.commits = b;
                else if (r.field == 2) out.privateMessage = b;
                else if (r.field == 3) out.groupInfo = b;
                else out.auth = b;
            } else r.skip();
        }
        if (!seen[1] || !seen[3] || !seen[4] || out.commits.length == 0 || out.groupInfo.length == 0 || out.auth.length == 0)
            throw new IOException("client CommitBundle misses a required field");
    }

    /**
     * Reads a server commit bundle. A Welcome with its tree may come with no commit list, as Bugle sends at group creation.
     * @param data the encoded bundle
     * @param out  the message to fill
     * @throws IOException when the fields don't match / are empty
     */
    private static void readServerCommit(byte[] data, Server out) throws IOException {
        P r = new P(data);
        boolean[] seen = new boolean[5];
        while (r.more()) {
            r.next();
            if (r.field >= 1 && r.field <= 4) {
                once(r, seen);
                byte[] b = r.bytes();
                if (r.field == 1) out.commits = b;
                else if (r.field == 2) out.welcome = b;
                else if (r.field == 3) out.privateMessage = b;
                else out.tree = b;
            } else r.skip();
        }
        if (!seen[1] && !seen[2]) throw new IOException("server commit bundle holds neither a commit list nor a Welcome");
        if (seen[1] && out.commits.length == 0) throw new IOException("server commit list is empty");
        if (seen[2] != seen[4] || seen[2] && (out.welcome.length == 0 || out.tree.length == 0))
            throw new IOException("server Welcome and ratchet tree fields do not match");
    }

    /**
     * Reads an AcceptedMlsRcsMessage and its previous epoch identifier.
     * @param data the encoded receipt
     * @param out  the message to fill
     * @throws IOException when the message id is missing / invalid
     */
    private static void readAccepted(byte[] data, Server out) throws IOException {
        P r = new P(data);
        boolean[] seen = new boolean[3];
        while (r.more()) {
            r.next();
            if (r.field == 1 || r.field == 2) {
                once(r, seen);
                byte[] b = r.bytes();
                if (r.field == 1) out.messageId = utf8(b);
                else out.previous = readEpoch(b);
            } else r.skip();
        }
        if (!seen[1] || out.messageId.isEmpty()) throw new IOException("accepted-message receipt has an invalid message id");
    }

    /**
     * Reads the server's stored MLS group snapshot.
     * @param data the encoded snapshot
     * @param out  the message to fill
     * @throws IOException when a field has the wrong wire type / repeats
     */
    private static void readGroup(byte[] data, Server out) throws IOException {
        P r = new P(data);
        boolean[] seen = new boolean[4];
        while (r.more()) {
            r.next();
            if (r.field >= 1 && r.field <= 3) {
                once(r, seen);
                byte[] b = r.bytes();
                if (r.field == 1) out.groupInfo = b;
                else if (r.field == 2) out.tree = b;
                else out.proposals = b;
            } else r.skip();
        }
    }

    /**
     * Reads an RCC.16 EpochIdentifier protobuf.
     * @param data the encoded identifier
     * @return the epoch identifier
     * @throws IOException when a required field is missing / invalid
     */
    private static Epoch readEpoch(byte[] data) throws IOException {
        P r = new P(data);
        Epoch e = new Epoch();
        boolean[] seen = new boolean[4];
        while (r.more()) {
            r.next();
            if (r.field == 1 || r.field == 2) {
                if (r.wire != 0 || seen[r.field]) throw new IOException("epoch integer repeats or has the wrong wire type");
                seen[r.field] = true;
                long n = r.varint();
                if (r.field == 1) e.era = n;
                else e.epoch = n;
            } else if (r.field == 3) {
                once(r, seen);
                e.auth = r.bytes();
            } else r.skip();
        }
        if (!seen[1] || !seen[2] || !seen[3] || e.era < 0 || e.era > 0xffffffffL || e.auth.length == 0)
            throw new IOException("epoch identifier misses a required field");
        return e;
    }

    /**
     * Checks a known byte field for one occurrence and its length-delimited wire type.
     * @param r    the reader, at the field to check
     * @param seen the flags of fields read so far
     * @throws IOException when the field repeats / has the wrong wire type
     */
    private static void once(P r, boolean[] seen) throws IOException {
        if (r.field >= seen.length || seen[r.field] || r.wire != 2) throw new IOException("protobuf field repeats or has the wrong wire type");
        seen[r.field] = true;
    }

    /**
     * Checks a required byte field for a non-empty value.
     * @param b    the bytes
     * @param name the field name for the error text
     * @throws IOException when the bytes are null / empty
     */
    private static void req(byte[] b, String name) throws IOException {
        if (b == null || b.length == 0) throw new IOException(name + " is empty");
    }

    /**
     * Decodes UTF-8 and rejects malformed byte sequences.
     * @param b the bytes
     * @return the string
     * @throws IOException when the bytes aren't valid UTF-8
     */
    private static String utf8(byte[] b) throws IOException {
        try { return StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(b)).toString(); }
        catch (CharacterCodingException ex) { throw new IOException("message ID is not UTF-8", ex); }
    }

    /**
     * Holds one decoded ClientMlsRcsMessage.
     * @param field the field number
     * @param data  the bytes
     * @return this writer
     */
    static final class Client {
        int kind;
        byte[] proposals = new byte[0], commits = new byte[0], welcome = new byte[0], groupInfo = new byte[0], auth = new byte[0], tree = new byte[0], privateMessage = new byte[0];
    }

    /** Holds one decoded ServerMlsRcsMessage. */
    static final class Server {
        int kind;
        String messageId = "";
        byte[] proposals = new byte[0], commits = new byte[0], welcome = new byte[0], tree = new byte[0], groupInfo = new byte[0], privateMessage = new byte[0];
        Epoch previous;
    }

    /** Holds an accepted message's previous Era, Epoch, and authenticator. */
    static final class Epoch {
        long era, epoch;
        byte[] auth = new byte[0];
    }

    /** Writes protobuf length-delimited fields. */
    private static final class W {
        private final ByteArrayOutputStream out = new ByteArrayOutputStream();
        /** Writes one byte field. */
        W bytes(int field, byte[] data) { tag(field, 2); var((long)data.length); out.write(data, 0, data.length); return this; }
        /**
         * Writes one field tag.
         * @param field the field number
         * @param wire  the wire type
         */
        void tag(int field, int wire) { var((long)field << 3 | wire); }
        /**
         * Writes one unsigned varint.
         * @param n the value
         */
        void var(long n) { while ((n & ~127L) != 0) { out.write((int)(n & 127) | 128); n >>>= 7; } out.write((int)n); }
        /**
         * Returns the encoded protobuf bytes.
         * @return the bytes written so far
         */
        byte[] out() { return out.toByteArray(); }
    }

    /**
     * Reads protobuf fields with strict varint and length checks.
     * @param data the encoded message
     * @throws IOException when {@code data} is null
     */
    private static final class P {
        final byte[] data;
        int pos, field, wire;
        /** Starts a protobuf reader. */
        P(byte[] data) throws IOException { if (data == null) throw new IOException("protobuf input is null"); this.data = data; }
        /**
         * Checks whether unread bytes remain.
         * @return true when unread bytes remain
         */
        boolean more() { return pos < data.length; }
        /**
         * Reads a field tag.
         * @throws IOException when the tag is invalid
         */
        void next() throws IOException { long n = varint(); if (n < 0 || n > 0xffffffffL) throw new IOException("protobuf tag exceeds uint32"); field = (int)(n >>> 3); wire = (int)(n & 7); if (field == 0 || field > 536870911 || wire == 4 || wire > 5) throw new IOException("protobuf tag is invalid"); }
        /**
         * Reads a varint and rejects non-minimal encodings.
         * @return the value
         * @throws IOException when the varint is cut short / too long / not minimal
         */
        long varint() throws IOException {
            long n = 0;
            int shift = 0;
            while (shift < 64) {
                if (pos >= data.length) throw new IOException("protobuf varint ends early");
                int b = data[pos++] & 255;
                if (shift == 63 && (b & 254) != 0) throw new IOException("protobuf varint exceeds 64 bits");
                n |= (long)(b & 127) << shift;
                if ((b & 128) == 0) {
                    if (shift > 0 && b == 0) throw new IOException("protobuf varint is not minimal");
                    return n;
                }
                shift += 7;
            }
            throw new IOException("protobuf varint exceeds 64 bits");
        }
        /**
         * Reads one length-delimited field.
         * @return the bytes
         * @throws IOException when the wire type isn't length-delimited / the length runs past the input
         */
        byte[] bytes() throws IOException { if (wire != 2) throw new IOException("protobuf field is not length-delimited"); long n = varint(); if (n < 0 || n > data.length - pos) throw new IOException("protobuf field exceeds remaining input"); byte[] b = Arrays.copyOfRange(data, pos, pos + (int)n); pos += (int)n; return b; }
        /**
         * Skips one unknown field with a supported wire type.
         * @throws IOException when the field is cut short / its wire type isn't supported
         */
        void skip() throws IOException {
            if (wire == 0) varint();
            else if (wire == 1) move(8);
            else if (wire == 2) { long n = varint(); if (n < 0 || n > Integer.MAX_VALUE) throw new IOException("protobuf field is too large"); move((int)n); }
            else if (wire == 5) move(4);
            else throw new IOException("protobuf group wire types are unsupported");
        }
        /**
         * Advances over a fixed-size value.
         * @param n the byte count
         * @throws IOException when fewer than {@code n} bytes remain
         */
        void move(int n) throws IOException { if (n > data.length - pos) throw new IOException("protobuf field exceeds remaining input"); pos += n; }
    }
}
