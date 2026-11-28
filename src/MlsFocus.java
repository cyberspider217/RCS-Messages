// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 oddbyte
package dev.oddbyte.jivingjibe;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Holds the RCC.16 INVITE and accepted-control correlation. */
final class MlsFocus {
    private static final Pattern TOK = Pattern.compile("[A-Za-z0-9.!%*_+`'~]+");
    private static final Pattern DEC = Pattern.compile("0|[1-9][0-9]*");

    /** Blocks instances of this static helper. */
    private MlsFocus() {}

    /** Identifies the authenticated SIP connection for an invitation. */
    interface Transport {
        /** @return true while the connection has an authenticated peer. */
        boolean authenticated();
        /** @return stable identity of the SIP connection. */
        Object connection();
        /** Returns the MSRP channel that this SIP dialog negotiated. */
        default MlsMsrp media() { return null; }
    }

    /** Holds the body and content type for the SIP INVITE. */
    static final class Request {
        private final byte[] body;
        private final String type;
        private final String handle;

        /** Creates an immutable request from its encoded MIME body. */
        private Request(byte[] body, String type, String handle) {
            this.body = body.clone();
            this.type = type;
            this.handle = handle;
        }

        /** @return a copy of the multipart body. */
        byte[] body() { return body.clone(); }
        /** @return the multipart content type and boundary. */
        String contentType() { return type; }
        /** @return the unique local correlation handle. */
        String handle() { return handle; }
    }

    /** Holds a pending invitation, its MLS state, and its SIP dialog. */
    static final class Pending {
        private final Transport transport;
        private final Object connection;
        private final String line;
        private final String chat;
        private final String call;
        private final int seq;
        private final String from;
        private final String to;
        private final String branch;
        private final String msg;
        private final byte[] group;
        private final byte[] nextAuth;
        private final long era;
        private final long epoch;
        private final long prevEra;
        private final long prevEpoch;
        private final byte[] prevAuth;
        private final String want;
        private final Request request;
        private String token;
        private String toTag;
        private boolean sipOk;
        private boolean open = true;

        /** Copies all local invitation correlation values. */
        private Pending(Transport transport, Object connection, String line, String chat,
                String call, int seq, String from, String to, String branch, String msg, byte[] group,
                byte[] nextAuth, long era, long epoch, long prevEra, long prevEpoch,
                byte[] prevAuth, String want, Request request) {
            this.transport = transport;
            this.connection = connection;
            this.line = line;
            this.chat = chat;
            this.call = call;
            this.seq = seq;
            this.from = from;
            this.to = to;
            this.branch = branch;
            this.msg = msg;
            this.group = group.clone();
            this.nextAuth = nextAuth.clone();
            this.era = era;
            this.epoch = epoch;
            this.prevEra = prevEra;
            this.prevEpoch = prevEpoch;
            this.prevAuth = prevAuth.clone();
            this.want = want;
            this.request = request;
        }

        /** @return the complete multipart INVITE body and its local handle. */
        Request request() { return request; }
        /** @return true until a matching refusal or accepted control response closes it. */
        boolean pending() { return open; }
    }

    /** Holds a private proof for the group coordinator's activation CAS. */
    static final class Proof {
        final String line;
        final String chat;
        final long era;
        private final byte[] group;
        private final byte[] auth;
        final long epoch;
        final String token;
        final String handle;
        final String call;
        final String toTag;
        final String msg;
        final MlsMsrp media;

        /** Creates proof after both SIP and MSRP checks pass. */
        private Proof(Pending p) {
            line = p.line;
            chat = p.chat;
            era = p.era;
            group = p.group.clone();
            auth = p.nextAuth.clone();
            epoch = p.epoch;
            token = p.token;
            handle = p.request.handle();
            call = p.call;
            toTag = p.toTag;
            msg = p.msg;
            media = p.transport.media();
        }

        /** @return a copy of the MLS group identifier. */
        byte[] gid() { return group.clone(); }
        /** @return a copy of the next epoch authenticator. */
        byte[] ea() { return auth.clone(); }
    }

    /**
     * Creates a pending INVITE and its RCC.16 multipart body.
     *
     * @param tr the authenticated transport for this invitation
     * @param line the sending account line
     * @param chat the local conversation identifier
     * @param call the SIP Call-ID
     * @param seq the INVITE CSeq number
     * @param from the request From value, including its tag
     * @param to the request To URI and parameters without a response tag
     * @param branch the top Via branch value
     * @param msg the original CPIM message ID for the initial commit
     * @param group the MLS group identifier
     * @param era the expected RCC.16 Era-ID
     * @param epoch the expected MLS epoch in the SIP response
     * @param nextAuth the epoch authenticator of the initial committed state
     * @param prevEra the expected prior Era-ID in AcceptedMlsRcsMessage
     * @param prevEpoch the expected prior MLS epoch in AcceptedMlsRcsMessage
     * @param prevAuth the expected prior epoch authenticator
     * @param want the expected focus token / null for first creation
     * @param sdp the SDP part, always first
     * @param list the resource-list part for a group / null for a direct chat
     * @param cpim the prewrapped message/mls-rcs-client CPIM bytes
     * @return the pending invite
     * @throws IOException when the transport / inputs are invalid
     */
    static Pending start(Transport tr, String line, String chat, String call, int seq,
            String from, String to, String branch, String msg, byte[] group, long era,
            long epoch, byte[] nextAuth,
            long prevEra, long prevEpoch, byte[] prevAuth, String want,
            byte[] sdp, byte[] list, byte[] cpim) throws IOException {
        if (tr == null || !tr.authenticated() || tr.connection() == null)
            throw new IOException("SIP transport is not authenticated");
        if (empty(line) || empty(chat) || empty(call) || seq < 1 || empty(from) || empty(to)
                || empty(branch) || empty(msg)
                || group == null || group.length == 0 || era < 0 || era > 0xffffffffL
                || epoch < 0 || prevEra < 0 || prevEra > 0xffffffffL || prevEpoch < 0
                || nextAuth == null || nextAuth.length == 0 || prevAuth == null || prevAuth.length == 0
                || want != null && !token(want) || sdp == null || sdp.length == 0
                || cpim == null || cpim.length == 0 || list != null && list.length == 0)
            throw new IOException("RCC.16 INVITE inputs are incomplete or invalid");
        String handle = UUID.randomUUID().toString();
        String bound = "rcc16-" + handle;
        byte[] body = mime(bound, sdp, list, cpim);
        return new Pending(tr, tr.connection(), line, chat, call, seq, from, to, branch, msg,
                group, nextAuth, era, epoch, prevEra, prevEpoch, prevAuth, want,
                new Request(body, "multipart/mixed; boundary=\"" + bound + "\"", handle));
    }

    /**
     * Checks the completed SIP response and saves its dialog token for the MSRP step.
     *
     * @param p the pending invitation
     * @param tr the transport that received the SIP response
     * @param rs the parsed SIP response with duplicate headers preserved
     * @return true for a valid 200 OK / false for a matching final service refusal
     * @throws IOException when the response is malformed / stale / mismatched
     */
    static boolean sip(Pending p, Transport tr, Rs rs) throws IOException {
        scope(p, tr);
        if (!p.open || p.sipOk) throw new IOException("INVITE response is stale or repeated");
        if (rs == null) throw new IOException("INVITE response is absent");
        dialog(p, rs);
        if (rs.code >= 300 && rs.code <= 699) {
            p.open = false;
            return false;
        }
        if (rs.code != 200) throw new IOException("INVITE response is not a completed 200 OK");
        long gotEra = number(one(rs, "mls-era"), 0xffffffffL, "MLS-Era");
        long gotEpoch = number(one(rs, "mls-epoch"), Long.MAX_VALUE, "MLS-Epoch");
        String tok = one(rs, "mls-opaque-token");
        if (gotEra != p.era || gotEpoch != p.epoch)
            throw new IOException("INVITE MLS Era or epoch does not match the pending invitation");
        if (!token(tok) || p.want != null && !p.want.equals(tok))
            throw new IOException("INVITE MLS opaque token is invalid or unexpected");
        p.token = tok;
        p.toTag = tag(one(rs, "to"));
        p.sipOk = true;
        return true;
    }

    /**
     * Checks the matching server MSRP acceptance before creating the coordinator proof.
     *
     * @param p the pending invite with a valid completed SIP 200 response
     * @param tr the authenticated transport carrying the MSRP response
     * @param cpim the server-wrapped message/mls-rcs-server CPIM bytes
     * @return the activation proof for the coordinator
     * @throws IOException when the control response is malformed / doesn't match
     */
    static Proof accepted(Pending p, Transport tr, byte[] cpim) throws IOException {
        scope(p, tr);
        if (!p.open || !p.sipOk) throw new IOException("MLS control acceptance has no pending SIP dialog");
        if (cpim == null || cpim.length == 0) throw new IOException("MLS control acceptance is absent");
        Cpim entity = cpim(cpim);
        if (!"message/mls-rcs-server".equals(entity.type))
            throw new IOException("MLS control acceptance has an invalid content type");
        if (entity.era != p.era) throw new IOException("MLS control acceptance era does not match");
        if (!p.msg.equals(entity.original)) throw new IOException("MLS control acceptance Original-Message-ID does not match");
        Ack ack = ack(entity.body);
        if (!p.msg.equals(ack.msg)) throw new IOException("MLS control acceptance message ID does not match");
        if (ack.era != p.prevEra || ack.epoch != p.prevEpoch || !Arrays.equals(ack.auth, p.prevAuth))
            throw new IOException("MLS control acceptance previous epoch does not match");
        p.open = false;
        return new Proof(p);
    }

    /** Checks that an operation uses the same live authenticated connection. */
    private static void scope(Pending p, Transport tr) throws IOException {
        if (p == null || tr == null || !p.open || tr != p.transport || !tr.authenticated()
                || tr.connection() != p.connection)
            throw new IOException("SIP or MSRP response is not from the pending authenticated transport");
    }

    /** Checks the response dialog against the pending request. */
    private static void dialog(Pending p, Rs rs) throws IOException {
        if (!p.call.equals(one(rs, "call-id"))) throw new IOException("INVITE Call-ID does not match");
        if (!p.from.equals(one(rs, "from"))) throw new IOException("INVITE From identity does not match");
        String to = one(rs, "to");
        if (!p.to.equals(uri(to)) || empty(tag(to))) throw new IOException("INVITE To dialog does not match");
        if (!(p.seq + " INVITE").equalsIgnoreCase(one(rs, "cseq")))
            throw new IOException("INVITE CSeq does not match");
        List<String> vias = rs.hds("via");
        if (vias.isEmpty()) throw new IOException("INVITE response has no Via");
        Matcher m = Pattern.compile("(?:^|;)\\s*branch=([^;\\s]+)", Pattern.CASE_INSENSITIVE).matcher(vias.get(0));
        if (!m.find() || !p.branch.equals(m.group(1))) throw new IOException("INVITE Via branch does not match");
    }

    /** Parses the RFC 3862 CPIM headers and keeps its binary server payload. */
    private static Cpim cpim(byte[] data) throws IOException {
        int hEnd = boundary(data, 0);
        int cStart = hEnd + 4;
        int cEnd = boundary(data, cStart);
        String[] hdrs = ascii(data, 0, hEnd).split("\\r\\n", -1);
        Map<String, String> ns = new HashMap<>();
        Map<String, String> fields = new HashMap<>();
        for (String hdr : hdrs) {
            int colon = hdr.indexOf(':');
            if (colon < 1) throw new IOException("Invalid CPIM header");
            String name = hdr.substring(0, colon).trim();
            String value = hdr.substring(colon + 1).trim();
            if (name.equalsIgnoreCase("NS")) {
                int sep = value.indexOf(" <");
                if (sep < 1 || !value.endsWith(">") || ns.put(value.substring(0, sep), value.substring(sep + 2, value.length() - 1)) != null)
                    throw new IOException("Invalid or repeated CPIM namespace");
            } else if (fields.put(name.toLowerCase(Locale.ROOT), value) != null) {
                throw new IOException("Repeated CPIM header");
            }
        }
        for (String name : new String[]{"from", "to", "datetime"})
            if (empty(fields.get(name))) throw new IOException("CPIM header is missing " + name);
        String era = null, original = null;
        for (String hdr : hdrs) {
            int colon = hdr.indexOf(':');
            String name = hdr.substring(0, colon).trim();
            if (name.equalsIgnoreCase("NS")) continue;
            int dot = name.indexOf('.');
            if (dot < 1) continue;
            String space = ns.get(name.substring(0, dot));
            if (space == null) throw new IOException("CPIM header uses an unknown namespace");
            String ext = name.substring(dot + 1);
            if (space.equals("http://www.gsma.com/rcs/mls") && ext.equalsIgnoreCase("Era-ID")) era = fields.get(name.toLowerCase(Locale.ROOT));
            if (space.equals("http://www.gsma.com/rcs/mls") && ext.equalsIgnoreCase("Original-Message-ID")) original = fields.get(name.toLowerCase(Locale.ROOT));
        }
        if (era == null || !DEC.matcher(era).matches()) throw new IOException("Missing or invalid CPIM Era-ID");
        long eraNum = number(era, 0xffffffffL, "CPIM Era-ID");
        if (empty(original) || !original.matches("[!#$%&'*+\\-.^_`|~0-9A-Za-z]+"))
            throw new IOException("Missing or invalid CPIM Original-Message-ID");
        String[] chdrs = ascii(data, cStart, cEnd).split("\\r\\n", -1);
        String type = null;
        boolean lengthSeen = false;
        for (String hdr : chdrs) {
            int colon = hdr.indexOf(':');
            if (colon < 1) throw new IOException("Invalid CPIM content header");
            String name = hdr.substring(0, colon).trim();
            String value = hdr.substring(colon + 1).trim();
            if (name.equalsIgnoreCase("Content-Type") && type == null) type = value.toLowerCase(Locale.ROOT);
            else if (name.equalsIgnoreCase("Content-Length") && !lengthSeen
                    && Integer.toString(data.length - cEnd - 4).equals(value)) lengthSeen = true;
            else throw new IOException("Unsupported or repeated CPIM content header");
        }
        if (type == null) throw new IOException("CPIM entity has no Content-Type");
        return new Cpim(type, eraNum, original, Arrays.copyOfRange(data, cEnd + 4, data.length));
    }

    /** Finds a strict CRLF header boundary. */
    private static int boundary(byte[] data, int start) throws IOException {
        for (int at = start; at <= data.length - 4; at++) {
            int c = data[at] & 255;
            if (c == 13 && data[at + 1] == 10 && data[at + 2] == 13 && data[at + 3] == 10) return at;
            if (c > 126 || c < 32 && c != 13 && c != 10 || c == 13 && data[at + 1] != 10 || c == 10 && (at == start || data[at - 1] != 13))
                throw new IOException("Invalid CPIM header byte");
        }
        throw new IOException("CPIM entity has no header boundary");
    }

    /** Decodes a bounded ASCII header block. */
    private static String ascii(byte[] data, int start, int end) throws IOException {
        for (int at = start; at < end; at++) if ((data[at] & 255) > 126 || (data[at] & 255) < 32 && data[at] != 13 && data[at] != 10)
            throw new IOException("Invalid CPIM header byte");
        return new String(data, start, end - start, StandardCharsets.US_ASCII);
    }

    /** Holds the checked RFC 3862 envelope and binary server message. */
    private static final class Cpim {
        final String type, original;
        final long era;
        final byte[] body;
        Cpim(String type, long era, String original, byte[] body) {
            this.type = type; this.era = era; this.original = original; this.body = body;
        }
    }

    /** Parses an AcceptedMlsRcsMessage from the server oneof. */
    private static Ack ack(byte[] data) throws IOException {
        Pbr outer = new Pbr(data);
        byte[] body = null;
        while (outer.more()) {
            outer.next();
            if (outer.fld >= 1 && outer.fld <= 4) {
                if (outer.fld != 4 || outer.wt != 2 || body != null)
                    throw new IOException("Duplicate or malformed accepted MLS response");
                body = outer.blob();
            } else outer.skip();
        }
        if (body == null) throw new IOException("MLS server response is not AcceptedMlsRcsMessage");
        Pbr accepted = new Pbr(body);
        String msg = null;
        byte[] epoch = null;
        while (accepted.more()) {
            accepted.next();
            if (accepted.fld == 1) {
                if (accepted.wt != 2 || msg != null) throw new IOException("Duplicate or malformed accepted message ID");
                msg = new String(accepted.blob(), StandardCharsets.UTF_8);
            } else if (accepted.fld == 2) {
                if (accepted.wt != 2 || epoch != null) throw new IOException("Duplicate or malformed accepted epoch");
                epoch = accepted.blob();
            } else accepted.skip();
        }
        if (empty(msg) || epoch == null) throw new IOException("Accepted MLS response lacks its ID or prior epoch");
        Pbr id = new Pbr(epoch);
        Long era = null, ep = null;
        byte[] auth = null;
        while (id.more()) {
            id.next();
            if (id.fld == 1) {
                if (id.wt != 0 || era != null) throw new IOException("Duplicate or malformed accepted Era-ID");
                era = id.vi();
            } else if (id.fld == 2) {
                if (id.wt != 0 || ep != null) throw new IOException("Duplicate or malformed accepted epoch ID");
                ep = id.vi();
            } else if (id.fld == 3) {
                if (id.wt != 2 || auth != null) throw new IOException("Duplicate or malformed accepted authenticator");
                auth = id.blob();
            } else id.skip();
        }
        if (era == null || ep == null || auth == null || auth.length == 0)
            throw new IOException("Accepted MLS response lacks complete prior epoch data");
        return new Ack(msg, era, ep, auth);
    }

    /** Holds parsed accepted-message fields until all pending checks pass. */
    private static final class Ack {
        final String msg;
        final long era;
        final long epoch;
        final byte[] auth;
        Ack(String msg, long era, long epoch, byte[] auth) {
            this.msg = msg; this.era = era; this.epoch = epoch; this.auth = auth;
        }
    }

    /** Reads a required SIP header and rejects duplicate / empty values. */
    private static String one(Rs rs, String name) throws IOException {
        List<String> vals = rs.hds(name);
        if (vals.size() != 1 || empty(vals.get(0))) throw new IOException("Missing, duplicate, or empty SIP " + name + " header");
        return vals.get(0).trim();
    }

    /** Parses a canonical unsigned decimal extension value. */
    private static long number(String value, long max, String name) throws IOException {
        if (!DEC.matcher(value).matches()) throw new IOException("Malformed " + name + " header");
        try {
            long n = Long.parseLong(value);
            if (n > max) throw new IOException(name + " exceeds its allowed range");
            return n;
        } catch (NumberFormatException ex) {
            throw new IOException("Malformed " + name + " header", ex);
        }
    }

    /** Checks the RFC token alphabet for MLS-Opaque-Token. */
    private static boolean token(String value) { return value != null && TOK.matcher(value).matches(); }

    /** Extracts a SIP URI from a name-address value. */
    private static String uri(String value) {
        int a = value.indexOf('<'), b = value.indexOf('>');
        if (a >= 0 && b > a) return value.substring(a + 1, b).trim();
        int semi = value.indexOf(';');
        return semi < 0 ? value.trim() : value.substring(0, semi).trim();
    }

    /** Extracts a SIP tag parameter and rejects duplicate tags. */
    private static String tag(String value) throws IOException {
        Matcher m = Pattern.compile("(?:^|;)\\s*tag=([^;\\s]+)", Pattern.CASE_INSENSITIVE).matcher(value);
        if (!m.find()) return null;
        String got = m.group(1);
        if (m.find()) throw new IOException("Duplicate SIP tag parameter");
        return got;
    }

    /** Encodes the exact RCC.16 MIME part order. */
    private static byte[] mime(String boundary, byte[] sdp, byte[] list, byte[] cpim) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        part(out, boundary, "application/sdp", sdp);
        if (list != null) part(out, boundary, "application/resource-lists+xml", list);
        part(out, boundary, "message/cpim", cpim);
        write(out, "--" + boundary + "--\r\n");
        return out.toByteArray();
    }

    /** Writes a MIME part with its exact byte length. */
    private static void part(ByteArrayOutputStream out, String boundary, String type, byte[] data) throws IOException {
        write(out, "--" + boundary + "\r\nContent-Type: " + type + "\r\nContent-Length: "
                + data.length + "\r\n\r\n");
        out.write(data);
        write(out, "\r\n");
    }

    /** Writes UTF-8 MIME framing bytes. */
    private static void write(ByteArrayOutputStream out, String text) throws IOException {
        out.write(text.getBytes(StandardCharsets.UTF_8));
    }

    /** Checks whether a string is absent or empty. */
    private static boolean empty(String value) { return value == null || value.isEmpty(); }
}
