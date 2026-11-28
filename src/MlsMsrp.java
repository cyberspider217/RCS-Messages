// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 oddbyte
package dev.oddbyte.jivingjibe;

import android.content.Context;
import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.PushbackInputStream;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;

/** Sends and receives complete CPIM entities over an authenticated MSRP TLS channel. */
final class MlsMsrp implements MlsLink.Pipe {
    private static final int HDR_MAX = 32768;
    private final PushbackInputStream in;
    private final OutputStream out;
    private final String loc, rem;
    private final int max;
    private String pend;
    private String tx, msg;
    private byte[] body;

    /** Holds a connection and its negotiated paths. */
    private MlsMsrp(InputStream src, OutputStream dst, String local, String remote, int limit) {
        in = new PushbackInputStream(new BufferedInputStream(src), 8192);
        out = dst;
        loc = path(local);
        rem = path(remote);
        if (limit < 1) throw new IllegalArgumentException("MSRP body limit must be positive");
        max = limit;
    }

    /** Validates a live TLS peer fingerprint from authenticated session signaling. */
    static MlsMsrp open(SSLSocket sock, String local, String remote, byte[] fp, int limit) throws IOException {
        if (sock == null || !sock.isConnected() || sock.isClosed() || sock.isInputShutdown() || sock.isOutputShutdown())
            throw new IOException("MSRP TLS socket is not connected and open");
        if (fp == null || fp.length != 32) throw new IOException("MSRP peer fingerprint must contain 32 bytes");
        SSLSession ses = sock.getSession();
        if (!ses.isValid()) throw new IOException("MSRP TLS session is invalid");
        Certificate[] certs = ses.getPeerCertificates();
        if (certs.length == 0 || !(certs[0] instanceof X509Certificate))
            throw new IOException("MSRP TLS peer has no X.509 leaf certificate");
        try {
            byte[] got = MessageDigest.getInstance("SHA-256").digest(certs[0].getEncoded());
            if (!MessageDigest.isEqual(fp, got)) throw new IOException("MSRP TLS peer fingerprint differs from negotiated identity");
        } catch (GeneralSecurityException ex) {
            throw new IOException("MSRP TLS peer certificate check failed", ex);
        }
        return new MlsMsrp(sock.getInputStream(), sock.getOutputStream(), local, remote, limit);
    }

    /** Sends one frozen CPIM entity and waits for its exact transaction response. */
    @Override public synchronized void send(String id, byte[] cpim) throws IOException {
        if (!id(id) || cpim == null || cpim.length > max) throw new IOException("MSRP message ID or body is invalid");
        if (!id.equals(MlsCpim.read(cpim).id)) throw new IOException("MSRP Message-ID differs from CPIM Message-ID");
        if (tx != null) {
            if (!id.equals(msg) || !Arrays.equals(cpim, body)) throw new RetryableException("A prior MSRP transaction still awaits its response");
            response(tx);
            tx = null;
            msg = null;
            body = null;
            return;
        }
        String tid;
        do { tid = UUID.randomUUID().toString().replace("-", ""); }
        while (hasEnd(cpim, tid));
        long len = cpim.length;
        String range = len == 0 ? "1-0/0" : len > 2048 ? "1-*/" + len : "1-" + len + "/" + len;
        String head = "MSRP " + tid + " SEND\r\nTo-Path: " + rem + "\r\nFrom-Path: " + loc
                + "\r\nMessage-ID: " + id + "\r\nByte-Range: " + range
                + "\r\nFailure-Report: yes\r\nContent-Type: message/cpim\r\n\r\n";
        tx = tid;
        msg = id;
        body = cpim.clone();
        out.write(head.getBytes(StandardCharsets.US_ASCII));
        out.write(cpim);
        out.write(("\r\n-------" + tid + "$\r\n").getBytes(StandardCharsets.US_ASCII));
        out.flush();
        response(tid);
        tx = null;
        msg = null;
        body = null;
    }

    /** Reads a complete incoming SEND and routes checked CPIM bytes to the MLS link. */
    void land(Context cx, Db db, MlsLink link) throws IOException, GeneralSecurityException {
        if (link == null || !link.owns(this)) throw new IOException("MSRP channel is not bound to this authenticated link");
        Inbound req = receive();
        link.land(cx, db, req.cpim);
        if (req.report == null || req.report.equalsIgnoreCase("yes")) respond(req, 200, "OK");
    }

    /** Reads a checked complete CPIM SEND without routing it to the MLS link. */
    synchronized Inbound receive() throws IOException {
        Req req = request();
        if (!req.id.equals(MlsCpim.read(req.body).id)) throw new IOException("MSRP Message-ID differs from CPIM Message-ID");
        return new Inbound(req.tid, req.id, req.body, req.from, req.report);
    }

    /** Sends a transaction response for a received request. */
    synchronized void respond(Inbound req, int code, String phrase) throws IOException {
        if (req == null || code < 200 || code > 699 || phrase == null || !phrase.matches("[A-Za-z0-9 -]{1,64}"))
            throw new IllegalArgumentException("MSRP response fields are invalid");
        reply(req.tid, code, phrase);
    }

    /** Reads a request, preserving an in-flight crossed SEND start line. */
    private Req request() throws IOException {
        String start = pend;
        pend = null;
        if (start == null) start = line();
        String[] bits = start.split(" ", -1);
        if (bits.length != 3 || !bits[0].equals("MSRP") || !tid(bits[1]) || !bits[2].equals("SEND"))
            throw new IOException("Expected one MSRP SEND request");
        Map<String,String> hs = headers(true, bits[1]);
        String to = need(hs, "to-path"), from = need(hs, "from-path"), mid = need(hs, "message-id");
        if (!loc.equals(to)) throw new IOException("MSRP To-Path does not match the negotiated local path");
        if (!rem.equals(from)) throw new IOException("MSRP From-Path does not match the negotiated remote path");
        if (!id(mid)) throw new IOException("MSRP Message-ID is invalid");
        if (!"message/cpim".equals(media(need(hs, "content-type"))))
            throw new IOException("MSRP Content-Type is not message/cpim");
        String rep = hs.get("failure-report");
        if (rep != null && !rep.equalsIgnoreCase("yes") && !rep.equalsIgnoreCase("partial") && !rep.equalsIgnoreCase("no"))
            throw new IOException("MSRP Failure-Report value is invalid");
        byte[] data = chunk(bits[1]);
        if (data.length > max) throw new IOException("MSRP body exceeds the configured limit");
        String range = need(hs, "byte-range");
        long len = data.length;
        String want = len == 0 ? "1-0/0" : len > 2048 ? "1-*/" + len : "1-" + len + "/" + len;
        if (!want.equals(range)) throw new IOException("MSRP Byte-Range does not describe the complete body");
        return new Req(bits[1], mid, data, from, rep);
    }

    /** Reads an exact transaction response or leaves a crossed SEND for the inbound turn. */
    private void response(String want) throws IOException {
        String start = line();
        String[] bits = start.split(" ", 4);
        if (bits.length < 3 || !bits[0].equals("MSRP") || !tid(bits[1]))
            throw new IOException("Invalid MSRP response start line");
        if (bits[2].equals("SEND")) {
            if (bits.length != 3) throw new IOException("Invalid crossed MSRP SEND start line");
            pend = start;
            throw new RetryableException("An incoming MSRP SEND crossed the pending transaction");
        }
        if (!bits[1].equals(want) || !bits[2].matches("[1-6][0-9]{2}"))
            throw new IOException("MSRP response transaction ID or status is invalid");
        Map<String,String> hs = headers(false, bits[1]);
        if (!loc.equals(need(hs, "to-path")) || !rem.equals(need(hs, "from-path")))
            throw new IOException("MSRP response paths do not match the negotiated paths");
        int code = Integer.parseInt(bits[2]);
        if (code != 200) throw new IOException("MSRP transaction refused with status " + bits[2]
                + (bits.length == 4 ? " " + bits[3] : ""));
    }

    /** Writes the response for a valid incoming SEND. */
    private void reply(String tid, int code, String phrase) throws IOException {
        String res = "MSRP " + tid + " " + code + " " + phrase + "\r\nTo-Path: " + rem
                + "\r\nFrom-Path: " + loc + "\r\n-------" + tid + "$\r\n";
        out.write(res.getBytes(StandardCharsets.US_ASCII));
        out.flush();
    }

    /** Reads bounded headers or the response delimiter. */
    private Map<String,String> headers(boolean request, String tid) throws IOException {
        Map<String,String> hs = new HashMap<>();
        int used = 0;
        boolean content = false;
        while (true) {
            String row = line();
            used += row.length() + 2;
            if (used > HDR_MAX) throw new IOException("MSRP headers exceed the configured framing limit");
            if (request && row.isEmpty()) return hs;
            if (!request && row.equals("-------" + tid + "$")) return hs;
            if (content) throw new IOException("MSRP Content-Type is not the last header");
            int pos = row.indexOf(':');
            if (pos < 1 || row.charAt(pos + 1) != ' ' || row.length() <= pos + 2)
                throw new IOException("Invalid MSRP header line");
            String name = row.substring(0, pos).toLowerCase(Locale.ROOT);
            String val = row.substring(pos + 2);
            if (!name.matches("[a-z][a-z0-9-]*") || hs.put(name, val) != null)
                throw new IOException("Repeated or invalid MSRP header");
            content = request && name.equals("content-type");
        }
    }

    /** Reads a complete MIME body up to the transaction delimiter. */
    private byte[] chunk(String tid) throws IOException {
        byte[] mark = ("\r\n-------" + tid).getBytes(StandardCharsets.US_ASCII);
        ByteArrayOutputStream data = new ByteArrayOutputStream();
        while (true) {
            int first = in.read();
            if (first < 0) throw new EOFException("MSRP connection ended inside the body");
            if (first == '\r') {
                byte[] tail = new byte[mark.length + 2];
                int got = readN(tail, 0, tail.length);
                if (got < 0) throw new EOFException("MSRP connection ended inside a delimiter candidate");
                byte[] cand = new byte[tail.length + 1];
                cand[0] = (byte) first;
                System.arraycopy(tail, 0, cand, 1, tail.length);
                boolean same = Arrays.equals(mark, Arrays.copyOf(cand, mark.length));
                int flag = cand[mark.length] & 255;
                boolean end = same && (flag == '$' || flag == '+' || flag == '#')
                        && cand[mark.length + 1] == '\r' && cand[mark.length + 2] == '\n';
                if (end && flag != '$') throw new IOException("MSRP SEND does not contain the complete CPIM message");
                if (end) return data.toByteArray();
                add(data, first);
                in.unread(tail);
            } else add(data, first);
        }
    }

    /** Reads a strict ASCII line terminated by CRLF. */
    private String line() throws IOException {
        ByteArrayOutputStream row = new ByteArrayOutputStream();
        while (row.size() <= 8192) {
            int val = in.read();
            if (val < 0) throw new EOFException("MSRP connection ended inside a line");
            if (val == '\n') {
                byte[] bytes = row.toByteArray();
                if (bytes.length == 0 || bytes[bytes.length - 1] != '\r') throw new IOException("MSRP line lacks CRLF");
                return ascii(bytes, bytes.length - 1);
            }
            if (val > 126 || val < 32 && val != '\r') throw new IOException("MSRP line contains a non-ASCII control byte");
            row.write(val);
        }
        throw new IOException("MSRP line exceeds the framing limit");
    }

    /** Reads an exact number of bytes from the pushback stream. */
    private int readN(byte[] dst, int off, int len) throws IOException {
        int n = 0;
        while (n < len) {
            int got = in.read(dst, off + n, len - n);
            if (got < 0) return -1;
            n += got;
        }
        return n;
    }

    /** Appends a body byte while enforcing the configured bound. */
    private void add(ByteArrayOutputStream dst, int val) throws IOException {
        if (dst.size() >= max) throw new IOException("MSRP body exceeds the configured limit");
        dst.write(val);
    }

    /** Checks for a delimiter collision before writing a SEND. */
    private static boolean hasEnd(byte[] data, String tid) {
        byte[] end = ("\r\n-------" + tid).getBytes(StandardCharsets.US_ASCII);
        outer: for (int n = 0; n <= data.length - end.length; n++) {
            for (int x = 0; x < end.length; x++) if (data[n + x] != end[x]) continue outer;
            return true;
        }
        return false;
    }

    /** Parses a strict ASCII header value. */
    private static String need(Map<String,String> hs, String name) throws IOException {
        String val = hs.get(name);
        if (val == null || val.isEmpty()) throw new IOException("Missing MSRP " + name + " header");
        return val;
    }

    /** Removes MIME parameters and normalizes the media type. */
    private static String media(String val) { return val.split(";", 2)[0].trim().toLowerCase(Locale.ROOT); }

    /** Decodes a line after its CRLF marker. */
    private static String ascii(byte[] data, int len) throws IOException {
        for (int n = 0; n < len; n++) if ((data[n] & 255) > 126 || (data[n] & 255) < 32 && data[n] != '\t')
            throw new IOException("MSRP header contains a non-ASCII control byte");
        return new String(data, 0, len, StandardCharsets.US_ASCII);
    }

    /** Checks a protocol identifier used as a Message-ID. */
    private static boolean id(String val) { return val != null && val.matches("[A-Za-z0-9._:+-]{1,256}"); }

    /** Checks a transaction identifier with at least 64 bits of entropy. */
    private static boolean tid(String val) { return val != null && val.matches("[A-Za-z0-9]{16,64}"); }

    /** Checks that a negotiated path is an exact printable URI value. */
    private static String path(String val) {
        if (val == null || val.isEmpty() || val.length() > 4096 || !val.matches("[\\x21-\\x7e]+"))
            throw new IllegalArgumentException("MSRP path must be one printable negotiated URI");
        return val;
    }

    /** Holds a path-checked CPIM message and its MSRP response fields. */
    static final class Inbound {
        final String tid, id, from, report;
        final byte[] cpim;
        Inbound(String t, String i, byte[] b, String f, String r) {
            tid=t; id=i; cpim=b.clone(); from=f; report=r;
        }
    }

    /** Holds an accepted complete SEND. */
    private static final class Req {
        final String tid, id, from, report;
        final byte[] body;
        Req(String t, String i, byte[] b, String f, String r) { tid=t; id=i; body=b; from=f; report=r; }
    }

    /** Marks a crossed or pending transaction that can be retried on the same channel. */
    static final class RetryableException extends IOException {
        private static final long serialVersionUID = 1L;
        RetryableException(String msg) { super(msg); }
    }
}
