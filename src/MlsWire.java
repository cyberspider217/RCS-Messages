// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 oddbyte
package dev.oddbyte.jivingjibe;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Locale;

/** Maps RCS MLS content and CPIM headers to the message transport. */
final class MlsWire {
    static final String MT = "message/mls", NS = "http://www.gsma.com/rcs/mls", IM = "urn:ietf:params:imdn";
    String mime, id, era, auth, orig;
    /** Messages (fork): the outer message headers outside the MLS / IMDN namespaces, as {namespace, name, value}. */
    String[][] outer = new String[0][];
    byte[] body;
    private int parts;

    /** Wraps an MLS PrivateMessage without generating a new CPIM message ID. */
    static byte[] part(String id, long era, byte[] ea, byte[] ct) throws IOException {
        if (ea.length != 32 || ct.length < 4 || ct[0] != 0 || ct[1] != 1 || ct[2] != 0 || ct[3] != 2) throw new IOException("Invalid MLS PrivateMessage or epoch authenticator");
        if (!id.matches("[A-Za-z0-9._:+=-]{1,256}") || era < 0 || era > 0xffffffffL) throw new IOException("Invalid CPIM message ID or era");
        return Tgm.grch(Tgm.grcc(MT, ct), Tgm.grca(IM, "Message-ID", id), Tgm.grca(IM, "Disposition-Notification", "positive-delivery, negative-delivery"), Tgm.grca(NS, "Era-ID", Long.toString(era)), Tgm.grca(NS, "Epoch-Authenticator", Base64.getEncoder().encodeToString(ea)));
    }

    /** Reads the inbound body and checks that one MLS part accounts for the whole content. */
    static MlsWire read(byte[] data) throws IOException {
        MlsWire m = new MlsWire();
        int wrap = 0;
        boolean env = false;
        Pbr rd = new Pbr(data);
        while (rd.more()) {
            rd.next();
            if (rd.fld == 101 && rd.wt == 2) {
                env = true;
                wrap++;
                m.scan(rd.blob());
            } else rd.skip();
        }
        if (!env) m.scan(data);
        if (m.mime == null) return null;
        if (wrap > 1 || m.parts != 1 || m.body == null || m.body.length == 0) throw new IOException("Missing or mixed MLS message content");
        rd = new Pbr(data);
        while (rd.more()) {
            rd.next();
            if (rd.wt == 2 && rd.fld == (env ? 13 : 2)) m.hdr(rd.blob(), env);
            else rd.skip();
        }
        if (env) {
            String id = new String(one(data, 2), StandardCharsets.US_ASCII);
            if (!id.isEmpty()) {
                if (m.id != null && !id.equals(m.id)) throw new IOException("Conflicting outer MLS message IDs");
                m.id = id;
            }
        }
        return m;
    }

    /** Reads a content block from the bare payload or from the server's field 101. */
    private void scan(byte[] data) throws IOException {
        Pbr rd = new Pbr(data);
        while (rd.more()) {
            rd.next();
            if (rd.wt != 2) { rd.skip(); continue; }
            int fd = rd.fld;
            byte[] bb = rd.blob();
            if (fd == 1) {
                if (!typed(bb)) continue;
                parts++;
                byte[] tp = one(bb, 1);
                if (tp.length == 0) continue;
                String ct = new String(tp, StandardCharsets.US_ASCII).toLowerCase(Locale.ROOT).split(";", 2)[0].trim();
                if (ct.equals(MT) || ct.equals("message/mls-rcs-server") || ct.equals("message/mls-rcs-client")) {
                    if (mime != null) throw new IOException("Duplicate MLS content");
                    mime = ct;
                    Pbr pr = new Pbr(bb);
                    int nt = 0;
                    while (pr.more()) {
                        pr.next();
                        if (pr.wt == 2 && (pr.fld == 2 || pr.fld == 3)) {
                            if (body != null) throw new IOException("Duplicate MLS body");
                            body = pr.blob();
                        } else if (pr.fld == 1) {
                            nt++;
                            pr.skip();
                        } else pr.skip();
                    }
                    if (nt != 1) throw new IOException("Ambiguous MLS content type");
                }
            }
        }
    }

    /**
     * Tells a content part from other field 1 data, such as the sender block of a receipt.
     * @param src the field 1 bytes
     * @return true when every field 1 inside is length-delimited, so it can hold a content type
     * @throws IOException when the bytes do not decode
     */
    private static boolean typed(byte[] src) throws IOException {
        Pbr rd = new Pbr(src);
        while (rd.more()) {
            rd.next();
            if (rd.fld == 1 && rd.wt != 2) return false;
            rd.skip();
        }
        return true;
    }

    /** Reads a single byte field. A duplicate or wrong wire type raises IOException. */
    private static byte[] one(byte[] src, int fn) throws IOException {
        Pbr rd = new Pbr(src);
        byte[] val = null;
        while (rd.more()) {
            rd.next();
            if (rd.fld != fn) { rd.skip(); continue; }
            if (val != null || rd.wt != 2) throw new IOException("Conflicting MLS envelope field " + fn);
            val = rd.blob();
        }
        return val == null ? new byte[0] : val;
    }

    /** Reads a CPIM header triple and rejects duplicate security fields. */
    private void hdr(byte[] src, boolean nest) throws IOException {
        byte[] ns = one(src, 1);
        if (nest) ns = one(ns, 1);
        String sp = new String(ns, StandardCharsets.UTF_8);
        String nm = new String(one(src, 2), StandardCharsets.US_ASCII);
        String vl = new String(one(src, 3), StandardCharsets.US_ASCII);
        if (NS.equals(sp) && "Era-ID".equalsIgnoreCase(nm)) era = once(era, vl);
        if (NS.equals(sp) && "Epoch-Authenticator".equalsIgnoreCase(nm)) auth = once(auth, vl);
        if (IM.equals(sp) && "Message-ID".equalsIgnoreCase(nm)) id = once(id, vl);
        if (MT.equals(mime) && (NS.equals(sp) || IM.equals(sp)) && "Original-Message-ID".equalsIgnoreCase(nm)) orig = once(orig, vl);
    }

    /** Returns an incoming header value when no earlier header set it. */
    private static String once(String old, String val) throws IOException {
        if (old != null || val.isEmpty() || val.indexOf('\r') >= 0 || val.indexOf('\n') >= 0) throw new IOException("Invalid or repeated CPIM MLS header");
        return val;
    }

    /** Checks the outer era bound and canonical decimal representation. */
    long era() throws IOException {
        if (era == null || !era.matches("0|[1-9][0-9]{0,9}")) throw new IOException("Missing or invalid MLS era");
        long ep = Long.parseLong(era);
        if (ep > 0xffffffffL) throw new IOException("MLS era exceeds uint32");
        return ep;
    }

    /** Returns the decoded SHA-256 suite epoch authenticator from the CPIM header. */
    byte[] auth() throws IOException {
        if (auth == null || auth.length() != 44) throw new IOException("Missing or invalid MLS epoch authenticator");
        try {
            byte[] ea = Base64.getDecoder().decode(auth);
            if (ea.length == 32 && Base64.getEncoder().encodeToString(ea).equals(auth)) return ea;
        } catch (IllegalArgumentException ex) { throw new IOException("Invalid MLS epoch authenticator encoding", ex); }
        throw new IOException("Invalid MLS epoch authenticator length or padding");
    }
}
