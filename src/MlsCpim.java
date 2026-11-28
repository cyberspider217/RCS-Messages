// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 oddbyte
package dev.oddbyte.jivingjibe;

import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/** Reads and writes the CPIM entity that MSRP carries for RCC.16 application messages. */
final class MlsCpim {
    final String src, dst, id;
    final long era;
    final byte[] auth, ct;

    /** Keeps the checked routing fields with the MLS message bytes. */
    private MlsCpim(String s, String d, String m, long e, byte[] a, byte[] c) {
        src = s; dst = d; id = m; era = e; auth = a; ct = c;
    }

    /** Accepts a bracketed tel / SIP URI, raises IOException for header injection / an incomplete URI. */
    private static String uri(String v) throws IOException {
        if (v == null || !v.matches("<(tel|sips?):[^<>\\s\\p{Cntrl}]+>")) throw new IOException("Invalid CPIM address");
        try { return URI.create(v.substring(1, v.length() - 1)).toASCIIString(); }
        catch (IllegalArgumentException ex) { throw new IOException("Invalid CPIM address", ex); }
    }

    /** Writes frozen application data as RFC 3862 headers and unmodified RFC 9420 bytes. */
    static byte[] pack(String src, String dst, Instant at, String id, long era, byte[] auth, byte[] ct) throws IOException {
        RcsMls.encodeAad(id, era);
        String s = uri("<" + src + ">"), d = uri("<" + dst + ">");
        String h = "From: <" + s + ">\r\nTo: <" + d + ">\r\nDateTime: " + at.toString()
                + "\r\nNS: imdn <" + MlsWire.IM + ">\r\nNS: mls <" + MlsWire.NS + ">\r\nimdn.Message-ID: " + id
                + "\r\nimdn.Disposition-Notification: positive-delivery, negative-delivery, display\r\nmls.Era-ID: " + era
                + "\r\nmls.Epoch-Authenticator: " + Base64.getEncoder().encodeToString(auth)
                + "\r\n\r\nContent-Type: message/mls\r\n\r\n";
        byte[] b = ct, t = h.getBytes(StandardCharsets.US_ASCII);
        byte[] r = Arrays.copyOf(t, Math.addExact(t.length, b.length));
        System.arraycopy(b, 0, r, t.length, b.length);
        return r;
    }

    /** Finds the next header boundary / rejects an invalid header line. */
    private static int end(byte[] b, int start) throws IOException {
        for (int k = start; k <= b.length - 4; k++) {
            int c = b[k] & 255;
            if (c == 13 && b[k+1] == 10 && b[k+2] == 13 && b[k+3] == 10) return k;
            if (c == 13 && b[k+1] != 10 || c == 10 && (k == start || b[k-1] != 13) || c < 32 && c != 10 && c != 13 || c > 126)
                throw new IOException("Invalid CPIM header byte");
        }
        throw new IOException("Missing CPIM header boundary");
    }

    /** Parses the entity before decryption. */
    static MlsCpim read(byte[] b) throws IOException {
        int a = end(b, 0), m = end(b, a+4);
        String[] h = new String(b, 0, a, StandardCharsets.US_ASCII).split("\r\n", -1);
        Map<String,String> ns = new HashMap<>(), fs = new HashMap<>();
        List<String> lines = new ArrayList<>(Arrays.asList(h));
        for (String l : h) {
            int p = l.indexOf(':');
            if (p < 1) throw new IOException("Invalid CPIM header");
            String n = l.substring(0,p), v = l.substring(p+1).trim();
            if (!n.equalsIgnoreCase("NS")) continue;
            int z = v.indexOf(" <");
            if (z <= 0 || !v.endsWith(">") || ns.put(v.substring(0,z), v.substring(z+2,v.length()-1)) != null)
                throw new IOException("Ambiguous CPIM namespace");
        }
        for (String l : h) {
            int p = l.indexOf(':'), dot = l.substring(0,p).indexOf('.');
            String n = l.substring(0,p), v = l.substring(p+1).trim();
            if (n.equalsIgnoreCase("NS")) continue;
            if (dot >= 0) {
                String space = ns.get(n.substring(0,dot));
                if (space == null) throw new IOException("Unknown CPIM namespace prefix");
                n = space + "|" + n.substring(dot+1);
            }
            if (fs.put(n.toLowerCase(Locale.ROOT),v) != null) throw new IOException("Repeated CPIM field: " + n);
        }
        String s = uri(fs.get("from")), d = uri(fs.get("to"));
        String id = fs.get(MlsWire.IM + "|message-id"), e = fs.get(MlsWire.NS + "|era-id"), ac = fs.get(MlsWire.NS + "|epoch-authenticator");
        if (e == null || !e.matches("0|[1-9][0-9]{0,9}") || ac == null) throw new IOException("Missing MLS era or authenticator");
        long era = Long.parseLong(e);
        byte[] auth;
        try { auth = Base64.getDecoder().decode(ac); } catch (IllegalArgumentException ex) { throw new IOException("Invalid MLS authenticator", ex); }
        if (auth.length != 32) throw new IOException("Invalid MLS authenticator size");
        String mime = null;
        boolean len = false;
        for (String l : new String(b, a+4, m-a-4, StandardCharsets.US_ASCII).split("\r\n")) {
            int p = l.indexOf(':');
            if (p < 1) throw new IOException("Invalid CPIM content header");
            if (l.substring(0,p).equalsIgnoreCase("Content-Type") && mime == null) mime = l.substring(p+1).trim();
            else if (l.substring(0,p).equalsIgnoreCase("Content-Length") && !len && Integer.toString(b.length-m-4).equals(l.substring(p+1).trim())) len = true;
            else throw new IOException("Unsupported or repeated CPIM content header");
        }
        RcsMls.validateOuter(mime, lines, id, era, auth);
        byte[] ct = Arrays.copyOfRange(b,m+4,b.length);
        if (ct.length < 4 || ct[0] != 0 || ct[1] != 1 || ct[2] != 0 || ct[3] != 2) throw new IOException("Expected an MLS PrivateMessage");
        return new MlsCpim(s,d,id,era,auth,ct);
    }
}
