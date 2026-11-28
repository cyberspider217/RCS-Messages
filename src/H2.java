// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 oddbyte
package dev.oddbyte.jivingjibe;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

/**
 * HTTP/2 framing and HPACK helpers.
 */
final class H2 {
    static final byte[] PRE = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".getBytes(StandardCharsets.US_ASCII);
    static final int FMAX = 16384;

    static final String[] ST = {
        ":authority", "", ":method", "GET", ":method", "POST", ":path", "/",
        ":path", "/index.html", ":scheme", "http", ":scheme", "https",
        ":status", "200", ":status", "204", ":status", "206", ":status", "304",
        ":status", "400", ":status", "404", ":status", "500",
        "accept-charset", "", "accept-encoding", "gzip, deflate",
        "accept-language", "", "accept-ranges", "", "accept", "",
        "access-control-allow-origin", "", "age", "", "allow", "",
        "authorization", "", "cache-control", "", "content-disposition", "",
        "content-encoding", "", "content-language", "", "content-length", "",
        "content-location", "", "content-range", "", "content-type", "",
        "cookie", "", "date", "", "etag", "", "expect", "", "expires", "",
        "from", "", "host", "", "if-match", "", "if-modified-since", "",
        "if-none-match", "", "if-range", "", "if-unmodified-since", "",
        "last-modified", "", "link", "", "location", "", "max-forwards", "",
        "proxy-authenticate", "", "proxy-authorization", "", "range", "",
        "referer", "", "refresh", "", "retry-after", "", "server", "",
        "set-cookie", "", "strict-transport-security", "", "transfer-encoding", "",
        "user-agent", "", "vary", "", "via", "", "www-authenticate", ""
    };

    static final int[] HL = {
        13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28,
        28, 28, 28, 28, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 28,
        6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6,
        5, 5, 5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10,
        13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
        7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6,
        15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6, 6, 5,
        6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28,
        20, 22, 20, 20, 22, 22, 22, 23, 22, 23, 23, 23, 23, 23, 24, 23,
        24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24,
        22, 21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23,
        21, 21, 22, 21, 23, 22, 23, 23, 20, 22, 22, 22, 23, 22, 22, 23,
        26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25,
        19, 21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27,
        20, 24, 20, 21, 22, 21, 21, 23, 22, 22, 25, 25, 24, 24, 26, 23,
        26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26,
        30
    };

    static final int[] CN = new int[31];
    static final int[] FC = new int[31];
    static final int[] FX = new int[31];
    static final int[] OR = new int[257];

    static {
        for (int s4 = 0; s4 <= 256; s4++) {
            CN[HL[s4]]++;
        }
        int c4 = 0;
        int ix = 0;
        for (int n4 = 1; n4 <= 30; n4++) {
            FC[n4] = c4;
            FX[n4] = ix;
            for (int s4 = 0; s4 <= 256; s4++) {
                if (HL[s4] == n4) {
                    OR[ix++] = s4;
                    c4++;
                }
            }
            c4 <<= 1;
        }
    }

    /**
     * A read cursor over a byte range.
     */
    static final class Bk {
        final byte[] d;
        final int e;
        int p;

        /**
         * Creates a cursor.
         * @param d4 the buffer
         * @param o4 the start offset
         * @param n4 the length
         */
        Bk(byte[] d4, int o4, int n4) {
            this.d = d4;
            this.p = o4;
            this.e = o4 + n4;
        }
    }

    /**
     * An HPACK dynamic table.
     */
    static final class Tbl {
        final List<String[]> e = new ArrayList<>();
        int sz;
        int max = 4096;

        /**
         * Looks up an HPACK header by index (static, then dynamic).
         * @param ix the 1 based index
         * @return the name and value
         * @throws IOException when the index is 0 / past the dynamic table
         */
        String[] get(int ix) throws IOException {
            if (ix <= 0) {
                throw new IOException("hpack index 0");
            }
            if (ix <= 61) {
                return new String[]{ST[(ix - 1) * 2], ST[(ix - 1) * 2 + 1]};
            }
            int k4 = ix - 62;
            if (k4 >= this.e.size()) {
                throw new IOException("hpack index " + ix + " past dynamic table " + this.e.size());
            }
            return this.e.get(k4);
        }

        /**
         * Adds a header to the dynamic table, evicting old entries as needed.
         * @param x4 the name and value
         */
        void add(String[] x4) {
            int n4 = x4[0].length() + x4[1].length() + 32;
            while (this.sz + n4 > this.max && !this.e.isEmpty()) {
                drop();
            }
            if (n4 > this.max) {
                this.e.clear();
                this.sz = 0;
                return;
            }
            this.e.add(0, x4);
            this.sz += n4;
        }

        /**
         * Resizes the dynamic table.
         * @param m4 the new max size in bytes
         */
        void cap(int m4) {
            this.max = m4;
            while (this.sz > this.max && !this.e.isEmpty()) {
                drop();
            }
        }

        /**
         * Evicts the oldest entry from the dynamic table.
         */
        private void drop() {
            String[] y4 = this.e.remove(this.e.size() - 1);
            this.sz -= y4[0].length() + y4[1].length() + 32;
        }
    }

    /**
     * Decodes an HPACK Huffman string.
     * @param d4  the buffer
     * @param off the start offset
     * @param len the encoded length
     * @return the decoded bytes
     * @throws IOException when a code is longer than 30 bits / the string has an EOS symbol / the padding is invalid
     */
    static byte[] huf(byte[] d4, int off, int len) throws IOException {
        ByteArrayOutputStream o4 = new ByteArrayOutputStream();
        int cur = 0;
        int n4 = 0;
        for (int k4 = 0; k4 < len; k4++) {
            int by = d4[off + k4] & 255;
            for (int z4 = 7; z4 >= 0; z4--) {
                cur = (cur << 1) | ((by >>> z4) & 1);
                n4++;
                if (n4 > 30) {
                    throw new IOException("hpack huffman code over 30 bits");
                }
                if (CN[n4] > 0) {
                    int dl = cur - FC[n4];
                    if (dl >= 0 && dl < CN[n4]) {
                        int sy = OR[FX[n4] + dl];
                        if (sy == 256) {
                            throw new IOException("hpack huffman eos inside a string");
                        }
                        o4.write(sy);
                        cur = 0;
                        n4 = 0;
                    }
                }
            }
        }
        if (n4 > 7) {
            throw new IOException("hpack huffman padding " + n4 + " bits");
        }
        if (n4 > 0 && cur != (1 << n4) - 1) {
            throw new IOException("hpack huffman padding is not all ones");
        }
        return o4.toByteArray();
    }

    /**
     * Reads an HPACK prefixed integer.
     * @param b4 the cursor
     * @param n4 the prefix size in bits
     * @return the value
     * @throws IOException when the integer runs past the end / is longer than four octets
     */
    static int num(Bk b4, int n4) throws IOException {
        int m4 = (1 << n4) - 1;
        if (b4.p >= b4.e) {
            throw new IOException("hpack integer past end");
        }
        int v4 = b4.d[b4.p++] & m4;
        if (v4 < m4) {
            return v4;
        }
        int sh = 0;
        while (true) {
            if (b4.p >= b4.e) {
                throw new IOException("hpack integer past end");
            }
            int c4 = b4.d[b4.p++] & 255;
            v4 += (c4 & 127) << sh;
            if ((c4 & 128) == 0) {
                return v4;
            }
            sh += 7;
            if (sh > 21) {
                throw new IOException("hpack integer over four octets");
            }
        }
    }

    /**
     * Reads an HPACK string literal.
     * @param b4 the cursor
     * @return the string (ISO 8859-1)
     * @throws IOException when the string runs past the end / the Huffman data is invalid
     */
    static String str(Bk b4) throws IOException {
        if (b4.p >= b4.e) {
            throw new IOException("hpack string past end");
        }
        boolean hf = (b4.d[b4.p] & 128) != 0;
        int n4 = num(b4, 7);
        if (b4.p + n4 > b4.e) {
            throw new IOException("hpack string wants " + n4 + " past end");
        }
        int o4 = b4.p;
        b4.p += n4;
        if (hf) {
            return new String(huf(b4.d, o4, n4), StandardCharsets.ISO_8859_1);
        }
        return new String(b4.d, o4, n4, StandardCharsets.ISO_8859_1);
    }

    /**
     * Adds a value to a header map under the lower case name.
     * @param m4 the header map
     * @param nm the header name
     * @param vl the header value
     */
    static void put(Map<String, List<String>> m4, String nm, String vl) {
        String k4 = nm.toLowerCase(Locale.US);
        List<String> v4 = m4.get(k4);
        if (v4 == null) {
            v4 = new ArrayList<>();
            m4.put(k4, v4);
        }
        v4.add(vl);
    }

    /**
     * Decodes an HPACK header block into a map.
     * @param d4  the buffer
     * @param off the start offset
     * @param len the block length
     * @param t4  the dynamic table
     * @param out the map that gets the headers
     * @throws IOException when the block is invalid
     */
    static void dec(byte[] d4, int off, int len, Tbl t4, Map<String, List<String>> out) throws IOException {
        Bk b4 = new Bk(d4, off, len);
        while (b4.p < b4.e) {
            int c4 = b4.d[b4.p] & 255;
            if ((c4 & 128) != 0) {
                String[] en = t4.get(num(b4, 7));
                put(out, en[0], en[1]);
            } else if ((c4 & 192) == 64) {
                int ix = num(b4, 6);
                String nm = ix == 0 ? str(b4) : t4.get(ix)[0];
                String[] en = {nm, str(b4)};
                t4.add(en);
                put(out, en[0], en[1]);
            } else if ((c4 & 224) == 32) {
                t4.cap(num(b4, 5));
            } else {
                int ix = num(b4, 4);
                String nm = ix == 0 ? str(b4) : t4.get(ix)[0];
                put(out, nm, str(b4));
            }
        }
    }

    /**
     * Writes an HPACK prefixed integer.
     * @param o4 the stream to write to
     * @param v4 the value
     * @param n4 the prefix size in bits
     */
    static void vi(ByteArrayOutputStream o4, int v4, int n4) {
        int m4 = (1 << n4) - 1;
        if (v4 < m4) {
            o4.write(v4);
            return;
        }
        o4.write(m4);
        int r4 = v4 - m4;
        while (r4 >= 128) {
            o4.write((r4 & 127) | 128);
            r4 >>>= 7;
        }
        o4.write(r4);
    }

    /**
     * Writes a literal header w/o indexing and w/ a new name.
     * @param o4 the stream to write to
     * @param nm the header name
     * @param vl the header value
     */
    static void hdr(ByteArrayOutputStream o4, String nm, String vl) {
        o4.write(0);
        byte[] a4 = nm.getBytes(StandardCharsets.ISO_8859_1);
        vi(o4, a4.length, 7);
        o4.write(a4, 0, a4.length);
        byte[] b4 = vl.getBytes(StandardCharsets.ISO_8859_1);
        vi(o4, b4.length, 7);
        o4.write(b4, 0, b4.length);
    }

    /**
     * Writes an HTTP/2 frame.
     * @param os  the stream to write to
     * @param ty  the frame type
     * @param fl  the flags
     * @param sid the stream id
     * @param pl  the payload buffer
     * @param off the payload offset
     * @param len the payload length
     * @throws IOException when the write fails
     */
    static void fr(OutputStream os, int ty, int fl, int sid, byte[] pl, int off, int len) throws IOException {
        byte[] h4 = new byte[9];
        h4[0] = (byte) (len >>> 16);
        h4[1] = (byte) (len >>> 8);
        h4[2] = (byte) len;
        h4[3] = (byte) ty;
        h4[4] = (byte) fl;
        h4[5] = (byte) (sid >>> 24);
        h4[6] = (byte) (sid >>> 16);
        h4[7] = (byte) (sid >>> 8);
        h4[8] = (byte) sid;
        os.write(h4);
        if (len > 0) {
            os.write(pl, off, len);
        }
    }

    /**
     * Reads an HTTP/2 frame header.
     * @param in the stream to read from
     * @return the length, type, flags, and stream id, or null at end of stream
     * @throws IOException when the stream ends inside the header
     */
    static int[] rh(InputStream in) throws IOException {
        int f4 = in.read();
        if (f4 < 0) {
            return null;
        }
        byte[] h4 = Http.exact(in, 8);
        return new int[]{
            ((f4 & 255) << 16) | ((h4[0] & 255) << 8) | (h4[1] & 255),
            h4[2] & 255,
            h4[3] & 255,
            ((h4[4] & 127) << 24) | ((h4[5] & 255) << 16) | ((h4[6] & 255) << 8) | (h4[7] & 255)
        };
    }

    /**
     * Reads a big endian 32 bit int.
     * @param d4 the buffer
     * @param o4 the offset
     * @return the value
     */
    static int be32(byte[] d4, int o4) {
        return ((d4[o4] & 255) << 24) | ((d4[o4 + 1] & 255) << 16)
                | ((d4[o4 + 2] & 255) << 8) | (d4[o4 + 3] & 255);
    }

    /**
     * Writes a big endian 32 bit int.
     * @param v4 the value
     * @return the four bytes
     */
    static byte[] b32(int v4) {
        return new byte[]{(byte) (v4 >>> 24), (byte) (v4 >>> 16), (byte) (v4 >>> 8), (byte) v4};
    }

    /** Takes gRPC messages from a stream as they arrive. */
    interface Sink {
        /**
         * Handles a gRPC message.
         *
         * @param m4 the message bytes without the five byte gRPC prefix
         * @throws IOException when the message doesn't decode, which ends the stream
         */
        void msg(byte[] m4) throws IOException;
    }

    /**
     * Opens a request over TLS and returns the whole answer.
     *
     * @param url  the https URL
     * @param hd   the extra headers
     * @param body the request body
     * @param ct   the content type
     * @param ua   the user agent
     * @param tmo  the connect and read timeout, in milliseconds
     * @return the answer, with the trailers merged into the headers
     * @throws IOException when the URL isn't https / the TLS, ALPN, or HTTP/2 exchange fails
     */
    static Http.Rsp post(String url, Map<String, String> hd, byte[] body, String ct, String ua, int tmo)
            throws IOException {
        Http.Url u4 = Http.url(url);
        if (!u4.tls) {
            throw new IOException("h2 needs tls: " + url);
        }
        try (Conn c4 = new Conn(u4.host, u4.port, tmo)) {
            return c4.call(u4.path, hd, body, ct, ua, null);
        }
    }

    /**
     * Holds an HTTP/2 connection over TLS, one stream at a time (each call takes the next odd stream id).
     */
    static final class Conn implements java.io.Closeable {
        final String host;
        final java.net.Socket tcp;
        final SSLSocket sk;
        final OutputStream os;
        final InputStream in;
        final Tbl tb = new Tbl();
        int sid = 1;
        volatile Runnable pong;

        /**
         * Connects, checks the host name, and sends the preface, SETTINGS, and a connection window.
         *
         * @param hs  the host name, which also goes in SNI
         * @param pt  the port
         * @param tmo the connect and read timeout, in milliseconds
         * @throws IOException when the TCP connect / the TLS handshake / ALPN h2 fails (the socket closes before the throw)
         */
        Conn(String hs, int pt, int tmo) throws IOException {
            this.host = hs;
            this.tcp = new java.net.Socket();
            try {
                tcp.connect(new InetSocketAddress(Http.addr(hs), pt), tmo);
                SSLSocketFactory sf = (SSLSocketFactory) SSLSocketFactory.getDefault();
                sk = (SSLSocket) sf.createSocket(tcp, hs, pt, true);
                sk.setSoTimeout(tmo);
                SSLParameters sp = sk.getSSLParameters();
                sp.setEndpointIdentificationAlgorithm("HTTPS");
                sp.setServerNames(Collections.singletonList(new SNIHostName(hs)));
                sp.setApplicationProtocols(new String[]{"h2"});
                sk.setSSLParameters(sp);
                sk.startHandshake();
                String ap = sk.getApplicationProtocol();
                if (!"h2".equals(ap)) {
                    throw new IOException("alpn negotiated " + ap + ", not h2");
                }
                os = sk.getOutputStream();
                in = sk.getInputStream();
                os.write(PRE);
                byte[] sv = new byte[]{0, 4, 0, 16, 0, 0};
                fr(os, 4, 0, 0, sv, 0, 6);
                fr(os, 8, 0, 0, b32(983040), 0, 4);
            } catch (IOException | RuntimeException e4) {
                tcp.close();
                throw e4;
            }
        }

        /**
         * Sets the read timeout of the socket.
         *
         * @param ms the timeout, in milliseconds
         * @throws IOException when the socket is closed / broken
         */
        void tmo(int ms) throws IOException {
            sk.setSoTimeout(ms);
        }

        /**
         * Closes the TCP socket without a TLS close alert, which ends a blocked read on another thread.
         *
         * @throws IOException when the close fails
         */
        @Override
        public void close() throws IOException {
            tcp.close();
        }

        /**
         * Sends a PING on the connection.
         *
         * @throws IOException when the write fails
         */
        void ping() throws IOException {
            synchronized (os) {
                fr(os, 6, 0, 0, new byte[8], 0, 8);
                os.flush();
            }
        }

        /**
         * Sends a request on the next stream and reads until that stream ends (acks SETTINGS, answers PING, returns the flow window of each DATA frame).
         *
         * @param path the request path
         * @param hd   the extra headers
         * @param body the request body
         * @param ct   the content type
         * @param ua   the user agent
         * @param sk4  the sink for each gRPC message / null to keep the whole body
         * @return the answer, with the trailers merged into the headers / an empty body when a sink took the messages
         * @throws IOException when the server sends RST_STREAM on this stream / GOAWAY, a frame doesn't decode, the sink throws, / the read times out
         */
        Http.Rsp call(String path, Map<String, String> hd, byte[] body, String ct, String ua, Sink sk4)
                throws IOException {
            int s4 = sid;
            sid += 2;
            ByteArrayOutputStream hb = new ByteArrayOutputStream();
            hdr(hb, ":method", "POST");
            hdr(hb, ":scheme", "https");
            hdr(hb, ":path", path);
            hdr(hb, ":authority", host);
            hdr(hb, "content-type", ct);
            hdr(hb, "user-agent", ua);
            for (Map.Entry<String, String> e4 : hd.entrySet()) {
                hdr(hb, e4.getKey().toLowerCase(Locale.US), e4.getValue());
            }
            byte[] hp = hb.toByteArray();
            if (hp.length > FMAX) {
                throw new IOException("h2 header block " + hp.length + " over one frame");
            }
            synchronized (os) {
                fr(os, 1, 4, s4, hp, 0, hp.length);
                int off = 0;
                do {
                    int n4 = Math.min(FMAX, body.length - off);
                    off += n4;
                    fr(os, 0, off >= body.length ? 1 : 0, s4, body, off - n4, n4);
                } while (off < body.length);
                os.flush();
            }

            Http.Rsp r4 = new Http.Rsp();
            ByteArrayOutputStream bo = new ByteArrayOutputStream();
            ByteArrayOutputStream hb4 = null;
            boolean hme = false;
            boolean hes = false;
            boolean end = false;
            while (!end) {
                int[] f4 = rh(in);
                if (f4 == null) {
                    throw new IOException("h2 connection closed inside stream " + s4);
                }
                byte[] pl = f4[0] > 0 ? Http.exact(in, f4[0]) : new byte[0];
                int ty = f4[1];
                int fl = f4[2];
                boolean me = f4[3] == s4;
                if (hb4 != null && ty != 9) {
                    throw new IOException("h2 frame type " + ty + " inside a header block");
                }
                if (ty == 4 && (fl & 1) == 0) {
                    synchronized (os) {
                        fr(os, 4, 1, 0, pl, 0, 0);
                    }
                } else if (ty == 6 && (fl & 1) == 0) {
                    synchronized (os) {
                        fr(os, 6, 1, 0, pl, 0, pl.length);
                    }
                } else if (ty == 6) {
                    Runnable pg = pong;
                    if (pg != null) {
                        pg.run();
                    }
                } else if (ty == 1) {
                    int o4 = 0;
                    int n4 = pl.length;
                    if ((fl & 8) != 0) {
                        n4 -= 1 + (pl[0] & 255);
                        o4 = 1;
                    }
                    if ((fl & 32) != 0) {
                        o4 += 5;
                        n4 -= 5;
                    }
                    if (n4 < 0) {
                        throw new IOException("h2 headers padding over frame length");
                    }
                    hb4 = new ByteArrayOutputStream();
                    hb4.write(pl, o4, n4);
                    hme = me;
                    hes = (fl & 1) != 0;
                } else if (ty == 9) {
                    if (hb4 == null) {
                        throw new IOException("h2 continuation with no header block");
                    }
                    hb4.write(pl, 0, pl.length);
                } else if (ty == 0) {
                    int o4 = 0;
                    int n4 = pl.length;
                    if ((fl & 8) != 0) {
                        n4 -= 1 + (pl[0] & 255);
                        o4 = 1;
                    }
                    if (n4 < 0) {
                        throw new IOException("h2 data padding over frame length");
                    }
                    if (pl.length > 0) {
                        synchronized (os) {
                            fr(os, 8, 0, 0, b32(pl.length), 0, 4);
                            if (me) {
                                fr(os, 8, 0, s4, b32(pl.length), 0, 4);
                            }
                        }
                    }
                    if (me) {
                        bo.write(pl, o4, n4);
                        if (sk4 != null) {
                            synchronized (os) {
                                os.flush();
                            }
                            bo = msgs(bo, sk4);
                        }
                    }
                    end = (fl & 1) != 0 && me;
                } else if (ty == 3 && me) {
                    throw new IOException("h2 rst_stream code " + (pl.length >= 4 ? be32(pl, 0) : -1));
                } else if (ty == 7) {
                    throw new IOException("h2 goaway code " + (pl.length >= 8 ? be32(pl, 4) : -1));
                }
                if (hb4 != null && (ty == 1 || ty == 9) && (fl & 4) != 0) {
                    byte[] hd4 = hb4.toByteArray();
                    hb4 = null;
                    dec(hd4, 0, hd4.length, tb, hme ? r4.h : new java.util.HashMap<String, List<String>>());
                    end = hes && hme;
                }
                synchronized (os) {
                    os.flush();
                }
            }
            return rsp(r4, bo);
        }
    }

    /**
     * Hands every whole gRPC message in the buffer to the sink.
     *
     * @param bo  the stream bytes that no message took yet
     * @param sk4 the sink
     * @return the bytes of the next partial message
     * @throws IOException when a message has the compressed flag / the sink throws
     */
    static ByteArrayOutputStream msgs(ByteArrayOutputStream bo, Sink sk4) throws IOException {
        byte[] b4 = bo.toByteArray();
        int p4 = 0;
        while (b4.length - p4 >= 5) {
            int n4 = be32(b4, p4 + 1);
            if (n4 < 0 || b4.length - p4 - 5 < n4) {
                break;
            }
            if (b4[p4] != 0) {
                throw new IOException("grpc message flag " + b4[p4] + ", identity wanted");
            }
            sk4.msg(java.util.Arrays.copyOfRange(b4, p4 + 5, p4 + 5 + n4));
            p4 += 5 + n4;
        }
        ByteArrayOutputStream o4 = new ByteArrayOutputStream();
        o4.write(b4, p4, b4.length - p4);
        return o4;
    }

    /**
     * Fills the status, the reason, and the body of an answer.
     *
     * @param r4 the answer with its headers and trailers
     * @param bo the body bytes
     * @return the same answer
     * @throws NumberFormatException when the :status header isn't a number
     */
    static Http.Rsp rsp(Http.Rsp r4, ByteArrayOutputStream bo) {
        List<String> sc = r4.h.get(":status");
        r4.code = sc == null || sc.isEmpty() ? 0 : Integer.parseInt(sc.get(0));
        List<String> gs = r4.h.get("grpc-status");
        List<String> gm = r4.h.get("grpc-message");
        StringBuilder wb = new StringBuilder();
        if (gs != null && !gs.isEmpty()) {
            wb.append("grpc-status ").append(gs.get(0));
        }
        if (gm != null && !gm.isEmpty()) {
            wb.append(wb.length() > 0 ? " " : "").append(gm.get(0));
        }
        r4.why = wb.toString();
        r4.body = bo.toByteArray();
        return r4;
    }
}
