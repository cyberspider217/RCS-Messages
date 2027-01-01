// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 oddbyte
package dev.oddbyte.jivingjibe;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/** Encodes the RCC.16 v4.0 application-message fields without MLS crypto. */
final class RcsMls {
    static final String MIME = "message/mls";
    static final String SPEC = "https://www.gsma.com/solutions-and-impact/technologies/networks/wp-content/uploads/2012/10/RCC.16-v4.0.pdf";
    static final String CPIM = "\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n";

    /**
     * Not instantiable.
     */
    private RcsMls() { throw new AssertionError(); }

    /**
     * Encodes application SecretPayload v1 and a text/plain UTF-8 CPIM body.
     * @param generation MLS generation used to encrypt this message
     * @param text       Unicode message text
     * @return encoded SecretPayload bytes
     * @throws IOException if an input value or Unicode string is invalid
     */
    static byte[] encodeApp(long generation, String text) throws IOException {
        return encodeApp(generation, "", text);
    }

    /**
     * Messages (fork): encodes an application SecretPayload whose inner CPIM carries message headers before the
     * text part (a reaction's headers ride there, encrypted, the way RCC.16 moves CPIM headers inside).
     * @param generation MLS generation used to encrypt this message
     * @param heads      the header lines, each ending in CRLF (NS declarations first), or empty for none
     * @param text       Unicode message text
     * @return encoded SecretPayload bytes
     * @throws IOException if an input value or Unicode string is invalid
     */
    static byte[] encodeApp(long generation, String heads, String text) throws IOException {
        u32(generation, "key generation");
        byte[] body = utf8(text);
        byte[] cpim = cat(utf8(heads), cat(CPIM.getBytes(StandardCharsets.US_ASCII), body));
        return new Wr().u16(1).u16(1).u32(generation).vec(cpim).out();
    }

    /** Messages (fork): the inner CPIM head of the file-key message of an encrypted file (as Google Messages / iPhones send it). */
    static final String FCPIM = "\r\nContent-Type: message/mls-rcs-file-info\r\n\r\n";

    /**
     * Messages (fork): encodes the application SecretPayload v1 that carries the FileInfo of an encrypted file.
     * @param generation MLS generation used to encrypt this message
     * @param info       the RCC.16 FileInfo protobuf
     * @return encoded SecretPayload bytes
     * @throws IOException if the generation is invalid
     */
    static byte[] encodeFileApp(long generation, byte[] info) throws IOException {
        u32(generation, "key generation");
        return new Wr().u16(1).u16(1).u32(generation).vec(cat(FCPIM.getBytes(StandardCharsets.US_ASCII), info)).out();
    }

    /**
     * Encodes application AuthenticatedData v1 in the form that Bugle sends: version, message ID, Era-ID, one zero byte.
     * @param messageId outer CPIM Message-ID token
     * @param eraId     unsigned 32-bit Era-ID
     * @return encoded AuthenticatedData bytes
     * @throws IOException if an input value is invalid
     */
    static byte[] encodeAad(String messageId, long eraId) throws IOException {
        id(messageId, "message ID");
        u32(eraId, "era ID");
        return new Wr().u16(1).vec(utf8(messageId)).u32(eraId).u8(0).out();
    }

    /**
     * Encodes the AuthenticatedData of a signed delivery receipt (RCC.16 7.6.3).
     * @param rid the receipt id, which is also its Tachyon message id
     * @param era the Era-ID
     * @param mx  the id of the message the receipt answers
     * @param st  the status, 1 for delivered and 2 for failed
     * @param rsn the client failure reason, 0 for a delivered receipt and 4 for failed-to-decrypt
     * @return encoded AuthenticatedData bytes
     * @throws IOException when an id / the era is invalid
     */
    static byte[] encodeDlv(String rid, long era, String mx, int st, int rsn) throws IOException {
        id(rid, "receipt ID");
        id(mx, "message ID");
        u32(era, "era ID");
        return new Wr().u16(1).vec(utf8(rid)).u32(era).u8(1).u16(1).u16(st).vec(utf8(mx)).vec(new byte[0]).u16(rsn).out();
    }

    /**
     * Makes a Bugle style message id (bs2/boii.smali a()).
     * @param uuid the UUID
     * @return the id, 24 chars
     */
    static String mxid(UUID uuid) {
        byte[] raw = ByteBuffer.allocate(16).putLong(uuid.getMostSignificantBits()).putLong(uuid.getLeastSignificantBits()).array();
        return "Mx" + Base64.getUrlEncoder().withoutPadding().encodeToString(raw).replace('_', '=');
    }

    /**
     * Decodes an application SecretPayload and compares its authenticated data with outer headers.
     * @param secret   decrypted SecretPayload bytes
     * @param aad      authenticated_data from the verified MLS PrivateMessage
     * @param outerId  outer CPIM Message-ID
     * @param outerEra outer CPIM Era-ID
     * @return application generation and decoded text
     * @throws IOException if framing, type, metadata, MIME or UTF-8 checks fail
     */
    static App decodeApp(byte[] secret, byte[] aad, String outerId, long outerEra) throws IOException {
        id(outerId, "outer message ID");
        u32(outerEra, "outer era ID");
        Aad da = parseAad(aad);
        if (!da.id.equals(outerId)) throw new IOException("authenticated ID differs from outer Message-ID");
        if (da.era != outerEra) throw new IOException("authenticated Era-ID differs from outer Era-ID");
        if (da.kind != 0) throw new IOException("application AuthenticatedData has derived IMDN content");
        Rd r = new Rd(secret);
        int ver = r.u16(), typ = r.u16();
        long gen = r.u32();
        byte[] body = r.vec();
        r.end("SecretPayload");
        if (ver != 1) throw new IOException("SecretPayload version is not v1");
        if (typ != 1) throw new IOException("SecretPayload type is not application");
        CpimResult cpim = parseCpimFull(body);
        if (cpim.rawBody != null) {
            // Messages (fork): the inner CPIM carries file-info (e.g. combined E2EE image+text from Google Messages)
            return new App(gen, "", messageHeads(body), cpim.rawBody, cpim.contentType);
        }
        return new App(gen, cpim.text, messageHeads(body));
    }

    /**
     * Messages (fork): reads the message header block at the start of an inner CPIM payload (the part
     * {@link #parseCpim} skips) into {namespace, name, value} triples, resolving each "prefix." through its NS
     * line. A reaction or reply in an encrypted chat names its target here.
     * @param data decrypted SecretPayload content bytes
     * @return the headers, empty when the block is empty or can't be read
     */
    static String[][] messageHeads(byte[] data) {
        List<String> lines = new java.util.ArrayList<>();
        int at = 0;
        while (true) {
            int end = at;
            while (end < data.length && data[end] != 10) end++;
            if (end >= data.length) return new String[0][];
            String line = new String(data, at, end - at, StandardCharsets.UTF_8).replace("\r", "");
            at = end + 1;
            if (line.isEmpty()) break;
            lines.add(line);
        }
        Map<String, String> ns = new HashMap<>();
        for (String line : lines) {
            if (!line.regionMatches(true, 0, "NS:", 0, 3)) continue;
            String val = line.substring(3).trim();
            int sp = val.indexOf(' ');
            if (sp < 1) continue;
            String uri = val.substring(sp + 1).trim();
            if (uri.startsWith("<") && uri.endsWith(">")) ns.put(val.substring(0, sp), uri.substring(1, uri.length() - 1));
        }
        List<String[]> out = new java.util.ArrayList<>();
        for (String line : lines) {
            if (line.regionMatches(true, 0, "NS:", 0, 3)) continue;
            int c = line.indexOf(':');
            if (c < 1) continue;
            String name = line.substring(0, c).trim(), val = line.substring(c + 1).trim();
            int dot = name.indexOf('.');
            String space = dot > 0 ? ns.get(name.substring(0, dot)) : "";
            if (space == null) continue;
            out.add(new String[]{space, dot > 0 ? name.substring(dot + 1) : name, val});
        }
        return out.toArray(new String[0][]);
    }

    /**
     * Checks the outer media type and the Message-ID, Era-ID, and Epoch-Authenticator fields.
     * @param mime        outer Content-Type value
     * @param lines       raw CPIM header lines, one line per list item
     * @param expectedId  Message-ID expected from the transport
     * @param expectedEra Era-ID expected from the transport
     * @param epochAuth   RFC 9420 epoch_authenticator bytes from MLS state
     * @throws IOException if a required header is missing, duplicated, malformed or mismatched
     */
    static void validateOuter(String mime, List<String> lines, String expectedId, long expectedEra,
            byte[] epochAuth) throws IOException {
        if (!MIME.equals(mime)) throw new IOException("outer Content-Type is not message/mls");
        id(expectedId, "expected message ID");
        u32(expectedEra, "expected era ID");
        String want = epochHeader(epochAuth);
        String msg = null, era = null, auth = null;
        boolean original = false;
        Map<String, String> ns = new HashMap<>();
        for (String line : lines) {
            if (line != null && line.regionMatches(true, 0, "NS:", 0, 3)) addNs(ns, line);
        }
        for (String line : lines) {
            if (line == null || line.isEmpty() || line.indexOf('\r') >= 0 || line.indexOf('\n') >= 0)
                throw new IOException("outer CPIM header line is empty or contains a line break");
            int c = line.indexOf(':');
            if (c < 1) throw new IOException("outer CPIM header framing is invalid");
            String name = line.substring(0, c).trim();
            if (name.equalsIgnoreCase("NS")) continue;
            String val = line.substring(c + 1).trim();
            if (val.isEmpty()) throw new IOException("outer CPIM header value is empty");
            String f = field(name, ns);
            if (f.equals("urn:ietf:params:imdn|Message-ID")) {
                if (msg != null) throw new IOException("outer CPIM repeats Message-ID");
                msg = val;
            } else if (f.equals("http://www.gsma.com/rcs/mls|Era-ID")) {
                if (era != null) throw new IOException("outer CPIM repeats Era-ID");
                era = val;
            } else if (f.equals("http://www.gsma.com/rcs/mls|Epoch-Authenticator")) {
                if (auth != null) throw new IOException("outer CPIM repeats Epoch-Authenticator");
                auth = val;
            } else if (f.equals("http://www.gsma.com/rcs/mls|Original-Message-ID")) original = true;
        }
        if (original) throw new IOException("application message has Original-Message-ID");
        if (!expectedId.equals(msg)) throw new IOException("outer Message-ID is missing or mismatched");
        if (era == null || decimal(era) != expectedEra) throw new IOException("outer Era-ID is missing or mismatched");
        if (!want.equals(auth)) throw new IOException("outer Epoch-Authenticator is missing or mismatched");
        byte[] got;
        try { got = Base64.getDecoder().decode(auth); }
        catch (IllegalArgumentException ex) { throw new IOException("Epoch-Authenticator is not Base64", ex); }
        if (!Base64.getEncoder().encodeToString(got).equals(auth)) throw new IOException("Epoch-Authenticator Base64 is not canonical");
    }

    /**
     * Formats the MLS epoch_authenticator as the Base64 value required by RCC.16.
     * @param epochAuth RFC 9420 epoch_authenticator bytes
     * @return standard Base64 header value
     * @throws IOException if the epoch authenticator is null or empty
     */
    static String epochHeader(byte[] epochAuth) throws IOException {
        if (epochAuth == null || epochAuth.length == 0) throw new IOException("epoch_authenticator is empty");
        return Base64.getEncoder().encodeToString(epochAuth);
    }

    /** Holds an application generation and decoded text, and optionally a file-info payload. */
    static final class App {
        final long generation;
        final String text;
        /** Messages (fork): the inner message headers as {namespace, name, value}. */
        final String[][] headers;
        /** Messages (fork): the raw inner CPIM body bytes when the content type is not text/plain (e.g. file-info). */
        final byte[] fileInfoBytes;
        /** Messages (fork): the inner CPIM content type when it is not text/plain, null otherwise. */
        final String innerContentType;

        /**
         * Holds one decoded application payload.
         * @param generation MLS message generation
         * @param text       decoded UTF-8 text
         */
        App(long generation, String text) { this(generation, text, new String[0][], null, null); }

        /**
         * Messages (fork): holds one decoded application payload w/ its inner message headers.
         * @param generation MLS message generation
         * @param text       decoded UTF-8 text
         * @param headers    the inner message headers
         */
        App(long generation, String text, String[][] headers) { this(generation, text, headers, null, null); }

        /**
         * Messages (fork): holds one decoded application payload that may carry file-info instead of text.
         * @param generation      MLS message generation
         * @param text            decoded UTF-8 text (empty for file-info payloads)
         * @param headers         the inner message headers
         * @param fileInfoBytes   the raw file-info protobuf bytes, or null for text messages
         * @param innerContentType the inner CPIM content type when not text/plain, or null
         */
        App(long generation, String text, String[][] headers, byte[] fileInfoBytes, String innerContentType) {
            this.generation = generation;
            this.text = text;
            this.headers = headers;
            this.fileInfoBytes = fileInfoBytes;
            this.innerContentType = innerContentType;
        }

        /** Returns true if this payload carries file-info (encrypted file key material) rather than text. */
        boolean isFileInfo() { return fileInfoBytes != null; }
    }

    /**
     * Holds parsed AuthenticatedData metadata.
     * @param data the encoded AuthenticatedData
     * @return the parsed metadata
     * @throws IOException when the data is cut short / isn't v1 / has an invalid ID
     */
    private static final class Aad {
        final String id;
        final long era;
        final int kind;
        Aad(String id, long era, int kind) {
            this.id = id; this.era = era; this.kind = kind;
        }
    }

    /** Parses AuthenticatedData v1 in the form that Bugle sends, with a zero final byte. */
    private static Aad parseAad(byte[] data) throws IOException {
        Rd r = new Rd(data);
        int ver = r.u16();
        byte[] id = r.vec();
        long era = r.u32();
        int kind = r.u8();
        if (kind != 0) throw new IOException("AuthenticatedData final byte is " + kind + ", which has no supported codec");
        r.end("AuthenticatedData");
        if (ver != 1) throw new IOException("AuthenticatedData version is not v1");
        String mid = text(id);
        id(mid, "authenticated message ID");
        return new Aad(mid, era, kind);
    }

    /** Messages (fork): holds the parsed inner CPIM result, which may be text or file-info bytes. */
    private static final class CpimResult {
        final String text;       // decoded text, or empty for file-info
        final byte[] rawBody;    // raw body bytes for non-text/plain content types
        final String contentType; // inner content type (null when text/plain)

        CpimResult(String text) { this.text = text; this.rawBody = null; this.contentType = null; }
        CpimResult(byte[] rawBody, String contentType) { this.text = ""; this.rawBody = rawBody; this.contentType = contentType; }
    }

    /**
     * Reads an inner CPIM payload the way bs8/fpsa reads it and returns its text/plain body.
     * The parser drops the message header block, because no field in it takes a check.
     * @param data decrypted SecretPayload content bytes
     * @return the body text
     * @throws IOException when a header block has no end, Content-Type is absent or not text/plain,
     *     the charset is not UTF-8, Content-Length is not a length inside the body, or the body is not UTF-8
     */
    private static String parseCpim(byte[] data) throws IOException {
        CpimResult r = parseCpimFull(data);
        if (r.rawBody != null) throw new IOException("inner MIME type is " + r.contentType);
        return r.text;
    }

    /**
     * Messages (fork): reads an inner CPIM payload, accepting both text/plain and non-text content types
     * (such as message/mls-rcs-file-info for combined E2EE image+text messages from Google Messages).
     * @param data decrypted SecretPayload content bytes
     * @return a CpimResult with either decoded text or the raw body bytes and content type
     * @throws IOException when a header block has no end, Content-Type is absent, or (for text/plain)
     *     the charset is not UTF-8, Content-Length is invalid, or the body is not UTF-8
     */
    private static CpimResult parseCpimFull(byte[] data) throws IOException {
        int[] pos = {0};
        heads(data, pos);
        Map<String, String> ch = heads(data, pos);
        String ct = ch.get("content-type");
        if (ct == null) throw new IOException("inner CPIM has no Content-Type header");
        String[] ps = ct.split(";");
        String mimeType = ps[0].trim();

        byte[] body = java.util.Arrays.copyOfRange(data, pos[0], data.length);
        String cl = ch.get("content-length");
        if (cl != null) {
            int n;
            try { n = Integer.parseInt(cl.trim()); }
            catch (NumberFormatException ex) { throw new IOException("inner Content-Length is not a number", ex); }
            if (n < 0 || n > body.length) throw new IOException("inner Content-Length is outside the body");
            if (n > 0) body = java.util.Arrays.copyOf(body, n);
        }

        // Messages (fork): file-info payloads (e.g. from combined E2EE image+text) use a non-text/plain
        // content type; return the raw bytes so the caller can process the file key material
        if (!mimeType.equalsIgnoreCase("text/plain")) {
            return new CpimResult(body, mimeType);
        }

        for (int x = 1; x < ps.length; x++) {
            String[] kv = ps[x].split("=", 2);
            if (!kv[0].trim().equalsIgnoreCase("charset")) continue;
            String v = kv.length < 2 ? "" : kv[1].trim();
            if (v.length() > 1 && v.startsWith("\"") && v.endsWith("\"")) v = v.substring(1, v.length() - 1);
            if (!v.equalsIgnoreCase("utf-8")) throw new IOException("inner charset is " + v);
        }
        return new CpimResult(text(body));
    }

    /**
     * Reads header lines up to an empty line. A line ends at LF and drops each CR, as bs8/fpsa does.
     * The parser skips a line that does not split on ": " into exactly two parts.
     * @param data payload bytes
     * @param pos  read position, moved past the empty line
     * @return headers with lower-case names
     * @throws IOException when the bytes end before the empty line
     */
    private static Map<String, String> heads(byte[] data, int[] pos) throws IOException {
        Map<String, String> out = new HashMap<>();
        while (true) {
            ByteArrayOutputStream ln = new ByteArrayOutputStream();
            while (true) {
                if (pos[0] >= data.length) throw new IOException("inner CPIM header block has no end");
                int c = data[pos[0]++] & 255;
                if (c == 10) break;
                if (c != 13) ln.write(c);
            }
            String s = new String(ln.toByteArray(), StandardCharsets.UTF_8);
            if (s.isEmpty()) return out;
            String[] kv = s.split(": ", -1);
            if (kv.length == 2) out.put(kv[0].toLowerCase(java.util.Locale.ROOT), kv[1]);
        }
    }

    /**
     * Parses a CPIM namespace declaration and rejects duplicate prefixes.
     * @param ns   the declared prefixes, filled by this call
     * @param line the declaration line
     * @throws IOException when the declaration is malformed / repeats a prefix
     */
    private static void addNs(Map<String, String> ns, String line) throws IOException {
        int c = line.indexOf(':');
        String val = line.substring(c + 1).trim();
        int sp = val.indexOf(' ');
        if (sp < 1 || !token(val.substring(0, sp))) throw new IOException("CPIM namespace declaration is malformed");
        String prefix = val.substring(0, sp);
        String uri = val.substring(sp + 1).trim();
        if (uri.length() < 3 || uri.charAt(0) != '<' || uri.charAt(uri.length() - 1) != '>') throw new IOException("CPIM namespace URI is malformed");
        if (ns.putIfAbsent(prefix, uri.substring(1, uri.length() - 1)) != null) throw new IOException("CPIM namespace prefix repeats");
    }

    /**
     * Resolves a CPIM header prefix through its declared namespace.
     * @param name the header name
     * @param ns   the declared prefixes
     * @return the namespace uri and field name, joined by a bar
     * @throws IOException when the name isn't a token / the prefix is undeclared
     */
    private static String field(String name, Map<String, String> ns) throws IOException {
        int dot = name.indexOf('.');
        if (dot < 0) {
            if (!token(name)) throw new IOException("outer CPIM header name is not a token");
            return "|" + name;
        }
        String prefix = name.substring(0, dot), field = name.substring(dot + 1);
        if (!token(prefix) || !token(field)) throw new IOException("outer CPIM header name is not a token");
        String uri = ns.get(prefix);
        if (uri == null) throw new IOException("outer CPIM header uses an undeclared namespace prefix");
        return uri + "|" + field;
    }

    /**
     * Parses a canonical decimal uint32 Era-ID.
     * @param s the decimal text
     * @return the value
     * @throws IOException when the text isn't canonical decimal / exceeds uint32
     */
    private static long decimal(String s) throws IOException {
        if (s.isEmpty() || s.length() > 1 && s.charAt(0) == '0') throw new IOException("Era-ID decimal is not canonical");
        long n = 0;
        int x = 0;
        while (x < s.length()) {
            char c = s.charAt(x++);
            if (c < '0' || c > '9') {
                throw new IOException("Era-ID is not decimal");
            }
            int d = c - '0';
            if (n > (0xffffffffL - d) / 10) {
                throw new IOException("Era-ID exceeds uint32");
            }
            n = n * 10 + d;
        }
        return n;
    }

    /**
     * Checks an RFC token.
     * @param s the text
     * @return true when the text is a non-empty token
     */
    private static boolean token(String s) {
        if (s.isEmpty()) return false;
        int x = 0;
        while (x < s.length()) {
            char c = s.charAt(x++);
            if (!(c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || "!#$%&'*+-.^_`|~".indexOf(c) >= 0)) {
                return false;
            }
        }
        return true;
    }

    /**
     * Checks a message ID: RFC token characters plus '=', because Bugle writes '=' for '_' in
     * its Mx IDs (bs2/boii.smali 129-144).
     * @param s    the ID
     * @param name the field name for the error text
     * @throws IOException when the ID is null, empty or holds another character
     */
    private static void id(String s, String name) throws IOException {
        if (s == null || !s.matches("[0-9A-Za-z!#$%&'*+.^_`|~=-]+")) throw new IOException(name + " is not a token or a Bugle message ID");
    }

    /**
     * Checks that a value fits an unsigned 32-bit field.
     * @param n    the value
     * @param name the field name for the error text
     * @throws IOException when the value is outside uint32
     */
    private static void u32(long n, String name) throws IOException {
        if (n < 0 || n > 0xffffffffL) throw new IOException(name + " is outside uint32");
    }

    /**
     * Encodes Unicode with a UTF-8 encoder that rejects invalid surrogate input.
     * @param s the text
     * @return the UTF-8 bytes
     * @throws IOException when the text is null / has invalid surrogates
     */
    private static byte[] utf8(String s) throws IOException {
        if (s == null) throw new IOException("text is null");
        try {
            ByteBuffer b = StandardCharsets.UTF_8.newEncoder().onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT).encode(CharBuffer.wrap(s));
            byte[] out = new byte[b.remaining()];
            b.get(out);
            return out;
        } catch (CharacterCodingException ex) { throw new IOException("text cannot encode as UTF-8", ex); }
    }

    /**
     * Decodes UTF-8 and rejects malformed byte sequences.
     * @param b the bytes
     * @return the string
     * @throws IOException when the bytes aren't valid UTF-8
     */
    private static String text(byte[] b) throws IOException {
        try { return StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(b)).toString(); }
        catch (CharacterCodingException ex) { throw new IOException("input is not valid UTF-8", ex); }
    }

    /**
     * Concatenates byte arrays in order.
     * @param a the first array
     * @param b the second array
     * @return the joined array
     */
    private static byte[] cat(byte[] a, byte[] b) {
        byte[] out = java.util.Arrays.copyOf(a, a.length + b.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }

    /**
     * Writes TLS presentation-language values.
     * @param n the value
     * @return this writer
     */
    private static final class Wr {
        final ByteArrayOutputStream out = new ByteArrayOutputStream();
        /** Writes one unsigned byte. */
        Wr u8(int n) { out.write(n); return this; }
        /**
         * Writes an unsigned 16-bit integer.
         * @param n the value
         * @return this writer
         */
        Wr u16(int n) { out.write(n >>> 8); out.write(n); return this; }
        /**
         * Writes an unsigned 32-bit integer.
         * @param n the value
         * @return this writer
         */
        Wr u32(long n) { out.write((int)(n >>> 24)); out.write((int)(n >>> 16)); out.write((int)(n >>> 8)); out.write((int)n); return this; }
        /**
         * Writes a minimally encoded TLS vector.
         * @param b the bytes
         * @return this writer
         * @throws IOException when the vector is too long
         */
        Wr vec(byte[] b) throws IOException {
            int n = b.length;
            if (n < 64) out.write(n);
            else if (n < 16384) { out.write(0x40 | n >>> 8); out.write(n); }
            else if (n < 0x40000000) { out.write(0x80 | n >>> 24); out.write(n >>> 16); out.write(n >>> 8); out.write(n); }
            else throw new IOException("TLS vector exceeds the varint range");
            out.write(b, 0, n);
            return this;
        }
        /**
         * Returns the encoded bytes.
         * @return the encoded bytes
         */
        byte[] out() { return out.toByteArray(); }
    }

    /**
     * Reads exact TLS presentation-language values.
     * @param data the encoded value
     * @throws IOException when {@code data} is null
     */
    private static final class Rd {
        final byte[] data;
        int pos;
        /** Starts a reader over an encoded value. */
        Rd(byte[] data) throws IOException { if (data == null) throw new IOException("encoded input is null"); this.data = data; }
        /**
         * Reads one unsigned byte.
         * @return the value
         * @throws IOException when the input ends early
         */
        int u8() throws IOException { if (pos == data.length) throw new IOException("encoded input ended early"); return data[pos++] & 255; }
        /**
         * Reads an unsigned 16-bit integer.
         * @return the value
         * @throws IOException when the input ends early
         */
        int u16() throws IOException { return u8() << 8 | u8(); }
        /**
         * Reads an unsigned 32-bit integer.
         * @return the value
         * @throws IOException when the input ends early
         */
        long u32() throws IOException { return (long)u8() << 24 | (long)u8() << 16 | (long)u8() << 8 | u8(); }
        /**
         * Reads a minimally encoded variable length.
         * @return the length
         * @throws IOException when the prefix is reserved / the length isn't minimal / too large
         */
        int len() throws IOException {
            int f = u8(), p = f >>> 6;
            if (p == 3) throw new IOException("TLS vector has reserved length prefix");
            long n = f & 63;
            for (int x = 1; x < 1 << p; x++) n = n << 8 | u8();
            if (p == 1 && n < 64 || p == 2 && n < 16384) throw new IOException("TLS vector length is not minimal");
            if (n > Integer.MAX_VALUE) throw new IOException("TLS vector exceeds Java array range");
            return (int)n;
        }
        /**
         * Reads one opaque vector.
         * @return the vector bytes
         * @throws IOException when the vector runs past the input
         */
        byte[] vec() throws IOException { int n = len(); if (n > data.length - pos) throw new IOException("TLS vector exceeds remaining input"); byte[] b = java.util.Arrays.copyOfRange(data, pos, pos + n); pos += n; return b; }
        /**
         * Rejects trailing bytes.
         * @param name the value name for the error text
         * @throws IOException when bytes remain
         */
        void end(String name) throws IOException { if (pos != data.length) throw new IOException(name + " has trailing bytes"); }
    }
}
