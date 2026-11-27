// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 oddbyte
package dev.oddbyte.jivingjibe;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.FileChannel;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** Encodes RCC.16 file metadata and encrypts files with Annex C. */
public final class MlsMedia {
    private static final byte[] SALT = Mls.hb("3243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c8");
    private static final int BUF = 8192;
    private static final long MAX = 0x7ffffffeL;

    /**
     * Blocks construction.
     */
    private MlsMedia() {}

    /** Holds the Annex C file key, nonce, tag, algorithm, and plaintext length. */
    public static final class FileEncryptionInfo {
        public final byte[] keyMaterial;
        public final byte[] initializationVector;
        public final byte[] hmacTag;
        public final int algorithm;
        public final long fileLengthHint;

        /**
         * Creates a metadata value and checks its Annex C field sizes.
         * @param key the 32 byte key material
         * @param iv  the 12 byte nonce
         * @param tag the 32 byte HMAC tag
         * @param alg the algorithm, 1 for AES-CTR w/ HMAC-SHA256
         * @param len the plaintext length
         * @throws IllegalArgumentException when a field has an invalid size / value
         */
        public FileEncryptionInfo(byte[] key, byte[] iv, byte[] tag, int alg, long len) {
            if (key == null || key.length != 32 || iv == null || iv.length != 12 || tag == null || tag.length != 32
                    || alg != 1 || len < 0 || len > MAX) throw new IllegalArgumentException("Invalid RCC.16 file encryption metadata");
            keyMaterial = key.clone();
            initializationVector = iv.clone();
            hmacTag = tag.clone();
            algorithm = alg;
            fileLengthHint = len;
        }
    }

    /** Holds an RCC.16 FileMetadata value. */
    public static final class FileMetadata {
        public final String fileName;
        public final String contentType;
        public final FileEncryptionInfo encryptionInfo;

        /**
         * Creates a metadata value with the given filename, type, and encryption fields.
         * @param name the file name
         * @param type the content type
         * @param enc  the encryption info
         */
        public FileMetadata(String name, String type, FileEncryptionInfo enc) {
            fileName = name;
            contentType = type;
            encryptionInfo = enc;
        }
    }

    /** Holds the file, thumbnail, subject, and icon metadata fields. */
    public static final class FileInfo {
        public final FileMetadata file;
        public final FileMetadata thumbnail;
        public final FileMetadata subject;
        public final FileMetadata icon;

        /**
         * Creates a FileInfo value from its four optional metadata fields.
         * @param file    the file
         * @param thumb   the thumbnail
         * @param subject the subject
         * @param icon    the icon
         */
        public FileInfo(FileMetadata file, FileMetadata thumb, FileMetadata subject, FileMetadata icon) {
            this.file = file;
            this.thumbnail = thumb;
            this.subject = subject;
            this.icon = icon;
        }
    }

    /**
     * Encrypts a file to a new ciphertext path and returns the metadata needed to decrypt it.
     * @param name   the file name
     * @param key    the 32 byte file key
     * @param input  the plaintext file
     * @param output the ciphertext path, which must not exist
     * @return the encryption info
     * @throws IOException              when a path is invalid / the file changes / the file is too large
     * @throws GeneralSecurityException when the cipher fails
     * @throws IllegalArgumentException when an input is invalid
     */
    public static FileEncryptionInfo encrypt(String name, byte[] key, Path input, Path output)
            throws IOException, GeneralSecurityException {
        byte[] inf = text(name, "file name");
        if (inf.length >= 65535 || key == null || key.length != 32 || input == null || output == null)
            throw new IllegalArgumentException("Invalid RCC.16 file encryption input");
        Path src = input.toAbsolutePath(), dst = output.toAbsolutePath();
        if (!Files.isRegularFile(src) || Files.exists(dst) || src.equals(dst)) throw new IOException("Invalid RCC.16 file path");
        long len = Files.size(src);
        if (len > MAX) throw new IOException("RCC.16 file exceeds the Annex C length range");
        long pad = pad(len) - len;
        if (pad > 0xffffffffL || len + pad + 8 > 0xffffffffL) throw new IOException("RCC.16 padded file exceeds the Annex C length range");
        byte[] iv = Mls.rnd(12);
        byte[] keys = derive(key, inf);
        Cipher aes = aes(Cipher.ENCRYPT_MODE, Arrays.copyOfRange(keys, 0, 32), iv);
        Mac mac = mac(Arrays.copyOfRange(keys, 32, 64));
        mac.update(iv);
        Path tmp = temp(dst);
        boolean done = false;
        try {
            try (InputStream in = Files.newInputStream(src); OutputStream out = Files.newOutputStream(tmp, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING)) {
                byte[] b = new byte[BUF];
                long seen = 0;
                int n;
                while ((n = in.read(b)) != -1) {
                    seen += n;
                    if (seen > len) throw new IOException("RCC.16 input changed during encryption");
                    crypt(aes, mac, out, b, n);
                }
                if (seen != len) throw new IOException("RCC.16 input changed during encryption");
                zeros(aes, mac, out, pad);
                crypt(aes, mac, out, u32(len), 4);
                crypt(aes, mac, out, u32(pad), 4);
                byte[] last = aes.doFinal();
                out.write(last);
                mac.update(last);
                out.flush();
            }
            byte[] tag = mac.doFinal();
            move(tmp, dst);
            done = true;
            return new FileEncryptionInfo(key, iv, tag, 1, len);
        } finally {
            if (!done) Files.deleteIfExists(tmp);
        }
    }

    /**
     * Authenticates and decrypts a file without exposing plaintext before all checks pass.
     * @param name   the file name
     * @param info   the encryption info
     * @param input  the ciphertext file
     * @param output the plaintext path, which must not exist
     * @throws IOException              when a path is invalid / the ciphertext doesn't match the info
     * @throws GeneralSecurityException when the HMAC check / the cipher fails
     * @throws IllegalArgumentException when an input is invalid
     */
    public static void decrypt(String name, FileEncryptionInfo info, Path input, Path output)
            throws IOException, GeneralSecurityException {
        if (info == null || input == null || output == null) throw new IllegalArgumentException("Invalid RCC.16 file decryption input");
        byte[] inf = text(name, "file name");
        if (inf.length >= 65535) throw new IllegalArgumentException("RCC.16 filename exceeds the Annex C length range");
        Path src = input.toAbsolutePath(), dst = output.toAbsolutePath();
        if (!Files.isRegularFile(src) || Files.exists(dst) || src.equals(dst)) throw new IOException("Invalid RCC.16 file path");
        long len = info.fileLengthHint;
        long pad = pad(len) - len;
        long size = Files.size(src);
        if (size < 8 || size != len + pad + 8) throw new IOException("RCC.16 ciphertext length does not match its metadata");
        byte[] keys = derive(info.keyMaterial, inf);
        Mac mac = mac(Arrays.copyOfRange(keys, 32, 64));
        mac.update(info.initializationVector);
        Path enc = temp(dst), plain = temp(dst);
        boolean done = false;
        try {
            try (InputStream in = Files.newInputStream(src); OutputStream out = Files.newOutputStream(enc, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING)) {
                byte[] b = new byte[BUF];
                int n;
                long got = 0;
                while ((n = in.read(b)) != -1) {
                    got += n;
                    if (got > size) throw new IOException("RCC.16 ciphertext changed during authentication");
                    mac.update(b, 0, n);
                    out.write(b, 0, n);
                }
                if (got != size) throw new IOException("RCC.16 ciphertext changed during authentication");
            }
            if (!MessageDigest.isEqual(mac.doFinal(), info.hmacTag)) throw new GeneralSecurityException("RCC.16 HMAC validation failed");
            Cipher aes = aes(Cipher.DECRYPT_MODE, Arrays.copyOfRange(keys, 0, 32), info.initializationVector);
            try (InputStream in = Files.newInputStream(enc); OutputStream out = Files.newOutputStream(plain, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING)) {
                byte[] b = new byte[BUF];
                int n;
                while ((n = in.read(b)) != -1) {
                    byte[] part = aes.update(b, 0, n);
                    if (part != null && part.length != 0) out.write(part);
                }
                byte[] last = aes.doFinal();
                out.write(last);
            }
            checkPlain(plain, len, pad, size);
            try (FileChannel ch = FileChannel.open(plain, StandardOpenOption.WRITE)) { ch.truncate(len); }
            move(plain, dst);
            done = true;
        } finally {
            Files.deleteIfExists(enc);
            if (!done) Files.deleteIfExists(plain);
        }
    }

    /**
     * Encodes RCC.16 FileInfo using Protocol Buffers wire format.
     * @param info the file info
     * @return the encoded bytes
     * @throws IllegalArgumentException when {@code info} is null
     */
    public static byte[] encodeFileInfo(FileInfo info) {
        if (info == null) throw new IllegalArgumentException("RCC.16 FileInfo is absent");
        Proto w = new Proto();
        if (info.file != null) w.blob(1, encodeMeta(info.file));
        if (info.thumbnail != null) w.blob(2, encodeMeta(info.thumbnail));
        if (info.subject != null) w.blob(3, encodeMeta(info.subject));
        if (info.icon != null) w.blob(4, encodeMeta(info.icon));
        return w.bytes();
    }

    /**
     * Decodes RCC.16 FileInfo and rejects duplicate or malformed known fields.
     * @param data the encoded bytes
     * @return the file info
     * @throws IOException              when a known field is duplicated / malformed
     * @throws IllegalArgumentException when {@code data} is null
     */
    public static FileInfo decodeFileInfo(byte[] data) throws IOException {
        if (data == null) throw new IllegalArgumentException("RCC.16 FileInfo bytes are absent");
        Proto r = new Proto(data);
        FileMetadata[] f = new FileMetadata[4];
        while (r.more()) {
            long tag = r.varint();
            int id = (int) (tag >>> 3), wt = (int) tag & 7;
            if (id >= 1 && id <= 4) {
                if (wt != 2 || f[id - 1] != null) throw new IOException("Duplicate or invalid RCC.16 FileInfo field " + id);
                f[id - 1] = decodeMeta(r.blob());
            } else r.skip(wt);
        }
        return new FileInfo(f[0], f[1], f[2], f[3]);
    }

    /**
     * Creates the RCC.16 Annex C.1 hash commitment for a label and value.
     * @param label the commitment label
     * @param value the committed value
     * @return the commitment
     * @throws GeneralSecurityException when the hash fails
     * @throws IllegalArgumentException when an input is invalid
     */
    public static byte[] commitment(String label, byte[] value) throws GeneralSecurityException {
        byte[] lab = text(label, "commitment label");
        if (lab.length == 0 || value == null) throw new IllegalArgumentException("Invalid RCC.16 commitment input");
        return Mls.sha(new Mls.Wr().v(lab).v(value).b());
    }

    /**
     * Encodes a FileMetadata value.
     * @param m the metadata
     * @return the encoded bytes
     */
    private static byte[] encodeMeta(FileMetadata m) {
        if (m == null) throw new IllegalArgumentException("RCC.16 FileMetadata is absent");
        Proto w = new Proto();
        if (m.fileName != null) w.blob(1, text(m.fileName, "file name"));
        if (m.contentType != null) w.blob(2, text(m.contentType, "content type"));
        if (m.encryptionInfo != null) w.blob(3, encodeEnc(m.encryptionInfo));
        return w.bytes();
    }

    /**
     * Decodes a FileMetadata value.
     * @param data the encoded bytes
     * @return the metadata
     * @throws IOException when a field is duplicated / invalid
     */
    private static FileMetadata decodeMeta(byte[] data) throws IOException {
        Proto r = new Proto(data);
        String name = null, type = null;
        FileEncryptionInfo enc = null;
        boolean[] seen = new boolean[4];
        while (r.more()) {
            long tag = r.varint();
            int id = (int) (tag >>> 3), wt = (int) tag & 7;
            if (id >= 1 && id <= 3) {
                if (wt != 2 || seen[id]) throw new IOException("Duplicate or invalid RCC.16 FileMetadata field " + id);
                seen[id] = true;
                if (id == 1) name = utf8(r.blob());
                if (id == 2) type = utf8(r.blob());
                if (id == 3) enc = decodeEnc(r.blob());
            } else r.skip(wt);
        }
        return new FileMetadata(name, type, enc);
    }

    /**
     * Encodes a FileEncryptionInfo value.
     * @param e the info
     * @return the encoded bytes
     */
    private static byte[] encodeEnc(FileEncryptionInfo e) {
        Proto w = new Proto();
        w.blob(1, e.keyMaterial).blob(2, e.initializationVector).blob(3, e.hmacTag);
        w.varfield(4, e.algorithm).fixed32(5, e.fileLengthHint);
        return w.bytes();
    }

    /**
     * Decodes a FileEncryptionInfo value.
     * @param data the encoded bytes
     * @return the info
     * @throws IOException when a field is duplicated / invalid / the values fail the Annex C checks
     */
    private static FileEncryptionInfo decodeEnc(byte[] data) throws IOException {
        Proto r = new Proto(data);
        byte[] key = null, iv = null, tag = null;
        int alg = 0;
        long len = -1;
        boolean[] seen = new boolean[6];
        while (r.more()) {
            long t = r.varint();
            int id = (int) (t >>> 3), wt = (int) t & 7;
            if (id >= 1 && id <= 5) {
                if (seen[id]) throw new IOException("Duplicate RCC.16 FileEncryptionInfo field " + id);
                seen[id] = true;
                if (id <= 3) {
                    if (wt != 2) throw new IOException("Invalid RCC.16 FileEncryptionInfo field " + id);
                    byte[] b = r.blob();
                    if (id == 1) key = b;
                    if (id == 2) iv = b;
                    if (id == 3) tag = b;
                } else if (id == 4) {
                    if (wt != 0) throw new IOException("Invalid RCC.16 file algorithm field");
                    long v = r.varint();
                    if (v > Integer.MAX_VALUE) throw new IOException("RCC.16 file algorithm is out of range");
                    alg = (int) v;
                } else {
                    if (wt != 5) throw new IOException("Invalid RCC.16 file length field");
                    len = r.fixed32();
                }
            } else r.skip(wt);
        }
        try { return new FileEncryptionInfo(key, iv, tag, alg, len); }
        catch (IllegalArgumentException ex) { throw new IOException("Invalid RCC.16 FileEncryptionInfo", ex); }
    }

    /**
     * Derives the AES and HMAC keys from a file key.
     * @param key  the file key
     * @param info the file name bytes
     * @return 64 bytes, the AES key then the HMAC key
     * @throws GeneralSecurityException when the HKDF fails
     */
    private static byte[] derive(byte[] key, byte[] info) throws GeneralSecurityException {
        byte[] prk = Mls.hkx(SALT, key);
        return Mls.hke(prk, info, 64);
    }

    /**
     * Creates an AES-CTR cipher.
     * @param mode the cipher mode
     * @param key  the AES key
     * @param iv   the 12 byte nonce
     * @return the cipher
     * @throws GeneralSecurityException when the cipher can't be set up
     */
    private static Cipher aes(int mode, byte[] key, byte[] iv) throws GeneralSecurityException {
        byte[] ctr = Arrays.copyOf(iv, 16);
        Cipher c = Cipher.getInstance("AES/CTR/NoPadding");
        c.init(mode, new SecretKeySpec(key, "AES"), new IvParameterSpec(ctr));
        return c;
    }

    /**
     * Creates an HMAC-SHA256 mac.
     * @param key the HMAC key
     * @return the mac
     * @throws GeneralSecurityException when the mac can't be set up
     */
    private static Mac mac(byte[] key) throws GeneralSecurityException {
        Mac m = Mac.getInstance("HmacSHA256");
        m.init(new SecretKeySpec(key, "HmacSHA256"));
        return m;
    }

    /**
     * Runs bytes through the cipher, writes the result, and feeds it to the mac.
     * @param c   the cipher
     * @param m   the mac
     * @param out the ciphertext stream
     * @param src the plaintext
     * @param n   the count of bytes to use from {@code src}
     * @throws IOException              when the write fails
     * @throws GeneralSecurityException when the cipher fails
     */
    private static void crypt(Cipher c, Mac m, OutputStream out, byte[] src, int n) throws IOException, GeneralSecurityException {
        byte[] dst = c.update(src, 0, n);
        if (dst != null && dst.length != 0) { out.write(dst); m.update(dst); }
    }

    /**
     * Runs zero bytes through {@link #crypt}.
     * @param c     the cipher
     * @param m     the mac
     * @param out   the ciphertext stream
     * @param count the number of zero bytes
     * @throws IOException              when the write fails
     * @throws GeneralSecurityException when the cipher fails
     */
    private static void zeros(Cipher c, Mac m, OutputStream out, long count) throws IOException, GeneralSecurityException {
        byte[] z = new byte[BUF];
        while (count > 0) {
            int n = (int) Math.min(count, z.length);
            crypt(c, m, out, z, n);
            count -= n;
        }
    }

    /**
     * Checks the size, the length trailer, and the zero padding of a decrypted file.
     * @param path the decrypted file
     * @param len  the expected plaintext length
     * @param pad  the expected padding length
     * @param size the expected file size
     * @throws IOException when the file doesn't match
     */
    private static void checkPlain(Path path, long len, long pad, long size) throws IOException {
        if (Files.size(path) != size || size < 8) throw new IOException("Invalid RCC.16 decrypted size");
        try (FileChannel ch = FileChannel.open(path, StandardOpenOption.READ)) {
            ByteBuffer tail = ByteBuffer.allocate(8).order(ByteOrder.BIG_ENDIAN);
            readAt(ch, tail, size - 8);
            tail.flip();
            long msg = tail.getInt() & 0xffffffffL, p = tail.getInt() & 0xffffffffL;
            if (msg >= 0x80000000L) throw new IOException("RCC.16 plaintext length exceeds the Annex C range");
            if (msg != len) throw new IOException("RCC.16 plaintext length differs from file_length_hint");
            if (p != pad || size != msg + p + 8 || p != pad(len) - len) throw new IOException("RCC.16 padding length is invalid");
            ByteBuffer b = ByteBuffer.allocate(BUF);
            long at = msg, end = msg + p;
            while (at < end) {
                b.clear().limit((int) Math.min(b.capacity(), end - at));
                readAt(ch, b, at);
                b.flip();
                while (b.hasRemaining()) if (b.get() != 0) throw new IOException("RCC.16 plaintext padding contains a nonzero byte");
                at += b.limit();
            }
        }
    }

    /**
     * Fills a buffer from a file position.
     * @param ch  the channel
     * @param b   the buffer
     * @param pos the position to read from
     * @throws IOException when the file ends early
     */
    private static void readAt(FileChannel ch, ByteBuffer b, long pos) throws IOException {
        while (b.hasRemaining()) {
            int n = ch.read(b, pos);
            if (n < 0) throw new IOException("Truncated RCC.16 plaintext");
            pos += n;
        }
    }

    /**
     * Rounds a length up to its padded length.
     * @param n the length
     * @return the padded length
     */
    private static long pad(long n) {
        if (n <= 1) return n;
        int e = 63 - Long.numberOfLeadingZeros(n);
        int s = 32 - Integer.numberOfLeadingZeros(e);
        int bits = e - s;
        if (bits <= 0) return n;
        long mask = (1L << bits) - 1;
        return (n + mask) & ~mask;
    }

    /**
     * Encodes a number as 4 big-endian bytes.
     * @param n the number
     * @return the bytes
     */
    private static byte[] u32(long n) {
        return ByteBuffer.allocate(4).order(ByteOrder.BIG_ENDIAN).putInt((int) n).array();
    }

    /**
     * Creates a temp file next to a path.
     * @param dst the destination path
     * @return the temp file
     * @throws IOException when the folder is missing / the file can't be created
     */
    private static Path temp(Path dst) throws IOException {
        Path par = dst.getParent();
        if (par == null || !Files.isDirectory(par)) throw new IOException("RCC.16 output directory is not available");
        return Files.createTempFile(par, ".mls-", ".tmp");
    }

    /**
     * Moves a file, atomically when the file system supports it.
     * @param src the source
     * @param dst the destination
     * @throws IOException when the move fails
     */
    private static void move(Path src, Path dst) throws IOException {
        try { Files.move(src, dst, StandardCopyOption.ATOMIC_MOVE); }
        catch (AtomicMoveNotSupportedException ex) { Files.move(src, dst); }
    }

    /**
     * Encodes a string as strict UTF-8.
     * @param value the string
     * @param name  the field name for the error text
     * @return the bytes
     * @throws IllegalArgumentException when {@code value} is null / not valid UTF-8
     */
    private static byte[] text(String value, String name) {
        if (value == null) throw new IllegalArgumentException("RCC.16 " + name + " is absent");
        try {
            ByteBuffer b = StandardCharsets.UTF_8.newEncoder().onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT).encode(java.nio.CharBuffer.wrap(value));
            byte[] out = new byte[b.remaining()];
            b.get(out);
            return out;
        } catch (CharacterCodingException ex) { throw new IllegalArgumentException("RCC.16 " + name + " is not valid UTF-8", ex); }
    }

    /**
     * Decodes strict UTF-8.
     * @param value the bytes
     * @return the string
     * @throws IOException when the bytes aren't valid UTF-8
     */
    private static String utf8(byte[] value) throws IOException {
        try { return StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(value)).toString(); }
        catch (CharacterCodingException ex) { throw new IOException("RCC.16 protobuf string is not valid UTF-8", ex); }
    }

    /**
     * A minimal protobuf writer / reader.
     */
    private static final class Proto {
        private final java.io.ByteArrayOutputStream out;
        private final byte[] data;
        private int pos;

        /**
         * Creates a writer.
         */
        Proto() { out = new java.io.ByteArrayOutputStream(); data = null; }
        /**
         * Creates a reader.
         * @param data the encoded bytes
         */
        Proto(byte[] data) { out = null; this.data = data; }
        /**
         * Checks for unread bytes.
         * @return true when bytes remain
         */
        boolean more() { return pos < data.length; }
        /**
         * Reads a varint.
         * @return the value
         * @throws IOException when the varint is truncated / too long
         */
        long varint() throws IOException {
            long v = 0;
            for (int s = 0; s < 64; s += 7) {
                if (pos == data.length) throw new IOException("Truncated RCC.16 protobuf varint");
                int b = data[pos++] & 255;
                if (s == 63 && (b & 254) != 0) throw new IOException("RCC.16 protobuf varint exceeds 64 bits");
                v |= (long) (b & 127) << s;
                if ((b & 128) == 0) return v;
            }
            throw new IOException("RCC.16 protobuf varint is too long");
        }
        /**
         * Reads a length-delimited field.
         * @return the bytes
         * @throws IOException when the field is truncated
         */
        byte[] blob() throws IOException {
            long n = varint();
            if (n < 0 || n > data.length - pos) throw new IOException("Truncated RCC.16 protobuf field");
            byte[] b = Arrays.copyOfRange(data, pos, pos + (int) n);
            pos += (int) n;
            return b;
        }
        /**
         * Reads a little-endian fixed32.
         * @return the value
         * @throws IOException when the field is truncated
         */
        long fixed32() throws IOException {
            if (data.length - pos < 4) throw new IOException("Truncated RCC.16 protobuf fixed32");
            long v = (long) (data[pos] & 255) | (long) (data[pos + 1] & 255) << 8
                    | (long) (data[pos + 2] & 255) << 16 | (long) (data[pos + 3] & 255) << 24;
            pos += 4;
            return v;
        }
        /**
         * Skips a field.
         * @param wt the wire type
         * @throws IOException when the field is truncated / the wire type is invalid
         */
        void skip(int wt) throws IOException {
            if (wt == 0) { varint(); return; }
            if (wt == 2) { blob(); return; }
            if (wt == 5) { fixed32(); return; }
            if (wt == 1) {
                if (data.length - pos < 8) throw new IOException("Truncated RCC.16 protobuf fixed64");
                pos += 8;
                return;
            }
            throw new IOException("Invalid RCC.16 protobuf wire type " + wt);
        }
        /**
         * Writes a length-delimited field.
         * @param id the field number
         * @param b  the bytes
         * @return this
         */
        Proto blob(int id, byte[] b) { tag(id, 2); putVarint(b.length); out.write(b, 0, b.length); return this; }
        /**
         * Writes a varint field.
         * @param id the field number
         * @param v  the value
         * @return this
         */
        Proto varfield(int id, long v) { tag(id, 0); putVarint(v); return this; }
        /**
         * Writes a fixed32 field.
         * @param id the field number
         * @param v  the value
         * @return this
         */
        Proto fixed32(int id, long v) {
            tag(id, 5);
            out.write((int) v);
            out.write((int) (v >>> 8));
            out.write((int) (v >>> 16));
            out.write((int) (v >>> 24));
            return this;
        }
        /**
         * Writes a field tag.
         * @param id the field number
         * @param wt the wire type
         */
        void tag(int id, int wt) { putVarint((long) id << 3 | wt); }
        /**
         * Writes a varint.
         * @param v the value
         */
        void putVarint(long v) {
            while ((v & ~0x7fL) != 0) { out.write((int) (v & 127) | 128); v >>>= 7; }
            out.write((int) v);
        }
        /**
         * Gets the written bytes.
         * @return the bytes
         */
        byte[] bytes() { return out.toByteArray(); }
    }
}
