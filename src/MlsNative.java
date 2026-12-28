// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 oddbyte
package dev.oddbyte.jivingjibe;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/** Calls the local mls-rs JNI engine and packs its length-prefixed fields. */
final class MlsNative {
    static final int KPK = 1;
    static final int GRP = 2;
    static final int ADD = 3;
    static final int ACC = 4;
    static final int JON = 5;
    static final int ENC = 6;
    static final int RCV = 7;
    static final int STA = 8;
    static final int EXP = 9;
    static final int TJN = 12;
    static final int GCT = 15;
    static final int KIM = 16;
    static final int SGN = 17;

    static {
        System.loadLibrary("mls_engine");
    }

    /**
     * Not instantiable.
     */
    private MlsNative() {}

    /** Calls JNI and converts the engine error record into an exception.
     * @param op operation code from this class
     * @param fields input values in operation order
     * @return output values in operation order
     * @throws IllegalStateException when the engine returns an error record
     * @throws UnsatisfiedLinkError when the native engine is unavailable
     */
    static byte[][] exe(int op, byte[][] fields) {
        byte[][] _out = call(op, fields);
        if (_out == null || _out.length == 0) throw new IllegalStateException("MLS engine returned no result");
        if (Arrays.equals(_out[0], new byte[]{69, 82, 82})) {
            String _msg = _out.length > 1 ? new String(_out[1], StandardCharsets.UTF_8) : "MLS engine error";
            throw new IllegalStateException(_msg);
        }
        return _out;
    }

    /** Packs values as a u32 count followed by u32 lengths and bytes.
     * @param vals values to pack
     * @return packed value list
     * @throws IOException if a value cannot be written
     */
    static byte[] pack(byte[]... vals) throws IOException {
        ByteArrayOutputStream _buf = new ByteArrayOutputStream();
        try (DataOutputStream _out = new DataOutputStream(_buf)) {
            _out.writeInt(vals.length);
            for (byte[] _val : vals) {
                if (_val == null) throw new IllegalArgumentException("MLS field is null");
                _out.writeInt(_val.length);
                _out.write(_val);
            }
        }
        return _buf.toByteArray();
    }

    /** Unpacks a u32 count and length-prefixed values.
     * @param data packed values
     * @return unpacked values
     * @throws IOException when framing or length data fails
     */
    static byte[][] unpack(byte[] data) throws IOException {
        if (data == null) throw new IOException("MLS packed data is absent");
        try (DataInputStream _in = new DataInputStream(new ByteArrayInputStream(data))) {
            int _n = _in.readInt();
            if (_n < 0 || _n > _in.available() / 4) throw new IOException("MLS packed count is invalid");
            byte[][] _out = new byte[_n][];
            for (int _x = 0; _x < _n; _x++) {
                int _len = _in.readInt();
                if (_len < 0 || _len > _in.available()) throw new IOException("MLS packed field length is invalid");
                _out[_x] = new byte[_len];
                _in.readFully(_out[_x]);
            }
            if (_in.available() != 0) throw new IOException("MLS packed data has trailing bytes");
            return _out;
        }
    }

    /** Encodes one unsigned 64-bit value in network byte order.
     * @param val value to encode
     * @return eight-byte big-endian value
     */
    static byte[] u64(long val) {
        byte[] _out = new byte[8];
        long _v = val;
        for (int _n = 7; _n >= 0; _n--) {
            _out[_n] = (byte) _v;
            _v >>>= 8;
        }
        return _out;
    }

    /** Calls the native mls-rs operation.
     * @param op operation code
     * @param fields input values in operation order
     * @return output values in operation order
     * @throws UnsatisfiedLinkError when the native engine is unavailable
     */
    static native byte[][] call(int op, byte[][] fields);

    /**
     * Messages (fork): checks an XEdDSA signature (native op 18).
     * @param pub the X25519 public key, 32 bytes or 33 w/ the 0x05 type byte
     * @param msg the signed bytes
     * @param sig the 64 byte signature
     * @return true when the signature is valid
     */
    static boolean xver(byte[] pub, byte[] msg, byte[] sig) {
        byte[][] r = exe(18, new byte[][]{pub, msg, sig});
        return r.length == 1 && r[0].length == 1 && r[0][0] == 1;
    }
}
