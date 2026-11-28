// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 oddbyte
package dev.oddbyte.jivingjibe;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;

/**
 * Writes protobuf wire format into a buffer.
 */
final class Pbw {
    private final ByteArrayOutputStream o = new ByteArrayOutputStream();

    /**
     * Makes an empty writer.
     */
    Pbw() {
    }

    /**
     * Writes a varint.
     * @param j the value
     */
    void vi(long j) {
        while (true) {
            long j2 = (-128) & j;
            ByteArrayOutputStream byteArrayOutputStream = this.o;
            if (j2 == 0) {
                byteArrayOutputStream.write((int) j);
                return;
            } else {
                byteArrayOutputStream.write((((int) j) & 127) | 128);
                j >>>= 7;
            }
        }
    }

    /**
     * Writes a field tag.
     * @param i  the field number
     * @param i2 the wire type
     */
    void tag(int i, int i2) {
        vi(((long) i2) | (((long) i) << 3));
    }

    /**
     * Writes a varint field.
     * @param i the field number
     * @param j the value
     */
    void num(int i, long j) {
        tag(i, 0);
        vi(j);
    }

    /**
     * Writes a bool field.
     * @param i the field number
     * @param z the value
     */
    void bit(int i, boolean z) {
        num(i, z ? 1L : 0L);
    }

    /**
     * Writes a length-delimited bytes field.
     * @param i    the field number
     * @param bArr the bytes, null counts as empty
     */
    void raw(int i, byte[] bArr) {
        if (bArr == null) {
            bArr = new byte[0];
        }
        tag(i, 2);
        vi(bArr.length);
        this.o.write(bArr, 0, bArr.length);
    }

    /**
     * Writes a string field as UTF-8.
     * @param i   the field number
     * @param str the string, null counts as empty
     */
    void str(int i, String str) {
        if (str == null) {
            str = "";
        }
        raw(i, str.getBytes(StandardCharsets.UTF_8));
    }

    /**
     * Writes a nested message field.
     * @param i   the field number
     * @param pbw the nested message
     */
    void sub(int i, Pbw pbw) {
        raw(i, pbw.out());
    }

    /**
     * Writes a little-endian fixed32 field.
     * @param fd the field number
     * @param v4 the value
     */
    void f32(int fd, int v4) {
        tag(fd, 5);
        this.o.write(v4 & 255);
        this.o.write((v4 >>> 8) & 255);
        this.o.write((v4 >>> 16) & 255);
        this.o.write((v4 >>> 24) & 255);
    }

    /**
     * Writes a little-endian fixed64 field.
     * @param fd the field number
     * @param v8 the value
     */
    void f64(int fd, long v8) {
        tag(fd, 1);
        for (int n4 = 0; n4 < 8; n4++) {
            this.o.write((int) ((v8 >>> (n4 * 8)) & 255));
        }
    }

    /**
     * Gets the bytes written so far.
     * @return the encoded message
     */
    byte[] out() {
        return this.o.toByteArray();
    }
}
