// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 oddbyte
package dev.oddbyte.jivingjibe;

import java.io.IOException;
import java.util.Arrays;

/**
 * Reads protobuf wire format from a byte array.
 */
final class Pbr {
    private final byte[] d;
    int fld;
    private int q;
    int wt;

    /**
     * Makes a reader.
     * @param bArr the encoded message
     */
    Pbr(byte[] bArr) {
        this.d = bArr;
    }

    /**
     * Tells if bytes remain.
     * @return true when the reader isn't at the end
     */
    boolean more() {
        return this.q < this.d.length;
    }

    /**
     * Reads the next field tag into {@code fld} and {@code wt}.
     * @throws IOException when the tag is invalid / the varint is cut short
     */
    void next() throws IOException {
        long jVi = vi();
        if ((jVi >>> 3) == 0 || (jVi >>> 3) > 0x1fffffffL) throw new IOException("Invalid protobuf field number");
        this.fld = (int) (jVi >>> 3);
        this.wt = (int) (jVi & 7);
    }

    /**
     * Reads a varint.
     * @return the value
     * @throws IOException when the varint is cut short / too long
     */
    long vi() throws IOException {
        long j = 0;
        int i = 0;
        while (this.q < this.d.length) {
            byte[] bArr = this.d;
            int i2 = this.q;
            this.q = i2 + 1;
            int i3 = bArr[i2] & 255;
            if (i == 63 && (i3 & 254) != 0) throw new IOException("Protobuf integer exceeds 64 bits");
            j |= ((long) (i3 & 127)) << i;
            if ((i3 & 128) == 0) {
                return j;
            }
            i += 7;
            if (i > 63) {
                throw new IOException("protobuf varint longer than ten bytes");
            }
        }
        throw new IOException("protobuf ends inside a varint");
    }

    /**
     * Reads a length-delimited field.
     * @return a copy of the field bytes
     * @throws IOException when the length is invalid
     */
    byte[] blob() throws IOException {
        long len = vi();
        if (len < 0 || len > this.d.length - this.q) throw new IOException("Invalid protobuf field size");
        int iVi = (int) len;
        byte[] bArrCopyOfRange = Arrays.copyOfRange(this.d, this.q, this.q + iVi);
        this.q += iVi;
        return bArrCopyOfRange;
    }

    /**
     * Reads a fixed64 value.
     * @return the value
     * @throws IOException when fewer than 8 bytes remain
     */
    long f64() throws IOException {
        if (this.d.length - this.q < 8) {
            throw new IOException("protobuf fixed64 wants 8 bytes, " + (this.d.length - this.q) + " remain");
        }
        long j = 0;
        for (int i = 7; i >= 0; i--) {
            j = (j << 8) | (((long) this.d[this.q + i]) & 255);
        }
        this.q += 8;
        return j;
    }

    /**
     * Skips the value of the current field.
     * @throws IOException when the value is cut short / the wire type is unknown
     */
    void skip() throws IOException {
        if (this.wt == 0) {
            vi();
            return;
        }
        if (this.wt == 2) {
            long len = vi();
            if (len < 0 || len > d.length - q) throw new IOException("Invalid protobuf field size");
            q += (int) len;
            return;
        }
        if (this.wt == 5) {
            if (d.length - q < 4) throw new IOException("Truncated protobuf fixed32");
            this.q += 4;
        } else if (this.wt == 1) {
            if (d.length - q < 8) throw new IOException("Truncated protobuf fixed64");
            this.q += 8;
        } else {
            throw new IOException("protobuf wire type " + this.wt);
        }
    }
}
