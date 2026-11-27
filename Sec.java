// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 oddbyte
package dev.oddbyte.jivingjibe;

import android.util.Base64;
import java.io.IOException;
import java.util.Arrays;

/**
 * Answer from the SIM to an auth challenge.
 */
final class Sec {
    final byte[] auts;
    final byte[] ck;
    final byte[] ik;
    final byte[] res;

    /**
     * Makes an answer.
     * @param bArr  the RES
     * @param bArr2 the CK
     * @param bArr3 the IK
     * @param bArr4 the AUTS
     */
    private Sec(byte[] bArr, byte[] bArr2, byte[] bArr3, byte[] bArr4) {
        this.res = bArr;
        this.ck = bArr2;
        this.ik = bArr3;
        this.auts = bArr4;
    }

    /**
     * Parses the card answer.
     * @param str the base64 answer
     * @return the answer, w/ RES, CK, and IK on success / AUTS on a sync failure
     * @throws IOException when the answer is empty / has an unknown tag / is cut short
     */
    static Sec parse(String str) throws IOException {
        byte[] bArrDecode = Base64.decode(str, 0);
        if (bArrDecode.length == 0) {
            throw new IOException("card answered with no bytes");
        }
        int i = bArrDecode[0] & 255;
        if (i == 219) {
            byte[] bArrTag = tag(bArrDecode, 1);
            int length = bArrTag.length + 1 + 1;
            byte[] bArrTag2 = tag(bArrDecode, length);
            return new Sec(bArrTag, bArrTag2, tag(bArrDecode, length + bArrTag2.length + 1), null);
        }
        if (i == 220) {
            return new Sec(null, null, null, tag(bArrDecode, 1));
        }
        throw new IOException("card answer tag 0x" + Integer.toHexString(i));
    }

    /**
     * Reads a length-prefixed value.
     * @param bArr the answer bytes
     * @param i    the offset of the length byte
     * @return the value bytes
     * @throws IOException when the value runs past the end
     */
    private static byte[] tag(byte[] bArr, int i) throws IOException {
        if (i >= bArr.length) {
            throw new IOException("card answer ends at " + i);
        }
        int i2 = bArr[i] & 255;
        int i3 = i + 1;
        int i4 = i3 + i2;
        if (i4 > bArr.length) {
            throw new IOException("card tag at " + i + " wants " + i2);
        }
        return Arrays.copyOfRange(bArr, i3, i4);
    }
}
