// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 oddbyte
package dev.oddbyte.jivingjibe;

import android.util.Base64;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Builds EAP-AKA messages for the carrier auth.
 */
final class Eap {
    static final int ACTX = 129;
    static final int CREQ = 1;
    static final int CRSP = 2;
    static final int SCHL = 1;
    static final int SSYN = 4;
    static final int TAKA = 23;
    final byte[] atn;
    final int id;
    final byte[] rnd;

    /**
     * Makes a challenge.
     * @param i     the packet id
     * @param bArr  the RAND
     * @param bArr2 the AUTN
     */
    private Eap(int i, byte[] bArr, byte[] bArr2) {
        this.id = i;
        this.rnd = bArr;
        this.atn = bArr2;
    }

    /**
     * Parses a base64 EAP-AKA challenge request.
     * @param str the base64 packet
     * @return the challenge
     * @throws IOException when the packet is short / has a wrong code, length, type, or subtype / lacks AT_RAND or AT_AUTN
     */
    static Eap parse(String str) throws IOException {
        int i;
        byte[] bArrDecode = Base64.decode(str, 0);
        int i2 = 8;
        if (bArrDecode.length < 8) {
            throw new IOException("eap packet is " + bArrDecode.length + " bytes");
        }
        if ((bArrDecode[0] & 255) != 1) {
            throw new IOException("eap code " + (bArrDecode[0] & 255));
        }
        int i3 = ((bArrDecode[CRSP] & 255) << 8) | (bArrDecode[3] & 255);
        if (i3 != bArrDecode.length) {
            throw new IOException("eap declares " + i3 + " holds " + bArrDecode.length);
        }
        if ((bArrDecode[SSYN] & 255) != TAKA) {
            throw new IOException("eap type " + (bArrDecode[SSYN] & 255));
        }
        if ((bArrDecode[5] & 255) != 1) {
            throw new IOException("aka subtype " + (bArrDecode[5] & 255));
        }
        byte[] bArrCopyOfRange = null;
        byte[] bArrCopyOfRange2 = null;
        while (i2 + CRSP <= bArrDecode.length) {
            int i4 = bArrDecode[i2] & 255;
            int i5 = (bArrDecode[i2 + 1] & 255) * SSYN;
            if (i5 == 0 || (i = i2 + i5) > bArrDecode.length) {
                break;
            }
            if (i4 == 1 && i5 == 20) {
                bArrCopyOfRange = Arrays.copyOfRange(bArrDecode, i2 + SSYN, i2 + 20);
            } else if (i4 == CRSP && i5 == 20) {
                bArrCopyOfRange2 = Arrays.copyOfRange(bArrDecode, i2 + SSYN, i2 + 20);
            }
            i2 = i;
        }
        if (bArrCopyOfRange == null || bArrCopyOfRange2 == null) {
            throw new IOException("challenge carries no AT_RAND/AT_AUTN");
        }
        return new Eap(bArrDecode[1] & 255, bArrCopyOfRange, bArrCopyOfRange2);
    }

    /**
     * Builds the card auth request for this challenge.
     * @return the base64 request (RAND and AUTN, each w/ a length prefix)
     */
    String simReq() {
        byte[] bArr = new byte[34];
        bArr[0] = 16;
        System.arraycopy(this.rnd, 0, bArr, 1, 16);
        bArr[17] = 16;
        System.arraycopy(this.atn, 0, bArr, 18, 16);
        return Base64.encodeToString(bArr, CRSP).trim();
    }

    /**
     * Builds the EAP-AKA challenge response.
     * @param sec the card's auth result
     * @param str the identity string
     * @return the base64 response
     * @throws IOException when the card gave no RES / the AT_MAC calc fails
     */
    String rsp(Sec sec, String str) throws IOException {
        if (sec.res == null) {
            throw new IOException("card answered without a RES");
        }
        byte[] bArrKaut = kaut(str, sec.ik, sec.ck);
        int length = sec.res.length + 32;
        byte[] bArr = new byte[length];
        bArr[0] = 2;
        bArr[1] = (byte) this.id;
        bArr[CRSP] = (byte) (length >> 8);
        bArr[3] = (byte) length;
        bArr[SSYN] = 23;
        bArr[5] = 1;
        bArr[8] = 3;
        bArr[9] = (byte) ((sec.res.length + SSYN) / SSYN);
        int length2 = sec.res.length * 8;
        bArr[10] = (byte) (length2 >> 8);
        bArr[11] = (byte) length2;
        System.arraycopy(sec.res, 0, bArr, 12, sec.res.length);
        int length3 = sec.res.length + 12;
        bArr[length3] = 11;
        bArr[length3 + 1] = 5;
        try {
            Mac mac = Mac.getInstance("HmacSHA1");
            mac.init(new SecretKeySpec(bArrKaut, "HmacSHA1"));
            System.arraycopy(mac.doFinal(bArr), 0, bArr, length3 + SSYN, 16);
            return Base64.encodeToString(bArr, CRSP).trim();
        } catch (GeneralSecurityException e) {
            throw new IOException("AT_MAC failed: " + String.valueOf(e), e);
        }
    }

    /**
     * Builds a synchronization failure response.
     * @param i    the packet id
     * @param bArr the AUTS from the card
     * @return the base64 response
     */
    static String sync(int i, byte[] bArr) {
        int length = bArr.length + 10;
        byte[] bArr2 = new byte[length];
        bArr2[0] = 2;
        bArr2[1] = (byte) i;
        bArr2[CRSP] = (byte) (length >> 8);
        bArr2[3] = (byte) length;
        bArr2[SSYN] = 23;
        bArr2[5] = 4;
        bArr2[8] = 4;
        bArr2[9] = 4;
        System.arraycopy(bArr, 0, bArr2, 10, bArr.length);
        return Base64.encodeToString(bArr2, CRSP).trim();
    }

    /**
     * Derives the AT_MAC key (K_aut).
     * @param str   the identity string
     * @param bArr  the IK
     * @param bArr2 the CK
     * @return the 16 byte key
     * @throws IOException when SHA-1 isn't available
     */
    static byte[] kaut(String str, byte[] bArr, byte[] bArr2) throws IOException {
        try {
            MessageDigest messageDigest = MessageDigest.getInstance("SHA-1");
            messageDigest.update(str.getBytes(StandardCharsets.UTF_8));
            messageDigest.update(bArr);
            messageDigest.update(bArr2);
            return Arrays.copyOfRange(prf(messageDigest.digest(), 160), 16, 32);
        } catch (NoSuchAlgorithmException e) {
            throw new IOException("no SHA-1: " + String.valueOf(e), e);
        }
    }

    /**
     * Runs the EAP-AKA pseudo random function.
     * @param bArr the 20 byte seed
     * @param i    the output length in bytes
     * @return the output bytes
     */
    static byte[] prf(byte[] bArr, int i) {
        int[] iArr = {1732584193, -271733879, -1732584194, 271733878, -1009589776};
        byte[] bArrCopyOf = Arrays.copyOf(bArr, 20);
        byte[] bArr2 = new byte[i];
        int i2 = i / 40;
        int i3 = 0;
        for (int i4 = 0; i4 < i2; i4++) {
            for (int i5 = 0; i5 < CRSP; i5++) {
                byte[] bArrGfn = gfn(iArr, bArrCopyOf);
                System.arraycopy(bArrGfn, 0, bArr2, i3, 20);
                int i6 = 1;
                for (int i7 = 19; i7 >= 0; i7--) {
                    int i8 = i6 + (bArrCopyOf[i7] & 255) + (bArrGfn[i7] & 255);
                    bArrCopyOf[i7] = (byte) (i8 & 255);
                    i6 = i8 >> 8;
                }
                i3 += 20;
            }
        }
        return bArr2;
    }

    /**
     * Runs the SHA-1 compression step the PRF uses.
     * @param iArr the five state words
     * @param bArr the 20 byte input
     * @return the 20 byte digest
     */
    static byte[] gfn(int[] iArr, byte[] bArr) {
        int i;
        int i2;
        int[] iArr2 = new int[80];
        byte[] bArr2 = new byte[64];
        System.arraycopy(bArr, 0, bArr2, 0, 20);
        for (int i3 = 0; i3 < 16; i3++) {
            int i4 = i3 * SSYN;
            iArr2[i3] = (bArr2[i4 + 3] & 255) | ((bArr2[i4 + 1] & 255) << 16) | ((bArr2[i4] & 255) << 24) | ((bArr2[i4 + CRSP] & 255) << 8);
        }
        for (int i5 = 16; i5 < 80; i5++) {
            iArr2[i5] = Integer.rotateLeft(((iArr2[i5 - 3] ^ iArr2[i5 - 8]) ^ iArr2[i5 - 14]) ^ iArr2[i5 - 16], 1);
        }
        int i6 = iArr[0];
        int i7 = iArr[1];
        int iRotateLeft = iArr[CRSP];
        int i8 = iArr[3];
        int i9 = iArr[SSYN];
        int i10 = 0;
        for (int i11 = 80; i10 < i11; i11 = 80) {
            if (i10 < 20) {
                i = (i7 & iRotateLeft) | ((~i7) & i8);
                i2 = 1518500249;
            } else if (i10 < 40) {
                i = (i7 ^ iRotateLeft) ^ i8;
                i2 = 1859775393;
            } else if (i10 < 60) {
                i = (i7 & iRotateLeft) | (i7 & i8) | (iRotateLeft & i8);
                i2 = -1894007588;
            } else {
                i = (i7 ^ iRotateLeft) ^ i8;
                i2 = -899497514;
            }
            int iRotateLeft2 = Integer.rotateLeft(i6, 5) + i + i9 + iArr2[i10] + i2;
            i10++;
            i9 = i8;
            i8 = iRotateLeft;
            iRotateLeft = Integer.rotateLeft(i7, 30);
            i7 = i6;
            i6 = iRotateLeft2;
        }
        int[] iArr3 = {iArr[0] + i6, iArr[1] + i7, iArr[CRSP] + iRotateLeft, iArr[3] + i8, iArr[SSYN] + i9};
        byte[] bArr3 = new byte[20];
        for (int i12 = 0; i12 < 5; i12++) {
            int i13 = i12 * SSYN;
            bArr3[i13] = (byte) (iArr3[i12] >>> 24);
            bArr3[i13 + 1] = (byte) (iArr3[i12] >>> 16);
            bArr3[i13 + CRSP] = (byte) (iArr3[i12] >>> 8);
            bArr3[i13 + 3] = (byte) iArr3[i12];
        }
        return bArr3;
    }
}
