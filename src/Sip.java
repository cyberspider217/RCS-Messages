// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 oddbyte
package dev.oddbyte.jivingjibe;

/**
 * Messages (fork): what's left of the old SIP over TLS client. The client was never used, and it did TLS
 * without checking the server's host name, so it's gone; only the hex helper the rest of the app uses stays.
 */
final class Sip {
    private Sip() {
    }

    /**
     * Converts bytes to lower case hex.
     * @param bArr the bytes
     * @return the hex string
     */
    static String hex(byte[] bArr) {
        StringBuilder sb = new StringBuilder(bArr.length * 2);
        for (byte b : bArr) {
            sb.append(Character.forDigit((b >> 4) & 15, 16));
            sb.append(Character.forDigit(b & 15, 16));
        }
        return sb.toString();
    }
}
