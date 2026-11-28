// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 oddbyte
package dev.oddbyte.jivingjibe;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

/** Reads one Tachyon inbox SERVER_MLS_CONTROL_MESSAGE (Lgqpz type 47) and its Lgqew payload. */
final class Smc {
    static final int T46 = 46, T47 = 47;
    String id = "", from = "", grp = "", drop;
    byte[] srv = new byte[0], ea = new byte[0];
    long era;

    /** Blocks outside construction. */
    private Smc() {}

    /**
     * Parses an inbox message when its type field holds 47.
     * Sets drop to "empty", "era" or "auth" in the order bs2/ddjn.c checks them.
     * @param b4 Lgqpz bytes from a pull or a push
     * @return the parsed control message, or null when field 2 is not 47
     * @throws IOException when the framing is invalid, or a known field repeats or has the wrong wire type
     */
    static Smc rd(byte[] b4) throws IOException {
        Smc m = new Smc();
        long ty = -1;
        byte[] pl = new byte[0];
        int sn = 0;
        Pbr r4 = new Pbr(b4);
        while (r4.more()) {
            r4.next();
            int f = r4.fld;
            if (f != 1 && f != 2 && f != 8 && f != 10 && f != 12) { r4.skip(); continue; }
            if ((sn & 1 << f) != 0 || r4.wt != (f == 2 ? 0 : 2)) throw new IOException("inbox field " + f + " repeats or has the wrong wire type");
            sn |= 1 << f;
            if (f == 1) m.id = new String(r4.blob(), StandardCharsets.UTF_8);
            else if (f == 2) ty = r4.vi();
            else if (f == 8) m.from = sid(r4.blob());
            else if (f == 10) m.grp = sid(r4.blob());
            else pl = r4.blob();
        }
        if (ty != T47 && ty != T46) return null;
        int fa = ty == T47 ? 2 : 4;
        int sp = 0;
        Pbr p = new Pbr(pl);
        while (p.more()) {
            p.next();
            int f = p.fld;
            if (f != 1 && f != 3 && f != fa) { p.skip(); continue; }
            if ((sp & 1 << f) != 0 || p.wt != (f == 3 && ty == T47 ? 0 : 2)) throw new IOException("control payload field " + f + " repeats or has the wrong wire type");
            sp |= 1 << f;
            if (f == 1) m.srv = p.blob();
            else if (f == fa) m.ea = p.blob();
            else if (ty == T47) m.era = p.vi();
            else m.era = era(p.blob());
        }
        if ((sp & 2) == 0) m.drop = "empty";
        else if (m.era <= 0 || m.era > 0x7fffffffL) m.drop = "era";
        else if (m.ea.length == 0) m.drop = "auth";
        return m;
    }

    /**
     * Reads the era (field 1) from the era message of a type 46 payload.
     * @param b era message bytes
     * @return the era, or 0 when field 1 is absent
     * @throws IOException when the framing is invalid
     */
    private static long era(byte[] b) throws IOException {
        Pbr r = new Pbr(b);
        long v = 0;
        while (r.more()) {
            r.next();
            if (r.fld == 1 && r.wt == 0) v = r.vi();
            else r.skip();
        }
        return v;
    }

    /**
     * Reads the string id (field 2) of one Lgqvh.
     * @param b Lgqvh bytes
     * @return the id, or an empty string when field 2 is absent
     * @throws IOException when the framing is invalid
     */
    private static String sid(byte[] b) throws IOException {
        Pbr r = new Pbr(b);
        String v = "";
        while (r.more()) {
            r.next();
            if (r.fld == 2 && r.wt == 2) v = new String(r.blob(), StandardCharsets.UTF_8);
            else r.skip();
        }
        return v;
    }
}
