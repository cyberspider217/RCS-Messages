// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 oddbyte
package dev.oddbyte.jivingjibe;

import android.content.Context;
import android.content.SharedPreferences;
import android.os.Build;
import android.telephony.TelephonyManager;
import android.util.Base64;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Per-SIM RCS onboarding flags from Google's mobile configuration server, the same ones Bugle reads (bs3/dffp.smali).
 */
final class Mcfg {
    static final String HOST = "mobileconfiguration-pa.googleapis.com";
    static final String KEY = "AIzaSyAjKazdIYitdprpqlEAYHkgTae00yoo8rQ";
    static final String SVC = "google.internal.communications.mobileconfiguration.v1.MobileConfigurationService";
    static final long BVER = 325565063L;
    static final long TTL = 86400L;
    private static final Set<String> SEEN = ConcurrentHashMap.newKeySet();
    final String acs;
    final String fmt;
    final String es;
    final String rlm;
    final boolean ts43;
    final int us;
    final boolean he;
    final String prf;
    final String rvr;
    final boolean tg;

    /**
     * Reads the flags out of a serialized onboarding flags message (ggeh).
     * @param b4 the message bytes
     * @throws IOException when the message doesn't parse
     */
    private Mcfg(byte[] b4) throws IOException {
        String a4 = "", f4 = "", e4 = "", r4 = "";
        boolean t4 = false, k4 = false, g4 = false;
        int u4 = 0;
        String pf4 = "", rv4 = "";
        Pbr p5 = new Pbr(b4);
        while (p5.more()) {
            p5.next();
            if (p5.wt == 2 && (p5.fld == 2 || p5.fld == 3 || p5.fld == 56 || p5.fld == 57)) {
                String s4 = new String(p5.blob(), StandardCharsets.UTF_8).trim();
                if (p5.fld == 2) a4 = s4;
                else if (p5.fld == 3) f4 = s4;
                else if (p5.fld == 56) e4 = s4;
                else r4 = s4;
            } else if (p5.wt == 0 && p5.fld == 55) {
                t4 = p5.vi() != 0;
            } else if (p5.wt == 2 && (p5.fld == 14 || p5.fld == 15)) {
                String s4 = new String(p5.blob(), StandardCharsets.UTF_8).trim();
                if (p5.fld == 14) pf4 = s4;
                else rv4 = s4;
            } else if (p5.wt == 0 && p5.fld == 33) {
                u4 = (int) p5.vi();
            } else if (p5.wt == 0 && p5.fld == 29) {
                k4 = p5.vi() != 0;
            } else if (p5.wt == 0 && p5.fld == 24) {
                g4 = p5.vi() == 1;
            } else {
                p5.skip();
            }
        }
        this.acs = a4;
        this.fmt = f4;
        this.es = e4;
        this.rlm = r4;
        this.ts43 = t4;
        this.us = u4;
        this.he = !k4;
        this.prf = pf4.isEmpty() ? "UP_T" : pf4;
        this.rvr = rv4.isEmpty() ? "5.1B" : rv4;
        this.tg = g4;
    }

    /**
     * Tells if the carrier wants UPI provisioning (bs7/eloz.smali, upi_enabled_state ENABLED_WITH_ACS_FALLBACK / ENABLED_WITHOUT_ACS_FALLBACK).
     * @return true when the line should run the UPI rungs
     */
    boolean upi() {
        return us == 2 || us == 3;
    }

    /**
     * Gets the flags for a line, from the cache when it's fresh, else from the server.
     * A refresh runs on the first read of each app start and once the cached copy is a day old. A failed refresh keeps
     * the cached copy and logs the error. A SIM that doesn't use TS.43 loses its "needs SIM check access" flag.
     * @param cx any context
     * @param t4 the line
     * @return the flags
     * @throws IOException when the line has no MCC/MNC, or the server call fails and no cached copy exists
     */
    static Mcfg get(Context cx, Tel t4) throws IOException {
        if (t4.mnc.length() < 5) {
            throw new IOException("carrier settings need an MCC/MNC, the SIM gave \"" + t4.mnc + "\"");
        }
        TelephonyManager tm = cx.getSystemService(TelephonyManager.class).createForSubscriptionId(t4.sid);
        int cid = tm.getSimCarrierId();
        String ck = "mcfg:" + t4.mnc + ":" + cid;
        SharedPreferences sp = cx.getSharedPreferences(Cid.PRF, 0);
        String old = Cid.nz(sp.getString(ck, ""));
        long nw = System.currentTimeMillis() / 1000L;
        byte[] b4;
        if (!old.isEmpty() && SEEN.contains(ck) && nw - sp.getLong("mcfg_t:" + ck.substring(5), 0L) < TTL) {
            b4 = Base64.decode(old, Base64.NO_WRAP);
        } else {
            try {
                b4 = ask(t4, cid, Cid.nz(tm.getSimOperatorName()));
                sp.edit().putString(ck, Base64.encodeToString(b4, Base64.NO_WRAP))
                        .putLong("mcfg_t:" + ck.substring(5), nw).commit();
                SEEN.add(ck);
                Tgm.dmp("mcfg-" + t4.mnc + "-" + cid + ".txt", txt(b4).getBytes(StandardCharsets.UTF_8));
                RcsClient.p("mcfg: " + ck + " refreshed, " + b4.length + " bytes\n" + txt(b4));
            } catch (IOException e5) {
                if (old.isEmpty()) {
                    throw new IOException("error reading carrier settings for " + t4.mnc + ": " + e5, e5);
                }
                RcsClient.err("mcfg: " + ck + " refresh failed, using the cached copy", e5);
                SEEN.add(ck);
                b4 = Base64.decode(old, Base64.NO_WRAP);
            }
        }
        Mcfg m4 = new Mcfg(b4);
        String fk = Tel.ICCN + t4.msis;
        if (!m4.ts43 && !t4.msis.isEmpty() && sp.contains(fk)) {
            sp.edit().remove(fk).commit();
            RcsClient.p("mcfg: " + t4.msis + " doesn't use TS.43, dropped its SIM check flag");
        }
        RcsClient.p("mcfg: " + ck + " acs_url \"" + m4.acs + "\", mcc_acs_url_format \"" + m4.fmt
                + "\", is_ts43_supported " + m4.ts43 + ", ts43_ecs_url \"" + m4.es + "\", realm \"" + m4.rlm + "\", upi_enabled_state " + m4.us + (m4.upi() ? " (upi on)" : " (upi off)")
                + ", rcs_profile \"" + m4.prf + "\", rcs_version \"" + m4.rvr + "\", 3gpp url " + (m4.tg ? "on" : "off"));
        return m4;
    }

    /**
     * Picks the ACS URL Bugle picks (bs3/elvz.smali {@code a}).
     * @param t4 the line
     * @return the URL, w/ a trailing slash
     * @throws IOException when the carrier settings have no ACS URL / the SIM has an invalid MCC/MNC
     */
    String aurl(Tel t4) throws IOException {
        String mcc = t4.mnc.substring(0, 3);
        String u4;
        if (!acs.isEmpty()) {
            u4 = acs;
        } else if (!fmt.isEmpty()) {
            u4 = String.format(fmt, mcc);
        } else if (tg) {
            int mn4;
            try {
                mn4 = Integer.parseInt(t4.mnc.substring(3));
            } catch (NumberFormatException e5) {
                throw new IOException("the SIM has an invalid MCC/MNC \"" + t4.mnc + "\"", e5);
            }
            u4 = String.format("http://config.rcs.mnc%s.mcc%s.pub.3gppnetwork.org", String.format(Locale.US, "%03d", mn4), mcc);
        } else if (!RcsClient.ACS.isEmpty()) {
            u4 = String.format(RcsClient.ACS, mcc);
        } else {
            throw new IOException("carrier settings for " + t4.mnc + " have no ACS URL");
        }
        if (!u4.endsWith("/")) {
            u4 = u4 + "/";
        }
        return u4.startsWith("http") ? u4 : "http://" + u4;
    }

    /**
     * Strips the scheme and the trailing slash off a server value.
     * @param s4 the value, a host or a URL
     * @return the host part
     */
    static String bare(String s4) {
        String h4 = s4.replaceFirst("^[A-Za-z]+://", "");
        int sl = h4.indexOf('/');
        return sl < 0 ? h4 : h4.substring(0, sl);
    }

    /**
     * Posts GetConfiguration for the RCS onboarding flags of a SIM.
     * @param t4  the line
     * @param cid the carrier id
     * @param opn the SIM operator name
     * @return the serialized onboarding flags, empty when the server sent none
     * @throws IOException when the call fails / the answer doesn't parse
     */
    static byte[] ask(Tel t4, int cid, String opn) throws IOException {
        Pbw sim = new Pbw();
        sim.str(1, t4.mnc.substring(0, 3));
        sim.str(2, t4.mnc.substring(3));
        sim.str(3, t4.gid);
        if (t4.imsi.length() >= 8 && t4.imsi.startsWith(t4.mnc)) sim.str(4, t4.imsi.substring(0, 8));
        sim.num(5, cid);
        sim.bit(6, false);
        Pbw dev = new Pbw();
        dev.str(1, t4.bf("DEVICE", Build.DEVICE));
        dev.str(2, t4.bf("MANUFACTURER", Build.MANUFACTURER));
        dev.num(3, 1);
        Pbw app = new Pbw();
        app.str(1, Tgm.PKG);
        app.num(2, BVER);
        Pbw one = new Pbw();
        one.str(1, "0");
        one.num(2, 1);
        one.sub(3, dev);
        one.sub(4, sim);
        one.sub(6, app);
        Pbw hd4 = new Pbw();
        hd4.str(1, UUID.randomUUID().toString());
        hd4.num(2, 0);
        Pbw rq = new Pbw();
        rq.sub(1, hd4);
        rq.sub(2, one);
        LinkedHashMap<String, String> hd = new LinkedHashMap<>();
        hd.put("X-Goog-Api-Key", KEY);
        hd.put("X-Android-Package", Tgm.PKG);
        hd.put("X-Android-Cert", Tgm.ACERT);
        hd.put("te", "trailers");
        hd.put("grpc-accept-encoding", "identity");
        RcsClient.p("mcfg: asking for " + t4.mnc + " carrier id " + cid + " (\"" + opn + "\")");
        Http.Rsp r4 = H2.post("https://" + HOST + "/" + SVC + "/GetConfiguration", hd, Tgm.fr5(rq.out()),
                "application/grpc", RcsClient.RUA, new Http().tmo);
        byte[] b4 = Tgm.pay(r4, "GetConfiguration");
        Pbr p5 = new Pbr(b4);
        while (p5.more()) {
            p5.next();
            if (p5.fld == 1 && p5.wt == 2) {
                Pbr p6 = new Pbr(p5.blob());
                while (p6.more()) {
                    p6.next();
                    if (p6.fld == 3 && p6.wt == 2) return p6.blob();
                    p6.skip();
                }
            } else {
                p5.skip();
            }
        }
        RcsClient.p("mcfg: the answer for " + t4.mnc + " carries no onboarding flags, " + b4.length + " bytes");
        return new byte[0];
    }

    /**
     * Turns a message into "field: value" lines for the logs.
     * @param b4 the message bytes
     * @return the lines (text fields as text, the rest as hex)
     * @throws IOException when the message doesn't parse
     */
    static String txt(byte[] b4) throws IOException {
        StringBuilder sb = new StringBuilder();
        Pbr p5 = new Pbr(b4);
        while (p5.more()) {
            p5.next();
            sb.append("  ").append(p5.fld).append(": ");
            if (p5.wt == 0) {
                sb.append(p5.vi());
            } else if (p5.wt == 2) {
                byte[] v4 = p5.blob();
                String s4 = new String(v4, StandardCharsets.UTF_8);
                sb.append(s4.matches("[\\x20-\\x7e]*") ? "\"" + s4 + "\"" : Sip.hex(v4));
            } else {
                sb.append("wire type ").append(p5.wt);
                p5.skip();
            }
            sb.append('\n');
        }
        return sb.toString();
    }
}
