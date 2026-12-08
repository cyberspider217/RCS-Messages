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
    final String ev;
    final boolean ts43;
    final int us;
    final boolean he;
    final String prf;
    final String rvr;
    final boolean tg;
    final int smp;
    final String spt;
    final boolean tos;
    final boolean iid;
    final boolean dgx;
    final int pii;
    final String otp;
    final boolean msm;
    final boolean nhe;

    /**
     * Reads the flags out of a serialized onboarding flags message (ggeh).
     * @param b4 the message bytes
     * @param up the supported provisioning types from the upi policy answer (ggej), or null when there's no answer
     * @throws IOException when the message doesn't parse
     */
    private Mcfg(byte[] b4, String up) throws IOException {
        this.spt = up;
        String a4 = "", f4 = "", e4 = "", r4 = "", v4 = "", o5 = "";
        boolean t4 = false, k4 = false, g4 = false, o9 = false, b12 = false, x44 = false, m42 = false, n21 = false;
        int u4 = 0, s7 = b4.length == 0 ? -1 : 0, p18 = 0;
        String pf4 = "", rv4 = "";
        Pbr p5 = new Pbr(b4);
        while (p5.more()) {
            p5.next();
            if (p5.wt == 2 && (p5.fld == 2 || p5.fld == 3 || p5.fld == 56 || p5.fld == 57 || p5.fld == 58)) {
                String s4 = new String(p5.blob(), StandardCharsets.UTF_8).trim();
                if (p5.fld == 2) a4 = s4;
                else if (p5.fld == 3) f4 = s4;
                else if (p5.fld == 56) e4 = s4;
                else if (p5.fld == 57) r4 = s4;
                else v4 = s4;
            } else if (p5.wt == 2 && p5.fld == 5) {
                o5 = new String(p5.blob(), StandardCharsets.UTF_8).trim();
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
            } else if (p5.wt == 0 && p5.fld == 7) {
                s7 = (int) p5.vi();
            } else if (p5.wt == 0 && p5.fld == 9) {
                o9 = p5.vi() != 0;
            } else if (p5.wt == 0 && p5.fld == 12) {
                b12 = p5.vi() != 0;
            } else if (p5.wt == 0 && p5.fld == 44) {
                x44 = p5.vi() != 0;
            } else if (p5.wt == 0 && p5.fld == 18) {
                p18 = (int) p5.vi();
            } else if (p5.wt == 0 && p5.fld == 21) {
                n21 = p5.vi() != 0;
            } else if (p5.wt == 0 && p5.fld == 42) {
                m42 = p5.vi() != 0;
            } else {
                p5.skip();
            }
        }
        this.acs = a4;
        this.fmt = f4;
        this.es = e4;
        this.rlm = r4;
        this.ev = v4;
        this.ts43 = t4;
        this.us = u4;
        this.he = !k4;
        this.prf = pf4.isEmpty() ? "UP_T" : pf4;
        this.rvr = rv4.isEmpty() ? "5.1B" : rv4;
        this.tg = g4;
        this.smp = s7;
        this.tos = o9;
        this.iid = b12;
        this.dgx = x44;
        this.pii = p18;
        this.otp = o5;
        this.msm = m42;
        this.nhe = n21;
    }

    /**
     * Reads the sign-in code SMS patterns (field 5) out of a cached onboarding flags blob.
     * @param b64 the cached blob, base64
     * @return the patterns, empty when the carrier sends none
     * @throws IOException when the blob doesn't parse
     */
    static String rx(String b64) throws IOException {
        return new Mcfg(Base64.decode(b64, Base64.NO_WRAP), null).otp;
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
        String uk = "mcfg_u:" + ck.substring(5);
        long nw = System.currentTimeMillis() / 1000L;
        byte[] b4;
        String u4;
        if (!old.isEmpty() && SEEN.contains(ck) && nw - sp.getLong("mcfg_t:" + ck.substring(5), 0L) < TTL) {
            b4 = Base64.decode(old, Base64.NO_WRAP);
            u4 = sp.getString(uk, null);
        } else {
            try {
                byte[][] a5 = ask(t4, cid, Cid.nz(tm.getSimOperatorName()));
                b4 = a5[0];
                u4 = a5[1] == null ? null : new String(a5[1], StandardCharsets.UTF_8);
                SharedPreferences.Editor ed = sp.edit().putString(ck, Base64.encodeToString(b4, Base64.NO_WRAP))
                        .putLong("mcfg_t:" + ck.substring(5), nw);
                (u4 == null ? ed.remove(uk) : ed.putString(uk, u4)).commit();
                SEEN.add(ck);
                Tgm.dmp("mcfg-" + t4.mnc + "-" + cid + ".txt", txt(b4).getBytes(StandardCharsets.UTF_8));
                RcsClient.p("mcfg: " + ck + " refreshed, " + b4.length + " bytes\n" + txt(b4)
                        + "upi policy: " + (u4 == null ? "no answer" : "supported_provisioning_types \"" + u4 + "\""));
            } catch (IOException e5) {
                if (old.isEmpty()) {
                    throw new IOException("error reading carrier settings for " + t4.mnc + ": " + e5, e5);
                }
                RcsClient.err("mcfg: " + ck + " refresh failed, using the cached copy", e5);
                SEEN.add(ck);
                b4 = Base64.decode(old, Base64.NO_WRAP);
                u4 = sp.getString(uk, null);
            }
        }
        Mcfg m4 = new Mcfg(b4, u4);
        String fk = Tel.ICCN + t4.msis;
        if (!m4.ts43 && !t4.msis.isEmpty() && sp.contains(fk)) {
            sp.edit().remove(fk).commit();
            RcsClient.p("mcfg: " + t4.msis + " doesn't use TS.43, dropped its SIM check flag");
        }
        RcsClient.p("mcfg: " + ck + " acs_url \"" + m4.acs + "\", mcc_acs_url_format \"" + m4.fmt
                + "\", is_ts43_supported " + m4.ts43 + ", ts43_ecs_url \"" + m4.es + "\", realm \"" + m4.rlm + "\", entitlement_version \"" + m4.ev + "\", upi_enabled_state " + m4.us + (m4.upi() ? " (upi on)" : " (upi off)")
                + ", rcs_profile \"" + m4.prf + "\", rcs_version \"" + m4.rvr + "\", 3gpp url " + (m4.tg ? "on" : "off") + ", sms_port " + m4.smp
                + ", supported_provisioning_types " + (m4.spt == null ? "none (no upi policy answer)" : "\"" + m4.spt + "\"")
                + ", show_google_tos " + m4.tos + ", enable_instance_id_in_provisioning " + m4.iid
                + ", enable_droidguard_with_http_get " + m4.dgx + ", pii format " + m4.pii
                + ", otp sms regex (field 5) " + (m4.otp.isEmpty() ? "none" : "\"" + m4.otp + "\""));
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
     * Posts GetConfiguration for the RCS onboarding flags and the upi policy of a SIM.
     * @param t4  the line
     * @param cid the carrier id
     * @param opn the SIM operator name
     * @return the serialized onboarding flags (empty when the server sent none), then the upi policy supported_provisioning_types (null when the answer has no upi policy entry)
     * @throws IOException when the call fails / the answer doesn't parse
     */
    static byte[][] ask(Tel t4, int cid, String opn) throws IOException {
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
        Pbw two = new Pbw();
        two.str(1, "1");
        two.num(2, 3);
        two.sub(3, dev);
        two.sub(4, sim);
        two.sub(6, app);
        Pbw hd4 = new Pbw();
        hd4.str(1, UUID.randomUUID().toString());
        hd4.num(2, 0);
        Pbw rq = new Pbw();
        rq.sub(1, hd4);
        rq.sub(2, one);
        rq.sub(2, two);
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
        byte[] g4 = null, u4 = null;
        Pbr p5 = new Pbr(b4);
        while (p5.more()) {
            p5.next();
            if (p5.fld != 1 || p5.wt != 2) {
                p5.skip();
                continue;
            }
            Pbr p6 = new Pbr(p5.blob());
            String id = "";
            byte[] f3 = null, f5 = null;
            while (p6.more()) {
                p6.next();
                if (p6.wt == 2 && p6.fld == 1) id = new String(p6.blob(), StandardCharsets.UTF_8);
                else if (p6.wt == 2 && p6.fld == 3) f3 = p6.blob();
                else if (p6.wt == 2 && p6.fld == 5) f5 = p6.blob();
                else p6.skip();
            }
            if (g4 == null) g4 = f3;
            if ("1".equals(id)) {
                u4 = new byte[0];
                Pbr p7 = new Pbr(f5 == null ? new byte[0] : f5);
                while (p7.more()) {
                    p7.next();
                    if (p7.wt == 2 && p7.fld == 1) u4 = p7.blob();
                    else p7.skip();
                }
            }
        }
        if (g4 == null) {
            RcsClient.p("mcfg: the answer for " + t4.mnc + " carries no onboarding flags, " + b4.length + " bytes");
        }
        return new byte[][]{g4 == null ? new byte[0] : g4, u4};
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
