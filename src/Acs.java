// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 oddbyte
package dev.oddbyte.jivingjibe;

import android.content.Context;
import android.content.SharedPreferences;
import android.os.Build;
import android.util.Base64;
import android.util.Xml;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.xmlpull.v1.XmlPullParser;
import org.xmlpull.v1.XmlPullParserException;

/**
 * Runs the RCS autoconfiguration (ACS) exchange against the operator server.
 */
final class Acs {
    static final String METH = "goog-droidguard";
    static final String MUPI = "goog-mls-upi";
    static final String MREF = "goog-mls-config-refresh";
    static final String PLBL = "MLS 1.0 ACS_Participant_Key_Proof";
    static final long HKDS = 2L;
    private final Context ctx;
    private final Http h;
    private final String aurl;
    private String mtk;
    private final String sid;
    private final String slt = UUID.randomUUID().toString();
    private final Tel t;
    private final boolean upi;
    private final Mcfg mc;

    /**
     * Creates an ACS client.
     * @param http    the http client
     * @param tel     the telephony values
     * @param str     the ACS URL
     * @param context the context
     * @param s4      the session id that minted the msisdn token, or null to mint a new one
     * @param mc4     the carrier settings for the line
     */
    Acs(Http http, Tel tel, String str, Context context, String s4, Mcfg mc4) {
        this.mc = mc4;
        this.upi = mc4.upi();
        this.h = http;
        this.t = tel;
        this.aurl = str;
        this.ctx = context;
        boolean m4 = s4 == null || s4.isEmpty();
        this.sid = m4 ? UUID.randomUUID().toString() : s4;
        RcsClient.p("rcc.14: session " + (m4 ? "minted, no verified session stored" : "of the verified number"));
    }

    static final String[] RUNG = {"no auth", "imsi", "msisdn", "attestation", "msisdn token", "temp token"};
    static final int ATT = 3;
    static final int UPI = 4;
    static final int TTK = 5;
    static final int REFR = 6;
    static final int RFA = 7;
    private int rung;
    private boolean otw;
    private String rtk = "";
    private String non = "";
    private String rvr = "1";
    private String dgt;
    private String iid2;
    private String st = "0";
    private boolean hlt;
    private boolean msr;
    private boolean ims;
    private boolean nou;
    private boolean dgo;
    private boolean dgu;
    private int cde;
    static final ThreadLocal<String> WHY = new ThreadLocal<>();
    static final ThreadLocal<Long> RA = new ThreadLocal<>();
    static final ThreadLocal<java.util.ArrayList<String>> STP = ThreadLocal.withInitial(java.util.ArrayList::new);
    static final ThreadLocal<Boolean> GOT = new ThreadLocal<>();
    static final String[] SN = {"no-auth step", "SIM step", "number step", "attestation step", "number token step", "temp token step", "refresh step", "refresh attestation step"};

    /**
     * Names an ACS answer code the way Bugle's config refresh does.
     * @param c4 the HTTP code
     * @param w4 the server reason phrase, or null
     * @return the reason text, empty when the code has no name and the server sent no phrase
     */
    static String rsn(int c4, String w4) {
        switch (c4) {
            case 400: return "Bad Request";
            case 401: return "Unauthorized";
            case 403: return "Forbidden";
            case 404: return "Not Found";
            case 405: return "Method Not Allowed";
            case 429: return "Too Many Requests";
            case 500: return "Internal Server Error";
            case 501: return "Not Supported";
            case 503: return "Service Unavailable";
            case 504: return "Gateway Timeout";
            case 511: return "Network Authentication Required";
            default: return w4 == null ? "" : w4.trim();
        }
    }

    /**
     * Builds the store key for the retry-after end of a line.
     * @param ms the line number
     * @return the key name
     */
    static String rky(String ms) {
        return "acs_ra:" + ms;
    }

    /**
     * Reads how long autoconfiguration of a line still waits for the server retry-after.
     * @param cx any context
     * @param ms the line number
     * @return the seconds left, 0 or less when the pass may run
     */
    static long rwt(Context cx, String ms) {
        return cx.getSharedPreferences("rcsc", 0).getLong(rky(ms), 0L) - System.currentTimeMillis() / 1000L;
    }

    /**
     * Checks the retry-after wait of the line before the next request and logs a stop.
     * @param w4 the next request, for the log line
     * @return true when the pass has to stop and wait, false when the Register button forced the pass
     */
    private boolean wts(String w4) {
        long s4 = rwt(this.ctx, this.t.msis);
        if (s4 <= 0) {
            return false;
        }
        if (Cns.FRC.contains(this.t.msis)) {
            RcsClient.p("rcc.14: FALLBACK, " + w4 + " runs inside the " + s4
                    + " s server retry-after, the Register button forced the pass (Bugle waits it out)");
            return false;
        }
        long e5 = System.currentTimeMillis() / 1000L + s4;
        if (RA.get() == null || RA.get() < e5) {
            RA.set(e5);
        }
        RcsClient.p("rcc.14: " + w4 + " waits " + s4 + " s more for the server retry-after, stopping the pass");
        return true;
    }

    /**
     * Keeps the retry-after end from an answer, which holds the whole pass of the line.
     * @param rs4 the answer
     * @param w4  the request that got the answer, for the log line
     */
    private void rat(Http.Rsp rs4, String w4) {
        String ra = rs4.hd("retry-after");
        if (ra == null) {
            return;
        }
        try {
            long s4 = Long.parseLong(ra.trim());
            long e5 = System.currentTimeMillis() / 1000L + s4;
            this.ctx.getSharedPreferences("rcsc", 0).edit().putLong(rky(this.t.msis), e5).commit();
            if (RA.get() == null || RA.get() < e5) {
                RA.set(e5);
            }
            RcsClient.p("rcc.14: " + w4 + " got retry-after " + s4 + " s, the whole pass waits that long");
        } catch (NumberFormatException e4) {
            RcsClient.p("rcc.14: " + w4 + " got a retry-after that isn't seconds: " + ra);
        }
    }

    /**
     * Keeps the answer code, the retry-after end, and the failure text from an answer.
     * An rcs_state request skips the retry-after, since Bugle's DisableRcs worker reads the code alone.
     * @param rs4 the answer
     */
    private void ans(Http.Rsp rs4) {
        this.cde = rs4.code;
        GOT.set(Boolean.TRUE);
        if ("0".equals(this.st)) {
            rat(rs4, SN[this.rung]);
        }
        String dm = rs4.hd("x-acs-debug-message");
        if (rs4.code != 200) {
            String r5 = rsn(rs4.code, rs4.why);
            STP.get().add(SN[this.rung] + " " + rs4.code + (r5.isEmpty() ? "" : " " + r5)
                    + (dm == null || dm.isEmpty() ? "" : ": " + dm));
            RcsClient.p("rcc.14: rung " + this.rung + " refused, " + rs4.code + " " + r5 + ", x-acs-debug-message " + (dm == null ? "none" : "\"" + dm + "\""));
        }
        if (rs4.code != 200 && (this.rung == UPI || this.rung == TTK || this.rung == REFR)) {
            WHY.set("HTTP " + rs4.code + " at the final step" + (dm == null || dm.isEmpty() ? "" : ": " + dm));
        }
    }

    /**
     * Picks whether the last refused answer stops the pass, the way Bugle's provisioning states do.
     * @param n4 the rung that got the answer
     * @return true when the pass stops and waits for the back-off
     */
    private boolean halt(int n4) {
        int c4 = this.cde;
        if (c4 == 200) {
            return false;
        }
        boolean up = (n4 == 0 && c4 == 511) || (n4 == 1 && c4 == 403)
                || ((n4 == ATT || n4 == RFA) && c4 == 500) || (n4 == REFR && (c4 == 403 || c4 == 511));
        RcsClient.p("rcc.14: " + SN[n4] + (c4 < 0 ? " sent no request" : " answered " + c4) + (up
                ? ", Bugle moves on to the next step for this code, climbing"
                : ", stopping the pass, the back-off runs next"));
        this.hlt = !up;
        return this.hlt;
    }

    /**
     * Walks the auth rungs until the server answers w/ a full configuration.
     * @param str  the as_temp_token (ts43 temp token), or null
     * @param str2 the msisdn token, or null
     * @param z    true to allow the droidguard routes
     * @return the best configuration seen, or null when no rung got an answer
     * @throws IOException when the transport fails
     */
    Cfg run(String str, String str2, boolean z) throws IOException {
        this.mtk = str2;
        WHY.remove();
        RA.remove();
        GOT.remove();
        STP.get().clear();
        SharedPreferences sp = this.ctx.getSharedPreferences("rcsc", 0);
        this.rtk = sp.getString(pky("acs_tok"), "");
        this.rvr = sp.getString(pky("acs_ver"), "1");
        if (!this.mc.he) {
            RcsClient.p("rcc.14: unsecured probe left out, field 29 true, Bugle's elon.h starts at the SIM step here");
        } else {
            if (wts("the unsecured probe")) {
                return null;
            }
            Http.Rsp rsp = this.h.get(this.aurl, pe());
            RcsClient.blk("rcc.14 unsecured probe", rsp.head());
            rat(rsp, "the unsecured probe");
            if (rsp.code == 511) {
                RcsClient.p("probe answered 511, section 2.5.2 case " + (rsp.hd("set-cookie") == null ? "b, no cookie" : "c, cookie set"));
            }
        }
        if (wts("every step")) {
            return null;
        }
        Cfg cfgSeen = rfr(str, z);
        if (cfgSeen != null && (full(cfgSeen) || end(cfgSeen))) {
            return cfgSeen;
        }
        if (this.hlt || wts("the rung walk")) {
            return cfgSeen;
        }
        for (int n4 = 0; n4 < RUNG.length; n4++) {
            if (n4 < ATT && this.upi && z) {
                RcsClient.p("rcc.14: rung " + n4 + ", " + RUNG[n4] + " isn't part of the upi flow, skipping it");
                continue;
            }
            if (n4 == 0 && !this.t.imsi.isEmpty()) {
                RcsClient.p("rcc.14: rung 0, " + RUNG[0] + " has no Bugle match when the SIM gives an IMSI, skipping it");
                continue;
            }
            if ((n4 == ATT || n4 == UPI) && !this.upi) {
                RcsClient.p("rcc.14: rung " + n4 + ", " + RUNG[n4] + " is a upi rung, the carrier has upi off, skipping it");
                continue;
            }
            if ((n4 == ATT || n4 == UPI) && !z) {
                RcsClient.p("rcc.14: rung " + n4 + ", " + RUNG[n4] + " needs droidguard, dg=0 skips it");
                continue;
            }
            if (n4 == TTK && (str == null || str.isEmpty())) {
                RcsClient.p("rcc.14: rung " + n4 + ", " + RUNG[n4] + ": ts43 gave no temp token, skipping it");
                continue;
            }
            if (wts(SN[n4])) {
                return cfgSeen;
            }
            this.rung = n4;
            RcsClient.p("rcc.14: rung " + n4 + ", " + RUNG[n4]);
            Cfg cfg = once(str, z);
            if (n4 == UPI && this.cde == 400 && !this.msr && !this.t.msis.isEmpty()) {
                this.msr = true;
                RcsClient.p("rcc.14: FALLBACK, rung " + UPI + " answered 400. Bugle goes to RetryState here (elpo 2079-2092). JJ runs the attestation again and resends the msisdn token rung once w/ msisdn " + this.t.msis + " in the query (not in Bugle)");
                n4 = ATT - 1;
                continue;
            }
            if (halt(n4)) {
                return cfgSeen;
            }
            if (cfg == null) {
                continue;
            }
            cfgSeen = cfg;
            if (n4 == UPI && !this.nou && !full(cfg)
                    && "INVALID_CONFIG_REASON_UNSPECIFIED".equals(cfg.pick(new String[]{"InvalidConfigReason"}))) {
                this.nou = true;
                RcsClient.p("rcc.14: rung " + UPI + " answered INVALID_CONFIG_REASON_UNSPECIFIED, trying once more w/o the mls upi parts");
                n4 = UPI - 1;
                continue;
            }
            if (full(cfg)) {
                RcsClient.p("rcc.14: rung " + RUNG[n4] + " answered version " + cfg.pick(Cfg.VKEY));
                if (z && this.upi && cfg.pick(Cfg.MKEY) == null) {
                    this.rtk = sp.getString(pky("acs_tok"), "");
                    this.rvr = sp.getString(pky("acs_ver"), "1");
                    RcsClient.p("rcc.14: this configuration carries no mls proof, running the refresh pair");
                    Cfg c5 = rfr(str, z);
                    if (c5 != null && full(c5)) {
                        return c5;
                    }
                }
                return cfg;
            }
            if (end(cfg) && n4 == 1 && !this.ims && !this.t.msis.isEmpty()
                    && "INVALID_CONFIG_REASON_UNSPECIFIED".equals(cfg.pick(new String[]{"InvalidConfigReason"}))) {
                this.ims = true;
                RcsClient.p("rcc.14: FALLBACK, rung 1 answered version " + cfg.pick(Cfg.VKEY) + " w/ INVALID_CONFIG_REASON_UNSPECIFIED. Bugle stores it and stops (elnt), JJ tries the msisdn rung once (owner choice)");
                continue;
            }
            if (end(cfg)) {
                return cfg;
            }
            RcsClient.p("rcc.14: rung " + RUNG[n4] + " carried no configuration, climbing");
        }
        return cfgSeen;
    }

    /**
     * Runs the refresh rung(s) w/ the stored provisioning token.
     * @param str the as_temp_token, or null
     * @param z   true to send the refresh attestation request first
     * @return the configuration the server sent, or null when there's no stored token
     * @throws IOException when the transport fails
     */
    Cfg rfr(String str, boolean z) throws IOException {
        if (this.rtk.isEmpty() || wts(SN[REFR])) {
            return null;
        }
        if (z && this.upi) {
            this.rung = RFA;
            RcsClient.p("rcc.14: rung " + RFA + ", refresh attestation, advertising " + MREF);
            once(str, z);
            if (halt(RFA) || wts(SN[REFR])) {
                return null;
            }
        }
        this.rung = REFR;
        RcsClient.p("rcc.14: rung " + REFR + ", refresh, vers " + this.rvr + ", token " + this.rtk.length() + " chars");
        Cfg c4 = once(str, z);
        if (c4 != null && full(c4)) {
            RcsClient.p("rcc.14: rung refresh answered version " + c4.pick(Cfg.VKEY));
            return c4;
        }
        if (!halt(REFR) && (c4 == null || !end(c4))) {
            RcsClient.p("rcc.14: rung refresh carried no configuration, climbing");
        }
        return c4;
    }

    /**
     * Sends the ACS request Bugle sends when the user turns RCS off (doer.c, elwd.e), and keeps the token and version from a full answer.
     *
     * @param s4 the rcs_state value, -4 for RCS off in the settings
     * @return the answer code, version, and validity
     * @throws IOException           when the transport fails
     * @throws IllegalStateException when this line has no config token
     */
    String off(String s4) throws IOException {
        SharedPreferences sp = this.ctx.getSharedPreferences("rcsc", 0);
        this.rtk = sp.getString(pky("acs_tok"), "");
        this.rvr = sp.getString(pky("acs_ver"), "1");
        if (this.rtk.isEmpty()) {
            throw new IllegalStateException("no config token for " + this.t.msis);
        }
        this.rung = REFR;
        this.st = s4;
        RcsClient.p("rcc.14: rcs_state " + s4 + ", vers " + this.rvr + ", token " + this.rtk.length() + " chars");
        try {
            Cfg c4 = once(null, false);
            if (c4 == null) {
                return "rcs_state " + s4 + " sent, no configuration came back";
            }
            if (full(c4)) {
                sav(c4);
                sp.edit().putString(pky("acs_val"), "0").commit();
                RcsClient.p("rcc.14: FALLBACK, stored the token and version from the rcs_state " + s4
                        + " answer and kept validity 0 so the next switch-on refreshes. Bugle's DisableRcs worker (doer.f) reads the code alone and drops the body");
            }
            return "rcs_state " + s4 + " sent, version " + Cid.nz(c4.pick(Cfg.VKEY))
                    + ", validity " + Cid.nz(c4.pick(Cfg.WKEY)) + ", " + c4.m.size() + " values";
        } finally {
            this.st = "0";
        }
    }

    /**
     * Sends a carrier sign-in code to the ACS, the way Bugle's VerifyOtpState does (bs7/elqy.smali {@code C}).
     * @param cd the six digit code
     * @return the answer code, version, validity, and reason
     * @throws IOException when the transport fails
     */
    String vot(String cd) throws IOException {
        LinkedHashMap<String, String> hd4 = pe();
        hd4.put("rcs_engine_session_id", this.sid);
        String sp4 = this.mc.spt == null ? RcsClient.SPT : this.mc.spt;
        opt(hd4, "supported_provisioning_types", sp4);
        String tik = tik();
        if (tik != null) {
            hd4.put("tachyon_identity_key", tik);
        }
        String ck = this.ctx.getSharedPreferences("rcsc", 0).getString(pky("acs_ck"), "");
        if (ck.isEmpty()) {
            RcsClient.p("rcc.14: FALLBACK, no stored ACS cookie for " + this.t.msis + ", Bugle's VerifyOtpState goes to RetryState here (elqy L849), JJ sends the code w/o one");
        } else {
            hd4.put("Cookie", ck);
        }
        if (this.mc.dgx) {
            String sl4 = UUID.randomUUID().toString();
            HashMap<String, String> m4 = dgm(sl4, "");
            hd4.put("Droid-Guard", Base64.encodeToString(new Dg(this.ctx).bind(m4).run(null, sl4, null, this.t), 11));
            hd4.put("Droid-Guard-Salt", sl4);
            RcsClient.p("rcc.14: otp step Droid-Guard attached, keys " + m4.keySet());
        }
        String b5 = this.aurl.startsWith("http:") ? "https:" + this.aurl.substring(5) : this.aurl;
        this.rung = 1;
        LinkedHashMap<String, String> q4 = pars(null, false, iit(false));
        q4.put("OTP", cd);
        RcsClient.p("rcc.14: otp step carries the whole SIM step query plus OTP, the way Bugle's VerifyOtpState builds it"
                + " (elqy L648 \"Using OTP authenticated config server query\", the query comes from elwd.a)");
        String u4 = b5 + "?" + Http.qs(q4);
        long t0 = System.currentTimeMillis();
        Http.Rsp rs4 = this.h.get(u4, hd4);
        RcsClient.p("rcc.14: otp step answered " + rs4.code + " in " + (System.currentTimeMillis() - t0) + " ms");
        StringBuilder rq = new StringBuilder("GET " + u4 + "\n");
        for (java.util.Map.Entry<String, String> e6 : hd4.entrySet()) {
            rq.append(e6.getKey()).append(": ").append(e6.getValue()).append('\n');
        }
        RcsClient.blk("rcc.14 otp request", rq.toString());
        RcsClient.blk("rcc.14 otp answer", rs4.head());
        RcsClient.blk("rcc.14 otp body", rs4.text());
        Tgm.dmp("acs-otp.txt", (rq + "\n" + rs4.head() + "\n" + rs4.text()).getBytes(StandardCharsets.UTF_8));
        String b4 = rs4.text().trim();
        if (rs4.code != 200 || b4.isEmpty()) {
            return "otp step answered " + rs4.code + " " + rs4.why;
        }
        Cfg c4 = b4.startsWith("<") ? Cfg.xml(b4) : Cfg.json(b4);
        sav(c4);
        String r4 = c4.pick(new String[]{"InvalidConfigReason"});
        return "otp step answered version " + Cid.nz(c4.pick(Cfg.VKEY)) + ", validity " + Cid.nz(c4.pick(Cfg.WKEY))
                + (r4 == null ? "" : ", reason " + r4);
    }

    /**
     * Checks that a configuration carries a usable version and more than the version/validity pair.
     * @param cfg the configuration to check
     * @return true when the config is full
     */
    static boolean full(Cfg cfg) {
        String v4 = cfg.pick(Cfg.VKEY);
        return v4 != null && !v4.isEmpty() && !"0".equals(v4) && v4.charAt(0) != '-' && cfg.m.size() > 2;
    }

    /**
     * Checks whether a configuration ends the pass, like Bugle's ProcessConfigurationState.
     * @param cfg the configuration to check
     * @return true when the version is 0 or below / the server named an {@code InvalidConfigReason}
     */
    static boolean end(Cfg cfg) {
        String v4 = cfg.pick(Cfg.VKEY);
        String r4 = cfg.pick(new String[]{"InvalidConfigReason"});
        return (v4 != null && ("0".equals(v4) || v4.startsWith("-"))) || (r4 != null && !r4.isEmpty());
    }

    /**
     * Builds the config request URL for the current rung, w/o the query.
     * @return the https URL, w/ the {@code /provision} path on the msisdn token rung
     */
    String rurl() {
        String u4 = this.rung == UPI
                ? this.aurl.substring(0, this.aurl.indexOf('/', this.aurl.indexOf("://") + 3)) + "/provision" : this.aurl;
        return u4.startsWith("http:") ? u4.replace("http:", "https:") : u4;
    }

    /**
     * Sends the config request for the current rung.
     * @param str the {@code as_temp_token}, or null
     * @param z   true to allow the droidguard routes
     * @return the parsed configuration, or null when the rung got no configuration
     * @throws IOException when the transport fails / the server asks for an unsupported auth method
     */
    Cfg once(String str, boolean z) throws IOException {
        this.dgo = false;
        this.dgu = false;
        Cfg c4 = one(str, z);
        if (!this.dgu || (c4 != null && full(c4))) {
            return c4;
        }
        if (this.otw && c4 == null) {
            RcsClient.p("rcc.14: " + SN[this.rung] + " answered " + this.cde + " w/ a session cookie and no configuration,"
                    + " so the carrier wants a sign-in code. No Droid-Guard retry, Bugle's elon.h waits for the code here");
            return c4;
        }
        if (this.cde == 503 || this.cde == 429 || wts(SN[this.rung] + " retry w/ Droid-Guard")) {
            RcsClient.p("rcc.14: " + SN[this.rung] + " answered " + this.cde + " w/o Droid-Guard, no retry w/ it, the server asked for a wait");
            return c4;
        }
        RcsClient.p("rcc.14: FALLBACK, " + SN[this.rung] + " w/o Droid-Guard answered " + this.cde
                + (c4 == null ? ", no configuration" : ", version " + c4.pick(Cfg.VKEY) + ", reason " + c4.pick(new String[]{"InvalidConfigReason"}))
                + ", sending it again w/ Droid-Guard (owner choice, Bugle sends it on the first try)");
        WHY.remove();
        this.dgo = true;
        if (this.rung == REFR && z && this.upi) {
            this.rung = RFA;
            RcsClient.p("rcc.14: rung " + RFA + ", refresh attestation again for a fresh nonce, the first one is single use");
            one(str, z);
            if (halt(RFA)) {
                this.rung = REFR;
                return c4;
            }
            this.rung = REFR;
        }
        return one(str, z);
    }

    /**
     * Sends a config request w/ the current Droid-Guard choice and handles the answer.
     * @param str the {@code as_temp_token}, or null
     * @param z   true to allow the droidguard routes
     * @return the parsed configuration, or null when the rung got no configuration
     * @throws IOException when the transport fails / the server asks for an unsupported auth method
     */
    private Cfg one(String str, boolean z) throws IOException {
        String ii = iit(false);
        LinkedHashMap<String, String> hd4 = pe();
        hd4.put("rcs_engine_session_id", this.sid);
        String strTok = RcsClient.MTK.isEmpty() ? this.mtk : RcsClient.MTK;
        if ((this.rung == UPI || this.rung == TTK) && strTok != null && !strTok.isEmpty()) {
            hd4.put("rcs_msisdn_token", strTok);
            RcsClient.p("rcc.14: rcs_msisdn_token header attached, " + strTok.length() + " chars");
        }
        boolean gs4 = this.rung != 0 && this.rung != TTK && "0".equals(this.st);
        String gid = "";
        if (!gs4 || !this.mc.tos || RcsClient.NOIID) {
            RcsClient.p("rcc.14: gmscore_instance_id_token left out, show_google_tos (field 9) " + this.mc.tos
                    + (RcsClient.NOIID ? ", noiid=1" : "") + (gs4 ? "" : "0".equals(this.st)
                    ? ", Bugle doesn't send it on the " + SN[this.rung] : ", Bugle doesn't send it w/ rcs_state " + this.st));
        } else {
            gid = Cid.nz(new Cid(this.ctx).get("iid"));
            if (gid.isEmpty()) {
                RcsClient.p("rcc.14: show_google_tos (field 9) true and no gmscore iid token stored, Bugle logs \"Failed to find GMSCore IID token when constructing HTTP request.\" and sends no request, the "
                        + SN[this.rung] + " sends none either");
                this.cde = -1;
                STP.get().add(SN[this.rung] + " sent no request, no gmscore iid token");
                WHY.set("the " + SN[this.rung] + " sent no request, show_google_tos (field 9) is true and there's no gmscore iid token");
                return null;
            }
            hd4.put("gmscore_instance_id_token", gid);
            RcsClient.p("rcc.14: gmscore_instance_id_token header attached, " + gid.length() + " chars, show_google_tos (field 9) true");
        }
        boolean cv4 = (this.rung == 1 || this.rung == 2) && this.mc.tos;
        if (cv4) {
            hd4.put("consent_version", "RCS_DEFAULT_ON_LEGAL_FYI_IN_SETTINGS");
        }
        RcsClient.p("rcc.14: consent_version " + (cv4 ? "RCS_DEFAULT_ON_LEGAL_FYI_IN_SETTINGS" : "left out") + ", show_google_tos (field 9) " + this.mc.tos
                + (this.rung == 1 || this.rung == 2 ? "" : ", Bugle sends it on the SIM and number steps"));
        if (this.rung != TTK && "0".equals(this.st)) {
            String sp4 = this.mc.spt == null ? RcsClient.SPT : this.mc.spt;
            opt(hd4, "supported_provisioning_types", sp4);
            RcsClient.p("rcc.14: supported_provisioning_types " + (sp4.isEmpty() ? "left out, the value is empty" : "\"" + sp4 + "\"")
                    + ", from " + (this.mc.spt == null ? "the spt arg, no upi policy answer (type 3)" : "the upi policy answer (type 3)"));
        }
        String tik = tik();
        if (tik != null) {
            hd4.put("tachyon_identity_key", tik);
            RcsClient.p("rcc.14: tachyon_identity_key header attached, " + tik.length() + " chars");
        }
        if (this.rung == 2) {
            String sn = this.mc.msm ? "" : this.t.simn(this.ctx);
            String ms4 = sn.isEmpty() ? "msisdn_source_unknown" : "msisdn_source_sim";
            hd4.put("msisdn_source", ms4);
            RcsClient.p("rcc.14: msisdn_source " + ms4 + ", field 45 " + this.mc.msm + ", sim number " + (sn.isEmpty() ? "none" : sn));
        }
        if (!RcsClient.DGH.isEmpty() && this.rung != ATT && this.rung != RFA && this.rung != UPI) {
            if (this.dgt == null) {
                this.dgt = "auto".equals(RcsClient.DGH) ? Base64.encodeToString(new Dg(this.ctx).tok(this.mtk).run(null, this.sid, str, this.t), 11) : RcsClient.DGH;
                RcsClient.p("rcc.14: Droid-Guard header " + this.dgt.length() + " chars");
            }
            hd4.put("Droid-Guard", this.dgt);
            hd4.put("Droid-Guard-Salt", this.sid);
            if (!RcsClient.CK.isEmpty()) {
                hd4.put("Cookie", RcsClient.CK);
            }
        } else if (!z || !this.mc.dgx || this.rung > 2 && this.rung != REFR || !"0".equals(this.st)) {
            RcsClient.p("rcc.14: Droid-Guard left out, enable_droidguard_with_http_get (field 44) " + this.mc.dgx + (z ? "" : ", dg=0")
                    + (this.rung > 2 && this.rung != REFR ? ", Bugle doesn't send it on the " + SN[this.rung]
                    : "0".equals(this.st) ? "" : ", Bugle doesn't send it w/ rcs_state " + this.st));
        } else if (!this.dgo) {
            this.dgu = true;
            RcsClient.p("rcc.14: FALLBACK, Droid-Guard left out on the first try of the " + SN[this.rung]
                    + " (owner choice), enable_droidguard_with_http_get (field 44) true, Bugle sends it here. A failed answer gets a retry w/ it");
        } else {
            String sl4 = UUID.randomUUID().toString();
            HashMap<String, String> m4 = dgm(sl4, gid);
            RcsClient.p("rcc.14: Getting DroidGuard token from DroidguardManager, enable_droidguard_with_http_get (field 44) true, binding version 1, pii format (field 18) "
                    + this.mc.pii + ", keys " + m4.keySet());
            try {
                String tk4 = Base64.encodeToString(new Dg(this.ctx).bind(m4).run(null, sl4, null, this.t), 11);
                hd4.put("Droid-Guard", tk4);
                hd4.put("Droid-Guard-Salt", sl4);
                RcsClient.p("rcc.14: Droid-Guard header " + tk4.length() + " chars, Droid-Guard-Salt " + sl4);
            } catch (IOException e4) {
                RcsClient.p("rcc.14: Bugle logs \"Failed to get DroidGuard token\" and \"DroidGuard token request failed\" and sends no request, the "
                        + SN[this.rung] + " sends none either: " + e4);
                this.cde = -1;
                STP.get().add(SN[this.rung] + " sent no request, error minting the Droid-Guard token: " + e4);
                WHY.set("the " + SN[this.rung] + " sent no request, error minting the Droid-Guard token: " + e4);
                return null;
            }
        }
        LinkedHashMap<String, String> hh4 = hd4;
        boolean zUpi = (this.rung == UPI || this.rung == REFR) && !this.non.isEmpty() && strTok != null && !strTok.isEmpty();
        boolean zKey = zUpi || this.rung == REFR && !this.non.isEmpty();
        String base = rurl() + "?"
                + Http.qs(pars(str, false, ii)) + (zKey ? mpar(this.non) : "");
        String str3 = base;
        byte[] bod4 = new byte[0];
        String strCty = null;
        if (zUpi) {
            bod4 = ubod(str, strTok);
            strCty = "text/plain";
        }
        if (this.rung == TTK) {
            Http.Mp mp = new Http.Mp();
            mp.add("as_temp_token", str);
            bod4 = mp.fin();
            strCty = mp.ct();
            RcsClient.p("rcc.14: as_temp_token (ts43 temp token) in the multipart body, " + str.length() + " chars");
        }
        boolean pst = zUpi || this.rung == UPI || this.rung == TTK;
        long t0 = System.currentTimeMillis();
        Http.Rsp rs4 = pst
            ? this.h.post(str3, hh4, bod4, strCty)
            : this.h.get(str3, hh4);
        RcsClient.p("rcc.14: rung " + this.rung + " answered " + rs4.code + " in " + (System.currentTimeMillis() - t0) + " ms");
        StringBuilder rq = new StringBuilder((pst ? "POST " : "GET ") + str3 + "\n");
        for (java.util.Map.Entry<String, String> e6 : hh4.entrySet()) {
            rq.append(e6.getKey()).append(": ").append(e6.getValue()).append('\n');
        }
        if (strCty != null) {
            rq.append("Content-Type: ").append(strCty).append('\n').append(new String(bod4, StandardCharsets.UTF_8));
        }
        str3 = rq.toString();
        RcsClient.blk("rcc.14 config request", str3);
        RcsClient.blk("rcc.14 config answer", rs4.head());
        RcsClient.blk("rcc.14 config body", rs4.text());
        Tgm.dmp("acs-" + this.rung + ".txt", (str3 + "\n" + rs4.head() + "\n" + rs4.text()).getBytes(StandardCharsets.UTF_8));
        this.otw = rs4.hd("set-cookie") != null;
        if (this.otw) {
            this.ctx.getSharedPreferences("rcsc", 0).edit().putString(pky("acs_ck"), this.h.ckh())
                    .putLong(pky("acs_otpw"), System.currentTimeMillis()).commit(); // Messages (fork): when a code was asked for
            RcsClient.p("rcc.14: stored the ACS cookie for the otp step");
        }
        ans(rs4);
        if (zKey) {
            this.non = "";
            RcsClient.p("upi: the nonce is single use, cleared");
        }
        if (this.rung == ATT || this.rung == RFA) {
            if (rs4.code == 200 && cla(rs4.text())) {
                this.non = nce(rs4.text());
                RcsClient.p("attestation: held the nonce, " + this.non.length() + " chars, next rung "
                        + (this.rung == RFA ? "refresh" : "msisdn token"));
                return null;
            }
            if (this.rung == ATT) {
                RcsClient.p("attestation request answered " + rs4.code + " " + rs4.why
                        + " and carried no client authenticity document");
                return null;
            }
        }
        if (rs4.code == 426) {
            if (!z) {
                throw new IOException("server demands a client authenticity method and the droidguard route is switched off");
            }
            RcsClient.p("426 upgrade required, advertising " + RcsClient.AMETH);
            base = rurl() + "?" + Http.qs(pars(str, true, iit(true)));
            str3 = base;
            rs4 = pst ? this.h.post(str3, hh4, bod4, strCty) : this.h.get(str3, hh4);
            RcsClient.blk("rcc.14 advertised request", str3);
            RcsClient.blk("rcc.14 advertised answer", rs4.head());
            RcsClient.blk("rcc.14 advertised body", rs4.text());
            ans(rs4);
        }
        String strText = rs4.text();
        if (rs4.code == 200 && cla(strText)) {
            Http.Rsp rspAtt = clau(base, strText, str, z, hh4);
            if (rspAtt == null) {
                RcsClient.p("rcc.14: rung " + this.rung + " drew a upi challenge, climbing to the msisdn token rung");
                return null;
            }
            rs4 = rspAtt;
            RcsClient.blk("rcc.14 attested answer", rs4.head());
            RcsClient.blk("rcc.14 attested body", rs4.text());
            ans(rs4);
            strText = rs4.text();
        }
        if (rs4.code != 200) {
            RcsClient.p("autoconfiguration answered " + rs4.code + " " + rs4.why);
            return null;
        }
        if (strText.trim().isEmpty()) {
            RcsClient.p("autoconfiguration answered 200 with an empty body");
            return null;
        }
        Cfg cfgXml = strText.trim().startsWith("<") ? Cfg.xml(strText) : Cfg.json(strText);
        String strPick = cfgXml.pick(Cfg.VKEY);
        boolean st0 = "0".equals(this.st);
        boolean pos = st0 && strPick != null && !strPick.isEmpty() && !"0".equals(strPick) && strPick.charAt(0) != '-';
        if (pos) {
            Tgm.dmp("cfg.xml", strText.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        }
        boolean e5 = end(cfgXml);
        if (pos || (st0 && e5)) {
            sav(cfgXml);
        }
        String strPick2 = cfgXml.pick(Cfg.WKEY);
        String strRsn = cfgXml.pick(new String[]{"InvalidConfigReason"});
        if (strRsn != null && !strRsn.isEmpty()) {
            RcsClient.p("acs: the server named reason " + strRsn);
            WHY.set("HTTP 200 at the final step: " + strRsn);
        }
        if ("-1".equals(strPick) && "-1".equals(strPick2)) {
            RcsClient.p("version/validity -1/-1: the operator has disabled rcs for this line");
        }
        if ("-2".equals(strPick) && "-2".equals(strPick2)) {
            RcsClient.p("version/validity -2/-2: disabled pending user action, which is what a failed attestation looks like");
        }
        if ("0".equals(strPick) && cfgXml.m.size() <= 2) {
            RcsClient.p("version 0 and nothing else: the server holds no configuration for this line, and asks for a retry in " + strPick2 + " seconds");
        }
        if (e5) {
            if (strRsn == null || strRsn.isEmpty()) {
                WHY.set("HTTP 200 at the final step: version " + strPick + ", validity " + strPick2);
            }
            RcsClient.p("rcc.14: rung " + this.rung + " answered version " + strPick + ", validity " + strPick2 + ", reason " + (strRsn == null ? "none" : strRsn)
                    + ": Bugle stores this answer and ends the provisioning pass");
        }
        return cfgXml;
    }

    /**
     * Checks whether a response body is a client authenticity document.
     * @param str the response body, or null
     * @return true when the body has a {@code method} element w/ a name
     */
    static boolean cla(String str) {
        return str != null && str.contains("<method") && str.contains("name=");
    }

    /**
     * Answers a client authenticity challenge and posts the result.
     * @param str  the request url
     * @param str2 the challenge document
     * @param str3 the as_temp_token, or null
     * @param z    true to allow droidguard
     * @param hd4  the request headers
     * @return the answer, or null when the document is an UPI / refresh method
     * @throws IOException when the method is unknown / dg is off / the document has no challenge / the transport fails
     */
    Http.Rsp clau(String str, String str2, String str3, boolean z, LinkedHashMap<String, String> hd4) throws IOException {
        String[] mt4 = meth(str2);
        RcsClient.p("client authenticity: method " + mt4[0] + " id " + mt4[1]);
        if (MUPI.equals(mt4[0]) || MREF.equals(mt4[0])) {
            RcsClient.p("upi: rung " + this.rung + " drew a " + mt4[0]
                    + " document, the attestation rung mints its own nonce");
            return null;
        }
        if (!METH.equals(mt4[0])) {
            throw new IOException("unknown method: " + mt4[0]);
        }
        if (!z) {
            throw new IOException("server asked for droidguard client authenticity, dg=0 blocks that route");
        }
        if (mt4[2] != null && !mt4[2].isEmpty()) {
            byte[] rn4 = new Dg(this.ctx).run(mt4[2], this.sid, str3, this.t);
            Http.Mp mp = new Http.Mp();
            if (str3 != null && !str3.isEmpty()) {
                mp.add("as_temp_token", str3);
            }
            mp.add("client_authenticity_result_" + mt4[1], Base64.encodeToString(Dg.env(rn4, this.sid), 2));
            return this.h.post(str, hd4, mp.fin(), mp.ct());
        }
        throw new IOException("client authenticity document carries no challenge");
    }

    /**
     * Writes a byte array w/ an MLS style variable length prefix.
     * @param o4 the stream to write to
     * @param b4 the bytes
     * @throws IllegalArgumentException when the data is 2^30 bytes or longer
     */
    static void vec(ByteArrayOutputStream o4, byte[] b4) {
        int n4 = b4.length;
        if (n4 < 64) {
            o4.write(n4);
        } else if (n4 < 16384) {
            int v4 = n4 | 0x4000;
            o4.write(v4 >>> 8);
            o4.write(v4);
        } else if (n4 < 0x40000000) {
            int v4 = n4 | 0x80000000;
            o4.write(v4 >>> 24);
            o4.write(v4 >>> 16);
            o4.write(v4 >>> 8);
            o4.write(v4);
        } else {
            throw new IllegalArgumentException("data length is too large: " + n4);
        }
        o4.write(b4, 0, n4);
    }

    /**
     * Builds a section of two length prefixed vectors.
     * @param str the label
     * @param b4  the content
     * @return the encoded section
     */
    static byte[] sctn(String str, byte[] b4) {
        ByteArrayOutputStream o4 = new ByteArrayOutputStream();
        vec(o4, str.getBytes(StandardCharsets.UTF_8));
        vec(o4, b4);
        return o4.toByteArray();
    }

    /**
     * Builds the MLS proof query params for a nonce.
     * @param str the nonce
     * @return the query string tail, starting w/ {@code &}
     * @throws IOException when the participant key / signature fails
     */
    String mpar(String str) throws IOException {
        Cid c4 = new Cid(this.ctx);
        byte[] pk4 = c4.cpk();
        byte[] tb4 = sctn(PLBL, str.getBytes(StandardCharsets.UTF_8));
        byte[] sg4 = c4.csg(tb4);
        RcsClient.p("mls proof: nonce " + str.length() + " chars, signed content " + tb4.length
                + " bytes, participant key " + pk4.length + " bytes, signature " + sg4.length + " bytes");
        return "&participant_public_key=" + Base64.encodeToString(pk4, 11)
                + "&participant_key_signed_nonce=" + Base64.encodeToString(sg4, 11)
                + "&home_kds=" + HKDS;
    }

    /**
     * Builds the UPI request body.
     * @param str  the as_temp_token, or null
     * @param str2 the msisdn token
     * @return the base64 body
     * @throws IOException when there's no instance id token / the cookie jar is empty
     */
    byte[] ubod(String str, String str2) throws IOException {
        String strIid = RcsClient.NOIID ? "" : Cid.nz(new Cid(this.ctx).get("iid"));
        if (strIid.isEmpty()) {
            throw new IOException("upi needs a gmscore instance id token for envelope field 9, and none is available");
        }
        String strCk = this.h.ckh();
        if (strCk.isEmpty()) {
            throw new IOException("upi needs the cookie that the challenge set, and the jar is empty");
        }
        byte[] tk4 = new Dg(this.ctx).tok(str2).cke(strCk).vrs(1).ps(this.sid).run(null, this.slt, str, this.t);
        if (RcsClient.UBAD) {
            for (int n4 = 0; n4 < 32 && n4 < tk4.length; n4++) {
                tk4[n4] = (byte) (tk4[n4] ^ 0xff);
            }
            RcsClient.p("upi body: ubad=1 flipped the first 32 droidguard bytes");
        }
        Pbw p4 = new Pbw();
        p4.num(1, 1L);
        p4.raw(2, Dg.env1(tk4, this.slt, this.t, str2, strCk, strIid, this.sid));
        byte[] ou4 = Base64.encode(p4.out(), 2);
        RcsClient.p("upi body: eligibility 1, envelope version 1, droidguard " + tk4.length
                + " bytes, cookie " + strCk.length() + " chars, body " + ou4.length + " chars base64");
        return ou4;
    }

    /**
     * Reads the method name, id, challenge, and nonce from a client authenticity document.
     * @param str the document
     * @return an array of name, id, challenge, and nonce (entries are null when absent)
     * @throws IOException when the xml doesn't parse
     */
    static String[] meth(String str) throws IOException {
        String[] strArr = new String[4];
        try {
            XmlPullParser xmlPullParserNewPullParser = Xml.newPullParser();
            xmlPullParserNewPullParser.setInput(new StringReader(str));
            boolean z = false;
            boolean y4 = false;
            for (int eventType = xmlPullParserNewPullParser.getEventType(); eventType != 1; eventType = xmlPullParserNewPullParser.next()) {
                if (eventType == 2 && "method".equals(xmlPullParserNewPullParser.getName())) {
                    strArr[0] = xmlPullParserNewPullParser.getAttributeValue(null, "name");
                    strArr[1] = xmlPullParserNewPullParser.getAttributeValue(null, "id");
                } else if (eventType == 2 && "nonce".equals(xmlPullParserNewPullParser.getName())) {
                    y4 = true;
                } else if (eventType == 2 && "param".equals(xmlPullParserNewPullParser.getName())) {
                    boolean zEqualsIgnoreCase = "challenge".equalsIgnoreCase(xmlPullParserNewPullParser.getAttributeValue(null, "name"));
                    String attributeValue = xmlPullParserNewPullParser.getAttributeValue(null, "value");
                    if (zEqualsIgnoreCase && attributeValue != null) {
                        strArr[2] = attributeValue;
                        z = false;
                    } else {
                        z = zEqualsIgnoreCase;
                    }
                } else if (eventType == 4 && (z || y4)) {
                    String text = xmlPullParserNewPullParser.getText();
                    if (text != null && !text.trim().isEmpty()) {
                        if (z) {
                            strArr[2] = text.trim();
                            z = false;
                        } else {
                            strArr[3] = text.trim();
                            y4 = false;
                        }
                    }
                }
            }
            return strArr;
        } catch (XmlPullParserException e) {
            throw new IOException("client authenticity xml failed to parse: " + String.valueOf(e), e);
        }
    }

    /**
     * Reads the nonce from an attestation answer.
     * @param str the answer document
     * @return the trimmed nonce
     * @throws IOException when the xml doesn't parse / there's no nonce
     */
    static String nce(String str) throws IOException {
        try {
            XmlPullParser x4 = Xml.newPullParser();
            x4.setInput(new StringReader(str));
            for (int e4 = x4.getEventType(); e4 != XmlPullParser.END_DOCUMENT; e4 = x4.next()) {
                if (e4 == XmlPullParser.START_TAG && "nonce".equals(x4.getName())) {
                    String t4 = x4.nextText();
                    if (t4 != null && !t4.trim().isEmpty()) {
                        return t4.trim();
                    }
                }
            }
        } catch (XmlPullParserException e) {
            throw new IOException("attestation response failed to parse: " + String.valueOf(e), e);
        }
        throw new IOException("attestation response does not include a nonce");
    }

    /**
     * Builds the tachyon identity key header value, like Bugle's elop.f (bs3/elop.smali).
     * @return the base64 value, or null when the stored config has no public identity / the line has no public key
     */
    String tik() {
        String pu = this.ctx.getSharedPreferences("rcsc", 0).getString(pky("acs_pui"), "");
        if (pu.isEmpty()) {
            RcsClient.p("rcc.14: tachyon_identity_key left out, no stored config w/ a public identity for " + this.t.msis + ", Bugle's elop.f skips it here");
            return null;
        }
        String s4 = new Cid(this.ctx).get("xpub");
        if (s4 == null || s4.isEmpty()) {
            return null;
        }
        Pbw p4 = new Pbw();
        p4.num(1, 1L);
        p4.raw(2, Base64.decode(s4, 2));
        return Base64.encodeToString(p4.out(), 2);
    }

    /**
     * Stores the proof, token, and the other values from a configuration.
     * @param cfg the configuration
     */
    void sav(Cfg cfg) {
        String m5 = cfg.pick(Cfg.MKEY);
        if (m5 != null && !m5.isEmpty()) {
            byte[] d5 = prf(m5);
            this.ctx.getSharedPreferences("rcsc", 0).edit().putString(pky("acs_proof"), m5).commit();
            RcsClient.p("acs: stored the mls identity proof, expiry " + pex(m5)
                    + ", signature " + d5.length + " bytes, " + Sip.hex(d5));
        }
        String f4 = cfg.pick(Cfg.FKEY);
        if (f4 != null && !f4.isEmpty()) {
            this.ctx.getSharedPreferences("rcsc", 0).edit().putString(pky("acs_fts"), f4).commit();
        }
        String h5 = cfg.pick(Cfg.IKEY);
        if (h5 != null && !h5.isEmpty()) {
            this.ctx.getSharedPreferences("rcsc", 0).edit().putString(pky("acs_imh"), h5).commit();
        }
        String k5 = cfg.pick(Cfg.DKEY);
        if (k5 != null && !k5.isEmpty()) {
            this.ctx.getSharedPreferences("rcsc", 0).edit().putString(pky("acs_kdh"), k5).commit();
        }
        int w5 = RcsClient.pi(cfg.pick(Cfg.WKEY), 0);
        SharedPreferences.Editor e6 = this.ctx.getSharedPreferences("rcsc", 0).edit().putString(pky("acs_val"), String.valueOf(w5))
                .putLong(pky("acs_upd"), System.currentTimeMillis() / 1000L);
        String a5 = cfg.pick(Cfg.AKEY);
        boolean vs = false, ap = false;
        for (String k6 : cfg.m.keySet()) {
            vs |= k6.regionMatches(true, 0, "VERS/", 0, 5);
            ap |= k6.regionMatches(true, 0, "APPLICATION/", 0, 12);
        }
        if (ap) {
            String pu = cfg.pick(new String[]{"Public_user_identity"});
            if (pu == null || pu.isEmpty()) {
                e6.remove(pky("acs_pui"));
                RcsClient.p("acs: full configuration w/o a public identity, dropped the stored one");
            } else {
                e6.putString(pky("acs_pui"), pu);
                RcsClient.p("acs: stored the public identity " + pu);
            }
        }
        if (vs && !ap) {
            RcsClient.p("acs: partial configuration, validity " + w5 + " s, kept the stored acs rcs token");
        } else if (a5 != null && !a5.isEmpty()) {
            e6.putString(pky("acs_atk"), a5);
            RcsClient.p("acs: stored the acs rcs token, " + a5.length() + " chars, validity " + w5 + " s");
        } else {
            e6.remove(pky("acs_atk"));
            RcsClient.p("acs: full configuration w/o an acs rcs token, validity " + w5 + " s, dropped the stored one");
        }
        e6.commit();
        String t4 = cfg.pick(Cfg.TKEY);
        String v4 = cfg.pick(Cfg.VKEY);
        boolean tk = t4 != null && !t4.isEmpty();
        if (v4 == null || v4.isEmpty() || (!tk && !end(cfg))) {
            return;
        }
        SharedPreferences.Editor e4 = this.ctx.getSharedPreferences("rcsc", 0).edit().putString(pky("acs_ver"), v4);
        if (tk) {
            e4.putString(pky("acs_tok"), t4);
        }
        e4.commit();
        RcsClient.p(tk ? "acs: stored the provisioning token, " + t4.length() + " chars, version " + v4 + ", validity " + w5
                : "acs: stored version " + v4 + ", validity " + w5 + ", the answer has no token, kept the stored one");
    }

    /**
     * Checks the stored config of a line for the RCS off request (Bugle's Configuration Q() and ab()).
     * A stored config counts as config state 1, since JJ keeps no separate state / reconfig flag, and a miss gets logged.
     * @param sp the stored values
     * @param ms the line number
     * @return true when the line has a token and a valid, updated config
     * @throws NumberFormatException when the stored version / validity isn't a number
     */
    static boolean cfok(SharedPreferences sp, String ms) {
        boolean tk = !Cid.nz(sp.getString("acs_tok_" + ms, "")).isEmpty();
        String vs = Cid.nz(sp.getString("acs_ver_" + ms, "")).trim();
        String ws = Cid.nz(sp.getString("acs_val_" + ms, "")).trim();
        long vr = vs.isEmpty() ? 0L : Long.parseLong(vs);
        long vl = ws.isEmpty() ? 0L : Long.parseLong(ws);
        long ag = System.currentTimeMillis() / 1000L - sp.getLong("acs_upd_" + ms, 0L);
        long mg = vl > 25200L ? Math.max(vl / 10L, 25200L) : vl / 10L;
        boolean ok = vr > 0L && vl != 0L && ag < vl - mg && vl - ag > 0L;
        if (!tk || !ok) {
            RcsClient.p("rcs off: wrong configuration for " + ms + ", has token " + tk + ", valid and updated " + ok
                    + " (version " + vr + ", validity " + vl + " s, age " + ag + " s)");
        }
        return tk && ok;
    }

    /**
     * Builds the store key for this line.
     *
     * @param n4 the base key name
     * @return the key name for this line
     */
    String pky(String n4) {
        return n4 + "_" + this.t.msis;
    }

    /**
     * Reads the stored acs rcs token of a line, like Bugle's getRcsTachyonAuthToken (bs6/dgjr.smali).
     * @param sp the stored values
     * @param ms the line in E.164
     * @return the token, or an empty string when none is stored
     */
    static String atk(SharedPreferences sp, String ms) {
        return sp.getString("acs_atk_" + ms, "");
    }

    /**
     * Gives the time left before the stored config of a line needs a refresh, like Bugle's {@code Configuration.f()}.
     * @param sp the stored values
     * @param ms the line in E.164
     * @return the seconds left, 0 when the refresh is due
     */
    static long left(SharedPreferences sp, String ms) {
        long v4 = RcsClient.pl(sp.getString("acs_val_" + ms, "").trim(), 0L);
        long m4 = v4 > 25200 ? Math.max(v4 / 10, 25200) : v4 / 10;
        return Math.max(0L, v4 - m4 - (System.currentTimeMillis() / 1000L - sp.getLong("acs_upd_" + ms, 0L)));
    }

    /**
     * Reads the expiry (8 byte big endian, seconds since the epoch) from a stored ACS value.
     *
     * @param str the stored value, base64url
     * @return the expiry time in seconds since the epoch
     * @throws IllegalArgumentException       when the text isn't base64url
     * @throws ArrayIndexOutOfBoundsException when the value is shorter than 8 bytes
     */
    static long pex(String str) {
        byte[] b4 = Base64.decode(str, 11);
        long v4 = 0;
        for (int n4 = 0; n4 < 8; n4++) {
            v4 = (v4 << 8) | (b4[n4] & 0xff);
        }
        return v4;
    }

    /**
     * Reads the DER signature (QUIC varint length after the 8 byte expiry) from a stored ACS identity proof.
     *
     * @param str the stored value, base64url
     * @return the signature bytes that follow the length prefix
     * @throws IllegalArgumentException when the text isn't base64url / the value is shorter than 10 bytes / the length prefix doesn't match the rest of the value
     */
    static byte[] prf(String str) {
        byte[] b4 = Base64.decode(str, 11);
        if (b4.length < 10) {
            throw new IllegalArgumentException("identity proof is " + b4.length
                    + " bytes, shorter than an 8 byte expiry plus a length prefix");
        }
        int w4 = 1 << ((b4[8] & 0xff) >>> 6);
        long n5 = b4[8] & 0x3f;
        for (int k4 = 1; k4 < w4; k4++) {
            n5 = (n5 << 8) | (b4[8 + k4] & 0xff);
        }
        int o4 = 8 + w4;
        if (b4.length - o4 != n5) {
            throw new IllegalArgumentException("identity proof declares " + n5
                    + " signature bytes and carries " + (b4.length - o4));
        }
        byte[] d4 = new byte[(int) n5];
        System.arraycopy(b4, o4, d4, 0, (int) n5);
        return d4;
    }

    /**
     * Builds the base headers every ACS request sends.
     * @return a new header map
     */
    LinkedHashMap<String, String> pe() {
        LinkedHashMap<String, String> m4 = new LinkedHashMap<>();
        m4.put("client_channel", "PUBLIC");
        m4.put("User-Agent", "IM-client/OMA1.0 " + us(this.t.bf("MANUFACTURER", Build.MANUFACTURER))
                + "/" + us(this.t.bf("MODEL", Build.MODEL)) + "-" + us(this.t.bf("VERSION.RELEASE", Build.VERSION.RELEASE))
                + " Goog/" + us(uav()));
        m4.put("Accept-Language", Locale.getDefault().toLanguageTag());
        m4.put("rcs-pe-version", "3");
        m4.put("rcs-pe-location", "3");
        return m4;
    }

    /**
     * Swaps spaces for underscores in a user agent part.
     * @param v4 the part
     * @return the part w/o spaces
     */
    private static String us(String v4) {
        return v4.replace(' ', '_');
    }

    /**
     * Builds the app version the ACS user agent carries.
     * @return the version, in the Bugle versionName form when {@code client_version} has the date form
     */
    static String uav() {
        Matcher m4 = Pattern.compile("^(\\d{8})-(\\d+)\\.(\\d+)$").matcher(RcsClient.CVRS);
        return m4.matches() ? "messages.android_" + m4.group(1) + "_" + m4.group(2) + "_rc" + m4.group(3) : RcsClient.CVRS;
    }

    /**
     * Puts a header or param into a map when the value is set.
     * @param linkedHashMap the map
     * @param str           the key
     * @param str2          the value, or null
     */
    static void opt(LinkedHashMap<String, String> linkedHashMap, String str, String str2) {
        if (str2 != null && !str2.isEmpty()) {
            linkedHashMap.put(str, str2);
        }
    }

    /**
     * Builds the Bugle v1 content binding map for the current rung.
     * @param sl4 the Droid-Guard salt
     * @param gid the gmscore iid token the request carries, or an empty string
     * @return the bindings
     */
    private HashMap<String, String> dgm(String sl4, String gid) {
        HashMap<String, String> m4 = new HashMap<>();
        m4.put("APP_NAME", Tgm.PKG);
        String im = this.t.imsi;
        int p4 = this.mc.pii;
        im = p4 == 2 && !im.isEmpty() ? String.format(Locale.US, "%-15s", im.substring(0, Math.min(im.length(), 6))).replace(' ', '0')
                : p4 == 3 || p4 == 4 ? im : "";
        if (!im.isEmpty()) {
            m4.put("IMSI", Dg.bind(im, sl4));
        }
        if ((this.rung == 2 || this.rung == REFR) && !this.t.msis.isEmpty()) {
            m4.put("MSISDN", Dg.bind(this.t.msis, sl4));
        }
        if (!gid.isEmpty()) {
            m4.put("GMSCORE_IID_TOKEN", Dg.bind(gid, sl4));
        }
        String ck = this.h.jar.get("JIBE_ACS_COOKIE");
        if (ck != null && !ck.isEmpty()) {
            m4.put("JIBE_ACS_COOKIE", Dg.bind(ck, sl4));
        }
        m4.put("PROVISIONING_SESSION_ID", Dg.bind(this.sid.isEmpty() ? "unknown" : this.sid, sl4));
        return m4;
    }

    /**
     * Picks the {@code instance_id_token} for the current request.
     * @param z true for the droidguard attestation request (the 426 retry)
     * @return the token, or an empty string when the request leaves it out
     * @throws IOException when minting the token fails
     */
    private String iit(boolean z) throws IOException {
        boolean st4 = z || this.rung == 1 || this.rung == ATT || this.rung == RFA || this.rung == TTK;
        if (!st4 || !this.mc.iid || RcsClient.NOIID) {
            RcsClient.p("rcc.14: instance_id_token left out, enable_instance_id_in_provisioning (field 12) " + this.mc.iid
                    + (RcsClient.NOIID ? ", noiid=1" : "") + (st4 ? "" : ", Bugle doesn't send it on the " + SN[this.rung]));
            return "";
        }
        if (this.iid2 == null) {
            this.iid2 = new Cid(this.ctx).aiid(this.h);
        }
        RcsClient.p("rcc.14: instance_id_token sent, " + this.iid2.length() + " chars, enable_instance_id_in_provisioning (field 12) true");
        return this.iid2;
    }

    /**
     * Cleans a terminal param the way Bugle's elwd does (bs3/elwd.smali L1091-1170).
     * @param v  the value
     * @param ln the longest length Bugle sends (40 for the model w/ flag ekwk.Q at its default, 4 for the vendor, 10 for the sw version)
     * @return the value w/o URI reserved chars, cut to {@code ln}
     */
    static String tcut(String v, int ln) {
        String s4 = v.replaceAll("[:/?#\\[\\]@=;&$+!*'(),]", "");
        return s4.length() > ln ? s4.substring(0, ln) : s4;
    }

    /**
     * Builds the query params for the current rung.
     * @param str the as_temp_token, or null
     * @param z   true to advertise the droidguard method
     * @param ii  the {@code instance_id_token}, or an empty string to leave it out
     * @return the ordered params
     */
    LinkedHashMap<String, String> pars(String str, boolean z, String ii) {
        LinkedHashMap<String, String> m4 = new LinkedHashMap<>();
        m4.put("vers", this.rung == REFR && !this.rvr.startsWith("-") ? this.rvr : "0");
        m4.put("rcs_state", this.st);
        opt(m4, "instance_id_token", ii);
        if (this.rung >= 1 && !this.t.imsi.isEmpty()) {
            m4.put("IMSI", this.t.imsi);
        }
        if (!this.t.imei.isEmpty() && this.ctx.getSharedPreferences("rcsc", 0).getBoolean("imeis:" + this.t.msis, false)) {
            m4.put("IMEI", this.t.imei);
        } else if (!this.t.imei.isEmpty()) {
            RcsClient.p("rcc.14: FALLBACK, IMEI left out (owner choice). Bugle drops the key when getImei throws (elop.b returns \"\", elwd.f skips the add), and that shape registers");
        }
        opt(m4, "GID1", this.t.gid);
        opt(m4, "device_type", RcsClient.DTYP);
        opt(m4, "terminal_model", tcut(RcsClient.pick(RcsClient.TMOD, this.t.modl(40)), 40));
        opt(m4, "terminal_vendor", tcut(RcsClient.pick(RcsClient.TVEN, this.t.vend()), 4));
        opt(m4, "terminal_sw_version", tcut(RcsClient.pick(RcsClient.TSWV, this.t.swv(10)), 10));
        opt(m4, "client_vendor", RcsClient.CVEN);
        opt(m4, "client_version", RcsClient.CVRS);
        opt(m4, "rcs_profile", RcsClient.pick(RcsClient.RPRO, this.mc.prf));
        opt(m4, "rcs_version", RcsClient.pick(RcsClient.RVER, this.mc.rvr));
        boolean u4 = this.rung == UPI;
        if (this.rung >= 2 && this.rung != ATT && this.rung != RFA && (!u4 || this.msr) && "0".equals(this.st) && !this.t.msis.isEmpty()) {
            m4.put("msisdn", this.t.msis);
            if (u4) {
                RcsClient.p("rcc.14: FALLBACK, msisdn " + this.t.msis + " in the msisdn token rung query");
            }
        }
        if (!u4) {
            m4.put("token", this.rung == REFR ? this.rtk : "");
            m4.put("SMS_port", String.valueOf(this.mc.smp));
            RcsClient.p("rcc.14: SMS_port " + this.mc.smp + ", from carrier flag sms_port (field 7)");
        }
        if (this.rung == ATT) {
            m4.put("client_authenticity_support", MUPI);
        }
        if (this.rung == RFA) {
            m4.put("client_authenticity_support", MREF);
        }
        if (z) {
            m4.put("client_authenticity_support", RcsClient.AMETH);
        }
        return m4;
    }
}
