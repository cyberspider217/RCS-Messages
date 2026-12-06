// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 oddbyte
package dev.oddbyte.jivingjibe;

import android.net.Uri;
import java.io.IOException;
import java.io.UnsupportedEncodingException;
import java.math.BigDecimal;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.json.JSONException;
import org.json.JSONObject;

/**
 * Runs the TS.43 entitlement exchange (EAP-AKA relay) against the operator server.
 */
final class Ts43 {
    static String APPID = "ap2014";
    static final String ANAM = "5852281688f5bba8ddab1a5c7a2a3c6b";
    static final String CCT = "application/json, text/vnd.wap.connectivity-xml";
    static final String CXML = "text/vnd.wap.connectivity-xml";
    static final String RLY = "application/vnd.gsma.eap-relay.v1.0+json";
    static final int ROUNDS = 3;
    static final int PAUT = 3;
    static final int PNUM = 4;
    static final int PTOK = 5;
    final List<String> hist = new ArrayList<>();
    private final Http h;
    private final String es;
    private final String ev;
    private final String rlm;
    private final Tel t;

    /**
     * Creates a client for an entitlement server.
     * @param http the http client
     * @param tel  the telephony values
     * @param str  the ES url (a bare host gets {@code https://}), or empty to use none
     * @param str2 the realm for the EAP id
     * @param str3 the entitlement version
     */
    Ts43(Http http, Tel tel, String str, String str2, String str3) {
        this.h = http;
        this.t = tel;
        this.es = str;
        this.rlm = str2;
        this.ev = str3;
    }

    /**
     * Creates a client w/ no server host.
     * @param http the http client
     * @param tel  the telephony values
     * @param str  the realm for the EAP id
     */
    Ts43(Http http, Tel tel, String str) {
        this(http, tel, "", str, "");
    }

    /**
     * Failure of an entitlement step, w/ the phase and the http code.
     */
    static final class Tfl extends IOException {
        final int hc;
        final int ph;

        /**
         * Creates the failure.
         * @param i   the phase ({@code PAUT}, {@code PNUM}, or {@code PTOK})
         * @param i2  the http code
         * @param str the message
         */
        Tfl(int i, int i2, String str) {
            super(str);
            this.ph = i;
            this.hc = i2;
        }
    }

    /**
     * Gets a temporary token from the entitlement server.
     * @return the temporary token, or the configuration token when the answer has no temporary token
     * @throws IOException when the auth / operation answer isn't 200 / carries no token
     */
    String tmpTok() throws IOException {
        String eu = eurl(this.es);
        LinkedHashMap<String, String> ap = new LinkedHashMap<>();
        ap.put("EAP_ID", this.t.eapId(this.rlm));
        ap.putAll(pars());
        Http.Rsp rsp = this.h.get(qry(eu, ap), hdr(RLY));
        RcsClient.blk("ts43 auth", rsp.head());
        RcsClient.blk("ts43 auth body", rsp.text());
        Http.Rsp rspAuth = rely(eu, RLY + ", " + CXML, rsp);
        if (rspAuth.code != 200) {
            throw new IOException("entitlement auth answered " + rspAuth.code + " " + rspAuth.why);
        }
        String atk = atok(rspAuth.text());
        if (atk.isEmpty()) {
            throw new IOException("entitlement auth answered 200 and carried no token");
        }
        RcsClient.p("ts43: auth token " + atk.length() + " chars");
        LinkedHashMap<String, String> op = new LinkedHashMap<>();
        op.put("IMSI", this.t.imsi);
        op.put("token", atk);
        op.putAll(pars());
        op.put("operation", "AcquireTemporaryToken");
        op.put("operation_targets", "GetSubscriberInfo");
        Http.Rsp rspOp = this.h.get(qry(eu, op), hdr("application/json"));
        RcsClient.blk("ts43 operation", rspOp.head());
        RcsClient.blk("ts43 operation body", rspOp.text());
        if (rspOp.code != 200) {
            throw new IOException("entitlement operation answered " + rspOp.code + " " + rspOp.why);
        }
        String strText = rspOp.text();
        String strTtok = ttok(strText, APPID);
        if (!strTtok.isEmpty()) {
            RcsClient.p("ts43: " + APPID + "/TemporaryToken, " + strTtok.length() + " chars");
            return strTtok;
        }
        Cfg cfg = strText.trim().startsWith("<") ? Cfg.xml(strText) : Cfg.json(strText);
        RcsClient.blk("ts43 flattened", cfg.dump());
        return cfg.pick(Cfg.TKEY);
    }

    /**
     * Runs the auth and the operation requests of an entitlement exchange.
     * @param str            the server url
     * @param linkedHashMap  the base query params
     * @param linkedHashMap2 the extra operation params
     * @param list           the target terminal IMEIs
     * @param i              the phase to report when the operation fails
     * @return the operation answer body
     * @throws Tfl         when the auth / operation answer isn't 200 / the auth answer has no token
     * @throws IOException when the transport fails / an eap-aka round fails
     */
    String cns(String str, LinkedHashMap<String, String> linkedHashMap, LinkedHashMap<String, String> linkedHashMap2, List<String> list, int i) throws IOException {
        this.hist.clear();
        LinkedHashMap<String, String> linkedHashMap3 = new LinkedHashMap<>(linkedHashMap);
        linkedHashMap3.put("EAP_ID", this.t.eapId(this.rlm));
        String strJoin = join(str, Http.qs(linkedHashMap3));
        Http.Rsp rsp = this.h.get(strJoin, hdr(RLY));
        RcsClient.blk("ts43 auth", rsp.head());
        RcsClient.blk("ts43 auth body", rsp.text());
        this.hist.add("auth " + rsp.code);
        Http.Rsp rspEnd = rely(strJoin, RLY + ", " + CCT, rsp);
        if (rspEnd.code != 200) {
            throw new Tfl(PAUT, rspEnd.code, "entitlement auth answered " + rspEnd.code + " " + rspEnd.why);
        }
        String strTok = atok(rspEnd.text());
        if (strTok.isEmpty()) {
            throw new Tfl(PAUT, rspEnd.code, "entitlement auth answered 200 and carried no token");
        }
        RcsClient.p("ts43: auth token " + strTok.length() + " chars");
        LinkedHashMap<String, String> linkedHashMap4 = new LinkedHashMap<>(linkedHashMap);
        linkedHashMap4.put("IMSI", this.t.imsi);
        linkedHashMap4.put("token", strTok);
        linkedHashMap4.putAll(linkedHashMap2);
        StringBuilder sb = new StringBuilder(Http.qs(linkedHashMap4));
        for (String str2 : list) {
            sb.append('&').append("target_terminal_imeis").append('=').append(enc(str2));
        }
        String strJoin2 = join(str, sb.toString());
        Http.Rsp rspOp = this.h.get(strJoin2, hdr(CCT));
        RcsClient.blk("ts43 operation", rspOp.head());
        RcsClient.blk("ts43 operation body", rspOp.text());
        this.hist.add("operation " + rspOp.code);
        if (rspOp.code != 200) {
            throw new Tfl(i, rspOp.code, "entitlement operation answered " + rspOp.code + " " + rspOp.why);
        }
        return rspOp.text();
    }

    /**
     * Answers the EAP relay rounds of an auth response until the server stops sending a relay packet.
     * @param str  the url to post the relay packets to
     * @param str2 the accept value of the relay posts
     * @param rsp  the first answer
     * @return the last answer
     * @throws IOException when there are more than 3 rounds / the card refuses the challenge / the transport fails
     */
    Http.Rsp rely(String str, String str2, Http.Rsp rsp) throws IOException {
        int i = 0;
        Http.Rsp rspCur = rsp;
        while (true) {
            String strRelay = relay(rspCur.text());
            if (strRelay == null) {
                return rspCur;
            }
            if (i >= ROUNDS) {
                throw new IOException("more than 3 eap-aka rounds");
            }
            i++;
            Eap eap = Eap.parse(strRelay);
            RcsClient.p("eap round " + i + " id " + eap.id + " rand " + Sip.hex(eap.rnd));
            String strAuth = this.t.auth(129, eap.simReq());
            if (strAuth == null) {
                throw new IOException("card refused the eap-aka challenge");
            }
            Sec sec = Sec.parse(strAuth);
            String strRsp = sec.auts != null ? Eap.sync(eap.id, sec.auts) : eap.rsp(sec, this.t.eapId(this.rlm));
            if (sec.auts != null) {
                RcsClient.p("card reported a sequence resync");
            }
            rspCur = this.h.post(str, hdr(str2), ("{\"eap-relay-packet\":" + JSONObject.quote(strRsp) + "}").getBytes(StandardCharsets.UTF_8), RLY);
            RcsClient.blk("ts43 round " + i, rspCur.head());
            RcsClient.blk("ts43 round " + i + " body", rspCur.text());
            this.hist.add("relay " + i + " " + rspCur.code);
        }
    }

    /**
     * Reads the EAP relay packet from an answer body.
     * @param str the body, or null
     * @return the packet, or null when the body has none
     * @throws IOException when the body is json that doesn't parse
     */
    static String relay(String str) throws IOException {
        String strTrim = str == null ? "" : str.trim();
        if (!strTrim.startsWith("{")) {
            return null;
        }
        try {
            JSONObject jSONObject = new JSONObject(strTrim);
            if (jSONObject.has("eap-relay-packet")) {
                return jSONObject.getString("eap-relay-packet");
            }
            return null;
        } catch (JSONException e) {
            throw new IOException("entitlement answer is not json: " + String.valueOf(e), e);
        }
    }

    /**
     * Reads the auth token from an answer body.
     * @param str the body, or null
     * @return the token, or an empty string when the body has none
     * @throws IOException when the body is xml / json that doesn't parse
     */
    static String atok(String str) throws IOException {
        String strTrim = str == null ? "" : str.trim();
        if (strTrim.startsWith("<")) {
            String x4 = Cfg.xml(strTrim).pick(new String[]{"TOKEN/token"});
            return x4 == null ? "" : x4;
        }
        if (!strTrim.startsWith("{")) {
            return "";
        }
        try {
            JSONObject jSONObject = new JSONObject(strTrim);
            if (!jSONObject.has("Token")) {
                return "";
            }
            return jSONObject.getJSONObject("Token").optString("token", "");
        } catch (JSONException e) {
            throw new IOException("entitlement token answer is not json: " + String.valueOf(e), e);
        }
    }

    /**
     * Appends a query string to a url.
     * @param str  the url
     * @param str2 the query string
     * @return the joined url
     */
    static String join(String str, String str2) {
        return str + (str.indexOf(63) < 0 ? "?" : "&") + str2;
    }

    /**
     * Url encodes a value as UTF-8.
     * @param str the value, or null
     * @return the encoded value, empty for null
     */
    static String enc(String str) {
        try {
            return URLEncoder.encode(str == null ? "" : str, "UTF-8");
        } catch (UnsupportedEncodingException e) {
            throw new IllegalStateException("utf-8 is not present", e);
        }
    }

    /**
     * Builds the base query params of an entitlement request.
     * @return the ordered params
     * @throws NumberFormatException when the entitlement version isn't a number and the SIM has no GID1
     */
    LinkedHashMap<String, String> pars() {
        LinkedHashMap<String, String> m4 = new LinkedHashMap<>();
        m4.put("terminal_id", this.t.imei);
        if (!this.t.gid.isEmpty()) {
            m4.put("GID1", this.t.gid);
        } else if (new BigDecimal(this.ev).intValue() >= 12) {
            m4.put("GID1", "null");
        }
        m4.put("app_name", ANAM);
        m4.put("app", APPID);
        m4.put("terminal_vendor", this.t.vend());
        m4.put("terminal_model", this.t.modl());
        m4.put("terminal_sw_version", this.t.swv());
        m4.put("vers", "0");
        m4.put("entitlement_version", this.ev);
        return m4;
    }

    /**
     * Appends query params to a url, encoded like GMS does it ({@code Uri.Builder}).
     * @param u4 the url
     * @param m4 the params, in order
     * @return the url w/ the params
     */
    static String qry(String u4, LinkedHashMap<String, String> m4) {
        Uri.Builder b4 = Uri.parse(u4).buildUpon();
        for (Map.Entry<String, String> e4 : m4.entrySet()) {
            b4.appendQueryParameter(e4.getKey(), e4.getValue());
        }
        return b4.build().toString();
    }

    /**
     * Turns an ES url / host into a full url.
     * @param s4 the url, or a bare host
     * @return the url w/ a scheme and a path
     */
    static String eurl(String s4) {
        Uri u4 = Uri.parse(s4.contains("://") ? s4 : "https://" + s4);
        String p4 = u4.getPath();
        return p4 == null || p4.isEmpty() ? u4.buildUpon().path("/").build().toString() : u4.toString();
    }

    /**
     * Reads the temporary token of an app from an answer body.
     * @param str  the body, or null
     * @param str2 the app id
     * @return the token, or an empty string when the body has none
     * @throws IOException when the body is json that doesn't parse
     */
    static String ttok(String str, String str2) throws IOException {
        String strTrim = str == null ? "" : str.trim();
        if (!strTrim.startsWith("{")) {
            return "";
        }
        try {
            JSONObject jSONObject = new JSONObject(strTrim);
            if (!jSONObject.has(str2)) {
                return "";
            }
            return jSONObject.getJSONObject(str2).optString("TemporaryToken", "");
        } catch (JSONException e) {
            throw new IOException("entitlement temp token answer is not json: " + String.valueOf(e), e);
        }
    }

    /**
     * Builds the request headers.
     * @param str the accept value
     * @return the ordered headers
     */
    LinkedHashMap<String, String> hdr(String str) {
        LinkedHashMap<String, String> linkedHashMap = new LinkedHashMap<>();
        linkedHashMap.put("User-Agent", ua());
        linkedHashMap.put("Accept", str);
        return linkedHashMap;
    }

    /**
     * Builds the user agent string.
     * @return the user agent
     */
    String ua() {
        return "PRD-TS43 term-" + this.t.vend() + "/" + this.t.modl() + " /" + Cid.GMSS + " OS-Android/" + this.t.swv();
    }
}
