// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 oddbyte
package dev.oddbyte.jivingjibe;

import android.content.Context;
import android.os.Build;
import android.telephony.PhoneNumberUtils;
import android.telephony.SmsManager;
import android.util.Base64;
import android.telephony.SubscriptionManager;
import java.io.IOException;
import java.io.InterruptedIOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.UUID;

/**
 * Gets a verified phone number token from the Constellation phone verification service.
 */
final class Cns {
    static final String BCRT = "CYChK+mTUowZEHvCGtgRR4xjzvw=";
    static final int CCON = 1;
    static final String CERT = "38918A453D07199354F8B19AF05EC6562CED5788";
    static final String KEY = "AIzaSyAP-gfH3qvi6vgHZbSYwQ_XHqV_mXHhzIk";
    static final int ROUNDS = 20;
    static final String RPC = "https://phonedeviceverification-pa.googleapis.com/$rpc/";
    static final String[] RSN = {"UNKNOWN_REASON", "THROTTLED", "FAILED", "SKIPPED", "NOT_REQUIRED", "PHONE_NUMBER_ENTRY_REQUIRED", "INELIGIBLE", "DENIED", "NOT_IN_SERVICE"};
    static final int SDONE = 3;
    static final int SNONE = 1;
    static final int SPEND = 2;
    static final String[] SNAM = {"UNKNOWN", "NONE", "PENDING", "VERIFIED"};
    /** Wait in seconds after a run that gave no token (the GMS fallback sync gap). */
    static final long WAIT = 7200L;
    /** Msisdns that skip the wait (the Register button). */
    static final java.util.Set<String> FRC = java.util.Collections.synchronizedSet(new java.util.HashSet<String>());
    /** Run locks, keyed by msisdn. */
    private static final java.util.concurrent.ConcurrentHashMap<String, Object> LCK = new java.util.concurrent.ConcurrentHashMap<>();
    /** Cap in seconds on the wait for an MT challenge SMS (the GMS mt_verification_timeout_secs default). */
    static final long MTW = 1800L;
    /** Runs that take inbound SMS parts for an MT challenge. */
    private static final java.util.Set<Cns> MTQ = java.util.concurrent.ConcurrentHashMap.newKeySet();
    /** Cache time in seconds for a token w/o an exp claim. */
    static final long TTL = 3600L;
    static final String SVC = "google.internal.communications.phonedeviceverification.v1.PhoneDeviceVerification";
    static final String SVN = "google.internal.communications.phonedeviceverification.v1.PhoneNumber";
    static final int TAPI = 7;
    static final int TCON = 11;
    static final int VMO = 1;
    static final int VMT = 2;
    static final int VTS = 11;
    static final int DTS = 12;
    /** Failed MO sends on a challenge before the run gives up (the GMS max_verification_attempt_count default). */
    static final int MOATT = 3;
    private final Cid c;
    private final Context ctx;
    private final Http h;
    int lc;
    /** Retry-after time from the last reason record, in epoch seconds. */
    private long ra;
    private long gap;
    private String sid = UUID.randomUUID().toString();
    private final Srv sv;
    private final Tel t;
    /** UPI policy id from the carrier's GetConfiguration answer, or null when the line runs no UPI. */
    private String pol;
    /** Carrier upi_enabled_state raw value. */
    private int um;
    /** Carrier show_google_tos flag (ggeh field 9). */
    private boolean tos;
    /** Inbound SMS parts (sender, body) that came in during this run. */
    private final java.util.concurrent.LinkedBlockingQueue<String[]> mq = new java.util.concurrent.LinkedBlockingQueue<>();
    /** Inbound SMS parts this run pulled from {@code mq}. */
    private final List<String[]> ml = new ArrayList<>();
    /** MO challenge send result: the status (0 pending, 1 sent, 2 failed), the result code, and the error code. */
    private volatile int[] mr = new int[3];
    /** Row key of the MO challenge SMS this run waits on. */
    private volatile String mtg;

    /**
     * Builds a client for a line.
     * @param context the app context
     * @param http    the HTTP client
     * @param tel     the line info
     */
    Cns(Context context, Http http, Tel tel) {
        this.ctx = context;
        this.h = http;
        this.t = tel;
        this.c = new Cid(context);
        this.sv = new Srv(context, tel.sid);
    }

    /**
     * Runs the verification, reusing a stored verification that matches the SIM.
     * @return the token for the verified number, or null when the server holds no challenge and no number
     * @throws IOException when the line still waits after a run with no token / a call fails / verification doesn't finish / the verified number list is invalid / a wait gets interrupted
     */
    String run() throws IOException {
        return run(false);
    }

    /**
     * Runs the verification w/ the fresh flag from the caller, a run per line at a time.
     * @param fr true to seed a new verification even when the stored one matches the SIM
     * @return the token for the verified number, or null when the server holds no challenge and no number
     * @throws IOException when the line still waits after a run with no token / a call fails / verification doesn't finish / the verified number list is invalid / a wait gets interrupted
     */
    String run(boolean fr) throws IOException {
        synchronized (LCK.computeIfAbsent(this.t.msis, m4 -> new Object())) {
            String ck = ctk();
            if (ck != null) {
                return ck;
            }
            long nw = System.currentTimeMillis() / 1000L;
            String w4 = this.c.get(ck("cns_wt"));
            long wt = RcsClient.pl(w4, 0L);
            if (!FRC.contains(this.t.msis) && nw < wt) {
                throw new IOException("constellation waits " + (wt - nw) + " s on " + this.t.msis + " after a run with no token");
            }
            this.ra = 0L;
            MTQ.add(this);
            try {
                String r4 = rn(fr);
                this.c.put(ck("cns_wt"), r4 == null || r4.isEmpty() ? Long.toString(Math.max(nw + WAIT, this.ra)) : "0");
                return r4;
            } catch (IOException | RuntimeException e4) {
                this.c.put(ck("cns_wt"), Long.toString(Math.max(nw + WAIT, this.ra)));
                throw e4;
            } finally {
                MTQ.remove(this);
            }
        }
    }

    /**
     * Runs a Constellation verification pass.
     * @param fr true to seed a new verification even when the stored one matches the SIM
     * @return the token for the verified number, or null when the server holds no challenge and no number
     * @throws IOException when a call fails / verification doesn't finish / the verified number list is invalid / a wait gets interrupted / the server still waits on an MO challenge after 3 failed sends
     */
    private String rn(boolean fr) throws IOException {
        this.c.ready(this.h);
        Mcfg m4 = Mcfg.get(this.ctx, this.t);
        this.pol = m4.upi() ? (m4.spt == null ? "upi-mvp" : m4.spt) : null;
        this.um = m4.us;
        this.tos = m4.tos;
        RcsClient.p("constellation: upi_enabled_state raw " + this.um + ", show_google_tos " + this.tos + ", token route " + (this.pol == null ? "2 (GetVerifiedPhoneNumbers, no upi policy)" : "1 (Sync w/ the upi policy), route 2 is the fallback"));
        if (this.pol != null) {
            for (String[] p4 : prm()) {
                RcsClient.p("constellation: rcs param " + p4[0] + " = " + p4[1]);
            }
        }
        RcsClient.p("constellation: session " + this.sid + ", upi policy " + (this.pol == null ? "none" : "\"" + this.pol + "\""));
        boolean zChg = !RcsClient.VERIF && (fr || chg());
        if (!zChg) {
            String vs = this.c.get(ck("vsid"));
            if (vs != null && !vs.isEmpty()) {
                this.sid = vs;
                RcsClient.p("constellation: reusing the verified session " + vs);
            }
        }
        RcsClient.p("constellation: seeding " + (zChg ? "yes, the sim differs from the stored one" : "no, the stored verification matches this sim"));
        if (this.pol != null) {
            gst();
        }
        byte[] bArrRec = rec(zChg || this.pol != null);
        if (bArrRec == null && !zChg) {
            RcsClient.p("constellation: nothing pending and the stored verification matches this sim, getting the number token");
            String t4 = tok();
            if (t4 != null) {
                return t4;
            }
            RcsClient.p("constellation: the server holds no verified number for this line, so the stored marker is stale");
            this.sid = UUID.randomUUID().toString();
            RcsClient.p("constellation: seeding again under session " + this.sid);
            bArrRec = rec(true);
        }
        if (bArrRec == null) {
            throw new IOException("sync answered with no pending record");
        }
        long[] jArrIvs = new long[0];
        int iRnd = 0;
        int iIx = 0;
        boolean zSnd = false;
        boolean zOnce = false;
        boolean zInb = false;
        boolean zMos = false;
        int iFail = 0;
        Pbw pbwFrag = null;
        String strLast = null;
        while (iRnd < ROUNDS) {
            String p5 = ptok(bArrRec);
            if (!p5.isEmpty()) {
                RcsClient.p("constellation: token route 1 (Sync record id_token param, the GMS way) gave " + p5.length() + " chars");
                mark();
                stk(p5);
                return p5;
            }
            int iState = state(bArrRec);
            RcsClient.p("constellation: round " + iRnd + ", state " + iState);
            if (iState == SDONE) {
                break;
            }
            if (iState != SPEND) {
                this.ra = why(bArrRec);
                RcsClient.p("constellation: token route 1 (Sync record id_token param) gave nothing at state " + iState + " " + snm(iState) + ", FALLBACK to route 2 (GetVerifiedPhoneNumbers, not the GMS way for UPI)");
                String t5 = tok();
                if (t5 != null) {
                    RcsClient.p("constellation: no challenge came, and the server already holds a verified number for this line");
                    mark();
                    return t5;
                }
                if (this.ra == 0L && this.gap > 0L) {
                    this.ra = System.currentTimeMillis() / 1000L + this.gap;
                }
                RcsClient.p("constellation: state " + iState + " " + snm(iState) + " carries no challenge, so this pass ends w/o a token."
                        + " GMS ends the same way (bsea.d 6994 logs \"No challenge issued due to state\" and sends no further rpc)");
                return null;
            }
            byte[] bArrInstr = instr(bArrRec);
            if (bArrInstr == null) {
                throw new IOException("a pending record carries no instruction");
            }
            String strCid = cid(bArrRec);
            if (!strCid.equals(strLast)) {
                int iVtype = vtype(bArrInstr);
                RcsClient.p("constellation: challenge " + strCid + ", verifier type " + iVtype);
                zInb = iVtype == VMT;
                zMos = iVtype == VMO;
                if (zMos) {
                    mo(bArrInstr);
                    zSnd = true;
                    zOnce = false;
                } else if (iVtype == VMT) {
                    RcsClient.p("constellation: MT challenge, answering w/ the inbound sms that carries its signature");
                } else if (iVtype == VTS) {
                    pbwFrag = ts43(bArrInstr);
                    zSnd = true;
                    zOnce = true;
                } else {
                    throw new IOException("verifier type " + iVtype + " is one this client does not carry out");
                }
                jArrIvs = ivs(bArrInstr);
                RcsClient.p("constellation: the server named " + jArrIvs.length + " retry intervals");
                iIx = 0;
                strLast = strCid;
            }
            int[] iMr = null;
            if (zInb) {
                bArrRec = mtrn(bArrRec, bArrInstr, strCid);
            } else {
                if (!(zOnce && pbwFrag != null)) {
                    sleep(iIx < jArrIvs.length ? jArrIvs[iIx] : 3000L);
                    iIx++;
                }
                if (zMos) {
                    iMr = this.mr;
                    pbwFrag = mos(iMr[0], iMr[1], iMr[2]);
                    RcsClient.p("constellation: mo sms status " + iMr[0] + ", result code " + iMr[1] + ", error code " + iMr[2]);
                }
                bArrRec = proceed(bArrRec, zSnd ? pbwFrag : null);
            }
            if (bArrRec == null) {
                throw new IOException("proceed answered with no record");
            }
            if (iMr != null && iMr[0] == 2 && state(bArrRec) == SPEND && strCid.equals(cid(bArrRec))) {
                iFail++;
                RcsClient.p("constellation: the server still waits on " + strCid + " after a failed mo sms, attempt " + iFail + " of " + MOATT);
                if (iFail >= MOATT) {
                    throw new IOException("error sending the verification SMS: result code " + iMr[1] + ", error code " + iMr[2]);
                }
                iIx = 0;
            }
            if (zOnce) {
                pbwFrag = null;
                zSnd = false;
            }
            iRnd++;
        }
        if (state(bArrRec) != SDONE) {
            throw new IOException("verification did not reach verified within 20 rounds");
        }
        String strVtok = vtok(bArrRec);
        RcsClient.p("constellation: the verified record carries a " + strVtok.length() + " char token");
        if (strVtok.isEmpty()) {
            throw new IOException("the record reads verified and carries no token, which is the one shape bodn.d refuses");
        }
        mark();
        RcsClient.p("constellation: token route 1 (Sync record id_token param) gave nothing on the verified record, FALLBACK to route 2 (GetVerifiedPhoneNumbers, not the GMS way for UPI)");
        return tok();
    }

    /**
     * Syncs the record, writing consent when the server says it's missing.
     * @param zSeed true to send the seed
     * @return the pending record, or null
     * @throws IOException when a call fails
     */
    byte[] rec(boolean zSeed) throws IOException {
        byte[] r4 = null;
        for (int n4 = 0; n4 < SDONE; n4++) {
            if (n4 > 0) {
                cons();
                sleep(n4 == 1 ? 2000L : 8000L);
            }
            try {
                r4 = sync(zSeed ? seed() : null);
            } catch (IOException e) {
                if (this.lc != 9 || n4 == 2) {
                    throw e;
                }
                RcsClient.p("constellation: sync answered code 9, writing consent");
                continue;
            }
            break;
        }
        return r4;
    }

    /**
     * Sends a GetConsent call as the RCS client w/ the UPI policy (gms smali7/bsea.smali 13399-13649) and logs the answer.
     */
    void gst() {
        Pbw pbw = new Pbw();
        pbw.sub(4, hveh(TAPI));
        for (String[] p4 : prm()) {
            pbw.sub(5, kv(p4));
        }
        pbw.num(6, 2L);
        pbw.sub(7, plc(false));
        pbw.num(8, 1L);
        try {
            RcsClient.blk("getconsent answer, hex", Sip.hex(call(SVC, "GetConsent", pbw.out())));
        } catch (IOException e) {
            RcsClient.p("getconsent: " + e.getMessage());
        }
    }

    /**
     * Writes consent.
     * @throws IOException when the call fails
     */
    void cons() throws IOException {
        Pbw pbw = new Pbw();
        pbw.num(2, 1L);
        pbw.num(SDONE, 1L);
        Pbw pbw2 = new Pbw();
        pbw2.sub(1, hveh(TCON));
        pbw2.sub(SDONE, pbw);
        pbw2.num(4, 1L);
        pbw2.num(9, 0L);
        RcsClient.p("constellation: consent written, " + call(SVC, "SetConsent", pbw2.out()).length + " bytes back");
    }

    /**
     * Sends a Sync call.
     * @param bArr the seed, or null
     * @return the pending record, or null
     * @throws IOException when the call fails
     */
    byte[] sync(byte[] bArr) throws IOException {
        Pbw pbw = new Pbw();
        if (bArr != null) {
            pbw.raw(SDONE, bArr);
        }
        pbw.sub(4, hveh(TAPI));
        byte[] bArrCall = call(SVC, "Sync", pbw.out());
        RcsClient.blk("sync answer, hex", Sip.hex(bArrCall));
        this.gap = dead(bArrCall);
        return pick(bArrCall);
    }

    /**
     * Sends a Proceed call.
     * @param bArr the current record
     * @param pbw  the challenge answer, or null
     * @return the next record, or null
     * @throws IOException when the call fails/the answer doesn't parse
     */
    byte[] proceed(byte[] bArr, Pbw pbw) throws IOException {
        Pbw pbw2 = new Pbw();
        pbw2.raw(2, bArr);
        if (pbw != null) {
            pbw2.sub(SDONE, pbw);
        }
        pbw2.sub(4, hveh(TAPI));
        Pbr pbr = new Pbr(call(SVC, "Proceed", pbw2.out()));
        byte[] bArrBlob = null;
        while (pbr.more()) {
            pbr.next();
            if (pbr.fld == 1 && pbr.wt == 2) {
                bArrBlob = pbr.blob();
            } else {
                pbr.skip();
            }
        }
        return bArrBlob;
    }

    /**
     * Answers an MT challenge w/ the inbound SMS that carries its signature, or w/ an empty answer once the wait runs out (GMS's btce).
     * @param rec the current record
     * @param ins the instruction
     * @param cid the challenge ID
     * @return the next record, or null
     * @throws IOException            when a Proceed call fails / the instruction doesn't parse
     * @throws InterruptedIOException when the wait gets interrupted
     */
    byte[] mtrn(byte[] rec, byte[] ins, String cid) throws IOException {
        byte[] sg = desc(ins, 6);
        byte[] s1 = sg == null ? null : desc(sg, 1);
        String sig = s1 == null ? "" : new String(s1, StandardCharsets.UTF_8);
        byte[] tk = desc(ins, 5);
        long wt = Math.min(MTW, tk == null ? 0L : sec(tk, 1) - sec(tk, 2));
        RcsClient.p("constellation: MT challenge " + cid + " wants an sms w/ the signature \"" + sig + "\", waiting up to " + wt + " s");
        long dl = System.currentTimeMillis() + wt * 1000L;
        int n4 = 0;
        while (true) {
            String[] s4;
            if (n4 < this.ml.size()) {
                s4 = this.ml.get(n4);
            } else {
                long lf = dl - System.currentTimeMillis();
                try {
                    s4 = lf > 0 ? this.mq.poll(lf, java.util.concurrent.TimeUnit.MILLISECONDS) : null;
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    InterruptedIOException x4 = new InterruptedIOException("error waiting on the MT challenge sms: interrupted");
                    x4.initCause(e);
                    throw x4;
                }
                if (s4 == null) {
                    break;
                }
                this.ml.add(s4);
            }
            n4++;
            if (!s4[1].contains(sig)) {
                RcsClient.p("constellation: sms part from " + s4[0] + " doesn't carry the signature, skipping it");
                continue;
            }
            RcsClient.p("constellation: sms part from " + s4[0] + " carries the signature, sending its body and sender as the MT answer");
            byte[] r4 = proceed(rec, mta(s4[0], s4[1]));
            if (r4 != null && state(r4) == SPEND && cid.equals(cid(r4))) {
                RcsClient.p("constellation: the record still waits on challenge " + cid + ", waiting on another sms");
                continue;
            }
            return r4;
        }
        RcsClient.p("constellation: no sms w/ the signature came within " + wt + " s, sending the empty MT answer like GMS");
        return proceed(rec, mta(null, ""));
    }

    /**
     * Builds an MT challenge answer from an inbound SMS (empty values get skipped).
     * @param ad the sender, or null
     * @param bd the body
     * @return the answer
     */
    static Pbw mta(String ad, String bd) {
        Pbw pbw = new Pbw();
        if (!bd.isEmpty()) {
            pbw.str(1, bd);
        }
        if (ad != null && !ad.isEmpty()) {
            pbw.str(2, ad);
        }
        Pbw pbw2 = new Pbw();
        pbw2.sub(1, pbw);
        return pbw2;
    }

    /**
     * Hands an inbound SMS part to the runs that take parts from its subscription.
     * @param sb the subscription id the part came in on, -1 when it isn't known
     * @param ad the sender, or null
     * @param bd the body
     */
    static void mtin(int sb, String ad, String bd) {
        for (Cns cn : MTQ) {
            if (cn.t.sid != SubscriptionManager.INVALID_SUBSCRIPTION_ID && cn.t.sid != sb) {
                RcsClient.p("constellation: sms part from " + ad + " came in on sub " + sb + ", the run for " + cn.t.msis + " takes sub " + cn.t.sid + ", skipping it");
                continue;
            }
            RcsClient.p("constellation: sms part from " + ad + " on sub " + sb + " queued for the MT check on " + cn.t.msis);
            cn.mq.add(new String[]{ad, bd});
        }
    }

    /**
     * Builds a challenge answer from three numbers (zero values get skipped).
     * @param i  the first number
     * @param j  the second number
     * @param j2 the third number
     * @return the answer
     */
    static Pbw mos(int i, long j, long j2) {
        Pbw pbw = new Pbw();
        if (i != 0) {
            pbw.num(1, i);
        }
        if (j != 0) {
            pbw.num(2, j);
        }
        if (j2 != 0) {
            pbw.num(SDONE, j2);
        }
        Pbw pbw2 = new Pbw();
        pbw2.sub(SDONE, pbw);
        return pbw2;
    }

    /**
     * Finds a length-delimited field in a message.
     * @param bArr the message
     * @param i    the field number
     * @return the field bytes, or null when absent
     * @throws IOException when the message doesn't parse
     */
    static byte[] desc(byte[] bArr, int i) throws IOException {
        Pbr pbr = new Pbr(bArr);
        while (pbr.more()) {
            pbr.next();
            if (pbr.fld == i && pbr.wt == 2) {
                return pbr.blob();
            }
            pbr.skip();
        }
        return null;
    }

    /**
     * Runs the TS.43 entitlement operation an instruction asks for.
     * @param bArr the instruction
     * @return the answer for the server
     * @throws IOException when the descriptor is missing/names no server or operation/doesn't parse
     */
    Pbw ts43(byte[] bArr) throws IOException {
        byte[] bArrDesc = desc(bArr, DTS);
        if (bArrDesc == null) {
            throw new IOException("the instruction carries no ts43 descriptor");
        }
        byte[] bArrCor = null;
        byte[] bArrEi = null;
        byte[] bArrOd = null;
        String strUrl = "";
        String strApp = "";
        String strRlm = "";
        int iSub = 0;
        Pbr pbr = new Pbr(bArrDesc);
        while (pbr.more()) {
            pbr.next();
            if (pbr.fld == 1 && pbr.wt == 2) {
                bArrCor = pbr.blob();
            } else if (pbr.fld == 2 && pbr.wt == 2) {
                strUrl = new String(pbr.blob(), StandardCharsets.UTF_8);
            } else if (pbr.fld == SDONE && pbr.wt == 2) {
                bArrEi = pbr.blob();
            } else if (pbr.fld == 4 && pbr.wt == 2) {
                bArrOd = pbr.blob();
                iSub = 4;
            } else if (pbr.fld == 5 && pbr.wt == 2) {
                bArrOd = pbr.blob();
                iSub = 5;
            } else if (pbr.fld == 6 && pbr.wt == 2) {
                strApp = new String(pbr.blob(), StandardCharsets.UTF_8);
            } else if (pbr.fld == TAPI && pbr.wt == 2) {
                strRlm = new String(pbr.blob(), StandardCharsets.UTF_8);
            } else {
                pbr.skip();
            }
        }
        if (strUrl.isEmpty()) {
            throw new IOException("the ts43 descriptor names no entitlement server");
        }
        if (iSub == 0) {
            throw new IOException("the ts43 descriptor names no operation this client carries out");
        }
        if (strRlm.isEmpty()) {
            strRlm = RcsClient.ERLM;
        }
        LinkedHashMap<String, String> linkedHashMapBse = eipars(bArrEi, strApp);
        LinkedHashMap<String, String> linkedHashMapOpp = new LinkedHashMap<>();
        ArrayList<String> arrayListTim = new ArrayList<>();
        odpars(bArrOd, linkedHashMapOpp, arrayListTim);
        int iPh = iSub == 4 ? Ts43.PNUM : Ts43.PTOK;
        RcsClient.p("constellation: ts43 " + (iSub == 4 ? "phone number" : "temp token") + " via " + strUrl + ", realm " + strRlm + ", " + linkedHashMapBse.size() + " base and " + linkedHashMapOpp.size() + " operation params");
        Ts43 ts43 = new Ts43(this.h, this.t, strRlm);
        try {
            String strBody = ts43.cns(strUrl, linkedHashMapBse, linkedHashMapOpp, arrayListTim, iPh);
            if (strBody.trim().isEmpty()) {
                throw new Ts43.Tfl(iPh, 200, "the entitlement operation answered 200 with an empty body");
            }
            RcsClient.p("constellation: ts43 answered " + strBody.length() + " chars, handing it back as is");
            return tsok(bArrCor, iSub, strBody, ts43.hist);
        } catch (Ts43.Tfl e) {
            RcsClient.p("constellation: ts43 " + e.getMessage());
            return tsbad(bArrCor, e, ts43.hist);
        }
    }

    /**
     * Builds the answer for a finished entitlement operation.
     * @param bArr the correlation bytes, or null
     * @param i    the operation (4 for a phone number, else a temp token)
     * @param str  the response body
     * @param list the request history
     * @return the answer
     */
    static Pbw tsok(byte[] bArr, int i, String str, List<String> list) {
        Pbw pbw = new Pbw();
        pbw.str(2, str);
        Pbw pbw2 = new Pbw();
        if (bArr != null) {
            pbw2.raw(1, bArr);
        }
        pbw2.sub(i == 4 ? 2 : SDONE, pbw);
        Iterator<String> it = list.iterator();
        while (it.hasNext()) {
            pbw2.str(5, it.next());
        }
        Pbw pbw3 = new Pbw();
        pbw3.sub(9, pbw2);
        return pbw3;
    }

    /**
     * Builds the answer for a failed entitlement operation.
     * @param bArr the correlation bytes, or null
     * @param tfl  the failure
     * @param list the request history
     * @return the answer
     */
    static Pbw tsbad(byte[] bArr, Ts43.Tfl tfl, List<String> list) {
        Pbw pbw = new Pbw();
        pbw.num(1, 0L);
        pbw.num(2, tfl.hc);
        pbw.num(SDONE, tfl.ph);
        Pbw pbw2 = new Pbw();
        pbw2.sub(2, pbw);
        Pbw pbw3 = new Pbw();
        if (bArr != null) {
            pbw3.raw(1, bArr);
        }
        pbw3.sub(4, pbw2);
        Iterator<String> it = list.iterator();
        while (it.hasNext()) {
            pbw3.str(5, it.next());
        }
        Pbw pbw4 = new Pbw();
        pbw4.sub(9, pbw3);
        return pbw4;
    }

    /**
     * Builds the base entitlement params from a params message.
     * @param bArr the params message, or null
     * @param str  the app ID to use, may be empty
     * @return the params
     * @throws IOException when the message doesn't parse
     */
    LinkedHashMap<String, String> eipars(byte[] bArr, String str) throws IOException {
        LinkedHashMap<String, String> linkedHashMap = new LinkedHashMap<>();
        linkedHashMap.put("vers", "0");
        linkedHashMap.put("entitlement_version", RcsClient.EVER);
        linkedHashMap.put("terminal_id", this.t.imei);
        linkedHashMap.put("terminal_vendor", this.t.vend());
        linkedHashMap.put("terminal_model", this.t.modl());
        linkedHashMap.put("terminal_sw_version", this.t.swv());
        if (bArr != null) {
            Pbr pbr = new Pbr(bArr);
            while (pbr.more()) {
                pbr.next();
                if (pbr.wt == 0) {
                    long jVi = pbr.vi();
                    if (pbr.fld == 1) {
                        linkedHashMap.put("vers", Long.toString(jVi));
                    } else if (pbr.fld == 12) {
                        linkedHashMap.put("notif_action", Long.toString(jVi));
                    }
                } else if (pbr.wt == 2) {
                    eip(linkedHashMap, pbr.fld, new String(pbr.blob(), StandardCharsets.UTF_8));
                } else {
                    pbr.skip();
                }
            }
        }
        if (!str.isEmpty()) {
            linkedHashMap.put("app", str);
        } else if (!linkedHashMap.containsKey("app")) {
            linkedHashMap.put("app", Ts43.APPID);
        }
        return linkedHashMap;
    }

    /**
     * Maps a base entitlement field to its param name.
     * @param linkedHashMap the params to fill
     * @param i             the field number
     * @param str           the field value
     */
    void eip(LinkedHashMap<String, String> linkedHashMap, int i, String str) {
        if (str.isEmpty()) {
            return;
        }
        if (i == 2) {
            linkedHashMap.put("entitlement_version", str);
        } else if (i == 4) {
            linkedHashMap.put("temporary_token", str);
        } else if (i == 5) {
            linkedHashMap.put("terminal_id", "<imei>".equals(str) ? this.t.imei : str);
        } else if (i == 6) {
            linkedHashMap.put("terminal_vendor", str);
        } else if (i == TAPI) {
            linkedHashMap.put("terminal_model", str);
        } else if (i == 8) {
            linkedHashMap.put("terminal_sw_version", str);
        } else if (i == 9) {
            linkedHashMap.put("app_name", str);
        } else if (i == 10) {
            linkedHashMap.put("app_version", str);
        } else if (i == TCON) {
            linkedHashMap.put("notif_token", str);
        } else if (i == 14) {
            linkedHashMap.put("boost_type", str);
        } else if (i == 15) {
            linkedHashMap.put("gid1", str);
        }
    }

    /**
     * Reads an operation descriptor into entitlement params.
     * @param bArr          the message holding the descriptor, or null
     * @param linkedHashMap the params to fill
     * @param list          the list to fill from field 15
     * @throws IOException when the message doesn't parse
     */
    static void odpars(byte[] bArr, LinkedHashMap<String, String> linkedHashMap, List<String> list) throws IOException {
        byte[] bArrDesc;
        if (bArr == null || (bArrDesc = desc(bArr, 1)) == null) {
            return;
        }
        ArrayList<String> arrayList = new ArrayList<>();
        Pbr pbr = new Pbr(bArrDesc);
        while (pbr.more()) {
            pbr.next();
            if (pbr.wt == 0) {
                long jVi = pbr.vi();
                if (pbr.fld == 2 && jVi != -1) {
                    linkedHashMap.put("operation_type", Long.toString(jVi));
                }
            } else if (pbr.wt == 2) {
                String str = new String(pbr.blob(), StandardCharsets.UTF_8);
                if (pbr.fld == SDONE) {
                    if (!str.isEmpty()) {
                        arrayList.add(str);
                    }
                } else if (pbr.fld == 15) {
                    if (!str.isEmpty()) {
                        list.add(str);
                    }
                } else {
                    odp(linkedHashMap, pbr.fld, str);
                }
            } else {
                pbr.skip();
            }
        }
        if (!arrayList.isEmpty()) {
            linkedHashMap.put("operation_targets", String.join(",", arrayList));
        }
    }

    /**
     * Maps an operation field to its param name.
     * @param linkedHashMap the params to fill
     * @param i             the field number
     * @param str           the field value
     */
    static void odp(LinkedHashMap<String, String> linkedHashMap, int i, String str) {
        if (str.isEmpty()) {
            return;
        }
        if (i == 1) {
            linkedHashMap.put("operation", str);
        } else if (i == 4) {
            linkedHashMap.put("companion_terminal_id", str);
        } else if (i == 5) {
            linkedHashMap.put("companion_terminal_vendor", str);
        } else if (i == 6) {
            linkedHashMap.put("companion_terminal_model", str);
        } else if (i == TAPI) {
            linkedHashMap.put("companion_terminal_sw_version", str);
        } else if (i == 8) {
            linkedHashMap.put("companion_terminal_friendly_name", str);
        } else if (i == 9) {
            linkedHashMap.put("companion_terminal_service", str);
        } else if (i == 10) {
            linkedHashMap.put("companion_terminal_iccid", str);
        } else if (i == TCON) {
            linkedHashMap.put("companion_terminal_eid", str);
        } else if (i == 12) {
            linkedHashMap.put("terminal_iccid", str);
        } else if (i == 13) {
            linkedHashMap.put("terminal_eid", str);
        } else if (i == 14) {
            linkedHashMap.put("target_terminal_id", str);
        } else if (i == 16) {
            linkedHashMap.put("target_terminal_iccid", str);
        } else if (i == 17) {
            linkedHashMap.put("target_terminal_eid", str);
        } else if (i == 18) {
            linkedHashMap.put("target_terminal_sn", str);
        } else if (i == 19) {
            linkedHashMap.put("target_terminal_model", str);
        } else if (i == 20) {
            linkedHashMap.put("old_terminal_id", str);
        } else if (i == 21) {
            linkedHashMap.put("old_terminal_iccid", str);
        }
    }

    /**
     * Names a record state the way GMS does.
     * @param s4 the state the record carries
     * @return the GMS name (jtbx.a 5-55), or UNRECOGNIZED
     */
    static String snm(int s4) {
        return s4 < 0 || s4 >= SNAM.length ? "UNRECOGNIZED" : SNAM[s4];
    }

    /**
     * Logs why the server issued no challenge.
     * @param bArr the record
     * @return the retry-after time in epoch seconds, or 0 when the record carries none
     */
    static long why(byte[] bArr) {
        String str;
        try {
            Pbr pbr = new Pbr(bArr);
            while (pbr.more()) {
                pbr.next();
                if (pbr.fld == 9 && pbr.wt == 2) {
                    Pbr pbr2 = new Pbr(pbr.blob());
                    int iVi = -1;
                    int iVi2 = -1;
                    long jWhen = 0;
                    while (pbr2.more()) {
                        pbr2.next();
                        if (pbr2.fld == 1 && pbr2.wt == 0) {
                            iVi = (int) pbr2.vi();
                        } else if (pbr2.fld == SDONE && pbr2.wt == 0) {
                            iVi2 = (int) pbr2.vi();
                        } else if (pbr2.fld == 2 && pbr2.wt == 2) {
                            jWhen = when(pbr2.blob());
                        } else {
                            pbr2.skip();
                        }
                    }
                    String str2 = (iVi < 0 || iVi >= RSN.length) ? "UNRECOGNIZED" : RSN[iVi];
                    long jCurrentTimeMillis = System.currentTimeMillis() / 1000;
                    if (jWhen > 0) {
                        str = ", retry after " + jWhen + " which is " + (jWhen - jCurrentTimeMillis) + "s from now";
                    } else {
                        str = "";
                    }
                    RcsClient.p("constellation: no challenge, reason " + iVi + " " + str2 + ", verifier it would have used " + iVi2 + str);
                    return jWhen;
                }
                pbr.skip();
            }
            RcsClient.p("constellation: the record carries no reason record");
        } catch (IOException e) {
            RcsClient.p("constellation: the reason record did not decode: " + String.valueOf(e));
        }
        return 0L;
    }

    /**
     * Reads the retry-after time from a reason record.
     * @param bArr the reason record
     * @return the time in epoch seconds, or 0 when absent
     * @throws IOException when the record doesn't parse
     */
    static long when(byte[] bArr) throws IOException {
        Pbr pbr = new Pbr(bArr);
        while (pbr.more()) {
            pbr.next();
            if (pbr.fld == 1 && pbr.wt == 2) {
                Pbr pbr2 = new Pbr(pbr.blob());
                while (pbr2.more()) {
                    pbr2.next();
                    if (pbr2.fld == 1 && pbr2.wt == 0) {
                        return pbr2.vi();
                    }
                    pbr2.skip();
                }
                return 0L;
            }
            pbr.skip();
        }
        return 0L;
    }

    /**
     * Reads the seconds from a timestamp field.
     * @param bArr the message
     * @param fd   the timestamp field number
     * @return the seconds, or 0 when absent
     * @throws IOException when the message doesn't parse
     */
    static long sec(byte[] bArr, int fd) throws IOException {
        byte[] b4 = desc(bArr, fd);
        if (b4 == null) {
            return 0L;
        }
        Pbr pbr = new Pbr(b4);
        while (pbr.more()) {
            pbr.next();
            if (pbr.fld == 1 && pbr.wt == 0) {
                return pbr.vi();
            }
            pbr.skip();
        }
        return 0L;
    }

    /**
     * Gets the token for the verified number.
     * @return the token, or null when the server has no verified number / no token for it
     * @throws IOException when the call fails / the answer lists more than 1 number / the number doesn't match the line
     */
    String tok() throws IOException {
        long jCurrentTimeMillis = System.currentTimeMillis();
        long j = jCurrentTimeMillis / 1000;
        long j2 = (jCurrentTimeMillis % 1000) * 1000000;
        Pbw pbw = new Pbw();
        pbw.num(1, j);
        pbw.num(2, j2);
        Pbw pbw2 = new Pbw();
        pbw2.str(1, this.c.iid);
        pbw2.raw(2, this.c.sign(this.c.iid + ":" + j + ":" + j2));
        pbw2.sub(SDONE, pbw);
        Pbw pbw3 = new Pbw();
        pbw3.str(1, BCRT);
        pbw3.str(2, "com.google.android.apps.messaging");
        pbw3.str(SDONE, Dg.hash(this.sid + "." + this.t.imsi));
        Pbw pbw4 = new Pbw();
        pbw4.str(1, UUID.randomUUID().toString());
        pbw4.sub(2, pbw2);
        pbw4.sub(4, pbw3);
        byte[] bArrCall = call(SVN, "GetVerifiedPhoneNumbers", pbw4.out());
        RcsClient.blk("verified numbers, hex", Sip.hex(bArrCall));
        Pbr pbr = new Pbr(bArrCall);
        List<String[]> nums = new ArrayList<>();
        while (pbr.more()) {
            pbr.next();
            if (pbr.fld == 2 && pbr.wt == 2) {
                Pbr pbr2 = new Pbr(pbr.blob());
                String str = null;
                String str2 = null;
                while (pbr2.more()) {
                    pbr2.next();
                    if (pbr2.fld == 1 && pbr2.wt == 2) {
                        str = new String(pbr2.blob(), StandardCharsets.UTF_8);
                    } else if (pbr2.fld == SDONE && pbr2.wt == 2) {
                        str2 = new String(pbr2.blob(), StandardCharsets.UTF_8);
                    } else {
                        pbr2.skip();
                    }
                }
                RcsClient.p("constellation: number " + str + ", token " + (str2 == null ? 0 : str2.length()) + " chars");
                nums.add(new String[]{str, str2});
            } else {
                pbr.skip();
            }
        }
        if (nums.isEmpty()) {
            return null;
        }
        if (nums.size() != 1) {
            RcsClient.p("constellation: GetVerifiedPhoneNumbers listed " + nums.size() + " numbers for " + this.t.msis + ", refusing the answer (Bugle's elqt expects 1 verification)");
            throw new IOException("the GetVerifiedPhoneNumbers answer has an invalid number list");
        }
        String str = nums.get(0)[0];
        String str2 = nums.get(0)[1];
        if (this.t.msis.isEmpty()) {
            RcsClient.p("constellation: the line number is unknown, so the verified number " + str + " has nothing to match");
        } else if (str == null || !PhoneNumberUtils.compare(this.ctx, str, this.t.msis)) {
            RcsClient.p("constellation: the verified number " + str + " doesn't match the line " + this.t.msis + ", refusing the answer");
            throw new IOException("the GetVerifiedPhoneNumbers answer has an invalid number");
        }
        if (str2 == null || str2.isEmpty()) {
            return null;
        }
        stk(str2);
        return str2;
    }

    /**
     * Builds the seed for a Sync call (IMSI, number, slot, and capabilities).
     * @return the seed bytes
     */
    byte[] seed() {
        Pbw pbw = new Pbw();
        pbw.str(1, this.t.imsi);
        if (!this.t.msis.isEmpty()) {
            pbw.str(2, this.t.msis);
        }
        Pbw pbw2 = new Pbw();
        int slotIndex = SubscriptionManager.getSlotIndex(this.t.sid);
        if (slotIndex != 0) {
            pbw2.num(1, slotIndex);
        }
        pbw2.num(2, this.t.sid);
        Pbw pbw3 = new Pbw();
        pbw3.sub(1, pbw);
        pbw3.sub(4, pbw2);
        Pbw pbw4 = new Pbw();
        pbw4.sub(1, pbw3);
        Pbw pbw5 = new Pbw();
        if (!RcsClient.CAPS.isEmpty()) {
            Pbw pbwCap = new Pbw();
            for (String strCap : RcsClient.CAPS.split(",")) {
                pbwCap.vi(Long.parseLong(strCap.trim()));
            }
            pbw5.raw(1, pbwCap.out());
            RcsClient.p("constellation: declaring verifier capabilities " + RcsClient.CAPS);
        }
        pbw5.sub(2, new Pbw());
        Pbw pbw6 = new Pbw();
        pbw6.sub(1, pbw4);
        pbw6.num(2, 1L);
        pbw6.sub(5, this.sv.bld());
        if (this.pol != null) {
            for (String[] p4 : prm()) {
                pbw6.sub(6, kv(p4));
            }
        }
        pbw6.sub(TAPI, pbw5);
        if (this.pol != null) {
            pbw6.sub(8, plc(true));
        }
        return pbw6.out();
    }

    /**
     * Lists the RCS params Bugle hands GMS w/ a UPI verifyPhoneNumber call (bs7/elqt.smali 1840-1963), plus the calling_api GMS adds (gms smali7/bsef.smali 937-943).
     * @return the key/value pairs
     */
    List<String[]> prm() {
        List<String[]> l4 = new ArrayList<>();
        l4.add(new String[]{"session_id", this.sid});
        l4.add(new String[]{"required_consumer_consent", "RCS"});
        if (this.um == 4 || (this.um == 3 && !this.tos)) {
            l4.add(new String[]{"one_time_verification", "True"});
        }
        l4.add(new String[]{"consent_type", "RCS_DEFAULT_ON_LEGAL_FYI_IN_SETTINGS"});
        if (this.um != 3) {
            l4.add(new String[]{"IMSI", this.t.imsi});
        }
        l4.add(new String[]{"calling_api", "verifyPhoneNumber"});
        return l4;
    }

    /**
     * Builds a key/value param message (jtav).
     * @param p4 the key and the value
     * @return the message
     */
    static Pbw kv(String[] p4) {
        Pbw pbw = new Pbw();
        pbw.str(1, p4[0]);
        pbw.str(2, p4[1]);
        return pbw;
    }

    /**
     * Builds the policy message (jtbp) GMS puts on a GetConsent and on the Sync record.
     * @param fl true for the record form w/ the id token request and the IMSI request, false for the GetConsent form
     * @return the message
     */
    Pbw plc(boolean fl) {
        Pbw pbw = new Pbw();
        pbw.str(1, this.pol);
        if (fl) {
            Pbw pbw2 = new Pbw();
            pbw2.str(1, BCRT);
            pbw2.str(2, Dg.hash(this.sid + "." + this.t.imsi));
            pbw.sub(SDONE, pbw2);
        }
        pbw.str(4, "com.google.android.apps.messaging");
        if (fl && this.um == 3) {
            Pbw pbw3 = new Pbw();
            pbw3.str(1, this.t.imsi);
            pbw3.str(2, this.t.msis);
            pbw.sub(5, pbw3);
        }
        return pbw;
    }

    /**
     * Reads the id_token param from a record (gms smali7/bseo.smali 2022-2033).
     * @param bArr the record
     * @return the token, or an empty string when absent
     * @throws IOException when the record doesn't parse
     */
    static String ptok(byte[] bArr) throws IOException {
        Pbr pbr = new Pbr(bArr);
        while (pbr.more()) {
            pbr.next();
            if (pbr.fld == 6 && pbr.wt == 2) {
                Pbr pbr2 = new Pbr(pbr.blob());
                String k4 = "";
                String v4 = "";
                while (pbr2.more()) {
                    pbr2.next();
                    if (pbr2.fld == 1 && pbr2.wt == 2) {
                        k4 = new String(pbr2.blob(), StandardCharsets.UTF_8);
                    } else if (pbr2.fld == 2 && pbr2.wt == 2) {
                        v4 = new String(pbr2.blob(), StandardCharsets.UTF_8);
                    } else {
                        pbr2.skip();
                    }
                }
                if ("id_token".equals(k4)) {
                    return v4;
                }
            } else {
                pbr.skip();
            }
        }
        return "";
    }

    /**
     * Builds a stored key name, suffixed w/ the number when there is one.
     * @param b4 the base key
     * @return the key
     */
    String ck(String b4) {
        return this.t.msis.isEmpty() ? b4 : b4 + ":" + this.t.msis;
    }

    /**
     * Reads the cached token.
     * @return the token, or null when absent/expired
     */
    String ctk() {
        String t4 = this.c.get(ck("cns_tok"));
        String e4 = this.c.get(ck("cns_exp"));
        if ((t4 == null || t4.isEmpty()) && this.t.msis.equals(this.c.get(ck("vmsis")))) {
            String t5 = this.c.get("cns_tok");
            String e5 = this.c.get("cns_exp");
            if (t5 != null && !t5.isEmpty() && e5 != null) {
                this.c.put(ck("cns_tok"), t5);
                this.c.put(ck("cns_exp"), e5);
                RcsClient.p("constellation: moved the unsuffixed token onto the key for "
                        + this.t.msis);
                t4 = t5;
                e4 = e5;
            }
        }
        if (t4 == null || t4.isEmpty() || e4 == null) {
            return null;
        }
        long xp = RcsClient.pl(e4, 0L);
        long nw = System.currentTimeMillis() / 1000L;
        if (xp <= nw + 60) {
            RcsClient.p("constellation: the cached token expired at " + xp + ", now " + nw);
            return null;
        }
        RcsClient.p("constellation: reusing the cached token, " + t4.length() + " chars, " + (xp - nw) + "s left");
        return t4;
    }

    /**
     * Caches a token w/ its expiry, or for {@code TTL} secs when it has no exp claim.
     * @param t4 the token
     */
    void stk(String t4) {
        long xp = jxp(t4);
        if (xp == 0) {
            xp = System.currentTimeMillis() / 1000L + TTL;
            RcsClient.p("constellation: the token carries no exp claim, caching it for " + TTL + " s");
        }
        this.c.put(ck("cns_tok"), t4);
        this.c.put(ck("cns_exp"), Long.toString(xp));
        this.c.put(ck("vsid"), this.sid);
        RcsClient.p("constellation: cached the token, " + t4.length() + " chars, expiry " + xp);
    }

    /**
     * Reads the exp claim from a JWT.
     * @param t4 the token
     * @return the expiry in epoch seconds, or 0 when absent
     */
    static long jxp(String t4) {
        int d1 = t4.indexOf('.');
        int d2 = d1 < 0 ? -1 : t4.indexOf('.', d1 + 1);
        if (d2 < 0) {
            return 0L;
        }
        String pl = new String(Base64.decode(t4.substring(d1 + 1, d2), 11), StandardCharsets.UTF_8);
        int ix = pl.indexOf("\"exp\":");
        if (ix < 0) {
            return 0L;
        }
        int st = ix + 6;
        int en = st;
        while (en < pl.length() && pl.charAt(en) >= '0' && pl.charAt(en) <= '9') {
            en++;
        }
        return en == st ? 0L : Long.parseLong(pl.substring(st, en));
    }

    /**
     * States whether the line's SIM differs from the SIM its stored verification belongs to.
     * @return true when no verification is stored for the line / the IMSI or number changed
     */
    boolean chg() {
        if (this.c.get(ck("vmsis")) == null && this.t.msis.equals(this.c.get("vmsis"))) {
            this.c.put(ck("vimsi"), this.c.get("vimsi"));
            this.c.put(ck("vmsis"), this.t.msis);
            this.c.put(ck("vsid"), this.c.get("vsid"));
        }
        String str = this.c.get(ck("vimsi"));
        String str2 = this.c.get(ck("vmsis"));
        return str == null || !str.equals(this.t.imsi) || str2 == null || !str2.equals(this.t.msis);
    }

    /**
     * Reads the session id that minted the cached token.
     * @return the stored session id, or null when the store has none
     */
    String vsid() {
        return this.c.get(ck("vsid"));
    }

    /** Stores the line's IMSI, number, and session as verified. */
    void mark() {
        this.c.put(ck("vimsi"), this.t.imsi);
        this.c.put(ck("vmsis"), this.t.msis);
        this.c.put(ck("vsid"), this.sid);
    }

    /**
     * Builds the device header message.
     * @param i the client type
     * @return the message
     */
    Pbw hveh(int i) {
        Pbw pbw = new Pbw();
        pbw.str(1, this.c.iid);
        pbw.num(4, this.c.aid);
        Pbw pbw2 = new Pbw();
        pbw2.sub(1, pbw);
        pbw2.raw(2, this.c.spki);
        pbw2.str(SDONE, Cid.loc());
        pbw2.num(4, 264032L);
        pbw2.str(5, "26.40.32 (260400-995630914)");
        pbw2.num(6, this.t.sdkInt());
        pbw2.sub(8, new Pbw());
        pbw2.num(TCON, this.sv.mgd());
        pbw2.sub(13, this.sv.cid());
        Iterator<Pbw> it = this.sv.net().iterator();
        while (it.hasNext()) {
            pbw2.sub(14, it.next());
        }
        pbw2.str(15, this.t.bf("MODEL", Cid.nz(Build.MODEL)));
        pbw2.str(16, this.t.bf("MANUFACTURER", Cid.nz(Build.MANUFACTURER)));
        pbw2.str(21, this.t.bf("FINGERPRINT", Cid.nz(Build.FINGERPRINT)));
        Pbw pbw3 = new Pbw();
        pbw3.num(1, i);
        Pbw pbw4 = new Pbw();
        pbw4.sub(1, pbw2);
        pbw4.str(SDONE, this.sid);
        pbw4.sub(4, pbw3);
        return pbw4;
    }

    /**
     * Posts an RPC call.
     * @param str  the service
     * @param str2 the method
     * @param bArr the request body
     * @return the response body
     * @throws IOException when the status isn't 200
     */
    byte[] call(String str, String str2, byte[] bArr) throws IOException {
        long t0 = System.currentTimeMillis();
        RcsClient.blk("constellation " + str2 + " request, " + bArr.length + "B", Mls.hx(bArr));
        Http.Rsp rspPost = this.h.post(RPC + str + "/" + str2,
                Http.gh(KEY, "com.google.android.gms", CERT), bArr, "application/x-protobuf");
        RcsClient.p("constellation: " + str2 + " -> " + rspPost.code + " " + rspPost.body.length + "B in " + (System.currentTimeMillis() - t0) + " ms");
        RcsClient.blk("constellation " + str2 + " answer", rspPost.head() + Mls.hx(rspPost.body));
        if (rspPost.code != 200) {
            this.lc = code(rspPost.body);
            throw new IOException(str2 + " answered " + rspPost.code + " " + stat(rspPost.body));
        }
        this.lc = 0;
        return rspPost.body;
    }

    /**
     * Reads the sync schedule from a Sync answer and logs it.
     * @param bArr the answer
     * @return the seconds the server wants before the next Sync, or 0 when the answer carries none
     */
    static long dead(byte[] bArr) {
        try {
            Pbr pbr = new Pbr(bArr);
            while (pbr.more()) {
                pbr.next();
                if (pbr.fld == 2 && pbr.wt == 2) {
                    Pbr pbr2 = new Pbr(pbr.blob());
                    long[] jArrTs = new long[2];
                    while (pbr2.more()) {
                        pbr2.next();
                        if (pbr2.wt == 2) {
                            Pbr pbr3 = new Pbr(pbr2.blob());
                            long jVi = 0;
                            while (pbr3.more()) {
                                pbr3.next();
                                if (pbr3.fld == 1 && pbr3.wt == 0) {
                                    jVi = pbr3.vi();
                                } else {
                                    pbr3.skip();
                                }
                            }
                            if (pbr2.fld == 1 || pbr2.fld == 2) {
                                jArrTs[pbr2.fld - 1] = jVi;
                            }
                            RcsClient.p("constellation: sync timestamp " + pbr2.fld + " at " + jVi);
                        } else {
                            pbr2.skip();
                        }
                    }
                    long jGap = jArrTs[0] - jArrTs[1];
                    RcsClient.p("constellation: the server wants the next sync in " + jGap
                            + " s. GMS reads the pair as a gap, not as two deadlines (bsea.k 12508-12621, btap.b 126-163)");
                    return jGap > 0 ? jGap : 0L;
                }
                pbr.skip();
            }
        } catch (IOException e) {
            RcsClient.p("constellation: deadline did not decode: " + String.valueOf(e));
        }
        return 0L;
    }

    /**
     * Reads the record from a Sync answer.
     * @param bArr the answer
     * @return the record, or null when absent
     * @throws IOException when the answer doesn't parse
     */
    static byte[] pick(byte[] bArr) throws IOException {
        Pbr pbr = new Pbr(bArr);
        byte[] bArr2 = null;
        while (pbr.more()) {
            pbr.next();
            if (pbr.fld == 1 && pbr.wt == 2) {
                Pbr pbr2 = new Pbr(pbr.blob());
                byte[] bArrBlob = null;
                while (pbr2.more()) {
                    pbr2.next();
                    if (pbr2.fld == 1 && pbr2.wt == 2) {
                        bArrBlob = pbr2.blob();
                    } else if (pbr2.fld == 2 && pbr2.wt == 2) {
                        Pbr pbr3 = new Pbr(pbr2.blob());
                        String str = "";
                        long jVi = 0;
                        while (pbr3.more()) {
                            pbr3.next();
                            if (pbr3.fld == 1 && pbr3.wt == 0) {
                                jVi = pbr3.vi();
                            } else if (pbr3.fld == SDONE && pbr3.wt == 2) {
                                str = new String(pbr3.blob(), StandardCharsets.UTF_8);
                            } else {
                                pbr3.skip();
                            }
                        }
                        if (jVi != 0) {
                            RcsClient.p("constellation: the server attached code " + jVi + " to the record: " + str);
                        }
                    } else {
                        pbr2.skip();
                    }
                }
                if (bArrBlob != null && bArr2 == null) {
                    bArr2 = bArrBlob;
                }
            } else {
                pbr.skip();
            }
        }
        return bArr2;
    }

    /**
     * Reads the state from a record.
     * @param bArr the record
     * @return the state, or 0 when absent
     * @throws IOException when the record doesn't parse
     */
    static int state(byte[] bArr) throws IOException {
        Pbr pbr = new Pbr(bArr);
        while (pbr.more()) {
            pbr.next();
            if (pbr.fld == 2 && pbr.wt == 0) {
                return (int) pbr.vi();
            }
            pbr.skip();
        }
        return 0;
    }

    /**
     * Reads the instruction from a record.
     * @param bArr the record
     * @return the instruction, or null when absent
     * @throws IOException when the record doesn't parse
     */
    static byte[] instr(byte[] bArr) throws IOException {
        Pbr pbr = new Pbr(bArr);
        while (pbr.more()) {
            pbr.next();
            if (pbr.fld == 4 && pbr.wt == 2) {
                Pbr pbr2 = new Pbr(pbr.blob());
                while (pbr2.more()) {
                    pbr2.next();
                    if (pbr2.fld == 2 && pbr2.wt == 2) {
                        return pbr2.blob();
                    }
                    pbr2.skip();
                }
                return null;
            }
            pbr.skip();
        }
        return null;
    }

    /**
     * Reads the verifier type from an instruction.
     * @param bArr the instruction
     * @return the type, or 0 when absent
     * @throws IOException when the instruction doesn't parse
     */
    static int vtype(byte[] bArr) throws IOException {
        Pbr pbr = new Pbr(bArr);
        while (pbr.more()) {
            pbr.next();
            if (pbr.fld == 2 && pbr.wt == 0) {
                return (int) pbr.vi();
            }
            pbr.skip();
        }
        return 0;
    }

    /**
     * Reads the challenge ID from a record.
     * @param bArr the record
     * @return the ID, or an empty string when absent
     * @throws IOException when the record doesn't parse
     */
    static String cid(byte[] bArr) throws IOException {
        byte[] bArrInstr = instr(bArr);
        if (bArrInstr == null) {
            return "";
        }
        Pbr pbr = new Pbr(bArrInstr);
        while (pbr.more()) {
            pbr.next();
            if (pbr.fld == 1 && pbr.wt == 2) {
                Pbr pbr2 = new Pbr(pbr.blob());
                while (pbr2.more()) {
                    pbr2.next();
                    if (pbr2.fld == 1 && pbr2.wt == 2) {
                        return new String(pbr2.blob(), StandardCharsets.UTF_8);
                    }
                    pbr2.skip();
                }
                return "";
            }
            pbr.skip();
        }
        return "";
    }

    /**
     * Reads the retry intervals from an instruction.
     * @param bArr the instruction
     * @return the intervals, empty when absent
     * @throws IOException when the instruction doesn't parse
     */
    static long[] ivs(byte[] bArr) throws IOException {
        String str;
        Pbr pbr = new Pbr(bArr);
        while (true) {
            str = null;
            if (!pbr.more()) {
                break;
            }
            pbr.next();
            if (pbr.fld == SDONE && pbr.wt == 2) {
                Pbr pbr2 = new Pbr(pbr.blob());
                while (pbr2.more()) {
                    pbr2.next();
                    if (pbr2.fld == 5 && pbr2.wt == 2) {
                        str = new String(pbr2.blob(), StandardCharsets.UTF_8);
                    } else {
                        pbr2.skip();
                    }
                }
                break;
            }
            pbr.skip();
        }
        if (str == null || str.isEmpty()) {
            return new long[0];
        }
        String[] strArrSplit = str.split(",");
        long[] jArr = new long[strArrSplit.length];
        for (int i = 0; i < strArrSplit.length; i++) {
            jArr[i] = Long.parseLong(strArrSplit[i].trim());
        }
        return jArr;
    }

    /**
     * Reads the token from a verified record.
     * @param bArr the record
     * @return the token, or an empty string when absent
     * @throws IOException when the record doesn't parse
     */
    static String vtok(byte[] bArr) throws IOException {
        Pbr pbr = new Pbr(bArr);
        while (pbr.more()) {
            pbr.next();
            if (pbr.fld == SDONE && pbr.wt == 2) {
                Pbr pbr2 = new Pbr(pbr.blob());
                while (pbr2.more()) {
                    pbr2.next();
                    if (pbr2.fld == 1 && pbr2.wt == 2) {
                        return new String(pbr2.blob(), StandardCharsets.UTF_8);
                    }
                    pbr2.skip();
                }
                return "";
            }
            pbr.skip();
        }
        return "";
    }

    /**
     * Sends the outbound SMS an instruction asks for and plops it into the Outbox of a code chat.
     * @param bArr the instruction
     * @throws IOException           when the descriptor is missing / names no destination or body / has an empty data port body / there is no SMS service
     * @throws IllegalStateException when the provider refuses the Outbox row
     * @throws RuntimeException      when the SMS service refuses the send (the row then reads failed)
     */
    void mo(byte[] bArr) throws IOException {
        byte[] bArrDesc = desc(bArr, SDONE);
        if (bArrDesc == null) {
            throw new IOException("the instruction carries no outbound descriptor");
        }
        String strDest = null;
        String strBody = null;
        String strAlt = null;
        int iPort = -1;
        Pbr pbr = new Pbr(bArrDesc);
        while (pbr.more()) {
            pbr.next();
            if (pbr.fld == 1 && pbr.wt == 2) {
                strDest = new String(pbr.blob(), StandardCharsets.UTF_8);
            } else if (pbr.fld == 4 && pbr.wt == 2) {
                strBody = new String(pbr.blob(), StandardCharsets.UTF_8);
            } else if (pbr.fld == 6 && pbr.wt == 2) {
                strAlt = new String(pbr.blob(), StandardCharsets.UTF_8);
            } else if (pbr.fld == SDONE && pbr.wt == 2) {
                Pbr pbr2 = new Pbr(pbr.blob());
                while (pbr2.more()) {
                    pbr2.next();
                    if (pbr2.fld == 1 && pbr2.wt == 0) {
                        iPort = (int) pbr2.vi();
                    } else {
                        pbr2.skip();
                    }
                }
            } else {
                pbr.skip();
            }
        }
        if (strDest == null || strDest.isEmpty()) {
            throw new IOException("the outbound descriptor names no destination");
        }
        if (strBody == null) {
            strBody = "";
        }
        boolean zAlt = strAlt != null && !strAlt.isEmpty();
        if (strBody.isEmpty() && !zAlt) {
            throw new IOException("the outbound descriptor carries no body");
        }
        if (iPort >= 0 && strBody.isEmpty()) {
            throw new IOException("the outbound descriptor has an invalid data port body");
        }
        String strSend = zAlt ? strAlt : strBody;
        RcsClient.p("constellation: sending to " + strDest + (iPort >= 0 ? " port " + iPort : "") + ", body " + strSend.length() + " chars" + (zAlt ? ", the copy the server marked no-persist" : ""));
        RcsClient.blk("outbound sms body", strSend);
        SmsManager smsManager = Tel.smgr(this.ctx, this.t.sid);
        Db d4 = Db.one(this.ctx);
        long th = d4.tid(strDest, 0);
        if (this.t.sid >= 0) d4.ssb(th, this.t.sid);
        long nw4 = System.currentTimeMillis();
        String k4 = d4.add(th, 1, iPort >= 0 ? strBody : strSend, nw4, Db.WSMS, Db.SSEND, null, null, null, android.provider.Telephony.Sms.MESSAGE_TYPE_OUTBOX, nw4);
        d4.sv("vc:" + th, "1");
        android.app.PendingIntent pi = RcsClient.Srx.spi(this.ctx, RcsClient.Srx.SNT, k4, 0, th);
        this.mtg = k4;
        this.mr = new int[3];
        d4.sv("sp:" + k4, "1," + android.app.Activity.RESULT_OK + ",-1");
        boolean ok = false;
        try {
            if (iPort >= 0) {
                smsManager.sendDataMessage(strDest, null, (short) iPort, strBody.getBytes(StandardCharsets.UTF_8), pi, null);
            } else {
                smsManager.sendTextMessage(strDest, null, strSend, pi, null);
            }
            ok = true;
        } finally {
            if (!ok) {
                d4.del("sp:" + k4);
                d4.sfin(k4, false, -1);
            }
        }
        RcsClient.p("constellation: " + k4 + " handed to the sms service, waiting on the sent result");
    }

    /**
     * Hands the sent result of an MO challenge SMS to the run that sent it.
     * @param tag the row key of the SMS
     * @param rc  the result code, {@code Activity.RESULT_OK} / a {@code SmsManager} RESULT_ value
     * @param ec  the radio error code, -1 when the radio gave none
     */
    static void mres(String tag, int rc, int ec) {
        for (Cns cn : MTQ) {
            if (!tag.equals(cn.mtg)) {
                continue;
            }
            cn.mr = new int[]{rc == android.app.Activity.RESULT_OK ? 1 : 2, rc, ec};
            RcsClient.p("constellation: mo sms " + tag + " for " + cn.t.msis + " got result code " + rc + ", error code " + ec);
        }
    }

    /**
     * Reads the status code from an error body.
     * @param bArr the body
     * @return the code, or 0 when absent/undecodable
     */
    static int code(byte[] bArr) {
        try {
            Pbr pbr = new Pbr(bArr);
            while (pbr.more()) {
                pbr.next();
                if (pbr.fld == 1 && pbr.wt == 0) {
                    return (int) pbr.vi();
                }
                pbr.skip();
            }
            return 0;
        } catch (IOException e) {
            RcsClient.p("constellation: status body did not decode: " + String.valueOf(e));
            return 0;
        }
    }

    /**
     * Describes an error body as text.
     * @param bArr the body
     * @return the code and message, or the byte count when it doesn't decode
     */
    static String stat(byte[] bArr) {
        try {
            Pbr pbr = new Pbr(bArr);
            String str = "";
            long jVi = 0;
            while (pbr.more()) {
                pbr.next();
                if (pbr.fld == 1 && pbr.wt == 0) {
                    jVi = pbr.vi();
                } else if (pbr.fld == 2 && pbr.wt == 2) {
                    str = new String(pbr.blob(), StandardCharsets.UTF_8);
                } else {
                    pbr.skip();
                }
            }
            return "code " + jVi + " " + str;
        } catch (IOException e) {
            return bArr.length + " undecodable bytes: " + String.valueOf(e);
        }
    }

    /**
     * Sleeps, and re-sets the interrupt flag when interrupted.
     * @param j the time in ms
     * @throws InterruptedIOException when the thread gets interrupted
     */
    static void sleep(long j) throws InterruptedIOException {
        try {
            Thread.sleep(j);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            InterruptedIOException x4 = new InterruptedIOException("error sleeping: interrupted");
            x4.initCause(e);
            throw x4;
        }
    }
}
