// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 oddbyte
package dev.oddbyte.jivingjibe;

import android.content.Context;
import android.content.SharedPreferences;
import android.os.Build;
import android.telephony.SmsManager;
import android.telephony.SubscriptionManager;
import android.telephony.TelephonyManager;
import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Random;

/**
 * Device and SIM identity for one subscription, w/ spoofed device ids when the cloak is on.
 * @param cx any context
 * @param sb the subscription id
 */
final class Tel {
    static final String ICCN = "iccn:";
    final String gid;
    final String imei;
    final String imsi;
    final String mnc;
    final String msis;
    final String pkg;
    final int sid;
    private final SharedPreferences sp4;
    private final TelephonyManager tm;

    /** Selects a transport line without reading hardware identifiers or enrolling it. */
    Tel(Context cx, int sb) {
        this.pkg = cx.getPackageName(); this.sid = sb;
        this.sp4 = cx.getSharedPreferences("rcsc",0);
        mig(this.sp4);
        mig2(this.sp4);
        this.tm = cx.getSystemService(TelephonyManager.class).createForSubscriptionId(sb);
        this.msis = line(cx, cx.getSystemService(SubscriptionManager.class), tm, sb);
        this.gid = ""; this.imei = ""; this.imsi = ""; this.mnc = "";
    }

    /**
     * Reads the identity of a subscription.
     * @param context any context
     * @param str     the subscription id as text / null for the default subscription
     * @throws IllegalStateException when the device has no telephony service
     */
    Tel(Context context, String str) {
        String strNz;
        String strImei;
        String strNz2;
        String strGid;
        this.pkg = context.getPackageName();
        this.sp4 = context.getSharedPreferences("rcsc", 0);
        mig(this.sp4);
        mig2(this.sp4);
        TelephonyManager telephonyManager = (TelephonyManager) context.getSystemService(TelephonyManager.class);
        if (telephonyManager == null) {
            throw new IllegalStateException("no telephony service");
        }
        SubscriptionManager subscriptionManager = (SubscriptionManager) context.getSystemService(SubscriptionManager.class);
        int i = str != null ? Integer.parseInt(str.trim()) : SubscriptionManager.getDefaultSubscriptionId();
        this.sid = i;
        this.tm = telephonyManager.createForSubscriptionId(i);
        try {
            strNz = nz(this.tm.getSubscriberId());
        } catch (SecurityException e) {
            RcsClient.p("  imsi refused: " + e.getMessage());
            strNz = "";
        }
        this.imsi = (RcsClient.IMSI == null || RcsClient.IMSI.isEmpty()) ? strNz : RcsClient.IMSI;
        String strNz3 = line(context, subscriptionManager, this.tm, this.sid);
        this.msis = strNz3;
        try {
            int iSlot = SubscriptionManager.getSlotIndex(this.sid);
            strImei = imei(context, nz(iSlot >= 0 ? this.tm.getImei(iSlot) : this.tm.getImei()), strNz3);
        } catch (SecurityException e2) {
            RcsClient.p("  imei refused: " + e2.getMessage());
            strImei = "";
        }
        this.imei = strImei;
        try {
            strNz2 = nz(this.tm.getSimOperator());
        } catch (SecurityException e3) {
            RcsClient.p("  mccmnc refused: " + e3.getMessage());
            strNz2 = "";
        }
        this.mnc = (RcsClient.PLMN == null || RcsClient.PLMN.isEmpty()) ? strNz2 : RcsClient.PLMN;
        try {
            strGid = nz(this.tm.getGroupIdLevel1());
        } catch (SecurityException e5) {
            RcsClient.p("  gid1 refused: " + e5.getMessage());
            strGid = "";
        }
        this.gid = strGid;
    }

    /**
     * Reads a phone number source, reporting a refusal so the later sources still run (the platform throws without a READ_PHONE_NUMBERS grant).
     *
     * @param sm the subscription service
     * @param id the subscription id
     * @param sr the source, 3 for the ims source / 0 for any source
     * @return the number / an empty string when the source refuses or has none
     */
    @SuppressWarnings("deprecation")
    private static String pnum(SubscriptionManager sm, int id, int sr) {
        try {
            if (Build.VERSION.SDK_INT < 33) {
                android.telephony.SubscriptionInfo si = sr == 0 ? sm.getActiveSubscriptionInfo(id) : null;
                return si == null ? "" : nz(si.getNumber());
            }
            return nz(sr == 0 ? sm.getPhoneNumber(id) : sm.getPhoneNumber(id, sr));
        } catch (SecurityException e4) {
            RcsClient.p("  msisdn source " + sr + " refused: " + e4.getMessage());
            return "";
        }
    }

    /**
     * Reads the SIM's own number the way Bugle's BugleSimStateTracker does (bs3/dqqg.smali {@code w}), w/o the stored fallback.
     *
     * @param cx any context
     * @return the number / an empty string when no live source has one
     */
    @SuppressWarnings("deprecation")
    String simn(Context cx) {
        SubscriptionManager sm = cx.getSystemService(SubscriptionManager.class);
        String n4 = "";
        if (Build.VERSION.SDK_INT >= 33 && sm != null) {
            n4 = pnum(sm, this.sid, 0);
        }
        if (n4.isEmpty()) {
            try {
                n4 = nz(this.tm.getLine1Number());
            } catch (SecurityException e4) {
                RcsClient.p("  line1 number refused: " + e4.getMessage());
            }
        }
        if (n4.isEmpty() && sm != null) {
            try {
                android.telephony.SubscriptionInfo si = sm.getActiveSubscriptionInfo(this.sid);
                n4 = si == null ? "" : nz(si.getNumber());
            } catch (SecurityException e4) {
                RcsClient.p("  subscription info number refused: " + e4.getMessage());
            }
        }
        return n4;
    }

    /**
     * Reads the number of a subscription and keeps the last number each source gave (the ims source answers while the line holds an IMS registration, see SubscriptionManagerService.getPhoneNumberFromSourceInternal, so the stored number stands in).
     *
     * @param cx any context, for the stored numbers
     * @param sm the subscription service / null
     * @param tm the telephony service of that subscription
     * @param sb the subscription id
     * @return the number / an empty string when no source and no stored value has one
     */
    static String line(Context cx, SubscriptionManager sm, TelephonyManager tm, int sb) {
        String ms = sm == null ? "" : pnum(sm, sb, 3);
        if (ms.isEmpty() && sm != null) ms = pnum(sm, sb, 0);
        if (ms.isEmpty()) {
            try {
                ms = nz(tm.getLine1Number());
            } catch (SecurityException ex) {
                RcsClient.p("line number unavailable: " + ex.getMessage());
            }
        }
        SharedPreferences sp = cx.getSharedPreferences("rcsc", 0);
        int sl = SubscriptionManager.getSlotIndex(sb);
        if (sl >= 0 && sp.getInt("slot:" + sb, -1) != sl) sp.edit().putInt("slot:" + sb, sl).apply();
        String ky = "msis:" + sb;
        if (!ms.isEmpty()) {
            if (!ms.equals(sp.getString(ky, ""))) sp.edit().putString(ky, ms).commit();
            return ms;
        }
        ms = nz(sp.getString(ky, ""));
        RcsClient.p("line " + sb + ": no source gave a number, stored number " + (ms.isEmpty() ? "absent" : ms));
        return ms;
    }

    /**
     * Swaps a removed SIM for the SIM that took its place.
     * @param cx any context
     * @param sb the stored subscription id / -1
     * @return the active SIM in the old slot, else the newest active SIM, else {@code sb} when no SIM is active
     */
    static int swap(Context cx, int sb) {
        if (sb < 0) return sb;
        SubscriptionManager sm = cx.getSystemService(SubscriptionManager.class);
        if (sm.getActiveSubscriptionInfo(sb) != null) return sb;
        java.util.List<android.telephony.SubscriptionInfo> ls = sm.getActiveSubscriptionInfoList();
        if (ls == null || ls.isEmpty()) return sb;
        int sl = cx.getSharedPreferences("rcsc", 0).getInt("slot:" + sb, -1);
        int nw = -1;
        for (android.telephony.SubscriptionInfo in : ls) {
            if (sl >= 0 && in.getSimSlotIndex() == sl) {
                nw = in.getSubscriptionId();
                break;
            }
            nw = Math.max(nw, in.getSubscriptionId());
        }
        RcsClient.p("line " + sb + " is gone, using line " + nw);
        return nw;
    }

    /**
     * Reads the app default SIM, and swaps a removed SIM for the SIM that took its place.
     * @param cx any context
     * @return the subscription id / -1 when the app follows the phone default
     */
    static int dsub(Context cx) {
        SharedPreferences sp = cx.getSharedPreferences("rcsc", 0);
        String s4 = sp.getString("sub", "");
        if (s4.isEmpty()) return -1;
        int sb = RcsClient.pi(s4, -1), nw = swap(cx, sb);
        if (nw != sb) sp.edit().putString("sub", Integer.toString(nw)).apply();
        return nw;
    }

    /**
     * Gets the SmsManager for a SIM.
     * @param cx  any context
     * @param sid the subscription id, or -1 for the phone default
     * @return the manager
     * @throws IOException when the phone has no sms service
     */
    @SuppressWarnings("deprecation")
    static SmsManager smgr(Context cx, int sid) throws IOException {
        if (Build.VERSION.SDK_INT < 31) return sid >= 0 ? SmsManager.getSmsManagerForSubscriptionId(sid) : SmsManager.getDefault();
        SmsManager sm = cx.getSystemService(SmsManager.class);
        if (sm == null) throw new IOException("no sms service");
        return sid >= 0 ? sm.createForSubscriptionId(sid) : sm;
    }

    /**
     * Maps null to an empty string.
     * @param str the input
     * @return the input / an empty string for null
     */
    private static String nz(String str) {
        return str == null ? "" : str;
    }

    /**
     * Holds the device identity the spoof reports.
     */
    private static final class Fam {
        final Map<String, String> m = new LinkedHashMap<>();
        /**
         * Makes a device family.
         * @param kv the Build field names and values, alternating
         */
        Fam(String... kv) {
            for (int n = 0; n < kv.length; n += 2) {
                this.m.put(kv[n], nz(kv[n + 1]));
            }
        }
    }

    private static final Fam FAM = new Fam(
        "BOARD", Build.BOARD, "BOOTLOADER", Build.BOOTLOADER, "BRAND", Build.BRAND,
        "CPU_ABI", Build.CPU_ABI, "CPU_ABI2", Build.CPU_ABI2, "DEVICE", Build.DEVICE,
        "DISPLAY", Build.DISPLAY, "FINGERPRINT", Build.FINGERPRINT,
        "HARDWARE", Build.HARDWARE, "HOST", Build.HOST, "ID", Build.ID, "MANUFACTURER", Build.MANUFACTURER,
        "MODEL", Build.MODEL, "PRODUCT", Build.PRODUCT, "RADIO", Build.getRadioVersion(),
        "SUPPORTED_ABIS", String.join(",", Build.SUPPORTED_ABIS), "TAGS", Build.TAGS, "TYPE", Build.TYPE, "USER", Build.USER,
        "VERSION.CODENAME", Build.VERSION.CODENAME, "VERSION.INCREMENTAL", Build.VERSION.INCREMENTAL, "VERSION.RELEASE", Build.VERSION.RELEASE,
        "VERSION.SDK", Build.VERSION.SDK, "VERSION.SDK_INT", String.valueOf(Build.VERSION.SDK_INT), "TIME", String.valueOf(Build.TIME));

    /**
     * Drops stored device values left over from the old spoof profiles, once per install.
     *
     * @param sp the "rcsc" preferences
     */
    private static synchronized void mig(SharedPreferences sp) {
        if (sp.getBoolean("spf37", false)) {
            return;
        }
        SharedPreferences.Editor ed = sp.edit();
        int n4 = 0;
        for (String k4 : sp.getAll().keySet()) {
            int c4 = k4.indexOf(':');
            String hd = c4 < 0 ? k4 : k4.substring(0, c4);
            boolean dk = "imei".equals(hd) || (c4 > 0 && ("vend".equals(hd) || "modl".equals(hd)
                    || "swv".equals(hd) || FAM.m.containsKey(hd)));
            if (dk) {
                ed.remove(k4);
                n4++;
            }
        }
        ed.putBoolean("spf37", true).commit();
        RcsClient.p("spoof: dropped " + n4 + " stored device values from the old profile");
    }

    /**
     * Drops stored model / sw version values that got saved pre-cut, once per install.
     *
     * @param sp the "rcsc" preferences
     */
    private static synchronized void mig2(SharedPreferences sp) {
        if (sp.getBoolean("spf38", false)) {
            return;
        }
        SharedPreferences.Editor ed = sp.edit();
        int n4 = 0;
        for (String k4 : sp.getAll().keySet()) {
            if (k4.startsWith("modl:") || k4.startsWith("swv:")) {
                ed.remove(k4);
                n4++;
            }
        }
        ed.putBoolean("spf38", true).commit();
        RcsClient.p("spoof: dropped " + n4 + " stored model / sw version values, they get stored whole now");
    }

    /**
     * Reads the account wide spoof switch (default true).
     *
     * @param cx any context
     * @return true when the switch is on
     */
    static boolean spoofOn(Context cx) {
        return cx.getSharedPreferences("rcsc", 0).getBoolean("spoof", true);
    }

    /**
     * Writes the account wide spoof switch.
     *
     * @param cx any context
     * @param on the new switch state
     */
    static void setSpoof(Context cx, boolean on) {
        cx.getSharedPreferences("rcsc", 0).edit().putBoolean("spoof", on).commit();
    }

    /**
     * Reads an android.os.Build value through an optional profile (a null tel returns the real value as is).
     *
     * @param tel the subscription profile / null when none applies
     * @param nm  the android.os.Build field name, for example BOARD / FINGERPRINT
     * @param rv  the real value from the platform
     * @return the real value / the spoofed value when tel isn't null and the switch is on
     */
    static String rd(Tel tel, String nm, String rv) {
        return tel == null ? rv : tel.bf(nm, rv);
    }

    /**
     * Returns an android.os.Build value this subscription reports, real when the spoof switch is off, else the stored profile value (generated on first use).
     *
     * @param nm the android.os.Build field name, for example BOARD / FINGERPRINT
     * @param rv the real value from the platform
     * @return the real / the spoofed value
     */
    String bf(String nm, String rv) {
        if (!cloak(this.sp4, this.msis)) {
            return rv;
        }
        if ("SERIAL".equals(nm)) {
            return seri();
        }
        String ky = nm + ":" + this.msis;
        String ov = this.sp4.getString(ky, null);
        if (ov != null) {
            return ov;
        }
        String pv = FAM.m.get(nm);
        if (pv == null) {
            return rv;
        }
        this.sp4.edit().putString(ky, pv).commit();
        return pv;
    }

    /**
     * Returns Build.VERSION.SDK_INT for this subscription, real or spoofed.
     *
     * @return the real / the spoofed sdk level
     */
    int sdkInt() {
        return Integer.parseInt(bf("VERSION.SDK_INT", String.valueOf(Build.VERSION.SDK_INT)));
    }

    /**
     * Returns the serial number of this msisdn, generating and storing one on first use.
     *
     * @return the serial number
     */
    String seri() {
        return seriGen(this.sp4, this.msis);
    }

    /**
     * Reads or makes the serial number of a msisdn.
     * @param sp the "rcsc" preferences
     * @param ms the msisdn
     * @return the stored serial / a fresh one (11 letters and digits) after it's stored
     */
    private static String seriGen(SharedPreferences sp, String ms) {
        String ky = "SERIAL:" + ms;
        String ov = sp.getString(ky, null);
        if (ov != null) {
            return ov;
        }
        String al = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        Random rd = new Random();
        StringBuilder sb = new StringBuilder();
        for (int n = 0; n < 11; n++) {
            sb.append(al.charAt(rd.nextInt(al.length())));
        }
        String nw = sb.toString();
        sp.edit().putString(ky, nw).commit();
        return nw;
    }

    /**
     * Builds the android.os.Build field map for the dg native side (Dg fills its static config table from it).
     *
     * @return a field name to value map, real values when the spoof switch is off
     */
    Map<String, String> cfgMap() {
        LinkedHashMap<String, String> m = new LinkedHashMap<>();
        m.put("BOARD", bf("BOARD", Build.BOARD));
        m.put("BOOTLOADER", bf("BOOTLOADER", Build.BOOTLOADER));
        m.put("BRAND", bf("BRAND", Build.BRAND));
        m.put("CPU_ABI", bf("CPU_ABI", Build.CPU_ABI));
        m.put("CPU_ABI2", bf("CPU_ABI2", Build.CPU_ABI2));
        m.put("DEVICE", bf("DEVICE", Build.DEVICE));
        m.put("DISPLAY", bf("DISPLAY", Build.DISPLAY));
        m.put("FINGERPRINT", bf("FINGERPRINT", Build.FINGERPRINT));
        m.put("HARDWARE", bf("HARDWARE", Build.HARDWARE));
        m.put("HOST", bf("HOST", Build.HOST));
        m.put("ID", bf("ID", Build.ID));
        m.put("MANUFACTURER", bf("MANUFACTURER", Build.MANUFACTURER));
        m.put("MODEL", bf("MODEL", Build.MODEL));
        m.put("PRODUCT", bf("PRODUCT", Build.PRODUCT));
        m.put("RADIO", bf("RADIO", Build.RADIO));
        m.put("SERIAL", bf("SERIAL", Build.SERIAL));
        m.put("TAGS", bf("TAGS", Build.TAGS));
        m.put("TYPE", bf("TYPE", Build.TYPE));
        m.put("USER", bf("USER", Build.USER));
        m.put("VERSION.CODENAME", bf("VERSION.CODENAME", Build.VERSION.CODENAME));
        m.put("VERSION.INCREMENTAL", bf("VERSION.INCREMENTAL", Build.VERSION.INCREMENTAL));
        m.put("VERSION.RELEASE", bf("VERSION.RELEASE", Build.VERSION.RELEASE));
        m.put("VERSION.SDK_INT", String.valueOf(sdkInt()));
        return m;
    }

    /**
     * Returns the IMEI this subscription reports, the real one / a stored spoof (the Type Allocation Code from the real IMEI, six random digits, and a Luhn check digit).
     *
     * @param cx any context
     * @param r4 the real IMEI / an empty string when the platform refuses it
     * @param ms the msisdn of this subscription / an empty string when none resolved
     * @return the real IMEI when the spoof is off, else the stored / fresh spoof
     */
    static String imei(Context cx, String r4, String ms) {
        SharedPreferences sp = cx.getSharedPreferences("rcsc", 0);
        if (!cloak(sp, ms)) {
            return r4;
        }
        return r4.length() < 8 ? r4 : imeiGen(sp, r4.substring(0, 8), ms);
    }

    /**
     * Reads or makes the spoofed IMEI of a msisdn.
     * @param sp  the "rcsc" preferences
     * @param tac the Type Allocation Code
     * @param ms  the msisdn / an empty string when none resolved
     * @return the stored IMEI / a fresh one after it's stored
     */
    private static String imeiGen(SharedPreferences sp, String tac, String ms) {
        String ky = ms.isEmpty() ? "imei" : "imei:" + ms;
        String ol = sp.getString(ky, null);
        if (ol != null && ol.length() == 15) {
            return ol;
        }
        StringBuilder sb = new StringBuilder(tac);
        Random rd = new Random();
        for (int n4 = 0; n4 < 6; n4++) {
            sb.append((char) (rd.nextInt(10) + 48));
        }
        sb.append(luhn(sb.toString()));
        String nw = sb.toString();
        sp.edit().putString(ky, nw).commit();
        return nw;
    }

    /**
     * Reads the spoof toggle for a msisdn (the cloak argument forces it on, else the per msisdn key, else the account wide switch, all default true).
     *
     * @param sp the "rcsc" preferences
     * @param ms the msisdn / an empty string when none resolved
     * @return true when this subscription must report spoofed device ids
     */
    static boolean cloak(SharedPreferences sp, String ms) {
        if (RcsClient.CLOAK) {
            return true;
        }
        String ky = "cloak:" + ms;
        if (!ms.isEmpty() && sp.contains(ky)) {
            return sp.getBoolean(ky, true);
        }
        return sp.getBoolean("spoof", true);
    }

    /**
     * Returns a device id that isn't the IMEI, the stored override / the real device's value.
     *
     * @param nm the id name, one of "modl", "vend", / "swv"
     * @param rv the real value from the platform
     * @param pv the real device's value for this id
     * @param ln the longest value the server accepts
     * @return the stored value cut to ln characters, real when the spoof is off
     */
    private String dev(String nm, String rv, String pv, int ln) {
        if (!cloak(this.sp4, this.msis)) {
            return cut(rv, ln);
        }
        String ky = nm + ":" + this.msis;
        String ov = this.sp4.getString(ky, null);
        if (ov == null) {
            ov = pv;
            this.sp4.edit().putString(ky, ov).commit();
        }
        return cut(ov, ln);
    }

    /**
     * Cuts a string to a length.
     * @param v  the string
     * @param ln the longest allowed length
     * @return the string, shortened when longer than {@code ln}
     */
    private static String cut(String v, int ln) {
        return v.length() > ln ? v.substring(0, ln) : v;
    }

    /**
     * Calculates a Luhn check digit.
     * @param str the digits without a check digit
     * @return the check digit
     */
    static char luhn(String str) {
        int i = 0;
        int len = str.length();
        for (int i2 = 0; i2 < len; i2++) {
            int iCharAt = str.charAt((str.length() - 1) - i2) - '0';
            if (i2 % 2 == 0 && (iCharAt = iCharAt * 2) > 9) {
                iCharAt -= 9;
            }
            i += iCharAt;
        }
        return (char) (((10 - (i % 10)) % 10) + 48);
    }

    /**
     * Builds the EAP identity of this SIM.
     * @param str the realm
     * @return the identity string
     * @throws IllegalStateException when the operator code is shorter than five digits
     */
    String eapId(String str) {
        int length = this.mnc.length();
        String str2 = this.mnc;
        if (length < 5) {
            throw new IllegalStateException("sim operator too short: " + str2);
        }
        String strSubstring = str2.substring(0, 3);
        String strSubstring2 = this.mnc.substring(3);
        if (strSubstring2.length() == 2) {
            strSubstring2 = "0" + strSubstring2;
        }
        return "0" + this.imsi + "@" + str + ".mnc" + strSubstring2 + ".mcc" + strSubstring + ".3gppnetwork.org";
    }

    /**
     * Runs a SIM authentication.
     * @param i   the auth type
     * @param str the base64 challenge
     * @return the base64 card answer
     * @throws SecurityException when the SIM check appop is off (the line gets flagged as needing it)
     */
    String auth(int i, String str) {
        try {
            return this.tm.getIccAuthentication(2, i, str);
        } catch (SecurityException e4) {
            this.sp4.edit().putBoolean(ICCN + this.msis, true).commit();
            throw e4;
        }
    }

    /**
     * Gets the vendor id.
     * @return the vendor, cut to 4 characters
     */
    String vend() {
        String str = Build.MANUFACTURER;
        if (str == null) {
            str = "goog";
        }
        return dev("vend", str, FAM.m.get("MANUFACTURER"), 4);
    }

    /**
     * Gets the model id.
     * @return the model, cut to 10 characters
     */
    String modl() {
        return modl(10);
    }

    /**
     * Gets the model id.
     * @param ln the longest value the server accepts
     * @return the model, cut to {@code ln} characters
     */
    String modl(int ln) {
        String str = Build.MODEL;
        if (str == null) {
            str = "unknown";
        }
        return dev("modl", str, FAM.m.get("MODEL"), ln);
    }

    /**
     * Gets the software version id.
     * @return the version, cut to 20 characters
     */
    String swv() {
        return swv(20);
    }

    /**
     * Gets the software version id.
     * @param ln the longest value the server accepts
     * @return the version, cut to {@code ln} characters
     */
    String swv(int ln) {
        String str = Build.VERSION.RELEASE;
        if (str == null) {
            str = "0";
        }
        return dev("swv", str, FAM.m.get("VERSION.RELEASE"), ln);
    }
}
