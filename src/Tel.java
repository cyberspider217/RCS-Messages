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
     * Holds a self consistent device identity: a real brand, model, and build, with the Type Allocation Code of that unit's IMEI.
     */
    private static final class Fam {
        final String tac;
        final Map<String, String> m = new LinkedHashMap<>();
        /**
         * Makes a device family.
         * @param tac the Type Allocation Code of the IMEI
         * @param kv  the Build field names and values, alternating
         */
        Fam(String tac, String... kv) {
            this.tac = tac;
            for (int n = 0; n < kv.length; n += 2) {
                this.m.put(kv[n], kv[n + 1]);
            }
        }
    }

    private static final Fam[] FAM = {
        new Fam("35161058",
            "BOARD", "panther", "BOOTLOADER", "cloudripper-14.0-10825040", "BRAND", "google",
            "CPU_ABI", "arm64-v8a", "CPU_ABI2", "", "DEVICE", "panther", "DISPLAY", "UQ1A.231205.015",
            "FINGERPRINT", "google/panther/panther:14/UQ1A.231205.015/11084887:user/release-keys",
            "HARDWARE", "gs201", "HOST", "", "ID", "UQ1A.231205.015", "MANUFACTURER", "Google",
            "MODEL", "Pixel 7", "PRODUCT", "panther", "RADIO", "g5300q-230927-231102-B-11040898",
            "SUPPORTED_ABIS", "arm64-v8a", "TAGS", "release-keys", "TYPE", "user", "USER", "",
            "VERSION.CODENAME", "REL", "VERSION.INCREMENTAL", "11084887", "VERSION.RELEASE", "14",
            "VERSION.SDK", "34", "VERSION.SDK_INT", "34", "TIME", "1701734400"),
        new Fam("35621458",
            "BOARD", "oriole", "BOOTLOADER", "slider-1.2-9152140", "BRAND", "google",
            "CPU_ABI", "arm64-v8a", "CPU_ABI2", "armeabi-v7a", "DEVICE", "oriole",
            "DISPLAY", "TQ1A.221205.011",
            "FINGERPRINT", "google/oriole/oriole:13/TQ1A.221205.011/9244662:user/release-keys",
            "HARDWARE", "gs101", "HOST", "", "ID", "TQ1A.221205.011", "MANUFACTURER", "Google",
            "MODEL", "Pixel 6", "PRODUCT", "oriole", "RADIO", "g5123b-107485-221101-B-9242015",
            "SUPPORTED_ABIS", "arm64-v8a,armeabi-v7a,armeabi", "TAGS", "release-keys", "TYPE", "user",
            "USER", "", "VERSION.CODENAME", "REL", "VERSION.INCREMENTAL", "9244662",
            "VERSION.RELEASE", "13", "VERSION.SDK", "33", "VERSION.SDK_INT", "33", "TIME", "1670198400"),
        new Fam("35607976",
            "BOARD", "exynos2100", "BOOTLOADER", "", "BRAND", "samsung",
            "CPU_ABI", "arm64-v8a", "CPU_ABI2", "armeabi-v7a", "DEVICE", "o1s",
            "DISPLAY", "RP1A.200720.012",
            "FINGERPRINT", "samsung/o1sxxx/o1s:11/RP1A.200720.012/G991BXXU1AUA4:user/release-keys",
            "HARDWARE", "universal2100_r", "HOST", "", "ID", "RP1A.200720.012", "MANUFACTURER", "samsung",
            "MODEL", "SM-G991B", "PRODUCT", "o1sxxx", "RADIO", "",
            "SUPPORTED_ABIS", "arm64-v8a,armeabi-v7a,armeabi", "TAGS", "release-keys", "TYPE", "user",
            "USER", "", "VERSION.CODENAME", "REL", "VERSION.INCREMENTAL", "G991BXXU1AUA4",
            "VERSION.RELEASE", "11", "VERSION.SDK", "30", "VERSION.SDK_INT", "30", "TIME", "1595203200")
    };

    /**
     * Picks the device family of this msisdn (stable per msisdn).
     * @param ms the msisdn
     * @return the device family
     */
    private static Fam fam(String ms) {
        return FAM[Math.floorMod(ms.hashCode(), FAM.length)];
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
     * Returns the stored spoof profile for a msisdn, for settings (generates one on first use, ignores the spoof switch).
     *
     * @param cx any context
     * @param ms the msisdn
     * @return a field name to value map, with IMEI and SERIAL added to the Build fields
     */
    static Map<String, String> profile(Context cx, String ms) {
        SharedPreferences sp = cx.getSharedPreferences("rcsc", 0);
        Fam f = fam(ms);
        LinkedHashMap<String, String> out = new LinkedHashMap<>();
        for (Map.Entry<String, String> e : f.m.entrySet()) {
            String ky = e.getKey() + ":" + ms;
            String ov = sp.getString(ky, null);
            if (ov == null) {
                ov = e.getValue();
                sp.edit().putString(ky, ov).commit();
            }
            out.put(e.getKey(), ov);
        }
        out.put("IMEI", imeiGen(sp, f.tac, ms));
        out.put("SERIAL", seriGen(sp, ms));
        return out;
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
        String pv = fam(this.msis).m.get(nm);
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
     * Returns the IMEI this subscription reports, the real one / a stored spoof (the Type Allocation Code of the msisdn's device family, six random digits, and a Luhn check digit).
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
        return imeiGen(sp, fam(ms).tac, ms);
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
     * Returns a device id that isn't the IMEI, the stored override / a value from the msisdn's device family.
     *
     * @param nm the id name, one of "modl", "vend", / "swv"
     * @param rv the real value from the platform
     * @param pv the chosen family's value for this id
     * @param ln the longest value the server accepts
     * @return the stored value cut to ln characters, real when the spoof is off
     */
    private String dev(String nm, String rv, String pv, int ln) {
        if (!cloak(this.sp4, this.msis)) {
            return cut(rv, ln);
        }
        String ky = nm + ":" + this.msis;
        String ov = this.sp4.getString(ky, null);
        if (ov != null) {
            return cut(ov, ln);
        }
        String nw = cut(pv, ln);
        this.sp4.edit().putString(ky, nw).commit();
        return nw;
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
        return dev("vend", str, fam(this.msis).m.get("MANUFACTURER"), 4);
    }

    /**
     * Gets the model id.
     * @return the model, cut to 10 characters
     */
    String modl() {
        String str = Build.MODEL;
        if (str == null) {
            str = "unknown";
        }
        return dev("modl", str, fam(this.msis).m.get("MODEL"), 10);
    }

    /**
     * Gets the software version id.
     * @return the version, cut to 20 characters
     */
    String swv() {
        String str = Build.VERSION.RELEASE;
        if (str == null) {
            str = "0";
        }
        return dev("swv", str, fam(this.msis).m.get("VERSION.RELEASE"), 20);
    }
}
