// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 oddbyte
package dev.oddbyte.jivingjibe;

import android.app.AppOpsManager;
import android.app.role.RoleManager;
import android.content.Context;
import android.content.SharedPreferences;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.os.Build;
import android.telephony.SubscriptionInfo;
import android.telephony.SubscriptionManager;
import android.telephony.TelephonyManager;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

/** Builds the Advanced info text and the debug dump zip. */
final class Info {
    /** Not instantiable. */
    private Info() {}

    /**
     * Builds the raw info lines for the app and every active SIM.
     * @param cx any context
     * @return the info text
     * @throws IllegalStateException when the platform carries no telephony service
     */
    static String text(Context cx) {
        Context ap = cx.getApplicationContext();
        SharedPreferences sp = ap.getSharedPreferences(Cid.PRF, 0);
        StringBuilder sb = new StringBuilder();
        sb.append("app ").append(ver(ap)).append('\n');
        sb.append("android ").append(Build.VERSION.RELEASE).append(" sdk ").append(Build.VERSION.SDK_INT)
                .append(' ').append(Build.FINGERPRINT).append('\n');
        sb.append("time ").append(System.currentTimeMillis() / 1000L).append('\n');
        sb.append("sms role ").append(ap.getSystemService(RoleManager.class).isRoleHeld(RoleManager.ROLE_SMS)).append('\n');
        sb.append("rcs off ").append(RcsKeep.off(ap)).append('\n');
        sb.append("icc appop ").append(RcsKeep.icc(ap)).append('\n');
        sb.append("dcl memory ").append(Dcl.memoryAllowed(ap)).append(", storage ").append(Dcl.storageAllowed(ap)).append('\n');
        sb.append("default sms sub ").append(SubscriptionManager.getDefaultSmsSubscriptionId())
                .append(", app sub ").append(Tel.dsub(ap)).append('\n');
        List<SubscriptionInfo> ls = ap.getSystemService(SubscriptionManager.class).getActiveSubscriptionInfoList();
        if (ls == null || ls.isEmpty()) {
            sb.append("\nno active SIM\n");
            return sb.toString();
        }
        TelephonyManager tm0 = ap.getSystemService(TelephonyManager.class);
        for (SubscriptionInfo si : ls) {
            int sub = si.getSubscriptionId();
            TelephonyManager tm = tm0.createForSubscriptionId(sub);
            Tel t4 = RcsClient.tsb(ap, sub);
            String ms = t4.msis;
            sb.append("\nsim slot ").append(si.getSimSlotIndex()).append(" sub ").append(sub).append('\n');
            sb.append("  msisdn ").append(ms.isEmpty() ? "unknown" : ms).append('\n');
            sb.append("  sim plmn ").append(tm.getSimOperator()).append('\n');
            sb.append("  network plmn ").append(tm.getNetworkOperator()).append('\n');
            sb.append("  sim state ").append(tm.getSimState()).append(", carrier id ").append(tm.getSimCarrierId()).append('\n');
            sb.append("  status ").append(RcsKeep.status(ap, sub)).append('\n');
            if (ms.isEmpty()) continue;
            for (Map.Entry<String, ?> e4 : new TreeMap<>(sp.getAll()).entrySet()) {
                if (e4.getKey().contains(ms)) {
                    sb.append("  ").append(e4.getKey()).append(' ').append(e4.getValue()).append('\n');
                }
            }
        }
        return sb.toString();
    }

    /**
     * Writes the debug dump zip: info, prefs, perms, logcat, wire dumps, and the app databases.
     * Tokens and keys go in raw.
     * @param cx  any context
     * @param os  the stream the zip goes to, which this closes
     * @param inf the info text
     * @throws IOException when a write / the logcat read fails
     */
    static void dump(Context cx, OutputStream os, String inf) throws IOException {
        Context ap = cx.getApplicationContext();
        try (ZipOutputStream zo = new ZipOutputStream(os)) {
            put(zo, "info.txt", inf);
            put(zo, "perms.txt", perms(ap));
            StringBuilder pb = new StringBuilder();
            for (Map.Entry<String, ?> e4 : new TreeMap<>(ap.getSharedPreferences(Cid.PRF, 0).getAll()).entrySet()) {
                pb.append(e4.getKey()).append(' ').append(e4.getValue()).append('\n');
            }
            put(zo, "prefs.txt", pb.toString());
            Process pr = new ProcessBuilder("logcat", "-d", "-v", "threadtime").redirectErrorStream(true).start();
            zo.putNextEntry(new ZipEntry("logcat.txt"));
            try (InputStream in = pr.getInputStream()) {
                in.transferTo(zo);
            }
            zo.closeEntry();
            File dd = ap.getDataDir();
            for (String nm : new String[]{"files/dumps", "shared_prefs", "databases"}) {
                File[] fs = new File(dd, nm).listFiles();
                if (fs == null) continue;
                for (File f4 : fs) {
                    if (!f4.isFile()) continue;
                    zo.putNextEntry(new ZipEntry(nm + "/" + f4.getName()));
                    Files.copy(f4.toPath(), zo);
                    zo.closeEntry();
                }
            }
        }
    }

    /**
     * Lists every requested perm with its grant state, and the appop behind it.
     * @param cx the app context
     * @return the perm lines
     */
    static String perms(Context cx) {
        StringBuilder sb = new StringBuilder();
        PackageInfo pi;
        try {
            pi = cx.getPackageManager().getPackageInfo(cx.getPackageName(), PackageManager.GET_PERMISSIONS);
        } catch (PackageManager.NameNotFoundException e4) {
            return "error reading the package: " + e4;
        }
        AppOpsManager ao = cx.getSystemService(AppOpsManager.class);
        int uid = android.os.Process.myUid();
        if (pi.requestedPermissions != null) {
            for (int k = 0; k < pi.requestedPermissions.length; k++) {
                String pm = pi.requestedPermissions[k];
                boolean gr = (pi.requestedPermissionsFlags[k] & PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0;
                sb.append(gr ? "granted " : "missing ").append(pm);
                String op = AppOpsManager.permissionToOp(pm);
                if (op != null) sb.append(" op ").append(op).append(' ').append(ao.unsafeCheckOpNoThrow(op, uid, cx.getPackageName()));
                sb.append('\n');
            }
        }
        sb.append("op android:use_icc_auth_with_device_identifier ").append(ao.unsafeCheckOpNoThrow(
                "android:use_icc_auth_with_device_identifier", uid, cx.getPackageName())).append('\n');
        return sb.toString();
    }

    /**
     * Writes a text entry into the zip.
     * @param zo the zip
     * @param nm the entry name
     * @param s  the text
     * @throws IOException when the write fails
     */
    private static void put(ZipOutputStream zo, String nm, String s) throws IOException {
        zo.putNextEntry(new ZipEntry(nm));
        zo.write(s.getBytes(StandardCharsets.UTF_8));
        zo.closeEntry();
    }

    /**
     * Reads the app version.
     * @param cx the app context
     * @return the version name and code
     */
    static String ver(Context cx) {
        try {
            PackageInfo pi = cx.getPackageManager().getPackageInfo(cx.getPackageName(), 0);
            return pi.versionName + " (" + pi.getLongVersionCode() + ")";
        } catch (PackageManager.NameNotFoundException e4) {
            return "error reading the version: " + e4;
        }
    }
}
